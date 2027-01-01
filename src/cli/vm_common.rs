//! Shared helpers for machine CLI commands.
//!
//! The `machine` subcommand exposes lifecycle commands
//! (create, start, stop, delete, ls). This module provides the common
//! implementations used by those commands.

use crate::cli::format_pid_suffix;
use smolvm::agent::{vm_data_dir, AgentManager, ExecEvent};
use smolvm::config::{RecordState, SmolvmConfig, VmRecord};
use smolvm::data::network::PortMapping;
use smolvm::data::resources::{default_microvm_memory_mib, DEFAULT_MICROVM_CPU_COUNT};
use smolvm::data::storage::HostMount;
use smolvm::db::SmolvmDb;
use smolvm::network::NetworkBackend;
use smolvm::secrets::SecretRef;
use smolvm::storage::{DEFAULT_OVERLAY_SIZE_GIB, DEFAULT_STORAGE_SIZE_GIB};
use smolvm_protocol::ImageInfo;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::io::Write;

// ============================================================================
// Shared helpers
// ============================================================================

/// Resolve an optional VM name: if no name is given and a VM named "default"
/// exists in the config database, return `Some("default")` so callers route
/// through the named-VM code path (which loads config, init commands, network
/// settings, etc.). Otherwise returns the input unchanged.
pub fn resolve_vm_name(name: Option<String>) -> smolvm::Result<Option<String>> {
    if name.is_some() {
        return Ok(name);
    }
    // Use direct DB lookup instead of SmolvmConfig::load() to avoid
    // loading all config + all VMs just to check if "default" exists.
    let db = SmolvmDb::open()?;
    if db.get_vm("default")?.is_some() {
        Ok(Some("default".to_string()))
    } else {
        Ok(None)
    }
}

/// Get the agent manager for an optional name (default if `None`).
///
/// When no name is given, uses `AgentManager::new_default()` which is
/// canonicalized to `for_vm("default")` — same socket/PID/storage paths
/// regardless of whether the caller specifies a name or not.
pub fn get_vm_manager(name: &Option<String>) -> smolvm::Result<AgentManager> {
    if let Some(name) = name {
        AgentManager::for_vm(name)
    } else {
        AgentManager::new_default()
    }
}

/// Return the display label for an optional VM name.
pub fn vm_label(name: &Option<String>) -> String {
    name.as_deref().unwrap_or("default").to_string()
}

/// The error for reaching a paused machine: it has no agent to connect to, and
/// `machine start` refuses it rather than discard its saved execution, so the
/// command to name is resume.
fn paused_machine_error(label: &str, record: &VmRecord) -> Option<smolvm::Error> {
    record.paused_checkpoint.as_ref()?;
    Some(smolvm::Error::agent_conflict(
        "connect",
        format!(
            "machine '{label}' is paused. Resume it with 'smolvm machine resume --name {label}'; if a resume is already in progress, retry once it finishes."
        ),
    ))
}

#[cfg(test)]
mod paused_machine_error_tests {
    use super::paused_machine_error;
    use smolvm::config::VmRecord;

    #[test]
    fn a_paused_machine_is_pointed_at_resume_not_start() {
        let mut record = VmRecord::new("worker".to_string(), 1, 256, vec![], vec![], false);
        assert!(paused_machine_error("worker", &record).is_none());

        record.paused_checkpoint = Some("saved.smolcheckpoint".into());
        let error =
            paused_machine_error("worker", &record).expect("a paused machine gets its own error");
        assert_eq!(error.code(), "CONFLICT");
        let message = error.to_string();
        assert!(
            message.contains("smolvm machine resume --name worker"),
            "{message}"
        );
        assert!(!message.contains("machine start"), "{message}");
    }
}

/// Connect after the current startup or fork transaction has completed.
/// A listening agent precedes saved init commands and fork rejuvenation;
/// workload commands and file access must not observe that intermediate state.
/// Diagnostics may use `ensure_running_and_connect` during initialization.
pub fn connect_after_startup(
    name: &Option<String>,
) -> smolvm::Result<(AgentManager, smolvm::agent::AgentClient)> {
    let _startup_lock = smolvm::agent::fork::lock_fork_source(&vm_label(name))?;
    ensure_running_and_connect(name)
}

/// Ensure a VM is running and return a connected client.
///
/// This is the common pattern used by exec commands in the machine subcommand.
/// It resolves the VM manager, checks connectivity, and establishes a client connection.
pub fn ensure_running_and_connect(
    name: &Option<String>,
) -> smolvm::Result<(AgentManager, smolvm::agent::AgentClient)> {
    let manager = get_vm_manager(name)?;
    // This path observes an existing process. Failed connection setup must not
    // stop it when the manager drops before the caller receives the handle.
    manager.detach();
    let label = vm_label(name);
    if manager.try_connect_existing().is_none() {
        let db = SmolvmDb::open()?;
        let record = db
            .get_vm(&label)?
            .ok_or_else(|| smolvm::Error::vm_not_found(&label))?;
        if let Some(error) = paused_machine_error(&label, &record) {
            return Err(error);
        }
        let resolved = smolvm::agent::state_probe::resolve_state(&label, &record);
        check_exec_recovery(&db, &record, name.as_deref(), resolved, || {
            manager.try_connect_existing()
        })?;
    }

    let client = smolvm::agent::AgentClient::connect_with_retry(manager.vsock_socket())?;
    Ok((manager, client))
}

/// CLI wrapper around `state_probe::recover_if_unreachable` that
/// prints a one-line notice when recovery actually runs. The shared
/// helper is silent (the HTTP API doesn't have a stdout to write
/// to); CLI callers want the operator to see the zombie teardown.
/// A failed recovery propagates: the caller must not report the
/// machine as stopped, detach its volumes, or start over the zombie.
/// `Ok(false)` means the recheck no longer saw it unreachable, so
/// nothing was stopped and the caller must not act as if it were.
fn cli_recover_if_unreachable(name: &str) -> smolvm::Result<bool> {
    // Peek at the record before recovery so we can show the PID in
    // the notice. Losing the PID after recovery is fine — the DB
    // gets cleared — but we want the operator to know *which*
    // process got killed.
    let pid_for_notice = SmolvmDb::open()
        .ok()
        .and_then(|db| db.get_vm(name).ok().flatten())
        .and_then(|r| r.pid);

    let recovered = smolvm::agent::state_probe::recover_if_unreachable(name)?;
    if recovered {
        println!(
            "Machine '{}' is unreachable (PID {} alive but agent unresponsive); \
             cleaning up.",
            name,
            pid_for_notice.unwrap_or(0)
        );
    }
    Ok(recovered)
}

/// Reconcile a missed exec probe against the latest liveness observation.
fn check_exec_recovery(
    db: &SmolvmDb,
    record: &VmRecord,
    requested_name: Option<&str>,
    resolved: RecordState,
    verify_connection: impl FnOnce() -> Option<()>,
) -> smolvm::Result<()> {
    let name = &record.name;
    match resolved {
        RecordState::Running => {
            // resolve_state only pings. Exec still needs the original manager
            // to verify the socket and execution identity before using it.
            return verify_connection().ok_or_else(|| {
                smolvm::Error::agent(
                    "connect",
                    format!("machine '{name}' responded but its connection could not be verified; retry the command"),
                )
            });
        }
        RecordState::Frozen => {
            return Err(smolvm::Error::agent(
                "connect",
                format!("machine '{name}' is frozen as a reusable fork base; fork it again, or delete its descendants and stop it before restarting"),
            ));
        }
        RecordState::Unreachable
            if record.state == RecordState::Running
                && !smolvm::agent::state_probe::is_frozen_fork_base(name, record) =>
        {
            // Only persist this observation for the same, still-active execution.
            let _ = db.update_vm_for_record(record, |current| {
                if current.state != RecordState::Running
                    || current.pid != record.pid
                    || current.pid_start_time != record.pid_start_time
                    || current.paused_checkpoint.is_some()
                    || !current.is_process_alive()
                {
                    return Err(smolvm::Error::agent_conflict(
                        "connect",
                        "machine state changed during probe",
                    ));
                }
                current.state = RecordState::Unreachable;
                Ok(())
            });
        }
        _ => {}
    }
    // Its VM is up, so it is not "not running", and the start that would suggest
    // ends what the machine is doing.
    if resolved == RecordState::Unreachable && record.is_process_alive() {
        return Err(smolvm::Error::agent(
            "connect",
            format!("machine '{name}' is running, but its agent did not answer in time; it may be busy, so retry the command. If it stays this way, stop the machine and start it again."),
        ));
    }
    let start_hint = match requested_name {
        Some(n) => format!("smolvm machine start --name {n}"),
        None => "smolvm machine start".to_owned(),
    };
    Err(smolvm::Error::agent(
        "connect",
        format!("machine '{name}' is not running. Start it with '{start_hint}'; if a start is already in progress, retry once it finishes."),
    ))
}

#[cfg(test)]
mod exec_recovery_tests {
    use super::*;

    #[test]
    fn a_running_recheck_requires_verified_reconnect_and_preserves_running_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        let mut record = VmRecord::new("worker".to_owned(), 1, 256, vec![], vec![], false);
        record.state = RecordState::Running;
        db.insert_vm("worker", &record).unwrap();
        let record = db.get_vm("worker").unwrap().unwrap();
        check_exec_recovery(&db, &record, Some("worker"), RecordState::Running, || {
            Some(())
        })
        .unwrap();
        let error =
            check_exec_recovery(&db, &record, Some("worker"), RecordState::Running, || None)
                .unwrap_err();
        assert!(error.to_string().contains("could not be verified"));
        assert_eq!(
            db.get_vm("worker").unwrap().unwrap().state,
            RecordState::Running
        );
    }

    /// A start, which the message for a stopped machine suggests, would end
    /// what a busy machine is doing.
    #[test]
    fn a_machine_too_busy_to_answer_is_not_called_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        let mut record = VmRecord::new("worker".to_owned(), 1, 256, vec![], vec![], false);
        record.state = RecordState::Running;
        let message = |record: &VmRecord| {
            check_exec_recovery(&db, record, None, RecordState::Unreachable, || None)
                .unwrap_err()
                .to_string()
        };
        assert!(message(&record).contains("is not running"));
        record.pid = Some(std::process::id() as i32);
        record.pid_start_time = smolvm::process::process_start_time(std::process::id() as i32);
        let busy = message(&record);
        assert!(
            busy.contains("did not answer in time") && !busy.contains("is not running"),
            "{busy}"
        );
    }
}

/// Print command output and exit with the given code.
///
/// Prints stdout to stdout, stderr to stderr, detaches the manager
/// (keeping the VM running), and exits the process.
pub fn print_output_and_exit(
    manager: &AgentManager,
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
) -> ! {
    // write_all on raw bytes preserves binary output (image bytes, tarballs,
    // etc.) that print!("{}", ...) would corrupt or refuse to write.
    if !stdout.is_empty() {
        let _ = std::io::stdout().write_all(stdout);
    }
    if !stderr.is_empty() {
        let _ = std::io::stderr().write_all(stderr);
    }
    crate::cli::flush_output();
    manager.detach();
    std::process::exit(exit_code);
}

// ============================================================================
// Init runner
// ============================================================================

/// Run a machine's `init` commands list against the agent.
///
/// Branches on `image`:
///
/// - `Some(img)`: each command runs *inside* the container's rootfs via
///   `client.run_non_interactive`. `record_mounts` are bind-mounted into
///   the container (so `[dev].volumes` like `.:/app` are visible to init,
///   not just to later `machine exec` calls). `overlay_id` ensures
///   filesystem changes (e.g. `pacman -Syu` package installs) persist
///   across this init invocation and into future `machine exec` calls —
///   matches the convention `machine exec` already uses
///   (`src/cli/machine.rs:750`).
///
/// - `None`: each command runs in the agent's bare VM filesystem via
///   `client.vm_exec`. There's no container, so `record_mounts` and
///   `overlay_id` are unused on this branch.
///
pub(crate) struct InitRunContext<'a> {
    pub(crate) image: Option<&'a str>,
    pub(crate) image_info: Option<&'a ImageInfo>,
    pub(crate) env: &'a [(String, String)],
    pub(crate) workdir: Option<&'a str>,
    pub(crate) record_mounts: &'a [(String, String, bool)],
    pub(crate) overlay_id: &'a str,
    /// The user the machine's workload runs as (its configured user; `None`
    /// = the image's `USER`). Init runs as root, but the container it may
    /// establish is shared with the workload, which must see mounts mapped
    /// for this user.
    pub(crate) workload_user: Option<&'a str>,
}

/// On the first non-zero exit, returns an error containing the command
/// index, exit code, and any stdout/stderr the command produced.
/// **Both** streams are surfaced because package managers often write
/// the actual failure reason to stdout (`pacman`'s "target not found",
/// `apt`'s resolver diagnostics) — surfacing only stderr would leave
/// the operator with an exit code and no explanation. The caller is
/// responsible for stopping the VM if appropriate.
pub(crate) fn run_init_commands(
    client: &mut smolvm::agent::AgentClient,
    init: &[String],
    context: InitRunContext<'_>,
) -> smolvm::Result<()> {
    run_init_commands_with_output(client, init, context, true)
}

/// Run the same initialization without writing to the embedding application's
/// terminal or enabling a PTY; retain command output for failure diagnostics.
pub(crate) fn run_init_commands_captured(
    client: &mut smolvm::agent::AgentClient,
    init: &[String],
    context: InitRunContext<'_>,
) -> smolvm::Result<()> {
    run_init_commands_with_output(client, init, context, false)
}

fn run_init_commands_with_output(
    client: &mut smolvm::agent::AgentClient,
    init: &[String],
    context: InitRunContext<'_>,
    stream_output: bool,
) -> smolvm::Result<()> {
    if init.is_empty() {
        return Ok(());
    }
    if stream_output {
        println!("Running {} init command(s)...", init.len());
    }
    for (i, cmd) in init.iter().enumerate() {
        if let Some(image) = context.image {
            let defaults = resolve_image_runtime_defaults(
                context.image_info,
                context.env,
                context.workdir,
                None,
            );
            let config = build_init_run_config(
                image,
                cmd,
                &defaults,
                context.record_mounts,
                context.overlay_id,
            )
            .with_workload_user(context.workload_user.map(str::to_string));
            // Init streams progress but must never read the host keyboard or
            // configure its console; without streaming, its output is kept for
            // the error report.
            let (exit_code, stdout, stderr) = if stream_output {
                let cancel = client.clone_stream()?;
                let mut exit_code = 0;
                let mut stream_error = None;
                // Output goes straight to the terminal, with no accumulated buffer.
                client.set_streaming_output_cap(None);
                client.run_streaming_with(config, |event| {
                    if stream_error.is_some() {
                        return;
                    }
                    let written = match event {
                        ExecEvent::Stdout(data) => {
                            let mut out = std::io::stdout();
                            out.write_all(&data).and_then(|()| out.flush())
                        }
                        ExecEvent::Stderr(data) => {
                            let mut err = std::io::stderr();
                            err.write_all(&data).and_then(|()| err.flush())
                        }
                        ExecEvent::Exit(code) => {
                            exit_code = code;
                            Ok(())
                        }
                        ExecEvent::Error(message) => {
                            stream_error = Some(smolvm::Error::agent("init", message));
                            Ok(())
                        }
                    };
                    if let Err(error) = written {
                        stream_error = Some(error.into());
                        // Stop collecting output and let the caller clean up the
                        // VM, as with any other init failure (no process::exit).
                        let _ = cancel.shutdown(std::net::Shutdown::Both);
                    }
                })?;
                if let Some(error) = stream_error {
                    return Err(error);
                }
                // The command's diagnostics have already been printed live.
                (exit_code, Vec::new(), Vec::new())
            } else {
                client.run_non_interactive(config)?
            };
            if exit_code != 0 {
                return Err(smolvm::Error::agent(
                    "init",
                    format_init_failure(
                        i,
                        exit_code,
                        &String::from_utf8_lossy(&stdout),
                        &String::from_utf8_lossy(&stderr),
                    ),
                ));
            }
        } else {
            let (exit_code, stdout, stderr) = client.vm_exec(
                init_argv(cmd),
                context.env.to_vec(),
                context.workdir.map(|s| s.to_string()),
                None,
                None,
            )?;
            if exit_code != 0 {
                // Init output is generally text — lossy conversion is fine for
                // error messages. Binary init output isn't a real use case.
                return Err(smolvm::Error::agent(
                    "init",
                    format_init_failure(
                        i,
                        exit_code,
                        &String::from_utf8_lossy(&stdout),
                        &String::from_utf8_lossy(&stderr),
                    ),
                ));
            }
        };
    }
    Ok(())
}

/// Wrap a single init command line in `sh -c` argv form. Init commands
/// are user-supplied shell snippets (e.g. `"pacman -Sy && pacman -S git"`)
/// — we intentionally route them through `sh` so operators can use shell
/// features (`&&`, `|`, env expansion) without quoting gymnastics.
fn init_argv(cmd: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), cmd.to_string()]
}

/// Resolve effective env/workdir for image-backed execution.
///
/// Image metadata provides the baseline defaults. Explicit values from the
/// CLI/Smolfile/persisted machine config override those defaults by key, while
/// workdir uses the explicit value when present and otherwise falls back to the
/// image's `WorkingDir`. Image `User` flows through unchanged because there is
/// no CLI or persisted override for it today.
pub(crate) struct ImageRuntimeDefaults {
    pub(crate) env: Vec<(String, String)>,
    pub(crate) workdir: Option<String>,
    pub(crate) user: Option<String>,
}

pub(crate) fn resolve_image_runtime_defaults(
    image_info: Option<&ImageInfo>,
    env: &[(String, String)],
    explicit_workdir: Option<&str>,
    explicit_user: Option<&str>,
) -> ImageRuntimeDefaults {
    let mut resolved_env = Vec::new();

    if let Some(image_info) = image_info {
        for spec in &image_info.env {
            if let Some((key, value)) = smolvm::util::artifact_env_entry(spec) {
                apply_env_override(&mut resolved_env, key, value);
            }
        }
    }

    resolved_env = merge_env_overrides(&resolved_env, env);

    let workdir = explicit_workdir
        .map(str::to_string)
        .or_else(|| image_info.and_then(|info| info.workdir.clone()));

    // An explicit user wins over the image's USER, exactly as `docker run
    // --user` does; without one the image default applies, and without that
    // the agent runs the workload as root.
    let user = explicit_user
        .map(str::to_string)
        .or_else(|| image_info.and_then(|info| info.user.clone()));

    ImageRuntimeDefaults {
        env: resolved_env,
        workdir,
        user,
    }
}

pub(crate) fn merge_env_overrides(
    base_env: &[(String, String)],
    overrides: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env = base_env.to_vec();
    for (key, value) in overrides {
        apply_env_override(&mut env, key.clone(), value.clone());
    }
    env
}

fn apply_env_override(env: &mut Vec<(String, String)>, key: String, value: String) {
    env.retain(|(existing, _)| existing != &key);
    env.push((key, value));
}

/// The account init commands run as: root, named explicitly. A run request
/// with no user takes the image's `USER`, which is right for a workload but
/// not for provisioning, so init cannot simply leave the field empty.
const INIT_USER: &str = "0";

/// Build the `RunConfig` an image-based init command runs under.
///
/// Init is provisioning, so it runs as root, like a Dockerfile `RUN` line or
/// cloud-init: the image's `USER` and the machine's `user` describe who the
/// workload runs as, not who sets the machine up. The image's env and
/// workdir still apply. A step that must run as the workload account says so
/// itself (`su app -c '…'`), as it would in a Dockerfile.
///
/// Pure function so the *shape* of the request (overlay ID, mount tags,
/// env, workdir, the `sh -c` wrap) can be unit-tested without mocking
/// `AgentClient`. Any of these silently regressing — e.g. mounts not
/// flowing through, or overlay ID drifting from the machine name —
/// would leave init working but `machine exec` no longer seeing init's
/// effects, exactly the class of bug that would lurk for months.
fn build_init_run_config(
    image: &str,
    cmd: &str,
    defaults: &ImageRuntimeDefaults,
    record_mounts: &[(String, String, bool)],
    overlay_id: &str,
) -> smolvm::agent::RunConfig {
    let mounts = crate::cli::parsers::record_mounts_to_runconfig_bindings(record_mounts);
    smolvm::agent::RunConfig::new(image, init_argv(cmd))
        .with_env(defaults.env.clone())
        .with_workdir(defaults.workdir.clone())
        .with_user(Some(INIT_USER.to_string()))
        .with_mounts(mounts)
        .with_persistent_overlay(Some(overlay_id.to_string()))
}

/// Compose the user-facing init-failure message. Pure function — split
/// out for testability and so the formatting choice (which stream goes
/// in which order, separators, trimming) is in one place.
fn format_init_failure(index: usize, exit_code: i32, stdout: &str, stderr: &str) -> String {
    let so = stdout.trim();
    let se = stderr.trim();
    let suffix = match (so, se) {
        ("", "") => String::new(),
        (so, "") => format!(": {}", so),
        ("", se) => format!(": {}", se),
        // Both populated: keep stderr first (canonical error channel)
        // but include stdout because `pacman`/`apt`/`dnf` often put the
        // real reason there. Single line, semicolon-separated, so the
        // message stays grep-friendly.
        (so, se) => format!(": {}; stdout: {}", se, so),
    };
    format!("init[{}] failed (exit {}){}", index, exit_code, suffix)
}

// ============================================================================
// Create
// ============================================================================

/// Launch parameters of `machine run`, merged from its flags and a Smolfile.
#[derive(Clone)]
pub struct CreateVmParams {
    pub name: String,
    /// Caller metadata, passed through to [`VmRecord::labels`] verbatim.
    pub labels: std::collections::BTreeMap<String, String>,
    pub image: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub cpus: u8,
    pub mem: u32,
    pub volume: Vec<String>,
    /// Permit selected protected host trees as explicit read-only `/host/*` mounts.
    pub allow_system_mounts: bool,
    pub port: Vec<PortMapping>,
    pub net: bool,
    pub network_backend: Option<NetworkBackend>,
    pub dns: Option<std::net::Ipv4Addr>,
    pub dns_options: Vec<String>,
    /// `/dev/shm` size for the workload container (`--shm-size`): a tmpfs
    /// size such as `512m` or `25%` of guest RAM. `None` = half the RAM.
    pub shm_size: Option<String>,
    pub network_name: Option<String>,
    /// Canonical `--guest-subnet` CIDR, when set.
    pub guest_subnet: Option<String>,
    pub init: Vec<String>,
    pub env: Vec<String>,
    pub workdir: Option<String>,
    /// User the workload runs as (name or `uid[:gid]`); overrides the image `USER`.
    pub user: Option<String>,
    pub storage_gb: Option<u64>,
    pub overlay_gb: Option<u64>,
    pub block_io: smolvm::data::resources::BlockIoEngine,
    /// When guest disk writes must reach the host's disk (`--disk-durability`).
    pub disk_durability: smolvm::data::resources::DiskDurability,
    /// Host disks attached beyond storage and overlay (`--disk`).
    pub disks: Vec<smolvm::data::disk::AttachedDisk>,
    /// Shared cache disk (`--cache-disk`).
    pub cache_disk: Option<smolvm::data::disk::CacheDisk>,
    pub allowed_cidrs: Option<Vec<String>>,
    /// `--block-private` and its `--allow-private` exceptions.
    pub block_private: Option<Vec<String>>,
    /// `--enforce-sni`: the TLS SNI or HTTP `Host` of a connection must name an
    /// allowed host, not only resolve to an allowed address.
    pub enforce_sni: bool,
    /// Ordered egress rules. `--deny-cidr` and `[network] deny_cidrs` become
    /// `Deny` rules at the front, so a deny wins over any later allow.
    pub egress_rules: Vec<smolvm_protocol::EgressRule>,
    pub restart_policy: Option<smolvm::config::RestartPolicy>,
    pub restart_max_retries: Option<u32>,
    pub restart_max_backoff_secs: Option<u64>,
    pub health_cmd: Option<Vec<String>>,
    pub health_interval_secs: Option<u64>,
    pub health_timeout_secs: Option<u64>,
    pub health_retries: Option<u32>,
    pub health_startup_grace_secs: Option<u64>,
    pub ssh_agent: bool,
    /// Enable CUDA-over-vsock (remote guest CUDA Driver-API to the host GPU).
    pub cuda: bool,
    /// Start this machine as a copy-on-write fork base by default.
    pub forkable: bool,
    /// Stop the machine once its workload exits.
    pub stop_on_exit: bool,
    /// Signal the workload is sent when the machine stops.
    pub stop_signal: Option<String>,
    /// Seconds the workload gets to exit after its stop signal.
    pub stop_timeout_secs: Option<u64>,
    /// Planned number of runnable CUDA fork clones.
    pub cuda_fork_pool_size: Option<u32>,
    /// Explicit logical VRAM limit for each golden/clone CUDA session.
    pub cuda_vram_limit_mib: Option<u64>,
    /// Expose the guest's Docker daemon socket to the host as a Unix socket.
    pub docker_socket: bool,
    /// Publish the TCP ports the guest listens on (`--auto-ports`).
    pub auto_ports: Option<smolvm::data::network::AutoPorts>,
    /// Enable GPU acceleration (virtio-gpu with Venus/Vulkan).
    /// Expose host virtualization extensions so the guest can run KVM.
    pub nested_virt: bool,
    pub gpu: bool,
    /// GPU VRAM size in MiB (None = default). Ignored when gpu is false.
    pub gpu_vram_mib: Option<u32>,
    /// Enable Rosetta 2 for x86_64 binary translation on Apple Silicon.
    pub rosetta: bool,
    /// No storage-disk workspace at `/workspace` (`--no-workspace`).
    pub no_workspace: bool,
    /// Image platform to pull (`os/arch`). None = Rosetta's when it is on,
    /// else the guest's own.
    pub oci_platform: Option<String>,
    /// Hostnames for DNS filtering (from --allow-host / [network].allow_hosts).
    pub dns_filter_hosts: Option<Vec<String>>,
    /// Credential bindings (from `--credential` / `[[network.credentials]]`).
    pub credential_policy: Option<smolvm::credentials::CredentialPolicy>,
    /// Placeholders already minted for `credential_policy`. Empty until the
    /// record is built, except on the ephemeral `run` path, which mints them
    /// before boot so the launch and the record agree.
    pub credential_placeholders: BTreeMap<String, String>,
    /// Extra CA roots, PEM content read on this host (`--extra-ca-roots` /
    /// `[network] extra_ca_roots`), validated when the spec is resolved.
    pub extra_ca_roots: Option<String>,
    /// User-published Unix-socket bridges (`--expose-socket` / `--mount-socket`).
    pub published_sockets: Vec<smolvm::config::PublishedSocketConfig>,
    /// Absolute path to .smolmachine sidecar (for machines created with --from).
    pub source_smolmachine: Option<String>,
    /// Secret refs from Smolfile `[secrets]`. The refs themselves are
    /// persisted to the VM record (they are not sensitive); resolved
    /// plaintext values are produced per-launch and never touch the DB.
    pub secret_refs: BTreeMap<String, SecretRef>,
}

/// Resolve refs supplied by a trusted-local caller (CLI with a Smolfile passed
/// by the host user) into `(name, value)` env pairs. Empty vec if no refs, so
/// callers can unconditionally `.extend()`. Resolved values live in a
/// `Zeroizing<String>` inside `resolve_refs_to_env` and are scrubbed as soon as
/// it returns — the caller must not log them.
pub fn resolve_secret_refs_for_env(
    refs: &BTreeMap<String, SecretRef>,
) -> smolvm::Result<Vec<(String, String)>> {
    smolvm::secrets::resolve_refs_to_env(refs, smolvm::secrets::ResolutionScope::TrustedLocal)
        .map(smolvm::secrets::expose_into_env)
}

/// Build the exec-time env for a persistent VM: the record's own `env`
/// (`KEY=VALUE` strings) plus freshly resolved `secret_refs`, formatted the
/// same way. Called at `machine start` (init + entrypoint) and `machine exec`.
/// Scope is `RecordReplay` — the refs were written by a trusted-local actor at
/// create time. The resolved plaintext stays in the returned vector and never
/// touches the record or the DB.
pub fn record_env_with_secrets(record: &VmRecord) -> smolvm::Result<Vec<(String, String)>> {
    smolvm::secrets::record_env_with_secrets(record)
}

/// The `run` counterpart of [`record_env_with_secrets`]: resolve the create
/// parameters' secret refs (minus credential-bound ones) and append the
/// credential placeholders and trust variables. Plaintext, do not log.
pub fn params_secret_env(params: &CreateVmParams) -> smolvm::Result<Vec<(String, String)>> {
    let (refs, credential_env) = smolvm::credentials::workload_env(
        params.credential_policy.as_ref(),
        &params.credential_placeholders,
        &params.secret_refs,
        &Default::default(),
        params.extra_ca_roots.is_some(),
        &smolvm::util::parse_env_list(&params.env),
    );
    let mut env = resolve_secret_refs_for_env(&refs)?;
    env.extend(credential_env);
    Ok(env)
}

/// Validate a `run` machine's credential policy and mint its placeholders
/// ahead of boot. No-op without a policy.
pub fn prepare_params_credentials(params: &mut CreateVmParams) -> smolvm::Result<()> {
    if let Some(policy) = params.credential_policy.as_ref().filter(|p| !p.is_empty()) {
        smolvm::credentials::require_host_sources(policy)?;
        if params.credential_placeholders.is_empty() {
            params.credential_placeholders =
                smolvm::credentials::prepare_policy(policy, params.dns_filter_hosts.as_deref())?;
        }
    }
    Ok(())
}

/// Cross-process reservation held while a create operation prepares any
/// name-derived on-disk state. Dropping it releases the DB reservation unless
/// it was committed.
pub(crate) struct CreateVmReservation {
    pub(crate) lease: smolvm::db::VmCreationLease,
}

impl CreateVmReservation {
    pub(crate) fn reserve(name: &str) -> smolvm::Result<Self> {
        Ok(Self {
            lease: smolvm::db::VmCreationLease::reserve(SmolvmDb::open()?, name)?,
        })
    }

    pub(crate) fn commit(&self, record: &VmRecord) -> smolvm::Result<()> {
        self.lease.commit(record)
    }
}

impl CreateVmParams {
    /// Merge `--block-private` / `--allow-private` into the Smolfile's
    /// `[network]` setting; either flag turns the block on and implies --net.
    pub(crate) fn apply_block_private(&mut self, block: bool, allow: Vec<String>) {
        if !block && allow.is_empty() {
            return;
        }
        let exceptions = self.block_private.get_or_insert_with(Vec::new);
        for cidr in allow {
            if !exceptions.contains(&cidr) {
                exceptions.push(cidr);
            }
        }
        self.net = true;
    }
}

/// Warn about each host the machine names (`--allow-host`, a credential's
/// host) that `--block-private` keeps it from reaching, with the
/// `--allow-private` range that reopens it. Without this the connection is
/// refused inside the guest and nothing says why.
pub(crate) fn warn_hosts_blocked_by_private_floor(
    block_private: Option<&[String]>,
    egress_rules: &[smolvm_protocol::EgressRule],
    allowed_hosts: Option<&[String]>,
    credentials: Option<&smolvm::credentials::CredentialPolicy>,
) {
    for host in smolvm::network::private_floor::hosts_blocked_by_private_floor(
        block_private,
        egress_rules,
        allowed_hosts,
        credentials,
        crate::cli::parsers::resolve_host_to_cidrs,
    ) {
        eprintln!("Warning: {}", host.warning());
    }
}

/// [`warn_hosts_blocked_by_private_floor`] for a stored machine.
pub(crate) fn warn_record_hosts_blocked_by_private_floor(record: &VmRecord) {
    for host in smolvm::network::private_floor::record_hosts_blocked_by_private_floor(record) {
        eprintln!("Warning: {}", host.warning());
    }
}

/// The record `machine create` would write for these parameters, through
/// the same rules as every other creation path.
pub(crate) fn build_vm_record(params: &CreateVmParams) -> smolvm::Result<VmRecord> {
    smolvm::machine_spec::resolve(
        smolvm::machine_spec::SpecSource::from_image(params.image.as_deref()),
        params.to_create_spec()?,
        smolvm::machine_spec::Caller::Cli,
    )?
    .to_record(&params.name)
}

impl CreateVmParams {
    /// These parameters as a machine spec, with their volume specs parsed.
    pub(crate) fn to_create_spec(&self) -> smolvm::Result<smolvm::machine_spec::CreateSpec> {
        // Destructured without `..`, so a new parameter has to be carried.
        let CreateVmParams {
            name: _,
            labels,
            image: _,
            entrypoint,
            cmd,
            cpus,
            mem,
            volume,
            allow_system_mounts,
            port,
            net,
            network_backend,
            dns,
            dns_options,
            shm_size,
            network_name,
            guest_subnet,
            init,
            env,
            workdir,
            user,
            storage_gb,
            overlay_gb,
            block_io,
            disk_durability,
            disks,
            cache_disk,
            allowed_cidrs,
            block_private,
            enforce_sni,
            egress_rules,
            restart_policy,
            restart_max_retries,
            restart_max_backoff_secs,
            health_cmd,
            health_interval_secs,
            health_timeout_secs,
            health_retries,
            health_startup_grace_secs,
            ssh_agent,
            cuda,
            forkable,
            stop_on_exit,
            stop_signal,
            stop_timeout_secs,
            cuda_fork_pool_size,
            cuda_vram_limit_mib,
            docker_socket,
            auto_ports,
            nested_virt,
            gpu,
            gpu_vram_mib,
            rosetta,
            no_workspace,
            oci_platform,
            dns_filter_hosts,
            credential_policy,
            // Minted when the record is written.
            credential_placeholders: _,
            extra_ca_roots,
            published_sockets,
            source_smolmachine: _,
            secret_refs,
        } = self.clone();
        let (volume_specs, disk_volumes) = smolvm::data::storage::split_disk_volume_specs(&volume)?;
        let (host_specs, remote_volumes) = smolvm::remote_volume::split_specs(&volume_specs)?;
        Ok(smolvm::machine_spec::CreateSpec {
            entrypoint: Some(entrypoint),
            cmd: Some(cmd),
            env: smolvm::util::parse_env_list(&env),
            workdir,
            user,
            init,
            secret_refs,
            restart_policy,
            restart_max_retries,
            restart_max_backoff_secs,
            health_cmd,
            health_interval_secs,
            health_timeout_secs,
            health_retries,
            health_startup_grace_secs,
            stop_on_exit,
            stop_signal,
            stop_timeout_secs,
            shm_size,
            cpus: Some(cpus),
            mem: Some(mem),
            storage_gb,
            overlay_gb,
            block_io: Some(block_io),
            disk_durability: Some(disk_durability),
            disks,
            cache_disk,
            mounts: HostMount::parse_with_system_mounts(&host_specs, allow_system_mounts)?,
            remote_volumes,
            disk_volumes,
            net,
            egress: None,
            network_backend,
            dns,
            dns_options,
            network_name,
            guest_subnet,
            switch: None,
            ports: port,
            auto_ports,
            allowed_cidrs,
            allowed_hosts: dns_filter_hosts,
            block_private,
            enforce_sni,
            egress_rules,
            credentials: credential_policy,
            credentials_supplied_only: false,
            extra_ca_roots,
            published_sockets,
            gpu,
            gpu_vram_mib,
            rosetta,
            no_workspace,
            oci_platform,
            nested_virt,
            cuda,
            docker_socket,
            ssh_agent,
            forkable,
            cuda_fork_pool_size,
            cuda_vram_limit_mib,
            keep_identity: false,
            ephemeral: false,
            detached: false,
            runtime_managed: false,
            labels,
        })
    }
}

/// Report a created machine.
pub(crate) fn print_created(record: &VmRecord) {
    println!("Created machine: {}", record.name);
    println!("  CPUs: {}, Memory: {} MiB", record.cpus, record.mem);
    let mounts = record.mounts.len() + record.staged_mounts.len();
    if mounts > 0 {
        println!("  Mounts: {mounts}");
    }
    let ports = record.ports.len() + record.udp_ports.len();
    if ports > 0 {
        println!("  Ports: {ports}");
    }
    if !record.init.is_empty() {
        println!("  Init commands: {}", record.init.len());
    }
    if let Some(policy) = &record.credential_policy {
        for binding in &policy.credentials {
            println!("  {}", smolvm::credentials::describe_binding(binding));
        }
    }
    if let Some(roots) = &record.extra_ca_roots {
        println!(
            "  Extra CA roots: {}",
            roots.matches("BEGIN CERTIFICATE").count()
        );
    }
    println!(
        "\nUse 'smolvm machine start --name {}' to start the machine",
        record.name
    );
    println!(
        "Then use 'smolvm machine exec --name {} -- <command>' to run commands",
        record.name
    );
}

// ============================================================================
// Fork
// ============================================================================

/// Per-launch fork parameters, threaded into `start_vm_named` instead of mutating
/// process-global env vars. The launcher (in the spawned `_boot-vm`) reads these
/// from its own env, which the manager now sets explicitly on the child — so the
/// long-lived `serve` process never does a racy `std::env::set_var`.
#[derive(Debug, Default, Clone)]
pub struct ForkLaunch {
    /// Start as a fork base: memfd-back guest RAM and expose `control_socket`.
    pub forkable: bool,
    /// Boot as a fork clone, restoring from the golden's checkpoint at this dir.
    pub snapshot_dir: Option<std::path::PathBuf>,
    /// Clone boot only: share the golden's loaded CUDA weights instead of
    /// copying them (`machine fork --share-weights`).
    pub share_weights: bool,
    /// Preload the golden's staged CUDA modules while this clone boots.
    pub preload_modules: bool,
    /// Planned number of runnable CUDA clones. Set only when starting a golden;
    /// the value is persisted on its record and inherited by clone records.
    pub pool_size: Option<u32>,
    /// Optional explicit logical VRAM limit per golden/clone session.
    pub vram_limit_mib: Option<u64>,
    /// Leave a restored process registered but defer its Running transition so
    /// a batch caller can publish all prepared clones atomically.
    pub defer_running_persistence: bool,
}

/// Fork parameters for starting a machine as a forkable base (memfd RAM), so
/// `machine fork` can later freeze it. The control socket it relies on is
/// created for every machine by the launcher at the well-known per-VM path.
pub fn forkable_launch() -> ForkLaunch {
    ForkLaunch {
        forkable: true,
        snapshot_dir: None,
        share_weights: false,
        preload_modules: false,
        pool_size: None,
        vram_limit_mib: None,
        defer_running_persistence: false,
    }
}

/// Fork a running, forkable `golden` machine into a new `clone`.
///
/// Freezes the golden (it stays paused as the shared copy-on-write base — its
/// guest RAM is mapped `MAP_PRIVATE` by clones, so it must not run again while
/// clones exist), copy-on-write clones its disks, and boots the clone from the
/// golden's in-memory checkpoint.
pub struct ForkVmOptions<'a> {
    pub clone_forkable: bool,
    pub pinned_ports: &'a [(u16, u16)],
    pub share_weights: bool,
    pub fork_env: &'a [(String, String)],
    pub fork_secrets: &'a BTreeMap<String, SecretRef>,
    pub wait_ready: Option<std::time::Duration>,
    pub hold: bool,
    pub freeze_source: bool,
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Labels set on the child over the ones inherited from the source.
    pub labels: &'a [(String, String)],
}

/// Refuse to boot `name` from the CLI when its credential bindings take values
/// only from an API or SDK caller, or from the checkpoint it was restored from.
/// This process never holds such values, so the machine would intercept HTTPS
/// to the bound hosts without adding a single credential, and the workload
/// would see only failed requests. An external interceptor brings its own.
pub(crate) fn require_host_credential_values(
    name: &str,
    record: &smolvm::config::VmRecord,
    external_interceptor: bool,
) -> smolvm::Result<()> {
    if external_interceptor || !record.credentials_supplied_by_api {
        return Ok(());
    }
    let Some(policy) = record.credential_policy.as_ref().filter(|p| !p.is_empty()) else {
        return Ok(());
    };
    let bindings: Vec<&str> = policy.credentials.iter().map(|b| b.name.as_str()).collect();
    Err(smolvm::Error::config(
        "credentials",
        format!(
            "machine '{name}' reads the values of its credential bindings ({}) only from the \
             API or SDK that created it, or from no one if it was restored from a checkpoint, \
             so started from the CLI it would intercept HTTPS without adding them; restore it \
             with `machine create --from <checkpoint> --credential …` naming the same bindings \
             to read their values from this host",
            bindings.join(", ")
        ),
    ))
}

pub fn fork_vm(golden: &str, clone: &str, options: ForkVmOptions<'_>) -> smolvm::Result<()> {
    let source_policy = if options.freeze_source {
        smolvm::agent::fork::ForkSourcePolicy::Freeze
    } else {
        smolvm::agent::fork::ForkSourcePolicy::PlatformDefault
    };
    let db = SmolvmDb::open()?;
    let _source_lock = smolvm::agent::fork::lock_fork_source(golden)?;

    // A live FUSE mount does not survive the freeze/restore: the restored
    // clone's mount wedges its container namespace and every exec hangs.
    // Refuse cleanly until fork remounts remote volumes on restore.
    if let Some(record) = db.get_vm(golden)? {
        if record.external_interceptor_required && options.external_interceptor.is_none() {
            return Err(smolvm::Error::config(
                "machine branch",
                "source requires --egress-interceptor and SMOLVM_INTERCEPTOR_TOKEN for each child",
            ));
        }
        require_host_credential_values(golden, &record, options.external_interceptor.is_some())?;
        if !record.remote_volumes.is_empty() {
            return Err(smolvm::Error::config(
                "machine fork",
                format!(
                    "machine '{golden}' has remote volumes, which cannot be branched yet: \
                     a mounted remote filesystem does not survive the freeze/restore"
                ),
            ));
        }
    }

    if let Some(timeout) = options.wait_ready {
        eprintln!(
            "Waiting for source '{golden}' to reach its branchpoint (its workload declares one by \
             running `smolvm-branch-ready` once setup is done; a single `--name` branch needs \
             none)..."
        );
        smolvm::agent::fork::wait_for_forkpoint(golden, timeout)?;
    }

    // Freeze + snapshot the golden, register the clone (CoW disks + DB record).
    // The launch-agnostic mechanics live in the lib (`agent::fork`) so the CLI
    // and the serve API share one implementation.
    eprintln!("Preparing branch from '{golden}'...");
    let prep = if options.hold {
        smolvm::agent::fork::prepare_held_fork(
            &db,
            golden,
            clone,
            options.pinned_ports,
            options.fork_env,
            options.fork_secrets,
            options.labels,
            source_policy,
        )?
    } else {
        smolvm::agent::fork::prepare_fork(
            &db,
            golden,
            clone,
            options.pinned_ports,
            options.clone_forkable,
            options.fork_env,
            options.fork_secrets,
            options.labels,
            source_policy,
        )?
    };
    for (golden_host, guest, clone_host) in &prep.port_remaps {
        if options.pinned_ports.is_empty() {
            eprintln!(
                "  port {golden_host}->{guest} (source) remapped to {clone_host}->{guest} (child)"
            );
        } else {
            eprintln!("  port {clone_host}->{guest} (pinned)");
        }
    }
    for (golden_host, guest, clone_host) in &prep.udp_port_remaps {
        eprintln!(
            "  port {golden_host}->{guest}/udp (source) remapped to {clone_host}->{guest}/udp (child)"
        );
    }

    let prep_source_continues = prep.source_continues;
    let snapshot_dir = prep.snapshot_dir.clone();
    let _startup_lock = prep.startup_lock.clone();
    if let Err(error) = boot_prepared_fork(
        &db,
        clone,
        prep,
        options.share_weights,
        options.fork_env,
        None,
        options.external_interceptor,
    ) {
        return retain_failed_fork(golden, &snapshot_dir, error);
    }
    if let Err(error) = persist_batch_clones_running(&db, &[clone.to_owned()]) {
        teardown_fork_clone(&db, clone);
        return retain_failed_fork(golden, &snapshot_dir, error);
    }
    if options.wait_ready.is_some() && !options.hold {
        if let Err(error) = smolvm::agent::fork::fail_closed_on_rejuvenation(
            smolvm::agent::fork::release_forkpoint(clone, options.fork_env),
            || teardown_fork_clone(&db, clone),
        ) {
            return retain_failed_fork(golden, &snapshot_dir, error);
        }
    }
    if options.hold {
        eprintln!(
            "Branched '{golden}' -> held slot '{clone}'. Release it with \
             `smolvm machine branch-release --name {clone}`."
        );
    } else if prep_source_continues {
        eprintln!("Branched '{golden}' -> '{clone}'. Source continues running.");
    } else {
        eprintln!(
            "Branched '{golden}' -> '{clone}'. Source stays frozen as the branch base \
             (do not start it again while children exist)."
        );
    }
    Ok(())
}

/// Fork several indexed clones from one checkpoint and boot them with bounded
/// concurrency. All clone workloads remain at the forkpoint until every clone
/// has booted, received a fresh identity, and received its per-clone env.
/// How a batch of children is created from one checkpoint.
pub struct ForkBatchOptions<'a> {
    pub share_weights: bool,
    pub fork_secrets: &'a BTreeMap<String, SecretRef>,
    pub wait_ready: Option<std::time::Duration>,
    pub parallel: usize,
    pub hold: bool,
    pub freeze_source: bool,
    /// Wait this long for each released child to run `smolvm-worker-ready`,
    /// tearing the batch down if one never does.
    pub worker_ready: Option<std::time::Duration>,
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Labels set on every child over the ones inherited from the source.
    pub labels: &'a [(String, String)],
}

pub fn fork_vm_batch(
    golden: &str,
    clones: &[(String, Vec<(String, String)>)],
    options: ForkBatchOptions<'_>,
) -> smolvm::Result<()> {
    let ForkBatchOptions {
        share_weights,
        fork_secrets,
        wait_ready,
        parallel,
        hold,
        freeze_source,
        worker_ready,
        external_interceptor,
        labels,
    } = options;
    let source_policy = if freeze_source {
        smolvm::agent::fork::ForkSourcePolicy::Freeze
    } else {
        smolvm::agent::fork::ForkSourcePolicy::PlatformDefault
    };
    let db = SmolvmDb::open()?;
    let _source_lock = smolvm::agent::fork::lock_fork_source(golden)?;

    // A live FUSE mount does not survive the freeze/restore: the restored
    // clone's mount wedges its container namespace and every exec hangs.
    // Refuse cleanly until fork remounts remote volumes on restore.
    if let Some(record) = db.get_vm(golden)? {
        if record.external_interceptor_required && external_interceptor.is_none() {
            return Err(smolvm::Error::config(
                "machine branch",
                "source requires --egress-interceptor and SMOLVM_INTERCEPTOR_TOKEN for each child",
            ));
        }
        require_host_credential_values(golden, &record, external_interceptor.is_some())?;
        if !record.remote_volumes.is_empty() {
            return Err(smolvm::Error::config(
                "machine fork",
                format!(
                    "machine '{golden}' has remote volumes, which cannot be branched yet: \
                     a mounted remote filesystem does not survive the freeze/restore"
                ),
            ));
        }
    }

    if let Some(timeout) = wait_ready {
        eprintln!(
            "Waiting for source '{golden}' to reach its branchpoint (its workload declares one by \
             running `smolvm-branch-ready` once setup is done; a single `--name` branch needs \
             none)..."
        );
        smolvm::agent::fork::wait_for_forkpoint(golden, timeout)?;
    }

    let no_names = std::collections::BTreeMap::new();
    let specs: Vec<_> = clones
        .iter()
        .map(|(name, env)| smolvm::agent::fork::ForkSpec {
            clone: name,
            pinned_ports: &[],
            clone_forkable: false,
            fork_env: env,
            fork_secrets,
            hold,
            labels,
            volume_names: &no_names,
        })
        .collect();
    eprintln!(
        "Preparing one checkpoint for {} children from '{golden}'...",
        clones.len()
    );
    let prepared = smolvm::agent::fork::prepare_forks(&db, golden, &specs, source_policy)?;
    let _startup_locks: Vec<_> = prepared
        .iter()
        .map(|prep| prep.startup_lock.clone())
        .collect();
    let source_continues = prepared[0].source_continues;
    let snapshot_dir = prepared[0].snapshot_dir.clone();
    let all_names: Vec<String> = clones.iter().map(|(name, _)| name.clone()).collect();
    let jobs: Vec<_> = prepared
        .into_iter()
        .zip(clones.iter())
        .map(|(prep, (name, env))| (name.clone(), prep, env.clone()))
        .collect();
    let width = parallel.max(1).min(jobs.len());
    let mut first_error = None;

    let queue = std::sync::Mutex::new(std::collections::VecDeque::from(jobs));
    // Initial boots retain the requested width. Only failed boots retry one at
    // a time so a transient launch-pressure failure cannot amplify the burst.
    let retry_gate = std::sync::Mutex::new(());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..width)
            .map(|_| {
                let db = db.clone();
                let queue = &queue;
                let retry_gate = &retry_gate;
                let stop = &stop;
                scope.spawn(move || {
                    let mut results = Vec::new();
                    loop {
                        if stop.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        let job = queue.lock().expect("batch fork queue poisoned").pop_front();
                        let Some((name, prep, env)) = job else {
                            break;
                        };
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            boot_prepared_fork(
                                &db,
                                &name,
                                prep,
                                share_weights,
                                &env,
                                Some(retry_gate),
                                external_interceptor,
                            )
                        }))
                        .unwrap_or_else(|_| {
                            Err(smolvm::Error::agent(
                                "batch fork",
                                format!("clone '{name}' boot worker panicked"),
                            ))
                        });
                        if result.is_err() {
                            stop.store(true, std::sync::atomic::Ordering::Release);
                        }
                        results.push((name, result));
                    }
                    results
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| match handle.join() {
                Ok(results) => results,
                Err(_) => vec![(
                    "unknown".to_string(),
                    Err(smolvm::Error::agent(
                        "batch fork",
                        "boot worker terminated unexpectedly",
                    )),
                )],
            })
            .collect::<Vec<_>>()
    });
    for (name, result) in results {
        if let Err(error) = result {
            first_error.get_or_insert_with(|| {
                smolvm::Error::agent("batch branch", format!("child '{name}' failed: {error}"))
            });
        }
    }

    if first_error.is_none() {
        if let Err(error) = persist_batch_clones_running(&db, &all_names) {
            first_error = Some(error);
        }
    }

    if first_error.is_none() && wait_ready.is_some() && !hold {
        if let Err(error) = run_bounded_clone_jobs(&all_names, width, |name| {
            let env = clones
                .iter()
                .find(|(clone, _)| clone == name)
                .map(|(_, env)| env.as_slice())
                .unwrap_or(&[]);
            smolvm::agent::fork::release_forkpoint(name, env)
        }) {
            first_error = Some(error);
        }
    }

    // Fail closed: a batch is only as ready as its slowest child, so one that
    // never publishes readiness takes the whole batch down rather than leaving
    // the caller with a set of children it cannot tell apart.
    if first_error.is_none() && !hold {
        if let Some(timeout) = worker_ready {
            if let Err(error) = run_bounded_clone_jobs(&all_names, width, |name| {
                let token = clones
                    .iter()
                    .find(|(clone, _)| clone == name)
                    .and_then(|(_, env)| smolvm::agent::fork::worker_ready_token_of(env))
                    .ok_or_else(|| {
                        smolvm::Error::agent(
                            "worker readiness",
                            format!("child '{name}' carries no readiness token"),
                        )
                    })?;
                smolvm::agent::fork::wait_for_worker_ready(name, token, timeout)
            }) {
                first_error = Some(error);
            }
        }
    }

    if let Some(error) = first_error {
        for name in &all_names {
            teardown_fork_clone(&db, name);
        }
        return retain_failed_fork(golden, &snapshot_dir, error);
    }

    if source_continues {
        eprintln!("Source '{golden}' continues running.");
    } else {
        eprintln!("Source '{golden}' stays frozen as the branch base.");
    }
    if hold {
        eprintln!(
            "Provisioned {} held branch {} from '{golden}' with one checkpoint.",
            all_names.len(),
            if all_names.len() == 1 {
                "slot"
            } else {
                "slots"
            }
        );
    } else {
        eprintln!(
            "Branched {} {} from '{golden}' with one checkpoint.",
            all_names.len(),
            if all_names.len() == 1 {
                "child"
            } else {
                "children"
            }
        );
    }
    Ok(())
}

/// Assign and release one held clone. This is intentionally one-way: after the
/// workload begins, the clone is dirty and must be replaced from its golden
/// before it can serve another independent job.
pub fn release_held_fork(
    clone: &str,
    assignment: &[(String, String)],
    worker_ready: Option<std::time::Duration>,
) -> smolvm::Result<()> {
    let db = SmolvmDb::open()?;
    let record = db
        .get_vm(clone)?
        .ok_or_else(|| smolvm::Error::vm_not_found(clone))?;
    if record.golden.is_none() {
        return Err(smolvm::Error::agent(
            "release held fork",
            format!("machine '{clone}' is not a branch child"),
        ));
    }
    if !record.forkpoint_held {
        return Err(smolvm::Error::agent(
            "release held fork",
            format!("child '{clone}' is not a held branch-pool slot"),
        ));
    }

    smolvm::agent::fork::validate_fork_env(assignment)?;
    let merged = smolvm::agent::fork::merge_fork_env(&record.fork_env, assignment);
    let claimed = std::cell::Cell::new(false);
    db.update_vm(clone, |updated| {
        if updated.forkpoint_held {
            smolvm::agent::fork::record_fork_activation(updated, assignment, merged.clone());
            claimed.set(true);
        }
    })?
    .ok_or_else(|| smolvm::Error::vm_not_found(clone))?;
    if !claimed.get() {
        return Err(smolvm::Error::agent(
            "release held fork",
            format!("child '{clone}' was already claimed"),
        ));
    }
    let activated = smolvm::agent::fork::activate_held_fork(clone, &record, assignment).map_err(
        |error| {
            smolvm::Error::agent(
                "release held fork",
                format!(
                    "slot '{clone}' was claimed and will not be reused after activation failed: {error}"
                ),
            )
        },
    )?;
    debug_assert_eq!(activated, merged);
    if let Some(timeout) = worker_ready {
        let token = smolvm::agent::fork::worker_ready_token_of(assignment).ok_or_else(|| {
            smolvm::Error::agent(
                "worker readiness",
                format!("slot '{clone}' carries no readiness token"),
            )
        })?;
        // Fail closed: the slot is consumed either way, so a worker that never
        // reports ready is torn down instead of left running unverified.
        if let Err(error) = smolvm::agent::fork::wait_for_worker_ready(clone, token, timeout) {
            teardown_fork_clone(&db, clone);
            return Err(smolvm::Error::agent(
                "release held fork",
                format!("slot '{clone}' was torn down because {error}"),
            ));
        }
    }
    eprintln!(
        "Released held branch slot '{clone}'. Replace it from '{}' after the workload completes.",
        record.golden.as_deref().unwrap_or("its source")
    );
    Ok(())
}

fn boot_prepared_fork(
    db: &SmolvmDb,
    clone: &str,
    prep: smolvm::agent::fork::PreparedFork,
    share_weights: bool,
    fork_env: &[(String, String)],
    retry_gate: Option<&std::sync::Mutex<()>>,
    external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
) -> smolvm::Result<()> {
    let preload_modules = prep.clone_record.cuda_preload_modules;
    let clone_forkable = prep.clone_record.forkable;
    eprintln!("Booting child '{clone}' from the checkpoint...");
    let mut start = || {
        start_vm_named_locked(
            db,
            clone,
            None,
            None,
            true,
            ForkLaunch {
                forkable: clone_forkable,
                snapshot_dir: Some(prep.snapshot_dir.clone()),
                share_weights,
                preload_modules,
                defer_running_persistence: true,
                ..Default::default()
            },
            // A clone inherits the golden's running workload from the snapshot
            // (from_snapshot = true already skips relaunch); never provision-only.
            StartOptions {
                external_interceptor,
                mediated_egress: prep.clone_record.mediated_egress_required,
                ..Default::default()
            },
            &prep.startup_lock,
        )
        .map(|stop_after_workload| debug_assert!(!stop_after_workload))
    };
    let started = match retry_gate {
        Some(gate) => retry_once_serialized(gate, &mut start, |error| {
            eprintln!("Child '{clone}' boot failed once; retrying serially: {error}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        })
        .map_err(|(first, retry)| {
            smolvm::Error::agent(
                "batch fork boot",
                format!("clone '{clone}' first attempt failed: {first}; retry failed: {retry}"),
            )
        }),
        None => start(),
    };
    if let Err(error) = started {
        teardown_fork_clone(db, clone);
        return Err(error);
    }

    smolvm::agent::fork::fail_closed_on_rejuvenation(
        smolvm::agent::fork::rejuvenate_clone(clone, &prep.clone_record),
        || teardown_fork_clone(db, clone),
    )?;
    smolvm::agent::fork::fail_closed_on_rejuvenation(
        smolvm::agent::fork::write_fork_env(clone, &prep.clone_record, fork_env),
        || teardown_fork_clone(db, clone),
    )
}

fn retry_once_serialized<T, E>(
    gate: &std::sync::Mutex<()>,
    mut operation: impl FnMut() -> Result<T, E>,
    before_retry: impl FnOnce(&E),
) -> Result<T, (E, E)> {
    let first = match operation() {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let _guard = gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    before_retry(&first);
    operation().map_err(|retry| (first, retry))
}

fn teardown_fork_clone(db: &SmolvmDb, clone: &str) {
    if let Ok(manager) = AgentManager::for_vm(clone) {
        manager.kill();
        manager.cleanup_data_dir();
    }
    smolvm::agent::fork::discard_clone(db, clone);
}

fn retain_failed_fork(
    golden: &str,
    snapshot_dir: &std::path::Path,
    error: smolvm::Error,
) -> smolvm::Result<()> {
    let source_state = if snapshot_dir.join("source-continues-v1").is_file() {
        "continues running"
    } else {
        "remains frozen"
    };
    Err(smolvm::Error::agent(
        "fork clone boot",
        format!(
            "{error}; source '{golden}' {source_state} with retained checkpoint {} so the fork can be retried safely",
            snapshot_dir.display()
        ),
    ))
}

fn persist_batch_clones_running(db: &SmolvmDb, clones: &[String]) -> smolvm::Result<()> {
    let mut processes = std::collections::HashMap::with_capacity(clones.len());
    for clone in clones {
        let manager = AgentManager::for_vm(clone)
            .map_err(|error| smolvm::Error::agent("batch branch", error.to_string()))?;
        let identity = manager.pid_and_start_time().ok_or_else(|| {
            smolvm::Error::agent(
                "batch fork",
                format!("clone '{clone}' has no running process after boot"),
            )
        })?;
        processes.insert(clone.as_str(), identity);
    }
    db.update_vms(clones, |name, record| {
        let (pid, pid_start_time) = processes[name];
        record.state = RecordState::Running;
        record.pid = Some(pid);
        record.pid_start_time = pid_start_time;
        record.engine_build = Some(smolvm::ENGINE_BUILD.to_string());
    })?;
    Ok(())
}

/// Run one fail-closed batch phase with bounded concurrency. After the first
/// failure no new job starts; already-running jobs finish so their agent
/// connections are not abandoned midway through a protocol exchange.
fn run_bounded_clone_jobs<F>(clones: &[String], parallel: usize, operation: F) -> smolvm::Result<()>
where
    F: Fn(&str) -> smolvm::Result<()> + Sync,
{
    if clones.is_empty() {
        return Ok(());
    }
    let width = parallel.max(1).min(clones.len());
    let queue = std::sync::Mutex::new(std::collections::VecDeque::from(
        clones.iter().cloned().enumerate().collect::<Vec<_>>(),
    ));
    let stop = std::sync::atomic::AtomicBool::new(false);
    let results = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..width)
            .map(|_| {
                let queue = &queue;
                let stop = &stop;
                let operation = &operation;
                scope.spawn(move || {
                    let mut results = Vec::new();
                    loop {
                        if stop.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        let job = queue
                            .lock()
                            .expect("batch clone job queue poisoned")
                            .pop_front();
                        let Some((index, clone)) = job else {
                            break;
                        };
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            operation(&clone)
                        }))
                        .unwrap_or_else(|_| {
                            Err(smolvm::Error::agent(
                                "batch fork",
                                format!("clone '{clone}' worker panicked"),
                            ))
                        });
                        if result.is_err() {
                            stop.store(true, std::sync::atomic::Ordering::Release);
                        }
                        results.push((index, clone, result));
                    }
                    results
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| match worker.join() {
                Ok(results) => results,
                Err(_) => vec![(
                    usize::MAX,
                    "unknown".to_string(),
                    Err(smolvm::Error::agent(
                        "batch fork",
                        "clone worker terminated unexpectedly",
                    )),
                )],
            })
            .collect::<Vec<_>>()
    });

    let mut results = results;
    results.sort_by_key(|(index, _, _)| *index);
    if let Some((_, clone, error)) = results
        .into_iter()
        .find_map(|(index, clone, result)| result.err().map(|error| (index, clone, error)))
    {
        return Err(smolvm::Error::agent(
            "batch fork",
            format!("clone '{clone}': {error}"),
        ));
    }
    Ok(())
}

// ============================================================================
// Start
// ============================================================================

/// Resolve a machine's persistent-workload command, docker-style: use the
/// machine's own `(entrypoint, cmd)` if it set either of them, otherwise fall
/// back to the image's OCI `(entrypoint, cmd)`. Returns the `(entrypoint, cmd)`
/// to persist and run. An explicit machine command always wins over the image's.
pub(crate) fn default_workload_to_image(
    record_entrypoint: Vec<String>,
    record_cmd: Vec<String>,
    image_entrypoint: &[String],
    image_cmd: &[String],
) -> (Vec<String>, Vec<String>) {
    if !record_entrypoint.is_empty() || !record_cmd.is_empty() {
        (record_entrypoint, record_cmd)
    } else {
        (image_entrypoint.to_vec(), image_cmd.to_vec())
    }
}

#[derive(Default)]
pub struct StartOptions {
    pub no_workload: bool,
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Reuse an image digest resolved at most this many seconds ago when
    /// seeding, instead of resolving at the registry on every first start.
    pub seed_digest_ttl: Option<u64>,
    pub mediated_egress: bool,
    /// Credentials for the first start's image pull, ahead of the registry
    /// config. Only the image seed builder passes them (over stdin).
    pub registry_auth: Option<smolvm::registry::RegistryAuth>,
}

/// Start a named machine that has a config record.
///
/// Uses direct DB operations instead of SmolvmConfig::load() to avoid
/// loading all config settings and all VM records. Only reads the single
/// named record (1 DB cycle) and updates it after start (1 DB cycle).
pub fn start_vm_named(
    name: &str,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
    from_snapshot: bool,
    fork: ForkLaunch,
    options: StartOptions,
) -> smolvm::Result<()> {
    let db = SmolvmDb::open()?;
    start_vm_named_with_db(&db, name, proxy, no_proxy, from_snapshot, fork, options)
}

fn start_vm_named_with_db(
    db: &SmolvmDb,
    name: &str,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
    from_snapshot: bool,
    fork: ForkLaunch,
    options: StartOptions,
) -> smolvm::Result<()> {
    let _admission = db.admit_workload_mutation(Some(name), &[])?;
    let startup_lock = smolvm::agent::fork::lock_fork_source_to_start(name)?;
    let stop_after_workload = start_vm_named_locked(
        db,
        name,
        proxy,
        no_proxy,
        from_snapshot,
        fork,
        options,
        &startup_lock,
    )?;
    drop(startup_lock);
    if stop_after_workload {
        println!(
            "Workload exited; stopping machine '{}' (stop_on_exit)",
            name
        );
        return stop_vm_named(name);
    }
    Ok(())
}

/// Whether a CLI start still has to download this machine's image or run its
/// init commands. An API start does neither, so a machine it started can be in
/// use with this still true.
fn first_setup_pending(record: &VmRecord) -> bool {
    !record.init_completed && (!record.init.is_empty() || record.image.is_some())
}

/// Whether this running VM is one a CLI start was setting up and never
/// finished. The VM process publishes `Running` as it boots, so the state alone
/// does not say so, and a VM anything else started must be left alone.
fn left_by_interrupted_start(record: &VmRecord) -> bool {
    first_setup_pending(record)
        && record.cli_init_owner.is_some()
        && record.cli_init_owner == record.pid.zip(record.pid_start_time)
}

/// Printed before a start or run downloads its image.
pub fn print_image_download_notice() {
    eprintln!("Downloading the image for this machine. This start can take longer than usual.");
}

/// The caller retains its guard through any fork finalization. A bare workload
/// requests stop separately so stop can acquire the same lock after release.
#[allow(clippy::too_many_arguments)]
fn start_vm_named_locked(
    db: &SmolvmDb,
    name: &str,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
    from_snapshot: bool,
    mut fork: ForkLaunch,
    options: StartOptions,
    _startup_lock: &smolvm::agent::fork::ForkSourceLock,
) -> smolvm::Result<bool> {
    use smolvm::Error;
    let StartOptions {
        no_workload,
        external_interceptor,
        seed_digest_ttl,
        mediated_egress,
        registry_auth,
    } = options;

    // A machine whose previous process the kernel is still holding is not
    // started; once that process is gone its PID is forgotten here.
    smolvm::agent::state_probe::refuse_start_while_held(db, name)?;
    // Direct DB lookup — 1 read cycle instead of loading everything
    let mut record = db.get_vm(name)?.ok_or_else(|| Error::vm_not_found(name))?;
    require_host_credential_values(name, &record, external_interceptor.is_some())?;
    // A durable checkpoint restores the already-running guest and workload just
    // like an in-memory fork snapshot. Capture this before finalization consumes
    // the one-shot payload, so the workload is not launched twice.
    let restoring_checkpoint =
        smolvm::portable_checkpoint::pending_dir(&smolvm::agent::vm_data_dir(name)).is_some();
    let from_snapshot = from_snapshot || restoring_checkpoint;
    if let Some(endpoint) = &external_interceptor {
        smolvm::agent::validate_external_interceptor(
            endpoint,
            &record.vm_resources(),
            record.credential_policy.is_some(),
            false,
        )?;
    }

    // A Smolfile-declared fork base starts forkable without requiring the user
    // to repeat `--forkable`. Older records that persisted a CUDA pool before
    // the explicit field existed get the same behavior, but clones remain
    // leaves even though they inherit the golden's CUDA capacity policy.
    if record.forkable_on_start() {
        fork.forkable = true;
    }

    // Resolve via the shared probe (PID + vsock ping). The plain
    // `actual_state()` is PID-only and would treat a zombie VMM
    // (alive process, dead agent) as Running — exactly the bug 2
    // case where `start` later said "already running" but every
    // `exec` failed.
    match smolvm::agent::state_probe::resolve_state(name, &record) {
        RecordState::Paused | RecordState::Pausing => {
            return Err(Error::agent_conflict(
                "start",
                "machine has saved execution; use resume",
            ));
        }
        RecordState::Running => {
            if external_interceptor.is_some() {
                return Err(Error::config(
                    "egress interceptor",
                    "stop the running machine before binding an interceptor",
                ));
            }
            if left_by_interrupted_start(&record) {
                // Whoever was setting it up held the startup lock this start
                // now holds, so it is gone and nothing is still working on it.
                println!(
                    "Machine '{name}' is running but an earlier start was interrupted before it finished setting it up; restarting it"
                );
                let manager = AgentManager::for_existing_vm_record(&record)
                    .map_err(|e| Error::agent("start machine", e.to_string()))?;
                manager.detach();
                record = manager
                    .stop_persisted(&record, None)
                    .map_err(|e| Error::agent("start machine", e.to_string()))?;
                kill_orphaned_boot_process(name);
            } else {
                let pid_suffix = format_pid_suffix(record.pid);
                println!("Machine '{}' already running{}", name, pid_suffix);
                return Ok(false);
            }
        }
        RecordState::Unreachable => {
            // Zombie VMM: kill it, clear the record, fall through to
            // a clean fresh start.
            // If the zombie cannot be confirmed dead, fail instead of
            // starting on top of it (socket/pid-file conflicts).
            if !cli_recover_if_unreachable(name)? {
                // The recheck reached the agent, or found the process gone:
                // do not launch a second VMM over one that may be live.
                return Err(Error::agent_conflict(
                    "start machine",
                    format!(
                        "machine '{name}' changed state while unreachable recovery \
                         was in progress; retry start"
                    ),
                ));
            }
        }
        RecordState::Frozen => {
            let clones = smolvm::agent::fork::restart_blocking_dependent_clones(db, name)?;
            let reason = if clones.is_empty() {
                "it retains a reusable fork checkpoint; stop it before restarting, or fork it again"
                    .to_string()
            } else {
                format!(
                    "it is the branch source for {} dependent child machine(s) ({}); their disks are copy-on-write overlays backed by its disks, so it cannot be re-launched while they exist — delete the children first",
                    clones.len(),
                    clones.join(", ")
                )
            };
            return Err(Error::agent(
                "start",
                format!("'{name}' is frozen because {reason}"),
            ));
        }
        RecordState::Stopped | RecordState::Created | RecordState::Failed => {
            // Normal start path. Kill any orphaned _boot-vm process left by
            // a previous failed start — if one is holding ports/sockets, this
            // fresh start would hit the same error without this cleanup.
            kill_orphaned_boot_process(name);
        }
    }

    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    let device = if record.has_virtual_nvidia_device() {
        if from_snapshot
            || fork.forkable
            || fork.snapshot_dir.is_some()
            || fork.pool_size.is_some()
            || fork.vram_limit_mib.is_some()
            || no_workload
        {
            return Err(Error::config(
                "--cuda",
                "a virtual GPU requires a normal start with the saved workload and memory budget",
            ));
        }
        Some(super::cuda_device::restart(&record)?)
    } else {
        None
    };
    if record.external_interceptor_required && external_interceptor.is_none() {
        return Err(Error::config(
            "egress interceptor",
            "this machine requires an external interceptor on every start; pass --egress-interceptor and set SMOLVM_INTERCEPTOR_TOKEN",
        ));
    }
    if let Some(pool_size) = fork.pool_size {
        if !record.cuda {
            return Err(Error::config(
                "fork pool",
                "--branch-pool-size requires a CUDA-enabled machine",
            ));
        }
        record.cuda_fork_pool_size = Some(pool_size);
        db.update_vm_for_record(&record, |r| {
            r.cuda_fork_pool_size = Some(pool_size);
            Ok(())
        })?;
    }
    if let Some(limit_mib) = fork.vram_limit_mib {
        record.cuda_vram_limit_mib = Some(limit_mib);
        db.update_vm_for_record(&record, |r| {
            r.cuda_vram_limit_mib = Some(limit_mib);
            Ok(())
        })?;
    }

    // A machine with no network cannot pull its registry image in-guest; the
    // host fetches it instead. A restore resumes a guest that already has it.
    if !from_snapshot {
        record = smolvm::image_store::pin_for_start_with_download_notice(
            db,
            name,
            record,
            &smolvm::registry::PullAuth::FromConfig,
            seed_digest_ttl,
            print_image_download_notice,
        )?;
    }

    let mounts = record.host_mounts();
    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    let mounts = {
        let mut mounts = mounts;
        if let Some((bundle, _)) = &device {
            for mount in &mut mounts {
                if mount.target == std::path::Path::new("/opt/smolvm-nvidia") && !mount.staged {
                    mount.source = bundle.join("guest");
                }
            }
        }
        mounts
    };
    let ports = record.port_mappings();
    let mut resources = record.vm_resources();

    // Re-resolve allow_hosts to fresh CIDRs at start time.
    // Hostnames for CDN-backed services (e.g. dl-cdn.alpinelinux.org) rotate
    // IPs — storing resolved CIDRs at `machine create` time means the egress
    // policy goes stale. We re-resolve here so the policy always reflects
    // current DNS, then merge with any explicit allow_cidrs stored in the DB.
    //
    // An empty allowed_cidrs is still a policy in force, so a hostname that fails
    // to resolve here starts the machine restricted rather than unrestricted.
    if let Some(ref hosts) = record.dns_filter_hosts {
        if !hosts.is_empty() {
            let existing = resources.allowed_cidrs.get_or_insert_with(Vec::new);
            for entry in hosts {
                let Some(host) = smolvm_protocol::host_pattern::static_resolution_host(entry)
                else {
                    continue;
                };
                match crate::cli::parsers::resolve_host_to_cidrs(host) {
                    Ok(cidrs) => existing.extend(cidrs),
                    Err(e) => eprintln!(
                        "Warning: could not resolve '{}' for egress policy: {}",
                        host, e
                    ),
                }
            }
        }
    }

    // The addresses may have changed since create, so ask again.
    warn_record_hosts_blocked_by_private_floor(&record);

    // Check for host port conflicts with other running VMs.
    if !ports.is_empty() {
        check_port_conflicts(name, &ports, db)?;
    }

    // A fresh registry-image machine starts on a shared seed of its image, so
    // the guest finds the image already pulled. Best-effort: without a seed the
    // guest pulls as before. A Ctrl-C or SIGTERM during a seed build deletes
    // the builder machine and ends the command; this machine stays created.
    let interrupted = smolvm::image_seed::interruptible(|| {
        smolvm::image_seed::seed_first_start_with_download_notice(
            name,
            &record,
            from_snapshot,
            seed_digest_ttl,
            proxy,
            no_proxy,
            print_image_download_notice,
        )
    });
    if let Some(signal) = interrupted {
        smolvm::image_seed::exit_by_signal(signal);
    }

    // Start agent VM
    let manager = AgentManager::for_vm_record(&record)
        .map_err(|e| Error::agent("create agent manager", e.to_string()))?;
    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    let manager = {
        let mut manager = manager;
        if let Some((bundle, gib)) = device {
            manager.set_detached_gpu(bundle, gib);
        }
        manager
    };

    let mount_info = if !mounts.is_empty() {
        format!(" with {} mount(s)", mounts.len())
    } else {
        String::new()
    };
    let port_info = if !ports.is_empty() {
        format!(" and {} port mapping(s)", ports.len())
    } else {
        String::new()
    };
    let auto_info = if record.auto_ports.is_some() {
        " (auto ports on)"
    } else {
        ""
    };
    eprintln!(
        "Starting machine '{}'{}{}{}...",
        name, mount_info, port_info, auto_info
    );
    if !from_snapshot {
        super::machine_credentials::warn_unset(name, &record);
    }

    // Resolve SSH agent socket path if enabled
    let ssh_agent_socket = if record.ssh_agent {
        match std::env::var("SSH_AUTH_SOCK") {
            Ok(path) => Some(std::path::PathBuf::from(path)),
            Err(_) => {
                return Err(Error::config(
                    "ssh-agent",
                    "SSH_AUTH_SOCK is not set. Start an SSH agent with: eval $(ssh-agent) && ssh-add",
                ));
            }
        }
    } else {
        None
    };

    // If the machine was created from a .smolmachine, this acquires a lease on
    // the machine's own pre-extracted layers (extracted at create time) and sets
    // packed_layers_dir so the launcher mounts them via virtiofs — the guest uses
    // the pre-extracted layers instead of pulling, with no dependency on the
    // original bundle file. Shared with the API and embedded start paths.
    let mut features = smolvm::agent::LaunchFeatures {
        // `machine start` leaves the VM running after this CLI exits, even
        // when a wrapper selects its boot executable with SMOLVM_BOOT_BINARY.
        watch_parent: Some(false),
        ssh_agent_socket,
        cuda: record.cuda,
        expose_docker: record.docker_socket,
        // Only here, the CLI's own start: `smolvm serve` and the SDK runtime
        // start machines without auto ports, whatever the record asks.
        auto_ports: record.auto_ports.clone(),
        published_sockets: record.published_sockets.clone(),
        dns_filter_hosts: record.dns_filter_hosts.clone(),
        credentials: smolvm::credentials::CredentialLaunch::for_record(name, &record),
        cli_init: first_setup_pending(&record),
        external_interceptor,
        mediated_egress,
        // A fork clone shares its golden's uid; resolve it explicitly so a
        // cold (re)start can open the golden's CoW disk backing behind its
        // 0700 data dir.
        uid_share_dir: record.vm_uid_owner().map(smolvm::agent::vm_data_dir),
        ..Default::default()
    }
    .with_packed_layers_with_mode(
        &smolvm::agent::machine_layers_cache_dir(name),
        record.packed_layer_source(),
        record.image.is_none(),
    )?;
    // Fork params (forkable base / clone-from-snapshot) — carried per-launch into
    // the boot subprocess's env by the manager, not via process-global env vars.
    features.forkable = fork.forkable;
    features.snapshot_dir = fork.snapshot_dir;
    features.cuda_share_weights = fork.share_weights;
    features.cuda_preload_modules = fork.preload_modules;
    features.cuda_fork_pool_size = record.cuda_fork_pool_size;
    features.cuda_vram_limit_mib = record.cuda_vram_limit_mib;
    // A machine created from a local image archive/dir persists a `local:…`
    // reference; re-derive its virtiofs mount dir so the guest assembles the
    // rootfs from it instead of pulling.
    if features.packed_layers_dir.is_none() {
        if let Some(dir) = record.local_image_layers_dir() {
            features.packed_layers_dir = Some(dir);
        }
    }

    if restoring_checkpoint {
        smolvm::portable_checkpoint::prefetch_restore_memory(&smolvm::agent::vm_data_dir(name));
    }

    let _ = manager
        .ensure_running_with_full_config(mounts, ports, resources, features)
        .map_err(|e| Error::agent("start machine", e.to_string()))?;

    // Get PID immediately (cheap) and print output before DB write
    let pid = manager.child_pid();

    // Install SIGINT guard so Ctrl+C during init/pull kills the VM process
    // instead of orphaning it. Disarmed before detach.
    let _sigint_guard = pid.map(smolvm::process::SigintGuard::new);

    // Pull image first (if configured), then run init. Init can
    // target the container's rootfs (via `run_non_interactive`) when
    // an image is set, so the container layers must be in place
    // before init runs — otherwise any init command referencing the
    // image's filesystem (package managers, distro-specific paths)
    // would hit the bare Alpine agent and fail with "not found".
    let mut phase = std::time::Instant::now();
    let mut client = smolvm::agent::AgentClient::connect_with_retry(manager.vsock_socket())?;
    smolvm::portable_checkpoint::log_phase(name, "start_agent_connect", &mut phase);

    if restoring_checkpoint {
        if let Err(error) = smolvm::portable_checkpoint::finalize_live_restore(name, &record)
            .and_then(|()| {
                smolvm::portable_checkpoint::log_phase(name, "restore_finalize", &mut phase);
                smolvm::portable_checkpoint::consume(&smolvm::agent::vm_data_dir(name))
            })
            .inspect(|()| {
                smolvm::portable_checkpoint::log_phase(name, "restore_consume", &mut phase)
            })
        {
            let _ = manager.stop();
            return Err(error);
        }
    }

    // Resolve secret refs to plaintext on the host and inject them only into
    // the env handed to guest commands (init + workload entrypoint). Only the
    // refs persist on the record/DB; the resolved plaintext lives in `exec_env`
    // for the duration of this call and never leaves the host or reaches the DB.
    let exec_env = record_env_with_secrets(&record)?;

    // On first boot, pull the image and run init commands. On subsequent
    // starts, skip both — image manifests/layers persist on the storage disk
    // and the container overlay is remounted (not recreated).
    if !record.init_completed {
        let uses_packed_layers = record.source_smolmachine.is_some()
            || record
                .image
                .as_deref()
                .is_some_and(smolvm::data::image_source::is_local_ref);
        let image_info = if uses_packed_layers {
            // Layers already mounted via virtiofs — no pull needed.
            None
        } else if let Some(ref image) = record.image {
            eprintln!("Pulling {}...", image);
            Some(crate::cli::pull_with_progress_as(
                &mut client,
                image,
                record.image_platform(),
                proxy,
                no_proxy,
                registry_auth,
            )?)
        } else {
            None
        };

        if let Err(e) = run_init_commands(
            &mut client,
            &record.init,
            InitRunContext {
                image: record.image.as_deref(),
                image_info: image_info.as_ref(),
                env: &exec_env,
                workdir: record.workdir.as_deref(),
                record_mounts: &record.mounts,
                overlay_id: name,
                workload_user: record.user.as_deref(),
            },
        ) {
            if let Err(stop_err) = manager.stop() {
                tracing::warn!(error = %stop_err, "failed to stop machine after init failure");
            }
            return Err(e);
        }

        // Docker-like default: if the machine has no command of its own, adopt
        // the image's OCI entrypoint+cmd as its persistent workload so an image
        // VM runs its image's program on start (and forked clones inherit it).
        // Persisted here on first boot (where the image config is available) so
        // later starts reuse it without re-pulling.
        if let Some(info) = image_info.as_ref() {
            let (ep, cmd) = default_workload_to_image(
                record.entrypoint.clone(),
                record.cmd.clone(),
                &info.entrypoint,
                &info.cmd,
            );
            if ep != record.entrypoint || cmd != record.cmd {
                record.entrypoint = ep.clone();
                record.cmd = cmd.clone();
                let _ = db.update_vm(name, |r| {
                    r.entrypoint = ep.clone();
                    r.cmd = cmd.clone();
                });
            }
        }

        // Mark init as completed so subsequent starts skip pull + init.
        // Done before workload start so a CMD failure doesn't re-trigger init.
        if !record.init.is_empty() || record.image.is_some() {
            let _ = db.update_vm(name, |r| {
                r.init_completed = true;
                r.cli_init_owner = None;
            });
        }
    } else if !record.init.is_empty() {
        println!(
            "Init already completed, skipping {} command(s)",
            record.init.len()
        );
    }

    // A bare machine's command runs to completion during start; with
    // `stop_on_exit` the machine is stopped once it has.
    let mut stop_after_workload = false;
    if let Some(ref img) = record.image {
        // Image-based machine: launch the workload container in the background.
        // An empty command → the agent resolves the image's own ENTRYPOINT+CMD,
        // so service-style images start as their authors intended. But a clone
        // booted from a fork snapshot already has the golden's workload running
        // in its restored memory; relaunching here would double-manage the crun
        // container and hang every later `machine exec`, so skip the (re)launch
        // entirely when restoring from a snapshot — the forked container is
        // inherited as-is.
        let _ = img;
        // Remote volumes are mounted natively by the agent between the
        // container's create and start, and a mount that never appears
        // fails the start there — so no host-side preflight is needed.
        if no_workload {
            // Provision-only start (the `--oci-cache`/init bake): the image is
            // pulled and init has run, which is all the snapshot needs. Launching
            // the workload would be wasted work and would require a runnable
            // command inside the image, which minimal images (scratch, distroless,
            // `hello-world`) do not have. Boot to the bare agent instead.
            tracing::info!(
                machine = name,
                "provision-only start (--no-workload): image and init are staged; not launching the workload"
            );
        } else if !from_snapshot {
            if let Err(e) = smolvm::workload::launch_image_workload(
                &mut client,
                name,
                &record,
                exec_env.clone(),
            ) {
                if let Err(stop_err) = manager.stop() {
                    tracing::warn!(error = %stop_err, "failed to stop machine after CMD launch failure");
                }
                return Err(e);
            }
        } else {
            tracing::info!(
                "clone booted from checkpoint: workload container inherited from fork, skipping relaunch"
            );
        }
        println!("Machine '{}' running (PID: {})", name, pid.unwrap_or(0));
    } else {
        // No image — bare VM mode. Run entrypoint+cmd if configured. As with the
        // image branch, a snapshot-restored clone already ran this on the golden
        // (its effects are in the restored memory/disk), so don't re-run it.
        let mut bare_cmd = record.entrypoint.clone();
        bare_cmd.extend(record.cmd.clone());
        if !bare_cmd.is_empty() && !from_snapshot {
            // Reuse the secrets already resolved into `exec_env` above — avoids
            // a second store load + decrypt and a duplicate audit-log record.
            // The plaintext stays in this vector and never touches the record/DB.
            let (exit_code, stdout, stderr) =
                client.vm_exec(bare_cmd, exec_env, record.workdir.clone(), None, None)?;
            if !stdout.is_empty() {
                let _ = std::io::stdout().write_all(&stdout);
            }
            if !stderr.is_empty() {
                let _ = std::io::stderr().write_all(&stderr);
            }
            if exit_code != 0 {
                eprintln!("workload exited with code {}", exit_code);
            }
            stop_after_workload = record.stop_on_exit;
        }
        println!("Machine '{}' running (PID: {})", name, pid.unwrap_or(0));
    }

    if !fork.defer_running_persistence {
        // Persist running state. The 15s busy_timeout handles SQLite contention
        // from concurrent starts — no application-level retry needed.
        let pid_start_time = pid.and_then(smolvm::process::process_start_time);
        if let Err(e) = db.update_vm(name, |r| {
            r.state = RecordState::Running;
            r.pid = pid;
            r.pid_start_time = pid_start_time;
            r.engine_build = Some(smolvm::ENGINE_BUILD.to_string());
        }) {
            tracing::warn!(error = %e, vm = %name, "failed to persist running state");
        }
    }

    if let Some(id) = (mediated_egress || record.mediated_egress_required)
        .then(|| smolvm::agent::read_mediation_machine_id(name))
        .flatten()
    {
        println!("Mediation machine ID: {id}");
    }

    // Keep VM running (persistent)
    manager.detach();
    Ok(stop_after_workload)
}

/// Persist a named VM as running in the database.
///
/// Creates the record if it doesn't exist, then updates state to Running
/// with the current PID and optional config overrides (cpus, mem, etc.).
/// The one place a machine record takes its settings from a set of overrides.
///
/// Every field a record carries for a workload is written here and nowhere
/// else, so a setting added to [`DefaultVmOverrides`] cannot be persisted on
/// one path and dropped on another. Covered by the launch-settings round-trip
/// test in this module.
pub(crate) fn apply_overrides(r: &mut VmRecord, o: &DefaultVmOverrides) {
    let name = std::mem::take(&mut r.name);
    let created_at = r.created_at;
    *r = o.record.clone();
    r.name = name;
    r.created_at = created_at;
}

pub fn persist_named_running(
    config: &mut SmolvmConfig,
    name: &str,
    pid: Option<i32>,
    overrides: Option<DefaultVmOverrides>,
) -> smolvm::Result<()> {
    if config.get_vm(name).is_none() {
        let record = VmRecord::new(
            name.to_string(),
            DEFAULT_MICROVM_CPU_COUNT,
            default_microvm_memory_mib(),
            vec![],
            vec![],
            false,
        );
        config.insert_vm(name.to_string(), record)?;
    }
    let pid_start_time = pid.and_then(smolvm::process::process_start_time);
    config
        .update_vm(name, |r| {
            // The settings first: they replace the whole record, and the
            // running state below belongs to the process just started.
            if let Some(ref o) = overrides {
                apply_overrides(r, o);
            }
            r.state = RecordState::Running;
            r.pid = pid;
            r.pid_start_time = pid_start_time;
            r.engine_build = Some(smolvm::ENGINE_BUILD.to_string());
        })
        .ok_or_else(|| smolvm::Error::config(
            "persist machine record",
            format!("VM record for '{}' missing after insert", name),
        ))?
        // Flatten: Option<Result<()>> → the ok_or_else above handles None,
        // now propagate the inner Result (DB write failure).
        ?;
    Ok(())
}

/// The settings a `machine run -d` machine records: a whole record, written
/// by the rules `machine create` uses, that the path then adjusts where it
/// genuinely differs (the image-resolved env, workdir and user; the command).
pub struct DefaultVmOverrides {
    pub record: VmRecord,
}

/// One `Deny` egress rule per CIDR, in order.
pub fn deny_cidr_rules(cidrs: &[String]) -> Vec<smolvm_protocol::EgressRule> {
    cidrs
        .iter()
        .map(|cidr| smolvm_protocol::EgressRule {
            transport: None,
            cidr: Some(cidr.clone()),
            ports: None,
            action: smolvm_protocol::RuleAction::Deny,
        })
        .collect()
}

impl CreateVmParams {
    /// Put deny rules for `cidrs` ahead of every other rule, so a deny wins
    /// over any allow. Denying implies networking, like allowing does.
    pub fn prepend_deny_cidrs(&mut self, cidrs: &[String]) {
        if cidrs.is_empty() {
            return;
        }
        let mut rules = deny_cidr_rules(cidrs);
        rules.append(&mut self.egress_rules);
        self.egress_rules = rules;
        self.net = true;
    }

    pub fn append_allow_udp(&mut self, rules: &[smolvm_protocol::EgressRule]) {
        if rules.is_empty() {
            return;
        }
        self.egress_rules.extend_from_slice(rules);
        self.net = true;
    }
}

impl DefaultVmOverrides {
    /// The record `machine create` would write for `params`, with the mounts
    /// and ports this run launched with. Placeholders minted before boot are
    /// kept, so the workload's copies stay valid.
    pub(crate) fn from_create_params(
        params: &CreateVmParams,
        mounts: Vec<(String, String, bool)>,
        staged_mounts: Vec<(usize, String, String)>,
        ports: Vec<PortMapping>,
    ) -> smolvm::Result<Self> {
        let mut record = build_vm_record(params)?;
        record.mounts = mounts;
        record.staged_mounts = staged_mounts;
        record.set_port_mappings(&ports);
        if !params.credential_placeholders.is_empty() {
            record.credential_placeholders = params.credential_placeholders.clone();
        }
        Ok(Self { record })
    }
}

/// Check if any running VM already binds to the same host ports.
///
/// Iterates all VM records, skipping the current VM (`self_name`), and checks
/// for host port overlaps with running VMs. This prevents silent port binding
/// failures where two VMs claim the same host port but only one succeeds.
fn check_port_conflicts(
    self_name: &str,
    ports: &[PortMapping],
    db: &SmolvmDb,
) -> smolvm::Result<()> {
    let host_ports: std::collections::HashSet<_> =
        ports.iter().map(|p| (p.host, p.protocol)).collect();
    if host_ports.is_empty() {
        return Ok(());
    }

    let all_vms = db.list_vms()?;
    for (name, record) in &all_vms {
        if name == self_name {
            continue;
        }
        // Only check running VMs (PID-based quick check).
        if record.actual_state() != smolvm::config::RecordState::Running {
            continue;
        }
        for mapping in record.port_mappings() {
            if host_ports.contains(&(mapping.host, mapping.protocol)) {
                return Err(smolvm::Error::config(
                    "start machine",
                    format!(
                        "host port {}{} is already in use by running machine '{}'",
                        mapping.host,
                        match mapping.protocol {
                            smolvm::data::network::PortProtocol::Udp => "/udp",
                            smolvm::data::network::PortProtocol::Tcp => "",
                        },
                        name
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Start the default machine when it has no record yet, creating its disks
/// at the default sizes. A recorded default machine starts through
/// [`start_vm_named`] with its own sizes.
pub fn start_vm_default(proxy: Option<&str>, no_proxy: Option<&str>) -> smolvm::Result<()> {
    let manager = AgentManager::new_default()?;

    if manager.try_connect_existing().is_some() {
        let pid_suffix = format_pid_suffix(manager.child_pid());
        println!("Machine 'default' already running{}", pid_suffix);
        manager.detach();
        return Ok(());
    }

    // try_connect_existing failed — could be "really stopped" or
    // "zombie VMM with dead agent". Recover the zombie case before
    // starting fresh; no-op otherwise.
    // A failed recovery must abort the start: booting over a live
    // zombie would collide on its sockets and pid files.
    cli_recover_if_unreachable("default")?;

    manager.detach();
    let manager = AgentManager::new_default_with_sizes(None, None)?;
    eprintln!("Starting machine 'default'...");
    manager.ensure_running_with_full_config(
        Vec::new(),
        Vec::new(),
        smolvm::agent::VmResources::default(),
        smolvm::agent::LaunchFeatures {
            watch_parent: Some(false),
            ..Default::default()
        },
    )?;

    let mut config = SmolvmConfig::load()?;
    persist_named_running(&mut config, "default", manager.child_pid(), None)?;

    // Pull image (if persisted via `machine run -d -s`) before running
    // init, then run init through the shared runner — same fix as
    // `start_vm_named`. Both paths must agree so an init that works on
    // a named machine also works on the default one.
    let record = config.get_vm("default").cloned();

    if let Some(record) = record {
        let needs_pull = record.image.is_some();
        let needs_init = !record.init.is_empty();

        if needs_pull || needs_init {
            let mut client =
                smolvm::agent::AgentClient::connect_with_retry(manager.vsock_socket())?;

            // Resolve secret refs to plaintext on the host for init only; refs
            // (not values) persist on the record, the plaintext stays here.
            let exec_env = record_env_with_secrets(&record)?;

            let image_info = if let Some(ref image) = record.image {
                eprintln!("Pulling {}...", image);
                Some(crate::cli::pull_with_progress(
                    &mut client,
                    image,
                    record.image_platform(),
                    proxy,
                    no_proxy,
                )?)
            } else {
                None
            };

            if let Err(e) = run_init_commands(
                &mut client,
                &record.init,
                InitRunContext {
                    image: record.image.as_deref(),
                    image_info: image_info.as_ref(),
                    env: &exec_env,
                    workdir: record.workdir.as_deref(),
                    record_mounts: &record.mounts,
                    overlay_id: "default",
                    workload_user: record.user.as_deref(),
                },
            ) {
                if let Err(stop_err) = manager.stop() {
                    tracing::warn!(error = %stop_err, "failed to stop machine after init failure");
                }
                return Err(e);
            }
        }
    }

    println!(
        "Machine 'default' running (PID: {})",
        manager.child_pid().unwrap_or(0)
    );

    manager.detach();
    Ok(())
}

// ============================================================================
// Stop
// ============================================================================

/// Stop a named machine that has a config record (or fall back to
/// agent-only stop if the name is not in config).
pub fn stop_vm_named(name: &str) -> smolvm::Result<()> {
    stop_vm_named_with_timeout(name, None)
}

/// [`stop_vm_named`], giving the workload `stop_timeout` to exit after its
/// stop signal instead of the machine's own stop timeout.
pub fn stop_vm_named_with_timeout(
    name: &str,
    stop_timeout: Option<std::time::Duration>,
) -> smolvm::Result<()> {
    let _admission = SmolvmDb::open()?.admit_workload_mutation(Some(name), &[])?;
    // Serialize against fork capture in this or another process. Stopping the
    // VMM between snapshot preparation and clone registration can otherwise
    // strand an ambiguous generation.
    let _fork_source_lock = smolvm::agent::fork::lock_fork_source(name)?;
    let config = SmolvmConfig::load()?;

    // Check config for the named VM
    let record = match config.get_vm(name) {
        Some(r) => r.clone(),
        None => {
            // Not in config — try to stop a running VM with this name directly
            let manager = AgentManager::for_vm(name)?;
            if manager.try_connect_existing().is_some() {
                println!("Stopping machine '{}'...", name);
                manager.stop()?;
                println!("Machine '{}' stopped", name);
                return Ok(());
            }
            // Not in config and no running VM with this name — genuinely
            // not found. Exit non-zero, consistent with status/start/delete.
            return Err(smolvm::Error::vm_not_found(name));
        }
    };

    if record.paused_checkpoint.is_some() {
        // A pause whose RAM image is lost can never be resumed: stopping it
        // gives the pause up, which discards nothing that still exists.
        if smolvm::portable_checkpoint::give_up_lost_pause(name)? {
            println!(
                "Machine '{}' stopped: its paused memory was lost, and the pause is given up",
                name
            );
            return Ok(());
        }
        return Err(smolvm::Error::agent_conflict(
            "stop",
            "machine has saved execution; use resume or delete",
        ));
    }

    // Resolve via the shared probe so an `Unreachable` VM (live PID,
    // dead agent) is correctly stopped instead of skipped with a
    // misleading "not running" message. `cli_recover_if_unreachable`
    // handles that case by killing the zombie VMM; after it runs the
    // record is `Stopped` and `manager.stop()` becomes a no-op.
    let resolved = smolvm::agent::state_probe::resolve_state(name, &record);
    match resolved {
        RecordState::Unreachable => {
            // Only past this point is the zombie confirmed dead. On
            // failure we return the error without claiming the machine
            // stopped and without detaching its volumes.
            if cli_recover_if_unreachable(name)? {
                // Process is gone: detach the layers volume unless fork children
                // still reference it. Their pack links also pin a stopped source.
                // macOS hdiutil detach; a no-op on Linux.
                if record.source_smolmachine.is_some() {
                    smolvm_pack::extract::force_detach_layers_volume(
                        &smolvm::agent::machine_layers_cache_dir(name),
                    );
                }
                println!("Stopped machine: {}", name);
                return Ok(());
            }
            // The recheck no longer saw it unreachable: a live agent gets the
            // graceful stop below, and a process already gone is a no-op there.
        }
        RecordState::Running => {
            // fall through to the normal stop path
        }
        RecordState::Frozen => {
            let clones =
                smolvm::agent::fork::stop_blocking_dependent_clones(&SmolvmDb::open()?, name)?;
            if !clones.is_empty() {
                // A snapshot-frozen fork base must outlive its running clones:
                // their disks CoW-back onto its disks and their RAM maps its
                // memfd. Stopped clones map nothing, and the launch guard keeps
                // the stopped source from running again under them.
                return Err(smolvm::Error::agent(
                    "stop",
                    format!(
                        "machine '{name}' is the fork base for {} running clone(s) ({}); \
                         stop or delete those clones first",
                        clones.len(),
                        clones.join(", ")
                    ),
                ));
            }
            // A retained checkpoint deliberately keeps the golden frozen
            // between fills even when no clones exist. It is now safe to kill
            // the paused VMM; AgentManager::stop removes the exact retained
            // checkpoint only after confirming process death.
        }
        other => {
            // Not running. If a prior start mounted the layers volume but the
            // VM failed to boot, it could still be mounted — detach it. Safe:
            // resolve_state() probed liveness, so the process is confirmed dead.
            // macOS hdiutil detach; a no-op on Linux.
            if record.source_smolmachine.is_some() {
                smolvm_pack::extract::force_detach_layers_volume(
                    &smolvm::agent::machine_layers_cache_dir(name),
                );
            }
            // Defense-in-depth: a failed `machine start` may have left an
            // orphaned _boot-vm process that the DB doesn't know about (PID
            // never persisted). Check the on-disk PID file and, if the
            // process is alive and its argv matches this VM's boot config
            // path, kill it so the user doesn't have to hunt it manually.
            kill_orphaned_boot_process(name);
            println!("Machine '{}' is not running (state: {})", name, other);
            return Ok(());
        }
    }

    println!("Stopping machine '{}'...", name);

    let manager = AgentManager::for_existing_vm_record(&record)?;
    manager.detach();
    manager.stop_persisted(&record, stop_timeout)?;

    println!("Stopped machine: {}", name);
    Ok(())
}

/// Force-stop the registered execution without contacting the guest. Admission
/// and the fork lock keep the selected record stable; the manager verifies its
/// PID and start time again before terminating it.
pub fn force_stop_vm_named(name: &str, pid: Option<i32>) -> smolvm::Result<()> {
    let db = SmolvmDb::open()?;
    let _admission = db.admit_workload_mutation(Some(name), &[])?;
    let _fork = smolvm::agent::fork::lock_fork_source_by_force(name, || true)?;
    let record = db
        .get_vm(name)?
        .ok_or_else(|| smolvm::Error::vm_not_found(name))?;
    if record.paused_checkpoint.is_some() {
        return Err(smolvm::Error::agent_conflict(
            "stop",
            "machine has saved execution; use resume or delete",
        ));
    }
    let manager = AgentManager::for_existing_vm_record(&record)?;
    manager.detach();
    match pid.or(record.pid) {
        Some(pid) => manager.power_off_persisted(&record, pid)?,
        // A stopped or never-started machine has no execution to kill. Keep
        // stop idempotent and publish the intentional stop for restart policy.
        None => manager.stop_persisted(&record, None)?,
    };
    println!("Stopped machine: {}", name);
    Ok(())
}

/// Kill an orphaned `_boot-vm` process for a machine that the DB thinks is
/// not running.
///
/// When `machine start` fails after spawning the `_boot-vm` child (e.g.,
/// EADDRINUSE in the virtio-net runtime), `finalize_launch` kills the child
/// with SIGTERM + SIGKILL. But if that cleanup itself fails (or a pre-fix
/// binary left an orphan), this fallback catches it: read the on-disk PID
/// file, verify the process argv matches this VM's boot-config path, and
/// kill it. Best-effort — never fails the caller.
fn kill_orphaned_boot_process(name: &str) {
    let data_dir = smolvm::agent::vm_data_dir(name);
    let pid_file = data_dir.join("agent.pid");
    let boot_config = data_dir.join("boot-config.json");

    // Read without following a link, and only a pid running as the
    // machine's own user is taken (the machine's user may rewrite the file).
    let pid = match smolvm::process::read_machine_pid_file(&pid_file) {
        Some((pid, _)) => pid,
        None => return,
    };

    if !smolvm::process::is_alive(pid) {
        // Stale PID file — clean it up.
        let _ = std::fs::remove_file(&pid_file);
        return;
    }

    // Verify the process is actually our _boot-vm for this VM (not a
    // recycled PID belonging to something else).
    if !smolvm::process::cmdline_contains(pid, &boot_config.to_string_lossy()) {
        return;
    }

    eprintln!(
        "Killing orphaned _boot-vm process (PID {}) for machine '{}'",
        pid, name
    );
    if let Err(e) = smolvm::process::stop_vm_process(
        pid,
        std::time::Duration::from_secs(2),
        smolvm::process::VM_SIGKILL_TIMEOUT,
    ) {
        tracing::warn!(
            pid, error = %e,
            "failed to kill orphaned _boot-vm process"
        );
    }
    let _ = std::fs::remove_file(&pid_file);
}

/// Stop the default machine.
pub fn stop_vm_default(stop_timeout: Option<std::time::Duration>) -> smolvm::Result<()> {
    if SmolvmDb::open()?.get_vm("default")?.is_some() {
        return stop_vm_named_with_timeout("default", stop_timeout);
    }
    let manager = AgentManager::new_default()?;
    manager.try_connect_existing();
    println!("Stopping machine 'default'...");
    match stop_timeout {
        Some(stop_timeout) => manager.stop_with_timeout(stop_timeout)?,
        None => manager.stop()?,
    }
    println!("Machine 'default' stopped");
    Ok(())
}

// ============================================================================
// Delete
// ============================================================================

/// Host-side paths behind which a `--mount-socket` publish may have left a
/// placeholder for this machine: the guest agent bind-mounts its VM-private
/// listener node at the caller's guest path, a file bind mount needs the
/// destination to exist, and inside a `--volume` (virtiofs) share that
/// destination lands on the host filesystem as a 0-byte regular file.
///
/// Only mount-direction sockets create placeholders, only for guest paths
/// inside a declared volume (otherwise the node lives on the VM's own rootfs).
/// When volumes nest, the deepest guest mountpoint owns the path. Volume host
/// paths are canonicalized so differently-spelled references (`/tmp` vs
/// `/private/tmp`) to the same share compare equal.
fn mount_socket_placeholder_paths(record: &VmRecord) -> Vec<std::path::PathBuf> {
    use smolvm::config::SocketDirection;
    use std::path::{Path, PathBuf};

    let mut out = Vec::new();
    for sock in &record.published_sockets {
        if sock.direction != SocketDirection::Mount {
            continue;
        }
        let guest_path = Path::new(&sock.guest_path);
        if !guest_path.is_absolute() {
            continue;
        }
        let deepest = record
            .mounts
            .iter()
            .filter(|(_, guest_target, _)| guest_path.starts_with(Path::new(guest_target)))
            .max_by_key(|(_, guest_target, _)| guest_target.len());
        let Some((host_source, guest_target, _)) = deepest else {
            continue;
        };
        let Ok(rel) = guest_path.strip_prefix(guest_target) else {
            continue;
        };
        let host_source: PathBuf =
            std::fs::canonicalize(host_source).unwrap_or_else(|_| PathBuf::from(host_source));
        out.push(host_source.join(rel));
    }
    out
}

/// Remove mount-socket placeholder files this machine left in shared `--volume`
/// dirs (see [`mount_socket_placeholder_paths`]), except any `claimed` by
/// another machine. Best-effort housekeeping: failures are debug-logged, never
/// fatal to machine deletion.
fn remove_mount_socket_placeholders_except(
    record: &VmRecord,
    claimed: &std::collections::HashSet<std::path::PathBuf>,
) {
    for placeholder in mount_socket_placeholder_paths(record) {
        if claimed.contains(&placeholder) {
            continue;
        }
        // Only ever remove provably-inert nodes: zero-byte *regular files*, not
        // symlinks. Anything else at that path is the user's, not ours.
        let Ok(meta) = std::fs::symlink_metadata(&placeholder) else {
            continue; // never created, or already gone
        };
        if !meta.file_type().is_file() || meta.len() != 0 {
            continue;
        }
        match std::fs::remove_file(&placeholder) {
            Ok(()) => {
                tracing::debug!(
                    path = %placeholder.display(),
                    "removed mount-socket placeholder from shared volume"
                );
            }
            Err(e) => {
                tracing::warn!(
                    path = %placeholder.display(),
                    error = %e,
                    "failed to remove mount-socket placeholder"
                );
            }
        }
    }
}

/// Remove machine `record`'s mount-socket placeholders from shared `--volume`
/// dirs — but only those no other machine record claims.
///
/// The claim check is load-bearing, not just tidiness: over virtiofs, removing
/// the placeholder on the host invalidates the mountpoint dentry of a *running*
/// VM that bind-mounted over it, severing its guest path with ENOENT. A
/// placeholder is inert once every machine declaring the same path is deleted,
/// so cleanup converges instead of racing co-mounted machines.
pub fn remove_mount_socket_placeholders(record: &VmRecord) {
    let claimed: std::collections::HashSet<std::path::PathBuf> = match SmolvmConfig::load() {
        Ok(cfg) => cfg
            .list_vms()
            .filter(|(name, _)| name.as_str() != record.name)
            .flat_map(|(_, other)| mount_socket_placeholder_paths(other))
            .collect(),
        // Can't enumerate other machines? Remove nothing — leaving litter is the
        // fail-safe direction; deleting under a running VM is not.
        Err(e) => {
            tracing::debug!(error = %e, "skipping placeholder cleanup: cannot list machines");
            return;
        }
    };
    remove_mount_socket_placeholders_except(record, &claimed);
}

/// Options for machine delete behavior.
pub struct DeleteVmOptions {
    /// If true, stop the VM before deleting when it is running.
    pub stop_if_running: bool,
    /// If true, delete any clones forked from this machine before removing it
    /// (children before the fork base) instead of refusing. Implies no
    /// interactive confirmation.
    pub cascade: bool,
}

fn ensure_fork_base_delete_is_safe(
    name: &str,
    dependent_clones: &[String],
    cascade: bool,
) -> smolvm::Result<()> {
    if dependent_clones.is_empty() || cascade {
        return Ok(());
    }
    Err(smolvm::Error::agent(
        "delete",
        format!(
            "machine '{name}' is the fork base for {} clone(s) ({}); \
             delete the clones first or use --cascade to remove them too",
            dependent_clones.len(),
            dependent_clones.join(", ")
        ),
    ))
}

/// Delete a named machine configuration.
pub fn delete_vm(name: &str, force: bool, options: DeleteVmOptions) -> smolvm::Result<()> {
    let lock_db = SmolvmDb::open()?;
    let _admission = lock_db.admit_machine_deletion(name)?;
    let fork_source_lock = if force {
        smolvm::agent::fork::lock_fork_source_by_force(
            name,
            || matches!(lock_db.dependent_clones(name), Ok(clones) if clones.is_empty() || options.cascade),
        )?
    } else {
        smolvm::agent::fork::lock_fork_source(name)?
    };
    let config = SmolvmConfig::load()?;

    // Check if exists
    let record = config
        .get_vm(name)
        .ok_or_else(|| smolvm::Error::vm_not_found(name))?
        .clone();

    // A golden's disks are the copy-on-write backing for its clones' overlays,
    // so it must outlive them. `--force` only suppresses confirmation; it must
    // never bypass this storage-integrity boundary. `--cascade` is the explicit
    // operation that removes descendants deepest-first.
    let db = SmolvmDb::open()?;
    let dependent_clones = db.dependent_clones(name)?;
    ensure_fork_base_delete_is_safe(name, &dependent_clones, options.cascade)?;

    // Confirm deletion unless --force (or --cascade, which is already an
    // explicit "remove this and its clones" and runs unattended). Ask before
    // anything below touches the machine: a refused or declined delete must
    // leave a running machine running, so the stop comes after this.
    if !force && !options.cascade {
        // Without a terminal there is nobody to answer the prompt: the read
        // below would see EOF, take it as "no", and return Ok — leaving a
        // script that believed it had cleaned up with a machine still on disk.
        // Refuse loudly instead, and name the flag the caller needs.
        if !std::io::stdin().is_terminal() {
            return Err(smolvm::Error::agent(
                "delete",
                format!(
                    "machine '{name}' needs confirmation but stdin is not a terminal; \
                     pass --force to delete it, or --cascade to remove it together with \
                     any machines branched from it"
                ),
            ));
        }
        eprint!("Delete machine '{}'? [y/N] ", name);
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).is_ok() {
            let input = input.trim().to_lowercase();
            if input != "y" && input != "yes" {
                println!("Cancelled");
                return Ok(());
            }
        } else {
            println!("Cancelled");
            return Ok(());
        }
    }

    if !dependent_clones.is_empty() && options.cascade {
        // Delete the full lineage deepest-first. Every qcow2 overlay must
        // disappear before the parent image that backs it.
        for clone in db.dependent_descendants_postorder(name)? {
            println!("Deleting dependent child '{clone}' (cascade)...");
            delete_vm(
                &clone,
                true, // no per-clone confirmation during a cascade
                DeleteVmOptions {
                    stop_if_running: true,
                    cascade: false,
                },
            )?;
        }
    }

    smolvm::deletion::delete_machine_locked(&db, &record, None, options.stop_if_running, force)?;
    remove_mount_socket_placeholders(&record);
    // The machine may have held the last lease on a shared extraction.
    #[cfg(target_os = "linux")]
    smolvm::artifact_cache::log_trim(smolvm::artifact_cache::trim_unleased_shared_packs());

    // The VM's readiness marker lives in the *shared* agent rootfs, not its data
    // dir, so the removal above doesn't take it. Sweep it (and any other markers
    // orphaned by a crash/kill) now that this VM's data dir is gone, so the
    // rootfs doesn't accumulate stale markers (which also broke `pack create`).
    smolvm::agent::prune_orphaned_ready_markers();

    // The fork-source lock is a *sibling* of the data dir, not a child, so the
    // removal above cannot take it either -- see prune_orphaned_fork_source_locks
    // for why it is placed there. Without this sweep a node accumulates one
    // zero-byte lock per machine name it has ever forked.
    //
    // Release this delete's own guard first. The sweep only removes a lock it can
    // take without blocking, and flock conflicts with the holding *process* even
    // across a second descriptor -- so holding it here would veto the very file
    // the sweep exists to remove. Everything the guard protects (the record and
    // the data directory) is already gone, so a fork acquiring it now fails on a
    // missing machine instead of racing us.
    drop(fork_source_lock);
    smolvm::agent::fork::prune_orphaned_fork_source_locks();

    println!("Deleted machine: {}", name);
    Ok(())
}

// ============================================================================
// Status
// ============================================================================

/// Show status of a named or default machine.
///
pub fn status_vm(name: &Option<String>) -> smolvm::Result<()> {
    let label = vm_label(name);

    // A frozen fork base's paused agent never answers; connecting to it
    // would block for the full vsock timeout (the `machine status` hang).
    // Detect it cheaply from the record (no probe) and report Frozen
    // without attempting a connection.
    if let Some(n) = name {
        if let Some(record) = SmolvmDb::open()
            .ok()
            .and_then(|db| db.get_vm(n).ok().flatten())
        {
            if smolvm::agent::state_probe::is_frozen_fork_base(n, &record) {
                return write_status_output(&format!(
                    "Machine '{}': {}\n",
                    label,
                    RecordState::Frozen
                ));
            }
        }
    }

    let manager = get_vm_manager(name)?;
    // Reconnecting records the verified VM PID as a child. Status only observes
    // it: a later output error or panic must not make Drop stop that VM.
    manager.detach();

    let output = if manager.try_connect_existing().is_some() {
        let pid_suffix = crate::cli::format_pid_suffix(manager.child_pid());
        let mut output = format!("Machine '{}': running{}\n", label, pid_suffix);
        if let Some(memory_line) = memory_usage_line(&manager) {
            output.push_str(&memory_line);
        }
        for (host, guest, state) in published_port_states(&label, &manager) {
            output.push_str(&state.describe(host, guest));
        }
        if let Some(auto) =
            smolvm::network::auto_ports::read_state(&smolvm::agent::vm_data_dir(&label))
        {
            output.push_str(&describe_auto_ports(&auto));
        }
        output
    } else if let Some(ref n) = name {
        // Agent not reachable. Report the precise state from the registry
        // (stopped / failed / created / unreachable), consistent with
        // `machine list`, instead of a flat "not running". A missing record
        // with an explicit name is "not found".
        match SmolvmDb::open()
            .ok()
            .and_then(|db| db.get_vm(n).ok().flatten())
        {
            Some(record) => {
                let state = smolvm::agent::state_probe::resolve_state(n, &record);
                let mut output = format!("Machine '{}': {}\n", label, state);
                // Why the VMM ended, when smolvm reaped it.
                if let Some(exit) = smolvm::vm_exit::read(&smolvm::agent::vm_data_dir(n)) {
                    output.push_str(&format!("  last exit: VMM {}\n", exit.describe()));
                }
                output
            }
            None => return Err(smolvm::Error::vm_not_found(n)),
        }
    } else {
        // Default/unnamed VM: no record to resolve.
        format!("Machine '{}': not running\n", label)
    };

    write_status_output(&output)
}

/// `machine status` lines for what auto ports published, marked `auto`.
fn describe_auto_ports(state: &smolvm::network::auto_ports::AutoPortsState) -> String {
    let mut lines = String::new();
    for port in &state.published {
        lines.push_str(&format!("  port {port} -> {port}: auto\n"));
    }
    for skipped in &state.skipped {
        lines.push_str(&format!(
            "  port {}: listening, not published automatically ({})\n",
            skipped.port, skipped.reason
        ));
    }
    if state.over_limit > 0 {
        lines.push_str(&format!(
            "  {} more ports: listening, not published automatically (limit of {} reached)\n",
            state.over_limit,
            smolvm::network::auto_ports::MAX_AUTO_PORTS
        ));
    }
    lines
}

/// The `auto_ports` object of a machine's JSON status: its settings, and
/// while it runs the ports published (each marked `auto`), the listening
/// ones left unpublished and how many more wait past the limit.
fn auto_ports_json(
    name: &str,
    record: &VmRecord,
    state: &RecordState,
) -> Option<serde_json::Value> {
    let settings = record.auto_ports.as_ref()?;
    let live = (*state == RecordState::Running)
        .then(|| smolvm::network::auto_ports::read_state(&smolvm::agent::vm_data_dir(name)))
        .flatten()
        .unwrap_or_default();
    Some(serde_json::json!({
        "exclude": settings.exclude,
        "ports": live
            .published
            .iter()
            .map(|port| serde_json::json!({"host": port, "guest": port, "auto": true}))
            .collect::<Vec<_>>(),
        "skipped": live.skipped,
        "over_limit": live.over_limit,
    }))
}

/// A closed pipe means the reader has enough status output. It is not a VM
/// lifecycle event and should not turn an observational command into a panic.
fn write_status_output(output: &str) -> smolvm::Result<()> {
    write_status_output_to(&mut std::io::stdout().lock(), output)
}

fn write_status_output_to(writer: &mut impl Write, output: &str) -> smolvm::Result<()> {
    match writer.write_all(output.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(smolvm::Error::agent(
            "write machine status",
            error.to_string(),
        )),
    }
}

#[cfg(test)]
mod expand_disks_tests {
    /// A start refuses a disk file past the largest one and a disk cannot
    /// shrink, so a resize of a file disk past it is refused before anything
    /// is grown: `machine resize` and `machine update --storage` both come here.
    #[test]
    fn a_file_disk_is_not_grown_past_the_largest_disk_file() {
        let record =
            smolvm::config::VmRecord::new("expand-cap".into(), 1, 512, vec![], vec![], false);
        let too_big = smolvm::storage::MAX_DISK_FILE_GIB + 1;
        let refused = super::expand_disks("expand-cap", &record, Some(too_big), None)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("has to be a volume"), "{refused}");
    }
}

#[cfg(test)]
mod status_output_tests {
    use super::write_status_output_to;
    use std::io::{self, Write};

    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(self.0))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn closed_status_pipe_is_success_but_other_output_errors_are_reported() {
        let mut output = Vec::new();
        write_status_output_to(&mut output, "Machine 'x': running\n").unwrap();
        assert_eq!(output, b"Machine 'x': running\n");

        write_status_output_to(&mut FailingWriter(io::ErrorKind::BrokenPipe), "status\n").unwrap();
        assert!(write_status_output_to(
            &mut FailingWriter(io::ErrorKind::PermissionDenied),
            "status\n"
        )
        .is_err());
    }
}

#[cfg(test)]
mod stats_tests {
    use super::{cpu_percent, machine_stats_json, machine_stats_text};
    use smolvm::process::ProcessStats;
    use smolvm_protocol::MemoryStatus;
    use std::time::Duration;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn cpu(cpu_time_ns: u64) -> ProcessStats {
        ProcessStats {
            cpu_time_ns,
            rss_bytes: 0,
        }
    }

    fn memory() -> MemoryStatus {
        MemoryStatus {
            total_bytes: 2 * GIB,
            available_bytes: GIB + GIB / 2,
            free_bytes: GIB,
            cached_bytes: GIB / 4,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
        }
    }

    #[test]
    fn cpu_percent_counts_one_busy_cpu_as_a_hundred() {
        let window = Duration::from_millis(500);
        assert_eq!(
            cpu_percent(cpu(1_000_000_000), cpu(1_500_000_000), window),
            Some(100.0)
        );
        assert_eq!(cpu_percent(cpu(0), cpu(750_000_000), window), Some(150.0));
        assert_eq!(cpu_percent(cpu(5), cpu(5), window), Some(0.0));
    }

    #[test]
    fn cpu_percent_needs_a_window_and_a_clock_that_moves_forward() {
        assert_eq!(cpu_percent(cpu(0), cpu(10), Duration::ZERO), None);
        assert_eq!(
            cpu_percent(cpu(10), cpu(0), Duration::from_millis(500)),
            None
        );
    }

    #[test]
    fn json_reports_cpu_and_guest_memory_in_bytes() {
        let json = machine_stats_json("web", 2, Some(37.5), Some(memory()), None);
        assert_eq!(
            json,
            serde_json::json!({
                "name": "web",
                "cpus": 2,
                "cpu_percent": 37.5,
                "memory": {
                    "total_bytes": 2 * GIB,
                    "used_bytes": GIB / 2,
                    "available_bytes": GIB + GIB / 2,
                    "free_bytes": GIB,
                    "cached_bytes": GIB / 4,
                    "swap_total_bytes": 0,
                    "swap_used_bytes": 0,
                },
                "pressure": null,
            })
        );
    }

    #[test]
    fn json_keeps_the_keys_when_a_figure_is_unavailable() {
        let json = machine_stats_json("web", 1, None, None, None);
        assert!(json["cpu_percent"].is_null());
        assert!(json["memory"].is_null());
        assert!(json["pressure"].is_null());
    }

    fn pressure() -> smolvm_protocol::PressureStatus {
        smolvm_protocol::PressureStatus {
            cpu: smolvm_protocol::PressureStall {
                some_avg10: 42.0,
                some_avg60: 10.5,
                some_total_us: 7_000_000,
                ..Default::default()
            },
            memory: smolvm_protocol::PressureStall {
                some_avg10: 1.0,
                full_avg10: 0.5,
                full_total_us: 250,
                ..Default::default()
            },
            io: Default::default(),
        }
    }

    #[test]
    fn json_reports_pressure_per_resource() {
        let json = machine_stats_json("web", 1, None, None, Some(pressure()));
        assert_eq!(json["pressure"]["cpu"]["some_avg10"], 42.0);
        assert_eq!(json["pressure"]["cpu"]["some_total_us"], 7_000_000);
        assert_eq!(json["pressure"]["memory"]["full_total_us"], 250);
        assert_eq!(json["pressure"]["io"]["some_avg300"], 0.0);
    }

    #[test]
    fn text_reads_like_status() {
        assert_eq!(
            machine_stats_text("web", 2, Some(37.5), Some(memory()), None),
            "Machine 'web': running\n  \
             cpu: 37.5% of 200% (2 CPUs)\n  \
             memory: 0.50 GiB of 2.00 GiB used (25%), 1.50 GiB available\n"
        );
        assert_eq!(
            machine_stats_text("web", 1, None, None, None),
            "Machine 'web': running\n  cpu: unavailable\n  memory: unavailable\n"
        );
    }

    /// Pressure lines follow memory; CPU has no meaningful `full` share, so
    /// only memory and IO print one.
    #[test]
    fn text_adds_a_pressure_line_per_resource() {
        assert_eq!(
            machine_stats_text("web", 1, None, None, Some(pressure())),
            "Machine 'web': running\n  cpu: unavailable\n  memory: unavailable\n  \
             cpu pressure: some 42.0% (10s) 10.5% (60s)\n  \
             memory pressure: some 1.0% (10s) 0.0% (60s), full 0.5% (10s) 0.0% (60s)\n  \
             io pressure: some 0.0% (10s) 0.0% (60s), full 0.0% (10s) 0.0% (60s)\n"
        );
    }
}

/// Print what the machine is actually using, asked of the guest.
///
/// Deliberately not taken from the host: macOS charges the VMM's
/// `phys_footprint` as `internal + compressed` with the compressed part counted
/// at the pages' uncompressed size, so an idle machine whose memory has been
/// compressed appears to be using several times what it occupies. The guest's
/// allocator is the only thing that knows.
///
/// Silent when the machine's agent predates the request: a `status` that still
/// reports state is more useful than one that fails over a detail.
fn memory_usage_line(manager: &AgentManager) -> Option<String> {
    let Ok(mut client) = smolvm::agent::AgentClient::connect_with_retry(manager.vsock_socket())
    else {
        return None;
    };
    guest_memory(&mut client).map(|status| format_memory_line(&status))
}

/// The guest's memory, or `None` when its agent predates the request or the
/// kernel reported no total.
fn guest_memory(client: &mut smolvm::agent::AgentClient) -> Option<smolvm_protocol::MemoryStatus> {
    client
        .memory_status()
        .ok()
        .filter(|status| status.total_bytes > 0)
}

fn format_memory_line(status: &smolvm_protocol::MemoryStatus) -> String {
    let gib = |bytes: u64| bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let percent = status.used_bytes() as f64 * 100.0 / status.total_bytes as f64;
    format!(
        "  memory: {:.2} GiB of {:.2} GiB used ({:.0}%), {:.2} GiB available\n",
        gib(status.used_bytes()),
        gib(status.total_bytes),
        percent,
        gib(status.available_bytes),
    )
}

/// How long `machine stats` watches the machine's process to rate its CPU.
const CPU_SAMPLE_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);

/// Sample a running machine's CPU and memory and print them.
///
/// CPU comes from the host: the VMM process's CPU time over
/// [`CPU_SAMPLE_WINDOW`], which counts every vCPU and needs nothing from the
/// guest. Memory comes from the guest, for the reasons given on
/// [`memory_usage_line`]. Either is reported as unavailable rather than failing
/// the command: a missing PID or an agent too old for `MemoryStatus` should not
/// hide the other figure.
pub fn stats_vm(name: &Option<String>, json: bool) -> smolvm::Result<()> {
    let label = vm_label(name);
    let (manager, mut client) = ensure_running_and_connect(name)?;
    manager.detach();
    let cpus = SmolvmDb::open()
        .ok()
        .and_then(|db| db.get_vm(&label).ok().flatten())
        .map(|record| record.cpus)
        .unwrap_or(DEFAULT_MICROVM_CPU_COUNT);
    let memory = guest_memory(&mut client);
    let pressure = client.pressure_status().ok();
    let cpu = manager.child_pid().and_then(sample_cpu_percent);

    let output = if json {
        let value = machine_stats_json(&label, cpus, cpu, memory, pressure);
        let text = serde_json::to_string_pretty(&value)
            .map_err(|e| smolvm::Error::config("serialize json", e.to_string()))?;
        format!("{text}\n")
    } else {
        machine_stats_text(&label, cpus, cpu, memory, pressure)
    };
    write_status_output(&output)
}

fn sample_cpu_percent(pid: smolvm::process::Pid) -> Option<f64> {
    let before = smolvm::process::process_stats(pid)?;
    let started = std::time::Instant::now();
    std::thread::sleep(CPU_SAMPLE_WINDOW);
    let after = smolvm::process::process_stats(pid)?;
    cpu_percent(before, after, started.elapsed())
}

/// CPU used between two samples of one process, where 100 is one busy CPU.
///
/// `None` when no time passed or the CPU time went backwards, which means the
/// PID was reused by another process between the samples.
fn cpu_percent(
    before: smolvm::process::ProcessStats,
    after: smolvm::process::ProcessStats,
    elapsed: std::time::Duration,
) -> Option<f64> {
    if elapsed.is_zero() || after.cpu_time_ns < before.cpu_time_ns {
        return None;
    }
    let used_ns = (after.cpu_time_ns - before.cpu_time_ns) as f64;
    Some(used_ns * 100.0 / elapsed.as_nanos() as f64)
}

/// Pressure stalls as `machine stats --json` reports them: per resource, the
/// kernel's `some`/`full` averages in percent and totals in microseconds.
fn pressure_json(status: &smolvm_protocol::PressureStatus) -> serde_json::Value {
    let stall = |s: &smolvm_protocol::PressureStall| {
        serde_json::json!({
            "some_avg10": s.some_avg10,
            "some_avg60": s.some_avg60,
            "some_avg300": s.some_avg300,
            "some_total_us": s.some_total_us,
            "full_avg10": s.full_avg10,
            "full_avg60": s.full_avg60,
            "full_avg300": s.full_avg300,
            "full_total_us": s.full_total_us,
        })
    };
    serde_json::json!({
        "cpu": stall(&status.cpu),
        "memory": stall(&status.memory),
        "io": stall(&status.io),
    })
}

/// One line per resource: the share of the last 10 s and 60 s that tasks
/// waited for it, and (memory, IO) the share that everything waited.
fn format_pressure_lines(status: &smolvm_protocol::PressureStatus) -> String {
    let mut out = String::new();
    for (label, s, show_full) in [
        ("cpu", &status.cpu, false),
        ("memory", &status.memory, true),
        ("io", &status.io, true),
    ] {
        out.push_str(&format!(
            "  {label} pressure: some {:.1}% (10s) {:.1}% (60s)",
            s.some_avg10, s.some_avg60
        ));
        if show_full {
            out.push_str(&format!(
                ", full {:.1}% (10s) {:.1}% (60s)",
                s.full_avg10, s.full_avg60
            ));
        }
        out.push('\n');
    }
    out
}

fn machine_stats_json(
    name: &str,
    cpus: u8,
    cpu_percent: Option<f64>,
    memory: Option<smolvm_protocol::MemoryStatus>,
    pressure: Option<smolvm_protocol::PressureStatus>,
) -> serde_json::Value {
    let memory = memory.map(|status| {
        serde_json::json!({
            "total_bytes": status.total_bytes,
            "used_bytes": status.used_bytes(),
            "available_bytes": status.available_bytes,
            "free_bytes": status.free_bytes,
            "cached_bytes": status.cached_bytes,
            "swap_total_bytes": status.swap_total_bytes,
            "swap_used_bytes": status.swap_used_bytes,
        })
    });
    serde_json::json!({
        "name": name,
        "cpus": cpus,
        "cpu_percent": cpu_percent,
        "memory": memory,
        "pressure": pressure.as_ref().map(pressure_json),
    })
}

fn machine_stats_text(
    name: &str,
    cpus: u8,
    cpu_percent: Option<f64>,
    memory: Option<smolvm_protocol::MemoryStatus>,
    pressure: Option<smolvm_protocol::PressureStatus>,
) -> String {
    let mut output = format!("Machine '{name}': running\n");
    match cpu_percent {
        Some(percent) => output.push_str(&format!(
            "  cpu: {percent:.1}% of {}% ({cpus} {})\n",
            u32::from(cpus) * 100,
            if cpus == 1 { "CPU" } else { "CPUs" }
        )),
        None => output.push_str("  cpu: unavailable\n"),
    }
    match memory {
        Some(status) => output.push_str(&format_memory_line(&status)),
        None => output.push_str("  memory: unavailable\n"),
    }
    if let Some(status) = pressure {
        output.push_str(&format_pressure_lines(&status));
    }
    output
}

/// Guest-side listening state of each published port of a running machine.
///
/// Empty when the machine publishes no ports or the guest read fails: status
/// reports what it can and never fails or changes the machine over this.
fn published_port_states(
    name: &str,
    manager: &AgentManager,
) -> Vec<(u16, u16, crate::cli::port_listen::GuestPortState)> {
    let ports = SmolvmDb::open()
        .ok()
        .and_then(|db| db.get_vm(name).ok().flatten())
        .map(|record| record.ports)
        .unwrap_or_default();
    if ports.is_empty() {
        return Vec::new();
    }
    match crate::cli::port_listen::probe_guest_listeners(manager.vsock_socket()) {
        Some(listeners) => crate::cli::port_listen::port_states(&ports, &listeners),
        None => Vec::new(),
    }
}

/// Build the per-machine JSON object shared by `machine list --json` and
/// `machine status --json` so the two outputs never drift apart. The `smol`
/// CLI builds its local `ls --json` and `status --json` rows from it too, so
/// both CLIs report a local machine with the same fields.
pub fn machine_status_json(name: &str, record: &VmRecord) -> serde_json::Value {
    // Resolve via vsock probe so the JSON reflects truth (Unreachable vs
    // Running) instead of trusting the PID-only check.
    let actual_state = smolvm::agent::state_probe::resolve_state(name, record);
    // What the machine runs as when it is running, else what its next start
    // launches: `machine start --branchable` is not on the record.
    let branchable = smolvm::agent::branchable_now(record, &actual_state);
    // Expose the persisted health command as a single shell-friendly string
    // when it was stored as `["sh", "-c", "<cmd>"]`; otherwise a space-joined
    // argv so the field is always a string.
    let health_cmd_str = record.health_cmd.as_ref().map(|argv| {
        if argv.len() == 3 && argv[0] == "sh" && argv[1] == "-c" {
            argv[2].clone()
        } else {
            argv.join(" ")
        }
    });

    let mut obj = serde_json::json!({
        "name": name,
        "state": actual_state.to_string(),
        "state_reason": record.pause_reason,
        "cpus": record.cpus,
        "memory_mib": record.mem,
        "pid": record.pid,
        "mounts": record.mounts.len() + record.staged_mounts.len(),
        "ports": record.ports.len() + record.udp_ports.len(),
        "created_at": record.created_at,
        "storage_gb": record.storage_gb,
        "overlay_gb": record.overlay_gb,
        "block_io": record.block_io,
        "disk_durability": record.disk_durability,
        "disks": record.disks,
        "image": record.display_image(),
        "entrypoint": record.entrypoint,
        "cmd": record.cmd,
        "ephemeral": record.ephemeral,
        "detached": record.detached,
        "gpu": record.gpu.unwrap_or(false),
        "gpu_vram_mib": record.gpu_vram_mib,
        "cuda": record.cuda_configured(),
        "branchable": branchable,
        "forkable": branchable,
        "parent_machine": record.golden,
        "cuda_branch_pool_size": record.cuda_fork_pool_size,
        "cuda_fork_pool_size": record.cuda_fork_pool_size,
        "cuda_vram_limit_mib": record.cuda_vram_limit_mib,
        "branchpoint_held": record.forkpoint_held,
        "forkpoint_held": record.forkpoint_held,
        "agent_rootfs_digest": record.agent_rootfs_digest,
        "labels": record.labels,
        "restart_policy": record.restart.policy.to_string(),
        "restart_max_retries": record.restart.max_retries,
        "restart_count": record.restart.restart_count,
        "health_cmd": health_cmd_str,
        "health_interval_secs": record.health_interval_secs,
        "health_timeout_secs": record.health_timeout_secs,
        "health_retries": record.health_retries,
        "health_startup_grace_secs": record.health_startup_grace_secs,
    });
    let fields = obj.as_object_mut().unwrap();
    // Bindings by name, variable and hosts; values are never on the record.
    fields.insert(
        "credentials".into(),
        record
            .credential_policy
            .iter()
            .flat_map(|policy| policy.credentials.iter())
            .map(|b| {
                serde_json::json!({
                    "name": b.name,
                    "env_var": b.environment_variable,
                    "hosts": b.allowed_hosts,
                })
            })
            .collect(),
    );
    fields.insert("network".into(), serde_json::json!(record.network));
    fields.insert(
        "shared_folders".into(),
        serde_json::Value::Array(
            record
                .host_mounts()
                .iter()
                .map(|mount| {
                    serde_json::json!({ "host": mount.source, "guest": mount.target,
            "mode": if mount.staged { "staged" } else if mount.read_only { "ro" } else { "rw" } })
                })
                .collect(),
        ),
    );
    fields.insert("port_mappings".into(), serde_json::Value::Array(record.ports.iter().map(|(host, guest)| {
        serde_json::json!({ "host": host, "guest": guest, "protocol": "tcp" })
    }).chain(record.udp_ports.iter().map(|(host, guest)| {
        serde_json::json!({ "host": host, "guest": guest, "protocol": "udp" })
    })).collect()));
    // The egress allow list, present only when one is set, in the stored form
    // `machine update` accepts back: `=host` exact, `*.domain` wildcard, bare
    // `host` for a name and its subdomains, plus CIDRs. Lets a client read the
    // policy it set with `--reset-allow-list` instead of remembering it.
    if let Some(hosts) = &record.dns_filter_hosts {
        fields.insert("allowed_hosts".into(), serde_json::json!(hosts));
    }
    if let Some(cidrs) = &record.allowed_cidrs {
        fields.insert("allowed_cidrs".into(), serde_json::json!(cidrs));
    }
    // The private-range block and its exceptions, present only when set.
    if let Some(exceptions) = &record.block_private {
        fields.insert("block_private".into(), serde_json::json!(exceptions));
    }
    // Present only when the allow list is also enforced by name (`--enforce-sni`).
    if record.enforce_sni {
        fields.insert("enforce_sni".into(), serde_json::json!(true));
    }
    // The guest resolver and its options, present only when set (`--dns`,
    // `--dns-option`), so tooling can see what the guest resolv.conf gets.
    if let Some(dns) = record.dns {
        fields.insert("dns".into(), serde_json::json!(dns.to_string()));
    }
    if !record.dns_options.is_empty() {
        fields.insert("dns_options".into(), serde_json::json!(record.dns_options));
    }
    // Present only on a machine with auto ports; see `auto_ports_json`.
    if let Some(auto) = auto_ports_json(name, record, &actual_state) {
        fields.insert("auto_ports".into(), auto);
    }
    if let Some(exit) = smolvm::vm_exit::read(&smolvm::agent::vm_data_dir(name)) {
        fields.insert("last_exit".into(), serde_json::json!(exit));
    }
    // A branch keeps its staged working copies but never writes them back;
    // name the machine that does, so tooling can send the user there.
    if let Some(source) = &record.staged_mounts_detached_from {
        fields.insert(
            "staged_mounts_detached_from".into(),
            serde_json::json!(source),
        );
    }
    obj
}

/// Emit a single machine's status as JSON — the same object shape as
/// `machine list --json`. Errors if the machine does not exist.
pub fn status_vm_json(name: &Option<String>) -> smolvm::Result<()> {
    let label = vm_label(name);
    let config = SmolvmConfig::load()?;
    // Build the owned JSON value inside the match so the borrow of `config`
    // ends before `config` is dropped.
    let mut obj = match config.list_vms().find(|(n, _)| *n == &label) {
        Some((_, record)) => machine_status_json(&label, record),
        None => return Err(smolvm::Error::vm_not_found(label)),
    };
    // Per-port guest listening state, only for a machine that is already
    // running (status never starts one). Kept out of the shared object so
    // `machine list --json` does not exec into every running machine.
    if obj["state"] == RecordState::Running.to_string() {
        let manager = get_vm_manager(name).ok();
        if let Some(manager) = manager.filter(|m| {
            m.detach();
            m.try_connect_existing().is_some()
        }) {
            let states = published_port_states(&label, &manager);
            if !states.is_empty() {
                let entries: Vec<_> = states
                    .iter()
                    .map(|(host, guest, state)| {
                        serde_json::json!({
                            "host": host,
                            "guest": guest,
                            "guest_listening": state.as_str(),
                        })
                    })
                    .collect();
                obj["published_ports"] = serde_json::Value::Array(entries);
            }
        }
    }
    let json = serde_json::to_string_pretty(&obj)
        .map_err(|e| smolvm::Error::config("serialize json", e.to_string()))?;
    write_status_output(&format!("{json}\n"))
}

// ============================================================================
// List
// ============================================================================

/// List all machines.
pub fn list_vms(verbose: bool, json: bool, quiet: bool) -> smolvm::Result<()> {
    let config = SmolvmConfig::load()?;
    let vms: Vec<_> = config.list_vms().collect();

    let empty_label = "No machines found";

    if vms.is_empty() {
        if json {
            println!("[]");
        } else if !quiet {
            println!("{}", empty_label);
        }
        return Ok(());
    }
    // Names only, one per line: the scriptable form, and the one place a full
    // name is guaranteed whatever the terminal is doing.
    if quiet && !json {
        for (name, _) in vms {
            println!("{}", name);
        }
        return Ok(());
    }

    if json {
        let json_vms: Vec<_> = vms
            .iter()
            .map(|(name, record)| machine_status_json(name, record))
            .collect();
        let json = serde_json::to_string_pretty(&json_vms)
            .map_err(|e| smolvm::Error::config("serialize json", e.to_string()))?;
        println!("{}", json);
    } else {
        // Size the free-text columns to what is actually there rather than to a
        // fixed width: a name is at most MAX_VM_NAME_LENGTH, so showing it whole
        // is always affordable, and truncating it hid the one thing `ls` exists
        // to tell you. The fixed-width numeric columns keep their alignment.
        let name_w = vms
            .iter()
            .map(|(name, _)| name.chars().count())
            .max()
            .unwrap_or(0)
            .max("NAME".len());
        let from_w = vms
            .iter()
            .filter_map(|(_, record)| record.golden.as_deref())
            .map(|g| g.chars().count())
            .max()
            .unwrap_or(0)
            .max("BRANCHED FROM".len());
        println!(
            "{:<name_w$} {:<12} {:>5} {:>10} {:>7} {:>7} {:>8} {:>8}  {:<from_w$}",
            "NAME",
            "STATE",
            "CPUS",
            "MEMORY",
            "MOUNTS",
            "PORTS",
            "STORAGE",
            "OVERLAY",
            "BRANCHED FROM"
        );
        // 8 single-space separators + the double space before the last column.
        println!(
            "{}",
            "-".repeat(name_w + 12 + 5 + 10 + 7 + 7 + 8 + 8 + from_w + 9)
        );

        for (name, record) in vms {
            let actual_state = smolvm::agent::state_probe::resolve_state(name, record);
            let state_display = if record.ephemeral {
                format!("{} (eph)", actual_state)
            } else {
                actual_state.to_string()
            };
            let storage_gb = record.storage_gb.unwrap_or(DEFAULT_STORAGE_SIZE_GIB);
            let overlay_gb = record.overlay_gb.unwrap_or(DEFAULT_OVERLAY_SIZE_GIB);
            // A branch's source, so a tree of clones reads as a tree rather than
            // a flat list of unrelated machines.
            let branched_from = record.golden.as_deref().unwrap_or("-");
            println!(
                "{:<name_w$} {:<12} {:>5} {:>10} {:>7} {:>7} {:>8} {:>8}  {:<from_w$}",
                name,
                state_display,
                record.cpus,
                format!("{} MiB", record.mem),
                record.mounts.len() + record.staged_mounts.len(),
                record.ports.len() + record.udp_ports.len(),
                format!("{} GiB", storage_gb),
                format!("{} GiB", overlay_gb),
                branched_from,
            );

            if verbose {
                if let Some(pid) = record.pid {
                    println!("  PID: {}", pid);
                }
                for (host, guest, ro) in &record.mounts {
                    let ro_str = if *ro { " (ro)" } else { "" };
                    println!("  Mount: {} -> {}{}", host, guest, ro_str);
                }
                for mapping in record.port_mappings() {
                    let udp = match mapping.protocol {
                        smolvm::data::network::PortProtocol::Udp => "/udp",
                        smolvm::data::network::PortProtocol::Tcp => "",
                    };
                    println!("  Port: {} -> {}{udp}", mapping.host, mapping.guest);
                }
                if record.network {
                    println!("  Network: enabled");
                }
                if record.gpu.unwrap_or(false) {
                    match record.gpu_vram_mib {
                        Some(vram) => println!("  GPU: enabled ({} MiB VRAM)", vram),
                        None => println!("  GPU: enabled"),
                    }
                }
                if record.has_virtual_nvidia_device() {
                    println!("  CUDA: virtual NVIDIA device");
                }
                if smolvm::agent::branchable_now(record, &actual_state) {
                    println!("  Branchable: enabled");
                }
                if let Some(pool_size) = record.cuda_fork_pool_size {
                    println!("  CUDA branch pool: {} child machine(s)", pool_size);
                }
                if let Some(limit_mib) = record.cuda_vram_limit_mib {
                    println!("  CUDA VRAM limit: {} MiB per session", limit_mib);
                }
                if record.forkpoint_held {
                    println!("  Branch slot: held");
                }
                for cmd in &record.init {
                    println!("  Init: {}", cmd);
                }
                for (k, v) in &record.env {
                    println!("  Env: {}={}", k, v);
                }
                if let Some(wd) = &record.workdir {
                    println!("  Workdir: {}", wd);
                }
                let created =
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(record.created_at);
                println!("  Created: {}", humantime::format_rfc3339_seconds(created));
                println!();
            }
        }
    }

    Ok(())
}

// ============================================================================
// Resize
// ============================================================================

/// A fresh machine has no disk until launch. A missing disk on an existing
/// machine, or a broken symlink to either disk format, is still an error.
fn disk_resize_is_physical(
    path: &std::path::Path,
    can_be_unallocated: bool,
) -> smolvm::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) => {
            if error.kind() == std::io::ErrorKind::NotFound && can_be_unallocated {
                // resolve_disk_image follows links when choosing a format. Do
                // not mistake a dangling qcow2 link for a not-yet-created raw disk.
                match std::fs::symlink_metadata(path.with_extension("qcow2")) {
                    Err(alternate) if alternate.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(false);
                    }
                    Err(alternate) => {
                        return Err(smolvm::Error::storage(
                            "inspect resize disk",
                            alternate.to_string(),
                        ));
                    }
                    Ok(_) => {}
                }
            }
            Err(smolvm::Error::storage(
                "inspect resize disk",
                format!("{}: {error}", path.display()),
            ))
        }
    }
}

/// Resize a microVM's disk resources.
///
/// The VM must be stopped before resizing. Only expansion is supported
/// (no shrinking to prevent data loss).
/// Expand physical disk files for a VM. Does NOT update the DB record —
/// the caller is responsible for persisting the new sizes.
///
/// Returns a list of human-readable change descriptions for display.
/// Validates no-shrink and performs the physical I/O. Unallocated disks of a
/// newly created machine take their updated sizes from the record at first boot.
pub fn expand_disks(
    name: &str,
    record: &smolvm::config::VmRecord,
    new_storage_gb: Option<u64>,
    new_overlay_gb: Option<u64>,
) -> smolvm::Result<Vec<String>> {
    use smolvm::data::disk::{Overlay, Storage};
    use smolvm::storage::{expand_disk, DEFAULT_OVERLAY_SIZE_GIB, DEFAULT_STORAGE_SIZE_GIB};

    // A fork base's disks are the copy-on-write backing for its clones' disks, so
    // growing them corrupts the clones' overlays. Refuse if any clone still
    // depends on this machine. Guarded independently of run state: a golden whose
    // VMM has died (e.g. after a host reboot) resolves to Stopped, not Frozen, so
    // a state check alone would let the resize through.
    let clones = SmolvmDb::open()?.dependent_clones(name).unwrap_or_default();
    if !clones.is_empty() {
        return Err(smolvm::Error::config(
            "resize",
            format!(
                "machine '{name}' is the fork base for {} live clone(s) ({}); their disks are \
                 copy-on-write overlays backed by its disks — delete the clones first",
                clones.len(),
                clones.join(", ")
            ),
        ));
    }

    let current_storage_gb = record.storage_gb.unwrap_or(DEFAULT_STORAGE_SIZE_GIB);
    let current_overlay_gb = record.overlay_gb.unwrap_or(DEFAULT_OVERLAY_SIZE_GIB);

    // Validate no shrinking
    if let Some(s) = new_storage_gb {
        if s < current_storage_gb {
            return Err(smolvm::Error::config(
                "resize",
                format!(
                    "storage disk cannot be shrunk from {} GiB to {} GiB. Only expanding is supported to prevent data loss.",
                    current_storage_gb, s
                ),
            ));
        }
    }
    if let Some(o) = new_overlay_gb {
        if o < current_overlay_gb {
            return Err(smolvm::Error::config(
                "resize",
                format!(
                    "overlay disk cannot be shrunk from {} GiB to {} GiB. Only expanding is supported to prevent data loss.",
                    current_overlay_gb, o
                ),
            ));
        }
    }

    // Growing a disk changes its size, which a lazily restored one takes
    // from its checkpoint until it is complete.
    #[cfg(unix)]
    smolvm::lazy_disk::settle(&smolvm::agent::vm_data_dir(name))?;
    let manager = AgentManager::for_vm(name)
        .map_err(|e| smolvm::Error::agent("get agent manager", e.to_string()))?;

    let fresh = record.state == RecordState::Created
        && record.engine_build.is_none()
        && record.golden.is_none()
        && record.checkpoint_head.is_none();
    // Preflight both targets before growing either disk. In particular, a
    // missing overlay on a stopped machine must not leave its storage grown.
    #[cfg(unix)]
    let storage_on_volume =
        smolvm::mighty_volume::storage_disk_on_volume(&smolvm::agent::vm_data_dir(name));
    #[cfg(not(unix))]
    let storage_on_volume = false;
    // A start refuses a disk file past the largest one, and disks cannot
    // shrink: a machine grown past it could never start again.
    if let Some(size) =
        new_storage_gb.filter(|size| !storage_on_volume && *size > current_storage_gb)
    {
        smolvm::storage::check_disk_file_size(size)?;
    }
    let storage_physical =
        if !storage_on_volume && new_storage_gb.is_some_and(|size| size > current_storage_gb) {
            disk_resize_is_physical(
                manager.storage_path(),
                fresh && !record.packed_image_on_storage,
            )?
        } else {
            false
        };
    let overlay_physical = if new_overlay_gb.is_some_and(|size| size > current_overlay_gb) {
        disk_resize_is_physical(manager.overlay_path(), fresh)?
    } else {
        false
    };

    let mut changes = Vec::new();

    if let Some(storage_gb) = new_storage_gb {
        if storage_gb > current_storage_gb {
            let storage_path = manager.storage_path();
            if storage_physical {
                expand_disk::<Storage>(storage_path, storage_gb)
                    .map_err(|e| smolvm::Error::storage("expand storage disk", e.to_string()))?;
            }
            #[cfg(unix)]
            if storage_on_volume {
                smolvm::mighty_volume::grow_storage_disk(
                    &smolvm::agent::vm_data_dir(name),
                    storage_gb,
                )?;
            }
            changes.push(format!(
                "  storage: {} GiB → {} GiB",
                current_storage_gb, storage_gb
            ));
        }
    }

    if let Some(overlay_gb) = new_overlay_gb {
        if overlay_gb > current_overlay_gb {
            let overlay_path = manager.overlay_path();
            if overlay_physical {
                expand_disk::<Overlay>(overlay_path, overlay_gb)
                    .map_err(|e| smolvm::Error::storage("expand overlay disk", e.to_string()))?;
            }
            changes.push(format!(
                "  overlay: {} GiB → {} GiB",
                current_overlay_gb, overlay_gb
            ));
        }
    }

    Ok(changes)
}

/// Resize running resources through the shared engine and its durable journal.
/// Several resources in one call are checked together first, then applied
/// in order (RAM, CPUs, disks), each as its own journaled request.
/// Stopped disk expansion retains the previous behavior; CPU/RAM settings for
/// a stopped machine remain the responsibility of `machine update`.
pub fn resize_vm(
    name: &str,
    new_cpus: Option<u8>,
    new_mem: Option<u32>,
    new_storage_gb: Option<u64>,
    new_overlay_gb: Option<u64>,
) -> smolvm::Result<()> {
    use smolvm::config::RecordState;
    use smolvm::db::SmolvmDb;

    let db = SmolvmDb::open()?;
    let record = db
        .get_vm(name)?
        .ok_or_else(|| smolvm::Error::vm_not_found(name))?
        .clone();

    let actual_state = record.actual_state();
    if actual_state == RecordState::Running {
        smolvm::agent::live_resize::check_targets(
            &db,
            name,
            new_cpus,
            new_mem,
            new_storage_gb,
            new_overlay_gb,
        )?;
        // RAM first: its host headroom check is the likeliest refusal, and it
        // refuses before anything changes. Then CPUs, then disks.
        let mut resized = record;
        let mut applied = Vec::new();
        let result = (|| {
            if let Some(mem) = new_mem {
                resized = smolvm::agent::live_resize::grow_memory(&db, name, mem)?;
                applied.push(format!("{} MiB RAM", resized.mem));
            }
            if let Some(cpus) = new_cpus {
                resized = smolvm::agent::live_resize::grow_cpus(&db, name, cpus)?;
                applied.push(format!("{} CPUs", resized.cpus));
            }
            if new_storage_gb.is_some() || new_overlay_gb.is_some() {
                resized = smolvm::agent::live_resize::grow_disks(
                    &db,
                    name,
                    new_storage_gb,
                    new_overlay_gb,
                )?;
            }
            Ok::<_, smolvm::Error>(())
        })();
        if let Err(error) = result {
            if !applied.is_empty() {
                eprintln!(
                    "Resized running machine '{name}' to {} before this failure",
                    applied.join(", ")
                );
            }
            return Err(error);
        }
        println!(
            "Resized running machine '{name}' without rebooting: {} CPUs, {} MiB RAM",
            resized.cpus, resized.mem
        );
        if let Some(size) = new_storage_gb {
            println!("Storage filesystem: {size} GiB");
        }
        if let Some(size) = new_overlay_gb {
            println!("Overlay filesystem: {size} GiB");
        }
        return Ok(());
    }
    if new_cpus.is_some() || new_mem.is_some() {
        return Err(smolvm::Error::config("resize", "live CPU/RAM resize requires a running machine; use machine update for stopped settings"));
    }
    let _source_lock = smolvm::agent::fork::lock_fork_source(name)?;
    let record = db
        .get_vm(name)?
        .ok_or_else(|| smolvm::Error::vm_not_found(name))?;
    let actual_state = record.actual_state();
    match actual_state {
        RecordState::Stopped | RecordState::Created => {}
        _ => {
            return Err(smolvm::Error::InvalidState {
                expected: "stopped".into(),
                actual: format!("{:?}", actual_state),
            });
        }
    }

    let changes = expand_disks(name, &record, new_storage_gb, new_overlay_gb)?;

    db.update_vm(name, |r| {
        if let Some(s) = new_storage_gb {
            r.storage_gb = Some(s);
        }
        if let Some(o) = new_overlay_gb {
            r.overlay_gb = Some(o);
        }
    })?;

    if changes.is_empty() {
        println!("No disk changes needed.");
    } else {
        println!("Resized machine '{}':", name);
        for c in &changes {
            println!("{}", c);
        }
        println!("Filesystem will expand on next boot.");
    }

    Ok(())
}

// ============================================================================
// Ephemeral VM Tracking
// ============================================================================

/// Removes an ephemeral `machine run`'s data directory if the run returns
/// before its VM starts.
///
/// Until the VM starts nothing registers the run, and the orphan sweep finds
/// runs only through their DB records, so a run that fails before then (a
/// missing agent rootfs, `--ssh-agent` without `SSH_AUTH_SOCK`) would leave its
/// disks where nothing ever deletes them. Armed only when this run creates the
/// directory, so it never removes one another machine already owns. Disarmed
/// once the VM starts; from there registration and the run's teardown own the
/// directory.
pub(crate) struct UnstartedRunDataDir {
    name: String,
    armed: bool,
}

impl UnstartedRunDataDir {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            armed: !vm_data_dir(name).exists(),
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnstartedRunDataDir {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match std::fs::remove_dir_all(vm_data_dir(&self.name)) {
            Ok(()) => {
                tracing::debug!(machine = %self.name, "removed the data of a run that did not start");
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(machine = %self.name, %error, "could not remove the data of a run that did not start");
            }
        }
    }
}

#[cfg(test)]
mod unstarted_run_data_dir_tests {
    use super::*;

    fn unique_name(tag: &str) -> String {
        format!("unstarted-{tag}-{}", SmolvmDb::create_reservation_token())
    }

    /// A run dropped before its VM starts leaves nothing on disk.
    #[test]
    fn a_run_that_never_started_removes_the_data_it_wrote() {
        let name = unique_name("failed");
        let data = vm_data_dir(&name);
        {
            let _guard = UnstartedRunDataDir::new(&name);
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(data.join("storage.raw"), b"partial").unwrap();
        }
        assert!(!data.exists(), "{} was left behind", data.display());
    }

    /// Once the VM starts, the run's directory is not the guard's to remove.
    #[test]
    fn a_started_run_keeps_its_data() {
        let name = unique_name("started");
        let data = vm_data_dir(&name);
        {
            let mut guard = UnstartedRunDataDir::new(&name);
            std::fs::create_dir_all(&data).unwrap();
            guard.disarm();
        }
        let kept = data.exists();
        let _ = std::fs::remove_dir_all(&data);
        assert!(kept, "a started run's data was removed");
    }

    /// A directory that existed before the run belongs to someone else.
    #[test]
    fn a_directory_that_existed_before_the_run_is_left_alone() {
        let name = unique_name("existing");
        let data = vm_data_dir(&name);
        std::fs::create_dir_all(&data).unwrap();
        drop(UnstartedRunDataDir::new(&name));
        let kept = data.exists();
        let _ = std::fs::remove_dir_all(&data);
        assert!(kept, "an existing machine's data was removed");
    }

    /// A run that failed before writing anything is not an error.
    #[test]
    fn a_run_that_wrote_nothing_is_fine() {
        let name = unique_name("nothing");
        drop(UnstartedRunDataDir::new(&name));
        assert!(!vm_data_dir(&name).exists());
    }
}

/// Register an ephemeral VM in the database for tracking.
///
/// Called by `machine run` after the VM is forked. The record is removed
/// on clean exit. Stale records from crashes are cleaned up by
/// `cleanup_orphaned_ephemeral_vms()`.
pub fn register_ephemeral_vm(
    name: &str,
    pid: Option<i32>,
    params: &CreateVmParams,
    image: Option<String>,
    mounts: &[HostMount],
) {
    let (live_mounts, staged_mounts) = HostMount::split_storage_tuples(mounts);
    let mut record = VmRecord::new(
        name.to_string(),
        params.cpus,
        params.mem,
        live_mounts,
        vec![],
        params.net,
    );
    record.set_port_mappings(&params.port);
    record.staged_mounts = staged_mounts;
    record.mount_owners = HostMount::stored_owners(mounts);
    record.ephemeral = true;
    record.state = RecordState::Running;
    record.pid = pid;
    record.pid_start_time = pid.and_then(smolvm::process::process_start_time);
    record.engine_build = Some(smolvm::ENGINE_BUILD.to_string());
    record.image = image;

    if let Ok(db) = SmolvmDb::open() {
        let result = db
            .update_vm(name, |existing| {
                record.created_at = existing.created_at;
                *existing = record.clone();
            })
            .and_then(|updated| {
                if updated.is_some() {
                    Ok(())
                } else {
                    db.insert_vm_if_not_exists(name, &record).map(|_| ())
                }
            });
        if let Err(e) = result {
            tracing::debug!(error = %e, name, "failed to register ephemeral VM");
        }
    }
}

/// Remove an ephemeral VM record from the database.
pub fn deregister_ephemeral_vm(name: &str) {
    if let Ok(db) = SmolvmDb::open() {
        if let Err(e) = db.remove_vm(name) {
            tracing::debug!(error = %e, name, "failed to deregister ephemeral VM");
        }
    }
}

/// Names of ephemeral VMs that are orphans (dead or PID-less), capped at `limit`.
///
/// Pure (no I/O) so the reaping policy is unit-testable: given the VM list and a
/// liveness probe, it returns at most `limit` orphan names in list order. A
/// non-ephemeral or still-alive record is never returned.
/// How long an ephemeral record may exist without a PID before a sweep treats
/// it as stale. A machine is recorded before it boots and gets its PID only
/// once the VM process is up, so a fresh PID-less record is one mid-start —
/// another process (an SDK, a concurrent `machine run`) owns it.
const EPHEMERAL_PIDLESS_GRACE_SECS: u64 = 600;

fn orphaned_ephemeral_names(
    vms: &[(String, VmRecord)],
    is_alive: impl Fn(i32) -> bool,
    now: u64,
    limit: usize,
) -> Vec<&str> {
    let mut out = Vec::new();
    for (name, record) in vms {
        if out.len() >= limit {
            break;
        }
        if !record.ephemeral {
            continue;
        }
        let is_orphan = match record.pid {
            Some(pid) => !is_alive(pid),
            // No PID yet: stale only once it has had time to start.
            None => now.saturating_sub(record.created_at) >= EPHEMERAL_PIDLESS_GRACE_SECS,
        };
        if is_orphan {
            out.push(name.as_str());
        }
    }
    out
}

/// Clean up ALL orphaned ephemeral VM records.
///
/// Called at the start of every machine command EXCEPT `machine run` (which uses
/// the bounded variant on its hot path). Fast path: if no ephemeral records
/// exist, this is a single DB read (~0.2ms).
pub fn cleanup_orphaned_ephemeral_vms() {
    cleanup_orphaned_ephemeral_vms_bounded(usize::MAX);
}

/// Clean up orphaned ephemeral VM records, removing at most `limit` of them.
///
/// `machine run` is the one hot-path caller and passes a small cap: a workflow
/// that ONLY ever calls `machine run` (e.g. a wrapper that spawns a fresh
/// ephemeral VM per task) never reaches the unbounded sweep above, so any run
/// whose detached `_cleanup-ephemeral` helper didn't finish (Ctrl-C / SIGKILL /
/// host sleep mid-run) would leak its data dir forever. The cap lets such a
/// backlog self-heal over a few runs instead of stalling one boot on a large
/// `remove_dir_all` storm. Removal order follows the DB list order. Fast path:
/// no ephemeral records → a single DB read.
pub fn cleanup_orphaned_ephemeral_vms_bounded(limit: usize) {
    if limit == 0 {
        return;
    }
    let db = match SmolvmDb::open() {
        Ok(db) => db,
        Err(_) => return,
    };
    let vms = match db.list_vms() {
        Ok(vms) => vms,
        Err(_) => return,
    };
    let now = smolvm::util::current_timestamp();
    for name in orphaned_ephemeral_names(&vms, smolvm::process::is_alive, now, limit) {
        tracing::debug!(name = %name, "cleaning up orphaned ephemeral VM");
        remove_orphaned_ephemeral_vm(&db, name);
    }
}

/// Remove one orphaned ephemeral VM: its record, then its data directory the
/// way a delete removes one. Under per-VM uid isolation the directory's owner
/// is what names the machine's uid, so whatever its dead VMM left running as
/// that uid is killed, and the uid released, while the directory still exists.
/// Removing it first would leave nothing a later start could sweep by, and the
/// uid registered to the name: the next machine of that name would be handed
/// the uid those processes still run as.
fn remove_orphaned_ephemeral_vm(db: &SmolvmDb, name: &str) {
    // Refused, or gone since the listing: the machine is another process's now,
    // and so are its processes and its directory.
    if !matches!(db.remove_vm(name), Ok(Some(_))) {
        return;
    }
    if let Err(e) = smolvm::agent::cleanup_dead_vm_runtime(name) {
        tracing::warn!(error = %e, name, "failed to clean orphaned ephemeral VM runtime state");
    }
    let dir = smolvm::agent::vm_data_dir(name);
    smolvm::process::free_vm_uid(&smolvm::agent::vm_uid_registry_dir(), &dir);
    if dir.exists() {
        let _ = smolvm::util::remove_dir_all_flat(&dir);
    }
}

#[cfg(test)]
mod init_runner_tests {
    use super::*;

    /// An init step must close its input before the agent can finish a command
    /// such as `cat`. No host keyboard or terminal is involved in this exchange.
    fn image_init_with_responses(
        terminal_responses: Vec<smolvm_protocol::AgentResponse>,
    ) -> smolvm::Result<()> {
        use smolvm::platform::uds::UdsStream;
        use smolvm_protocol::{encode_message, AgentRequest, AgentResponse, Envelope};
        use std::io::Read;
        use std::time::Duration;

        let (client_stream, mut server_stream) = UdsStream::pair().unwrap();
        server_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let read_request = |stream: &mut UdsStream| {
                let mut header = [0; 4];
                stream.read_exact(&mut header).unwrap();
                let mut payload = vec![0; u32::from_be_bytes(header) as usize];
                stream.read_exact(&mut payload).unwrap();
                serde_json::from_slice::<Envelope<AgentRequest>>(&payload)
                    .unwrap()
                    .body
            };
            for terminal in terminal_responses {
                assert!(matches!(
                    read_request(&mut server_stream),
                    AgentRequest::Run {
                        command,
                        user: Some(user),
                        workload_user: Some(workload_user),
                        interactive: true,
                        tty: false,
                        persistent_overlay_id: Some(overlay),
                        ..
                    } if command == ["sh", "-c", "cat"]
                        && user == "0"
                        && overlay == "init-vm"
                        // Init runs as root, but the container it may establish
                        // is the workload's: the agent maps mounts for this user.
                        && workload_user == "2000"
                ));
                assert!(
                    matches!(
                        read_request(&mut server_stream),
                        AgentRequest::Stdin { data } if data.is_empty()
                    ),
                    "init must send EOF without reading the host's stdin"
                );
                for response in [
                    AgentResponse::Started,
                    AgentResponse::Stdout {
                        data: b"init progress\n".to_vec(),
                    },
                    AgentResponse::Stderr {
                        data: b"init diagnostic\n".to_vec(),
                    },
                    terminal,
                ] {
                    server_stream
                        .write_all(&encode_message(&response).unwrap())
                        .unwrap();
                }
            }
        });

        let mut client = smolvm::agent::AgentClient::from_stream(client_stream);
        // Init prints output immediately, so a verbose package install must
        // not inherit the limit intended for buffered API responses.
        client.set_streaming_output_cap(Some(1));
        let result = run_init_commands(
            &mut client,
            &["cat".into(), "cat".into()],
            InitRunContext {
                image: Some("alpine"),
                image_info: None,
                env: &[],
                workdir: None,
                record_mounts: &[],
                overlay_id: "init-vm",
                workload_user: Some("2000"),
            },
        );
        server.join().unwrap();
        result
    }

    #[test]
    fn image_init_finishes_multiple_steps_without_keyboard_input() {
        use smolvm_protocol::AgentResponse;
        image_init_with_responses(vec![
            AgentResponse::Exited {
                exit_code: 0,
                oom: false,
            },
            AgentResponse::Exited {
                exit_code: 0,
                oom: false,
            },
        ])
        .unwrap();
    }

    #[test]
    fn image_init_stops_after_a_failed_step_or_stream_error() {
        use smolvm_protocol::AgentResponse;
        for (response, expected_error) in [
            (
                AgentResponse::Exited {
                    exit_code: 7,
                    oom: false,
                },
                "init[0] failed (exit 7)",
            ),
            (
                AgentResponse::Error {
                    message: "init disconnected".into(),
                    code: None,
                },
                "init disconnected",
            ),
        ] {
            let error = image_init_with_responses(vec![response]).unwrap_err();
            assert!(error.to_string().contains(expected_error), "{error}");
        }
    }

    #[test]
    fn bounded_clone_jobs_run_every_successful_job() {
        let names: Vec<_> = (0..16).map(|index| format!("clone-{index}")).collect();
        let active = std::sync::atomic::AtomicUsize::new(0);
        let peak = std::sync::atomic::AtomicUsize::new(0);
        let completed = std::sync::atomic::AtomicUsize::new(0);

        run_bounded_clone_jobs(&names, 4, |_| {
            let now = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            peak.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .unwrap();

        assert_eq!(completed.load(std::sync::atomic::Ordering::SeqCst), 16);
        assert!(peak.load(std::sync::atomic::Ordering::SeqCst) <= 4);
        assert!(peak.load(std::sync::atomic::Ordering::SeqCst) > 1);
    }

    #[test]
    fn bounded_clone_jobs_stop_queued_work_after_failure() {
        let names = ["bad", "must-not-run"].map(str::to_string);
        let calls = std::sync::atomic::AtomicUsize::new(0);

        let error = run_bounded_clone_jobs(&names, 1, |name| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if name == "bad" {
                Err(smolvm::Error::agent("injected", "release failed"))
            } else {
                Ok(())
            }
        })
        .expect_err("the batch must fail closed");

        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(error.to_string().contains("clone 'bad': "));
    }

    #[test]
    fn batch_boot_retry_is_skipped_after_success() {
        let gate = std::sync::Mutex::new(());
        let mut attempts = 0;
        let result = retry_once_serialized(
            &gate,
            || {
                attempts += 1;
                Ok::<_, &'static str>("ready")
            },
            |_| panic!("successful boots must not enter the retry path"),
        );
        assert_eq!(result, Ok("ready"));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn batch_boot_retry_recovers_after_one_failure() {
        let gate = std::sync::Mutex::new(());
        let mut attempts = 0;
        let mut observed = None;
        let result = retry_once_serialized(
            &gate,
            || {
                attempts += 1;
                if attempts == 1 {
                    Err("launch pressure")
                } else {
                    Ok("ready")
                }
            },
            |first| observed = Some(*first),
        );
        assert_eq!(result, Ok("ready"));
        assert_eq!(observed, Some("launch pressure"));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn batch_boot_retry_preserves_both_failures() {
        let gate = std::sync::Mutex::new(());
        let mut attempts = 0;
        let mut observed = None;
        let result = retry_once_serialized(
            &gate,
            || {
                attempts += 1;
                Err::<(), _>(attempts)
            },
            |first| observed = Some(*first),
        );
        assert_eq!(result, Err((1, 2)));
        assert_eq!(observed, Some(1));
        assert_eq!(attempts, 2);
    }

    // The ephemeral-reap policy: only ephemeral + (dead, or PID-less past the
    // start grace) records, in list order, capped at `limit`. Persistent and
    // still-alive VMs are never returned — this is what keeps the bounded
    // `machine run` sweep from touching a concurrent run's live VM.
    #[test]
    fn orphaned_ephemeral_names_filters_and_caps() {
        use smolvm::config::VmRecord;
        let mk = |name: &str, ephemeral: bool, pid: Option<i32>| {
            let mut r = VmRecord::new(name.to_string(), 1, 256, vec![], vec![], false);
            r.ephemeral = ephemeral;
            r.pid = pid;
            (name.to_string(), r)
        };
        let vms = vec![
            mk("persistent", false, Some(10)), // not ephemeral -> skip
            mk("alive", true, Some(20)),       // ephemeral but alive -> skip
            mk("dead1", true, Some(30)),       // ephemeral + dead -> orphan
            mk("nopid", true, None),           // ephemeral + no PID, past grace -> orphan
            mk("dead2", true, Some(40)),       // ephemeral + dead -> orphan
        ];
        let alive = |pid: i32| pid == 20; // only the live VM's PID is alive
        let created = vms[0].1.created_at;
        let later = created + EPHEMERAL_PIDLESS_GRACE_SECS;

        assert_eq!(
            orphaned_ephemeral_names(&vms, alive, later, usize::MAX),
            vec!["dead1", "nopid", "dead2"]
        );
        assert_eq!(
            orphaned_ephemeral_names(&vms, alive, later, 2),
            vec!["dead1", "nopid"],
            "cap limits how many are reaped per call"
        );
        assert!(orphaned_ephemeral_names(&vms, alive, later, 0).is_empty());
    }

    // A machine is recorded before it boots, so a PID-less record is one another
    // process is still starting. Reaping it made an SDK's start fail with
    // "VM not found" whenever any `smolvm machine` command ran meanwhile.
    #[test]
    fn a_pidless_record_mid_start_is_not_reaped() {
        use smolvm::config::VmRecord;
        let mut record = VmRecord::new("starting".to_string(), 1, 256, vec![], vec![], false);
        record.ephemeral = true;
        record.pid = None;
        let created = record.created_at;
        let vms = vec![("starting".to_string(), record)];
        let never = |_: i32| false;

        assert!(orphaned_ephemeral_names(&vms, never, created, usize::MAX).is_empty());
        assert!(orphaned_ephemeral_names(
            &vms,
            never,
            created + EPHEMERAL_PIDLESS_GRACE_SECS - 1,
            usize::MAX
        )
        .is_empty());
        assert_eq!(
            orphaned_ephemeral_names(
                &vms,
                never,
                created + EPHEMERAL_PIDLESS_GRACE_SECS,
                usize::MAX
            ),
            vec!["starting"]
        );
    }

    // An orphan's per-VM uid goes back to the allocator with its data dir.
    // Left registered to the name, it went to the next machine of that name
    // unchecked, along with whatever the dead VMM had left running as it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_orphaned_ephemeral_vm_gives_its_uid_back() {
        use smolvm::config::VmRecord;
        let db_dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&db_dir.path().join("test.db")).unwrap();
        let name = format!("orphan-uid-{}", SmolvmDb::create_reservation_token());
        let mut record = VmRecord::new(name.clone(), 1, 256, vec![], vec![], false);
        record.ephemeral = true;
        record.pid = Some(i32::MAX);
        db.insert_vm(&name, &record).unwrap();

        // The uid as the allocator records it: a registry marker naming the
        // data dir, and the dir's own cache of the uid.
        let data = smolvm::agent::vm_data_dir(&name);
        let registry = smolvm::agent::vm_uid_registry_dir();
        let marker = registry.join("101999902");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::write(data.join(".vm-uid"), b"101999902").unwrap();
        std::fs::write(&marker, data.file_name().unwrap().as_encoded_bytes()).unwrap();

        remove_orphaned_ephemeral_vm(&db, &name);

        assert!(db.get_vm(&name).unwrap().is_none());
        assert!(!data.exists(), "{} was left behind", data.display());
        assert!(!marker.exists(), "the orphan's uid is still registered");
    }

    // A record gone since the listing is another process's: neither its
    // processes nor its data dir are this sweep's to take.
    #[test]
    fn a_record_removed_meanwhile_keeps_its_data() {
        let db_dir = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&db_dir.path().join("test.db")).unwrap();
        let name = format!("orphan-gone-{}", SmolvmDb::create_reservation_token());
        let data = smolvm::agent::vm_data_dir(&name);
        std::fs::create_dir_all(&data).unwrap();

        remove_orphaned_ephemeral_vm(&db, &name);

        assert!(data.exists());
        let _ = std::fs::remove_dir_all(&data);
    }

    fn sample_image_info(env: Vec<&str>, workdir: Option<&str>, user: Option<&str>) -> ImageInfo {
        ImageInfo {
            reference: "alpine:latest".to_string(),
            digest: "sha256:test".to_string(),
            size: 0,
            created: None,
            architecture: "x86_64".to_string(),
            os: "linux".to_string(),
            layer_count: 0,
            layers: Vec::new(),
            entrypoint: Vec::new(),
            cmd: Vec::new(),
            env: env.into_iter().map(str::to_string).collect(),
            workdir: workdir.map(str::to_string),
            user: user.map(str::to_string),
        }
    }

    #[test]
    fn default_workload_to_image_falls_back_to_image_when_machine_has_none() {
        let (ep, cmd) = default_workload_to_image(
            Vec::new(),
            Vec::new(),
            &["/entry".to_string()],
            &["arg".to_string()],
        );
        assert_eq!(ep, ["/entry"]);
        assert_eq!(cmd, ["arg"]);
    }

    #[test]
    fn default_workload_to_image_prefers_explicit_machine_command() {
        // An explicit machine command always wins over the image's defaults,
        // even if only one of entrypoint/cmd is set.
        let (ep, cmd) = default_workload_to_image(
            Vec::new(),
            vec!["own-cmd".to_string()],
            &["/image-entry".to_string()],
            &["image-arg".to_string()],
        );
        assert!(ep.is_empty());
        assert_eq!(cmd, ["own-cmd"]);
    }

    #[test]
    fn default_workload_to_image_empty_when_neither_has_a_command() {
        let (ep, cmd) = default_workload_to_image(Vec::new(), Vec::new(), &[], &[]);
        assert!(ep.is_empty());
        assert!(cmd.is_empty());
    }

    #[test]
    fn format_init_failure_includes_stderr_only() {
        // Single stream → no "stdout:" / "stderr:" labels needed; the
        // colon-prefixed form keeps the message compact for the common
        // case of a tool writing only to stderr.
        let msg = format_init_failure(0, 1, "", "command not found");
        assert_eq!(msg, "init[0] failed (exit 1): command not found");
    }

    #[test]
    fn format_init_failure_includes_stdout_only() {
        // Some tools emit their failure reason on stdout instead of
        // stderr (curl with -s, certain pacman/apt failure modes).
        // Dropping stdout would leave the operator with just an exit
        // code and no explanation.
        let msg = format_init_failure(2, 127, "could not resolve mirror", "");
        assert_eq!(msg, "init[2] failed (exit 127): could not resolve mirror");
    }

    #[test]
    fn format_init_failure_combines_both_streams() {
        // Both populated: stderr leads (canonical error channel) but
        // stdout follows so package-manager errors that put the real
        // reason on stdout are still visible. Single-line for greppability.
        let msg = format_init_failure(0, 2, "saw 3 errors", "fatal: aborting");
        assert_eq!(
            msg,
            "init[0] failed (exit 2): fatal: aborting; stdout: saw 3 errors"
        );
    }

    #[test]
    fn format_init_failure_handles_empty_streams() {
        // Some commands exit non-zero with no output (e.g. `false`).
        // The error must still be informative — the index + exit code
        // alone tell the user which command failed and how.
        let msg = format_init_failure(5, 1, "", "");
        assert_eq!(msg, "init[5] failed (exit 1)");
    }

    #[test]
    fn format_init_failure_trims_whitespace() {
        // Subprocess output usually ends in a trailing newline; the
        // formatter trims so the assembled message doesn't have weird
        // mid-line breaks.
        let msg = format_init_failure(0, 1, "  ", "  bad thing happened  \n");
        assert_eq!(msg, "init[0] failed (exit 1): bad thing happened");
    }

    #[test]
    fn init_argv_routes_through_sh_dash_c() {
        // Shell wrapping is load-bearing: user init strings commonly
        // chain commands with `&&`, pipe through tools, rely on env
        // expansion. If a future refactor "simplifies" by passing the
        // command argv directly to exec, those features break silently.
        assert_eq!(
            init_argv("pacman -Sy && pacman -S git"),
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "pacman -Sy && pacman -S git".to_string(),
            ]
        );
    }

    #[test]
    fn build_init_run_config_overlay_matches_machine_name() {
        // The overlay ID is what makes init's filesystem changes visible
        // to subsequent `machine exec`. If this drifts (e.g. someone
        // hardcodes "init-overlay"), `pacman -S git` during init would
        // succeed but `git --version` post-start would fail with "not
        // found" — exactly the user-confusing regression we're guarding
        // against.
        let config = build_init_run_config(
            "alpine",
            "true",
            &ImageRuntimeDefaults {
                env: vec![],
                workdir: None,
                user: None,
            },
            &[],
            "my-vm",
        );
        assert_eq!(config.persistent_overlay_id.as_deref(), Some("my-vm"));
    }

    #[test]
    fn build_init_run_config_threads_env_workdir_image() {
        // Each input must reach the agent untouched. The runner passes
        // record values verbatim; if a `with_*` call gets dropped in a
        // refactor, the user's `[dev].env` or `[dev].workdir` would
        // silently stop applying to init.
        let env = vec![("HTTP_PROXY".to_string(), "http://proxy:3128".to_string())];
        let config = build_init_run_config(
            "debian:slim",
            "apt update",
            &ImageRuntimeDefaults {
                env: env.clone(),
                workdir: Some("/work".to_string()),
                user: Some("steam".to_string()),
            },
            &[],
            "vm",
        );
        // Image is canonicalized by `RunConfig::new` (normalize_image_ref):
        // bare `debian:slim` → fully-qualified `docker.io/library/debian:slim`.
        assert_eq!(config.image, "docker.io/library/debian:slim");
        assert_eq!(config.env, env);
        assert_eq!(config.workdir.as_deref(), Some("/work"));
        // Init provisions the machine, so it runs as root even when the image
        // (or the machine's `user`) names another account for the workload.
        // Root is requested explicitly: an absent user would take the image's
        // USER on the agent side.
        assert_eq!(config.user.as_deref(), Some("0"));
        // Command is sh-wrapped; assert the wrapped form arrives.
        assert_eq!(
            config.command,
            vec!["sh".to_string(), "-c".to_string(), "apt update".to_string(),]
        );
    }

    #[test]
    fn build_init_run_config_assigns_virtiofs_tags_to_mounts() {
        // Mount tags are positional and must align with the virtiofs
        // devices libkrun set up at VM start. If the converter were
        // skipped (or renamed and not rewired), init would still run
        // but mounted volumes wouldn't be visible inside the container.
        let mounts = vec![
            ("/host/src".to_string(), "/app".to_string(), false),
            ("/host/data".to_string(), "/data".to_string(), true),
        ];
        let config = build_init_run_config(
            "alpine",
            "true",
            &ImageRuntimeDefaults {
                env: vec![],
                workdir: None,
                user: None,
            },
            &mounts,
            "vm",
        );
        assert_eq!(
            config.mounts,
            vec![
                ("smolvm0".to_string(), "/app".to_string(), false),
                ("smolvm1".to_string(), "/data".to_string(), true),
            ]
        );
    }

    #[test]
    fn build_init_run_config_no_mounts_no_workdir() {
        // The image path is also the bare-minimum path: image + cmd is
        // a valid init invocation. No mounts, no workdir, no env — must
        // still produce a usable RunConfig (vs. e.g. panicking on
        // `unwrap` somewhere in the builder).
        let config = build_init_run_config(
            "alpine",
            "echo hi",
            &ImageRuntimeDefaults {
                env: vec![],
                workdir: None,
                user: None,
            },
            &[],
            "vm",
        );
        assert!(config.mounts.is_empty());
        assert!(config.workdir.is_none());
        assert!(config.env.is_empty());
        assert_eq!(config.user.as_deref(), Some("0"));
        assert_eq!(config.persistent_overlay_id.as_deref(), Some("vm"));
    }

    #[test]
    fn resolve_image_runtime_defaults_uses_image_env_workdir_and_user() {
        let image_info = sample_image_info(
            vec!["FOO=from-image", "BAR=from-image"],
            Some("/image-workdir"),
            Some("steam"),
        );

        let defaults = resolve_image_runtime_defaults(Some(&image_info), &[], None, None);

        assert_eq!(
            defaults.env,
            vec![
                ("FOO".to_string(), "from-image".to_string()),
                ("BAR".to_string(), "from-image".to_string()),
            ]
        );
        assert_eq!(defaults.workdir.as_deref(), Some("/image-workdir"));
        assert_eq!(defaults.user.as_deref(), Some("steam"));
    }

    #[test]
    fn image_workdir_flows_into_init_run_config_when_no_explicit_workdir_is_set() {
        let image_info = sample_image_info(
            vec!["FOO=from-image"],
            Some("/image-workdir"),
            Some("steam"),
        );
        let defaults = resolve_image_runtime_defaults(Some(&image_info), &[], None, None);
        let config = build_init_run_config("alpine:latest", "pwd", &defaults, &[], "vm");

        assert_eq!(config.workdir.as_deref(), Some("/image-workdir"));
        // The image's USER names the workload account; init still runs as root.
        assert_eq!(config.user.as_deref(), Some("0"));
        assert_eq!(
            config.env,
            vec![("FOO".to_string(), "from-image".to_string())]
        );
    }

    /// `--user` (or the Smolfile `user`) beats the image's USER the way
    /// `docker run --user` does; without it the image's USER still applies.
    #[test]
    fn explicit_user_overrides_the_image_user() {
        let image_info = sample_image_info(vec![], None, Some("steam"));
        let overridden =
            resolve_image_runtime_defaults(Some(&image_info), &[], None, Some("1000:1000"));
        assert_eq!(overridden.user.as_deref(), Some("1000:1000"));

        let kept = resolve_image_runtime_defaults(Some(&image_info), &[], None, None);
        assert_eq!(kept.user.as_deref(), Some("steam"));

        // No image metadata at all: the explicit value is still honoured.
        let bare = resolve_image_runtime_defaults(None, &[], None, Some("app"));
        assert_eq!(bare.user.as_deref(), Some("app"));
    }

    #[test]
    fn resolve_image_runtime_defaults_explicit_values_override_image_defaults() {
        let image_info = sample_image_info(
            vec!["FOO=from-image", "BAR=from-image"],
            Some("/image-workdir"),
            Some("steam"),
        );
        let env = vec![
            ("BAR".to_string(), "from-cli".to_string()),
            ("BAZ".to_string(), "from-cli".to_string()),
        ];

        let defaults = resolve_image_runtime_defaults(
            Some(&image_info),
            &env,
            Some("/explicit-workdir"),
            None,
        );

        assert_eq!(
            defaults.env,
            vec![
                ("FOO".to_string(), "from-image".to_string()),
                ("BAR".to_string(), "from-cli".to_string()),
                ("BAZ".to_string(), "from-cli".to_string()),
            ]
        );
        assert_eq!(defaults.workdir.as_deref(), Some("/explicit-workdir"));
        assert_eq!(defaults.user.as_deref(), Some("steam"));
    }

    #[test]
    fn resolve_image_runtime_defaults_ignores_invalid_image_env_and_last_value_wins() {
        let image_info = sample_image_info(
            vec!["BROKEN", "=empty-key", "FOO=from-image", "FOO=last-image"],
            Some("/image-workdir"),
            Some("1000:1000"),
        );
        let env = vec![
            ("BAR".to_string(), "from-cli".to_string()),
            ("BAR".to_string(), "last-cli".to_string()),
        ];

        let defaults = resolve_image_runtime_defaults(Some(&image_info), &env, None, None);

        assert_eq!(
            defaults.env,
            vec![
                ("FOO".to_string(), "last-image".to_string()),
                ("BAR".to_string(), "last-cli".to_string()),
            ]
        );
        assert_eq!(defaults.workdir.as_deref(), Some("/image-workdir"));
        assert_eq!(defaults.user.as_deref(), Some("1000:1000"));
    }

    #[test]
    fn resolve_image_runtime_defaults_falls_back_to_explicit_values_without_image_info() {
        let env = vec![("FOO".to_string(), "from-explicit".to_string())];

        let defaults = resolve_image_runtime_defaults(None, &env, Some("/explicit-workdir"), None);

        assert_eq!(defaults.env, env);
        assert_eq!(defaults.workdir.as_deref(), Some("/explicit-workdir"));
        assert!(defaults.user.is_none());
    }

    #[test]
    fn merge_env_overrides_last_value_wins_by_key() {
        let base_env = vec![
            ("FOO".to_string(), "from-record".to_string()),
            ("BAR".to_string(), "from-record".to_string()),
        ];
        let overrides = vec![
            ("BAR".to_string(), "from-cli".to_string()),
            ("BAZ".to_string(), "from-cli".to_string()),
        ];

        let merged = merge_env_overrides(&base_env, &overrides);

        assert_eq!(
            merged,
            vec![
                ("FOO".to_string(), "from-record".to_string()),
                ("BAR".to_string(), "from-cli".to_string()),
                ("BAZ".to_string(), "from-cli".to_string()),
            ]
        );
    }
}

#[cfg(test)]
mod delete_lineage_tests {
    use super::{ensure_fork_base_delete_is_safe, retain_failed_fork};

    #[test]
    fn force_cannot_bypass_a_live_fork_dependency() {
        // `force` deliberately is not an input to the safety gate: it controls
        // confirmation only and cannot make a dangling qcow2 chain acceptable.
        let children = vec!["child-a".to_string(), "child-b".to_string()];
        let error = ensure_fork_base_delete_is_safe("root", &children, false)
            .expect_err("a live child must protect its parent");
        let message = error.to_string();
        assert!(message.contains("child-a, child-b"));
        assert!(message.contains("--cascade"));
    }

    #[test]
    fn cascade_and_childless_deletes_pass_the_lineage_gate() {
        let children = vec!["child".to_string()];
        ensure_fork_base_delete_is_safe("root", &children, true).unwrap();
        ensure_fork_base_delete_is_safe("leaf", &[], false).unwrap();
    }

    #[test]
    fn failed_clone_boot_preserves_the_retry_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let checkpoint = temp.path().join("checkpoint.bin");
        std::fs::write(&checkpoint, b"checkpoint").unwrap();
        let error = retain_failed_fork(
            "root",
            temp.path(),
            smolvm::Error::agent("clone boot", "injected failure"),
        )
        .expect_err("the original boot failure must be returned");

        assert!(checkpoint.exists(), "the retry checkpoint must survive");
        assert!(error.to_string().contains("remains frozen"));
        assert!(error.to_string().contains("retried safely"));
    }

    #[test]
    fn failed_fork_continue_boot_reports_that_source_is_running() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("checkpoint.bin"), b"checkpoint").unwrap();
        std::fs::write(
            temp.path().join("source-continues-v1"),
            b"source-continues-v1\n",
        )
        .unwrap();

        let error = retain_failed_fork(
            "root",
            temp.path(),
            smolvm::Error::agent("clone boot", "injected failure"),
        )
        .expect_err("the original boot failure must be returned");

        assert!(error.to_string().contains("continues running"));
        assert!(!error.to_string().contains("remains frozen"));
    }
}

#[cfg(test)]
mod mount_socket_placeholder_tests {
    use super::{mount_socket_placeholder_paths, remove_mount_socket_placeholders_except};
    use smolvm::config::{PublishedSocketConfig, SocketDirection, VmRecord};
    use std::collections::HashSet;

    fn remove_placeholders(record: &VmRecord) {
        remove_mount_socket_placeholders_except(record, &HashSet::new());
    }

    fn mount_sock(guest_path: &str) -> PublishedSocketConfig {
        PublishedSocketConfig {
            direction: SocketDirection::Mount,
            guest_path: guest_path.to_string(),
            host_path: Some("/tmp/host.sock".to_string()),
            baud: None,
        }
    }

    fn record_with(
        share: &std::path::Path,
        guest_target: &str,
        sockets: Vec<PublishedSocketConfig>,
    ) -> VmRecord {
        let mut record = VmRecord::new(
            "t".to_string(),
            1,
            256,
            vec![(
                share.to_string_lossy().into_owned(),
                guest_target.to_string(),
                false,
            )],
            vec![],
            false,
        );
        record.published_sockets = sockets;
        record
    }

    #[test]
    fn removes_only_inert_placeholder_files() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("shared");
        std::fs::create_dir_all(&share).unwrap();
        let placeholder = share.join("engine.sock");
        std::fs::write(&placeholder, b"").unwrap(); // the 0-byte node the agent leaves
        let user_data = share.join("real.sock");
        std::fs::write(&user_data, b"user data").unwrap();
        let dir = share.join("dir.sock");
        std::fs::create_dir(&dir).unwrap();

        let record = record_with(
            &share,
            "/run/control",
            vec![
                mount_sock("/run/control/engine.sock"),
                mount_sock("/run/control/real.sock"),
                mount_sock("/run/control/dir.sock"),
                // Expose entries only dial; they never create placeholders.
                PublishedSocketConfig {
                    direction: SocketDirection::Expose,
                    guest_path: "/run/control/exposed.sock".to_string(),
                    host_path: None,
                    baud: None,
                },
                // A socket whose guest path is inside no volume touches nothing.
                mount_sock("/elsewhere/engine.sock"),
                // Pre-fix records could hold relative paths; never follow them.
                mount_sock("relative/engine.sock"),
            ],
        );
        remove_placeholders(&record);

        assert!(!placeholder.exists(), "inert 0-byte placeholder must go");
        assert!(user_data.exists(), "user data must survive");
        assert!(dir.is_dir(), "directories must survive");
    }

    #[test]
    #[cfg(unix)]
    fn symlink_at_placeholder_path_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("shared");
        std::fs::create_dir_all(&share).unwrap();
        let target = share.join("target-empty");
        std::fs::write(&target, b"").unwrap();
        let link = share.join("engine.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let record = record_with(
            &share,
            "/run/control",
            vec![mount_sock("/run/control/engine.sock")],
        );
        remove_placeholders(&record);

        // We only ever recognize our own placeholders — a symlink is the user's
        // and both it and its target survive.
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(target.exists());
    }

    #[test]
    fn deepest_volume_wins_when_mounts_nest() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("shared");
        let deep = tmp.path().join("deep");
        std::fs::create_dir_all(share.join("sub")).unwrap();
        std::fs::create_dir_all(&deep).unwrap();
        // Same guest path maps to different host files depending on which
        // volume owns the prefix; only the deepest mount is authoritative.
        let shallow_file = share.join("sub/engine.sock");
        std::fs::write(&shallow_file, b"").unwrap();
        let real = deep.join("engine.sock");
        std::fs::write(&real, b"").unwrap();

        let mut record = record_with(
            &share,
            "/run/control",
            vec![mount_sock("/run/control/sub/engine.sock")],
        );
        record.mounts.push((
            deep.to_string_lossy().into_owned(),
            "/run/control/sub".to_string(),
            false,
        ));
        remove_placeholders(&record);

        assert!(!real.exists(), "deepest volume's placeholder must go");
        assert!(shallow_file.exists(), "shallow mapping's file must survive");
    }

    #[test]
    fn shared_placeholder_survives_while_another_machine_claims_it() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("shared");
        std::fs::create_dir_all(&share).unwrap();
        let placeholder = share.join("engine.sock");
        std::fs::write(&placeholder, b"").unwrap();

        let mut record_a = record_with(
            &share,
            "/run/control",
            vec![mount_sock("/run/control/engine.sock")],
        );
        record_a.name = "sock-a".to_string();
        let mut record_b = record_with(
            &share,
            "/run/control",
            vec![mount_sock("/run/control/engine.sock")],
        );
        record_b.name = "sock-b".to_string();

        // Deleting A while B still exists must NOT remove the placeholder:
        // over virtiofs that invalidates the running B's mountpoint dentry.
        let claimed: HashSet<_> = mount_socket_placeholder_paths(&record_b)
            .into_iter()
            .collect();
        remove_mount_socket_placeholders_except(&record_a, &claimed);
        assert!(
            placeholder.exists(),
            "placeholder must survive while another machine claims it"
        );

        // Once B is the last one left, its delete cleans up.
        remove_mount_socket_placeholders_except(&record_b, &HashSet::new());
        assert!(
            !placeholder.exists(),
            "last machine's delete removes the placeholder"
        );
    }

    #[test]
    fn missing_placeholder_is_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("shared");
        std::fs::create_dir_all(&share).unwrap();
        let record = record_with(
            &share,
            "/run/control",
            vec![mount_sock("/run/control/engine.sock")],
        );
        remove_placeholders(&record); // nothing present: no failure
    }
}

#[cfg(test)]
mod status_dns_tests {
    use super::machine_status_json;
    use smolvm::config::VmRecord;

    #[test]
    fn status_preserves_folder_modes_order_and_port_protocols() {
        let mut record = VmRecord::new(
            "studio-settings".into(),
            1,
            512,
            vec![("/host/read only".into(), "/data".into(), true)],
            vec![(8080, 80)],
            true,
        );
        record.staged_mounts = vec![(0, "/host/project".into(), "/project".into())];
        record.udp_ports = vec![(8080, 53)];
        let status = machine_status_json("studio-settings", &record);
        assert_eq!(status["mounts"], 2);
        assert_eq!(
            status["shared_folders"],
            serde_json::json!([
                {"host":"/host/project", "guest":"/project", "mode":"staged"},
                {"host":"/host/read only", "guest":"/data", "mode":"ro"},
            ])
        );
        assert_eq!(status["ports"], 2);
        assert_eq!(
            status["port_mappings"],
            serde_json::json!([
                {"host":8080, "guest":80, "protocol":"tcp"},
                {"host":8080, "guest":53, "protocol":"udp"},
            ])
        );
    }

    #[test]
    fn status_json_reports_virtual_cuda() {
        let mut record = VmRecord::new("device".into(), 2, 2048, vec![], vec![], false);
        assert_eq!(machine_status_json("device", &record)["cuda"], false);
        record
            .mounts
            .push(("/bundle/guest".into(), "/opt/smolvm-nvidia".into(), true));
        assert_eq!(machine_status_json("device", &record)["cuda"], true);
        assert!(!record.cuda);
    }

    // Credential bindings show by name, variable and hosts, so a client of the
    // CLI can tell what a machine binds; a record holds no values to show.
    #[test]
    fn status_json_lists_credential_bindings() {
        let mut record = VmRecord::new("c".to_string(), 1, 512, vec![], vec![], true);
        assert_eq!(
            machine_status_json("c", &record)["credentials"],
            serde_json::json!([])
        );
        record.credential_policy = Some(smolvm::credentials::CredentialPolicy {
            credentials: vec![smolvm::credentials::parse_credential_flag(
                "gh=GH_TOKEN@api.github.com",
            )
            .unwrap()],
        });
        assert_eq!(
            machine_status_json("c", &record)["credentials"],
            serde_json::json!([{"name":"gh", "env_var":"GH_TOKEN", "hosts":["api.github.com"]}])
        );
    }

    // `--dns` and `--dns-option` show up in status JSON only when set, so the
    // object other machines produce is unchanged.
    #[test]
    fn status_json_reports_resolver_and_options_only_when_set() {
        let mut record = VmRecord::new("d".to_string(), 1, 512, vec![], vec![], true);
        let plain = machine_status_json("d", &record);
        assert!(plain.get("dns").is_none() && plain.get("dns_options").is_none());

        record.dns = Some("9.9.9.9".parse().unwrap());
        record.dns_options = vec!["timeout:1".into(), "use-vc".into()];
        let status = machine_status_json("d", &record);
        assert_eq!(status["dns"], "9.9.9.9");
        assert_eq!(
            status["dns_options"],
            serde_json::json!(["timeout:1", "use-vc"])
        );
    }
}

/// The CLI's start and delete around a process the kernel holds after
/// SIGKILL, stood in for by `process::fake_held`. `machine stop` reaches such
/// a machine through `state_probe::recover_unreachable_machine_in_db`, which
/// is tested with the same stand-in in that module.
#[cfg(all(test, target_os = "linux"))]
mod held_process_tests {
    use super::*;
    use smolvm::process::fake_held;

    fn db() -> (tempfile::TempDir, SmolvmDb) {
        let dir = tempfile::TempDir::new().unwrap();
        let db = SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        (dir, db)
    }

    /// A machine as `machine stop` leaves it when its process is held.
    fn stopped_with_held_process(db: &SmolvmDb, name: &str, pid: i32) -> VmRecord {
        let mut record = VmRecord::new(name.to_string(), 1, 256, vec![], vec![], false);
        record.state = RecordState::Running;
        record.pid = Some(pid);
        record.pid_start_time = Some(fake_held::START_TIME);
        db.insert_vm(name, &record).unwrap();
        let record = db.get_vm(name).unwrap().unwrap();
        smolvm::agent::state_probe::recover_unreachable_machine_in_db(&record, db).unwrap();
        db.get_vm(name).unwrap().unwrap()
    }

    #[test]
    fn cli_stop_of_a_held_machine_leaves_it_stopped_with_its_pid() {
        let (_dir, db) = db();
        let held = fake_held::hold();
        let record = stopped_with_held_process(&db, "cli-held-stop", held.pid);
        assert_eq!(record.state, RecordState::Stopped);
        assert_eq!(record.pid, Some(held.pid));
        // The update `machine stop` applies last keeps it too.
        let mut again = record.clone();
        again.mark_process_stopped();
        assert_eq!(again.pid, Some(held.pid));
    }

    #[test]
    fn cli_start_is_refused_while_the_process_is_held() {
        let (_dir, db) = db();
        let held = fake_held::hold();
        let name = "cli-held-start";
        stopped_with_held_process(&db, name, held.pid);

        let error = start_vm_named_with_db(
            &db,
            name,
            None,
            None,
            false,
            ForkLaunch::default(),
            StartOptions::default(),
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains(&fake_held::held(held.pid).start_refusal()),
            "{error}"
        );
        let stored = db.get_vm(name).unwrap().unwrap();
        assert_eq!(stored.state, RecordState::Stopped);
        assert_eq!(stored.pid, Some(held.pid));
    }

    #[test]
    fn cli_delete_of_a_held_machine_needs_force_and_says_why() {
        let (_dir, db) = db();
        let held = fake_held::hold();
        let name = "cli-held-delete";
        let record = stopped_with_held_process(&db, name, held.pid);

        let error = smolvm::deletion::held_process_delete_gate(&record, false)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!(
                "process {} is still present after SIGKILL",
                held.pid
            )),
            "{error}"
        );
        assert!(error.contains("pass --force"), "{error}");
        // The refused delete leaves the machine in place, stopped.
        let stored = db.get_vm(name).unwrap().unwrap();
        assert_eq!(stored.state, RecordState::Stopped);
        assert_eq!(stored.pid, Some(held.pid));

        // With --force the delete goes ahead and names what it leaves.
        let left = smolvm::deletion::held_process_delete_gate(&record, true).unwrap();
        assert_eq!(left.map(|held| held.pid), Some(held.pid));
    }

    #[test]
    fn cli_delete_needs_no_force_once_the_process_is_gone() {
        let (_dir, db) = db();
        let held = fake_held::hold();
        let name = "cli-held-then-gone";
        let record = stopped_with_held_process(&db, name, held.pid);
        assert!(smolvm::deletion::held_process_delete_gate(&record, false).is_err());

        held.disappear();

        assert_eq!(
            smolvm::deletion::held_process_delete_gate(&record, false).unwrap(),
            None
        );
        smolvm::agent::state_probe::refuse_start_while_held(&db, name).unwrap();
        assert_eq!(db.get_vm(name).unwrap().unwrap().pid, None);
    }
}

#[cfg(test)]
mod interrupted_start_tests {
    use super::*;

    /// Only the VM process a CLI start was still setting up is restarted.
    #[test]
    fn only_the_vm_an_interrupted_start_left_is_restarted() {
        let mut left = VmRecord::new("worker".to_string(), 1, 256, vec![], vec![], false);
        left.init = vec!["touch /root/setup-done".into()];
        left.pid = Some(4242);
        left.pid_start_time = Some(1_700_000_000);
        left.cli_init_owner = Some((4242, 1_700_000_000));
        assert!(left_by_interrupted_start(&left));

        // Interrupted while its image downloaded: its workload never started.
        let mut image = left.clone();
        image.init.clear();
        assert!(!left_by_interrupted_start(&image));
        image.image = Some("alpine".into());
        assert!(left_by_interrupted_start(&image));

        let mut finished = left.clone();
        finished.init_completed = true;
        assert!(!left_by_interrupted_start(&finished));

        // Started by the API, or again by it after the interrupted start.
        let mut api = left.clone();
        api.cli_init_owner = None;
        assert!(!left_by_interrupted_start(&api));
        for (pid, start) in [(5252, 1_700_000_000), (4242, 1_700_000_123)] {
            let mut later = left.clone();
            later.pid = Some(pid);
            later.pid_start_time = Some(start);
            assert!(!left_by_interrupted_start(&later));
        }
    }
}

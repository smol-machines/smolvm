//! Agent VM lifecycle management.
//!
//! The AgentManager is responsible for starting and stopping the agent VM,
//! which runs the smolvm-agent for OCI image management and command execution.

use crate::data::validate_vm_name;
use crate::error::{Error, Result};
use crate::process::{self, ChildProcess, Pid};
use crate::storage::{DiskFormat, OverlayDisk, StorageDisk};
use parking_lot::Mutex;
use smolvm_protocol::AGENT_READY_MARKER;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::launcher;
use super::{HostMount, PortMapping, VmResources};

// ============================================================================
// Configuration Constants
// ============================================================================

/// How long a cold boot may go without visible progress before it counts as
/// wedged rather than slow.
const AGENT_READY_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest a cold boot may take, progress or not. A slow host disk can keep
/// a progressing boot past [`AGENT_READY_TIMEOUT`]: an image disk's first
/// flush waits for every byte the host has not yet written.
const AGENT_READY_MAX: Duration = Duration::from_secs(180);
/// How often the cold-boot wait looks for progress.
const BOOT_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
/// Restored CUDA clones resume an already-initialized agent accept loop. If it
/// does not answer within this window, the restore is wedged rather than cold-booting.
const CLONE_AGENT_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Evidence that a cold boot is moving: the guest console log grows (the agent
/// logs each boot stage), or a thread of the VMM waits on disk I/O, which is
/// what a guest flush waiting for the host to write its disk looks like.
struct BootProgress {
    console: Option<PathBuf>,
    pid: Option<Pid>,
    console_len: u64,
    last: Instant,
}

impl BootProgress {
    fn new(console: Option<PathBuf>, pid: Option<Pid>, now: Instant) -> Self {
        let console_len = console_len(console.as_deref());
        Self {
            console,
            pid,
            console_len,
            last: now,
        }
    }

    /// Record progress seen since the last look.
    fn observe(&mut self, now: Instant) {
        let len = console_len(self.console.as_deref());
        let grew = len > self.console_len;
        self.console_len = len;
        if grew || self.pid.is_some_and(vmm_waits_on_io) {
            self.last = now;
        }
    }

    /// How long the boot has shown no progress.
    fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last)
    }
}

fn console_len(path: Option<&Path>) -> u64 {
    // The log itself, never what a link the machine left at its name names.
    path.and_then(|path| std::fs::symlink_metadata(path).ok())
        .filter(|meta| meta.is_file())
        .map_or(0, |meta| meta.len())
}

/// Whether any thread of `pid` is in uninterruptible disk wait (`D`). Readable
/// for a non-dumpable process: `/proc/<pid>/task/<tid>/stat` is world-readable.
#[cfg(target_os = "linux")]
fn vmm_waits_on_io(pid: Pid) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    tasks.flatten().any(|task| {
        process::read_proc_text(task.path().join("stat"))
            .ok()
            .and_then(|stat| task_state(&stat))
            == Some('D')
    })
}

#[cfg(not(target_os = "linux"))]
fn vmm_waits_on_io(_pid: Pid) -> bool {
    false
}

/// The state letter of a `/proc/.../stat` line: the first field after the
/// command, which is parenthesized and may itself contain spaces or `)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn task_state(stat: &str) -> Option<char> {
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

fn agent_ready_timeout(is_cuda_clone: bool) -> Duration {
    if is_cuda_clone {
        CLONE_AGENT_READY_TIMEOUT
    } else {
        AGENT_READY_TIMEOUT
    }
}

// Re-use shared polling constants from process module.
use crate::process::FAST_POLL_INTERVAL;

/// How long a stop whose shutdown handshake failed waits for the VM to have
/// exited on its own before reporting it left alive for a retry.
/// Reduced from 5s - VMs typically exit within 100ms after shutdown signal.
const AGENT_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a VM whose guest acknowledged shutdown gets after SIGTERM before
/// SIGKILL. The VMM writes each disk image out on exit: the qcow2 metadata
/// that keeps the image consistent takes about a millisecond, but the fsync
/// that makes it durable against a host crash takes seconds on a large image
/// (4.8 s measured for 4 GiB of scattered new clusters), and SIGKILL would
/// cut it short. A VMM that exits sooner ends the wait sooner.
const VM_EXIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout when waiting for agent to stop.
const WAIT_FOR_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest a forced delete waits for a running guest's staged mounts to
/// synchronize before it gives up on them and deletes the machine anyway.
const FORCED_SYNC_LIMIT: Duration = Duration::from_secs(30);

/// How a manager opens a machine's disks.
///
/// Every command that merely reconnects, inspects, or stops a machine opens
/// it to observe: nothing on disk may change. Only a launch may create a
/// disk that does not exist yet, at the size the machine was created with,
/// or grow one to an explicitly requested size. The distinction is the
/// whole reason `machine status` on a never-started machine must not leave a
/// default-sized disk behind that a later start then keeps.
#[derive(Debug, Clone, Copy)]
enum DiskAccess {
    Observe,
    Launch {
        storage_gib: Option<u64>,
        overlay_gib: Option<u64>,
    },
}

fn open_storage_disk_for_manager(
    path: &Path,
    format: DiskFormat,
    access: DiskAccess,
) -> Result<StorageDisk> {
    match (format, access) {
        (DiskFormat::Qcow2, _) => StorageDisk::open_existing_with_format(path, format),
        (DiskFormat::Raw, DiskAccess::Observe) if path.exists() => {
            StorageDisk::open_existing_with_format(path, format)
        }
        (DiskFormat::Raw, DiskAccess::Observe) => Ok(StorageDisk::absent_at(path)),
        (
            DiskFormat::Raw,
            DiskAccess::Launch {
                storage_gib: None, ..
            },
        ) if path.exists() => StorageDisk::open_existing_with_format(path, format),
        (DiskFormat::Raw, DiskAccess::Launch { storage_gib, .. }) => {
            StorageDisk::open_or_overlay_at(
                path,
                storage_gib.unwrap_or(crate::storage::DEFAULT_STORAGE_SIZE_GIB),
            )
        }
    }
}

fn open_overlay_disk_for_manager(
    path: &Path,
    format: DiskFormat,
    access: DiskAccess,
) -> Result<OverlayDisk> {
    match (format, access) {
        (DiskFormat::Qcow2, _) => OverlayDisk::open_existing_with_format(path, format),
        (DiskFormat::Raw, DiskAccess::Observe) if path.exists() => {
            OverlayDisk::open_existing_with_format(path, format)
        }
        (DiskFormat::Raw, DiskAccess::Observe) => Ok(OverlayDisk::absent_at(path)),
        (
            DiskFormat::Raw,
            DiskAccess::Launch {
                overlay_gib: None, ..
            },
        ) if path.exists() => OverlayDisk::open_existing_with_format(path, format),
        (DiskFormat::Raw, DiskAccess::Launch { overlay_gib, .. }) => {
            OverlayDisk::open_or_overlay_at(
                path,
                overlay_gib.unwrap_or(crate::storage::DEFAULT_OVERLAY_SIZE_GIB),
            )
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn should_retry_kvm_enomem(cpus: u8, forkable: bool, fork_clone: bool) -> bool {
    cpus == 1 || forkable || fork_clone
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn should_delay_first_kvm_run(cpus: u8, cuda_clone: bool) -> bool {
    cpus == 1 || cuda_clone
}

#[cfg(unix)]
fn needs_managed_cuda_daemon(
    cuda: bool,
    fork_context: bool,
    shared_setting: Option<&str>,
    external_daemon: bool,
) -> bool {
    cuda && !external_daemon
        && match shared_setting {
            Some(value) => value == "1",
            None => fork_context,
        }
}

/// Running VM configuration persisted to disk so new CLI invocations
/// can restore the actual config of a detached VM.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct RunningVmConfig {
    /// Schema version for forward compatibility.
    #[serde(default = "RunningVmConfig::default_version")]
    version: u32,
    mounts: Vec<HostMount>,
    ports: Vec<PortMapping>,
    resources: VmResources,
    /// Whether the running VM was launched forkable (memfd-backed RAM). Persisted
    /// so a config-change restart can re-assert it: without this a routine
    /// reconfigure relaunches a forkable golden without memfd and silently breaks
    /// forking — the live VM loses forkability while the control DB still marks
    /// the machine forkable, so every later fork fails "no memfd-backed RAM".
    #[serde(default)]
    forkable: bool,
}

impl RunningVmConfig {
    const CURRENT_VERSION: u32 = 1;

    fn default_version() -> u32 {
        1
    }
}

/// Whether the in-memory VM config is trustworthy.
#[derive(Debug, Clone)]
enum ConfigState {
    /// Config was never populated (fresh manager, no reconnect yet).
    Unknown,
    /// Config was set during VM start or restored from disk on reconnect.
    Known,
    /// Config file was missing or corrupt on reconnect — cannot trust defaults.
    LoadFailed(String),
}

/// State of the agent VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    /// Agent is not running.
    Stopped,
    /// Agent is starting up.
    Starting,
    /// Agent is running and ready.
    Running,
    /// Agent is shutting down.
    Stopping,
}

impl std::fmt::Display for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentState::Stopped => write!(f, "stopped"),
            AgentState::Starting => write!(f, "starting"),
            AgentState::Running => write!(f, "running"),
            AgentState::Stopping => write!(f, "stopping"),
        }
    }
}

/// Get the Docker config directory path.
///
/// Checks DOCKER_CONFIG environment variable first, then falls back to ~/.docker/
pub fn docker_config_dir() -> Option<PathBuf> {
    // Check DOCKER_CONFIG env var first
    if let Ok(docker_config) = std::env::var("DOCKER_CONFIG") {
        let path = PathBuf::from(docker_config);
        if path.exists() {
            return Some(path);
        }
        tracing::debug!(
            path = %path.display(),
            "DOCKER_CONFIG path does not exist"
        );
    }

    // Fall back to ~/.docker/
    if let Some(home) = smolvm_paths::home_dir() {
        let docker_dir = home.join(".docker");
        if docker_dir.exists() {
            return Some(docker_dir);
        }
    }

    None
}

/// Create a HostMount for Docker config directory.
///
/// Returns Some(mount) if the Docker config directory exists,
/// None otherwise.
pub fn docker_config_mount() -> Option<HostMount> {
    let docker_dir = docker_config_dir()?;

    tracing::info!(
        path = %docker_dir.display(),
        "mounting Docker config directory"
    );

    // Mount to /root/.docker which is where crane looks by default
    // Use read-only mount to prevent modification
    Some(HostMount {
        source: docker_dir,
        target: PathBuf::from("/root/.docker"),
        read_only: true,
        staged: false,
        recorded_ownership: false,
        owner: None,
    })
}

/// Internal state shared between threads.
struct AgentInner {
    state: AgentState,
    /// Child process (if running).
    child: Option<ChildProcess>,
    /// Currently configured mounts.
    mounts: Vec<HostMount>,
    /// Currently configured port mappings.
    ports: Vec<PortMapping>,
    /// Currently configured VM resources.
    resources: VmResources,
    /// Whether the in-memory config is trustworthy.
    config_state: ConfigState,
    /// Whether the running VM was launched forkable (memfd-backed RAM). Tracked so
    /// a config-change restart preserves forkability instead of relaunching a
    /// forkable golden as a plain VM. Restored from disk on reconnect.
    forkable: bool,
    /// If true, the agent has been detached and should not be stopped on drop.
    detached: bool,
    /// True for the most recent launch via a fork snapshot. A clone resumes past
    /// boot and never (re)writes the `.smolvm-ready` marker, so `wait_for_ready`
    /// must detect readiness by pinging the restored agent instead. Set per-launch
    /// in `start_via_subprocess` from `LaunchFeatures.snapshot_dir` — this carries
    /// the flag without a process-global env var (unsafe in the multithreaded
    /// `serve` process where concurrent forks would race).
    is_clone: bool,
    /// True when the restored clone also remotes CUDA. CUDA pool clones resume
    /// an already-hot agent and use a shorter stuck-restore deadline.
    is_cuda_clone: bool,
    /// Held while the VM is running. Released on stop/Drop to allow other
    /// processes to start the VM. The kernel releases the lock automatically
    /// if the process crashes.
    #[cfg(unix)]
    vm_lock_handle: Option<std::fs::File>,
}

/// Get the data directory for a named VM.
///
/// Uses a fixed-length hash of the name as the directory name so the socket
/// path length is constant regardless of the name. This lets us support
/// arbitrary-length VM names portably across hosts — the kernel's
/// `sockaddr_un.sun_path` limit (~104 bytes) applies to the full socket
/// path, and a 16-char hash keeps that path bounded.
///
/// Layout: `<cache_dir>/smolvm/vms/<hash16>/`
///   - `<hash16>` = first 16 hex chars (8 bytes) of SHA-256 of the name
///   - A plaintext `name` file inside the directory records the original
///     name. This is load-bearing: [`ensure_vm_dir`] reads it to detect
///     hash collisions. External tooling can use it for debugging too.
///
/// **No legacy fallback, no migration**: smolvm is alpha. VMs created under
/// any older layout scheme are not readable by this version — users recreate
/// them. Dual-path support would silently expire VMs when their legacy
/// name-path exceeds the kernel socket budget, so we don't offer it.
pub fn vm_data_dir(name: &str) -> PathBuf {
    vm_cache_root().join(vm_dir_hash(name))
}

/// Whether the VM named `name` is running as a branch source: what its running
/// configuration (`agent.config.json` in its data directory, written at launch
/// and removed at stop) says. `None` when there is none to read: the machine is
/// not running, or an engine that predates the record started it.
pub fn running_forkable(name: &str) -> Option<bool> {
    forkable_in_running_config(&vm_data_dir(name).join("agent.config.json"))
}

fn forkable_in_running_config(path: &Path) -> Option<bool> {
    serde_json::from_slice::<RunningVmConfig>(&read_running_config(path).ok()?)
        .ok()
        .map(|config| config.forkable)
}

/// Most of a guest console log read at once: its tail. The engine's own
/// failure reporting reads this much, and so does the embedded runtime's
/// console accessor.
pub const MAX_CONSOLE_LOG_READ: u64 = 256 * 1024;

/// File name of the guest console log in a machine's data directory.
pub(crate) const CONSOLE_LOG_FILE: &str = "agent-console.log";

/// Path of the guest console log for the machine named `name`. The boot
/// process truncates it at each start, so it holds the current boot's output;
/// it appears when the machine first starts.
pub fn console_log_path(name: &str) -> PathBuf {
    vm_data_dir(name).join(CONSOLE_LOG_FILE)
}

/// Largest running configuration read back: mounts, ports and resources.
const MAX_RUNNING_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Read a running configuration from the machine's data directory, which the
/// machine's own user owns under per-VM uid isolation while the reader may be
/// root: never through a link, never blocking on a FIFO, never past
/// [`MAX_RUNNING_CONFIG_BYTES`].
fn read_running_config(path: &Path) -> std::io::Result<Vec<u8>> {
    let (dir, name) = split_file_path(path)?;
    crate::nofollow::read(dir, &[name], MAX_RUNNING_CONFIG_BYTES)
}

/// Replace a running configuration in the machine's data directory whole,
/// never writing through a link left there.
fn write_running_config(path: &Path, json: &[u8]) -> std::io::Result<()> {
    let (dir, name) = split_file_path(path)?;
    crate::nofollow::write_replacing(dir, &[name], json, 0o644)
}

fn split_file_path(path: &Path) -> std::io::Result<(&Path, &str)> {
    match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
        (Some(dir), Some(name)) => Ok((dir, name)),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

/// Whether `record`'s machine can be branched as it is now. A running machine is
/// what it was launched as: `machine start --branchable` on a machine created
/// without it makes a branch source that the record alone would deny, and the
/// record alone would promise a source of a machine that was started plain.
/// A machine that is not running is what its next ordinary start launches,
/// [`VmRecord::forkable_on_start`].
pub fn branchable_now(
    record: &crate::config::VmRecord,
    state: &crate::config::RecordState,
) -> bool {
    let running = (*state == crate::config::RecordState::Running)
        .then(|| running_forkable(&record.name))
        .flatten();
    branchable_from(record, running)
}

/// [`branchable_now`] with the running configuration's answer already read:
/// it decides for a running machine, the record for every other.
fn branchable_from(record: &crate::config::VmRecord, running_forkable: Option<bool>) -> bool {
    running_forkable.unwrap_or_else(|| record.forkable_on_start())
}

/// Reclaim CUDA transport state after a named VM process is confirmed dead.
///
/// Some teardown paths terminate a VMM directly because its guest agent is
/// unreachable and therefore never construct an [`AgentManager`] that can run
/// normal lifecycle cleanup. Keeping this name-based entry point next to
/// [`vm_data_dir`] makes those recovery paths clean the same exact directories.
#[doc(hidden)]
pub fn cleanup_dead_vm_runtime(name: &str) -> Result<()> {
    let db = crate::db::SmolvmDb::open()?;
    cleanup_dead_vm_runtime_in_db(name, &db)
}

pub(crate) fn cleanup_dead_vm_runtime_in_db(name: &str, db: &crate::db::SmolvmDb) -> Result<()> {
    cleanup_dead_vm_runtime_at(name, db, &vm_data_dir(name))
}

pub(crate) fn cleanup_dead_vm_runtime_at(
    name: &str,
    db: &crate::db::SmolvmDb,
    runtime: &Path,
) -> Result<()> {
    // What the VMM left running goes before anything of it is reclaimed.
    sweep_machine_leftovers(name, db, runtime);
    // Best effort, as it is for a running manager: the tmpfs ring's name is
    // predictable and lives in a directory every uid can write, and the
    // fallback ring is the machine's own to create. What cleanup refuses to
    // remove there must not decide a stop, or a deletion that removes the
    // machine's directory whole anyway.
    #[cfg(target_os = "linux")]
    if let Err(error) = launcher::cleanup_cuda_ring_dir(runtime) {
        tracing::warn!(%name, %error, "failed to clean CUDA ring directory");
    }

    if db.dependent_clones(name)?.is_empty() {
        crate::agent::fork::discard_retained_snapshots_at(db, name, &runtime.join("s"))?;
    }
    Ok(())
}

/// Kill what machine `name`'s VMM left behind, once that VMM is gone (its
/// stop, a forced stop, a pause, its own exit, its deletion) and before a new
/// one is launched for it: every process left in the machine's systemd scope,
/// and, under per-VM uid isolation, every process running as the machine's
/// uid when no other machine's VMM runs as it (a branch shares its source's
/// uid). A process a compromised VMM forked would otherwise outlive the
/// machine, keep its scope loaded so no later start or resume can adopt it,
/// and act as the machine's user against its next boot. The machine's uid is
/// its directory's owner, which only root sets
/// ([`process::machine_dir_untrusted_owner`]); whether another machine's VMM
/// runs as it is decided from the database's records, never a file the
/// machine writes. Best effort: a failure is logged.
pub(crate) fn sweep_machine_leftovers(name: &str, db: &crate::db::SmolvmDb, dir: &Path) {
    if let Some(left) = crate::systemd_scope::scope_process_count(name).filter(|&n| n > 0) {
        tracing::warn!(%name, processes = left, "killing processes left in the machine's scope after its VM exited");
        if let Err(error) = crate::systemd_scope::kill_scope(name) {
            tracing::warn!(%name, %error, "could not sweep the machine's scope");
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Some(uid) =
            process::machine_dir_untrusted_owner(dir).filter(|&uid| process::is_vm_uid(uid))
        else {
            return;
        };
        let shared = match db.list_vms() {
            Ok(records) => records.iter().any(|(other, record)| {
                other != name
                    && record.pid.is_some_and(|pid| {
                        process::is_our_process(pid, record.pid_start_time)
                            && process::runs_only_as(pid, uid)
                    })
            }),
            // unknown: leave the uid's processes alone rather than risk a live sibling
            Err(error) => {
                tracing::warn!(%name, %error, "could not list machines to sweep the machine's uid");
                true
            }
        };
        // a VMM launched as the uid and still running, or still booting before
        // the database names it, holds the uid too
        if let Err(error) = process::sweep_vm_uid(&vm_uid_registry_dir(), uid, || shared) {
            tracing::warn!(%name, uid, %error, "could not sweep processes left running as the machine's uid")
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (db, dir);
}

/// When `source` is a node volume (a directory directly under the node's
/// volumes base), make it and everything in it `uid`'s, mode 0700 at its
/// root, so only the machine it is attached to can reach it. A volume already
/// handed to `uid` is left as it is.
#[cfg(target_os = "linux")]
fn give_node_volume(source: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(base) = crate::api::handlers::volumes::volumes_base().canonicalize() else {
        return Ok(());
    };
    let Ok(volume) = source.canonicalize() else {
        return Ok(());
    };
    if volume.parent() != Some(base.as_path()) {
        return Ok(());
    }
    let metadata = std::fs::symlink_metadata(&volume)
        .map_err(|e| Error::agent("hand node volume to the machine", e.to_string()))?;
    if !metadata.is_dir() {
        return Ok(());
    }
    if metadata.uid() != uid {
        crate::process::chown_tree_except(&volume, uid, gid, &[])
            .map_err(|e| Error::agent("hand node volume to the machine", e.to_string()))?;
    }
    if metadata.mode() & 0o777 != 0o700 {
        std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::agent("hand node volume to the machine", e.to_string()))?;
    }
    Ok(())
}

/// Hand a machine's data directory `dir` to the uid its VMM drops to.
///
/// Kept from that uid: the read-only restore input and the name kept for it
/// after the boot, which are the RAM image every restore of the checkpoint
/// shares; the host's own ssh identity for the machine (host and client keys
/// only this host uses; it refuses them once they belong to anyone else); and
/// the shared-pack pointer, which says whose pack root mounts into the machine
/// and is followed only as a file this process kept. One an earlier engine
/// published gets the kept mode before the first handover, while the directory
/// is still this process's own.
fn hand_over_vm_dir(dir: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    let pack_pointer = dir.join(SHARED_PACK_POINTER);
    #[cfg(target_os = "linux")]
    crate::nofollow::keep_file(&pack_pointer);
    process::chown_tree_except(
        dir,
        uid,
        gid,
        &[
            &dir.join(crate::portable_checkpoint::READONLY_INPUT_DIR),
            &dir.join(crate::portable_checkpoint::RESUMED_BASE_DIR),
            &dir.join("ssh"),
            &pack_pointer,
        ],
    )
}

/// Hand a machine's `ssh/` (the host's own ssh identity for it) back to this
/// process's user when an earlier engine gave it to the machine's uid, walked
/// without following a link and through the held machine directory.
#[cfg(target_os = "linux")]
fn reclaim_ssh_dir(dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(machine) = crate::nofollow::pin_dir(dir, &[], false) else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(machine.join("ssh")) else {
        return;
    };
    // SAFETY: geteuid and getegid have no preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if !meta.is_dir() || meta.uid() == uid {
        return;
    }
    match process::chown_tree(&machine.join("ssh"), uid, gid) {
        Ok(()) => {
            tracing::info!(dir = %dir.display(), "took the machine's ssh identity back from its uid")
        }
        Err(error) => {
            tracing::warn!(dir = %dir.display(), %error, "could not take the machine's ssh identity back from its uid")
        }
    }
}

/// Refuse to boot over a packed-layers directory `layers` inside the machine's
/// data directory `dir` unless every name below `dir` on the way to it, and
/// `layers` itself, is a directory and not a link.
///
/// The boot grants `layers` to the VMM (Landlock) and shares it with the
/// guest, both by name, and under per-VM uid isolation everything in `dir`
/// belongs to the VMM's user. A process escaped from the machine could leave a
/// link at `pack` or `pack/layers`, and the next VMM and its guest would be
/// handed the directory the link names. A start extracts the pack again when
/// it finds `layers` linked ([`launcher::LaunchFeatures::with_packed_layers`]),
/// but it looks before what the previous VMM left running is swept, and a
/// relaunch that re-attaches the layers (`rewire_packed_layers_if_extracted`)
/// only reads the marker. So this is checked at launch, once the previous VMM
/// is gone and nothing of the machine's user is left to swap the directory
/// afterwards. A missing directory is left for the boot to report, and one
/// outside `dir` (the shared store, a local image) is not the machine's to
/// change.
#[cfg(target_os = "linux")]
fn refuse_linked_layers_dir(dir: &Path, layers: &Path) -> Result<()> {
    let Ok(below) = layers.strip_prefix(dir) else {
        return Ok(());
    };
    let reached = below
        .iter()
        .map(|name| name.to_str())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
        .and_then(|names| crate::nofollow::pin_dir(dir, &names, false));
    match reached {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::agent(
            "start machine",
            format!(
                "packed layers directory {} is not a directory of this machine's own \
                 (a link in its place is refused): {e}\nStart the machine again; if this \
                 persists, re-create it from the bundle.",
                layers.display()
            ),
        )),
    }
}

/// Node-shared, content-addressed pack store: `<vm_cache_root>/_shared`. Each
/// build-constant pack is extracted here once per node under `<checksum>/`
/// (root-owned, read-only) and presented to every machine via a per-VM idmapped
/// bind mount — instead of a private per-machine extraction + chown. The `_`
/// prefix cannot collide with a 16-hex [`vm_dir_hash`], so it sits safely beside
/// the per-machine data dirs on the same filesystem.
pub fn shared_pack_cache_root() -> PathBuf {
    #[cfg(test)]
    if let Some(root) = TEST_SHARED_PACK_ROOT.with(|root| root.borrow().clone()) {
        return root;
    }
    vm_cache_root().join("_shared")
}

#[cfg(test)]
thread_local! {
    /// A test's own shared pack root, so pointer fixtures need not live in the
    /// real cache.
    pub(crate) static TEST_SHARED_PACK_ROOT: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Actual host disk consumed by a machine's data dir, in MiB. Sums *real blocks*
/// (`st_blocks × 512`), not apparent file lengths — the disk images are sparse, so
/// a 20 GiB image that the guest has barely written to consumes only a few MiB.
/// This is the gauge the control integrates over time for active-disk billing.
/// `None` if the dir can't be read (machine gone / not yet created).
///
/// The directory belongs to the machine's own user under per-VM uid
/// isolation, so it is walked as [`crate::nofollow::tree_blocks`] does: a
/// directory swapped for a link is counted as the link, never entered, and
/// the walk ends at that function's limits. The caller does not walk it
/// itself: the figure is a [`DiskSampleCache`] sample, `None` as well while a
/// directory never measured is still being walked.
#[cfg(target_os = "linux")]
pub fn disk_used_mb(name: &str) -> Option<u64> {
    static SAMPLES: DiskSampleCache = DiskSampleCache::new();
    let dir = vm_data_dir(name);
    if !dir.exists() {
        return None;
    }
    let walked = dir.clone();
    SAMPLES.sample(&dir, Instant::now(), move || {
        crate::nofollow::tree_blocks(&walked) / (1024 * 1024)
    })
}

/// How long a machine's measured disk use is served before its directory is
/// walked again. The control plane integrates the gauge over minutes-long
/// intervals, so a sample up to this old is an accurate enough one.
#[cfg(target_os = "linux")]
const DISK_SAMPLE_TTL: Duration = Duration::from_secs(30);
/// How long a caller waits for a walk before it is answered with the sample
/// before it. A directory of disks, logs and sockets is walked well within
/// this; one that also holds an unpacked image may not be, and its figure is
/// then one walk behind.
#[cfg(target_os = "linux")]
const DISK_SAMPLE_WAIT: Duration = Duration::from_millis(100);
/// A sample not renewed for this long belongs to a machine that is gone.
#[cfg(target_os = "linux")]
const DISK_SAMPLE_EVICT_AFTER: Duration = Duration::from_secs(600);

/// The disk use of one machine directory as last measured.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct DiskSample {
    /// The last measurement, and when its walk ended.
    measured: Option<(u64, Instant)>,
    /// A walk of the directory is under way.
    walking: bool,
}

/// Disk use per machine directory, measured off the request that asks for it.
/// The machine list maps every machine through [`disk_used_mb`], and a
/// machine's directory holds as many names as its VMM cares to make there, so
/// a walk costs what the machine decides: run by each request, one machine
/// made the list as slow as it liked for every caller, and each request
/// abandoned meanwhile left one more walk running. Here a directory is walked
/// by one thread of its own at a time and at most once per
/// [`DISK_SAMPLE_TTL`], and a caller waits for that thread no longer than
/// [`DISK_SAMPLE_WAIT`]: past it the sample before is served, and a directory
/// never measured reports none.
#[cfg(target_os = "linux")]
struct DiskSampleCache {
    samples: Mutex<std::collections::BTreeMap<PathBuf, DiskSample>>,
    walked: parking_lot::Condvar,
}

#[cfg(target_os = "linux")]
impl DiskSampleCache {
    const fn new() -> Self {
        Self {
            samples: Mutex::new(std::collections::BTreeMap::new()),
            walked: parking_lot::Condvar::new(),
        }
    }

    /// The sample for `dir`, starting `walk` on a thread of its own when the
    /// cached one is missing or older than the TTL and no walk of `dir` is
    /// running yet.
    fn sample(
        &'static self,
        dir: &Path,
        now: Instant,
        walk: impl FnOnce() -> u64 + Send + 'static,
    ) -> Option<u64> {
        let mut samples = self.samples.lock();
        let sample = samples.entry(dir.to_path_buf()).or_default();
        if let Some((used, at)) = sample.measured {
            if now.saturating_duration_since(at) < DISK_SAMPLE_TTL {
                return Some(used);
            }
        }
        if !sample.walking {
            sample.walking = true;
            let walked = dir.to_path_buf();
            let spawned = std::thread::Builder::new()
                .name("disk-use-walk".into())
                .spawn(move || {
                    let used = walk();
                    let ended = Instant::now();
                    let mut samples = self.samples.lock();
                    samples.retain(|_, sample| {
                        sample.walking
                            || sample.measured.is_some_and(|(_, at)| {
                                ended.saturating_duration_since(at) < DISK_SAMPLE_EVICT_AFTER
                            })
                    });
                    samples.insert(
                        walked,
                        DiskSample {
                            measured: Some((used, ended)),
                            walking: false,
                        },
                    );
                    self.walked.notify_all();
                });
            if let Err(error) = spawned {
                sample.walking = false;
                tracing::warn!(%error, dir = %dir.display(), "could not start disk use walk");
            }
        }
        self.walked.wait_while_for(
            &mut samples,
            |samples| samples.get(dir).is_some_and(|sample| sample.walking),
            DISK_SAMPLE_WAIT,
        );
        samples
            .get(dir)
            .and_then(|sample| sample.measured)
            .map(|(used, _)| used)
    }
}

/// macOS host has no VMs (dev stub) — no disk to measure.
#[cfg(not(target_os = "linux"))]
pub fn disk_used_mb(_name: &str) -> Option<u64> {
    None
}

/// Resolve the on-disk image for a `.raw` disk filename in `dir`. A fork clone
/// has a `.qcow2` copy-on-write overlay in place of the raw disk, so prefer that
/// when present; otherwise fall back to the raw disk. The file on disk is the
/// single source of truth for the format (no format is stored in the record).
pub fn resolve_disk_image(dir: &Path, raw_filename: &str) -> (PathBuf, DiskFormat) {
    let qcow2 = dir.join(Path::new(raw_filename).with_extension("qcow2"));
    // The name itself, not what a link there names: the disk is opened
    // without following one ([`crate::disk_grants`]).
    if std::fs::symlink_metadata(&qcow2).is_ok() {
        (qcow2, DiskFormat::Qcow2)
    } else {
        (dir.join(raw_filename), DiskFormat::Raw)
    }
}

/// Per-machine extraction directory for a `.smolmachine` bundle's OCI layers.
///
/// Unlike the shared content-addressed pack cache (`smolvm-pack/<checksum>`),
/// this lives *under* the machine's own [`vm_data_dir`], which means:
/// - it is reclaimed for free when the data dir is removed on delete;
/// - it is outside `pack prune`'s scope (never reaped while the machine exists);
/// - the macOS case-sensitive volume is owned by this machine and any fork
///   children linking to it. Stop/delete detach it once those references are
///   removed; standalone process-lease orphan sweeping never reclaims it.
///
/// The subdir is `pack` (deliberately not `layers`) so it cannot collide with
/// the `layers/` subtree that `extract_sidecar` creates *inside* this directory.
pub fn machine_layers_cache_dir(name: &str) -> PathBuf {
    vm_data_dir(name).join("pack")
}

/// A pristine clone of the most recently restored checkpoint, kept so the
/// next restore only writes the chunks that differ from it.
pub fn restore_base_dir() -> PathBuf {
    vm_cache_root().join("_restore-base")
}

/// Filename of the shared-pack pointer dropped beside a machine's
/// [`machine_layers_cache_dir`] when create extracted the pack into the node's
/// shared content-addressed store (`_shared/<checksum>`) instead of a private
/// per-machine copy. Its contents are the absolute path of that shared copy.
pub const SHARED_PACK_POINTER: &str = ".pack-shared";

/// Path of the shared-pack pointer for a machine, given its layers cache dir
/// (`<vm_data_dir>/pack`). The pointer sits in the parent (`<vm_data_dir>`) so it
/// is not shadowed when the `pack` mountpoint is idmap-bound at boot.
pub fn shared_pack_pointer_path(layers_cache_dir: &std::path::Path) -> PathBuf {
    layers_cache_dir
        .parent()
        .unwrap_or(layers_cache_dir)
        .join(SHARED_PACK_POINTER)
}

/// Read the shared-pack pointer for a machine, returning the shared copy's path
/// iff the pointer exists and names an existing directory. A stale pointer (the
/// shared copy was evicted) reads as `None`, so callers fall back to the
/// per-machine extraction path.
///
/// The pointer sits in the machine's directory, which its VMM's uid owns, and
/// root mounts what it names into the machine. So only a regular file naming a
/// real shared extraction (an 8-hex checksum directory directly under the
/// shared pack root) is followed; anything else reads as no pointer.
///
/// Every other machine's pack is such an extraction too, so the pointer must
/// also be the one smolvm published: a file this process keeps to itself
/// ([`read_kept_file`](crate::nofollow::read_kept_file)), which the uid drop
/// never hands to the machine's user. Any other file at its name, which that
/// user could have written or moved there, reads as no pointer.
pub fn read_shared_pack_pointer(layers_cache_dir: &std::path::Path) -> Option<PathBuf> {
    read_shared_pack_pointer_in(layers_cache_dir, &shared_pack_cache_root())
}

fn read_shared_pack_pointer_in(
    layers_cache_dir: &std::path::Path,
    shared_root: &std::path::Path,
) -> Option<PathBuf> {
    let pointer = shared_pack_pointer_path(layers_cache_dir);
    let raw = match crate::nofollow::read_kept_file(&pointer, 4096) {
        Ok(raw) => String::from_utf8(raw).ok()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(pointer = %pointer.display(), %error, "shared pack pointer is not a small regular file smolvm published; ignoring it");
            return None;
        }
    };
    let named = PathBuf::from(raw.trim());
    let target = std::fs::symlink_metadata(&named).ok()?;
    let shared = named.canonicalize().ok()?;
    let root = shared_root.canonicalize().ok()?;
    let valid_name = shared
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.len() == 8
                && name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !named.is_absolute()
        || !target.file_type().is_dir()
        || shared.parent() != Some(root.as_path())
        || !valid_name
    {
        tracing::warn!(pointer = %pointer.display(), named = %named.display(), "shared pack pointer names no shared extraction; ignoring it");
        return None;
    }
    Some(shared)
}

/// Per-VM egress telemetry file: `<vm_data_dir>/egress`. The launcher (running
/// in the VM subprocess) periodically writes the NIC's cumulative egress byte
/// count here; serve (the parent) reads it when building `MachineInfo`, so
/// egress reaches the node API through the same per-VM dir that already bridges
/// sockets and console between the two processes. Resolved from the name on both
/// sides, so no path needs to be threaded across the process boundary.
pub fn egress_telemetry_file(name: &str) -> PathBuf {
    vm_data_dir(name).join(EGRESS_TELEMETRY_FILE)
}

/// Per-VM open-flow summary file: `<vm_data_dir>/egress-flows`. The VM
/// subprocess rewrites it (temp file + rename) from the network stack's flow
/// table; serve reads it when building `MachineInfo`. Resolved from the name on
/// both sides of the process boundary, like [`egress_telemetry_file`].
pub fn egress_flows_file(name: &str) -> PathBuf {
    vm_data_dir(name).join(EGRESS_FLOWS_FILE)
}

/// File name of the per-VM open-flow summary inside the VM data dir.
pub const EGRESS_FLOWS_FILE: &str = "egress-flows";

/// File name of [`egress_telemetry_file`] inside the per-VM dir.
pub const EGRESS_TELEMETRY_FILE: &str = "egress";

/// Per-VM egress denial audit log: `<vm_data_dir>/egress-denials.log`. The
/// virtio-net runtime appends one line per denied connect/sendto/resolve
/// (append mode, so prior boots survive; rotated once past 8 MiB). Dedicated
/// so ordinary connection chatter in the boot log can never evict an audit
/// event. Resolved from the name on both sides of the process boundary, like
/// [`egress_telemetry_file`].
pub fn egress_denials_log_file(name: &str) -> PathBuf {
    vm_data_dir(name).join(smolvm_network::EGRESS_DENIALS_LOG)
}

/// The CIDRs a running machine allows under `record`: its stored ones and each
/// host written as an address. A record keeps only the host names (#2487), and
/// the guest never looks such a host up through the gateway, so no learned
/// answer would ever admit it. A name is not resolved here: that would block
/// on DNS, and an answer taken as a CIDR could re-open the host's loopback,
/// which a learned answer cannot; the guest's own lookups admit it.
fn live_allowed_cidrs(record: &crate::config::VmRecord) -> Vec<String> {
    let mut cidrs = record.allowed_cidrs.clone().unwrap_or_default();
    for entry in record.dns_filter_hosts.iter().flatten() {
        let address = smolvm_protocol::host_pattern::static_resolution_host(entry)
            .and_then(|host| host.parse::<std::net::IpAddr>().ok());
        if let Some(address) = address {
            cidrs.push(ipnet::IpNet::from(address).to_string());
        }
    }
    cidrs
}

/// Replace a running machine's allow list with `record`'s, through the egress
/// control socket its network runtime serves. With `with_rules`, the message
/// also carries a `rules <json>` line that replaces the runtime's whole ordered
/// rule list with `record.egress_rules` (deny rules included; the runtime keeps
/// its `--allow-private` exceptions); without it the rules stay as they are.
/// Returns once the runtime has the new policy in force.
pub fn apply_live_egress_policy(
    name: &str,
    record: &crate::config::VmRecord,
    with_rules: bool,
) -> Result<()> {
    let mut rendered = smolvm_network::egress::render_live_policy(
        &live_allowed_cidrs(record),
        record.dns_filter_hosts.as_deref().unwrap_or(&[]),
    );
    if with_rules {
        let rules = smolvm_network::egress::render_live_rules(&record.egress_rules)
            .map_err(|reason| Error::config("egress policy", reason))?;
        rendered.push_str(&rules);
    }
    send_live_change(name, smolvm_network::EGRESS_SOCKET, &rendered).map_err(|reason| {
        let reason = live_egress_refusal(reason, with_rules);
        Error::config(
            "egress policy",
            format!("could not change machine '{name}''s allow list while it runs: {reason}"),
        )
    })
}

/// How long a change to a running machine's allow list waits for another one:
/// a change holds the lock for a record write and a socket round trip, so a
/// holder past this is stuck. The lock file is in the machine's directory,
/// where its VMM can take it too, and a caller (an API handler among them)
/// must not wait on it forever.
const LIVE_EGRESS_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Take the lock a change to running machine `name`'s allow list holds, so
/// changes from the CLI and from a server apply one at a time. Waits up to
/// `LIVE_EGRESS_LOCK_TIMEOUT` for whoever holds it, then fails with a
/// conflict; async code calls this on a blocking thread.
pub fn lock_live_egress(name: &str) -> Result<std::fs::File> {
    lock_live_egress_at(
        &vm_data_dir(name).join("egress-update.lock"),
        name,
        LIVE_EGRESS_LOCK_TIMEOUT,
    )
}

fn lock_live_egress_at(path: &Path, name: &str, timeout: Duration) -> Result<std::fs::File> {
    let fail = |error: std::io::Error| Error::agent("egress update lock", error.to_string());
    // In the machine's directory, which its VMM may own: never created or
    // opened through a link left at the name, and never waited on without
    // limit, since that VMM can keep it locked.
    let file = crate::nofollow::lock_file(path).map_err(fail)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(Error::agent_conflict(
                    "egress update lock",
                    format!(
                        "another change to machine '{name}''s allow list has held it for over {}s; \
                         try again once it finishes, or stop the machine to change its egress",
                        timeout.as_secs_f32()
                    ),
                ))
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(fail(error)),
        }
    }
}

fn live_egress_refusal(reason: String, with_rules: bool) -> String {
    if with_rules && reason.contains("expected `cidr <range>` or `host <name>`") {
        return format!(
            "{reason}; this machine was started before live UDP allow changes were supported and needs a restart"
        );
    }
    reason
}

/// Publish exactly `ports` on a running machine through the ports control
/// socket its network runtime serves. Returns once the listeners match.
pub fn apply_live_published_ports(name: &str, ports: &[(u16, u16)]) -> Result<()> {
    // A replace names the whole set, so it keeps the ports this run picked
    // itself: they are not in `ports`, which holds the configured ones.
    let allocated = crate::db::SmolvmDb::open()?
        .get_vm(name)?
        .map(|record| record.live_allocated_ports())
        .unwrap_or_default();
    let mappings = published_set(ports, &allocated);
    let rendered = smolvm_network::render_port_mappings(&mappings);
    send_live_change(name, smolvm_network::PORTS_SOCKET, &rendered).map_err(|reason| {
        Error::config(
            "published ports",
            format!("could not change machine '{name}''s published ports while it runs: {reason}"),
        )
    })
}

/// The whole TCP set a running machine publishes: its configured `ports`, then
/// the `allocated` ones its run picked that the configured set does not already
/// name by host port.
fn published_set(
    ports: &[(u16, u16)],
    allocated: &[(u16, u16)],
) -> Vec<smolvm_network::PortMapping> {
    let mut mappings: Vec<smolvm_network::PortMapping> = ports
        .iter()
        .map(|&(host, guest)| smolvm_network::PortMapping::new(host, guest))
        .collect();
    for &(host, guest) in allocated {
        if !mappings.iter().any(|mapping| mapping.host == host) {
            mappings.push(smolvm_network::PortMapping::new(host, guest));
        }
    }
    mappings
}

/// The CAs a guest booting with credential bindings is to trust ([`AgentManager::settle_credential_trust`]).
struct CredentialTrust {
    ca_dir: PathBuf,
    ca_owner: String,
    policy: crate::credentials::CredentialPolicy,
}

/// Connect to machine `name`'s own guest agent through its checked socket ([`connect_machine_socket`]): a CA bundle
/// is for this machine's guest only.
fn connect_machine_agent(name: &str) -> Result<crate::agent::AgentClient> {
    let socket = AgentManager::for_vm(name).and_then(|manager| {
        manager
            .vsock_socket()
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| Error::agent("credential trust", "agent socket has no name"))
    })?;
    connect_machine_socket(name, &socket, Duration::from_secs(30))
        .map_err(|e| Error::agent("connect to agent", e))
        .and_then(crate::agent::AgentClient::over_connected)
}

/// Hand a running machine its new credential bindings ([`crate::credentials::hand_over_binding_change`]), with the
/// host source of each binding this host's operator defined in `sources`: from its next request an added binding is
/// substituted and a removed one is not. The guest trusts every CA the interceptor may sign a new host with before the
/// interceptor takes the bindings; a guest whose agent cannot take that still has removed bindings revoked at once,
/// and the bindings it cannot trust yet apply from its next start.
pub fn apply_live_credential_bindings(
    name: &str,
    change: &crate::credentials::BindingChange,
    sources: &std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
) -> Result<crate::credentials::HandedOver> {
    crate::credentials::hand_over_binding_change(
        name,
        change,
        crate::credentials::recorded_guest_trust(name).as_deref(),
        |bundle| connect_machine_agent(name)?.push_credential_trust(bundle),
        |policy, placeholders| {
            let request =
                crate::credentials::live_bindings_request_for(policy, placeholders, sources);
            send_live_change(name, crate::credentials::CREDENTIALS_SOCKET, &request).map_err(
                |reason| {
                    // a boot process from before bindings carried their sources refuses the request and keeps its
                    // bindings
                    let reason = if reason == "malformed request" {
                        "it was started by an older smolvm, which keeps the bindings it booted with until it restarts"
                            .to_string()
                    } else {
                        reason
                    };
                    Error::config(
                        "credentials",
                        format!(
                            "could not hand machine '{name}' its new credential bindings while it runs: {reason}; \
                             they are saved and apply from its next start"
                        ),
                    )
                },
            )
        },
    )
}

/// Hand running machine `name` new values for its credential bindings, by
/// binding name: its next request to a bound host uses them.
pub fn apply_live_credential_values(
    name: &str,
    values: &std::collections::BTreeMap<String, zeroize::Zeroizing<String>>,
) -> Result<()> {
    let values: std::collections::BTreeMap<&str, &str> = values
        .iter()
        .map(|(binding, value)| (binding.as_str(), value.as_str()))
        .collect();
    let request = zeroize::Zeroizing::new(serde_json::json!({ "values": values }).to_string());
    send_live_change(name, crate::credentials::CREDENTIALS_SOCKET, &request).map_err(|reason| {
        Error::config(
            "credentials",
            format!(
                "could not hand machine '{name}' its new credential values while it runs: {reason}"
            ),
        )
    })
}

fn send_live_change(name: &str, socket: &str, rendered: &str) -> std::result::Result<(), String> {
    let reply = send_live_request(name, socket, rendered)?;
    match reply.trim() {
        "ok" => Ok(()),
        other => Err(other.strip_prefix("error: ").unwrap_or(other).to_string()),
    }
}

pub(crate) fn allocate_live_port(name: &str, guest: u16) -> Result<u16> {
    let reply = send_live_request(
        name,
        smolvm_network::PORTS_SOCKET,
        &format!("allocate {guest}\n"),
    )
    .map_err(|reason| Error::config("atomic port publication", reason))?;
    let mapping = reply
        .trim()
        .strip_prefix("ok ")
        .and_then(|ports| ports.split_once(':'))
        .and_then(|(host, returned_guest)| {
            Some((
                host.parse::<u16>().ok()?,
                returned_guest.parse::<u16>().ok()?,
            ))
        })
        .filter(|(host, returned_guest)| *host != 0 && *returned_guest == guest)
        .ok_or_else(|| {
            Error::config(
                "atomic port publication",
                "machine does not support atomic port allocation",
            )
        })?;
    Ok(mapping.0)
}

/// The longest reply read from a live-change socket: `ok`, `ok <host>:<guest>`
/// or one `error: <reason>` line.
const MAX_LIVE_REPLY: usize = 64 * 1024;
/// How long a live-change socket has to take a request and answer it.
const LIVE_CHANGE_TIMEOUT: Duration = Duration::from_secs(5);

fn send_live_request(
    name: &str,
    socket: &str,
    rendered: &str,
) -> std::result::Result<String, String> {
    let stream = connect_machine_socket(name, socket, Duration::from_secs(2))?;
    exchange_live_request(stream, rendered, LIVE_CHANGE_TIMEOUT)
}

/// Send `rendered` on `stream` and return what its peer answers before it
/// closes. The peer is the machine's boot process, which under per-VM uid
/// isolation may be the machine's own user: its reply is the machine's input,
/// like the rest of its directory. It may answer without end, a byte at a
/// time, or never read what it is sent, so the reply is capped at
/// [`MAX_LIVE_REPLY`] and the exchange has one deadline `timeout` ahead: no
/// read or write starts past it, and none waits longer than `timeout`.
fn exchange_live_request(
    mut stream: crate::platform::uds::UdsStream,
    rendered: &str,
    timeout: Duration,
) -> std::result::Result<String, String> {
    use std::io::{ErrorKind, Read, Write};
    // A piece at a time: the write timeout starts again for each buffer the
    // kernel fills, so one write of a long request could wait it out many times.
    const PIECE: usize = 16 * 1024;
    let deadline = Instant::now() + timeout;
    let timed_out = || format!("no reply within {} s", timeout.as_secs());
    let failed = |e: std::io::Error| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => timed_out(),
        _ => e.to_string(),
    };
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;
    for piece in rendered.as_bytes().chunks(PIECE) {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        stream.write_all(piece).map_err(failed)?;
    }
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        match stream.read(&mut buffer) {
            Ok(0) => return String::from_utf8(reply).map_err(|_| "reply is not UTF-8".into()),
            Ok(read) if read > MAX_LIVE_REPLY - reply.len() => {
                return Err("reply exceeds byte limit".into())
            }
            Ok(read) => reply.extend_from_slice(&buffer[..read]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(failed(e)),
        }
    }
}

/// Connect to socket `socket` in machine `name`'s directory, refusing what is
/// not the machine's own ([`connect_socket_in`]). What is sent over these
/// sockets (credential values, trust bundles) is for that machine only.
pub(crate) fn connect_machine_socket(
    name: &str,
    socket: &str,
    timeout: Duration,
) -> std::result::Result<crate::platform::uds::UdsStream, String> {
    connect_socket_in(&vm_data_dir(name), socket, timeout).map_err(|refusal| match refusal {
        SocketRefusal::Unreachable(e) => {
            format!("{e}; a machine started before live changes were supported needs a restart")
        }
        #[cfg(unix)]
        SocketRefusal::Refused(reason) => reason,
    })
}

/// Why [`connect_socket_in`] did not connect.
#[derive(Debug)]
pub(crate) enum SocketRefusal {
    /// Nothing serves the socket: it is missing, or nothing listens on it.
    Unreachable(std::io::Error),
    /// Something is there, but it is not the directory's own socket: a link,
    /// a second name for a socket elsewhere, or a socket another user serves.
    #[cfg(unix)]
    Refused(String),
}

impl std::fmt::Display for SocketRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocketRefusal::Unreachable(e) => write!(f, "{e}"),
            #[cfg(unix)]
            SocketRefusal::Refused(reason) => write!(f, "{reason}"),
        }
    }
}

/// Connect to socket `socket` in directory `dir` (a machine's directory, its
/// trusted path), refusing what is not the directory's own. The directory
/// belongs to the machine's user under per-VM uid isolation, and a process
/// running as that user could leave a link to another machine's socket at the
/// name, so the socket must be one under its own single name there, owned and
/// served by the directory's owner, this user or root
/// ([`crate::nofollow::socket`], [`peer_may_serve`]). On Linux the connect goes
/// to the very inode checked, through `/proc/self/fd` (which also keeps a long
/// path within `sun_path`). On macOS the listener's bound path must be the
/// machine's own; a long path bound through a temporary alias since removed is
/// instead checked to name the same socket file after connecting as before.
/// Every connection to a machine's guest agent goes through here
/// ([`crate::agent::AgentClient`]), as do its live-change sockets.
pub(crate) fn connect_socket_in(
    dir: &Path,
    socket: &str,
    timeout: Duration,
) -> std::result::Result<crate::platform::uds::UdsStream, SocketRefusal> {
    let path = dir.join(socket);
    #[cfg(unix)]
    {
        let refused =
            |e: std::io::Error| SocketRefusal::Refused(format!("{}: {e}", path.display()));
        let found = match crate::nofollow::socket(dir, socket) {
            Ok(found) => found,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SocketRefusal::Unreachable(e))
            }
            Err(e) => return Err(refused(e)),
        };
        let pinned = found.pinned_path();
        let stream = crate::platform::uds::UdsStream::connect_timeout(
            pinned.as_deref().unwrap_or(&path),
            timeout,
        )
        .map_err(SocketRefusal::Unreachable)?;
        let peer = stream.peer_uid().map_err(refused)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if !peer_may_serve(peer, found.dir_owner, me) {
            return Err(SocketRefusal::Refused(format!(
                "{} is served by uid {peer}, not by the machine's own process (uid {})",
                path.display(),
                found.dir_owner
            )));
        }
        if pinned.is_none() {
            match stream.peer_path().map_err(refused)? {
                Some(bound) if same_socket_place(&bound, &path) => {}
                Some(bound)
                    if bound.file_name() == path.file_name()
                        && bound.parent().is_some_and(|alias| !alias.exists()) =>
                {
                    let again = crate::nofollow::socket(dir, socket).map_err(refused)?;
                    if again.id != found.id {
                        return Err(SocketRefusal::Refused(format!(
                            "{} changed while connecting",
                            path.display()
                        )));
                    }
                }
                bound => {
                    return Err(SocketRefusal::Refused(format!(
                        "{} reached a socket bound at {}, not the machine's own",
                        path.display(),
                        bound.map_or("no path".into(), |b| b.display().to_string())
                    )))
                }
            }
        }
        Ok(stream)
    }
    #[cfg(not(unix))]
    crate::platform::uds::UdsStream::connect_timeout(&path, timeout)
        .map_err(SocketRefusal::Unreachable)
}

/// Whether a socket bound at `bound` is the one at `ours`: the same name in
/// the same directory, the directories compared by device and inode so a
/// differently spelled path (a linked home or cache directory) still matches.
/// Never by the socket file itself: a link to another machine's socket shares
/// its inode.
#[cfg(unix)]
fn same_socket_place(bound: &Path, ours: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if bound == ours {
        return true;
    }
    let dir_id = |path: &Path| {
        let meta = std::fs::metadata(path.parent()?).ok()?;
        Some((meta.dev(), meta.ino()))
    };
    bound.file_name().is_some()
        && bound.file_name() == ours.file_name()
        && dir_id(bound).is_some()
        && dir_id(bound) == dir_id(ours)
}

/// Whether a process running as `peer` may answer for a machine whose data
/// directory `owner` owns, asked by a process running as `me`, once the
/// socket it serves is known to be bound at the machine's own path: the
/// machine's own user, or one at least as trusted as the asker (itself, or
/// root). A boot process run without the per-VM uid drop keeps the host's
/// user while its directory may still belong to the uid an earlier boot
/// dropped to. Any other user is another machine's.
#[cfg(unix)]
fn peer_may_serve(peer: u32, owner: u32, me: u32) -> bool {
    peer == owner || peer == me || peer == 0
}

/// One egress denial observed by the VMM: the policy refused a guest's
/// connect or sendto toward `dest`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct EgressDenial {
    /// Denial time as logged by the VMM (RFC 3339, microsecond precision), or
    /// empty when the line carried no parseable timestamp.
    pub timestamp: String,
    /// The refused operation: `connect` (TCP) or `sendto` (UDP).
    pub operation: String,
    /// The destination the guest tried to reach, as `ip:port`.
    pub dest: String,
}

/// How much of the denial log tail to scan. The file holds only denial lines
/// (~100 bytes each), so this window is a few thousand events — far more than
/// a caller pages through — while bounding the read.
const EGRESS_DENIAL_SCAN_BYTES: u64 = 256 * 1024;

/// Read the egress denials recorded for `name`, oldest first, capped at
/// `limit`. Returns an empty list when the machine has no VMM log (never
/// booted, or built before the log existed) — absence of the file is
/// "no denials observed", not an error.
pub fn read_egress_denials(name: &str, limit: usize) -> Vec<EgressDenial> {
    let Some(tail) = read_log_tail(&egress_denials_log_file(name), EGRESS_DENIAL_SCAN_BYTES) else {
        return Vec::new();
    };
    let mut events: Vec<EgressDenial> = tail.lines().filter_map(parse_egress_denial_line).collect();
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    events
}

/// The last `max_bytes` of a line-oriented log, or `None` when it cannot be
/// opened. The guest chooses what these logs hold (a DNS name it asked for),
/// so the bytes are decoded lossily: a window that starts inside a multi-byte
/// character, or an invalid byte anywhere, costs that one line rather than the
/// whole read. A window that starts mid-file drops its first, partial line.
pub fn read_log_tail(path: &std::path::Path, max_bytes: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    // In the machine's directory, written by its VMM: never through a link
    // or blocking on a FIFO ([`crate::nofollow::open_read_file`]).
    let mut file = crate::nofollow::open_read_file(path).ok()?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start)).ok()?;
    }
    let mut bytes = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut bytes).ok()?;
    let mut text = &bytes[..];
    if start > 0 {
        text = match text.iter().position(|b| *b == b'\n') {
            Some(newline) => &text[newline + 1..],
            None => &[],
        };
    }
    Some(String::from_utf8_lossy(text).into_owned())
}

/// Parse one boot-log line into a denial event, or `None` for any other line.
///
/// The virtio-net runtime emits three shapes (see `smolvm-network`'s tcp/udp
/// relays and DNS filter), prefixed `[<ts>]: `:
///   `egress policy denied connect to <ip:port>`
///   `egress policy denied sendto <ip:port>`
///   `egress policy denied resolve <hostname>`
/// Matching is anchored on the `egress policy denied ` marker rather than the
/// prefix, so surrounding format drift can't silently discard events; libkrun's
/// TSI muxer logs the same marker, so those parse too if they ever appear.
fn parse_egress_denial_line(line: &str) -> Option<EgressDenial> {
    const MARKER: &str = "egress policy denied ";
    let after = &line[line.find(MARKER)? + MARKER.len()..];
    let (operation, rest) = after.split_once(' ')?;
    if operation != "connect" && operation != "sendto" && operation != "resolve" {
        return None;
    }
    let dest = rest.strip_prefix("to ").unwrap_or(rest).trim();
    if dest.is_empty() {
        return None;
    }
    // virtio-net lines look like `[2026-08-13T02:31:05Z]: ...`; env_logger's
    // (libkrun) like `[2026-08-13T02:31:05.123456Z WARN ...] ...`. Both start
    // with a bracketed timestamp token.
    let timestamp = line
        .strip_prefix('[')
        .and_then(|r| r.split_whitespace().next())
        .unwrap_or("")
        .trim_end_matches(':')
        .trim_end_matches(']')
        .to_string();
    Some(EgressDenial {
        timestamp,
        operation: operation.to_string(),
        dest: dest.to_string(),
    })
}

/// Per-VM egress signal log: `<vm_data_dir>/egress-signals.log`, where the
/// virtio-net runtime records matches against the operator's egress watchlist
/// and stratum handshakes.
pub fn egress_signals_log_file(name: &str) -> PathBuf {
    vm_data_dir(name).join(smolvm_network::EGRESS_SIGNALS_LOG)
}

/// Matches against the operator's egress watchlist for one label and
/// destination, summarized from the machine's signal log.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EgressSignal {
    /// The watchlist entry's label, as written in the watchlist file, or
    /// `stratum` for a miner's pool login.
    pub label: String,
    /// What matched: the name asked in a DNS question or a TLS ClientHello,
    /// or `ip:port` (the bare `ip` for an ICMP echo).
    pub dest: String,
    /// How many times it was recorded in the recent log. A repeat within a
    /// minute is recorded once, so this counts minutes with activity, roughly.
    pub count: u64,
    /// First time it was recorded (RFC 3339), or empty when the line carried
    /// no parseable timestamp.
    pub first_at: String,
    /// Latest time it was recorded, in the same form as `first_at`.
    pub at: String,
}

/// The most label and destination pairs reported per machine, latest first.
const EGRESS_SIGNALS_REPORTED: usize = 50;

/// Hex form of the host-minted identity of `name`'s current mediated launch,
/// the same value mediated egress decisions carry as `machineId`, or `None`
/// when the machine was not launched with mediated egress.
pub fn read_mediation_machine_id(name: &str) -> Option<String> {
    let bytes = crate::nofollow::read_file(
        &vm_data_dir(name).join(crate::agent::launcher::MEDIATED_IDENTITY_FILE),
        16,
    )
    .ok()?;
    let id: [u8; 16] = bytes.try_into().ok()?;
    Some(id.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Summarize the signals recorded for `name`, latest first, or `None` when
/// there are none. Only the log's
/// recent tail is read, bounding the work per machine-info call.
pub fn read_egress_signals(name: &str) -> Option<Vec<EgressSignal>> {
    read_egress_signals_at(&egress_signals_log_file(name))
}

fn read_egress_signals_at(path: &std::path::Path) -> Option<Vec<EgressSignal>> {
    let tail = read_log_tail(path, EGRESS_DENIAL_SCAN_BYTES)?;
    const MARKER: &str = "egress watch ";
    let mut signals: Vec<EgressSignal> = Vec::new();
    for line in tail.lines() {
        let Some(at) = line.find(MARKER) else {
            continue;
        };
        let Some((label, dest)) = line[at + MARKER.len()..].trim().split_once(' ') else {
            continue;
        };
        let dest = dest.trim();
        if label.is_empty() || dest.is_empty() {
            continue;
        }
        let seen = line
            .strip_prefix('[')
            .and_then(|r| r.split_whitespace().next())
            .unwrap_or("")
            .trim_end_matches(':')
            .trim_end_matches(']')
            .to_string();
        match signals
            .iter_mut()
            .find(|s| s.label == label && s.dest == dest)
        {
            Some(existing) => {
                existing.count += 1;
                existing.at = seen;
            }
            None => signals.push(EgressSignal {
                label: label.to_string(),
                dest: dest.to_string(),
                count: 1,
                first_at: seen.clone(),
                at: seen,
            }),
        }
    }
    if signals.is_empty() {
        return None;
    }
    // RFC 3339 in one zone sorts as text; latest first, then trim.
    signals.sort_by(|a, b| b.at.cmp(&a.at));
    signals.truncate(EGRESS_SIGNALS_REPORTED);
    Some(signals)
}

/// How often the VM subprocess flushes its egress counter to disk. The control
/// plane's egress rollup runs on a multi-minute cadence, so a value this small
/// keeps the file comfortably fresh while writing only a few bytes.
// Used only by the (Unix-only) virtio-net launch path's egress flusher.
#[cfg_attr(not(unix), allow(dead_code))]
const EGRESS_FLUSH_SECS: u64 = 15;

/// Spawn a detached thread (in the VM subprocess) that periodically writes the
/// NIC's cumulative egress byte count to the per-VM telemetry file. serve reads
/// that file when building `MachineInfo`, so egress reaches the node API the
/// same way disk size does. The thread exits when the subprocess does; the last
/// value persists in the file even after exit, so a stopped machine's final
/// egress is still readable. Best-effort: a write error never affects the VM.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn spawn_egress_flush(
    path: std::path::PathBuf,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    std::thread::spawn(move || {
        let mut file = SampleFile::new(path.clone());
        loop {
            let bytes = counter.load(std::sync::atomic::Ordering::Relaxed);
            if let Err(e) = write_egress_telemetry(&mut file, bytes) {
                tracing::debug!(path = ?path, error = %e, "egress telemetry flush failed");
            }
            std::thread::sleep(std::time::Duration::from_secs(EGRESS_FLUSH_SECS));
        }
    });
}

/// Bytes every per-VM sample file is padded to with trailing spaces, which
/// JSON and integer parsing both ignore. A shorter sample then overwrites a
/// longer one whole, with no truncate between.
const SAMPLE_FILE_PAD: usize = 1024;

/// A small per-VM sample file a thread in the VM subprocess rewrites every
/// few seconds, kept open and overwritten in place.
///
/// These files used to be written to a temp file renamed over the old one.
/// On XFS each such rename frees the replaced inode through the allocation
/// group's AGI buffer and holds the directory's lock meanwhile; on 2026-11-12
/// a VMM throttled for memory inside an XFS create held that AGI lock, every
/// VMM's sampler queued on it holding its VM directory's lock, and serve
/// blocked opening files in those directories. An in-place overwrite of
/// already allocated bytes creates, frees and renames nothing. One `write` of
/// the whole padded buffer is atomic against a reader on XFS (buffered reads
/// and writes take the inode's I/O lock); elsewhere a torn read fails to parse
/// and reads as no sample, as a missing file does.
struct SampleFile {
    path: PathBuf,
    file: Option<std::fs::File>,
    buf: Vec<u8>,
}

impl SampleFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            buf: Vec::with_capacity(SAMPLE_FILE_PAD),
        }
    }

    /// Replace the file's content with `content`.
    fn write(&mut self, content: &[u8]) -> std::io::Result<()> {
        self.buf.clear();
        self.buf.extend_from_slice(content);
        let len = self.buf.len().max(SAMPLE_FILE_PAD);
        self.buf.resize(len, b' ');
        if self.file.is_none() {
            self.file = Some(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&self.path)?,
            );
        }
        let file = self.file.as_mut().expect("opened above");
        let written = overwrite_whole(file, &self.buf);
        if written.is_err() {
            // Reopen next time (the file may have been removed).
            self.file = None;
        }
        written
    }
}

fn overwrite_whole(file: &mut std::fs::File, buf: &[u8]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(0))?;
    file.write_all(buf)?;
    // Only a file left longer by an older writer needs trimming.
    if file.metadata()?.len() > buf.len() as u64 {
        file.set_len(buf.len() as u64)?;
    }
    Ok(())
}

/// Open TCP flows of a running machine, as last flushed by its network stack.
/// Outbound flows are the guest's own connections; inbound ones arrived on a
/// published port.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EgressFlowSummary {
    /// Open guest-initiated TCP flows.
    pub outbound_open: u32,
    /// Open published-port TCP flows.
    pub inbound_open: u32,
    /// Distinct destination IPs among the open outbound flows.
    pub distinct_outbound_peers: u32,
    /// Age in seconds, as of `updatedAt`, of the longest-lived open outbound
    /// flow; 0 when there is none.
    pub oldest_outbound_secs: u64,
    /// `ip:port` of the longest-lived open outbound flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_outbound_dest: Option<String>,
    /// When the summary was taken (RFC 3339).
    pub updated_at: String,
}

impl EgressFlowSummary {
    fn from_network(at: std::time::SystemTime, summary: &smolvm_network::FlowSummary) -> Self {
        Self {
            outbound_open: summary.outbound_open,
            inbound_open: summary.inbound_open,
            distinct_outbound_peers: summary.distinct_outbound_peers,
            oldest_outbound_secs: summary.oldest_outbound_secs,
            oldest_outbound_dest: summary.oldest_outbound_dest.map(|dest| dest.to_string()),
            updated_at: humantime::format_rfc3339_seconds(at).to_string(),
        }
    }
}

/// A flow summary older than this is stale: the network stack that wrote it
/// stopped refreshing it, so it no longer describes the machine.
const EGRESS_FLOWS_STALE_SECS: u64 = 120;

/// Spawn a detached thread (in the VM subprocess) that rewrites the per-VM
/// open-flow summary file from `slot` every [`EGRESS_FLUSH_SECS`], in place
/// (see [`SampleFile`]). Best-effort, like [`spawn_egress_flush`].
#[cfg_attr(not(unix), allow(dead_code))]
pub fn spawn_egress_flows_flush(
    path: std::path::PathBuf,
    slot: smolvm_network::queues::FlowSummarySlot,
) {
    let spawned = std::thread::Builder::new()
        .name("smolvm-egress-flows".into())
        .spawn(move || {
            let mut file = SampleFile::new(path.clone());
            loop {
            let latest = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some((at, summary)) = latest {
                if let Err(e) =
                    write_egress_flows(&mut file, &EgressFlowSummary::from_network(at, &summary))
                {
                    tracing::debug!(path = ?path, error = %e, "egress flow summary flush failed");
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(EGRESS_FLUSH_SECS));
            }
        });
    if let Err(e) = spawned {
        tracing::debug!(error = %e, "egress flow summary flusher did not start");
    }
}

fn write_egress_flows(file: &mut SampleFile, summary: &EgressFlowSummary) -> std::io::Result<()> {
    file.write(&serde_json::to_vec(summary)?)
}

/// Read a running machine's open-flow summary written by
/// [`spawn_egress_flows_flush`]. `None` when the machine is not running, the
/// file is absent (TSI machine, or not yet flushed) or unparseable, or the
/// summary is stale.
pub fn read_egress_flows(name: &str, running: bool) -> Option<EgressFlowSummary> {
    if !running {
        return None;
    }
    let text = read_sample_file(&egress_flows_file(name))?;
    parse_egress_flows(&text, std::time::SystemTime::now())
}

fn parse_egress_flows(text: &str, now: std::time::SystemTime) -> Option<EgressFlowSummary> {
    let summary: EgressFlowSummary = serde_json::from_str(text).ok()?;
    let at = humantime::parse_rfc3339(&summary.updated_at).ok()?;
    // A summary from the future (clock step) is kept; one too old is not.
    let age = now.duration_since(at).unwrap_or_default();
    (age.as_secs() <= EGRESS_FLOWS_STALE_SECS).then_some(summary)
}

/// Per-VM guest pressure file: `<vm_data_dir>/pressure`. The VM subprocess
/// rewrites it from the guest agent's `PressureStatus` answer; serve reads it
/// when building `MachineInfo`, like [`egress_flows_file`].
pub fn pressure_file(name: &str) -> PathBuf {
    vm_data_dir(name).join(PRESSURE_FILE)
}

/// File name of the per-VM guest pressure sample inside the VM data dir.
pub const PRESSURE_FILE: &str = "pressure";

/// How often the VM subprocess asks the guest for its pressure stalls.
const PRESSURE_SAMPLE_SECS: u64 = 15;

/// How long the sampler waits for the guest before giving up on one sample.
const PRESSURE_SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

/// A guest pressure sample older than this is stale: the sampler that wrote it
/// has stopped, so it no longer describes the machine.
const PRESSURE_STALE_SECS: u64 = 120;

/// The guest's pressure stall information, as last sampled from its kernel.
///
/// Each resource carries the kernel's `some` and `full` shares (percent over
/// the last 10, 60 and 300 seconds) and the stalled time since boot in
/// microseconds, so a reader keeping samples can compute the share over its
/// own window from the totals.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PressureStall {
    /// Share of the last 10 s with at least one task stalled, in percent.
    pub some_avg10: f64,
    /// Share of the last 60 s with at least one task stalled, in percent.
    pub some_avg60: f64,
    /// Share of the last 300 s with at least one task stalled, in percent.
    pub some_avg300: f64,
    /// Microseconds since boot with at least one task stalled.
    pub some_total_us: u64,
    /// Share of the last 10 s with every task stalled, in percent. Always 0
    /// for CPU.
    pub full_avg10: f64,
    /// Share of the last 60 s with every task stalled, in percent.
    pub full_avg60: f64,
    /// Share of the last 300 s with every task stalled, in percent.
    pub full_avg300: f64,
    /// Microseconds since boot with every task stalled.
    pub full_total_us: u64,
}

impl From<smolvm_protocol::PressureStall> for PressureStall {
    fn from(s: smolvm_protocol::PressureStall) -> Self {
        Self {
            some_avg10: s.some_avg10,
            some_avg60: s.some_avg60,
            some_avg300: s.some_avg300,
            some_total_us: s.some_total_us,
            full_avg10: s.full_avg10,
            full_avg60: s.full_avg60,
            full_avg300: s.full_avg300,
            full_total_us: s.full_total_us,
        }
    }
}

/// Pressure stall information of a running machine's guest, from
/// `/proc/pressure/{cpu,memory,io}` inside it, refreshed about every 15 s.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestPressure {
    /// Time tasks waited for a CPU.
    pub cpu: PressureStall,
    /// Time tasks waited for memory: reclaim, swap and refaults.
    pub memory: PressureStall,
    /// Time tasks waited for block IO.
    pub io: PressureStall,
    /// When the sample was taken (RFC 3339).
    pub updated_at: String,
}

impl GuestPressure {
    fn from_status(at: std::time::SystemTime, status: smolvm_protocol::PressureStatus) -> Self {
        Self {
            cpu: status.cpu.into(),
            memory: status.memory.into(),
            io: status.io.into(),
            updated_at: humantime::format_rfc3339_seconds(at).to_string(),
        }
    }
}

/// Spawn a detached thread (in the VM subprocess) that asks the guest agent
/// for its pressure stalls every [`PRESSURE_SAMPLE_SECS`] and rewrites `path`
/// with the answer, in place (see [`SampleFile`]).
///
/// Best-effort, like [`spawn_egress_flows_flush`]: a guest that is not up yet
/// or is paused costs one short timeout and the sample is retried next tick.
/// An agent that rejects the request (older than it, or a kernel without
/// PSI) ends the thread, since every later answer would be the same.
pub fn spawn_pressure_sampler(vsock_socket: PathBuf, path: PathBuf) {
    let _ = std::fs::remove_file(&path);
    let spawned = std::thread::Builder::new()
        .name("smolvm-pressure".into())
        .spawn(move || {
            let mut client: Option<super::AgentClient> = None;
            let mut file = SampleFile::new(path.clone());
            loop {
                std::thread::sleep(Duration::from_secs(PRESSURE_SAMPLE_SECS));
                let connected = match client.as_mut() {
                    Some(c) => c,
                    None => match super::AgentClient::connect_for_sampling(
                        &vsock_socket,
                        PRESSURE_SAMPLE_TIMEOUT,
                    ) {
                        Ok(c) => client.insert(c),
                        Err(e) => {
                            tracing::debug!(error = %e, "pressure sampler could not reach the agent");
                            continue;
                        }
                    },
                };
                match sample_pressure(connected) {
                    Ok(status) => {
                        let sample =
                            GuestPressure::from_status(std::time::SystemTime::now(), status);
                        if let Err(e) = write_pressure(&mut file, &sample) {
                            tracing::debug!(path = ?path, error = %e, "pressure sample write failed");
                        }
                    }
                    Err(PressureFailure::Transient) => client = None,
                    Err(PressureFailure::Unsupported(reason)) => {
                        tracing::debug!(reason = %reason, "guest reports no pressure; sampler stopped");
                        let _ = std::fs::remove_file(&path);
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        tracing::debug!(error = %e, "pressure sampler did not start");
    }
}

enum PressureFailure {
    /// The socket failed; reconnect next tick.
    Transient,
    /// The agent refused the request; it will refuse every later one too.
    Unsupported(String),
}

fn sample_pressure(
    client: &mut super::AgentClient,
) -> std::result::Result<smolvm_protocol::PressureStatus, PressureFailure> {
    match client.pressure_status_or_refusal() {
        Ok(Ok(status)) => Ok(status),
        Ok(Err(refusal)) => Err(PressureFailure::Unsupported(refusal)),
        Err(_) => Err(PressureFailure::Transient),
    }
}

fn write_pressure(file: &mut SampleFile, sample: &GuestPressure) -> std::io::Result<()> {
    file.write(&serde_json::to_vec(sample)?)
}

/// Read a running machine's guest pressure sample written by
/// [`spawn_pressure_sampler`]. `None` when the machine is not running, the
/// file is absent (guest not sampled yet, or without PSI) or unparseable, or
/// the sample is stale.
pub fn read_guest_pressure(name: &str, running: bool) -> Option<GuestPressure> {
    if !running {
        return None;
    }
    let text = read_sample_file(&pressure_file(name))?;
    parse_guest_pressure(&text, std::time::SystemTime::now())
}

fn parse_guest_pressure(text: &str, now: std::time::SystemTime) -> Option<GuestPressure> {
    let sample: GuestPressure = serde_json::from_str(text).ok()?;
    let at = humantime::parse_rfc3339(&sample.updated_at).ok()?;
    let age = now.duration_since(at).unwrap_or_default();
    (age.as_secs() <= PRESSURE_STALE_SECS).then_some(sample)
}

#[cfg(test)]
mod pressure_tests {
    use super::*;

    fn status() -> smolvm_protocol::PressureStatus {
        smolvm_protocol::PressureStatus {
            cpu: smolvm_protocol::PressureStall {
                some_avg10: 12.5,
                some_total_us: 1_000_000,
                ..Default::default()
            },
            memory: smolvm_protocol::PressureStall {
                full_avg10: 3.0,
                full_total_us: 20_000,
                ..Default::default()
            },
            io: Default::default(),
        }
    }

    #[test]
    fn a_fresh_sample_round_trips_and_a_stale_one_is_dropped() {
        let at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let sample = GuestPressure::from_status(at, status());
        let text = serde_json::to_string(&sample).unwrap();
        assert!(text.contains("\"someAvg10\":12.5"));
        assert!(text.contains("\"fullTotalUs\":20000"));

        let read = parse_guest_pressure(&text, at + Duration::from_secs(30)).expect("fresh");
        assert_eq!(read, sample);
        assert_eq!(
            parse_guest_pressure(&text, at + Duration::from_secs(121)),
            None
        );
        assert_eq!(parse_guest_pressure("{}", at), None);
    }

    #[test]
    fn the_file_is_written_whole_and_only_read_while_running() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PRESSURE_FILE);
        let sample = GuestPressure::from_status(std::time::SystemTime::now(), status());
        write_pressure(&mut SampleFile::new(path.clone()), &sample).unwrap();
        // Rewritten in place: no staging file, no rename.
        assert!(!path.with_extension("tmp").exists());
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            parse_guest_pressure(&text, std::time::SystemTime::now()),
            Some(sample)
        );
        assert_eq!(
            read_guest_pressure("no-such-machine-for-pressure", false),
            None
        );
    }

    #[test]
    fn a_sample_file_is_overwritten_in_place_and_a_shorter_value_reads_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("egress");
        let mut file = SampleFile::new(path.clone());
        file.write(b"123456789").unwrap();
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path).unwrap().ino()
        };
        file.write(b"42").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), SAMPLE_FILE_PAD);
        assert_eq!(text.trim().parse::<u64>().unwrap(), 42);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().ino(),
                inode,
                "same inode, no rename"
            );
        }
        // JSON samples parse with the padding.
        let sample = GuestPressure::from_status(std::time::SystemTime::now(), status());
        write_pressure(&mut file, &sample).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            parse_guest_pressure(&text, std::time::SystemTime::now()),
            Some(sample)
        );
        // A file left longer by an older writer is trimmed to the padded size.
        std::fs::write(&path, vec![b'9'; SAMPLE_FILE_PAD * 2]).unwrap();
        let mut fresh = SampleFile::new(path.clone());
        fresh.write(b"7").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "7");
    }
}

/// Staging path older flushers wrote before renaming over the telemetry file;
/// still removed with it.
fn egress_telemetry_staging(path: &Path) -> PathBuf {
    path.with_extension("tmp")
}

/// Replace the telemetry file's value with `bytes`, in place (see
/// [`SampleFile`]).
#[cfg_attr(not(unix), allow(dead_code))]
fn write_egress_telemetry(file: &mut SampleFile, bytes: u64) -> std::io::Result<()> {
    file.write(bytes.to_string().as_bytes())
}

/// Drop the previous VMM process's egress total before a new one launches.
/// The counter is cumulative since its VMM process started, so a value left by
/// the last run must not be reported under the next run's pid: until the new
/// VMM's first flush the machine reports no egress, and afterwards only its
/// own. A missing file (TSI VM, never booted, non-Unix host) is a no-op.
fn clear_egress_telemetry_at(path: &Path) {
    let _ = std::fs::remove_file(egress_telemetry_staging(path));
    let _ = std::fs::remove_file(path);
}

/// Read the per-VM egress telemetry file written by [`spawn_egress_flush`].
/// Returns `None` if the file is absent (TSI VM, or not yet flushed by the
/// current VMM) or unparseable — egress is simply unavailable for that machine.
pub fn read_egress_telemetry(name: &str) -> Option<u64> {
    read_egress_telemetry_at(&egress_telemetry_file(name))
}

fn read_egress_telemetry_at(path: &Path) -> Option<u64> {
    read_sample_file(path)?.trim().parse().ok()
}

/// Largest sample file the VM subprocess writes into its machine's directory
/// that serve reads back (`egress`, `egress-flows`, `pressure`).
const MAX_SAMPLE_FILE_BYTES: u64 = 1024 * 1024;

/// Read a sample file the VM subprocess wrote into its machine's directory.
/// That directory is the VMM's user's, so the file is read as
/// [`crate::nofollow::read_file`] does: never through a link, never blocking on
/// a FIFO, never past [`MAX_SAMPLE_FILE_BYTES`].
fn read_sample_file(path: &Path) -> Option<String> {
    String::from_utf8(crate::nofollow::read_file(path, MAX_SAMPLE_FILE_BYTES).ok()?).ok()
}

/// Cache root: `<cache_dir>/smolvm/vms/`.
pub fn vm_cache_root() -> PathBuf {
    smolvm_paths::cache_dir()
        .or_else(smolvm_paths::data_local_dir)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("smolvm")
        .join("vms")
}

/// Registry directory for a named inter-VM network
/// (`<cache_dir>/smolvm/net/<hash16>/`), a sibling of the VM data dirs. Each
/// member VM binds its fabric subnet's Unix socket here; the same 16-char
/// name hash as [`vm_data_dir`] keeps every socket path inside the kernel's
/// `sockaddr_un` budget regardless of the network's name.
pub fn network_registry_dir(network: &str) -> PathBuf {
    vm_cache_root()
        .parent()
        .map(|smolvm_root| smolvm_root.join("net"))
        .unwrap_or_else(|| PathBuf::from("/tmp/smolvm-net"))
        .join(vm_dir_hash(network))
}

/// Per-node registry for the collision-free per-VM uid allocator
/// (`<cache_dir>/smolvm/uids/`), a sibling of the VM data dirs. Root-managed; the
/// dropped VMMs never touch it. See `process::allocate_vm_uid`.
pub fn vm_uid_registry_dir() -> PathBuf {
    vm_cache_root()
        .parent()
        .map(|p| p.join("uids"))
        .unwrap_or_else(|| PathBuf::from("/tmp/smolvm-uids"))
}

/// Compute the 16-hex-char directory name for a VM.
///
/// Uses SHA-256 truncated to 8 bytes. The specific hash function doesn't
/// matter much — we need stability (same input → same output across runs
/// and hosts) and collision resistance; SHA-256 was already in the dep
/// tree via smolvm-pack and smolvm-registry.
///
/// **Threat model**: 8 bytes = 64 bits. Accidental collisions among
/// non-adversarial names become likely around 2^32 distinct VMs — not a
/// concern. Adversarial collisions (an attacker picking a name that
/// hashes to the same directory as an existing VM) take ~2^32 work, a
/// few hours on a laptop. This is acceptable for single-user smolvm. A
/// future multi-tenant deployment (smolfleet) should add per-tenant
/// namespacing or a longer hash.
pub fn vm_dir_hash(name: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(name.as_bytes());
    hex::encode(&digest[..8])
}

/// Sweep stale readiness markers out of the shared agent rootfs.
///
/// Every VM writes a per-VM marker `.smolvm-ready.<hash>` into the *shared*
/// agent rootfs, where `<hash>` is its data-dir name. `cleanup_marker_files`
/// removes a VM's own marker on clean teardown, but a crash / SIGKILL / external
/// reap leaves it behind — and `delete_vm` removes the VM's data dir, not the
/// marker in the shared rootfs — so the rootfs accumulates one stale marker per
/// VM ever booted. Under uid isolation those markers are foreign-owned `0600`,
/// which also broke `pack create` (BUG-151). Remove any marker whose VM data dir
/// (`vm_cache_root()/<hash>`) no longer exists. The host owns the rootfs
/// directory, so it can unlink the markers regardless of their file owner.
/// Best-effort: I/O errors are ignored.
///
/// NOTE: this says the host "owns the rootfs directory", which is only true of
/// the dev/tarball layout. A packaged install puts it under a root-owned prefix,
/// where the unlink below silently fails — see [`ready_marker_unwritable`].
pub fn prune_orphaned_ready_markers() {
    if let Ok(rootfs) = AgentManager::default_rootfs_path() {
        prune_orphaned_ready_markers_in(&rootfs, &vm_cache_root());
    }
}

/// Whether the ready marker's directory cannot be written by this process — i.e.
/// the marker is impossible, not merely late.
///
/// The guest writes the marker through the virtiofs rootfs share, and the
/// virtiofs server runs inside this process as the invoking user. So a rootfs
/// directory this user cannot write makes the guest's `create()` fail with
/// EACCES forever. Distro packages install that directory root-owned (e.g.
/// `/usr/lib/smolvm/agent-rootfs`), which is precisely this case — it is the
/// normal packaged layout, not a misconfiguration.
///
/// Uses `access(2)`: one syscall, and unlike a probe file it creates nothing in
/// a directory we may not own.
#[cfg(unix)]
fn ready_marker_unwritable(marker: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Some(dir) = marker.parent() else {
        return false;
    };
    let Ok(c_dir) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_dir` is a valid NUL-terminated string for the duration of the call.
    unsafe { libc::access(c_dir.as_ptr(), libc::W_OK) != 0 }
}

#[cfg(not(unix))]
fn ready_marker_unwritable(_marker: &Path) -> bool {
    false
}

/// Bind a non-blocking AF_UNIX listener for the readiness doorbell. libkrun
/// connects to this socket (the `AGENT_READY` port is `listen=false`) the instant
/// the guest dials it at end-of-init, so `accept()` returning is the readiness
/// signal. socket2's `Domain::UNIX` works on unix AND Windows (Win10+), unlike
/// std's unix-only `UnixListener`, so this builds on every host. Returns None on
/// any error — readiness then falls back to the marker/ping.
pub fn bind_ready_listener(path: &Path) -> Option<socket2::Socket> {
    let _ = std::fs::remove_file(path);
    let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).ok()?;
    sock.bind(&socket2::SockAddr::unix(path).ok()?).ok()?;
    sock.listen(16).ok()?;
    sock.set_nonblocking(true).ok()?;
    Some(sock)
}

/// Path-injectable core of [`prune_orphaned_ready_markers`] (unit-testable).
fn prune_orphaned_ready_markers_in(rootfs: &Path, vm_cache_root: &Path) {
    let prefix = format!("{}.", AGENT_READY_MARKER);
    let Ok(entries) = std::fs::read_dir(rootfs) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(hash) = name.strip_prefix(&prefix) else {
            continue;
        };
        // A marker with no hash suffix is the shared/legacy `.smolvm-ready`; leave
        // it. Otherwise the marker is stale iff its VM data dir is gone.
        if !hash.is_empty() && !vm_cache_root.join(hash).exists() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Create the VM data directory and commit the `name → hash` binding.
///
/// Writes (or verifies) a plaintext `name` file inside the hash directory.
/// The file is the ground truth for collision detection: if we open a hash
/// directory whose `name` file doesn't match the requested name, it means
/// two distinct VMs have hashed to the same directory — a hard error.
///
/// Returns the created/verified directory path.
///
/// Called from the same paths that create VM storage (manager construction,
/// agent launch setup). Safe to call repeatedly: the `name` file is written
/// once and verified on subsequent calls.
pub fn ensure_vm_dir(name: &str) -> std::io::Result<PathBuf> {
    ensure_vm_dir_at(&vm_data_dir(name), name)
}

/// The VM data directory for observation: verifies the `name → hash` binding
/// when the directory exists, and otherwise just returns the path without
/// creating anything. `machine status` on a name that was never created must
/// not leave a directory behind.
pub fn observe_vm_dir(name: &str) -> std::io::Result<PathBuf> {
    let dir = vm_data_dir(name);
    if dir.is_dir() {
        ensure_vm_dir_at(&dir, name)
    } else {
        Ok(dir)
    }
}

/// Lower-level form of [`ensure_vm_dir`] that operates on an explicit
/// directory path. Factored out for testability — callers in production
/// should use [`ensure_vm_dir`].
///
/// The directory belongs to the machine's own user under per-VM uid
/// isolation, so its `name` is read and written as [`crate::nofollow`] does:
/// a link, FIFO or second name planted there is refused, never read through
/// (into an error message) or created through, and a read is capped.
pub fn ensure_vm_dir_at(dir: &std::path::Path, name: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;

    let name_file = dir.join("name");
    match crate::nofollow::read_file(&name_file, MAX_NAME_FILE_BYTES)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    {
        Ok(existing) if existing == name => {
            // Already committed — no-op.
        }
        Ok(existing) if existing.is_empty() => {
            // The binding was being written when the host lost power: the
            // file was made and its bytes never reached the disk. It is this
            // machine's own (the directory is the one `name` hashes to, and
            // another machine's binding is never empty), so it is written
            // again. Read as a collision with a machine named '', it left a
            // machine that was listed and could never be started.
            crate::nofollow::replace_file(&name_file, name.as_bytes(), 0o644)?;
        }
        Ok(existing) => {
            // Collision: the hash directory already belongs to a different
            // name. Refuse with a clear error; silent sharing would corrupt
            // both VMs' storage.
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "VM directory hash collision: requested name '{}' hashes \
                     to the same directory as existing VM '{}' at {}. \
                     Rename one of them.",
                    name,
                    existing.trim_end(),
                    dir.display(),
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // First time — write the binding. Done once, never overwritten.
            crate::nofollow::replace_file(&name_file, name.as_bytes(), 0o644)?;
        }
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "machine directory {} has an unreadable name file: {e}",
                    dir.display()
                ),
            ))
        }
    }
    Ok(dir.to_path_buf())
}

/// Largest `name` file read back: a machine name, with room to spare.
const MAX_NAME_FILE_BYTES: u64 = 64 * 1024;

/// Agent VM manager.
///
/// Manages the lifecycle of the agent VM which handles OCI image operations
/// and command execution.
///
/// Each VM gets its own agent with isolated paths under
/// `~/.cache/smolvm/vms/{name}/` (socket, PID file, storage, overlay).
pub struct AgentManager {
    /// VM name (None only for low-level `new()` callers; CLI always sets a name).
    name: Option<String>,
    /// Identity reviewed before preparing disks, retained across launch attempts.
    launch_review: std::sync::Mutex<crate::db::launch_admission::LaunchReview>,
    /// Path to the agent rootfs.
    rootfs_path: PathBuf,
    /// A rootfs chosen at launch over `rootfs_path`: a branch boots its
    /// golden's rootfs, which may not be the installed one after a roll.
    rootfs_override: std::sync::Mutex<Option<PathBuf>>,
    /// Storage disk for OCI layers.
    storage_disk: StorageDisk,
    /// Overlay disk for persistent rootfs changes.
    overlay_disk: OverlayDisk,
    /// vsock socket path for control channel.
    vsock_socket: PathBuf,
    /// PID file path for tracking the VM process across CLI invocations.
    pid_file: PathBuf,
    /// Config file path for persisting running VM config across CLI invocations.
    config_file: PathBuf,
    /// Console log path (optional).
    console_log: Option<PathBuf>,
    /// Startup error log path written by the child if machine launch fails before readiness
    startup_error_log: PathBuf,
    /// Per-VM lock file for cross-process coordination.
    ///
    /// Acquired with flock(LOCK_EX) before spawn and held through PID file
    /// write. Prevents two processes from starting the same VM simultaneously.
    /// The kernel releases the lock on process exit (crash-safe).
    #[cfg(unix)]
    vm_lock: PathBuf,
    /// Internal state.
    inner: Arc<Mutex<AgentInner>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownMode {
    Graceful,
    WithoutGuest,
    PowerOff,
}

/// Own a registered execution through external control side effects. Helpers
/// without a database record retain ordinary transfer admission.
pub(crate) struct ControlOperation {
    manager: Arc<Mutex<AgentInner>>,
    _ownership: Option<crate::db::VmRecoveryGuard>,
    _admission: crate::db::transfer_admission::MutationGuard,
}

impl ControlOperation {
    pub(crate) fn validate_manager(&self, manager: &AgentManager) -> Result<()> {
        if !Arc::ptr_eq(&self.manager, &manager.inner) {
            return Err(Error::agent_conflict(
                "control machine",
                "operation belongs to another manager",
            ));
        }
        Ok(())
    }

    fn finish_stop(self) -> Result<crate::config::VmRecord> {
        self._ownership
            .ok_or_else(|| {
                Error::agent_conflict(
                    "stop machine",
                    "stop publication requires a reviewed machine",
                )
            })?
            .finish_stop(true)
    }

    pub(crate) fn validate_staged_record(&self, record: &crate::config::VmRecord) -> Result<()> {
        self._ownership
            .as_ref()
            .ok_or_else(|| {
                Error::agent_conflict(
                    "sync staged mounts",
                    "staged synchronization requires a reviewed machine",
                )
            })?
            .validate_staged_record(record)
    }
}

/// Apply the persistent fail-closed policy before spawning a named VM. Every
/// launch path funnels through `start_via_subprocess`, including API restarts.
fn reject_missing_external_interceptor(
    record: &crate::config::VmRecord,
    endpoint: Option<&smolvm_protocol::InterceptEndpoint>,
) -> Result<()> {
    if record.external_interceptor_required && endpoint.is_none() {
        return Err(Error::config(
            "egress interceptor",
            "this machine requires an external interceptor on every start; pass --egress-interceptor and set SMOLVM_INTERCEPTOR_TOKEN",
        ));
    }
    Ok(())
}

fn enforce_external_interceptor_requirement(
    db: &crate::db::SmolvmDb,
    review: &crate::db::launch_admission::LaunchReview,
    name: &str,
    endpoint: Option<&smolvm_protocol::InterceptEndpoint>,
) -> Result<()> {
    if let Some(record) = db.get_vm(name)? {
        reject_missing_external_interceptor(&record, endpoint)?;
        if endpoint.is_some() && !record.external_interceptor_required {
            // Persist before spawning the VMM. If the caller or boot fails,
            // every later start still requires interception.
            db.update_reviewed_vm(review, name, |record| {
                record.external_interceptor_required = true
            })?;
        }
    }
    Ok(())
}

/// Which of a VM's launch settings differ from the requested ones.
fn config_differences(
    inner: &AgentInner,
    mounts: &[HostMount],
    ports: &[PortMapping],
    resources: &VmResources,
) -> Vec<&'static str> {
    let mut differences = Vec::new();
    if inner.mounts != mounts {
        differences.push("mounts");
    }
    if inner.ports != ports {
        differences.push("ports");
    }
    if inner.resources != *resources {
        differences.push("resources");
    }
    differences
}

/// How much of an unreachable VM's console to keep in the node log.
const CONSOLE_TAIL_BYTES: usize = 4096;

/// The last `max` bytes of `console`, starting at a line boundary.
fn console_tail(console: &str, max: usize) -> String {
    if console.len() <= max {
        return console.to_string();
    }
    let mut start = console.len() - max;
    while !console.is_char_boundary(start) {
        start += 1;
    }
    let tail = &console[start..];
    tail.split_once('\n')
        .map_or(tail, |(_, rest)| rest)
        .to_string()
}

impl AgentManager {
    /// Create a new agent manager with explicit paths (low-level).
    ///
    /// # Arguments
    ///
    /// * `rootfs_path` - Path to the agent VM rootfs
    /// * `storage_disk` - Storage disk for OCI layers
    /// * `overlay_disk` - Overlay disk for persistent rootfs changes
    pub fn new(
        rootfs_path: impl Into<PathBuf>,
        storage_disk: StorageDisk,
        overlay_disk: OverlayDisk,
    ) -> Result<Self> {
        Self::new_internal(None, rootfs_path.into(), storage_disk, overlay_disk, None)
    }

    /// Create a new agent manager for a named VM.
    ///
    /// Each named VM gets isolated paths for socket, storage, and logs.
    pub fn new_named(
        name: impl Into<String>,
        rootfs_path: impl Into<PathBuf>,
        storage_disk: StorageDisk,
        overlay_disk: OverlayDisk,
    ) -> Result<Self> {
        Self::new_internal(
            Some(name.into()),
            rootfs_path.into(),
            storage_disk,
            overlay_disk,
            None,
        )
    }

    /// Internal constructor.
    fn new_internal(
        name: Option<String>,
        rootfs_path: PathBuf,
        storage_disk: StorageDisk,
        overlay_disk: OverlayDisk,
        review: Option<crate::db::launch_admission::LaunchReview>,
    ) -> Result<Self> {
        let review = match review {
            Some(review) => review,
            None => crate::db::launch_admission::LaunchReview::capture(
                &crate::db::SmolvmDb::open()?,
                name.as_deref(),
            )?,
        };
        if let Some(ref vm_name) = name {
            validate_vm_name(vm_name, "machine name")
                .map_err(|e| Error::config("validate machine name", e))?;
        }

        // Named VMs colocate runtime artifacts (sockets, logs, pid, config) in
        // their hash-derived data directory — matching where `storage_disk`
        // lives via `ensure_vm_dir` and what `vm_data_dir` / `machine data-dir`
        // report. Using the hash path bounds socket paths under the
        // `sockaddr_un.sun_path` budget (104 bytes macOS / 108 Linux) for any
        // VM name length.
        //
        // Unnamed VMs (ephemeral) don't have a data dir, so they fall back to
        // the platform runtime dir (`/run/user/<uid>/smolvm` on Linux,
        // `~/Library/Caches/smolvm` on macOS) — shared across ephemeral runs.
        let smolvm_runtime = if let Some(ref vm_name) = name {
            vm_data_dir(vm_name)
        } else {
            smolvm_paths::runtime_dir()
                .or_else(smolvm_paths::cache_dir)
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join("smolvm")
        };
        // A named machine's directory is made by `ensure_vm_dir` when it is
        // launched. Observing one (status, exec, stop) must create nothing,
        // or a name that was never created leaves an empty `vms/<hash>/`
        // behind. Only the shared runtime dir of ephemeral runs is made here.
        if name.is_none() {
            std::fs::create_dir_all(&smolvm_runtime)?;
        }

        let vsock_socket = smolvm_runtime.join("agent.sock");
        let pid_file = smolvm_runtime.join("agent.pid");
        let config_file = smolvm_runtime.join("agent.config.json");
        let console_log = Some(smolvm_runtime.join(CONSOLE_LOG_FILE));
        let startup_error_log: PathBuf = smolvm_runtime.join("agent-startup-error.log");
        #[cfg(unix)]
        let vm_lock = smolvm_runtime.join("vm.lock");

        Ok(Self {
            name,
            launch_review: std::sync::Mutex::new(review),
            rootfs_path,
            rootfs_override: std::sync::Mutex::new(None),
            storage_disk,
            overlay_disk,
            vsock_socket,
            pid_file,
            config_file,
            console_log,
            startup_error_log,
            #[cfg(unix)]
            vm_lock,
            inner: Arc::new(Mutex::new(AgentInner {
                state: AgentState::Stopped,
                child: None,
                mounts: Vec::new(),
                ports: Vec::new(),
                resources: VmResources::default(),
                config_state: ConfigState::Unknown,
                forkable: false,
                detached: false,
                is_clone: false,
                is_cuda_clone: false,
                #[cfg(unix)]
                vm_lock_handle: None,
            })),
        })
    }

    /// Get the default agent manager.
    ///
    /// Uses default paths for rootfs and storage.
    /// `storage_gb` and `overlay_gb` override the default disk sizes (20 GiB / 10 GiB).
    ///
    /// Canonicalized to `for_vm_with_sizes("default", ...)` so that all
    /// lifecycle commands (start/stop/exec/status) use consistent paths.
    pub fn new_default_with_sizes(
        storage_gb: Option<u64>,
        overlay_gb: Option<u64>,
    ) -> Result<Self> {
        Self::for_vm_with_sizes("default", storage_gb, overlay_gb)
    }

    /// Open the default machine to observe or reconnect to it, like
    /// [`Self::for_vm`]: it creates nothing on disk, so it cannot launch a
    /// machine that was never started. Launches use
    /// [`Self::new_default_with_sizes`].
    pub fn new_default() -> Result<Self> {
        Self::for_vm("default")
    }

    /// Open a named VM for launch: creates its data directory and any disk
    /// that does not exist yet, at `storage_gb` / `overlay_gb` or the defaults
    /// (20 GiB / 10 GiB), and grows an existing raw disk to an explicit size.
    pub fn for_vm_with_sizes(
        name: impl Into<String>,
        storage_gb: Option<u64>,
        overlay_gb: Option<u64>,
    ) -> Result<Self> {
        Self::open(
            name,
            DiskAccess::Launch {
                storage_gib: storage_gb,
                overlay_gib: overlay_gb,
            },
        )
    }

    /// Prepare the exact machine whose persisted settings the caller read.
    /// Deserialized exports and new records are not startup authority: load the
    /// published record from the database before using this entry point.
    pub fn for_vm_record(record: &crate::config::VmRecord) -> Result<Self> {
        Self::open_with_creation(
            &record.name,
            DiskAccess::Launch {
                storage_gib: record.storage_gb,
                overlay_gib: record.overlay_gb,
            },
            None,
            Some(crate::db::launch_admission::LaunchReview::from_record(
                record,
            )?),
        )
    }

    /// Observe or reconnect to the exact persisted machine the caller read,
    /// without preparing or growing its disks.
    pub fn for_existing_vm_record(record: &crate::config::VmRecord) -> Result<Self> {
        Self::open_with_creation(
            &record.name,
            DiskAccess::Observe,
            None,
            Some(crate::db::launch_admission::LaunchReview::from_record(
                record,
            )?),
        )
    }

    /// Prepare a machine owned by an unpublished creation. The capability
    /// stays with its creator and workers until publication or failure cleanup.
    pub fn for_vm_creation(
        creation: &crate::db::VmCreationLease,
        storage_gb: Option<u64>,
        overlay_gb: Option<u64>,
    ) -> Result<Self> {
        creation.prepare_directory()?;
        Self::open_with_creation(
            creation.name(),
            DiskAccess::Launch {
                storage_gib: storage_gb,
                overlay_gib: overlay_gb,
            },
            Some(creation),
            None,
        )
    }

    fn open(name: impl Into<String>, access: DiskAccess) -> Result<Self> {
        Self::open_with_creation(name, access, None, None)
    }

    fn open_with_creation(
        name: impl Into<String>,
        access: DiskAccess,
        creation: Option<&crate::db::VmCreationLease>,
        review: Option<crate::db::launch_admission::LaunchReview>,
    ) -> Result<Self> {
        let name = name.into();
        let db = crate::db::SmolvmDb::open()?;
        let review = match review {
            Some(review) => review,
            None => crate::db::launch_admission::LaunchReview::capture(&db, Some(&name))?,
        };
        review.check_name(Some(&name))?;
        review.validate(&db)?;
        // Launch access may create or grow disks before start_via_subprocess.
        // Observation remains available while a transfer owns the machine.
        let _admission = match access {
            DiskAccess::Launch { .. } if creation.is_some() => None,
            DiskAccess::Launch { .. } => {
                Some(crate::db::SmolvmDb::open()?.admit_workload_mutation(Some(&name), &[])?)
            }
            DiskAccess::Observe => None,
        };
        let storage_dir = vm_data_dir(&name);
        // A machine whose storage disk is a mighty volume: attach it and point
        // the storage path at its device before anything resolves that path.
        // While the machine is stopped the volume is detached and the path
        // leads nowhere.
        #[cfg(unix)]
        if matches!(access, DiskAccess::Launch { .. }) {
            crate::mighty_volume::prepare_for_launch(&storage_dir)?;
        }
        let (storage_path, storage_format) =
            resolve_disk_image(&storage_dir, crate::storage::STORAGE_DISK_FILENAME);
        let (overlay_path, overlay_format) =
            resolve_disk_image(&storage_dir, crate::storage::OVERLAY_DISK_FILENAME);
        let _creation_preparation = creation
            .map(|owner| {
                owner.admit_preparation(&[
                    storage_path.clone(),
                    overlay_path.clone(),
                    storage_dir.join("agent.sock"),
                ])
            })
            .transpose()?;
        let _preparation = match access {
            DiskAccess::Launch { .. } if creation.is_none() => {
                Some(db.reserve_reviewed_vm_preparation(
                    &review,
                    Some(&name),
                    &storage_path,
                    &[overlay_path.clone(), storage_dir.join("agent.sock")],
                )?)
            }
            _ => None,
        };
        let rootfs_path = match access {
            DiskAccess::Launch { .. } => Self::launch_rootfs_path(&name)?,
            DiskAccess::Observe => Self::default_rootfs_path()?,
        };
        // Named VMs get their own storage disk. A launch commits the name→hash
        // binding on first call and detects collisions on subsequent calls
        // (refusing to open a hash dir that belongs to a different name); an
        // observation only verifies an existing binding.
        match access {
            DiskAccess::Observe => observe_vm_dir(&name)?,
            DiskAccess::Launch { .. } => ensure_vm_dir(&name)?,
        };

        // A fork clone has a `.qcow2` copy-on-write overlay in place of the
        // `.raw` disk; detect it by file presence (the on-disk file is the
        // source of truth) and open it as-is rather than creating/formatting.
        let storage_disk = open_storage_disk_for_manager(&storage_path, storage_format, access)?;
        let overlay_disk = open_overlay_disk_for_manager(&overlay_path, overlay_format, access)?;

        Self::new_internal(
            Some(name),
            rootfs_path,
            storage_disk,
            overlay_disk,
            Some(review),
        )
    }

    /// Open a named VM to observe or reconnect to it: status, list, stop,
    /// exec. Creates nothing on disk; a machine that was never started is
    /// opened with absent disk handles, and launching from such a manager is
    /// refused. Launch paths use [`Self::for_vm_with_sizes`].
    pub fn for_vm(name: impl Into<String>) -> Result<Self> {
        Self::open(name, DiskAccess::Observe)
    }

    /// The agent rootfs this launch boots.
    fn rootfs_path(&self) -> PathBuf {
        self.rootfs_override
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| self.rootfs_path.clone())
    }

    /// Get the VM name if this is a named agent.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Names of clones whose older disk lineage requires this VM to stay
    /// frozen. A fork-and-continue generation has already pivoted this source
    /// onto a distinct writable overlay and is safe to restart.
    fn restart_blocking_dependent_clones(&self) -> Result<Vec<String>> {
        let Some(name) = self.name() else {
            return Ok(Vec::new()); // the unnamed/default manager is never a fork base
        };
        let db = crate::db::SmolvmDb::open()?;
        crate::agent::fork::restart_blocking_dependent_clones(&db, name)
    }

    /// The agent rootfs a launch of `name` boots. A pending live restore
    /// boots the rootfs its checkpoint pinned (the host's installed one while
    /// its digest matches, else the store's copy; see `rootfs_store`), since
    /// the captured processes keep that userland mapped. Any other launch is a
    /// cold boot on the installed rootfs.
    fn launch_rootfs_path(name: &str) -> Result<PathBuf> {
        if let Some(digest) = crate::portable_checkpoint::pinned_rootfs_digest(&vm_data_dir(name)) {
            let path = crate::agent::rootfs_store::resolve(&digest)?;
            tracing::info!(machine = name, digest, rootfs = %path.display(), "booting the agent rootfs the restore pinned");
            return Ok(path);
        }
        Self::default_rootfs_path()
    }

    /// Get the default path for the agent rootfs.
    ///
    /// Checks `SMOLVM_AGENT_ROOTFS` env var first, then falls back to the
    /// platform data directory (`~/.local/share/smolvm/agent-rootfs` on Linux,
    /// `~/Library/Application Support/smolvm/agent-rootfs` on macOS).
    pub fn default_rootfs_path() -> Result<PathBuf> {
        if let Ok(path) = std::env::var("SMOLVM_AGENT_ROOTFS") {
            return Ok(PathBuf::from(path));
        }

        // SDKs bundle the rootfs as a tarball (they can't ship a dir tree with
        // symlinks/modes through a wheel) and point us at it. Extract it once to a
        // cache dir and use that, so `npm i` / `pip install` is self-contained
        // with no separate engine install. Re-extracts when the tarball changes
        // (a new SDK version ships a newer agent).
        if let Some(tar) = crate::embedded::bundle::agent_rootfs_tar() {
            return Self::ensure_extracted_rootfs(Path::new(&tar));
        }

        // Distribution layout: the binary sits next to its rootfs. The macOS /
        // Linux tarballs use a wrapper script that sets SMOLVM_AGENT_ROOTFS, but
        // the Windows release ships `smolvm.exe` with no wrapper, so resolve the
        // rootfs relative to the executable: prefer an already-extracted
        // `agent-rootfs/` dir, else extract a bundled `agent-rootfs.tar[.gz]`
        // once (a `.zip` can't carry the Linux dir tree with its symlinks/modes).
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            let dir = exe_dir.join("agent-rootfs");
            if dir.is_dir() {
                return Ok(dir);
            }
            for name in [
                "agent-rootfs.tar.zst",
                "agent-rootfs.tar.gz",
                "agent-rootfs.tar",
            ] {
                let tar = exe_dir.join(name);
                if tar.is_file() {
                    return Self::ensure_extracted_rootfs(&tar);
                }
            }
        }

        let data_dir = smolvm_paths::data_local_dir()
            .or_else(smolvm_paths::data_dir)
            .ok_or_else(|| Error::storage("resolve path", "could not determine data directory"))?;

        Ok(data_dir.join("smolvm").join("agent-rootfs"))
    }

    /// Resolve the agent rootfs an operation should use, and insist it is real.
    ///
    /// `explicit` is a caller-supplied override (`--rootfs-dir`, a checkpoint's
    /// `rootfs_dir`) and wins outright. Otherwise this is exactly what a machine
    /// boots with — [`Self::default_rootfs_path`] — so `pack create`, checkpoints
    /// and `machine run` can never disagree about which agent they mean.
    ///
    /// The result is checked for `sbin/init` via `symlink_metadata`: that entry
    /// is a symlink to a guest-only path, so `exists()` would follow it and
    /// wrongly report a perfectly good rootfs as missing.
    pub fn resolve_rootfs_path(explicit: Option<PathBuf>, what: &str) -> Result<PathBuf> {
        let dir = match explicit {
            Some(dir) => dir,
            None => Self::default_rootfs_path()?,
        };
        if std::fs::symlink_metadata(dir.join("sbin/init")).is_ok() {
            return Ok(dir);
        }
        Err(Error::agent(
            what,
            format!(
                "could not find agent rootfs at {}; set SMOLVM_AGENT_ROOTFS or reinstall",
                dir.display()
            ),
        ))
    }

    /// Decide whether a staged extraction is usable, given tar's exit status.
    ///
    /// `sbin/init` is the guest's exec target and the last entry to survive a
    /// failed symlink creation, so its presence is the acceptance test. It is
    /// checked with `symlink_metadata`, not `exists`, because it is a symlink to
    /// a guest-only path that would not resolve on the host: the same rule
    /// [`Self::resolve_rootfs_path`] applies, so the two can never disagree.
    fn accept_extraction(staged: &Path, status: std::process::ExitStatus) -> Result<()> {
        if std::fs::symlink_metadata(staged.join("sbin/init")).is_ok() {
            return Ok(());
        }
        Err(Error::storage(
            "extract rootfs tar",
            format!(
                "the agent rootfs extracted without sbin/init (tar exited with {status}): \
                 this host could not create the rootfs's symlinks.\n  On Windows, enable \
                 Developer Mode (Settings > Privacy & security > For developers) or run smolvm \
                 once from an elevated shell, then run again. Nothing was cached, so there is \
                 nothing to delete first."
            ),
        ))
    }

    /// Extract a bundled agent-rootfs tarball to a cache dir (idempotent) and
    /// return that dir. Keyed by the tarball's size+mtime so a newer SDK build
    /// re-extracts; extraction is staged in a temp dir then atomically renamed so
    /// concurrent SDK processes never see a half-extracted rootfs.
    fn ensure_extracted_rootfs(tar: &Path) -> Result<PathBuf> {
        let meta =
            std::fs::metadata(tar).map_err(|e| Error::storage("stat rootfs tar", e.to_string()))?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = format!("{:x}-{:x}", meta.len(), mtime);

        let base = smolvm_paths::cache_dir()
            .ok_or_else(|| Error::storage("resolve cache dir", "no cache directory"))?
            .join("smolvm")
            .join("rootfs");
        let dest = base.join(&key);
        if dest.join(".extracted").exists() {
            return Ok(dest);
        }

        std::fs::create_dir_all(&base)
            .map_err(|e| Error::storage("create rootfs cache", e.to_string()))?;
        let tmp = base.join(format!(".tmp-{}-{}", std::process::id(), key));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)
            .map_err(|e| Error::storage("create rootfs staging", e.to_string()))?;

        // Use the system `tar` — it preserves symlinks (e.g. /sbin/init) and modes
        // (the executable agent), which the tar crate handling here would not need
        // to reimplement. Extraction runs on the host before VM boot (unsandboxed).
        let status = if tar.extension().is_some_and(|ext| ext == "zst") {
            Self::extract_zstd_tar(tar, &tmp)
        } else {
            std::process::Command::new("tar")
                .arg("-xpf")
                .arg(tar)
                .arg("-C")
                .arg(&tmp)
                .status()
                .map_err(|e| Error::storage("extract rootfs tar", e.to_string()))
        };
        let status = match status {
            Ok(status) => status,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err(e);
            }
        };
        // tar's exit status cannot decide this on its own: a healthy Windows
        // extraction also exits non-zero, on the extended-attribute warning.
        if let Err(e) = Self::accept_extraction(&tmp, status) {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
        if !status.success() {
            tracing::warn!(
                "rootfs tar extraction exited with {status} but sbin/init landed; continuing"
            );
        }
        let _ = std::fs::write(tmp.join(".extracted"), b"");
        // Atomic publish; if another process won the race, just use theirs.
        match std::fs::rename(&tmp, &dest) {
            Ok(()) => {}
            Err(_) if dest.join(".extracted").exists() => {
                let _ = std::fs::remove_dir_all(&tmp);
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                return Err(Error::storage("publish extracted rootfs", e.to_string()));
            }
        }
        Ok(dest)
    }

    /// Extract a zstd-compressed rootfs tarball into `dest`: decompressed here
    /// and streamed into the system `tar`, which then needs no `zstd` program
    /// of its own (GNU tar shells out to one for `.zst`, and hosts often lack it).
    fn extract_zstd_tar(tar: &Path, dest: &Path) -> Result<std::process::ExitStatus> {
        let fail = |e: std::io::Error| Error::storage("extract rootfs tar", e.to_string());
        let mut decoder = zstd::stream::read::Decoder::new(std::fs::File::open(tar).map_err(fail)?)
            .map_err(fail)?;
        let mut child = std::process::Command::new("tar")
            .arg("-xpf")
            .arg("-")
            .arg("-C")
            .arg(dest)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(fail)?;
        let copied = {
            let mut stdin = child.stdin.take().expect("tar stdin is piped");
            std::io::copy(&mut decoder, &mut stdin)
        };
        let status = child.wait().map_err(fail)?;
        // A decode error means a damaged tarball, whatever tar made of the rest.
        copied.map_err(fail)?;
        Ok(status)
    }

    /// Get the current state of the agent.
    pub fn state(&self) -> AgentState {
        self.inner.lock().state
    }

    /// The launch settings a running VM differs in from `mounts`, `ports` and
    /// `resources`, or `None` when it matches or its settings are not known.
    pub fn running_config_differences(
        &self,
        mounts: &[HostMount],
        ports: &[PortMapping],
        resources: &VmResources,
    ) -> Option<Vec<&'static str>> {
        let inner = self.inner.lock();
        if !matches!(inner.config_state, ConfigState::Known) {
            return None;
        }
        let differences = config_differences(&inner, mounts, ports, resources);
        (!differences.is_empty()).then_some(differences)
    }

    /// Check if the agent is running.
    pub fn is_running(&self) -> bool {
        self.state() == AgentState::Running
    }

    /// If cached state is Running but the process is not actually alive,
    /// reset to Stopped so that start paths can proceed. This handles the
    /// case where a VM crashed without going through `stop()`.
    fn reset_stale_running_state(&self) {
        let mut inner = self.inner.lock();
        if inner.state == AgentState::Running && !self.is_process_alive_inner(&inner) {
            tracing::info!("resetting stale Running state to Stopped (VM process is dead)");
            inner.state = AgentState::Stopped;
            inner.child = None;
            #[cfg(unix)]
            {
                inner.vm_lock_handle = None;
            }
        }
    }

    /// Force the in-memory state back to `Stopped` and release the per-VM lock,
    /// after the VM process has already been stopped out-of-band (the HTTP stop
    /// path kills the recorded PID directly rather than via this manager).
    ///
    /// The serve process holds the `vm.lock` flock for the lifetime of the
    /// registry's `AgentManager`; if `vm_lock_handle` is not dropped here, the
    /// serve process keeps holding the lock and a subsequent start fails to
    /// re-acquire it ("another process is already starting or running this VM").
    /// Only call once the process is confirmed dead.
    pub fn mark_stopped(&self) {
        let mut inner = self.inner.lock();
        inner.state = AgentState::Stopped;
        inner.child = None;
        #[cfg(unix)]
        {
            inner.vm_lock_handle = None;
        }
    }

    /// Return consistent (state, pid) for API status responses.
    ///
    /// Clears the PID when effective state is `Stopped`, so clients never
    /// see a stale PID paired with a stopped state.
    pub fn effective_status(&self) -> (AgentState, Option<i32>) {
        let inner = self.inner.lock();
        let state = if inner.state == AgentState::Running && !self.is_process_alive_inner(&inner) {
            AgentState::Stopped
        } else {
            inner.state
        };
        let pid = if state == AgentState::Stopped {
            None
        } else {
            inner.child.as_ref().map(|c| c.pid())
        };
        (state, pid)
    }

    /// Get the vsock socket path.
    pub fn vsock_socket(&self) -> &Path {
        &self.vsock_socket
    }

    /// Get the console log path.
    pub fn console_log(&self) -> Option<&Path> {
        self.console_log.as_deref()
    }

    /// The guest console's contents, when the file exists and has anything in
    /// it. Read at failure time: the file lives only as long as the VM
    /// directory, which an ephemeral run removes on the way out.
    ///
    /// The file is in the machine's directory, which the machine's own user
    /// may control: it is read without following a link, and only its last
    /// [`MAX_CONSOLE_LOG_READ`] bytes, as much as an error message carries.
    fn read_console_log(&self) -> Option<String> {
        crate::nofollow::read_file_tail(self.console_log.as_deref()?, MAX_CONSOLE_LOG_READ)
            .ok()
            .map(|content| String::from_utf8_lossy(&content).trim().to_string())
            .filter(|content| !content.is_empty())
    }

    /// The boot process's startup log, as [`Self::read_console_log`] reads
    /// the console: no link followed, its tail only.
    fn read_startup_log(&self) -> Option<String> {
        crate::nofollow::read_file_tail(&self.startup_error_log, MAX_CONSOLE_LOG_READ)
            .ok()
            .map(|content| String::from_utf8_lossy(&content).trim().to_string())
            .filter(|content| !content.is_empty())
    }

    /// Get the storage disk path.
    pub fn storage_path(&self) -> &Path {
        self.storage_disk.path()
    }

    /// Get the overlay disk path.
    pub fn overlay_path(&self) -> &Path {
        self.overlay_disk.path()
    }

    /// Check if an agent is already running (socket exists + responds to ping).
    ///
    /// Returns Some(()) if agent is running and reachable, None otherwise.
    /// This also updates the internal state to Running if successful.
    pub fn try_connect_existing(&self) -> Option<()> {
        self.try_connect_existing_with_pid(None)
    }

    /// Try to reconnect to an existing agent with a known PID.
    ///
    /// If the PID is provided and the process is alive, sets the child process.
    /// Falls back to reading the PID file if no PID is provided.
    /// Returns Some(()) if agent is running and reachable, None otherwise.
    pub fn try_connect_existing_with_pid(&self, pid: Option<i32>) -> Option<()> {
        self.try_connect_existing_with_pid_and_start_time(pid, None)
    }

    /// Try to reconnect to an existing agent with a known PID and expected start time.
    ///
    /// The `expected_start_time` is the start time stored when the VM was originally
    /// launched. If provided, it is used to verify the PID hasn't been recycled by the OS.
    pub fn try_connect_existing_with_pid_and_start_time(
        &self,
        pid: Option<i32>,
        expected_start_time: Option<u64>,
    ) -> Option<()> {
        self.validate_control_identity().ok()?;
        if !self.vsock_socket.exists() {
            return None;
        }

        // Resolve PID and start time.
        // If caller provides expected_start_time, use it (DB source of truth).
        // Otherwise fall back to PID file which stores both PID and start time.
        let (effective_pid, pid_start_time) = if let Some(p) = pid {
            (
                Some(p),
                expected_start_time.or_else(|| {
                    // Caller didn't provide start time — try PID file as fallback
                    self.read_pid_file_with_start_time()
                        .and_then(|(file_pid, st)| if file_pid == p { st } else { None })
                }),
            )
        } else {
            match self.read_pid_file_with_start_time() {
                Some((p, st)) => (Some(p), st),
                None => (None, None),
            }
        };

        // Try to ping the agent. Probe-timeout connect (3 s), not the default
        // client (30 s read timeout): this client only carries the liveness
        // ping and is dropped after. Against a frozen fork-base golden the
        // unix socket accepts (libkrun holds the listener) but the paused
        // guest never replies, so the default timeout stalled every caller —
        // most visibly `serve start`, which pings each persisted machine
        // during its reconnect scan and sat silent for 30 s per frozen golden
        // before binding its port.
        if let Ok(mut client) = super::AgentClient::connect_for_state_probe(&self.vsock_socket) {
            if client.ping().is_ok() {
                // The socket may have been replaced while connect/ping waited.
                self.validate_control_identity().ok()?;
                self.launch_review
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .validate_execution(
                        &crate::db::SmolvmDb::open().ok()?,
                        effective_pid.map(|pid| (pid, pid_start_time)),
                    )
                    .ok()?;
                // Update internal state to reflect running
                let mut inner = self.inner.lock();
                inner.state = AgentState::Running;
                // Only store child PID if identity is verified via start time.
                // Without verification, stop() could signal the wrong process.
                if let Some(p) = effective_pid {
                    if process::is_our_process_strict(p, pid_start_time) {
                        inner.child = Some(ChildProcess::from_identity(p, pid_start_time));
                    } else {
                        tracing::debug!(
                            pid = p,
                            "skipping child PID storage: identity not verified"
                        );
                    }
                }
                // Restore the running VM config from disk so that
                // ensure_running_with_full_config can accurately compare
                // the requested config against the actual running config.
                if matches!(inner.config_state, ConfigState::Unknown) {
                    match self.load_running_config() {
                        Ok(config) => {
                            inner.mounts = config.mounts;
                            inner.ports = config.ports;
                            inner.resources = config.resources;
                            inner.forkable = config.forkable;
                            inner.config_state = ConfigState::Known;
                        }
                        Err(reason) => {
                            tracing::warn!(
                                reason = %reason,
                                "could not restore running VM config; \
                                 config changes will force restart"
                            );
                            inner.config_state = ConfigState::LoadFailed(reason);
                        }
                    }
                }
                return Some(());
            }
        }

        None
    }

    /// Read PID and start time from the PID file.
    ///
    /// The machine's own user may rewrite it: [`process::read_machine_pid_file`].
    fn read_pid_file_with_start_time(&self) -> Option<(i32, Option<u64>)> {
        process::read_machine_pid_file(&self.pid_file)
    }

    /// Save the running VM config to disk so future CLI invocations can
    /// restore the actual config of a detached VM on reconnect.
    ///
    /// Written whole (a new file renamed over it) to avoid partial/corrupt
    /// reads, and never through a link left in the machine's directory.
    fn save_running_config(
        &self,
        mounts: &[HostMount],
        ports: &[PortMapping],
        resources: &VmResources,
    ) {
        let config = RunningVmConfig {
            version: RunningVmConfig::CURRENT_VERSION,
            mounts: mounts.to_vec(),
            ports: ports.to_vec(),
            resources: resources.clone(),
            // Read from inner: the launch path sets `inner.forkable` before this
            // runs, so the persisted config records how the VM was actually booted.
            forkable: self.inner.lock().forkable,
        };
        match serde_json::to_string(&config) {
            Ok(json) => {
                if let Err(e) = write_running_config(&self.config_file, json.as_bytes()) {
                    tracing::warn!(error = %e, "failed to write VM config file");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize VM config");
            }
        }
    }

    /// Load the running VM config from disk.
    ///
    /// Returns an error string describing why the load failed, so callers
    /// can log it and treat the config as unknown (fail-closed).
    fn load_running_config(&self) -> std::result::Result<RunningVmConfig, String> {
        let content = read_running_config(&self.config_file)
            .map_err(|e| format!("config file {}: {}", self.config_file.display(), e))?;
        serde_json::from_slice(&content)
            .map_err(|e| format!("invalid JSON in {}: {}", self.config_file.display(), e))
    }

    /// Get the child PID if known.
    /// How the VM process ended, if it has: the signal that killed it or its
    /// exit code, with the last line of its startup log when there is one.
    /// `None` while it is still running or when it was never spawned.
    pub fn death_reason(&self) -> Option<String> {
        let pid = self.child_pid()?;
        // A request fails the instant the guest drops the connection, which
        // can be a moment before the VM process itself is gone (the guest
        // reboots on a panic, and the VMM exits with it). Give it that moment
        // rather than reporting a live process and losing the reason.
        let mut exit_code = None;
        for _ in 0..30 {
            exit_code = process::try_wait(pid);
            if exit_code.is_some() || !process::is_alive(pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if exit_code.is_none() && process::is_alive(pid) {
            return None;
        }
        let log = self.read_startup_log();
        let console = self.read_console_log();
        Some(boot_failure_reason(
            exit_code,
            log.as_deref(),
            console.as_deref(),
        ))
    }

    /// The PID of the VM process this manager spawned, once it has.
    pub fn child_pid(&self) -> Option<i32> {
        self.inner.lock().child.as_ref().map(|c| c.pid())
    }

    /// Get the VM process ID and its captured start time for verified external cleanup.
    ///
    /// Prefers the in-memory child handle (start time captured at spawn).
    /// Otherwise retains the PID from the original database review. Only an
    /// unregistered helper falls back to its runtime PID file.
    /// Returns `None` if neither source has a PID.
    pub fn pid_and_start_time(&self) -> Option<(i32, Option<u64>)> {
        {
            let inner = self.inner.lock();
            if let Some(child) = &inner.child {
                return Some((child.pid(), child.start_time()));
            }
        }
        if let Some((pid, start)) = self
            .launch_review
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observed_execution()
        {
            return pid.map(|pid| (pid, start));
        }
        self.read_pid_file_with_start_time()
    }

    fn validate_control_identity(&self) -> Result<()> {
        let child = self
            .inner
            .lock()
            .child
            .as_ref()
            .map(|child| (child.pid(), child.start_time()));
        self.launch_review
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .validate_execution(&crate::db::SmolvmDb::open()?, child)
    }

    pub(crate) fn admit_control_mutation(
        &self,
    ) -> Result<crate::db::transfer_admission::MutationGuard> {
        let db = crate::db::SmolvmDb::open()?;
        let admission = match self.name() {
            Some(name) => db.admit_machine_mutation(name)?,
            None => db.admit_workload_mutation(None, &[self.storage_disk.path().to_path_buf()])?,
        };
        self.validate_control_identity()?;
        Ok(admission)
    }

    pub(crate) fn reserve_control_operation(&self) -> Result<ControlOperation> {
        let db = crate::db::SmolvmDb::open()?;
        let admission = self.admit_control_mutation()?;
        let child = self
            .inner
            .lock()
            .child
            .as_ref()
            .map(|c| (c.pid(), c.start_time()));
        let record = self
            .launch_review
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .review_execution_record(&db, child)?;
        let ownership = match record {
            Some(record) => {
                let runtime = self.vsock_socket.parent().ok_or_else(|| {
                    Error::agent_conflict("control machine", "machine runtime directory is missing")
                })?;
                let guard = db.reserve_vm_control(
                    &record,
                    runtime,
                    &[
                        self.storage_disk.path().to_path_buf(),
                        self.overlay_disk.path().to_path_buf(),
                    ],
                )?;
                Some(guard)
            }
            None => None,
        };
        Ok(ControlOperation {
            manager: self.inner.clone(),
            _ownership: ownership,
            _admission: admission,
        })
    }

    /// Check if the VM process is actually alive using start-time-aware
    /// verification.
    ///
    /// Checks in-memory child handle first, then falls back to PID file.
    /// Returns `false` when neither source provides a PID (fail-closed).
    /// Uses `is_our_process` (lenient) so that a live process without
    /// start-time data is assumed to be ours rather than silently ignored.
    pub fn is_process_alive(&self) -> bool {
        let inner = self.inner.lock();
        self.is_process_alive_inner(&inner)
    }

    /// Inner liveness check that accepts a lock guard to avoid double-locking.
    fn is_process_alive_inner(&self, inner: &AgentInner) -> bool {
        // An embedding process is the VMM's parent: reap (and record) an exit
        // here, as serve's supervisor tick does.
        crate::process::reap_vm_children();
        // Try in-memory child handle first (has stored start time)
        if let Some(child) = inner.child.as_ref() {
            return crate::process::is_our_process(child.pid(), child.start_time());
        }

        // Fall back to PID file (covers orphan/reconnect paths)
        if let Some((pid, start_time)) = self.read_pid_file_with_start_time() {
            return crate::process::is_our_process(pid, start_time);
        }

        // No PID source — fail closed
        false
    }

    /// Connect to the running agent and return a client.
    ///
    /// Uses retry logic to handle transient connection failures.
    pub fn connect(&self) -> crate::error::Result<super::AgentClient> {
        let validate = || {
            self.launch_review
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .validate(&crate::db::SmolvmDb::open()?)
        };
        // A queued caller may still hold an entry retired by discovery. A
        // name-derived socket is not authority to connect to its replacement.
        validate()?;
        let mut client = super::AgentClient::connect_with_retry(&self.vsock_socket)?;
        validate()?;
        // Every pull through this connection follows the machine's provenance:
        // an image a pack or checkpoint chose never gets this host's logins.
        if let Some(name) = &self.name {
            if let Some(record) = crate::db::SmolvmDb::open()?.get_vm(name)? {
                if record.image_from_artifact || record.source_smolmachine.is_some() {
                    client.withhold_registry_logins();
                }
            }
        }
        Ok(client)
    }

    pub(crate) fn matches_record_incarnation(&self, record: &crate::config::VmRecord) -> bool {
        self.launch_review
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .matches_record(record)
    }

    /// Finish an owned creation using the record returned by its publication
    /// transaction. An existing machine/controller cannot be rebound this way.
    pub(crate) fn bind_created_record(
        &self,
        db: &crate::db::SmolvmDb,
        record: &crate::config::VmRecord,
    ) -> Result<()> {
        if self.name() != Some(record.name.as_str()) || self.inner.lock().child.is_some() {
            return Err(Error::agent_conflict(
                "register creation",
                "manager is not this unpublished creation",
            ));
        }
        let mut review = self
            .launch_review
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if review.identity().is_some() {
            return Err(Error::agent_conflict(
                "register creation",
                "manager already belongs to a published machine",
            ));
        }
        let published = crate::db::launch_admission::LaunchReview::from_record(record)?;
        published.validate(db)?;
        *review = published;
        Ok(())
    }

    pub(crate) fn same_record_as(&self, other: &Self) -> bool {
        let identity = self
            .launch_review
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .identity();
        identity.is_some()
            && identity
                == other
                    .launch_review
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .identity()
    }

    pub(crate) fn matches_record_execution(&self, record: &crate::config::VmRecord) -> bool {
        let child = self
            .inner
            .lock()
            .child
            .as_ref()
            .map(|child| (Some(child.pid()), child.start_time()));
        let review = self
            .launch_review
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        review.matches_record(record)
            && child.or(review.observed_execution()) == Some((record.pid, record.pid_start_time))
    }

    pub(crate) fn require_record_incarnation(
        &self,
        record: &crate::config::VmRecord,
    ) -> Result<()> {
        if !self.matches_record_incarnation(record) {
            return Err(Error::agent_conflict(
                "use machine entry",
                "machine changed since this request acquired its entry; look it up again",
            ));
        }
        Ok(())
    }

    /// Get the currently configured mounts.
    pub fn mounts(&self) -> Vec<HostMount> {
        self.inner.lock().mounts.clone()
    }

    /// Check if the given mounts match the currently running agent's mounts.
    pub fn mounts_match(&self, mounts: &[HostMount]) -> bool {
        let inner = self.inner.lock();
        inner.mounts == mounts
    }

    /// Check if the given resources match the currently running agent's resources.
    pub fn resources_match(&self, resources: VmResources) -> bool {
        let inner = self.inner.lock();
        inner.resources == resources
    }

    /// Check if the given port mappings match the currently running agent's ports.
    pub fn ports_match(&self, ports: &[PortMapping]) -> bool {
        let inner = self.inner.lock();
        inner.ports == ports
    }

    /// Ensure the agent is running with the specified mounts.
    ///
    /// If the agent is running with different mounts, it will be restarted.
    pub fn ensure_running_with_mounts(&self, mounts: Vec<HostMount>) -> Result<bool> {
        self.ensure_running_with_full_config(
            mounts,
            Vec::new(),
            VmResources::default(),
            Default::default(),
        )
    }

    /// Ensure the agent is running with the specified mounts and resources.
    ///
    /// If the agent is running with different mounts or resources, it will be restarted.
    pub fn ensure_running_with_config(
        &self,
        mounts: Vec<HostMount>,
        resources: VmResources,
    ) -> Result<bool> {
        self.ensure_running_with_full_config(mounts, Vec::new(), resources, Default::default())
    }

    /// Re-attach this machine's pre-extracted packed layers if the caller did
    /// not already wire them.
    ///
    /// The implicit-start preflight (`ensure_machine_running`) passes
    /// `default()` features when the VM is already up, to skip the macOS hdiutil
    /// mount on the exec hot path. If that preflight then detects a config
    /// change and restarts, the relaunch would otherwise drop the packed layers
    /// and the guest would fall back to a registry pull (broken offline). The
    /// layers are discoverable from the machine name alone — derive the
    /// per-machine directory, re-acquire the lease, and set `packed_layers_dir`.
    /// A no-op when layers are already wired (an explicit-start path set
    /// `packed_layers_dir` and its mount is still live), when this is not a named
    /// machine, or when nothing was extracted (image/registry-sourced machine).
    /// macOS mount cost only; a compile-time no-op on Linux.
    fn rewire_packed_layers_if_extracted(
        &self,
        features: &mut launcher::LaunchFeatures,
    ) -> Result<()> {
        if features.packed_layers_dir.is_some() {
            return Ok(());
        }
        let Some(name) = self.name.as_deref() else {
            return Ok(());
        };
        let cache_dir = machine_layers_cache_dir(name);
        if !smolvm_pack::extract::is_extracted(&cache_dir) {
            return Ok(());
        }
        // This runs only on the relaunch path, after stop()/reset_stale_running_state,
        // so this VM is no longer using the volume. The original start leaked a lease
        // to keep it mounted; drop that stale mount before acquiring a fresh one.
        // force_detach preserves the mount if fork children still reference it; the
        // acquisition then reuses it without disturbing their host handles.
        // Gated by the same conditions as the re-acquire below, so the
        // explicit-start paths (features already `Some`, mount still live) return
        // early above and never detach. macOS hdiutil detach; a no-op on Linux.
        smolvm_pack::extract::force_detach_layers_volume(&cache_dir);
        match smolvm_pack::extract::acquire_layers_lease(&cache_dir, false) {
            Ok(lease) => {
                features.packed_layers_dir = Some(lease.path.clone());
                // Keep the volume mounted for the VM's lifetime; the stop/delete
                // handlers detach it (see `machine_layers_cache_dir`).
                std::mem::forget(lease);
            }
            Err(e) => {
                return Err(Error::agent("re-attach packed layers", e.to_string()));
            }
        }
        Ok(())
    }

    /// Ensure the agent is running with the specified mounts, ports, and resources.
    ///
    /// If the agent is running with different configuration, it will be restarted.
    /// Returns `true` if the VM was freshly started/restarted, `false` if reused.
    pub fn ensure_running_with_full_config(
        &self,
        mounts: Vec<HostMount>,
        ports: Vec<PortMapping>,
        resources: VmResources,
        mut features: launcher::LaunchFeatures,
    ) -> Result<bool> {
        let _admission = crate::db::SmolvmDb::open()?.admit_workload_mutation(
            self.name(),
            &mounts
                .iter()
                .map(|mount| mount.source.clone())
                .collect::<Vec<_>>(),
        )?;
        if let Some(name) = self.name() {
            if let Some(record) = crate::db::SmolvmDb::open()?.get_vm(name)? {
                if record.paused_checkpoint.is_some() && !features.resume_paused {
                    return Err(Error::agent_conflict(
                        "start machine",
                        "machine is paused; use resume to preserve its execution state",
                    ));
                }
                if features.resume_paused
                    && crate::portable_checkpoint::pending_dir(&vm_data_dir(name)).is_none()
                {
                    return Err(Error::agent_conflict(
                        "resume machine",
                        "no prepared checkpoint; refusing a fresh boot",
                    ));
                }
            }
        }
        // Check if agent is already running with the same configuration.
        // try_connect_existing restores config from disk on reconnect,
        // so the comparison below is accurate even for detached VMs.
        let reachable = self.try_connect_existing().is_some();
        if reachable {
            let inner = self.inner.lock();
            match &inner.config_state {
                ConfigState::Known => {
                    if inner.mounts == mounts
                        && inner.ports == ports
                        && inner.resources == resources
                    {
                        return Ok(false);
                    }
                    // Config is known but doesn't match — fall through to restart.
                }
                ConfigState::LoadFailed(reason) => {
                    // Fail-closed: cannot verify running config matches requested,
                    // so force restart to ensure correct isolation/network settings.
                    tracing::info!(
                        reason = %reason,
                        "forcing VM restart: running config unknown"
                    );
                }
                ConfigState::Unknown => {
                    // This shouldn't happen (try_connect_existing always resolves
                    // Unknown to Known or LoadFailed), but fail-closed just in case.
                    tracing::info!("forcing VM restart: config state still unknown");
                }
            }
        }

        // If running with different/unknown config, we need to restart
        let needs_restart = {
            let inner = self.inner.lock();
            inner.state == AgentState::Running
        };

        if needs_restart {
            if let Some(name) = self.name() {
                if let Some(record) = crate::db::SmolvmDb::open()?.get_vm(name)? {
                    reject_missing_external_interceptor(
                        &record,
                        features.external_interceptor.as_ref(),
                    )?;
                }
            }
            let reason = {
                let inner = self.inner.lock();
                match (reachable, &inner.config_state) {
                    (false, _) => "agent unreachable".to_string(),
                    (true, ConfigState::Known) => format!(
                        "{} changed",
                        config_differences(&inner, &mounts, &ports, &resources).join(", ")
                    ),
                    (true, _) => "running config unknown".to_string(),
                }
            };
            // An unreachable VM's own console is the only record of why it
            // stopped answering, and the relaunch below starts a new one.
            let console_tail = (!reachable)
                .then(|| self.read_console_log())
                .flatten()
                .map(|console| console_tail(&console, CONSOLE_TAIL_BYTES));
            tracing::warn!(%reason, console_tail = console_tail.as_deref().unwrap_or(""), "restarting agent VM");
            self.stop()?;
        } else {
            // try_connect_existing failed but state may still be Running (crashed VM).
            // Reset to Stopped so start_with_full_config can proceed.
            self.reset_stale_running_state();
        }

        // Re-attach packed layers if a config-change restart dropped them
        // (see `rewire_packed_layers_if_extracted`).
        self.rewire_packed_layers_if_extracted(&mut features)?;

        // Preserve forkability across the restart. `forkable` is durable in the
        // control DB, but this path uses whatever features the caller assembled —
        // usually non-forkable — so without this a routine reconfigure relaunches
        // a forkable golden without memfd-backed RAM, silently breaking every
        // later fork. `stop()` above leaves `inner.forkable` intact, so it still
        // reflects how the VM was actually running.
        if self.inner.lock().forkable {
            features.forkable = true;
        }

        // Start with new config
        self.start_with_full_config(mounts, ports, resources, features)?;
        Ok(true)
    }

    /// Ensure the agent is running.
    ///
    /// If the agent is not running, this starts it.
    /// If the agent is already running, this is a no-op.
    /// Returns `true` if the VM was freshly started, `false` if reused.
    pub fn ensure_running(&self) -> Result<bool> {
        // First, check if an agent is already running (from a previous invocation)
        if self.try_connect_existing().is_some() {
            return Ok(false);
        }

        // try_connect_existing failed — if state is stale Running (crashed VM),
        // reset to Stopped so we can start fresh.
        self.reset_stale_running_state();

        // Check internal state
        let state = self.state();

        match state {
            AgentState::Running => Ok(false), // shouldn't reach here after reset, but safe
            AgentState::Starting => {
                self.wait_for_ready()?;
                Ok(true)
            }
            AgentState::Stopped => {
                self.start()?;
                Ok(true)
            }
            AgentState::Stopping => {
                self.wait_for_stop()?;
                self.start()?;
                Ok(true)
            }
        }
    }

    /// Start the agent VM.
    pub fn start(&self) -> Result<()> {
        self.start_with_full_config(
            Vec::new(),
            Vec::new(),
            VmResources::default(),
            Default::default(),
        )
    }

    /// Start the agent VM with specified mounts.
    pub fn start_with_mounts(&self, mounts: Vec<HostMount>) -> Result<()> {
        self.start_with_full_config(
            mounts,
            Vec::new(),
            VmResources::default(),
            Default::default(),
        )
    }

    /// Start the agent VM with specified mounts and resources.
    pub fn start_with_config(&self, mounts: Vec<HostMount>, resources: VmResources) -> Result<()> {
        self.start_with_full_config(mounts, Vec::new(), resources, Default::default())
    }

    /// This VM's readiness-marker filename — **per VM** (`<base>.<vm-hash>`), not
    /// the shared protocol constant. A per-VM marker means concurrent boots can't
    /// race on one shared file, and under uid isolation each marker is pre-created
    /// 0600 owned by that VM's uid instead of world-writable. The host passes this
    /// name to the guest agent via the `SMOLVM_READY_MARKER` guest env var so both
    /// sides agree.
    fn ready_marker_name(&self) -> String {
        let hash = self
            .storage_disk
            .path()
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("default");
        format!("{}.{}", AGENT_READY_MARKER, hash)
    }

    /// Host path of this VM's per-VM readiness marker.
    fn ready_marker_path(&self) -> PathBuf {
        self.rootfs_path().join(self.ready_marker_name())
    }

    /// Common pre-launch setup: validate state, pre-format disks, clean markers.
    ///
    /// Called by both `start_with_full_config` (fork) and `start_via_subprocess`.
    /// Sets internal state to `Starting` and stores config. Returns error if
    /// the agent is not in the `Stopped` state.
    fn prepare_for_launch(
        &self,
        mounts: &[HostMount],
        ports: &[PortMapping],
        resources: VmResources,
    ) -> Result<()> {
        // Refuse to (re)launch a fork base while clones depend on it. Clones
        // CoW-read this VM's disks by path; re-running it would reopen them
        // writable and silently corrupt every clone. Clones don't need the base
        // process alive, so refusing is safe — delete the clones first to reuse
        // the name. Covers every launch path (CLI fork + subprocess) since both
        // funnel through here.
        let clones = self.restart_blocking_dependent_clones()?;
        if !clones.is_empty() {
            return Err(Error::agent(
                "start agent",
                format!(
                    "'{}' is a fork base for {} live clone(s) ({}); their disks are \
                     copy-on-write overlays backed by its disks, so it cannot be \
                     re-launched while they exist — delete the clones first",
                    self.name().unwrap_or_default(),
                    clones.len(),
                    clones.join(", ")
                ),
            ));
        }

        // Validate resources before doing anything else.
        resources.validate()?;

        // Acquire the per-VM file lock BEFORE checking state. This serializes
        // concurrent start attempts across OS processes. The lock is held
        // until stop/Drop releases it. If another process already holds the
        // lock (VM is running), we block briefly then re-check state.
        #[cfg(unix)]
        let lock_handle = {
            use std::os::unix::io::AsRawFd;
            // In the machine's directory: never created or opened through a
            // link the machine's own user left there ([`crate::nofollow`]).
            let lock_file = crate::nofollow::lock_file(&self.vm_lock)
                .map_err(|e| Error::agent("acquire VM lock", e.to_string()))?;
            let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    return Err(Error::agent(
                        "start agent",
                        "another process is already starting or running this VM",
                    ));
                }
                return Err(Error::agent("acquire VM lock", err.to_string()));
            }
            lock_file
        };

        // The launcher, not the VMM, owns vm.lock. A service restart releases
        // that lock while its VMM survives. Failed agent reconnect must not
        // authorize opening the surviving process's disks a second time.
        self.verify_no_persisted_process()?;
        // No VMM of this machine runs: what an earlier one left behind goes
        // before a new one is launched and its scope adopted.
        if let (Some(name), Some(dir)) = (self.name(), self.vsock_socket.parent()) {
            if let Ok(db) = crate::db::SmolvmDb::open() {
                sweep_machine_leftovers(name, &db, dir);
            }
        }

        // Check and update state
        {
            let mut inner = self.inner.lock();
            if inner.state != AgentState::Stopped {
                return Err(Error::agent(
                    "start agent",
                    "agent already starting or running",
                ));
            }
            inner.state = AgentState::Starting;
            inner.mounts = mounts.to_vec();
            inner.ports = ports.to_vec();
            inner.resources = resources;
            inner.config_state = ConfigState::Known;
            #[cfg(unix)]
            {
                inner.vm_lock_handle = Some(lock_handle);
            }
        }

        tracing::info!(
            rootfs = %self.rootfs_path().display(),
            storage = %self.storage_disk.path().display(),
            socket = %self.vsock_socket.display(),
            mount_count = mounts.len(),
            "preparing agent VM launch"
        );

        // Check KVM availability on Linux
        #[cfg(target_os = "linux")]
        {
            if let Err(e) = crate::platform::linux::check_kvm_available() {
                let mut inner = self.inner.lock();
                inner.state = AgentState::Stopped;
                return Err(e);
            }
        }

        // A manager opened to observe a never-started machine has no disks to
        // boot from; creating them here would be creating them at a guessed
        // size. Launches go through a manager opened with the machine's sizes.
        if !self.storage_disk.exists() || !self.overlay_disk.exists() {
            let mut inner = self.inner.lock();
            inner.state = AgentState::Stopped;
            return Err(Error::agent(
                "verify disks",
                format!(
                    "machine '{}' has no disks yet; they are created by a start with the machine's configured sizes",
                    self.name.as_deref().unwrap_or("default")
                ),
            ));
        }

        // Validate rootfs exists
        if !self.rootfs_path().exists() {
            let mut inner = self.inner.lock();
            inner.state = AgentState::Stopped;
            return Err(Error::agent(
                "verify rootfs",
                format!("agent rootfs not found: {}", self.rootfs_path().display()),
            ));
        }

        // Pre-format storage and overlay disks in parallel
        {
            let storage_disk = &self.storage_disk;
            let overlay_disk = &self.overlay_disk;
            std::thread::scope(|s| {
                let storage_handle = s.spawn(|| storage_disk.ensure_formatted());
                let overlay_result = overlay_disk.ensure_formatted();
                if let Err(e) = storage_handle.join().unwrap_or_else(|_| {
                    Err(crate::Error::storage("format storage", "thread panicked"))
                }) {
                    tracing::warn!(
                        error = %e,
                        "failed to pre-format disk on host"
                    );
                }
                if let Err(e) = overlay_result {
                    tracing::warn!(
                        error = %e,
                        "failed to pre-format overlay disk on host"
                    );
                }
            });
        }

        self.clear_previous_run_files();

        Ok(())
    }

    /// Remove per-run files the previous VMM process left in the VM dir.
    fn clear_previous_run_files(&self) {
        // Clean up old socket and this VM's stale (per-VM) readiness marker.
        let _ = std::fs::remove_file(&self.vsock_socket);
        let _ = std::fs::remove_file(self.ready_marker_path());
        // With the files a long previous run rotated aside.
        let _ = crate::log_rotation::cleanup_logs(&self.startup_error_log);
        // The egress counter restarts with the VMM; never report the last
        // run's total under the process about to be spawned.
        if let Some(dir) = self.vsock_socket.parent() {
            clear_egress_telemetry_at(&dir.join(EGRESS_TELEMETRY_FILE));
            // Same for the open-flow summary: the last run's connections must
            // not be read as the new process's.
            let flows = dir.join(EGRESS_FLOWS_FILE);
            let _ = std::fs::remove_file(flows.with_extension("tmp"));
            let _ = std::fs::remove_file(&flows);
        }
    }

    fn verify_no_persisted_process(&self) -> Result<()> {
        if let Some((pid, _)) = self.read_pid_file_with_start_time() {
            refuse_live_launch_pid(pid)?;
        }
        // The database can retain identity when a PID file is missing.
        if let Some(name) = self.name() {
            let db = crate::db::SmolvmDb::open()?;
            // A stopped machine keeps the PID of a process the kernel is
            // holding: refused while it is present, forgotten once it is gone.
            super::state_probe::refuse_start_while_held(&db, name)?;
            if let Some(record) = db.get_vm(name)? {
                if let Some(pid) = record.pid {
                    refuse_live_launch_pid(pid)?;
                }
            }
        }
        Ok(())
    }

    /// Preserve process identity and the launch lock unless teardown succeeds.
    fn abort_failed_launch(&self, pid: i32) -> Result<()> {
        self.inner.lock().child = Some(ChildProcess::new(pid));
        let identity = match process::process_start_time(pid) {
            Some(start) => format!("{pid}\n{start}"),
            None => pid.to_string(),
        };
        if let Err(error) =
            crate::nofollow::replace_file(&self.pid_file, identity.as_bytes(), 0o644)
        {
            tracing::warn!(pid, %error, "could not persist failed launch identity; retaining child handle");
        }
        process::stop_vm_process(pid, Duration::ZERO, process::VM_SIGKILL_TIMEOUT)?;
        if process::is_alive(pid) {
            return Err(Error::agent("abort launch", "VMM is still alive"));
        }
        let _ = std::fs::remove_file(&self.pid_file);
        self.mark_stopped();
        Ok(())
    }

    /// Common post-launch bookkeeping: store child PID, write config/PID files,
    /// wait for agent ready.
    ///
    /// Called by both `start_with_full_config` (fork) and `start_via_subprocess`.
    fn finalize_launch(
        &self,
        child_pid: i32,
        mounts: &[HostMount],
        ports: &[PortMapping],
        resources: &VmResources,
    ) -> Result<()> {
        let boot_start = std::time::Instant::now();

        // Store child process handle
        {
            let mut inner = self.inner.lock();
            inner.child = Some(ChildProcess::new(child_pid));
        }

        // Write running config (for future CLI invocations to detect config changes)
        self.save_running_config(mounts, ports, resources);

        // Write PID file with start time for PID reuse detection
        let pid_content = match process::process_start_time(child_pid) {
            Some(t) => format!("{}\n{}", child_pid, t),
            None => child_pid.to_string(),
        };
        if let Err(e) = crate::nofollow::replace_file(&self.pid_file, pid_content.as_bytes(), 0o644)
        {
            tracing::warn!(error = %e, "failed to write PID file");
        }

        // Wait for the agent to be ready
        match self.wait_for_ready() {
            Ok(_) => {
                let mut inner = self.inner.lock();
                inner.state = AgentState::Running;
                let boot_secs = boot_start.elapsed().as_secs_f64();
                metrics::histogram!("smolvm_vm_boot_seconds").record(boot_secs);
                metrics::gauge!("smolvm_machines_running").increment(1.0);
                tracing::info!(
                    pid = child_pid,
                    boot_ms = boot_secs * 1000.0,
                    "agent VM is ready"
                );
                Ok(())
            }
            Err(e) => {
                // The _boot-vm child may be stuck inside krun_start_enter().
                // Terminate it and retain its identity if it cannot be reaped,
                // so another launch cannot reopen disks it still owns.
                if let Err(kill_err) = self.abort_failed_launch(child_pid) {
                    tracing::warn!(
                        pid = child_pid,
                        error = %kill_err,
                        "failed to kill _boot-vm child after start failure; \
                         process may be orphaned"
                    );
                }
                Err(e)
            }
        }
    }

    /// Start the agent VM with specified mounts, ports, and resources.
    ///
    /// Spawns a fresh subprocess (`smolvm _boot-vm`) via `posix_spawn` to run
    /// the VM. This gives the child a completely clean process with no inherited
    /// Hypervisor.framework state, preventing VM context leaks when the child
    /// crashes (e.g., during GPU device setup).
    ///
    /// Previously used `fork()` which inherited parent state and caused
    /// unreliable GPU launches on macOS.
    pub fn start_with_full_config(
        &self,
        mounts: Vec<HostMount>,
        ports: Vec<PortMapping>,
        resources: VmResources,
        features: launcher::LaunchFeatures,
    ) -> Result<()> {
        // Delegate to subprocess launch — safe for both single-threaded (CLI)
        // and multi-threaded (API server) callers. Required for GPU support
        // (Hypervisor.framework detects forked multi-threaded state).
        self.start_via_subprocess(mounts, ports, resources, features)
    }

    /// Start the VM by spawning a fresh subprocess instead of fork().
    ///
    /// On macOS, fork() in a multi-threaded process (e.g., from within the
    /// tokio-based API server) creates unstable children: Apple frameworks
    /// like Hypervisor.framework detect the forked multi-threaded state and
    /// abort the child ~2 seconds after boot.
    ///
    /// This method avoids fork entirely by spawning a fresh `smolvm _boot-vm`
    /// process via `Command::new()` (which uses `posix_spawn` on macOS).
    /// The subprocess is single-threaded and runs `krun_start_enter` safely.
    pub fn start_via_subprocess(
        &self,
        mut mounts: Vec<HostMount>,
        ports: Vec<PortMapping>,
        mut resources: VmResources,
        mut features: launcher::LaunchFeatures,
    ) -> Result<()> {
        use super::boot_config::BootConfig;

        for mount in &mounts {
            mount.ensure_source_still_allowed()?;
        }

        // Retain the gate through boot and PID-file registration. Callers that
        // publish the PID to the database must hold an outer guard until then.
        let _admission = crate::db::SmolvmDb::open()?.admit_workload_mutation(
            self.name(),
            &mounts
                .iter()
                .map(|mount| mount.source.clone())
                .collect::<Vec<_>>(),
        )?;
        let review = self
            .launch_review
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        review.validate(&crate::db::SmolvmDb::open()?)?;
        let t_launch = Instant::now();

        // A machine created from a checkpoint carries a private,
        // one-shot restore directory in its data dir. Discover it centrally so
        // CLI, API, SDK, implicit exec starts, and restart paths cannot drift.
        // An explicit live-fork snapshot always wins.
        if features.snapshot_dir.is_none() {
            if let Some(name) = self.name() {
                if let Some(snapshot) = crate::portable_checkpoint::pending_dir(&vm_data_dir(name))
                {
                    features.snapshot_dir = Some(snapshot);
                }
            }
        }

        // Before anything is locked or spawned: a machine that asked for the
        // host GPU only gets it when the host's device nodes answer. A VM
        // process that opens a device whose driver is not responding blocks
        // in the kernel and can never be stopped.
        super::host_gpu::resolve_for_boot(
            self.name().unwrap_or("default"),
            &mut resources,
            super::requested_display().is_some(),
            features.snapshot_dir.is_some(),
        )?;

        if let Some(endpoint) = &features.external_interceptor {
            launcher::validate_external_interceptor(
                endpoint,
                &resources,
                features.credentials.is_some(),
                features.pod_netns.is_some(),
            )?;
        }
        if let Some(name) = self.name() {
            let db = crate::db::SmolvmDb::open()?;
            if let Some(record) = db.get_vm(name)? {
                // The userland this boot runs on, for the checkpoints and pauses
                // taken from it. A branch boots its golden's live snapshot, so
                // it runs on the golden's rootfs: after a roll that installed a
                // new rootfs beside the old one, that is the directory the golden
                // booted, or the store's copy; a host with neither refuses.
                let mut rootfs_digest =
                    smolvm_pack::assets::cached_agent_rootfs_digest(&self.rootfs_path())
                        .map_err(|e| Error::agent("read agent rootfs", e.to_string()))?;
                if let (Some(snapshot), Some(golden)) = (&features.snapshot_dir, &record.golden) {
                    if crate::portable_checkpoint::pending_dir(&vm_data_dir(name)).as_deref()
                        != Some(snapshot.as_path())
                    {
                        let golden_record = db.get_vm(golden)?;
                        let golden_digest = golden_record
                            .as_ref()
                            .and_then(|g| g.agent_rootfs_digest.clone());
                        if let Some(golden_digest) = golden_digest.filter(|d| *d != rootfs_digest) {
                            let Some(path) = crate::agent::rootfs_store::golden_rootfs(
                                golden_record
                                    .as_ref()
                                    .and_then(|g| g.agent_rootfs_path.as_deref()),
                                &golden_digest,
                                &crate::agent::rootfs_store::host(),
                            ) else {
                                return Err(Error::agent(
                                    "branch machine",
                                    format!(
                                        "golden '{golden}' runs on agent rootfs {golden_digest}, which this host no longer has (its installed rootfs is {rootfs_digest}); a branch of its live state must boot the same rootfs, so restart the golden before branching it"
                                    ),
                                ));
                            };
                            tracing::info!(machine = name, golden, digest = %golden_digest, rootfs = %path.display(), "branch boots its golden's agent rootfs");
                            *self
                                .rootfs_override
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some(path);
                            rootfs_digest = golden_digest;
                        }
                    }
                }
                let rootfs_path = self.rootfs_path();
                // The virtio-gpu window this boot maps, for a later pause or
                // checkpoint to size the RAM image by (see `gpu_window_mib`).
                let gpu_window_mib = (resources.gpu || super::requested_display().is_some())
                    .then(|| resources.effective_gpu_vram_mib());
                // The backend this boot launches with, planned in this process
                // as the launcher plans it: under `serve` the default is
                // virtio-net, from the CLI it is TSI. A later checkpoint or
                // branch of the live VM must use this, not replan it.
                let launched_backend = Some(
                    crate::network::plan_launch_network_with(
                        &resources,
                        record.dns_filter_hosts.as_deref(),
                        record.ports.len() + record.udp_ports.len(),
                        record.credential_policy.is_some(),
                    )
                    .backend
                    .label()
                    .to_string(),
                );
                if record.agent_rootfs_digest.as_deref() != Some(rootfs_digest.as_str())
                    || record.agent_rootfs_path.as_deref() != Some(rootfs_path.as_path())
                    || record.gpu_window_mib != gpu_window_mib
                    || record.launched_network_backend != launched_backend
                {
                    db.update_reviewed_vm(&review, name, |r| {
                        r.agent_rootfs_digest = Some(rootfs_digest.clone());
                        r.agent_rootfs_path = Some(rootfs_path.clone());
                        r.gpu_window_mib = gpu_window_mib;
                        r.launched_network_backend = launched_backend.clone();
                    })?;
                }
                if record.mediated_egress_required {
                    // A persisted mediated boundary cannot be downgraded by
                    // a restart path that only supplies the broker binding.
                    features.mediated_egress = true;
                }
                if features.mediated_egress && features.external_interceptor.is_none() {
                    return Err(Error::config(
                        "mediated egress",
                        "this machine requires an external interceptor on every start",
                    ));
                }
                if features.mediated_egress && !record.mediated_egress_required {
                    db.update_reviewed_vm(&review, name, |record| {
                        record.mediated_egress_required = true;
                        record.external_interceptor_required = true;
                    })?;
                }
                if features.mediated_egress {
                    if let Some(parent) = record.golden.as_deref() {
                        let path = vm_data_dir(parent)
                            .join(crate::agent::launcher::MEDIATED_IDENTITY_FILE);
                        let bytes = crate::nofollow::read_file(&path, 16).map_err(|error| {
                            Error::config(
                                "mediated egress",
                                format!("branch source identity unavailable: {error}"),
                            )
                        })?;
                        features.mediated_parent_id = bytes.try_into().map_err(|_| {
                            Error::config("mediated egress", "branch source identity is invalid")
                        })?;
                    }
                }
            }
            enforce_external_interceptor_requirement(
                &db,
                &review,
                name,
                features.external_interceptor.as_ref(),
            )?;
        }
        if resources
            .egress_rules
            .iter()
            .any(|rule| rule.action == smolvm_protocol::RuleAction::Redirect)
            && !features.mediated_egress
        {
            return Err(Error::config(
                "egress rules",
                "redirect rules require a mediated egress interceptor on every start",
            ));
        }

        // A privileged node drops each VMM to a distinct uid. Start the shared
        // CUDA daemon while this manager still has access to the node data dir;
        // the isolated VMM then only needs permission to connect to its socket.
        // Forkable CUDA cannot safely fall back in-process because restored
        // clones must reconnect to the golden's daemon-owned device state.
        // A CUDA machine's domain: its golden's for a fork clone, its own
        // otherwise. The boot dials that domain's daemon and no other.
        #[cfg(unix)]
        let cuda_domain = if (features.cuda || resources.cuda)
            && std::env::var_os("SMOLVM_CUDA_DAEMON").is_none()
        {
            match self.name() {
                Some(name) => Some(
                    crate::cuda_daemon::assign_machine_domain(
                        &vm_data_dir(name),
                        features.snapshot_dir.as_deref(),
                    )
                    .map_err(|error| Error::agent("assign CUDA domain", error.to_string()))?,
                ),
                None => None,
            }
        } else {
            None
        };
        #[cfg(unix)]
        {
            let shared_setting = std::env::var("SMOLVM_CUDA_SHARED").ok();
            let external_daemon = std::env::var_os("SMOLVM_CUDA_DAEMON").is_some();
            let fork_context = features.forkable || features.snapshot_dir.is_some();
            // A sandboxed (`enforce`) boot cannot exec, so its CUDA daemon is
            // started here, while this process may still create it.
            let sandboxed = std::env::var("SMOLVM_SECCOMP").as_deref() == Ok("enforce");
            if needs_managed_cuda_daemon(
                features.cuda || resources.cuda,
                fork_context,
                shared_setting.as_deref(),
                external_daemon,
            ) || ((features.cuda || resources.cuda) && sandboxed && !external_daemon)
            {
                let daemon_executable = match crate::embedded::bundle::boot_binary() {
                    Some(path) => path,
                    None => crate::process::self_exe_for_spawn()
                        .map_err(|error| Error::agent("find smolvm binary", error.to_string()))?,
                };
                crate::cuda_daemon::ensure_running_with_executable(
                    &daemon_executable,
                    fork_context,
                    crate::cuda_daemon::socket_path_for(cuda_domain.as_deref()),
                )
                .map_err(|error| Error::agent("start shared CUDA daemon", error.to_string()))?;
            }
        }

        let cpu_policy = std::env::var("SMOLVM_CUDA_FORK_CPU_POLICY")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .is_none_or(|value| !matches!(value.as_str(), "0" | "off" | "false" | "no"));
        if cpu_policy {
            if let Some(pool_size) = features.cuda_fork_pool_size.filter(|&size| size > 0) {
                let host_cpus = std::thread::available_parallelism()
                    .map(std::num::NonZeroUsize::get)
                    .unwrap_or(1);
                let configured = resources.cpus;
                resources.cpus =
                    crate::process::cuda_fork_pool_vcpus(configured, pool_size, host_cpus);
                if resources.cpus < configured {
                    tracing::info!(
                        configured,
                        effective = resources.cpus,
                        pool_size,
                        host_cpus,
                        "auto-sized CUDA fork-pool vCPUs to avoid host oversubscription"
                    );
                }
            }
        }
        // A `--disk` record written before smolvm recorded disk formats carries
        // no format. Decide it once, safely (the disk's current bytes are read
        // only to migrate, never to follow a backing), and persist it so later
        // starts attach from the record and never re-derive the format from the
        // guest-writable disk. New records already carry a format pinned at
        // attach, so this is a no-op for them.
        if let Some(name) = self.name() {
            if resources.disks.iter().any(|disk| disk.format.is_none()) {
                let mut pinned = Vec::with_capacity(resources.disks.len());
                for disk in &resources.disks {
                    pinned.push(
                        disk.boot_format()
                            .map_err(|e| crate::Error::agent("attach disk", e))?,
                    );
                }
                for (disk, format) in resources.disks.iter_mut().zip(&pinned) {
                    disk.format = Some(*format);
                }
                let db = crate::db::SmolvmDb::open()?;
                db.update_reviewed_vm(&review, name, |record| {
                    for (disk, format) in record.disks.iter_mut().zip(&pinned) {
                        if disk.format.is_none() {
                            disk.format = Some(*format);
                        }
                    }
                })?;
            }
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut resources_for_config = resources.clone();
        // The machine's named volumes, attached when the launch began: their
        // devices go last among the disks, and the guest is told where each
        // is mounted.
        #[cfg(unix)]
        let volume_devices = match self.storage_disk.path().parent() {
            Some(dir) => crate::mighty_volume::mount_devices(dir)?,
            None => Vec::new(),
        };
        #[cfg(unix)]
        {
            resources_for_config.volume_mounts = volume_devices
                .iter()
                .map(|disk| {
                    (
                        disk.target.clone(),
                        disk.read_only,
                        disk.format.map(str::to_string),
                    )
                })
                .collect();
        }
        #[cfg(unix)]
        let volume_paths: Vec<PathBuf> = volume_devices
            .iter()
            .map(|disk| disk.path.clone())
            .collect();
        #[cfg(not(unix))]
        let volume_paths: Vec<PathBuf> = Vec::new();
        let extra_disks = {
            let mut __d = features.extra_disks;
            // `--disk` values recorded on the machine, re-attached on every start
            // in the order given, each in the format pinned when it was attached
            // ([`AttachedDisk::boot_format`]). The format is never re-derived from
            // the disk's now guest-written bytes: a raw disk the guest filled with
            // a qcow2 header is still attached raw, and a qcow2 disk is re-checked
            // for self-containment so a guest-added backing is refused.
            for disk in &resources_for_config.disks {
                __d.push((
                    disk.path.clone(),
                    disk.read_only,
                    disk.boot_format()
                        .map_err(|e| crate::Error::agent("attach disk", e))?,
                ));
            }
            if let Ok(spec) = std::env::var("SMOLVM_EXTRA_DISK") {
                for entry in spec.split(',').filter(|s| !s.is_empty()) {
                    let (path, ro) = match entry.strip_suffix(":ro") {
                        Some(p) => (p, true),
                        None => (entry, false),
                    };
                    __d.push((
                        std::path::PathBuf::from(path),
                        ro,
                        crate::data::disk::DiskFormat::Raw,
                    ));
                }
            }
            #[cfg(unix)]
            // Writable even for a volume mounted read-only: a filesystem that
            // was not unmounted has a log to replay before it can be read,
            // and it cannot replay it on a device it may not write. The
            // guest mounts it read-only.
            for disk in volume_devices {
                __d.push((disk.path, false, crate::data::disk::DiskFormat::Raw));
            }
            __d
        };
        let mut exclusive_paths = vec![
            self.overlay_disk.path().to_path_buf(),
            self.vsock_socket.clone(),
            self.pid_file.clone(),
            self.config_file.clone(),
        ];
        exclusive_paths.push(
            features
                .control_socket
                .clone()
                .unwrap_or_else(|| self.vsock_socket.with_file_name("control.sock")),
        );
        exclusive_paths.extend(owned_extra_disks(&extra_disks, &volume_paths));
        // Own disks and runtime paths before formatting or clearing old files.
        // The same ticket becomes child ownership before the helper boots.
        let provisional = self.name().map(|name| {
            let (live, staged) = HostMount::split_storage_tuples(&mounts);
            let mut record = crate::config::VmRecord::new(
                name.to_owned(),
                resources_for_config.cpus,
                resources_for_config.memory_mib,
                live,
                vec![],
                resources_for_config.network,
            );
            record.staged_mounts = staged;
            record.mount_owners = HostMount::stored_owners(&mounts);
            record.ephemeral = true;
            record
        });
        let launch = crate::db::SmolvmDb::open()?.reserve_reviewed_vm_launch(
            &review,
            provisional,
            self.storage_disk.path(),
            &mounts
                .iter()
                .map(|mount| mount.source.clone())
                .collect::<Vec<_>>(),
            &exclusive_paths,
        )?;
        *self.launch_review.lock().unwrap_or_else(|e| e.into_inner()) = launch.review()?;
        if let Some(snapshot) = features.snapshot_dir.as_deref() {
            crate::portable_checkpoint::prepare_memory_backend(snapshot, features.forkable)?;
        }
        // Formatting runs outside the database transaction. Independent VMs
        // can prepare concurrently while the durable reservation fences aliases.
        self.prepare_for_launch(&mounts, &ports, resources)?;
        tracing::info!(
            elapsed_ms = t_launch.elapsed().as_millis(),
            "boot: disks ready"
        );

        let storage_size_gb = resources_for_config
            .storage_gib
            .unwrap_or(crate::storage::DEFAULT_STORAGE_SIZE_GIB);
        let overlay_size_gb = resources_for_config
            .overlay_gib
            .unwrap_or(crate::storage::DEFAULT_OVERLAY_SIZE_GIB);

        // Forkable / fork-clone launch params are carried PER-PROCESS — set on
        // the boot subprocess's own env below (and on `self.is_clone`), never via
        // `std::env::set_var`. A process-global env var is a data race in the
        // multithreaded `serve` process, where concurrent forks would clobber
        // each other (and `set_var` is `unsafe` in edition 2024 for that reason).
        let fork_clone = features.snapshot_dir.is_some();
        // Account conservatively for shared backing plus private COW pages.
        #[cfg(target_os = "linux")]
        let fork_memfd = features.forkable || fork_clone;
        let cuda_clone = fork_clone && (features.cuda || resources_for_config.cuda);
        let fork_env: Vec<(&str, String)> = {
            let mut v = Vec::new();
            if features.forkable {
                v.push((smolvm_protocol::guest_env::FORKABLE, "1".to_string()));
            }
            // Embedder override for the control socket path; without it the
            // launcher defaults to control.sock in the per-VM dir.
            if let Some(ref ctl) = features.control_socket {
                v.push(("SMOLVM_CONTROL_SOCKET", ctl.to_string_lossy().into_owned()));
            }
            // Hand the pages the guest frees back to the host. On macOS a
            // free page report or balloon page is only released with this
            // gate on (Linux and Windows always release), and without it the
            // guest's idle page-cache reclaim and the idle balloon pulse free
            // memory the host never gets back. An explicit setting in the
            // host env wins. libkrun only punches RAM files it owns, so
            // forkable (CoW-shared) guest RAM stays intact either way.
            if std::env::var_os("SMOLVM_BALLOON_RECLAIM").is_none() {
                v.push(("SMOLVM_BALLOON_RECLAIM", "1".to_string()));
            }
            if let Some(ref snap) = features.snapshot_dir {
                v.push(("SMOLVM_SNAPSHOT_DIR", snap.to_string_lossy().into_owned()));
            }
            if features.cuda_share_weights {
                // Read by the clone VMM's CUDA proxy: sets the share-weights bit
                // in its clone preamble so the daemon's worker shares the
                // golden's loaded weights instead of copying them.
                v.push(("SMOLVM_CUDA_CLONE_SHARE", "1".to_string()));
            }
            if features.cuda_preload_modules {
                v.push(("SMOLVM_CUDA_CLONE_PRELOAD_MODULES", "1".to_string()));
            }
            if let Some(pool_size) = features.cuda_fork_pool_size {
                v.push((
                    smolvm_protocol::guest_env::CUDA_FORK_POOL_SIZE,
                    pool_size.to_string(),
                ));
            }
            if let Some(limit_mib) = features.cuda_vram_limit_mib {
                v.push(("SMOLVM_CUDA_VRAM_LIMIT_MB", limit_mib.to_string()));
            }
            // Some KVM kernels have a first-entry race. Keep the existing
            // one-vCPU workaround and cover restored CUDA clones, where
            // immediate entry can leave the VMM alive while the guest agent
            // never responds. This sleeps once for 5 ms before the first
            // KVM_RUN and has no steady-state cost.
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if should_delay_first_kvm_run(resources_for_config.cpus, cuda_clone) {
                v.push(("KRUN_FIRST_RUN_DELAY", "1".to_string()));
            }
            // Bounded retries remain separate: they add no delay unless
            // KVM_RUN actually returns ENOMEM.
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if should_retry_kvm_enomem(resources_for_config.cpus, features.forkable, fork_clone) {
                v.push(("KRUN_ENOMEM_RETRY", "1".to_string()));
            }
            // A CUDA fork clone must stay ptrace-readable by the same-uid daemon
            // /worker: the proc-mem live-RAM transport preads /proc/<pid>/mem for
            // D2H/H2D, so the clone must NOT harden to dumpable=0. Same same-uid
            // exposure the forkable golden already accepts (single-tenant).
            if cuda_clone {
                v.push(("SMOLVM_CUDA_CLONE_PTRACEABLE", "1".to_string()));
            }
            #[cfg(unix)]
            if let Some(domain) = &cuda_domain {
                v.push((crate::cuda_daemon::CUDA_DOMAIN_ENV, domain.clone()));
            }
            // Shared CUDA daemon: forward an explicit operator setting as-is.
            // SHARED=1 => smolvm spawns/manages the daemon; DAEMON=X => external.
            let mut shared_set = false;
            if let Ok(shared) = std::env::var("SMOLVM_CUDA_SHARED") {
                v.push(("SMOLVM_CUDA_SHARED", shared));
                shared_set = true;
            }
            if let Ok(daemon) = std::env::var("SMOLVM_CUDA_DAEMON") {
                v.push(("SMOLVM_CUDA_DAEMON", daemon));
                shared_set = true;
            }
            // Auto-enable the shared daemon for a fork base or a fork clone even
            // when the operator didn't ask: a clone can only reuse its golden's
            // GPU context through the one shared daemon, so a per-VM host (its own
            // process, its own context) would fork into a broken clone. No-op for
            // non-CUDA machines — the daemon is only ever spawned from the CUDA
            // host path, which runs only when the machine has `cuda`.
            if !shared_set && (features.forkable || features.snapshot_dir.is_some()) {
                v.push(("SMOLVM_CUDA_SHARED", "1".to_string()));
            }
            // Auto-enable Path 3 isolating forks for a fork base / clone, same
            // pattern as SHARED above: a CUDA golden's clones need the daemon in
            // address-preserving per-clone-worker mode or default-config torch
            // (expandable_segments) forks into a broken clone. Explicit operator
            // settings win. Both the privileged manager prestart above and the
            // VM boot fallback propagate these defaults to a newly spawned
            // daemon; a daemon already running in another mode keeps that mode
            // until restarted.
            for flag in ["SMOLVM_CUDA_FORK_WORKERS", "SMOLVM_CUDA_FORK_ISOLATE"] {
                if std::env::var_os(flag).is_none()
                    && (features.forkable || features.snapshot_dir.is_some())
                {
                    v.push((flag, "1".to_string()));
                }
            }
            v
        };
        {
            let mut inner = self.inner.lock();
            inner.is_clone = fork_clone;
            inner.is_cuda_clone = cuda_clone;
            inner.forkable = features.forkable;
        }

        // Per-VM uid isolation: when running privileged (root `serve`), give this
        // VMM its own dedicated, collision-free unprivileged uid so a guest→VMM
        // escape is contained to one VM. We're still root here, so chown the VM's
        // data dir (disks, sockets, logs) to that uid and tighten it to 0700 (so
        // a sibling VM's uid — or a Landlock-exempt clone — can't read its disks);
        // `internal_boot` does the actual setuid drop from the inherited
        // SMOLVM_VM_UID. A fork clone shares its golden's uid (resolved from the
        // snapshot path) so it can map the golden's memfd. No-op unless privileged;
        // opt out with SMOLVM_VM_UID_DROP=off. See process::vm_drop_ids.
        let data_dir = self.storage_disk.path().parent().map(|p| p.to_path_buf());
        let registry = vm_uid_registry_dir();
        let mut uid_env: Vec<(&str, String)> = Vec::new();
        // Shared pack store: `with_packed_layers` sets `pack_idmap_source` when
        // create wrote a `_shared/<checksum>` pointer, leaving `packed_layers_dir`
        // an empty per-VM mountpoint. Ensure that mountpoint exists BEFORE the
        // uid-drop chown_tree below, so it's owned by the VM's uid (harmless — the
        // idmap bind covers it at boot) rather than left for chown to miss.
        if features.pack_idmap_source.is_some() {
            if let Some(ref mountpoint) = features.packed_layers_dir {
                let _ = std::fs::create_dir_all(mountpoint);
            }
        }
        // The cache disk's own copy-on-write layer lives in the data dir. Make it
        // before the uid-drop chown below, so the VM's uid owns it. A branch
        // arrives with its layer already made over its source's, and is kept.
        if let (Some(cache), Some(dir)) = (
            resources_for_config.cache_disk.as_ref(),
            data_dir.as_deref(),
        ) {
            cache.prepare_layer(dir)?;
        }
        // The machine's extra CA roots: a `machine run` launch carries its own, a named machine's come from its
        // record. Written into the data dir before the uid-drop chown below and mounted read-only for the guest's
        // CA bundle; the interceptor gets the bytes in the boot config, so the VM process never reads a file of the
        // caller's choosing for them.
        // A machine restored from a checkpoint whose guest had the mount keeps
        // it, empty when no roots were named again, so the guest resumes with
        // the devices it was captured with.
        let (extra_ca_roots, keep_roots_mount, operator_roots) =
            match features.extra_ca_roots.take() {
                Some(pem) => (Some(pem), false, true),
                None => match self.name() {
                    Some(name) => crate::db::SmolvmDb::open()?
                        .get_vm(name)?
                        .map(|record| {
                            (
                                record.extra_ca_roots,
                                record.extra_ca_roots_mount,
                                record.operator_ca_roots,
                            )
                        })
                        .unwrap_or_default(),
                    None => (None, false, false),
                },
            };
        if let Some(dir) = data_dir.as_deref() {
            if let Some(mount) = crate::credentials::stage_extra_roots(
                dir,
                extra_ca_roots.as_deref(),
                keep_roots_mount,
            )? {
                mounts.push(mount);
            }
        }
        if let Some(launch) = features.credentials.as_mut() {
            launch.upstream_roots_pem = if operator_roots { extra_ca_roots } else { None };
        }
        // Whether the per-VM uid drop is active for this boot. The idmapped pack
        // bind mount needs CAP_SYS_ADMIN (root) — the same precondition as the
        // drop — so we only keep `pack_idmap_source` when the drop is active;
        // otherwise the VMM stays root and reads the shared copy directly.
        let mut uid_drop_active = false;
        // The per-VM uid the VMM drops to, when the drop is active: its launch
        // is recorded for sweeps of that uid ([`process::begin_vm_uid_launch`]).
        #[cfg(target_os = "linux")]
        let mut launch_uid: Option<u32> = None;
        if let Some(d) = data_dir.as_deref() {
            if let Some(result) = crate::process::vm_drop_ids(
                &registry,
                d,
                features.snapshot_dir.as_deref(),
                features.uid_share_dir.as_deref(),
            ) {
                // The drop is active — allocation MUST succeed or we refuse to boot
                // (fail closed; never silently run the VMM over-privileged).
                let (uid, gid) = result.map_err(|e| {
                    Error::agent(
                        "allocate per-VM uid (refusing to boot over-privileged)",
                        e.to_string(),
                    )
                })?;
                hand_over_vm_dir(d, uid, gid)
                    .map_err(|e| Error::agent("chown vm data dir for uid drop", e.to_string()))?;
                // A node volume the machine mounts is the machine's: hand it to
                // the uid that writes it, private to that uid.
                #[cfg(target_os = "linux")]
                for mount in &mounts {
                    give_node_volume(&mount.source, uid, gid)?;
                }
                // An earlier engine handed `ssh/` to the machine's uid too, after
                // which the host refuses its own keys there: take it back.
                #[cfg(target_os = "linux")]
                reclaim_ssh_dir(d);
                // The ownership change above reaches the storage link, not a
                // volume's device behind it.
                #[cfg(unix)]
                crate::mighty_volume::hand_device_to(d, uid, gid)?;
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::PermissionsExt;
                    // 0700: a sibling VM's uid — or a Landlock-exempt clone — must
                    // not be able to read this VM's disks.
                    let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
                }
                // The dropped uid must traverse to its 0700 data dir, the shared
                // rootfs, and the disk templates. The data dir itself stays 0700;
                // widen only the ancestor chains (execute-only). Resilient to a
                // restrictive umask on the runtime-created intermediates.
                crate::process::ensure_traversable(&registry);
                if let Some(parent) = d.parent() {
                    crate::process::ensure_traversable(parent);
                }
                crate::process::ensure_traversable(&self.rootfs_path());
                if let Some(home) = smolvm_paths::home_dir() {
                    crate::process::ensure_traversable(&home.join(".smolvm"));
                }
                #[cfg(target_os = "linux")]
                {
                    // VM-mode `create --from` qcow2 disks point at immutable bases
                    // in the node-wide COW store. libkrun opens those paths after
                    // this process drops to the per-VM uid, so make the store's
                    // ancestor chain traversable (the store itself remains
                    // non-listable and Landlock grants only this VM's exact chain).
                    crate::process::ensure_traversable(&crate::storage::cow_base_cache_root());
                }
                tracing::info!(uid, vm_dir = %d.display(), "per-VM uid isolation enabled");
                uid_env = vec![
                    ("SMOLVM_VM_UID", uid.to_string()),
                    ("SMOLVM_VM_GID", gid.to_string()),
                ];
                uid_drop_active = true;
                #[cfg(target_os = "linux")]
                {
                    launch_uid = Some(uid);
                }
            }
        }

        // Resolve how the shared pack is presented to the guest. With the uid
        // drop active, keep the idmap source so `internal_boot` (still root, in a
        // private mount namespace) idmap-binds the root-owned shared copy onto the
        // empty `packed_layers_dir` mountpoint, mapping on-disk uid 0 -> vm_uid.
        // Without the drop (non-root `serve`, or SMOLVM_VM_UID_DROP=off), there is
        // no second uid to isolate from, so collapse the indirection: point
        // `packed_layers_dir` straight at the shared copy and read it as root.
        let pack_idmap_source = if uid_drop_active {
            features.pack_idmap_source.take()
        } else {
            if let Some(shared) = features.pack_idmap_source.take() {
                features.packed_layers_dir = Some(shared);
            }
            None
        };
        // The machine's own extraction (or the mountpoint above) is in its data
        // directory, which its VMM's user owns: never boot over a link there.
        #[cfg(target_os = "linux")]
        if let (Some(layers), Some(dir)) =
            (features.packed_layers_dir.as_deref(), data_dir.as_deref())
        {
            refuse_linked_layers_dir(dir, layers)?;
        }

        // Supplied credential values ride in the boot process's own
        // environment, never in the boot config written below. A branch may
        // use its golden's, which are those held for the golden as it is now.
        let credential_env = match features.credentials.as_mut() {
            Some(launch) => {
                let golden = match launch.golden() {
                    Some(golden) => crate::db::SmolvmDb::open()?.get_vm(golden)?,
                    None => None,
                };
                launch.child_env(golden.as_ref())
            }
            None => Vec::new(),
        };
        // On a pod network no interceptor signs for the guest, so its trust needs nothing.
        let credential_trust = features
            .credentials
            .as_ref()
            .filter(|_| features.pod_netns.is_none())
            .map(|launch| CredentialTrust {
                ca_dir: launch.ca_dir.clone(),
                ca_owner: launch.ca_owner.clone(),
                policy: launch.policy.clone(),
            });
        if let Some(name) = self.name() {
            // a binding change asks later whether the machine runs on a pod network, after the boot config is gone
            crate::credentials::record_launch_network(
                &vm_data_dir(name),
                features.pod_netns.is_some(),
            )?;
            if let Some(launch) = features.credentials.as_ref() {
                // what this boot's guest is known to trust, from before it can be handed anything
                let known = self.known_credential_trust(launch, features.snapshot_dir.is_some())?;
                crate::credentials::record_guest_trust(name, known.as_deref().unwrap_or(""));
            }
        }

        // A fresh boot gets the small packed-layer window; a restore keeps the
        // window its guest booted with (recorded with the snapshot).
        let packed_layers_dax_window =
            super::virtiofs::packed_layers_window_for_launch(features.snapshot_dir.as_deref());
        let records_window = features.packed_layers_dir.is_some();
        let leased_layers = features.packed_layers_dir.clone();

        // A machine whose storage disk is a volume: the device attached when
        // the launch began goes where the storage disk's file would.
        #[cfg(unix)]
        let storage_device = match self.storage_disk.path().parent() {
            Some(dir) => crate::mighty_volume::storage_disk_device(dir)?,
            None => None,
        };
        #[cfg(not(unix))]
        let storage_device = None;

        // Write boot config to a file the subprocess will read
        let config = BootConfig {
            startup_ticket: Some(launch.ticket.clone()),
            rootfs_path: self.rootfs_path(),
            storage_disk_path: self.storage_disk.path().to_path_buf(),
            overlay_disk_path: self.overlay_disk.path().to_path_buf(),
            storage_device,
            vsock_socket: self.vsock_socket.clone(),
            console_log: self.console_log.clone(),
            startup_error_log: self.startup_error_log.clone(),
            storage_size_gb,
            overlay_size_gb,
            mounts: mounts.clone(),
            ports: ports.clone(),
            resources: resources_for_config.clone(),
            ssh_agent_socket: features.ssh_agent_socket,
            // CUDA-over-vsock is on if requested as a launch feature OR persisted on
            // the machine's resources (the embedded SDK/CLI path sets the latter).
            cuda: features.cuda || resources_for_config.cuda,
            expose_docker: features.expose_docker,
            auto_ports: features.auto_ports,
            published_sockets: features.published_sockets,
            dns_filter_hosts: features.dns_filter_hosts,
            credentials: features.credentials,
            external_interceptor: features.external_interceptor,
            mediated_egress: features.mediated_egress,
            mediated_parent_id: features.mediated_parent_id,
            packed_layers_dir: features.packed_layers_dir,
            packed_layers_dax_window,
            pack_idmap_source,
            extra_disks,
            pod_netns: features.pod_netns,
            // Ephemeral machines share one runtime directory, so only a named
            // machine keeps a workload log of its own.
            workload_log: self.name.as_ref().and_then(|_| {
                self.vsock_socket
                    .parent()
                    .map(crate::workload_log::workload_log_path)
            }),
        };
        // The operator's egress watchlist, copied beside the vsock socket where
        // the network runtime looks for it (or a stale copy removed when none).
        if let Some(dir) = self.vsock_socket.parent() {
            super::egress_watchlist::provision(dir);
        }
        let config_path = self
            .storage_disk
            .path()
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/tmp"))
            .join("boot-config.json");
        let config_json = serde_json::to_vec(&config)
            .map_err(|e| Error::agent("serialize boot config", e.to_string()))?;
        let config_digest = super::boot_config::boot_config_digest(&config_json);
        let mut config_file = tempfile::NamedTempFile::new_in(config_path.parent().unwrap())
            .map_err(|e| Error::agent("create boot config", e.to_string()))?;
        std::io::Write::write_all(&mut config_file, &config_json)
            .map_err(|e| Error::agent("write boot config", e.to_string()))?;
        config_file
            .persist(&config_path)
            .map_err(|e| Error::agent("persist boot config", e.to_string()))?;
        tracing::info!(
            elapsed_ms = t_launch.elapsed().as_millis(),
            "boot: config written"
        );

        // Spawn fresh subprocess (posix_spawn on macOS — safe for multi-threaded parents)
        let spawn_start = Instant::now();
        // Embedders (e.g. the Node SDK, where current_exe is `node`) can point the
        // boot subprocess at a `_boot-vm`-capable, signed helper binary instead of self.
        // The embedder's registered helper first (`embedded::bundle`), then the
        // SMOLVM_BOOT_BINARY override a CLI wrapper may set.
        let boot_binary = crate::embedded::bundle::boot_binary();
        // An in-process embedder (the Node/Python SDK) registers a boot helper and
        // owns the VM's lifetime — when that host process dies, the VM must die
        // too, or it leaks as an orphan holding the VM's full RAM. The CLI (which
        // detaches the VM on purpose) and `serve` (which reconnects to surviving
        // VMs) don't set it, so they keep today's behavior. We pass the resulting
        // flag down so the boot subprocess only arms its parent-death watchdog in
        // the embedder case. See `cli/internal_boot::run`.
        //
        // A CLI that sets SMOLVM_BOOT_BINARY (because its own `current_exe` can't
        // serve `_boot-vm`, e.g. `smol`) but DETACHES the VM must opt out via
        // `features.watch_parent = Some(false)` — otherwise its persistent
        // machines die the moment the CLI process exits.
        let watch_parent = features.watch_parent.unwrap_or(boot_binary.is_some());
        let boot_exe =
            vm_boot_executable().map_err(|e| Error::agent("find smolvm binary", e.to_string()))?;
        let mut cmd = std::process::Command::new(&boot_exe);
        // A VMM with its own uid is kept away from this process's files so that
        // a guest→VMM escape finds no host secret, and this process's
        // environment holds those too: a registry `password_env`,
        // SMOL_CLOUD_TOKEN, other machines' credential variables, whatever else
        // the unit file exports. exec would copy them into the VMM's memory
        // before the drop, so it starts with only what its own boot reads.
        if uid_drop_active {
            cmd.env_clear().envs(isolated_boot_env(
                config.credentials.as_ref(),
                std::env::vars_os(),
            ));
        }
        if let Some(service) = crate::network::launch::guest_host_service()
            .map_err(|reason| Error::config("configure guest rollout ingress", reason))?
        {
            cmd.env(
                crate::api::guest_rollout::GUEST_HOST_SERVICE_ENV,
                format!("{}:{}", service.guest_port, service.host_port),
            );
        }
        // libkrun dlopen()s libkrunfw by bare soname at krun_start_enter time and
        // carries no rpath, so the dynamic linker must be told where to look
        // BEFORE the child launches — the loader caches its search path at
        // process start, so the set_var the launcher does inside the child is too
        // late for that inner dlopen. Point it at the dirs holding the libs: an
        // explicit SMOLVM_LIB_DIR, the directory next to the boot binary (the
        // bundled SDK ships smol-vmm beside libkrun/libkrunfw), and that dir's
        // `lib/` subdir (the CLI tarball layout). Existing value is preserved.
        // Without this, in-process embedders that don't inherit a wrapper's
        // DYLD_LIBRARY_PATH (the Node/Bun SDK) fail every local boot with
        // "Couldn't find or load libkrunfw" → krun_start_enter -2.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let mut search: Vec<std::path::PathBuf> = Vec::new();
            if let Some(dir) = crate::embedded::bundle::lib_dir() {
                // The boot helper resolves libkrun through SMOLVM_LIB_DIR too, and an
                // embedder's bundle is not in our environment, so pass it to the
                // child explicitly. Child-only: nothing else inherits it.
                cmd.env(crate::data::consts::ENV_SMOLVM_LIB_DIR, &dir);
                search.push(dir);
            }
            if let Some(parent) = boot_exe.parent() {
                search.push(parent.to_path_buf());
                search.push(parent.join("lib"));
            }
            let var = if cfg!(target_os = "macos") {
                "DYLD_LIBRARY_PATH"
            } else {
                "LD_LIBRARY_PATH"
            };
            if let Some(existing) = std::env::var_os(var) {
                if !existing.is_empty() {
                    search.push(std::path::PathBuf::from(existing));
                }
            }
            if !search.is_empty() {
                if let Ok(joined) = std::env::join_paths(search) {
                    cmd.env(var, joined);
                }
            }
        }
        for (var, value) in &credential_env {
            match value {
                Some(value) => cmd.env(var, value.as_str()),
                None => cmd.env_remove(var),
            };
        }
        cmd.arg("_boot-vm-owned")
            .arg(&config_path)
            .arg(&launch.ticket.token)
            .env_remove("SMOLVM_INTERCEPTOR_TOKEN")
            .env(
                "SMOLVM_BOOT_WATCH_PARENT",
                if watch_parent { "1" } else { "0" },
            )
            // Forkable / fork-clone vars set explicitly on the child (not via
            // inherited process-global env) — see fork_env above.
            .envs(fork_env)
            // Per-VM uid drop (privileged launcher only) — see uid_env above.
            .envs(uid_env)
            // Per-VM readiness marker name — forwarded by the launcher into the
            // guest env so the agent writes this VM's own marker (no shared-marker
            // race). The host polls the same path.
            .env(
                smolvm_protocol::guest_env::READY_MARKER,
                self.ready_marker_name(),
            )
            .env(super::boot_config::BOOT_CONFIG_SHA256_ENV, &config_digest)
            .stdin(std::process::Stdio::null());
        #[cfg(unix)]
        {
            cmd.env_remove(super::startup_transaction::PARENT_ENV);
            if let Some(commit) = &features.startup_commit {
                cmd.stdin(std::process::Stdio::from(commit.try_clone().map_err(
                    |error| Error::agent("pass startup commit", error.to_string()),
                )?));
                cmd.env(
                    super::startup_transaction::PARENT_ENV,
                    std::process::id().to_string(),
                );
            }
        }
        // SMOLVM_BOOT_DEBUG=1 surfaces the boot subprocess's stdout/stderr so
        // embedded-host launch failures can be diagnosed (normally silenced).
        //
        // On Windows the child is spawned DETACHED_PROCESS (below), which drops
        // its console handles, so an inherited stdio pair reaches nothing and the
        // flag looks like it does nothing at all. Write to `boot-debug.log` beside
        // the VM's boot config there instead; every other platform still inherits.
        {
            let boot_debug = std::env::var_os("SMOLVM_BOOT_DEBUG").is_some();
            let debug_log = if cfg!(windows) && boot_debug {
                config_path.parent().map(|dir| dir.join("boot-debug.log"))
            } else {
                None
            };
            let sink = |path: &Option<std::path::PathBuf>| -> std::process::Stdio {
                match path {
                    // in the machine's directory: never through a link there
                    Some(path) => crate::process::open_append_log(path)
                        .map(std::process::Stdio::from)
                        .unwrap_or_else(|_| std::process::Stdio::null()),
                    None if boot_debug => std::process::Stdio::inherit(),
                    None => std::process::Stdio::null(),
                }
            };
            // The boot process moves its own stderr into the startup-error log
            // once it runs, but the dynamic loader writes before that: a host
            // glibc older than the build's, or a missing library, would
            // otherwise leave only "boot process exited (code 127)". Hand the
            // child that log from the start (Unix; Windows detaches stdio).
            let stderr_log = if cfg!(unix) && !boot_debug {
                Some(self.startup_error_log.clone())
            } else {
                debug_log.clone()
            };
            cmd.stdout(sink(&debug_log)).stderr(sink(&stderr_log));
        }
        // Own process group (pgid = child pid) so the VM is immune to SIGHUP from
        // the parent's terminal closing, without making it a session leader.
        // POSIX-only; Windows process groups have different semantics and the
        // SIGHUP concern does not apply.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            if crate::ssh::ownership::managed() {
                // Stay in the startup request's group until _boot-vm registers
                // its exact process identity with the on-demand SSH proxy.
                cmd.env(
                    crate::ssh::ownership::MACHINE_ENV,
                    self.name().unwrap_or("default"),
                );
            } else {
                cmd.process_group(0);
            }
        }
        // Windows analogue: detach the VM from the launching process's console so
        // it survives that shell closing (a closing console delivers
        // CTRL_CLOSE_EVENT to attached processes, which would kill a detached
        // persistent machine the moment `machine start` returns), and give it its
        // own process group so a Ctrl-C in the launcher isn't forwarded.
        //
        // NB: an OpenSSH session wraps its processes in a job object with
        // KILL_ON_JOB_CLOSE, so a machine started over `ssh ... cmd /c` still dies
        // on disconnect — that's an SSH artifact, not present in a normal terminal
        // or under the `serve` supervisor.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            crate::process::prevent_inherited_stdio_leaks()
                .map_err(|error| Error::agent("detach boot process pipes", error.to_string()))?;
            cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        }
        // No sweep of the uid may run between spawning the VMM and recording it.
        #[cfg(target_os = "linux")]
        let launch_guard = match launch_uid {
            Some(uid) => Some(
                process::begin_vm_uid_launch(&registry, uid)
                    .map_err(|e| Error::agent("record VMM launch", e.to_string()))?,
            ),
            None => None,
        };
        let child = cmd
            .spawn()
            .map_err(|e| Error::agent("spawn boot subprocess", e.to_string()))?;

        let child_pid = child.id() as i32;
        #[cfg(target_os = "linux")]
        if let Some(uid) = launch_uid {
            process::record_vm_uid_launch(&registry, uid, child_pid);
            drop(launch_guard);
        }
        // Register the detached VM PID for the serve supervisor's selective
        // reaper. The boot subprocess owns its process group and is never
        // `wait()`ed, so it would zombie on exit; the supervisor tick reaps it.
        // (In non-serve callers without a supervisor this is a harmless no-op —
        // the sweep is only driven from serve.) The `child` handle drops without
        // waiting (Rust `Child::drop` is a no-op), leaving the PID for the sweep.
        crate::process::register_vm_child(child_pid, self.name().map(vm_data_dir));
        // The layers lease names this launcher; hand it to the VMM so it ends
        // with the VM rather than with a long-lived `serve`. macOS only.
        if let Some(layers) = leased_layers.as_deref() {
            smolvm_pack::extract::hand_machine_layers_lease_to(layers, child_pid);
        }
        // Captures of this machine record the window its guest booted with.
        if let (Some(name), true) = (self.name(), records_window) {
            if let Some(start) = crate::process::process_start_time(child_pid) {
                super::virtiofs::record_launch_window(
                    &vm_data_dir(name),
                    packed_layers_dax_window,
                    child_pid as u32,
                    start,
                );
            }
        }
        tracing::info!(
            pid = child_pid,
            spawn_ms = spawn_start.elapsed().as_millis(),
            "boot: subprocess spawned"
        );

        // Lossless-restart placement: on a systemd host, adopt the just-forked VM
        // into its own `smolvm-vm-<id>.scope` (sibling unit, owned by PID1) so a
        // later `serve` restart can't kill or `219/CGROUP`-crash on it. Serve set
        // SMOLVM_VM_USE_SCOPE at startup and did NOT set SMOLVM_CGROUP_ROOT, so the
        // boot subprocess skipped self-placement and the VM is still in serve's
        // cgroup for this microsecond window — the adopt moves it out. Caps mirror
        // process::place_in_cgroup (VMM_MEM_OVERHEAD_MIB=768, CGROUP_PIDS_MAX
        // =1024) as scope properties. Required placement fails closed.
        #[cfg(target_os = "linux")]
        let mut adopted_scope = None;
        #[cfg(target_os = "linux")]
        if std::env::var_os("SMOLVM_VM_USE_SCOPE").is_some() {
            if let Some(name) = self.name() {
                let budget = crate::process::vmm_memory_budget(
                    resources_for_config.memory_mib,
                    config.cuda,
                    fork_memfd,
                );
                // A CPU limit set on the machine holds for every VMM it launches.
                let (cpu_limit, cpu_quota) =
                    super::cpu_limit::launch_limit(&vm_data_dir(name), resources_for_config.cpus);
                let caps = crate::systemd_scope::ScopeCaps {
                    memory_max_bytes: Some(budget.max_bytes),
                    memory_high_bytes: Some(budget.high_bytes),
                    cpu_quota_usec_per_sec: Some(cpu_quota),
                    tasks_max: Some(1024),
                };
                if let Err(e) = crate::systemd_scope::adopt_into_scope(name, child_pid, &caps) {
                    // Terminate only this newly spawned child, never the existing
                    // same-name scope: it may still own another live process.
                    self.abort_failed_launch(child_pid)?;
                    return Err(Error::agent("adopt VM scope", e.to_string()));
                }
                super::cpu_limit::record_launch_limit(&vm_data_dir(name), child_pid, cpu_limit);
                adopted_scope = Some(name);
            }
        }

        let launched = self.finalize_launch(child_pid, &mounts, &ports, &resources_for_config);
        #[cfg(target_os = "linux")]
        if let (Err(_), Some(name)) = (&launched, adopted_scope) {
            release_failed_launch_scope(name, child_pid);
        }
        if let (Ok(()), Some(trust)) = (&launched, &credential_trust) {
            self.settle_credential_trust(trust);
        }
        launched
    }

    /// What a guest about to boot with `launch` is known to trust: a guest booting afresh reads the CA file, which
    /// only grows, so it trusts at least the file as the launch leaves it (the CAs its bindings need are added first,
    /// so the boot process adds none after); a paused machine's guest resumes trusting what it was last recorded to;
    /// any other restored guest (a checkpoint, a branch) is known to trust only the machine CA (`None`).
    fn known_credential_trust(
        &self,
        launch: &crate::credentials::CredentialLaunch,
        restored: bool,
    ) -> Result<Option<String>> {
        if !restored {
            launch.ensure_ca()?;
            return Ok(crate::credentials::read_guest_bundle(&launch.ca_dir));
        }
        let Some(name) = self.name() else {
            return Ok(None);
        };
        let paused = crate::db::SmolvmDb::open()
            .ok()
            .and_then(|db| db.get_vm(name).ok().flatten())
            .is_some_and(|record| record.paused_checkpoint.is_some());
        Ok(paused
            .then(|| crate::credentials::recorded_guest_trust(name))
            .flatten())
    }

    /// Hand a guest that just booted with credential bindings the CAs they may be signed with when it lacks one
    /// ([`crate::credentials::guest_trust_at_boot`]): bindings changed while it was paused, or since its checkpoint or
    /// branch point, may need a CA added since. A guest whose CA file already holds them is handed nothing. Under the
    /// machine's bindings lock, against what it is recorded to trust as the push is made, so a binding change made
    /// meanwhile is never pushed over with less. A guest agent that cannot take a pushed bundle keeps what it trusts,
    /// so a host whose CA it lacks fails TLS rather than being reached without its credential.
    fn settle_credential_trust(&self, trust: &CredentialTrust) {
        let Some(name) = self.name() else {
            return;
        };
        let _bindings = match crate::credentials::lock_bindings(name) {
            Ok(lock) => lock,
            Err(e) => {
                tracing::warn!(error = %e, "could not hand the guest the credential CAs its bindings need");
                return;
            }
        };
        let trusted = crate::credentials::recorded_guest_trust(name);
        let bundle = match crate::credentials::guest_trust_at_boot(
            &trust.ca_dir,
            &trust.ca_owner,
            &trust.policy,
            trusted.as_deref(),
        ) {
            Ok(Some(bundle)) => bundle,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the credential CAs the guest must trust");
                return;
            }
        };
        match connect_machine_agent(name)
            .and_then(|mut client| client.push_credential_trust(&bundle))
        {
            Ok(()) => crate::credentials::record_guest_trust(name, &bundle),
            Err(e) => {
                tracing::warn!(error = %e, "the guest could not take the credential CAs its bindings need")
            }
        }
    }

    /// Like `ensure_running_with_full_config` but uses subprocess launch.
    ///
    /// Use this from multi-threaded contexts (API server) where fork() is
    /// unsafe on macOS. See `start_via_subprocess` for details.
    pub fn ensure_running_via_subprocess(
        &self,
        mounts: Vec<HostMount>,
        ports: Vec<PortMapping>,
        resources: VmResources,
        mut features: launcher::LaunchFeatures,
    ) -> Result<bool> {
        let _admission = crate::db::SmolvmDb::open()?.admit_workload_mutation(
            self.name(),
            &mounts
                .iter()
                .map(|mount| mount.source.clone())
                .collect::<Vec<_>>(),
        )?;
        // Check if agent is already running (same logic as ensure_running_with_full_config)
        let reachable = self.try_connect_existing().is_some();
        if reachable {
            let inner = self.inner.lock();
            match &inner.config_state {
                ConfigState::Known => {
                    if inner.mounts == mounts
                        && inner.ports == ports
                        && inner.resources == resources
                    {
                        return Ok(false);
                    }
                }
                ConfigState::LoadFailed(reason) => {
                    tracing::info!(
                        reason = %reason,
                        "forcing VM restart: running config unknown"
                    );
                }
                ConfigState::Unknown => {
                    tracing::info!("forcing VM restart: config state still unknown");
                }
            }
        }

        let needs_restart = {
            let inner = self.inner.lock();
            inner.state == AgentState::Running
        };

        if needs_restart {
            if let Some(name) = self.name() {
                if let Some(record) = crate::db::SmolvmDb::open()?.get_vm(name)? {
                    reject_missing_external_interceptor(
                        &record,
                        features.external_interceptor.as_ref(),
                    )?;
                }
            }
            let reason = {
                let inner = self.inner.lock();
                match (reachable, &inner.config_state) {
                    (false, _) => "agent unreachable".to_string(),
                    (true, ConfigState::Known) => format!(
                        "{} changed",
                        config_differences(&inner, &mounts, &ports, &resources).join(", ")
                    ),
                    (true, _) => "running config unknown".to_string(),
                }
            };
            // An unreachable VM's own console is the only record of why it
            // stopped answering, and the relaunch below starts a new one.
            let console_tail = (!reachable)
                .then(|| self.read_console_log())
                .flatten()
                .map(|console| console_tail(&console, CONSOLE_TAIL_BYTES));
            tracing::warn!(%reason, console_tail = console_tail.as_deref().unwrap_or(""), "restarting agent VM");
            self.stop()?;
        } else {
            self.reset_stale_running_state();
        }

        // Re-attach packed layers if a config-change restart dropped them
        // (see `rewire_packed_layers_if_extracted`).
        self.rewire_packed_layers_if_extracted(&mut features)?;

        // Preserve forkability across the restart (see the note in
        // `ensure_running_with_full_config`): a reconfigure must not silently
        // relaunch a forkable golden without memfd-backed RAM.
        if self.inner.lock().forkable {
            features.forkable = true;
        }

        self.start_via_subprocess(mounts, ports, resources, features)?;
        Ok(true)
    }

    /// Verify identity of a VM process and kill it.
    ///
    /// Uses two methods to confirm the PID belongs to our VM:
    /// 1. **Vsock shutdown** — if the guest agent acknowledges, it's our VM
    /// 2. **PID start-time** — strict comparison guards against PID reuse
    ///
    /// If either method confirms identity, sends SIGTERM (then SIGKILL on timeout).
    /// Path to this VM's `boot-config.json` — the unique per-VM argument passed to
    /// the `_boot-vm` subprocess. Must mirror the construction at launch (next to
    /// the storage disk) so a teardown can identify the live VM process by argv.
    fn boot_config_path(&self) -> std::path::PathBuf {
        self.storage_disk
            .path()
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/tmp"))
            .join("boot-config.json")
    }

    /// Returns `Ok(())` if the process is confirmed dead, `Err` if still alive
    /// or identity could not be verified.
    fn stop_vm_process(
        &self,
        pid: crate::process::Pid,
        start_time: Option<u64>,
        mode: ShutdownMode,
        stop_timeout: Option<Duration>,
    ) -> Result<()> {
        self.validate_control_identity()?;
        // An acknowledgment from a path is not authority over an arbitrary PID.
        // Verify before opening the agent socket or writing a stop marker.
        if !process::is_alive(pid) {
            return Ok(());
        }
        let verified = process::is_our_process_strict(pid, start_time)
            || (start_time.is_none()
                && process::cmdline_contains(pid, &self.boot_config_path().to_string_lossy()));
        if !verified {
            return Err(Error::agent_conflict(
                "stop agent",
                "machine process identity changed",
            ));
        }
        // Whatever ends the VMM from here, smolvm asked for it.
        if let Some(runtime) = self.vsock_socket.parent() {
            crate::vm_exit::mark_stop_requested(runtime, pid);
        }
        if mode == ShutdownMode::Graceful {
            // Use short timeout — the agent may already be gone (ephemeral run exited).
            // A 100ms connect timeout avoids blocking the exit path.
            let connect_started = Instant::now();
            let connection = super::AgentClient::connect_with_short_timeout(&self.vsock_socket);
            tracing::debug!(
                pid,
                connect_ms = connect_started.elapsed().as_millis(),
                connected = connection.is_ok(),
                "shutdown agent connect finished"
            );
            let shutdown = connection.and_then(|mut client| {
                self.validate_control_identity()?;
                match stop_timeout {
                    Some(stop_timeout) => client.shutdown_with_stop_timeout(stop_timeout),
                    None => client.shutdown(),
                }
            });

            // Process identity is not proof that guest writes reached disk. A slow
            // flush must not turn a graceful stop into an unannounced power cut.
            // EOF can precede process exit. Observe only: missing acknowledgment
            // never permits a signal, and process death is not filesystem-sync
            // confirmation.
            if let Err(error) = shutdown {
                let exited = !process::is_alive(pid)
                    || (process::is_our_process_strict(pid, start_time)
                        && process::poll_for_exit(pid, AGENT_STOP_TIMEOUT).is_some()
                        && !process::is_alive(pid));
                if !exited {
                    // A process already killed and held by the kernel has no
                    // guest left to confirm anything and cannot be retried.
                    if process::held_after_kill(pid).is_some()
                        && process::poll_for_exit(pid, process::VM_SIGKILL_TIMEOUT).is_none()
                    {
                        if let Some(held) = process::held_after_kill(pid) {
                            tracing::warn!(
                                "machine '{}' is stopped, but {}",
                                self.name().unwrap_or("default"),
                                held.explain()
                            );
                            return Ok(());
                        }
                    }
                    return Err(Error::agent(
                        "stop agent",
                        format!("guest did not confirm filesystem synchronization; left the VM alive for retry: {error}"),
                    ));
                }
                tracing::warn!(
                    pid, %error,
                    "VM exited without shutdown acknowledgment; filesystem synchronization unconfirmed"
                );
                return Ok(());
            }
        }

        // Recheck after the guest flush: an acknowledgment does not identify a
        // host PID. Legacy records without a start time may use the exact boot
        // path, but a mismatched known start time never falls back to argv.
        let identity_ok = process::is_our_process_strict(pid, start_time)
            || (start_time.is_none()
                && process::cmdline_contains(pid, &self.boot_config_path().to_string_lossy()));

        let exit_confirmed = if identity_ok {
            if !process::is_our_process_strict(pid, start_time) {
                tracing::debug!(
                    pid,
                    "legacy process identity confirmed by its boot-config path"
                );
            }
            // The stop helper observes the kernel's exit event or reaps our
            // child. On macOS kill(pid, 0) can still see an exited child until
            // it is reaped, so a second liveness probe must not override that
            // confirmed exit (or mistake a recycled PID for this VM).
            match process::stop_vm_process_bounded(
                pid,
                VM_EXIT_FLUSH_TIMEOUT,
                process::VM_SIGKILL_TIMEOUT,
            ) {
                Ok(process::VmStop::Exited(_)) => true,
                Ok(process::VmStop::Held(held)) if mode == ShutdownMode::PowerOff => {
                    return Err(Error::agent("power off", held.explain()));
                }
                Ok(process::VmStop::Held(held)) => {
                    // The kernel will not let the process exit, and waiting
                    // longer does not change that. It runs no more code, so
                    // the stop completes around it and says what was left.
                    tracing::warn!(
                        "machine '{}' is stopped, but {}",
                        self.name().unwrap_or("default"),
                        held.explain()
                    );
                    return Ok(());
                }
                Err(_) => false,
            }
        } else {
            false
        };

        if !exit_confirmed && process::is_alive(pid) {
            if !identity_ok {
                // Kill was skipped (no vsock ack, start-time unverifiable) AND the
                // process is genuinely still alive — a real orphan/leak risk.
                tracing::warn!(
                    pid,
                    "skipping kill: PID identity not verified and vsock shutdown \
                     failed; process still alive"
                );
            }
            Err(Error::agent(
                "stop agent",
                format!("process {} still alive after stop attempts", pid),
            ))
        } else {
            if !identity_ok {
                // The vsock connect failed because the VMM was already exiting, so
                // the skipped SIGKILL was a no-op against an already-dead process.
                // Benign teardown race (not a leak) — log at debug, not warn.
                tracing::debug!(
                    pid,
                    "skipped kill (identity unverified, vsock shutdown failed); \
                     process already exited"
                );
            }
            Ok(())
        }
    }

    /// Remove PID file, config file, and vsock socket marker files.
    ///
    /// Only call after the VM process is confirmed dead.
    fn cleanup_marker_files(&self) {
        // Include the per-VM readiness marker so the shared rootfs doesn't
        // accumulate one stale marker per VM ever booted.
        let ready_marker = self.ready_marker_path();
        // The workload log listener's socket; the log itself is kept.
        let workload_log_socket = self.vsock_socket.with_extension("logs");
        for path in [
            &self.pid_file,
            &self.config_file,
            &self.vsock_socket,
            &ready_marker,
            &workload_log_socket,
        ] {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!(error = %e, path = %path.display(), "failed to remove marker file");
                }
            }
        }
    }

    /// Remove the per-VM CUDA tmpfs transport directory after the VMM is known
    /// to be dead. VMMs are normally terminated by signal, so launcher-local
    /// destructors cannot provide authoritative cleanup.
    fn cleanup_cuda_ring_dir(&self) {
        #[cfg(target_os = "linux")]
        if let Some(runtime_dir) = self.vsock_socket.parent() {
            if let Err(error) = launcher::cleanup_cuda_ring_dir(runtime_dir) {
                tracing::warn!(
                    %error,
                    path = %runtime_dir.display(),
                    "failed to clean CUDA tmpfs ring directory"
                );
            }
        }
    }

    fn cleanup_dead_vm_runtime(&self) {
        if let Some(name) = self.name.as_deref() {
            let result = (|| {
                let db = crate::db::SmolvmDb::open()?;
                let runtime = self.vsock_socket.parent().ok_or_else(|| {
                    Error::agent("clean runtime", "machine runtime directory is missing")
                })?;
                cleanup_dead_vm_runtime_at(name, &db, runtime)
            })();
            if let Err(error) = result {
                tracing::warn!(%name, %error, "failed to clean dead VM runtime state");
            }
        } else {
            self.cleanup_cuda_ring_dir();
        }
    }

    /// Kill the VM process immediately with SIGKILL. No graceful shutdown.
    ///
    /// Used for ephemeral `machine run` where the command has already finished
    /// and there's no state to preserve. Much faster than `stop()` which
    /// attempts a graceful vsock shutdown + SIGTERM + poll.
    pub fn kill(&self) {
        self.kill_and_wait(std::time::Duration::from_millis(50));
    }

    /// Kill the VM and wait up to `timeout` before reclaiming its resources.
    /// Large disposable helpers can take longer to release their mappings.
    pub fn kill_and_wait(&self, timeout: std::time::Duration) {
        let _operation = match self.reserve_control_operation() {
            Ok(admission) => admission,
            Err(error) => {
                tracing::warn!(%error, "refusing stale or transfer-owned VM cleanup");
                return;
            }
        };
        // A cached child may have been reattached rather than spawned here.
        // Retain and verify its original start time before signaling it.
        let owned_child = {
            let inner = self.inner.lock();
            inner.child.as_ref().map(|c| (c.pid(), c.start_time()))
        };

        // Whatever ends the VMM from here, smolvm asked for it.
        let mark = |pid| {
            if let Some(runtime) = self.vsock_socket.parent() {
                crate::vm_exit::mark_stop_requested(runtime, pid);
            }
        };
        let killed_pid = match owned_child {
            Some((pid, start_time)) => {
                if process::is_alive(pid) {
                    if !process::is_our_process_strict(pid, start_time) {
                        tracing::warn!(pid, "refusing kill of a changed process identity");
                        return;
                    }
                    mark(pid);
                    process::kill_verified(pid, start_time);
                }
                Some(pid)
            }
            None => match self.pid_and_start_time() {
                Some((pid, start_time)) => {
                    mark(pid);
                    if process::kill_verified(pid, start_time) {
                        Some(pid)
                    } else if start_time.is_none()
                        && process::cmdline_contains(
                            pid,
                            &self.boot_config_path().to_string_lossy(),
                        )
                    {
                        // Start-time unverifiable, but the live PID's argv carries
                        // this VM's unique boot-config path — unambiguously ours,
                        // so kill it rather than leak a live orphan.
                        process::kill(pid);
                        Some(pid)
                    } else {
                        if process::is_alive(pid) {
                            tracing::warn!(
                                pid,
                                "skipping kill: pid-file PID is alive but neither \
                                 start-time nor argv identify it as ours (possible \
                                 PID reuse)"
                            );
                        }
                        None
                    }
                }
                None => None,
            },
        };

        let confirmed_dead = if let Some(pid) = killed_pid {
            // Brief wait for the kernel to reap (SIGKILL is near-instant).
            // try_wait reaps zombie children; is_alive catches non-children
            // that have been reparented to init/launchd.
            let deadline = std::time::Instant::now() + timeout;
            loop {
                if process::try_wait(pid).is_some() || !process::is_alive(pid) {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            !process::is_alive(pid)
        } else {
            // If an unverified live pid-file remains, do not remove resources
            // out from under a process that we deliberately refused to signal.
            !self.pid_file.exists()
        };
        if confirmed_dead {
            self.cleanup_marker_files();
            self.cleanup_dead_vm_runtime();
        }
    }

    /// Remove the VM's entire data directory (storage, overlay, socket, logs).
    ///
    /// Only safe for ephemeral VMs after the process is confirmed dead.
    pub fn cleanup_data_dir(&self) {
        self.cleanup_cuda_ring_dir();
        if let Some(ref name) = self.name {
            let dir = vm_data_dir(name);
            // Release this VM's per-VM uid (if any) back to the allocator before
            // the dir — which holds the `.vm-uid` record — is removed. A fork
            // clone has no uid of its own (it shares its golden's), so this is a
            // no-op for it. See process::free_vm_uid.
            crate::process::free_vm_uid(&vm_uid_registry_dir(), &dir);
            if dir.exists() {
                // not `std::fs::remove_dir_all`: the machine chose the depth
                if let Err(e) = crate::util::remove_dir_all_flat(&dir) {
                    tracing::debug!(
                        error = %e,
                        path = %dir.display(),
                        "failed to remove ephemeral VM data directory"
                    );
                }
            }
        }
    }

    /// Stop the agent VM.
    pub fn stop(&self) -> Result<()> {
        self.stop_inner(ShutdownMode::Graceful, None)
    }

    /// [`stop`](Self::stop), giving the workload `stop_timeout` to exit after
    /// its stop signal instead of the timeout it was launched with.
    pub fn stop_with_timeout(&self, stop_timeout: Duration) -> Result<()> {
        self.stop_inner(ShutdownMode::Graceful, Some(stop_timeout))
    }

    /// Synchronize and stop the reviewed registered machine, then publish its
    /// stopped state while retaining the same execution and disk ownership.
    /// The caller must hold its fork-source/lifecycle lock. On sync failure the
    /// guest and its authoritative working copy remain available for retry.
    pub fn stop_persisted(
        &self,
        record: &crate::config::VmRecord,
        stop_timeout: Option<Duration>,
    ) -> Result<crate::config::VmRecord> {
        self.stop_persisted_inner(record, stop_timeout, None)
    }

    /// Power off a reviewed execution without guest synchronization. Dirty guest
    /// pages and outstanding staged-folder writes may be lost.
    pub fn power_off_persisted(
        &self,
        record: &crate::config::VmRecord,
        expected_pid: i32,
    ) -> Result<crate::config::VmRecord> {
        self.stop_persisted_inner(record, None, Some(expected_pid))
    }

    fn stop_persisted_inner(
        &self,
        record: &crate::config::VmRecord,
        stop_timeout: Option<Duration>,
        power_off_pid: Option<i32>,
    ) -> Result<crate::config::VmRecord> {
        let operation = self.reserve_control_operation()?;
        operation.validate_staged_record(record)?;
        let mode = if let Some(pid) = power_off_pid {
            if pid <= 1
                || record.pid != Some(pid)
                || self.pid_and_start_time().map(|p| p.0) != Some(pid)
            {
                return Err(Error::agent_conflict(
                    "power off",
                    "machine execution changed; refresh before trying again",
                ));
            }
            ShutdownMode::PowerOff
        } else if crate::agent::state_probe::resolve_state(&record.name, record)
            == crate::config::RecordState::Frozen
        {
            ShutdownMode::WithoutGuest
        } else {
            ShutdownMode::Graceful
        };
        if mode != ShutdownMode::Graceful {
            let dependents = super::fork::stop_blocking_dependent_clones(
                &crate::db::SmolvmDb::open()?,
                &record.name,
            )?;
            if !dependents.is_empty() {
                return Err(Error::agent_conflict(
                    "stop machine",
                    "machine still has running dependent clones",
                ));
            }
        }
        if mode == ShutdownMode::Graceful && record.is_process_alive() {
            crate::staged_mount::sync_with_operation(record, self, &operation)?;
        }
        self.stop_owned(&operation, mode, stop_timeout)?;
        // Use the manager's captured path, never a fresh home/name resolution.
        let runtime = operation
            ._ownership
            .as_ref()
            .expect("reviewed by validate_staged_record")
            .runtime_dir();
        smolvm_pack::extract::force_detach_layers_volume(&runtime.join("pack"));
        operation.finish_stop()
    }

    /// Retain control ownership after shutdown for destructive deletion.
    ///
    /// `force` is a delete that must not depend on the guest: a staged-folder
    /// sync it stalls or refuses is given up after [`FORCED_SYNC_LIMIT`] (its
    /// unsynchronized changes are lost), and the machine is ended without the
    /// shutdown handshake, which a guest could otherwise drag out.
    pub(crate) fn stop_for_deletion(
        &self,
        record: &crate::config::VmRecord,
        force: bool,
    ) -> Result<crate::db::VmRecoveryGuard> {
        let mut operation = self.reserve_control_operation()?;
        let resolved = crate::agent::state_probe::resolve_state(&record.name, record);
        if resolved == crate::config::RecordState::Running {
            if !force {
                crate::staged_mount::sync_with_operation(record, self, &operation)?;
            } else if let Err(error) = crate::staged_mount::sync_with_operation_within(
                record,
                self,
                &operation,
                FORCED_SYNC_LIMIT,
            ) {
                tracing::warn!(
                    machine = %record.name,
                    %error,
                    "forced delete: staged mounts were not synchronized; their guest changes are lost"
                );
            }
        } else if resolved == crate::config::RecordState::Unreachable
            && !record.staged_mounts.is_empty()
        {
            if !force {
                return Err(Error::agent_conflict(
                    "delete machine",
                    "machine has unsynchronized staged mounts but its agent is unreachable",
                ));
            }
            tracing::warn!(
                machine = %record.name,
                "forced delete: agent unreachable; staged mount changes are lost"
            );
        }
        let without_handshake = force
            || matches!(
                resolved,
                crate::config::RecordState::Frozen | crate::config::RecordState::Unreachable
            );
        if let Err(error) = self.stop_owned(
            &operation,
            if without_handshake {
                ShutdownMode::WithoutGuest
            } else {
                ShutdownMode::Graceful
            },
            Some(Duration::ZERO),
        ) {
            if without_handshake {
                return Err(error);
            }
            // A guest that cannot confirm its flush (a disk that turned
            // read-only after an error, for one) would otherwise be impossible
            // to delete. Its disks are removed next, so end it without the
            // handshake; its identity is still checked first.
            tracing::warn!(
                machine = %record.name,
                %error,
                "guest did not confirm shutdown; ending it without the handshake because it is being deleted"
            );
            self.stop_owned(&operation, ShutdownMode::WithoutGuest, Some(Duration::ZERO))?;
        }
        operation._ownership.take().ok_or_else(|| {
            Error::agent_conflict("delete machine", "deletion requires a reviewed machine")
        })
    }

    /// Stop a machine whose guest is paused and already quiesced.
    ///
    /// A frozen fork base is snapshot-paused: its vCPUs are not running, so its
    /// agent cannot answer a shutdown request no matter how long we wait, and
    /// the checkpoint that froze it already quiesced its filesystems. The
    /// graceful path exists to guarantee an fsync acknowledgement before the
    /// process dies; here that guarantee is already met, so asking for it only
    /// burns the deadline and then refuses to stop a machine that is safe to
    /// terminate — leaving it running, and billing, with no way out but delete.
    pub fn stop_paused(&self) -> Result<()> {
        self.stop_inner(ShutdownMode::WithoutGuest, None)
    }

    fn stop_inner(&self, mode: ShutdownMode, stop_timeout: Option<Duration>) -> Result<()> {
        let operation = self.reserve_control_operation()?;
        self.stop_owned(&operation, mode, stop_timeout)
    }

    fn stop_owned(
        &self,
        operation: &ControlOperation,
        mode: ShutdownMode,
        stop_timeout: Option<Duration>,
    ) -> Result<()> {
        operation.validate_manager(self)?;
        let state = {
            let inner = self.inner.lock();
            inner.state
        };

        if state == AgentState::Stopped {
            // Even if internal state is Stopped, check PID file for orphan processes
            // from previous CLI invocations that weren't properly cleaned up.
            if let Some((pid, start_time)) = self.pid_and_start_time() {
                if let Err(e) = self.stop_vm_process(pid, start_time, mode, stop_timeout) {
                    tracing::warn!(
                        pid,
                        "orphan process still alive, preserving PID/socket files"
                    );
                    return Err(e);
                }
                self.cleanup_marker_files();
            }
            self.cleanup_dead_vm_runtime();
            self.release_storage_volume();
            return Ok(());
        }

        {
            let mut inner = self.inner.lock();
            inner.state = AgentState::Stopping;
        }

        tracing::info!("stopping agent VM");

        // Get the child PID and start time — try in-memory first, then PID file.
        // The PID file fallback is critical for default VMs where a fresh
        // AgentManager doesn't know the PID from a previous CLI invocation.
        let (child_pid, pid_start_time) = self
            .pid_and_start_time()
            .map(|(pid, start)| (Some(pid), start))
            .unwrap_or((None, None));

        if let Some(pid) = child_pid {
            if let Err(e) = self.stop_vm_process(pid, pid_start_time, mode, stop_timeout) {
                // Revert to Running — don't lie about state or delete markers
                {
                    let mut inner = self.inner.lock();
                    inner.state = AgentState::Running;
                }
                return Err(e);
            }
        }

        // Defense in depth: sync host's view of the disk files
        // This catches any writes that made it to the host buffer but weren't flushed
        // Combined with agent-side sync(), this provides robust data integrity
        for (label, path) in [
            ("storage", self.storage_disk.path()),
            ("overlay", self.overlay_disk.path()),
        ] {
            // the disk itself, never what a link left at its name names
            if let Ok(file) = crate::nofollow::open_file(path, false)
                .and_then(|file| file.metadata().map(|meta| (file, meta.is_file())))
                .and_then(|(file, regular)| {
                    regular
                        .then_some(file)
                        .ok_or_else(|| std::io::Error::other("not a regular file"))
                })
            {
                if file.sync_all().is_ok() {
                    tracing::debug!("{} disk synced to host", label);
                }
            }
        }

        // Clean up — safe now that process is confirmed dead
        {
            let mut inner = self.inner.lock();
            inner.state = AgentState::Stopped;
            inner.child = None;
            // Release the per-VM file lock so other processes can start this VM.
            #[cfg(unix)]
            {
                inner.vm_lock_handle = None;
            }
        }

        self.cleanup_marker_files();
        self.cleanup_dead_vm_runtime();
        self.release_storage_volume();
        metrics::gauge!("smolvm_machines_running").decrement(1.0);

        Ok(())
    }

    /// The machine has stopped: have its storage volume, if it has one,
    /// committed and its device released.
    fn release_storage_volume(&self) {
        #[cfg(unix)]
        if let Some(dir) = self.storage_disk.path().parent() {
            crate::mighty_volume::release_after_stop(dir);
        }
    }

    /// Wait for the agent to be ready.
    ///
    /// Polls the virtiofs file marker `.smolvm-ready` written by the agent
    /// after completing initialization. Includes a vsock control-channel ping
    /// fallback for agents too old to write the marker.
    ///
    /// Measured latency (macOS 26, warm boots): ~135ms total from subprocess spawn.
    ///
    /// Instrumented trace findings (May 2026):
    /// - Ready marker appears on host fs within ~1ms of the virtiofs FUSE write.
    ///   No visibility gap exists; polling interval is the only noise source.
    /// - hv_gic_set_spi() costs 0–15µs per call — SPI injection is free.
    /// - Bottleneck is setup_persistent_rootfs() block I/O on /dev/vdb:
    ///   246 requests × 83–131ms = 48ms (37% of total boot time). Skipping
    ///   the overlay disk for ephemeral runs is the highest-impact optimization.
    /// - Guest /proc/uptime runs at half real speed (CNTFRQ_EL0 2× counter rate);
    ///   this explains why guest logs show "70ms" while host measures "131ms".
    ///   It is a display artifact only and does not cause any actual delay.
    ///
    /// Polling at 1ms for the first second to give sub-poll-interval resolution
    /// for boot timing experiments. Falls back to 5ms after 1 second.
    fn wait_for_ready(&self) -> Result<()> {
        // Fork clone: the guest resumes past boot, so it never (re)writes the
        // `.smolvm-ready` marker. Detect readiness by pinging the restored agent
        // directly (it is already in its accept loop) — no marker, no grace.
        let (is_clone, is_cuda_clone) = {
            let inner = self.inner.lock();
            (inner.is_clone, inner.is_cuda_clone)
        };
        let timeout = agent_ready_timeout(is_cuda_clone);
        let start = Instant::now();

        tracing::debug!("waiting for agent to be ready");

        if is_clone {
            let mut socket_observations = 0_u64;
            let mut connect_successes = 0_u64;
            let mut last_probe_error = None;
            while start.elapsed() < timeout {
                {
                    let mut inner = self.inner.lock();
                    if let Some(ref mut child) = inner.child {
                        if !child.is_running() {
                            let exit_code = child.exit_code();
                            let log = self.read_startup_log();
                            let console = self.read_console_log();
                            return Err(Error::agent(
                                "monitor agent",
                                boot_failure_reason(exit_code, log.as_deref(), console.as_deref()),
                            ));
                        }
                    }
                }
                if self.vsock_socket.exists() {
                    socket_observations += 1;
                    let probe = Instant::now();
                    let outcome = match super::AgentClient::connect_with_clone_ready_timeout(
                        &self.vsock_socket,
                    ) {
                        Ok(mut client) => {
                            connect_successes += 1;
                            client.ping().map(|_| ())
                        }
                        Err(error) => Err(error),
                    };
                    match outcome {
                        Ok(()) => {
                            tracing::info!(
                                elapsed_ms = start.elapsed().as_millis(),
                                probes = socket_observations,
                                "clone agent ready (ping)"
                            );
                            return Ok(());
                        }
                        Err(error) => {
                            tracing::debug!(
                                attempt = socket_observations,
                                probe_ms = probe.elapsed().as_millis(),
                                %error,
                                "clone agent not ready yet"
                            );
                            last_probe_error = Some(error.to_string());
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }

            let (child_pid, child_alive) = {
                let mut inner = self.inner.lock();
                match inner.child.as_mut() {
                    Some(child) => (Some(child.pid()), child.is_running()),
                    None => (None, false),
                }
            };
            let socket_exists = self.vsock_socket.exists();
            let diagnostic = format!(
                "socket_exists={socket_exists} socket_observations={socket_observations} connect_successes={connect_successes} child_pid={child_pid:?} child_alive={child_alive} last_probe_error={}",
                last_probe_error.as_deref().unwrap_or("none")
            );
            tracing::warn!(%diagnostic, "clone agent readiness timed out");
            return Err(Error::agent(
                "wait for ready",
                format!("clone agent did not respond to ping within timeout ({diagnostic})"),
            ));
        }

        let ready_marker = self.ready_marker_path();
        // PRIMARY readiness signal: the doorbell. libkrun connects to this socket
        // the instant the guest dials AGENT_READY at end-of-init, so `accept()`
        // returning IS readiness — event-driven, and needing no writable marker
        // location it works even where the marker can't be written (root-owned
        // packaged installs). The marker (fast-path file) and the control-channel
        // ping remain below as fallbacks; readiness is whichever fires first.
        let ready_doorbell = bind_ready_listener(&self.vsock_socket.with_extension("ready"));
        // Socket probing cadence. The marker is a 1ms stat; a connect+ping is
        // heavier, so pace it — 20ms is what the fork-clone path above already
        // uses, and it costs at most ~20ms of the ~320ms boot.
        const SOCKET_PROBE_INTERVAL: Duration = Duration::from_millis(20);
        let mut next_socket_probe = Duration::ZERO;
        let child_pid = self.inner.lock().child.as_ref().map(|child| child.pid());
        let mut progress = BootProgress::new(self.console_log.clone(), child_pid, start);
        let mut next_progress_check = Duration::ZERO;

        // A boot fails when it shows no progress for `timeout`, or at the cap.
        while start.elapsed() < AGENT_READY_MAX && progress.idle_for(Instant::now()) < timeout {
            if start.elapsed() >= next_progress_check {
                next_progress_check = start.elapsed() + BOOT_PROGRESS_INTERVAL;
                progress.observe(Instant::now());
            }
            // Check if child process is still alive
            {
                let mut inner = self.inner.lock();
                if let Some(ref mut child) = inner.child {
                    if !child.is_running() {
                        let exit_code = child.exit_code();
                        let log = self.read_startup_log();
                        let console = self.read_console_log();
                        return Err(Error::agent(
                            "monitor agent",
                            boot_failure_reason(exit_code, log.as_deref(), console.as_deref()),
                        ));
                    }
                }
            }

            // Primary: the readiness doorbell. Non-blocking accept polled at the
            // loop cadence; a connection means the guest reached end-of-init.
            if let Some(listener) = &ready_doorbell {
                if listener.accept().is_ok() {
                    tracing::debug!(
                        elapsed_ms = start.elapsed().as_millis(),
                        "agent ready (doorbell)"
                    );
                    return Ok(());
                }
            }

            // Fallback: ready when the marker is present AND non-empty. The guest writes
            // its uptime (always non-empty) into it. Under SMOLVM_LANDLOCK the
            // confined VMM pre-creates this file empty so Landlock can grant
            // write on just this one file (see internal_boot.rs) — so existence
            // alone would false-positive; require content.
            if std::fs::metadata(&ready_marker)
                .map(|m| m.len() > 0)
                .unwrap_or(false)
            {
                let elapsed = start.elapsed();
                tracing::info!(elapsed_ms = elapsed.as_millis(), "agent ready (marker)");
                return Ok(());
            }

            let elapsed = start.elapsed();

            // Probe the agent's socket ALONGSIDE the marker, from t=0 — never as
            // a delayed fallback. The socket becomes pingable at the same instant
            // the marker appears (both ~320ms, measured), so gating the probe
            // behind a grace period bought nothing and cost the full grace to
            // anyone whose marker cannot be written.
            //
            // That is not a corner case: the guest writes the marker into the
            // virtiofs rootfs share, and the virtiofs server runs in this process
            // as the invoking user. Any install whose rootfs directory is not
            // user-writable — every distro package installs it root-owned, e.g.
            // /usr/lib/smolvm/agent-rootfs — makes the guest's create() fail with
            // EACCES, so the marker can NEVER appear and every boot paid the
            // grace. The marker stays as a cheap fast path; it is no longer the
            // only signal.
            if elapsed >= next_socket_probe && self.vsock_socket.exists() {
                next_socket_probe = elapsed + SOCKET_PROBE_INTERVAL;
                if let Ok(mut client) =
                    super::AgentClient::connect_with_boot_probe_timeout(&self.vsock_socket)
                {
                    if client.ping().is_ok() {
                        // The agent answers, so readiness is real either way. Say
                        // WHY the marker lost, and only complain when it is a
                        // genuine fault rather than a benign race.
                        if ready_marker_unwritable(&ready_marker) {
                            tracing::warn!(
                                elapsed_ms = elapsed.as_millis(),
                                marker = %ready_marker.display(),
                                "agent ready via socket; the ready marker cannot be written \
                                 because its directory is not writable by this user (a \
                                 root-owned install prefix does this). Boot still works, but \
                                 the marker fast path is dead — make the agent-rootfs \
                                 directory writable by the user running smolvm"
                            );
                        } else {
                            tracing::info!(
                                elapsed_ms = elapsed.as_millis(),
                                "agent ready (socket)"
                            );
                        }
                        return Ok(());
                    }
                }
            }
            // 1ms polling during first second for sub-interval boot timing resolution;
            // 5ms thereafter to avoid burning CPU while waiting on slow starts.
            let poll_ms = if elapsed < Duration::from_secs(1) {
                1
            } else {
                5
            };
            std::thread::sleep(Duration::from_millis(poll_ms));
        }

        let elapsed = start.elapsed();
        let reason = if elapsed >= AGENT_READY_MAX {
            format!(
                "agent did not become ready within {} seconds",
                AGENT_READY_MAX.as_secs()
            )
        } else {
            format!(
                "agent did not become ready within {} seconds: no boot progress for {} seconds",
                elapsed.as_secs(),
                timeout.as_secs()
            )
        };
        Err(Error::agent("wait for ready", reason))
    }

    /// Wait for the agent to stop.
    fn wait_for_stop(&self) -> Result<()> {
        let timeout = WAIT_FOR_STOP_TIMEOUT;
        let start = Instant::now();

        while start.elapsed() < timeout {
            if self.state() == AgentState::Stopped {
                return Ok(());
            }
            std::thread::sleep(FAST_POLL_INTERVAL);
        }

        Err(Error::agent(
            "shutdown agent",
            "timeout waiting for agent to stop",
        ))
    }

    /// Check if agent process is still running.
    pub fn check_alive(&self) -> bool {
        let mut inner = self.inner.lock();

        if let Some(ref mut child) = inner.child {
            child.is_running()
        } else {
            false
        }
    }

    /// Detach the agent manager, preventing cleanup on drop.
    ///
    /// Call this when you want the agent VM to continue running after
    /// this manager instance is dropped (e.g., for persistent VMs).
    ///
    /// This is preferred over `std::mem::forget` because:
    /// - Intent is explicit and documented
    /// - Other resources (non-child-process) are still properly cleaned up
    /// - The manager can still be used after detaching
    pub fn detach(&self) {
        let mut inner = self.inner.lock();
        inner.detached = true;
        tracing::debug!("agent manager detached, VM will continue running");
    }

    /// Check if the agent manager has been detached.
    pub fn is_detached(&self) -> bool {
        let inner = self.inner.lock();
        inner.detached
    }
}

/// The extra disks a launch owns until it has stopped: the writable ones, but
/// none that is a volume's device. The kernel hands a device's number to the
/// next volume as soon as this one is let go, which is before the machine that
/// had it is done stopping: owned, a machine resuming on that number was
/// refused as touching the disk of the one still pausing (2026-12-24). The
/// volume store already attaches a volume to one machine at a time.
fn owned_extra_disks(
    disks: &[(PathBuf, bool, crate::data::disk::DiskFormat)],
    volumes: &[PathBuf],
) -> Vec<PathBuf> {
    disks
        .iter()
        .filter(|(path, read_only, _)| !read_only && !volumes.contains(path))
        .map(|(path, _, _)| path.clone())
        .collect()
}

fn refuse_live_launch_pid(pid: crate::process::Pid) -> Result<()> {
    if let Some(held) = process::held_after_kill(pid) {
        // Its files and published ports stay open until the kernel lets it
        // go, and a write it had in flight can still land on the disks.
        return Err(Error::agent("start agent", held.start_refusal()));
    }
    if process::is_alive(pid) {
        return Err(Error::agent(
            "start agent",
            format!("recorded VMM process {pid} is still alive; refusing a second launch on its disks; use machine start to recover an unreachable machine or stop it first"),
        ));
    }
    Ok(())
}

/// Stop the scope a failed launch adopted its VM process into.
///
/// A VM process that exits before systemd moves it (a refused start such as a
/// published port already in use) leaves a scope whose cgroup was never
/// populated; systemd never sees it empty, so it would stay active with no
/// processes. The scope is stopped only once that process is confirmed dead,
/// so it can hold nothing else of this machine's.
#[cfg(target_os = "linux")]
fn release_failed_launch_scope(name: &str, child_pid: i32) {
    if process::is_alive(child_pid) {
        tracing::warn!(
            pid = child_pid,
            "failed launch's VM process is still alive; keeping its scope"
        );
        return;
    }
    if let Err(error) = crate::systemd_scope::stop_scope(name) {
        tracing::warn!(machine = name, %error, "could not stop the scope of a failed launch");
    }
}

impl Drop for AgentManager {
    fn drop(&mut self) {
        let inner = self.inner.lock();
        let detached = inner.detached;
        let has_child = inner.child.is_some();
        drop(inner);

        if detached {
            return;
        }

        // Only stop the VM if this manager actually owns the child process.
        // Managers created as observers (e.g., API read handlers, monitor
        // loop iterations) have no child handle and must NOT kill VMs they
        // didn't start.  Without this guard, dropping an observer manager
        // triggers the orphan-cleanup path in stop(), which reads the PID
        // file and kills whatever VM another manager is running.
        if has_child {
            if let Err(e) = self.stop() {
                tracing::debug!(error = %e, "failed to stop agent in drop");
            }
        }
    }
}

/// Build a diagnostic reason when the boot subprocess exits before the agent
/// signals ready. Prefers a real error the launcher logged (a clean
/// `krun_start_enter` failure, a panic, an `Error:`); otherwise reports the exit
/// code. A native-crash exit code (NTSTATUS `0xCxxxxxxx` — e.g. `0xC0000005`
/// access violation or `0xC0000135` DLL-not-found on Windows) points at a
/// mismatched/corrupt `krun.dll`/`libkrunfw.dll` or unavailable WHP, which is
/// far more useful than whatever benign WARN happened to be logged last (on
/// Windows the guest console isn't captured, so the log is often just that).
/// The name of the fatal signal a `128 + signal` exit code stands for.
fn fatal_signal_name(code: i32) -> Option<&'static str> {
    Some(match code - 128 {
        4 => "SIGILL",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        31 => "SIGSYS",
        _ => return None,
    })
}

/// The single line worth surfacing from a log: the last error-like line, else
/// the last non-empty one.
///
/// Everything in the startup-error log is error content, e.g.
/// "agent operation failed: load libkrun: symbol not found: …" carries neither
/// "error" nor "panic", and dropping it leaves the user with only the generic
/// exit-code note. Fall back to the last non-empty line so the actionable
/// message always surfaces.
fn last_significant_line(log: &str) -> Option<String> {
    log.lines()
        .rev()
        .find_map(|line| {
            let lower = line.to_ascii_lowercase();
            if lower.contains("error")
                || lower.contains("panic")
                || lower.contains("krun_start_enter returned")
            {
                Some(line.trim().to_string())
            } else {
                None
            }
        })
        .or_else(|| {
            log.lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(str::to_string)
        })
}

/// Longest console line carried into the failure message; a guest can print
/// arbitrarily long lines and this message goes in a one-line error.
const CONSOLE_LINE_MAX: usize = 200;

fn boot_failure_reason(
    exit_code: Option<i32>,
    startup_log: Option<&str>,
    console_log: Option<&str>,
) -> String {
    let real_error = startup_log
        .and_then(last_significant_line)
        .map(|error| {
            if error.contains("Failure during vcpu run: Cannot allocate memory (os error 12)") {
                format!(
                    "{error} — this can be the affected-host KVM first-run bug rather than memory pressure; update the host kernel to include upstream fix 916b7f42b3b3"
                )
            } else if error.contains("version `GLIBC_") && error.contains("not found") {
                format!("{error} — a smolvm binary or library here needs a newer glibc than this host has; smolvm releases need glibc 2.28 or newer")
            } else {
                error
            }
        });

    let code_note = match exit_code {
        Some(code) => {
            let unsigned = code as u32;
            // NTSTATUS-style crash codes are 0xCxxxxxxx — a native crash, not a
            // clean exit (Unix exit codes never fall in this range).
            if unsigned & 0xF000_0000 == 0xC000_0000 {
                format!(
                    "boot process crashed (exit 0x{unsigned:08X}) before the agent was ready \
                     — usually a mismatched or corrupt krun.dll / libkrunfw.dll, or Windows \
                     Hypervisor Platform (WHP) is unavailable; verify the DLLs match smolvm \
                     (checksums.txt) and that WHP is enabled"
                )
            } else if let Some(signal) = fatal_signal_name(code) {
                // try_wait reports a signalled exit as 128 + signal. A VM
                // killed by a signal never writes a message, and its process
                // is not dumpable, so the signal name is the only trace the
                // user gets of a crash in the VMM or a renderer library.
                format!("boot process was killed by {signal} (a crash in the VMM or a library it loaded)")
            } else {
                format!("boot process exited (code {code}) before the agent was ready")
            }
        }
        None => "agent process exited during startup".to_string(),
    };

    // Two logs, two layers: the startup log is the host side, written by the
    // VMM before it died; the console is the guest's own last words, written
    // when the VMM ran and the guest failed. Startup leads when both exist.
    let guest_error = console_log.and_then(last_significant_line).map(|line| {
        let mut bounded: String = line.chars().take(CONSOLE_LINE_MAX).collect();
        if bounded.chars().count() < line.chars().count() {
            bounded.push_str("...");
        }
        bounded
    });

    match (real_error, guest_error) {
        (Some(err), Some(guest)) => format!("{err} ({code_note}); guest console: {guest}"),
        (Some(err), None) => format!("{err} ({code_note})"),
        (None, Some(guest)) => format!("guest console: {guest} ({code_note})"),
        (None, None) => code_note,
    }
}

/// Whether a boot process that drops to its machine's own uid inherits this
/// process's variable `name`. Only the settings a boot is configured through
/// do: smolvm's and libkrun's own, the loader's, where state and temporary
/// files go, logging, the host trust store the credential interceptor reads,
/// and those of the host graphics, video and CUDA drivers a `--gpu` or `--cuda`
/// machine's VMM loads. Anything else is this process's alone.
fn isolated_boot_inherits(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "PATH",
        "HOME",
        "TMPDIR",
        "RUST_LOG",
        "RUST_BACKTRACE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SMOL_NO_HOT_RELOAD",
    ];
    const PREFIXES: &[&str] = &[
        "SMOLVM_", "KRUN_", "LD_", "XDG_", "VIRGL_", "VK_", "MESA_", "LIBGL_", "EGL_", "__EGL_",
        "__GLX_", "__NV_", "LIBVA_", "CUDA_", "NVIDIA_",
    ];
    NAMES.contains(&name) || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// The part of this process's environment, `host`, that a boot process which
/// drops to its machine's own uid starts with: the settings
/// [`isolated_boot_inherits`] names, and the host variables the machine's own
/// credential bindings read (`credentials`), which its interceptor resolves
/// there on every request. A binding whose value is supplied names no host
/// variable ([`crate::credentials::CredentialLaunch::child_env`]).
fn isolated_boot_env(
    credentials: Option<&crate::credentials::CredentialLaunch>,
    host: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let bound: std::collections::BTreeSet<&str> = credentials
        .iter()
        .flat_map(|launch| launch.sources.values())
        .filter_map(|source| source.from_env.as_deref())
        .collect();
    host.filter(|(name, _)| {
        name.to_str()
            .is_some_and(|name| isolated_boot_inherits(name) || bound.contains(name))
    })
    .collect()
}

/// The binary a VM boots as (`<it> _boot-vm`): the embedder's registered boot
/// helper or `SMOLVM_BOOT_BINARY`, else this executable. An embedding SDK's host
/// process (`node`, `python`) cannot boot a VM itself, so its VMs run the helper.
pub(crate) fn vm_boot_executable() -> std::io::Result<PathBuf> {
    match crate::embedded::bundle::boot_binary() {
        Some(helper) => Ok(helper),
        None => crate::process::self_exe_for_spawn(),
    }
}

#[cfg(test)]
mod tests {
    /// A live replace keeps the ports this run picked itself, without
    /// publishing one twice when the configured set already names its host port.
    #[test]
    fn a_launch_does_not_own_the_reusable_device_of_a_volume() {
        let disk = |path: &str, read_only| {
            let format = crate::data::disk::DiskFormat::Raw;
            (PathBuf::from(path), read_only, format)
        };
        let disks = [
            disk("/data/extra.raw", false),
            disk("/data/shared.raw", true),
            disk("/dev/ublkb0", false),
        ];
        assert_eq!(
            owned_extra_disks(&disks, &["/dev/ublkb0".into()]),
            [PathBuf::from("/data/extra.raw")]
        );
    }

    #[test]
    fn a_live_replace_keeps_the_runs_own_ports() {
        let set = |ports: &[(u16, u16)], allocated: &[(u16, u16)]| -> Vec<(u16, u16)> {
            super::published_set(ports, allocated)
                .iter()
                .map(|m| (m.host, m.guest))
                .collect()
        };
        assert_eq!(
            set(&[(8080, 80)], &[(49152, 3000)]),
            [(8080, 80), (49152, 3000)]
        );
        assert_eq!(set(&[], &[(49152, 3000)]), [(49152, 3000)]);
        assert_eq!(set(&[(49152, 3000)], &[(49152, 3000)]), [(49152, 3000)]);
        assert_eq!(set(&[(8080, 80)], &[]), [(8080, 80)]);
    }

    #[test]
    fn a_running_configuration_says_whether_the_vm_was_launched_forkable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.config.json");
        assert_eq!(
            super::forkable_in_running_config(&path),
            None,
            "no file: nothing is running"
        );
        std::fs::write(
            &path,
            r#"{"version":1,"mounts":[],"ports":[],"resources":{"cpus":1,"memory_mib":256,"network":false},"forkable":true}"#,
        )
        .unwrap();
        assert_eq!(super::forkable_in_running_config(&path), Some(true));
        // an engine that predates the field launched it plain
        std::fs::write(
            &path,
            r#"{"version":1,"mounts":[],"ports":[],"resources":{"cpus":1,"memory_mib":256,"network":false}}"#,
        )
        .unwrap();
        assert_eq!(super::forkable_in_running_config(&path), Some(false));
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(super::forkable_in_running_config(&path), None);
    }

    /// A socket bound at the machine's own path matches however its directory
    /// is spelled; one bound at the same name in another directory does not.
    #[cfg(unix)]
    #[test]
    fn a_socket_is_the_machines_only_when_bound_in_its_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let ours = dir.path().join("credentials.sock");
        assert!(super::same_socket_place(&ours, &ours));
        let spelled = other.path().join("linked");
        std::os::unix::fs::symlink(dir.path(), &spelled).unwrap();
        assert!(super::same_socket_place(
            &spelled.join("credentials.sock"),
            &ours
        ));
        assert!(!super::same_socket_place(
            &other.path().join("credentials.sock"),
            &ours
        ));
        assert!(!super::same_socket_place(
            &dir.path().join("ports.sock"),
            &ours
        ));
    }

    /// Only the machine's own user, the asker's or root may serve its socket;
    /// another machine's user may not.
    #[cfg(unix)]
    #[test]
    fn only_the_machines_user_the_asker_or_root_may_serve_its_socket() {
        assert!(super::peer_may_serve(5001, 5001, 0));
        assert!(super::peer_may_serve(0, 5001, 0));
        assert!(super::peer_may_serve(1000, 1000, 1000));
        assert!(super::peer_may_serve(1000, 5001, 1000));
        assert!(!super::peer_may_serve(5002, 5001, 0));
        assert!(!super::peer_may_serve(5002, 1000, 1000));
    }

    /// A FIFO at the running configuration's name is refused, never waited on.
    #[cfg(unix)]
    #[test]
    fn a_running_configuration_fifo_is_refused_not_waited_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.config.json");
        let fifo = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(super::forkable_in_running_config(&path));
        });
        assert_eq!(
            finished.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(None)
        );
    }

    #[test]
    fn a_running_machine_reports_how_it_was_launched_and_a_stopped_one_its_record() {
        use crate::config::VmRecord;
        let mut record = VmRecord::new("m".to_string(), 1, 256, vec![], vec![], false);
        assert!(!record.forkable_on_start());
        // created plain, started --branchable: branchable now
        assert!(super::branchable_from(&record, Some(true)));
        // created branchable, started plain by an older path: not branchable now
        record.forkable = true;
        assert!(!super::branchable_from(&record, Some(false)));
        // nothing running: the record decides
        assert!(super::branchable_from(&record, None));
        record.forkable = false;
        assert!(!super::branchable_from(&record, None));
    }

    #[test]
    fn egress_flow_summary_round_trips_through_its_file_and_goes_stale() {
        use super::*;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(EGRESS_FLOWS_FILE);
        let taken = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
        let summary = EgressFlowSummary::from_network(
            taken,
            &smolvm_network::FlowSummary {
                outbound_open: 3,
                inbound_open: 1,
                distinct_outbound_peers: 2,
                oldest_outbound_secs: 7200,
                oldest_outbound_dest: Some("198.51.100.7:3333".parse().unwrap()),
            },
        );
        write_egress_flows(&mut SampleFile::new(path.clone()), &summary).unwrap();
        assert!(!path.with_extension("tmp").exists());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"oldestOutboundDest\":\"198.51.100.7:3333\""));
        assert!(text.contains("\"updatedAt\":\"2027-01-15T08:00:00Z\""));

        let fresh = taken + std::time::Duration::from_secs(EGRESS_FLOWS_STALE_SECS);
        assert_eq!(parse_egress_flows(&text, fresh), Some(summary.clone()));
        let stale = fresh + std::time::Duration::from_secs(1);
        assert_eq!(parse_egress_flows(&text, stale), None);
        // A clock that stepped back keeps the summary rather than hiding it.
        assert_eq!(
            parse_egress_flows(&text, std::time::UNIX_EPOCH),
            Some(summary)
        );
        assert_eq!(parse_egress_flows("not json", fresh), None);
    }

    #[test]
    fn egress_flow_summary_without_an_outbound_flow_omits_the_destination() {
        use super::*;
        let summary = EgressFlowSummary::from_network(
            std::time::UNIX_EPOCH,
            &smolvm_network::FlowSummary::default(),
        );
        let text = serde_json::to_string(&summary).unwrap();
        assert!(!text.contains("oldestOutboundDest"));
        assert_eq!(
            serde_json::from_str::<EgressFlowSummary>(&text).unwrap(),
            summary
        );
    }

    #[test]
    fn a_live_allow_list_carries_the_hosts_written_as_addresses() {
        let mut record =
            crate::config::VmRecord::new("worker".into(), 1, 512, vec![], vec![], true);
        record.allowed_cidrs = Some(vec!["10.0.0.0/8".into()]);
        // An address written as a host resolves without DNS; a subdomain
        // pattern names no single host to resolve.
        record.dns_filter_hosts = Some(vec!["192.0.2.7".into(), "*.example.test".into()]);
        assert_eq!(
            super::live_allowed_cidrs(&record),
            ["10.0.0.0/8", "192.0.2.7/32"]
        );
        record.dns_filter_hosts = None;
        assert_eq!(super::live_allowed_cidrs(&record), ["10.0.0.0/8"]);
    }

    #[test]
    fn live_egress_updates_of_one_machine_run_one_at_a_time() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("egress-update.lock");
        let timeout = super::LIVE_EGRESS_LOCK_TIMEOUT;
        let held = super::lock_live_egress_at(&path, "worker", timeout).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let waiter = {
            let path = path.clone();
            std::thread::spawn(move || {
                let second = super::lock_live_egress_at(&path, "worker", timeout).unwrap();
                sender.send(()).unwrap();
                drop(second);
            })
        };
        assert!(receiver
            .recv_timeout(std::time::Duration::from_millis(200))
            .is_err());
        drop(held);
        receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        waiter.join().unwrap();
    }

    /// The lock file is in the machine's directory, so a holder that never
    /// lets go can be the machine's own VMM as well as a stuck change: it
    /// costs a waiter a bounded wait and a conflict, never a hang.
    #[test]
    fn a_held_live_egress_lock_times_out_with_a_conflict() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("egress-update.lock");
        // Another open of the file, as a VMM that made or opened it would hold.
        let holder = std::fs::File::create(&path).unwrap();
        holder.lock().unwrap();
        let started = std::time::Instant::now();
        let refused =
            super::lock_live_egress_at(&path, "stuck", std::time::Duration::from_millis(300))
                .expect_err("a held lock times out");
        assert!(started.elapsed() >= std::time::Duration::from_millis(300));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(refused.code(), "CONFLICT");
        assert!(refused.to_string().contains("machine 'stuck'"), "{refused}");
        drop(holder);
        super::lock_live_egress_at(&path, "stuck", super::LIVE_EGRESS_LOCK_TIMEOUT).unwrap();
    }

    #[test]
    fn a_runtime_that_predates_live_rules_asks_for_a_restart() {
        let record = crate::config::VmRecord::new("worker".into(), 1, 512, vec![], vec![], true);
        let mut rendered = smolvm_network::egress::render_live_policy(&["10.0.0.0/8".into()], &[]);
        rendered
            .push_str(&smolvm_network::egress::render_live_rules(&record.egress_rules).unwrap());
        let older_runtime_reply = rendered
            .lines()
            .enumerate()
            .find(|(_, line)| !line.starts_with("cidr ") && !line.starts_with("host "))
            .map(|(index, _)| {
                format!(
                    "line {}: expected `cidr <range>` or `host <name>`",
                    index + 1
                )
            })
            .unwrap();

        let explained = super::live_egress_refusal(older_runtime_reply.clone(), true);
        assert!(explained.contains("restart"), "{explained}");
        assert!(explained.contains("UDP allow"), "{explained}");
        assert_eq!(
            super::live_egress_refusal(older_runtime_reply.clone(), false),
            older_runtime_reply
        );
        assert_eq!(
            super::live_egress_refusal("line 2: invalid rules: eof".into(), true),
            "line 2: invalid rules: eof"
        );
    }

    #[test]
    fn console_tail_keeps_whole_last_lines() {
        assert_eq!(super::console_tail("a\nb\n", 100), "a\nb\n");
        let console = format!("{}\nlast line\n", "x".repeat(50));
        assert_eq!(super::console_tail(&console, 15), "last line\n");
    }

    #[test]
    fn intercepted_machine_cannot_relaunch_without_an_interceptor() {
        let temp = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&temp.path().join("smolvm.db")).unwrap();
        let record = crate::config::VmRecord::new("worker".into(), 1, 512, vec![], vec![], true);
        db.insert_vm("worker", &record).unwrap();

        // Existing records and ordinary machines remain bootable.
        enforce_external_interceptor_requirement(
            &db,
            &crate::db::launch_admission::LaunchReview::capture(&db, Some("worker")).unwrap(),
            "worker",
            None,
        )
        .unwrap();
        let endpoint = smolvm_protocol::InterceptEndpoint {
            addr: "127.0.0.1:43123".parse().unwrap(),
            token: [7; smolvm_protocol::intercept::TOKEN_LEN],
        };
        enforce_external_interceptor_requirement(
            &db,
            &crate::db::launch_admission::LaunchReview::capture(&db, Some("worker")).unwrap(),
            "worker",
            Some(&endpoint),
        )
        .unwrap();
        assert!(
            db.get_vm("worker")
                .unwrap()
                .unwrap()
                .external_interceptor_required
        );

        let error = enforce_external_interceptor_requirement(
            &db,
            &crate::db::launch_admission::LaunchReview::capture(&db, Some("worker")).unwrap(),
            "worker",
            None,
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("requires an external interceptor"));
        enforce_external_interceptor_requirement(
            &db,
            &crate::db::launch_admission::LaunchReview::capture(&db, Some("worker")).unwrap(),
            "worker",
            Some(&endpoint),
        )
        .unwrap();
    }

    /// A frozen fork base is snapshot-paused, so no shutdown acknowledgement is
    /// ever coming. Waiting for one and then refusing to stop is how such a
    /// machine became unstoppable: `exec` and `start` both told the caller to
    /// stop it, and `stop` was the one thing that could not work.
    #[cfg(unix)]
    #[test]
    fn a_paused_guest_is_terminated_without_waiting_for_an_acknowledgement() {
        let temp = tempfile::tempdir().unwrap();
        let storage = StorageDisk::open_or_create_at(&temp.path().join("storage.raw"), 1).unwrap();
        let overlay = OverlayDisk::open_or_create_at(&temp.path().join("overlay.raw"), 1).unwrap();
        let mut manager = AgentManager::new(temp.path().join("rootfs"), storage, overlay).unwrap();
        // No agent listening, exactly as for a paused guest.
        manager.vsock_socket = temp.path().join("missing-agent.sock");
        // Repeat under CI load to catch intermittent process identity races.
        for attempt in 0..512 {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let pid = child.id() as crate::process::Pid;

            // A freshly spawned child can briefly have no macOS proc_pidinfo
            // start time. Wait for an identity before testing the strict stop path;
            // without one the stop correctly refuses to signal an unknown PID.
            let identity_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            let start_time = loop {
                if let Some(start_time) = process::process_start_time(pid) {
                    break start_time;
                }
                if std::time::Instant::now() >= identity_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("spawned test child never acquired a verifiable start time");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            };

            let before_start = process::process_start_time(pid);
            let identity_verified = process::is_our_process_strict(pid, Some(start_time));
            let started = std::time::Instant::now();
            let result =
                manager.stop_vm_process(pid, Some(start_time), ShutdownMode::WithoutGuest, None);
            let elapsed = started.elapsed();
            let after_start = process::process_start_time(pid);
            // NOTE_EXIT can arrive just before a child becomes waitable on
            // macOS. Give the kernel a bounded interval to finish the exit.
            let reap_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
            let survived = loop {
                match child.try_wait() {
                    Ok(None) if std::time::Instant::now() < reap_deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Ok(None) => break true,
                    _ => break false,
                }
            };
            let _ = child.kill();
            let _ = child.wait();

            assert!(
                result.is_ok(),
                "iteration={attempt}, a paused guest must stop: {result:?}; start={start_time}, before={before_start:?}, verified={identity_verified}, after={after_start:?}, survived={survived}, elapsed={elapsed:?}"
            );
            assert!(
                !survived,
                "iteration={attempt}, the paused VM's process must be gone: result={result:?}, start={start_time}, before={before_start:?}, verified={identity_verified}, after={after_start:?}, elapsed={elapsed:?}"
            );
            // The handshake was skipped, not merely fast: its own deadline is 5s.
            assert!(
                elapsed < std::time::Duration::from_secs(5),
                "took {elapsed:?}, so the shutdown handshake was still attempted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn graceful_stop_keeps_live_process_when_guest_does_not_acknowledge() {
        let temp = tempfile::tempdir().unwrap();
        let storage = StorageDisk::open_or_create_at(&temp.path().join("storage.raw"), 1).unwrap();
        let overlay = OverlayDisk::open_or_create_at(&temp.path().join("overlay.raw"), 1).unwrap();
        let mut manager = AgentManager::new(temp.path().join("rootfs"), storage, overlay).unwrap();
        manager.vsock_socket = temp.path().join("missing-agent.sock");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as crate::process::Pid;
        let result = manager.stop_vm_process(
            pid,
            process::process_start_time(pid),
            ShutdownMode::Graceful,
            None,
        );
        let survived = matches!(child.try_wait(), Ok(None));
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            result.is_err(),
            "unacknowledged shutdown must not report success"
        );
        assert!(
            survived,
            "graceful stop must not terminate an unflushed guest"
        );
    }

    /// An explicit override must win even over a real default, and a rootfs
    /// is only accepted when `sbin/init` is present — checked without following
    /// the symlink, because in a real rootfs it points at a guest-only path.
    #[test]
    fn resolve_rootfs_path_honours_override_and_requires_init() {
        let tmp = tempfile::tempdir().unwrap();
        let good = tmp.path().join("good");
        std::fs::create_dir_all(good.join("sbin")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", good.join("sbin/init")).unwrap();
        #[cfg(not(unix))]
        std::fs::write(good.join("sbin/init"), b"").unwrap();
        let got = super::AgentManager::resolve_rootfs_path(Some(good.clone()), "test").unwrap();
        assert_eq!(got, good);

        let bare = tmp.path().join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        let err = super::AgentManager::resolve_rootfs_path(Some(bare.clone()), "test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("could not find agent rootfs"), "{err}");
        assert!(err.contains(&bare.display().to_string()), "{err}");
    }

    // Issue #965: on a Windows shell without SeCreateSymbolicLinkPrivilege (no
    // Developer Mode, not elevated) tar creates none of the rootfs's symlinks,
    // sbin/init among them, while every regular file lands. The old code asked
    // only whether the agent binary arrived, so it wrote the .extracted marker
    // and published the broken tree; the guest then had nothing to exec and the
    // boot came back as exit 127, and the bad extraction was reused on every
    // later run until the user deleted the cache by hand. Measured on v1.14.6
    // under `runas /trustlevel:0x20000`: 0 symlinks in the published tree, the
    // agent binary present, sbin/init absent.
    fn exit_status(code: i32) -> std::process::ExitStatus {
        // A real ExitStatus, since accept_extraction only formats it.
        std::process::Command::new(if cfg!(windows) { "cmd" } else { "sh" })
            .args(if cfg!(windows) {
                vec!["/C".to_string(), format!("exit {code}")]
            } else {
                vec!["-c".to_string(), format!("exit {code}")]
            })
            .status()
            .expect("spawn a process that just exits")
    }

    #[test]
    fn extraction_without_sbin_init_is_refused_and_names_the_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("staged");
        // Exactly what a privilege-less Windows extraction leaves: regular files
        // land, no symlink does.
        std::fs::create_dir_all(staged.join("usr/local/bin")).unwrap();
        std::fs::create_dir_all(staged.join("sbin")).unwrap();
        std::fs::write(staged.join("usr/local/bin/smolvm-agent"), b"agent").unwrap();

        let err = super::AgentManager::accept_extraction(&staged, exit_status(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("without sbin/init"), "{err}");
        assert!(
            err.contains("could not create the rootfs's symlinks"),
            "{err}"
        );
        assert!(err.contains("Developer Mode"), "{err}");
        assert!(err.contains("elevated shell"), "{err}");
        // The remedy must not send the user to delete a cache, because the
        // caller removes the staging directory and publishes nothing.
        assert!(err.contains("nothing to delete first"), "{err}");
    }

    #[test]
    fn a_nonzero_tar_exit_is_tolerated_when_sbin_init_landed() {
        // A healthy Windows extraction also exits non-zero, on
        // "Cannot restore extended attributes on this system", so the exit
        // status alone cannot decide. Observed on v1.14.6 in an elevated shell:
        // tar exit 1 with every symlink correctly created.
        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(staged.join("sbin")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", staged.join("sbin/init"))
            .unwrap();
        #[cfg(not(unix))]
        std::fs::write(staged.join("sbin/init"), b"").unwrap();

        assert!(super::AgentManager::accept_extraction(&staged, exit_status(1)).is_ok());
        assert!(super::AgentManager::accept_extraction(&staged, exit_status(0)).is_ok());
    }

    #[test]
    fn a_regular_file_at_sbin_init_is_accepted_like_a_symlink() {
        // symlink_metadata does not care which it is, and neither does
        // resolve_rootfs_path, so the two agree by construction. A rootfs whose
        // sbin/init is a real file is a valid rootfs; what this rule rejects is
        // the entry being absent.
        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(staged.join("sbin")).unwrap();
        std::fs::write(staged.join("sbin/init"), b"").unwrap();

        assert!(super::AgentManager::accept_extraction(&staged, exit_status(0)).is_ok());
    }

    use super::*;

    #[test]
    fn new_launch_never_reports_previous_vmm_egress() {
        let temp = tempfile::tempdir().unwrap();
        let storage = StorageDisk::open_or_create_at(&temp.path().join("storage.raw"), 1).unwrap();
        let overlay = OverlayDisk::open_or_create_at(&temp.path().join("overlay.raw"), 1).unwrap();
        let mut manager = AgentManager::new(temp.path().join("rootfs"), storage, overlay).unwrap();
        manager.vsock_socket = temp.path().join("agent.sock");
        let egress = temp.path().join(EGRESS_TELEMETRY_FILE);

        // The previous VMM's final flush is still on disk after it stopped.
        write_egress_telemetry(&mut SampleFile::new(egress.clone()), 1_000_000).unwrap();
        assert_eq!(read_egress_telemetry_at(&egress), Some(1_000_000));

        // A new launch clears it, so before the new VMM's first flush there is
        // no reading to attribute to the new process.
        manager.clear_previous_run_files();
        assert_eq!(read_egress_telemetry_at(&egress), None);

        // After the first flush, only the new run's bytes are reported.
        write_egress_telemetry(&mut SampleFile::new(egress.clone()), 42).unwrap();
        assert_eq!(read_egress_telemetry_at(&egress), Some(42));
        assert!(!egress_telemetry_staging(&egress).exists());

        // Clearing a VM dir with no telemetry (TSI, never flushed) is a no-op.
        manager.clear_previous_run_files();
        manager.clear_previous_run_files();
        assert_eq!(read_egress_telemetry_at(&egress), None);

        // The previous run's open-flow summary is cleared the same way.
        let flows = temp.path().join(EGRESS_FLOWS_FILE);
        std::fs::write(&flows, b"{}").unwrap();
        std::fs::write(flows.with_extension("tmp"), b"{}").unwrap();
        manager.clear_previous_run_files();
        assert!(!flows.exists());
        assert!(!flows.with_extension("tmp").exists());
    }

    #[test]
    fn launch_refuses_live_persisted_pid_without_agent_reachability() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let storage = StorageDisk::open_or_create_at(&temp.path().join("storage.raw"), 1).unwrap();
        let overlay = OverlayDisk::open_or_create_at(&temp.path().join("overlay.raw"), 1).unwrap();
        let mut manager = AgentManager::new(temp.path().join("rootfs"), storage, overlay).unwrap();
        manager.pid_file = temp.path().join("agent.pid");
        manager.vsock_socket = temp.path().join("missing-agent.sock");
        #[cfg(unix)]
        {
            manager.vm_lock = temp.path().join("vm.lock");
        }
        let identity = std::process::id().to_string();
        std::fs::write(&manager.pid_file, &identity).unwrap();
        // Fresh manager (Stopped), no responding agent, but a live recorded PID.
        // This must fail before rootfs validation or disk formatting.
        let error = manager
            .prepare_for_launch(&[], &[], VmResources::default())
            .unwrap_err();
        assert!(error.to_string().contains("refusing a second launch"));
        assert_eq!(
            std::fs::read_to_string(&manager.pid_file).unwrap(),
            identity
        );
        assert_eq!(manager.inner.lock().state, AgentState::Stopped);
    }

    #[test]
    fn reconnecting_to_custom_raw_disks_never_resizes_them() {
        let temp = tempfile::tempdir().unwrap();
        let storage_path = temp.path().join("storage.raw");
        let overlay_path = temp.path().join("overlay.raw");
        StorageDisk::open_or_create_at(&storage_path, 1).unwrap();
        OverlayDisk::open_or_create_at(&overlay_path, 1).unwrap();

        for access in [
            DiskAccess::Observe,
            DiskAccess::Launch {
                storage_gib: None,
                overlay_gib: None,
            },
        ] {
            let storage =
                open_storage_disk_for_manager(&storage_path, DiskFormat::Raw, access).unwrap();
            let overlay =
                open_overlay_disk_for_manager(&overlay_path, DiskFormat::Raw, access).unwrap();
            assert_eq!(storage.size_gib(), 1);
            assert_eq!(overlay.size_gib(), 1);
        }
        assert_eq!(std::fs::metadata(storage_path).unwrap().len(), 1 << 30);
        assert_eq!(std::fs::metadata(overlay_path).unwrap().len(), 1 << 30);
    }

    /// `machine status` on a machine that was never started used to create a
    /// default-sized disk that a later start then kept, ignoring the size the
    /// machine was created with. Observation creates nothing; the launch does,
    /// at the requested size.
    #[test]
    fn observing_a_never_started_machine_creates_no_disk() {
        let temp = tempfile::tempdir().unwrap();
        let storage_path = temp.path().join("storage.raw");
        let overlay_path = temp.path().join("overlay.raw");

        let storage =
            open_storage_disk_for_manager(&storage_path, DiskFormat::Raw, DiskAccess::Observe)
                .unwrap();
        let overlay =
            open_overlay_disk_for_manager(&overlay_path, DiskFormat::Raw, DiskAccess::Observe)
                .unwrap();
        assert!(!storage.exists());
        assert!(!overlay.exists());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);

        let storage = open_storage_disk_for_manager(
            &storage_path,
            DiskFormat::Raw,
            DiskAccess::Launch {
                storage_gib: Some(2),
                overlay_gib: Some(1),
            },
        )
        .unwrap();
        assert!(storage.exists());
        assert_eq!(storage.size_gib(), 2);
    }

    /// Observing a name that was never created leaves no directory behind;
    /// observing an existing one still verifies its name binding.
    #[test]
    fn observing_a_vm_dir_never_creates_it() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("deadbeef");
        // Same logic as `observe_vm_dir`, on an explicit path.
        assert!(!dir.exists());
        let resolved = if dir.is_dir() {
            ensure_vm_dir_at(&dir, "ghost").unwrap()
        } else {
            dir.clone()
        };
        assert_eq!(resolved, dir);
        assert!(!dir.exists());

        ensure_vm_dir_at(&dir, "real").unwrap();
        let err = ensure_vm_dir_at(&dir, "impostor").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }

    /// `machine status`, `exec` and `stop` open a machine to observe it. On a
    /// name that was never created that must leave no `vms/<hash>/` behind;
    /// only a launch makes the machine's directory.
    #[test]
    fn observing_a_machine_that_was_never_created_leaves_no_data_dir() {
        let name = format!(
            "never-created-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = vm_data_dir(&name);
        assert!(!dir.exists(), "fresh name already has {}", dir.display());
        // Whatever a failing run leaves behind is removed, so the host is not
        // littered by the very bug under test.
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = RemoveOnDrop(dir.clone());

        let manager = AgentManager::for_vm(&name).unwrap();
        assert_eq!(manager.name(), Some(name.as_str()));
        assert!(
            !dir.exists(),
            "observing a machine that was never created made {}",
            dir.display()
        );
    }

    #[test]
    fn restored_cuda_clones_fail_faster_than_other_boots() {
        assert_eq!(agent_ready_timeout(true), Duration::from_secs(10));
        assert_eq!(agent_ready_timeout(false), Duration::from_secs(30));
    }

    // A zstd rootfs tarball extracts through the system tar without a `zstd`
    // program: modes and symlinks survive, and a damaged one is an error.
    #[cfg(unix)]
    #[test]
    fn a_zstd_rootfs_tarball_extracts_with_modes_and_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sbin")).unwrap();
        std::fs::create_dir_all(src.join("usr/local/bin")).unwrap();
        let agent = src.join("usr/local/bin/smolvm-agent");
        std::fs::write(&agent, b"agent").unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", src.join("sbin/init")).unwrap();
        let tar = dir.path().join("rootfs.tar");
        assert!(std::process::Command::new("tar")
            .args(["-cf"])
            .arg(&tar)
            .arg("-C")
            .arg(&src)
            .arg(".")
            .status()
            .unwrap()
            .success());
        let zst = dir.path().join("agent-rootfs.tar.zst");
        let compressed = zstd::stream::encode_all(std::fs::File::open(&tar).unwrap(), 3).unwrap();
        std::fs::write(&zst, &compressed).unwrap();

        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        assert!(AgentManager::extract_zstd_tar(&zst, &out)
            .unwrap()
            .success());
        let mode = std::fs::metadata(out.join("usr/local/bin/smolvm-agent"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            std::fs::read_link(out.join("sbin/init")).unwrap(),
            std::path::PathBuf::from("/usr/local/bin/smolvm-agent")
        );

        let damaged = dir.path().join("damaged.tar.zst");
        std::fs::write(&damaged, &compressed[..compressed.len() / 2]).unwrap();
        let out2 = dir.path().join("out2");
        std::fs::create_dir_all(&out2).unwrap();
        assert!(AgentManager::extract_zstd_tar(&damaged, &out2).is_err());
    }

    // The state is the first field after the command, which is parenthesized
    // and may contain spaces or a `)` of its own.
    #[test]
    fn task_state_reads_past_any_command_name() {
        assert_eq!(task_state("123 (smol-vmm) D 1 2 3"), Some('D'));
        assert_eq!(task_state("123 (fc_vcpu 0) S 1 2 3"), Some('S'));
        assert_eq!(task_state("123 (a) b) R 1"), Some('R'));
        assert_eq!(task_state("garbage"), None);
    }

    // Console growth is progress; a quiet console with no I/O wait is not, so
    // a wedged boot still fails after the no-progress window.
    #[test]
    fn boot_progress_tracks_console_growth() {
        let dir = tempfile::tempdir().unwrap();
        let console = dir.path().join("console.log");
        std::fs::write(&console, "boot agent_entry\n").unwrap();
        let start = Instant::now();
        let mut progress = BootProgress::new(Some(console.clone()), None, start);

        let later = start + Duration::from_secs(20);
        progress.observe(later);
        assert_eq!(
            progress.idle_for(later),
            Duration::from_secs(20),
            "no growth, no progress"
        );

        std::fs::write(&console, "boot agent_entry\nboot rootfs_done\n").unwrap();
        progress.observe(later);
        assert_eq!(
            progress.idle_for(later),
            Duration::ZERO,
            "growth is progress"
        );
        assert_eq!(
            progress.idle_for(later + Duration::from_secs(31)),
            Duration::from_secs(31)
        );
    }

    // A sleeping process is not waiting on disk I/O, and a gone one reads as
    // no progress rather than an error.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sleeping_process_is_not_in_io_wait() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(!vmm_waits_on_io(child.id() as Pid));
        let _ = child.kill();
        let _ = child.wait();
        assert!(!vmm_waits_on_io(Pid::MAX));
    }

    #[test]
    fn running_config_persists_forkable_and_stays_backward_compatible() {
        // Round-trip: forkable survives save/load, so a config-change restart can
        // re-assert it — the fix for a golden silently losing memfd-backed RAM
        // when a routine reconfigure relaunches it without SMOLVM_FORKABLE.
        let cfg = RunningVmConfig {
            version: RunningVmConfig::CURRENT_VERSION,
            mounts: Vec::new(),
            ports: Vec::new(),
            resources: VmResources::default(),
            forkable: true,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let back: RunningVmConfig = serde_json::from_str(&json).unwrap();
        assert!(
            back.forkable,
            "forkable must round-trip through the config file"
        );

        // Backward compatibility: a config written before this field existed (drop
        // it from a real serialization) must still load, defaulting to
        // non-forkable rather than failing the reconnect and forcing a restart.
        let mut val: serde_json::Value = serde_json::from_str(&json).unwrap();
        val.as_object_mut().unwrap().remove("forkable");
        let parsed: RunningVmConfig =
            serde_json::from_value(val).expect("a pre-forkable config must still deserialize");
        assert!(
            !parsed.forkable,
            "a missing forkable field defaults to false"
        );
    }

    /// The three denial shapes the virtio-net runtime emits parse into
    /// structured events — and libkrun's muxer format parses too — while
    /// everything else in a boot log is ignored.
    #[test]
    fn egress_denial_lines_parse_and_noise_is_ignored() {
        let connect = parse_egress_denial_line(
            "[2026-08-14T03:13:08Z]: egress policy denied connect to 8.8.8.8:443",
        )
        .expect("connect line parses");
        assert_eq!(connect.timestamp, "2026-08-14T03:13:08Z");
        assert_eq!(connect.operation, "connect");
        assert_eq!(connect.dest, "8.8.8.8:443");

        let sendto = parse_egress_denial_line(
            "[2026-08-14T03:13:09Z]: egress policy denied sendto 9.9.9.9:123",
        )
        .expect("sendto line parses");
        assert_eq!(sendto.operation, "sendto");
        assert_eq!(sendto.dest, "9.9.9.9:123");

        let resolve = parse_egress_denial_line(
            "[2026-08-14T03:13:10Z]: egress policy denied resolve evil.example.com",
        )
        .expect("resolve line parses");
        assert_eq!(resolve.operation, "resolve");
        assert_eq!(resolve.dest, "evil.example.com");

        // libkrun's TSI muxer format (env_logger) parses as well.
        let muxer = parse_egress_denial_line(
            "[2026-08-13T02:31:05.123456Z WARN  devices::virtio::vsock::muxer] \
             egress policy denied connect to 93.184.215.14:443",
        )
        .expect("muxer line parses");
        assert_eq!(muxer.timestamp, "2026-08-13T02:31:05.123456Z");
        assert_eq!(muxer.dest, "93.184.215.14:443");

        for noise in [
            "[2026-08-14T03:13:08Z]: virtio-net: guest TCP SYN source=x destination=y",
            "[2026-08-13T02:31:07Z INFO  libkrun] egress policy configured with 2 CIDR rule(s)",
            "plain unrelated stderr line",
            "[ts WARN x] egress policy denied", // no operation/dest
        ] {
            assert!(
                parse_egress_denial_line(noise).is_none(),
                "must ignore: {noise}"
            );
        }
    }

    /// `read_egress_denials` reads the newest events from the log tail and
    /// honors the caller's cap, keeping the most recent entries.
    #[test]
    fn read_egress_denials_caps_to_newest() {
        // Write the log exactly where vmm_log_file() resolves for a
        // pid-namespaced throwaway name, and remove that dir afterwards.
        let name = format!("egress-test-{}", std::process::id());
        let log = egress_denials_log_file(&name);
        std::fs::create_dir_all(log.parent().expect("parent")).expect("mkdir");
        let mut contents = String::new();
        for i in 0..10 {
            contents.push_str(&format!(
                "[2026-08-13T02:31:{i:02}Z]: egress policy denied connect to 10.0.0.{i}:443\n"
            ));
        }
        std::fs::write(&log, contents).expect("write log");

        let events = read_egress_denials(&name, 3);
        std::fs::remove_dir_all(vm_data_dir(&name)).ok();
        assert_eq!(events.len(), 3, "capped to limit");
        assert_eq!(events[0].dest, "10.0.0.7:443", "oldest of the kept tail");
        assert_eq!(events[2].dest, "10.0.0.9:443", "newest kept last");
    }

    #[test]
    fn a_log_tail_starting_mid_character_keeps_every_whole_line() {
        // A guest names the hosts it is denied, so it can fill the denial log
        // with 4-byte characters and pick where the scan window starts.
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("egress-denials.log");
        let emoji = "\u{1F600}".repeat(15);
        let mut contents = String::new();
        let mut i = 0;
        while contents.len() < EGRESS_DENIAL_SCAN_BYTES as usize * 2 {
            contents.push_str(&format!(
                "[2026-08-13T02:31:05Z]: egress policy denied resolve {emoji}.{i}.evil\n"
            ));
            i += 1;
        }
        // Shift the end until the window starts on a continuation byte.
        let mut padded = contents.clone();
        let mut pad = 0;
        loop {
            let start = padded.len() - EGRESS_DENIAL_SCAN_BYTES as usize;
            if !padded.is_char_boundary(start) {
                break;
            }
            pad += 1;
            padded = format!(
                "{contents}[2026-08-13T02:31:06Z]: egress policy denied resolve {}.evil\n",
                "p".repeat(pad)
            );
        }
        std::fs::write(&log, &padded).unwrap();

        let tail = read_log_tail(&log, EGRESS_DENIAL_SCAN_BYTES).unwrap();
        let events: Vec<_> = tail.lines().filter_map(parse_egress_denial_line).collect();
        assert!(events.len() > 100, "got {} events", events.len());
        assert!(
            events.iter().all(|e| !e.dest.contains('\u{FFFD}')),
            "the partial first line is dropped, not half-decoded"
        );
        assert_eq!(
            events.last().unwrap().dest,
            format!("{}.evil", "p".repeat(pad))
        );

        // An invalid byte in one line costs that line, not the read.
        std::fs::write(
            &log,
            b"[t]: egress policy denied connect to 1.1.1.1:1\n\xff\xfe\n[t]: egress policy denied connect to 2.2.2.2:2\n",
        )
        .unwrap();
        let tail = read_log_tail(&log, EGRESS_DENIAL_SCAN_BYTES).unwrap();
        let dests: Vec<_> = tail
            .lines()
            .filter_map(parse_egress_denial_line)
            .map(|e| e.dest)
            .collect();
        assert_eq!(dests, ["1.1.1.1:1", "2.2.2.2:2"]);
        assert!(read_log_tail(&dir.path().join("absent"), 10).is_none());
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn first_kvm_run_delay_covers_only_one_vcpu_guests_and_cuda_clones() {
        assert!(should_delay_first_kvm_run(1, false));
        assert!(should_delay_first_kvm_run(4, true));
        assert!(!should_delay_first_kvm_run(4, false));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn kvm_enomem_retries_cover_multi_vcpu_fork_vms() {
        assert!(should_retry_kvm_enomem(1, false, false));
        assert!(should_retry_kvm_enomem(3, true, false));
        assert!(should_retry_kvm_enomem(3, false, true));
        assert!(!should_retry_kvm_enomem(3, false, false));
    }

    /// Under the per-VM uid drop a boot process starts with the settings a
    /// boot reads and the host variables its own credential bindings name,
    /// never with the rest of what this process was started with.
    #[test]
    fn an_isolated_boot_inherits_settings_and_its_own_credential_variables_only() {
        let host = || {
            [
                ("PATH", "/usr/bin"),
                ("HOME", "/var/lib/smolvm"),
                ("SMOLVM_SECCOMP", "enforce"),
                ("SMOLVM_LANDLOCK", "enforce"),
                ("LD_LIBRARY_PATH", "/opt/smolvm/lib"),
                ("KRUN_GPU_BACKEND", "2d"),
                ("SSL_CERT_FILE", "/etc/ssl/corp.pem"),
                ("CUDA_VISIBLE_DEVICES", "0"),
                ("A_KEY", "value-a"),
                ("B_KEY", "value-b"),
                // a registry `password_env`, the cloud token, another machine's
                // credential variable and a key the unit file exports
                ("GHCR_TOKEN", "registry-password"),
                ("SMOL_CLOUD_TOKEN", "cloud-token"),
                ("OTHER_MACHINE_KEY", "value-other"),
                ("AWS_SECRET_ACCESS_KEY", "cloud-key"),
            ]
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
        };
        let names = |launch: Option<&crate::credentials::CredentialLaunch>| -> Vec<String> {
            isolated_boot_env(launch, host())
                .into_iter()
                .map(|(name, _)| name.into_string().unwrap())
                .collect()
        };
        let settings = [
            "PATH",
            "HOME",
            "SMOLVM_SECCOMP",
            "SMOLVM_LANDLOCK",
            "LD_LIBRARY_PATH",
            "KRUN_GPU_BACKEND",
            "SSL_CERT_FILE",
            "CUDA_VISIBLE_DEVICES",
        ];
        assert_eq!(names(None), settings);

        // Bindings this host's operator defined read their host variables.
        let policy = crate::credentials::CredentialPolicy {
            credentials: vec![
                crate::credentials::parse_credential_flag("a=A_KEY@api.a.com").unwrap(),
                crate::credentials::parse_credential_flag("b=B_KEY@api.b.com").unwrap(),
            ],
        };
        let mut launch = crate::credentials::CredentialLaunch::from_parts(
            "isolated-boot-env-test",
            &policy,
            &Default::default(),
            &Default::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            names(Some(&launch)),
            [&settings[..], &["A_KEY", "B_KEY"]].concat()
        );

        // Bindings whose values are only ever supplied name no host variable.
        launch.supplied_only = true;
        launch.child_env(None);
        assert_eq!(names(Some(&launch)), settings);
    }

    #[test]
    #[cfg(unix)]
    fn managed_cuda_daemon_is_mandatory_for_automatic_forking() {
        assert!(needs_managed_cuda_daemon(true, true, None, false));
        assert!(needs_managed_cuda_daemon(true, false, Some("1"), false));
        assert!(!needs_managed_cuda_daemon(false, true, None, false));
        assert!(!needs_managed_cuda_daemon(true, true, Some("0"), false));
        assert!(!needs_managed_cuda_daemon(true, true, None, true));
    }

    // The distro-package case: the rootfs directory is not writable by the user
    // running smolvm, so the guest's marker write can never succeed. Detecting
    // this is what lets the warning name the real cause instead of blaming
    // Landlock (which is uninvolved — issue #700).
    #[cfg(unix)]
    #[test]
    fn an_unwritable_marker_directory_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join(".smolvm-ready.abc");
        assert!(
            !ready_marker_unwritable(&marker),
            "a writable dir must not be flagged"
        );

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o555);
        std::fs::set_permissions(dir.path(), perms).expect("chmod");

        // root ignores directory write bits, so this assertion only holds
        // unprivileged; skip it when the suite runs as root.
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                ready_marker_unwritable(&marker),
                "a read-only dir must be flagged"
            );
        }

        let mut perms = std::fs::metadata(dir.path())
            .expect("metadata")
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(dir.path(), perms).expect("restore");
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_marker_directory_is_not_reported_as_unwritable() {
        // No parent to test means we cannot claim a permission fault; stay quiet
        // rather than emit a misleading warning.
        assert!(ready_marker_unwritable(Path::new(
            "/nonexistent-dir-for-test/.smolvm-ready.x"
        )));
        assert!(!ready_marker_unwritable(Path::new("/")));
    }

    #[test]
    fn vm_dir_hash_is_deterministic() {
        // Stability guarantee: the same name always maps to the same hash.
        // Callers rely on this to locate existing VM data across processes.
        assert_eq!(vm_dir_hash("sandbox-1"), vm_dir_hash("sandbox-1"));
        assert_eq!(vm_dir_hash("default"), vm_dir_hash("default"));
    }

    #[test]
    fn boot_failure_native_crash_gets_dll_hint() {
        // 0xC0000005 (access violation) — a mismatched/corrupt DLL, not whatever
        // benign WARN was logged last. The hint must name the DLLs + WHP.
        let r = boot_failure_reason(Some(0xC000_0005u32 as i32), None, None);
        assert!(r.contains("0xC0000005"), "{r}");
        assert!(r.contains("krun.dll") && r.contains("WHP"), "{r}");
    }

    #[test]
    fn boot_failure_prefers_real_error_over_warn() {
        // A benign WARN must never be surfaced when the log also has a real error.
        let log = "WARN failed to set console output\nError: kernel not found";
        let r = boot_failure_reason(Some(1), Some(log), None);
        assert!(r.contains("kernel not found"), "{r}");
        assert!(!r.starts_with("WARN"), "{r}");
    }

    #[test]
    fn boot_failure_surfaces_log_without_error_keyword() {
        // Real field failures ("agent operation failed: load libkrun: symbol
        // not found: krun_add_disk2", "find libraries: libkrun/libkrunfw not
        // found… set SMOLVM_LIB_DIR") contain neither "error" nor "panic";
        // the last non-empty log line must surface anyway.
        let log = "agent operation failed: load libkrun: symbol not found: krun_add_disk2\n";
        let r = boot_failure_reason(Some(1), Some(log), None);
        assert!(r.contains("krun_add_disk2"), "{r}");
        assert!(r.contains("code 1"), "{r}");
    }

    #[test]
    fn boot_failure_names_a_host_glibc_older_than_the_build() {
        // The dynamic loader's own words, captured before the boot process runs.
        let log = "/v/smol/smol-vmm: /lib64/libm.so.6: version `GLIBC_2.29' not found (required by /v/smol/smol-vmm)\n";
        let r = boot_failure_reason(Some(127), Some(log), None);
        assert!(r.contains("GLIBC_2.29' not found"), "{r}");
        assert!(r.contains("releases need glibc 2.28 or newer"), "{r}");
        assert!(r.contains("code 127"), "{r}");
    }

    #[test]
    fn boot_failure_identifies_the_affected_host_kvm_enomem() {
        let log = "[ERROR krun_vmm::linux::vstate] Failure during vcpu run: Cannot allocate memory (os error 12)";
        let reason = boot_failure_reason(Some(1), Some(log), None);
        assert!(
            reason.contains("affected-host KVM first-run bug"),
            "{reason}"
        );
        assert!(reason.contains("916b7f42b3b3"), "{reason}");
    }

    /// A signalled exit (128 + signal, as try_wait reports it) is named, since
    /// a VM killed by a signal leaves no message and no core to look at.
    #[test]
    fn boot_failure_names_the_fatal_signal() {
        let r = boot_failure_reason(Some(128 + 11), None, None);
        assert!(r.contains("SIGSEGV"), "got: {r}");
        let r = boot_failure_reason(Some(128 + 6), Some("virgl: something broke\n"), None);
        assert!(
            r.contains("SIGABRT") && r.contains("virgl: something broke"),
            "got: {r}"
        );
        // Plain exit codes keep their existing wording.
        let r = boot_failure_reason(Some(3), None, None);
        assert!(r.contains("exited (code 3)"), "got: {r}");
    }

    // Issue #942: since v1.14.0 the guest console is captured to
    // agent-console.log beside the startup log, but the failure message was
    // built from the startup log alone. A guest that dies on its own, exec of
    // /sbin/init failing after a rootfs extraction lost its symlinks, wrote
    // "Couldn't execute '/sbin/init': ENOENT" to that file while the user saw
    // only "boot process exited (code 127)" and a list of guesses, and the file
    // vanished with the VM directory on an ephemeral run.
    #[test]
    fn boot_failure_surfaces_the_guest_console_when_the_startup_log_is_empty() {
        let console = "smolvm-agent starting\nCouldn't execute '/sbin/init': ENOENT\n";
        let r = boot_failure_reason(Some(127), None, Some(console));
        assert!(r.contains("Couldn't execute '/sbin/init': ENOENT"), "{r}");
        assert!(r.contains("guest console"), "{r}");
        // The exit-code note still rides along, so the user keeps both halves.
        assert!(r.contains("code 127"), "{r}");
        // The guess list only stands in when neither file said anything.
        assert_ne!(r, boot_failure_reason(Some(127), None, None));
    }

    /// The two logs describe different layers, so both appear, and the host
    /// side leads: when the VMM itself failed, its reason is the actionable one.
    #[test]
    fn boot_failure_puts_the_startup_error_first_when_both_logs_have_content() {
        let startup = "Error: kernel not found";
        let console = "Couldn't execute '/sbin/init': ENOENT";
        let r = boot_failure_reason(Some(1), Some(startup), Some(console));
        let startup_at = r.find("kernel not found").expect("startup error present");
        let console_at = r.find("ENOENT").expect("console line present");
        assert!(startup_at < console_at, "startup must lead: {r}");
        assert!(r.contains("code 1"), "{r}");
    }

    /// An absent or blank console must not change a message that was already
    /// correct, which is what keeps every pre-existing failure path identical.
    #[test]
    fn boot_failure_is_unchanged_by_an_empty_console() {
        let startup = "agent operation failed: load libkrun: symbol not found: krun_add_disk2";
        let baseline = boot_failure_reason(Some(1), Some(startup), None);
        assert_eq!(
            boot_failure_reason(Some(1), Some(startup), Some("")),
            baseline
        );
        assert_eq!(
            boot_failure_reason(Some(1), Some(startup), Some("   \n\n")),
            baseline
        );
        assert_eq!(
            boot_failure_reason(Some(127), None, Some("")),
            boot_failure_reason(Some(127), None, None)
        );
    }

    /// A chatty guest must not flood a one-line error message.
    #[test]
    fn boot_failure_bounds_a_long_console_line() {
        let long = "E".repeat(5_000);
        let r = boot_failure_reason(Some(127), None, Some(&long));
        assert!(r.contains("..."), "a truncated line must say so: {r}");
        // The console contributes its bound plus the ellipsis, nothing near 5000.
        assert!(
            r.chars().count() < CONSOLE_LINE_MAX + 200,
            "message ran to {} chars: {r}",
            r.chars().count()
        );
        // Truncation is by characters, so a multi-byte console cannot panic.
        let wide = "\u{1f600}".repeat(5_000);
        let _ = boot_failure_reason(Some(127), None, Some(&wide));
    }

    #[test]
    fn boot_failure_clean_exit_and_unknown() {
        assert!(boot_failure_reason(Some(1), None, None).contains("code 1"));
        assert_eq!(
            boot_failure_reason(None, None, None),
            "agent process exited during startup"
        );
    }

    #[test]
    fn prune_removes_only_orphaned_ready_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("agent-rootfs");
        let cache = tmp.path().join("vms");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&cache).unwrap();

        // A live VM (its data dir exists) and markers in the shared rootfs.
        std::fs::create_dir_all(cache.join("aaaa")).unwrap();
        let live = rootfs.join(format!("{AGENT_READY_MARKER}.aaaa")); // VM exists -> keep
        let orphan = rootfs.join(format!("{AGENT_READY_MARKER}.bbbb")); // VM gone -> remove
        let legacy = rootfs.join(AGENT_READY_MARKER); // no hash suffix -> keep
        let real_file = rootfs.join("bin"); // not a marker -> keep
        for p in [&live, &orphan, &legacy, &real_file] {
            std::fs::write(p, b"1").unwrap();
        }

        prune_orphaned_ready_markers_in(&rootfs, &cache);

        assert!(live.exists(), "marker for a live VM must be kept");
        assert!(!orphan.exists(), "marker for a deleted VM must be removed");
        assert!(legacy.exists(), "the hash-less shared marker must be kept");
        assert!(real_file.exists(), "non-marker files must be untouched");
    }

    #[test]
    fn vm_dir_hash_is_16_hex_chars() {
        let h = vm_dir_hash("anything");
        assert_eq!(h.len(), 16, "expected 16 hex chars, got {}: {}", h.len(), h);
        assert!(
            h.chars().all(|c| c.is_ascii_hexdigit()),
            "hash contains non-hex chars: {}",
            h
        );
    }

    #[test]
    fn vm_dir_hash_differs_for_different_names() {
        assert_ne!(vm_dir_hash("a"), vm_dir_hash("b"));
        assert_ne!(vm_dir_hash("sandbox-1"), vm_dir_hash("sandbox-2"));
    }

    #[test]
    fn vm_data_dir_path_length_is_bounded_regardless_of_name() {
        // Core correctness property: socket-path overflow is impossible
        // because the variable section is fixed at 16 chars. A 200-char name
        // produces the same-length path as a 1-char name. No legacy fallback
        // means this holds deterministically, regardless of filesystem state.
        let short = vm_data_dir("x");
        let long = vm_data_dir(&"a".repeat(200));
        assert_eq!(
            short.as_os_str().len(),
            long.as_os_str().len(),
            "path length must be independent of name length"
        );
    }

    #[test]
    fn ensure_vm_dir_writes_name_file_on_first_call() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("abc123");
        let result = ensure_vm_dir_at(&dir, "my-vm").unwrap();
        assert_eq!(result, dir);
        assert_eq!(std::fs::read_to_string(dir.join("name")).unwrap(), "my-vm");
    }

    #[test]
    fn ensure_vm_dir_is_idempotent_for_matching_name() {
        // Second call with the same name must succeed (every machine start,
        // exec, etc. re-enters this path). Must not touch the name file.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("abc123");
        ensure_vm_dir_at(&dir, "my-vm").unwrap();

        // Tamper with the mtime semantics: if we were rewriting, we'd clobber
        // any user edit. Write a sentinel and confirm it survives.
        let name_file = dir.join("name");
        let before = std::fs::metadata(&name_file).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));

        ensure_vm_dir_at(&dir, "my-vm").unwrap();
        let after = std::fs::metadata(&name_file).unwrap().modified().unwrap();
        assert_eq!(
            before, after,
            "name file must not be rewritten on repeat calls"
        );
    }

    /// A host that lost power as a machine's directory was first made leaves
    /// its `name` there and empty. The machine starts again all the same, and
    /// a directory that is another machine's is still refused.
    #[test]
    fn ensure_vm_dir_writes_again_a_name_a_power_cut_left_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("abc123");
        ensure_vm_dir_at(&dir, "my-vm").unwrap();
        std::fs::write(dir.join("name"), b"").unwrap();
        ensure_vm_dir_at(&dir, "my-vm").unwrap();
        assert_eq!(std::fs::read(dir.join("name")).unwrap(), b"my-vm");
        let refused = ensure_vm_dir_at(&dir, "other-vm").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(dir.join("name")).unwrap(), b"my-vm");
    }

    /// A `name` swapped for a link is never read into an error nor written
    /// through, and a FIFO there never blocks.
    #[cfg(unix)]
    #[test]
    fn ensure_vm_dir_never_follows_a_link_at_the_name_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("abc123");
        ensure_vm_dir_at(&dir, "my-vm").unwrap();
        let secret = tmp.path().join("secret");
        std::fs::write(&secret, b"ROOT-ONLY").unwrap();
        std::fs::remove_file(dir.join("name")).unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("name")).unwrap();
        let err = ensure_vm_dir_at(&dir, "my-vm").unwrap_err().to_string();
        assert!(!err.contains("ROOT-ONLY"), "{err}");

        let made = tmp.path().join("made-by-root");
        std::fs::remove_file(dir.join("name")).unwrap();
        std::os::unix::fs::symlink(&made, dir.join("name")).unwrap();
        assert!(ensure_vm_dir_at(&dir, "my-vm").is_err());
        assert!(!made.exists(), "a dangling link's target is never created");

        std::fs::remove_file(dir.join("name")).unwrap();
        let fifo = std::ffi::CString::new(dir.join("name").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(
            ensure_vm_dir_at(&dir, "my-vm").is_err(),
            "refused, not blocked"
        );
    }

    /// A machine's socket is connected only as the directory's own: a link
    /// there to another machine's socket is refused, the real one served.
    #[cfg(unix)]
    #[test]
    fn a_link_to_another_machines_socket_is_never_connected() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let _listener = crate::platform::uds::UdsListener::bind(b.join("agent.sock")).unwrap();
        assert!(connect_socket_in(&b, "agent.sock", Duration::from_secs(1)).is_ok());
        std::os::unix::fs::symlink(b.join("agent.sock"), a.join("agent.sock")).unwrap();
        match connect_socket_in(&a, "agent.sock", Duration::from_secs(1)) {
            Err(SocketRefusal::Refused(reason)) => {
                assert!(reason.contains("not a socket"), "{reason}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        // every agent client connects the same way
        assert!(crate::agent::AgentClient::connect(a.join("agent.sock")).is_err());
        match connect_socket_in(&a, "missing.sock", Duration::from_secs(1)) {
            Err(SocketRefusal::Unreachable(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NotFound)
            }
            other => panic!("expected unreachable, got {other:?}"),
        }
    }

    /// The machine's sample files are never read through a link or a FIFO.
    #[cfg(unix)]
    #[test]
    fn sample_files_are_read_without_links_or_fifos() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("egress"), b"42\n").unwrap();
        assert_eq!(
            read_egress_telemetry_at(&tmp.path().join("egress")),
            Some(42)
        );
        std::fs::write(tmp.path().join("secret"), b"7\n").unwrap();
        std::fs::remove_file(tmp.path().join("egress")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("secret"), tmp.path().join("egress")).unwrap();
        assert_eq!(read_egress_telemetry_at(&tmp.path().join("egress")), None);
        let fifo = std::ffi::CString::new(tmp.path().join("pressure").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            read_sample_file(&tmp.path().join("pressure")),
            None,
            "refused, not blocked"
        );
    }

    #[test]
    fn ensure_vm_dir_rejects_hash_collision() {
        // Simulate two distinct VM names hashing to the same directory.
        // ensure_vm_dir_at is parameterized on the directory so we can
        // exercise this without needing a real SHA-256 collision.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("collision-dir");

        ensure_vm_dir_at(&dir, "first-vm").unwrap();

        let err = ensure_vm_dir_at(&dir, "second-vm")
            .expect_err("expected collision error for different name at same dir");
        let msg = err.to_string();
        assert!(
            msg.contains("hash collision"),
            "error should identify collision: {msg}"
        );
        assert!(
            msg.contains("first-vm") && msg.contains("second-vm"),
            "error should name both VMs: {msg}"
        );

        // The name file must still point to the first VM — we must NOT have
        // clobbered it during the failed attempt.
        assert_eq!(
            std::fs::read_to_string(dir.join("name")).unwrap(),
            "first-vm",
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rewire_packed_layers_returns_lease_failure() {
        let temp = tempfile::tempdir().unwrap();

        let name = format!(
            "review-rewire-lease-failure-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        struct VmDataCleanup(String);
        impl Drop for VmDataCleanup {
            fn drop(&mut self) {
                smolvm_pack::extract::force_detach_layers_volume(&machine_layers_cache_dir(
                    &self.0,
                ));
                let _ = std::fs::remove_dir_all(vm_data_dir(&self.0));
            }
        }
        let _cleanup = VmDataCleanup(name.clone());

        let storage = StorageDisk::open_or_create_at(&temp.path().join("storage.img"), 1).unwrap();
        let overlay = OverlayDisk::open_or_create_at(&temp.path().join("overlay.img"), 1).unwrap();
        let manager =
            AgentManager::new_named(&name, temp.path().join("rootfs"), storage, overlay).unwrap();

        let cache_dir = machine_layers_cache_dir(&name);
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join(".smolvm-extracted"), "").unwrap();
        std::fs::write(cache_dir.join("layers-cs.sparseimage"), b"not a disk image").unwrap();

        let mut features = launcher::LaunchFeatures::default();
        let err = manager
            .rewire_packed_layers_if_extracted(&mut features)
            .expect_err("restart must fail when packed layers cannot be reattached");

        assert!(
            err.to_string().contains("re-attach packed layers"),
            "unexpected error: {err}"
        );
        assert!(features.packed_layers_dir.is_none());
    }

    /// The tmpfs ring's name is anyone's to take in `/dev/shm`. An entry
    /// cleanup refuses to remove there is left alone, and the rest of the
    /// machine's teardown still runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_squatted_cuda_ring_name_does_not_fail_runtime_cleanup() {
        let temp = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&temp.path().join("smolvm.db")).unwrap();
        let runtime = temp.path().join("machine");
        std::fs::create_dir_all(runtime.join("s")).unwrap();
        let squatted = launcher::cuda_ring_tmpfs_path(&runtime);
        std::fs::write(&squatted, b"not a ring").unwrap();

        let result = cleanup_dead_vm_runtime_at("squatted", &db, &runtime);
        let left_alone = std::fs::read(&squatted);
        std::fs::remove_file(&squatted).unwrap();

        result.unwrap();
        assert_eq!(left_alone.unwrap(), b"not a ring");
        assert!(!runtime.join("s").exists());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod disk_sample_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// However long the walk of a machine's directory takes, a caller is
    /// answered within the wait, and the directory is walked by one thread at
    /// a time and once per TTL.
    #[test]
    fn a_slow_walk_runs_once_and_holds_no_caller() {
        static SAMPLES: DiskSampleCache = DiskSampleCache::new();
        static WALKS: AtomicUsize = AtomicUsize::new(0);
        // A walk that ends when `held` is dropped, measuring `used`.
        fn walk(held: std::sync::mpsc::Receiver<()>, used: u64) -> impl FnOnce() -> u64 + Send {
            move || {
                WALKS.fetch_add(1, Ordering::SeqCst);
                let _ = held.recv();
                used
            }
        }
        let ended = || std::sync::mpsc::channel::<()>().1;
        let dir = Path::new("/machine");

        // an ordinary directory: measured while the caller waits (a loaded
        // host may take a second look), and not again while the sample is fresh
        let now = Instant::now();
        let deadline = now + Duration::from_secs(30);
        while SAMPLES.sample(dir, now, walk(ended(), 7)) != Some(7) {
            assert!(Instant::now() < deadline, "the first walk never ended");
        }
        assert_eq!(SAMPLES.sample(dir, now, walk(ended(), 8)), Some(7));
        assert_eq!(WALKS.load(Ordering::SeqCst), 1);

        // the sample has aged and the walk does not end: the caller is given
        // the sample before it, and the next caller starts no second walk
        let later = Instant::now() + DISK_SAMPLE_TTL;
        let (release, held) = std::sync::mpsc::channel();
        let asked = Instant::now();
        assert_eq!(SAMPLES.sample(dir, later, walk(held, 9)), Some(7));
        assert!(asked.elapsed() >= DISK_SAMPLE_WAIT);
        assert!(asked.elapsed() < DISK_SAMPLE_TTL);
        assert_eq!(SAMPLES.sample(dir, later, walk(ended(), 8)), Some(7));
        assert_eq!(WALKS.load(Ordering::SeqCst), 2);
        // a directory never measured has no sample to give meanwhile
        let (release_other, held_other) = std::sync::mpsc::channel();
        let other = Path::new("/other-machine");
        assert_eq!(SAMPLES.sample(other, later, walk(held_other, 1)), None);

        // the walk ends: what it measured is the sample, and nothing walks
        // the directory again to serve it
        drop(release);
        let deadline = Instant::now() + Duration::from_secs(30);
        while SAMPLES.sample(dir, later, walk(ended(), 8)) != Some(9) {
            assert!(Instant::now() < deadline, "the walk never ended");
        }
        assert_eq!(WALKS.load(Ordering::SeqCst), 3);
        drop(release_other);
    }
}

#[cfg(test)]
mod egress_signal_tests {
    use super::read_egress_signals_at;

    #[test]
    fn matches_are_grouped_by_label_and_destination_latest_first() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("egress-signals.log");
        std::fs::write(
            &log,
            "[2026-10-03T21:01:00Z]: egress watch w1 a.watched.example\n\
             [2026-10-03T21:02:00Z]: unrelated line\n\
             [2026-10-03T21:03:00Z]: egress watch w2 192.0.2.7:443\n\
             [2026-10-03T21:04:00Z]: egress watch w1 a.watched.example\n",
        )
        .unwrap();
        let signals = read_egress_signals_at(&log).unwrap();
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].label, "w1");
        assert_eq!(signals[0].dest, "a.watched.example");
        assert_eq!(signals[0].count, 2);
        assert_eq!(signals[0].first_at, "2026-10-03T21:01:00Z");
        assert_eq!(signals[0].at, "2026-10-03T21:04:00Z");
        assert_eq!(signals[1].dest, "192.0.2.7:443");
    }

    #[test]
    fn no_log_or_no_matches_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("egress-signals.log");
        assert!(read_egress_signals_at(&log).is_none());
        std::fs::write(
            &log,
            "[2026-10-03T21:02:00Z]: egress policy denied connect to 192.0.2.7:443\n",
        )
        .unwrap();
        assert!(read_egress_signals_at(&log).is_none());
    }
}

#[cfg(all(test, unix))]
#[path = "manager_reviewed_control_tests.rs"]
mod reviewed_control_tests;

#[cfg(test)]
mod shared_pack_pointer_tests {
    use super::*;

    #[test]
    fn a_shared_pack_pointer_names_only_a_shared_extraction() {
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("smolvm-pack");
        let shared = root.join("0badf00d");
        std::fs::create_dir_all(&shared).unwrap();
        let elsewhere = temp.path().join("secrets");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let machine = temp.path().join("machine");
        let layers = machine.join("pack");
        std::fs::create_dir_all(&layers).unwrap();
        let point = |target: &std::path::Path| {
            std::fs::write(
                shared_pack_pointer_path(&layers),
                target.to_string_lossy().as_bytes(),
            )
            .unwrap()
        };

        point(&shared);
        assert_eq!(
            read_shared_pack_pointer_in(&layers, &root),
            Some(shared.canonicalize().unwrap())
        );
        point(&elsewhere);
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        point(&root);
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        let badname = root.join("not-hex!");
        std::fs::create_dir_all(&badname).unwrap();
        point(&badname);
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        #[cfg(unix)]
        {
            let link = root.join("deadbeef");
            std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
            point(&link);
            assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        }
    }

    /// The machine's user owns its data directory: a link it left at `pack`
    /// or `pack/layers` is never booted over, whatever it names.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_linked_layers_dir_in_the_machine_dir_is_refused() {
        let temp = tempfile::TempDir::new().unwrap();
        let elsewhere = temp.path().join("host");
        std::fs::create_dir_all(elsewhere.join("layers")).unwrap();
        let machine = temp.path().join("machine");
        let pack = machine.join("pack");
        let layers = pack.join("layers");
        std::fs::create_dir_all(&layers).unwrap();

        // its own extraction, the shared store's mountpoint, a directory that
        // is not the machine's, and one the boot will report missing
        assert!(refuse_linked_layers_dir(&machine, &layers).is_ok());
        assert!(refuse_linked_layers_dir(&machine, &pack).is_ok());
        assert!(refuse_linked_layers_dir(&machine, &elsewhere).is_ok());
        assert!(refuse_linked_layers_dir(&machine, &pack.join("gone")).is_ok());

        std::fs::rename(&layers, pack.join("layers.real")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &layers).unwrap();
        assert!(refuse_linked_layers_dir(&machine, &layers).is_err());
        // a link to nothing is a link, not a missing directory
        std::fs::remove_file(&layers).unwrap();
        std::os::unix::fs::symlink(temp.path().join("nothing"), &layers).unwrap();
        assert!(refuse_linked_layers_dir(&machine, &layers).is_err());

        std::fs::rename(&pack, machine.join("pack.real")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &pack).unwrap();
        assert!(refuse_linked_layers_dir(&machine, &pack).is_err());
        assert!(refuse_linked_layers_dir(&machine, &layers).is_err());
    }

    /// Every restore of a checkpoint shares its RAM image, and a restored
    /// machine's directory keeps a name for it. Handed over with the directory
    /// on the machine's second start, the image is refused by later restores.
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires root to hand the machine's directory to its user"]
    fn a_restored_machines_second_start_leaves_the_shared_ram_image_restorable() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::TempDir::new().unwrap();
        let image = temp.path().join("memory.bin");
        std::fs::write(&image, b"checkpoint RAM").unwrap();
        let machine = temp.path().join("machine");
        let base = machine.join(crate::portable_checkpoint::RESUMED_BASE_DIR);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::hard_link(&image, base.join("memory.bin")).unwrap();

        hand_over_vm_dir(&machine, 2_000_000, 2_000_000).unwrap();

        assert_eq!(std::fs::metadata(&machine).unwrap().uid(), 2_000_000);
        assert_eq!(std::fs::metadata(&image).unwrap().uid(), 0);
        crate::nofollow::open_shared_read_file(&image).unwrap();
    }

    /// Another machine's pack is a shared extraction too, so a well-formed
    /// pointer is followed only as the file smolvm published and kept. The
    /// machine's user can put a file of its own at the name, or move one root
    /// left in its directory there; neither is root's own pointer.
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires root to hand the pointer's directory to a machine's user"]
    fn a_shared_pack_pointer_the_machines_user_put_there_is_not_followed() {
        use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::TempDir::new().unwrap();
        let root = temp.path().join("smolvm-pack");
        let own = root.join("0badf00d");
        let other = root.join("0ddba11a");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let own = own.canonicalize().unwrap();
        let machine = temp.path().join("machine");
        let layers = machine.join("pack");
        std::fs::create_dir_all(&layers).unwrap();
        let pointer = shared_pack_pointer_path(&layers);
        let hand_over = || {
            crate::nofollow::keep_file(&pointer);
            crate::process::chown_tree_except(&machine, 2_000_000, 2_000_000, &[&pointer]).unwrap();
            assert_eq!(std::fs::metadata(&machine).unwrap().uid(), 2_000_000);
        };
        // a file at the pointer's name, as a compromised VMM leaves it there:
        // its own, or one of root's in the directory renamed
        let plant = |uid: u32, mode: u32| {
            let _ = std::fs::remove_file(&pointer);
            std::fs::write(&pointer, other.to_string_lossy().as_bytes()).unwrap();
            std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(mode)).unwrap();
            chown(&pointer, Some(uid), Some(uid)).unwrap();
        };

        // the uid drop hands the machine its directory and keeps the pointer
        crate::artifact_cache::atomic_publish_pointer(&pointer, &own).unwrap();
        hand_over();
        assert_eq!(std::fs::metadata(&pointer).unwrap().uid(), 0);
        assert_eq!(
            read_shared_pack_pointer_in(&layers, &root),
            Some(own.clone())
        );

        // the machine's own file
        plant(2_000_000, 0o600);
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        plant(2_000_000, 0o400);
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        // the log root opened for the VMM's stderr, as umasks 022 and 077
        // leave it, and a checkpoint's shared disk backing
        for mode in [0o644, 0o600, 0o444] {
            plant(0, mode);
            assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
            // nor does the next uid drop make it the pointer
            hand_over();
            assert_eq!(read_shared_pack_pointer_in(&layers, &root), None);
        }

        // a pointer an earlier engine published (0600) for a machine that
        // has not started yet is still root's in root's directory: kept
        // across its first uid drop
        std::fs::remove_dir_all(&machine).unwrap();
        std::fs::create_dir_all(&layers).unwrap();
        std::fs::write(&pointer, own.to_string_lossy().as_bytes()).unwrap();
        std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_shared_pack_pointer_in(&layers, &root),
            Some(own.clone())
        );
        hand_over();
        assert_eq!(read_shared_pack_pointer_in(&layers, &root), Some(own));
    }
}

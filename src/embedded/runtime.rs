//! Process-local runtime registry for embedded machines.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::Duration;

use crate::agent::fork::ForkSourcePolicy;
use crate::agent::{AgentClient, ExecEvent, InteractiveInput, RunConfig, WorkloadTarget};
use crate::config::RecordState;
use crate::db::SmolvmDb;
use crate::embedded::control::{self, MachineSpec};
use crate::embedded::exec::{ExecCancel, ExecOptions};
use crate::embedded::handle::VmHandle;
use crate::embedded::session::{ExecSession, ExecSessionOptions};
use crate::{Error, Result};
use smolvm_protocol::ImageInfo;

type SharedHandle = Arc<Mutex<VmHandle>>;

/// How a machine restored from a checkpoint starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Restore the machine as itself going back in time rather than as a clone:
    /// its first start keeps the saved hostname and machine ID, skipping about
    /// a second of identity reset. Do not run two machines from one checkpoint
    /// with this set.
    pub keep_identity: bool,
}

/// Per-launch settings for [`EmbeddedRuntime::resume_machine_with`].
/// Interceptor credentials stay in host memory and must be supplied again
/// after a pause or server restart. A retry of an already running execution
/// does not replace its interceptor.
#[derive(Clone, Debug, Default)]
pub struct ResumeOptions {
    /// Operator-selected local GPU bundle and VRAM limit in GiB. A saved
    /// mount alone never grants GPU access or selects a host executable.
    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    pub nvidia: Option<(std::path::PathBuf, u32)>,
    /// Explicit destination for a guest that will remap its CUDA handles.
    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    pub nvidia_gpu: Option<String>,
    /// Let the resumed machine outlive this runtime handle.
    pub detached: bool,
    /// Resume only the pause identified by this retry key.
    pub operation_id: Option<String>,
    /// Host loopback interceptor for this launch only.
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Use the mediated protocol rather than the plain TCP interceptor.
    pub mediated_egress: bool,
}

impl ResumeOptions {
    pub(crate) fn validate_for_record(&self, record: &crate::config::VmRecord) -> Result<()> {
        #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
        match &self.nvidia {
            Some((bundle, gib)) if record.has_virtual_nvidia_device() => {
                let mut mounts = record
                    .mounts
                    .iter()
                    .filter(|(_, path, _)| path == "/opt/smolvm-nvidia");
                if !matches!(mounts.next(), Some((host, _, true)) if std::path::Path::new(host) == bundle.join("guest"))
                    || mounts.next().is_some()
                    || record.cuda_vram_limit_mib != Some(u64::from(*gib) * 1024)
                {
                    return Err(Error::config(
                        "--cuda",
                        "resume requires the original NVIDIA driver bundle and GPU memory budget",
                    ));
                }
                if let Some(target) = self.nvidia_gpu.as_deref() {
                    let source = record.cuda_gpu_uuid.as_deref().ok_or_else(|| {
                        Error::config(
                            "--cuda-gpu",
                            "start the VM with --cuda-gpu before reassigning it",
                        )
                    })?;
                    if record.is_process_alive() && !source.eq_ignore_ascii_case(target) {
                        return Err(Error::config(
                            "--cuda-gpu",
                            "GPU reassignment requires a fully paused VM",
                        ));
                    }
                    smol_nvidia::Broker::resolve_gpu(bundle, Some(target), Some(source))
                        .map_err(|e| Error::config("--cuda-gpu", e.to_string()))?;
                }
            }
            None if !record.has_virtual_nvidia_device() && self.nvidia_gpu.is_none() => {}
            _ => {
                return Err(Error::config(
                    "--cuda",
                    "resume a paused CUDA machine with --cuda on its original host",
                ))
            }
        }
        #[cfg(not(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64")))]
        record.require_snapshot_capable_device()?;
        if record.external_interceptor_required && self.external_interceptor.is_none() {
            return Err(Error::config(
                "egress interceptor",
                "this machine requires egressInterceptor.address and egressInterceptor.token on every start",
            ));
        }
        let needs_mediation = record.mediated_egress_required
            || record
                .egress_rules
                .iter()
                .any(|rule| rule.action == smolvm_protocol::RuleAction::Redirect);
        if (needs_mediation || self.mediated_egress)
            && (!self.mediated_egress || self.external_interceptor.is_none())
        {
            return Err(Error::config(
                "mediated egress",
                "this machine has redirect egress rules or requires mediation, so every start needs egressInterceptor with mediated: true",
            ));
        }
        if let Some(endpoint) = self.external_interceptor.as_ref() {
            crate::agent::validate_external_interceptor(
                endpoint,
                &record.vm_resources(),
                record.credential_policy.is_some(),
                false,
            )?;
        }
        Ok(())
    }
}

/// Absolute resource targets for a running machine, never increments.
/// CPU, RAM and disk growth currently require separate requests; both disks
/// may grow in one request. Shrinking is rejected by the runtime.
#[derive(Clone, Debug, Default)]
pub struct ResizeSpec {
    /// Total online virtual CPUs requested.
    pub cpus: Option<u8>,
    /// Total guest RAM requested, in MiB.
    pub memory_mib: Option<u32>,
    /// Total managed storage disk capacity requested, in GiB.
    pub storage_gib: Option<u64>,
    /// Total writable root overlay capacity requested, in GiB.
    pub overlay_gib: Option<u64>,
}

impl ResizeSpec {
    fn validate(&self) -> Result<()> {
        let kinds = usize::from(self.cpus.is_some())
            + usize::from(self.memory_mib.is_some())
            + usize::from(self.storage_gib.is_some() || self.overlay_gib.is_some());
        if kinds != 1 {
            return Err(Error::config(
                "live resize",
                "specify exactly one resource kind: CPUs, RAM, or disks",
            ));
        }
        if self.cpus == Some(0)
            || self.memory_mib == Some(0)
            || self.storage_gib == Some(0)
            || self.overlay_gib == Some(0)
        {
            return Err(Error::config(
                "live resize",
                "resource targets must be positive",
            ));
        }
        Ok(())
    }
}

/// How [`EmbeddedRuntime::stop_machine_with`] and
/// [`EmbeddedRuntime::delete_machine_with`] treat work still running on the
/// machine.
#[derive(Debug, Clone, Default)]
pub struct StopOptions {
    /// Wait up to this long for running commands and file transfers to finish
    /// before stopping. Whatever is still running then is cut off and fails
    /// with [`Error::Interrupted`]. `None` stops at once.
    pub drain: Option<Duration>,
    /// Seconds the workload gets to exit after its stop signal, instead of
    /// the timeout it was launched with. Ignored by delete, which kills it.
    pub stop_timeout: Option<Duration>,
}

/// Stateful runtime shared by all embedded machine objects in this process.
pub struct EmbeddedRuntime {
    db: SmolvmDb,
    registry: RwLock<HashMap<String, SharedHandle>>,
    name_locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
    inflight: super::inflight::Inflight,
}

/// Everything a fork can vary. [`Default`] is a plain copy-on-write child:
/// not a checkpoint source, no CUDA weight sharing, cached in this runtime and
/// gone with this process, a fresh identity, and a source that resumes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForkOptions {
    /// Make the clone a checkpoint source in turn (one eager guest-memory copy
    /// at clone boot).
    pub checkpointable: bool,
    /// Share the golden's loaded CUDA weights with the clone instead of copying
    /// them. Only correct while the base weights stay frozen.
    pub share_weights: bool,
    /// Let the clone outlive this process instead of caching its handle here.
    pub detached: bool,
    /// Keep the golden's `/etc/machine-id` (and dbus id) in the clone. Hostname
    /// and SSH host keys are still re-minted. For same-tenant fan-out whose
    /// tools key a per-machine cache by machine id (Nx names its cache
    /// database after it), so a warm golden's cache stays visible in the clone.
    pub keep_machine_id: bool,
    /// Whether `golden` resumes afterwards or stays paused as a branch base.
    pub source_policy: ForkSourcePolicy,
}

impl EmbeddedRuntime {
    /// Create a runtime backed by the default smolvm database.
    pub fn new() -> Result<Self> {
        Ok(Self::with_db(SmolvmDb::open()?))
    }

    /// Create a runtime backed by an explicit database handle.
    pub fn with_db(db: SmolvmDb) -> Self {
        Self {
            db,
            registry: RwLock::new(HashMap::new()),
            name_locks: RwLock::new(HashMap::new()),
            inflight: Default::default(),
        }
    }

    /// Create a persisted machine record.
    pub fn create_machine(&self, spec: MachineSpec) -> Result<()> {
        self.with_name_lock(&spec.name, || control::create_vm(&self.db, &spec))
    }

    /// Grow a running machine without restarting it, returning verified state.
    ///
    /// Uses the same durable intent, admission checks and cross-process source
    /// lock as the CLI/API. After an interrupted call, retry the same absolute
    /// targets; a different pending target is refused rather than overwritten.
    /// This does not start a stopped machine implicitly.
    pub fn resize_machine(&self, name: &str, spec: ResizeSpec) -> Result<crate::config::VmRecord> {
        spec.validate()?;
        self.with_name_lock(name, || {
            if let Some(cpus) = spec.cpus {
                crate::agent::live_resize::grow_cpus(&self.db, name, cpus)
            } else if let Some(memory) = spec.memory_mib {
                crate::agent::live_resize::grow_memory(&self.db, name, memory)
            } else {
                crate::agent::live_resize::grow_disks(
                    &self.db,
                    name,
                    spec.storage_gib,
                    spec.overlay_gib,
                )
            }
        })
    }

    /// Create a persisted image machine with its launch-time environment,
    /// working directory and user.
    pub fn create_machine_with_workload(
        &self,
        spec: MachineSpec,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        user: Option<String>,
    ) -> Result<()> {
        self.with_name_lock(&spec.name, || {
            control::create_vm_with_workload(&self.db, &spec, env, workdir, user, None)
        })
    }

    /// Replace a stopped machine's outbound network policy, for example to
    /// give a machine restored from a shared checkpoint its own allow list
    /// before it first boots. See [`crate::config::VmRecord::apply_egress_policy`].
    pub fn set_egress_policy(
        &self,
        name: &str,
        policy: &crate::data::network::EgressPolicy,
    ) -> Result<()> {
        self.with_name_lock(name, || control::set_egress_policy(&self.db, name, policy))
    }

    /// [`Self::create_machine_with_workload`], plus credential bindings: HTTPS
    /// requests to each binding's hosts carry a value the host holds and the
    /// guest never sees (see `docs/credential-substitution.md`). The policy
    /// holds no values; supply them with [`Self::supply_credential_values`].
    pub fn create_machine_with_credentials(
        &self,
        spec: MachineSpec,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        user: Option<String>,
        credentials: crate::credentials::CredentialPolicy,
    ) -> Result<()> {
        self.with_name_lock(&spec.name, || {
            control::create_vm_with_workload(
                &self.db,
                &spec,
                env,
                workdir,
                user,
                Some(&credentials),
            )
        })
    }

    /// Create a persisted machine from `spec`: an image machine from `image`,
    /// or a bare VM without one. Every option in `spec` is applied, or refused
    /// by name, by the rules every creation path uses
    /// ([`crate::machine_spec`]); [`Self::create_machine_from_pack_with`] takes
    /// the same spec for a `.smolmachine`.
    pub fn create_machine_with_spec(
        &self,
        name: &str,
        image: Option<&str>,
        spec: &crate::machine_spec::CreateSpec,
    ) -> Result<()> {
        self.with_name_lock(name, || {
            control::create_vm_from_spec(&self.db, name, image, spec.clone())
        })
    }

    /// Capture a running checkpointable machine into a portable artifact.
    ///
    /// The source resumes as soon as its consistent RAM/disk boundary is
    /// staged; compression continues without holding the source pause.
    pub fn checkpoint_machine(
        &self,
        name: &str,
        output: &std::path::Path,
        options: &crate::portable_checkpoint::CaptureOptions,
    ) -> Result<crate::portable_checkpoint::CaptureResult> {
        self.with_name_lock(name, || {
            crate::portable_checkpoint::capture_to_path(name, output, options)
        })
    }

    /// Choose whether the terminals open in a running machine now outlive their
    /// connections, before it moves to another host: the next plain shell
    /// opened there picks one up where it was. Returns how many there are.
    pub fn keep_terminals(&self, name: &str, keep: bool) -> Result<u64> {
        self.connect_machine(name)?;
        self.command_client(name)?.keep_terminals(keep)
    }

    /// Save execution durably and stop at that exact boundary.
    pub fn pause_machine(&self, name: &str) -> Result<()> {
        self.pause_machine_inner(name, None)
    }

    /// Export a paused machine for another host, including RAM and disk layers
    /// kept outside the local pause file. Leaves the local resume point intact.
    pub fn export_paused_checkpoint(&self, name: &str, output: &std::path::Path) -> Result<()> {
        let export = self.with_name_lock(name, || {
            let _operation = crate::agent::fork::lock_saved_execution(name)?;
            let _source = crate::agent::fork::lock_fork_source(name)?;
            let record = control::get_record(&self.db, name)?;
            crate::portable_checkpoint::PausedExport::prepare(&record)
        })?;
        export.write_to(output)
    }

    /// Retry a durable pause without ever pausing a later resumed execution.
    pub fn pause_machine_with_operation(&self, name: &str, operation: &str) -> Result<()> {
        if operation.is_empty()
            || operation.len() > 128
            || !operation
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::agent_conflict(
                "pause machine",
                "invalid pause operation identifier",
            ));
        }
        self.pause_machine_inner(name, Some(operation))
    }

    fn pause_machine_inner(&self, name: &str, operation: Option<&str>) -> Result<()> {
        // Pause recovery may itself resume a partially captured VMM.
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            let _operation_lock = crate::agent::fork::lock_saved_execution(name)?;
            let mut record = control::get_record(&self.db, name)?;
            #[cfg(not(all(
                feature = "cuda-device",
                target_os = "linux",
                target_arch = "x86_64"
            )))]
            record.require_snapshot_capable_device()?;
            if let Some(operation) = operation {
                // A running machine with no saved execution has no pause in
                // progress: the lock above excludes one. A claim still pending
                // for it is what a failed or interrupted capture left behind,
                // and would refuse this pause and every one after it.
                if record.state == RecordState::Running && record.paused_checkpoint.is_none() {
                    let released = self.db.release_unfinished_pause_operations(name)?;
                    if released > 0 {
                        tracing::warn!(
                            machine = name,
                            released,
                            "released a pause claim that an earlier failed pause left behind"
                        );
                    }
                }
                self.db.claim_pause_operation(
                    name,
                    operation,
                    record.paused_checkpoint.is_none(),
                )?;
                // The previous capture process may have died while holding the
                // source frozen. No other capture can own it once this lock is held.
                if record.state == RecordState::Pausing && record.is_process_alive() {
                    let _source = crate::agent::fork::lock_fork_source(name)?;
                    let socket = crate::agent::fork::control_socket_path(name);
                    let status = crate::agent::fork::control_socket_cmd(&socket, "STATUS")?;
                    if status.trim() == "OK paused" {
                        let reply = crate::agent::fork::control_socket_cmd(&socket, "RESUME")?;
                        if !reply.starts_with("OK") {
                            return Err(Error::agent("recover interrupted pause", reply));
                        }
                    } else if status.trim() != "OK running" {
                        return Err(Error::agent("recover interrupted pause", status));
                    }
                    record = self
                        .db
                        .update_vm_durable(name, |r| {
                            r.paused_checkpoint = None;
                            r.state = RecordState::Running;
                        })?
                        .ok_or_else(|| Error::vm_not_found(name))?;
                }
                if record.state == RecordState::Paused && record.is_process_alive() {
                    let _source = crate::agent::fork::lock_fork_source(name)?;
                    let path = record.paused_checkpoint.as_ref().ok_or_else(|| {
                        Error::agent("pause machine", "saved execution is missing")
                    })?;
                    crate::portable_checkpoint::verified_sidecar_footer(path)?;
                    let status = crate::agent::fork::control_socket_cmd(
                        &crate::agent::fork::control_socket_path(name),
                        "STATUS",
                    )?;
                    if status.trim() != "OK paused" {
                        return Err(Error::agent_conflict(
                            "pause machine",
                            "source is still running; refusing to stop newer execution",
                        ));
                    }
                    crate::agent::AgentManager::for_vm(name)?.stop_paused()?;
                    self.remove_cached_handle(name)?;
                }
            }
            if record.state == RecordState::Paused && !record.is_process_alive() {
                let path = record.paused_checkpoint.as_ref().ok_or_else(|| {
                    Error::agent("pause machine", "paused machine has no checkpoint")
                })?;
                crate::portable_checkpoint::verified_sidecar_footer(path)?;
                #[cfg(unix)]
                crate::mighty_volume::verify_pause(&crate::agent::vm_data_dir(name))?;
                return Ok(());
            }
            if record.paused_checkpoint.is_some() {
                return Err(Error::agent_conflict(
                    "pause machine",
                    "a previous pause needs recovery; use resume",
                ));
            }
            // Beside the machine's directory, not in it: its VMM still runs
            // while the artifact is written.
            let output =
                crate::portable_checkpoint::pause_artifact_dir(&crate::agent::vm_data_dir(name))?
                    .join(format!(
                        "pause-{}.smolcheckpoint",
                        crate::db::SmolvmDb::create_reservation_token()
                    ));
            // A paused machine resumes on this host, so its host mounts come along.
            let pause_options = crate::portable_checkpoint::CaptureOptions {
                host_mounts: true,
                ..Default::default()
            };
            let result = crate::portable_checkpoint::capture_and_stop_to_path(
                name,
                &output,
                &pause_options,
                |stage| {
                    self.db
                        .update_vm_durable(name, |record| {
                            record.paused_checkpoint = Some(output.clone());
                            record.state = match stage {
                                crate::portable_checkpoint::PauseCaptureStage::Capturing => {
                                    RecordState::Pausing
                                }
                                crate::portable_checkpoint::PauseCaptureStage::Durable => {
                                    RecordState::Paused
                                }
                            };
                        })?
                        .ok_or_else(|| Error::vm_not_found(name))?;
                    Ok(())
                },
            );
            if let Err(error) = result {
                // Capture's guard has resumed the original on failure. Never
                // erase the durable recovery point if the process is gone.
                let running = record.is_process_alive()
                    && crate::agent::fork::control_socket_cmd(
                        &crate::agent::fork::control_socket_path(name),
                        "STATUS",
                    )
                    .is_ok_and(|status| status.trim() == "OK running");
                if running {
                    self.db.update_vm_durable(name, |record| {
                        if record.paused_checkpoint.as_ref() == Some(&output) {
                            record.paused_checkpoint = None;
                            record.state = RecordState::Running;
                        }
                    })?;
                    if output.exists() {
                        if let Err(cleanup) = std::fs::remove_file(&output) {
                            tracing::warn!(%cleanup, "could not remove failed pause artifact");
                        }
                    }
                    let _ = crate::portable_checkpoint::remove_paused_resume(
                        &crate::agent::vm_data_dir(name),
                    );
                    // Nothing of this pause is left to resume, so its claim
                    // must not outlive it: the next pause starts afresh.
                    if operation.is_some() {
                        if let Err(release) = self.db.release_unfinished_pause_operations(name) {
                            tracing::warn!(%release, "could not release the failed pause's claim");
                        }
                    }
                }
                return Err(error);
            }
            self.remove_cached_handle(name)?;
            self.db.update_vm(name, |record| {
                record.state = RecordState::Paused;
                record.pid = None;
                record.pid_start_time = None;
            })?;
            #[cfg(unix)]
            crate::mighty_volume::verify_pause(&crate::agent::vm_data_dir(name))?;
            Ok(())
        })
    }

    /// Restore the saved execution under the original machine name.
    pub fn resume_machine(&self, name: &str) -> Result<()> {
        self.resume_machine_with(name, ResumeOptions::default())
            .map(|_| ())
    }

    /// Resume execution without tying its lifetime to this runtime handle.
    pub fn resume_machine_detached(&self, name: &str) -> Result<()> {
        self.resume_machine_with(
            name,
            ResumeOptions {
                detached: true,
                ..Default::default()
            },
        )
        .map(|_| ())
    }

    /// Resume only the pause identified by this retry key.
    pub fn resume_machine_detached_with_operation(
        &self,
        name: &str,
        operation: &str,
    ) -> Result<()> {
        self.resume_machine_with(
            name,
            ResumeOptions {
                detached: true,
                operation_id: Some(operation.to_owned()),
                ..Default::default()
            },
        )
        .map(|_| ())
    }

    /// Resume with an explicit per-launch interceptor and optional retry key.
    /// Invalid or missing bindings are refused before touching the saved
    /// execution. A new VMM receives a fresh mediation identity, as on start.
    /// Returns true when a new VMM was launched, false for a running retry or
    /// recovery of the original VMM after an interrupted pause.
    pub fn resume_machine_with(&self, name: &str, options: ResumeOptions) -> Result<bool> {
        // Recovery can send RESUME directly to an existing VMM, bypassing
        // ordinary boot admission. Fence that path before touching its state.
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            let _operation_lock = crate::agent::fork::lock_saved_execution(name)?;
            let _source = crate::agent::fork::lock_fork_source(name)?;
            let record = control::get_record(&self.db, name)?;
            if let Some(operation) = options.operation_id.as_deref() {
                if !self.db.pause_operation_is_active(name, operation)? {
                    if self.db.pause_operation_was_consumed(name, operation)? && record.paused_checkpoint.is_none() && record.is_process_alive() {
                        return Ok(false);
                    }
                    return Err(Error::agent_conflict("resume machine", "this is not the machine's active pause operation"));
                }
            }
            if record.paused_checkpoint.is_none() {
                #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
                if options.nvidia_gpu.is_some() {
                    return Err(Error::config("--cuda-gpu", "GPU reassignment requires a paused VM"));
                }
                if record.state == RecordState::Running && record.is_process_alive() {
                    self.db.finish_saved_execution(name, |_| {})?;
                    return Ok(false);
                }
                return Err(Error::agent_conflict("resume machine", "machine is not paused; use start for a fresh boot"));
            }
            options.validate_for_record(&record)?;
            if record.is_process_alive() {
                let control_socket = crate::agent::fork::control_socket_path(name);
                let status = crate::agent::fork::control_socket_cmd(&control_socket, "STATUS")?;
                if record.state == RecordState::Pausing {
                    // The capture owner exited before committing durability.
                    // Recover the original rather than replaying an uncertain artifact.
                    if status.trim() == "OK paused" {
                        let reply = crate::agent::fork::control_socket_cmd(&control_socket, "RESUME")?;
                        if !reply.starts_with("OK") { return Err(Error::agent("resume interrupted pause", reply)); }
                    } else if status.trim() != "OK running" {
                        return Err(Error::agent("resume interrupted pause", status));
                    }
                    self.db.finish_saved_execution(name, |record| {
                        record.paused_checkpoint = None;
                        record.state = RecordState::Running;
                    })?;
                    return Ok(false);
                }
                if status.trim() != "OK paused" {
                    return Err(Error::agent_conflict("resume machine", "source is still running; refusing to replace its execution"));
                }
                crate::agent::AgentManager::for_vm(name)?.stop_paused()?;
            }
            self.remove_cached_handle(name)?;
            if let Some(image) = crate::portable_checkpoint::prepare_paused_restore(&record)? {
                // Keep the pause and its retry key active until the VM actually
                // resumes; only replace the verified image cache reference here.
                self.db.update_vm_durable(name, |record| image.apply(record))?
                    .ok_or_else(|| Error::vm_not_found(name))?;
            }
            let started = control::resume_vm(&self.db, name, &options)?;
            if options.detached {
                started.handle.detach();
            } else {
                self.insert_handle(name, started.handle)?;
            }
            // A successfully resumed VM owns its installed RAM/disk backing;
            // the transport artifact is no longer its recovery authority.
            if let Some(path) = record.paused_checkpoint {
                if let Err(error) = std::fs::remove_file(&path) {
                    tracing::warn!(%error, path = %path.display(), "could not remove consumed pause artifact");
                }
            }
            let vm_data = crate::agent::vm_data_dir(name);
            if let Err(error) = crate::portable_checkpoint::remove_paused_layers(&vm_data) {
                tracing::warn!(%error, "could not remove consumed pause's pinned layers");
            }
            if let Err(error) = crate::portable_checkpoint::remove_paused_resume(&vm_data) {
                tracing::warn!(%error, "could not remove consumed pause's kept inputs");
            }
            Ok(true)
        })
    }

    /// Create a stopped machine from a portable live checkpoint artifact.
    ///
    /// Its first start resumes the captured execution state. The restored
    /// machine is also a fork/checkpoint source, which makes it suitable as a
    /// durable rollback root.
    pub fn restore_checkpoint_machine(&self, name: &str, artifact: &std::path::Path) -> Result<()> {
        self.restore_checkpoint_machine_with(name, artifact, RestoreOptions::default())
    }

    /// [`Self::restore_checkpoint_machine`] with options for how the restored
    /// machine starts.
    pub fn restore_checkpoint_machine_with(
        &self,
        name: &str,
        artifact: &std::path::Path,
        options: RestoreOptions,
    ) -> Result<()> {
        self.restore_checkpoint_machine_with_spec(
            name,
            artifact,
            options,
            &crate::machine_spec::CreateSpec::default(),
        )
    }

    /// [`Self::restore_checkpoint_machine_with`] with options for the restored
    /// machine, resolved against what the checkpoint fixes by the rules every
    /// creation path uses ([`crate::machine_spec`]). An option a live restore
    /// cannot apply (a device, a resource size, the workload command) is
    /// refused by name; host-side settings such as the egress policy, labels
    /// or the stop signal replace the captured ones.
    pub fn restore_checkpoint_machine_with_spec(
        &self,
        name: &str,
        artifact: &std::path::Path,
        options: RestoreOptions,
        spec: &crate::machine_spec::CreateSpec,
    ) -> Result<()> {
        let RestoreOptions { keep_identity } = options;
        let mut spec = spec.clone();
        spec.keep_identity |= keep_identity;
        self.with_name_lock(name, || {
            crate::portable_checkpoint::restore_from_path_with(&self.db, name, artifact, None, spec)
        })
    }

    /// Restore and start a checkpoint for a detached CLI operation.
    ///
    /// The VMM outlives the caller, unlike the process-owned SDK handle.
    pub fn restore_checkpoint_machine_detached(
        &self,
        name: &str,
        artifact: &std::path::Path,
    ) -> Result<()> {
        self.restore_checkpoint_machine_detached_with_spec(
            name,
            artifact,
            &crate::machine_spec::CreateSpec::default(),
        )
    }

    /// [`Self::restore_checkpoint_machine_detached`] with options for the
    /// restored machine, as [`Self::restore_checkpoint_machine_with_spec`].
    pub fn restore_checkpoint_machine_detached_with_spec(
        &self,
        name: &str,
        artifact: &std::path::Path,
        spec: &crate::machine_spec::CreateSpec,
    ) -> Result<()> {
        self.with_name_lock(name, || {
            crate::portable_checkpoint::restore_from_path_with(
                &self.db,
                name,
                artifact,
                None,
                spec.clone(),
            )?;
            let start = (|| -> Result<VmHandle> {
                let started = control::start_vm(&self.db, name)?;
                let mut handle = started.handle;
                if started.freshly_started {
                    self.launch_image_workload(name, &mut handle)?;
                }
                Ok(handle)
            })();
            match start {
                Ok(handle) => {
                    handle.detach();
                    Ok(())
                }
                Err(error) => {
                    let _ = control::delete_vm(&self.db, name);
                    Err(error)
                }
            }
        })
    }

    /// Reclaim shim-managed sandbox VMs whose process is gone (node reboot or a
    /// shim crash left the record + disks behind). See
    /// [`control::reconcile_runtime_machines`]. Returns the names reclaimed.
    pub fn reconcile_runtime_machines(&self) -> Result<Vec<String>> {
        control::reconcile_runtime_machines(&self.db)
    }

    /// Start or reconnect to a persisted machine and cache its handle.
    pub fn start_machine(&self, name: &str) -> Result<()> {
        self.start_machine_with_interceptor(name, None)
    }

    /// Start with a trusted local egress interceptor binding for this boot.
    /// Callers must supply the binding again after a process restart.
    pub fn start_machine_with_interceptor(
        &self,
        name: &str,
        interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    ) -> Result<()> {
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            if control::get_record(&self.db, name)?
                .paused_checkpoint
                .is_some()
            {
                return Err(Error::agent_conflict(
                    "start machine",
                    "machine is paused; use resume",
                ));
            }
            if let Some(handle) = self.cached_handle(name)? {
                let alive = lock_handle(&handle)?.is_process_alive();
                if alive {
                    return Ok(());
                }
                self.remove_cached_handle(name)?;
            }

            let started = control::start_vm_with_interceptor(&self.db, name, interceptor)?;
            let mut handle = started.handle;
            if started.freshly_started {
                if let Err(error) = self.launch_image_workload(name, &mut handle) {
                    let _ = handle.stop();
                    let _ = control::mark_stopped_for_record(&self.db, &started.record);
                    return Err(error);
                }
            }
            self.insert_handle(name, handle)?;
            Ok(())
        })
    }

    /// Attach to an existing machine, starting it only when it is not already
    /// available. A frozen fork base is intentionally not agent-reachable: its
    /// vCPUs are paused while its retained checkpoint backs future clones.
    /// Treating that state as a stopped VM launches a second VMM over the same
    /// disks and replaces its control socket, destroying the fork source.
    pub fn connect_or_start_machine(&self, name: &str) -> Result<()> {
        self.connect_or_start_machine_with_interceptor(name, None)
    }

    /// Attach to a live machine or start it with a fresh interceptor binding.
    pub fn connect_or_start_machine_with_interceptor(
        &self,
        name: &str,
        interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    ) -> Result<()> {
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            let startup_lock = crate::agent::fork::lock_fork_source_to_start(name)?;
            if control::get_record(&self.db, name)?
                .paused_checkpoint
                .is_some()
            {
                return Err(Error::agent_conflict(
                    "start machine",
                    "machine has saved execution; use resume",
                ));
            }
            if let Some(handle) = self.cached_handle(name)? {
                if lock_handle(&handle)?.is_process_alive() {
                    return Ok(());
                }
                self.remove_cached_handle(name)?;
            }

            let record = control::get_record(&self.db, name)?;
            // The DB remains `Running` while a retained live-RAM checkpoint is
            // paused; the shared state probe resolves its control-socket state
            // to `Frozen`. Looking only at the stored enum misses the normal
            // retained-snapshot case and starts a second VMM over the golden.
            if crate::agent::state_probe::resolve_state(name, &record)
                == crate::config::RecordState::Frozen
            {
                return Ok(());
            }

            if let Ok(handle) = control::connect_vm(&self.db, name) {
                self.insert_handle(name, handle)?;
                return Ok(());
            }

            drop(startup_lock);
            let started = control::start_vm_with_interceptor(&self.db, name, interceptor)?;
            let mut handle = started.handle;
            if started.freshly_started {
                if let Err(error) = self.launch_image_workload(name, &mut handle) {
                    let _ = handle.stop();
                    let _ = control::mark_stopped_for_record(&self.db, &started.record);
                    return Err(error);
                }
            }
            self.insert_handle(name, handle)?;
            Ok(())
        })
    }

    /// Start a persisted machine attached to a Kubernetes pod network namespace.
    /// The launcher bridges the guest virtio-net NIC to a tap inside `netns` so
    /// the pod carries its CNI-assigned IP (see [`control::start_vm_with_netns`]).
    /// Used by the containerd shim for pod sandboxes; requires the machine to use
    /// the virtio-net backend.
    pub fn start_machine_with_netns(&self, name: &str, netns: std::path::PathBuf) -> Result<()> {
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            if let Some(handle) = self.cached_handle(name)? {
                if lock_handle(&handle)?.is_process_alive() {
                    return Ok(());
                }
                self.remove_cached_handle(name)?;
            }
            let handle = control::start_vm_with_netns(&self.db, name, netns)?;
            self.insert_handle(name, handle)?;
            Ok(())
        })
    }

    /// Start (or reconnect to) a persisted machine as a FORKABLE fork base and
    /// cache its handle. Like [`start_machine`](Self::start_machine) but boots
    /// with memfd-backed guest RAM + a control socket so it can later be forked
    /// with [`fork_machine`](Self::fork_machine) — the basis for local RL rollout
    /// branching.
    pub fn start_forkable_machine(&self, name: &str) -> Result<()> {
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        self.with_name_lock(name, || {
            if let Some(handle) = self.cached_handle(name)? {
                if lock_handle(&handle)?.is_process_alive() {
                    return Ok(());
                }
                self.remove_cached_handle(name)?;
            }

            let started = control::start_forkable_vm(&self.db, name)?;
            let mut handle = started.handle;
            if started.freshly_started {
                if let Err(error) = self.launch_image_workload(name, &mut handle) {
                    let _ = handle.stop();
                    let _ = control::mark_stopped_for_record(&self.db, &started.record);
                    return Err(error);
                }
            }
            self.insert_handle(name, handle)?;
            Ok(())
        })
    }

    /// Fork a running, forkable `golden` into a new `clone` (copy-on-write guest
    /// RAM + disks, same host) and cache the clone's handle so it can be exec'd
    /// by name. `ports` are `(host, guest)` inbound forwards for the clone; empty
    /// remaps the golden's forwards to fresh host ports. Supported hosts resume
    /// the source after publishing a consistent fork generation.
    pub fn fork_machine(&self, golden: &str, clone: &str, ports: &[(u16, u16)]) -> Result<()> {
        self.fork_machine_opts(golden, clone, ports, ForkOptions::default())
    }

    /// Fork a machine, choosing whether the clone becomes a checkpoint source
    /// in turn and whether `golden` resumes afterwards or stays paused as a
    /// reusable branch base ([`ForkSourcePolicy::Freeze`]).
    pub fn fork_machine_with(
        &self,
        golden: &str,
        clone: &str,
        ports: &[(u16, u16)],
        checkpointable: bool,
        source_policy: ForkSourcePolicy,
    ) -> Result<()> {
        self.fork_machine_opts(
            golden,
            clone,
            ports,
            ForkOptions {
                checkpointable,
                source_policy,
                ..ForkOptions::default()
            },
        )
    }

    /// Fork one clone with every option a front-end can vary. A detached clone
    /// outlives this process instead of being cached in the runtime; all
    /// preparation, retained snapshot reuse and fail-closed identity
    /// rejuvenation are shared with the attached path.
    pub fn fork_machine_opts(
        &self,
        golden: &str,
        clone: &str,
        ports: &[(u16, u16)],
        options: ForkOptions,
    ) -> Result<()> {
        self.with_name_locks(&[golden, clone], || {
            let handle = control::fork_vm_with_options(
                &self.db,
                golden,
                clone,
                ports,
                options.checkpointable,
                options.share_weights,
                if options.detached { Some(false) } else { None },
                options.source_policy,
                options.keep_machine_id,
            )?;
            if options.detached {
                handle.detach();
            } else {
                self.insert_handle(clone, handle)?;
            }
            Ok(())
        })
    }

    /// Fork a machine and make the restored clone a new checkpoint source.
    /// This pays one eager guest-memory copy during clone boot; later forks of
    /// `clone` use the normal copy-on-write path.
    pub fn fork_checkpointable_machine(
        &self,
        source: &str,
        clone: &str,
        ports: &[(u16, u16)],
    ) -> Result<()> {
        self.fork_machine_with(
            source,
            clone,
            ports,
            true,
            ForkSourcePolicy::PlatformDefault,
        )
    }

    /// Fork several clones from one retained snapshot and boot them with
    /// bounded parallelism. All names are locked together so overlapping SDK
    /// calls cannot race the golden freeze or claim the same clone name.
    pub fn fork_machines(
        &self,
        golden: &str,
        clones: &[String],
        ports: &[(u16, u16)],
        parallel: usize,
    ) -> Result<()> {
        self.fork_machines_opts(golden, clones, ports, parallel, ForkOptions::default())
    }

    /// [`Self::fork_machines`], choosing whether `golden` resumes afterwards
    /// or stays paused as a reusable branch base.
    pub fn fork_machines_with(
        &self,
        golden: &str,
        clones: &[String],
        ports: &[(u16, u16)],
        parallel: usize,
        source_policy: ForkSourcePolicy,
    ) -> Result<()> {
        self.fork_machines_opts(
            golden,
            clones,
            ports,
            parallel,
            ForkOptions {
                source_policy,
                ..ForkOptions::default()
            },
        )
    }

    /// [`Self::fork_machines`] with every option. The group is prepared
    /// transactionally from one generation. Batch children are plain leaves:
    /// `checkpointable` and `share_weights` do not apply to them. Detached
    /// children outlive this process instead of being cached in the runtime.
    pub fn fork_machines_opts(
        &self,
        golden: &str,
        clones: &[String],
        ports: &[(u16, u16)],
        parallel: usize,
        options: ForkOptions,
    ) -> Result<()> {
        let mut lock_names = Vec::with_capacity(clones.len() + 1);
        lock_names.push(golden);
        lock_names.extend(clones.iter().map(String::as_str));
        self.with_name_locks(&lock_names, || {
            let requests: Vec<_> = clones
                .iter()
                .map(|name| (name.clone(), ports.to_vec()))
                .collect();
            let mut started = control::fork_vm_batch(
                &self.db,
                golden,
                &requests,
                parallel,
                options.source_policy,
                options.keep_machine_id,
                if options.detached { Some(false) } else { None },
            )?;
            if options.detached {
                for (_, handle) in started {
                    handle.detach();
                }
                return Ok(());
            }
            let mut registry = match self.registry.write() {
                Ok(registry) => registry,
                Err(error) => {
                    for (name, handle) in &mut started {
                        let _ = handle.stop();
                        let _ = control::delete_vm(&self.db, name);
                    }
                    return Err(Error::agent("runtime registry", error.to_string()));
                }
            };
            for (name, handle) in started {
                registry.insert(name, Arc::new(Mutex::new(handle)));
            }
            Ok(())
        })
    }

    /// Fork several machines for a detached CLI operation. The group is
    /// prepared transactionally from one generation and every successful clone
    /// outlives this process.
    pub fn fork_machines_detached(
        &self,
        golden: &str,
        clones: &[String],
        ports: &[(u16, u16)],
        parallel: usize,
    ) -> Result<()> {
        self.fork_machines_opts(
            golden,
            clones,
            ports,
            parallel,
            ForkOptions {
                detached: true,
                ..ForkOptions::default()
            },
        )
    }

    /// Fork a machine for a detached CLI operation. Unlike the SDK path, the
    /// clone intentionally outlives this process; all preparation, retained
    /// snapshot reuse, and fail-closed identity rejuvenation remain shared.
    pub fn fork_machine_detached(
        &self,
        golden: &str,
        clone: &str,
        ports: &[(u16, u16)],
        share_weights: bool,
    ) -> Result<()> {
        self.fork_machine_opts(
            golden,
            clone,
            ports,
            ForkOptions {
                share_weights,
                detached: true,
                ..ForkOptions::default()
            },
        )
    }

    /// Fork a checkpointable child for a detached CLI operation. The child
    /// outlives this process and can become the source of another fork.
    pub fn fork_checkpointable_machine_detached(
        &self,
        source: &str,
        clone: &str,
        ports: &[(u16, u16)],
    ) -> Result<()> {
        self.fork_machine_opts(
            source,
            clone,
            ports,
            ForkOptions {
                checkpointable: true,
                detached: true,
                ..ForkOptions::default()
            },
        )
    }

    /// Connect to an already-running machine and cache its handle.
    pub fn connect_machine(&self, name: &str) -> Result<()> {
        self.with_name_lock(name, || {
            // A live agent (or cached process handle) does not mean another
            // process has finished initialization or fork rejuvenation.
            let _startup_lock = crate::agent::fork::lock_fork_source(name)?;
            if let Some(handle) = self.cached_handle(name)? {
                if lock_handle(&handle)?.is_process_alive() {
                    return Ok(());
                }
                self.remove_cached_handle(name)?;
            }

            let handle = control::connect_vm(&self.db, name)?;
            self.insert_handle(name, handle)?;
            Ok(())
        })
    }

    /// Stop a machine and persist stopped state. A command or file transfer
    /// still running on it is cut off and fails with [`Error::Interrupted`].
    pub fn stop_machine(&self, name: &str) -> Result<()> {
        self.stop_machine_with(name, &StopOptions::default())
    }

    /// [`stop_machine`](Self::stop_machine), optionally letting running
    /// commands and transfers finish first and overriding the workload's stop
    /// timeout. New commands are refused while the stop runs.
    pub fn stop_machine_with(&self, name: &str, options: &StopOptions) -> Result<()> {
        let _admission = self.db.admit_workload_mutation(Some(name), &[])?;
        let _fence = self.inflight.fence(name, "stopped", options.drain);
        self.with_name_lock(name, || {
            let _source_lock = crate::agent::fork::lock_fork_source(name)?;
            let record = control::get_record(&self.db, name)?;
            if record.paused_checkpoint.is_some() {
                return Err(Error::agent_conflict(
                    "stop machine",
                    "machine has saved execution; use resume or delete",
                ));
            }
            let dependents = self.db.dependent_clones(name)?;
            if !dependents.is_empty() {
                return Err(Error::agent(
                    "stop machine",
                    format!(
                        "machine '{name}' has dependent fork(s) ({}); delete descendants first",
                        dependents.join(", ")
                    ),
                ));
            }
            if let Some(handle) = self.cached_handle(name)? {
                lock_handle(&handle)?.stop_persisted(&record, options.stop_timeout)?;
                self.remove_cached_handle(name)?;
                return Ok(());
            }

            control::stop_vm_record_with_timeout(&self.db, &record, options.stop_timeout)
        })
    }

    /// Stop best-effort, remove from the registry and DB, and delete storage.
    /// Works on a stopped machine without booting it. A command or file
    /// transfer still running on it fails with [`Error::Interrupted`].
    pub fn delete_machine(&self, name: &str) -> Result<()> {
        self.delete_machine_with(name, &StopOptions::default())
    }

    /// [`delete_machine`](Self::delete_machine), optionally letting running
    /// commands and transfers finish first.
    pub fn delete_machine_with(&self, name: &str, options: &StopOptions) -> Result<()> {
        let _admission = self.db.admit_machine_deletion(name)?;
        let _fence = self.inflight.fence(name, "deleted", options.drain);
        let result = self.delete_machine_inner(name);
        if result.is_ok() {
            crate::credentials::forget_values(name);
        }
        result
    }

    fn delete_machine_inner(&self, name: &str) -> Result<()> {
        self.with_name_lock(name, || {
            let _source_lock = crate::agent::fork::lock_fork_source(name)?;
            let Some(record) = self.db.get_vm(name)? else {
                self.remove_name_lock(name)?;
                return Ok(());
            };

            // A parent's RAM and disks back every direct child. Check before
            // stopping it: discovering the dependency after teardown would
            // leave live descendants dangling.
            let dependents = self.db.dependent_clones(name)?;
            if !dependents.is_empty() {
                return Err(Error::agent(
                    "delete machine",
                    format!(
                        "machine '{name}' has dependent fork(s) ({}); delete descendants first",
                        dependents.join(", ")
                    ),
                ));
            }

            if let Some(handle) = self.cached_handle(name)? {
                lock_handle(&handle)?.delete_persisted(&self.db, &record)?;
            } else {
                crate::deletion::delete_machine_locked(&self.db, &record, None, true, false)?;
            }
            self.remove_cached_handle(name)?;
            self.remove_name_lock(name)?;
            Ok(())
        })
    }

    /// Copy guest-local staged mounts back to their host sources without
    /// stopping the machine.
    pub fn sync_machine(&self, name: &str) -> Result<()> {
        self.with_name_lock(name, || {
            let _source_lock = crate::agent::fork::lock_fork_source(name)?;
            let record = control::get_record(&self.db, name)?;
            if record.staged_mounts.is_empty() {
                return Ok(());
            }
            if let Some(error) = crate::staged_mount::refuse_detached_sync(&record, name) {
                return Err(error);
            }
            if let Some(handle) = self.cached_handle(name)? {
                lock_handle(&handle)?.sync_staged_mounts(&record)
            } else {
                crate::staged_mount::sync_running_machine(&record)
            }
        })
    }

    /// Execute a command directly in the VM.
    pub fn exec(
        &self,
        name: &str,
        command: Vec<String>,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<(i32, Vec<u8>, Vec<u8>)> {
        let options = ExecOptions {
            env,
            workdir,
            timeout,
            user: None,
            stdin: None,
        };
        self.exec_with_options(name, command, options)
    }

    /// Execute a command and return `(exit_code, stdout, stderr)`.
    ///
    /// The command runs over its own agent connection, so it never holds the
    /// machine for its duration: other commands, file transfers and state
    /// queries on the same machine proceed while it runs.
    pub fn exec_with_options(
        &self,
        name: &str,
        command: Vec<String>,
        options: ExecOptions,
    ) -> Result<(i32, Vec<u8>, Vec<u8>)> {
        let op = self.inflight.begin(name, "exec")?;
        let result = (|| {
            let options = self.with_machine_context(name, options)?;
            let target = self.machine_target(name)?;
            let config = self.command_run_config(name, target, &command, &options)?;
            let mut client = self.command_client(name)?;
            match config {
                Some(config) => client.run_non_interactive(config),
                None => client.vm_exec(
                    command,
                    options.env,
                    options.workdir,
                    options.timeout,
                    options.stdin,
                ),
            }
        })();
        op.finish(result)
    }

    /// Start a command and return its guest pid without waiting for it to
    /// finish: a server, a watcher or another long-lived process. It runs in
    /// the same filesystem as [`Self::exec_with_options`] and keeps running
    /// after this returns. A background command has no stdin and no timeout.
    pub fn exec_background(
        &self,
        name: &str,
        command: Vec<String>,
        options: ExecOptions,
    ) -> Result<u32> {
        if options.stdin.is_some() || options.timeout.is_some() {
            return Err(Error::config(
                "background exec",
                "a background command takes no stdin and no timeout",
            ));
        }
        let op = self.inflight.begin(name, "exec")?;
        let result = (|| {
            let options = self.with_machine_context(name, options)?;
            let target = self.machine_target(name)?;
            let config = self.command_run_config(name, target, &command, &options)?;
            let mut client = self.command_client(name)?;
            match config {
                Some(config) => client.run_background(config),
                None => client.vm_exec_background(command, options.env, options.workdir),
            }
        })();
        op.finish(result)
    }

    /// The [`RunConfig`] for a command on an image machine, or `None` for a
    /// bare VM (which rejects a per-command user it cannot honor).
    ///
    /// An image machine runs commands inside its persistent container overlay,
    /// exactly as the CLI and the cloud transport do. Without this a command
    /// lands in the bare VM's own rootfs, so the caller silently gets a
    /// different filesystem than the image they asked for.
    fn command_run_config(
        &self,
        name: &str,
        target: WorkloadTarget,
        command: &[String],
        options: &ExecOptions,
    ) -> Result<Option<RunConfig>> {
        let WorkloadTarget::Container { image, overlay_id } = target else {
            if options.user.is_some() {
                return Err(Error::config(
                    "exec user",
                    "running a command as a specific user needs an image machine; \
                     a bare VM runs every command as root",
                ));
            }
            return Ok(None);
        };
        Ok(Some(
            RunConfig::new(image, command.to_vec())
                .with_env(options.env.clone())
                .with_workdir(options.workdir.clone())
                .with_timeout(options.timeout)
                .with_user(options.user.clone())
                .with_stdin(options.stdin.clone())
                .with_mounts(self.mount_bindings_for(name)?)
                .with_s3_volumes(self.s3_volumes_for(name)?)
                .with_persistent_overlay(Some(overlay_id))
                // A keep-alive this command establishes is shared with the
                // workload: map its mounts for the machine's configured user.
                .with_workload_user(control::get_record(&self.db, name)?.user),
        ))
    }

    /// A dedicated agent connection for one command.
    ///
    /// The machine's handle lock is held only to confirm it is started and to
    /// read where its agent listens — never for the command itself. Commands
    /// used to run over the handle's single cached connection with the lock
    /// held throughout, so one long command (a dev server, a streamed build)
    /// stalled every other call on the machine until it exited. The guest
    /// agent serves each connection on its own thread.
    fn command_client(&self, name: &str) -> Result<AgentClient> {
        let handle = self.started_handle(name)?;
        let socket = lock_handle(&handle)?.agent_socket();
        AgentClient::connect_with_retry(&socket)
    }

    /// Pull an OCI image and run a command inside it.
    ///
    /// The container keeps a persistent overlay so one run's changes are there
    /// for the next run of the same image, and repeat runs reuse it instead of
    /// rebuilding (about 12ms against 2.1s). The overlay is the machine's own
    /// workload overlay for its own image, and one per machine and image
    /// otherwise; see [`crate::workload::run_target`].
    pub fn run(
        &self,
        name: &str,
        image: &str,
        command: Vec<String>,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<(i32, Vec<u8>, Vec<u8>)> {
        let record = control::get_record(&self.db, name)?;
        let mut env_with_credentials = control::credential_env(&record);
        env_with_credentials.extend(env);
        let env = env_with_credentials;
        let WorkloadTarget::Container { overlay_id, .. } =
            crate::workload::run_target(&record, image)
        else {
            unreachable!("run always targets a container");
        };
        let mount_bindings = self.mount_bindings_for(name)?;
        let s3_volumes = self.s3_volumes_for(name)?;
        let handle = self.started_handle(name)?;
        let mut handle = lock_handle(&handle)?;
        handle.pull_image(image, record.image_platform())?;
        handle.run_config(
            RunConfig::new(image, command)
                .with_env(env)
                .with_workdir(workdir)
                .with_timeout(timeout)
                .with_mounts(mount_bindings)
                .with_s3_volumes(s3_volumes)
                .with_persistent_overlay(Some(overlay_id)),
        )
    }

    /// Pull an OCI image into the machine's storage.
    pub fn pull_image(&self, name: &str, image: &str) -> Result<ImageInfo> {
        let record = control::get_record(&self.db, name)?;
        let handle = self.started_handle(name)?;
        let mut handle = lock_handle(&handle)?;
        handle.pull_image(image, record.image_platform())
    }

    /// Every machine in this host's shared DB, in name order. The DB is shared
    /// with the CLI and every other embedder, so machines other processes own
    /// are listed too — that is the point for a process reclaiming its own
    /// after a restart, which tells them apart by `labels`. Resolve a live
    /// state with [`state`](Self::state); the record's own is what was last
    /// persisted.
    pub fn list_machines(&self) -> Result<Vec<crate::config::VmRecord>> {
        Ok(self
            .db
            .list_vms()?
            .into_iter()
            .map(|(_, record)| record)
            .collect())
    }

    /// List cached OCI images in the machine's storage.
    pub fn list_images(&self, name: &str) -> Result<Vec<ImageInfo>> {
        let handle = self.started_handle(name)?;
        let mut handle = lock_handle(&handle)?;
        handle.list_images()
    }

    /// Write a file into the machine.
    pub fn write_file(
        &self,
        name: &str,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
    ) -> Result<()> {
        let op = self.inflight.begin(name, "write file")?;
        let result = (|| {
            let target = self.machine_target(name)?;
            let handle = self.started_handle(name)?;
            let mut handle = lock_handle(&handle)?;
            handle.use_target(target)?;
            handle.write_file(path, &data, mode)
        })();
        op.finish(result)
    }

    /// Read a file from the machine.
    pub fn read_file(&self, name: &str, path: &str) -> Result<Vec<u8>> {
        let op = self.inflight.begin(name, "read file")?;
        let result = (|| {
            let target = self.machine_target(name)?;
            let handle = self.started_handle(name)?;
            let mut handle = lock_handle(&handle)?;
            handle.use_target(target)?;
            handle.read_file(path)
        })();
        op.finish(result)
    }

    /// Return the host port currently forwarding to `guest_port`.
    ///
    /// Forks with unpinned ports receive fresh host ports, so SDK callers must
    /// read the clone's persisted mapping instead of assuming the golden's.
    pub fn host_port(&self, name: &str, guest_port: u16) -> Result<Option<u16>> {
        Ok(control::get_record(&self.db, name)?
            .ports
            .into_iter()
            .find_map(|(host, guest)| (guest == guest_port).then_some(host)))
    }

    /// Return all published guest ports for readiness checks.
    pub fn guest_ports(&self, name: &str) -> Result<Vec<u16>> {
        Ok(control::get_record(&self.db, name)?
            .ports
            .into_iter()
            .map(|(_, guest)| guest)
            .collect())
    }

    fn launch_image_workload(&self, name: &str, handle: &mut VmHandle) -> Result<()> {
        let mut record = control::get_record(&self.db, name)?;
        if !record.init_completed {
            handle.initialize_machine(name, &record)?;
            self.db
                .update_vm(name, |record| record.init_completed = true)?
                .ok_or_else(|| Error::vm_not_found(name))?;
            record.init_completed = true;
        }
        handle.launch_image_workload(name, &record)
    }

    /// The machine's remote volumes, resolved against its own recorded env.
    ///
    /// An exec is often what establishes the workload container — the machine's
    /// command exited, or the image's own default was short-lived — and that
    /// container is where the mount lives. Carrying the volumes on every exec
    /// means the bucket is present in whichever container ends up serving the
    /// session, instead of only when a long-running workload happens to survive.
    fn s3_volumes_for(&self, name: &str) -> Result<Vec<smolvm_protocol::S3Volume>> {
        let record = control::get_record(&self.db, name)?;
        Ok(crate::remote_volume::to_s3_volumes(
            &record.remote_volumes,
            &record.env,
        ))
    }

    /// `options` completed from the machine: its env, then its credential
    /// placeholders, then the caller's env, so a command sees the machine's
    /// variables unless it sets them itself; and the machine's workdir and
    /// user unless the caller gave one.
    ///
    /// The user is the one the machine was made to run as. `smolvm machine
    /// exec` always fell back to it; a command through this runtime, and so
    /// through every SDK, did not, and ran as root in a machine made with
    /// `user = "1000:1000"`. Only an image machine has a per-command user (a
    /// bare VM's agent runs every command as root, and refuses one that asks
    /// otherwise), so only there is it filled in.
    fn with_machine_context(&self, name: &str, mut options: ExecOptions) -> Result<ExecOptions> {
        let record = control::get_record(&self.db, name)?;
        let (env, workdir, user) = layered_command_context(
            &record,
            std::mem::take(&mut options.env),
            options.workdir.take(),
            options.user.take(),
        );
        options.env = env;
        options.workdir = workdir;
        options.user = user;
        Ok(options)
    }

    /// Hold credential values for `name`'s next boots, by binding name, in
    /// this process's memory only: never on disk, in a boot config or in a
    /// checkpoint. A binding without one resolves only when this host's
    /// operator defined it (`smolvm machine create --credential`, `smolvm
    /// machine credentials add`), from its `[secrets]` reference or the
    /// variable of its name; a binding this runtime set
    /// ([`Self::set_credential_bindings`]) or a machine made with
    /// [`Self::create_machine_with_credentials`] uses only what is supplied.
    /// A branch uses its golden's values until it is given its own.
    ///
    /// A running machine also gets them at once: its next request to a bound
    /// host carries the new value, with no restart. A value naming no binding
    /// of the machine fails the call and holds nothing. When the running
    /// machine cannot take them (one started before live values were
    /// supported), the call fails, and the values still apply from its next
    /// boot.
    pub fn supply_credential_values(
        &self,
        name: &str,
        values: std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        self.with_name_lock(name, || {
            let record = control::get_record(&self.db, name)?;
            let bindings: Vec<&str> = record
                .credential_policy
                .iter()
                .flat_map(|policy| policy.credentials.iter().map(|b| b.name.as_str()))
                .collect();
            if let Some(unknown) = values.keys().find(|k| !bindings.contains(&k.as_str())) {
                return Err(Error::config(
                    "credentials",
                    format!("machine '{name}' has no credential binding '{unknown}'"),
                ));
            }
            for (binding, value) in &values {
                smolvm_credentials::check_credential_value(binding, value)
                    .map_err(|why| Error::config("credentials", why))?;
            }
            let values: std::collections::BTreeMap<String, zeroize::Zeroizing<String>> = values
                .into_iter()
                .map(|(binding, value)| (binding, zeroize::Zeroizing::new(value)))
                .collect();
            // A running machine resolves from the values its boot was handed,
            // so it gets the new ones directly; the held copy covers its next boot.
            let running =
                crate::agent::state_probe::resolve_state(name, &record) == RecordState::Running;
            let live = running.then(|| values.clone());
            crate::credentials::supply_values(name, &record, values);
            match live {
                Some(values) => crate::agent::apply_live_credential_values(name, &values),
                None => Ok(()),
            }
        })
    }

    /// Replace `name`'s credential bindings with `policy`, saved for its next
    /// boots, and hold `values` for them by binding name. Values already held
    /// for a binding that stays are kept unless `values` replaces them; those
    /// of a removed binding are dropped. Held values belong to this process,
    /// so they stay with their binding even when the change gives it new
    /// hosts. A value naming no binding of `policy` fails the call before
    /// anything changes.
    ///
    /// A binding this call adds or changes takes only supplied values, never
    /// this host's environment or secrets, at once and at every later start;
    /// one it leaves exactly as it was keeps its source. Adding a binding to a
    /// machine whose networking is off is refused: bindings need outbound
    /// networking.
    ///
    /// A running machine that booted with bindings takes the change at once:
    /// a new host is trusted, a removed one is no longer substituted, and its
    /// next request carries the new values. One that booted without any takes
    /// them from its next start (`at_next_start`).
    pub fn set_credential_bindings(
        &self,
        name: &str,
        policy: crate::credentials::CredentialPolicy,
        values: std::collections::BTreeMap<String, String>,
    ) -> Result<crate::credentials::BindingsSet> {
        self.with_name_lock(name, || {
            let bindings: Vec<String> = policy.credentials.iter().map(|b| b.name.clone()).collect();
            if let Some(unknown) = values.keys().find(|k| !bindings.contains(k)) {
                return Err(Error::config(
                    "credentials",
                    format!("the new bindings of machine '{name}' have no binding '{unknown}'"),
                ));
            }
            for (binding, value) in &values {
                smolvm_credentials::check_credential_value(binding, value)
                    .map_err(|why| Error::config("credentials", why))?;
            }
            // an embedder is untrusted: a binding it adds or changes never reads this host's values; the lock spans the
            // values handed over after the change
            let lock = crate::credentials::lock_bindings(name)?;
            let set = crate::credentials::set_bindings_in(
                &self.db,
                name,
                &lock,
                crate::credentials::BindingsChanger::Untrusted,
                |_| Ok(policy),
            )?;
            let keep: Vec<&str> = bindings.iter().map(String::as_str).collect();
            let values = values
                .into_iter()
                .map(|(binding, value)| (binding, zeroize::Zeroizing::new(value)))
                .collect();
            // values this embedder supplied stay with their binding even when it changes their binding's hosts: they
            // are its own, unlike a value the operator handed the running machine, which the change dropped
            let held =
                crate::credentials::retain_and_supply_values(name, &set.record, &keep, values);
            // a deferred binding is not the running machine's yet
            let live_values: std::collections::BTreeMap<_, _> = held
                .into_iter()
                .filter(|(binding, _)| !set.deferred.contains(binding))
                .collect();
            if set.live && !live_values.is_empty() {
                crate::agent::apply_live_credential_values(name, &live_values)?;
            }
            Ok(set)
        })
    }

    fn mount_bindings_for(&self, name: &str) -> Result<Vec<(String, String, bool)>> {
        let record = control::get_record(&self.db, name)?;
        Ok(crate::workload::record_mounts_to_bindings(&record))
    }

    /// The filesystem the machine's commands and files act on; see
    /// [`crate::workload::machine_target`].
    fn machine_target(&self, name: &str) -> Result<WorkloadTarget> {
        let record = control::get_record(&self.db, name)?;
        Ok(crate::workload::machine_target(&record))
    }

    /// Execute a command and collect streaming output events.
    pub fn exec_streaming(
        &self,
        name: &str,
        command: Vec<String>,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<Vec<ExecEvent>> {
        let mut events = Vec::new();
        self.exec_streaming_with(name, command, env, workdir, timeout, |e| events.push(e))?;
        Ok(events)
    }

    /// Execute a command, delivering streaming output events LIVE via the
    /// callback as they arrive (no buffering). The live counterpart of
    /// `exec_streaming`; SDKs bridge the callback to a native iterator.
    pub fn exec_streaming_with<F: FnMut(ExecEvent)>(
        &self,
        name: &str,
        command: Vec<String>,
        env: Vec<(String, String)>,
        workdir: Option<String>,
        timeout: Option<Duration>,
        on_event: F,
    ) -> Result<()> {
        let options = ExecOptions {
            env,
            workdir,
            timeout,
            user: None,
            stdin: None,
        };
        self.exec_streaming_with_options(name, command, options, &ExecCancel::new(), on_event)
    }

    /// Execute a command, delivering output events live via the callback, over
    /// its own agent connection (see [`Self::exec_with_options`]).
    ///
    /// `cancel` stops the command from another thread: the connection closes,
    /// the agent kills the command, and this returns `Ok(())` without further
    /// events. An image machine streams inside its persistent container overlay
    /// so streamed installs and writes persist like non-streaming ones.
    pub fn exec_streaming_with_options<F: FnMut(ExecEvent)>(
        &self,
        name: &str,
        command: Vec<String>,
        options: ExecOptions,
        cancel: &ExecCancel,
        on_event: F,
    ) -> Result<()> {
        let op = self.inflight.begin(name, "exec")?;
        // The agent connection reports its own end as an error event, so a stop
        // or delete that cuts the command off would otherwise surface only as
        // "connection closed". Hold that event back and report the stop.
        let mut cut_off = None;
        let mut on_event = on_event;
        let result =
            self.exec_streaming_inner(name, command, options, cancel, |event| match event {
                ExecEvent::Error(reason) => match op.interrupted(reason.clone()) {
                    Some(error) => cut_off = Some(error),
                    None => on_event(ExecEvent::Error(reason)),
                },
                event => on_event(event),
            });
        match cut_off {
            Some(error) => Err(error),
            None => op.finish(result),
        }
    }

    fn exec_streaming_inner<F: FnMut(ExecEvent)>(
        &self,
        name: &str,
        command: Vec<String>,
        options: ExecOptions,
        cancel: &ExecCancel,
        on_event: F,
    ) -> Result<()> {
        let options = self.with_machine_context(name, options)?;
        let target = self.machine_target(name)?;
        let config = self.command_run_config(name, target, &command, &options)?;
        if cancel.is_cancelled() {
            return Ok(());
        }
        let mut client = self.command_client(name)?;
        let connection = client
            .clone_stream()
            .map_err(|e| Error::agent("exec connection", e.to_string()))?;
        if !cancel.attach(connection) {
            return Ok(());
        }
        // Once cancelled, the caller has no use for the tail of the stream —
        // in particular not the "connection closed" error the teardown itself
        // produces — so stop delivering events.
        let mut on_event = on_event;
        let on_event = |event: ExecEvent| {
            if !cancel.is_cancelled() {
                on_event(event);
            }
        };
        // The stdin is written while the output is read, then closed, so the
        // command sees end of input; a cancel closes the connection under both.
        let stdin = options.stdin.map(String::into_bytes);
        let result = match config {
            Some(config) => client.run_streaming_with_stdin(config, stdin, on_event),
            None => client.vm_exec_streaming_with_stdin(
                command,
                options.env,
                options.workdir,
                options.timeout,
                stdin,
                on_event,
            ),
        };
        cancel.detach();
        match result {
            // The caller asked for this: the closed connection surfaces as a
            // read error, which is not a failure of the command.
            Err(_) if cancel.is_cancelled() => Ok(()),
            other => other,
        }
    }

    /// Start an interactive exec session: a command that stays open while the
    /// caller writes its stdin, resizes its terminal and reads its output —
    /// a shell, a REPL, a test runner — over the machine's own agent
    /// connection (see [`Self::exec_with_options`]).
    ///
    /// The returned [`ExecSession`] is shared by every clone, so one thread
    /// can pump stdin while another drains output. Its output is bounded by
    /// an 8 MiB window: a command that runs further ahead than its reader is
    /// held back, exactly as behind a slow pipe reader, and nothing is
    /// dropped. Returns once the command is running, so a command the
    /// machine cannot start fails here rather than as a later event.
    ///
    /// An image machine runs the command inside its persistent container
    /// overlay, as for a plain exec, with its env, workdir and user layered
    /// under the options.
    pub fn exec_session_open(
        &self,
        name: &str,
        command: Vec<String>,
        options: ExecSessionOptions,
    ) -> Result<ExecSession> {
        let op = self.inflight.begin(name, "exec")?;
        let prepared = (|| -> Result<(super::session::SessionRunner, Vec<InteractiveInput>)> {
            let options = self.session_context(name, options)?;
            let target = self.machine_target(name)?;
            let config = self.session_run_config(name, target, &command, &options)?;
            let mut client = self.command_client(name)?;
            let tty = options.tty;
            // A TTY session opens with its terminal size, as the serve API's
            // exec sessions do, so the command never observes the default.
            let terminal = tty.then(|| {
                let (cols, rows) = options.terminal_size();
                InteractiveInput::Resize { cols, rows }
            });
            let timeout = options.timeout;
            let env = options.env;
            let workdir = options.workdir;
            let run: super::session::SessionRunner = match config {
                Some(config) => Box::new(move |input, on_started, on_output| {
                    client.run_session_io(config, input, on_started, on_output)
                }),
                None => Box::new(move |input, on_started, on_output| {
                    client.vm_exec_session_io(
                        command, env, workdir, timeout, tty, input, on_started, on_output,
                    )
                }),
            };
            Ok((run, terminal.into_iter().collect()))
        })();
        let (run, initial) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return op.finish(Err(error)),
        };
        super::session::spawn_session(run, op, initial)
    }

    /// [`ExecSessionOptions`] completed from the machine, with the same
    /// layering a plain exec gets: the machine's env under the credential
    /// placeholders under the caller's, and the machine's workdir and user
    /// unless the caller named one.
    fn session_context(
        &self,
        name: &str,
        mut options: ExecSessionOptions,
    ) -> Result<ExecSessionOptions> {
        let record = control::get_record(&self.db, name)?;
        let (env, workdir, user) = layered_command_context(
            &record,
            std::mem::take(&mut options.env),
            options.workdir.take(),
            options.user.take(),
        );
        options.env = env;
        options.workdir = workdir;
        options.user = user;
        Ok(options)
    }

    /// The [`RunConfig`] a session's command runs under on an image machine,
    /// or `None` for a bare VM (which rejects a per-command user it cannot
    /// honor). The session counterpart of [`Self::command_run_config`]: the
    /// same target, mounts and overlay, plus the terminal.
    fn session_run_config(
        &self,
        name: &str,
        target: WorkloadTarget,
        command: &[String],
        options: &ExecSessionOptions,
    ) -> Result<Option<RunConfig>> {
        let WorkloadTarget::Container { image, overlay_id } = target else {
            if options.user.is_some() {
                return Err(Error::config(
                    "exec user",
                    "running a command as a specific user needs an image machine; \
                     a bare VM runs every command as root",
                ));
            }
            return Ok(None);
        };
        Ok(Some(
            RunConfig::new(image, command.to_vec())
                .with_env(options.env.clone())
                .with_workdir(options.workdir.clone())
                .with_timeout(options.timeout)
                .with_user(options.user.clone())
                .with_tty(options.tty)
                .with_mounts(self.mount_bindings_for(name)?)
                .with_s3_volumes(self.s3_volumes_for(name)?)
                .with_persistent_overlay(Some(overlay_id))
                // A keep-alive this command establishes is shared with the
                // workload: map its mounts for the machine's configured user.
                .with_workload_user(control::get_record(&self.db, name)?.user),
        ))
    }

    /// The machine's workload log: the stdout and stderr its workload wrote,
    /// kept across restarts, rotated by size, and readable while the machine
    /// is stopped. `tail_lines` limits the reply to the last lines, reaching
    /// into the rotated files; `None` returns the whole log, oldest rotated
    /// file first. This is the log the CLI's `machine logs` shows.
    pub fn workload_log(&self, name: &str, tail_lines: Option<usize>) -> Result<Vec<u8>> {
        control::get_record(&self.db, name)?;
        let log = crate::workload_log::workload_log_path(&crate::agent::vm_data_dir(name));
        let read = |e: std::io::Error| Error::agent("read workload log", e.to_string());
        match tail_lines {
            Some(lines) => crate::workload_log::tail(&log, lines).map_err(read),
            None => crate::workload_log::read_all(&log).map_err(read),
        }
    }

    /// Path of the machine's workload log, for a caller that follows it
    /// (see [`crate::workload_log::follow`]). The log file belongs to the
    /// machine's directory and is never read through a link left at its name.
    pub fn workload_log_path(&self, name: &str) -> Result<std::path::PathBuf> {
        control::get_record(&self.db, name)?;
        Ok(crate::workload_log::workload_log_path(
            &crate::agent::vm_data_dir(name),
        ))
    }

    /// The machine's guest console log: the boot process's own output, what
    /// `machine start` prints when it fails. The boot truncates it at each
    /// start, so it holds the current boot's output, and it appears when the
    /// machine first starts. `tail_lines` limits the reply to the last lines;
    /// `None` returns the tail the engine itself reads, capped at its last
    /// 256 KiB. Empty for a machine that has not started.
    pub fn console_log(&self, name: &str, tail_lines: Option<usize>) -> Result<Vec<u8>> {
        control::get_record(&self.db, name)?;
        let log = crate::agent::console_log_path(name);
        let read = |e: std::io::Error| Error::agent("read console log", e.to_string());
        match tail_lines {
            Some(lines) => crate::workload_log::tail(&log, lines).map_err(read),
            None => crate::nofollow::read_file_tail(&log, crate::agent::MAX_CONSOLE_LOG_READ)
                .or_else(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => Ok(Vec::new()),
                    _ => Err(read(e)),
                }),
        }
    }

    /// Replace the environment the machine's commands start with. Commands
    /// started from now on get the new set; processes already running keep
    /// theirs, as any process does. The machine may be running or stopped,
    /// as for the CLI's `machine update --env`.
    pub fn set_machine_env(&self, name: &str, env: Vec<(String, String)>) -> Result<()> {
        // A name holding `=` would set a different variable than the one
        // recorded, and no environment can carry a NUL.
        if env
            .iter()
            .any(|(key, value)| key.is_empty() || key.contains(['=', '\0']) || value.contains('\0'))
        {
            return Err(Error::config(
                "set machine env",
                "an environment variable name cannot be empty or hold '=', \
                 and neither a name nor a value can hold a NUL byte",
            ));
        }
        self.with_name_lock(name, || {
            control::get_record(&self.db, name)?;
            let saved = self.db.update_vm(name, |record| record.env = env.clone())?;
            match saved {
                Some(_) => Ok(()),
                None => Err(Error::vm_not_found(name)),
            }
        })
    }

    /// Change the machine's labels: a `Some` value sets or replaces that key,
    /// a `None` removes it. Labels never reach the guest, so the machine's
    /// state does not matter. Keys not named keep their values, as for the
    /// CLI's `machine update --label` and `--remove-label`, and as there an
    /// empty key is refused.
    pub fn set_machine_labels(
        &self,
        name: &str,
        labels: std::collections::BTreeMap<String, Option<String>>,
    ) -> Result<()> {
        if labels.contains_key("") {
            return Err(Error::config(
                "set machine labels",
                "a label key cannot be empty",
            ));
        }
        self.with_name_lock(name, || {
            control::get_record(&self.db, name)?;
            let saved = self.db.update_vm(name, |record| {
                for (key, value) in &labels {
                    match value {
                        Some(value) => {
                            record.labels.insert(key.clone(), value.clone());
                        }
                        None => {
                            record.labels.remove(key);
                        }
                    }
                }
            })?;
            match saved {
                Some(_) => Ok(()),
                None => Err(Error::vm_not_found(name)),
            }
        })
    }

    /// Get the child PID if the machine is running.
    ///
    /// Like [`Self::is_running`] and [`Self::state`] this never waits on the
    /// machine: a file transfer holds its handle for the whole copy, so a busy
    /// handle is skipped and the persisted record answers instead.
    pub fn pid(&self, name: &str) -> Option<i32> {
        if let Ok(Some(handle)) = self.cached_handle(name) {
            if let Ok(handle) = handle.try_lock() {
                if let Some(pid) = handle.child_pid() {
                    return Some(pid);
                }
            }
        }

        self.db
            .get_vm(name)
            .ok()
            .flatten()
            .and_then(|record| record.pid)
    }

    /// Return whether the machine process is currently running.
    pub fn is_running(&self, name: &str) -> bool {
        if self
            .db
            .get_vm(name)
            .ok()
            .flatten()
            .is_some_and(|r| r.paused_checkpoint.is_some())
        {
            return false;
        }
        if let Ok(Some(handle)) = self.cached_handle(name) {
            if let Ok(handle) = handle.try_lock() {
                return handle.is_process_alive();
            }
        }

        self.db
            .get_vm(name)
            .ok()
            .flatten()
            .is_some_and(|record| record.actual_state() == RecordState::Running)
    }

    /// Make `ports` the machine's published ports, the whole set.
    ///
    /// A stopped machine gets them at its next start. A running one changes
    /// its TCP ports now: new host ports start accepting, removed ones stop
    /// (connections they already accepted carry on). Its UDP ports are bound
    /// for the life of the VM, so a running machine refuses a UDP change, and
    /// only a machine on virtio-net networking can change ports while running.
    /// A host port already taken fails the call and changes nothing.
    pub fn set_ports(&self, name: &str, ports: &[crate::data::network::PortMapping]) -> Result<()> {
        self.with_name_lock(name, || {
            let record = control::get_record(&self.db, name)?;
            let running =
                crate::agent::state_probe::resolve_state(name, &record) == RecordState::Running;
            crate::agent::live_ports::set_published_ports(&self.db, &record, running, ports)
                .map(|_| ())
        })
    }

    /// Publish TCP guest port `guest` of running machine `name` on a host port
    /// the OS picks, and return it. The listener is bound before the port is
    /// known, so nothing can take the port in between. The publication lasts
    /// for this run of the machine: a restart does not bind the port again,
    /// and the caller publishes anew.
    pub fn publish_atomic(&self, name: &str, guest: u16) -> Result<u16> {
        if guest == 0 {
            return Err(Error::config(
                "atomic port publication",
                "guest port must be positive",
            ));
        }
        self.with_name_lock(name, || {
            let record = control::get_record(&self.db, name)?;
            let run = match record.pid_start_time {
                Some(run)
                    if crate::agent::state_probe::resolve_state(name, &record)
                        == RecordState::Running =>
                {
                    run
                }
                _ => {
                    return Err(Error::config(
                        "atomic port publication",
                        "machine must be running",
                    ))
                }
            };
            if record.ports.len() + record.udp_ports.len() + record.live_allocated_ports().len()
                >= crate::data::network::MAX_PORT_MAPPINGS
            {
                return Err(Error::config(
                    "atomic port publication",
                    "too many published ports",
                ));
            }
            let host = match crate::agent::allocate_live_port(name, guest) {
                Ok(host) => host,
                Err(error) => {
                    // The engine may have bound before its reply was lost.
                    let _ = crate::agent::apply_live_published_ports(name, &record.ports);
                    return Err(error);
                }
            };
            let saved = self.db.update_vm(name, |r| {
                // Ports an earlier run picked closed with it.
                r.allocated_ports.retain(|port| port.run == run);
                r.allocated_ports
                    .push(crate::config::AllocatedPort { host, guest, run });
            });
            match saved {
                Ok(Some(_)) => Ok(host),
                result => {
                    let _ = crate::agent::apply_live_published_ports(name, &record.ports);
                    result?;
                    Err(Error::vm_not_found(name))
                }
            }
        })
    }

    /// Pack the stopped machine `name` into a `.smolmachine` at `output`
    /// (a `.smolmachine` extension is added when missing): its disks and
    /// configuration flattened into an artifact new machines boot from with
    /// [`Self::create_machine_from_pack`]. The same export `smolvm pack create
    /// --from-vm` runs, done by the smolvm binary the embedder bundles.
    pub fn pack_machine(&self, name: &str, output: &std::path::Path) -> Result<std::path::PathBuf> {
        control::get_record(&self.db, name)?;
        let sidecar = if output.extension().is_some_and(|e| e == "smolmachine") {
            output.to_path_buf()
        } else {
            let mut path = output.as_os_str().to_owned();
            path.push(".smolmachine");
            std::path::PathBuf::from(path)
        };
        // `pack create -o X` writes the runnable binary X beside X.smolmachine.
        let stub = sidecar.with_extension("");
        self.with_name_lock(name, || {
            run_bundled_cli(&[
                "pack".as_ref(),
                "create".as_ref(),
                "--from-vm".as_ref(),
                name.as_ref(),
                "-o".as_ref(),
                stub.as_os_str(),
            ])
        })?;
        Ok(sidecar)
    }

    /// Create the stopped machine `name` from a `.smolmachine` artifact, as
    /// `smolvm machine create --from` does. Start it with
    /// [`Self::start_machine`].
    pub fn create_machine_from_pack(&self, name: &str, pack: &std::path::Path) -> Result<()> {
        self.create_machine_from_pack_with(name, pack, &crate::machine_spec::CreateSpec::default())
    }

    /// Create the stopped machine `name` from a `.smolmachine` artifact,
    /// optionally applying an explicit caller outbound network policy before
    /// the machine is published. Invalid policy fails before creation, so no
    /// unrestricted intermediate record can be started by another process.
    pub fn create_machine_from_pack_with_egress(
        &self,
        name: &str,
        pack: &std::path::Path,
        egress: Option<&crate::data::network::EgressPolicy>,
    ) -> Result<()> {
        self.create_machine_from_pack_with(
            name,
            pack,
            &crate::machine_spec::CreateSpec {
                egress: egress.cloned(),
                ..Default::default()
            },
        )
    }

    /// [`Self::create_machine_from_pack`] with options for the machine. The
    /// pack supplies defaults (resources, command, environment, ...) and
    /// `spec` overrides them by the rules every creation path uses
    /// ([`crate::machine_spec`]); a pack that is a live checkpoint fixes its
    /// topology, and an option asking to change it is refused by name. A
    /// branchable spec (`forkable`) starts the machine branchable every time.
    pub fn create_machine_from_pack_with(
        &self,
        name: &str,
        pack: &std::path::Path,
        spec: &crate::machine_spec::CreateSpec,
    ) -> Result<()> {
        let spec = serde_json::to_vec(spec)
            .map_err(|e| Error::config("create from pack", e.to_string()))?;
        self.with_name_lock(name, || {
            run_bundled_cli_with_stdin(
                &[
                    "machine".as_ref(),
                    "create".as_ref(),
                    "--name".as_ref(),
                    name.as_ref(),
                    "--from".as_ref(),
                    pack.as_os_str(),
                    "--spec-stdin".as_ref(),
                ],
                &spec,
            )
        })
    }

    /// The persisted record of `name`, without starting or connecting to it,
    /// or `None` when no such machine exists. SDKs open a handle to a stopped
    /// machine from this (to read its state, resize or delete it) without the
    /// boot `connect` performs.
    pub fn machine_record(&self, name: &str) -> Result<Option<crate::config::VmRecord>> {
        self.db.get_vm(name)
    }

    /// Get the current machine state as a string.
    pub fn state(&self, name: &str) -> String {
        // A stop or delete past its drain is tearing the machine down, and its
        // handle is busy doing it: the persisted record would still say
        // running, so a command it cut off could not tell why.
        if self.inflight.tearing_down(name) {
            return "stopped".into();
        }
        if let Ok(Some(record)) = self.db.get_vm(name) {
            if record.paused_checkpoint.is_some() {
                return record.state.to_string();
            }
        }
        if let Ok(Some(handle)) = self.cached_handle(name) {
            if let Ok(handle) = handle.try_lock() {
                return handle.state();
            }
        }

        match self.db.get_vm(name).ok().flatten() {
            Some(record) if record.actual_state() == RecordState::Running => "running".into(),
            Some(record) if record.actual_state() == RecordState::Failed => "failed".into(),
            _ => "stopped".into(),
        }
    }

    fn started_handle(&self, name: &str) -> Result<SharedHandle> {
        if control::get_record(&self.db, name)?
            .paused_checkpoint
            .is_some()
        {
            return Err(Error::agent_conflict(
                "access machine",
                "machine is pausing or paused; use resume",
            ));
        }
        self.cached_handle(name)?
            .ok_or_else(|| Error::InvalidState {
                expected: "started".into(),
                actual: "not started".into(),
            })
    }

    fn cached_handle(&self, name: &str) -> Result<Option<SharedHandle>> {
        let registry = self
            .registry
            .read()
            .map_err(|e| Error::agent("runtime registry", e.to_string()))?;
        Ok(registry.get(name).cloned())
    }

    fn insert_handle(&self, name: &str, handle: VmHandle) -> Result<()> {
        let mut registry = self
            .registry
            .write()
            .map_err(|e| Error::agent("runtime registry", e.to_string()))?;
        registry.insert(name.to_string(), Arc::new(Mutex::new(handle)));
        Ok(())
    }

    fn remove_cached_handle(&self, name: &str) -> Result<Option<SharedHandle>> {
        let mut registry = self
            .registry
            .write()
            .map_err(|e| Error::agent("runtime registry", e.to_string()))?;
        Ok(registry.remove(name))
    }

    fn with_name_lock<T, F>(&self, name: &str, op: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        self.with_name_locks(&[name], op)
    }

    fn with_name_locks<T, F>(&self, names: &[&str], op: F) -> Result<T>
    where
        F: FnOnce() -> Result<T>,
    {
        let mut names = names.to_vec();
        names.sort_unstable();
        names.dedup();
        let locks = names
            .into_iter()
            .map(|name| self.lock_for_name(name))
            .collect::<Result<Vec<_>>>()?;
        let _guards = locks.iter().map(lock_name).collect::<Result<Vec<_>>>()?;
        op()
    }

    fn lock_for_name(&self, name: &str) -> Result<Arc<Mutex<()>>> {
        if let Some(lock) = self
            .name_locks
            .read()
            .map_err(|e| Error::agent("runtime name locks", e.to_string()))?
            .get(name)
            .cloned()
        {
            return Ok(lock);
        }

        let mut locks = self
            .name_locks
            .write()
            .map_err(|e| Error::agent("runtime name locks", e.to_string()))?;
        Ok(locks
            .entry(name.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone())
    }

    fn remove_name_lock(&self, name: &str) -> Result<()> {
        let mut locks = self
            .name_locks
            .write()
            .map_err(|e| Error::agent("runtime name locks", e.to_string()))?;
        locks.remove(name);
        Ok(())
    }
}

fn lock_name(lock: &Arc<Mutex<()>>) -> Result<MutexGuard<'_, ()>> {
    lock.lock()
        .map_err(|e| Error::agent("runtime name lock", e.to_string()))
}

/// Run the smolvm binary the embedder bundles (see
/// [`crate::embedded::bundle::boot_binary`]) with `args`, for the operations
/// that live in the CLI. Fails, with the CLI's own message, when it does.
fn run_bundled_cli(args: &[&std::ffi::OsStr]) -> Result<()> {
    run_bundled_cli_with_stdin(args, &[])
}

/// Run the bundled CLI with `input` on its stdin (none when empty).
fn run_bundled_cli_with_stdin(args: &[&std::ffi::OsStr], input: &[u8]) -> Result<()> {
    let exe = super::bundle::boot_binary().ok_or_else(|| {
        Error::config(
            "smolvm binary",
            "this needs the smolvm binary; the SDK bundles it, or set SMOLVM_BOOT_BINARY",
        )
    })?;
    let mut command = std::process::Command::new(&exe);
    command
        .args(args)
        .stdin(if input.is_empty() {
            std::process::Stdio::null()
        } else {
            std::process::Stdio::piped()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(lib_dir) = super::bundle::lib_dir() {
        command.env(crate::data::consts::ENV_SMOLVM_LIB_DIR, lib_dir);
    }
    let mut child = command
        .spawn()
        .map_err(|e| Error::agent("run smolvm", format!("{}: {e}", exe.display())))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        // A CLI that exits before reading reports why on stderr below.
        let _ = stdin.write_all(input);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| Error::agent("run smolvm", format!("{}: {e}", exe.display())))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason = stderr
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("exited without a message")
        .trim()
        .trim_start_matches("Error: ")
        .to_string();
    let operation = args
        .iter()
        .take(2)
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    Err(Error::agent(operation, reason))
}

fn lock_handle(handle: &SharedHandle) -> Result<MutexGuard<'_, VmHandle>> {
    handle
        .lock()
        .map_err(|e| Error::agent("runtime handle", e.to_string()))
}

/// A command's environment, working directory and user completed from the
/// machine: its env under its credential placeholders under the caller's,
/// and its workdir and user unless the caller named one. The user is the one
/// the machine was made to run as; only an image machine has a per-command
/// user, so only there is it filled in.
fn layered_command_context(
    record: &crate::config::VmRecord,
    caller_env: Vec<(String, String)>,
    caller_workdir: Option<String>,
    caller_user: Option<String>,
) -> (Vec<(String, String)>, Option<String>, Option<String>) {
    let mut env = record.env.clone();
    crate::util::layer_env(&mut env, control::credential_env(record));
    crate::util::layer_env(&mut env, caller_env);
    let workdir = caller_workdir.or_else(|| record.workdir.clone());
    let user = match (caller_user, record.image.is_some()) {
        (Some(user), _) => Some(user),
        (None, true) => record.user.clone(),
        (None, false) => None,
    };
    (env, workdir, user)
}

/// Return the process-local embedded runtime singleton.
pub fn runtime() -> Result<Arc<EmbeddedRuntime>> {
    static RUNTIME: OnceLock<Arc<EmbeddedRuntime>> = OnceLock::new();

    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime.clone());
    }

    let runtime = Arc::new(EmbeddedRuntime::new()?);
    match RUNTIME.set(runtime.clone()) {
        Ok(()) => Ok(runtime),
        Err(_) => Ok(RUNTIME
            .get()
            .expect("runtime initialized by competing thread")
            .clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "cuda-device", target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn cuda_snapshot_guard_requires_explicit_matching_grant() {
        let mut vm = crate::config::VmRecord::new("gpu".into(), 2, 2048, vec![], vec![], false);
        let grant = |bundle: &str, gib| ResumeOptions {
            nvidia: Some((bundle.into(), gib)),
            ..Default::default()
        };
        let options = grant("/bundle", 2);
        assert!(options.validate_for_record(&vm).is_err());
        vm.cuda_vram_limit_mib = Some(2048);
        vm.mounts
            .push(("/bundle/guest".into(), "/opt/smolvm-nvidia".into(), true));
        assert!(ResumeOptions::default().validate_for_record(&vm).is_err());
        assert!(grant("/other", 2).validate_for_record(&vm).is_err());
        assert!(grant("/bundle", 4).validate_for_record(&vm).is_err());
        options.validate_for_record(&vm).unwrap();
        vm.mounts[0].2 = false;
        assert!(options.validate_for_record(&vm).is_err());
        vm.mounts[0].2 = true;
        vm.mounts.push(vm.mounts[0].clone());
        assert!(options.validate_for_record(&vm).is_err());
    }

    #[test]
    fn resume_rejects_invalid_interception_before_changing_saved_execution() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("saved.smolcheckpoint");
        std::fs::write(&artifact, b"saved execution sentinel").unwrap();
        let db = test_db();
        let name = format!("resume-required-{}", std::process::id());
        let mut record = crate::config::VmRecord::new(name.clone(), 1, 512, vec![], vec![], true);
        record.state = RecordState::Paused;
        record.paused_checkpoint = Some(artifact.clone());
        record.external_interceptor_required = true;
        record.mediated_egress_required = true;
        db.insert_vm(&name, &record).unwrap();
        let before = serde_json::to_value(db.get_vm(&name).unwrap().unwrap()).unwrap();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        let endpoint =
            super::super::interceptor_endpoint("127.0.0.1:43123", &"a5".repeat(32)).unwrap();
        for options in [
            ResumeOptions::default(),
            ResumeOptions {
                external_interceptor: Some(endpoint),
                ..Default::default()
            },
            ResumeOptions {
                external_interceptor: Some(smolvm_protocol::InterceptEndpoint {
                    addr: "192.0.2.1:43123".parse().unwrap(),
                    ..endpoint
                }),
                mediated_egress: true,
                ..Default::default()
            },
            ResumeOptions {
                external_interceptor: Some(smolvm_protocol::InterceptEndpoint {
                    token: [0; 32],
                    ..endpoint
                }),
                mediated_egress: true,
                ..Default::default()
            },
        ] {
            assert!(matches!(
                runtime.resume_machine_with(&name, options),
                Err(Error::Config { .. })
            ));
            assert_eq!(
                serde_json::to_value(db.get_vm(&name).unwrap().unwrap()).unwrap(),
                before
            );
            assert_eq!(
                std::fs::read(&artifact).unwrap(),
                b"saved execution sentinel"
            );
        }
        assert!(matches!(
            runtime.resume_machine_detached(&name),
            Err(Error::Config { .. })
        ));
    }

    #[test]
    fn embedded_resize_validates_targets_before_machine_access() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        for spec in [
            ResizeSpec::default(),
            ResizeSpec {
                cpus: Some(0),
                ..Default::default()
            },
            ResizeSpec {
                memory_mib: Some(0),
                ..Default::default()
            },
            ResizeSpec {
                storage_gib: Some(0),
                ..Default::default()
            },
            ResizeSpec {
                overlay_gib: Some(0),
                ..Default::default()
            },
            ResizeSpec {
                cpus: Some(4),
                memory_mib: Some(2048),
                ..Default::default()
            },
            ResizeSpec {
                cpus: Some(4),
                storage_gib: Some(8),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                runtime.resize_machine("absent", spec),
                Err(Error::Config { .. })
            ));
        }
        assert!(ResizeSpec {
            storage_gib: Some(8),
            overlay_gib: Some(4),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(runtime.db.pending_resize_names().unwrap().is_empty());
        assert!(runtime.name_locks.read().unwrap().is_empty());
    }

    fn test_db() -> SmolvmDb {
        static NEXT_DB: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_DB.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "smolvm-embedded-runtime-{}-{unique}-{sequence}.db",
            std::process::id(),
        ));
        SmolvmDb::open_at(&path).unwrap()
    }

    fn test_spec(name: &str, persistent: bool) -> MachineSpec {
        MachineSpec {
            name: name.to_string(),
            mounts: Vec::new(),
            ports: Vec::new(),
            resources: crate::agent::VmResources::default(),
            image: None,
            persistent,
            // Spread the rest so a new spec field does not break the fixtures.
            ..MachineSpec::default()
        }
    }

    #[test]
    fn credential_values_must_name_a_binding_of_an_existing_machine() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let one = |binding: &str| {
            std::collections::BTreeMap::from([(binding.to_string(), "secret".to_string())])
        };
        assert!(runtime
            .supply_credential_values("absent", one("github"))
            .is_err());
        let mut spec = test_spec("bound", true);
        spec.allowed_hosts = vec!["github.com".into()];
        runtime
            .create_machine_with_credentials(
                spec,
                Vec::new(),
                None,
                None,
                crate::credentials::CredentialPolicy {
                    credentials: vec![crate::credentials::parse_credential_flag(
                        "github=GH_TOKEN@github.com",
                    )
                    .unwrap()],
                },
            )
            .unwrap();
        let refused = runtime
            .supply_credential_values("bound", one("notion"))
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("no credential binding 'notion'"),
            "{refused}"
        );
        // A stopped machine holds the value for its next boot.
        runtime
            .supply_credential_values("bound", one("github"))
            .unwrap();
        crate::credentials::forget_values("bound");
    }

    #[test]
    fn credential_bindings_change_on_a_stopped_machine_and_keep_held_values() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let policy = |flags: &[&str]| crate::credentials::CredentialPolicy {
            credentials: flags
                .iter()
                .map(|f| crate::credentials::parse_credential_flag(f).unwrap())
                .collect(),
        };
        let one = |binding: &str, value: &str| {
            std::collections::BTreeMap::from([(binding.to_string(), value.to_string())])
        };
        let mut spec = test_spec("rebind", true);
        spec.allowed_hosts = vec!["github.com".into(), "api.notion.com".into()];
        runtime
            .create_machine_with_credentials(
                spec,
                Vec::new(),
                None,
                None,
                policy(&["github=GH_TOKEN@github.com"]),
            )
            .unwrap();
        runtime
            .supply_credential_values("rebind", one("github", "gh"))
            .unwrap();

        let refused = runtime
            .set_credential_bindings(
                "rebind",
                policy(&["notion=NOTION_TOKEN@api.notion.com"]),
                one("github", "gh2"),
            )
            .err()
            .unwrap()
            .to_string();
        assert!(refused.contains("no binding 'github'"), "{refused}");
        let unchanged = control::get_record(&runtime.db, "rebind").unwrap();
        assert_eq!(unchanged.credential_policy.unwrap().credentials.len(), 1);

        let set = runtime
            .set_credential_bindings(
                "rebind",
                policy(&[
                    "github=GH_TOKEN@github.com",
                    "notion=NOTION_TOKEN@api.notion.com",
                ]),
                one("notion", "nt"),
            )
            .unwrap();
        assert!(!set.live && !set.at_next_start);
        let names: Vec<_> = set
            .record
            .credential_policy
            .unwrap()
            .credentials
            .into_iter()
            .map(|b| b.name)
            .collect();
        assert_eq!(names, ["github", "notion"]);
        let record = control::get_record(&runtime.db, "rebind").unwrap();
        let held = crate::credentials::retain_and_supply_values(
            "rebind",
            &record,
            &["github", "notion"],
            Default::default(),
        );
        assert_eq!(held.get("github").map(|v| v.as_str()), Some("gh"));
        assert_eq!(held.get("notion").map(|v| v.as_str()), Some("nt"));

        // Removing a binding drops its held value.
        runtime
            .set_credential_bindings(
                "rebind",
                policy(&["notion=NOTION_TOKEN@api.notion.com"]),
                Default::default(),
            )
            .unwrap();
        let held = crate::credentials::retain_and_supply_values(
            "rebind",
            &record,
            &["github", "notion"],
            Default::default(),
        );
        assert!(!held.contains_key("github"));
        crate::credentials::forget_values("rebind");
    }

    #[test]
    fn saved_execution_cannot_be_started_or_accessed_as_a_fresh_machine() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("saved", true)).unwrap();
        db.update_vm_durable("saved", |r| {
            r.state = RecordState::Paused;
            r.paused_checkpoint = Some("missing.smolcheckpoint".into());
        })
        .unwrap();
        assert_eq!(runtime.state("saved"), "paused");
        assert!(!runtime.is_running("saved"));
        assert!(runtime.start_machine("saved").is_err());
        assert!(runtime.connect_or_start_machine("saved").is_err());
        assert!(runtime.started_handle("saved").is_err());
        assert!(runtime.pause_machine("saved").is_err());
        assert!(db
            .get_vm("saved")
            .unwrap()
            .unwrap()
            .paused_checkpoint
            .is_some());
    }

    // A claim that an earlier failed pause left on a running machine must not
    // refuse the next pause: on 2026-12-17 one did, for thirty hours.
    #[test]
    fn a_pause_is_not_refused_by_the_claim_of_an_earlier_failed_one() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("wedged", true)).unwrap();
        db.update_vm("wedged", |record| record.state = RecordState::Running)
            .unwrap();
        db.claim_pause_operation("wedged", "failed-earlier", true)
            .unwrap();

        // No VMM runs in this test, so the pause itself cannot succeed; what
        // matters is that it is no longer refused as a second pause.
        let error = runtime
            .pause_machine_with_operation("wedged", "next-pause")
            .unwrap_err()
            .to_string();
        assert!(
            !error.contains("another pause operation is pending"),
            "{error}"
        );
        assert!(!db
            .pause_operation_is_active("wedged", "failed-earlier")
            .unwrap());
    }

    // SetEnv replaces the machine's environment and the next exec sees it,
    // as the CLI's `machine update --env` does.
    #[test]
    fn set_machine_env_replaces_what_commands_start_with() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("env", true)).unwrap();
        runtime
            .set_machine_env("env", vec![("A".into(), "1".into())])
            .unwrap();
        let options = runtime
            .with_machine_context("env", ExecOptions::default())
            .unwrap();
        assert_eq!(options.env, vec![("A".to_string(), "1".to_string())]);

        // A replacement, not a merge; an empty name is refused.
        runtime
            .set_machine_env("env", vec![("B".into(), "2".into())])
            .unwrap();
        let options = runtime
            .with_machine_context("env", ExecOptions::default())
            .unwrap();
        assert_eq!(options.env, vec![("B".to_string(), "2".to_string())]);
        for (key, value) in [("", "x"), ("A=B", "x"), ("A\0", "x"), ("A", "x\0y")] {
            assert!(
                runtime
                    .set_machine_env("env", vec![(key.into(), value.into())])
                    .is_err(),
                "{key:?}={value:?} should be refused"
            );
        }
        // A refused set leaves the environment as it was.
        let options = runtime
            .with_machine_context("env", ExecOptions::default())
            .unwrap();
        assert_eq!(options.env, vec![("B".to_string(), "2".to_string())]);
        assert!(runtime.set_machine_env("absent", Vec::new()).is_err());
    }

    // SetLabels sets, replaces and removes, whatever the machine's state.
    #[test]
    fn set_machine_labels_sets_and_removes() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("labels", true)).unwrap();
        let set = |entries: &[(&str, Option<&str>)]| {
            entries
                .iter()
                .map(|(k, v)| (k.to_string(), v.map(|value| value.to_string())))
                .collect()
        };
        runtime
            .set_machine_labels(
                "labels",
                set(&[("owner", Some("app")), ("role", Some("web"))]),
            )
            .unwrap();
        let record = control::get_record(&runtime.db, "labels").unwrap();
        assert_eq!(
            record.labels,
            std::collections::BTreeMap::from([
                ("owner".to_string(), "app".to_string()),
                ("role".to_string(), "web".to_string()),
            ])
        );

        // One call removes a key and replaces another's value.
        runtime
            .set_machine_labels("labels", set(&[("role", None), ("owner", Some("cli"))]))
            .unwrap();
        let record = control::get_record(&runtime.db, "labels").unwrap();
        assert_eq!(
            record.labels,
            std::collections::BTreeMap::from([("owner".to_string(), "cli".to_string())])
        );
        assert!(runtime
            .set_machine_labels("absent", set(&[("x", Some("y"))]))
            .is_err());
        assert!(runtime
            .set_machine_labels("labels", set(&[("", Some("y"))]))
            .is_err());
    }

    // The workload and console logs are read from the machine's directory,
    // never through a link left at the log's name.
    #[cfg(unix)]
    #[test]
    fn machine_logs_are_read_without_following_links() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("logs", true)).unwrap();

        // No log yet: an empty read, not an error.
        assert!(runtime.workload_log("logs", None).unwrap().is_empty());
        assert!(runtime.console_log("logs", None).unwrap().is_empty());

        let dir = crate::agent::vm_data_dir("logs");
        std::fs::create_dir_all(&dir).unwrap();
        let _cleaned = defer_remove(&dir);
        std::fs::write(dir.join("secret"), b"ROOT-ONLY\n").unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("workload.log")).unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("agent-console.log")).unwrap();
        assert!(runtime.workload_log("logs", None).is_err());
        assert!(runtime.workload_log("logs", Some(5)).is_err());
        assert!(runtime.console_log("logs", None).is_err());
        assert!(runtime.console_log("logs", Some(5)).is_err());
    }

    /// Remove `dir` when the guard this returns is dropped, so a test that
    /// made the directory cleans up however it ends.
    #[cfg(unix)]
    fn defer_remove(dir: &std::path::Path) -> impl Drop {
        struct Remove(std::path::PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        Remove(dir.to_path_buf())
    }

    // A command started through the embedded runtime sees what an exec through
    // the CLI or the API sees: the machine's env and workdir, with the caller's
    // own settings winning.
    #[test]
    fn an_exec_gets_the_machine_env_and_workdir_under_the_callers() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("ctx", true)).unwrap();
        db.update_vm_durable("ctx", |r| {
            r.env = vec![("A".into(), "1".into()), ("B".into(), "machine".into())];
            r.workdir = Some("/srv".into());
        })
        .unwrap();

        let options = runtime
            .with_machine_context(
                "ctx",
                ExecOptions {
                    env: vec![("B".into(), "caller".into())],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            options.env.contains(&("A".into(), "1".into())),
            "{:?}",
            options.env
        );
        assert_eq!(
            options
                .env
                .iter()
                .filter(|(name, _)| name == "B")
                .collect::<Vec<_>>(),
            vec![&("B".to_string(), "caller".to_string())],
            "the caller's value wins and appears once"
        );
        assert_eq!(options.workdir.as_deref(), Some("/srv"));

        let options = runtime
            .with_machine_context(
                "ctx",
                ExecOptions {
                    workdir: Some("/tmp".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(options.workdir.as_deref(), Some("/tmp"));
    }

    // A machine made to run as a user runs its commands as that user, as an
    // exec through the CLI does, unless the caller names another: a command
    // through an SDK ran as root in a machine made with `user = "1000:1000"`.
    #[test]
    fn an_exec_runs_as_the_machines_user_unless_the_caller_names_one() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime.create_machine(test_spec("as-user", true)).unwrap();
        db.update_vm_durable("as-user", |r| {
            r.image = Some("alpine:3.20".into());
            r.user = Some("1000:1000".into());
        })
        .unwrap();
        let as_machine = runtime
            .with_machine_context("as-user", ExecOptions::default())
            .unwrap();
        assert_eq!(as_machine.user.as_deref(), Some("1000:1000"));
        let as_caller = runtime
            .with_machine_context(
                "as-user",
                ExecOptions {
                    user: Some("0".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(as_caller.user.as_deref(), Some("0"), "the caller's wins");

        // no user recorded: nothing is made up
        db.update_vm_durable("as-user", |r| r.user = None).unwrap();
        let none = runtime
            .with_machine_context("as-user", ExecOptions::default())
            .unwrap();
        assert_eq!(none.user, None);

        // a bare VM has no per-command user: its commands are not turned into
        // ones it refuses
        db.update_vm_durable("as-user", |r| {
            r.image = None;
            r.user = Some("1000:1000".into());
        })
        .unwrap();
        let bare = runtime
            .with_machine_context("as-user", ExecOptions::default())
            .unwrap();
        assert_eq!(bare.user, None);
    }

    #[test]
    fn set_ports_on_a_stopped_machine_saves_tcp_and_udp_and_refuses_duplicates() {
        use crate::data::network::{PortMapping, PortProtocol};
        let runtime = EmbeddedRuntime::with_db(test_db());
        let record =
            crate::config::VmRecord::new("ports-stopped".into(), 1, 512, vec![], vec![], false);
        runtime.db.insert_vm("ports-stopped", &record).unwrap();
        runtime
            .set_ports(
                "ports-stopped",
                &[
                    PortMapping::new(18080, 3000),
                    PortMapping::with_protocol(17777, 7777, PortProtocol::Udp),
                ],
            )
            .unwrap();
        let saved = runtime.machine_record("ports-stopped").unwrap().unwrap();
        assert_eq!(saved.ports, vec![(18080, 3000)]);
        assert_eq!(saved.udp_ports, vec![(17777, 7777)]);

        let err = runtime
            .set_ports(
                "ports-stopped",
                &[PortMapping::new(18080, 3000), PortMapping::new(18080, 3001)],
            )
            .unwrap_err();
        assert!(err.to_string().contains("18080"), "{err}");
        let unchanged = runtime.machine_record("ports-stopped").unwrap().unwrap();
        assert_eq!(
            unchanged.ports,
            vec![(18080, 3000)],
            "a refused set changes nothing"
        );

        runtime.set_ports("ports-stopped", &[]).unwrap();
        let cleared = runtime.machine_record("ports-stopped").unwrap().unwrap();
        assert!(cleared.ports.is_empty() && cleared.udp_ports.is_empty());
        assert!(runtime.set_ports("no-such-machine", &[]).is_err());
    }

    #[test]
    fn remove_name_lock_removes_entry() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        runtime.lock_for_name("runtime-remove-lock").unwrap();

        runtime.remove_name_lock("runtime-remove-lock").unwrap();

        assert!(runtime
            .name_locks
            .read()
            .expect("name locks should not be poisoned")
            .is_empty());
    }

    #[test]
    fn remove_name_lock_ignores_missing_entry() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        runtime.remove_name_lock("runtime-missing-lock").unwrap();

        assert!(runtime
            .name_locks
            .read()
            .expect("name locks should not be poisoned")
            .is_empty());
    }

    #[test]
    fn runtime_rejects_duplicate_create() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        runtime
            .create_machine(test_spec("runtime-duplicate", false))
            .unwrap();

        let err = runtime
            .create_machine(test_spec("runtime-duplicate", false))
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Agent {
                kind: crate::error::AgentErrorKind::Conflict,
                ..
            }
        ));
    }

    #[test]
    fn runtime_state_defaults_to_stopped_for_created_record() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        runtime
            .create_machine(test_spec("runtime-state", true))
            .unwrap();

        assert_eq!(runtime.state("runtime-state"), "stopped");
        assert!(!runtime.is_running("runtime-state"));
        assert_eq!(runtime.pid("runtime-state"), None);
    }

    #[test]
    fn list_machines_returns_every_record_by_name_with_its_labels() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let mut mine = test_spec("list-b", true);
        mine.labels.insert("owner".into(), "hostd".into());
        mine.detached = true;
        runtime.create_machine(mine).unwrap();
        runtime.create_machine(test_spec("list-a", false)).unwrap();

        let listed = runtime.list_machines().unwrap();
        assert_eq!(
            listed.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["list-a", "list-b"]
        );
        let (a, b) = (&listed[0], &listed[1]);
        assert!(a.ephemeral && a.labels.is_empty() && !a.detached);
        assert!(!b.ephemeral && b.detached);
        assert_eq!(b.labels.get("owner").map(String::as_str), Some("hostd"));
        assert_eq!(runtime.state("list-b"), "stopped");
    }

    #[test]
    fn reconnect_never_restarts_a_frozen_fork_base() {
        let db = test_db();
        let mut record = test_spec("frozen-checkpoint", true).to_record().unwrap();
        record.state = crate::config::RecordState::Frozen;
        db.insert_vm_if_not_exists("frozen-checkpoint", &record)
            .unwrap();
        let runtime = EmbeddedRuntime::with_db(db.clone());

        runtime
            .connect_or_start_machine("frozen-checkpoint")
            .unwrap();

        assert_eq!(
            db.get_vm("frozen-checkpoint").unwrap().unwrap().state,
            crate::config::RecordState::Frozen
        );
        assert!(runtime.registry.read().unwrap().is_empty());
    }

    #[test]
    fn an_image_machine_targets_its_own_overlay() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let mut spec = test_spec("runtime-image", true);
        spec.image = Some("example/image:latest".to_string());
        runtime.create_machine(spec).unwrap();

        assert_eq!(
            runtime.machine_target("runtime-image").unwrap(),
            WorkloadTarget::Container {
                image: "example/image:latest".to_string(),
                overlay_id: "runtime-image".to_string()
            }
        );
    }

    #[test]
    fn a_clone_targets_its_golden_overlay() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let mut record = test_spec("runtime-clone", true).to_record().unwrap();
        record.image = Some("example/image:latest".to_string());
        record.golden = Some("runtime-golden".to_string());
        runtime.db.insert_vm("runtime-clone", &record).unwrap();

        assert_eq!(
            runtime.machine_target("runtime-clone").unwrap(),
            WorkloadTarget::Container {
                image: "example/image:latest".to_string(),
                overlay_id: "runtime-golden".to_string()
            }
        );
    }

    #[test]
    fn machine_target_fails_closed_for_missing_records() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        assert!(matches!(
            runtime.machine_target("missing"),
            Err(crate::Error::VmNotFound { .. })
        ));
    }

    #[test]
    fn host_port_reads_the_persisted_mapping() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        let mut spec = test_spec("runtime-ports", true);
        spec.ports = vec![crate::data::network::PortMapping::new(49152, 3000)];
        runtime.create_machine(spec).unwrap();

        assert_eq!(
            runtime.host_port("runtime-ports", 3000).unwrap(),
            Some(49152)
        );
        assert_eq!(runtime.host_port("runtime-ports", 9222).unwrap(), None);
    }

    #[test]
    fn delete_machine_removes_name_lock_entry() {
        let runtime = EmbeddedRuntime::with_db(test_db());
        runtime
            .create_machine(test_spec("runtime-delete-lock", true))
            .unwrap();

        assert!(runtime
            .name_locks
            .read()
            .expect("name locks should not be poisoned")
            .contains_key("runtime-delete-lock"));

        runtime.delete_machine("runtime-delete-lock").unwrap();

        assert!(!runtime
            .name_locks
            .read()
            .expect("name locks should not be poisoned")
            .contains_key("runtime-delete-lock"));
    }

    #[test]
    fn delete_already_stopped_staged_machine_does_not_reconnect() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        let mut record = test_spec("delete-stopped-staged", true)
            .to_record()
            .unwrap();
        record.state = crate::config::RecordState::Stopped;
        record.staged_mounts = vec![(0, "/host/work".into(), "/work".into())];
        db.insert_vm("delete-stopped-staged", &record).unwrap();

        runtime.delete_machine("delete-stopped-staged").unwrap();
        assert!(db.get_vm("delete-stopped-staged").unwrap().is_none());
    }

    #[test]
    fn delete_machine_refuses_a_live_fork_parent_before_teardown() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime
            .create_machine(test_spec("delete-parent", true))
            .unwrap();
        let mut child = test_spec("delete-child", true).to_record().unwrap();
        child.golden = Some("delete-parent".to_string());
        db.insert_vm("delete-child", &child).unwrap();

        let error = runtime.delete_machine("delete-parent").unwrap_err();
        assert!(error.to_string().contains("dependent fork"));
        assert!(db.get_vm("delete-parent").unwrap().is_some());
        assert!(db.get_vm("delete-child").unwrap().is_some());
    }

    #[test]
    fn stop_machine_refuses_a_live_fork_parent_before_teardown() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        runtime
            .create_machine(test_spec("stop-parent", true))
            .unwrap();
        let mut child = test_spec("stop-child", true).to_record().unwrap();
        child.golden = Some("stop-parent".to_string());
        db.insert_vm("stop-child", &child).unwrap();

        let error = runtime.stop_machine("stop-parent").unwrap_err();
        assert!(error.to_string().contains("dependent fork"));
        assert!(db.get_vm("stop-parent").unwrap().is_some());
        assert!(db.get_vm("stop-child").unwrap().is_some());
    }

    #[test]
    fn delete_machine_reaps_a_frozen_checkpoint_without_guest_shutdown() {
        let db = test_db();
        let runtime = EmbeddedRuntime::with_db(db.clone());
        let mut record = test_spec("delete-frozen", true).to_record().unwrap();
        record.state = crate::config::RecordState::Frozen;
        db.insert_vm("delete-frozen", &record).unwrap();

        runtime.delete_machine("delete-frozen").unwrap();
        assert!(db.get_vm("delete-frozen").unwrap().is_none());
    }
}

#[cfg(test)]
#[path = "runtime_stop_tests.rs"]
mod stop_tests;

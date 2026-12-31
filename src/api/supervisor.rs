//! Machine supervisor for health monitoring and restart policies.
//!
//! The supervisor runs as a background task that periodically checks machine health
//! and automatically restarts machines based on their restart policies.

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

use crate::api::state::ApiState;
use crate::config::{RecordState, VmRecord};

/// Interval between health checks.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum delay between restart attempts.
const MIN_RESTART_DELAY: Duration = Duration::from_secs(1);

/// Outcome of [`Supervisor::restart_timing`] for a dead, restart-eligible machine.
#[derive(Debug, PartialEq, Eq)]
enum RestartTiming {
    /// Restart now (fast-path backoff, or the armed time has arrived).
    Fire,
    /// Just armed the backoff timer this tick; do not restart yet.
    Armed,
    /// Timer armed on an earlier tick and not yet due; keep waiting.
    Waiting,
}

/// Machine supervisor for health monitoring and automatic restarts.
pub struct Supervisor {
    state: Arc<ApiState>,
    shutdown_rx: watch::Receiver<bool>,
    /// Per-machine instant at which a scheduled restart becomes due. Lets the
    /// supervisor honor restart backoff WITHOUT sleeping inside the shared
    /// health-check loop: a crash-looping machine with a long exponential
    /// backoff must not stall every other machine's liveness check, gauge
    /// reconcile, and log rotation. The supervisor is the single task that owns
    /// the loop, so a plain map needs no synchronization. Entries are cleared
    /// when a machine is alive again, its restart fires, or its policy stops it.
    next_restart_at: std::collections::HashMap<String, tokio::time::Instant>,
    restart_observations: std::collections::HashMap<String, VmRecord>,
    /// Restarts in flight, by machine. Each runs as its own task and the
    /// health-check loop never awaits one: how long a boot takes to become
    /// ready, and whether it ever does, is up to the guest, so waiting for it
    /// here would let one machine hold up every other machine's check and
    /// restart and the runtime heartbeat. A machine is skipped until its task
    /// has been reaped, which also keeps a later tick from queueing a second
    /// restart before the task has taken the lifecycle lock.
    restarting: std::collections::HashMap<String, tokio::task::JoinHandle<crate::Result<()>>>,
}

impl Supervisor {
    /// Create a new supervisor.
    pub fn new(state: Arc<ApiState>, shutdown_rx: watch::Receiver<bool>) -> Self {
        Self {
            state,
            shutdown_rx,
            next_restart_at: std::collections::HashMap::new(),
            restart_observations: std::collections::HashMap::new(),
            restarting: std::collections::HashMap::new(),
        }
    }

    /// Run the supervisor loop.
    ///
    /// This method blocks until shutdown is signaled.
    pub async fn run(mut self) {
        let mut ticker = tokio::time::interval(CHECK_INTERVAL);
        // Don't catch up on missed ticks
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        tracing::info!("supervisor started");

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    // The tick firing proves the main runtime's timer wheel is
                    // still being driven — record it so the loopback `/capacity`
                    // door (on its own runtime) can report the node stalled if
                    // these ever stop. Bump BEFORE the work below so a slow
                    // health check doesn't itself register as a stall.
                    self.state.beat_runtime_heartbeat();
                    // Reap exited VM boot subprocesses (selective, per registered
                    // PID) BEFORE the health check, so a just-crashed VM's zombie
                    // is gone and `is_alive` reports it crashed this same tick.
                    crate::process::reap_vm_children();
                    self.check_all_machines().await;
                }
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        tracing::info!("supervisor shutting down");
                        break;
                    }
                }
            }
        }

        // A restart already under way still finishes before the caller goes on
        // to detach or drain the machines, as it did while this loop awaited
        // it. The caller bounds how long it waits for that.
        for (name, restart) in self.restarting.drain() {
            Self::log_restart_outcome(&name, restart.await);
        }
    }

    /// Check all machines and restart any that need it.
    async fn check_all_machines(&mut self) {
        self.reap_restarts().await;
        if let Err(error) = self.state.discover_persisted_machines().await {
            tracing::warn!(%error, "failed to discover machines");
        }
        let machine_names = self.state.list_machine_names();

        // Drop schedule entries for machines that no longer exist so the map
        // can't grow without bound across deletes.
        self.next_restart_at
            .retain(|name, _| machine_names.iter().any(|n| n == name));
        self.restart_observations
            .retain(|name, _| machine_names.iter().any(|n| n == name));

        for name in machine_names {
            if let Err(e) = self.check_machine(&name).await {
                tracing::warn!(machine = %name, error = %e, "failed to check machine");
            }
        }

        // Reconcile the running gauge with actual state (handles crashed VMs
        // that never went through stop(), preventing gauge drift).
        let (total, running) = self.state.machine_counts();
        metrics::gauge!("smolvm_machines_running").set(running as f64);
        metrics::gauge!("smolvm_machines_total").set(total as f64);

        // Also rotate logs for all machines
        self.rotate_logs_if_needed().await;
    }

    /// Check one reviewed execution; all later writes must still match it.
    async fn check_machine(&mut self, name: &str) -> crate::Result<()> {
        // A queued restart owns the machine until it has finished.
        if self.restarting.contains_key(name) {
            return Ok(());
        }
        let _admission = self.state.db().admit_machine_mutation(name)?;
        let lifecycle = self.state.lifecycle_lock(name);
        let Ok(guard) = lifecycle.try_lock() else {
            return Ok(());
        };
        if self.state.forget_deleted_machine(name)? {
            self.forget_schedule(name);
            return Ok(());
        }
        let Some(mut record) = self.state.db().get_vm(name)? else {
            self.forget_schedule(name);
            return Ok(());
        };
        if crate::api::state::externally_supervised(&record) || record.state == RecordState::Created
        {
            self.forget_schedule(name);
            return Ok(());
        }
        if self.state.is_machine_alive(name)
            || record.is_process_alive()
            || record.paused_checkpoint.is_some()
            || matches!(
                record.state,
                RecordState::Paused | RecordState::Pausing | RecordState::Frozen
            )
        {
            self.forget_schedule(name);
            return Ok(());
        }

        if let Some(pid) = record.pid {
            // Never reap a different process that has reused this numeric PID.
            let reused = crate::process::process_start_time(pid)
                .is_some_and(|start| record.pid_start_time != Some(start));
            if pid > 0 && !reused {
                if let Some(exit_code) = crate::process::try_wait(pid) {
                    record = self.state.publish_supervisor_exit(&record, exit_code)?;
                }
            }
        }
        // No new wait status is not an exit code: retain a status collected on
        // an earlier tick instead of erasing it while a backoff is pending.
        if !record.restart.should_restart(record.last_exit_code) {
            self.forget_schedule(name);
            if record.state != RecordState::Stopped || record.pid.is_some() {
                self.state.publish_supervisor_stopped(&record)?;
            }
            return Ok(());
        }
        match self.restart_timing_for_record(&record, tokio::time::Instant::now()) {
            RestartTiming::Waiting => return Ok(()),
            RestartTiming::Armed => {
                tracing::info!(machine = %name, restart_count = record.restart.restart_count,
                    backoff_secs = record.restart.backoff_duration().as_secs(),
                    "machine dead, scheduling restart");
                return Ok(());
            }
            RestartTiming::Fire => {}
        }
        drop(guard);
        // The queued task reviews this same observation after acquiring its
        // locks, then consumes a retry immediately before attempting launch.
        self.restart_machine(record);
        Ok(())
    }

    fn forget_schedule(&mut self, name: &str) {
        self.next_restart_at.remove(name);
        self.restart_observations.remove(name);
    }

    fn restart_timing_for_record(
        &mut self,
        record: &VmRecord,
        now: tokio::time::Instant,
    ) -> RestartTiming {
        if !self
            .restart_observations
            .get(&record.name)
            .is_some_and(|prior| crate::api::state::same_observation(prior, record))
        {
            self.forget_schedule(&record.name);
            self.restart_observations
                .insert(record.name.clone(), record.clone());
        }
        let timing = Self::restart_timing(
            &mut self.next_restart_at,
            &record.name,
            record.restart.backoff_duration(),
            now,
        );
        if timing == RestartTiming::Fire {
            self.restart_observations.remove(&record.name);
        }
        timing
    }

    /// Decide, for a dead machine that should restart, whether its restart fires
    /// on this tick — without ever sleeping. Mutates the schedule map in place:
    ///
    /// - backoff ≤ [`MIN_RESTART_DELAY`]: [`RestartTiming::Fire`] immediately
    ///   (the previous fast-path; nothing to schedule).
    /// - first dead tick with a longer backoff: arm `now + backoff` and return
    ///   [`RestartTiming::Armed`].
    /// - a later tick before the armed time: [`RestartTiming::Waiting`].
    /// - a tick at/after the armed time: clear the entry and [`RestartTiming::Fire`].
    ///
    /// Pulled out as a pure function (no `ApiState`) so the backoff scheduling is
    /// unit-testable; the live ticker's resolution bounds how promptly `Armed`
    /// transitions to `Fire`.
    fn restart_timing(
        schedule: &mut std::collections::HashMap<String, tokio::time::Instant>,
        name: &str,
        backoff: Duration,
        now: tokio::time::Instant,
    ) -> RestartTiming {
        if backoff <= MIN_RESTART_DELAY {
            schedule.remove(name);
            return RestartTiming::Fire;
        }
        match schedule.get(name).copied() {
            Some(due) if now < due => RestartTiming::Waiting,
            Some(_) => {
                schedule.remove(name);
                RestartTiming::Fire
            }
            None => {
                schedule.insert(name.to_string(), now + backoff);
                RestartTiming::Armed
            }
        }
    }

    /// Queue a restart of a machine. The attempt runs in its own task, which
    /// the caller must not await; [`Self::reap_restarts`] reports how it ended.
    fn restart_machine(&mut self, observed: VmRecord) {
        let state = self.state.clone();
        let name = observed.name.clone();
        let restart =
            tokio::spawn(async move { Self::restart_machine_owned(&state, observed).await });
        self.restarting.insert(name, restart);
    }

    /// Collect the restarts that have finished, without waiting for the rest.
    async fn reap_restarts(&mut self) {
        let finished: Vec<String> = self
            .restarting
            .iter()
            .filter(|(_, restart)| restart.is_finished())
            .map(|(name, _)| name.clone())
            .collect();
        for name in finished {
            if let Some(restart) = self.restarting.remove(&name) {
                Self::log_restart_outcome(&name, restart.await);
            }
        }
    }

    fn log_restart_outcome(name: &str, outcome: Result<crate::Result<()>, tokio::task::JoinError>) {
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(machine = %name, error = %e, "queued restart did not complete");
            }
            Err(e) => tracing::warn!(machine = %name, error = %e, "restart task failed"),
        }
    }

    async fn restart_machine_owned(state: &Arc<ApiState>, observed: VmRecord) -> crate::Result<()> {
        let name = observed.name.as_str();
        let _admission = state.db().admit_machine_mutation(name)?;
        // Hold the per-machine lifecycle lock across the acquire+mount+launch so a
        // concurrent user-initiated stop/delete cannot detach the macOS layers
        // volume out from under this restart (review finding #3). Acquired before
        // get_machine and the entry-mutex lock taken inside the spawn_blocking
        // below, keeping the lifecycle → entry lock order that start/stop/delete
        // also follow. If a user op holds it, this restart blocks until that op
        // completes (operations are bounded), then re-derives state from the DB.
        // Linux: the guarded mount is a no-op.
        let _guard = state.lock_lifecycle_to_start(name).await;
        let source = name.to_string();
        let _source_lock = tokio::task::spawn_blocking(move || {
            crate::agent::fork::lock_fork_source_to_start(&source)
        })
        .await
        .map_err(|error| crate::Error::agent("start operation lock", error.to_string()))??;

        // Re-check liveness now that we hold the lock. We may have queued this
        // restart while the machine was mid-boot (an API start or an earlier
        // restart held the lock); by the time we acquire it the boot may have
        // completed, so re-launching would kill+reboot a healthy machine and —
        // under concurrent boots — double the disk-prep load. If it's alive
        // again, there's nothing to restart.
        if state.is_machine_alive(name) {
            tracing::debug!(machine = %name, "machine came back alive before restart; skipping");
            return Ok(());
        }

        let entry = match state.get_machine(name) {
            Ok(entry) => entry,
            Err(_) => {
                tracing::warn!(machine = %name, "machine no longer exists, skipping restart");
                return Ok(());
            }
        };

        // Load the authoritative config from the database record rather than
        // the in-memory MachineEntry, which may have lost fields (e.g.,
        // network_backend, gpu_vram_mib) during the ResourceSpec round-trip.
        let record = match state.db().get_vm(name) {
            Ok(Some(r)) => r,
            Ok(None) => {
                tracing::warn!(machine = %name, "machine not found in database, skipping restart");
                return Ok(());
            }
            Err(e) => {
                tracing::warn!(machine = %name, error = %e, "failed to read machine record, skipping restart");
                return Ok(());
            }
        };

        if !crate::api::state::same_observation(&record, &observed) {
            return Err(crate::Error::agent_conflict(
                "restart machine",
                "machine execution or restart policy changed while restart was queued",
            ));
        }

        // A restart can have queued behind an explicit stop or pause. The
        // original scheduling decision is no longer authority to boot it.
        if record.restart.user_stopped
            || record.state == RecordState::Created
            || record.paused_checkpoint.is_some()
            || crate::api::state::externally_supervised(&record)
        {
            return Ok(());
        }

        // Never auto-restart a fork base: clones CoW-read its disks by path, so
        // relaunching it writable would corrupt them. Clones keep working
        // without the base process, so skipping is safe (and avoids thrashing,
        // since `prepare_for_launch` would refuse the launch anyway).
        match state.db().dependent_clones(name) {
            Ok(clones) if !clones.is_empty() => {
                tracing::warn!(
                    machine = %name,
                    clones = %clones.join(", "),
                    "not auto-restarting: machine is a fork base with live clones"
                );
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                return Err(e);
            }
        }

        if record.nested_virt.unwrap_or(false) && !state.nested_virt_allowed() {
            tracing::warn!(
                machine = %name,
                "not auto-restarting: nested virtualization is disabled on this server"
            );
            return Ok(());
        }

        let record = state.reserve_supervisor_retry(&record)?;
        let launch_record = record.clone();
        let mounts = record.host_mounts();
        let ports = record.port_mappings();
        let resources = record.vm_resources();

        // A machine that died before its checkpoint restore finished boots from
        // the checkpoint again, with the workload already in the restored RAM.
        let restoring_checkpoint =
            crate::portable_checkpoint::pending_dir(&crate::agent::vm_data_dir(name)).is_some();

        let entry_clone = entry.clone();
        let start_result = tokio::task::spawn_blocking(move || {
            let mut entry = entry_clone.lock();
            entry.manager = Arc::new(crate::agent::AgentManager::for_vm_record(&launch_record)?);
            let features = restart_features(&mut entry, &launch_record)?;
            entry
                .manager
                .ensure_running_via_subprocess(mounts, ports, resources, features)
                .map(|booted| (booted, entry.manager.pid_and_start_time()))
        })
        .await
        .map_err(|e| crate::Error::agent("ensure running", e.to_string()))?;

        match start_result {
            Ok((booted, execution)) => {
                state.publish_observed_start(&record, execution)?;
                tracing::info!(machine = %name, pid = ?execution.map(|(pid, _)| pid), "machine restarted successfully");
                // The boot alone brings back a bare VM. As for an explicit
                // start, a workload that does not launch leaves it reachable.
                if booted && !restoring_checkpoint {
                    if let Err(error) =
                        crate::api::state::relaunch_image_workload(state, name, &entry).await
                    {
                        tracing::warn!(
                            machine = %name,
                            %error,
                            "failed to relaunch image workload after restart; VM is up but its server is not running"
                        );
                        metrics::counter!("smolvm_workload_launch_failures_total").increment(1);
                    }
                }
                Ok(())
            }
            Err(e) => {
                if let Err(db_err) = state.publish_supervisor_failure(&record) {
                    tracing::warn!(machine = %name, error = %db_err, "failed to persist failed state");
                }
                tracing::error!(machine = %name, error = %e, "failed to restart machine");
                Err(e)
            }
        }
    }

    /// Rotate logs for all machines if they exceed the size limit.
    async fn rotate_logs_if_needed(&self) {
        let machine_names = self.state.list_machine_names();

        for name in machine_names {
            if let Some(log_path) = self.get_machine_log_path(&name) {
                if let Err(e) = crate::log_rotation::rotate_if_needed(&log_path) {
                    tracing::debug!(machine = %name, error = %e, "failed to rotate logs");
                }
            }
        }
    }

    /// Get the console log path for a machine.
    ///
    /// Resolves to the VM's hash-derived data directory — the canonical
    /// layout used by `AgentManager::new_internal` and exposed via
    /// `vm_data_dir` / the `machine data-dir` CLI command.
    fn get_machine_log_path(&self, name: &str) -> Option<std::path::PathBuf> {
        if crate::data::validate_vm_name(name, "machine name").is_err() {
            tracing::warn!(machine = %name, "skipping invalid machine name when resolving log path");
            return None;
        }

        let log_path = crate::agent::vm_data_dir(name).join("agent-console.log");
        if log_path.exists() {
            Some(log_path)
        } else {
            None
        }
    }
}

// Tests for should_restart and backoff_duration live in src/config.rs
// since the logic now lives on RestartConfig directly.

/// What an automatic restart of `record`'s machine launches with.
///
/// Credential bindings come from the record, and the entry is brought in step
/// with it: `smolvm machine credentials` changes the record without telling
/// this server, so the entry may still hold a binding that was removed.
fn restart_features(
    entry: &mut crate::api::state::MachineEntry,
    record: &VmRecord,
) -> crate::Result<crate::agent::LaunchFeatures> {
    entry.credentials = crate::credentials::CredentialLaunch::for_record(&record.name, record);
    // Wire pre-extracted layers if this machine was created from a .smolmachine.
    let mut features = crate::api::state::build_launch_features(
        Some(&record.name),
        record.packed_layer_source(),
        entry.packed_image_on_storage,
        entry.image.as_deref(),
        record.dns_filter_hosts.clone(),
        entry.credentials.clone(),
    )?;
    features.cuda_fork_pool_size = record.cuda_fork_pool_size;
    features.cuda_vram_limit_mib = record.cuda_vram_limit_mib;
    features.forkable = record.forkable_on_start();
    // A branch reads its source's disk layers, which only the source's uid can.
    features.uid_share_dir = record.vm_uid_owner().map(crate::agent::vm_data_dir);
    if record.external_interceptor_required {
        features.external_interceptor = entry.external_interceptor;
    }
    Ok(features)
}

#[cfg(test)]
mod restart_timing_tests {
    use super::{
        ApiState, Arc, RecordState, RestartTiming, Supervisor, VmRecord, MIN_RESTART_DELAY,
    };
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::sync::watch;
    use tokio::time::Instant;

    #[test]
    fn a_restart_uses_the_bindings_and_the_uid_owner_in_the_record() {
        let name = format!("restart-bindings-{:032x}", rand::random::<u128>());
        let policy = |spec: &str| smolvm_protocol::CredentialPolicy {
            credentials: vec![crate::credentials::parse_credential_flag(spec).unwrap()],
        };
        let hosts = |features: &crate::agent::LaunchFeatures| -> Vec<String> {
            let launch = features.credentials.as_ref().unwrap();
            launch.policy.credentials[0].allowed_hosts.clone()
        };
        let mut record = VmRecord::new(name.clone(), 1, 128, vec![], vec![], true);
        record.credential_policy = Some(policy("deploy=DEPLOY_AUTH@api.vendor.test"));
        let mut entry = crate::api::handlers::machines::machine_entry_from_record(
            &record,
            crate::agent::AgentManager::for_vm(&name).unwrap(),
        );
        assert_eq!(
            hosts(&super::restart_features(&mut entry, &record).unwrap()),
            ["api.vendor.test"]
        );

        record.credential_policy = Some(policy("deploy=DEPLOY_AUTH@other.vendor.test"));
        assert_eq!(
            hosts(&super::restart_features(&mut entry, &record).unwrap()),
            ["other.vendor.test"]
        );

        record.credential_policy = None;
        assert!(super::restart_features(&mut entry, &record)
            .unwrap()
            .credentials
            .is_none());
        assert!(entry.credentials.is_none());

        // A branch is restarted as its source, whose disk layers it reads.
        let mut shared = |record: &VmRecord| {
            super::restart_features(&mut entry, record)
                .unwrap()
                .uid_share_dir
        };
        assert_eq!(shared(&record), None);
        record.golden = Some("parent".into());
        assert_eq!(shared(&record), Some(crate::agent::vm_data_dir("parent")));
    }

    #[test]
    fn stale_supervisor_observation_cannot_rewrite_a_new_execution() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let name = "supervisor-stale-observation";
        let original = crate::config::VmRecord::new(name.into(), 1, 128, vec![], vec![], false);
        db.insert_vm(name, &original).unwrap();
        let reviewed = db.get_vm(name).unwrap().unwrap();
        let current = db
            .update_vm(name, |r| {
                r.state = crate::config::RecordState::Running;
                r.pid = Some(std::process::id() as i32);
                r.pid_start_time = crate::process::process_start_time(std::process::id() as i32);
                r.restart.restart_count = 7;
                r.last_exit_code = Some(0);
            })
            .unwrap()
            .unwrap();
        let state = crate::api::state::ApiState::with_db(db);
        assert!(state.publish_supervisor_exit(&reviewed, 42).is_err());
        assert!(state.reserve_supervisor_retry(&reviewed).is_err());
        assert!(state.publish_supervisor_stopped(&reviewed).is_err());
        assert!(state.publish_supervisor_failure(&reviewed).is_err());
        assert_eq!(
            serde_json::to_value(state.db().get_vm(name).unwrap().unwrap()).unwrap(),
            serde_json::to_value(current).unwrap(),
            "stale supervisor observation rewrote the newer execution"
        );
    }

    #[tokio::test]
    async fn transfer_admission_preserves_supervisor_metadata_and_restart_budget() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let mut record = crate::config::VmRecord::new(
            "transfer-supervisor".into(),
            1,
            128,
            vec![],
            vec![],
            false,
        );
        record.restart.policy = crate::config::RestartPolicy::Always;
        record.restart.restart_count = 3;
        record.restart.max_retries = 7;
        record.restart.max_backoff_secs = 1;
        assert!(db.insert_vm_if_not_exists(&record.name, &record).unwrap());
        db.claim_workload_transfer(
            "move",
            vec![db.review_workload_member(&record.name).unwrap()],
            &[],
        )
        .unwrap();
        let state = std::sync::Arc::new(crate::api::state::ApiState::with_db(db));
        assert_eq!(state.load_persisted_machines(), vec![record.name.clone()]);
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);
        let scheduled = Instant::now();
        supervisor
            .next_restart_at
            .insert(record.name.clone(), scheduled);
        for error in [
            supervisor.check_machine(&record.name).await.unwrap_err(),
            Supervisor::restart_machine_owned(
                &state,
                state.db().get_vm(&record.name).unwrap().unwrap(),
            )
            .await
            .unwrap_err(),
        ] {
            assert!(
                error.to_string().contains("environment is moving"),
                "{error}"
            );
        }
        assert_eq!(
            supervisor.next_restart_at.get(&record.name),
            Some(&scheduled)
        );
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            serde_json::to_value(state.db().get_vm(&record.name).unwrap().unwrap()).unwrap()
        );
    }

    #[tokio::test]
    async fn discovery_does_not_boot_created_machines_or_reconcile_other_runtime_owners() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let mut record = VmRecord::new("discovery-created".into(), 1, 128, vec![], vec![], false);
        record.restart.policy = crate::config::RestartPolicy::Always;
        db.insert_vm(&record.name, &record).unwrap();
        let state = Arc::new(ApiState::with_db(db));
        let (_tx, rx) = watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);
        supervisor.check_machine(&record.name).await.unwrap();
        let current = state.db().get_vm(&record.name).unwrap().unwrap();
        assert_eq!(current.state, RecordState::Created);
        assert_eq!(current.restart.restart_count, 0);
        assert!(current.pid.is_none());

        state
            .db()
            .update_vm(&record.name, |r| {
                r.state = RecordState::Running;
                r.pid = Some(i32::MAX);
                r.runtime_managed = true;
                r.ephemeral = true;
            })
            .unwrap();
        let before =
            serde_json::to_value(state.db().get_vm(&record.name).unwrap().unwrap()).unwrap();
        assert!(state.load_persisted_machines().is_empty());
        supervisor.check_machine(&record.name).await.unwrap();
        assert_eq!(
            serde_json::to_value(state.db().get_vm(&record.name).unwrap().unwrap()).unwrap(),
            before
        );
    }

    #[tokio::test]
    async fn live_database_pid_survives_missing_manager_identity() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
        let state = std::sync::Arc::new(crate::api::state::ApiState::with_db(db));
        let mut record = crate::config::VmRecord::new(
            "supervisor-live-pid".into(),
            1,
            512,
            vec![],
            vec![],
            false,
        );
        record.pid = Some(std::process::id() as i32);
        record.state = crate::config::RecordState::Running;
        state
            .db()
            .insert_vm("supervisor-live-pid", &record)
            .unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);
        supervisor
            .next_restart_at
            .insert("supervisor-live-pid".into(), Instant::now());
        assert!(!state.is_machine_alive("supervisor-live-pid"));
        supervisor
            .check_machine("supervisor-live-pid")
            .await
            .unwrap();
        let kept = state.db().get_vm("supervisor-live-pid").unwrap().unwrap();
        assert_eq!(kept.pid, record.pid);
        assert_eq!(kept.state, record.state);
        assert!(!supervisor
            .next_restart_at
            .contains_key("supervisor-live-pid"));
    }

    #[tokio::test]
    async fn external_delete_clears_registry_and_pending_restart() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&dir.path().join("machines.db")).unwrap();
        let name = "supervisor-external-delete";
        db.insert_vm(
            name,
            &crate::config::VmRecord::new(name.into(), 1, 512, vec![], vec![], false),
        )
        .unwrap();
        let state = std::sync::Arc::new(crate::api::state::ApiState::with_db(db));
        state.load_persisted_machines();
        assert!(state.get_machine(name).is_ok());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);
        supervisor
            .next_restart_at
            .insert(name.into(), Instant::now());
        state.db().remove_vm(name).unwrap();
        // In-flight lifecycle work must be left alone until it finishes.
        let lock = state.lifecycle_lock(name);
        let guard = lock.lock().await;
        supervisor.check_machine(name).await.unwrap();
        assert!(state.get_machine(name).is_ok());
        drop(guard);
        supervisor.check_machine(name).await.unwrap();
        assert!(state.get_machine(name).is_err());
        assert!(!supervisor.next_restart_at.contains_key(name));
        supervisor.check_machine(name).await.unwrap();
    }

    #[test]
    fn restart_schedule_belongs_to_its_original_machine_and_execution() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let mut record =
            crate::config::VmRecord::new("scheduled-review".into(), 1, 128, vec![], vec![], false);
        record.restart.policy = crate::config::RestartPolicy::Always;
        record.restart.restart_count = 4;
        db.insert_vm(&record.name, &record).unwrap();
        let state = std::sync::Arc::new(crate::api::state::ApiState::with_db(db));
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);
        let original = state.db().get_vm(&record.name).unwrap().unwrap();
        let now = Instant::now();
        assert_eq!(
            supervisor.restart_timing_for_record(&original, now),
            RestartTiming::Armed
        );
        state.db().remove_vm(&record.name).unwrap();
        state.db().insert_vm(&record.name, &record).unwrap();
        let replacement = state.db().get_vm(&record.name).unwrap().unwrap();
        let later = now + record.restart.backoff_duration();
        assert_eq!(
            supervisor.restart_timing_for_record(&replacement, later),
            RestartTiming::Armed
        );
        let new_execution = state
            .db()
            .update_vm(&record.name, |r| {
                r.pid = Some(123);
                r.pid_start_time = Some(456);
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            supervisor.restart_timing_for_record(
                &new_execution,
                later + record.restart.backoff_duration()
            ),
            RestartTiming::Armed
        );
    }

    #[tokio::test]
    async fn queued_restart_cannot_adopt_a_replacement_or_spend_its_budget() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let mut record =
            crate::config::VmRecord::new("queued-review".into(), 1, 128, vec![], vec![], false);
        record.restart.policy = crate::config::RestartPolicy::Always;
        db.insert_vm(&record.name, &record).unwrap();
        let state = std::sync::Arc::new(crate::api::state::ApiState::with_db(db));
        state.load_persisted_machines();
        let observed = state.db().get_vm(&record.name).unwrap().unwrap();
        let lock = state.lifecycle_lock(&record.name);
        let guard = lock.lock().await;
        let task_state = state.clone();
        let task =
            tokio::spawn(
                async move { Supervisor::restart_machine_owned(&task_state, observed).await },
            );
        tokio::task::yield_now().await;
        state.db().remove_vm(&record.name).unwrap();
        state.db().insert_vm(&record.name, &record).unwrap();
        drop(guard);
        assert!(task.await.unwrap().is_err());
        let current = state.db().get_vm(&record.name).unwrap().unwrap();
        assert_eq!(current.restart.restart_count, 0);
        assert!(current.pid.is_none());
    }

    // REGRESSION (supervisor stall): whether a restart's boot ever becomes ready
    // is up to the guest, so the health pass queues the restart instead of
    // awaiting it. With one machine's restart parked, the pass must still
    // return, reach the other machines, and not queue that restart again.
    #[tokio::test]
    async fn pending_restart_does_not_stall_the_health_pass() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let mut hung = VmRecord::new(
            "supervisor-hung-restart".into(),
            1,
            128,
            vec![],
            vec![],
            false,
        );
        hung.restart.policy = crate::config::RestartPolicy::Always;
        hung.state = RecordState::Failed;
        db.insert_vm(&hung.name, &hung).unwrap();
        // A longer backoff: this one is only scheduled, never launched.
        let mut other = VmRecord::new(
            "supervisor-hung-other".into(),
            1,
            128,
            vec![],
            vec![],
            false,
        );
        other.restart.policy = crate::config::RestartPolicy::Always;
        other.restart.restart_count = 3;
        other.state = RecordState::Failed;
        db.insert_vm(&other.name, &other).unwrap();
        let state = Arc::new(ApiState::with_db(db));
        assert_eq!(state.load_persisted_machines().len(), 2);
        let (_tx, rx) = watch::channel(false);
        let mut supervisor = Supervisor::new(state.clone(), rx);

        // Park the restart past the lifecycle lock, on the start-operation
        // lock, for as long as this test holds that lock.
        let start_lock = crate::agent::fork::lock_fork_source(&hung.name).unwrap();
        let limit = Duration::from_secs(10);
        tokio::time::timeout(limit, supervisor.check_all_machines())
            .await
            .expect("the health pass waited for a restart that cannot finish");
        assert!(supervisor.restarting.contains_key(&hung.name));
        assert!(supervisor.next_restart_at.contains_key(&other.name));

        tokio::time::timeout(limit, supervisor.check_all_machines())
            .await
            .expect("a later health pass waited for the pending restart");
        assert_eq!(supervisor.restarting.len(), 1);
        assert!(!supervisor.restarting[&hung.name].is_finished());

        // Release the restart into a record that no longer asks for one, so it
        // ends without launching anything, and see it reaped.
        state
            .db()
            .update_vm(&hung.name, |r| r.restart.user_stopped = true)
            .unwrap();
        drop(start_lock);
        tokio::time::timeout(limit, async {
            while !supervisor.restarting[&hung.name].is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the released restart did not finish");
        supervisor.reap_restarts().await;
        assert!(supervisor.restarting.is_empty());
        let current = state.db().get_vm(&hung.name).unwrap().unwrap();
        assert_eq!(current.restart.restart_count, 0);
        assert!(current.pid.is_none());
    }

    // Handing restarts off must not let shutdown overtake one: the supervisor
    // still ends only once a restart under way has, so its caller does not go
    // on to detach or drain machines beneath a launch.
    #[tokio::test]
    async fn shutdown_waits_for_a_restart_under_way() {
        let root = tempfile::tempdir().unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("machines.db")).unwrap();
        let name = "supervisor-shutdown-restart";
        let mut record = VmRecord::new(name.into(), 1, 128, vec![], vec![], false);
        record.restart.policy = crate::config::RestartPolicy::Always;
        record.state = RecordState::Failed;
        db.insert_vm(name, &record).unwrap();
        let state = Arc::new(ApiState::with_db(db));
        assert_eq!(state.load_persisted_machines(), vec![name.to_string()]);
        let (tx, rx) = watch::channel(false);

        let start_lock = crate::agent::fork::lock_fork_source(name).unwrap();
        let mut run = tokio::spawn(Supervisor::new(state.clone(), rx).run());
        let limit = Duration::from_secs(10);
        // The first tick queues the restart, which parks holding the lifecycle lock.
        tokio::time::timeout(limit, async {
            while state.lifecycle_lock(name).try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the supervisor did not queue the restart");
        tx.send(true).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut run)
                .await
                .is_err(),
            "the supervisor shut down with a restart still under way"
        );

        state
            .db()
            .update_vm(name, |r| r.restart.user_stopped = true)
            .unwrap();
        drop(start_lock);
        tokio::time::timeout(limit, run)
            .await
            .expect("the supervisor did not shut down after the restart ended")
            .unwrap();
        let current = state.db().get_vm(name).unwrap().unwrap();
        assert_eq!(current.restart.restart_count, 0);
        assert!(current.pid.is_none());
    }

    // A backoff at or below the minimum restarts immediately and schedules nothing.
    #[test]
    fn fast_path_fires_immediately() {
        let mut sched = HashMap::new();
        let now = Instant::now();
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "m", MIN_RESTART_DELAY, now),
            RestartTiming::Fire
        );
        assert!(sched.is_empty(), "fast-path must not arm a timer");
    }

    // A longer backoff arms on the first dead tick and waits on the next, but does
    // NOT fire — proving one crash-looping machine never blocks the loop here.
    #[test]
    fn long_backoff_arms_then_waits_then_fires() {
        let mut sched = HashMap::new();
        let backoff = Duration::from_secs(8);
        let t0 = Instant::now();

        // First dead tick: arm, don't fire.
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "m", backoff, t0),
            RestartTiming::Armed
        );
        assert!(sched.contains_key("m"));

        // A later tick still before the due time: keep waiting, schedule intact.
        let before_due = t0 + Duration::from_secs(5);
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "m", backoff, before_due),
            RestartTiming::Waiting
        );
        assert!(sched.contains_key("m"));

        // A tick at/after the due time: fire and clear the schedule.
        let after_due = t0 + Duration::from_secs(9);
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "m", backoff, after_due),
            RestartTiming::Fire
        );
        assert!(
            !sched.contains_key("m"),
            "firing must clear the schedule so a later death re-arms"
        );
    }

    // Independent machines don't interfere: a long-backoff machine waiting must
    // not stop a fast-path machine from firing on the same tick.
    #[test]
    fn machines_are_scheduled_independently() {
        let mut sched = HashMap::new();
        let now = Instant::now();
        // Arm "slow" with a long backoff.
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "slow", Duration::from_secs(30), now),
            RestartTiming::Armed
        );
        // "fast" still fires immediately despite "slow" being parked.
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "fast", MIN_RESTART_DELAY, now),
            RestartTiming::Fire
        );
        // "slow" is still parked, not due.
        assert_eq!(
            Supervisor::restart_timing(&mut sched, "slow", Duration::from_secs(30), now),
            RestartTiming::Waiting
        );
    }
}

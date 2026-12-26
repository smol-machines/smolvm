//! Containers: each one a machine, booted on start and stopped when its
//! command exits.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::filters::Filters;
use super::images::ImageRecord;
use super::model::{ContainerConfig, CreateRequest, HealthConfig, HostConfig};
use super::runtime::{Exit, InputQueue, Output};
use super::util::{ApiError, ApiResult};
use super::Engine;

mod exit_cleanup;
pub(in crate::engine) mod preparation_recovery;
pub(super) use exit_cleanup::{spawn_pending_recovery, wake_pending};

/// Label naming the engine container a machine belongs to.
pub(crate) const MACHINE_LABEL: &str = "smolvm.engine/container";

/// What a container is doing, persisted with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StateRecord {
    /// `created`, `running`, `paused`, `restarting`, `removing`, `exited` or `dead`.
    pub status: String,
    pub pid: i64,
    pub exit_code: i64,
    pub error: String,
    pub started_at: String,
    pub finished_at: String,
    pub oom_killed: bool,
    #[serde(default)]
    pub health: Option<HealthRecord>,
}

impl Default for StateRecord {
    fn default() -> Self {
        Self {
            status: "created".into(),
            pid: 0,
            exit_code: 0,
            error: String::new(),
            started_at: super::util::ZERO_TIME.into(),
            finished_at: super::util::ZERO_TIME.into(),
            oom_killed: false,
            health: None,
        }
    }
}

/// A container's health, as `State.Health` reports it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct HealthRecord {
    pub status: String,
    pub failing_streak: i64,
    pub log: Vec<HealthProbe>,
}

/// One health check run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HealthProbe {
    pub start: String,
    pub end: String,
    pub exit_code: i64,
    pub output: String,
}

/// A container port published on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PublishedPort {
    pub container_port: u16,
    /// `tcp` or `udp`.
    pub proto: String,
    pub host_ip: String,
    pub host_port: u16,
}

impl PublishedPort {
    /// The addresses the port listens on, as Docker lists them: the IPv4
    /// wildcard also stands for the IPv6 one.
    pub(crate) fn listen_ips(&self) -> Vec<&str> {
        if self.host_ip == "0.0.0.0" {
            vec!["0.0.0.0", "::"]
        } else {
            vec![self.host_ip.as_str()]
        }
    }

    /// The address the machine's port listens on.
    pub(crate) fn listen(&self) -> Option<std::net::IpAddr> {
        self.host_ip.parse().ok()
    }
}

/// A mount, resolved to what the machine shares.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MountRecord {
    /// `bind`, `volume` or `tmpfs`.
    pub kind: String,
    /// Host path (bind), volume name (volume), empty (tmpfs).
    pub source: String,
    pub destination: String,
    pub read_only: bool,
    /// Index of the machine share serving it (bind and volume).
    #[serde(default)]
    pub share: Option<usize>,
    /// For a bind of one file: its name below the shared directory.
    #[serde(default)]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated_file: bool,
    /// Bind or volume mode string, as given (`ro`, `z`, ...).
    #[serde(default)]
    pub mode: String,
    /// tmpfs mount options.
    #[serde(default)]
    pub options: Vec<String>,
    /// Fill a new volume from the image (volume mounts).
    #[serde(default)]
    pub copy_up: bool,
    /// A host socket made reachable at `destination` instead of a share.
    #[serde(default)]
    pub socket: bool,
}

/// One network a container is attached to.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct EndpointRecord {
    pub network_id: String,
    pub endpoint_id: String,
    pub aliases: Vec<String>,
    #[serde(default)]
    pub requested_ip: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub prefix_len: u8,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub links: Vec<String>,
    /// The address asked for on an IPv6 network.
    #[serde(default)]
    pub requested_ip6: String,
    /// The container's IPv6 address, on a network with IPv6.
    #[serde(default)]
    pub ip6: String,
    #[serde(default)]
    pub prefix_len6: u8,
    #[serde(default)]
    pub gateway6: String,
}

/// The machine generation and guest execution retained across a saved VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedExecution {
    #[serde(default)]
    container_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_execution: Option<crate::db::transfer_admission::Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_execution_identity: Option<String>,
    session: super::container_session::SavedSession,
    machine: String,
    machine_created_at: u64,
    owner: String,
    #[serde(default)]
    process_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image_generation: Option<String>,
}

/// Everything persisted about one container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ContainerRecord {
    pub id: String,
    pub name: String,
    pub created: String,
    /// The image as the client named it.
    pub image: String,
    pub image_id: String,
    /// The digest-pinned reference the machine runs. For a container in
    /// another container's machine that could not pull it there, the `local:`
    /// archive this host fetched it into (see [`guest_machine`]).
    pub pull_ref: String,
    pub machine: String,
    /// Published by the workload supervisor for other machines joining it.
    #[serde(default)]
    pub agent_socket: Option<PathBuf>,
    /// The effective config: the client's merged over the image's.
    pub config: ContainerConfig,
    pub host_config: HostConfig,
    /// `HostConfig` exactly as sent, for inspect.
    pub host_config_raw: serde_json::Value,
    pub networks: BTreeMap<String, EndpointRecord>,
    pub path: String,
    pub args: Vec<String>,
    pub state: StateRecord,
    pub restart_count: u32,
    /// Monotonic host start order; raw VM checkpoints do not roll it back.
    #[serde(default)]
    pub execution_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_execution: Option<SavedExecution>,
    /// The guest execution exists in a checkpoint rather than a live attachment.
    #[serde(default)]
    pub execution_suspended: bool,
    pub ports: Vec<PublishedPort>,
    pub mounts: Vec<MountRecord>,
    /// Stopped by a user, so `unless-stopped` and `always` keep it down.
    #[serde(default)]
    pub user_stopped: bool,
    /// Running when the engine stopped, so its restart policy applies at the
    /// next engine start.
    #[serde(default)]
    pub running_at_shutdown: bool,
    /// Tar archives uploaded before the first start, as `(host path,
    /// destination)`, unpacked into the container at start.
    #[serde(default)]
    pub pending_archives: Vec<(String, String)>,
    /// For a container that shares another's network
    /// (`--network container:<id>`) and so runs in its machine: the host
    /// directories its mounts come from, added to that machine while it runs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_shares: Vec<GuestShare>,
}

/// A host directory a container that runs in another container's machine
/// mounts (see [`ContainerRecord::guest_shares`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GuestShare {
    pub source: PathBuf,
    pub read_only: bool,
}

impl ContainerRecord {
    /// The container whose network (and machine) this one shares, for
    /// `--network container:<id>`.
    pub(crate) fn network_host(&self) -> Option<&str> {
        self.host_config
            .network_mode
            .strip_prefix("container:")
            .filter(|h| !h.is_empty())
    }

    /// The name of guest share `index` on the host container's machine.
    fn guest_share_name(&self, index: usize) -> String {
        format!("g{}s{index}", &self.id[..12])
    }

    /// The share a local image archive is added to the host container's
    /// machine under, for a container that runs there.
    fn guest_image_share(&self) -> String {
        super::image_share::name(&self.pull_ref)
    }

    /// Where the image's layers come from in the machine the container runs
    /// in: its own machine's image, or, in another container's machine, the
    /// image store or the shared local archive.
    pub(crate) fn image_source(&self) -> Option<smolvm_protocol::ContainerImageSource> {
        self.network_host()?;
        Some(if crate::data::image_source::is_local_ref(&self.pull_ref) {
            smolvm_protocol::ContainerImageSource::Attached {
                share: self.guest_image_share(),
            }
        } else {
            smolvm_protocol::ContainerImageSource::Store
        })
    }

    pub(crate) fn short_id(&self) -> &str {
        &self.id[..12]
    }

    /// Labels and the attributes events carry.
    pub(crate) fn event_attributes(&self) -> BTreeMap<String, String> {
        let mut attrs = self.config.labels.clone();
        attrs.insert("image".into(), self.image.clone());
        attrs.insert("name".into(), self.name.clone());
        attrs
    }
}

/// A live container: its record plus what a run needs.
pub(crate) struct Container {
    record: parking_lot::Mutex<ContainerRecord>,
    /// Serializes start, stop, restart and remove.
    pub(crate) op: Arc<tokio::sync::Mutex<()>>,
    /// Held while the machine is being stopped after an exit; a start or a
    /// remove waits for it.
    pub(crate) vm: Arc<tokio::sync::Mutex<()>>,
    pub(crate) output: tokio::sync::broadcast::Sender<Output>,
    pub(crate) input: InputQueue,
    pub(crate) log_written: tokio::sync::Notify,
    running: parking_lot::Mutex<Option<Running>>,
    exits: tokio::sync::watch::Sender<ExitState>,
}

/// What exists only while the container runs.
struct Running {
    /// The agent socket of the container's machine.
    socket: PathBuf,
    /// The machine's process handle; dropping it stops the machine.
    vm: Option<crate::embedded::handle::VmHandle>,
    /// Ends the health checker.
    _health: Option<tokio::task::AbortHandle>,
}

/// Counter of exits plus the last code, for `wait`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExitState {
    pub exits: u64,
    pub code: i64,
    pub removed: bool,
}

impl Container {
    pub(crate) fn from_record(record: ContainerRecord) -> Arc<Self> {
        let (output, _) = tokio::sync::broadcast::channel(4096);
        let code = record.state.exit_code;
        Arc::new(Self {
            record: parking_lot::Mutex::new(record),
            op: Arc::new(tokio::sync::Mutex::new(())),
            vm: Arc::new(tokio::sync::Mutex::new(())),
            output,
            input: InputQueue::default(),
            log_written: tokio::sync::Notify::new(),
            running: parking_lot::Mutex::new(None),
            exits: tokio::sync::watch::channel(ExitState {
                code,
                ..Default::default()
            })
            .0,
        })
    }

    pub(crate) fn id(&self) -> String {
        self.record.lock().id.clone()
    }

    /// The lifecycle lock, owned (held across a temporary boot).
    pub(crate) async fn op_lock(self: &Arc<Self>) -> tokio::sync::OwnedMutexGuard<()> {
        self.op.clone().lock_owned().await
    }

    pub(crate) fn name(&self) -> String {
        self.record.lock().name.clone()
    }

    pub(crate) fn record(&self) -> ContainerRecord {
        self.record.lock().clone()
    }

    /// Keep the machine and container data available to the transfer that owns
    /// them, including mounts of a container whose VM has not been created yet.
    pub(crate) fn admit_mutation(
        &self,
        engine: &Engine,
        deleting: bool,
    ) -> ApiResult<Vec<crate::db::transfer_admission::MutationGuard>> {
        let record = self.record();
        let mut paths = vec![engine.store.container_dir(&record.id)];
        for mount in &record.mounts {
            match mount.kind.as_str() {
                "volume" => paths.push(engine.volumes.mountpoint(&mount.source)),
                "bind" => paths.push(PathBuf::from(&mount.source)),
                _ => {}
            }
        }
        let storage = engine
            .db
            .admit_storage_mutation(&paths)
            .map_err(mutation_error)?;
        let owner = if record.network_host().is_some() {
            let mut records: BTreeMap<_, _> = engine
                .store
                .transfer_containers()?
                .into_iter()
                .map(|record| (record.id.clone(), record))
                .collect();
            records.insert(record.id.clone(), record.clone());
            match super::transfer::machine_owner(&records, &record.id) {
                Ok(owner) => records[owner].machine.clone(),
                Err(error)
                    if deleting
                        && record.machine.is_empty()
                        && !storage.has_active_transfers()
                        && !self.owns_live_execution()
                        && error.status == axum::http::StatusCode::NOT_FOUND =>
                {
                    // A stopped shared container has no VM of its own. Permit
                    // removing its orphaned record when the host is gone, but
                    // never treat a missing owner as authority during a move.
                    record.machine.clone()
                }
                Err(error) => return Err(error),
            }
        } else {
            record.machine.clone()
        };
        let machine = if deleting {
            engine.db.admit_machine_deletion(&owner)
        } else {
            engine.db.admit_machine_mutation(&owner)
        }
        .map_err(mutation_error)?;
        let active = storage.has_active_transfers();
        let mut guards = vec![machine, storage];
        if active {
            for endpoint in record.networks.values() {
                if let Some(network) = engine.networks.find(&endpoint.network_id) {
                    guards.extend(engine.networks.admit_mutation(&engine.store, &network)?);
                }
            }
        }
        Ok(guards)
    }

    pub(crate) fn owns_live_execution(&self) -> bool {
        self.running.lock().is_some() || {
            let record = self.record.lock();
            !record.execution_suspended
                && matches!(
                    record.state.status.as_str(),
                    "running" | "paused" | "restarting"
                )
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        self.running.lock().is_some()
            || matches!(
                self.record.lock().state.status.as_str(),
                "running" | "paused"
            )
    }

    /// The agent socket while the container runs.
    pub(crate) fn socket(&self) -> Option<PathBuf> {
        self.running
            .lock()
            .as_ref()
            .map(|r| r.socket.clone())
            .or_else(|| {
                let r = self.record.lock();
                matches!(r.state.status.as_str(), "running" | "paused")
                    .then(|| r.agent_socket.clone())
                    .flatten()
            })
    }

    /// Change the record and persist it.
    pub(crate) fn update(&self, engine: &Engine, f: impl FnOnce(&mut ContainerRecord)) {
        let mut record = self.record.lock();
        f(&mut record);
        // The record has one supervisor writer; keep its updates ordered on disk too.
        if let Err(e) = engine.store.save_container(&record) {
            tracing::warn!(container = %record.id, error = %e, "could not save container record");
        }
    }

    fn update_durable(
        &self,
        engine: &Engine,
        f: impl FnOnce(&mut ContainerRecord),
    ) -> ApiResult<()> {
        let mut record = self.record.lock();
        let mut updated = record.clone();
        f(&mut updated);
        engine
            .store
            .save_container_durable(&updated)
            .map_err(internal_execution)?;
        *record = updated;
        Ok(())
    }

    fn reserve_execution_generation(&self, engine: &Engine) -> ApiResult<u64> {
        let mut record = self.record.lock();
        let mut updated = record.clone();
        updated.execution_generation = updated
            .execution_generation
            .checked_add(1)
            .ok_or_else(|| ApiError::internal("container execution generation exhausted"))?;
        // Refuse the start if its lineage cannot be persisted. A failed attempt
        // may consume a generation, but must never reuse one for a new process.
        engine
            .store
            .save_container(&updated)
            .map_err(|error| ApiError::internal(error.to_string()))?;
        *record = updated;
        Ok(record.execution_generation)
    }

    pub(crate) fn subscribe_exits(&self) -> tokio::sync::watch::Receiver<ExitState> {
        self.exits.subscribe()
    }

    fn emit(&self, engine: &Engine, action: &str, extra: &[(&str, String)]) {
        let record = self.record.lock();
        let mut attrs = record.event_attributes();
        for (k, v) in extra {
            attrs.insert((*k).to_string(), v.clone());
        }
        engine.events.emit("container", action, &record.id, attrs);
    }
}

// ============================================================================
// Create
// ============================================================================

/// `POST /containers/create`.
pub(crate) async fn create(
    engine: &Arc<Engine>,
    name: Option<String>,
    req: CreateRequest,
    raw_host_config: serde_json::Value,
    platform: Option<String>,
) -> ApiResult<(String, Vec<String>)> {
    let _catalog = super::supervisor::lock(engine.config.root.join("containers.lock"))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    engine
        .refresh()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let image = engine
        .images
        .resolve(&req.config.image)
        .ok_or_else(|| ApiError::not_found(format!("No such image: {}", req.config.image)))?;
    if let Some(platform) = platform.as_deref().filter(|p| !p.is_empty()) {
        let want_arch = platform.split('/').nth(1).unwrap_or("");
        if !want_arch.is_empty() && image.architecture() != want_arch {
            return Err(ApiError::not_found(format!(
                "image with reference {} was found but its platform (linux/{}) does not match the specified platform ({platform})",
                req.config.image,
                image.architecture()
            )));
        }
    }
    let id = super::util::new_id();
    let name = match name.filter(|n| !n.is_empty()) {
        Some(n) => {
            let n = n.trim_start_matches('/').to_string();
            if !super::util::valid_container_name(&n) {
                return Err(ApiError::bad_request(format!(
                    "Invalid container name ({n}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
                )));
            }
            n
        }
        None => loop {
            let candidate = super::util::random_name();
            if engine.find_container(&candidate).is_none() {
                break candidate;
            }
        },
    };
    if let Some(existing) = engine.containers.read().values().find(|c| c.name() == name) {
        return Err(ApiError::conflict(format!(
            "Conflict. The container name \"/{name}\" is already in use by container \"{}\". You have to remove (or rename) that container to be able to reuse that name.",
            existing.id()
        )));
    }

    let mut warnings = Vec::new();
    let mut config = effective_config(&req.config, &image, &id);
    let (path, args) = command_of(&req.config, &image)
        .ok_or_else(|| ApiError::bad_request("no command specified"))?;
    // A container without a network is `--network none` however the client
    // asked for it: the machine, the container's networks and a later
    // `network connect` are all decided by that mode.
    let mut req = req;
    req.host_config.network_mode = super::network::create_mode(engine, &req);
    super::logs::Limits::of(&req.host_config.log_config).map_err(ApiError::bad_request)?;
    let host_config = req.host_config.clone();
    // `--network container:<id>`: the container runs in that container's
    // machine, so it shares its network, as with Docker.
    let mut host_config = host_config;
    if let Some(target) = host_config.network_mode.strip_prefix("container:") {
        let target = engine
            .find_container(target)
            .ok_or_else(|| ApiError::no_such_container(target))?;
        if target.record().network_host().is_some() {
            return Err(ApiError::bad_request(format!(
                "cannot join the network of {}: it shares another container's network itself",
                target.name()
            )));
        }
        if !host_config.port_bindings.is_empty() || host_config.publish_all_ports {
            return Err(ApiError::bad_request(
                "conflicting options: port publishing and the container type network mode",
            ));
        }
        if !req.config.hostname.is_empty() {
            return Err(ApiError::bad_request(
                "conflicting options: hostname and the network mode",
            ));
        }
        host_config.network_mode = format!("container:{}", target.id());
    }
    if engine
        .networks
        .find(&host_config.network_mode)
        .is_some_and(|n| n.driver == "host")
    {
        host_config.network_mode = "host".into();
    }
    if host_config.network_mode == "host"
        && (!host_config.port_bindings.is_empty() || host_config.publish_all_ports)
    {
        warnings.push("Published ports are discarded when using host network mode".into());
    }

    let guest = host_config.network_mode.starts_with("container:");
    let networks = if guest {
        BTreeMap::new()
    } else {
        super::network::attach_at_create(engine, &id, &name, &req)?
    };
    let mut _network_admission = Vec::new();
    for endpoint in networks.values() {
        let network = engine
            .networks
            .find(&endpoint.network_id)
            .ok_or_else(|| ApiError::conflict("network changed before container creation"))?;
        _network_admission.extend(engine.networks.admit_mutation(&engine.store, &network)?);
    }
    let _host_admission = if let Some(host) = host_config.network_mode.strip_prefix("container:") {
        Some(
            engine
                .find_container(host)
                .ok_or_else(|| ApiError::no_such_container(host))?
                .admit_mutation(engine, false)?,
        )
    } else {
        None
    };
    let mut file_shares = FileShares::default();
    let (mounts, shares, sockets) = resolve_mounts(engine, &req, &image, &id, &mut file_shares)?;
    if guest && !sockets.is_empty() {
        return Err(ApiError::bad_request(
            "a container that shares another container's network cannot mount a Unix socket",
        ));
    }
    let ports = resolve_ports(engine, &mut config, &host_config)?;

    // A container that shares another's network has no machine of its own.
    let machine = if guest {
        String::new()
    } else {
        format!("docker-{}", &id[..12])
    };
    let guest_shares: Vec<GuestShare> = if guest {
        shares
            .iter()
            .map(|s| GuestShare {
                source: s.source.clone(),
                read_only: s.read_only,
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut labels = BTreeMap::new();
    labels.insert(MACHINE_LABEL.to_string(), id.clone());
    let mut spec = crate::machine_spec::CreateSpec {
        net: host_config.network_mode != "none",
        network_backend: match host_config.network_mode.as_str() {
            "none" => None,
            "host" => Some(crate::network::NetworkBackend::Host),
            _ => Some(crate::network::NetworkBackend::VirtioNet),
        },
        mounts: shares,
        published_sockets: sockets,
        ports: ports
            .iter()
            .map(|p| {
                crate::data::network::PortMapping::with_protocol(
                    p.host_port,
                    p.container_port,
                    if p.proto == "udp" {
                        crate::data::network::PortProtocol::Udp
                    } else {
                        crate::data::network::PortProtocol::Tcp
                    },
                )
                .listening_on(p.listen())
            })
            .collect(),
        cpus: cpus_of(&host_config),
        mem: memory_of(&host_config),
        rosetta: needs_rosetta(&image),
        dns: dns_of(&host_config),
        dns_options: host_config.dns_options.clone(),
        switch: (!networks.is_empty() && host_config.network_mode != "host")
            .then(|| super::network::attachment(engine, &id)),
        labels,
        ..Default::default()
    };
    // On an internal network only, a container has no way out.
    if super::network::internal_only(engine, &networks) {
        super::network::no_way_out(&mut spec);
    }
    let record = ContainerRecord {
        id: id.clone(),
        name: name.clone(),
        created: super::util::now_rfc3339(),
        image: req.config.image.clone(),
        image_id: image.id.clone(),
        pull_ref: image.pull_ref.clone(),
        machine: machine.clone(),
        agent_socket: None,
        config,
        host_config,
        host_config_raw: raw_host_config,
        networks,
        path,
        args,
        state: StateRecord::default(),
        restart_count: 0,
        execution_generation: 0,
        saved_execution: None,
        execution_suspended: false,
        ports,
        mounts,
        user_stopped: false,
        running_at_shutdown: false,
        pending_archives: Vec::new(),
        guest_shares,
    };

    let e = engine.clone();
    let pull_ref = image.pull_ref.clone();
    let machine_for_task = machine.clone();
    tokio::task::spawn_blocking(move || -> crate::Result<()> {
        if machine_for_task.is_empty() {
            return Ok(());
        }
        crate::embedded::control::create_vm_from_spec(
            &e.db,
            &machine_for_task,
            Some(&pull_ref),
            spec,
        )?;
        // Start the machine's storage from the image's seed now, so the first
        // start finds the image in place. Best effort: without it, the first
        // start pulls in the guest. A machine that will branch from a warm
        // base takes the base's storage instead.
        let branches = e
            .db
            .get_vm(&machine_for_task)
            .ok()
            .flatten()
            .is_some_and(|vm| e.bases.ready_for(&e, &vm));
        let builder = if branches { None } else { crate::image_seed::builder_exe().ok() };
        if let Some(exe) = builder {
            match crate::image_seed::seed_storage(
                &exe,
                &machine_for_task,
                &pull_ref,
                &crate::registry::PullAuth::FromConfig,
                None,
                Some(super::images::PINNED_DIGEST_TTL_SECS),
                None,
                None,
            ) {
                Ok(true) => {
                    // The disk already holds the resolved image, including for
                    // --network none. Do not fetch and stage it again at start.
                    e.db.update_vm_durable(&machine_for_task, |vm| vm.mark_image_on_storage())?;
                }
                Ok(false) => {}
                Err(error) => tracing::debug!(%error, machine = %machine_for_task, "no image seed for the container"),
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| ApiError::internal(format!("create machine for container: {e}")))?;

    engine.store.save_container(&record)?;
    for share in file_shares.dirs.drain(..) {
        // Container removal owns cleanup after the record is durable.
        let _ = share.keep();
    }
    let container = Container::from_record(record);
    engine
        .containers
        .write()
        .insert(id.clone(), container.clone());
    container.emit(engine, "create", &[]);
    Ok((id, warnings))
}

/// The client's config merged over the image's, as inspect shows it.
fn effective_config(req: &ContainerConfig, image: &ImageRecord, id: &str) -> ContainerConfig {
    let img: ContainerConfig =
        serde_json::from_value(image.container_config().clone()).unwrap_or_default();
    let mut c = req.clone();
    c.env = merge_env(&img.env, &req.env);
    let (entrypoint, cmd) = resolve_entrypoint_cmd(req, &img);
    c.entrypoint = entrypoint;
    c.cmd = cmd;
    if c.working_dir.is_empty() {
        c.working_dir = img.working_dir.clone();
    }
    if c.user.is_empty() {
        c.user = img.user.clone();
    }
    if c.hostname.is_empty() {
        c.hostname = id[..12].to_string();
    }
    let mut labels = img.labels.clone();
    labels.extend(req.labels.clone());
    c.labels = labels;
    for (port, v) in img.exposed_ports {
        c.exposed_ports.entry(port).or_insert(v);
    }
    for (vol, v) in img.volumes {
        c.volumes.entry(vol).or_insert(v);
    }
    if c.stop_signal.is_none() {
        c.stop_signal = img.stop_signal.clone();
    }
    c.healthcheck = merge_health(req.healthcheck.as_ref(), img.healthcheck.as_ref());
    c
}

/// Docker's rule: the client's entrypoint replaces the image's (and drops
/// its cmd unless the client gave one); no client entrypoint keeps the
/// image's, with the client's cmd or else the image's.
fn resolve_entrypoint_cmd(
    req: &ContainerConfig,
    img: &ContainerConfig,
) -> (Option<Vec<String>>, Option<Vec<String>>) {
    let user_cmd = req.cmd.clone().filter(|c| !c.is_empty());
    match &req.entrypoint {
        Some(ep) if !ep.is_empty() && !(ep.len() == 1 && ep[0].is_empty()) => {
            (Some(ep.clone()), user_cmd)
        }
        Some(_) => (None, user_cmd.or_else(|| img.cmd.clone())),
        None => (img.entrypoint.clone(), user_cmd.or_else(|| img.cmd.clone())),
    }
}

/// The container's argv as `(Path, Args)`.
fn command_of(req: &ContainerConfig, image: &ImageRecord) -> Option<(String, Vec<String>)> {
    let img: ContainerConfig =
        serde_json::from_value(image.container_config().clone()).unwrap_or_default();
    let (ep, cmd) = resolve_entrypoint_cmd(req, &img);
    let mut argv = ep.unwrap_or_default();
    argv.extend(cmd.unwrap_or_default());
    let mut it = argv.into_iter();
    let path = it.next()?;
    Some((path, it.collect()))
}

fn merge_env(image: &[String], container: &[String]) -> Vec<String> {
    let key = |e: &str| e.split('=').next().unwrap_or("").to_string();
    let overridden: BTreeSet<String> = container.iter().map(|e| key(e)).collect();
    let mut out: Vec<String> = image
        .iter()
        .filter(|e| !overridden.contains(&key(e)))
        .cloned()
        .collect();
    out.extend(container.iter().cloned());
    out
}

/// A client health check over the image's: unset fields keep the image's.
fn merge_health(req: Option<&HealthConfig>, img: Option<&HealthConfig>) -> Option<HealthConfig> {
    match (req, img) {
        (None, img) => img.cloned(),
        (Some(r), None) => Some(r.clone()),
        (Some(r), Some(i)) => {
            let mut h = r.clone();
            if h.test.is_empty() {
                h.test = i.test.clone();
            }
            if h.interval == 0 {
                h.interval = i.interval;
            }
            if h.timeout == 0 {
                h.timeout = i.timeout;
            }
            if h.start_period == 0 {
                h.start_period = i.start_period;
            }
            if h.start_interval == 0 {
                h.start_interval = i.start_interval;
            }
            if h.retries == 0 {
                h.retries = i.retries;
            }
            Some(h)
        }
    }
}

fn cpus_of(host: &HostConfig) -> Option<u8> {
    let cpus = if host.nano_cpus > 0 {
        (host.nano_cpus as f64 / 1e9).ceil()
    } else if host.cpu_quota > 0 {
        let period = if host.cpu_period > 0 {
            host.cpu_period
        } else {
            100_000
        };
        (host.cpu_quota as f64 / period as f64).ceil()
    } else {
        return None;
    };
    Some(cpus.clamp(1.0, 64.0) as u8)
}

/// Machine memory for a container memory limit: the limit plus the guest
/// kernel's own share.
fn memory_of(host: &HostConfig) -> Option<u32> {
    (host.memory > 0).then(|| ((host.memory >> 20) as u32 + 64).max(192))
}

/// The machine's resolver. A `none` container gets none: Docker only writes
/// `--dns` to its resolv.conf, while to a machine a resolver is one of the
/// options that turn networking on.
fn dns_of(host: &HostConfig) -> Option<std::net::Ipv4Addr> {
    if host.network_mode == "none" {
        return None;
    }
    host.dns.iter().find_map(|d| d.parse().ok())
}

/// Take the network off the stopped machine of a `none` container that has
/// one, preserving its image and disk data.
fn without_network(engine: &Engine, machine: &str) -> ApiResult<()> {
    let networked = engine
        .db
        .get_vm(machine)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_some_and(|vm| vm.network);
    if networked {
        engine
            .db
            .update_vm_durable(machine, |vm| {
                vm.network = false;
                vm.dns = None;
            })
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    Ok(())
}

fn needs_rosetta(image: &ImageRecord) -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64")) && image.architecture() == "amd64"
}

/// The machine shares, socket bridges and mount records for a container.
#[allow(clippy::type_complexity)]
fn resolve_mounts(
    engine: &Engine,
    req: &CreateRequest,
    image: &ImageRecord,
    id: &str,
    file_shares: &mut FileShares,
) -> ApiResult<(
    Vec<MountRecord>,
    Vec<crate::data::storage::HostMount>,
    Vec<crate::config::PublishedSocketConfig>,
)> {
    let mut mounts: Vec<MountRecord> = Vec::new();
    let mut add = |m: MountRecord| -> ApiResult<()> {
        if mounts.iter().any(|o| o.destination == m.destination) {
            return Err(ApiError::bad_request(format!(
                "Duplicate mount point: {}",
                m.destination
            )));
        }
        mounts.push(m);
        Ok(())
    };
    for bind in &req.host_config.binds {
        let parts: Vec<&str> = bind.split(':').collect();
        let (source, dest, mode) = match parts.as_slice() {
            [s, d] => (*s, *d, ""),
            [s, d, m] => (*s, *d, *m),
            _ => {
                return Err(ApiError::bad_request(format!(
                    "invalid volume specification: '{bind}'"
                )))
            }
        };
        if !dest.starts_with('/') {
            return Err(ApiError::bad_request(format!(
                "invalid volume specification: '{bind}': invalid mount config: mount path must be absolute"
            )));
        }
        let read_only = mode.split(',').any(|o| o == "ro");
        if source.starts_with('/') {
            // `-v` creates a missing host directory, as Docker does, unless
            // the path stands for a socket (the Docker socket's own path).
            let path = std::path::Path::new(source);
            if !path.exists() && socket_source(path, &engine.config.socket).is_none() {
                std::fs::create_dir_all(path)
                    .map_err(|e| ApiError::internal(format!("create bind source {source}: {e}")))?;
            }
            add(MountRecord {
                kind: "bind".into(),
                source: source.into(),
                destination: dest.into(),
                read_only,
                mode: mode.into(),
                ..default_mount()
            })?;
        } else {
            let (vol, _) = engine.volumes.create(
                &engine.store,
                Some(source),
                BTreeMap::new(),
                BTreeMap::new(),
                false,
            )?;
            add(MountRecord {
                kind: "volume".into(),
                source: vol.name,
                destination: dest.into(),
                read_only,
                mode: mode.into(),
                copy_up: !mode.split(',').any(|o| o == "nocopy"),
                ..default_mount()
            })?;
        }
    }
    for m in &req.host_config.mounts {
        if !m.target.starts_with('/') {
            return Err(ApiError::bad_request(format!(
                "invalid mount config: mount path must be absolute: {}",
                m.target
            )));
        }
        match m.kind.as_str() {
            "bind" => {
                if !std::path::Path::new(&m.source).exists() {
                    return Err(ApiError::bad_request(format!(
                        "invalid mount config for type \"bind\": bind source path does not exist: {}",
                        m.source
                    )));
                }
                add(MountRecord {
                    kind: "bind".into(),
                    source: m.source.clone(),
                    destination: m.target.clone(),
                    read_only: m.read_only,
                    ..default_mount()
                })?;
            }
            "volume" => {
                let labels = m
                    .volume_options
                    .as_ref()
                    .map(|o| o.labels.clone())
                    .unwrap_or_default();
                let anonymous = m.source.is_empty();
                let (vol, _) = engine.volumes.create(
                    &engine.store,
                    (!m.source.is_empty()).then_some(m.source.as_str()),
                    labels,
                    BTreeMap::new(),
                    anonymous,
                )?;
                let subpath = m
                    .volume_options
                    .as_ref()
                    .map(|o| o.subpath.clone())
                    .filter(|s| !s.is_empty());
                add(MountRecord {
                    kind: "volume".into(),
                    source: vol.name,
                    destination: m.target.clone(),
                    read_only: m.read_only,
                    copy_up: !m.volume_options.as_ref().is_some_and(|o| o.no_copy)
                        && subpath.is_none(),
                    subpath,
                    ..default_mount()
                })?;
            }
            "tmpfs" => {
                let mut options = Vec::new();
                if let Some(t) = &m.tmpfs_options {
                    if t.size_bytes > 0 {
                        options.push(format!("size={}", t.size_bytes));
                    }
                    if t.mode > 0 {
                        options.push(format!("mode={:o}", t.mode));
                    }
                }
                add(MountRecord {
                    kind: "tmpfs".into(),
                    destination: m.target.clone(),
                    read_only: m.read_only,
                    options,
                    ..default_mount()
                })?;
            }
            other => {
                return Err(ApiError::bad_request(format!(
                    "mount type \"{other}\" is not supported"
                )))
            }
        }
    }
    for (dest, opts) in &req.host_config.tmpfs {
        add(MountRecord {
            kind: "tmpfs".into(),
            destination: dest.clone(),
            options: opts
                .split(',')
                .filter(|o| !o.is_empty())
                .map(str::to_string)
                .collect(),
            ..default_mount()
        })?;
    }
    // `--volumes-from`: another container's volumes and binds, at the same
    // paths, read-only with `ro` among the mode's options (`:ro`, `:ro,z`).
    // The mode only narrows: what the other container has read-only stays
    // read-only with `:rw` too, as with Docker.
    for from in &req.host_config.volumes_from {
        let (name, mode) = from.split_once(':').unwrap_or((from.as_str(), ""));
        let read_only = mode.split(',').any(|o| o == "ro");
        let other = engine
            .find_container(name)
            .ok_or_else(|| ApiError::no_such_container(name))?;
        for m in other.record().mounts {
            if m.kind == "tmpfs" || mounts.iter().any(|o| o.destination == m.destination) {
                continue;
            }
            mounts.push(MountRecord {
                read_only: m.read_only || read_only,
                copy_up: false,
                share: None,
                ..m
            });
        }
    }
    // Anonymous volumes the client asked for (`docker run -v /data`) and
    // the ones the image declares (`VOLUME` in its Dockerfile), for every
    // path nothing else is mounted on, as Docker creates them. Each starts
    // with the image's content at its path.
    let image_volumes: Vec<String> = image.container_config()["Volumes"]
        .as_object()
        .map(|v| v.keys().cloned().collect())
        .unwrap_or_default();
    let mut wanted: Vec<String> = req.config.volumes.keys().cloned().collect();
    for dest in image_volumes {
        if !wanted.contains(&dest) {
            wanted.push(dest);
        }
    }
    for dest in &wanted {
        let dest = normalize_destination(dest);
        if mounts
            .iter()
            .any(|m| normalize_destination(&m.destination) == dest)
        {
            continue;
        }
        let (vol, _) =
            engine
                .volumes
                .create(&engine.store, None, BTreeMap::new(), BTreeMap::new(), true)?;
        mounts.push(MountRecord {
            kind: "volume".into(),
            source: vol.name,
            destination: dest,
            copy_up: true,
            ..default_mount()
        });
    }
    // Socket binds use the socket bridge. Each regular file gets a private
    // export containing just its inode, including for shared guests.
    let engine_socket = engine.config.socket.clone();
    let mut shares: Vec<crate::data::storage::HostMount> = Vec::new();
    let mut sockets = Vec::new();
    for m in mounts.iter_mut() {
        let host_path: PathBuf = match m.kind.as_str() {
            "bind" => PathBuf::from(&m.source),
            "volume" => engine.volumes.mountpoint(&m.source),
            _ => continue,
        };
        if m.kind == "bind" {
            if let Some(socket) = socket_source(&host_path, &engine_socket) {
                m.socket = true;
                sockets.push(crate::config::PublishedSocketConfig {
                    direction: smolvm_protocol::publish_socket::SocketDirection::Mount,
                    guest_path: m.destination.clone(),
                    host_path: Some(socket.to_string_lossy().into_owned()),
                    baud: None,
                });
                continue;
            }
        }
        let (dir, subpath) = if m.kind == "volume" {
            (host_path, m.subpath.clone())
        } else if host_path.is_dir() {
            (host_path, None)
        } else {
            let share = file_shares.prepare(&engine.store.container_dir(id), &host_path)
                .map_err(|e| ApiError::bad_request(format!(
                    "cannot bind {} in isolation: {e}. File binds require a regular file on the engine filesystem.",
                    host_path.display()
                )))?;
            let dir = share.path().to_path_buf();
            m.isolated_file = true;
            (dir, Some("file".to_owned()))
        };
        let dir = dir.canonicalize().unwrap_or(dir);
        let target = if subpath.is_none() {
            PathBuf::from(&m.destination)
        } else {
            PathBuf::from(format!("/run/smolvm-shares/{}", shares.len()))
        };
        let index = match shares.iter().position(|s| {
            s.source == dir
                && s.read_only == m.read_only
                && subpath.is_some()
                && s.target.starts_with("/run/smolvm-shares")
        }) {
            Some(i) => i,
            None => {
                shares.push(crate::data::storage::HostMount {
                    source: dir,
                    target,
                    read_only: m.read_only,
                    staged: false,
                    recorded_ownership: true,
                    owner: None,
                });
                shares.len() - 1
            }
        };
        m.share = Some(index);
        m.subpath = subpath;
    }
    Ok((mounts, shares, sockets))
}

#[derive(Default)]
struct FileShares {
    container: Option<PathBuf>,
    dirs: Vec<tempfile::TempDir>,
}

impl Drop for FileShares {
    fn drop(&mut self) {
        self.dirs.clear();
        if let Some(path) = &self.container {
            // Transfer preflight treats an empty record as a damaged container.
            // Only remove the directory we created, and only while empty.
            let _ = std::fs::remove_dir(path);
        }
    }
}

impl FileShares {
    fn prepare(
        &mut self,
        container: &std::path::Path,
        path: &std::path::Path,
    ) -> std::io::Result<&tempfile::TempDir> {
        use std::os::unix::fs::MetadataExt;
        let source = path.canonicalize()?;
        let before = source.symlink_metadata()?;
        if !before.is_file() {
            return Err(std::io::Error::other("expected a regular file"));
        }
        if self.container.is_none() {
            std::fs::create_dir(container)?;
            self.container = Some(container.to_owned());
        }
        let dir = tempfile::Builder::new()
            .prefix("bind-")
            .tempdir_in(container)?;
        let target = dir.path().join("file");
        std::fs::hard_link(source, &target)?;
        let after = target.symlink_metadata()?;
        if !after.is_file() || (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(std::io::Error::other("file changed while preparing bind"));
        }
        self.dirs.push(dir);
        Ok(self.dirs.last().unwrap())
    }
}

/// A mount destination without a trailing slash, so `/data/` and `/data`
/// are the same path.
fn normalize_destination(dest: &str) -> String {
    let trimmed = dest.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".into()
    } else {
        trimmed.to_string()
    }
}

fn default_mount() -> MountRecord {
    MountRecord {
        kind: String::new(),
        source: String::new(),
        destination: String::new(),
        read_only: false,
        share: None,
        subpath: None,
        isolated_file: false,
        mode: String::new(),
        options: Vec::new(),
        copy_up: false,
        socket: false,
    }
}

/// The host socket a bind of `path` stands for: the path itself when it is a
/// Unix socket, and the engine's own socket for `/var/run/docker.sock` (the
/// path containers conventionally mount) when nothing else listens there.
fn socket_source(path: &std::path::Path, engine_socket: &std::path::Path) -> Option<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    let is_socket = |p: &std::path::Path| {
        std::fs::metadata(p)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    };
    if path == engine_socket
        || std::fs::canonicalize(path).ok().as_deref()
            == std::fs::canonicalize(engine_socket).ok().as_deref()
    {
        return Some(engine_socket.to_path_buf());
    }
    if path == std::path::Path::new("/var/run/docker.sock")
        || path == std::path::Path::new("/run/docker.sock")
    {
        if is_socket(path) && std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Some(path.to_path_buf());
        }
        return Some(engine_socket.to_path_buf());
    }
    is_socket(path).then(|| path.to_path_buf())
}

/// Host ports for the container's published ports, allocating free ones for
/// `-P` and for bindings without a host port.
fn resolve_ports(
    engine: &Engine,
    config: &mut ContainerConfig,
    host: &HostConfig,
) -> ApiResult<Vec<PublishedPort>> {
    if host.network_mode == "host" {
        return Ok(Vec::new());
    }
    let taken: BTreeSet<(u16, String)> = engine
        .containers
        .read()
        .values()
        .flat_map(|c| c.record().ports.into_iter().map(|p| (p.host_port, p.proto)))
        .collect();
    let mut out: Vec<PublishedPort> = Vec::new();
    let parse_key = |key: &str| -> ApiResult<(u16, String)> {
        let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        let port: u16 = port
            .parse()
            .map_err(|_| ApiError::bad_request(format!("invalid port specification: {key}")))?;
        let proto = proto.to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            return Err(ApiError::bad_request(format!(
                "protocol {proto} is not supported (tcp and udp are)"
            )));
        }
        Ok((port, proto))
    };
    let mut keys: Vec<(String, Vec<super::model::PortBinding>)> = host
        .port_bindings
        .iter()
        .map(|(k, v)| (k.clone(), v.clone().unwrap_or_default()))
        .collect();
    if host.publish_all_ports {
        for key in config.exposed_ports.keys() {
            if !keys.iter().any(|(k, _)| k == key) {
                keys.push((key.clone(), vec![super::model::PortBinding::default()]));
            }
        }
    }
    for (key, bindings) in keys {
        let (container_port, proto) = parse_key(&key)?;
        config
            .exposed_ports
            .entry(format!("{container_port}/{proto}"))
            .or_insert_with(|| serde_json::json!({}));
        let bindings = if bindings.is_empty() {
            vec![super::model::PortBinding::default()]
        } else {
            bindings
        };
        for b in bindings {
            // No address means every interface, as with Docker.
            let host_ip: std::net::IpAddr = match b
                .host_ip
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
            {
                "" => std::net::Ipv4Addr::UNSPECIFIED.into(),
                ip => ip.parse().map_err(|_| {
                    ApiError::bad_request(format!(
                        "invalid host IP address {:?} for port {key}",
                        b.host_ip
                    ))
                })?,
            };
            let used = |port: u16| {
                taken.contains(&(port, proto.clone()))
                    || out.iter().any(|p| p.host_port == port && p.proto == proto)
            };
            let host_port = match b.host_port.trim() {
                "" | "0" => free_port(&proto, host_ip, &used)?,
                range if range.contains('-') => {
                    let (lo, hi) = range.split_once('-').unwrap();
                    let lo: u16 = lo.parse().map_err(|_| {
                        ApiError::bad_request(format!("invalid port range {range}"))
                    })?;
                    let hi: u16 = hi.parse().map_err(|_| {
                        ApiError::bad_request(format!("invalid port range {range}"))
                    })?;
                    (lo..=hi)
                        .find(|p| !used(*p) && port_free(&proto, host_ip, *p))
                        .ok_or_else(|| {
                            ApiError::internal(format!("no free host port in {range}"))
                        })?
                }
                p => p
                    .parse()
                    .map_err(|_| ApiError::bad_request(format!("invalid host port {p}")))?,
            };
            if used(host_port) {
                return Err(ApiError::internal(format!(
                    "Bind for {}:{host_port} failed: port is already allocated",
                    show_ip(host_ip)
                )));
            }
            out.push(PublishedPort {
                container_port,
                proto: proto.clone(),
                host_ip: host_ip.to_string(),
                host_port,
            });
        }
    }
    Ok(out)
}

/// An address as Docker prints it beside a port: IPv6 in brackets.
fn show_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    }
}

fn port_free(proto: &str, ip: std::net::IpAddr, port: u16) -> bool {
    if proto == "udp" {
        std::net::UdpSocket::bind((ip, port)).is_ok()
    } else {
        std::net::TcpListener::bind((ip, port)).is_ok()
    }
}

fn free_port(proto: &str, ip: std::net::IpAddr, used: &dyn Fn(u16) -> bool) -> ApiResult<u16> {
    for _ in 0..64 {
        let port = if proto == "udp" {
            std::net::UdpSocket::bind((ip, 0))
                .and_then(|s| s.local_addr())
                .map(|a| a.port())
        } else {
            std::net::TcpListener::bind((ip, 0))
                .and_then(|s| s.local_addr())
                .map(|a| a.port())
        }
        .map_err(|e| ApiError::internal(format!("allocate a host port: {e}")))?;
        if !used(port) {
            return Ok(port);
        }
    }
    Err(ApiError::internal("no free host port"))
}

// ============================================================================
// Start, exit, stop
// ============================================================================

/// `POST /containers/{id}/start`. `Ok(false)` when it already runs.
pub(crate) async fn start(engine: &Arc<Engine>, c: &Arc<Container>) -> ApiResult<bool> {
    let _op = c.op.lock().await;
    start_locked(engine, c).await
}

async fn start_locked(engine: &Arc<Engine>, c: &Arc<Container>) -> ApiResult<bool> {
    let _admission = c.admit_mutation(engine, false)?;
    if engine.owner.as_deref() != Some(c.id().as_str()) {
        return Err(ApiError::internal(
            "only the owning supervisor may start this workload",
        ));
    }
    if c.is_running() && !exit_cleanup::pending(&c.record()) {
        return Ok(false);
    }
    // A machine still shutting down after the last exit must finish first.
    let _vm = c.vm.clone().lock_owned().await;
    let record = c.record();
    if record
        .mounts
        .iter()
        .any(|mount| mount.kind == "bind" && mount.subpath.is_some() && !mount.isolated_file)
    {
        return Err(ApiError::conflict(
            "recreate this container to isolate its single-file bind mounts",
        ));
    }
    if exit_cleanup::pending(&record) {
        return Err(ApiError::conflict(
            "container exit cleanup requires recovery",
        ));
    }
    if record.state.status == "removing" {
        return Err(ApiError::conflict("container is being removed"));
    }
    let execution_generation = c.reserve_execution_generation(engine)?;
    if record.host_config.network_mode == "host" {
        // Older versions stored host mode while creating a bridge VM. Correct
        // that stopped machine in place, preserving its image and disk data.
        let stored = engine
            .db
            .get_vm(&record.machine)
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| ApiError::internal("host-network container machine is missing"))?;
        if stored.network_backend != Some(crate::network::NetworkBackend::Host) {
            engine
                .db
                .update_vm_durable(&record.machine, |vm| {
                    vm.network = true;
                    vm.network_backend = Some(crate::network::NetworkBackend::Host);
                    vm.switch = None;
                    vm.ports.clear();
                    vm.udp_ports.clear();
                    vm.listen_addresses.clear();
                })
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
        if !record.networks.contains_key("host") || !record.ports.is_empty() {
            let networks = super::network::host_membership(engine, &record.name)?;
            c.update(engine, |r| {
                r.networks = networks;
                r.ports.clear();
            });
        }
    }
    if record.host_config.network_mode == "none" {
        // Older versions let `--dns` turn the machine's network on.
        without_network(engine, &record.machine)?;
    }
    super::network::before_start(engine, c).await?;
    let record = c.record();

    // A container that shares another's network runs in its machine.
    if let Some(host) = record.network_host().map(str::to_string) {
        let (socket, image_lease) = match guest_machine(engine, c, &host).await {
            Ok(prepared) => prepared,
            Err(e) => {
                c.update(engine, |r| r.state.error = e.message.clone());
                remove_after_failed_start(engine, c);
                return Err(e);
            }
        };
        // Its image may be an archive this host fetched just now.
        let record = c.record();
        return run_container(
            engine,
            c,
            &record,
            None,
            socket,
            image_lease,
            execution_generation,
        )
        .await;
    }

    // Boot the machine and make sure the image is in its storage.
    let e = engine.clone();
    let machine = record.machine.clone();
    let pull_ref = record.pull_ref.clone();
    let first_start = record.state.started_at == super::util::ZERO_TIME;
    let booted = tokio::task::spawn_blocking(
        move || -> crate::Result<(crate::embedded::handle::VmHandle, bool)> {
            // A first start branches from the image's warm base when it can.
            let branched = if first_start {
                super::warm::branch(&e, &machine)
            } else {
                None
            };
            let is_branch = branched.is_some();
            let handle = match branched {
                Some(handle) => handle,
                None => crate::embedded::control::start_vm(&e.db, &machine)?.handle,
            };
            let mut client = crate::agent::AgentClient::connect_with_retry(handle.agent_socket())?;
            if client.query(&pull_ref)?.is_none() {
                client.pull_with_registry_config(&pull_ref)?;
            }
            Ok((handle, is_branch))
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let (handle, branched) = match booted {
        Ok(h) => h,
        Err(err) => {
            let msg = format!("failed to start container {}: {err}", record.short_id());
            c.update(engine, |r| r.state.error = msg.clone());
            stop_machine(engine, &record.machine, None).await;
            remove_after_failed_start(engine, c);
            return Err(ApiError::internal(msg));
        }
    };
    let socket = handle.agent_socket();

    // The container's other networks go on its interface before anything
    // in it runs.
    let addressed = if branched {
        super::network::after_branch(&socket, &record).await
    } else {
        super::network::after_boot(&socket, &record).await
    };
    if let Err(e) = addressed {
        let mut handle = handle;
        let _ = tokio::task::spawn_blocking(move || handle.stop()).await;
        stop_machine(engine, &record.machine, None).await;
        remove_after_failed_start(engine, c);
        return Err(e);
    }
    run_container(
        engine,
        c,
        &record,
        Some(handle),
        socket,
        None,
        execution_generation,
    )
    .await
}

/// Run the container's command in the booted machine behind `socket`
/// (`handle` is the machine's own, `None` for a container that runs in
/// another container's machine) and carry its I/O until it exits.
async fn run_container(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    record: &ContainerRecord,
    handle: Option<crate::embedded::handle::VmHandle>,
    socket: PathBuf,
    mut image_lease: Option<super::image_share::Lease>,
    execution_generation: u64,
) -> ApiResult<bool> {
    let record = record.clone();
    let spec = start_spec(engine, &record);
    let origin = smolvm_protocol::container_session::Origin {
        generation: execution_generation,
        started_at: super::util::now_rfc3339(),
    };
    let mut session = super::container_session::Session::new(
        socket.clone(),
        spec.overlay_id.clone(),
        origin.clone(),
    );
    let started = async {
        super::archive::apply_pending(engine, c, &socket)
            .await
            .map_err(|e| std::io::Error::other(e.message))?;
        session.start(spec).await
    }
    .await;
    match started {
        Ok(()) => {
            if let Some(lease) = &mut image_lease {
                lease.prepared();
            }
        }
        Err(err) => {
            c.input.finish();
            if let Err(cleanup) = session.cancel_and_forget().await {
                tracing::warn!(container = %record.id, error = %cleanup, "could not release failed container session");
            }
            if let Some(lease) = image_lease {
                lease.release().await;
            }
            let msg = format!(
                "failed to create task for container: failed to create shim task: OCI runtime create failed: {err}"
            );
            let code = if msg.contains("executable file not found")
                || msg.contains("no such file or directory")
            {
                127
            } else if msg.contains("permission denied") {
                126
            } else {
                128
            };
            c.update(engine, |r| {
                r.state.error = msg.clone();
                r.state.exit_code = code;
            });
            if let Some(mut handle) = handle {
                let e = engine.clone();
                let machine = record.machine.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let reviewed = crate::embedded::control::get_record(&e.db, &machine)?;
                    handle.stop()?;
                    crate::embedded::control::mark_stopped_for_record(&e.db, &reviewed)
                })
                .await;
            } else {
                release_guest_shares(engine, &record).await;
            }
            remove_after_failed_start(engine, c);
            return Err(ApiError::bad_request(msg));
        }
    };

    supervise_container(engine, c, record, handle, socket, image_lease, session).await
}

fn supervise_container<'a>(
    engine: &'a Arc<Engine>,
    c: &'a Arc<Container>,
    record: ContainerRecord,
    handle: Option<crate::embedded::handle::VmHandle>,
    socket: PathBuf,
    image_lease: Option<super::image_share::Lease>,
    mut session: super::container_session::Session,
) -> futures_util::future::BoxFuture<'a, ApiResult<bool>> {
    Box::pin(async move {
        let origin = session.origin().clone();
        let mut saved = saved_execution(engine, &record, &session)?;
        saved.image_generation = image_lease
            .as_ref()
            .map(|lease| lease.generation().to_owned());
        let process_paused = saved.process_paused;
        // Failure to retain the identity must not silently create unrecoverable
        // execution; the caller still owns the VM handle until this succeeds.
        if let Err(error) = c.update_durable(engine, |r| {
            r.saved_execution = Some(saved);
            r.execution_suspended = false;
        }) {
            if record.saved_execution.is_none() {
                let _ = session.cancel_and_forget().await;
                if let Some(lease) = image_lease {
                    lease.release().await;
                }
            }
            return Err(error);
        }
        let pid = match &handle {
            Some(handle) => handle.child_pid().unwrap_or(0) as i64,
            // Recovery already verified the backing VM and read its current PID;
            // another container's persisted status may still describe the pause.
            None if record.saved_execution.is_some() => record.state.pid,
            None => record
                .network_host()
                .and_then(|h| engine.find_container(h))
                .map(|h| h.record().state.pid)
                .unwrap_or(record.state.pid),
        };
        c.update(engine, |r| {
            r.agent_socket = Some(socket.clone());
            r.state.status = if process_paused { "paused" } else { "running" }.into();
            r.state.pid = pid;
            r.state.exit_code = 0;
            r.state.error.clear();
            r.state.oom_killed = false;
            r.running_at_shutdown = false;
            r.state.started_at = origin.started_at.clone();
            r.state.finished_at = super::util::ZERO_TIME.into();
            r.pending_archives.clear();
            if r.config.healthcheck.as_ref().is_some_and(health_enabled) {
                r.state.health = Some(HealthRecord {
                    status: "starting".into(),
                    failing_streak: 0,
                    log: Vec::new(),
                });
            }
        });
        let health = record
            .config
            .healthcheck
            .clone()
            .filter(health_enabled)
            .map(|h| tokio::spawn(health_loop(engine.clone(), c.clone(), h)).abort_handle());
        let process_started = crate::process::process_start_time(pid as i32);
        *c.running.lock() = Some(Running {
            socket,
            vm: handle,
            _health: health,
        });
        if record.saved_execution.is_none() {
            c.emit(engine, "start", &[]);
        } else if !process_paused && (record.execution_suspended || record.state.status == "paused")
        {
            c.emit(engine, "unpause", &[]);
        }

        // Carry the container's I/O until its command exits.
        let e = engine.clone();
        let container = c.clone();
        let tty = record.config.tty;
        let log_path = super::logs::path(&engine.store, &record.id);
        // Checked at create; a record that predates the check gets the default.
        let log_limits =
            super::logs::Limits::of(&record.host_config.log_config).unwrap_or_default();
        tokio::spawn(async move {
            let mut log = super::logs::LogWriter::open(&log_path, tty, log_limits).ok();
            let alive = || {
                crate::process::reap_vm_children();
                pid > 0 && crate::process::is_our_process(pid as i32, process_started)
            };
            let result = session
            .pump(
                &container.input,
                |stream, data| {
                    if let Some(log) = log.as_mut() {
                        log.write(stream, &data);
                    }
                    container.log_written.notify_waiters();
                    let _ = container
                        .output
                        .send(Output::Data(stream, axum::body::Bytes::from(data)));
                },
                |message| {
                    tracing::warn!(container = %record.id, message, "container session recovery");
                    container.update(&e, |r| r.state.error = message.to_string());
                    container.emit(&e, "smol-recovery", &[("message", message.to_string())]);
                },
                |origin| {
                    container.update(&e, |r| r.state.started_at = origin.started_at.clone());
                },
                alive,
            )
            .await;
            let exit = match result {
                // Retain the guest's terminal result until host cleanup is
                // durable: admission may defer teardown across cancellation.
                Ok(exit) => exit,
                Err(error) => {
                    if retain_saved_execution(&e, &container, &session, pid, process_started).await
                    {
                        if let Some(log) = log.as_mut() {
                            log.flush();
                        }
                        container.log_written.notify_waiters();
                        // A shared-VM container retains its durable image reference
                        // until that execution exits, including across supervisor exit.
                        drop(image_lease);
                        return;
                    }
                    // This is an execution-management failure, not an observed
                    // process status or OOM kill. Keep the reason in Docker inspect.
                    container.update(&e, |r| {
                        r.state.error = format!("Container execution lost: {error}")
                    });
                    if alive() {
                        let _ = session.cancel_and_forget().await;
                    }
                    Exit {
                        code: 255,
                        oom: false,
                    }
                }
            };
            if let Some(log) = log.as_mut() {
                log.flush();
            }
            container.log_written.notify_waiters();
            // saved_execution retains the image reference until admitted,
            // recoverable cleanup of the original VM's exports succeeds.
            drop(image_lease);
            on_exit(e, container, exit, Some(&mut session)).await;
        });
        Ok(true)
    })
}

fn internal_execution(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal(format!("retain container execution: {error}"))
}

fn saved_execution(
    engine: &Engine,
    record: &ContainerRecord,
    session: &super::container_session::Session,
) -> ApiResult<SavedExecution> {
    let host = record
        .network_host()
        .and_then(|id| engine.find_container(id))
        .map(|c| c.record());
    let owner = host.as_ref().unwrap_or(record);
    let vm = engine
        .db
        .get_vm(&owner.machine)
        .map_err(internal_execution)?
        .ok_or_else(|| ApiError::conflict("container machine is missing"))?;
    if vm.labels.get(MACHINE_LABEL) != Some(&owner.id) {
        return Err(ApiError::conflict("container machine ownership changed"));
    }
    let identity = vm
        .database_identity
        .as_ref()
        .ok_or_else(|| ApiError::conflict("container machine has no durable identity"))?;
    Ok(SavedExecution {
        container_generation: session.origin().generation,
        machine_execution_identity: Some(vm.execution_identity.clone().ok_or_else(|| {
            ApiError::conflict("container machine has no durable execution identity")
        })?),
        machine_execution: Some(crate::db::transfer_admission::Member {
            name: vm.name.clone(),
            generation: Some(identity.generation().to_owned()),
            created_at: vm.created_at,
            pid: vm.pid,
            pid_start_time: vm.pid_start_time,
        }),
        session: session.saved(),
        machine: vm.name,
        machine_created_at: vm.created_at,
        owner: owner.id.clone(),
        process_paused: record
            .saved_execution
            .as_ref()
            .is_some_and(|saved| saved.process_paused),
        image_generation: None,
    })
}

fn retained_machine(
    engine: &Engine,
    saved: &SavedExecution,
) -> ApiResult<Option<crate::config::VmRecord>> {
    let vm = engine
        .db
        .get_vm(&saved.machine)
        .map_err(internal_execution)?;
    if vm.as_ref().is_some_and(|vm| {
        vm.created_at != saved.machine_created_at
            || vm.labels.get(MACHINE_LABEL) != Some(&saved.owner)
    }) {
        return Err(ApiError::conflict(
            "saved container machine ownership changed",
        ));
    }
    Ok(vm)
}

async fn retain_saved_execution(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    session: &super::container_session::Session,
    original_pid: i64,
    original_start: Option<u64>,
) -> bool {
    let _vm_guard = c.vm.lock().await;
    let record = c.record();
    let Some(mut saved) = record.saved_execution else {
        return false;
    };
    let uncertainty = match retained_machine(engine, &saved) {
        Ok(Some(vm)) => {
            let paused = vm.paused_checkpoint.is_some()
                && matches!(
                    vm.state,
                    crate::config::RecordState::Paused | crate::config::RecordState::Pausing
                );
            let resumed = vm.is_process_alive()
                && !crate::process::is_our_process(original_pid as i32, original_start);
            if !paused && !resumed {
                return false;
            }
            None
        }
        Ok(None) => return false,
        // An unreadable or replaced owner is not proof that this execution
        // ended. Keep its authority for recovery without touching another VM.
        Err(error) => Some(error.message),
    };
    saved.session = session.saved();
    if let Err(error) = c.update_durable(engine, |record| {
        record.saved_execution = Some(saved);
        record.execution_suspended = true;
        record.state.status = "paused".into();
        record.state.pid = 0;
        record.state.error = uncertainty.unwrap_or_default();
    }) {
        // The start's identity is already durable. Keep that recovery authority
        // and never translate a storage error into process cleanup or restart.
        tracing::error!(container = %c.id(), error = %error.message, "cannot retain current container cursors");
        let mut record = c.record.lock();
        record.execution_suspended = true;
        record.state.status = "paused".into();
        record.state.error = error.message;
    }
    if let Some(mut running) = c.running.lock().take() {
        if let Some(health) = running._health.take() {
            health.abort();
        }
        if let Some(handle) = running.vm.take() {
            handle.detach();
        }
    }
    c.input.finish();
    let _ = c.output.send(Output::End);
    true
}

/// Reconcile only the private supervisor's own saved execution before serving
/// a request. Observation never resumes a paused machine.
pub(crate) async fn reconcile_owner(engine: &Arc<Engine>) -> ApiResult<()> {
    let Some(c) = engine
        .owner
        .as_deref()
        .and_then(|id| engine.find_container(id))
    else {
        return Ok(());
    };
    if c.running.lock().is_some()
        || c.record().saved_execution.is_none()
        || exit_cleanup::pending(&c.record())
    {
        return Ok(());
    }
    let _op = c.op.lock().await;
    if c.running.lock().is_none() {
        restore_saved_execution(engine, &c, false).await?;
    }
    Ok(())
}

async fn restore_saved_execution(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    resume: bool,
) -> ApiResult<bool> {
    let _vm_guard = c.vm.lock().await;
    if c.running.lock().is_some() {
        return Ok(true);
    }
    let mut record = c.record();
    let Some(saved) = record.saved_execution.clone() else {
        return Ok(false);
    };
    let Some(mut vm) = retained_machine(engine, &saved)? else {
        return Ok(false);
    };
    if vm.paused_checkpoint.is_some() {
        if !resume {
            if !record.execution_suspended
                || record.state.status != "paused"
                || record.state.pid != 0
            {
                c.update(engine, |record| {
                    record.execution_suspended = true;
                    record.state.status = "paused".into();
                    record.state.pid = 0;
                });
            }
            return Ok(true);
        }
        let name = saved.machine.clone();
        tokio::task::spawn_blocking(move || {
            crate::embedded::EmbeddedRuntime::new()?.resume_machine_detached(&name)
        })
        .await
        .map_err(internal_execution)?
        .map_err(internal_execution)?;
        vm = retained_machine(engine, &saved)?
            .ok_or_else(|| ApiError::conflict("saved machine disappeared"))?;
    }
    if !vm.is_process_alive() {
        return Ok(false);
    }
    let name = saved.machine.clone();
    let socket = tokio::task::spawn_blocking(move || {
        crate::agent::AgentManager::for_vm(&name)
            .map(|manager| manager.vsock_socket().to_path_buf())
    })
    .await
    .map_err(internal_execution)?
    .map_err(internal_execution)?;
    let image_lease = if let Some(generation) = saved.image_generation {
        let root = engine.store.root().to_path_buf();
        let machine = saved.machine.clone();
        let host = saved.owner.clone();
        let owner = record.id.clone();
        let share = record.guest_image_share();
        Some(
            tokio::task::spawn_blocking(move || {
                super::image_share::Lease::recover(&root, machine, &host, generation, owner, share)
            })
            .await
            .map_err(internal_execution)?
            .map_err(internal_execution)?,
        )
    } else {
        None
    };
    let session = super::container_session::Session::from_saved(
        socket.clone(),
        overlay_id(&record),
        saved.session,
    )
    .await
    .map_err(internal_execution)?;
    record.state.pid = vm.pid.unwrap_or(0) as i64;
    supervise_container(engine, c, record, None, socket, image_lease, session).await
}

/// A start that failed leaves an auto-remove container to be removed, as the
/// client that asked for `--rm` waits for exactly that.
fn remove_after_failed_start(engine: &Arc<Engine>, c: &Arc<Container>) {
    let _ = c.output.send(Output::End);
    if c.record().host_config.auto_remove {
        let (e, c) = (engine.clone(), c.clone());
        // Transfer lifetime ownership before the failed start request returns.
        let activity = engine.activity.hold();
        tokio::spawn(async move {
            let _activity = activity;
            let _ = remove(&e, &c, true, true).await;
        });
    }
}

/// The agent request that runs the container's command.
pub(super) fn start_spec(
    engine: &Engine,
    record: &ContainerRecord,
) -> smolvm_protocol::ContainerStartSpec {
    use smolvm_protocol::ContainerMount;
    let mut mounts: Vec<&MountRecord> = record.mounts.iter().filter(|m| !m.socket).collect();
    mounts.sort_by_key(|m| std::path::Path::new(&m.destination).components().count());
    let mounts = mounts
        .into_iter()
        .map(|m| match m.kind.as_str() {
            "tmpfs" => ContainerMount::Tmpfs {
                target: m.destination.clone(),
                options: m.options.clone(),
            },
            _ if record.network_host().is_some() => {
                let index = m.share.unwrap_or(0);
                ContainerMount::Attached {
                    share: record.guest_share_name(index),
                    subpath: m.subpath.clone(),
                    target: m.destination.clone(),
                    read_only: record
                        .guest_shares
                        .get(index)
                        .map(|s| s.read_only)
                        .unwrap_or(m.read_only),
                    copy_up: m.copy_up,
                }
            }
            _ => ContainerMount::Share {
                tag: crate::data::storage::HostMount::mount_tag(m.share.unwrap_or(0)),
                subpath: m.subpath.clone(),
                target: m.destination.clone(),
                read_only: m.read_only,
                copy_up: m.copy_up,
            },
        })
        .collect();
    // A container that shares another's network shares its name and its
    // hosts file too, as with Docker.
    let host = record
        .network_host()
        .and_then(|h| engine.find_container(h))
        .map(|h| h.record());
    let names = host.as_ref().unwrap_or(record);
    let mut argv = vec![record.path.clone()];
    argv.extend(record.args.iter().cloned());
    let env = record
        .config
        .env
        .iter()
        .filter_map(|e| {
            e.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();
    let mut hosts: Vec<(String, String)> = super::network::hosts_entries(engine, names);
    for entry in &record.host_config.extra_hosts {
        let (name, ip) = entry
            .split_once(':')
            .or_else(|| entry.split_once('='))
            .unwrap_or((entry.as_str(), ""));
        let ip = if ip == "host-gateway" {
            super::network::host_gateway(names)
        } else {
            ip.to_string()
        };
        if !ip.is_empty() {
            hosts.push((ip, name.to_string()));
        }
    }
    smolvm_protocol::ContainerStartSpec {
        id: record.id.clone(),
        image: record.pull_ref.clone(),
        overlay_id: overlay_id(record),
        command: argv,
        env,
        workdir: (!record.config.working_dir.is_empty()).then(|| record.config.working_dir.clone()),
        user: (!record.config.user.is_empty()).then(|| record.config.user.clone()),
        tty: record.config.tty,
        open_stdin: record.config.open_stdin,
        hostname: Some(names.config.hostname.clone()),
        hosts,
        mounts,
        read_only_rootfs: record.host_config.readonly_rootfs,
        shm_size: (record.host_config.shm_size > 0).then_some(record.host_config.shm_size as u64),
        image_source: record.image_source(),
    }
}

/// The persistent overlay a container's root filesystem lives on.
pub(crate) fn overlay_id(record: &ContainerRecord) -> String {
    // A container in another container's machine has no machine of its own;
    // its overlay is named as its machine would be.
    if record.machine.is_empty() {
        format!("docker-{}", record.short_id())
    } else {
        record.machine.clone()
    }
}

/// The container's command ended: record it, stop the machine, and apply the
/// restart policy.
async fn on_exit(
    engine: Arc<Engine>,
    c: Arc<Container>,
    exit: Exit,
    session: Option<&mut super::container_session::Session>,
) {
    // An exited command can still own deferred VM/volume cleanup. Keep its
    // existing supervisor alive until that work completes or reports an error.
    let activity = engine.activity.hold();
    let vm_guard = c.vm.clone().lock_owned().await;
    let already_reported = exit_cleanup::pending(&c.record());
    if !already_reported {
        // Keep saved_execution alongside the terminal status. Together they
        // journal pending cleanup without depending on a live VM handle.
        let mut delay = Duration::from_millis(100);
        loop {
            match c.update_durable(&engine, |r| {
                r.state.status = "exited".into();
                r.execution_suspended = false;
                r.state.pid = 0;
                r.state.exit_code = exit.code;
                r.state.oom_killed = exit.oom;
                r.state.finished_at = super::util::now_rfc3339();
                if let Some(h) = r.state.health.as_mut() {
                    h.status = "unhealthy".into();
                }
            }) {
                Ok(()) => break,
                Err(error) => {
                    tracing::warn!(container = %c.id(), error = %error.message, "could not retain container exit; cleanup deferred");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(2));
                }
            }
        }
    }
    // The journal owns recovery now; dropping a handle must not bypass admission.
    if let Some(handle) = c.running.lock().take().and_then(|mut r| r.vm.take()) {
        handle.detach();
    }
    c.input.finish();
    if !already_reported {
        let _ = c.output.send(Output::End);
        c.emit(&engine, "die", &[("exitCode", exit.code.to_string())]);
        c.exits.send_modify(|s| {
            s.exits += 1;
            s.code = exit.code;
        });
    }
    let admission = exit_cleanup::wait_for_admission(&engine, &c).await;
    // Forgetting a guest result before this point would make a supervisor crash
    // during a reservation indistinguishable from a lost execution.
    if let Some(session) = session {
        if let Err(error) = session.forget().await {
            tracing::warn!(container = %c.id(), error = %error, "could not release completed container session");
        }
    }
    let record = c.record();
    if let Err(error) = exit_cleanup::stop_original_machine(&engine, &record).await {
        c.update(&engine, |r| r.state.error = error.message.clone());
        tracing::error!(container = %c.id(), error = %error.message, "container exit cleanup requires recovery");
        return;
    }
    super::network::after_stop(&engine, &c).await;
    let restart = if record.host_config.auto_remove {
        None
    } else {
        match exit_cleanup::finish(&engine, &c) {
            Ok(restart) => restart,
            Err(error) => {
                tracing::error!(container = %c.id(), error = %error.message, "could not complete container exit cleanup");
                return;
            }
        }
    };
    drop(vm_guard);
    drop(admission);

    if record.host_config.auto_remove {
        let _ = remove(&engine, &c, true, true).await;
        return;
    }
    // The durable restarting state owns the lifetime during backoff. A new
    // transfer may defer this start, but cannot discard the queued policy.
    drop(activity);
    if let Some(generation) = restart {
        exit_cleanup::resume_restart(engine, c, generation).await;
    }
}

/// [`start_locked`] behind a box: a start spawns the task that, at the
/// exit, may start again, and the type of that cycle has to be cut somewhere.
fn start_boxed(
    engine: Arc<Engine>,
    c: Arc<Container>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApiResult<bool>> + Send>> {
    Box::pin(async move { start_locked(&engine, &c).await })
}

fn should_restart(record: &ContainerRecord, code: i64) -> bool {
    if record.user_stopped {
        return false;
    }
    let policy = &record.host_config.restart_policy;
    match policy.name.as_str() {
        "always" | "unless-stopped" => true,
        "on-failure" => {
            code != 0
                && (policy.maximum_retry_count <= 0
                    || (record.restart_count as i64) < policy.maximum_retry_count)
        }
        _ => false,
    }
}

/// Pull `pull_ref`, a registry image, into the machine behind `socket`, which
/// booted for another container's image. That image's command runs in the
/// machine and can read what its agent is sent, so the pull goes without this
/// host's saved registry logins. An image the machine cannot pull that way is
/// fetched on this host instead, with the logins a pull uses: returns the
/// `local:` archive it was fetched into, or `None` when the machine's image
/// store holds the image.
fn pull_into_joined_machine(
    socket: &std::path::Path,
    pull_ref: &str,
    runtime: &tokio::runtime::Handle,
) -> crate::Result<Option<String>> {
    let mut client = crate::agent::AgentClient::connect_with_retry(socket)?;
    client.withhold_registry_logins();
    if client.query(pull_ref)?.is_some() {
        return Ok(None);
    }
    let Err(refused) = client.pull_with_registry_config(pull_ref) else {
        return Ok(None);
    };
    tracing::debug!(image = %pull_ref, error = %refused, "fetching on the host an image the joined machine could not pull");
    let fetched = runtime
        .block_on(crate::image_store::fetch_engine_archive(
            pull_ref,
            &crate::registry::PullAuth::FromConfig,
        ))
        .map_err(|e| {
            crate::Error::agent(
                "pull image",
                format!("{refused}; fetching it on this host instead: {e}"),
            )
        })?;
    Ok(Some(fetched.local))
}

/// Get a container that shares `host`'s network ready to run in `host`'s
/// machine: `host` must be running; the container's host directories are
/// added to the machine, and its image pulled there or, when the machine
/// cannot pull it without a registry login, fetched on this host and added as
/// an archive, which the container boots from then on. Returns the machine's
/// agent socket.
pub(super) async fn guest_machine(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    host: &str,
) -> ApiResult<(PathBuf, Option<super::image_share::Lease>)> {
    let record = c.record();
    let host = engine
        .find_container(host)
        .ok_or_else(|| ApiError::no_such_container(host))?;
    let socket = host.socket().ok_or_else(|| {
        ApiError::conflict(format!(
            "cannot join network of a non running container: {}",
            host.id()
        ))
    })?;
    let host_record = host.record();
    let machine = host_record.machine;
    let host_id = host_record.id;
    let generation = host_record.state.started_at;
    let owner = record.id.clone();
    let root = engine.store.root().to_path_buf();
    let shares: Vec<(String, GuestShare)> = record
        .guest_shares
        .iter()
        .enumerate()
        .map(|(i, s)| (record.guest_share_name(i), s.clone()))
        .collect();
    let pull_ref = record.pull_ref.clone();
    let agent_socket = socket.clone();
    let (e, container) = (engine.clone(), c.clone());
    let runtime = tokio::runtime::Handle::current();
    let lease = tokio::task::spawn_blocking(
        move || -> crate::Result<Option<super::image_share::Lease>> {
            for (name, share) in &shares {
                // A share left by an earlier run of this container goes first.
                let _ = crate::attach::remove_share(&machine, name, share.read_only);
                crate::attach::add_share(&machine, name, &share.source, share.read_only)?;
            }
            let pull_ref = if crate::data::image_source::is_local_ref(&pull_ref) {
                pull_ref
            } else {
                let Some(fetched) = pull_into_joined_machine(&agent_socket, &pull_ref, &runtime)?
                else {
                    return Ok(None);
                };
                // Every later start, exec and copy boots the fetched archive.
                container
                    .update_durable(&e, |r| r.pull_ref = fetched.clone())
                    .map_err(|error| crate::Error::config("image", error.message))?;
                fetched
            };
            // A local image goes in as its archive, which the guest unpacks.
            let dir = crate::data::image_source::packed_layers_dir_for_ref(&pull_ref)
                .ok_or_else(|| crate::Error::config("image", format!("{pull_ref} is gone")))?;
            super::image_share::Lease::acquire(
                &root,
                machine,
                &host_id,
                generation,
                owner,
                super::image_share::name(&pull_ref),
                &dir,
            )
            .map(Some)
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e| {
        ApiError::internal(format!(
            "prepare the container in {}'s machine: {e}",
            host.name()
        ))
    })?;
    Ok((socket, lease))
}

/// Take a container's host directories back out of the machine it ran in.
pub(super) async fn release_guest_shares(engine: &Arc<Engine>, record: &ContainerRecord) {
    let Some(host) = record.network_host().and_then(|h| engine.find_container(h)) else {
        return;
    };
    if !host.is_running() {
        return;
    }
    let machine = host.record().machine;
    let shares: Vec<(String, bool)> = record
        .guest_shares
        .iter()
        .enumerate()
        .map(|(i, s)| (record.guest_share_name(i), s.read_only))
        .collect();
    let _ = tokio::task::spawn_blocking(move || {
        for (name, read_only) in shares {
            let _ = crate::attach::remove_share(&machine, &name, read_only);
        }
    })
    .await;
}

/// A machine's fork-source lock for removing its container. A forced remove
/// ends a start that waits on its guest instead of waiting behind it.
fn lock_to_remove(
    engine: &Engine,
    machine: &str,
    force: bool,
) -> crate::Result<crate::agent::fork::ForkSourceLock> {
    if !force {
        return crate::agent::fork::lock_fork_source(machine);
    }
    crate::agent::fork::lock_fork_source_by_force(
        machine,
        || matches!(engine.db.dependent_clones(machine), Ok(clones) if clones.is_empty()),
    )
}

/// Stop the machine behind a container, whatever state it is in.
pub(crate) async fn stop_machine(engine: &Arc<Engine>, machine: &str, timeout: Option<Duration>) {
    let e = engine.clone();
    let machine = machine.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(Some(reviewed)) = e.db.get_vm(&machine) else {
            return;
        };
        if reviewed.state == crate::config::RecordState::Running {
            let _ =
                crate::embedded::control::stop_vm_record_with_timeout(&e.db, &reviewed, timeout);
        } else {
            let _ = crate::embedded::control::mark_stopped_for_record(&e.db, &reviewed);
        }
    })
    .await;
}

/// End a running container's machine without asking its guest, for a forced
/// remove whose stop the guest did not act on, and wait for that exit to be
/// recorded as any other is: the delete that follows must not find a live
/// execution. Guest writes that were not synchronized are lost, as with
/// `machine stop --force`.
async fn power_off_machine(engine: &Arc<Engine>, c: &Arc<Container>) -> ApiResult<()> {
    let mut exits = c.subscribe_exits();
    let before = exits.borrow().exits;
    let machine = c.record().machine;
    // A container in another container's machine has none of its own to end.
    if machine.is_empty() || !c.is_running() {
        return Ok(());
    }
    let e = engine.clone();
    let ended = tokio::task::spawn_blocking(move || {
        let _source_lock = crate::agent::fork::lock_fork_source(&machine)?;
        let Some(reviewed) = e.db.get_vm(&machine)? else {
            return Ok(false);
        };
        let Some(pid) = reviewed.pid.filter(|_| reviewed.process_can_run()) else {
            return Ok(false);
        };
        let manager = crate::agent::AgentManager::for_existing_vm_record(&reviewed)?;
        manager.detach();
        manager.power_off_persisted(&reviewed, pid)?;
        Ok::<_, crate::Error>(true)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(mutation_error)?;
    if ended {
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            exits.wait_for(|s| s.exits > before),
        )
        .await;
    }
    Ok(())
}

/// Send `signal` to the container's command.
pub(crate) async fn signal(c: &Container, signal: &str) -> ApiResult<()> {
    signal_processes(c, signal, false).await
}

/// Send `signal` to the container's command, or with `all` to every process
/// in the container.
async fn signal_processes(c: &Container, signal: &str, all: bool) -> ApiResult<()> {
    let socket = c
        .socket()
        .ok_or_else(|| ApiError::conflict(format!("Container {} is not running", c.id())))?;
    let reply = super::runtime::request(
        &socket,
        &smolvm_protocol::AgentRequest::ContainerSignal {
            overlay_id: overlay_id(&c.record()),
            signal: signal.to_string(),
            all,
        },
    )
    .await
    .map_err(|e| ApiError::internal(format!("signal container: {e}")))?;
    match super::runtime::error_text(&reply) {
        Some(e) => Err(ApiError::internal(format!("signal container: {e}"))),
        None => Ok(()),
    }
}

/// `POST /containers/{id}/kill`.
pub(crate) async fn kill(engine: &Arc<Engine>, c: &Arc<Container>, sig: &str) -> ApiResult<()> {
    let _admission = c.admit_mutation(engine, false)?;
    let number = super::util::signal_number(sig)
        .ok_or_else(|| ApiError::bad_request(format!("Invalid signal: {sig}")))?;
    if c.record().execution_suspended {
        let _op = c.op.lock().await;
        restore_saved_execution(engine, c, true).await?;
    }
    if !c.is_running() {
        return Err(ApiError::conflict(format!(
            "Cannot kill container: {}: Container {} is not running",
            c.name(),
            c.id()
        )));
    }
    let stop_signal = c
        .record()
        .config
        .stop_signal
        .as_deref()
        .and_then(super::util::signal_number)
        .unwrap_or(15);
    if number == 9 || number == stop_signal {
        // A container a user kills stays down, as one they stop does.
        c.update(engine, |r| r.user_stopped = true);
    }
    c.emit(engine, "kill", &[("signal", number.to_string())]);
    let mut exits = c.subscribe_exits();
    let before = exits.borrow().exits;
    signal(c, &number.to_string()).await?;
    if number == 9 {
        // As Docker does, SIGKILL returns once the container is gone, so the
        // client's next request (usually a remove) finds it stopped.
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            exits.wait_for(|s| s.exits > before),
        )
        .await;
        let _vm = c.vm.lock().await;
    }
    Ok(())
}

/// `POST /containers/{id}/stop`. `Ok(false)` when it was not running.
pub(crate) async fn stop(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    timeout: Option<i64>,
    sig: Option<String>,
) -> ApiResult<bool> {
    let _op = c.op.lock().await;
    stop_locked(engine, c, timeout, sig).await
}

async fn stop_locked(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    timeout: Option<i64>,
    sig: Option<String>,
) -> ApiResult<bool> {
    let _admission = c.admit_mutation(engine, false)?;
    if c.record().execution_suspended {
        restore_saved_execution(engine, c, true).await?;
    }
    let record = c.record();
    if record.state.status == "restarting" || exit_cleanup::pending(&record) {
        // Stop also cancels a queued restart while teardown is finishing.
        c.update_durable(engine, |r| {
            r.user_stopped = true;
            r.running_at_shutdown = false;
            r.state.status = "exited".into();
        })?;
        return Ok(true);
    }
    if !c.is_running() {
        return Ok(false);
    }
    c.update(engine, |r| r.user_stopped = true);
    if record.state.status == "paused" {
        let _ = signal_processes(c, "SIGCONT", true).await;
        c.update(engine, |r| r.state.status = "running".into());
    }
    let timeout = timeout
        .or(record.config.stop_timeout)
        .unwrap_or(10)
        .clamp(-1, 3600);
    let sig = sig
        .or_else(|| record.config.stop_signal.clone())
        .unwrap_or_else(|| "SIGTERM".into());
    let mut exits = c.subscribe_exits();
    let before = exits.borrow().exits;
    let exited = |exits: &mut tokio::sync::watch::Receiver<ExitState>, d: Duration| {
        let mut rx = exits.clone();
        async move {
            tokio::time::timeout(d, rx.wait_for(|s| s.exits > before))
                .await
                .is_ok()
        }
    };
    let number = super::util::signal_number(&sig).unwrap_or(15);
    if number != 9 && timeout != 0 {
        c.emit(engine, "kill", &[("signal", number.to_string())]);
        let _ = signal(c, &number.to_string()).await;
        let wait = if timeout < 0 {
            Duration::from_secs(3600 * 24)
        } else {
            Duration::from_secs(timeout as u64)
        };
        if !exited(&mut exits, wait).await {
            // A machine save can race a stop begun while the command was live.
            // Resume that same execution before enforcing the elapsed timeout.
            if c.record().execution_suspended {
                restore_saved_execution(engine, c, true).await?;
            }
            c.emit(engine, "kill", &[("signal", "9".into())]);
            let _ = signal(c, "9").await;
        }
    } else {
        c.emit(engine, "kill", &[("signal", "9".into())]);
        let _ = signal(c, "9").await;
    }
    if !exited(&mut exits, Duration::from_secs(10)).await {
        if c.record().execution_suspended {
            restore_saved_execution(engine, c, true).await?;
            let _ = signal(c, "9").await;
        }
        // The agent did not end it; stop the machine, which ends everything.
        let socket_gone = c.running.lock().as_mut().and_then(|r| r.vm.take());
        if let Some(mut handle) = socket_gone {
            let _ =
                tokio::task::spawn_blocking(move || handle.stop_with_timeout(Some(Duration::ZERO)))
                    .await;
        } else if !record.machine.is_empty() {
            // Reattached execution has no launching-process handle in this
            // supervisor; its owned machine must still be stoppable.
            stop_machine(engine, &record.machine, Some(Duration::ZERO)).await;
        }
        let _ = exited(&mut exits, Duration::from_secs(30)).await;
    }
    // Wait for the machine to be down too, so an immediate start works.
    let _vm = c.vm.lock().await;
    c.emit(engine, "stop", &[]);
    Ok(true)
}

/// `POST /containers/{id}/restart`.
pub(crate) async fn restart(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    timeout: Option<i64>,
    sig: Option<String>,
) -> ApiResult<()> {
    let _op = c.op.lock().await;
    let _admission = c.admit_mutation(engine, false)?;
    stop_locked(engine, c, timeout, sig).await?;
    c.update(engine, |r| r.user_stopped = false);
    start_locked(engine, c).await?;
    c.emit(engine, "restart", &[]);
    Ok(())
}

/// `DELETE /containers/{id}`.
pub(crate) async fn remove(
    engine: &Arc<Engine>,
    c: &Arc<Container>,
    force: bool,
    volumes: bool,
) -> ApiResult<()> {
    let _admission = c.admit_mutation(engine, true)?;
    if engine.owner.is_none() {
        let request = axum::http::Request::builder()
            .method("DELETE")
            .uri(format!("/containers/{}?force={force}&v={volumes}", c.id()))
            .body(axum::body::Body::empty())
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let response = super::supervisor::forward(engine, &c.id(), request).await?;
        if !response.status().is_success() {
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let message = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|value| value["message"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "supervisor refused container removal".into());
            return Err(ApiError::new(status, message));
        }
        return Ok(());
    }
    let _op = c.op.lock().await;
    let record = c.record();
    if c.is_running() || record.state.status == "restarting" {
        if !force {
            return Err(ApiError::conflict(format!(
                "cannot remove container \"/{}\": container is running: stop the container before removing or force remove",
                record.name
            )));
        }
        stop_locked(engine, c, Some(0), Some("SIGKILL".into())).await?;
        // The stop asks the guest to end the command and then to shut down.
        // A guest that did neither must not keep its machine.
        power_off_machine(engine, c).await?;
    }
    let _vm = c.vm.lock().await;
    // Stop or exit recovery may have changed the execution while we waited.
    // A shared guest's record is its cleanup journal: do not erase it until
    // its exports and image ownership have been released successfully.
    let record = c.record();
    if exit_cleanup::pending(&record) && record.network_host().is_some() {
        exit_cleanup::stop_original_machine(engine, &record).await?;
    }
    let e = engine.clone();
    let machine = record.machine.clone();
    let pending_exit = exit_cleanup::pending(&record).then(|| record.clone());
    tokio::task::spawn_blocking(move || {
        // A guest can report its command's exit and decline the shutdown that
        // follows, which leaves a machine running behind a container that is
        // not. The delete stops it as `DELETE /machines/{name}` does, and a
        // forced remove does not wait for the guest's answer (see
        // `deletion::delete_machine_locked_with`).
        let deleted = if machine.is_empty() {
            None
        } else if let Some(record) = pending_exit {
            let _source_lock = lock_to_remove(&e, &machine, force)?;
            let vm = exit_cleanup::reviewed_machine(&e, &record).map_err(|error| {
                crate::Error::agent_conflict("remove exited container", error.message)
            })?;
            if let Some(vm) = &vm {
                crate::deletion::delete_machine_locked_with(&e.db, vm, None, true, false, force)?;
            }
            vm
        } else {
            let _source_lock = lock_to_remove(&e, &machine, force)?;
            let vm = e.db.get_vm(&machine)?;
            if let Some(vm) = &vm {
                crate::deletion::delete_machine_locked_with(&e.db, vm, None, true, false, force)?;
            }
            vm
        };
        // The last container branched from a retired base takes it along.
        if deleted.is_some_and(|vm| vm.golden.is_some()) {
            super::warm::collect(&e);
        }
        Ok::<_, crate::Error>(())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(mutation_error)?;
    c.input.finish();
    c.update(engine, |r| r.state.status = "removing".into());
    super::network::detach_all(engine, c).await;
    engine.containers.write().remove(&record.id);
    engine.store.remove_container(&record.id);
    let mut volume_error = None;
    if volumes {
        for m in &record.mounts {
            if m.kind == "volume" {
                if let Some(v) = engine.volumes.get(&m.source) {
                    if v.anonymous && !volume_in_use(engine, &v.name) {
                        match engine.volumes.remove(&engine.store, &v.name) {
                            Ok(()) => {
                                engine
                                    .events
                                    .emit("volume", "destroy", &v.name, BTreeMap::new())
                            }
                            Err(error) => {
                                volume_error.get_or_insert_with(|| ApiError::internal(format!(
                                    "Container removed, but volume {} could not be removed: {}. Repair the filesystem and retry volume removal.", v.name, error.message
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = c.output.send(Output::End);
    c.emit(engine, "destroy", &[]);
    c.exits.send_modify(|s| s.removed = true);
    volume_error.map_or(Ok(()), Err)
}

/// Whether any container mounts the volume.
pub(crate) fn volume_in_use(engine: &Engine, name: &str) -> bool {
    // Other supervisors may have created references since this process last served a request.
    engine.store.load_containers().map_or(true, |records| {
        records.iter().any(|r| {
            r.mounts
                .iter()
                .any(|m| m.kind == "volume" && m.source == name)
        })
    })
}

/// `POST /containers/{id}/wait`: block until the condition holds and return
/// the exit code.
pub(crate) async fn wait(c: &Arc<Container>, condition: &str) -> ApiResult<i64> {
    let mut rx = c.subscribe_exits();
    let now = *rx.borrow();
    match condition {
        "next-exit" => {
            let s = rx
                .wait_for(|s| s.exits > now.exits || s.removed)
                .await
                .map_err(|_| ApiError::internal("container went away"))?;
            Ok(s.code)
        }
        "removed" => {
            let s = rx
                .wait_for(|s| s.removed)
                .await
                .map_err(|_| ApiError::internal("container went away"))?;
            Ok(s.code)
        }
        _ => {
            if !c.is_running() && c.record().state.status != "restarting" {
                return Ok(c.record().state.exit_code);
            }
            let s = rx
                .wait_for(|s| s.exits > now.exits || s.removed)
                .await
                .map_err(|_| ApiError::internal("container went away"))?;
            Ok(s.code)
        }
    }
}

/// `POST /containers/{id}/pause` and `/unpause`: stop or continue every
/// process of the container.
pub(crate) async fn pause(engine: &Arc<Engine>, c: &Arc<Container>, pause: bool) -> ApiResult<()> {
    let _op = c.op.lock().await;
    let _admission = c.admit_mutation(engine, false)?;
    if !pause && c.record().execution_suspended {
        restore_saved_execution(engine, c, true).await?;
        if c.record().state.status == "paused" {
            signal_processes(c, "SIGCONT", true).await?;
            c.update(engine, |record| {
                record.state.status = "running".into();
                if let Some(saved) = &mut record.saved_execution {
                    saved.process_paused = false;
                }
            });
            c.emit(engine, "unpause", &[]);
        }
        return Ok(());
    }
    let status = c.record().state.status;
    match (pause, status.as_str()) {
        (true, "running") => {}
        (true, "paused") => {
            return Err(ApiError::conflict(format!(
                "Container {} is already paused",
                c.id()
            )))
        }
        (true, _) => {
            return Err(ApiError::conflict(format!(
                "Container {} is not running",
                c.id()
            )))
        }
        (false, "paused") => {}
        (false, _) => {
            return Err(ApiError::conflict(format!(
                "Container {} is not paused",
                c.id()
            )))
        }
    }
    signal_processes(c, if pause { "SIGSTOP" } else { "SIGCONT" }, true).await?;
    c.update(engine, |r| {
        r.state.status = if pause { "paused" } else { "running" }.into();
        if let Some(saved) = &mut r.saved_execution {
            saved.process_paused = pause;
        }
    });
    c.emit(engine, if pause { "pause" } else { "unpause" }, &[]);
    Ok(())
}

/// `POST /containers/{id}/rename`.
pub(crate) async fn rename(engine: &Engine, c: &Container, new_name: &str) -> ApiResult<()> {
    let _op = c.op.lock().await;
    let _admission = c.admit_mutation(engine, false)?;
    let _catalog = super::supervisor::lock(engine.config.root.join("containers.lock"))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    engine
        .refresh()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let new_name = new_name.trim_start_matches('/');
    if !super::util::valid_container_name(new_name) {
        return Err(ApiError::bad_request(format!(
            "Invalid container name ({new_name}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"
        )));
    }
    if let Some(other) = engine.find_container(new_name) {
        if other.name() == new_name && other.id() != c.id() {
            return Err(ApiError::conflict(format!(
                "Conflict. The container name \"/{new_name}\" is already in use by container \"{}\". You have to remove (or rename) that container to be able to reuse that name.",
                other.id()
            )));
        }
    }
    let old = c.name();
    c.update_durable(engine, |r| r.name = new_name.to_string())?;
    c.emit(engine, "rename", &[("oldName", format!("/{old}"))]);
    Ok(())
}

fn mutation_error(error: crate::Error) -> ApiError {
    if error.code() == "CONFLICT" {
        ApiError::conflict(error.to_string())
    } else {
        ApiError::from(error)
    }
}

// ============================================================================
// Health checks
// ============================================================================

fn health_enabled(h: &HealthConfig) -> bool {
    !h.test.is_empty() && h.test[0] != "NONE"
}

/// Run the container's health check while it runs.
async fn health_loop(engine: Arc<Engine>, c: Arc<Container>, h: HealthConfig) {
    let ns = |v: i64, default: u64| {
        if v > 0 {
            Duration::from_nanos(v as u64)
        } else {
            Duration::from_secs(default)
        }
    };
    let interval = ns(h.interval, 30);
    let timeout = ns(h.timeout, 30);
    let start_period = Duration::from_nanos(h.start_period.max(0) as u64);
    let start_interval = ns(h.start_interval, 5);
    let retries = if h.retries > 0 { h.retries } else { 3 };
    let argv: Vec<String> = match h.test.first().map(String::as_str) {
        Some("CMD-SHELL") => vec!["/bin/sh".into(), "-c".into(), h.test[1..].join(" ")],
        Some("CMD") => h.test[1..].to_vec(),
        _ => h.test.clone(),
    };
    let began = tokio::time::Instant::now();
    let mut first = true;
    loop {
        let in_start = began.elapsed() < start_period;
        let wait = if first {
            if in_start {
                start_interval.min(interval)
            } else {
                interval
            }
        } else if in_start {
            start_interval
        } else {
            interval
        };
        first = false;
        tokio::time::sleep(wait).await;
        if !c.is_running() {
            return;
        }
        let start = super::util::now_rfc3339();
        let result = super::exec::run_capture(&engine, &c, &argv, timeout).await;
        let (code, output) = match result {
            Ok(r) => r,
            Err(e) => (-1, e.message),
        };
        let in_start = began.elapsed() < start_period;
        let mut changed = None;
        c.update(&engine, |r| {
            let health = r.state.health.get_or_insert_with(Default::default);
            let before = health.status.clone();
            if code == 0 {
                health.status = "healthy".into();
                health.failing_streak = 0;
            } else if !in_start || health.status == "healthy" {
                health.failing_streak += 1;
                if health.failing_streak >= retries {
                    health.status = "unhealthy".into();
                }
            }
            health.log.push(HealthProbe {
                start: start.clone(),
                end: super::util::now_rfc3339(),
                exit_code: code,
                output: output.chars().take(4096).collect(),
            });
            let len = health.log.len();
            if len > 5 {
                health.log.drain(..len - 5);
            }
            if health.status != before {
                changed = Some(health.status.clone());
            }
        });
        if let Some(status) = changed {
            c.emit(&engine, &format!("health_status: {status}"), &[]);
        }
    }
}

// ============================================================================
// Engine start and stop
// ============================================================================

/// Bring containers in line after an engine start: whatever ran when the
/// engine went away is stopped, and restart policies apply.
pub(crate) async fn recover(engine: &Arc<Engine>) {
    let containers: Vec<Arc<Container>> = engine.containers.read().values().cloned().collect();
    for c in containers {
        if engine.owner.as_deref() != Some(c.id().as_str()) {
            continue;
        }
        if exit_cleanup::pending(&c.record()) {
            let activity = engine.activity.hold();
            let (engine, c) = (engine.clone(), c.clone());
            tokio::spawn(async move {
                let _activity = activity;
                let state = c.record().state;
                on_exit(
                    engine,
                    c,
                    Exit {
                        code: state.exit_code,
                        oom: state.oom_killed,
                    },
                    None,
                )
                .await;
            });
            continue;
        }
        if c.record().state.status == "restarting" && c.record().saved_execution.is_none() {
            let generation = c.record().execution_generation;
            let (engine, c) = (engine.clone(), c.clone());
            tokio::spawn(async move {
                exit_cleanup::resume_restart(engine, c, generation).await;
            });
            continue;
        }
        if c.record().saved_execution.is_some() {
            match restore_saved_execution(engine, &c, false).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(container = %c.id(), error = %error.message, "saved container execution requires recovery");
                    continue;
                }
            }
        }
        let record = c.record();
        let was_running = matches!(
            record.state.status.as_str(),
            "running" | "restarting" | "paused"
        ) || record.running_at_shutdown;
        if matches!(
            record.state.status.as_str(),
            "running" | "restarting" | "paused"
        ) {
            stop_machine(engine, &record.machine, Some(Duration::ZERO)).await;
            c.update(engine, |r| {
                r.state.status = "exited".into();
                r.state.pid = 0;
                r.state.exit_code = 255;
                r.state.finished_at = super::util::now_rfc3339();
            });
        }
        if record.state.status == "removing" {
            let _ = remove(engine, &c, true, false).await;
            continue;
        }
        let policy = record.host_config.restart_policy.name.as_str();
        let restart = match policy {
            "always" => true,
            "unless-stopped" => !record.user_stopped,
            "on-failure" => was_running,
            _ => false,
        } && was_running;
        c.update(engine, |r| {
            r.running_at_shutdown = false;
            if restart {
                r.user_stopped = false;
            }
        });
        if restart {
            let (e, c) = (engine.clone(), c.clone());
            tokio::spawn(async move {
                if let Err(err) = start(&e, &c).await {
                    tracing::warn!(container = %c.id(), error = %err.message, "restart at engine start failed");
                }
            });
        }
    }
}

/// Stop every running container, as the engine exits.
pub(crate) async fn shutdown_all(engine: &Arc<Engine>) {
    let running: Vec<Arc<Container>> = engine
        .containers
        .read()
        .values()
        .filter(|c| engine.owner.as_deref() == Some(c.id().as_str()) && c.owns_live_execution())
        .cloned()
        .collect();
    let mut tasks = Vec::new();
    for c in running {
        let e = engine.clone();
        tasks.push(tokio::spawn(async move {
            let user_stopped = c.record().user_stopped;
            c.update(&e, |r| r.running_at_shutdown = true);
            let _ = stop(&e, &c, None, None).await;
            c.update(&e, |r| {
                r.user_stopped = user_stopped;
                r.running_at_shutdown = true;
            });
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
}

/// End the owner's machine without asking its guest, for a supervisor whose
/// engine state was deleted: the agent socket a stop goes through went with
/// it. A machine whose own files are still there (only the engine's records
/// were deleted) is deleted too, as no container is left to own it.
pub(crate) async fn abandon_all(engine: &Arc<Engine>) {
    let owned: Vec<Arc<Container>> = engine
        .containers
        .read()
        .values()
        .filter(|c| engine.owner.as_deref() == Some(c.id().as_str()))
        .cloned()
        .collect();
    for c in owned {
        let handle = c.running.lock().as_mut().and_then(|r| r.vm.take());
        let machine = c.record().machine;
        let e = engine.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let kept = crate::agent::vm_data_dir(&machine).exists();
            if let Some(mut handle) = handle {
                let _ = handle.stop_paused();
            }
            if kept && e.db.get_vm(&machine).ok().flatten().is_some() {
                let _ = crate::embedded::control::delete_vm(&e.db, &machine);
            }
        })
        .await;
    }
}

// ============================================================================
// Views
// ============================================================================

/// `GET /containers/{id}/json`.
pub(crate) fn inspect(engine: &Engine, c: &Container, size: bool) -> serde_json::Value {
    let r = c.record();
    let running = c.is_running();
    let state = &r.state;
    let health = state.health.as_ref().map(|h| {
        serde_json::json!({
            "Status": h.status,
            "FailingStreak": h.failing_streak,
            "Log": h.log.iter().map(|p| serde_json::json!({
                "Start": p.start, "End": p.end, "ExitCode": p.exit_code, "Output": p.output,
            })).collect::<Vec<_>>(),
        })
    });
    let mut host_config = r.host_config_raw.clone();
    if !host_config.is_object() {
        host_config = serde_json::json!({});
    }
    if let Some(obj) = host_config.as_object_mut() {
        let defaults = [
            ("NetworkMode", serde_json::json!(network_mode(&r))),
            (
                "RestartPolicy",
                serde_json::json!({"Name": if r.host_config.restart_policy.name.is_empty() { "no" } else { r.host_config.restart_policy.name.as_str() }, "MaximumRetryCount": r.host_config.restart_policy.maximum_retry_count}),
            ),
            (
                "LogConfig",
                serde_json::json!({"Type": "json-file", "Config": {}}),
            ),
            ("Binds", serde_json::json!(r.host_config.binds)),
            (
                "PortBindings",
                serde_json::json!(r.host_config.port_bindings),
            ),
            ("AutoRemove", serde_json::json!(r.host_config.auto_remove)),
            ("Privileged", serde_json::json!(r.host_config.privileged)),
            (
                "PublishAllPorts",
                serde_json::json!(r.host_config.publish_all_ports),
            ),
            (
                "ReadonlyRootfs",
                serde_json::json!(r.host_config.readonly_rootfs),
            ),
            ("Memory", serde_json::json!(r.host_config.memory)),
            ("NanoCpus", serde_json::json!(r.host_config.nano_cpus)),
            (
                "ShmSize",
                serde_json::json!(if r.host_config.shm_size > 0 {
                    r.host_config.shm_size
                } else {
                    67108864
                }),
            ),
            ("Runtime", serde_json::json!("smolvm")),
            ("Isolation", serde_json::json!("")),
            ("ExtraHosts", serde_json::json!(r.host_config.extra_hosts)),
        ];
        for (k, v) in defaults {
            let missing = obj.get(k).is_none_or(|x| x.is_null());
            if missing || k == "NetworkMode" || k == "RestartPolicy" {
                obj.insert(k.to_string(), v);
            }
        }
    }
    let mut config = serde_json::to_value(&r.config).unwrap_or_default();
    if let Some(obj) = config.as_object_mut() {
        obj.insert("Image".into(), serde_json::json!(r.image));
        obj.insert("OnBuild".into(), serde_json::Value::Null);
        if r.config.healthcheck.is_none() {
            obj.remove("Healthcheck");
        }
        if r.config.stop_timeout.is_none() {
            obj.remove("StopTimeout");
        }
        if r.config.stop_signal.is_none() {
            obj.remove("StopSignal");
        }
    }
    let exec_ids: Vec<String> = engine
        .execs
        .lock()
        .values()
        .filter(|e| e.container_id == r.id)
        .map(|e| e.id.clone())
        .collect();
    let mut out = serde_json::json!({
        "Id": r.id,
        "Created": r.created,
        "Path": r.path,
        "Args": r.args,
        "State": {
            "Status": state.status,
            "Running": running,
            "Paused": state.status == "paused",
            "Restarting": state.status == "restarting",
            "OOMKilled": state.oom_killed,
            "Dead": state.status == "dead",
            "Pid": if running { state.pid } else { 0 },
            "ExitCode": state.exit_code,
            "Error": state.error,
            "StartedAt": state.started_at,
            "FinishedAt": state.finished_at,
        },
        "Image": r.image_id,
        "ResolvConfPath": "",
        "HostnamePath": "",
        "HostsPath": "",
        "LogPath": super::logs::path(&engine.store, &r.id),
        "Name": format!("/{}", r.name),
        "RestartCount": r.restart_count,
        "Driver": "smolvm",
        "Platform": "linux",
        "MountLabel": "",
        "ProcessLabel": "",
        "AppArmorProfile": "",
        "ExecIDs": if exec_ids.is_empty() { serde_json::Value::Null } else { serde_json::json!(exec_ids) },
        "HostConfig": host_config,
        "GraphDriver": {"Name": "smolvm", "Data": {"Machine": r.machine}},
        "Mounts": mounts_view(engine, &r),
        "Config": config,
        "NetworkSettings": super::network::settings_view(engine, &r, running),
    });
    if let Some(h) = health {
        out["State"]["Health"] = h;
    }
    if size {
        out["SizeRw"] = serde_json::json!(0);
        out["SizeRootFs"] = serde_json::json!(0);
    }
    out
}

fn network_mode(r: &ContainerRecord) -> String {
    match r.host_config.network_mode.as_str() {
        "" | "default" => "bridge".into(),
        other => other.into(),
    }
}

/// `Mounts` of inspect and list.
pub(crate) fn mounts_view(engine: &Engine, r: &ContainerRecord) -> Vec<serde_json::Value> {
    r.mounts
        .iter()
        .filter(|m| m.kind != "tmpfs")
        .map(|m| match m.kind.as_str() {
            "volume" => serde_json::json!({
                "Type": "volume",
                "Name": m.source,
                "Source": engine.volumes.mountpoint(&m.source),
                "Destination": m.destination,
                "Driver": "local",
                "Mode": if m.mode.is_empty() { "z" } else { m.mode.as_str() },
                "RW": !m.read_only,
                "Propagation": "",
            }),
            _ => serde_json::json!({
                "Type": "bind",
                "Source": m.source,
                "Destination": m.destination,
                "Mode": m.mode,
                "RW": !m.read_only,
                "Propagation": "rprivate",
            }),
        })
        .collect()
}

/// The `Ports` list of `GET /containers/json`.
fn ports_list(r: &ContainerRecord, running: bool) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for key in r.config.exposed_ports.keys() {
        let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        let port: u16 = port.parse().unwrap_or(0);
        let published: Vec<&PublishedPort> = r
            .ports
            .iter()
            .filter(|p| p.container_port == port && p.proto == proto)
            .collect();
        if published.is_empty() || !running {
            out.push(serde_json::json!({"PrivatePort": port, "Type": proto}));
        } else {
            for p in published {
                for ip in p.listen_ips() {
                    out.push(serde_json::json!({
                        "IP": ip, "PrivatePort": port, "PublicPort": p.host_port, "Type": proto,
                    }));
                }
            }
        }
    }
    out
}

/// `GET /containers/json` entry.
pub(crate) fn summary(engine: &Engine, c: &Container) -> serde_json::Value {
    let r = c.record();
    let running = c.is_running();
    let mut command = r.path.clone();
    for a in &r.args {
        command.push(' ');
        command.push_str(a);
    }
    serde_json::json!({
        "Id": r.id,
        "Names": [format!("/{}", r.name)],
        "Image": r.image,
        "ImageID": r.image_id,
        "Command": command,
        "Created": super::util::unix_seconds(&r.created),
        "Ports": ports_list(&r, running),
        "Labels": r.config.labels,
        "State": r.state.status,
        "Status": status_text(&r, running),
        "HostConfig": {"NetworkMode": network_mode(&r)},
        "NetworkSettings": {"Networks": super::network::settings_view(engine, &r, running)["Networks"]},
        "Mounts": mounts_view(engine, &r),
    })
}

/// `Up 5 minutes (healthy)`, `Exited (0) 3 seconds ago`, ...
fn status_text(r: &ContainerRecord, running: bool) -> String {
    let now = std::time::SystemTime::now();
    let since = |ts: &str| {
        humantime::parse_rfc3339_weak(ts)
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .unwrap_or_default()
    };
    match r.state.status.as_str() {
        "created" => "Created".into(),
        "restarting" => format!(
            "Restarting ({}) {} ago",
            r.state.exit_code,
            human_duration(since(&r.state.finished_at))
        ),
        "removing" => "Removal In Progress".into(),
        "paused" => format!("Up {} (Paused)", human_duration(since(&r.state.started_at))),
        _ if running => {
            let mut s = format!("Up {}", human_duration(since(&r.state.started_at)));
            if let Some(h) = &r.state.health {
                match h.status.as_str() {
                    "starting" => s.push_str(" (health: starting)"),
                    "" => {}
                    other => s.push_str(&format!(" ({other})")),
                }
            }
            s
        }
        _ => {
            if r.state.finished_at == super::util::ZERO_TIME {
                "Created".into()
            } else {
                format!(
                    "Exited ({}) {} ago",
                    r.state.exit_code,
                    human_duration(since(&r.state.finished_at))
                )
            }
        }
    }
}

/// Docker's `units.HumanDuration`.
fn human_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0 => "Less than a second".into(),
        1 => "1 second".into(),
        2..=59 => format!("{s} seconds"),
        60..=119 => "About a minute".into(),
        120..=3599 => format!("{} minutes", s / 60),
        3600..=7199 => "About an hour".into(),
        7200..=172_799 => format!("{} hours", s / 3600),
        172_800..=1_209_599 => format!("{} days", s / 86400),
        1_209_600..=5_183_999 => format!("{} weeks", s / 604_800),
        5_184_000..=63_071_999 => format!("{} months", s / 2_592_000),
        _ => format!("{} years", s / 31_536_000),
    }
}

/// Whether `c` passes the `docker ps` filters.
pub(crate) fn matches(engine: &Engine, c: &Container, filters: &Filters) -> bool {
    let r = c.record();
    let running = c.is_running();
    filters.any("id", |id| r.id.starts_with(id))
        && filters.container_name_matches(&r.name)
        && filters.labels_match("label", &r.config.labels)
        && filters.any("status", |s| s == r.state.status)
        && filters.any("exited", |code| {
            r.state.status == "exited" && code.parse::<i64>().ok() == Some(r.state.exit_code)
        })
        && filters.any("ancestor", |a| {
            r.image == a
                || r.image_id == a
                || engine
                    .images
                    .resolve(a)
                    .is_some_and(|img| img.id == r.image_id)
        })
        && filters.any("health", |h| {
            let status = r
                .state
                .health
                .as_ref()
                .map(|h| h.status.as_str())
                .unwrap_or("none");
            h == status
        })
        && filters.any("volume", |v| {
            r.mounts.iter().any(|m| m.source == v || m.destination == v)
        })
        && filters.any("network", |n| {
            r.networks.contains_key(n) || r.networks.values().any(|e| e.network_id.starts_with(n))
        })
        && filters.any("publish", |p| {
            let port = p.split('/').next().unwrap_or(p);
            r.ports.iter().any(|x| x.host_port.to_string() == port)
        })
        && filters.any("expose", |p| {
            let port = p.split('/').next().unwrap_or(p);
            r.config
                .exposed_ports
                .keys()
                .any(|k| k.split('/').next() == Some(port))
        })
        && filters.any("is-task", |t| t == "false")
        && (running
            || !filters.has("status")
            || filters.get("status").iter().any(|s| s != "running"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_bind_shares_one_live_inode_and_cleans_up_on_failure() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("config");
        std::fs::write(&file, b"initial").unwrap();
        std::fs::write(temp.path().join("sibling"), b"other").unwrap();
        let mut shares = FileShares::default();
        let dir = shares
            .prepare(&temp.path().join("container"), &file)
            .unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::write(dir.path().join("file"), b"updated").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"updated");
        let share = dir.path().to_owned();
        drop(shares);
        assert!(!share.exists());
        assert!(!temp.path().join("container").exists());
        assert!(file.is_file());
    }

    #[test]
    fn a_container_without_a_network_gets_a_machine_without_one() {
        let host = |mode: &str| -> HostConfig {
            serde_json::from_value(serde_json::json!({"NetworkMode":mode,"Dns":["9.9.9.9"]}))
                .unwrap()
        };
        assert_eq!(dns_of(&host("bridge")), Some([9, 9, 9, 9].into()));
        assert_eq!(dns_of(&host("none")), None);
        // The machine spec takes a resolver as a request for a network.
        let resolved = |mode: &str| {
            crate::machine_spec::resolve(
                crate::machine_spec::SpecSource::from_image(Some("alpine")),
                crate::machine_spec::CreateSpec {
                    net: mode != "none",
                    dns: dns_of(&host(mode)),
                    ..Default::default()
                },
                crate::machine_spec::Caller::Embedded,
            )
            .unwrap()
        };
        assert!(resolved("bridge").net);
        assert!(!resolved("none").net);
    }

    #[test]
    fn an_older_none_containers_machine_loses_its_network() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let machine = format!("none-dns-{:032x}", rand::random::<u128>());
        let mut vm = crate::config::VmRecord::new(machine.clone(), 1, 128, vec![], vec![], true);
        vm.dns = Some([9, 9, 9, 9].into());
        engine.db.insert_vm(&machine, &vm).unwrap();
        without_network(&engine, &machine).unwrap();
        let vm = engine.db.get_vm(&machine).unwrap().unwrap();
        assert!(!vm.network);
        assert_eq!(vm.dns, None);
    }

    #[tokio::test]
    async fn orphaned_shared_container_remains_removable_without_an_active_transfer() {
        let root = tempfile::tempdir().unwrap();
        let id = super::super::util::new_id();
        let engine = Engine::open_with_db(
            super::super::EngineConfig {
                root: root.path().join("engine"),
                socket: root.path().join("api.sock"),
            },
            Some(id.clone()),
            crate::db::SmolvmDb::open_at(&root.path().join("test.db")).unwrap(),
        )
        .unwrap();
        let record: ContainerRecord = serde_json::from_value(serde_json::json!({
            "id":id,"name":"orphan","created":"","image":"","image_id":"",
            "pull_ref":"","machine":"","config":{},
            "host_config":{"NetworkMode":format!("container:{}", "d".repeat(64))},
            "host_config_raw":{},"networks":{},"path":"sh","args":[],
            "state":StateRecord::default(),"restart_count":0,"ports":[],"mounts":[]
        }))
        .unwrap();
        engine.store.save_container(&record).unwrap();
        let container = Container::from_record(record);
        engine
            .containers
            .write()
            .insert(id.clone(), container.clone());
        let owner = format!("orphan-transfer-{:032x}", rand::random::<u128>());
        engine
            .db
            .insert_vm(
                &owner,
                &crate::config::VmRecord::new(owner.clone(), 1, 128, vec![], vec![], false),
            )
            .unwrap();
        engine
            .db
            .claim_workload_transfer(
                "orphan-move",
                vec![engine.db.review_workload_member(&owner).unwrap()],
                &[],
            )
            .unwrap();
        assert!(remove(&engine, &container, true, false).await.is_err());
        assert!(engine.store.load_container(&id).unwrap().is_some());
        engine.db.retire_workload_transfer("orphan-move").unwrap();
        engine.db.remove_vm(&owner).unwrap();

        // Neither a potentially live execution nor cyclic ownership is an
        // orphaned stopped record that can be discarded.
        container.update(&engine, |record| record.state.status = "running".into());
        assert!(remove(&engine, &container, true, false).await.is_err());
        container.update(&engine, |record| {
            record.state.status = "created".into();
            record.host_config.network_mode = format!("container:{id}");
        });
        assert_eq!(
            remove(&engine, &container, false, false)
                .await
                .unwrap_err()
                .status,
            axum::http::StatusCode::CONFLICT
        );
        container.update(&engine, |record| {
            record.host_config.network_mode = format!("container:{}", "d".repeat(64))
        });
        container.update(&engine, |record| record.machine = "unexpected-owner".into());
        assert!(remove(&engine, &container, false, false).await.is_err());
        container.update(&engine, |record| record.machine.clear());
        remove(&engine, &container, false, false).await.unwrap();
        assert!(engine.find_container(&id).is_none());
        assert!(engine.store.load_container(&id).unwrap().is_none());
        assert!(engine.db.list_vms().unwrap().is_empty());
    }

    #[tokio::test]
    async fn transfer_claim_preserves_container_removal_and_rename() {
        use tower::ServiceExt;
        for operation in [
            "remove",
            "force-remove",
            "rename",
            "start",
            "stop",
            "restart",
            "kill",
            "pause",
            "unpause",
            "update",
            "connect",
            "disconnect",
        ] {
            let root = tempfile::tempdir().unwrap();
            let id = super::super::util::new_id();
            let engine = Engine::open_with_db(
                super::super::EngineConfig {
                    root: root.path().join("engine"),
                    socket: root.path().join("api.sock"),
                },
                Some(id.clone()),
                crate::db::SmolvmDb::open_at(&root.path().join("test.db")).unwrap(),
            )
            .unwrap();
            let name = format!("container-transfer-{:032x}", rand::random::<u128>());
            let vm = crate::config::VmRecord::new(name.clone(), 1, 128, vec![], vec![], false);
            engine.db.insert_vm(&name, &vm).unwrap();
            let record: ContainerRecord = serde_json::from_value(serde_json::json!({
                "id": id, "name": "moving", "created": "", "image": "", "image_id": "",
                "pull_ref": "", "machine": name, "config": {}, "host_config": {}, "host_config_raw": {},
                "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
                "restart_count": 0, "ports": [], "mounts": []
            })).unwrap();
            engine.store.save_container(&record).unwrap();
            let before = serde_json::to_value(&record).unwrap();
            let container = Container::from_record(record);
            engine
                .containers
                .write()
                .insert(id.clone(), container.clone());
            let shared = root.path().join("shared");
            std::fs::create_dir(&shared).unwrap();
            std::fs::write(shared.join("payload"), b"keep shared data").unwrap();
            engine
                .db
                .claim_workload_transfer(
                    "container-move",
                    vec![engine.db.review_workload_member(&name).unwrap()],
                    std::slice::from_ref(&shared),
                )
                .unwrap();
            let result = match operation {
                "remove" => remove(&engine, &container, false, false).await,
                "force-remove" => remove(&engine, &container, true, true).await,
                "start" => start(&engine, &container).await.map(|_| ()),
                "stop" => stop(&engine, &container, None, None).await.map(|_| ()),
                "restart" => restart(&engine, &container, None, None).await,
                "kill" => kill(&engine, &container, "SIGKILL").await,
                "pause" => pause(&engine, &container, true).await,
                "unpause" => pause(&engine, &container, false).await,
                "update" | "connect" | "disconnect" => {
                    let (path, body) = if operation == "update" {
                        (
                            format!("/containers/{id}/update"),
                            serde_json::json!({"RestartPolicy":{"Name":"always"}}),
                        )
                    } else {
                        (
                            format!("/networks/bridge/{operation}"),
                            serde_json::json!({"Container":id}),
                        )
                    };
                    let response = super::super::api::router(engine.clone())
                        .oneshot(
                            axum::http::Request::builder()
                                .method("POST")
                                .uri(path)
                                .header("content-type", "application/json")
                                .body(axum::body::Body::from(body.to_string()))
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let status = response.status();
                    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                        .await
                        .unwrap();
                    Err(ApiError::new(
                        status,
                        String::from_utf8(body.to_vec()).unwrap(),
                    ))
                }
                _ => rename(&engine, &container, "renamed").await,
            };
            let error = result.unwrap_err();
            assert_eq!(error.status, axum::http::StatusCode::CONFLICT);
            assert!(
                error.message.contains("moving"),
                "{operation}: {}",
                error.message
            );
            assert_eq!(serde_json::to_value(container.record()).unwrap(), before);
            assert_eq!(
                serde_json::to_value(engine.store.load_container(&id).unwrap().unwrap()).unwrap(),
                before
            );
            assert!(engine.find_container(&id).is_some());
            assert!(engine.db.get_vm(&name).unwrap().is_some());

            // Unrelated containers remain usable. A container without a VM
            // must still respect the claim if it binds an alias of shared data.
            let mut other = container.record();
            other.id = super::super::util::new_id();
            other.name = "unrelated".into();
            other.machine = format!("{name}-unrelated");
            engine.store.save_container(&other).unwrap();
            let other = Container::from_record(other);
            engine.containers.write().insert(other.id(), other.clone());
            rename(&engine, &other, "still-usable").await.unwrap();
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(&shared, &alias).unwrap();
            other.update(&engine, |record| {
                record.mounts.push(MountRecord {
                    kind: "bind".into(),
                    source: alias.to_string_lossy().into_owned(),
                    destination: "/data".into(),
                    read_only: true,
                    share: None,
                    subpath: None,
                    isolated_file: false,
                    mode: "ro".into(),
                    options: vec![],
                    copy_up: false,
                    socket: false,
                })
            });
            assert_eq!(
                rename(&engine, &other, "blocked").await.unwrap_err().status,
                axum::http::StatusCode::CONFLICT
            );
            assert_eq!(other.name(), "still-usable");
            engine
                .db
                .retire_workload_transfer("container-move")
                .unwrap();
            remove(&engine, &other, false, false).await.unwrap();
            assert_eq!(
                std::fs::read(shared.join("payload")).unwrap(),
                b"keep shared data"
            );

            // A different deletion refusal must also keep the container visible
            // and retryable, without publishing a false removal or losing data.
            let child_name = format!("{name}-child");
            let mut child =
                crate::config::VmRecord::new(child_name.clone(), 1, 128, vec![], vec![], false);
            child.golden = Some(name.clone());
            engine.db.insert_vm(&child_name, &child).unwrap();
            let error = remove(&engine, &container, false, false).await.unwrap_err();
            assert_eq!(error.status, axum::http::StatusCode::CONFLICT);
            assert!(error.message.contains("dependent fork"));
            assert_eq!(serde_json::to_value(container.record()).unwrap(), before);
            assert_eq!(
                serde_json::to_value(engine.store.load_container(&id).unwrap().unwrap()).unwrap(),
                before
            );
            assert!(!container.subscribe_exits().borrow().removed);
            engine.db.remove_vm(&child_name).unwrap();
            rename(&engine, &container, "renamed").await.unwrap();
            assert_eq!(container.name(), "renamed");
            remove(&engine, &container, false, false).await.unwrap();
            assert!(engine.find_container(&id).is_none());
            assert!(engine.store.load_container(&id).unwrap().is_none());
            assert!(engine.db.get_vm(&name).unwrap().is_none());
            assert!(container.subscribe_exits().borrow().removed);
        }
    }

    fn image(config: serde_json::Value) -> ImageRecord {
        ImageRecord {
            id: "sha256:abc".into(),
            repo_tags: vec![],
            repo_digests: vec![],
            pull_ref: String::new(),
            config: serde_json::json!({"architecture": "arm64", "config": config}),
            size: 0,
            pulled: String::new(),
            last_tag_time: String::new(),
        }
    }

    fn cfg(entrypoint: Option<Vec<&str>>, cmd: Option<Vec<&str>>) -> ContainerConfig {
        ContainerConfig {
            entrypoint: entrypoint.map(|v| v.into_iter().map(String::from).collect()),
            cmd: cmd.map(|v| v.into_iter().map(String::from).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn execution_generations_survive_reload_and_fail_closed_on_storage_error() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let record: ContainerRecord = serde_json::from_value(serde_json::json!({
            "id": "a".repeat(64), "name": "generation", "created": "", "image": "", "image_id": "",
            "pull_ref": "", "machine": "", "config": {}, "host_config": {}, "host_config_raw": {},
            "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
            "restart_count": 0, "ports": [], "mounts": []
        }))
        .unwrap();
        // Records written by older engines begin at generation zero.
        assert_eq!(record.execution_generation, 0);
        let container = Container::from_record(record);
        assert_eq!(container.reserve_execution_generation(&engine).unwrap(), 1);
        let restored = Container::from_record(
            engine
                .store
                .load_container(&container.id())
                .unwrap()
                .unwrap(),
        );
        assert_eq!(restored.reserve_execution_generation(&engine).unwrap(), 2);
        let directory = engine.store.container_dir(&container.id());
        let backup = root.path().join("saved-container");
        std::fs::rename(&directory, &backup).unwrap();
        std::fs::write(&directory, b"not a directory").unwrap();
        assert!(restored.reserve_execution_generation(&engine).is_err());
        assert_eq!(restored.record.lock().execution_generation, 2);
        std::fs::remove_file(&directory).unwrap();
        std::fs::rename(&backup, &directory).unwrap();
        assert_eq!(restored.reserve_execution_generation(&engine).unwrap(), 3);
        assert_eq!(
            engine
                .store
                .load_container(&container.id())
                .unwrap()
                .unwrap()
                .execution_generation,
            3
        );
        restored.update(&engine, |r| r.execution_generation = u64::MAX);
        assert!(restored.reserve_execution_generation(&engine).is_err());
        assert_eq!(restored.record.lock().execution_generation, u64::MAX);
    }

    #[tokio::test]
    async fn observing_saved_execution_keeps_restart_and_remove_policies_dormant() {
        for policy in ["always", "auto-remove"] {
            let root = tempfile::tempdir().unwrap();
            let engine = super::super::test_engine(root.path());
            let id = "a".repeat(64);
            let mut vm =
                crate::config::VmRecord::new("saved-owner".into(), 1, 512, vec![], vec![], false);
            vm.labels.insert(MACHINE_LABEL.into(), id.clone());
            vm.state = crate::config::RecordState::Paused;
            vm.paused_checkpoint = Some(root.path().join("owned.checkpoint"));
            engine.db.insert_vm(&vm.name, &vm).unwrap();
            let mut record: ContainerRecord = serde_json::from_value(serde_json::json!({
                "id": id, "name": "saved", "created": "", "image": "", "image_id": "",
                "pull_ref": "", "machine": vm.name, "config": {}, "host_config": {}, "host_config_raw": {},
                "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
                "restart_count": 0, "ports": [], "mounts": []
            })).unwrap();
            record.state.status = "running".into();
            record.host_config.auto_remove = policy == "auto-remove";
            if policy == "always" {
                record.host_config.restart_policy.name = "always".into();
            }
            let session = super::super::container_session::Session::new(
                root.path().join("agent.sock"),
                vm.name.clone(),
                smolvm_protocol::container_session::Origin {
                    generation: 1,
                    started_at: "2026-11-18T00:00:00Z".into(),
                },
            );
            record.saved_execution = Some(saved_execution(&engine, &record, &session).unwrap());
            engine.store.save_container(&record).unwrap();
            let container = Container::from_record(record);
            assert!(restore_saved_execution(&engine, &container, false)
                .await
                .unwrap());
            let stored = engine
                .store
                .load_container(&container.id())
                .unwrap()
                .unwrap();
            assert_eq!(stored.state.status, "paused");
            assert!(stored.saved_execution.is_some() && stored.execution_suspended);
            assert!(!container.owns_live_execution());
            assert_eq!(stored.restart_count, 0);
            assert_eq!(
                engine
                    .db
                    .get_vm(&vm.name)
                    .unwrap()
                    .unwrap()
                    .paused_checkpoint,
                vm.paused_checkpoint
            );
            // A replacement with the same name must not inherit this authority.
            engine
                .db
                .update_vm(&vm.name, |vm| vm.created_at += 1)
                .unwrap();
            assert!(restore_saved_execution(&engine, &container, false)
                .await
                .is_err());
            assert!(engine
                .store
                .load_container(&container.id())
                .unwrap()
                .is_some());
            assert!(retain_saved_execution(&engine, &container, &session, 0, None).await);
            assert!(container.record().state.error.contains("ownership changed"));
            assert_eq!(
                engine.db.get_vm(&vm.name).unwrap().unwrap().created_at,
                vm.created_at + 1
            );
        }
    }

    #[test]
    fn failed_execution_persistence_does_not_change_in_memory_authority() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let record: ContainerRecord = serde_json::from_value(serde_json::json!({
            "id": "b".repeat(64), "name": "saved", "created": "", "image": "", "image_id": "",
            "pull_ref": "", "machine": "", "config": {}, "host_config": {}, "host_config_raw": {},
            "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
            "restart_count": 0, "ports": [], "mounts": []
        }))
        .unwrap();
        engine.store.save_container(&record).unwrap();
        let container = Container::from_record(record);
        let directory = engine.store.container_dir(&container.id());
        let retained = root.path().join("retained");
        std::fs::rename(&directory, &retained).unwrap();
        std::fs::write(&directory, b"not a directory").unwrap();
        assert!(container
            .update_durable(&engine, |r| r.execution_suspended = true)
            .is_err());
        assert!(!container.record().execution_suspended);
        assert_eq!(container.record().state.status, "created");
    }

    /// The agent of a machine a container joins, behind `socket`: the image
    /// is missing from its store and a pull gets `reply`. Yields the login
    /// each pull carried.
    fn joined_machine_agent(
        socket: &std::path::Path,
        reply: fn(String) -> smolvm_protocol::AgentResponse,
    ) -> std::sync::mpsc::Receiver<Option<smolvm_protocol::RegistryAuth>> {
        use smolvm_protocol::{AgentRequest, AgentResponse};
        use std::io::{Read, Write};
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let (pulls, pulled) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut host, _) = listener.accept().unwrap();
            let mut header = [0u8; 4];
            while host.read_exact(&mut header).is_ok() {
                let mut frame = vec![0; u32::from_be_bytes(header) as usize];
                host.read_exact(&mut frame).unwrap();
                let request = smolvm_protocol::binary_stream::decode_request(&frame).unwrap();
                let reply = match request.body {
                    AgentRequest::Query { .. } => AgentResponse::error(
                        "image not found",
                        smolvm_protocol::error_codes::NOT_FOUND,
                    ),
                    AgentRequest::Pull { image, auth, .. } => {
                        pulls.send(auth).unwrap();
                        reply(image)
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                host.write_all(&smolvm_protocol::encode_message(&reply).unwrap())
                    .unwrap();
            }
        });
        pulled
    }

    // The machine a container joins was booted for another image, whose
    // command runs in it: the pull sent there must not carry the login this
    // host saved for the joining image's registry.
    #[test]
    fn a_pull_into_another_containers_machine_carries_no_saved_login() {
        // The saved login is found through this process's environment.
        if !crate::test_support::in_own_process!() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("config.json"),
            // alice:host-secret
            r#"{"auths":{"private.example.invalid":{"auth":"YWxpY2U6aG9zdC1zZWNyZXQ="}}}"#,
        )
        .unwrap();
        std::env::set_var("DOCKER_CONFIG", root.path());
        std::env::set_var("HOME", root.path());
        std::env::remove_var("SMOLVM_CONFIG");
        assert_eq!(
            crate::docker_config::credential_for("private.example.invalid")
                .unwrap()
                .secret,
            "host-secret"
        );

        let socket = root.path().join("agent.sock");
        let pulled = joined_machine_agent(&socket, |image| {
            smolvm_protocol::AgentResponse::ok_with_data(serde_json::json!({
                "reference": image, "digest": "", "size": 0, "created": null,
                "architecture": "", "os": "", "layer_count": 0, "layers": []
            }))
        });
        let engine = super::super::test_engine(root.path());
        let container = |id: String, name: &str, network: String, status: &str| {
            let record: ContainerRecord = serde_json::from_value(serde_json::json!({
                "id": id, "name": name, "created": "", "image": "", "image_id": "",
                "pull_ref": "private.example.invalid/team/app:1", "machine": "",
                "agent_socket": socket, "config": {},
                "host_config": {"NetworkMode": network}, "host_config_raw": {},
                "networks": {}, "path": "sh", "args": [],
                "state": {"status": status, "pid": 0, "exit_code": 0, "error": "",
                    "started_at": "", "finished_at": "", "oom_killed": false},
                "restart_count": 0, "ports": [], "mounts": []
            }))
            .unwrap();
            let container = Container::from_record(record);
            engine.containers.write().insert(id, container.clone());
            container
        };
        let host = container("c".repeat(64), "sidecar", "bridge".into(), "running");
        let joining = container(
            "d".repeat(64),
            "app",
            format!("container:{}", host.id()),
            "created",
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (reached, lease) = runtime
            .block_on(guest_machine(&engine, &joining, &host.id()))
            .unwrap();
        assert_eq!(reached, socket);
        assert!(lease.is_none());
        let auth = pulled
            .recv_timeout(Duration::from_secs(10))
            .expect("the image is pulled into the joined machine");
        assert!(auth.is_none(), "the pull carried {auth:?}");
        assert_eq!(
            joining.record().pull_ref,
            "private.example.invalid/team/app:1"
        );
    }

    // An image the registry serves only to a login still reaches a joined
    // machine: this host fetches it with the login, and the machine is sent
    // none.
    #[test]
    fn an_image_a_joined_machine_cannot_pull_is_fetched_on_the_host() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        // The saved login and the archive cache are found through this
        // process's environment.
        if !crate::test_support::in_own_process!() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::env::set_var("HOME", root.path());
        std::env::set_var("XDG_CACHE_HOME", root.path().join("cache"));
        std::env::set_var("DOCKER_CONFIG", root.path().join("docker"));
        std::env::set_var("SMOLVM_CONFIG", root.path().join("config.toml"));
        let runtime = tokio::runtime::Runtime::new().unwrap();

        // A registry that serves the image to the saved login only.
        let digest = |bytes: &[u8]| {
            use sha2::{Digest, Sha256};
            format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
        };
        let layer = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut entry = tar::Header::new_gnu();
            entry.set_size(2);
            entry.set_mode(0o644);
            entry.set_cksum();
            tar.append_data(&mut entry, "hello", &b"hi"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64", "os": "linux", "config": {"Cmd": ["/hello"]},
            "rootfs": {"type": "layers", "diff_ids": [digest(&layer)]}
        }))
        .unwrap();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest(&config), "size": config.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest(&layer), "size": layer.len()
            }]
        }))
        .unwrap();
        let server = runtime.block_on(async {
            let server = MockServer::start().await;
            for (endpoint, body, media_type) in [
                (
                    "manifests/1".to_string(),
                    manifest,
                    "application/vnd.oci.image.manifest.v1+json",
                ),
                (
                    format!("blobs/{}", digest(&config)),
                    config.clone(),
                    "application/vnd.oci.image.config.v1+json",
                ),
                (
                    format!("blobs/{}", digest(&layer)),
                    layer.clone(),
                    "application/vnd.oci.image.layer.v1.tar",
                ),
            ] {
                Mock::given(method("GET"))
                    .and(path(format!("/v2/team/app/{endpoint}")))
                    .and(header("authorization", "Bearer host-secret"))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .insert_header("content-type", media_type)
                            .set_body_bytes(body),
                    )
                    .with_priority(1)
                    .mount(&server)
                    .await;
            }
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
                .with_priority(5)
                .mount(&server)
                .await;
            server
        });
        let registry = server.uri().strip_prefix("http://").unwrap().to_string();
        std::fs::write(
            root.path().join("config.toml"),
            format!(
                "[images.registries.\"{registry}\"]\nusername = \"token\"\npassword = \"host-secret\"\n"
            ),
        )
        .unwrap();

        // The joined machine gets no login, and the registry refuses it.
        let socket = root.path().join("agent.sock");
        let pulled = joined_machine_agent(&socket, |_| {
            smolvm_protocol::AgentResponse::error(
                "registry returned 401",
                smolvm_protocol::error_codes::INTERNAL_ERROR,
            )
        });
        let image = format!("{registry}/team/app:1");
        let fetched = pull_into_joined_machine(&socket, &image, runtime.handle())
            .unwrap()
            .expect("the host fetches what the machine could not pull");
        let auth = pulled.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(auth.is_none(), "the pull carried {auth:?}");
        assert!(crate::data::image_source::archive_file_for_ref(&fetched)
            .expect("a local archive")
            .is_file());
    }

    #[test]
    fn entrypoint_and_cmd_follow_docker() {
        let img =
            image(serde_json::json!({"Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["postgres"]}));
        let argv = |c: &ContainerConfig| {
            let (p, a) = command_of(c, &img).unwrap();
            let mut v = vec![p];
            v.extend(a);
            v
        };
        assert_eq!(argv(&cfg(None, None)), ["docker-entrypoint.sh", "postgres"]);
        assert_eq!(
            argv(&cfg(None, Some(vec!["psql"]))),
            ["docker-entrypoint.sh", "psql"]
        );
        assert_eq!(argv(&cfg(Some(vec!["sh"]), None)), ["sh"]);
        assert_eq!(
            argv(&cfg(Some(vec!["sh"]), Some(vec!["-c", "x"]))),
            ["sh", "-c", "x"]
        );
        // `--entrypoint ""` drops the image's entrypoint and keeps its cmd.
        assert_eq!(argv(&cfg(Some(vec![]), None)), ["postgres"]);
        assert_eq!(argv(&cfg(Some(vec![""]), Some(vec!["id"]))), ["id"]);
    }

    #[test]
    fn volumes_from_mode_only_narrows_the_source_mounts() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        // `data` has its bind read-write, `archive` has it read-only.
        for (name, id, read_only) in [("data", "a", false), ("archive", "b", true)] {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            let record: ContainerRecord = serde_json::from_value(serde_json::json!({
                "id": id.repeat(64), "name": name, "created": "", "image": "", "image_id": "",
                "pull_ref": "", "machine": "", "config": {}, "host_config": {}, "host_config_raw": {},
                "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
                "restart_count": 0, "ports": [], "mounts": [{
                    "kind": "bind", "source": dir, "destination": "/data", "read_only": read_only
                }]
            }))
            .unwrap();
            engine
                .containers
                .write()
                .insert(record.id.clone(), Container::from_record(record));
        }
        // Whether the mount, and the machine share serving it, is read-only.
        let read_only = |from: &str| {
            let req = CreateRequest {
                host_config: HostConfig {
                    volumes_from: vec![from.into()],
                    ..Default::default()
                },
                ..Default::default()
            };
            let (mounts, shares, _) = resolve_mounts(
                &engine,
                &req,
                &image(serde_json::json!({})),
                "",
                &mut FileShares::default(),
            )
            .unwrap();
            assert_eq!((mounts.len(), shares.len()), (1, 1), "{from}");
            assert_eq!(mounts[0].read_only, shares[0].read_only, "{from}");
            shares[0].read_only
        };
        for from in ["data", "data:rw", "data:z", "data:rw,Z"] {
            assert!(!read_only(from), "{from}");
        }
        // `ro` counts wherever it stands among the options, as in a bind.
        for from in ["data:ro", "data:ro,z", "data:z,ro", "data:ro,Z"] {
            assert!(read_only(from), "{from}");
        }
        // No mode gives more than the other container has.
        for from in ["archive", "archive:ro", "archive:rw", "archive:rw,z"] {
            assert!(read_only(from), "{from}");
        }
    }

    #[test]
    fn env_merges_by_key() {
        let merged = merge_env(
            &["PATH=/usr/bin".into(), "A=1".into()],
            &["A=2".into(), "B=3".into()],
        );
        assert_eq!(merged, ["PATH=/usr/bin", "A=2", "B=3"]);
    }

    #[test]
    fn health_fields_fall_back_to_the_image() {
        let img = HealthConfig {
            test: vec!["CMD".into(), "true".into()],
            interval: 5,
            retries: 3,
            ..Default::default()
        };
        let req = HealthConfig {
            interval: 1,
            ..Default::default()
        };
        let h = merge_health(Some(&req), Some(&img)).unwrap();
        assert_eq!(h.test, img.test);
        assert_eq!(h.interval, 1);
        assert_eq!(h.retries, 3);
    }

    #[test]
    fn durations_read_like_docker() {
        assert_eq!(human_duration(Duration::from_secs(0)), "Less than a second");
        assert_eq!(human_duration(Duration::from_secs(5)), "5 seconds");
        assert_eq!(human_duration(Duration::from_secs(90)), "About a minute");
        assert_eq!(human_duration(Duration::from_secs(7200)), "2 hours");
    }

    #[test]
    fn restart_policies() {
        let mut r: ContainerRecord = serde_json::from_value(serde_json::json!({
            "id": "a".repeat(64), "name": "x", "created": "", "image": "", "image_id": "",
            "pull_ref": "", "machine": "", "config": {}, "host_config": {}, "host_config_raw": {},
            "networks": {}, "path": "sh", "args": [], "state": StateRecord::default(),
            "restart_count": 0, "ports": [], "mounts": []
        }))
        .unwrap();
        assert!(!should_restart(&r, 1));
        r.host_config.restart_policy.name = "on-failure".into();
        r.host_config.restart_policy.maximum_retry_count = 2;
        assert!(should_restart(&r, 1));
        assert!(!should_restart(&r, 0));
        r.restart_count = 2;
        assert!(!should_restart(&r, 1));
        r.host_config.restart_policy.name = "always".into();
        assert!(should_restart(&r, 0));
        r.user_stopped = true;
        assert!(!should_restart(&r, 0));
    }
}

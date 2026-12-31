//! One description of a new machine, and the one place it is resolved.
//!
//! Every way of creating a machine builds a [`CreateSpec`] from its own input
//! and hands it to [`resolve`] together with where the machine's root
//! filesystem comes from ([`SpecSource`]): `machine create` (no image, an
//! image, a `.smolmachine` pack, a live checkpoint, with or without a
//! Smolfile), the serve API's create and checkpoint restore, and the embedded
//! runtime that the SDKs drive. The result writes the machine record in one
//! place, [`ResolvedSpec::to_record`].
//!
//! Merge rules, applied the same way on every path:
//!
//! - **No image or an image.** Each option takes its explicit value, else the
//!   engine default.
//! - **A pack.** The manifest supplies defaults: CPUs, memory, entrypoint and
//!   command, environment, working directory, user, networking, GPU and CUDA.
//!   An explicit scalar replaces the packed value; an explicit command replaces
//!   the packed entrypoint and command together; explicit environment
//!   variables are merged over the packed ones by name; a flag (`net`, `gpu`,
//!   `cuda`) is on when either side turns it on. A packed secret reference must
//!   be bound by an explicit one of the same name, because a pack is untrusted
//!   and may not choose where on this host a value is read from.
//! - **An image reference a registry answered with a pack.** The caller named
//!   an image, which cannot ask for a network or a GPU, so the pack cannot
//!   either: both are on only when the caller asks. The rest is as for a pack,
//!   whose restrictions (never its exceptions) hold on the caller's network. A
//!   live checkpoint that was captured with a network is refused without one.
//! - **A live checkpoint.** The guest resumes with the CPUs, memory, disks,
//!   devices, network and workload it was captured with, so the checkpoint
//!   fixes them. An explicit option that asks for anything different is
//!   refused with the option's name, never dropped. Settings enforced on the
//!   host take an explicit value over the captured one: the egress policy
//!   (allow-lists, rules, block-private) on the captured backend, the host
//!   side of the captured guest ports, restart, stop and health settings,
//!   the block I/O engine and disk durability, environment and working
//!   directory for later commands, and labels.
//!
//! [`CreateSpec`] lists every option, and both [`resolve`] and
//! [`ResolvedSpec::to_record`] destructure it without `..`, so a new option
//! does not compile until each path decides what it means.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{PublishedSocketConfig, RecordState, RestartConfig, RestartPolicy, VmRecord};
use crate::credentials::{CredentialBinding, CredentialPolicy};
use crate::data::disk::{AttachedDisk, CacheDisk};
use crate::data::network::{AutoPorts, PortMapping};
use crate::data::resources::{
    default_microvm_memory_mib, BlockIoEngine, DiskDurability, DEFAULT_MICROVM_CPU_COUNT,
};
use crate::data::storage::HostMount;
use crate::network::NetworkBackend;
use crate::remote_volume::RemoteVolume;
use crate::secrets::SecretRef;
use crate::vm::waypipe::WaypipeMode;
use crate::{Error, Result};
use smolvm_pack::format::{PackManifest, PackMode, PortableCheckpointManifest};
use smolvm_protocol::EgressRule;

/// Everything a caller can ask of a new machine, whatever its root
/// filesystem comes from. An unset option (`None`, empty, `false`) takes the
/// source's value or the engine default; see the module docs for the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CreateSpec {
    // Workload ---------------------------------------------------------------
    /// Workload entrypoint. Set together with or without `cmd`, it replaces
    /// the source's entrypoint and command as a pair.
    pub entrypoint: Option<Vec<String>>,
    /// Workload command (arguments to the entrypoint).
    pub cmd: Option<Vec<String>>,
    /// Workload environment, merged over the source's by name.
    pub env: Vec<(String, String)>,
    /// Working directory of the workload and of commands run in the machine.
    pub workdir: Option<String>,
    /// User the workload runs as (name or `uid[:gid]`).
    pub user: Option<String>,
    /// Platform (`os/arch`) of the image to pull when the reference is
    /// multi-arch. Unset, a Rosetta machine pulls `linux/amd64` and any other
    /// machine the guest's own architecture.
    pub oci_platform: Option<String>,
    /// Commands run once, on the machine's first start.
    pub init: Vec<String>,
    /// Secret references resolved into the environment at each start. Only
    /// the reference is stored, never the value.
    pub secret_refs: BTreeMap<String, SecretRef>,
    /// Restart policy.
    pub restart_policy: Option<RestartPolicy>,
    /// Maximum automatic restarts (`0` means unlimited).
    pub restart_max_retries: Option<u32>,
    /// Maximum restart backoff in seconds.
    pub restart_max_backoff_secs: Option<u64>,
    /// Health check command run in the machine.
    pub health_cmd: Option<Vec<String>>,
    /// Seconds between health checks.
    pub health_interval_secs: Option<u64>,
    /// Seconds a health check may take.
    pub health_timeout_secs: Option<u64>,
    /// Failed checks before the workload counts as unhealthy.
    pub health_retries: Option<u32>,
    /// Seconds after boot before health checks start.
    pub health_startup_grace_secs: Option<u64>,
    /// Stop the machine once its workload exits.
    pub stop_on_exit: bool,
    /// Signal the workload is sent when the machine stops.
    pub stop_signal: Option<String>,
    /// Seconds the workload gets to exit after its stop signal.
    pub stop_timeout_secs: Option<u64>,
    /// `/dev/shm` size of the workload (`512m`, `25%`).
    pub shm_size: Option<String>,

    // Resources --------------------------------------------------------------
    /// vCPUs.
    pub cpus: Option<u8>,
    /// Memory in MiB.
    pub mem: Option<u32>,
    /// Storage disk size in GiB.
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB.
    pub overlay_gb: Option<u64>,
    /// Host engine for writable block disks.
    pub block_io: Option<BlockIoEngine>,
    /// When guest disk writes must reach the host's disk.
    pub disk_durability: Option<DiskDurability>,
    /// Host disks attached beyond storage and overlay.
    pub disks: Vec<AttachedDisk>,
    /// Shared cache disk.
    pub cache_disk: Option<CacheDisk>,

    // Filesystems ------------------------------------------------------------
    /// Host directories mounted into the guest (live or staged).
    pub mounts: Vec<HostMount>,
    /// S3-compatible volumes mounted inside the guest.
    pub remote_volumes: Vec<RemoteVolume>,
    /// Guest paths backed by the machine's storage disk.
    pub disk_volumes: Vec<String>,

    // Network ----------------------------------------------------------------
    /// Outbound networking. Also turned on by any option that needs it.
    pub net: bool,
    /// Replace inherited outbound policy before the machine is published.
    /// `None` inherits; `Some` replaces the allow list, including explicit off.
    pub egress: Option<crate::data::network::EgressPolicy>,
    /// Network backend.
    pub network_backend: Option<NetworkBackend>,
    /// Guest DNS resolver.
    pub dns: Option<std::net::Ipv4Addr>,
    /// Guest resolv.conf options, in order.
    pub dns_options: Vec<String>,
    /// Named inter-VM network.
    pub network_name: Option<String>,
    /// Canonical guest link subnet.
    pub guest_subnet: Option<String>,
    /// Container switch to join (virtio-net only).
    pub switch: Option<crate::data::network::SwitchAttachment>,
    /// Published ports (TCP and UDP).
    pub ports: Vec<PortMapping>,
    /// Publish whatever TCP ports the guest listens on, while it does.
    pub auto_ports: Option<AutoPorts>,
    /// Egress CIDR allow-list (`Some([])` denies everything).
    pub allowed_cidrs: Option<Vec<String>>,
    /// Egress hostname allow-list.
    pub allowed_hosts: Option<Vec<String>>,
    /// Block private destinations, with these exceptions.
    pub block_private: Option<Vec<String>>,
    /// Refuse connections whose TLS SNI or HTTP `Host` is not an allowed host,
    /// not only those to an address that is not allowed (`--enforce-sni`).
    pub enforce_sni: bool,
    /// Ordered L4 egress rules.
    pub egress_rules: Vec<EgressRule>,
    /// Credential bindings.
    pub credentials: Option<CredentialPolicy>,
    /// Credential values come only from what the caller supplies, never from
    /// this host's environment. Always so for the API and for bindings a
    /// checkpoint brings.
    pub credentials_supplied_only: bool,
    /// Extra CA roots, PEM content (never a host path, so no caller makes the
    /// host read a file): trusted by the guest's CA bundle and the credential
    /// interceptor. Validated by [`resolve`].
    pub extra_ca_roots: Option<String>,
    /// Unix-socket bridges between host and guest.
    pub published_sockets: Vec<PublishedSocketConfig>,

    // Devices ----------------------------------------------------------------
    /// Vulkan GPU (virtio-gpu).
    pub gpu: bool,
    /// GPU shared-memory size in MiB.
    pub gpu_vram_mib: Option<u32>,
    /// Rosetta x86_64 translation.
    pub rosetta: bool,
    /// No storage-disk workspace at `/workspace` (`--no-workspace`).
    pub no_workspace: bool,
    /// Nested virtualization.
    pub nested_virt: bool,
    /// CUDA over vsock.
    pub cuda: bool,
    /// Expose the guest's Docker socket.
    pub docker_socket: bool,
    /// Forward guest Wayland apps to the host compositor (waypipe).
    pub waypipe: Option<WaypipeMode>,
    /// Bridge guest X11 apps to the host X server.
    pub x11: bool,
    /// Forward the host's SSH agent.
    pub ssh_agent: bool,

    // Branching and lifecycle -----------------------------------------------
    /// Start as a branch source on every start.
    pub forkable: bool,
    /// Planned number of runnable CUDA branch children.
    pub cuda_fork_pool_size: Option<u32>,
    /// Logical VRAM limit per CUDA session, in MiB.
    pub cuda_vram_limit_mib: Option<u64>,
    /// Keep a checkpoint's hostname and machine id on restore.
    pub keep_identity: bool,
    /// Removed when its creating process is done with it.
    pub ephemeral: bool,
    /// Outlives the process that starts it.
    pub detached: bool,
    /// Managed by the Kubernetes runtime shim.
    pub runtime_managed: bool,
    /// Caller metadata.
    pub labels: BTreeMap<String, String>,
}

impl CreateSpec {
    /// `top` laid over `self`: a set option in `top` replaces this one, a
    /// list or map in `top` adds to this one (environment variables and keys
    /// by name), and a flag is on when either turns it on. Ordered lists whose
    /// order is their meaning (resolver options, egress rules) are replaced
    /// whole.
    pub fn overlay(self, top: CreateSpec) -> CreateSpec {
        fn list<T>(mut base: Vec<T>, top: Vec<T>) -> Vec<T> {
            base.extend(top);
            base
        }
        fn replace<T>(base: Vec<T>, top: Vec<T>) -> Vec<T> {
            if top.is_empty() {
                base
            } else {
                top
            }
        }
        fn opt_list<T: PartialEq>(base: Option<Vec<T>>, top: Option<Vec<T>>) -> Option<Vec<T>> {
            match (base, top) {
                (Some(mut base), Some(top)) => {
                    for item in top {
                        if !base.contains(&item) {
                            base.push(item);
                        }
                    }
                    Some(base)
                }
                (base, top) => top.or(base),
            }
        }
        fn map<K: Ord, V>(mut base: BTreeMap<K, V>, top: BTreeMap<K, V>) -> BTreeMap<K, V> {
            base.extend(top);
            base
        }
        let CreateSpec {
            entrypoint,
            cmd,
            env,
            workdir,
            user,
            oci_platform,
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
            cpus,
            mem,
            storage_gb,
            overlay_gb,
            block_io,
            disk_durability,
            disks,
            cache_disk,
            mounts,
            remote_volumes,
            disk_volumes,
            net,
            egress,
            network_backend,
            dns,
            dns_options,
            network_name,
            guest_subnet,
            switch,
            ports,
            auto_ports,
            allowed_cidrs,
            allowed_hosts,
            block_private,
            enforce_sni,
            egress_rules,
            credentials,
            credentials_supplied_only,
            extra_ca_roots,
            published_sockets,
            gpu,
            gpu_vram_mib,
            rosetta,
            no_workspace,
            nested_virt,
            cuda,
            docker_socket,
            waypipe,
            x11,
            ssh_agent,
            forkable,
            cuda_fork_pool_size,
            cuda_vram_limit_mib,
            keep_identity,
            ephemeral,
            detached,
            runtime_managed,
            labels,
        } = top;
        let (entrypoint, cmd) = if entrypoint.is_some() || cmd.is_some() {
            (entrypoint, cmd)
        } else {
            (self.entrypoint, self.cmd)
        };
        CreateSpec {
            entrypoint,
            cmd,
            env: merge_env(self.env, env),
            workdir: workdir.or(self.workdir),
            user: user.or(self.user),
            oci_platform: oci_platform.or(self.oci_platform),
            init: list(self.init, init),
            secret_refs: map(self.secret_refs, secret_refs),
            restart_policy: restart_policy.or(self.restart_policy),
            restart_max_retries: restart_max_retries.or(self.restart_max_retries),
            restart_max_backoff_secs: restart_max_backoff_secs.or(self.restart_max_backoff_secs),
            health_cmd: health_cmd.or(self.health_cmd),
            health_interval_secs: health_interval_secs.or(self.health_interval_secs),
            health_timeout_secs: health_timeout_secs.or(self.health_timeout_secs),
            health_retries: health_retries.or(self.health_retries),
            health_startup_grace_secs: health_startup_grace_secs.or(self.health_startup_grace_secs),
            stop_on_exit: stop_on_exit || self.stop_on_exit,
            stop_signal: stop_signal.or(self.stop_signal),
            stop_timeout_secs: stop_timeout_secs.or(self.stop_timeout_secs),
            shm_size: shm_size.or(self.shm_size),
            cpus: cpus.or(self.cpus),
            mem: mem.or(self.mem),
            storage_gb: storage_gb.or(self.storage_gb),
            overlay_gb: overlay_gb.or(self.overlay_gb),
            block_io: block_io.or(self.block_io),
            disk_durability: disk_durability.or(self.disk_durability),
            disks: list(self.disks, disks),
            cache_disk: cache_disk.or(self.cache_disk),
            mounts: list(self.mounts, mounts),
            remote_volumes: list(self.remote_volumes, remote_volumes),
            disk_volumes: list(self.disk_volumes, disk_volumes),
            net: net || self.net,
            egress: egress.or(self.egress),
            network_backend: network_backend.or(self.network_backend),
            dns: dns.or(self.dns),
            dns_options: replace(self.dns_options, dns_options),
            network_name: network_name.or(self.network_name),
            guest_subnet: guest_subnet.or(self.guest_subnet),
            switch: switch.or(self.switch),
            ports: list(self.ports, ports),
            auto_ports: match (self.auto_ports, auto_ports) {
                (Some(base), Some(top)) => Some(base.merged(top)),
                (base, top) => top.or(base),
            },
            allowed_cidrs: opt_list(self.allowed_cidrs, allowed_cidrs),
            allowed_hosts: opt_list(self.allowed_hosts, allowed_hosts),
            block_private: opt_list(self.block_private, block_private),
            enforce_sni: enforce_sni || self.enforce_sni,
            egress_rules: replace(self.egress_rules, egress_rules),
            credentials: match (self.credentials, credentials) {
                (Some(mut base), Some(top)) => {
                    base.credentials.extend(top.credentials);
                    Some(base)
                }
                (base, top) => top.or(base),
            },
            credentials_supplied_only: credentials_supplied_only || self.credentials_supplied_only,
            extra_ca_roots: match (self.extra_ca_roots, extra_ca_roots) {
                (Some(base), Some(top)) => {
                    Some(smolvm_credentials::join_pem([base.as_str(), top.as_str()]))
                }
                (base, top) => top.or(base),
            },
            published_sockets: list(self.published_sockets, published_sockets),
            gpu: gpu || self.gpu,
            gpu_vram_mib: gpu_vram_mib.or(self.gpu_vram_mib),
            rosetta: rosetta || self.rosetta,
            no_workspace: no_workspace || self.no_workspace,
            nested_virt: nested_virt || self.nested_virt,
            cuda: cuda || self.cuda,
            docker_socket: docker_socket || self.docker_socket,
            waypipe: waypipe.or(self.waypipe),
            x11: x11 || self.x11,
            ssh_agent: ssh_agent || self.ssh_agent,
            forkable: forkable || self.forkable,
            cuda_fork_pool_size: cuda_fork_pool_size.or(self.cuda_fork_pool_size),
            cuda_vram_limit_mib: cuda_vram_limit_mib.or(self.cuda_vram_limit_mib),
            keep_identity: keep_identity || self.keep_identity,
            ephemeral: ephemeral || self.ephemeral,
            detached: detached || self.detached,
            runtime_managed: runtime_managed || self.runtime_managed,
            labels: map(self.labels, labels),
        }
    }
}

/// Who is creating the machine, which decides what its secret references
/// and credential bindings may read on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The host user at the CLI: secret references of every kind, credential
    /// values from this host's environment.
    Cli,
    /// A process embedding the engine (the SDKs): secret references of every
    /// kind, credential values supplied by the embedder.
    Embedded,
    /// A remote API client: no secret references, credential values supplied
    /// over the API.
    Api,
}

impl Caller {
    fn secret_scope(self) -> crate::secrets::ResolutionScope {
        match self {
            Caller::Cli | Caller::Embedded => crate::secrets::ResolutionScope::TrustedLocal,
            Caller::Api => crate::secrets::ResolutionScope::Untrusted,
        }
    }
}

/// Where a new machine's root filesystem comes from.
#[derive(Debug, Clone, Copy)]
pub enum SpecSource<'a> {
    /// No image: the machine boots the agent rootfs.
    Bare,
    /// An OCI image reference (registry or resolved local reference).
    Image(&'a str),
    /// A `.smolmachine` pack.
    Pack(&'a PackManifest),
    /// A live checkpoint: a `.smolmachine` whose manifest carries one.
    Checkpoint(&'a PackManifest, &'a PortableCheckpointManifest),
    /// A `.smolmachine` a registry answered an image reference with.
    ImageReference(&'a PackManifest),
}

impl<'a> SpecSource<'a> {
    /// The source a `.smolmachine` manifest describes.
    pub fn from_manifest(manifest: &'a PackManifest) -> Self {
        match manifest.checkpoint.as_ref() {
            Some(checkpoint) => SpecSource::Checkpoint(manifest, checkpoint),
            None => SpecSource::Pack(manifest),
        }
    }

    /// The source an optional image reference describes.
    pub fn from_image(image: Option<&'a str>) -> Self {
        image.map_or(SpecSource::Bare, SpecSource::Image)
    }
}

/// What a restored checkpoint brings with it beyond options: state the
/// captured guest already holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoredState {
    /// Placeholders the captured workload holds for its credential bindings.
    pub credential_placeholders: BTreeMap<String, String>,
    /// Overlay identifier of the captured container.
    pub overlay_owner: Option<String>,
    /// Lineage id the restored machine continues.
    pub checkpoint_head: Option<String>,
    /// The captured machine routed egress through a host mediator.
    pub mediated_egress_required: bool,
    /// The captured machine ran behind an external egress interceptor.
    pub external_interceptor_required: bool,
    /// The bindings came with the artifact and the host user did not
    /// re-authorize them, so their values must be supplied by the caller,
    /// never read from this host's environment.
    pub credentials_from_artifact: bool,
    /// The captured machine keeps a `local:` image on its storage disk rather
    /// than mounting host-backed layers.
    pub packed_image_on_storage: bool,
    /// The captured guest had the extra CA roots mounted, so the restored
    /// machine boots with that mount, empty when no roots were named again.
    pub extra_ca_roots_mount: bool,
}

/// A [`CreateSpec`] with every rule applied: the machine's settings, ready to
/// be recorded. Only [`resolve`] makes one.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ResolvedSpec {
    /// Who asked for it.
    pub caller: Caller,
    /// Whether `image` came from a pack or checkpoint rather than the user.
    pub image_from_artifact: bool,
    /// OCI image the workload runs from; `None` for a bare or VM-mode machine.
    pub image: Option<String>,
    /// Workload entrypoint.
    pub entrypoint: Vec<String>,
    /// Workload command.
    pub cmd: Vec<String>,
    /// Workload environment.
    pub env: Vec<(String, String)>,
    /// Working directory.
    pub workdir: Option<String>,
    /// Workload user.
    pub user: Option<String>,
    /// Platform of the image to pull.
    pub oci_platform: Option<String>,
    /// First-start commands.
    pub init: Vec<String>,
    /// Secret references.
    pub secret_refs: BTreeMap<String, SecretRef>,
    /// Restart settings.
    pub restart: RestartConfig,
    /// Health check command.
    pub health_cmd: Option<Vec<String>>,
    /// Health check interval.
    pub health_interval_secs: Option<u64>,
    /// Health check timeout.
    pub health_timeout_secs: Option<u64>,
    /// Health check retries.
    pub health_retries: Option<u32>,
    /// Health check grace period.
    pub health_startup_grace_secs: Option<u64>,
    /// Stop once the workload exits.
    pub stop_on_exit: bool,
    /// Stop signal.
    pub stop_signal: Option<String>,
    /// Stop timeout.
    pub stop_timeout_secs: Option<u64>,
    /// `/dev/shm` size.
    pub shm_size: Option<String>,
    /// vCPUs.
    pub cpus: u8,
    /// Memory in MiB.
    pub mem: u32,
    /// Storage disk size in GiB.
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB.
    pub overlay_gb: Option<u64>,
    /// Block I/O engine.
    pub block_io: BlockIoEngine,
    /// Disk durability.
    pub disk_durability: DiskDurability,
    /// Attached host disks.
    pub disks: Vec<AttachedDisk>,
    /// Cache disk.
    pub cache_disk: Option<CacheDisk>,
    /// Host mounts.
    pub mounts: Vec<HostMount>,
    /// Remote volumes.
    pub remote_volumes: Vec<RemoteVolume>,
    /// Storage-disk volumes.
    pub disk_volumes: Vec<String>,
    /// Outbound networking.
    pub net: bool,
    /// Network backend.
    pub network_backend: Option<NetworkBackend>,
    /// DNS resolver.
    pub dns: Option<std::net::Ipv4Addr>,
    /// resolv.conf options.
    pub dns_options: Vec<String>,
    /// Named network.
    pub network_name: Option<String>,
    /// Guest subnet.
    pub guest_subnet: Option<String>,
    /// Container switch.
    pub switch: Option<crate::data::network::SwitchAttachment>,
    /// Published ports.
    pub ports: Vec<PortMapping>,
    /// Automatic port publishing.
    pub auto_ports: Option<AutoPorts>,
    /// CIDR allow-list.
    pub allowed_cidrs: Option<Vec<String>>,
    /// Hostname allow-list.
    pub allowed_hosts: Option<Vec<String>>,
    /// Private-range block and exceptions.
    pub block_private: Option<Vec<String>>,
    /// Hold connections to the allowed names by SNI and `Host`.
    pub enforce_sni: bool,
    /// Egress rules.
    pub egress_rules: Vec<EgressRule>,
    /// Credential bindings.
    pub credentials: Option<CredentialPolicy>,
    /// Credential values come only from the caller.
    pub credentials_supplied_only: bool,
    /// Extra CA roots, validated PEM.
    pub extra_ca_roots: Option<String>,
    /// Socket bridges.
    pub published_sockets: Vec<PublishedSocketConfig>,
    /// Vulkan GPU.
    pub gpu: bool,
    /// GPU VRAM.
    pub gpu_vram_mib: Option<u32>,
    /// Rosetta.
    pub rosetta: bool,
    /// No storage-disk workspace at `/workspace` (`--no-workspace`).
    pub no_workspace: bool,
    /// Nested virtualization.
    pub nested_virt: bool,
    /// CUDA.
    pub cuda: bool,
    /// Docker socket.
    pub docker_socket: bool,
    /// Waypipe forwarding.
    pub waypipe: Option<WaypipeMode>,
    /// X11 bridge.
    pub x11: bool,
    /// SSH agent.
    pub ssh_agent: bool,
    /// Branch source on every start.
    pub forkable: bool,
    /// CUDA branch pool size.
    pub cuda_fork_pool_size: Option<u32>,
    /// CUDA VRAM limit.
    pub cuda_vram_limit_mib: Option<u64>,
    /// Keep a checkpoint's identity.
    pub keep_identity: bool,
    /// Ephemeral.
    pub ephemeral: bool,
    /// Detached.
    pub detached: bool,
    /// Runtime managed.
    pub runtime_managed: bool,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// State a restored checkpoint already holds.
    pub restored: Option<RestoredState>,
}

/// Check that `requested` names every binding `captured` holds, each exactly
/// as captured: same environment variable, hosts, header and injection
/// location. Methods stay as captured; a flag cannot name them. Anything else
/// would let the restore read or send a value the checkpoint never bound.
fn reauthorize_captured_credentials(
    captured: Option<&CredentialPolicy>,
    requested: &CredentialPolicy,
) -> Result<()> {
    let refuse = |why: String| {
        Error::config(
            "create from a checkpoint",
            format!(
                "credential bindings on a restore can only re-authorize the checkpoint's own: {why}"
            ),
        )
    };
    let Some(captured) = captured.filter(|p| !p.is_empty()) else {
        return Err(refuse("the checkpoint was captured without any".into()));
    };
    let hosts = |b: &CredentialBinding| {
        let mut hosts: Vec<String> = b
            .allowed_hosts
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    };
    for want in &requested.credentials {
        let Some(have) = captured.credentials.iter().find(|b| b.name == want.name) else {
            return Err(refuse(format!(
                "the checkpoint has no binding named '{}'",
                want.name
            )));
        };
        if have.environment_variable != want.environment_variable
            || hosts(have) != hosts(want)
            || have.set_header.as_deref().map(str::to_ascii_lowercase)
                != want.set_header.as_deref().map(str::to_ascii_lowercase)
            || have.injection_location != want.injection_location
        {
            return Err(refuse(format!(
                "binding '{}' was captured as {}, which this flag does not match",
                have.name,
                describe_binding(have)
            )));
        }
    }
    if let Some(missing) = captured.credentials.iter().find(|have| {
        !requested
            .credentials
            .iter()
            .any(|want| want.name == have.name)
    }) {
        return Err(refuse(format!(
            "binding '{}' ({}) is not named; name every binding the checkpoint holds",
            missing.name,
            describe_binding(missing)
        )));
    }
    Ok(())
}

/// A binding in `--credential` form.
fn describe_binding(b: &CredentialBinding) -> String {
    let mut out = format!(
        "{}={}@{}",
        b.name,
        b.environment_variable,
        b.allowed_hosts.join(",")
    );
    if b.injection_location.body {
        out.push_str(":body");
    }
    if let Some(header) = &b.set_header {
        out.push_str(&format!(":set-header={header}"));
    }
    out
}

/// Refuse `field` on a live checkpoint restore.
fn fixed(field: &str, why: &str) -> Error {
    Error::config(
        "create from a checkpoint",
        format!("{field} cannot be set when restoring a live checkpoint: {why}"),
    )
}

const TOPOLOGY: &str = "the guest resumes with the devices and resources it was captured with";
const NETWORK: &str = "the guest resumes with the network it was captured with";
const WORKLOAD: &str = "the captured workload is already running";

/// An explicit value that must equal what the checkpoint captured.
fn same<T: PartialEq + std::fmt::Debug>(
    field: &str,
    why: &str,
    asked: Option<T>,
    captured: T,
) -> Result<T> {
    match asked {
        Some(value) if value != captured => Err(fixed(
            field,
            &format!("{why} ({captured:?}, asked for {value:?})"),
        )),
        _ => Ok(captured),
    }
}

/// An explicit list that must be empty or equal what the checkpoint captured.
fn same_list<T: PartialEq + std::fmt::Debug>(
    field: &str,
    why: &str,
    asked: Vec<T>,
    captured: Vec<T>,
) -> Result<Vec<T>> {
    same(field, why, (!asked.is_empty()).then_some(asked), captured)
}

/// A device flag a checkpoint fixes: asking for it on a machine captured
/// without it is refused.
fn same_flag(field: &str, asked: bool, captured: bool) -> Result<bool> {
    if asked && !captured {
        return Err(fixed(field, TOPOLOGY));
    }
    Ok(captured)
}

/// Merge `explicit` over `base` by variable name: an explicit variable
/// replaces a source one of the same name.
fn merge_env(
    base: Vec<(String, String)>,
    explicit: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut merged = base;
    for (name, value) in explicit {
        merged.retain(|(existing, _)| existing != &name);
        merged.push((name, value));
    }
    merged
}

/// What a `.smolmachine` manifest says about the options it defaults.
struct PackDefaults {
    image: Option<String>,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    env: Vec<(String, String)>,
    workdir: Option<String>,
    user: Option<String>,
    secret_refs: BTreeMap<String, SecretRef>,
    cpus: u8,
    mem: u32,
    net: bool,
    gpu: bool,
    cuda: bool,
}

impl PackDefaults {
    fn of(manifest: &PackManifest) -> Self {
        Self {
            // A VM-mode pack carries disks, not an image: its synthetic
            // `vm://` label is not pullable, and an image would route exec
            // through a container that does not exist.
            image: (manifest.mode != PackMode::Vm).then(|| manifest.image.clone()),
            entrypoint: manifest.entrypoint.clone(),
            cmd: manifest.cmd.clone(),
            env: manifest
                .env
                .iter()
                .filter_map(|e| crate::util::artifact_env_entry(e))
                .collect(),
            workdir: manifest.workdir.clone(),
            user: manifest.user.clone(),
            secret_refs: manifest.secret_refs.clone(),
            cpus: manifest.cpus,
            mem: manifest.mem,
            net: manifest.network,
            gpu: manifest.gpu,
            cuda: manifest.cuda,
        }
    }
}

/// Bind a source's secret references: an explicit reference of the same name
/// wins, and an unbound packed one is refused, since an untrusted artifact
/// may not choose what on this host a value is read from.
fn bind_secret_refs(
    packed: BTreeMap<String, SecretRef>,
    mut explicit: BTreeMap<String, SecretRef>,
) -> Result<BTreeMap<String, SecretRef>> {
    for (name, reference) in packed {
        if explicit.contains_key(&name) {
            continue;
        }
        crate::secrets::validate_ref(&reference, crate::secrets::ResolutionScope::Untrusted)
            .map_err(|error| {
                Error::config(
                    "create from a .smolmachine",
                    format!(
                        "secret '{name}': {error}; the artifact names it but may not say where its \
                         value comes from, so bind it with a secret of the same name"
                    ),
                )
            })?;
        explicit.insert(name, reference);
    }
    Ok(explicit)
}

/// An image platform is `os/arch` with an optional variant, as registries
/// spell it (`linux/amd64`, `linux/arm/v7`). Checked at create because the
/// value is only used on the first start, where a typo would be far from its
/// cause.
fn validate_oci_platform(platform: &str) -> std::result::Result<(), String> {
    let parts: Vec<&str> = platform.split('/').collect();
    let well_formed = (2..=3).contains(&parts.len())
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        });
    if well_formed {
        Ok(())
    } else {
        Err(format!(
            "image platform '{platform}' is not of the form os/arch, for example linux/amd64"
        ))
    }
}

/// Refuse `--enforce-sni` without an allow-host list: it would enforce
/// nothing, leaving the machine less restricted than its owner believes.
/// `context` names the operation in the error.
pub fn check_sni_enforceable(
    enforce_sni: bool,
    allowed_hosts: Option<&[String]>,
    context: &'static str,
) -> Result<()> {
    if enforce_sni && allowed_hosts.is_none_or(<[String]>::is_empty) {
        return Err(Error::config(
            context,
            "--enforce-sni needs an allow list of names to enforce: add --allow-host or \
             --allow-host-pattern (Smolfile: [network] allow_hosts)",
        ));
    }
    Ok(())
}

/// Resolve `spec` for a machine made from `source` by `caller`.
///
/// This is pure: it reads nothing but its arguments (a checkpoint's host
/// mounts are checked to exist), so every refusal happens before any disk
/// work. See the module docs for the rules.
pub fn resolve(source: SpecSource<'_>, spec: CreateSpec, caller: Caller) -> Result<ResolvedSpec> {
    // Destructured without `..`: a new option fails to compile here until it
    // has a rule for every source.
    let CreateSpec {
        entrypoint,
        cmd,
        env,
        workdir,
        user,
        oci_platform,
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
        cpus,
        mem,
        storage_gb,
        overlay_gb,
        block_io,
        disk_durability,
        disks,
        cache_disk,
        mounts,
        remote_volumes,
        disk_volumes,
        net,
        egress,
        network_backend,
        dns,
        dns_options,
        network_name,
        guest_subnet,
        switch,
        ports,
        auto_ports,
        allowed_cidrs,
        allowed_hosts,
        block_private,
        enforce_sni,
        egress_rules,
        credentials,
        credentials_supplied_only,
        extra_ca_roots,
        published_sockets,
        gpu,
        gpu_vram_mib,
        rosetta,
        no_workspace,
        nested_virt,
        cuda,
        docker_socket,
        waypipe,
        x11,
        ssh_agent,
        forkable,
        cuda_fork_pool_size,
        cuda_vram_limit_mib,
        keep_identity,
        ephemeral,
        detached,
        runtime_managed,
        labels,
    } = spec;

    // Input checks that hold for every source.
    let extra_ca_roots = extra_ca_roots
        .map(|pem| {
            smolvm_credentials::validate_extra_roots(&pem)
                .map_err(|error| Error::config("create machine", error))
        })
        .transpose()?;
    for (name, reference) in &secret_refs {
        crate::secrets::validate_ref(reference, caller.secret_scope()).map_err(|error| {
            Error::config("create machine", format!("secret '{name}': {error}"))
        })?;
    }
    crate::workload::validate_stop_settings(stop_signal.as_deref(), stop_timeout_secs)
        .map_err(|error| Error::config("create machine", error))?;
    if let Some(platform) = oci_platform.as_deref() {
        validate_oci_platform(platform).map_err(|error| Error::config("create machine", error))?;
    }
    for option in &dns_options {
        smolvm_protocol::resolv::validate_option(option)
            .map_err(|error| Error::config("create machine", error))?;
    }
    let guest_subnet = guest_subnet
        .map(|subnet| {
            subnet
                .parse::<smolvm_network::GuestSubnet>()
                .map(|subnet| subnet.to_string())
                .map_err(|error| Error::config("create machine", error))
        })
        .transpose()?;
    let allowed_cidrs = allowed_cidrs
        .map(|cidrs| {
            cidrs
                .iter()
                .map(|cidr| crate::smolfile::parse_cidr(cidr))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|error| Error::config("create machine", error))
        })
        .transpose()?;
    let block_private = block_private
        .map(|cidrs| {
            cidrs
                .iter()
                .map(|cidr| crate::smolfile::parse_cidr(cidr))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|error| Error::config("create machine", error))
        })
        .transpose()?;
    smolvm_network::EgressPolicy::unrestricted()
        .with_rules(&egress_rules)
        .map_err(|error| Error::config("create machine", error))?;
    for port in &ports {
        if port.host == 0 || port.guest == 0 {
            return Err(Error::config(
                "create machine",
                "port 0 is not valid for VM port forwarding",
            ));
        }
    }
    PortMapping::check_duplicates(&ports)
        .map_err(|error| Error::config("create machine", error))?;
    HostMount::ensure_unique_targets(&mounts)?;
    for volume in &remote_volumes {
        if mounts
            .iter()
            .any(|mount| mount.target == std::path::Path::new(&volume.target))
            || remote_volumes
                .iter()
                .filter(|other| {
                    std::path::Path::new(&other.target) == std::path::Path::new(&volume.target)
                })
                .count()
                > 1
        {
            return Err(Error::config(
                "create machine",
                format!(
                    "duplicate mount target: {} is specified more than once",
                    volume.target
                ),
            ));
        }
    }
    let mount_targets: Vec<String> = mounts
        .iter()
        .map(|mount| mount.target.to_string_lossy().into_owned())
        .collect();
    crate::data::storage::ensure_disk_volumes_distinct(
        &disk_volumes,
        mount_targets
            .iter()
            .map(String::as_str)
            .chain(remote_volumes.iter().map(|volume| volume.target.as_str())),
    )?;
    if cuda_fork_pool_size == Some(0) {
        return Err(Error::config(
            "create machine",
            "fork pool size must be greater than zero",
        ));
    }
    if cuda_vram_limit_mib == Some(0) {
        return Err(Error::config(
            "create machine",
            "CUDA VRAM limit must be greater than zero",
        ));
    }
    let gpu_vram_mib = crate::data::resources::validate_gpu_vram_mib(gpu_vram_mib)
        .map_err(|error| Error::config("create machine", format!("gpu_vram: {error}")))?;
    let has_credentials = credentials
        .as_ref()
        .is_some_and(|policy| !policy.is_empty());
    let credentials = credentials.filter(|policy| !policy.is_empty());
    let guest_subnet_requested = guest_subnet.is_some();
    // The bundled SDK supplies a complete policy separately from CLI flags.
    let replaces_policy = allowed_cidrs.is_some()
        || allowed_hosts.is_some()
        || block_private.is_some()
        || !egress_rules.is_empty();
    let overrides_grants = egress.is_some() || replaces_policy;
    let explicit_command = entrypoint.is_some() || cmd.is_some();
    // Any option that only makes sense with a network turns it on.
    let implied_net = has_credentials
        || block_private.is_some()
        || dns.is_some()
        || network_name.is_some()
        || guest_subnet.is_some()
        || switch.is_some()
        || !egress_rules.is_empty()
        || allowed_cidrs
            .as_ref()
            .is_some_and(|cidrs| !cidrs.is_empty())
        || allowed_hosts
            .as_ref()
            .is_some_and(|hosts| !hosts.is_empty());

    let restart_from =
        |policy: Option<RestartPolicy>, retries: Option<u32>, backoff: Option<u64>| RestartConfig {
            policy: policy.unwrap_or(RestartPolicy::Never),
            max_retries: retries.unwrap_or(0),
            max_backoff_secs: backoff.unwrap_or(0),
            ..Default::default()
        };

    let network_requested = net || implied_net;
    let (source, image_reference) = match source {
        SpecSource::ImageReference(manifest) => (SpecSource::from_manifest(manifest), true),
        source => (source, false),
    };
    let mut resolved = match source {
        SpecSource::ImageReference(_) => unreachable!("resolved to what its manifest describes"),
        SpecSource::Bare | SpecSource::Image(_) => {
            if keep_identity {
                return Err(Error::config(
                    "create machine",
                    "keeping a checkpoint's identity needs a checkpoint to restore",
                ));
            }
            ResolvedSpec {
                caller,
                image_from_artifact: false,
                image: match source {
                    SpecSource::Image(image) => Some(image.to_string()),
                    _ => None,
                },
                entrypoint: entrypoint.unwrap_or_default(),
                cmd: cmd.unwrap_or_default(),
                env,
                workdir,
                user,
                oci_platform,
                init,
                secret_refs,
                restart: restart_from(
                    restart_policy,
                    restart_max_retries,
                    restart_max_backoff_secs,
                ),
                health_cmd,
                health_interval_secs,
                health_timeout_secs,
                health_retries,
                health_startup_grace_secs,
                stop_on_exit,
                stop_signal,
                stop_timeout_secs,
                shm_size,
                cpus: cpus.unwrap_or(DEFAULT_MICROVM_CPU_COUNT),
                mem: mem.unwrap_or_else(default_microvm_memory_mib),
                storage_gb,
                overlay_gb,
                block_io: block_io.unwrap_or_default(),
                disk_durability: disk_durability.unwrap_or_default(),
                disks,
                cache_disk,
                mounts,
                remote_volumes,
                disk_volumes,
                net: net || implied_net,
                network_backend,
                dns,
                dns_options,
                network_name,
                guest_subnet,
                switch,
                ports,
                auto_ports,
                allowed_cidrs,
                allowed_hosts,
                block_private,
                enforce_sni,
                egress_rules,
                credentials,
                credentials_supplied_only,
                extra_ca_roots,
                published_sockets,
                gpu,
                gpu_vram_mib,
                rosetta,
                no_workspace,
                nested_virt,
                cuda,
                docker_socket,
                waypipe,
                x11,
                ssh_agent,
                forkable: forkable || cuda_fork_pool_size.is_some(),
                cuda_fork_pool_size,
                cuda_vram_limit_mib,
                keep_identity,
                ephemeral,
                detached,
                runtime_managed,
                labels,
                restored: None,
            }
        }
        SpecSource::Pack(manifest) => {
            if keep_identity {
                return Err(Error::config(
                    "create machine",
                    "keeping a checkpoint's identity needs a checkpoint to restore",
                ));
            }
            let mut pack = PackDefaults::of(manifest);
            // A pack's local image is where its author built it. It is only a
            // label when the pack ships the layers; with none, a start would
            // share that host path as the guest's root filesystem.
            if manifest.assets.layers.is_empty() {
                refuse_artifact_local_dir(pack.image.as_deref())?;
            }
            let mut packed_egress = crate::pack_export::validated_manifest_egress(manifest)?;
            if image_reference {
                if pack.net && !network_requested {
                    tracing::warn!(
                        "this image is a pack that asks for networking; pass --net to give it a network"
                    );
                }
                if pack.gpu && !gpu {
                    tracing::warn!(
                        "this image is a pack that asks for a GPU; pass --gpu to give it one"
                    );
                }
                pack.net = false;
                pack.gpu = false;
                packed_egress = packed_egress.for_image_reference(network_requested);
            }
            // CLI flags are merged by with_cli_overrides below.
            if egress.is_some() || (caller != Caller::Cli && replaces_policy) {
                packed_egress.remove_inherited_grants();
            }
            let packed_egress = if caller == Caller::Cli {
                packed_egress.with_cli_overrides(
                    allowed_cidrs,
                    allowed_hosts,
                    block_private,
                    enforce_sni,
                    egress_rules,
                )
            } else {
                let replaces_allow_list = allowed_cidrs.is_some() || allowed_hosts.is_some();
                crate::pack_export::ValidatedManifestEgress {
                    allowed_cidrs: if replaces_allow_list {
                        allowed_cidrs
                    } else {
                        packed_egress.allowed_cidrs
                    },
                    dns_filter_hosts: if replaces_allow_list {
                        allowed_hosts
                    } else {
                        packed_egress.dns_filter_hosts
                    },
                    block_private: block_private.or(packed_egress.block_private),
                    enforce_sni: enforce_sni || packed_egress.enforce_sni,
                    egress_rules: if egress_rules.is_empty() {
                        packed_egress.egress_rules
                    } else {
                        egress_rules
                    },
                }
            };
            let crate::pack_export::ValidatedManifestEgress {
                allowed_cidrs,
                dns_filter_hosts: allowed_hosts,
                block_private,
                // The pack's own setting and the caller's, already combined.
                enforce_sni,
                egress_rules,
            } = packed_egress;
            let (entrypoint, cmd) = if explicit_command {
                (entrypoint.unwrap_or_default(), cmd.unwrap_or_default())
            } else {
                (pack.entrypoint, pack.cmd)
            };
            let has_pack_egress = block_private.is_some()
                || allowed_cidrs.is_some()
                || allowed_hosts.is_some()
                || !egress_rules.is_empty();
            ResolvedSpec {
                caller,
                image_from_artifact: true,
                image: pack.image,
                entrypoint,
                cmd,
                env: merge_env(pack.env, env),
                workdir: workdir.or(pack.workdir),
                user: user.or(pack.user),
                oci_platform,
                init,
                secret_refs: bind_secret_refs(pack.secret_refs, secret_refs)?,
                restart: restart_from(
                    restart_policy,
                    restart_max_retries,
                    restart_max_backoff_secs,
                ),
                health_cmd,
                health_interval_secs,
                health_timeout_secs,
                health_retries,
                health_startup_grace_secs,
                stop_on_exit,
                stop_signal,
                stop_timeout_secs,
                shm_size,
                cpus: cpus.unwrap_or(pack.cpus),
                mem: mem.unwrap_or(pack.mem),
                storage_gb,
                overlay_gb,
                block_io: block_io.unwrap_or_default(),
                disk_durability: disk_durability.unwrap_or_default(),
                disks,
                cache_disk,
                mounts,
                remote_volumes,
                disk_volumes,
                net: net || implied_net || pack.net || has_pack_egress,
                network_backend,
                dns,
                dns_options,
                network_name,
                guest_subnet,
                switch,
                ports,
                auto_ports,
                allowed_cidrs,
                allowed_hosts,
                block_private,
                enforce_sni,
                egress_rules,
                credentials,
                credentials_supplied_only,
                extra_ca_roots,
                published_sockets,
                gpu: gpu || pack.gpu,
                gpu_vram_mib,
                rosetta,
                no_workspace,
                nested_virt,
                // The pack's author asking for CUDA is not the user granting
                // the guest a bridge to this host's CUDA service.
                cuda: {
                    if pack.cuda && !cuda {
                        tracing::warn!(
                            "this pack asks for CUDA; pass --cuda to give it the host's GPU"
                        );
                    }
                    cuda
                },
                docker_socket,
                waypipe,
                x11,
                ssh_agent,
                forkable: forkable || cuda_fork_pool_size.is_some(),
                cuda_fork_pool_size,
                cuda_vram_limit_mib,
                keep_identity,
                ephemeral,
                detached,
                runtime_managed,
                labels,
                restored: None,
            }
        }
        SpecSource::Checkpoint(manifest, checkpoint) => {
            crate::portable_checkpoint::validate_restorable(checkpoint)?;
            let pack = PackDefaults::of(manifest);
            let captured_net = checkpoint.network.clone().unwrap_or_default();
            if image_reference && captured_net.enabled && !network_requested {
                return Err(Error::config(
                    "restore checkpoint",
                    "this image is a live checkpoint that was captured with a network; \
                     pass --net to restore it with one",
                ));
            }
            let workload = checkpoint.workload.as_ref();
            refuse_artifact_local_dir(workload.map(|workload| workload.image.as_str()))?;

            // The workload: already running, so its command, user and init
            // are the checkpoint's.
            if explicit_command {
                return Err(fixed("the workload command", WORKLOAD));
            }
            if !init.is_empty() {
                return Err(fixed(
                    "init commands",
                    "the captured guest already ran its first start",
                ));
            }
            if oci_platform.is_some() {
                return Err(fixed(
                    "the image platform",
                    "the captured guest already holds its image",
                ));
            }
            let user = same(
                "the workload user",
                WORKLOAD,
                user.map(Some),
                workload.and_then(|workload| workload.user.clone()),
            )?;

            // Resources and devices.
            let cpus = same("cpus", TOPOLOGY, cpus, checkpoint.cpus)?;
            let mem = same("memory", TOPOLOGY, mem, checkpoint.memory_mib)?;
            let storage_gb = same(
                "the storage disk size",
                TOPOLOGY,
                storage_gb.map(Some),
                checkpoint.storage_gib,
            )?;
            let overlay_gb = same(
                "the overlay disk size",
                TOPOLOGY,
                overlay_gb.map(Some),
                checkpoint.overlay_gib,
            )?;
            if !disks.is_empty() {
                return Err(fixed("attached disks", TOPOLOGY));
            }
            let remote_volumes =
                crate::remote_volume::restored(&checkpoint.remote_volumes, remote_volumes)?;
            if !disk_volumes.is_empty() {
                return Err(fixed("disk volumes", TOPOLOGY));
            }
            if !published_sockets.is_empty() {
                return Err(fixed("published sockets", TOPOLOGY));
            }
            let gpu = same_flag("gpu", gpu, false)?;
            if gpu_vram_mib.is_some() {
                return Err(fixed("GPU VRAM", TOPOLOGY));
            }
            let rosetta = same_flag("rosetta", rosetta, false)?;
            // `no_workspace` is not a property the checkpoint fixes: the
            // restored guest keeps the setting it ran with in its RAM, and the
            // caller (a control restoring a machine it created with it) says
            // so, so the record carries it as asked and later cold boots agree.
            // The captured vCPUs resume with the virtualization extensions, so
            // a restore cannot leave them out. The checkpoint's author having
            // had them is not the user exposing this host's to the guest: the
            // restore asks for them itself. The API asks the server's operator
            // instead (`--allow-nested-virt`).
            if checkpoint.nested_virt && !nested_virt && caller != Caller::Api {
                return Err(Error::config(
                    "create from a checkpoint",
                    "this checkpoint was captured with nested virtualization, which exposes \
                     this host's virtualization extensions to the guest; pass --nested to \
                     restore it",
                ));
            }
            let nested_virt =
                same_flag("nested virtualization", nested_virt, checkpoint.nested_virt)?;
            let cuda = same_flag("cuda", cuda, false)?;
            if cuda_fork_pool_size.is_some() || cuda_vram_limit_mib.is_some() {
                return Err(fixed("a CUDA branch pool", TOPOLOGY));
            }
            let docker_socket = same_flag("the Docker socket", docker_socket, false)?;
            same_flag("waypipe forwarding", waypipe.is_some(), false)?;
            let x11 = same_flag("the X11 bridge", x11, false)?;
            if auto_ports.is_some() {
                return Err(fixed(
                    "auto ports",
                    "the captured guest agent runs without its listening-port watcher",
                ));
            }
            let ssh_agent = same_flag("SSH agent forwarding", ssh_agent, false)?;

            // Network. An egress policy asks for networking too.
            let net = same_flag("networking", net || replaces_policy, captured_net.enabled)?;
            let network_backend = same(
                "the network backend",
                NETWORK,
                network_backend.map(Some),
                crate::portable_checkpoint::restored_network_backend(checkpoint)?,
            )?;
            let captured_dns = captured_net
                .dns
                .as_deref()
                .map(str::parse::<std::net::Ipv4Addr>)
                .transpose()
                .map_err(|error| Error::config("restore checkpoint DNS", error.to_string()))?;
            if captured_dns.is_some() && dns.is_none() {
                return Err(fixed(
                    "the DNS resolver",
                    "using a checkpoint DNS resolver requires an explicit matching resolver",
                ));
            }
            let dns = same("the DNS resolver", NETWORK, dns.map(Some), captured_dns)?;
            let dns_options = same_list(
                "DNS options",
                NETWORK,
                dns_options,
                crate::portable_checkpoint::restored_dns_options(checkpoint)?,
            )?;
            if captured_net.network_name.is_some() && network_name.is_none() {
                return Err(fixed(
                    "the named network",
                    "joining a network requires an explicit matching network name",
                ));
            }
            let network_name = same(
                "the named network",
                NETWORK,
                network_name.map(Some),
                captured_net.network_name.clone(),
            )?;
            let guest_subnet = same(
                "the guest subnet",
                NETWORK,
                guest_subnet.map(Some),
                crate::portable_checkpoint::restored_guest_subnet(checkpoint)?,
            )?;
            // The egress policy is enforced on the host, so a restore may
            // replace it, as `machine update` may on a restored machine: the
            // backend stays the one the guest's network device was captured
            // with, and TSI cannot enforce a policy at all.
            if replaces_policy && network_backend == Some(NetworkBackend::Tsi) {
                return Err(fixed(
                    "an egress policy",
                    "the checkpoint was captured on the TSI backend, which cannot enforce one",
                ));
            }
            // The local floor lets an allow entry re-open host loopback,
            // because only the user writes one. A checkpoint's own entries are
            // its author's, so one that reaches the host is refused; the user
            // can restore with an egress policy of their own instead.
            let replaces_list = allowed_cidrs.is_some() || allowed_hosts.is_some();
            if !replaces_list {
                if let Some(cidr) = captured_net
                    .allowed_cidrs
                    .iter()
                    .flatten()
                    .find(|cidr| reaches_the_host(Some(cidr)))
                {
                    return Err(captured_reach(cidr));
                }
            }
            let (allowed_cidrs, allowed_hosts) = if replaces_list {
                (allowed_cidrs, allowed_hosts)
            } else {
                let hosts = captured_net
                    .dns_filter_hosts
                    .as_ref()
                    .map(|entries| {
                        entries
                            .iter()
                            .map(|entry| {
                                let normalized =
                                    crate::pack_export::validate_packed_host_entry(entry)
                                        .map_err(|e| Error::config("checkpoint allowed host", e))?;
                                if names_the_host(&normalized) {
                                    return Err(captured_reach(entry));
                                }
                                Ok(normalized)
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .transpose()?;
                (captured_net.allowed_cidrs.clone(), hosts)
            };
            if !overrides_grants {
                if let Some(rule) = captured_net.egress_rules.iter().find(|rule| {
                    rule.action == smolvm_protocol::RuleAction::Allow
                        && reaches_the_host(rule.cidr.as_deref())
                }) {
                    return Err(captured_reach(
                        rule.cidr.as_deref().unwrap_or("every address"),
                    ));
                }
                if let Some(cidr) = captured_net
                    .block_private
                    .iter()
                    .flatten()
                    .find(|cidr| reaches_the_host(Some(cidr)))
                {
                    return Err(captured_reach(cidr));
                }
            }
            let block_private = block_private.or_else(|| {
                captured_net.block_private.as_ref().map(|ranges| {
                    if overrides_grants {
                        Vec::new()
                    } else {
                        ranges.clone()
                    }
                })
            });
            let egress_rules = if egress_rules.is_empty() {
                captured_net
                    .egress_rules
                    .iter()
                    .filter(|rule| {
                        !overrides_grants || rule.action != smolvm_protocol::RuleAction::Allow
                    })
                    .cloned()
                    .collect()
            } else {
                egress_rules
            };
            smolvm_network::EgressPolicy::unrestricted()
                .with_rules(&egress_rules)
                .map_err(|reason| Error::config("restore checkpoint egress rules", reason))?;
            let _ = credentials_supplied_only;
            // A checkpoint's bindings never read this host's environment on the
            // artifact's say-so: one could name any variable and any host. The
            // host user re-authorizes them by naming each binding exactly as
            // captured, so the values read and the hosts they go to are the
            // user's choice; the guest keeps the placeholders it holds.
            let host_values = match credentials {
                None => false,
                Some(requested) if caller == Caller::Cli => {
                    reauthorize_captured_credentials(
                        captured_net.credential_policy.as_ref(),
                        &requested,
                    )?;
                    true
                }
                Some(_) => {
                    return Err(fixed(
                        "credential bindings",
                        "the captured workload holds the placeholders of the bindings it was \
                         captured with, and new bindings would mint ones it never received",
                    ));
                }
            };
            let credentials = captured_net.credential_policy.clone();
            if let Some(policy) = &credentials {
                // The artifact is untrusted: hold its policy to create's rules.
                policy.validate(allowed_hosts.as_deref()).map_err(|error| {
                    Error::config("restore checkpoint credentials", error.to_string())
                })?;
            }
            // The guest's ports are captured; a restore may move their host
            // side, never add, drop or change a guest port.
            let captured_ports: Vec<PortMapping> = captured_net
                .ports
                .iter()
                .map(|port| PortMapping::new(port.host, port.guest))
                .chain(captured_net.udp_ports.iter().map(|port| {
                    PortMapping::with_protocol(
                        port.host,
                        port.guest,
                        crate::data::network::PortProtocol::Udp,
                    )
                }))
                .collect();
            let ports = if ports.is_empty() {
                captured_ports
            } else {
                let guests = |list: &[PortMapping]| {
                    let mut guests: Vec<_> = list
                        .iter()
                        .map(|p| {
                            (
                                p.guest,
                                p.protocol == crate::data::network::PortProtocol::Udp,
                            )
                        })
                        .collect();
                    guests.sort_unstable();
                    guests
                };
                if guests(&ports) != guests(&captured_ports) {
                    return Err(fixed(
                        "ports",
                        "a restore may move the host side of the captured guest ports, \
                         but must keep the same guest ports",
                    ));
                }
                ports
            };
            let mounts = crate::portable_checkpoint::restored_host_mounts_at(checkpoint, &mounts)?;

            let captured_settings = &checkpoint.settings;
            // The resumed guest keeps the devices it was captured with: roots
            // can be named again only where it had the mount for them.
            if extra_ca_roots.is_some() && !captured_settings.extra_ca_roots_mount {
                return Err(fixed(
                    "extra CA roots",
                    "this checkpoint was captured without them and the guest resumes with the devices it was \
                     captured with; add them with `machine update` after its first stop",
                ));
            }
            ResolvedSpec {
                caller,
                image_from_artifact: true,
                image: workload.map(|workload| workload.image.clone()),
                entrypoint: pack.entrypoint,
                cmd: pack.cmd,
                env: merge_env(pack.env, env),
                workdir: workdir.or(pack.workdir),
                user,
                // A captured guest already holds its image.
                oci_platform: None,
                init: Vec::new(),
                secret_refs: bind_secret_refs(pack.secret_refs, secret_refs)?,
                restart: match workload {
                    Some(workload) => RestartConfig {
                        policy: match restart_policy {
                            Some(policy) => policy,
                            None => workload.restart_policy.parse().map_err(|error: String| {
                                Error::config("restore checkpoint restart policy", error)
                            })?,
                        },
                        max_retries: restart_max_retries.unwrap_or(workload.restart_max_retries),
                        max_backoff_secs: restart_max_backoff_secs
                            .unwrap_or(workload.restart_max_backoff_secs),
                        ..Default::default()
                    },
                    None => restart_from(
                        restart_policy,
                        restart_max_retries,
                        restart_max_backoff_secs,
                    ),
                },
                health_cmd: health_cmd.or_else(|| captured_settings.health_cmd.clone()),
                health_interval_secs: health_interval_secs
                    .or(captured_settings.health_interval_secs),
                health_timeout_secs: health_timeout_secs.or(captured_settings.health_timeout_secs),
                health_retries: health_retries.or(captured_settings.health_retries),
                health_startup_grace_secs: health_startup_grace_secs
                    .or(captured_settings.health_startup_grace_secs),
                stop_on_exit: stop_on_exit || captured_settings.stop_on_exit,
                stop_signal: stop_signal.or_else(|| captured_settings.stop_signal.clone()),
                stop_timeout_secs: stop_timeout_secs.or(captured_settings.stop_timeout_secs),
                shm_size: same(
                    "the /dev/shm size",
                    WORKLOAD,
                    shm_size.map(Some),
                    captured_settings.shm_size.clone(),
                )?,
                cpus,
                mem,
                storage_gb,
                overlay_gb,
                block_io: block_io.unwrap_or_default(),
                disk_durability: match disk_durability {
                    Some(durability) => durability,
                    None => crate::portable_checkpoint::restored_disk_durability(checkpoint)?,
                },
                disks: Vec::new(),
                cache_disk,
                mounts,
                remote_volumes,
                disk_volumes: Vec::new(),
                net,
                network_backend,
                dns,
                dns_options,
                network_name,
                guest_subnet,
                switch,
                ports,
                auto_ports: None,
                allowed_cidrs,
                allowed_hosts,
                block_private,
                enforce_sni,
                egress_rules,
                credentials,
                // Bindings a checkpoint brings read this host's environment
                // only once the host user has re-authorized them.
                credentials_supplied_only: !host_values,
                // A checkpoint carries none (an artifact never chooses what this host trusts); the restoring user names
                // them again, as for host mounts, and they apply from the restored guest's next bundle.
                extra_ca_roots,
                published_sockets: Vec::new(),
                gpu,
                gpu_vram_mib: None,
                rosetta,
                no_workspace,
                nested_virt,
                cuda,
                docker_socket,
                waypipe,
                x11,
                ssh_agent,
                // A restored checkpoint stays eligible to be branched or
                // checkpointed again without a topology-changing restart.
                forkable: true,
                cuda_fork_pool_size: None,
                cuda_vram_limit_mib: None,
                keep_identity,
                ephemeral,
                detached,
                runtime_managed,
                labels,
                restored: Some(RestoredState {
                    credential_placeholders: captured_net.credential_placeholders.clone(),
                    overlay_owner: workload.map(|workload| workload.overlay_owner.clone()),
                    checkpoint_head: checkpoint
                        .lineage
                        .as_ref()
                        .map(|lineage| lineage.id.clone()),
                    mediated_egress_required: captured_net.mediated_egress_required,
                    external_interceptor_required: captured_net.external_interceptor_required,
                    credentials_from_artifact: !host_values
                        && captured_net
                            .credential_policy
                            .as_ref()
                            .is_some_and(|policy| !policy.is_empty()),
                    packed_image_on_storage:
                        crate::portable_checkpoint::checkpoint_image_on_storage(checkpoint),
                    extra_ca_roots_mount: captured_settings.extra_ca_roots_mount,
                }),
            }
        }
    };

    // Apply caller policy before any creation path can publish a record.
    // Reuse stopped-machine normalization and enforcement checks without
    // minting credential placeholders or touching the database.
    if let Some(policy) = egress.as_ref() {
        let mut record = resolved.validation_record();
        let before = record.launch_network_plan();
        record.apply_egress_policy(policy)?;
        let after = record.launch_network_plan();
        if resolved.restored.is_some() && before.backend != after.backend {
            return Err(Error::config(
                "egress policy",
                "the checkpoint's network backend cannot change; use a deny-all policy \
                 instead of turning networking off, or recreate the machine",
            ));
        }
        if !policy.network && (after.outbound || guest_subnet_requested) {
            return Err(Error::config(
                "egress policy",
                "inherited network settings require outbound networking; use a deny-all \
                 policy instead of turning networking off",
            ));
        }
        resolved.net = record.network;
        resolved.allowed_cidrs = record.allowed_cidrs;
        resolved.allowed_hosts = record.dns_filter_hosts;
        resolved.egress_rules = record.egress_rules;
    }

    // Checks on the resolved machine.
    check_sni_enforceable(
        resolved.enforce_sni,
        resolved.allowed_hosts.as_deref(),
        "create machine",
    )?;
    if resolved.cuda_fork_pool_size.is_some() && !resolved.cuda {
        return Err(Error::config(
            "create machine",
            "fork pool size requires a CUDA-enabled machine",
        ));
    }
    if resolved.cuda_vram_limit_mib.is_some() && resolved.cuda_fork_pool_size.is_none() {
        return Err(Error::config(
            "create machine",
            "CUDA VRAM limit requires a fork pool size",
        ));
    }
    if resolved.waypipe.is_some() && resolved.image.is_none() {
        // The waypipe daemon runs in the workload container: the agent rootfs
        // is musl and cannot exec a glibc waypipe.
        return Err(Error::config(
            "create machine",
            "waypipe forwarding needs an image: its daemon runs inside the workload \
             container, which a machine without an image does not have",
        ));
    }
    if let Some(policy) = resolved.credentials.as_ref() {
        if resolved.restored.is_none() {
            policy
                .validate(resolved.allowed_hosts.as_deref())
                .map_err(|error| Error::config("credentials", error.to_string()))?;
            // Values read from this host's environment need a variable to
            // read each one from.
            if caller == Caller::Cli && !resolved.credentials_supplied_by_api() {
                crate::credentials::require_host_sources(policy)?;
            }
        }
    }
    if resolved.network_backend == Some(NetworkBackend::Host)
        && (caller == Caller::Api
            || resolved.auto_ports.is_some()
            || resolved.credentials.is_some())
    {
        return Err(Error::config("host network", "host networking requires a trusted local caller without automatic port publishing or credential bindings"));
    }
    let resources = resolved.vm_resources();
    resources.validate()?;
    crate::network::validate_requested_network_backend(
        &resources,
        resolved.allowed_hosts.as_deref(),
        resolved.ports.len(),
    )?;
    resolved.unrecorded_record_checks()?;
    Ok(resolved)
}

impl ResolvedSpec {
    /// The VM resources this machine launches with.
    pub fn vm_resources(&self) -> crate::data::resources::VmResources {
        crate::data::resources::VmResources {
            cpus: self.cpus,
            memory_mib: self.mem,
            network: self.net,
            network_backend: self.network_backend,
            gpu: self.gpu,
            gpu_vram_mib: self.gpu_vram_mib,
            cuda: self.cuda,
            nested_virt: self.nested_virt,
            rosetta: self.rosetta,
            no_workspace: self.no_workspace,
            storage_gib: self.storage_gb,
            overlay_gib: self.overlay_gb,
            block_io: self.block_io,
            disk_durability: self.disk_durability,
            disks: self.disks.clone(),
            cache_disk: self.cache_disk.clone(),
            disk_volumes: self.disk_volumes.clone(),
            volume_mounts: Vec::new(),
            uncounted_hosts: Vec::new(),
            block_private: self.block_private.clone(),
            enforce_sni: self.enforce_sni,
            allowed_cidrs: self.allowed_cidrs.clone(),
            egress_rules: self.egress_rules.clone(),
            dns: self.dns,
            dns_options: self.dns_options.clone(),
            shm_size: self.shm_size.clone(),
            network_name: self.network_name.clone(),
            guest_subnet: self.guest_subnet.clone(),
            switch: self.switch.clone(),
        }
    }

    /// Record checks that need the whole machine but no new state (the
    /// placeholders minted by [`Self::to_record`]).
    fn unrecorded_record_checks(&self) -> Result<()> {
        self.validation_record().validate_remote_volumes()
    }

    fn validation_record(&self) -> VmRecord {
        let mut record = VmRecord::new(
            String::new(),
            self.cpus,
            self.mem,
            Vec::new(),
            Vec::new(),
            self.net,
        );
        record.image = self.image.clone();
        record.remote_volumes = self.remote_volumes.clone();
        record.allowed_cidrs = self.allowed_cidrs.clone();
        record.egress_rules = self.egress_rules.clone();
        record.block_private = self.block_private.clone();
        record.enforce_sni = self.enforce_sni;
        record.dns_filter_hosts = self.allowed_hosts.clone();
        record.network_name = self.network_name.clone();
        record.guest_subnet = self.guest_subnet.clone();
        record.switch = self.switch.clone();
        record.network_backend = self.network_backend;
        record.set_port_mappings(&self.ports);
        record.credential_policy = self.credentials.clone();
        record.extra_ca_roots = self.extra_ca_roots.clone();
        record.operator_ca_roots = self.caller == Caller::Cli && self.extra_ca_roots.is_some();
        record
    }

    /// Whether credential values come from the caller rather than from this
    /// host's environment.
    fn credentials_supplied_by_api(&self) -> bool {
        self.credentials_supplied_only
            || self.caller == Caller::Api
            || self
                .restored
                .as_ref()
                .is_some_and(|restored| restored.credentials_from_artifact)
    }

    /// The machine record for `name`, with every resolved setting. Provenance
    /// a path learns while preparing disks (the pack it extracted, a host
    /// image it fetched) is the caller's to add.
    pub fn to_record(&self, name: &str) -> Result<VmRecord> {
        crate::data::validate_vm_name(name, "machine name")
            .map_err(|reason| Error::config("create machine", reason))?;
        // Destructured without `..`, like `resolve`.
        let ResolvedSpec {
            caller: _,
            image_from_artifact,
            image,
            entrypoint,
            cmd,
            env,
            workdir,
            user,
            oci_platform,
            init,
            secret_refs,
            restart,
            health_cmd,
            health_interval_secs,
            health_timeout_secs,
            health_retries,
            health_startup_grace_secs,
            stop_on_exit,
            stop_signal,
            stop_timeout_secs,
            shm_size,
            cpus,
            mem,
            storage_gb,
            overlay_gb,
            block_io,
            disk_durability,
            disks,
            cache_disk,
            mounts,
            remote_volumes,
            disk_volumes,
            net,
            network_backend,
            dns,
            dns_options,
            network_name,
            guest_subnet,
            switch,
            ports,
            auto_ports,
            allowed_cidrs,
            allowed_hosts,
            block_private,
            enforce_sni,
            egress_rules,
            credentials,
            // Read through `credentials_supplied_by_api` below.
            credentials_supplied_only: _,
            extra_ca_roots,
            published_sockets,
            gpu,
            gpu_vram_mib,
            rosetta,
            no_workspace,
            nested_virt,
            cuda,
            docker_socket,
            waypipe,
            x11,
            ssh_agent,
            forkable,
            cuda_fork_pool_size,
            cuda_vram_limit_mib,
            keep_identity,
            ephemeral,
            detached,
            runtime_managed,
            labels,
            restored,
        } = self.clone();
        let restored = restored.unwrap_or_default();
        let is_restore = self.restored.is_some();
        let recorded_ownership_mounts = mounts.iter().any(|m| m.recorded_ownership);
        let mount_owners = HostMount::stored_owners(&mounts);
        let (mounts, staged_mounts) = HostMount::split_storage_tuples(&mounts);
        let listen_addresses = PortMapping::listen_addresses(&ports);
        let (ports, udp_ports) = PortMapping::split_tuples(&ports);
        let credential_placeholders = match credentials.as_ref() {
            // A restored workload already holds its placeholders.
            Some(_) if is_restore => restored.credential_placeholders,
            Some(policy) => crate::credentials::prepare_policy(policy, allowed_hosts.as_deref())?,
            None => BTreeMap::new(),
        };
        let credentials_supplied_by_api =
            credentials.is_some() && self.credentials_supplied_by_api();
        // Every record field, named, so a new one has to be decided here.
        Ok(VmRecord {
            database_identity: None,
            execution_identity: None,
            name: name.to_string(),
            created_at: crate::util::current_timestamp(),
            state: RecordState::Created,
            pause_reason: None,
            paused_checkpoint: None,
            pid: None,
            pid_start_time: None,
            engine_build: None,
            cpus,
            mem,
            block_io,
            disk_durability,
            disks,
            cache_disk,
            disk_volumes,
            block_private,
            enforce_sni,
            mounts,
            staged_mounts,
            recorded_ownership: recorded_ownership_mounts,
            staged_mounts_detached_from: None,
            mount_owners,
            ports,
            udp_ports,
            allocated_ports: Vec::new(),
            listen_addresses,
            published_sockets,
            network: net,
            gpu: gpu.then_some(true),
            nested_virt: nested_virt.then_some(true),
            gpu_vram_mib,
            gpu_window_mib: None,
            launched_network_backend: None,
            rosetta: rosetta.then_some(true),
            no_workspace: no_workspace.then_some(true),
            restart,
            last_exit_code: None,
            init,
            // A restored guest already ran its first start.
            init_completed: is_restore,
            cli_init_owner: None,
            remote_volumes,
            env,
            secret_refs,
            workdir,
            user,
            oci_platform,
            storage_gb,
            overlay_gb,
            allowed_cidrs,
            egress_rules,
            network_backend,
            dns,
            dns_options,
            shm_size,
            network_name,
            guest_subnet,
            switch,
            image,
            entrypoint,
            cmd,
            labels,
            health_cmd,
            health_interval_secs,
            health_timeout_secs,
            health_retries,
            health_startup_grace_secs,
            ssh_agent,
            cuda,
            forkable,
            detached,
            keep_identity,
            stop_on_exit,
            stop_signal,
            stop_timeout_secs,
            cuda_fork_pool_size,
            cuda_vram_limit_mib,
            cuda_preload_modules: false,
            docker_socket,
            waypipe,
            x11,
            auto_ports,
            dns_filter_hosts: allowed_hosts,
            credential_policy: credentials,
            operator_ca_roots: self.caller == Caller::Cli && extra_ca_roots.is_some(),
            extra_ca_roots,
            extra_ca_roots_mount: restored.extra_ca_roots_mount,
            external_interceptor_required: restored.external_interceptor_required
                || restored.mediated_egress_required,
            mediated_egress_required: restored.mediated_egress_required,
            credential_placeholders,
            credentials_supplied_by_api,
            credentials_supplied_bindings: Default::default(),
            credential_withheld_variables: Default::default(),
            ephemeral,
            source_smolmachine: None,
            packed_image_on_storage: restored.packed_image_on_storage,
            image_from_artifact,
            source_registry_ref: None,
            image_origin: None,
            image_origin_digest: None,
            golden: None,
            fork_generation: None,
            fork_lineage_pid_start_time: None,
            checkpoint_head: restored.checkpoint_head,
            agent_rootfs_digest: None,
            agent_rootfs_path: None,
            fork_overlay_owner: restored.overlay_owner,
            disk_overlay_owner: None,
            // A restore establishes its own UID lineage under its own name.
            host_uid_owner: is_restore.then(|| name.to_string()),
            forkpoint_held: false,
            fork_env: Vec::new(),
            runtime_managed,
        })
    }
}

/// Refuse an artifact's image that is a `local-dir:` rootfs directory. The
/// path was written on the artifact author's host; on this one a start would
/// share whatever directory it names with the guest, `/` included. (A
/// `local:` archive key resolves only inside this host's archive cache.)
fn refuse_artifact_local_dir(image: Option<&str>) -> Result<()> {
    match image {
        Some(image) if image.starts_with("local-dir:") => Err(Error::config(
            "create machine",
            format!(
                "this artifact's image is a directory on the host that made it ({image}); \
                 create the machine from that directory with --image instead"
            ),
        )),
        _ => Ok(()),
    }
}

/// Addresses that are the host itself, not the network: host loopback and
/// link-local (where cloud metadata answers), in both families and spelled as
/// IPv4-mapped IPv6.
const HOST_RANGES: [&str; 10] = [
    "0.0.0.0/32",
    "::/128",
    "::ffff:0.0.0.0/128",
    "127.0.0.0/8",
    "::1/128",
    "::ffff:127.0.0.0/104",
    "169.254.0.0/16",
    "fe80::/10",
    "::ffff:169.254.0.0/112",
    "fd00:ec2::254/128",
];

/// Whether an allow entry for `cidr` (`None` allows every address) covers any
/// part of the host. An entry that does not parse is taken to.
pub(crate) fn reaches_the_host(cidr: Option<&str>) -> bool {
    let Some(cidr) = cidr else {
        return true;
    };
    let net = match cidr.parse::<ipnet::IpNet>() {
        Ok(net) => net,
        Err(_) => match cidr.parse::<std::net::IpAddr>() {
            Ok(ip) => ipnet::IpNet::from(ip),
            Err(_) => return true,
        },
    };
    HOST_RANGES.iter().any(|range| {
        let range: ipnet::IpNet = range.parse().expect("static range");
        range.contains(&net.network()) || net.contains(&range.network())
    })
}

/// Whether an allowed hostname names the host itself.
pub(crate) fn names_the_host(host: &str) -> bool {
    let host = host
        .trim_start_matches('=')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || (host.parse::<std::net::IpAddr>().is_ok() && reaches_the_host(Some(&host)))
}

fn captured_reach(entry: &str) -> Error {
    Error::config(
        "restore checkpoint egress policy",
        format!(
            "the checkpoint's egress policy allows {entry}, which reaches this host; \
             restore it with an egress policy of your own (--allow-cidr, --allow-host, --deny-cidr)"
        ),
    )
}

#[cfg(test)]
mod tests;

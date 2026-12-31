//! Agent VM launcher.
//!
//! This module provides the low-level VM launching functionality.
//! All setup is done in the child process after fork, where
//! DYLD_LIBRARY_PATH is still available for dlopen.

use crate::data::consts::{ENV_SMOLVM_KRUN_LOG_LEVEL, ENV_SMOLVM_LIB_DIR};
use crate::data::disk::DiskFormat;
use crate::data::storage::HostMount;
use crate::error::{Error, Result};
use crate::network::backend::COMPAT_NET_FEATURES;
use crate::network::backend::TSI_FEATURE_HIJACK_INET;
use crate::network::EffectiveNetworkBackend;
use crate::storage::{OverlayDisk, StorageDisk};
use crate::util::{libkrun_filename, libkrunfw_filename};

use crate::agent::vsock_service;
use smolvm_network::PortMapping as VirtioPortMapping;
use smolvm_network::{BoundPublishedPorts, GuestNetworkConfig, VirtioNetworkRuntime};
use smolvm_protocol::{guest_env, ports};
use socket2::Socket;
#[cfg(windows)]
use socket2::{Domain, SockAddr, Type};
use std::ffi::CString;
#[cfg(unix)]
use std::os::fd::FromRawFd;
// `std::os::fd` does not exist on Windows. Keep the `RawFd` name working in
// signatures on both platforms via a portable alias.
#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(not(unix))]
#[allow(dead_code)]
type RawFd = std::os::raw::c_int;
use std::path::{Path, PathBuf};

use super::{KrunFunctions, PortMapping, VmResources};

/// Maximum number of CIDR entries held in the live egress allow-list.
/// Protects the muxer's per-packet O(n) scan from unbounded growth when
/// a host resolves to many IPs across many refresh cycles.
const EGRESS_CIDR_CAP: usize = 512;

/// Most that one VM's CUDA ring share holds: what its DAX aperture maps at
/// once. The guest writes the share as it likes, so this is the host memory a
/// CUDA machine can take on top of its own, whatever `/dev/shm` has free.
#[cfg(target_os = "linux")]
const CUDA_RING_TMPFS_BYTES: u64 = super::virtiofs::CUDA_RING_DAX_WINDOW;

/// Most files the ring share holds. Each one pins kernel memory that the byte
/// limit does not count.
#[cfg(target_os = "linux")]
const CUDA_RING_TMPFS_INODES: u64 = 16 * 1024;

/// Where older versions kept one VM's CUDA ring files in host memory. Only
/// cleanup still uses it: the ring is now on a tmpfs of the VM's own
/// ([`CudaRing`]), which goes with the VMM.
#[cfg(target_os = "linux")]
pub(crate) fn cuda_ring_tmpfs_path(vm_runtime_dir: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;

    let digest = Sha256::digest(vm_runtime_dir.as_os_str().as_bytes());
    PathBuf::from("/dev/shm").join(format!("smolvm-cuda-ring-{}", hex::encode(&digest[..8])))
}

/// Remove an exact directory only when it is a real directory owned by this
/// process's uid. Refusing symlinks and foreign-owned paths prevents lifecycle
/// cleanup from following an attacker-controlled replacement in shared tmpfs.
#[cfg(target_os = "linux")]
fn remove_owned_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("refusing to remove non-directory {}", path.display()),
        ));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to remove {} owned by uid {} (effective uid {})",
                path.display(),
                metadata.uid(),
                effective_uid
            ),
        ));
    }
    std::fs::remove_dir_all(path)
}

/// Reclaim a VM's deterministic CUDA tmpfs directory after its VMM is dead.
#[cfg(target_os = "linux")]
pub(crate) fn cleanup_cuda_ring_dir(vm_runtime_dir: &Path) -> std::io::Result<()> {
    remove_owned_directory(&cuda_ring_tmpfs_path(vm_runtime_dir))?;
    remove_owned_directory(&vm_runtime_dir.join("cuda-ring"))
}

/// The host side of a CUDA machine's DAX ring mount (`/opt/smolvm-ring`): the
/// directory the guest shim and the CUDA daemon both map for the file-backed
/// ring transport and for mapped host allocations.
pub struct CudaRing {
    /// What the guest is given.
    share: PathBuf,
    /// Where the daemon opens the same files. `None` when the guest is given
    /// an empty read-only directory in place of a ring.
    daemon_path: Option<PathBuf>,
    /// The ring's filesystem. It goes with this process, however that ends, so
    /// nothing of the guest's is left in host memory for a later cleanup.
    #[cfg(target_os = "linux")]
    _tmpfs: Option<(crate::process::PrivateTmpfs, std::fs::File)>,
}

impl CudaRing {
    /// Make the ring of the VM whose runtime directory is `vm_runtime_dir` and
    /// that has `mounts` mounts of its own. `None` for a VM without a ring
    /// device. Opt out with `SMOLVM_CUDA_FILE_RING=0`.
    ///
    /// On Linux this runs before the VMM is confined, which would keep it from
    /// making the tmpfs. A branch is confined differently from its source, and
    /// a guest restored from a snapshot expects the devices it was saved with,
    /// so whether there is a device never depends on whether a tmpfs could be
    /// made: without one the guest gets a directory it cannot write, and the
    /// CUDA client uses its socket transport.
    pub fn prepare(vm_runtime_dir: &Path, mounts: usize) -> Option<Self> {
        // Device-slot budget: libkrun EINVALs the VM config once the virtio
        // device count crosses its table size (measured: 4 user mounts + the
        // ring device fails; either alone boots). Skip the ring mount rather
        // than brick the boot — such machines simply stay on socket transport.
        if mounts > 3 {
            tracing::warn!(
                mounts,
                "skipping CUDA ring mount: virtio device budget exhausted (clone rings unavailable; socket transport)"
            );
            return None;
        }
        if std::env::var("SMOLVM_CUDA_FILE_RING").as_deref() == Ok("0") {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            match Self::on_private_tmpfs() {
                Ok(ring) => return Some(ring),
                Err(error) => tracing::warn!(
                    %error,
                    "CUDA ring tmpfs unavailable; using socket transport, and mapped host allocations the contiguous-memory fallback"
                ),
            }
            let share = vm_runtime_dir.join("cuda-ring");
            if let Err(error) = create_owned_directory(&share) {
                tracing::warn!(%error, path = %share.display(), "CUDA ring directory unavailable");
                return None;
            }
            Some(Self {
                share,
                daemon_path: None,
                _tmpfs: None,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let share = vm_runtime_dir.join("cuda-ring");
            std::fs::create_dir_all(&share).ok()?;
            Some(Self {
                daemon_path: Some(share.clone()),
                share,
            })
        }
    }

    /// A ring on a tmpfs of the VM's own, so that what the guest stores in it
    /// is bounded by [`CUDA_RING_TMPFS_BYTES`] and not by what the host has
    /// left: a plain directory, in `/dev/shm` or on the data disk, cannot be
    /// given a limit. It has to be a tmpfs because the NVIDIA driver registers
    /// (`cuMemHostRegister`) no mapping of an ordinary disk file.
    ///
    /// The tmpfs is mounted nowhere (`process::private_tmpfs`). The daemon
    /// reaches it through its holder. This process keeps a descriptor of its
    /// own, because once confined by Landlock it may not look into another
    /// process.
    #[cfg(target_os = "linux")]
    fn on_private_tmpfs() -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let tmpfs = crate::process::private_tmpfs(CUDA_RING_TMPFS_BYTES, CUDA_RING_TMPFS_INODES)?;
        // A directory inside it, so that neither path ends in a link.
        let daemon_path = tmpfs.path.join("ring");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&daemon_path)?;
        let root = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&tmpfs.path)?;
        Ok(Self {
            share: PathBuf::from(format!("/proc/self/fd/{}/ring", root.as_raw_fd())),
            daemon_path: Some(daemon_path),
            _tmpfs: Some((tmpfs, root)),
        })
    }

    /// The directory the VMM needs read and write access to.
    pub fn share(&self) -> &Path {
        &self.share
    }

    fn guest_mount(&self) -> HostMount {
        HostMount {
            source: self.share.clone(),
            target: PathBuf::from("/opt/smolvm-ring"),
            read_only: self.daemon_path.is_none(),
            staged: false,
            recorded_ownership: false,
            owner: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn create_owned_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    remove_owned_directory(path)?;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700).create(path)
}

/// The Arc type shared between the egress-refresh thread and libkrun's vsock muxer.
type EgressArc = std::sync::Arc<std::sync::RwLock<Vec<(std::net::IpAddr, u8)>>>;

/// The block id the cache disk is attached with, and pivoted by on a branch.
pub const CACHE_BLOCK_ID: &str = "cache";

/// Disks to attach to the agent VM.
pub struct VmDisks<'a> {
    /// Storage disk for OCI layers (/dev/vda in guest).
    pub storage: &'a StorageDisk,
    /// Optional overlay disk for persistent rootfs (/dev/vdb in guest).
    pub overlay: Option<&'a OverlayDisk>,
}

/// Find the directory containing libkrun/libkrunfw by checking explicit overrides and
/// paths relative to the current executable.
///
/// Checks:
/// - `$SMOLVM_LIB_DIR` (explicit override for embedded runtimes)
/// - `<exe_dir>/lib/` (distribution layout)
/// - `<exe_dir>/../lib/` (alternative layout)
/// - `<exe_dir>/../../lib/linux-<arch>/` (source tree dev builds)
pub fn find_lib_dir() -> Option<PathBuf> {
    let lib_names = [libkrun_filename(), libkrunfw_filename()];
    // An embedder's registered bundle first, then the SMOLVM_LIB_DIR override.
    if let Some(path) = crate::embedded::bundle::lib_dir() {
        if lib_names.iter().all(|lib| path.join(lib).exists()) {
            return path.canonicalize().ok().or(Some(path));
        }

        tracing::warn!(
            path = %path.display(),
            "{} does not contain the expected libkrun/libkrunfw libraries", ENV_SMOLVM_LIB_DIR
        );
    }

    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;

    let candidates = [
        exe_dir.join("lib"),
        // The Windows release ships krun.dll / libkrunfw.dll directly beside
        // smolvm.exe (no lib/ subdir, no wrapper to set SMOLVM_LIB_DIR), matching
        // the convention that Windows resolves DLLs from the executable's own
        // directory. Harmless on Unix dists, where the libs live in lib/.
        exe_dir.to_path_buf(),
        exe_dir.join("../lib"),
        exe_dir.join("../../lib"),
        exe_dir.join(format!("../../lib/linux-{}", std::env::consts::ARCH)),
    ];

    for dir in &candidates {
        if lib_names.iter().all(|lib| dir.join(lib).exists()) {
            return dir.canonicalize().ok();
        }
    }

    None
}

/// A qcow2 copy-on-write overlay to create: `(overlay_path, base_path, base_format)`.
/// `base_path` must be absolute — it is written verbatim into the overlay header,
/// and imago resolves a relative backing path against the overlay's own directory.
pub type DiskOverlaySpec = (PathBuf, PathBuf, DiskFormat);

/// Create the given qcow2 copy-on-write overlays, loading libkrun once for the
/// whole batch (overlay creation is a pure filesystem op, but the only place the
/// `krun_create_disk_overlay` symbol lives is libkrun). Stops at the first error.
pub fn create_disk_overlays(specs: &[DiskOverlaySpec]) -> Result<()> {
    if specs.is_empty() {
        return Ok(());
    }
    let lib_dir = find_lib_dir().ok_or_else(|| {
        Error::agent(
            "create disk overlay",
            "could not locate the libkrun library directory",
        )
    })?;
    let krun = unsafe { KrunFunctions::load(&lib_dir) }
        .map_err(|e| Error::agent("create disk overlay", e))?;
    let create = krun.create_disk_overlay.ok_or_else(|| {
        Error::agent(
            "create disk overlay",
            "libkrun is missing krun_create_disk_overlay (rebuild libkrun)",
        )
    })?;

    for (overlay, base, base_format) in specs {
        // libkrun opens the base (and what its header names, an external data
        // file included) as this process: a base in a machine's directory must
        // be a chain smolvm attached.
        let admitted = crate::disk_grants::admit_chain(base, None, "disk overlay")?;
        let base_c = path_to_cstring(base)?;
        let failed = |rc: i32| {
            Error::agent(
                "create disk overlay",
                format!(
                    "krun_create_disk_overlay failed (rc={rc}) for {} <- {}",
                    overlay.display(),
                    base.display()
                ),
            )
        };
        // The overlay is created in a machine's directory, which the machine's
        // own user may control, and libkrun creates it by path (following a
        // link left at the name). So it is made in a new directory private to
        // this process, reached through the held directories, then renamed
        // over whatever is at the name: never written through a link there.
        let staged = OverlayStaging::new(overlay)
            .map_err(|e| Error::agent("create disk overlay", e.to_string()))?;
        let overlay_c = path_to_cstring(&staged.path())?;
        let rc = unsafe {
            create(
                overlay_c.as_ptr(),
                base_c.as_ptr(),
                base_format.to_krun_u32(),
            )
        };
        if rc < 0 {
            return Err(failed(rc));
        }
        staged
            .publish()
            .map_err(|e| Error::agent("create disk overlay", e.to_string()))?;
        // The grant looks the base up by name again, where its machine may
        // have left a link since the walk: only a file the walk admitted
        // is recorded.
        crate::disk_grants::record(overlay, base, &admitted);
    }
    Ok(())
}

/// A new disk overlay made in a private directory beside its final name
/// ([`create_disk_overlays`]).
struct OverlayStaging {
    parent: crate::nofollow::PinnedDir,
    stage: crate::nofollow::PinnedDir,
    stage_name: String,
    name: String,
}

impl OverlayStaging {
    fn new(overlay: &Path) -> std::io::Result<Self> {
        let (dir, name) = match (
            overlay.parent(),
            overlay.file_name().and_then(|name| name.to_str()),
        ) {
            (Some(dir), Some(name)) => (dir, name.to_string()),
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        };
        let parent = crate::nofollow::pin_dir(dir, &[], false)?;
        let stage_dir = tempfile::Builder::new()
            .prefix(".overlay-")
            .tempdir_in(parent.path())?
            .keep();
        let stage_name = stage_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?
            .to_string();
        let stage = match parent.pin(&stage_name, false) {
            Ok(stage) => stage,
            Err(e) => {
                let _ = parent.remove_tree(&stage_name);
                return Err(e);
            }
        };
        Ok(Self {
            parent,
            stage,
            stage_name,
            name,
        })
    }

    /// Where libkrun creates the overlay: inside the held private directory.
    fn path(&self) -> PathBuf {
        self.stage.join(&self.name)
    }

    /// Move the made overlay to its name, replacing what is there.
    fn publish(self) -> std::io::Result<()> {
        if !self.stage.is_file(&self.name) {
            return Err(std::io::Error::other(
                "the created overlay is not a regular file",
            ));
        }
        std::fs::rename(self.stage.join(&self.name), self.parent.join(&self.name))
    }
}

impl Drop for OverlayStaging {
    fn drop(&mut self) {
        let _ = self.parent.remove_tree(&self.stage_name);
    }
}

/// Launch the agent VM (call in the forked child process).
///
/// This function sets up and starts the VM in a single call.
/// It should be called in the child process after fork, where
/// DYLD_LIBRARY_PATH is still available for dlopen to find libkrunfw.
///
/// Optional features for VM launch (SSH agent, DNS filtering, etc.).
///
/// Groups optional capabilities that don't affect core VM operation.
/// New features should be added here rather than as additional parameters
/// on manager/launcher functions.
#[derive(Debug, Clone, Default)]
pub struct LaunchFeatures {
    /// Explicitly restore a paused machine; never permit a silent cold boot.
    pub resume_paused: bool,
    /// Host SSH agent socket path for forwarding into the guest.
    pub ssh_agent_socket: Option<std::path::PathBuf>,
    /// Enable CUDA-over-vsock: smolvm starts a host CUDA server and the guest
    /// remotes its CUDA Driver-API calls to the host GPU.
    pub cuda: bool,
    /// Expose the guest's Docker daemon socket to the host as a Unix socket in
    /// the VM data dir (`DOCKER_HOST=unix://…`). The guest agent proxies each
    /// host connection to its in-guest `/var/run/docker.sock`.
    pub expose_docker: bool,
    /// Forward guest Wayland apps to the host compositor (`--waypipe`).
    pub waypipe: Option<crate::vm::waypipe::WaypipeMode>,
    /// The host X server's Unix socket for the raw X11 bridge (`--x11`), which
    /// the CLI resolved from `$DISPLAY`.
    pub x11_socket: Option<std::path::PathBuf>,
    /// Publish the TCP ports the guest listens on at the same host port on
    /// loopback while they listen. Set only by the local CLI's launches.
    pub auto_ports: Option<crate::data::network::AutoPorts>,
    /// Hostnames for DNS filtering. When set, the host starts a DNS filter
    /// listener and the guest agent proxies DNS queries through it.
    pub dns_filter_hosts: Option<Vec<String>>,
    /// Credential policy to enforce: mounts the machine CA and runs the
    /// interceptor beside the network stack for the VM's lifetime.
    pub credentials: Option<crate::credentials::CredentialLaunch>,
    /// Trusted host service for this launch; never persisted in a machine record.
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Require a host decision before each outbound TCP origin dial.
    pub mediated_egress: bool,
    /// Host-only identity of the source launch when booting a branch.
    pub mediated_parent_id: [u8; 16],
    /// User-published Unix-socket bridges (`--expose-socket` / `--mount-socket`).
    /// The launcher assigns each a vsock port, wires libkrun, and tells the guest
    /// agent to start the matching relay.
    pub published_sockets: Vec<crate::config::PublishedSocketConfig>,
    /// Pre-extracted OCI layer directory for machines created from .smolmachine.
    /// When set, the launcher mounts this directory via virtiofs so the agent
    /// can use pre-extracted layers instead of pulling from a registry.
    pub packed_layers_dir: Option<std::path::PathBuf>,
    /// Root-owned shared pack copy's OCI layers dir (`_shared/<checksum>/layers`)
    /// to present at `packed_layers_dir` via a per-VM idmapped bind mount. Set by
    /// [`with_packed_layers`](LaunchFeatures::with_packed_layers) when create
    /// wrote a shared pointer; the manager keeps it only when the per-VM uid drop
    /// is active (else it collapses `packed_layers_dir` onto the shared copy). The
    /// `layers/` subdir is presented (not the store root) so the guest stacks only
    /// the image layers, never the sibling `agent-rootfs/`.
    pub pack_idmap_source: Option<std::path::PathBuf>,
    /// Additional disk images to attach to the VM (path, read_only, format).
    /// Appear as /dev/vdc, /dev/vdd, ... after the storage and overlay disks.
    pub extra_disks: Vec<(std::path::PathBuf, bool, DiskFormat)>,
    /// Fork clone requested weight sharing: the clone's CUDA worker maps the
    /// golden's loaded weight physicals instead of copying them (one base copy
    /// in VRAM across sibling clones; correct for frozen-base fine-tuning).
    pub cuda_share_weights: bool,
    /// Preload the golden's staged CUDA modules while a clone worker boots.
    pub cuda_preload_modules: bool,
    /// Number of runnable CUDA fork clones planned for this golden. The host
    /// uses it before guest CUDA initialization to expose a safe per-session
    /// VRAM share to cache-sizing frameworks such as vLLM.
    pub cuda_fork_pool_size: Option<u32>,
    /// Explicit logical VRAM limit for each fork worker, in MiB. Overrides the
    /// automatic density policy when a larger model needs a known budget.
    pub cuda_vram_limit_mib: Option<u64>,
    /// Start as a fork base: back guest RAM with a memfd (copy-on-write
    /// cloneable) and expose `control_socket` so the machine can be forked.
    pub forkable: bool,
    /// Embedder override for the control socket path. `None` (the default)
    /// places it at `control.sock` in the per-VM dir; the SMOLVM_CONTROL_SOCKET
    /// env var takes precedence over both.
    pub control_socket: Option<std::path::PathBuf>,
    /// Boot this VM as a fork clone, restoring from the golden's snapshot at
    /// this directory (set on the clone; `None` for a normal cold boot).
    pub snapshot_dir: Option<std::path::PathBuf>,
    /// Override the parent-death watchdog. `None` = default (arm it iff a
    /// separate boot binary is used, i.e. an in-process SDK embedder whose VM
    /// must die with it). `Some(false)` forces it off — for a CLI that sets
    /// `SMOLVM_BOOT_BINARY` (so `current_exe` need not handle `_boot-vm`) yet
    /// DETACHES the VM to persist after the CLI exits (e.g. `smol start`/`fork`).
    pub watch_parent: Option<bool>,
    /// Internal batch startup commit file, passed through the boot helper's
    /// unused stdin on Unix; provisional children exit if their owner dies.
    #[doc(hidden)]
    pub startup_commit: Option<std::sync::Arc<std::fs::File>>,
    /// Kubernetes pod network namespace to attach the VM's virtio-net device to
    /// (the CNI-provisioned netns for a shim-booted pod sandbox). When set, the
    /// launcher bridges the guest NIC L2 to a tap inside this netns (tc-redirect
    /// against the CNI interface) instead of running the NAT gateway, so the pod
    /// carries its CNI-assigned IP and is reachable at L2. Runtime-only (never
    /// persisted in `VmRecord`); requires the virtio-net backend.
    pub pod_netns: Option<std::path::PathBuf>,
    /// Under per-VM uid isolation, run this VM as the uid already owned by the
    /// VM at this data dir instead of allocating a fresh one. Set by the
    /// pack-from-vm helper, whose whole job is reading the source VM's 0700
    /// disks (attached via `extra_disks`) — a fresh sibling uid cannot open
    /// them, so the helper boot would fail configuring virtio-blk. Same trust
    /// domain, same uid, mirroring how a fork clone shares its golden's uid.
    pub uid_share_dir: Option<std::path::PathBuf>,
    /// Extra CA roots (validated PEM) for a launch with no machine record yet
    /// (`machine run`). A named machine's come from its record when this is
    /// unset. The manager writes them to the data dir, mounts them read-only
    /// for the guest's CA bundle and hands them to the credential interceptor,
    /// so the VM process never reads a file of the caller's choosing.
    pub extra_ca_roots: Option<String>,
    /// Set only by a CLI `machine start` that still has to set the machine up:
    /// boot admission then marks the VM process it starts
    /// (`VmRecord::cli_init_owner`).
    pub cli_init: bool,
}

/// Whether a shared-pack-store `layers/` dir actually holds image layers — i.e.
/// contains at least one subdirectory (a digest layer dir). A shared entry whose
/// dir survives but whose `layers/` is missing or holds no layer dirs would boot
/// an empty `/packed_layers` and make the guest fail "no layer directories
/// found"; this drives the self-heal re-extract in `with_packed_layers`.
/// Whether the pack at `sidecar` carries OCI image layers. Reads only its
/// manifest. When the manifest can't be read, assume it does, so the launch
/// self-heal still gets its chance (it is best-effort and reports failures).
fn pack_has_image_layers(sidecar: &Path) -> bool {
    smolvm_pack::packer::read_manifest_from_sidecar(sidecar)
        .map(|manifest| !manifest.assets.layers.is_empty())
        .unwrap_or(true)
}

/// Publish a machine's shared-pack pointer again, from the pack the machine
/// was created from, when the file at its name is not one smolvm kept
/// ([`super::read_shared_pack_pointer`]): an earlier engine handed the pointer
/// to the machine's uid at the uid drop, or that uid put another file there.
/// What that file names is used only when it is proved to be that pack's
/// extraction ([`crate::artifact_cache::republish_proved_lease`]); otherwise
/// the entry is the one the sidecar in the machine's record selects. Best
/// effort: once that pack is gone too the pointer stays unfollowed.
///
/// Every start does this. A machine that has been up since an earlier engine
/// started it has not had one, so what reads the pointer of a running machine
/// (a branch, a checkpoint, an export) does it first as well.
#[cfg(target_os = "linux")]
pub(crate) fn reclaim_shared_pack_pointer(layers_cache_dir: &Path, sidecar: &Path) {
    let pointer = super::shared_pack_pointer_path(layers_cache_dir);
    match crate::nofollow::read_kept_file(&pointer, 4096) {
        Ok(_) => return,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {}
    }
    match crate::artifact_cache::republish_proved_lease(layers_cache_dir, sidecar) {
        Ok(true) => {
            tracing::info!(pointer = %pointer.display(), "published the shared pack pointer again");
            return;
        }
        Ok(false) => {}
        Err(error) => {
            tracing::debug!(pointer = %pointer.display(), %error, "shared pack pointer names no proved extraction");
        }
    }
    if !smolvm_pack::extract::shared_extract_enabled() {
        return;
    }
    let published = smolvm_pack::packer::read_footer_from_sidecar(sidecar)
        .map_err(std::io::Error::other)
        .and_then(|footer| {
            crate::artifact_cache::materialize_shared_pack_lease(
                sidecar,
                &footer,
                layers_cache_dir,
                false,
            )
        });
    match published {
        Ok(lease) => tracing::info!(
            pointer = %pointer.display(),
            shared = %lease.shared_dir.display(),
            "published the shared pack pointer again from the machine's pack"
        ),
        Err(error) => tracing::warn!(
            pointer = %pointer.display(),
            %error,
            "could not publish the shared pack pointer again from the machine's pack"
        ),
    }
}

pub(crate) fn shared_layers_populated(layers: &Path) -> bool {
    std::fs::read_dir(layers)
        .map(|rd| rd.flatten().any(|e| e.path().is_dir()))
        .unwrap_or(false)
}

fn check_private_pack_mountpoint(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Error::agent("start machine", "invalid pack mountpoint")),
        Err(e) => Err(Error::agent("inspect pack mountpoint", e.to_string())),
    }
}

impl LaunchFeatures {
    /// Wire pre-extracted OCI layers for a machine created from a `.smolmachine`.
    ///
    /// `layers_cache_dir` is the machine's OWN extraction directory (under its
    /// [`vm_data_dir`](crate::agent::vm_data_dir), via
    /// [`machine_layers_cache_dir`](crate::agent::machine_layers_cache_dir)), not
    /// the shared content-addressed pack cache. The bundle is extracted there
    /// once at create time, so every subsequent start is independent of the
    /// original `.smolmachine` file. When `source_smolmachine` is `None` the
    /// machine is image/registry-sourced and `self` is returned unchanged.
    ///
    /// Normal path: the layers are already extracted, so this only acquires a
    /// lease (re-mounting the case-sensitive volume on macOS; a no-op on Linux)
    /// and points `packed_layers_dir` at it — no dependency on the sidecar.
    /// Fallback path: if the per-machine directory has no extracted layers (a
    /// machine created before this layout, or an interrupted create), extract
    /// from the `source_smolmachine` sidecar, which must still exist in that case.
    ///
    /// This is the single source of truth shared by every start path — the CLI
    /// `machine start` and the API start/ensure/restart handlers — so they
    /// cannot drift apart and silently drop the bundled layers.
    ///
    /// Performs blocking filesystem work; on async paths call it from within a
    /// `spawn_blocking` context.
    pub fn with_packed_layers(
        self,
        layers_cache_dir: &Path,
        source_smolmachine: Option<&str>,
    ) -> Result<Self> {
        self.with_packed_layers_with_mode(layers_cache_dir, source_smolmachine, false)
    }

    /// Like `with_packed_layers`, but a VM-mode machine has already copied its
    /// packed disks into its own data dir at create time. Starting it does not
    /// require the original bundle or its extraction cache. Container records
    /// must pass `false`: they still need the extracted OCI layers at boot.
    pub fn with_packed_layers_with_mode(
        mut self,
        layers_cache_dir: &Path,
        source_smolmachine: Option<&str>,
        vm_mode: bool,
    ) -> Result<Self> {
        let Some(sidecar_path) = source_smolmachine else {
            return Ok(self);
        };
        // A VM-mode machine has already seeded its overlay and storage disks
        // from the bundle during create. None of its boot devices uses the
        // extraction cache, which may be evicted along with the original bundle.
        // Skipping the empty layer share also saves a virtiofs device/IRQ.
        if vm_mode {
            // If an older start left a private macOS layers volume mounted,
            // release it even though this VM no longer needs its contents.
            smolvm_pack::extract::force_detach_layers_volume(layers_cache_dir);
            return Ok(self);
        }
        let has_image_layers = pack_has_image_layers(Path::new(sidecar_path));
        // A pointer the machine's uid holds (an earlier engine handed it over
        // at the uid drop) or put there is not followed: publish it again
        // from the machine's own pack before it is read.
        #[cfg(target_os = "linux")]
        reclaim_shared_pack_pointer(layers_cache_dir, Path::new(sidecar_path));

        // Shared pack store: if create extracted the pack into the node's shared
        // content-addressed store and dropped a pointer beside this machine, the
        // per-machine `pack` dir is an empty mountpoint. Point `packed_layers_dir`
        // at it and carry the shared copy as the idmap source; the manager keeps
        // the idmap only when the per-VM uid drop is active (else it collapses
        // `packed_layers_dir` onto the shared copy directly). No lease — the
        // shared copy is never the macOS case-sensitive volume (Linux-only path).
        //
        // The pointer is the store ROOT (`_shared/<checksum>`), which holds the
        // sidecar's whole tree — `agent-rootfs/`, `layers/`, `storage.ext4` as
        // siblings. The guest stacks OCI image layers from the `layers/` subdir
        // (its `layer-order` index + digest dirs live there), exactly like the
        // per-machine path's `<cache>/layers`. Present that subdir, NOT the root:
        // otherwise the guest name-sorts the root's entries and mis-stacks
        // `agent-rootfs/` as an image layer alongside `layers/`, surfacing the
        // pack's internals (`<digest>/`, `<digest>.tar`, `layer-order`) at the
        // container `/` and running the agent rootfs instead of the real image.
        if crate::process::vm_uid_drop_active() {
            check_private_pack_mountpoint(layers_cache_dir)?;
        }
        if let Some(shared) = super::read_shared_pack_pointer(layers_cache_dir) {
            let layers = shared.join("layers");
            // Self-heal: the shared entry's dir survived but its `layers/` holds
            // no layer subdirs (a partial extraction, or an older binary that
            // size-evicted the shared store's contents out from under this VM).
            // Booting over that mounts an empty `/packed_layers` and the guest
            // fails "no layer directories found in /packed_layers" (exit 255 on
            // connect/exec). Re-extract the pack into the shared store from the
            // sidecar first — idempotent + flock-serialized (a healthy entry is a
            // cheap no-op via the `.smolvm-extracted` marker). Best-effort: if the
            // sidecar is gone we proceed and surface the original error rather than
            // masking it.
            //
            // A VM-mode pack carries disks, not image layers, so its `layers/`
            // is empty by design: only a pack that has layers can have lost them.
            // Without this check every launch of a VM-mode machine (each start,
            // each branch child) re-ran the extraction and its full-pack digest.
            if !shared_layers_populated(&layers) && has_image_layers {
                let sidecar = Path::new(sidecar_path);
                if sidecar.exists() {
                    if let Ok(footer) = smolvm_pack::packer::read_footer_from_sidecar(sidecar) {
                        // The entry this machine was put on, and not another.
                        let root = super::shared_pack_cache_root();
                        let unpacked =
                            smolvm_pack::extract::shared_unpacked_pack_dir(&root, footer.checksum);
                        if let Err(e) = smolvm_pack::extract::extract_sidecar_shared_with_options(
                            sidecar,
                            &root,
                            &footer,
                            false,
                            smolvm_pack::extract::SharedExtractOptions {
                                agent_version: (shared.file_name() == unpacked.file_name())
                                    .then_some(env!("CARGO_PKG_VERSION")),
                                ..Default::default()
                            },
                        ) {
                            tracing::warn!(
                                error = %e,
                                shared = %shared.display(),
                                "shared pack re-extract (self-heal) failed"
                            );
                        } else if shared_layers_populated(&layers) {
                            tracing::info!(
                                shared = %shared.display(),
                                "unpacked the shared pack's image layers before launch"
                            );
                        } else {
                            // Not an error: its first start unpacks them on its
                            // own disk, which is seconds of that start.
                            tracing::info!(
                                shared = %shared.display(),
                                "the shared pack's image layers are left for this machine to unpack"
                            );
                        }
                    }
                }
            }
            if !has_image_layers {
                return Ok(self);
            }
            repair_layer_owners_before_launch(&shared);
            self.packed_layers_dir = Some(layers_cache_dir.to_path_buf());
            self.pack_idmap_source = Some(if layers.is_dir() { layers } else { shared });
            return Ok(self);
        }

        let marker_present = smolvm_pack::extract::is_extracted(layers_cache_dir);
        if !marker_present
            || (has_image_layers && !smolvm_pack::extract::cached_layers_usable(layers_cache_dir))
        {
            // Fallback: layers not yet extracted into this machine's own dir
            // (pre-this-layout machine, or an interrupted create), OR the
            // extraction marker survived while the layer files themselves were
            // deleted (cache cleaners take the large files and leave the tiny
            // marker), OR `layers` is no longer the extraction's own directory
            // (the machine's user can leave a link at the name). Extract from
            // the source bundle, which must still be present in that case;
            // force past the marker when it lies: the old entry, a link
            // included, is removed and never extracted or booted through.
            let sidecar = Path::new(sidecar_path);
            if !sidecar.exists() {
                return Err(Error::agent(
                    "start machine",
                    format!(
                        "packed layers are not extracted for this machine and its \
                         source .smolmachine is missing: {}\nRe-create the machine \
                         from the bundle.",
                        sidecar_path
                    ),
                ));
            }
            if marker_present {
                tracing::info!(
                    cache = %layers_cache_dir.display(),
                    "layer cache marked extracted but unusable; re-extracting from the source bundle"
                );
            }
            let footer = smolvm_pack::packer::read_footer_from_sidecar(sidecar)
                .map_err(|e| Error::agent("read sidecar footer", e.to_string()))?;
            // On a privileged Linux node the machine uid controls this
            // directory. Rebuild only in the node's shared store and use the
            // existing private idmapped mount for the guest.
            #[cfg(target_os = "linux")]
            if crate::process::vm_uid_drop_active() {
                let lease = crate::artifact_cache::materialize_shared_pack_lease(
                    sidecar,
                    &footer,
                    layers_cache_dir,
                    false,
                )
                .map_err(|e| Error::agent("restore shared pack", e.to_string()))?;
                if has_image_layers {
                    let layers = lease.shared_dir.join("layers");
                    if !shared_layers_populated(&layers) {
                        return Err(Error::agent("restore shared pack", "missing packed layers"));
                    }
                    self.packed_layers_dir = Some(layers_cache_dir.to_path_buf());
                    self.pack_idmap_source = Some(layers);
                }
                return Ok(self);
            }
            smolvm_pack::extract::extract_sidecar(
                sidecar,
                layers_cache_dir,
                &footer,
                marker_present,
                false,
            )
            .map_err(|e| Error::agent("extract sidecar", e.to_string()))?;
        }

        if has_image_layers && !crate::process::vm_uid_drop_active() {
            repair_layer_owners_before_launch(layers_cache_dir);
        }
        if !has_image_layers {
            // On macOS a fallback extraction may have mounted the private
            // case-sensitive layers volume; no VM-mode device needs that mount.
            smolvm_pack::extract::force_detach_layers_volume(layers_cache_dir);
            return Ok(self);
        }

        let layers_lease = smolvm_pack::extract::acquire_layers_lease(layers_cache_dir, false)
            .map_err(|e| Error::agent("acquire layers lease", e.to_string()))?;
        self.packed_layers_dir = Some(layers_lease.path.clone());
        // Leak the lease so the case-sensitive layers volume stays mounted for
        // the VM's lifetime (macOS only; a no-op on Linux). Named-machine caches
        // are excluded from process-lease orphan sweeping: this CLI can exit
        // while the VMM remains alive. Stop/delete reclaim the volume via
        // `force_detach_layers_volume`, which also preserves a source volume
        // while fork children still reference it through their pack symlinks.
        std::mem::forget(layers_lease);

        Ok(self)
    }
}

/// Configuration for launching an agent VM.
pub struct LaunchConfig<'a> {
    /// Path to the agent rootfs directory.
    pub rootfs_path: &'a Path,
    /// Storage and overlay disk handles.
    pub disks: &'a VmDisks<'a>,
    /// Path to the vsock Unix socket for the control channel.
    pub vsock_socket: &'a Path,
    /// Optional path to write console output.
    pub console_log: Option<&'a Path>,
    /// Host directory mounts to expose to the guest.
    pub mounts: &'a [HostMount],
    /// Port mappings (host:guest).
    pub port_mappings: &'a [PortMapping],
    /// VM resources (CPU, memory, network, disk sizes).
    pub resources: VmResources,
    /// Host SSH agent socket path for forwarding into the guest.
    pub ssh_agent_socket: Option<&'a Path>,
    /// Ignored. `--allow-host` is enforced by the virtio-net egress policy (TSI
    /// refuses an allow list), and no guest DNS proxy reads this socket any
    /// more; kept so embedders that still set it compile.
    pub dns_filter_socket: Option<&'a Path>,
    /// Host CUDA-over-vsock server socket (experimental). When set, the guest
    /// CUDA client connects out to this AF_UNIX path and the host server runs
    /// the calls on the NVIDIA GPU. Resolved at the boot-config boundary (the
    /// subprocess reads `SMOLVM_CUDA_SOCK`) so the launcher stays policy-free.
    pub cuda_socket: Option<&'a Path>,
    /// The machine's CUDA ring, made with [`CudaRing::prepare`].
    pub cuda_ring: Option<&'a CudaRing>,
    /// Host-side Docker socket to expose. When set, libkrun listens on this
    /// path and the guest proxies connections to its in-guest dockerd socket,
    /// so a host client reaches the daemon at `DOCKER_HOST=unix://<this path>`.
    pub docker_socket: Option<&'a Path>,
    /// Host socket the guest forwards the workload's stdout and stderr to.
    pub workload_log_socket: Option<&'a Path>,
    /// Publish the TCP ports the guest listens on (see
    /// [`crate::network::auto_ports`]).
    pub auto_ports: Option<&'a crate::data::network::AutoPorts>,
    /// User-published Unix-socket bridges. The launcher resolves each `expose`
    /// socket's host path against the per-VM dir (the vsock socket's parent),
    /// assigns a vsock port (`ports::PUBLISH_SOCKET_BASE + i`), wires libkrun,
    /// and encodes the guest side into `SMOLVM_PUBLISH_SOCKETS`.
    pub published_sockets: &'a [crate::config::PublishedSocketConfig],
    /// Host socket the guest's waypipe vsock port is bridged to, where the
    /// host `waypipe client` listens.
    pub waypipe_socket: Option<&'a Path>,
    /// Where the guest daemon's waypipe comes from.
    pub waypipe: Option<crate::vm::waypipe::WaypipeMode>,
    /// The host X server's socket, never unlinked: it is not smolvm's.
    pub x11_socket: Option<&'a Path>,
    /// Pre-extracted OCI layers directory for .smolmachine-sourced machines.
    /// Mounted via virtiofs as "smolvm_layers" so the agent uses packed layers.
    pub packed_layers_dir: Option<&'a Path>,
    /// DAX window for `packed_layers_dir` (see [`super::virtiofs`]).
    pub packed_layers_dax_window: u64,
    /// Additional disk images (path, read_only, format). Appear as /dev/vdc, /dev/vdd, ...
    pub extra_disks: &'a [(std::path::PathBuf, bool, DiskFormat)],
    /// The machine's own qcow2 layer over its cache disk's shared base, when
    /// `resources.cache_disk` is set. Attached right after the managed disks
    /// with block id `cache`, the id a branch pivots it by.
    pub cache_disk_layer: Option<&'a Path>,
    /// The hostnames this launch may reach. An empty list is a policy too: it
    /// allows none, so it still selects the backend that enforces it.
    /// When it names any, a background thread re-resolves these every 5 minutes and
    /// atomically replaces the CIDR list via the Arc handle obtained from
    /// libkrun. This keeps the egress allow-list accurate for long-running VMs
    /// hitting CDN-backed hosts whose IPs rotate.
    pub egress_refresh_hosts: Option<Vec<String>>,
    /// Where to flush this VM's cumulative egress byte count (virtio-net only).
    /// A background thread writes it here every few seconds; serve reads it to
    /// surface `egressBytes` in the machine info, the same per-VM-dir bridge the
    /// vsock/console paths use. `None` disables egress telemetry (e.g. TSI).
    pub egress_telemetry: Option<&'a Path>,
    /// Kubernetes pod-network attachment (Linux only): the tap fd bridged to the
    /// guest virtio-net NIC and the CNI L3 config (pod IP/prefix/gateway/MAC/MTU)
    /// to apply to it. Set by the boot subprocess after it attached the pod netns
    /// while privileged. When present, the virtio-net arm bridges the guest NIC to
    /// the tap instead of running the NAT gateway. `None` for non-pod VMs.
    pub pod_net: Option<crate::agent::pod_net::PodNetLaunch>,
    /// Credential policy for this machine, when it has one. The launcher mounts
    /// the machine CA read-only at the guest credentials directory and, on
    /// virtio-net, starts the interceptor that HTTPS flows are redirected to.
    pub credentials: Option<&'a crate::credentials::CredentialLaunch>,
    /// Launch-scoped host service for all outbound TCP streams.
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// Use the versioned mediated-egress protocol for the external binding.
    pub mediated_egress: bool,
    /// Host-only identity of the source launch when booting a branch.
    pub mediated_parent_id: [u8; 16],
}

/// Host-only launch identity read by a branch child; never mounted in the guest.
pub const MEDIATED_IDENTITY_FILE: &str = "mediated-identity";

/// Launch the agent VM using libkrun.
///
/// This function never returns on success.
pub fn launch_agent_vm(config: &LaunchConfig<'_>) -> Result<()> {
    let t0 = std::time::Instant::now();

    // Emit boot timing to stderr (captured in the startup error log by the
    // subprocess's stdio redirect) when INFO logging is enabled.
    // tracing_subscriber writes to stdout by default, but the subprocess has
    // stdout=/dev/null; stderr is the only channel that reaches the log file.
    macro_rules! boot_timing {
        ($label:expr) => {
            if tracing::enabled!(tracing::Level::INFO) {
                eprintln!("[boot] {:25} {}ms", $label, t0.elapsed().as_millis());
            }
        };
    }

    // `egress_telemetry` is consumed only by the unix-only virtio-net path.
    #[cfg_attr(not(unix), allow(unused_variables))]
    let LaunchConfig {
        rootfs_path,
        disks,
        vsock_socket,
        console_log,
        mounts,
        port_mappings,
        resources,
        ssh_agent_socket,
        dns_filter_socket: _,
        cuda_socket,
        cuda_ring,
        docker_socket,
        workload_log_socket,
        auto_ports,
        published_sockets,
        waypipe_socket,
        waypipe,
        x11_socket,
        packed_layers_dir,
        packed_layers_dax_window,
        extra_disks,
        cache_disk_layer,
        egress_refresh_hosts,
        egress_telemetry,
        pod_net,
        credentials,
        external_interceptor,
        mediated_egress,
        mediated_parent_id,
    } = config;
    // `pod_net` drives the Linux-only pod netns-tap datapath; on other targets the
    // field exists (cross-platform LaunchConfig) but is never read.
    #[cfg(not(target_os = "linux"))]
    let _ = &pod_net;

    crate::network::validate_requested_network_backend(
        resources,
        egress_refresh_hosts.as_deref(),
        port_mappings.len(),
    )?;
    if resources.network_backend == Some(crate::network::NetworkBackend::Host)
        && (auto_ports.is_some()
            || credentials.is_some()
            || external_interceptor.is_some()
            || pod_net.is_some())
    {
        return Err(Error::config("host network", "host networking cannot use automatic port publishing, credentials, interception or pod networks"));
    }
    refuse_policy_on_pod_network(
        resources,
        egress_refresh_hosts.as_deref(),
        pod_net.is_some(),
    )?;
    if let Some(endpoint) = external_interceptor {
        validate_external_interceptor(
            endpoint,
            resources,
            credentials.is_some(),
            pod_net.is_some(),
        )?;
    }
    if *mediated_egress && external_interceptor.is_none() {
        return Err(Error::config(
            "mediated egress",
            "an external interceptor is required",
        ));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if *mediated_egress {
        return Err(Error::config(
            "mediated egress",
            "mediated egress requires a Linux or macOS host",
        ));
    }

    // CUDA machines get an implicit DAX ring mount (see `CudaRing`).
    let mut mounts_vec: Vec<crate::data::storage::HostMount> = mounts.to_vec();
    if cuda_socket.is_some() {
        mounts_vec.extend(cuda_ring.map(CudaRing::guest_mount));
        crate::cuda_host::ring_host_dir_decided(
            cuda_ring.and_then(|ring| ring.daemon_path.as_deref()),
        );
    }
    // Only the public CA is exposed; the signing key stays in the parent dir.
    if let Some(credentials) = credentials {
        credentials.ensure_ca()?;
        mounts_vec.push(credentials.guest_ca_mount());
    }
    let mounts: &[crate::data::storage::HostMount] = &mounts_vec;

    // Raise file descriptor limits
    raise_fd_limits();

    let lib_dir = find_lib_dir().ok_or_else(|| {
        Error::agent(
            "find libraries",
            "libkrun/libkrunfw not found. Install smolvm with bundled libraries or set SMOLVM_LIB_DIR.",
        )
    })?;
    let krun =
        unsafe { KrunFunctions::load(&lib_dir) }.map_err(|e| Error::agent("load libkrun", e))?;
    if resources.gpu {
        krun.ensure_gpu_runtime()
            .map_err(|e| Error::agent("configure gpu", e))?;
    }
    boot_timing!("dylib loaded");

    // Pre-read the agent binary into the OS page cache so the virtiofs thread
    // can serve the guest's first exec without waiting for disk I/O.
    // Runs concurrently with krun context setup below — by the time
    // krun_start_enter is called, the file is already in page cache.
    {
        let agent_bin = rootfs_path.join("usr/local/bin/smolvm-agent");
        if agent_bin.exists() {
            let _ = std::thread::Builder::new()
                .name("agent-preread".into())
                .spawn(move || {
                    let _ = std::fs::read(&agent_bin);
                });
        }
    }

    unsafe {
        let krun_set_log_level = krun.set_log_level;
        let krun_create_ctx = krun.create_ctx;
        let krun_free_ctx = krun.free_ctx;
        let krun_set_vm_config = krun.set_vm_config;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let krun_set_cpu_template = krun.set_cpu_template;
        let krun_set_workdir = krun.set_workdir;
        let krun_set_exec = krun.set_exec;
        let krun_add_disk2 = krun.add_disk2;
        let krun_add_disk4 = krun.add_disk4;
        let krun_add_vsock_port2 = krun.add_vsock_port2;
        let krun_set_port_map = krun.set_port_map;
        let krun_add_virtiofs = krun.add_virtiofs;
        let krun_add_virtiofs3 = krun.add_virtiofs3;
        let krun_start_enter = krun.start_enter;
        let krun_add_vsock = krun.add_vsock;
        let krun_get_guest_ram = krun.get_guest_ram;

        // Set log level (0 = off, 1 = error, 2 = warn, 3 = info, 4 = debug)
        // Enable debug logging to trace vsock timing issues
        let log_level = std::env::var(ENV_SMOLVM_KRUN_LOG_LEVEL)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        krun_set_log_level(log_level);

        // Create VM context
        let ctx = krun_create_ctx();
        if ctx < 0 {
            return Err(Error::agent("create vm context", "krun_create_ctx failed"));
        }
        let ctx = ctx as u32;
        boot_timing!("ctx created");

        // Set VM config
        if krun_set_vm_config(ctx, resources.cpus, resources.memory_mib) < 0 {
            krun_free_ctx(ctx);
            return Err(Error::agent("configure vm", "krun_set_vm_config failed"));
        }
        if krun.configure_live_resize(ctx, resources.cpus) < 0 {
            krun_free_ctx(ctx);
            return Err(Error::agent(
                "configure vm",
                "live resize configuration failed",
            ));
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let cpu_profile_result = krun_set_cpu_template(ctx, 1);
            if cpu_profile_result < 0 && cpu_profile_result != -libc::ENOTSUP {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "configure vm",
                    "libkrun does not support the portable CPU profile",
                ));
            }
        }

        // Expose the host's virtualization extensions so the guest can run KVM
        // (smolvm, QEMU, anything needing /dev/kvm). Refuse up front when the
        // host cannot offer it: the alternative is a VM that boots fine and then
        // fails deep inside the guest with a confusing "KVM not available".
        if resources.nested_virt {
            let set_nested = krun.set_nested_virt.ok_or_else(|| {
                Error::agent(
                    "nested virtualization",
                    "this libkrun build has no krun_set_nested_virt; update the bundled library"
                        .to_string(),
                )
            })?;
            if let Some(check) = krun.check_nested_virt {
                let supported = check();
                if supported != 1 {
                    return Err(Error::agent(
                        "nested virtualization",
                        format!(
                            "the host cannot expose virtualization extensions (check returned {supported}).                              On Apple silicon this needs an M3 or newer and macOS 15+; on Linux it needs                              nested KVM enabled (kvm_intel.nested=1 or kvm_amd nested=1)."
                        ),
                    ));
                }
            }
            let rc = set_nested(ctx, true);
            if rc < 0 {
                return Err(Error::agent(
                    "nested virtualization",
                    format!("krun_set_nested_virt failed (rc={rc})"),
                ));
            }
            tracing::info!("nested virtualization enabled for the guest");
        }

        // Enable GPU if requested (Venus for Vulkan, and on Linux virgl for OpenGL, via virtio-gpu).
        // Requires libkrun built with `gpu` feature and host virglrenderer.
        // On macOS, also requires MoltenVK (Vulkan → Metal translation).
        //
        // A display without `--gpu` also needs the virtio-gpu device, set up
        // so that nothing on the host GPU is touched (see `GpuDevice`).
        let display = super::requested_display();
        let mut gpu_device = super::gpu_device(resources.gpu, display);
        if gpu_device == super::GpuDevice::SoftwareDisplay
            && (krun.set_gpu_options2.is_none()
                || krun.add_display.is_none()
                || krun.set_display_backend.is_none())
        {
            tracing::warn!(
                "SMOLVM_DISPLAY is set but this libkrun has no display support; \
                 starting without a display"
            );
            gpu_device = super::GpuDevice::None;
        }
        if gpu_device != super::GpuDevice::None {
            super::select_gpu_backend(gpu_device, display.is_some());
            let virgl_flags = super::virgl_flags_for(gpu_device);
            // Size the GPU shared-memory region. Caller may override
            // via `--gpu-vram <MiB>` (CLI) or `gpu_vram = N` (Smolfile);
            // default is `DEFAULT_GPU_VRAM_MIB`.
            let vram_mib = resources.effective_gpu_vram_mib();
            let vram_bytes: u64 = (vram_mib as u64) * crate::data::consts::BYTES_PER_MIB;

            // Resolve krun_set_gpu_options2 dynamically — it may not exist
            // if libkrun was built without the `gpu` feature.
            let set_gpu = match krun.set_gpu_options2 {
                Some(f) => f,
                None => {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "configure gpu",
                        "libkrun was built without GPU support (krun_set_gpu_options2 not found). \
                         Rebuild libkrun with GPU=1 — see project README for details.",
                    ));
                }
            };

            let ret = set_gpu(ctx, virgl_flags, vram_bytes);
            if ret < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "configure gpu",
                    format!("krun_set_gpu_options2 failed (ret={}). Check that virglrenderer is installed.", ret),
                ));
            }
            if gpu_device == super::GpuDevice::Accelerated {
                tracing::info!("GPU enabled (Venus/Vulkan via virtio-gpu)");
            }

            // Optional virtio-gpu scanout. Venus gives the guest GPU
            // *rendering*; a scanout gives it a *display*. With no display the
            // device reports num_scanouts = 0, the guest creates no connector,
            // and card0 is a render node only — which is why DRM compositors
            // (Hyprland, GNOME, KDE) refuse to start with "not a KMS device".
            //
            // Opt-in: a connector changes guest topology, and existing GPU
            // workloads (CUDA, headless Vulkan) neither need nor want one.
            if let Some((w, h)) = display {
                let add_display = match krun.add_display {
                    Some(f) => f,
                    None => {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure display",
                            "SMOLVM_DISPLAY set but this libkrun has no krun_add_display",
                        ));
                    }
                };
                let ret = add_display(ctx, w, h);
                if ret < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "configure display",
                        format!("krun_add_display({w}x{h}) failed (ret={ret})"),
                    ));
                }
                tracing::info!(
                    width = w,
                    height = h,
                    display_id = ret,
                    "virtio-gpu scanout added (guest gets a KMS connector)"
                );

                // A described display is not a usable one. Without a backend
                // to consume frames libkrun installs a no-op that fails every
                // scanout call, so the guest's first page flip never completes
                // and the compositor blocks on it forever. Register the host
                // framebuffer that actually takes the frames.
                let set_backend = match krun.set_display_backend {
                    Some(f) => f,
                    None => {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure display",
                            "SMOLVM_DISPLAY set but this libkrun has no \
                             krun_set_display_backend; without it the guest \
                             would hang on its first page flip",
                        ));
                    }
                };
                let framebuffer = match super::display::install(set_backend, ctx) {
                    Ok(fb) => fb,
                    Err(e) => {
                        krun_free_ctx(ctx);
                        return Err(e);
                    }
                };

                // Serving RFB from the host means the guest needs no capture
                // tool and no compositor-specific screencopy protocol.
                if let Some(bind) = std::env::var("SMOLVM_VNC")
                    .ok()
                    .as_deref()
                    .and_then(super::vnc::parse_bind_addr)
                {
                    // Input is best-effort: a libkrun without the input
                    // feature (or an install failure) degrades the session to
                    // view-only rather than blocking the display.
                    let input = match krun.add_input_device {
                        Some(add_input) => match super::input::install(add_input, ctx) {
                            Ok(i) => {
                                tracing::info!("vnc input devices attached (keyboard + pointer)");
                                Some(i)
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "vnc input unavailable; view-only");
                                None
                            }
                        },
                        None => {
                            tracing::info!(
                                "libkrun has no krun_add_input_device; vnc is view-only"
                            );
                            None
                        }
                    };
                    match super::vnc::serve(&bind, framebuffer, input) {
                        Ok(addr) => tracing::info!(
                            %addr,
                            url = %super::vnc::browser_url(addr),
                            "vnc server listening"
                        ),
                        Err(e) => {
                            // A failed viewer must not take down the VM: the
                            // display itself is already working without it.
                            tracing::warn!(bind = %bind, error = %e, "vnc server failed to start");
                        }
                    }
                }
            }
        }

        // Helper: evaluate a fallible expression, freeing ctx if it fails.
        // Replaces bare `?` which would leak the libkrun context.
        macro_rules! try_or_free_ctx {
            ($expr:expr, $op:expr, $msg:expr) => {
                match $expr {
                    Ok(val) => val,
                    Err(_) => {
                        krun_free_ctx(ctx);
                        return Err(Error::agent($op, $msg));
                    }
                }
            };
        }

        let root = try_or_free_ctx!(
            path_to_cstring(rootfs_path),
            "set rootfs",
            "path contains null byte"
        );
        if let Err(error) = super::virtiofs::configure_rootfs(&krun, ctx, &root, true) {
            krun_free_ctx(ctx);
            return Err(error);
        }

        let network_plan = select_network_plan(
            resources,
            egress_refresh_hosts.as_deref(),
            port_mappings.len(),
            credentials.is_some() || external_interceptor.is_some(),
        );
        // Lives until the VM exits: dropping it would stop substitution.
        let mut _credential_interceptor: Option<smolvm_credentials::Interceptor> = None;

        // `mut` is only needed on unix (the VirtioNet arm assigns it); on
        // Windows the runtime is owned by the accept thread, so the launcher's
        // binding stays `None`.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut virtio_network_runtime: Option<VirtioNetworkRuntime> = None;
        // Holds the pod netns-tap frame bridge (Kubernetes pod networking) for the
        // VM's lifetime; dropped alongside `virtio_network_runtime` after the VM
        // exits. Only ever set on the pod datapath.
        #[cfg(target_os = "linux")]
        let mut netns_bridge: Option<smolvm_network::netns_tap::NetnsTapBridge> = None;
        let guest_network: Option<GuestNetworkConfig> = match network_plan.backend {
            EffectiveNetworkBackend::None => {
                // Upstream libkrun no longer creates an implicit vsock (the old
                // krun_disable_implicit_vsock is gone), so just add it explicitly.
                if krun_add_vsock(ctx, 0) < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent("configure vsock", "krun_add_vsock failed"));
                }

                tracing::debug!("configured vsock without guest networking");
                None
            }
            EffectiveNetworkBackend::Tsi => {
                if krun_add_vsock(ctx, TSI_FEATURE_HIJACK_INET) < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "configure vsock",
                        "krun_add_vsock with TSI failed",
                    ));
                }

                let port_cstrings = match tsi_port_map(port_mappings) {
                    Ok(ports) => ports,
                    Err(error) => {
                        krun_free_ctx(ctx);
                        return Err(error);
                    }
                };
                let mut port_ptrs: Vec<*const libc::c_char> =
                    port_cstrings.iter().map(|s| s.as_ptr()).collect();
                port_ptrs.push(std::ptr::null());

                if krun_set_port_map(ctx, port_ptrs.as_ptr()) < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent("set port mapping", "krun_set_port_map failed"));
                }

                start_tsi_dns_forwarder(ctx, krun.set_dns_forwarder, resources.dns);

                // TSI terminates guest connects inside libkrun, so redirecting
                // HTTPS flows to the interceptor needs the fork's hook; without
                // it a credential policy cannot be enforced on this backend.
                if let Some(credentials) = credentials {
                    let Some(set_intercept) = krun.set_stream_intercept else {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure credentials",
                            "this libkrun cannot redirect TSI flows (krun_set_stream_intercept not found); \
                             use the default virtio-net backend or update libkrun",
                        ));
                    };
                    let interceptor = credentials
                        .start_interceptor(vsock_socket.parent())
                        .inspect_err(|_| {
                            krun_free_ctx(ctx);
                        })?;
                    let endpoint = interceptor.endpoint();
                    let addr = CString::new(endpoint.addr.to_string()).expect("socket address");
                    let token: String = endpoint.token.iter().map(|b| format!("{b:02x}")).collect();
                    let token = CString::new(token).expect("hex token");
                    if set_intercept(
                        ctx,
                        addr.as_ptr(),
                        token.as_ptr(),
                        smolvm_network::tcp_relay::INTERCEPTED_PORT,
                    ) < 0
                    {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure credentials",
                            "krun_set_stream_intercept failed",
                        ));
                    }
                    _credential_interceptor = Some(interceptor);
                }

                tracing::info!("network backend: tsi");
                None
            }
            EffectiveNetworkBackend::Host => {
                krun.ensure_host_network().map_err(|reason| {
                    krun_free_ctx(ctx);
                    Error::agent("configure host network", reason)
                })?;
                if krun_add_vsock(
                    ctx,
                    TSI_FEATURE_HIJACK_INET | crate::network::backend::TSI_FEATURE_HOST_BIND,
                ) < 0
                {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "configure host network",
                        "krun_add_vsock rejected host networking",
                    ));
                }
                // A port map, even empty, intentionally forbids direct host binds.
                start_tsi_dns_forwarder(ctx, krun.set_dns_forwarder, resources.dns);
                tracing::info!("network backend: host");
                None
            }
            EffectiveNetworkBackend::VirtioNet => {
                let add_net_unixstream = krun.add_net_unixstream.ok_or_else(|| {
                    Error::agent(
                        "configure virtio-net",
                        "libkrun does not expose krun_add_net_unixstream; update libkrun or use --net-backend tsi",
                    )
                })?;
                // virtio-net carries guest networking, but the host-guest control
                // channel still rides vsock. Upstream libkrun no longer creates an
                // implicit vsock, so add it explicitly (no TSI hijacking — virtio-net
                // owns the network path); otherwise krun_add_vsock_port2 below fails
                // with ENODEV.
                if krun_add_vsock(ctx, 0) < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent("configure vsock", "krun_add_vsock failed"));
                }

                let mut guest_network = crate::network::launch::apply_guest_subnet(
                    GuestNetworkConfig::default(),
                    resources,
                )
                .inspect_err(|_| krun_free_ctx(ctx))?;
                guest_network.host_service = crate::network::launch::guest_host_service()
                    .map_err(|reason| Error::config("configure guest rollout ingress", reason))?;
                // The interceptor runs in this process beside the network stack;
                // the relay dials it for every guest HTTPS flow the egress policy
                // admits, so the guest cannot route around substitution. A pod's
                // bridge carries guest frames past that stack, so none runs there.
                if let Some(credentials) =
                    crate::credentials::interceptor_on_network(*credentials, pod_net.is_some())
                {
                    let interceptor = credentials
                        .start_interceptor(vsock_socket.parent())
                        .inspect_err(|_| {
                            krun_free_ctx(ctx);
                        })?;
                    guest_network.intercept = Some(smolvm_network::StreamInterception::Https(
                        interceptor.endpoint(),
                    ));
                    _credential_interceptor = Some(interceptor);
                }
                if let Some(endpoint) = external_interceptor {
                    guest_network.intercept = Some(if *mediated_egress {
                        let mut machine_id = [0u8; 16];
                        getrandom::fill(&mut machine_id).map_err(|error| {
                            Error::agent(
                                "mediated egress",
                                format!("cannot mint VM identity: {error}"),
                            )
                        })?;
                        machine_id[0] |= 1;
                        let identity_path = vsock_socket
                            .parent()
                            .ok_or_else(|| {
                                Error::agent("mediated egress", "VM data directory is unavailable")
                            })?
                            .join(MEDIATED_IDENTITY_FILE);
                        std::fs::write(&identity_path, machine_id).map_err(|error| {
                            Error::agent(
                                "mediated egress",
                                format!("cannot save launch identity: {error}"),
                            )
                        })?;
                        smolvm_network::StreamInterception::Mediated(
                            smolvm_network::MediatedBinding {
                                endpoint: *endpoint,
                                machine_id,
                                parent_id: *mediated_parent_id,
                            },
                        )
                    } else {
                        smolvm_network::StreamInterception::AllTcp(*endpoint)
                    });
                }
                if external_interceptor.is_none() || !*mediated_egress {
                    // A previous mediated launch's identity must not be
                    // reported for this one.
                    if let Some(dir) = vsock_socket.parent() {
                        let _ = std::fs::remove_file(dir.join(MEDIATED_IDENTITY_FILE));
                    }
                }
                // The effective resolver becomes the gateway's upstream: the
                // guest still points at the gateway (100.96.0.1 by default), which forwards
                // queries to this address instead of the default.
                guest_network.upstream_dns = crate::data::network::effective_dns(
                    resources.dns,
                    EffectiveNetworkBackend::VirtioNet,
                )
                .addr
                .unwrap_or(guest_network.upstream_dns);
                guest_network.upstream_resolvers =
                    crate::data::network::dns_forwarder_upstreams(resources.dns);
                guest_network.upstream_lookup =
                    crate::data::network::forwarder_lookup(resources.dns);
                // A named network (--network) leases this VM a distinct /30 so
                // members can address each other; the lease is handed to the
                // virtio runtime below, which starts the fabric threads.
                let mut fabric_lease = None;
                if let Some(network_name) = resources.network_name.as_deref() {
                    let registry = crate::agent::manager::network_registry_dir(network_name);
                    let lease = smolvm_network::fabric::allocate_lease(&registry).map_err(|e| {
                        krun_free_ctx(ctx);
                        Error::agent(
                            "join network",
                            format!("failed to lease a subnet on network '{network_name}': {e}"),
                        )
                    })?;
                    guest_network.guest_ip = lease.guest_ip;
                    guest_network.gateway_ip = lease.gateway_ip;
                    guest_network.dns_server = lease.gateway_ip;
                    fabric_lease = Some(lease);
                }
                // A machine on a container switch boots with its primary
                // network's address; the engine adds the others once it runs.
                #[cfg(unix)]
                let switch_endpoint = resources.switch.as_ref().map(|attachment| {
                    smolvm_network::switch::SwitchEndpoint {
                        dir: attachment.dir.clone(),
                        id: attachment.endpoint.clone(),
                    }
                });
                #[cfg(unix)]
                if let Some((primary, ip)) = switch_endpoint.as_ref().and_then(|endpoint| {
                    endpoint
                        .read_members()
                        .into_iter()
                        .find_map(|m| match m.ip {
                            std::net::IpAddr::V4(ip) => Some((m, ip)),
                            std::net::IpAddr::V6(_) => None,
                        })
                }) {
                    let mask = if primary.prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - u32::from(primary.prefix.min(32)))
                    };
                    let gateway = std::net::Ipv4Addr::from((u32::from(ip) & mask) + 1);
                    guest_network.guest_ip = ip;
                    guest_network.gateway_ip = gateway;
                    guest_network.prefix_len = primary.prefix;
                    guest_network.dns_server = gateway;
                }
                let mut guest_mac = guest_network.guest_mac;

                // Kubernetes pod networking: adopt the CNI interface's IP/prefix/
                // MAC (discovered from the pod netns) so the guest NIC *is* the pod
                // IP and ARP for it resolves to the VM. `guest_network_env` pushes
                // these to the guest, which configures eth0 statically at boot.
                #[cfg(target_os = "linux")]
                if let Some(pod) = pod_net.as_ref() {
                    guest_network.guest_ip = pod.ip;
                    guest_network.prefix_len = pod.prefix;
                    if let Some(gw) = pod.gateway {
                        guest_network.gateway_ip = gw;
                        // Best-effort: point the guest resolver at the gateway.
                        // Cluster DNS injection (pod dnsConfig) is a follow-up.
                        guest_network.dns_server = gw;
                    }
                    guest_network.guest_mac = pod.mac;
                    guest_mac = pod.mac;
                }

                let virtio_port_mappings: Vec<VirtioPortMapping> =
                    port_mappings.iter().map(virtio_port_mapping).collect();
                // The denial sink lives beside the vsock socket — the same
                // per-VM dir the host resolves via `vm_data_dir`, where
                // `read_egress_denials` looks for it.
                let denial_log = vsock_socket
                    .parent()
                    .map(|dir| dir.join(smolvm_network::EGRESS_DENIALS_LOG));
                let mut egress = if network_plan.outbound {
                    smolvm_network::EgressPolicy::new(
                        resources.allowed_cidrs.as_deref(),
                        egress_refresh_hosts.as_deref(),
                    )
                    .with_rules(&resources.egress_rules)
                    .and_then(|policy| match &resources.block_private {
                        Some(exceptions) => policy.with_private_floor(exceptions),
                        None => Ok(policy),
                    })
                    .map(|policy| {
                        policy
                            .with_sni_enforcement(resources.enforce_sni)
                            .with_uncounted_hosts(&resources.uncounted_hosts)
                    })
                    .map_err(|reason| Error::agent("egress rules", reason))?
                } else {
                    // Networked only to serve published ports: inbound only,
                    // and no egress rule may reopen outbound.
                    smolvm_network::EgressPolicy::deny_all()
                };
                if let Some(path) = denial_log {
                    egress = egress.with_denial_log(path);
                }
                if let Some(smolvm_network::StreamInterception::Mediated(binding)) =
                    guest_network.intercept
                {
                    let path = vsock_socket
                        .parent()
                        .ok_or_else(|| {
                            Error::agent("mediated egress", "VM data directory is unavailable")
                        })?
                        .join(smolvm_network::EGRESS_DECISIONS_LOG);
                    egress =
                        egress.with_mediation_audit(path, binding.machine_id, binding.parent_id);
                }
                // The operator's watchlist copy, written by `serve
                // --egress-watchlist` before boot; absent means none for this VM.
                if let Some(dir) = vsock_socket.parent() {
                    egress = egress.with_watchlist(
                        dir.join(smolvm_network::watchlist::EGRESS_WATCHLIST_FILE),
                        dir.join(smolvm_network::EGRESS_SIGNALS_LOG),
                    );
                    crate::network::launch::serve_egress_control(
                        &egress,
                        dir,
                        network_plan.outbound,
                    );
                }
                let egress_path = egress_telemetry.map(|p| p.to_path_buf());
                // The open-flow summary sits beside the egress counter. A
                // previous boot's summary describes flows that are gone.
                let flows_path = egress_telemetry
                    .and_then(|p| p.parent())
                    .map(|dir| dir.join(crate::agent::manager::EGRESS_FLOWS_FILE));
                if let Some(path) = &flows_path {
                    let _ = std::fs::remove_file(path);
                }

                // The host and guest ends of the virtio-net channel are an AF_UNIX
                // stream. On Unix we hand libkrun one end of a socketpair fd and run
                // the gateway on the other immediately. Windows has no socketpair
                // for AF_UNIX, so we bind a listener on a per-VM path, hand libkrun
                // the path, and accept its connection (made when the VM boots inside
                // the blocking `krun_start_enter`) on a background thread.
                #[cfg(unix)]
                {
                    let (host_fd, guest_fd) = create_unix_stream_pair().map_err(|e| {
                        Error::agent("configure virtio-net", format!("socketpair failed: {e}"))
                    })?;

                    // Datapath selection on the host end of the virtio-net channel:
                    //   * Kubernetes pod: bridge the guest NIC L2 to the tap in the
                    //     pod netns (opened + tc-redirected while privileged in
                    //     internal_boot), so the pod is reachable at its CNI IP.
                    //   * Otherwise: run the smoltcp NAT gateway (outbound + ports).
                    // The pod bridge passes only frames sent as the pod's own MAC
                    // (`guest_mac`, given to libkrun below) and IPv4 address, and
                    // none to cloud metadata.
                    #[cfg(target_os = "linux")]
                    let pod_tap_fd = pod_net.as_ref().map(|p| {
                        (
                            p.tap_fd,
                            smolvm_network::netns_tap::GuestIdentity {
                                mac: guest_mac,
                                ipv4: p.ip,
                            },
                        )
                    });
                    #[cfg(not(target_os = "linux"))]
                    let pod_tap_fd: Option<i32> = None;

                    match pod_tap_fd {
                        #[cfg(target_os = "linux")]
                        Some((tap_fd, guest_identity)) => {
                            use std::os::fd::{FromRawFd, OwnedFd};
                            use std::os::unix::net::UnixStream;
                            // Dup so the bridge owns an independent fd; internal_boot's
                            // PodNetAttachment keeps the original tap open for the VM's
                            // lifetime.
                            let dup_fd = libc::dup(tap_fd);
                            if dup_fd < 0 {
                                libc::close(host_fd);
                                libc::close(guest_fd);
                                krun_free_ctx(ctx);
                                return Err(Error::agent(
                                    "configure pod netns",
                                    "dup(tap fd) failed",
                                ));
                            }
                            // SAFETY: host_fd and dup_fd are fresh owned fds.
                            let tap_owned = OwnedFd::from_raw_fd(dup_fd);
                            let host_unixstream = UnixStream::from_raw_fd(host_fd);
                            match smolvm_network::netns_tap::start_netns_tap_bridge(
                                host_unixstream,
                                tap_owned,
                                guest_identity,
                            ) {
                                Ok(bridge) => netns_bridge = Some(bridge),
                                Err(err) => {
                                    libc::close(guest_fd);
                                    krun_free_ctx(ctx);
                                    return Err(Error::agent(
                                        "configure pod netns",
                                        format!("start netns-tap bridge: {err}"),
                                    ));
                                }
                            }
                            tracing::info!("network backend: virtio-net (pod netns-tap bridge)");
                        }
                        _ => {
                            // SAFETY: ownership of the host-side socketpair fd transfers
                            // here (already inside the function's outer `unsafe` block).
                            let host_stream = Socket::from_raw_fd(host_fd);
                            let runtime = match BoundPublishedPorts::bind(&virtio_port_mappings)
                                .and_then(|ports| {
                                    smolvm_network::start_virtio_network_on(
                                        host_stream,
                                        guest_network,
                                        ports,
                                        egress,
                                        fabric_lease,
                                        #[cfg(unix)]
                                        switch_endpoint,
                                    )
                                }) {
                                Ok(runtime) => runtime,
                                Err(err) => {
                                    libc::close(guest_fd);
                                    krun_free_ctx(ctx);
                                    return Err(Error::agent(
                                        "configure virtio-net",
                                        format!("failed to start virtio network runtime: {err}"),
                                    ));
                                }
                            };
                            // Flush this NIC's egress counter to the per-VM dir so serve
                            // can bill it (parity with how disk size reaches the node API).
                            if let Some(path) = egress_path {
                                crate::agent::manager::spawn_egress_flush(
                                    path,
                                    runtime.egress_counter(),
                                );
                            }
                            if let Some(path) = flows_path {
                                crate::agent::manager::spawn_egress_flows_flush(
                                    path,
                                    runtime.flow_summary_slot(),
                                );
                            }
                            if let Some(dir) = vsock_socket.parent() {
                                crate::network::launch::serve_ports_control(
                                    runtime.published_ports(),
                                    dir,
                                );
                            }
                            virtio_network_runtime = Some(runtime);
                        }
                    }

                    if add_net_unixstream(
                        ctx,
                        std::ptr::null(),
                        guest_fd,
                        guest_mac.as_mut_ptr(),
                        COMPAT_NET_FEATURES,
                        0,
                    ) < 0
                    {
                        libc::close(guest_fd);
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure virtio-net",
                            "krun_add_net_unixstream failed",
                        ));
                    }
                }
                #[cfg(windows)]
                {
                    // The runtime starts on the accept thread below, once the VM is
                    // already booting, so bind published ports now: a port in use
                    // must fail the launch, not leave the guest without a network.
                    let published_ports = BoundPublishedPorts::bind(&virtio_port_mappings)
                        .map_err(|e| {
                            krun_free_ctx(ctx);
                            Error::agent(
                                "configure virtio-net",
                                format!("failed to start virtio network runtime: {e}"),
                            )
                        })?;
                    // Per-VM AF_UNIX path for the net channel, a sibling of the
                    // agent-control vsock socket (already a working AF_UNIX path).
                    let net_sock_path = vsock_socket.with_extension("net");
                    let listener = bind_unix_listener(&net_sock_path).map_err(|e| {
                        krun_free_ctx(ctx);
                        Error::agent(
                            "configure virtio-net",
                            format!("failed to bind virtio-net socket: {e}"),
                        )
                    })?;
                    let path_c = try_or_free_ctx!(
                        path_to_cstring(&net_sock_path),
                        "configure virtio-net",
                        "virtio-net socket path contains null byte"
                    );
                    if add_net_unixstream(
                        ctx,
                        path_c.as_ptr(),
                        -1,
                        guest_mac.as_mut_ptr(),
                        COMPAT_NET_FEATURES,
                        0,
                    ) < 0
                    {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure virtio-net",
                            "krun_add_net_unixstream failed",
                        ));
                    }

                    // libkrun connects to the path while the VM boots inside the
                    // blocking krun_start_enter, so accept on a background thread.
                    // The accepted runtime owns its worker threads and parks here
                    // until libkrun closes the stream (VM exit) for a clean teardown.
                    let ports_control_dir = vsock_socket.parent().map(Path::to_path_buf);
                    let spawn = std::thread::Builder::new()
                        .name("smolvm-net-accept".into())
                        .spawn(move || match listener.accept() {
                            Ok((sock, _)) => match smolvm_network::start_virtio_network(
                                sock,
                                guest_network,
                                published_ports,
                                egress,
                                fabric_lease,
                            ) {
                                Ok(runtime) => {
                                    if let Some(path) = egress_path {
                                        crate::agent::manager::spawn_egress_flush(
                                            path,
                                            runtime.egress_counter(),
                                        );
                                    }
                                    if let Some(path) = flows_path {
                                        crate::agent::manager::spawn_egress_flows_flush(
                                            path,
                                            runtime.flow_summary_slot(),
                                        );
                                    }
                                    if let Some(dir) = &ports_control_dir {
                                        crate::network::launch::serve_ports_control(
                                            runtime.published_ports(),
                                            dir,
                                        );
                                    }
                                    runtime.block_until_shutdown();
                                }
                                Err(err) => {
                                    tracing::error!(error = %err, "virtio-net runtime failed to start");
                                }
                            },
                            Err(err) => {
                                tracing::warn!(error = %err, "virtio-net accept failed");
                            }
                        });
                    if let Err(e) = spawn {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "configure virtio-net",
                            format!("failed to spawn virtio-net accept thread: {e}"),
                        ));
                    }
                }

                tracing::info!("network backend: virtio-net");
                Some(guest_network)
            }
        };

        // Add storage disk (critical - VM needs storage to function)
        // This is the first disk → /dev/vda in guest
        let block_id = cstr("storage");
        let disk_path = try_or_free_ctx!(
            path_to_cstring(disks.storage.path()),
            "add storage disk",
            "path contains null byte"
        );
        let storage_format = disks.storage.format().to_krun_u32();
        // A storage disk that is a volume's device is opened past the page
        // cache, as a mounted volume's device is.
        #[cfg(unix)]
        let storage_is_device = std::fs::metadata(disks.storage.path())
            .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_block_device(&m.file_type()));
        #[cfg(not(unix))]
        let storage_is_device = false;
        let storage_result = add_block_disk(
            BlockDisk {
                ctx,
                block_id: block_id.as_ptr(),
                disk_path: disk_path.as_ptr(),
                disk_format: storage_format,
                read_only: false,
                direct: storage_is_device,
            },
            resources.block_io,
            resources.disk_durability,
            krun_add_disk2,
            krun_add_disk4,
        );
        if storage_result < 0 {
            krun_free_ctx(ctx);
            return Err(Error::agent(
                "add storage disk",
                block_io_error("storage", resources.block_io, storage_result),
            ));
        }

        // Add overlay disk for persistent rootfs changes (optional)
        // This is the second disk → /dev/vdb in guest
        if let Some(overlay) = disks.overlay {
            let overlay_id = cstr("overlay");
            let overlay_path = try_or_free_ctx!(
                path_to_cstring(overlay.path()),
                "add overlay disk",
                "path contains null byte"
            );
            let overlay_format = overlay.format().to_krun_u32();
            let overlay_result = add_block_disk(
                BlockDisk {
                    ctx,
                    block_id: overlay_id.as_ptr(),
                    disk_path: overlay_path.as_ptr(),
                    disk_format: overlay_format,
                    read_only: false,
                    direct: false,
                },
                resources.block_io,
                resources.disk_durability,
                krun_add_disk2,
                krun_add_disk4,
            );
            if overlay_result < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add overlay disk",
                    block_io_error("overlay", resources.block_io, overlay_result),
                ));
            }
        }

        // The cache disk, right after the managed disks: the guest finds it by
        // the device name passed below, and a branch pivots it by its block id.
        let mut cache_disk_env = None;
        if let (Some(layer), Some(cache)) = (cache_disk_layer, resources.cache_disk.as_ref()) {
            let cache_id = cstr(CACHE_BLOCK_ID);
            let layer_path = try_or_free_ctx!(
                path_to_cstring(layer),
                "add cache disk",
                "path contains null byte"
            );
            let result = add_block_disk(
                BlockDisk {
                    ctx,
                    block_id: cache_id.as_ptr(),
                    disk_path: layer_path.as_ptr(),
                    disk_format: DiskFormat::Qcow2.to_krun_u32(),
                    read_only: false,
                    direct: false,
                },
                resources.block_io,
                resources.disk_durability,
                krun_add_disk2,
                krun_add_disk4,
            );
            if result < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add cache disk",
                    block_io_error(CACHE_BLOCK_ID, resources.block_io, result),
                ));
            }
            // Storage is /dev/vda and the overlay, when attached, /dev/vdb.
            let letter = if disks.overlay.is_some() { 'c' } else { 'b' };
            // A slot carries `:slot`, so the agent leaves it unmounted until a
            // restore puts a cache under it.
            cache_disk_env = Some(format!(
                "{}=/dev/vd{letter}:{}{}",
                guest_env::CACHE_DISK,
                cache.mount_path,
                if cache.slot { ":slot" } else { "" }
            ));
        }

        // Add extra disks (e.g., source VM storage for --from-vm export)
        // These appear as /dev/vdc, /dev/vdd, ... after storage and overlay
        // The machine's named volumes are the last of the extra disks. One the
        // host serves as a block device is opened past the page cache.
        let first_volume = extra_disks
            .len()
            .saturating_sub(resources.volume_mounts.len());
        for (i, (disk_path, read_only, format)) in extra_disks.iter().enumerate() {
            #[cfg(unix)]
            let volume_device = i >= first_volume
                && std::fs::metadata(disk_path)
                    .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_block_device(&m.file_type()));
            #[cfg(not(unix))]
            let volume_device = {
                let _ = first_volume;
                false
            };
            let block_id_str = format!("extra{}", i);
            let block_id = try_or_free_ctx!(
                CString::new(block_id_str.as_str()),
                "add extra disk",
                "block id contains null byte"
            );
            let path = try_or_free_ctx!(
                path_to_cstring(disk_path),
                "add extra disk",
                "path contains null byte"
            );
            // Through the same helper the managed disks use, so `--block-io`
            // reaches these too. Attaching them with a bare `krun_add_disk2`
            // pinned them to the synchronous engine, which silently excluded
            // the io_uring path from the one disk it exists for: a raw device
            // a caller attached for a database.
            let result = add_block_disk(
                BlockDisk {
                    ctx,
                    block_id: block_id.as_ptr(),
                    disk_path: path.as_ptr(),
                    disk_format: format.to_krun_u32(),
                    read_only: *read_only,
                    direct: volume_device,
                },
                resources.block_io,
                resources.disk_durability,
                krun_add_disk2,
                krun_add_disk4,
            );
            if result < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add extra disk",
                    block_io_error(&format!("extra disk {i}"), resources.block_io, result),
                ));
            }
            tracing::debug!(disk = i, path = %disk_path.display(), read_only, "added extra disk");
        }

        // The named volumes are the last of the extra disks. Disks get their
        // letters in the order attached: storage, the overlay and the cache
        // disk when there is one, then the extra disks.
        let mut volume_disks_env = None;
        if !resources.volume_mounts.is_empty() {
            let before = 1
                + usize::from(disks.overlay.is_some())
                + usize::from(cache_disk_env.is_some())
                + extra_disks
                    .len()
                    .saturating_sub(resources.volume_mounts.len());
            if before + resources.volume_mounts.len() > 26 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add volume disks",
                    "more disks than there are device letters",
                ));
            }
            let entries: Vec<String> = resources
                .volume_mounts
                .iter()
                .enumerate()
                .map(|(i, (target, read_only, format))| {
                    format!(
                        "/dev/vd{}:{target}{}{}",
                        char::from(b'a' + (before + i) as u8),
                        if *read_only { ":ro" } else { "" },
                        format
                            .as_deref()
                            .map(|fs| format!(":mkfs={fs}"))
                            .unwrap_or_default()
                    )
                })
                .collect();
            volume_disks_env = Some(format!("{}={}", guest_env::VOLUME_DISKS, entries.join(",")));
        }

        // Add vsock port for control channel (critical - host-guest communication)
        if let Err(e) = super::launcher_dynamic::check_socket_path_len(vsock_socket) {
            krun_free_ctx(ctx);
            return Err(Error::agent("add vsock port", e));
        }
        let socket_path = try_or_free_ctx!(
            path_to_cstring(vsock_socket),
            "add vsock port",
            "path contains null byte"
        );
        if krun_add_vsock_port2(ctx, ports::AGENT_CONTROL, socket_path.as_ptr(), true) < 0 {
            krun_free_ctx(ctx);
            return Err(Error::agent(
                "add vsock port",
                "krun_add_vsock_port2 failed - control channel required for host-guest communication",
            ));
        }

        // Readiness doorbell (listen=false → the guest connects OUT and the host
        // accepts). A vsock PORT on the existing vsock device, not a new device, so
        // it costs nothing against the virtio device budget. Best-effort: if it
        // can't be added the boot still readies via the marker/ping fallbacks.
        {
            let ready_path = vsock_socket.with_extension("ready");
            if let Ok(ready_c) = path_to_cstring(&ready_path) {
                if krun_add_vsock_port2(ctx, ports::AGENT_READY, ready_c.as_ptr(), false) < 0 {
                    tracing::warn!(
                        "readiness-doorbell vsock port failed to add; using marker/ping"
                    );
                }
            }
        }

        // Guest↔host vsock services (SSH agent, DNS filter, CUDA, …). The set
        // and its wiring live in `vsock_service`; here we just register the
        // port for each one enabled for this launch. Adding a capability needs
        // no new control flow in this function. The `active_vsock` set is reused
        // below to inject each service's guest-side activation env vars, so the
        // host and guest sides cannot drift.
        // A machine without virtio-net has no host listeners of its own, so the
        // ports it publishes while running go through the port forwarder. Auto
        // ports use the forwarder on every backend: it reaches a guest port at
        // the guest's loopback, where dev servers often listen. A socket path
        // too long for the platform only costs those live changes.
        let live_ports_via_forwarder = matches!(
            network_plan.backend,
            EffectiveNetworkBackend::None | EffectiveNetworkBackend::Tsi
        );
        let port_forward_socket = if live_ports_via_forwarder || auto_ports.is_some() {
            vsock_socket
                .parent()
                .map(|dir| dir.join(crate::network::port_forward::PORT_FORWARD_SOCKET))
                .filter(|socket| {
                    super::launcher_dynamic::check_socket_path_len(socket)
                        .inspect_err(|e| tracing::warn!("live port forwarding disabled: {e}"))
                        .is_ok()
                })
        } else {
            None
        };
        let mut auto_ports_socket = None;
        // What a previous boot published is not this boot's.
        if let Some(dir) = vsock_socket.parent() {
            let _ = std::fs::remove_file(dir.join(crate::network::auto_ports::AUTO_PORTS_FILE));
        }
        if let (Some(socket), Some(dir)) = (&port_forward_socket, vsock_socket.parent()) {
            let _ = std::fs::remove_file(socket);
            if live_ports_via_forwarder {
                match crate::network::port_forward::PortForwarder::new(socket) {
                    Ok(forwarder) => {
                        crate::network::port_forward::serve_forwarded_ports_control(forwarder, dir)
                    }
                    Err(e) => tracing::warn!("live port forwarding disabled: {e}"),
                }
            }
            if let Some(auto) = auto_ports {
                let tcp: Vec<smolvm_network::PortMapping> = port_mappings
                    .iter()
                    .filter(|m| m.protocol == crate::data::network::PortProtocol::Tcp)
                    .map(|m| smolvm_network::PortMapping::new(m.host, m.guest))
                    .collect();
                crate::network::auto_ports::note_declared_ports(&tcp);
                let reports = dir.join(crate::network::auto_ports::AUTO_PORTS_SOCKET);
                match super::launcher_dynamic::check_socket_path_len(&reports) {
                    Ok(()) => {
                        auto_ports_socket =
                            crate::network::auto_ports::start(dir, socket, &auto.exclude)
                    }
                    Err(e) => tracing::warn!("auto ports disabled: {e}"),
                }
            }
        } else if auto_ports.is_some() {
            tracing::warn!("auto ports disabled: no port forwarding socket for this machine");
        }
        // The guest reaches the host agent only through the filter, which
        // forwards list and sign and refuses requests that change the agent.
        let ssh_agent_socket =
            super::ssh_agent_filter::guard(ssh_agent_socket.as_deref(), vsock_socket);
        let vsock_inputs = vsock_service::VsockServiceInputs {
            ssh_agent_socket: ssh_agent_socket.as_deref(),
            cuda_socket: cuda_socket.as_deref(),
            docker_socket: docker_socket.as_deref(),
            port_forward_socket: port_forward_socket.as_deref(),
            auto_ports_socket: auto_ports_socket.as_deref(),
            workload_log_socket: workload_log_socket.as_deref(),
            waypipe_socket: waypipe_socket.as_deref(),
            x11_socket: x11_socket.as_deref(),
        };
        let active_vsock: Vec<_> = vsock_service::registry()
            .iter()
            .filter_map(|svc| svc.resolve(&vsock_inputs))
            .collect();
        for svc in &active_vsock {
            // An egress port must never shadow the required control channel.
            debug_assert_ne!(
                svc.port,
                ports::AGENT_CONTROL,
                "{} would shadow the agent control channel",
                svc.name
            );
            if svc.listen {
                if let Err(e) = super::launcher_dynamic::check_socket_path_len(svc.socket) {
                    krun_free_ctx(ctx);
                    return Err(Error::agent("add vsock port", format!("{}: {e}", svc.name)));
                }
            }
            let sock_path = try_or_free_ctx!(
                path_to_cstring(svc.socket),
                "add vsock port",
                "path contains null byte"
            );
            if krun_add_vsock_port2(ctx, svc.port, sock_path.as_ptr(), svc.listen) < 0 {
                tracing::warn!(
                    "failed to add {} vsock port {} — disabled",
                    svc.name,
                    svc.port
                );
            } else {
                tracing::info!("{} enabled on vsock port {}", svc.name, svc.port);
            }
        }

        // User-published Unix-socket bridges (`--expose-socket`/`--mount-socket`).
        // Each is assigned a dynamic vsock port; libkrun bridges it to a host-side
        // Unix socket (listening for `expose`, dialing for `mount`), and the guest
        // agent starts the matching relay from the `SMOLVM_PUBLISH_SOCKETS` env.
        // The per-VM dir (the vsock socket's parent) is where an `expose` socket's
        // host end is created when the user didn't pin a host path.
        let per_vm_dir = vsock_socket.parent();
        let published_guest: Vec<smolvm_protocol::publish_socket::PublishedSocket> = published_sockets
            .iter()
            .take(ports::PUBLISH_SOCKET_MAX)
            .enumerate()
            .filter_map(|(i, spec)| {
                let vsock_port = ports::PUBLISH_SOCKET_BASE + i as u32;
                // Resolve the host-side path: explicit, or (expose only) the
                // per-VM dir + the guest socket's basename.
                let host_path: std::path::PathBuf = match &spec.host_path {
                    Some(p) => std::path::PathBuf::from(p),
                    None => {
                        let base = std::path::Path::new(&spec.guest_path)
                            .file_name()
                            .unwrap_or_else(|| std::ffi::OsStr::new("published.sock"));
                        match per_vm_dir {
                            Some(dir) => dir.join(base),
                            None => {
                                tracing::warn!(
                                    guest_path = %spec.guest_path,
                                    "published socket has no host path and no per-VM dir; skipping"
                                );
                                return None;
                            }
                        }
                    }
                };
                // For an expose socket libkrun *creates* the host listener, so
                // clear any stale file first (mirrors the Docker bridge).
                if spec.direction.host_listens() {
                    if let Err(e) = super::launcher_dynamic::check_socket_path_len(&host_path) {
                        tracing::warn!(guest_path = %spec.guest_path, "published socket skipped: {e}");
                        return None;
                    }
                    let _ = std::fs::remove_file(&host_path);
                }
                let host_c = match path_to_cstring(&host_path) {
                    Ok(c) => c,
                    Err(_) => {
                        tracing::warn!(host_path = %host_path.display(), "published socket host path has a null byte; skipping");
                        return None;
                    }
                };
                if krun_add_vsock_port2(ctx, vsock_port, host_c.as_ptr(), spec.direction.host_listens()) < 0 {
                    tracing::warn!(
                        vsock_port,
                        host_path = %host_path.display(),
                        "failed to add published socket vsock port — disabled"
                    );
                    return None;
                }
                tracing::info!(
                    vsock_port,
                    direction = spec.direction.as_str(),
                    host_path = %host_path.display(),
                    guest_path = %spec.guest_path,
                    "published socket bridge enabled"
                );
                Some(smolvm_protocol::publish_socket::PublishedSocket {
                    vsock_port,
                    guest_path: spec.guest_path.clone(),
                    direction: spec.direction,
                })
            })
            .collect();

        // Redirect console output to a file if specified, via the upstream
        // virtio-console API (krun_set_console_output was removed).
        if let Some(log_path) = console_log {
            // Truncate first so the log reflects only this boot — libkrun appends,
            // and reused per-machine dirs otherwise show a prior boot's console for
            // a failed boot. See launcher_dynamic::truncate_console_log.
            super::launcher_dynamic::truncate_console_log(log_path);
            if krun.console_output_to_file(ctx, log_path) < 0 {
                tracing::warn!("failed to set console output");
            }
        }

        // Register a control socket (pause/resume/checkpoint/restore/balloon).
        // An explicit SMOLVM_CONTROL_SOCKET path wins; otherwise it defaults to
        // control.sock in the per-VM dir so runtime control (e.g. idle reclaim)
        // always has a channel. Best-effort: a missing symbol (older libkrun)
        // or a failure just leaves the VM without a control channel rather than
        // aborting the boot.
        let ctl_path: Option<PathBuf> = match std::env::var("SMOLVM_CONTROL_SOCKET") {
            Ok(p) if !p.is_empty() => Some(PathBuf::from(p)),
            _ => vsock_socket.parent().map(|d| d.join("control.sock")),
        };
        if let Some(ref ctl) = ctl_path {
            let ctl_str = ctl.to_string_lossy().into_owned();
            match krun.set_control_socket {
                Some(set_control_socket) => match CString::new(ctl_str.clone()) {
                    Ok(ctl_c) => {
                        let ret = set_control_socket(ctx, ctl_c.as_ptr());
                        if ret < 0 {
                            tracing::warn!("krun_set_control_socket failed: {ret}");
                        } else {
                            tracing::info!(socket = %ctl_str, "control socket enabled");
                        }
                    }
                    Err(_) => tracing::warn!("control socket path contains null byte"),
                },
                None => tracing::warn!(
                    "control socket unavailable: libkrun lacks krun_set_control_socket"
                ),
            }
        }

        // Idle reclaim is on by default: after IDLE_RECLAIM_DEFAULT_MINUTES of
        // process-level CPU idleness the balloon is pulsed so an idle guest's
        // page cache is evicted and handed back to the host.
        // SMOLVM_IDLE_RECLAIM=<minutes> tunes the window; `0` or `off`
        // disables. A branch source is excluded because its RAM is the stable
        // image for later descendants (and it may be frozen at a branchpoint).
        // A non-branchable leaf is safe: its MAP_PRIVATE pages are disposable
        // once the guest balloon surrenders them, while the shared generation
        // remains unchanged for its source and siblings.
        let reclaim_role = idle_reclaim_role(
            std::env::var_os("SMOLVM_FORKABLE").is_some_and(|v| v == "1"),
            std::env::var_os("SMOLVM_SNAPSHOT_DIR").is_some(),
        );
        if let (Some(ctl), Some(idle_min), true) = (
            ctl_path.clone(),
            idle_reclaim_minutes(),
            reclaim_role.can_reclaim(),
        ) {
            spawn_idle_reclaim(ctl, resources.memory_mib, idle_min);
        }

        // Fork clone: boot from a snapshot dir (CoW-map a golden VM's RAM +
        // restore state) instead of cold-booting, when SMOLVM_SNAPSHOT_DIR is set.
        #[cfg(target_os = "linux")]
        if let Some(raw) = std::env::var_os("SMOLVM_READONLY_RESTORE_FD") {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            std::env::remove_var("SMOLVM_READONLY_RESTORE_FD");
            let fd: i32 = try_or_free_ctx!(
                raw.to_string_lossy().parse(),
                "restore RAM",
                "invalid input descriptor"
            );
            if fd < 3 {
                krun_free_ctx(ctx);
                return Err(Error::agent("restore RAM", "invalid input descriptor"));
            }
            let input = OwnedFd::from_raw_fd(fd);
            // This descriptor comes from open_readonly_memory: verified
            // service-owned input beneath a private directory, never a guest
            // writable file. Its bytes remain immutable; cleanup only unlinks
            // names, while libkrun and descendants retain their descriptors.
            let (result, backend) = if let Some(set_memory) = krun.set_snapshot_memory_fd2 {
                const IMMUTABLE: u32 = 1;
                (
                    set_memory(ctx, input.as_raw_fd(), IMMUTABLE),
                    "immutable-file",
                )
            } else {
                let set_memory = try_or_free_ctx!(
                    krun.set_snapshot_memory_fd.ok_or(()),
                    "restore RAM",
                    "libkrun lacks read-only snapshot memory support"
                );
                (set_memory(ctx, input.as_raw_fd()), "private-copy")
            };
            if result < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "restore RAM",
                    format!("libkrun rejected read-only input: {result}"),
                ));
            }
            tracing::info!(backend, "configured checkpoint RAM backing");
        }
        if let Ok(snap_dir) = std::env::var("SMOLVM_SNAPSHOT_DIR") {
            if !snap_dir.is_empty() {
                match krun.set_snapshot {
                    Some(set_snapshot) => match CString::new(snap_dir.clone()) {
                        Ok(dir_c) => {
                            let ret = set_snapshot(ctx, dir_c.as_ptr());
                            if ret < 0 {
                                tracing::error!("krun_set_snapshot failed: {ret}");
                            } else {
                                tracing::info!(dir = %snap_dir, "booting as fork clone from snapshot");
                            }
                        }
                        Err(_) => tracing::warn!("snapshot dir contains null byte"),
                    },
                    None => tracing::warn!(
                        "SMOLVM_SNAPSHOT_DIR set but libkrun lacks krun_set_snapshot"
                    ),
                }
            }
        }

        // Add virtiofs mounts
        // Each mount gets a tag like "smolvm0", "smolvm1", etc.
        // The guest must mount these manually (or via the agent)
        for (i, mount) in mounts.iter().enumerate() {
            let mount_tag = HostMount::mount_tag(i);
            // The guest only reads a staged share, to seed its working copy;
            // its changes come back through the agent. A writable share would
            // let it change the host tree while a sync applies to it.
            let share_read_only = mount.read_only || mount.staged;
            let tag = try_or_free_ctx!(
                CString::new(mount_tag.clone()),
                "configure mount",
                "mount tag contains null byte"
            );
            let host_path = try_or_free_ctx!(
                path_to_cstring(&mount.source),
                "configure mount",
                "mount path contains null byte"
            );

            tracing::debug!(
                tag = %mount_tag,
                host = %mount.source.display(),
                guest = %mount.target.display(),
                read_only = share_read_only,
                "adding virtiofs mount"
            );

            // DAX window for user mounts (SMOLVM_MOUNT_DAX=1, validation
            // gate): a dax-mounted virtiofs file mmap'd MAP_SHARED by guest
            // and host is genuinely coherent shared memory (the window maps
            // host page-cache pages into the guest), which is the transport
            // for CLONE rings — clone guest RAM is COW-private, but the DAX
            // window is device memory, re-established per-VM, so it dodges
            // the COW wall entirely. The shared policy keeps this launcher,
            // packed VMs, and the direct backend on the same window size.
            let dax_window = super::virtiofs::user_mount_dax_window(&mount.target);
            // The mount's owner (`uid=`/`gid=`) is set on its share once added.
            let set_owner = || set_mount_owner(&krun, ctx, &tag, mount);
            // Recorded ownership keeps guest permissions separate from host
            // access, including on macOS where overlayfs uses mode-000 workdirs.
            if mount.recorded_ownership {
                let Some(add_virtiofs4) = krun.add_virtiofs4 else {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add virtiofs mount",
                        "recorded ownership requires libkrun with krun_add_virtiofs4",
                    ));
                };
                if add_virtiofs4(
                    ctx,
                    tag.as_ptr(),
                    host_path.as_ptr(),
                    dax_window,
                    share_read_only,
                    super::krun::KRUN_VIRTIOFS_FLAG_OVERRIDE_STAT,
                ) < 0
                {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add virtiofs mount",
                        format!(
                            "krun_add_virtiofs4 failed for '{}' - requested mount cannot be attached",
                            mount.source.display()
                        ),
                    ));
                }
                if let Err(e) = set_owner() {
                    krun_free_ctx(ctx);
                    return Err(e);
                }
                continue;
            }
            // Read-only mounts must be enforced host-side by the virtiofs
            // device (krun_add_virtiofs3's read_only flag), not only by the
            // guest's bind-remount: a root process in the guest can undo a
            // guest-side remount, but it cannot make the host server accept
            // writes. Fail closed if the symbol is missing rather than
            // silently attaching the mount writable.
            // A watched share lets the guest keep a missing name for a second
            // (the watcher drops the entry when the host creates it), which
            // spares a round trip for every repeated stat of a path that does
            // not exist. Needs krun_add_virtiofs4; older libkrun takes the
            // paths below.
            let mut attached = false;
            let negative_entries = !mount.staged && super::fsnotify_watch::watching_enabled();
            if let (true, Some(add_virtiofs4)) = (negative_entries, krun.add_virtiofs4) {
                let ret = add_virtiofs4(
                    ctx,
                    tag.as_ptr(),
                    host_path.as_ptr(),
                    dax_window,
                    share_read_only,
                    super::krun::KRUN_VIRTIOFS_FLAG_NEGATIVE_ENTRIES,
                );
                if ret >= 0 {
                    attached = true;
                    if dax_window > 0 {
                        tracing::info!(
                            tag = %mount_tag,
                            dax_window_mib = dax_window >> 20,
                            "virtiofs DAX enabled"
                        );
                    }
                } else if ret != -libc::EINVAL {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add virtiofs mount",
                        format!(
                            "krun_add_virtiofs4 failed for '{}' - requested mount cannot be attached",
                            mount.source.display()
                        ),
                    ));
                }
                // EINVAL: a libkrun that does not know the flag; attach as before.
            }
            if attached {
            } else if share_read_only || dax_window > 0 {
                let Some(add_virtiofs3) = krun_add_virtiofs3 else {
                    if share_read_only {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "add virtiofs mount",
                            "read-only mounts require libkrun with krun_add_virtiofs3",
                        ));
                    }
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add virtiofs mount",
                        "DAX mounts require libkrun with krun_add_virtiofs3",
                    ));
                };
                if add_virtiofs3(
                    ctx,
                    tag.as_ptr(),
                    host_path.as_ptr(),
                    dax_window,
                    share_read_only,
                ) < 0
                {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add virtiofs mount",
                        format!(
                            "krun_add_virtiofs3 failed for '{}' - requested mount cannot be attached",
                            mount.source.display()
                        ),
                    ));
                }
                if dax_window > 0 {
                    tracing::info!(
                        tag = %mount_tag,
                        dax_window_mib = dax_window >> 20,
                        "virtiofs DAX enabled"
                    );
                }
            } else if krun_add_virtiofs(ctx, tag.as_ptr(), host_path.as_ptr()) < 0 {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add virtiofs mount",
                    format!(
                        "krun_add_virtiofs failed for '{}' - requested mount cannot be attached",
                        mount.source.display()
                    ),
                ));
            }
            if let Err(e) = set_owner() {
                krun_free_ctx(ctx);
                return Err(e);
            }
        }

        // Attached mounts: two live virtio-fs devices, empty at boot, that host
        // directories are attached to while the machine runs (`machine mount
        // add`). libkrun registers them after every other device, so a
        // checkpoint taken before they existed still restores. A libkrun
        // without live devices refuses the first, and the machine boots
        // without them.
        let mut attach_mounts = false;
        if let Some(add_virtiofs4) = krun.add_virtiofs4 {
            let vm_dir = vsock_socket.parent().unwrap_or_else(|| Path::new("."));
            let mut added = 0;
            for (tag, read_only) in [
                (smolvm_protocol::ATTACH_TAG_RW, false),
                (smolvm_protocol::ATTACH_TAG_RO, true),
            ] {
                let root = vm_dir.join(tag);
                // The device root is never written; shares hang off it.
                let _ = std::fs::remove_dir_all(&root);
                if std::fs::create_dir_all(&root).is_err() {
                    break;
                }
                let (Ok(tag_c), Ok(root_c)) = (CString::new(tag), path_to_cstring(&root)) else {
                    break;
                };
                if add_virtiofs4(
                    ctx,
                    tag_c.as_ptr(),
                    root_c.as_ptr(),
                    0,
                    read_only,
                    super::krun::KRUN_VIRTIOFS_FLAG_LIVE,
                ) < 0
                {
                    break;
                }
                added += 1;
            }
            attach_mounts = added == 2;
            if !attach_mounts {
                tracing::debug!(
                    added,
                    "libkrun has no live virtio-fs devices; attached mounts unavailable"
                );
            }
        }

        // Mount pre-extracted OCI layers for .smolmachine-sourced machines.
        // The agent detects this via SMOLVM_PACKED_LAYERS and uses the layers
        // as container overlay lowerdirs instead of pulling from a registry.
        if let Some(layers_dir) = packed_layers_dir {
            if layers_dir.exists() {
                let tag = cstr("smolvm_layers");
                let host_path = path_to_cstring(layers_dir)?;
                // Layers the host extracted itself carry their ownership in the
                // override xattr; the Linux server presents it only when asked.
                let override_stat = cfg!(target_os = "linux")
                    && smolvm_pack::extract::shares_override_stat_layers(layers_dir);
                let added = if override_stat {
                    let Some(add_virtiofs4) = krun.add_virtiofs4 else {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "add packed layers virtiofs",
                            "host-extracted layers require libkrun with krun_add_virtiofs4",
                        ));
                    };
                    add_virtiofs4(
                        ctx,
                        tag.as_ptr(),
                        host_path.as_ptr(),
                        *packed_layers_dax_window,
                        true,
                        super::krun::KRUN_VIRTIOFS_FLAG_OVERRIDE_STAT,
                    )
                } else {
                    let Some(add_virtiofs3) = krun_add_virtiofs3 else {
                        krun_free_ctx(ctx);
                        return Err(Error::agent(
                            "add packed layers virtiofs",
                            "packed-layer DAX requires libkrun with krun_add_virtiofs3",
                        ));
                    };
                    add_virtiofs3(
                        ctx,
                        tag.as_ptr(),
                        host_path.as_ptr(),
                        *packed_layers_dax_window,
                        true,
                    )
                };
                if added < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add packed layers virtiofs",
                        "krun_add_virtiofs3 failed for packed layers",
                    ));
                }
            } else {
                // packed_layers_dir was set — which only happens after
                // `with_packed_layers` acquired the lease — but the directory is
                // not on disk at mount time. On macOS that means the per-machine
                // case-sensitive layers volume isn't mounted (e.g. a concurrent
                // stop/delete detached it). Mounting nothing would silently fall
                // the guest back to a registry pull and break offline runs, and the
                // launcher has no path to re-extract or re-mount here. Rather than
                // boot a VM that is doomed to fail offline, free the context and
                // fail fast with an actionable error.
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "add packed layers virtiofs",
                    format!(
                        "packed layers directory not found at {}: this machine's \
                         layers volume is not mounted, so the guest cannot use its \
                         bundled image and an offline run would fail. Restart the \
                         machine, or re-create it from the .smolmachine bundle.",
                        layers_dir.display()
                    ),
                ));
            }
        }

        // Attach the Rosetta 2 Linux runtime as a virtiofs mount when requested
        // AND available on this host, so a stray `--rosetta` on a non-Rosetta host
        // degrades to a no-op rather than a dangling tag the guest can't mount.
        // The guest agent (gated on guest_env::ROSETTA, set below) mounts it at
        // ROSETTA_GUEST_PATH and registers the binfmt_misc wrapper.
        let rosetta_enabled = resources.rosetta && crate::vm::rosetta::is_available();
        if rosetta_enabled {
            if let Some(runtime) = crate::vm::rosetta::runtime_path() {
                let tag = cstr(smolvm_protocol::ROSETTA_TAG);
                let host_path = cstr(runtime);
                if krun_add_virtiofs(ctx, tag.as_ptr(), host_path.as_ptr()) < 0 {
                    krun_free_ctx(ctx);
                    return Err(Error::agent(
                        "add rosetta virtiofs",
                        "krun_add_virtiofs failed for Rosetta runtime",
                    ));
                }
            }
        }

        // `--waypipe=host` shares a read-only copy of the host binary for the
        // guest daemon to run, and refuses the launch when it cannot.
        let mut waypipe_guest_bin = None;
        if let (Some(vmdir), Some(crate::vm::waypipe::WaypipeMode::Host)) =
            (waypipe_socket.and_then(Path::parent), waypipe)
        {
            let shared = crate::vm::waypipe::host_binary()
                .ok_or_else(|| "no waypipe on the host PATH".to_string())
                .and_then(|src| {
                    crate::vm::waypipe::stage_host_binary(vmdir, &src)
                        .map_err(|e| format!("cannot stage {}: {e}", src.display()))
                })
                .and_then(|dir| {
                    let add = krun_add_virtiofs3
                        .ok_or("read-only shares require libkrun with krun_add_virtiofs3")?;
                    let tag = cstr(smolvm_protocol::WAYPIPE_TAG);
                    let host_path = cstr(&dir.to_string_lossy());
                    if add(ctx, tag.as_ptr(), host_path.as_ptr(), 0, true) < 0 {
                        return Err("krun_add_virtiofs3 failed".to_string());
                    }
                    Ok(())
                });
            if let Err(reason) = shared {
                krun_free_ctx(ctx);
                return Err(Error::agent(
                    "share waypipe",
                    format!(
                        "--waypipe=host: {reason}; \
                         --waypipe=container runs the image's own waypipe instead"
                    ),
                ));
            }
            waypipe_guest_bin = Some(format!("{}/waypipe", smolvm_protocol::WAYPIPE_GUEST_PATH));
        }

        boot_timing!("devices configured");

        // Set working directory
        let workdir = cstr("/");
        krun_set_workdir(ctx, workdir.as_ptr());

        // Build environment
        let mut env_strings = vec![
            cstr("HOME=/root"),
            cstr("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            cstr("TERM=xterm-256color"),
        ];

        // Host wall-clock at launch, so the agent can seed the guest clock on
        // hypervisors without a guest-readable paravirt clock (WHP/Windows). The
        // agent ignores it unless its own clock looks obviously wrong.
        if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            env_strings.push(cstr(&format!(
                "{}={}",
                guest_env::HOST_TIME_NS,
                now.as_nanos()
            )));
        }

        // The disk-trim tunable is read by the guest agent (fstrim runs in the
        // guest), so forward the host's setting into the guest environment.
        if let Ok(trim) = std::env::var(guest_env::DISK_TRIM) {
            env_strings.push(cstr(&format!("{}={}", guest_env::DISK_TRIM, trim)));
        }
        // Same for the idle page-cache reclaim (see the agent's memory_trim).
        if let Ok(trim) = std::env::var(guest_env::MEMORY_TRIM) {
            env_strings.push(cstr(&format!("{}={}", guest_env::MEMORY_TRIM, trim)));
        }

        // The machine's name rides along so the guest can hostname the
        // container after it — distinct k8s node names, distinguishable
        // shell prompts — instead of every machine being "container". The
        // per-VM dir records the plaintext name beside the vsock socket.
        if let Some(name) = vsock_socket
            .parent()
            .and_then(|dir| std::fs::read_to_string(dir.join("name")).ok())
        {
            let name = name.trim();
            if !name.is_empty() {
                if let Ok(cstr) = CString::new(format!("{}={}", guest_env::MACHINE_NAME, name)) {
                    env_strings.push(cstr);
                }
            }
        }

        // Pass mount info to the agent via environment
        // Format: SMOLVM_MOUNT_0=tag:guest_path:ro
        for (i, mount) in mounts.iter().enumerate() {
            let mount_tag = mount.runtime_mount_tag(i);
            let mode = if mount.staged {
                "staged"
            } else if mount.read_only {
                "ro"
            } else {
                "rw"
            };
            let env_val = format!(
                "SMOLVM_MOUNT_{}={}:{}:{}",
                i,
                mount_tag,
                mount.target.display(),
                mode
            );
            if let Ok(cstr) = CString::new(env_val) {
                env_strings.push(cstr);
            }
        }

        if attach_mounts {
            env_strings.push(cstr("SMOLVM_ATTACH=1"));
        }

        if let Some(env) = &cache_disk_env {
            env_strings.push(cstr(env));
        }
        if let Some(env) = &volume_disks_env {
            env_strings.push(cstr(env));
        }
        if !resources.disk_volumes.is_empty() {
            env_strings.push(cstr(&format!(
                "{}={}",
                guest_env::DISK_VOLUMES,
                smolvm_protocol::disk_volume::encode(&resources.disk_volumes)
            )));
        }

        // Pass mount count
        if !mounts.is_empty() {
            if let Ok(cstr) = CString::new(format!("SMOLVM_MOUNT_COUNT={}", mounts.len())) {
                env_strings.push(cstr);
            }
        }

        // Activate the guest side of each enabled vsock service (e.g. tell the
        // agent to start the SSH agent bridge). The env pairs come from the same
        // registry that wired the ports above, so the two sides cannot diverge.
        for svc in &active_vsock {
            for (key, value) in svc.guest_env {
                env_strings.push(cstr(&format!("{key}={value}")));
            }
        }

        // Tell the guest agent which published-socket bridges to start.
        if !published_guest.is_empty() {
            let encoded = smolvm_protocol::publish_socket::encode(&published_guest);
            env_strings.push(cstr(&format!("{}={}", guest_env::PUBLISH_SOCKETS, encoded)));
        }

        if let Some(bin) = &waypipe_guest_bin {
            env_strings.push(cstr(&format!("{}={}", guest_env::WAYPIPE_BIN, bin)));
        }

        // Tell the agent GPU was requested so it can sanity-check the
        // virtio-gpu device actually appeared in the guest. libkrun
        // happily accepts `krun_set_gpu_options2` even if the embedded
        // kernel lacks the driver; without this check the user sees
        // "VM started" and discovers missing GPU only when their
        // workload hits a rendering call.
        if resources.gpu {
            let gpu_env = format!("{}={}", guest_env::GPU, guest_env::VALUE_ON);
            if let Ok(cs) = CString::new(gpu_env) {
                env_strings.push(cs);
            }
        }

        // A machine created without a workspace: the agent binds and links
        // nothing at /workspace. Keep in sync with the dynamic launcher.
        if resources.no_workspace {
            let env = format!("{}={}", guest_env::NO_WORKSPACE, guest_env::VALUE_ON);
            if let Ok(cs) = CString::new(env) {
                env_strings.push(cs);
            }
        }

        // Signal the guest agent to set up Rosetta (mount the runtime + register
        // binfmt_misc). Gated on the same host-availability check as the mount.
        if rosetta_enabled {
            let rosetta_env = format!("{}={}", guest_env::ROSETTA, guest_env::VALUE_ON);
            if let Ok(cs) = CString::new(rosetta_env) {
                env_strings.push(cs);
            }
        }

        // Forward this VM's per-VM readiness-marker name into the guest env (the
        // manager set it on this boot subprocess) so the agent writes the marker
        // the host pre-created and polls. See manager::ready_marker_name.
        if let Ok(marker) = std::env::var(guest_env::READY_MARKER) {
            env_strings.push(cstr(&format!("{}={}", guest_env::READY_MARKER, marker)));
        }

        if std::env::var(guest_env::FORKABLE).as_deref() == Ok(guest_env::VALUE_ON) {
            env_strings.push(cstr(&format!(
                "{}={}",
                guest_env::FORKABLE,
                guest_env::VALUE_ON
            )));
        }

        if let Ok(pool_size) = std::env::var(guest_env::CUDA_FORK_POOL_SIZE) {
            env_strings.push(cstr(&format!(
                "{}={pool_size}",
                guest_env::CUDA_FORK_POOL_SIZE
            )));
        }

        // DNS allow-host filtering is now enforced inside libkrun (see the
        // egress policy above). The guest-side DNS proxy is intentionally NOT
        // started: the guest keeps its default resolv.conf (1.1.1.1/8.8.8.8) so
        // its UDP DNS queries leave as real datagrams and are intercepted at the
        // TSI layer. The DNS-filter vsock port is still registered (above, via
        // the service registry) for the host-side proxy.

        // Guest-network env vars — virtio-net interface config plus the TSI
        // `--dns` override — are built in one shared place so the static and
        // dynamic launchers can't diverge (see `agent::guest_network_env`).
        env_strings.extend(crate::agent::guest_network_env(
            guest_network,
            resources.dns,
            &resources.dns_options,
            pod_net.as_ref(),
        ));
        env_strings.extend(crate::agent::guest_idle_poll_env());
        env_strings.extend(crate::agent::guest_workload_env(
            resources.shm_size.as_deref(),
        ));

        // Tell the agent about pre-extracted packed layers
        if packed_layers_dir.is_some_and(|d| d.exists()) {
            env_strings.push(cstr("SMOLVM_PACKED_LAYERS=smolvm_layers:/packed_layers"));
        }

        let mut envp: Vec<*const libc::c_char> = env_strings.iter().map(|s| s.as_ptr()).collect();
        envp.push(std::ptr::null());

        // Set exec command (/sbin/init)
        let exec_path = cstr("/sbin/init");
        let argv_strings = [cstr("/sbin/init")];
        let mut argv: Vec<*const libc::c_char> = argv_strings.iter().map(|s| s.as_ptr()).collect();
        argv.push(std::ptr::null());

        if krun_set_exec(ctx, exec_path.as_ptr(), argv.as_ptr(), envp.as_ptr()) < 0 {
            krun_free_ctx(ctx);
            return Err(Error::agent("set exec command", "krun_set_exec failed"));
        }

        // Egress CIDR live-refresh thread.
        //
        // Re-resolves DNS filter hostnames every SMOLVM_EGRESS_REFRESH_SECS
        // (default 5 min) and atomically replaces the Arc<RwLock<Vec<...>>>
        // that the vsock muxer reads on every packet. The Arc is borrowed from
        // libkrun via `krun_get_egress_handle` — see libkrun/src/libkrun/src/lib.rs.
        //
        // Each cycle: resolve all hosts → build fresh list → single write-lock
        // swap. If all hosts fail to resolve, the previous list is kept intact.
        if let Some(hosts) = egress_refresh_hosts.as_ref().filter(|h| !h.is_empty()) {
            if let Some(krun_get_egress_handle) = krun.get_egress_handle {
                let raw_handle = krun_get_egress_handle(ctx);

                if !raw_handle.is_null() {
                    let arc: EgressArc = *Box::from_raw(raw_handle as *mut EgressArc);
                    let hosts_copy = hosts.clone();
                    if let Err(e) = std::thread::Builder::new()
                        .name("egress-refresh".into())
                        .spawn(move || {
                            let refresh_secs: u64 = std::env::var("SMOLVM_EGRESS_REFRESH_SECS")
                                .ok()
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(5 * 60);
                            let refresh_interval = std::time::Duration::from_secs(refresh_secs);
                            loop {
                                std::thread::sleep(refresh_interval);
                                // Resolve all hosts into a fresh list, then swap
                                // the shared Vec in a single write-lock acquisition.
                                // This ensures old rotated-away IPs are removed.
                                let mut fresh: Vec<(std::net::IpAddr, u8)> = Vec::new();
                                'hosts: for entry in &hosts_copy {
                                    let Some(host) =
                                        smolvm_protocol::host_pattern::static_resolution_host(
                                            entry,
                                        )
                                    else {
                                        continue;
                                    };
                                    match resolve_host_subprocess(host) {
                                        Ok(new_cidrs) => {
                                            for cidr_str in new_cidrs {
                                                if fresh.len() >= EGRESS_CIDR_CAP {
                                                    break 'hosts;
                                                }
                                                if let Some((ip_str, prefix_str)) =
                                                    cidr_str.split_once('/')
                                                {
                                                    if let (Ok(ip), Ok(prefix)) = (
                                                        ip_str.parse::<std::net::IpAddr>(),
                                                        prefix_str.parse::<u8>(),
                                                    ) {
                                                        if !fresh.contains(&(ip, prefix)) {
                                                            fresh.push((ip, prefix));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                host = %host,
                                                error = %e,
                                                "egress-refresh: resolve failed"
                                            );
                                        }
                                    }
                                }
                                // Only replace if at least one host resolved
                                // successfully; keeps the old list on total failure.
                                if !fresh.is_empty() {
                                    let mut guard = arc.write().unwrap_or_else(|e| e.into_inner());
                                    *guard = fresh;
                                }
                            }
                        })
                    {
                        tracing::warn!(error = %e, "egress-refresh spawn failed");
                    }
                }
            }
        }

        // Enable guest-RAM zero-copy for the CUDA server: publish a provider it
        // can query (lazily, once the VM is up) for the guest-RAM host mapping.
        // The guest side is armed via SMOLVM_CUDA_ZEROCOPY (see vsock_service).
        if cuda_socket.is_some() {
            if let Some(get_ram) = krun_get_guest_ram {
                crate::cuda_host::set_guest_ram_provider(Box::new(move || {
                    let mut count = 0u64;
                    // SAFETY: FFI into libkrun; valid after the VM is built.
                    if get_ram(ctx, std::ptr::null_mut(), 0, &mut count) != 0 || count == 0 {
                        return None;
                    }
                    let mut buf = vec![0u64; count as usize * 3];
                    if get_ram(ctx, buf.as_mut_ptr(), count as u32, &mut count) != 0 {
                        return None;
                    }
                    Some(
                        buf.as_chunks::<3>()
                            .0
                            .iter()
                            .map(|c| (c[0], c[1], c[2]))
                            .collect::<Vec<_>>(),
                    )
                }));
            } else {
                tracing::info!("cuda-host: libkrun has no krun_get_guest_ram — zero-copy disabled");
            }
        }

        // Async disks create a permanently restricted, fixed-file io_uring
        // during the configuration calls above.  Apply seccomp only now, with
        // TSYNC, so ring creation remains denied to a compromised running VMM.
        if let Err(error) = crate::process::install_configured_seccomp_filter(
            resources.block_io == crate::data::resources::BlockIoEngine::Async,
        ) {
            krun_free_ctx(ctx);
            return Err(Error::agent(
                "install seccomp filter",
                format!("refusing to boot unconfined: {error}"),
            ));
        }

        // The guest's pressure stalls, sampled from its agent once it is up and
        // left beside the egress counter for serve to read. Nothing here can
        // fail the boot.
        if let Some(dir) = vsock_socket.parent() {
            crate::agent::manager::spawn_pressure_sampler(
                vsock_socket.to_path_buf(),
                dir.join(crate::agent::manager::PRESSURE_FILE),
            );
        }

        // Start VM (this replaces the process on success)
        boot_timing!("entering vm");
        let ret = krun_start_enter(ctx);
        let start_error_detail = krun.last_error_message();

        // If we get here, something went wrong — free the context before returning
        krun_free_ctx(ctx);
        drop(virtio_network_runtime);
        #[cfg(target_os = "linux")]
        drop(netns_bridge);
        Err(Error::agent(
            "start vm",
            super::launcher_dynamic::describe_krun_start_error_with_detail(
                ret,
                start_error_detail.as_deref(),
            ),
        ))
    }
}

/// Create a CString from a static string that is known not to contain NUL bytes.
fn cstr(s: &str) -> CString {
    CString::new(s).expect("string literal must not contain NUL bytes")
}

/// Convert a Path to a CString.
fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| Error::agent("convert path", "path contains null byte"))
}

// Unix-only: virtio-net is the sole caller and is itself unix-gated.
#[cfg(unix)]
fn create_unix_stream_pair() -> std::io::Result<(RawFd, RawFd)> {
    let mut fds = [0; 2];
    // SAFETY: `socketpair` initializes both descriptors on success.
    let result = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

// Windows has no AF_UNIX `socketpair`, so the virtio-net host end binds a
// listener on a per-VM path and accepts the connection libkrun makes to it.
#[cfg(windows)]
pub(crate) fn bind_unix_listener(path: &Path) -> std::io::Result<Socket> {
    // A leftover socket file from a previous run would make bind fail with
    // EADDRINUSE, so clear it first (ignore "not found").
    let _ = std::fs::remove_file(path);
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    listener.bind(&SockAddr::unix(path)?)?;
    listener.listen(1)?;
    Ok(listener)
}

/// Validate a host interceptor and reject network modes that could bypass it.
pub fn validate_external_interceptor(
    endpoint: &smolvm_protocol::InterceptEndpoint,
    resources: &crate::agent::VmResources,
    has_credentials: bool,
    has_pod_network: bool,
) -> Result<()> {
    let reason = if !endpoint.addr.ip().is_loopback()
        || endpoint.addr.port() == 0
        || endpoint.token == [0; 32]
    {
        Some(
            "interceptor requires a loopback address, nonzero port and random authentication token",
        )
    } else if matches!(
        resources.network_backend,
        Some(crate::network::NetworkBackend::Tsi | crate::network::NetworkBackend::Host)
    ) {
        Some("external interception requires virtio-net")
    } else if resources.network_name.is_some() || has_pod_network {
        Some("external interception cannot use named or pod networks")
    } else if has_credentials {
        Some("external interception cannot be combined with built-in credential bindings")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(Error::config("egress interceptor", reason)),
        None => Ok(()),
    }
}

/// A pod-network machine's guest is bridged straight onto the pod's network,
/// where no smolvm egress policy runs, so a policy it carries would be ignored
/// silently: refuse it rather than launch with less isolation than asked for.
fn refuse_policy_on_pod_network(
    resources: &VmResources,
    allowed_hosts: Option<&[String]>,
    pod_network: bool,
) -> Result<()> {
    let has_policy = resources.allowed_cidrs.is_some()
        || allowed_hosts.is_some()
        || !resources.egress_rules.is_empty()
        || resources.block_private.is_some();
    if pod_network && has_policy {
        return Err(Error::config(
            "pod network",
            "an egress policy (--allow-cidr, --allow-host, --deny-cidr, --block-private) is not \
             enforced on a pod network; use a Kubernetes NetworkPolicy instead",
        ));
    }
    Ok(())
}

fn select_network_plan(
    resources: &VmResources,
    dns_filter_hosts: Option<&[String]>,
    port_count: usize,
    has_credentials: bool,
) -> crate::network::LaunchNetworkPlan {
    crate::network::plan_launch_network_with(
        resources,
        dns_filter_hosts,
        port_count,
        has_credentials,
    )
}

/// Resolve a hostname to /32 CIDR strings for the egress-refresh thread.
///
/// ## Why not `getaddrinfo`?
///
/// The `egress-refresh` thread runs inside the `_boot-vm` subprocess. Before
/// `krun_start_enter` is called, `internal_boot.rs` closes every inherited FD
/// from 3 up to `max_fd`. Apple's Network framework maps shared memory at
/// process launch and accesses it via FD-derived handles. After the mass close,
/// those handles are invalid, so any call to `getaddrinfo` (which routes
/// through the Network framework on macOS) crashes with SIGBUS at
/// `_os_log_preferences_refresh` inside `nw_path_libinfo_path_check`.
///
/// Spawning an external `dig` process sidesteps this: `exec()` gives the child
/// a completely fresh address space, so it never touches the broken inherited
/// shared memory. On non-macOS platforms `getaddrinfo` via glibc is safe and
/// is used directly.
#[cfg(target_os = "macos")]
#[inline(never)]
fn resolve_host_subprocess(host: &str) -> std::result::Result<Vec<String>, String> {
    // `/usr/bin/dig` is always present on macOS (part of BIND-tools in the
    // base system). `+short` prints one result per line (IPs and CNAMEs);
    // `+timeout=5 +tries=2` keeps the refresh loop from stalling the VM on
    // a flaky network.
    let output = std::process::Command::new("/usr/bin/dig")
        .args(["+short", "+timeout=5", "+tries=2", host])
        .output()
        .map_err(|e| format!("dig subprocess failed for '{}': {}", host, e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    // `+short` emits CNAMEs (ending in '.') interleaved with IPs; parse::<IpAddr>
    // silently skips the CNAME lines, leaving only valid addresses. A host-local
    // answer never becomes an allow CIDR (DNS rebinding to the host's loopback).
    let cidrs: Vec<String> = stdout
        .lines()
        .filter_map(|line| line.trim().parse::<std::net::IpAddr>().ok())
        .filter(|ip| !crate::smolfile::is_host_local_answer(*ip))
        .map(|ip| ipnet::IpNet::from(ip).to_string())
        .collect();

    if cidrs.is_empty() {
        return Err(format!("dig resolved '{}' to no IP addresses", host));
    }
    Ok(cidrs)
}

/// On non-macOS (Linux), `getaddrinfo` is safe to call from background threads
/// in child processes — glibc does not use shared-memory handles that become
/// invalid after a mass FD close. Delegate directly to the standard resolver.
#[cfg(not(target_os = "macos"))]
#[inline(never)]
fn resolve_host_subprocess(host: &str) -> std::result::Result<Vec<String>, String> {
    crate::smolfile::resolve_host_to_cidrs(host)
}

/// Raise the open-file limit: the VMM holds one host socket per guest
/// connection, so this caps how many a guest can have open at once.
fn raise_fd_limits() {
    let _ = crate::process::raise_nofile_limit();
}

/// Answer a TSI guest's DNS from the host forwarder (cache, one upstream query
/// per burst of a name, resends of a lost query), the same one a virtio-net
/// guest's gateway uses. Best-effort: a libkrun without the hook, or a
/// forwarder that cannot start, leaves the guest querying its resolver
/// directly, as before.
pub(crate) fn start_tsi_dns_forwarder(
    ctx: u32,
    set_dns_forwarder: Option<unsafe extern "C" fn(u32, *const libc::c_char) -> i32>,
    dns_override: Option<std::net::Ipv4Addr>,
) {
    let Some(set_dns_forwarder) = set_dns_forwarder else {
        tracing::debug!("libkrun has no krun_set_dns_forwarder; TSI guest DNS goes direct");
        return;
    };
    let upstreams = crate::data::network::dns_forwarder_upstreams(dns_override)
        .into_iter()
        .flatten()
        .map(|addr| std::net::SocketAddr::new(addr, 53))
        .collect::<Vec<_>>();
    let addr = match smolvm_network::dns_forward::serve_loopback(
        upstreams.clone(),
        crate::data::network::forwarder_lookup(dns_override),
        std::sync::Arc::new(|| false),
    ) {
        Ok(addr) => addr,
        Err(error) => {
            tracing::warn!(%error, "could not start the DNS forwarder; TSI guest DNS goes direct");
            return;
        }
    };
    let Ok(c_addr) = CString::new(addr.to_string()) else {
        return;
    };
    // SAFETY: `ctx` is a live context and `c_addr` a NUL-terminated string
    // that outlives the call.
    let ret = unsafe { set_dns_forwarder(ctx, c_addr.as_ptr()) };
    if ret < 0 {
        tracing::warn!(
            ret,
            "krun_set_dns_forwarder failed; TSI guest DNS goes direct"
        );
    } else {
        tracing::info!(%addr, ?upstreams, "TSI guest DNS answered by the host forwarder");
    }
}

/// Idle-reclaim policy: once the whole VM process (vCPUs + I/O threads) has
/// averaged under ~1% of a core for `idle_minutes`, pulse the balloon —
/// inflate to ~80% of guest RAM so the guest evicts page cache, then deflate
/// so the freed pages return to the host via free-page reporting. Re-arms
/// only after a subsequent burst of activity, so a machine that stays idle is
/// pulsed once, not continuously. The guest agent's own page-cache reclaim
/// (memory_trim) usually gets there first; the pulse is the backstop for what
/// that leaves and for agents without it. Host-side release on macOS needs
/// SMOLVM_BALLOON_RECLAIM=1, which the manager sets unless the host env says
/// otherwise.
pub(crate) const IDLE_RECLAIM_DEFAULT_MINUTES: u64 = 2;
const IDLE_RECLAIM_RSS_REARM_GROWTH: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdleReclaimRole {
    Ordinary,
    BranchLeaf,
    BranchSource,
}

impl IdleReclaimRole {
    fn can_reclaim(self) -> bool {
        matches!(self, Self::Ordinary | Self::BranchLeaf)
    }
}

fn idle_reclaim_role(branchable: bool, restored_branch: bool) -> IdleReclaimRole {
    if branchable {
        IdleReclaimRole::BranchSource
    } else if restored_branch {
        IdleReclaimRole::BranchLeaf
    } else {
        IdleReclaimRole::Ordinary
    }
}

fn idle_reclaim_rss_refilled(baseline: Option<u64>, current: Option<u64>) -> bool {
    baseline.zip(current).is_some_and(|(baseline, current)| {
        current.saturating_sub(baseline) >= IDLE_RECLAIM_RSS_REARM_GROWTH
    })
}

/// The effective idle-reclaim window: `None` = disabled (`SMOLVM_IDLE_RECLAIM`
/// set to `0`/`off`), otherwise the configured or default minutes.
pub(crate) fn idle_reclaim_minutes() -> Option<u64> {
    match std::env::var("SMOLVM_IDLE_RECLAIM") {
        Ok(v) => {
            let v = v.trim();
            if v.eq_ignore_ascii_case("off") || v == "0" {
                None
            } else {
                Some(
                    v.parse::<u64>()
                        .unwrap_or(IDLE_RECLAIM_DEFAULT_MINUTES)
                        .max(1),
                )
            }
        }
        Err(_) => Some(IDLE_RECLAIM_DEFAULT_MINUTES),
    }
}

use std::time::Duration;

type AddDisk2 =
    unsafe extern "C" fn(u32, *const libc::c_char, *const libc::c_char, u32, bool) -> i32;
type AddDisk4 = unsafe extern "C" fn(
    u32,
    *const libc::c_char,
    *const libc::c_char,
    u32,
    bool,
    bool,
    u32,
    u32,
) -> i32;

const KRUN_SYNC_RELAXED: u32 = 1;
const KRUN_SYNC_FULL: u32 = 2;
const KRUN_BLOCK_IO_SYNC: u32 = 0;
const KRUN_BLOCK_IO_ASYNC: u32 = 1;
const KRUN_ADD_DISK4_MISSING: i32 = i32::MIN + 4;

struct BlockDisk {
    ctx: u32,
    block_id: *const libc::c_char,
    disk_path: *const libc::c_char,
    disk_format: u32,
    read_only: bool,
    /// Open the disk past the host's page cache. For a device something on
    /// this host serves with a cache and an account of its own (a volume):
    /// through the page cache a guest's write is answered while it is still
    /// in this host's memory, where what serves the device cannot see it,
    /// cap it or pace it, and the same data is held twice.
    direct: bool,
}

/// Add a block disk with the requested host engine and flush semantics.
unsafe fn add_block_disk(
    disk: BlockDisk,
    engine: crate::data::resources::BlockIoEngine,
    durability: crate::data::resources::DiskDurability,
    add_disk2: AddDisk2,
    add_disk4: Option<AddDisk4>,
) -> i32 {
    use crate::data::resources::{BlockIoEngine, DiskDurability};
    // Both modes honor guest flushes, so libkrun writes its own caches back;
    // full also has the host sync the disk, deferred leaves that to the host's
    // (or the device's) own schedule.
    let sync_mode = match durability {
        DiskDurability::Full => KRUN_SYNC_FULL,
        DiskDurability::Deferred => KRUN_SYNC_RELAXED,
    };
    if disk.direct {
        let Some(add_disk4) = add_disk4 else {
            return KRUN_ADD_DISK4_MISSING;
        };
        // The synchronous engine: libkrun does not take direct I/O with its
        // ring. With full durability a guest's flush goes to the device, which
        // keeps its own promise.
        return unsafe {
            add_disk4(
                disk.ctx,
                disk.block_id,
                disk.disk_path,
                disk.disk_format,
                disk.read_only,
                true,
                sync_mode,
                KRUN_BLOCK_IO_SYNC,
            )
        };
    }
    if engine == BlockIoEngine::Async || durability == DiskDurability::Deferred {
        let Some(add_disk4) = add_disk4 else {
            return KRUN_ADD_DISK4_MISSING;
        };
        let io_engine = match engine {
            BlockIoEngine::Sync => KRUN_BLOCK_IO_SYNC,
            BlockIoEngine::Async => KRUN_BLOCK_IO_ASYNC,
        };
        return unsafe {
            add_disk4(
                disk.ctx,
                disk.block_id,
                disk.disk_path,
                disk.disk_format,
                disk.read_only,
                false,
                sync_mode,
                io_engine,
            )
        };
    }
    unsafe {
        add_disk2(
            disk.ctx,
            disk.block_id,
            disk.disk_path,
            disk.disk_format,
            disk.read_only,
        )
    }
}

fn block_io_error(
    disk: &str,
    engine: crate::data::resources::BlockIoEngine,
    result: i32,
) -> String {
    if result == KRUN_ADD_DISK4_MISSING {
        let feature = match engine {
            crate::data::resources::BlockIoEngine::Async => "async block I/O",
            crate::data::resources::BlockIoEngine::Sync => "deferred disk durability",
        };
        return format!(
            "{feature} for {disk} requires a newer bundled libkrun (krun_add_disk4 missing)"
        );
    }
    if engine == crate::data::resources::BlockIoEngine::Async
        && matches!(result, r if r == -libc::ENOSYS || r == -libc::EPERM || r == -libc::EACCES || r == -libc::ENOTSUP)
    {
        return format!(
            "async block I/O is unavailable for {disk} on this host (io_uring error {result}); use --block-io sync"
        );
    }
    format!("failed to add {disk} disk with {engine:?} block I/O (error {result})")
}

fn spawn_idle_reclaim(ctl: PathBuf, memory_mib: u32, idle_minutes: u64) {
    const TICK: Duration = Duration::from_secs(30);
    const IDLE_FRACTION: f64 = 0.01;
    const ACTIVE_FRACTION: f64 = 0.05;

    fn process_cpu() -> Option<Duration> {
        #[cfg(unix)]
        unsafe {
            let mut ru: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &mut ru) != 0 {
                return None;
            }
            let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, (t.tv_usec as u32) * 1000);
            Some(tv(ru.ru_utime) + tv(ru.ru_stime))
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::FILETIME;
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
            // SAFETY: pseudo-handle for this process and four valid out-params.
            let ok = unsafe {
                GetProcessTimes(
                    GetCurrentProcess(),
                    &mut created,
                    &mut exited,
                    &mut kernel,
                    &mut user,
                )
            };
            if ok == 0 {
                return None;
            }
            // FILETIME counts 100 ns intervals.
            let ticks =
                |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
            Some(Duration::from_nanos((ticks(kernel) + ticks(user)) * 100))
        }
        #[cfg(not(any(unix, windows)))]
        {
            None
        }
    }

    let Some(mut last) = process_cpu() else {
        return;
    };
    let target_mib = (memory_mib / 10) * 8;
    if target_mib == 0 {
        return;
    }
    let ticks_needed = ((idle_minutes * 60).div_ceil(TICK.as_secs())).max(1) as u32;

    let _ = std::thread::Builder::new()
        .name("idle-reclaim".into())
        .spawn(move || {
            let cmd = |c: &str| crate::agent::fork::control_socket_cmd(&ctl, c);
            let mut idle_ticks = 0u32;
            let mut armed = true;
            let mut reclaimed_rss = None;
            loop {
                std::thread::sleep(TICK);
                let Some(now) = process_cpu() else {
                    return;
                };
                let busy = now.saturating_sub(last).as_secs_f64() / TICK.as_secs_f64();
                last = now;
                let rss = crate::process::process_stats(std::process::id() as crate::process::Pid)
                    .map(|stats| stats.rss_bytes);
                let refilled = idle_reclaim_rss_refilled(reclaimed_rss, rss);
                if busy > ACTIVE_FRACTION || refilled {
                    armed = true;
                }
                if busy > IDLE_FRACTION {
                    idle_ticks = 0;
                    continue;
                }
                idle_ticks += 1;
                if !armed || idle_ticks < ticks_needed {
                    continue;
                }
                tracing::info!(target_mib, "idle reclaim: balloon pulse");
                let inflate = cmd(&format!("BALLOON {target_mib}"));
                if !inflate.as_ref().is_ok_and(|reply| reply.starts_with("OK")) {
                    tracing::warn!(reply = ?inflate, "idle reclaim: balloon inflate refused");
                    continue;
                }
                armed = false;
                idle_ticks = 0;
                // Wait for the guest to reach the target (or give up), then
                // deflate; the durable effect is the cache eviction.
                for _ in 0..30 {
                    std::thread::sleep(Duration::from_secs(2));
                    match cmd("BALLOON") {
                        Ok(r) if r.contains(&format!("actual={target_mib}")) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                let mut deflated = false;
                for _ in 0..3 {
                    match cmd("BALLOON 0") {
                        Ok(reply) if reply.starts_with("OK") => {
                            deflated = true;
                            break;
                        }
                        reply => {
                            tracing::warn!(reply = ?reply, "idle reclaim: balloon deflate refused");
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
                if !deflated {
                    // The negotiated DEFLATE_ON_OOM feature keeps the guest
                    // usable, but retain the warning so a broken control path
                    // is observable instead of silently reducing its ceiling.
                    tracing::error!("idle reclaim: could not restore balloon target to zero");
                }
                // Do not mistake the balloon worker's own CPU time for guest
                // activity and immediately re-arm an otherwise idle machine.
                if let Some(after) = process_cpu() {
                    last = after;
                }
                reclaimed_rss =
                    crate::process::process_stats(std::process::id() as crate::process::Pid)
                        .map(|stats| stats.rss_bytes);
            }
        });
}

/// The virtio gateway's form of a published port mapping.
pub(crate) fn virtio_port_mapping(mapping: &PortMapping) -> VirtioPortMapping {
    let protocol = match mapping.protocol {
        crate::data::network::PortProtocol::Tcp => smolvm_network::PortProtocol::Tcp,
        crate::data::network::PortProtocol::Udp => smolvm_network::PortProtocol::Udp,
    };
    VirtioPortMapping::with_protocol(mapping.host, mapping.guest, protocol)
        .listening_on(mapping.listen)
}

/// libkrun's TSI port map as `HOST:GUEST` strings. TSI publishes only TCP, so a
/// UDP mapping refuses the launch instead of being dropped without a word.
pub(crate) fn tsi_port_map(mappings: &[PortMapping]) -> Result<Vec<CString>> {
    if let Some(named) = mappings.iter().find(|m| m.listen.is_some()) {
        return Err(Error::config(
            "publish port",
            format!(
                "port {} names a listen address, which needs the virtio-net network backend",
                named.label()
            ),
        ));
    }
    if let Some(udp) = mappings
        .iter()
        .find(|m| m.protocol == crate::data::network::PortProtocol::Udp)
    {
        return Err(Error::config(
            "publish port",
            format!(
                "{} needs the virtio-net network backend; TSI publishes only TCP ports",
                udp.label()
            ),
        ));
    }
    Ok(mappings
        .iter()
        .map(|p| {
            CString::new(format!("{}:{}", p.host, p.guest))
                .expect("port mapping format cannot contain null bytes")
        })
        .collect())
}

/// Serve the files of `mount`'s share that record no owner of their own as its
/// `uid=`/`gid=` owner. Fails when the library cannot, rather than boot the
/// mount owned by root.
fn set_mount_owner(
    krun: &super::krun::KrunFunctions,
    ctx: u32,
    tag: &std::ffi::CStr,
    mount: &HostMount,
) -> Result<()> {
    let Some((uid, gid)) = mount.owner else {
        return Ok(());
    };
    let Some(set_virtiofs_owner) = krun.set_virtiofs_owner else {
        return Err(Error::agent(
            "set mount owner",
            "a mount's uid=/gid= needs libkrun with krun_set_virtiofs_owner",
        ));
    };
    // SAFETY: `tag` names a share just added to the live context `ctx`.
    if unsafe { set_virtiofs_owner(ctx, tag.as_ptr(), uid, gid) } < 0 {
        return Err(Error::agent(
            "set mount owner",
            format!("could not set the owner of '{}'", mount.source.display()),
        ));
    }
    Ok(())
}

/// Record, before a machine boots, the owners of layers an older engine
/// unpacked with their archived owners, which the per-VM uid cannot read
/// (see `smolvm_pack::extract::ensure_layer_owner_records`). Best effort: a
/// failure leaves the layers as they were and the launch proceeds.
fn repair_layer_owners_before_launch(cache_dir: &Path) {
    if let Err(error) = smolvm_pack::extract::ensure_layer_owner_records(cache_dir) {
        tracing::warn!(
            cache = %cache_dir.display(),
            %error,
            "could not record packed layer owners; files owned by other users stay unreadable to this machine"
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_volume_device_keeps_the_disk_durability_asked_for() {
        use crate::data::resources::{BlockIoEngine, DiskDurability};
        unsafe extern "C" fn disk2(
            _: u32,
            _: *const libc::c_char,
            _: *const libc::c_char,
            _: u32,
            _: bool,
        ) -> i32 {
            -1
        }
        // Answers with the sync mode it was given.
        unsafe extern "C" fn disk4(
            _: u32,
            _: *const libc::c_char,
            _: *const libc::c_char,
            _: u32,
            _: bool,
            direct: bool,
            sync_mode: u32,
            _: u32,
        ) -> i32 {
            assert!(direct);
            sync_mode as i32
        }
        for (durability, sync_mode) in [
            (DiskDurability::Full, KRUN_SYNC_FULL),
            (DiskDurability::Deferred, KRUN_SYNC_RELAXED),
        ] {
            let disk = BlockDisk {
                ctx: 0,
                block_id: std::ptr::null(),
                disk_path: std::ptr::null(),
                disk_format: 0,
                read_only: false,
                direct: true,
            };
            // SAFETY: the stand-ins above never read the pointers.
            let given = unsafe {
                add_block_disk(disk, BlockIoEngine::Sync, durability, disk2, Some(disk4))
            };
            assert_eq!(given, sync_mode as i32);
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_pack_mountpoint_must_be_a_real_directory() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("pack");
        assert!(super::check_private_pack_mountpoint(&pack).is_ok());
        std::os::unix::fs::symlink(dir.path(), &pack).unwrap();
        assert!(super::check_private_pack_mountpoint(&pack).is_err());
        assert!(super::check_private_pack_mountpoint(dir.path()).is_ok());
    }

    /// A new overlay is made in a private directory and renamed over its
    /// name: a link the machine left there is replaced, never written through.
    #[cfg(unix)]
    #[test]
    fn a_new_overlay_replaces_a_link_at_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        let overlay = dir.path().join("storage.qcow2");
        std::os::unix::fs::symlink(&victim, &overlay).unwrap();
        let staged = super::OverlayStaging::new(&overlay).unwrap();
        std::fs::write(staged.path(), b"qcow2").unwrap();
        staged.publish().unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");
        assert!(std::fs::symlink_metadata(&overlay).unwrap().is_file());
        assert_eq!(std::fs::read(&overlay).unwrap(), b"qcow2");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().into_string().unwrap())
            .filter(|n| n.starts_with(".overlay-"))
            .collect();
        assert!(left.is_empty(), "staging left behind: {left:?}");
    }

    /// A VM-mode pack has no image layers, so launching its machines must not
    /// treat the empty `layers/` as evicted and re-extract the pack (#1454).
    #[test]
    fn layerless_packs_skip_the_launch_self_heal() {
        let dir = tempfile::tempdir().unwrap();
        let pack = dir.path().join("vm.smolmachine");
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://saved".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        smolvm_pack::packer::Packer::new(manifest)
            .pack_artifact_with_identity(&pack)
            .unwrap();
        assert!(!super::pack_has_image_layers(&pack));
        // An unreadable pack keeps the best-effort self-heal.
        assert!(super::pack_has_image_layers(
            &dir.path().join("missing.smolmachine")
        ));
    }

    use super::*;
    use std::fs;

    // The pod bridge runs no egress policy, so one would be ignored silently.
    #[test]
    fn a_pod_network_refuses_an_egress_policy_it_cannot_enforce() {
        let open = VmResources {
            network: true,
            ..VmResources::default()
        };
        assert!(refuse_policy_on_pod_network(&open, None, true).is_ok());
        let deny = VmResources {
            egress_rules: vec![smolvm_protocol::EgressRule {
                transport: None,
                cidr: Some("10.0.0.0/8".into()),
                ports: None,
                action: smolvm_protocol::RuleAction::Deny,
            }],
            ..open.clone()
        };
        let allow = VmResources {
            allowed_cidrs: Some(vec!["192.0.2.0/24".into()]),
            ..open.clone()
        };
        let private = VmResources {
            block_private: Some(vec![]),
            ..open.clone()
        };
        for resources in [&deny, &allow, &private] {
            assert!(refuse_policy_on_pod_network(resources, None, true).is_err());
            assert!(refuse_policy_on_pod_network(resources, None, false).is_ok());
        }
        let hosts = ["example.com".to_string()];
        assert!(refuse_policy_on_pod_network(&open, Some(&hosts), true).is_err());
    }

    #[test]
    fn an_empty_allow_host_list_selects_the_backend_that_enforces_it() {
        let resources = VmResources {
            network: true,
            ..VmResources::default()
        };
        for hosts in [vec![], vec!["example.com".to_string()]] {
            assert_eq!(
                select_network_plan(&resources, Some(&hosts), 0, false).backend,
                crate::network::EffectiveNetworkBackend::VirtioNet
            );
        }
    }

    #[test]
    fn external_interceptor_requires_an_exclusive_host_binding() {
        let endpoint = smolvm_protocol::InterceptEndpoint {
            addr: "127.0.0.1:1234".parse().unwrap(),
            token: [1; 32],
        };
        let resources = VmResources::default();
        assert!(validate_external_interceptor(&endpoint, &resources, false, false).is_ok());
        assert_eq!(
            select_network_plan(&resources, None, 0, true).backend,
            crate::network::EffectiveNetworkBackend::VirtioNet
        );
        for addr in ["0.0.0.0:1234", "192.0.2.1:1234", "127.0.0.1:0"] {
            assert!(validate_external_interceptor(
                &smolvm_protocol::InterceptEndpoint {
                    addr: addr.parse().unwrap(),
                    ..endpoint
                },
                &resources,
                false,
                false,
            )
            .is_err());
        }
        assert!(validate_external_interceptor(
            &smolvm_protocol::InterceptEndpoint {
                token: [0; 32],
                ..endpoint
            },
            &resources,
            false,
            false,
        )
        .is_err());
        assert!(validate_external_interceptor(&endpoint, &resources, true, false).is_err());
        assert!(validate_external_interceptor(&endpoint, &resources, false, true).is_err());
        assert!(validate_external_interceptor(
            &endpoint,
            &VmResources {
                network_backend: Some(crate::network::NetworkBackend::Tsi),
                ..resources.clone()
            },
            false,
            false
        )
        .is_err());
        assert!(validate_external_interceptor(
            &endpoint,
            &VmResources {
                network_name: Some("shared".into()),
                ..resources
            },
            false,
            false
        )
        .is_err());
    }

    #[test]
    fn async_block_errors_distinguish_old_library_from_host_support() {
        use crate::data::resources::BlockIoEngine;

        assert!(
            block_io_error("storage", BlockIoEngine::Async, KRUN_ADD_DISK4_MISSING)
                .contains("newer bundled libkrun")
        );
        assert!(
            block_io_error("storage", BlockIoEngine::Async, -libc::EPERM)
                .contains("use --block-io sync")
        );
    }

    #[test]
    fn idle_reclaim_includes_leaf_branches_but_not_future_sources() {
        assert!(idle_reclaim_role(false, false).can_reclaim());
        assert!(idle_reclaim_role(false, true).can_reclaim());
        assert!(!idle_reclaim_role(true, false).can_reclaim());
        assert!(!idle_reclaim_role(true, true).can_reclaim());
    }

    #[test]
    fn idle_reclaim_rss_growth_rearms_after_a_low_cpu_refill() {
        let baseline = 200 * 1024 * 1024;
        assert!(idle_reclaim_rss_refilled(
            Some(baseline),
            Some(baseline + IDLE_RECLAIM_RSS_REARM_GROWTH)
        ));
        assert!(!idle_reclaim_rss_refilled(
            Some(baseline),
            Some(baseline + IDLE_RECLAIM_RSS_REARM_GROWTH - 1)
        ));
        assert!(!idle_reclaim_rss_refilled(None, Some(u64::MAX)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cuda_ring_tmpfs_path_is_stable_and_scoped_to_full_runtime_path() {
        let first = cuda_ring_tmpfs_path(Path::new("/tmp/home-a/vms/deadbeef"));
        assert_eq!(
            first,
            cuda_ring_tmpfs_path(Path::new("/tmp/home-a/vms/deadbeef"))
        );
        assert_ne!(
            first,
            cuda_ring_tmpfs_path(Path::new("/tmp/home-b/vms/deadbeef"))
        );
        assert_eq!(first.parent(), Some(Path::new("/dev/shm")));
    }

    /// The guest fills its ring share as it likes, so the share has to be a
    /// filesystem with a limit of its own rather than a directory of the
    /// host's `/dev/shm`.
    #[cfg(target_os = "linux")]
    #[test]
    fn cuda_ring_is_a_tmpfs_with_a_limit_of_its_own() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let ring = CudaRing::prepare(tmp.path(), 3).unwrap();
        // A host that lets this user mount nothing.
        let Some(daemon_path) = ring.daemon_path.clone() else {
            eprintln!("skipping cuda_ring_is_a_tmpfs_with_a_limit_of_its_own: no tmpfs");
            assert!(ring.guest_mount().read_only);
            return;
        };
        assert!(!ring.guest_mount().read_only);
        assert!(ring.share.symlink_metadata().unwrap().is_dir());
        assert_ne!(
            ring.share.metadata().unwrap().dev(),
            fs::metadata("/dev/shm").unwrap().dev()
        );

        let share = CString::new(ring.share.as_os_str().as_bytes()).unwrap();
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::statfs(share.as_ptr(), &mut stat) }, 0);
        assert_eq!(
            stat.f_blocks as u64 * stat.f_bsize as u64,
            CUDA_RING_TMPFS_BYTES
        );
        assert_eq!(stat.f_files as u64, CUDA_RING_TMPFS_INODES);

        // What the guest writes is what the daemon opens, and it goes with
        // the ring.
        fs::write(ring.share.join("ring-1.bin"), b"ring").unwrap();
        assert_eq!(fs::read(daemon_path.join("ring-1.bin")).unwrap(), b"ring");
        drop(ring);
        assert!(!daemon_path.exists());
    }

    /// Past the device budget there is no ring device at all.
    #[test]
    fn cuda_ring_stays_within_the_device_budget() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(CudaRing::prepare(tmp.path(), 4).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_directory_cleanup_removes_directory_but_refuses_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let owned = tmp.path().join("owned");
        fs::create_dir(&owned).unwrap();
        fs::write(owned.join("state"), b"test").unwrap();
        remove_owned_directory(&owned).unwrap();
        assert!(!owned.exists());

        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        let error = remove_owned_directory(&link).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(target.is_dir());
        assert!(link.symlink_metadata().is_ok());
    }

    /// Build a machine `pack` dir plus a `.pack-shared` pointer in its parent that
    /// names `shared`, mirroring what create writes when the pack lands in the
    /// node's content-addressed store. Returns the layers cache dir to pass to
    /// [`LaunchFeatures::with_packed_layers`].
    fn machine_with_pointer(root: &Path, shared: &Path) -> PathBuf {
        // a pointer is followed only to an extraction under the shared root
        let shared_root = shared.parent().unwrap().to_path_buf();
        super::super::manager::TEST_SHARED_PACK_ROOT.with(|r| *r.borrow_mut() = Some(shared_root));
        let layers_cache_dir = root.join("vm").join("pack");
        fs::create_dir_all(&layers_cache_dir).unwrap();
        let pointer = super::super::shared_pack_pointer_path(&layers_cache_dir);
        fs::write(&pointer, shared.to_string_lossy().as_bytes()).unwrap();
        layers_cache_dir
    }

    /// A file at the pointer's name that smolvm did not keep there (here a
    /// link, which the machine's user could leave as easily as a file of its
    /// own) is replaced by a pointer to the machine's own pack, whatever it
    /// named. smolvm's own pointer and a machine without one are left alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pointer_smolvm_did_not_keep_is_published_again_from_the_machines_pack() {
        use smolvm_pack::{format::PackManifest, packer::Packer};

        let tmp = tempfile::tempdir().unwrap();
        let artifact = tmp.path().join("own.smolmachine");
        let manifest = PackManifest::new(
            "vm://source".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        Packer::new(manifest).pack_artifact(&artifact).unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&artifact).unwrap();
        let shared_root = tmp.path().join("_shared");
        let other = shared_root.join("0ddba11a");
        fs::create_dir_all(&other).unwrap();
        let other = other.canonicalize().unwrap();
        let cache = machine_with_pointer(tmp.path(), &other);
        let pointer = super::super::shared_pack_pointer_path(&cache);

        // smolvm's own pointer stays, wherever it points
        reclaim_shared_pack_pointer(&cache, &artifact);
        assert_eq!(
            super::super::read_shared_pack_pointer(&cache),
            Some(other.clone())
        );

        // no pointer: a machine with a private extraction keeps it
        fs::remove_file(&pointer).unwrap();
        reclaim_shared_pack_pointer(&cache, &artifact);
        assert!(fs::symlink_metadata(&pointer).is_err());

        let planted = tmp.path().join("planted");
        fs::write(&planted, other.to_string_lossy().as_bytes()).unwrap();
        std::os::unix::fs::symlink(&planted, &pointer).unwrap();
        assert_eq!(super::super::read_shared_pack_pointer(&cache), None);
        reclaim_shared_pack_pointer(&cache, &artifact);
        let own = smolvm_pack::extract::shared_pack_dir(&shared_root, footer.checksum);
        assert_eq!(
            super::super::read_shared_pack_pointer(&cache),
            Some(own.canonicalize().unwrap())
        );
        assert!(fs::symlink_metadata(&pointer).unwrap().is_file());
    }

    // A VM-mode pack still needs its extracted disks, but no layer filesystem:
    // attaching the empty share can exhaust x86_64 virtio IRQs when the machine
    // also has host volumes. Check both shared and per-machine extraction paths.
    #[test]
    fn vm_mode_pack_does_not_attach_an_empty_layer_device() {
        use smolvm_pack::{format::PackManifest, packer::Packer};

        let tmp = tempfile::tempdir().unwrap();
        let artifact = tmp.path().join("vm.smolmachine");
        let mut manifest = PackManifest::new(
            "vm://source".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        manifest.mode = smolvm_pack::format::PackMode::Vm;
        Packer::new(manifest).pack_artifact(&artifact).unwrap();
        let artifact_path = artifact.to_str().unwrap();

        let shared = tmp.path().join("_shared").join("0000c0de");
        fs::create_dir_all(shared.join("layers")).unwrap();
        let cache = machine_with_pointer(tmp.path(), &shared);
        let features = LaunchFeatures::default()
            .with_packed_layers(&cache, Some(artifact_path))
            .unwrap();
        assert!(features.packed_layers_dir.is_none());
        assert!(features.pack_idmap_source.is_none());

        let private = tmp.path().join("private");
        let features = LaunchFeatures::default()
            .with_packed_layers(&private, Some(artifact_path))
            .unwrap();
        assert!(smolvm_pack::extract::is_extracted(&private));
        assert!(features.packed_layers_dir.is_none());
        // Repeated starts should not re-extract a perfectly valid pack that
        // intentionally has no image layers.
        let features = LaunchFeatures::default()
            .with_packed_layers(&private, Some(artifact_path))
            .unwrap();
        assert!(features.packed_layers_dir.is_none());

        // Once a machine has extracted its VM-mode disks, it must keep booting
        // even if the original artifact is no longer available.
        fs::remove_file(&artifact).unwrap();
        for cache in [&private, &cache] {
            let features = LaunchFeatures::default()
                .with_packed_layers_with_mode(cache, Some(artifact_path), true)
                .unwrap();
            assert!(features.packed_layers_dir.is_none());
            assert!(features.pack_idmap_source.is_none());
        }
        // VM-mode disks were seeded into the machine at create time. Their
        // original extraction cache can be evicted independently of the VM.
        let evicted = tmp.path().join("evicted-pack-cache");
        let features = LaunchFeatures::default()
            .with_packed_layers_with_mode(&evicted, Some(artifact_path), true)
            .unwrap();
        assert!(features.packed_layers_dir.is_none());
        assert!(!evicted.exists());

        // An image-mode record with missing layers still needs its sidecar for
        // repair; never silently boot it without those layers.
        let missing = tmp.path().join("missing-layers");
        fs::create_dir_all(&missing).unwrap();
        smolvm_pack::extract::mark_extracted(&missing).unwrap();
        assert!(LaunchFeatures::default()
            .with_packed_layers_with_mode(&missing, Some(artifact_path), false)
            .is_err());
    }

    // The machine's user owns its data directory, so it can put the private
    // extraction's `layers` aside and leave a link at the name. Booting over
    // it would grant the VMM (Landlock) and share with the guest whatever host
    // directory the link names: the start re-extracts the pack instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_left_at_the_layers_directory_is_re_extracted_not_booted_over() {
        use smolvm_pack::{assets::AssetCollector, format::PackManifest, packer::Packer};

        let tmp = tempfile::tempdir().unwrap();
        let mut layer = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        layer
            .append_data(&mut header, "hello", &b"world"[..])
            .unwrap();
        let mut collector = AssetCollector::new(tmp.path().join("staging")).unwrap();
        collector
            .add_layer("sha256:abc123def456", &layer.into_inner().unwrap())
            .unwrap();
        let artifact = tmp.path().join("image.smolmachine");
        let manifest = PackManifest::new(
            "test:latest".into(),
            "sha256:test".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        Packer::new(manifest)
            .with_assets(collector)
            .pack_artifact(&artifact)
            .unwrap();
        let artifact_path = artifact.to_str().unwrap();

        let cache = tmp.path().join("vm").join("pack");
        let layers = cache.join("layers");
        let features = LaunchFeatures::default()
            .with_packed_layers(&cache, Some(artifact_path))
            .unwrap();
        assert_eq!(
            features.packed_layers_dir.as_deref(),
            Some(layers.as_path())
        );

        // A host directory the machine was never given, shaped enough like a
        // layer cache (a subdirectory) to pass for one when listed by name.
        let host = tmp.path().join("host");
        fs::create_dir_all(host.join("archive")).unwrap();
        fs::write(host.join("customers.csv"), b"host file").unwrap();
        fs::rename(&layers, cache.join("layers.real")).unwrap();
        std::os::unix::fs::symlink(&host, &layers).unwrap();
        assert!(smolvm_pack::extract::is_extracted(&cache));

        let features = LaunchFeatures::default()
            .with_packed_layers(&cache, Some(artifact_path))
            .unwrap();
        assert_eq!(
            features.packed_layers_dir.as_deref(),
            Some(layers.as_path())
        );
        assert!(fs::symlink_metadata(&layers).unwrap().is_dir());
        assert!(smolvm_pack::extract::cached_layers_usable(&cache));
        // Nothing was extracted, changed or removed through the link.
        assert_eq!(fs::read(host.join("customers.csv")).unwrap(), b"host file");
        assert!(fs::read_dir(host.join("archive")).unwrap().next().is_none());
        assert_eq!(fs::read_dir(&host).unwrap().count(), 2);
    }

    // Regression: the shared-store branch must present the `layers/` SUBDIR of the
    // shared copy as the idmap source, not the store root. Carrying the root let
    // the guest name-sort `agent-rootfs/` + `layers/` and mis-stack the agent
    // rootfs as an image layer, surfacing pack internals (`<digest>/`, `.tar`,
    // `layer-order`) at the container `/`.
    #[test]
    fn shared_pack_idmap_source_targets_layers_subdir() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("_shared").join("ea92da8f");
        fs::create_dir_all(shared.join("layers").join("25f1d6b1951a")).unwrap();
        fs::create_dir_all(shared.join("agent-rootfs")).unwrap();
        let shared = shared.canonicalize().unwrap();
        let layers_cache_dir = machine_with_pointer(tmp.path(), &shared);

        let features = LaunchFeatures::default()
            .with_packed_layers(&layers_cache_dir, Some("dummy.smolmachine"))
            .unwrap();

        // The guest mounts the per-machine `pack` mountpoint...
        assert_eq!(
            features.packed_layers_dir.as_deref(),
            Some(layers_cache_dir.as_path())
        );
        // ...backed by the shared copy's `layers/` subdir — NOT the store root.
        assert_eq!(
            features.pack_idmap_source.as_deref(),
            Some(shared.join("layers").as_path())
        );
    }

    // A shared copy with no `layers/` subdir (hypothetical/legacy layout) falls
    // back to the store root so boot still has a valid idmap source rather than
    // pointing at a path that doesn't exist (internal_boot fails closed on a
    // missing source).
    #[test]
    fn shared_pack_idmap_falls_back_to_root_without_layers_subdir() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("_shared").join("deadbeef");
        fs::create_dir_all(&shared).unwrap();
        let shared = shared.canonicalize().unwrap();
        let layers_cache_dir = machine_with_pointer(tmp.path(), &shared);

        let features = LaunchFeatures::default()
            .with_packed_layers(&layers_cache_dir, Some("dummy.smolmachine"))
            .unwrap();

        assert_eq!(
            features.pack_idmap_source.as_deref(),
            Some(shared.as_path())
        );
    }

    // No pointer + no source bundle: this is not the shared-store path, so the
    // function must not invent an idmap source. (A bare VM with no packed layers.)
    #[test]
    fn no_source_smolmachine_leaves_idmap_unset() {
        let tmp = tempfile::tempdir().unwrap();
        let layers_cache_dir = tmp.path().join("vm").join("pack");
        fs::create_dir_all(&layers_cache_dir).unwrap();

        let features = LaunchFeatures::default()
            .with_packed_layers(&layers_cache_dir, None)
            .unwrap();

        assert!(features.pack_idmap_source.is_none());
        assert!(features.packed_layers_dir.is_none());
    }
}

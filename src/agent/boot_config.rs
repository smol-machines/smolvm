//! Boot configuration for subprocess-based VM launch.
//!
//! On macOS, `fork()` in a multi-threaded process (e.g., the tokio-based API
//! server) creates unstable children because Apple frameworks like
//! Hypervisor.framework detect the forked state and abort. To avoid this,
//! the server spawns a fresh single-threaded `smolvm _boot-vm` subprocess
//! that safely runs `krun_start_enter`.
//!
//! This module defines the serializable config passed to that subprocess.

use crate::data::disk::DiskFormat;
use crate::data::network::PortMapping;
use crate::data::resources::VmResources;
use crate::data::storage::HostMount;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Environment variable carrying the SHA-256 of the boot config the launcher
/// wrote. The config sits in the machine's directory, which the VM's uid
/// owns, so that uid can rename another file over it before the boot helper,
/// still root, reads it; the digest lets the helper refuse what it did not
/// get from the launcher.
pub const BOOT_CONFIG_SHA256_ENV: &str = "SMOLVM_BOOT_CONFIG_SHA256";

/// Hex SHA-256 of a boot config's bytes, as [`BOOT_CONFIG_SHA256_ENV`] carries it.
pub fn boot_config_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// Read the boot config at `path` without following a link to it, and only
/// a regular file of a sane size, so a name swapped for a FIFO or a device
/// cannot stall or exhaust the reader.
pub fn read_boot_config_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "boot config is not a regular file of bounded size",
        ));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Configuration for the `_boot-vm` subprocess.
///
/// Written to a temp file by the parent and read by the child.
#[derive(Debug, Serialize, Deserialize)]
pub struct BootConfig {
    /// Durable launch ownership, required by `_boot-vm-owned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_ticket: Option<crate::db::launch_admission::BootTicket>,
    /// Path to the agent rootfs directory.
    pub rootfs_path: PathBuf,
    /// Path to the storage disk file.
    pub storage_disk_path: PathBuf,
    /// Path to the overlay disk file.
    pub overlay_disk_path: PathBuf,
    /// The block device that is the machine's storage disk, for a machine
    /// that keeps it on a volume. The file at `storage_disk_path` is then not
    /// attached; the path still says which directory is the machine's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_device: Option<PathBuf>,
    /// Path to the vsock Unix socket.
    pub vsock_socket: PathBuf,
    /// Optional path to console log file.
    pub console_log: Option<PathBuf>,
    /// Path to write startup errors.
    pub startup_error_log: PathBuf,
    /// Storage disk size in GiB.
    pub storage_size_gb: u64,
    /// Overlay disk size in GiB.
    pub overlay_size_gb: u64,
    /// Host directory mounts.
    pub mounts: Vec<HostMount>,
    /// Port mappings.
    pub ports: Vec<PortMapping>,
    /// VM resources (CPU, memory, network, disk sizes).
    pub resources: VmResources,
    /// Path to the host-side Unix socket for SSH agent forwarding.
    /// When set, a vsock port is registered so the guest can reach the host's SSH agent.
    #[serde(default)]
    pub ssh_agent_socket: Option<PathBuf>,
    /// Enable CUDA-over-vsock: smolvm starts a host CUDA server and remotes the
    /// guest's CUDA Driver-API calls to the host GPU.
    #[serde(default)]
    pub cuda: bool,
    /// Expose the guest's Docker daemon socket to the host. When set, the boot
    /// subprocess registers a vsock port whose host end is a Unix socket in the
    /// VM data dir; the guest agent proxies it to `/var/run/docker.sock`.
    #[serde(default)]
    pub expose_docker: bool,
    /// Publish the TCP ports the guest listens on at the same host port on
    /// loopback (`--auto-ports`). Only the local CLI's launches set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_ports: Option<crate::data::network::AutoPorts>,
    /// User-published Unix-socket bridges (`--expose-socket` / `--mount-socket`),
    /// carried into the boot subprocess and applied by the launcher.
    #[serde(default)]
    pub published_sockets: Vec<crate::config::PublishedSocketConfig>,
    /// Enable waypipe Wayland forwarding. When set, the boot subprocess derives
    /// a `waypipe.sock` in the VM data dir and registers an outbound vsock port
    /// (guest connects out); the user runs a `waypipe client` on the host socket.
    #[serde(default)]
    pub waypipe: bool,
    /// Which `waypipe` binary the guest daemon runs: `None`/`"host"` shares the
    /// host binary, `"container"` uses the image's own, or an absolute host
    /// path. Ignored unless `waypipe` is set.
    #[serde(default)]
    pub waypipe_bin: Option<String>,
    /// Enable the raw X11 socket bridge. When set, the boot subprocess resolves
    /// the host X server socket from `$DISPLAY` and registers an outbound vsock
    /// port bridged straight to it (guest connects out).
    #[serde(default)]
    pub x11: bool,
    /// Hostnames for DNS filtering. When set, the host starts a DNS filter
    /// listener and the guest agent proxies DNS queries through it.
    #[serde(default)]
    pub dns_filter_hosts: Option<Vec<String>>,
    /// Pre-extracted OCI layers directory for .smolmachine-sourced machines.
    /// When `pack_idmap_source` is set, this is an empty per-VM mountpoint the
    /// boot subprocess idmap-binds the shared pack onto; otherwise it is the
    /// directory holding the extracted pack directly.
    #[serde(default)]
    pub packed_layers_dir: Option<PathBuf>,
    /// Root-owned shared pack directory (`_shared/<checksum>`) to present at
    /// `packed_layers_dir` via a per-VM idmapped bind mount that maps on-disk
    /// uid 0 -> the VM's dropped uid. Set only when per-VM uid isolation is
    /// active (Linux fleet); the mount lives in the boot subprocess's private
    /// mount namespace and is torn down automatically on exit. When `None`,
    /// `packed_layers_dir` is consumed as-is (no idmap mount).
    #[serde(default)]
    pub pack_idmap_source: Option<PathBuf>,
    /// DAX window for `packed_layers_dir`, chosen by the launcher: the window
    /// a restored guest booted with, or the fresh-boot size.
    #[serde(default = "crate::agent::virtiofs::legacy_packed_layers_dax_window")]
    pub packed_layers_dax_window: u64,
    /// Additional disk images to attach (path, read_only, format). The format
    /// lets the `pack --from-vm` exporter attach a source qcow2 disk read-only.
    #[serde(default)]
    pub extra_disks: Vec<(PathBuf, bool, DiskFormat)>,
    /// Kubernetes pod network namespace to attach the guest virtio-net NIC to.
    /// When set, the boot subprocess (while still privileged) opens a tap inside
    /// this netns and tc-redirects it against the CNI interface, then bridges the
    /// guest NIC L2 to it — so the pod carries its CNI-assigned IP. Requires the
    /// virtio-net backend. See `agent::pod_net`.
    #[serde(default)]
    pub pod_netns: Option<PathBuf>,
    /// Credential policy to enforce for this machine: the boot subprocess runs
    /// the interceptor beside the network stack and mounts the machine CA.
    #[serde(default)]
    pub credentials: Option<crate::credentials::CredentialLaunch>,
    /// Launch-scoped host interceptor; never copied to the machine record.
    #[serde(default)]
    pub external_interceptor: Option<smolvm_protocol::InterceptEndpoint>,
    /// A versioned per-flow decision is required for external interception.
    #[serde(default)]
    pub mediated_egress: bool,
    /// Host-only identity of a branch source's launch.
    #[serde(default)]
    pub mediated_parent_id: [u8; 16],
    /// File the workload's stdout and stderr are appended to. Set for named
    /// machines; the boot process listens for the guest's output while the
    /// machine runs.
    #[serde(default)]
    pub workload_log: Option<PathBuf>,
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[test]
    fn a_config_swapped_under_its_name_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("boot-config.json");
        std::fs::write(&path, br#"{"written":"by the launcher"}"#).unwrap();
        let expected = boot_config_digest(&read_boot_config_file(&path).unwrap());

        let forged = dir.path().join("forged");
        std::fs::write(&forged, br#"{"written":"by the VM uid"}"#).unwrap();
        std::fs::rename(&forged, &path).unwrap();
        assert_ne!(
            boot_config_digest(&read_boot_config_file(&path).unwrap()),
            expected
        );

        #[cfg(unix)]
        {
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
            assert!(read_boot_config_file(&path).is_err());
        }
    }
}

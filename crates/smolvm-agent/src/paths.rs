//! Centralized path constants and helpers for the smolvm agent.
//!
//! All filesystem paths used by the agent are defined here for consistency
//! and easy modification.

use std::path::PathBuf;

// =============================================================================
// Binary Paths
// =============================================================================

/// Path to crun OCI runtime binary.
pub const CRUN_PATH: &str = "/usr/bin/crun";

/// crun state root directory.
/// Stored on the persistent storage disk instead of `/run/crun` because
/// `/run` may not be writable under the overlayfs rootfs.
pub const CRUN_ROOT_DIR: &str = "/storage/containers/crun";

/// crun cgroup manager setting.
/// Set to "disabled" because libkrun mounts cgroup2 as read-only.
/// Without this, crun create/start hang trying to create container cgroups.
pub const CRUN_CGROUP_MANAGER: &str = "disabled";

// =============================================================================
// Mount Paths
// =============================================================================

/// Root directory for virtiofs mounts from the host.
// Keep internal staging outside `/mnt`: users commonly mount a host directory
// at `/mnt`, and bind-mounting it there must not hide the virtio-fs source that
// backs the bind itself.
pub const VIRTIOFS_MOUNT_ROOT: &str = smolvm_protocol::GUEST_SHARE_ROOT;

/// Root directory for the clones of host directories that map the directory's
/// owner to the workload user (see `mount_owner`). Internal staging like the
/// virtiofs root above, and outside `/mnt` for the same reason.
pub const IDMAPPED_MOUNT_ROOT: &str = "/run/smolvm/idmapped";

/// Guest path at which the shared workspace is exposed inside containers.
/// Used both when mounting /storage/workspace as the fallback workspace and
/// when checking whether a user-provided volume already claims this path.
pub const WORKSPACE_GUEST_PATH: &str = "/workspace";

/// Whether the machine was created without a workspace
/// ([`smolvm_protocol::guest_env::NO_WORKSPACE`]): then nothing of the storage
/// disk is bound or linked at [`WORKSPACE_GUEST_PATH`].
pub fn workspace_disabled() -> bool {
    std::env::var(smolvm_protocol::guest_env::NO_WORKSPACE).as_deref()
        == Ok(smolvm_protocol::guest_env::VALUE_ON)
}

// =============================================================================
// Storage Paths
// =============================================================================

/// Root directory for all persistent storage.
pub const STORAGE_ROOT: &str = "/storage";

/// Directory for overlay filesystems.
pub const OVERLAYS_DIR: &str = "/storage/overlays";

// =============================================================================
// Container Runtime Paths
// =============================================================================

/// Directory for the files that live while one crun call runs (exec pid and
/// process files, create and workload logs). A tmpfs is mounted over it once
/// the storage disk is up (`crun::mount_run_dir_tmpfs`), so nothing put here
/// reaches a disk.
pub const CONTAINERS_RUN_DIR: &str = "/storage/containers/run";

/// Directory for container logs.
pub const CONTAINERS_LOGS_DIR: &str = "/storage/containers/logs";

/// Directory for container exit code files.
pub const CONTAINERS_EXIT_DIR: &str = "/storage/containers/exit";

// =============================================================================
// Path Helper Functions
// =============================================================================

/// Get the overlay directory for a workload.
pub fn overlay_dir(workload_id: &str) -> PathBuf {
    PathBuf::from(OVERLAYS_DIR).join(workload_id)
}

/// Path to the file recording the main container ID for a persistent overlay.
/// Written when a detached container is started; read on every subsequent exec.
pub fn main_container_id_path(workload_id: &str) -> PathBuf {
    overlay_dir(workload_id).join("main_container_id")
}

/// Path to the file recording the user a persistent overlay's workload runs as,
/// so a keep-alive container established by a request that does not name it
/// (file access, an older host) still maps mounts for that user.
pub fn workload_user_path(workload_id: &str) -> PathBuf {
    overlay_dir(workload_id).join("workload_user")
}

/// A created, unstarted OCI container used only for temporary file access.
pub fn files_container_id_path(workload_id: &str) -> PathBuf {
    overlay_dir(workload_id).join("files_container_id")
}

// =============================================================================
// Filesystem Helpers
// =============================================================================

/// Check if a path is a mountpoint by reading /proc/mounts.
///
/// Returns true if the path appears as a mount destination in /proc/mounts.
#[cfg(target_os = "linux")]
pub fn is_mount_point(path: &std::path::Path) -> bool {
    std::fs::read_to_string("/proc/mounts").is_ok_and(|mounts| lists_mount_point(&mounts, path))
}

/// Whether a mount table in /proc/mounts form has a mount at `path`. The
/// kernel writes each mount point with no trailing slash and with space, tab,
/// newline and backslash as octal escapes, while a user's mount target can be
/// `/home/me/.config/` or `/home/me/my files`: compare decoded paths by
/// component, never as strings.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lists_mount_point(mounts: &str, path: &std::path::Path) -> bool {
    mounts.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .is_some_and(|field| std::path::Path::new(&crate::mount_owner::unescape(field)) == path)
    })
}

/// Stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn is_mount_point(_path: &std::path::Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_overlay_paths() {
        let wl = "workload-123";
        assert_eq!(
            overlay_dir(wl),
            PathBuf::from("/storage/overlays/workload-123")
        );
    }

    #[test]
    fn test_main_container_id_path() {
        assert_eq!(
            main_container_id_path("persistent-myvm"),
            PathBuf::from("/storage/overlays/persistent-myvm/main_container_id")
        );
    }

    #[test]
    fn a_mount_point_is_found_by_its_path_not_its_spelling() {
        let mounts = "virtiofs /run/smolvm/virtiofs/smolvm0 virtiofs rw 0 0\n\
                      virtiofs /home/ubuntu/.config virtiofs rw 0 0\n\
                      virtiofs /home/me/my\\040files virtiofs rw 0 0\n";
        let listed = |path: &str| lists_mount_point(mounts, std::path::Path::new(path));
        assert!(listed("/home/ubuntu/.config"));
        assert!(listed("/home/ubuntu/.config/"));
        assert!(listed("/home/ubuntu//.config"));
        assert!(listed("/home/me/my files"));
        assert!(listed("/home/me/my files/"));
        assert!(!listed("/home/me/my\\040files"));
        assert!(!listed("/home/ubuntu"));
        assert!(!listed("/home/ubuntu/.config/sub"));
        assert!(!listed("/home/ubuntu/.conf"));
    }

    #[test]
    fn virtiofs_staging_is_not_below_the_user_mount_tree() {
        let staging = std::path::Path::new(VIRTIOFS_MOUNT_ROOT);
        assert!(staging.starts_with("/run/smolvm"));
        assert!(!staging.starts_with("/mnt"));
    }

    #[test]
    fn owner_mapped_staging_is_not_below_the_user_mount_tree_or_another_staging_root() {
        let staging = std::path::Path::new(IDMAPPED_MOUNT_ROOT);
        assert!(staging.starts_with("/run/smolvm"));
        assert!(!staging.starts_with("/mnt"));
        assert!(!staging.starts_with(VIRTIOFS_MOUNT_ROOT));
    }
}

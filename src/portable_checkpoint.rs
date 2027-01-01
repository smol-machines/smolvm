//! Portable live-checkpoint compatibility and installation.
//!
//! A checkpoint file (`.checkpoint`) uses the ordinary pack container for files and disks,
//! plus a durable libkrun memory/device snapshot. The container can be copied
//! anywhere; live state is restored only under a versioned, fail-closed runtime
//! compatibility contract.

use crate::config::{RecordState, SmolvmConfig, VmRecord};
use crate::{Error, Result};
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::FormatDriverBuilder;
use sha2::{Digest, Sha256};
use smolvm_pack::assets::AssetCollector;
use smolvm_pack::format::{
    CheckpointAsset, CheckpointCpuContract, CheckpointDisk, CheckpointDiskFile,
    CheckpointHostImage, CheckpointNetwork, CheckpointPackedLayers, CheckpointPort,
    CheckpointWorkload, PackManifest, PackMode, PortableCheckpointManifest,
};
use smolvm_pack::packer::Packer;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Current portable-checkpoint metadata version.
pub const FORMAT_VERSION: u32 = 4;
/// Format version of a checkpoint file that carries its history (a packed
/// checkpoint store, see `CheckpointLayout::Chunked`). Distinct from
/// [`FORMAT_VERSION`] so runtimes that predate history refuse such files with
/// a version message instead of failing on missing assets.
pub const HISTORY_FORMAT_VERSION: u32 = 5;
/// Format version of a `Chunked` file that holds only the objects its base
/// lacks. Runtimes that cannot complete one from its base refuse it by version.
pub const DELTA_FORMAT_VERSION: u32 = 6;
/// libkrun VM/vCPU/device-state compatibility identifier.
pub const RUNTIME_ABI: &str = "libkrun-portable-snapshot-v1";
/// Tagged ARM KVM state requires a reader that understands `SMVCKVM1`.
/// Older engines reject this identifier before creating a machine.
const KVM_ARM_RUNTIME_ABI: &str = "libkrun-portable-snapshot-arm-kvm-v1";
/// Device topology supported by the initial portable checkpoint profile.
pub const DEVICE_PROFILE: &str = "smolvm-basic-v1";
/// The basic profile plus one read-only virtio-fs device serving a pack's image
/// layers. Distinct so a runtime that cannot re-attach the pack refuses the
/// checkpoint instead of resuming into a device layout it does not reproduce.
pub const DEVICE_PROFILE_PACKED_LAYERS: &str = "smolvm-packed-layers-v1";
/// Same image device, with its exact archive carried inside the checkpoint.
/// Older runtimes must reject this profile instead of trying a registry pull.
pub const DEVICE_PROFILE_IMAGE_ARCHIVE: &str = "smolvm-image-archive-v1";
/// Ownership-aware variants make older readers refuse rather than discard
/// per-mount ownership settings and resume with different file access.
pub const DEVICE_PROFILE_MOUNT_OWNERSHIP: &str = "smolvm-basic-mount-ownership-v1";
/// Ownership-aware mounts alongside a packed image layer device.
pub const DEVICE_PROFILE_PACKED_MOUNT_OWNERSHIP: &str = "smolvm-packed-layers-mount-ownership-v1";
/// Ownership-aware mounts alongside a carried image archive device.
pub const DEVICE_PROFILE_ARCHIVE_MOUNT_OWNERSHIP: &str = "smolvm-image-archive-mount-ownership-v1";
/// A guest with buckets or account filesystems mounted, whatever its image
/// layers and mount ownership: a reader of this profile knows all of the above.
/// Older ones refuse it instead of forgetting the mounts, which would leave the
/// restored machine starting without them later.
pub const DEVICE_PROFILE_REMOTE_VOLUMES: &str = "smolvm-remote-volumes-v1";
/// Device profiles understood by this reader; this does not reserve capacity
/// or waive the CPU, runtime ABI, archive, and device checks during restore.
pub const SUPPORTED_DEVICE_PROFILES: &[&str] = &[
    DEVICE_PROFILE,
    DEVICE_PROFILE_PACKED_LAYERS,
    DEVICE_PROFILE_IMAGE_ARCHIVE,
    DEVICE_PROFILE_MOUNT_OWNERSHIP,
    DEVICE_PROFILE_PACKED_MOUNT_OWNERSHIP,
    DEVICE_PROFILE_ARCHIVE_MOUNT_OWNERSHIP,
    DEVICE_PROFILE_REMOTE_VOLUMES,
];
const IMAGE_ARCHIVE_ASSET: &str = "checkpoint/image-archive.tar";
const FIXED_MEMORY_OVERHEAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// How far above the end of RAM a virtio-gpu window may start: past the 32-bit
/// gap and the shared windows placed before it.
const GPU_WINDOW_PLACEMENT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Directory inside an extracted artifact containing live state.
pub const ASSET_DIR: &str = "checkpoint";

pub(crate) const INSTALLED_DIR: &str = "portable-checkpoint";
const PENDING_MARKER: &str = "pending";
const RETAINED_MEMORY_BACKING: &str = ".portable-checkpoint-memory.bin";
pub(crate) const READONLY_INPUT_DIR: &str = ".restore-input";
const READONLY_INPUT_MARKER: &str = "readonly-memory";
/// Marker in a read-only RAM input whose bytes were still being written back
/// when it was installed; it names the boot that installed it.
#[cfg(target_os = "linux")]
const UNSYNCED_INPUT_MARKER: &str = "unsynced";
/// Suffix of the file beside a paused machine's data directory that records
/// its disk chains' identity once it has stopped.
const PAUSED_DISKS_SUFFIX: &str = ".paused-disks";
/// Suffix of the directory beside a paused machine's data directory that pins
/// the backing layers its pause artifact references instead of carrying.
const PAUSED_LAYERS_SUFFIX: &str = ".paused-layers";
/// Suffix of the directory beside a paused machine's data directory that
/// keeps its pause's resume inputs unpacked, so a resume on this host need
/// not decode them from the artifact.
const PAUSED_RESUME_SUFFIX: &str = ".paused-resume";
const PAUSE_ARTIFACT_SUFFIX: &str = ".pause";
/// The record in that directory naming the artifact its inputs belong to.
const PAUSED_RESUME_RECORD: &str = "artifact";
/// Free disk a pause leaves untouched beyond its RAM size when it keeps its
/// resume inputs: below that, the node's disk matters more than a fast resume.
#[cfg(target_os = "linux")]
const KEPT_RESUME_DISK_RESERVE: u64 = 32 << 30;

/// Marks the directory an off-host export of a paused machine builds in,
/// beside its data directory: `.<data dir>.export-<random>`.
const PAUSED_EXPORT_INFIX: &str = ".export-";
/// The pinned layers' index inside that directory.
const PAUSED_LAYERS_INDEX: &str = "layers";
/// Service-owned tmpfs directory where a resume stages its checkpoint, so the
/// RAM image it hands the VMM is never written to disk.
#[cfg(target_os = "linux")]
const RESTORE_TMPFS_ROOT: &str = "/dev/shm/smolvm-restore";

/// [`RESTORE_TMPFS_ROOT`], created if needed, when it is usable: the service
/// runs as root, `/dev/shm` is tmpfs, and the directory is root-owned mode
/// 0700. `SMOLVM_RESTORE_TMPFS=0` disables it.
#[cfg(target_os = "linux")]
fn restore_tmpfs_root() -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    if std::env::var_os("SMOLVM_RESTORE_TMPFS").is_some_and(|value| value == "0")
        || unsafe { libc::geteuid() } != 0
    {
        return None;
    }
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/dev/shm".as_ptr(), &mut stat) } != 0 || !is_tmpfs(&stat) {
        return None;
    }
    let root = PathBuf::from(RESTORE_TMPFS_ROOT);
    match std::fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    restore_tmpfs_root_is_trusted(&root).then_some(root)
}

#[cfg(target_os = "linux")]
fn restore_tmpfs_root_is_trusted(root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(root).is_ok_and(|metadata| {
        metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o777 == 0o700
    })
}

/// Bytes free in the filesystem holding `path`.
#[cfg(target_os = "linux")]
fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(path.as_ptr(), &mut stat) } == 0)
        .then(|| stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// Where a machine's read-only restore RAM input may live: its data directory,
/// or the restore tmpfs when the checkpoint was staged there.
fn readonly_input_dirs(vm_dir: &Path) -> Vec<PathBuf> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut dirs = vec![vm_dir.join(READONLY_INPUT_DIR)];
    #[cfg(target_os = "linux")]
    if let Some(name) = vm_dir.file_name() {
        let mut tmpfs_name = name.to_os_string();
        tmpfs_name.push(READONLY_INPUT_DIR);
        dirs.push(Path::new(RESTORE_TMPFS_ROOT).join(tmpfs_name));
    }
    dirs
}

/// Where the RAM image a machine was resumed from keeps a name while the
/// machine runs. Its boot removes the name the boot read it by; the VMM maps
/// the file for as long as it lives, so the name costs nothing, and the next
/// pause needs the file: it writes only what the machine has changed since,
/// over a copy of this image that shares its blocks.
const RESUMED_BASE_DIR: &str = ".resumed-base";

/// Give the image `vm_dir`'s machine has just been resumed from its name for
/// the next pause. Best-effort: without it the next pause writes all of RAM.
#[cfg(target_os = "linux")]
fn keep_resumed_base(vm_dir: &Path) {
    let dir = vm_dir.join(RESUMED_BASE_DIR);
    remove_resumed_base(vm_dir);
    let kept = readonly_input_dirs(vm_dir).into_iter().find_map(|input| {
        let source = input.join("memory.bin");
        std::fs::symlink_metadata(&source).ok()?;
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).ok()?;
        // Another name for the same file; on another filesystem there is none.
        std::fs::hard_link(&source, dir.join("memory.bin")).ok()
    });
    if kept.is_none() {
        remove_resumed_base(vm_dir);
    }
}

#[cfg(not(target_os = "linux"))]
fn keep_resumed_base(_vm_dir: &Path) {}

/// Whether a copy of `base` made in `dir` shares its blocks (a reflink).
/// Where it cannot, laying the changes over a copy means writing the whole
/// image again to save writing the whole image: the pause then asks for all
/// of RAM, as a first pause does.
#[cfg(target_os = "linux")]
///
/// One block is tried, not the file: sharing a whole image costs time for
/// every extent it has, and an image that has had scattered changes laid
/// over it has hundreds of thousands (the whole-file probe took 1 to 3 s of
/// each pause of such a machine).
#[cfg(target_os = "linux")]
fn shares_blocks(base: &std::fs::File, dir: &Path) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    const FICLONERANGE: libc::c_ulong = 0x4020_940d;
    #[repr(C)]
    struct CloneRange {
        src_fd: i64,
        src_offset: u64,
        src_length: u64,
        dest_offset: u64,
    }
    let (Ok(probe), Ok(metadata)) = (tempfile::tempfile_in(dir), base.metadata()) else {
        return false;
    };
    // A range must end on a block boundary or at the end of the file, which
    // a length of zero means.
    let block = metadata.blksize();
    let range = CloneRange {
        src_fd: base.as_raw_fd() as i64,
        src_offset: 0,
        src_length: if metadata.len() >= block { block } else { 0 },
        dest_offset: 0,
    };
    // SAFETY: both descriptors are live regular files held by this scope, and
    // `range` is the structure the request reads.
    unsafe { libc::ioctl(probe.as_raw_fd(), FICLONERANGE as _, &range) == 0 }
}

/// Forget the image `vm_dir`'s machine was resumed from. A machine about to
/// launch must: the RAM laid over that image is gone, and the launch hands the
/// machine's directory to the machine's uid, which would take the image (a
/// checkpoint's, that every restore of it shares) away from the next restore.
pub(crate) fn remove_resumed_base(vm_dir: &Path) {
    // By name: a link left at it is unlinked, never followed.
    let _ = std::fs::remove_dir_all(vm_dir.join(RESUMED_BASE_DIR));
}

/// The image `vm_dir`'s machine was resumed from, with its device and inode,
/// when it still has its name and is a file only this service's own user (or
/// root) could have written. The runtime is asked for the changes since the
/// file with that identity; if the machine's RAM is not layered over exactly
/// that file it answers with all of RAM instead, so a file put here by
/// anything else can cost time and never correctness.
#[cfg(target_os = "linux")]
fn open_resumed_base(vm_dir: &Path) -> Option<(std::fs::File, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let held = pin_last(&vm_dir.join(RESUMED_BASE_DIR)).ok()?;
    let file = held.open_file("memory.bin", false).ok()?;
    let metadata = file.metadata().ok()?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    (metadata.is_file()
        && (metadata.uid() == 0 || metadata.uid() == euid)
        && metadata.mode() & 0o022 == 0)
        .then(|| (file, metadata.dev(), metadata.ino()))
}

fn remove_readonly_input(vm_dir: &Path) -> std::io::Result<()> {
    for dir in readonly_input_dirs(vm_dir) {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if staged_by_root_only(&dir, &error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Only root stages restore input on the shared tmpfs, and that directory is
/// root-owned mode 0700. Another user cannot look inside it, and none of their
/// machines' input can be there, so a denied lookup means there is nothing to
/// remove rather than a failed resume.
#[cfg(target_os = "linux")]
fn staged_by_root_only(dir: &Path, error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::PermissionDenied
        && dir.starts_with(RESTORE_TMPFS_ROOT)
        && unsafe { libc::geteuid() } != 0
}

#[cfg(not(target_os = "linux"))]
fn staged_by_root_only(_dir: &Path, _error: &std::io::Error) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn readonly_restore_supported(own_input: bool) -> bool {
    if !(crate::process::vm_uid_drop_active() || own_input)
        || std::env::var_os("SMOLVM_DISABLE_READONLY_RESTORE").is_some()
    {
        return false;
    }
    crate::agent::find_lib_dir()
        .and_then(|dir| {
            // The same runtime discovery used by the launcher; old libraries retain
            // the ordinary private-copy installation path.
            unsafe { crate::agent::KrunFunctions::load(&dir) }.ok()
        })
        .is_some_and(|krun| krun.set_snapshot_memory_fd.is_some())
}

/// Link the extracted RAM image in as this machine's read-only restore input.
///
/// `sync_pending` says the extraction is still writing that image back in the
/// background. The input is then published with a marker naming this boot
/// instead of waiting for the write-back, and `deferred` (or, without one, a
/// write-back started here) clears the marker once the RAM is durable. Until
/// then a start after a host restart refuses the input rather than resuming
/// from RAM the restart may have lost.
#[cfg(target_os = "linux")]
fn stage_readonly_memory(
    source: &Path,
    vm_dir: &Path,
    asset: &CheckpointAsset,
    sync_pending: bool,
    deferred: Option<&mut DeferredRestoreSync>,
    own_input: bool,
) -> Result<bool> {
    // Without the per-VM uid drop the VMM runs as this user, so this user's
    // own file adds no reader or writer the machine does not already have.
    let own_input = own_input && !crate::process::vm_uid_drop_active();
    let supported = readonly_restore_supported(own_input);
    link_readonly_memory(
        source,
        vm_dir,
        asset,
        sync_pending,
        deferred,
        own_input,
        supported,
    )
}

/// Link a read-only RAM input once it is known whether the runtime can take one
/// (`supported`). The image may have other names, taken when only root or this
/// user could have made them ([`crate::nofollow::open_shared_read_file`]): a
/// checkpoint's image is the shared extraction's, with a name for every machine
/// restored from it that still lives, and a machine's own kept image has a
/// second one while an export of the paused machine is built from it
/// ([`prepare_paused_export`]), which a resume does not wait for.
#[cfg(target_os = "linux")]
fn link_readonly_memory(
    source: &Path,
    vm_dir: &Path,
    asset: &CheckpointAsset,
    sync_pending: bool,
    deferred: Option<&mut DeferredRestoreSync>,
    own_input: bool,
    supported: bool,
) -> Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !asset.sha256.is_empty() || !supported {
        return Ok(false);
    }
    // Checked through the opened file, never a link at the name, and the link
    // made below must turn out to be this very file.
    // An image a machine's uid owns (an earlier engine's launch handed it over)
    // is one that machine may write: the caller installs a private copy.
    let Some(checked) = crate::nofollow::open_shared_read_file(source)? else {
        return Ok(false);
    };
    let metadata = checked.metadata()?;
    if !metadata.is_file() || metadata.len() != asset.size {
        return Err(Error::agent(
            "retain restore RAM",
            "RAM image type or size mismatch",
        ));
    }
    let owner_ok = metadata.uid() == 0 || (own_input && readonly_input_owner(metadata.uid()));
    if !owner_ok || metadata.mode() & 0o022 != 0 {
        return Ok(false);
    }
    // An image extracted onto the restore tmpfs stays there: linking it into
    // the data directory would cross filesystems and fall back to a disk copy.
    let tmpfs = restore_tmpfs_root()
        .filter(|root| std::fs::metadata(root).is_ok_and(|root| root.dev() == metadata.dev()));
    let [on_disk, on_tmpfs]: [PathBuf; 2] = readonly_input_dirs(vm_dir)
        .try_into()
        .expect("disk and tmpfs input directories");
    let (parent, destination) = match &tmpfs {
        Some(root) => (root.as_path(), on_tmpfs),
        None => (vm_dir, on_disk),
    };
    let staging = tempfile::Builder::new()
        .prefix(".restore-input-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let input = staging.path().join("memory.bin");
    match std::fs::hard_link(source, &input) {
        Ok(()) => {}
        // Another filesystem: the caller installs a private copy as before.
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    let linked = std::fs::symlink_metadata(&input)?;
    if (linked.dev(), linked.ino()) != (metadata.dev(), metadata.ino()) {
        // The name now holds another file than the one checked.
        return Ok(false);
    }
    // Durability still matters: the retained image must survive a service/host
    // restart between import and start. Subsequent cache hits sync clean pages.
    // While the extraction is still writing it back, the marker stands in.
    let memory = std::fs::File::open(&input)?;
    if sync_pending {
        smolvm_pack::extract::mark_unsynced(&staging.path().join(UNSYNCED_INPUT_MARKER))?;
    } else {
        memory.sync_all()?;
    }
    std::fs::File::open(staging.path())?.sync_all()?;
    if readonly_input_dirs(vm_dir)
        .iter()
        .any(|dir| std::fs::symlink_metadata(dir).is_ok())
    {
        return Err(Error::agent("retain restore RAM", "input already exists"));
    }
    std::fs::rename(staging.path(), &destination)?;
    std::fs::File::open(parent)?.sync_all()?;
    if sync_pending {
        match deferred {
            Some(deferred) => deferred.inputs.push((memory, destination)),
            None => DeferredRestoreSync {
                shared: None,
                inputs: vec![(memory, destination)],
            }
            .start(),
        }
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn stage_readonly_memory(
    _: &Path,
    _: &Path,
    _: &CheckpointAsset,
    _: bool,
    _: Option<&mut DeferredRestoreSync>,
    _: bool,
) -> Result<bool> {
    Ok(false)
}

/// Checkpoint RAM a restore installed before it reached the disk, still to be
/// written back: the shared extraction it came from and the machine inputs
/// linked to it. [`Self::start`] runs the write-back in the background and
/// clears each marker once its data is durable.
#[derive(Default)]
pub struct DeferredRestoreSync {
    shared: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    inputs: Vec<(std::fs::File, PathBuf)>,
}

impl DeferredRestoreSync {
    /// Write-back owed for `extracted`, if the extraction deferred it.
    pub fn for_extraction(extracted: &Path) -> Self {
        Self {
            shared: smolvm_pack::extract::memory_sync_pending(extracted)
                .then(|| extracted.to_path_buf()),
            #[cfg(target_os = "linux")]
            inputs: Vec::new(),
        }
    }

    /// Start the write-back on a background thread.
    ///
    /// Writing gigabytes back stalls every other fsync on the filesystem while
    /// it runs (an ext4 journal commit waits for it), including the installs of
    /// restores that arrived together with this one. So it waits a moment for
    /// those to finish first; the kernel's own write-back would start no sooner.
    pub fn start(self) {
        #[cfg(target_os = "linux")]
        {
            if self.shared.is_none() && self.inputs.is_empty() {
                return;
            }
            let run = move || {
                std::thread::sleep(DEFERRED_SYNC_GRACE);
                if let Some(shared) = &self.shared {
                    if let Err(error) = smolvm_pack::extract::sync_extracted_memory(shared) {
                        tracing::warn!(extraction = %shared.display(), %error, "checkpoint RAM could not be written to disk; it will be extracted again on next use");
                    }
                }
                for (memory, input_dir) in self.inputs {
                    clear_synced_input(&memory, &input_dir);
                }
            };
            if let Err(error) = std::thread::Builder::new()
                .name("restore-ram-sync".into())
                .spawn(run)
            {
                tracing::warn!(%error, "could not start checkpoint RAM write-back");
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = self.shared;
    }
}

/// Finish the write-backs an earlier run of this server deferred but did not
/// complete because it stopped first. Only markers written in this boot are
/// taken up: an earlier boot's mark RAM the restart may have lost, which must
/// keep refusing rather than be declared durable now.
pub fn resume_deferred_restore_syncs() {
    #[cfg(target_os = "linux")]
    {
        let current = |marker: &Path| {
            marker.exists() && !smolvm_pack::extract::unsynced_before_this_boot(marker)
        };
        let shared_root = crate::agent::shared_pack_cache_root();
        if let Ok(entries) = std::fs::read_dir(&shared_root) {
            for entry in entries.flatten() {
                let marker = entry.path();
                if marker.extension().is_some_and(|ext| ext == "unsynced") && current(&marker) {
                    DeferredRestoreSync::for_extraction(&marker.with_extension("")).start();
                }
            }
        }
        let mut inputs = Vec::new();
        if let Ok(entries) = std::fs::read_dir(crate::agent::vm_cache_root()) {
            for entry in entries.flatten() {
                let input_dir = entry.path().join(READONLY_INPUT_DIR);
                // The machine's directory is its VMM's user's, which could
                // put its own `.restore-input` there: only the service-owned
                // 0700 one root made is taken up, read without following a
                // link and never blocking on a FIFO ([`open_synced_input`]).
                let Some(memory) = open_synced_input(&entry.path()) else {
                    continue;
                };
                if current(&input_dir.join(UNSYNCED_INPUT_MARKER)) {
                    inputs.push((memory, input_dir));
                }
            }
        }
        DeferredRestoreSync {
            shared: None,
            inputs,
        }
        .start();
    }
}

/// A machine's retained RAM input at `<vm_dir>/.restore-input/memory.bin`,
/// as [`open_readonly_memory`] trusts it: the directory reached without
/// following a link, owned by root with mode 0700, the image a root-owned
/// regular file not writable by others.
#[cfg(target_os = "linux")]
fn open_synced_input(vm_dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    let input = crate::nofollow::pin_dir(vm_dir, &[READONLY_INPUT_DIR], false).ok()?;
    let directory = input.open().ok()?.metadata().ok()?;
    if directory.uid() != 0 || directory.mode() & 0o777 != 0o700 {
        return None;
    }
    let memory = input.open_file("memory.bin", false).ok()?;
    let metadata = memory.metadata().ok()?;
    (metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0).then_some(memory)
}

/// How long a deferred write-back waits for concurrent restores to install.
#[cfg(target_os = "linux")]
const DEFERRED_SYNC_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Clear a machine input's marker once its RAM is durable, unless the input
/// has since been replaced by another restore's.
#[cfg(target_os = "linux")]
fn clear_synced_input(memory: &std::fs::File, input_dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    if let Err(error) =
        smolvm_pack::extract::write_back_paced(memory).and_then(|()| memory.sync_all())
    {
        tracing::warn!(input = %input_dir.display(), %error, "restore RAM could not be written to disk; a start after a host restart will refuse it");
        return;
    }
    let same_input = match (
        memory.metadata(),
        std::fs::symlink_metadata(input_dir.join("memory.bin")),
    ) {
        (Ok(ours), Ok(current)) => (ours.dev(), ours.ino()) == (current.dev(), current.ino()),
        _ => false,
    };
    if same_input {
        if let Err(error) =
            smolvm_pack::extract::clear_unsynced(&input_dir.join(UNSYNCED_INPUT_MARKER))
        {
            tracing::warn!(input = %input_dir.display(), %error, "could not clear restore RAM sync marker");
        }
    }
}

/// Open a retained RAM image while the boot process still has service privileges.
#[cfg(target_os = "linux")]
pub(crate) fn open_readonly_memory(vm_dir: &Path) -> Result<std::fs::File> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let [on_disk, on_tmpfs]: [PathBuf; 2] = readonly_input_dirs(vm_dir)
        .try_into()
        .expect("disk and tmpfs input directories");
    let input_dir = if std::fs::symlink_metadata(&on_disk).is_err()
        && std::fs::symlink_metadata(&on_tmpfs).is_ok()
    {
        if !restore_tmpfs_root_is_trusted(Path::new(RESTORE_TMPFS_ROOT)) {
            return Err(Error::agent(
                "open restore RAM",
                "restore tmpfs must be service-owned mode 0700",
            ));
        }
        on_tmpfs
    } else {
        on_disk
    };
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&input_dir)?;
    let metadata = directory.metadata()?;
    if !readonly_input_owner(metadata.uid()) || metadata.mode() & 0o777 != 0o700 {
        return Err(Error::agent(
            "open restore RAM",
            "input directory must be service-owned mode 0700",
        ));
    }
    if smolvm_pack::extract::unsynced_before_this_boot(&input_dir.join(UNSYNCED_INPUT_MARKER)) {
        return Err(Error::agent(
            "open restore RAM",
            "this machine's checkpoint RAM had not reached the disk when the host restarted; \
             restore the checkpoint again",
        ));
    }
    // Anchor the lookup to the validated directory and never follow a symlink.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"memory.bin".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file() || !readonly_input_owner(metadata.uid()) || metadata.mode() & 0o022 != 0
    {
        return Err(Error::agent(
            "open restore RAM",
            "input must be a protected regular file",
        ));
    }
    Ok(file)
}

/// Whether a read-only restore input owned by `uid` can be trusted not to
/// change under the machine mapping it: root's, or, without the per-VM uid
/// drop (the VMM then runs as this user anyway), this user's own.
#[cfg(target_os = "linux")]
fn readonly_input_owner(uid: u32) -> bool {
    // SAFETY: geteuid has no preconditions.
    input_owner_trusted(uid, crate::process::vm_uid_drop_active(), unsafe {
        libc::geteuid()
    })
}

/// [`readonly_input_owner`] for a process running as `euid`, with the per-VM
/// uid drop on or off.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn input_owner_trusted(uid: u32, uid_drop: bool, euid: u32) -> bool {
    uid == 0 || (!uid_drop && uid == euid)
}

pub(crate) fn has_readonly_memory(snapshot: &Path) -> bool {
    // the snapshot directory and marker themselves, never what a link names
    pin_last(snapshot).is_ok_and(|dir| dir.is_file(READONLY_INPUT_MARKER))
}

/// Downgrading the runtime or explicitly requesting a leaf restore remains safe.
pub(crate) fn prepare_memory_backend(snapshot: &Path, branchable: bool) -> Result<()> {
    if !has_readonly_memory(snapshot) {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        if branchable && readonly_restore_supported(!crate::process::vm_uid_drop_active()) {
            return Ok(());
        }
        let vm_dir = snapshot
            .parent()
            .ok_or_else(|| Error::agent("prepare restore RAM", "missing VM directory"))?;
        let input = open_readonly_memory(vm_dir)?;
        use std::os::fd::AsRawFd;
        // The snapshot directory is in the machine's directory, which its
        // user may own: held open, so the copy and the marker removal land
        // in it, never in a directory a link at its name names.
        let held = pin_last(snapshot)?;
        // Copy from the checked descriptor, not a second unvalidated path lookup.
        crate::disk_utils::clone_or_copy_file(
            Path::new(&format!("/proc/self/fd/{}", input.as_raw_fd())),
            &held.join("memory.bin"),
        )?;
        held.open_file("memory.bin", false)?.sync_all()?;
        held.open()?.sync_all()?;
        held.remove(READONLY_INPUT_MARKER)?;
        held.open()?.sync_all()?;
        remove_readonly_input(vm_dir)?;
        std::fs::File::open(vm_dir)?.sync_all()?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = branchable;
        Err(Error::agent(
            "prepare restore RAM",
            "read-only input is Linux-only",
        ))
    }
}

/// Whether `path` (not a link) is the directory `held` holds.
fn same_directory(held: &crate::nofollow::PinnedDir, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (
            held.open().and_then(|dir| dir.metadata()),
            std::fs::symlink_metadata(path),
        ) {
            (Ok(held), Ok(named)) => {
                named.is_dir() && (held.dev(), held.ino()) == (named.dev(), named.ino())
            }
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = held;
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
    }
}

/// Hold the directory at `path` open, its own name not followed if it is a
/// link: a directory in a machine's directory, which the machine's own user
/// controls ([`crate::nofollow::PinnedDir`]).
fn pin_last(path: &Path) -> std::io::Result<crate::nofollow::PinnedDir> {
    match (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(parent), Some(name)) => crate::nofollow::pin_dir(parent, &[name], false),
        _ => crate::nofollow::pin_dir(path, &[], false),
    }
}

/// Open `name` the VMM saved in the checkpoint directory of the held capture
/// directory `capture`: never through a link at either, never blocking on a
/// FIFO, and only a regular file with one name owned by the capture
/// directory's owner (the VMM's user) or this process's. That owner is the
/// held directory's own, not its parent's: a capture on tmpfs sits
/// under root's `/dev/shm/smolvm-capture`, not under the machine's directory.
fn runtime_snapshot_file(
    capture: &crate::nofollow::PinnedDir,
    name: &str,
) -> std::io::Result<std::fs::File> {
    let file = capture.pin(ASSET_DIR, false)?.open_file(name, false)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let vmm = capture.open()?.metadata()?.uid();
        if meta.nlink() != 1 || !(meta.uid() == me || meta.uid() == vmm) {
            return Err(std::io::Error::other(format!(
                "{name}: not a file of the machine's own with one name \
                 (links {}, owner {}, capture directory's owner {vmm})",
                meta.nlink(),
                meta.uid()
            )));
        }
    }
    Ok(file)
}

/// Whether `path` (not a link) is the file `file` is open on.
fn same_file(file: &std::fs::File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (file.metadata(), std::fs::symlink_metadata(path)) {
            (Ok(open), Ok(named)) => {
                named.is_file() && (open.dev(), open.ino()) == (named.dev(), named.ino())
            }
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
        false
    }
}

/// Connect to a machine's control socket at `path` only as the socket of its
/// own directory, served by its own process ([`crate::agent::connect_socket_in`]).
fn connect_control(path: &Path) -> std::result::Result<crate::platform::uds::UdsStream, String> {
    let (dir, name) = match (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(dir), Some(name)) => (dir, name),
        _ => return Err(format!("{} names no socket", path.display())),
    };
    crate::agent::connect_socket_in(dir, name, std::time::Duration::from_secs(30))
        .map_err(|e| e.to_string())
}

/// How long a VMM may keep the host waiting for the RAM of its checkpoint
/// stream beyond what the bytes it has sent allow.
const MEMORY_STREAM_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
/// The slowest a VMM may send that RAM: every this many bytes received allow
/// the host another second of waiting.
const MEMORY_STREAM_MIN_BYTES_PER_SEC: u64 = 4 * 1024 * 1024;
/// The most a VMM may keep the host waiting on one stream in all, and all it
/// has to get its RAM ready to send: what a save command gets for its reply.
const MEMORY_STREAM_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// How often a waiting read looks at the time.
const MEMORY_STREAM_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// A VMM's checkpoint RAM stream, read against an allowance for the whole
/// stream rather than a timeout for each `recv`.
///
/// The machine's own user serves the stream, and the capture reads its RAM
/// while holding resources every machine shares (a compression slot, a
/// request thread). A timeout per `recv` let one byte every few minutes hold
/// them for good. Only the time spent waiting on the VMM counts, so a slow
/// disk or a queue for a compression slot on the host never fails a capture.
///
/// A VMM is silent while it completes its copy of the RAM and scans it for
/// the sparse map, which takes as long as the RAM is large: until the capture
/// sets `memory_due` the stream is held only to [`MEMORY_STREAM_MAX_WAIT`].
/// From then on the VMM has nothing left to work out, and must keep sending.
struct MemoryStream {
    socket: crate::platform::uds::UdsStream,
    /// Shared with the capture: what reads the RAM borrows the stream itself.
    memory_due: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Time spent waiting on the VMM before its RAM was due.
    preparing: std::time::Duration,
    /// Time spent waiting on it since, and the bytes that came of it.
    waited: std::time::Duration,
    received: u64,
}

impl MemoryStream {
    fn new(socket: crate::platform::uds::UdsStream) -> std::io::Result<Self> {
        // Set once, before the request: Darwin rejects SO_RCVTIMEO after the
        // peer closes, even with its reply still buffered.
        socket.set_read_timeout(Some(MEMORY_STREAM_POLL))?;
        Ok(Self {
            socket,
            memory_due: Default::default(),
            preparing: std::time::Duration::ZERO,
            waited: std::time::Duration::ZERO,
            received: 0,
        })
    }

    /// How long the VMM may have kept the host waiting for its RAM by now.
    fn allowance(&self) -> std::time::Duration {
        let earned =
            std::time::Duration::from_secs(self.received / MEMORY_STREAM_MIN_BYTES_PER_SEC);
        MEMORY_STREAM_GRACE
            .saturating_add(earned)
            .min(MEMORY_STREAM_MAX_WAIT.saturating_sub(self.preparing))
    }
}

impl Read for MemoryStream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let memory_due = self.memory_due.load(std::sync::atomic::Ordering::Relaxed);
            let (waited, allowance) = if memory_due {
                (self.waited, self.allowance())
            } else {
                (self.preparing, MEMORY_STREAM_MAX_WAIT)
            };
            if waited >= allowance {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the machine's checkpoint memory stream stalled",
                ));
            }
            let started = std::time::Instant::now();
            let read = self.socket.read(buffer);
            if memory_due {
                self.waited += started.elapsed();
                self.received += *read.as_ref().unwrap_or(&0) as u64;
            } else {
                self.preparing += started.elapsed();
            }
            match read {
                Ok(count) => return Ok(count),
                // The poll interval passed with nothing to read.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod memory_stream_tests {
    use super::*;
    use crate::platform::uds::UdsStream;

    /// A VMM that sends a byte now and then restarted the 30-minute timeout
    /// of each `recv`, and held a host-wide compression slot for as long as
    /// it liked.
    #[test]
    fn a_dripped_stream_fails_once_its_allowance_is_spent() {
        let (host, mut vmm) = UdsStream::pair().unwrap();
        let mut stream = MemoryStream::new(host).unwrap();
        stream
            .memory_due
            .store(true, std::sync::atomic::Ordering::Relaxed);
        stream.waited = MEMORY_STREAM_GRACE - std::time::Duration::from_secs(2);
        let drip = std::thread::spawn(move || {
            while vmm.write_all(b"x").is_ok() {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        let started = std::time::Instant::now();
        let error = stream.read_exact(&mut [0; 4096]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        drop(stream);
        drip.join().unwrap();
    }

    #[test]
    fn a_stream_earns_waiting_time_with_the_bytes_it_sends() {
        let (host, mut vmm) = UdsStream::pair().unwrap();
        let mut stream = MemoryStream::new(host).unwrap();
        stream
            .memory_due
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(stream.allowance(), MEMORY_STREAM_GRACE);
        let sent = 2 * MEMORY_STREAM_MIN_BYTES_PER_SEC as usize;
        let sender = std::thread::spawn(move || {
            vmm.write_all(&vec![7; sent]).unwrap();
            vmm.write_all(b"OK\n").unwrap();
        });
        let mut memory = vec![0; sent];
        stream.read_exact(&mut memory).unwrap();
        assert!(memory.iter().all(|byte| *byte == 7));
        assert_eq!(
            stream.allowance(),
            MEMORY_STREAM_GRACE + std::time::Duration::from_secs(2)
        );
        // The VMM's closing reply and end of stream still arrive.
        let mut reply = String::new();
        stream
            .by_ref()
            .take(4096)
            .read_to_string(&mut reply)
            .unwrap();
        assert_eq!(reply, "OK\n");
        sender.join().unwrap();
        // However much arrives, the wait stays within a save command's.
        stream.received = u64::MAX;
        assert_eq!(stream.allowance(), MEMORY_STREAM_MAX_WAIT);
    }

    #[test]
    fn a_silent_stream_fails_at_the_grace() {
        let (host, _vmm) = UdsStream::pair().unwrap();
        let mut stream = MemoryStream::new(host).unwrap();
        stream
            .memory_due
            .store(true, std::sync::atomic::Ordering::Relaxed);
        stream.waited = MEMORY_STREAM_GRACE - std::time::Duration::from_millis(1500);
        let error = stream.read_exact(&mut [0; 16]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(stream.waited >= MEMORY_STREAM_GRACE);
    }

    /// A VMM copies its RAM and scans it for the sparse map before it sends
    /// either, in silence and for as long as the RAM takes. Failing it at the
    /// grace would refuse every large machine's checkpoint.
    #[test]
    fn a_vmm_preparing_its_memory_is_not_held_to_the_grace() {
        let (host, mut vmm) = UdsStream::pair().unwrap();
        let mut stream = MemoryStream::new(host).unwrap();
        stream.preparing = 10 * MEMORY_STREAM_GRACE;
        let sender = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            vmm.write_all(b"map").unwrap();
        });
        stream.read_exact(&mut [0; 3]).unwrap();
        sender.join().unwrap();
        assert!(stream.preparing > 10 * MEMORY_STREAM_GRACE);
        // The grace starts when the RAM is due.
        stream
            .memory_due
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(stream.waited, std::time::Duration::ZERO);
        assert_eq!(stream.allowance(), MEMORY_STREAM_GRACE);
        // What the preparation took still counts towards the most it may wait.
        stream.preparing = MEMORY_STREAM_MAX_WAIT - std::time::Duration::from_secs(1);
        assert_eq!(stream.allowance(), std::time::Duration::from_secs(1));
    }

    #[test]
    fn a_vmm_that_never_has_its_memory_ready_fails_at_the_most_it_may_wait() {
        let (host, _vmm) = UdsStream::pair().unwrap();
        let mut stream = MemoryStream::new(host).unwrap();
        stream.preparing = MEMORY_STREAM_MAX_WAIT - std::time::Duration::from_millis(1500);
        let error = stream.read_exact(&mut [0; 16]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(stream.preparing >= MEMORY_STREAM_MAX_WAIT);
    }
}

// FINISH_SAVE consumes and closes its output file before replying. Only use
// this handoff after that reply, under the source lock. Taking ownership of the
// inode prevents the isolated VMM uid from reopening it after publication.
#[cfg(target_os = "linux")]
fn link_completed_memory(source: &Path, staged: &Path) -> Result<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if unsafe { libc::geteuid() } != 0 {
        return Ok(false);
    }
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(Error::agent(
            "stage checkpoint RAM",
            "memory image is not a regular file",
        ));
    }
    if before.nlink() != 1 {
        return Ok(false);
    }
    match std::fs::hard_link(source, staged) {
        Ok(()) => {}
        Err(error) if matches!(error.raw_os_error(), Some(libc::EXDEV | libc::EOPNOTSUPP)) => {
            return Ok(false)
        }
        Err(error) => return Err(error.into()),
    }
    let result = (|| -> std::io::Result<()> {
        let linked = std::fs::symlink_metadata(staged)?;
        if (linked.dev(), linked.ino()) != (before.dev(), before.ino()) {
            return Err(std::io::Error::other(
                "checkpoint RAM identity changed during staging",
            ));
        }
        if unsafe { libc::fchown(file.as_raw_fd(), 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(staged);
        return Err(error.into());
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn link_completed_memory(_: &Path, _: &Path) -> Result<bool> {
    Ok(false)
}

/// How many restored checkpoints stay ready for a fast revisit, and within how
/// much space. Each entry holds a whole checkpoint's RAM and disks, so the count
/// alone could keep tens of GiB for large machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RestoreCache {
    /// Checkpoints kept; 0 turns the cache off.
    pub entries: usize,
    /// Allocated bytes the kept checkpoints may hold together.
    pub max_bytes: u64,
}

impl Default for RestoreCache {
    fn default() -> Self {
        Self {
            entries: 3,
            max_bytes: 16 * 1024 * 1024 * 1024,
        }
    }
}

static PROCESS_RESTORE_CACHE: std::sync::OnceLock<RestoreCache> = std::sync::OnceLock::new();

/// Where a server records the restore cache policy it sized for this node.
const NODE_RESTORE_CACHE_POLICY: &str = ".restore-cache-policy.json";

impl RestoreCache {
    /// The policy this process set at startup with [`RestoreCache::set_process`];
    /// otherwise the one a server recorded for this node; otherwise the default.
    ///
    /// The cache belongs to the data directory, not to a process. Every smolvm
    /// process on a server's node trims it (a `machine delete` run by the image
    /// seed builder, for one), and with the small CLI default each such run cut
    /// the node's cache to three small checkpoints, throwing away every large
    /// restored checkpoint so the next restore unpacked it again.
    pub fn process() -> Self {
        PROCESS_RESTORE_CACHE
            .get()
            .copied()
            .or_else(|| Self::node_policy_in(&crate::agent::vm_cache_root()))
            .unwrap_or_default()
    }

    /// Record `self` as this node's policy, for every other smolvm process
    /// that shares the cache to follow.
    pub fn persist_for_node(self) -> std::io::Result<()> {
        self.persist_in(&crate::agent::vm_cache_root())
    }

    fn persist_in(self, cache_root: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(cache_root)?;
        let path = cache_root.join(NODE_RESTORE_CACHE_POLICY);
        let staging = cache_root.join(format!(
            "{NODE_RESTORE_CACHE_POLICY}.{}.tmp",
            std::process::id()
        ));
        std::fs::write(&staging, serde_json::to_vec(&self)?)?;
        std::fs::rename(&staging, &path)
    }

    fn node_policy_in(cache_root: &Path) -> Option<Self> {
        let raw = std::fs::read(cache_root.join(NODE_RESTORE_CACHE_POLICY)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Set the policy [`RestoreCache::process`] returns. The first call wins.
    pub fn set_process(cache: Self) {
        let _ = PROCESS_RESTORE_CACHE.set(cache);
    }
}

/// Default space for captured checkpoints kept beside their extraction so a
/// restore on the same host skips the download.
pub const DEFAULT_PREPARED_CHECKPOINT_BUDGET: u64 = 8 * 1024 * 1024 * 1024;

static PROCESS_PREPARED_CHECKPOINT_BUDGET: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// Space this process keeps for prepared captures: what it set at startup with
/// [`set_prepared_checkpoint_budget`], or [`DEFAULT_PREPARED_CHECKPOINT_BUDGET`].
pub fn prepared_checkpoint_budget() -> u64 {
    PROCESS_PREPARED_CHECKPOINT_BUDGET
        .get()
        .copied()
        .unwrap_or(DEFAULT_PREPARED_CHECKPOINT_BUDGET)
}

/// Set the budget [`prepared_checkpoint_budget`] returns. The first call wins.
pub fn set_prepared_checkpoint_budget(bytes: u64) {
    let _ = PROCESS_PREPARED_CHECKPOINT_BUDGET.set(bytes);
}

/// Materialize a stored checkpoint for restore, diffing against the node's
/// bounded cache of pristine checkpoint materializations. Exact revisits clone
/// without rewriting RAM; misses diff against a recent checkpoint. Both the CLI
/// and API use the same cache policy; `restore_cache` bounds it, and zero entries
/// disables retention and falls back to the legacy base.
pub fn materialize_for_restore(
    artifact: &Path,
    cache_dir: &Path,
    restore_cache: RestoreCache,
) -> Result<()> {
    materialize_for_restore_at(artifact, cache_dir, None, restore_cache)
}

/// [`materialize_for_restore`] for a retained ancestor generation. Ancestors
/// skip the restore base: the base tracks the checkpoint's own generation.
pub fn materialize_for_restore_at(
    artifact: &Path,
    cache_dir: &Path,
    generation: Option<&str>,
    restore_cache: RestoreCache,
) -> Result<()> {
    if let Some(generation) = generation {
        return crate::checkpoint_store::materialize_at(artifact, generation, cache_dir)
            .map(|_| ())
            .map_err(|error| Error::agent("materialize checkpoint generation", error.to_string()));
    }
    let base = crate::agent::restore_base_dir();
    let cache = base.with_file_name("_restore-checkpoints");
    crate::checkpoint_store::materialize_cached(
        artifact,
        cache_dir,
        &cache,
        Some(&base),
        restore_cache.entries,
        restore_cache.max_bytes,
    )
    .map_err(|error| Error::agent("materialize checkpoint", error.to_string()))?;
    Ok(())
}

/// Read a pending restore's RAM file into the page cache on a background
/// thread. Restored guest RAM is mapped lazily, so the first commands after
/// boot otherwise page it in from disk: about 0.6 s for a 2 GiB desktop, against
/// 0.05 s once cached. Started before boot so the read overlaps it; best-effort,
/// and a read cut short when the process exits only leaves pages to fault in.
pub fn prefetch_restore_memory(vm_data_dir: &Path) {
    if pending_dir(vm_data_dir).is_none() {
        return;
    }
    // The machine's own regular file, opened here without following a link
    // or blocking on a FIFO the machine's user may have left there.
    let Ok(mut file) = crate::nofollow::pin_dir(vm_data_dir, &[INSTALLED_DIR], false)
        .and_then(|dir| dir.open_file("memory.bin", false))
        .and_then(|file| {
            if file.metadata()?.is_file() {
                Ok(file)
            } else {
                Err(std::io::Error::other("not a regular file"))
            }
        })
    else {
        return;
    };
    std::thread::spawn(move || {
        use std::io::Read;
        let started = std::time::Instant::now();
        let mut buffer = vec![0u8; 8 << 20];
        let mut bytes = 0u64;
        while let Ok(read) = file.read(&mut buffer) {
            if read == 0 {
                break;
            }
            bytes += read as u64;
        }
        tracing::debug!(
            bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "prefetched restore memory"
        );
    });
}

/// Log how long one checkpoint phase took and restart the clock for the next.
pub fn log_phase(name: &str, phase: &str, started: &mut std::time::Instant) {
    tracing::info!(
        machine = name,
        phase,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "checkpoint phase completed"
    );
    *started = std::time::Instant::now();
}

/// Optional host paths used while building a portable checkpoint artifact.
#[derive(Debug, Clone, Default)]
pub struct CaptureOptions {
    /// Maximum unreferenced prepared-checkpoint bytes to retain on this node.
    pub prepared_cache_budget_bytes: Option<u64>,
    /// Record host directory mounts without copying their contents. Restore
    /// reattaches the original paths unless given new host paths for those
    /// guest mounts. Pause uses this for same-host resume; portable
    /// checkpoints opt in with `--host-mounts`.
    pub host_mounts: bool,
    /// Reuse content-addressed objects in this directory and publish a
    /// self-contained checkpoint directory instead of a compressed file.
    pub store_dir: Option<PathBuf>,
    /// Disk-backed directory used for the temporary, uncompressed image.
    pub staging_dir: Option<PathBuf>,
    /// Directory containing libkrun and libkrunfw.
    pub lib_dir: Option<PathBuf>,
    /// Directory containing the guest agent root filesystem.
    pub rootfs_dir: Option<PathBuf>,
    /// For a machine whose storage disk is a volume: name a snapshot of the
    /// volume instead of carrying what it holds. Smaller and quicker, but the
    /// checkpoint then restores only while that volume exists.
    pub name_storage_volume: bool,
    /// For a machine whose storage disk is a volume: keep the disk in the
    /// volume store under this name, a volume of the caller's in the
    /// machine's namespace, instead of carrying what it holds. The checkpoint
    /// restores for as long as the caller keeps that volume, whatever becomes
    /// of the machine. The volume is the caller's to delete, also where the
    /// capture then fails.
    pub keep_storage_volume_as: Option<String>,
    /// The same for the machine's other volumes, by where it mounts them. One
    /// not named here is only named by the checkpoint, at a snapshot of it,
    /// and the checkpoint then restores only while that volume exists.
    pub keep_volumes_as: std::collections::BTreeMap<String, String>,
    /// Leave the machine's RAM out of a store capture and hold it for the host
    /// that will restore it to fetch ([`crate::memory_handoff`]). The
    /// checkpoint restores only with it. Ignored where this host serves no
    /// peers; [`CaptureResult::held_memory`] says whether it was done.
    pub hold_memory: bool,
}

/// Timings and size returned by a completed portable checkpoint capture.
#[derive(Debug, Clone)]
pub struct CaptureResult {
    /// Logical bytes reused from earlier checkpoints (zero for standalone exports).
    pub reused_bytes: u64,
    /// Compressed artifact size, or new compressed object bytes for a store capture.
    pub size_bytes: u64,
    /// Time for which the source's vCPUs and disks were frozen.
    pub source_pause: std::time::Duration,
    /// Complete capture and compression time.
    pub elapsed: std::time::Duration,
    /// Whether the machine's disk was kept as the volume
    /// [`CaptureOptions::keep_storage_volume_as`] names.
    pub storage_volume_kept: bool,
    /// The machine's RAM, held apart from the checkpoint
    /// ([`CaptureOptions::hold_memory`]).
    pub held_memory: Option<crate::memory_handoff::Ticket>,
}

/// Restore a portable live checkpoint into a new stopped machine record.
///
/// The restored machine preserves the checkpoint's CPU, memory, disks,
/// workload, and network topology. Its first start resumes the captured live
/// state, and the machine remains checkpointable so it can immediately serve
/// as a reusable rollback/fork root.
pub fn restore_from_path(db: &crate::db::SmolvmDb, name: &str, artifact: &Path) -> Result<()> {
    restore_from_path_at(db, name, artifact, None)
}

/// Resolve `--at` against a checkpoint: `None` (or `~0`) is the checkpoint's
/// own generation; anything else must name an ancestor a stored checkpoint
/// retains. A single-file checkpoint holds exactly one generation.
pub fn resolve_generation(artifact: &Path, at: Option<&str>) -> Result<Option<String>> {
    let Some(at) = at.map(str::trim).filter(|at| !at.is_empty()) else {
        return Ok(None);
    };
    if artifact.is_dir() {
        return crate::checkpoint_store::resolve_generation(artifact, at)
            .map_err(|error| Error::config("checkpoint generation", error.to_string()));
    }
    if at == "~0" {
        return Ok(None);
    }
    Err(Error::config(
        "checkpoint generation",
        "a single-file checkpoint holds one generation; earlier ones are kept only by \
         checkpoints captured with --store",
    ))
}

/// If `artifact` is a single file carrying its history (`Chunked` payload),
/// unpack it into a private directory checkpoint and return that directory;
/// restore and export then treat it exactly like a stored checkpoint. `None`
/// for directories and classic single-generation files.
pub fn unpack_history_file(artifact: &Path) -> Result<Option<crate::util::ForeignTempDir>> {
    if !artifact.is_file() {
        return Ok(None);
    }
    // Integrity first: nothing in the file is parsed before its checksum holds.
    verified_sidecar_footer(artifact)?;
    unpack_verified_history_file(artifact)
}

/// [`unpack_history_file`] for a file whose checksum the caller has already
/// verified, so the file is read only once more.
pub fn unpack_verified_history_file(
    artifact: &Path,
) -> Result<Option<crate::util::ForeignTempDir>> {
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(artifact)
        .map_err(|error| Error::agent("read checkpoint manifest", error.to_string()))?;
    let Some(checkpoint) = manifest.checkpoint.as_ref() else {
        return Ok(None);
    };
    let footer = ensure_checkpoint_layout(artifact)?;
    if checkpoint.payload != smolvm_pack::format::CheckpointLayout::Chunked {
        return Ok(None);
    }
    validate_compatibility(checkpoint)?;
    let root = crate::agent::vm_cache_root().join("checkpoint-unpack");
    std::fs::create_dir_all(&root)
        .map_err(|error| Error::agent("prepare checkpoint unpack", error.to_string()))?;
    let directory: crate::util::ForeignTempDir = tempfile::Builder::new()
        .prefix(".unpack-")
        .tempdir_in(&root)
        .map_err(|error| Error::agent("prepare checkpoint unpack", error.to_string()))?
        .into();
    smolvm_pack::extract::unpack_checkpoint_history(artifact, &footer, directory.path())
        .map_err(|error| Error::agent("unpack checkpoint history", error.to_string()))?;
    if !directory.path().join("checkpoint.json").is_file() {
        return Err(Error::agent(
            "unpack checkpoint history",
            "the file's payload is not a checkpoint store",
        ));
    }
    crate::checkpoint_store::check_import_entries(directory.path())
        .map_err(|error| Error::agent("unpack checkpoint history", error.to_string()))?;
    crate::checkpoint_store::check_import_budget(directory.path())
        .map_err(|error| Error::agent("unpack checkpoint history", error.to_string()))?;
    Ok(Some(directory))
}

/// Export from a stored checkpoint (or a history file): one generation when
/// `at` is given, otherwise a single file carrying up to `history` earlier
/// generations. Returns the file size and how many earlier generations it
/// carries.
pub fn export_checkpoint(
    source: &Path,
    at: Option<&str>,
    history: usize,
    output: &Path,
) -> Result<(u64, usize)> {
    let unpacked = unpack_history_file(source)?;
    let source: &Path = unpacked.as_ref().map(|d| d.path()).unwrap_or(source);
    if !source.is_dir() {
        return Err(Error::config(
            "export checkpoint",
            "the source must be a stored checkpoint directory or a file that carries its history",
        ));
    }
    if let Some(at) = at {
        let generation = resolve_generation(source, Some(at))?;
        return crate::checkpoint_store::export_at(source, generation.as_deref(), output)
            .map(|bytes| (bytes, 0))
            .map_err(|error| Error::agent("export checkpoint", error.to_string()));
    }
    crate::checkpoint_store::export_with_history(source, history, output, |manifest| {
        if let Some(checkpoint) = manifest.checkpoint.as_mut() {
            checkpoint.version = HISTORY_FORMAT_VERSION;
        }
    })
    .map_err(|error| Error::agent("export checkpoint", error.to_string()))
}

/// [`restore_from_path`] at a chosen generation (see [`resolve_generation`]).
pub fn restore_from_path_at(
    db: &crate::db::SmolvmDb,
    name: &str,
    artifact: &Path,
    at: Option<&str>,
) -> Result<()> {
    restore_from_path_with(db, name, artifact, at, Default::default())
}

/// [`restore_from_path_at`] with options for the restored machine, resolved
/// against what the checkpoint fixes by the rules every creation path uses
/// ([`crate::machine_spec`]): an option a live restore cannot apply is
/// refused by name.
pub fn restore_from_path_with(
    db: &crate::db::SmolvmDb,
    name: &str,
    artifact: &Path,
    at: Option<&str>,
    spec: crate::machine_spec::CreateSpec,
) -> Result<()> {
    let mut phase = std::time::Instant::now();
    crate::data::validate_vm_name(name, "machine name")
        .map_err(|reason| Error::config("restore checkpoint", reason))?;
    if !artifact.is_file() && !artifact.is_dir() {
        return Err(Error::config(
            "restore checkpoint",
            format!("file not found: {}", artifact.display()),
        ));
    }

    let footer = if artifact.is_file() {
        Some(verified_sidecar_footer(artifact)?)
    } else {
        None
    };
    // A verified history file becomes a directory checkpoint for the rest of
    // the restore; classic files and directories pass through unchanged.
    let unpacked = match footer {
        Some(_) => unpack_verified_history_file(artifact)?,
        None => None,
    };
    let artifact: &Path = unpacked.as_ref().map(|d| d.path()).unwrap_or(artifact);
    let footer = if unpacked.is_some() { None } else { footer };
    let generation = resolve_generation(artifact, at)?;
    let manifest = if footer.is_none() {
        crate::checkpoint_store::read_manifest_at(artifact, generation.as_deref())
            .map_err(|error| Error::agent("read stored checkpoint", error.to_string()))?
    } else {
        smolvm_pack::packer::read_manifest_from_sidecar(artifact)
            .map_err(|error| Error::agent("read checkpoint manifest", error.to_string()))?
    };
    let checkpoint = manifest.checkpoint.as_ref().ok_or_else(|| {
        Error::config(
            "restore checkpoint",
            format!("{} is not a checkpoint", artifact.display()),
        )
    })?;
    validate_restorable(checkpoint)?;
    crate::platform::ensure_artifact_arch_matches_host(&manifest.platform)?;
    if let Some(cache) = &checkpoint.cache_disk {
        return Err(Error::config(
            "restore checkpoint",
            format!(
                "this checkpoint was captured with a cache disk over base {} (sha256 {}); restore it with `smolvm machine create --from CHECKPOINT --cache-disk BASE:{}`",
                cache.base, cache.sha256, cache.mount_path
            ),
        ));
    }
    log_phase(name, "restore_verify", &mut phase);

    // Reserve the name before touching its data directory. SDKs and CLIs may
    // run in separate processes, so a process-local lifecycle mutex is not a
    // sufficient creation boundary.
    let reservation = crate::db::VmCreationLease::reserve(db.clone(), name)?;

    let mut record = restored_record_with(name, &manifest, checkpoint, spec)?;
    let vm_data = crate::agent::vm_data_dir(name);
    let cache_dir = crate::agent::machine_layers_cache_dir(name);
    let result = (|| -> Result<()> {
        let _manager = crate::agent::AgentManager::for_vm_creation(
            &reservation,
            checkpoint.storage_gib,
            checkpoint.overlay_gib,
        )?;
        smolvm_pack::extract::force_detach_layers_volume(&cache_dir);
        match std::fs::remove_dir_all(&cache_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::agent(
                    "clear checkpoint extraction",
                    error.to_string(),
                ));
            }
        }
        log_phase(name, "restore_prepare", &mut phase);
        if footer.is_some() {
            // Extract into the host's shared store, as a server or CLI restore
            // does: once per artifact, under its lock, so concurrent and later
            // restores of one checkpoint share that extraction instead of each
            // unpacking and syncing the whole RAM image again.
            materialize_pack_layers(name, artifact)?;
        } else {
            materialize_for_restore_at(
                artifact,
                &cache_dir,
                generation.as_deref(),
                RestoreCache::process(),
            )?;
        }
        log_phase(name, "restore_extract", &mut phase);
        let content_dir =
            crate::agent::read_shared_pack_pointer(&cache_dir).unwrap_or_else(|| cache_dir.clone());
        // A checkpoint with a cache disk was refused above.
        install(&content_dir, &vm_data, checkpoint, None)?;
        // A clone of each volume the checkpoint was taken with, for this
        // machine alone, at the snapshot the checkpoint is of.
        #[cfg(unix)]
        crate::mighty_volume::clone_for_restore(
            &vm_data,
            name,
            &checkpoint.volumes,
            Default::default(),
        )?;
        log_phase(name, "restore_install", &mut phase);
        discard_transport_pack(&vm_data)?;
        if let Some((sidecar, reference)) = attach_cached_checkpoint_pack(name, checkpoint)? {
            record.source_smolmachine = Some(sidecar);
            record.source_registry_ref = reference;
        }
        if let Some(image) = restore_checkpoint_host_image_blocking(checkpoint, &vm_data)? {
            image.apply(&mut record);
        }
        mark_image_on_storage(checkpoint, &mut record);
        // Detach before publishing: another process may start immediately after
        // commit, so no cleanup of its mounts may happen after ownership ends.
        smolvm_pack::extract::force_detach_layers_volume(&cache_dir);
        reservation.commit(&record)?;
        Ok(())
    })();
    result?;
    // The restored machine holds its own copies now; keep the shared store
    // within the restore cache's bounds, as a server restore does.
    #[cfg(target_os = "linux")]
    crate::artifact_cache::trim_unleased_shared_packs_soon();
    crate::usage::on_restore(name, db.get_vm(name).ok().flatten().as_ref());
    Ok(())
}

/// The file extension a checkpoint is written with.
pub const CHECKPOINT_EXTENSION: &str = "checkpoint";

/// Whether `path` names a checkpoint output: `.checkpoint`, or the earlier
/// `.smolcheckpoint`, which stays accepted. Readers never depend on the name.
pub fn has_checkpoint_extension(path: &Path) -> bool {
    path.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case(CHECKPOINT_EXTENSION)
            || extension.eq_ignore_ascii_case("smolcheckpoint")
    })
}

/// Require the exact layout a checkpoint writer produces: the payload at
/// offset 0, the manifest right after it, and the footer ending the file.
/// Every byte of such a file except the footer is covered by the checksum.
/// The general pack reader tolerates other layouts, which a checkpoint never
/// has.
pub fn ensure_checkpoint_layout(artifact: &Path) -> Result<smolvm_pack::format::PackFooter> {
    let footer = smolvm_pack::packer::read_footer_from_sidecar(artifact)
        .map_err(|error| Error::agent("read checkpoint footer", error.to_string()))?;
    let len = std::fs::metadata(artifact)
        .map_err(|error| Error::agent("inspect checkpoint artifact", error.to_string()))?
        .len();
    check_checkpoint_layout(&footer, len)?;
    Ok(footer)
}

fn check_checkpoint_layout(footer: &smolvm_pack::format::PackFooter, len: u64) -> Result<()> {
    let expected = footer
        .assets_size
        .checked_add(footer.manifest_size)
        .and_then(|end| end.checked_add(smolvm_pack::format::FOOTER_SIZE as u64));
    if footer.stub_size != 0
        || footer.assets_offset != 0
        || footer.manifest_offset != footer.assets_size
        || expected != Some(len)
    {
        return Err(Error::agent(
            "verify checkpoint layout",
            "not a checkpoint layout: expected payload, manifest and footer with nothing between or after them",
        ));
    }
    Ok(())
}

/// Verify a single-file artifact before reading its manifest or extracting it.
pub fn verified_sidecar_footer(artifact: &Path) -> Result<smolvm_pack::format::PackFooter> {
    #[cfg(unix)]
    if let Some(footer) = remembered_verification(artifact) {
        return Ok(footer);
    }
    let verified = verify_sidecar_pinned(artifact)?;
    #[cfg(unix)]
    remember_verification(artifact, &verified);
    Ok(verified.footer)
}

/// Footers this process verified in full, by the exact inode it read. A
/// server creating many machines from one pack verifies it once instead of
/// reading the whole pack on every create (#1454).
#[cfg(unix)]
static VERIFIED_SIDECARS: std::sync::Mutex<
    Vec<(SidecarIdentity, smolvm_pack::format::PackFooter)>,
> = std::sync::Mutex::new(Vec::new());

/// Bound on remembered verifications; the oldest is forgotten first.
#[cfg(unix)]
const MAX_VERIFIED_SIDECARS: usize = 64;

/// A remembered verification that still covers `artifact`: the same inode,
/// unchanged, and writable by nobody but the service, so its bytes are the
/// ones that were verified.
#[cfg(unix)]
fn remembered_verification(artifact: &Path) -> Option<smolvm_pack::format::PackFooter> {
    if !smolvm_pack::extract::only_service_can_write(artifact) {
        return None;
    }
    let identity = SidecarIdentity::of(&std::fs::File::open(artifact).ok()?).ok()?;
    let verified = VERIFIED_SIDECARS.lock().ok()?;
    verified
        .iter()
        .find(|(known, _)| *known == identity)
        .map(|(_, footer)| *footer)
}

/// Remember a full verification if nobody but the service could write the
/// artifact while it was read. (Its identity was stable across the read.)
#[cfg(unix)]
fn remember_verification(artifact: &Path, verified: &VerifiedSidecar) {
    if !smolvm_pack::extract::only_service_can_write(artifact) || !verified.covers(artifact) {
        return;
    }
    let Ok(mut remembered) = VERIFIED_SIDECARS.lock() else {
        return;
    };
    remembered.retain(|(known, _)| *known != verified.identity);
    if remembered.len() >= MAX_VERIFIED_SIDECARS {
        remembered.remove(0);
    }
    remembered.push((verified.identity, verified.footer));
}

/// The exact inode a verification read, as the kernel reports it. `ctime` is
/// kernel-maintained and moves on every content write, relink, unlink or
/// timestamp change, so an equal identity means the same unchanged bytes.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SidecarIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

#[cfg(unix)]
impl SidecarIdentity {
    fn of(file: &std::fs::File) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .map_err(|error| Error::agent("inspect checkpoint artifact", error.to_string()))?;
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

/// A single-file artifact whose footer checksum was verified through a
/// descriptor the holder keeps open, pinning the very inode that was read.
///
/// This exists so one request can verify a cached artifact once and hand the
/// result to the machine-creation path without a second full pass over the
/// payload. Reuse is bound to the inode, never to a path or cache key:
/// [`VerifiedSidecar::covers`] must hold for the path about to be used, or
/// that path is verified from scratch.
#[derive(Debug)]
pub struct VerifiedSidecar {
    file: std::fs::File,
    footer: smolvm_pack::format::PackFooter,
    #[cfg(unix)]
    identity: SidecarIdentity,
    /// SHA-256 of the same bytes, when it was taken while they were received.
    sha256: Option<String>,
}

pub(crate) enum SidecarVerification {
    Stable(VerifiedSidecar),
    #[cfg(unix)]
    ChangedDuringRead,
}

/// Open `artifact` read-only and verify its footer checksum through that
/// descriptor. Fails if the inode changed while it was being read.
pub fn verify_sidecar_pinned(artifact: &Path) -> Result<VerifiedSidecar> {
    match classify_sidecar_verification(artifact)? {
        SidecarVerification::Stable(verified) => Ok(verified),
        #[cfg(unix)]
        SidecarVerification::ChangedDuringRead => Err(Error::agent(
            "verify checkpoint checksum",
            format!("{} changed while it was being verified", artifact.display()),
        )),
    }
}

pub(crate) fn classify_sidecar_verification(artifact: &Path) -> Result<SidecarVerification> {
    classify_sidecar_verification_after_read(artifact, || {})
}

fn classify_sidecar_verification_after_read(
    artifact: &Path,
    after_read: impl FnOnce(),
) -> Result<SidecarVerification> {
    let mut file = std::fs::File::open(artifact)
        .map_err(|error| Error::agent("read checkpoint footer", error.to_string()))?;
    #[cfg(unix)]
    let before = SidecarIdentity::of(&file)?;
    let footer = smolvm_pack::packer::read_footer_from_file(&mut file)
        .map_err(|error| Error::agent("read checkpoint footer", error.to_string()))?;
    if !smolvm_pack::packer::verify_sidecar_checksum_file(&mut file, &footer)
        .map_err(|error| Error::agent("verify checkpoint checksum", error.to_string()))?
    {
        return Err(Error::agent(
            "verify checkpoint checksum",
            format!("checksum mismatch for {}", artifact.display()),
        ));
    }
    after_read();
    #[cfg(unix)]
    let identity = {
        let after = SidecarIdentity::of(&file)?;
        if after != before {
            return Ok(SidecarVerification::ChangedDuringRead);
        }
        after
    };
    Ok(SidecarVerification::Stable(VerifiedSidecar {
        file,
        footer,
        #[cfg(unix)]
        identity,
        sha256: None,
    }))
}

/// Verification of a checkpoint the service has just written itself, from
/// checksums taken over the bytes as they were written, so it is not read
/// back. `None` whenever those checksums cannot stand in for a read of the
/// file: another layout than a checkpoint's, a checksum mismatch, or a file
/// someone other than the service could have written. The caller then
/// verifies it the ordinary way, which also reports any mismatch.
#[cfg(unix)]
pub fn verified_from_received(
    artifact: &Path,
    hashes: &smolvm_pack::extract::ReceivedArtifactHashes,
    service_only_since_creation: bool,
) -> Option<VerifiedSidecar> {
    if !service_only_since_creation || !smolvm_pack::extract::only_service_can_write(artifact) {
        return None;
    }
    let mut file = std::fs::File::open(artifact).ok()?;
    let before = SidecarIdentity::of(&file).ok()?;
    if before.len != hashes.len {
        return None;
    }
    let footer = smolvm_pack::packer::read_footer_from_file(&mut file).ok()?;
    // In a checkpoint's layout the footer checksum covers every byte before
    // the footer, which is exactly what the stream's CRC covered.
    check_checkpoint_layout(&footer, before.len).ok()?;
    if hashes.crc32_before_footer != Some(footer.checksum) {
        return None;
    }
    if SidecarIdentity::of(&file).ok()? != before
        || !smolvm_pack::extract::only_service_can_write(artifact)
    {
        return None;
    }
    Some(VerifiedSidecar {
        file,
        footer,
        identity: before,
        sha256: Some(hashes.sha256.clone()),
    })
}

/// Hashes taken while receiving are not trusted on this platform, so the
/// artifact is always read again to verify it.
#[cfg(not(unix))]
pub fn verified_from_received(
    _: &Path,
    _: &smolvm_pack::extract::ReceivedArtifactHashes,
    _: bool,
) -> Option<VerifiedSidecar> {
    None
}

impl VerifiedSidecar {
    /// The same proof over a duplicate of the pinned descriptor, for another
    /// request using the very same inode. Reuse still requires [`Self::covers`].
    pub(crate) fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            footer: self.footer,
            #[cfg(unix)]
            identity: self.identity,
            sha256: self.sha256.clone(),
        })
    }

    /// The SHA-256 taken while this artifact was received, bound to the
    /// pinned inode, for the shared extraction to use instead of hashing the
    /// file again. Only meaningful after [`Self::covers`] held for the path.
    pub(crate) fn digest_proof(&self) -> Option<smolvm_pack::extract::ArtifactDigestProof> {
        #[cfg(unix)]
        {
            let digest = self.sha256.clone()?;
            let file = self.file.try_clone().ok()?;
            let proof =
                smolvm_pack::extract::ArtifactDigestProof::received(file, digest, true).ok()?;
            // The proof records the inode as it is now; it must still be the
            // one whose bytes were hashed.
            (SidecarIdentity::of(&self.file).ok()? == self.identity).then_some(proof)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// The verified footer.
    pub fn footer(&self) -> &smolvm_pack::format::PackFooter {
        &self.footer
    }

    /// Whether `path` currently names exactly the inode this verification read,
    /// and that inode is unchanged since (device, inode, length, mtime and ctime
    /// all equal, for both the pinned descriptor and a fresh open of `path`).
    /// A replacement at `path`, an in-place write, a relink, an unlink of any
    /// other name (eviction) or a timestamp change all make this false, and the
    /// caller must then verify `path` afresh. Never true off Unix.
    pub fn covers(&self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            let pinned = SidecarIdentity::of(&self.file).ok() == Some(self.identity);
            let current = std::fs::File::open(path)
                .ok()
                .and_then(|file| SidecarIdentity::of(&file).ok())
                == Some(self.identity);
            pinned && current
        }
        #[cfg(not(unix))]
        {
            let _ = (path, &self.file);
            false
        }
    }
}

/// Guest subnet a checkpoint must be restored on.
///
/// The restored guest keeps its captured address in memory, so the host side
/// of the link has to come back on the same subnet, whatever the restore asks.
pub fn restored_guest_subnet(checkpoint: &PortableCheckpointManifest) -> Result<Option<String>> {
    checkpoint
        .network
        .as_ref()
        .and_then(|network| network.guest_subnet.as_deref())
        .map(|subnet| {
            subnet
                .parse::<smolvm_network::GuestSubnet>()
                .map(|subnet| subnet.to_string())
                .map_err(|error| Error::config("restore checkpoint guest subnet", error))
        })
        .transpose()
}

/// The resolver options the captured guest wrote into its resolv.conf. The
/// artifact is untrusted, so each one is held to the rules `--dns-option` is.
pub fn restored_dns_options(checkpoint: &PortableCheckpointManifest) -> Result<Vec<String>> {
    let options = checkpoint
        .network
        .as_ref()
        .map(|network| network.dns_options.clone())
        .unwrap_or_default();
    for option in &options {
        smolvm_protocol::resolv::validate_option(option)
            .map_err(|error| Error::config("restore checkpoint DNS options", error))?;
    }
    Ok(options)
}

#[cfg(test)]
fn restored_record(
    name: &str,
    manifest: &PackManifest,
    checkpoint: &PortableCheckpointManifest,
) -> Result<VmRecord> {
    restored_record_with(name, manifest, checkpoint, Default::default())
}

/// The record of a machine restored from `checkpoint`, by the rules every
/// creation path uses.
fn restored_record_with(
    name: &str,
    manifest: &PackManifest,
    checkpoint: &PortableCheckpointManifest,
    spec: crate::machine_spec::CreateSpec,
) -> Result<VmRecord> {
    crate::machine_spec::resolve(
        crate::machine_spec::SpecSource::Checkpoint(manifest, checkpoint),
        spec,
        crate::machine_spec::Caller::Embedded,
    )?
    .to_record(name)
}

struct SavedVmPause {
    control: PathBuf,
    prepared_save: Option<PathBuf>,
    armed: bool,
}

impl SavedVmPause {
    fn stop(&mut self, name: &str) -> Result<()> {
        crate::agent::AgentManager::for_vm(name)?.stop_paused()?;
        self.armed = false;
        Ok(())
    }

    fn resume(&mut self) -> Result<()> {
        if !self.armed {
            return Ok(());
        }
        let reply = crate::agent::fork::control_socket_cmd(&self.control, "RESUME")?;
        if !reply.starts_with("OK") {
            return Err(Error::agent(
                "resume checkpoint source",
                format!("libkrun returned: {reply}"),
            ));
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for SavedVmPause {
    fn drop(&mut self) {
        if self.armed {
            match crate::agent::fork::control_socket_cmd(&self.control, "RESUME") {
                Ok(reply) if reply.starts_with("OK") => {}
                Ok(reply) => tracing::warn!(%reply, "failed to resume checkpoint source"),
                Err(error) => tracing::warn!(%error, "failed to resume checkpoint source"),
            }
        }
        if let Some(dir) = self.prepared_save.take() {
            let _ = crate::agent::fork::control_socket_cmd(
                &self.control,
                &format!("CANCEL_SAVE {}", dir.display()),
            );
        }
    }
}

fn staging_root(options: &CaptureOptions) -> Result<PathBuf> {
    let root = options
        .staging_dir
        .clone()
        .or_else(|| std::env::var_os("SMOLVM_PACK_STAGING").map(PathBuf::from))
        .or_else(|| smolvm_paths::cache_dir().map(|cache| cache.join("smolvm")))
        .unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&root)
        .map_err(|error| Error::agent("create checkpoint staging root", error.to_string()))?;
    Ok(root)
}

/// Scratch left by checkpoint work older than this was abandoned by a process
/// that died: no capture or transfer runs that long.
const ABANDONED_SCRATCH_AGE: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// Delete the `checkpoint-staging-*`, `checkpoint-transfer-*` and
/// `machine-export-*` directories, and tmpfs RAM capture directories, that a
/// capture or a machine export killed midway left behind. A restart or a host
/// reset used to leave them forever (~135 GB on a
/// node after the 2026-11-09 and 11-10 resets). Only entries untouched for
/// [`ABANDONED_SCRATCH_AGE`] go, so a capture another process is running now
/// keeps its scratch. Returns how many were removed.
pub fn sweep_abandoned_checkpoint_scratch() -> usize {
    let root = std::env::var_os("SMOLVM_PACK_STAGING")
        .map(PathBuf::from)
        .or_else(|| smolvm_paths::cache_dir().map(|cache| cache.join("smolvm")));
    let mut removed = 0;
    if let Some(root) = root {
        removed += sweep_abandoned_scratch_in(
            &root,
            &[
                "checkpoint-staging-",
                "checkpoint-transfer-",
                "machine-export-",
            ],
            ABANDONED_SCRATCH_AGE,
        );
    }
    #[cfg(target_os = "linux")]
    {
        removed +=
            sweep_abandoned_scratch_in(Path::new(CAPTURE_TMPFS_ROOT), &[""], ABANDONED_SCRATCH_AGE);
    }
    removed
}

fn sweep_abandoned_scratch_in(root: &Path, prefixes: &[&str], age: std::time::Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_dir() || !newest_mtime_is_older_than(&entry.path(), age) {
            continue;
        }
        match std::fs::remove_dir_all(entry.path()) {
            Ok(()) => removed += 1,
            Err(error) => {
                tracing::warn!(path = %entry.path().display(), %error, "could not remove abandoned checkpoint scratch")
            }
        }
    }
    removed
}

/// Whether nothing under `dir` (itself included) was modified within `age`.
fn newest_mtime_is_older_than(dir: &Path, age: std::time::Duration) -> bool {
    let Some(cutoff) = std::time::SystemTime::now().checked_sub(age) else {
        return false;
    };
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata
            .modified()
            .map_or(true, |modified| modified > cutoff)
        {
            return false;
        }
        if metadata.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                stack.extend(entries.flatten().map(|entry| entry.path()));
            }
        }
    }
    true
}

// SAVE runs in the already-confined VMM, not in the privileged API service.
// Its output must be inside the machine's writable directory and owned by the
// same lineage UID. Never grant the VMM access to service-owned pack libraries.
fn runtime_capture_dir(name: &str, vm: &VmRecord) -> Result<tempfile::TempDir> {
    let data = crate::agent::vm_data_dir(name);
    let owner = vm.vm_uid_owner().unwrap_or(name);
    let owner_data = crate::agent::vm_data_dir(owner);
    let ids = crate::process::vm_drop_ids(
        &crate::agent::vm_uid_registry_dir(),
        &data,
        None,
        Some(&owner_data),
    )
    .transpose()
    .map_err(|error| Error::agent("resolve checkpoint uid", error.to_string()))?;
    runtime_capture_dir_at(&data, ids)
}

/// Service-owned tmpfs directory for transient runtime captures. Searchable
/// (0711) so a VMM running as its own uid can reach the private directory
/// made for it inside.
#[cfg(target_os = "linux")]
const CAPTURE_TMPFS_ROOT: &str = "/dev/shm/smolvm-capture";

/// Whether `stat` describes a tmpfs. The type of `f_type` differs between
/// glibc and musl, so both sides are widened to one type.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn is_tmpfs(stat: &libc::statfs) -> bool {
    stat.f_type as i64 == libc::TMPFS_MAGIC as i64
}

/// The tmpfs capture root, created if needed, when it is usable: the caller
/// runs as root, `/dev/shm` is tmpfs, and the directory is root-owned 0711.
#[cfg(target_os = "linux")]
pub fn capture_tmpfs_root() -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let root = PathBuf::from(CAPTURE_TMPFS_ROOT);
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let usable = unsafe { libc::geteuid() } == 0
        && unsafe { libc::statfs(c"/dev/shm".as_ptr(), &mut stat) } == 0
        && is_tmpfs(&stat)
        && match std::fs::DirBuilder::new().mode(0o711).create(&root) {
            Ok(()) => true,
            Err(error) => error.kind() == std::io::ErrorKind::AlreadyExists,
        }
        && std::fs::symlink_metadata(&root).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o777 == 0o711
        });
    usable.then_some(root)
}

/// The tmpfs capture root for a VMM's filesystem confinement: created when
/// still privileged, granted whenever it exists as a directory.
#[cfg(target_os = "linux")]
pub(crate) fn capture_tmpfs_grant() -> Option<PathBuf> {
    capture_tmpfs_root().or_else(|| {
        let root = PathBuf::from(CAPTURE_TMPFS_ROOT);
        std::fs::symlink_metadata(&root)
            .is_ok_and(|metadata| metadata.is_dir())
            .then_some(root)
    })
}

/// No tmpfs capture root off Linux.
#[cfg(not(target_os = "linux"))]
pub fn capture_tmpfs_root() -> Option<PathBuf> {
    None
}

/// A RAM image capture's directory, and the share of tmpfs it holds while
/// it is on tmpfs.
struct RuntimeCapture {
    dir: tempfile::TempDir,
    _tmpfs: Option<TmpfsReservation>,
}

impl RuntimeCapture {
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl From<tempfile::TempDir> for RuntimeCapture {
    fn from(dir: tempfile::TempDir) -> Self {
        Self { dir, _tmpfs: None }
    }
}

/// Bytes of `/dev/shm` promised to RAM images being written now. Each capture
/// checked free space on its own, so a burst of concurrent captures all saw
/// the same room and overflowed tmpfs together ("guest-memory dump: No space
/// left on device", 29 times in a burst on 2026-11-12).
static TMPFS_RESERVED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A share of [`TMPFS_RESERVED`], returned on drop.
struct TmpfsReservation(u64);

impl Drop for TmpfsReservation {
    fn drop(&mut self) {
        TMPFS_RESERVED.fetch_sub(self.0, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The tmpfs that runtime captures in flight have reserved (bytes).
pub(crate) fn capture_tmpfs_reserved_bytes() -> u64 {
    TMPFS_RESERVED.load(std::sync::atomic::Ordering::Acquire)
}

/// What a capture may stage on tmpfs: the free tmpfs, but no more than the VM
/// slice can still take, since the VMM that writes the image is in the slice
/// and its tmpfs pages are charged there. A slice without a cap (or no slice)
/// leaves the tmpfs as the limit.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn capture_tmpfs_room(tmpfs_free: Option<u64>, slice_free: Option<u64>) -> Option<u64> {
    let tmpfs_free = tmpfs_free?;
    Some(slice_free.map_or(tmpfs_free, |slice| slice.min(tmpfs_free)))
}

/// Reserve `needed` bytes of tmpfs that currently has `free`, counting what
/// other captures have already reserved. `None` when it does not fit.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn reserve_tmpfs(needed: u64, free: u64) -> Option<TmpfsReservation> {
    use std::sync::atomic::Ordering;
    let mut reserved = TMPFS_RESERVED.load(Ordering::Acquire);
    loop {
        if free <= reserved.saturating_add(needed) {
            return None;
        }
        match TMPFS_RESERVED.compare_exchange_weak(
            reserved,
            reserved + needed,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(TmpfsReservation(needed)),
            Err(current) => reserved = current,
        }
    }
}

/// [`runtime_capture_dir`] on tmpfs when the service runs as root and tmpfs
/// has room for the whole RAM image with margin, after what concurrent
/// captures have reserved; otherwise in the VM's data directory as usual.
fn runtime_capture_dir_preferring_tmpfs(name: &str, vm: &VmRecord) -> Result<RuntimeCapture> {
    #[cfg(target_os = "linux")]
    {
        let needed = u64::from(vm.mem) * 1024 * 1024 * 5 / 4 + (1 << 30);
        let root = capture_tmpfs_root();
        let reservation = root
            .as_ref()
            .and_then(|_| {
                capture_tmpfs_room(
                    free_bytes(Path::new("/dev/shm")),
                    crate::agent::fork::vm_slice_free_bytes(),
                )
            })
            .and_then(|free| reserve_tmpfs(needed, free));
        let usable = reservation.is_some()
            // tmpfs pages are RAM: never push the host into swap for this.
            && std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|meminfo| {
                    meminfo
                        .lines()
                        .find_map(|line| line.strip_prefix("MemAvailable:"))
                        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
                })
                .is_some_and(|available_kib| available_kib * 1024 > needed * 2);
        if let Some(root) = root.filter(|_| usable) {
            let data = crate::agent::vm_data_dir(name);
            let owner = vm.vm_uid_owner().unwrap_or(name);
            let owner_data = crate::agent::vm_data_dir(owner);
            let ids = crate::process::vm_drop_ids(
                &crate::agent::vm_uid_registry_dir(),
                &data,
                None,
                Some(&owner_data),
            )
            .transpose()
            .map_err(|error| Error::agent("resolve checkpoint uid", error.to_string()))?;
            match runtime_capture_dir_at(&root, ids) {
                Ok(dir) => {
                    return Ok(RuntimeCapture {
                        dir,
                        _tmpfs: reservation,
                    })
                }
                Err(error) => {
                    tracing::warn!(%error, "tmpfs runtime capture unavailable; using the data directory")
                }
            }
        }
    }
    runtime_capture_dir(name, vm).map(RuntimeCapture::from)
}

fn runtime_capture_dir_at(data: &Path, ids: Option<(u32, u32)>) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("checkpoint-capture-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let temporary = builder
        .tempdir_in(data)
        .map_err(|error| Error::agent("create runtime checkpoint directory", error.to_string()))?;
    if let Some((uid, gid)) = ids {
        crate::process::chown_tree(temporary.path(), uid, gid)
            .map_err(|error| Error::agent("own runtime checkpoint directory", error.to_string()))?;
    }
    Ok(temporary)
}

fn checkpoint_lib_dir(options: &CaptureOptions) -> Result<PathBuf> {
    options
        .lib_dir
        .clone()
        .or_else(crate::agent::find_lib_dir)
        .ok_or_else(|| {
            Error::agent(
                "find checkpoint runtime libraries",
                "could not find libkrun; set SMOLVM_LIB_DIR",
            )
        })
}

/// The agent rootfs to pack with a checkpoint of `vm`: an explicit directory,
/// else the verified directory it booted from or the rootfs with its recorded
/// digest in the store/current installation. An app update can replace the
/// installed rootfs while the machine still uses its older extracted tree.
/// Records from before the digest was kept use the installed rootfs.
fn checkpoint_rootfs_dir(options: &CaptureOptions, vm: &VmRecord) -> Result<PathBuf> {
    if let Some(dir) = &options.rootfs_dir {
        return crate::agent::AgentManager::resolve_rootfs_path(
            Some(dir.clone()),
            "find checkpoint agent rootfs",
        );
    }
    match &vm.agent_rootfs_digest {
        Some(digest) => crate::agent::rootfs_store::golden_rootfs(
            vm.agent_rootfs_path.as_deref(),
            digest,
            &crate::agent::rootfs_store::host(),
        )
        .map(Ok)
        .unwrap_or_else(|| crate::agent::rootfs_store::resolve(digest)),
        // The same resolver a machine boots with; see `AgentManager::resolve_rootfs_path`.
        None => {
            crate::agent::AgentManager::resolve_rootfs_path(None, "find checkpoint agent rootfs")
        }
    }
}

/// A checkpointable source and whether it is frozen as a branch base: paused
/// in its VMM for its branches, so it is captured without being resumed or
/// asked anything through its paused guest.
fn validated_capture_source(
    name: &str,
    host_mounts: bool,
    stops: bool,
) -> Result<(SmolvmConfig, bool)> {
    let config = SmolvmConfig::load()?;
    config.db().require_completed_resize(name)?;
    let vm = config
        .vms
        .get(name)
        .ok_or_else(|| Error::vm_not_found(name))?;
    let frozen = match crate::agent::state_probe::resolve_state(name, vm) {
        RecordState::Running => false,
        RecordState::Frozen => true,
        _ => {
            return Err(Error::agent_conflict(
                "checkpoint machine",
                format!("machine '{name}' must be running"),
            ))
        }
    };
    if cfg!(all(
        feature = "cuda-device",
        target_os = "linux",
        target_arch = "x86_64"
    )) && stops
        && host_mounts
        && vm.has_virtual_nvidia_device()
    {
        // Only local stops can reattach the original device. Probe the live
        // VMM too, since older versions lack the paused-vCPU boundary check.
        let socket = crate::agent::fork::control_socket_path(name);
        let reply = crate::agent::fork::control_socket_cmd(&socket, "NVIDIA_PAUSE_READY")?;
        if reply.trim() != "OK idle" {
            return Err(Error::agent_conflict("pause machine",
                "virtual GPU busy or unsupported. Something in the machine still holds the GPU, for example a monitoring tool. Close it, then pause again"));
        }
    } else {
        vm.require_snapshot_capable_device()?;
    }
    validate_capture_profile_of(vm, host_mounts, stops)?;

    let control = crate::agent::fork::control_socket_path(name);
    let status = crate::agent::fork::control_socket_cmd(&control, "STATUS").map_err(|error| {
        Error::agent_conflict(
            "checkpoint machine",
            format!(
                "machine '{name}' has no checkpoint control socket ({error}); start it with --forkable"
            ),
        )
    })?;
    let expected = if frozen { "OK paused" } else { "OK running" };
    if status.trim() != expected {
        return Err(Error::agent_conflict(
            "checkpoint machine",
            format!("machine '{name}' is not checkpointable: {status}"),
        ));
    }
    if !frozen {
        crate::agent::fork::validate_checkpoint_agent(name)?;
    }
    Ok((config, frozen))
}

/// Requirements observed before pausing a source. The identity lets a caller
/// reject a changed source after destination preflight; capture and restore
/// still validate their own consistency boundaries.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CheckpointRequirements {
    /// Reviewed machine name.
    pub name: String,
    /// Creation identity of that machine.
    pub created_at: u64,
    /// Current VMM process identity.
    pub pid: Option<i32>,
    /// Host process start time, guarding PID reuse.
    pub pid_start_time: Option<u64>,
    /// Guest architecture required by this capture.
    pub architecture: String,
    /// Engine release performing the capture.
    pub engine_version: String,
    /// Oldest engine release that can continue the machine once saved.
    pub oldest_engine: String,
    /// Format used by a standalone pause checkpoint.
    pub format_version: u32,
    /// Devices and carried assets required by the running guest.
    pub device_profile: String,
    /// Configured virtual CPU count.
    pub cpus: u8,
    /// Configured guest memory in MiB.
    pub memory_mib: u32,
}

#[cfg(unix)]
fn has_named_volumes(name: &str) -> Result<bool> {
    let mounts = crate::mighty_volume::recorded_mounts(&crate::agent::vm_data_dir(name))?;
    Ok(!mounts.is_empty())
}

#[cfg(not(unix))]
fn has_named_volumes(_name: &str) -> Result<bool> {
    Ok(false)
}

fn capture_device_profile(vm: &VmRecord) -> &'static str {
    checkpoint_device_profile(
        vm.packed_layer_source().is_some(),
        vm.packed_layer_source().is_none() && vm.local_image_layers_dir().is_some(),
        &checkpoint_host_mounts(vm),
        !vm.remote_volumes.is_empty(),
    )
}

fn checkpoint_device_profile(
    packed: bool,
    archive: bool,
    mounts: &[smolvm_pack::format::CheckpointHostMount],
    remote_volumes: bool,
) -> &'static str {
    if remote_volumes {
        return DEVICE_PROFILE_REMOTE_VOLUMES;
    }
    let owned = mounts
        .iter()
        .any(|mount| mount.recorded_ownership || mount.owner.is_some());
    match (archive, packed, owned) {
        (true, _, true) => DEVICE_PROFILE_ARCHIVE_MOUNT_OWNERSHIP,
        (true, _, false) => DEVICE_PROFILE_IMAGE_ARCHIVE,
        (false, true, true) => DEVICE_PROFILE_PACKED_MOUNT_OWNERSHIP,
        (false, true, false) => DEVICE_PROFILE_PACKED_LAYERS,
        (false, false, true) => DEVICE_PROFILE_MOUNT_OWNERSHIP,
        (false, false, false) => DEVICE_PROFILE,
    }
}

/// Inspect a portable source without capturing memory, stopping execution,
/// staging image archives, or allocating destination resources.
pub fn capture_requirements(name: &str) -> Result<CheckpointRequirements> {
    requirements(name, false)
}

/// [`capture_requirements`] for a machine that is to be paused and continued on
/// another host. A pause also saves a machine with a bucket or filesystem
/// mounted, which a checkpoint that leaves it running does not.
pub fn pause_requirements(name: &str) -> Result<CheckpointRequirements> {
    requirements(name, true)
}

fn requirements(name: &str, pausing: bool) -> Result<CheckpointRequirements> {
    let (config, _) = validated_capture_source(name, false, pausing)?;
    let vm = config
        .vms
        .get(name)
        .ok_or_else(|| Error::vm_not_found(name))?;
    Ok(CheckpointRequirements {
        name: name.to_owned(),
        created_at: vm.created_at,
        pid: vm.pid,
        pid_start_time: vm.pid_start_time,
        architecture: crate::platform::Arch::current().oci_arch().to_owned(),
        engine_version: crate::VERSION.to_owned(),
        oldest_engine: smolvm_pack::oldest_engine::oldest_engine_for(
            has_named_volumes(name)?,
            !vm.remote_volumes.is_empty(),
            pausing,
        )
        .to_string(),
        format_version: FORMAT_VERSION,
        device_profile: capture_device_profile(vm).to_owned(),
        cpus: vm.cpus,
        memory_mib: vm.mem,
    })
}

/// Capture a running checkpointable machine into a self-contained artifact.
///
/// The source is paused only while libkrun saves execution state and the exact
/// disk chains are cloned. Hashing and compression continue after it resumes.
pub fn capture_to_path(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
) -> Result<CaptureResult> {
    capture_to_path_with_history(name, output, options, DEFAULT_HISTORY)
}

/// Ancestor generations a stored checkpoint retains unless told otherwise —
/// the same depth the live branch lineage allows.
pub const DEFAULT_HISTORY: usize = 32;

/// [`capture_to_path`] with an explicit number of ancestor generations to
/// retain in a stored checkpoint (`0` keeps none; standalone files never
/// retain any). Lineage ids and parents are recorded either way.
pub fn capture_to_path_with_history(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
    history: usize,
) -> Result<CaptureResult> {
    capture_to_path_with_source_release(name, output, options, history, || {})
}

/// A fresh checkpoint id: 128 random bits as lowercase hex.
fn new_checkpoint_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Move the machine's checkpoint head to `id` after a capture or restore.
fn set_checkpoint_head(name: &str, id: &str) {
    let result = crate::db::SmolvmDb::open().and_then(|db| {
        db.update_vm(name, |record| record.checkpoint_head = Some(id.to_string()))
            .map(|_| ())
    });
    if let Err(error) = result {
        tracing::warn!(machine = %name, %error, "checkpoint head not recorded");
    }
}

/// Release API lifecycle ownership only after all input state belongs to this
/// capture. The closure also owns the guard on errors or client disconnects.
pub(crate) fn capture_to_path_with_source_release(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
    history: usize,
    release_source: impl FnOnce(),
) -> Result<CaptureResult> {
    capture_with_completion(
        name,
        output,
        options,
        history,
        release_source,
        false,
        |_| Ok(()),
        None,
        None,
        crate::checkpoint_store::WriteOptions::default(),
    )
}

/// Retention of a capture's unpacked state in the node's prepared cache, handed
/// back to the caller instead of run inline.
///
/// Retaining verifies and fsyncs the whole unpacked state, which costs about as
/// much as the capture itself, and nothing waits on it: a restore that arrives
/// first reads the packed artifact instead. The caller runs it once it has
/// replied, while it still owns the artifact.
pub(crate) struct DeferredRetain(Box<dyn FnOnce(&Path) + Send>);

impl DeferredRetain {
    /// Retain against `artifact`, which must still be the capture's output.
    pub(crate) fn run(self, artifact: &Path) {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        // One at a time, so bursts of captures do not stack multi-gigabyte fsyncs.
        let _serial = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        (self.0)(artifact)
    }
}

/// Whether the VMM declined a deferred RAM save in a way a synchronous SAVE
/// covers: it lacks the command, or the guest's RAM cannot be retained as a
/// generation (a fork clone's). A stored checkpoint ingests a synchronous
/// SAVE's RAM image as well as a streamed one, so the store needs no exception.
fn declined_deferred_save(reply: &str) -> bool {
    reply.starts_with("ERR ENOTSUP") || reply.trim() == "ERR EINVAL unknown command"
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// [`capture_to_path_with_source_release`], leaving prepared-cache retention
/// to the caller.
pub(crate) fn capture_to_path_deferring_retention(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
    history: usize,
    release_source: impl FnOnce(),
) -> Result<(CaptureResult, Option<DeferredRetain>)> {
    let mut deferred = None;
    let result = capture_with_completion(
        name,
        output,
        options,
        history,
        release_source,
        false,
        |_| Ok(()),
        Some(&mut deferred),
        None,
        crate::checkpoint_store::WriteOptions::default(),
    )?;
    Ok((result, deferred))
}

/// A stored checkpoint complete in its staging directory, readable there, and
/// not yet durable or published. Dropping it, like a crash, leaves the store
/// as it was: staging is not a checkpoint, and an abandoned one is pruned.
pub(crate) struct UnpublishedCheckpoint {
    directory: tempfile::TempDir,
    writer: crate::checkpoint_store::Writer,
    output: PathBuf,
    store: Option<PathBuf>,
    record: crate::checkpoint_store::LineageRecord,
}

impl UnpublishedCheckpoint {
    /// Where the checkpoint can be read until it is published.
    pub(crate) fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// Make the checkpoint durable, then publish it and record its lineage;
    /// with `keep_imported`, not over an identical one already held.
    fn publish(mut self, keep_imported: bool) -> Result<()> {
        self.writer
            .sync(self.directory.path())
            .map_err(|e| Error::agent("finish checkpoint index", e.to_string()))?;
        crate::checkpoint_store::publish(self.directory.path(), &self.output)
            .map_err(|e| Error::agent("publish stored checkpoint", e.to_string()))?;
        if let Some(store) = self.store.as_ref() {
            self.record.path = self
                .output
                .canonicalize()
                .unwrap_or_else(|_| self.output.clone())
                .to_string_lossy()
                .into_owned();
            let recorded = if keep_imported {
                crate::checkpoint_delta::record_unless_held(store, &self.record)
            } else {
                crate::checkpoint_store::record_lineage(store, &self.record).map(|()| true)
            };
            match recorded {
                Ok(true) => {}
                // The store names the copy it held, and nothing names this one.
                Ok(false) => {
                    let _ = crate::util::remove_dir_all_flat(&self.output);
                }
                Err(error) => {
                    tracing::warn!(%error, "checkpoint lineage not recorded in store");
                }
            }
        }
        Ok(())
    }

    /// Make the checkpoint durable and publish it, after which the machine's
    /// next capture is a delta of it. A restore here may have imported the
    /// checkpoint's artifact meanwhile: that copy is then the one kept, since
    /// the restored machines and their extracted tree are tied to it.
    pub(crate) fn publish_as_head(self) -> Result<()> {
        let (name, id) = (self.record.machine.clone(), self.record.id.clone());
        self.publish(true)?;
        set_checkpoint_head(&name, &id);
        Ok(())
    }
}

/// Capture a live checkpoint into the content-addressed `store`, for the
/// caller to publish at `output`. Only chunks the store lacks are compressed
/// and written; no ancestor generations are retained in it.
pub(crate) fn capture_to_store(
    name: &str,
    output: &Path,
    store: &Path,
    options: CaptureOptions,
    release_source: impl FnOnce(),
) -> Result<(CaptureResult, UnpublishedCheckpoint)> {
    let mut unpublished = None;
    let result = capture_with_completion(
        name,
        output,
        &CaptureOptions {
            store_dir: Some(store.to_path_buf()),
            ..options
        },
        0,
        release_source,
        false,
        |_| Ok(()),
        None,
        Some(&mut unpublished),
        crate::checkpoint_store::WriteOptions {
            trust_existing_objects: true,
            defer_object_sync: true,
        },
    )?;
    let unpublished = unpublished
        .ok_or_else(|| Error::agent("stored checkpoint", "the capture staged no checkpoint"))?;
    Ok((result, unpublished))
}

/// Durable lifecycle boundaries for an owner coordinating a pause.
pub enum PauseCaptureStage {
    /// Persist intent before freezing the guest.
    Capturing,
    /// Persist the resume point before terminating the frozen VM.
    Durable,
}

/// Capture one final execution boundary and stop without running the guest again.
/// `publish_resume_point` must durably record how to resume before the VM exits.
/// Any error before that commit resumes the original guest.
pub fn capture_and_stop_to_path(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
    publish_resume_point: impl FnMut(PauseCaptureStage) -> Result<()>,
) -> Result<CaptureResult> {
    // What the last resume was held to is the last pause's: the volumes are
    // recorded anew when this one stops the machine.
    #[cfg(unix)]
    crate::mighty_volume::forget_pause(&crate::agent::vm_data_dir(name))?;
    capture_with_completion(
        name,
        output,
        options,
        DEFAULT_HISTORY,
        || {},
        true,
        publish_resume_point,
        None,
        None,
        crate::checkpoint_store::WriteOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn capture_with_completion(
    name: &str,
    output: &Path,
    options: &CaptureOptions,
    history: usize,
    release_source: impl FnOnce(),
    stop_after_capture: bool,
    mut publish_resume_point: impl FnMut(PauseCaptureStage) -> Result<()>,
    defer_retain: Option<&mut Option<DeferredRetain>>,
    defer_publish: Option<&mut Option<UnpublishedCheckpoint>>,
    writer_options: crate::checkpoint_store::WriteOptions,
) -> Result<CaptureResult> {
    let started = std::time::Instant::now();
    let mut phase = started;
    if options.store_dir.is_some() && options.staging_dir.is_some() {
        return Err(Error::config(
            "checkpoint machine",
            "stored checkpoints stage inside the store; omit staging_dir",
        ));
    }
    if !has_checkpoint_extension(output) {
        return Err(Error::config(
            "checkpoint machine",
            "output must end in .checkpoint",
        ));
    }
    if output.exists() {
        return Err(Error::config(
            "checkpoint machine",
            format!("refusing to overwrite {}", output.display()),
        ));
    }

    // Only a store capture can go without its RAM, and only while it runs on.
    let hold_memory = options.hold_memory
        && options.store_dir.is_some()
        && !stop_after_capture
        && crate::memory_handoff::available();
    // Fail before staging runtime assets when the source is already known to
    // be ineligible. The source is revalidated under the cross-process lock
    // immediately before capture so this fast preflight is never trusted for
    // the consistency boundary.
    let (_, frozen) = validated_capture_source(name, options.host_mounts, stop_after_capture)?;
    // A frozen source stays frozen for its branches: a pause cannot stop it.
    if frozen && stop_after_capture {
        return Err(Error::agent_conflict(
            "checkpoint machine",
            format!(
                "machine '{name}' is frozen as a branch base; it can be checkpointed but not paused"
            ),
        ));
    }
    if options.store_dir.is_some() {
        let reply = crate::agent::fork::control_socket_cmd(
            &crate::agent::fork::control_socket_path(name),
            "SAVE_CAPABILITIES",
        )?;
        if reply.trim() != "OK deferred-stream-v1" {
            return Err(Error::config("incremental checkpoint", "this machine's runtime does not support incremental checkpoint streaming; restart it with an updated libkrun, or omit --store for a standalone checkpoint"));
        }
    }

    let stored = options
        .store_dir
        .as_ref()
        .map(|store| -> Result<_> {
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            std::fs::create_dir_all(store)
                .map_err(|e| Error::agent("create checkpoint store", e.to_string()))?;
            let store = store
                .canonicalize()
                .map_err(|e| Error::agent("resolve checkpoint store", e.to_string()))?;
            let parent = parent
                .canonicalize()
                .map_err(|e| Error::agent("resolve checkpoint output", e.to_string()))?;
            if parent.starts_with(store.join("staging"))
                || parent.starts_with(store.join("objects"))
            {
                return Err(Error::config(
                    "checkpoint output",
                    "output cannot be inside the store's reserved staging or objects directories",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if std::fs::metadata(&parent)?.dev() != std::fs::metadata(&store)?.dev() {
                    return Err(Error::config(
                        "checkpoint output",
                        "output and store must be on the same filesystem",
                    ));
                }
            }
            let capture_root = store.join("staging");
            std::fs::create_dir_all(&capture_root)
                .map_err(|e| Error::agent("create checkpoint staging", e.to_string()))?;
            let mut builder = tempfile::Builder::new();
            builder.prefix(".checkpoint-");
            // Published as it is staged, and a stored checkpoint is the
            // machine's RAM and disks: never another user's to read.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            let directory = builder
                .tempdir_in(capture_root)
                .map_err(|e| Error::agent("stage stored checkpoint", e.to_string()))?;
            let writer = crate::checkpoint_store::Writer::new_with_options(
                &store,
                directory.path(),
                writer_options,
            )
            .map_err(|e| Error::agent("open checkpoint store", e.to_string()))?;
            Ok((directory, writer))
        })
        .transpose()?;

    let asset_staging_root = match stored.as_ref() {
        Some((directory, _)) => directory.path().to_path_buf(),
        None => staging_root(options)?,
    };
    let temp_dir = tempfile::Builder::new()
        .prefix("checkpoint-staging-")
        .tempdir_in(asset_staging_root)
        .map_err(|error| Error::agent("create checkpoint staging", error.to_string()))?;
    let staging_dir = temp_dir.path().join("staging");
    let mut collector = AssetCollector::new(staging_dir.clone())
        .map_err(|error| Error::agent("collect checkpoint assets", error.to_string()))?;
    // Staging is only packed and discarded unless a store ingests it or the
    // prepared cache retains it; then the host's asset files can be linked in.
    let discard_staging = stored.is_none()
        && !options
            .prepared_cache_budget_bytes
            .is_some_and(|bytes| bytes > 0);
    // A store only reads its staging tree before removing it, so it may link
    // host assets and shared backing copies exactly like a discarded staging.
    let read_only_staging = discard_staging || stored.is_some();
    if read_only_staging {
        collector = collector.with_linked_host_assets();
    }
    collector
        .collect_libraries(&checkpoint_lib_dir(options)?)
        .map_err(|error| Error::agent("collect checkpoint libraries", error.to_string()))?;
    collector
        .create_storage_template()
        .map_err(|error| Error::agent("create checkpoint storage template", error.to_string()))?;
    log_phase(name, "capture_assets", &mut phase);

    // A serve process has its own lifecycle mutex, but another CLI process
    // does not share it. Use the same source lock as `machine fork` so SAVE and
    // fork can never overlap or produce two competing source generations.
    // Hold it through the RAM worker: its cgroup reservation must not race a
    // fork resizing the same scope. Release before packaging and compression.
    // RAM captured before may still be on its way to another host, and the VMM
    // keeps one captured image at a time: wait for that without the lock.
    let mut source_lock = loop {
        crate::memory_handoff::wait_until_sent(name);
        let lock = crate::agent::fork::lock_fork_source(name)?;
        if !crate::memory_handoff::is_busy(name) {
            break Some(lock);
        }
    };
    let mut memory_hold = hold_memory.then(|| crate::memory_handoff::reserve(name));
    let mut release_source = Some(release_source);
    let (config, still_frozen) =
        validated_capture_source(name, options.host_mounts, stop_after_capture)?;
    if still_frozen != frozen {
        return Err(Error::agent_conflict(
            "checkpoint machine",
            format!("machine '{name}' changed state during the capture; retry"),
        ));
    }
    let vm = config
        .vms
        .get(name)
        .expect("validated checkpoint source must remain in its loaded config");
    // Resolve the pack under the source lock, before freezing the guest or
    // recording a pause. A missing input must leave execution untouched.
    let packed_layers = checkpoint_packed_layers(name, vm)?;
    // The capture reads the disk files, so lazily restored ones are filled
    // first, while the guest still runs.
    #[cfg(unix)]
    crate::lazy_disk::settle(&crate::agent::vm_data_dir(name))?;
    // The rootfs the captured guest runs on, not whatever the host has
    // installed since: its processes keep that userland mapped.
    let rootfs_dir = checkpoint_rootfs_dir(options, vm)?;
    let agent_rootfs_digest = smolvm_pack::assets::cached_agent_rootfs_digest(&rootfs_dir)
        .map_err(|error| Error::agent("read checkpoint rootfs", error.to_string()))?;
    collector
        .collect_agent_rootfs(&rootfs_dir)
        .map_err(|error| Error::agent("collect checkpoint rootfs", error.to_string()))?;
    // The cache disk's shared base is identified, not captured. Hashing it
    // happens here, before the source is paused; a base hashed once keeps its
    // digest beside it.
    let cache_disk = match vm.cache_disk.as_ref() {
        Some(cache) => {
            let base = cache.base.canonicalize().map_err(|error| {
                Error::agent(
                    "checkpoint cache disk",
                    format!("{}: {error}", cache.base.display()),
                )
            })?;
            ensure_cache_layers_on_base(&crate::agent::vm_data_dir(name), &base)?;
            let identity = smolvm_pack::format::CheckpointCacheDisk {
                base: cache.base_name(),
                sha256: cache.base_digest()?,
                mount_path: cache.mount_path.clone(),
                slot: cache.slot,
                slot_bytes: cache.slot.then(|| cache.virtual_size()).transpose()?,
            };
            Some((base, identity))
        }
        None => None,
    };
    log_phase(name, "capture_cache_base", &mut phase);
    // This capture's place in the machine's history: a new node whose parent
    // is whatever the machine was last captured to or restored from.
    let checkpoint_id = new_checkpoint_id();
    let checkpoint_created_at =
        humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
    // Ask while the guest still runs: its agent answers for the kernel it is on.
    // A frozen guest cannot answer; record what an unreachable agent would.
    let (clock, guest_cpu_features) = if frozen {
        unanswered_guest_view()
    } else {
        checkpoint_guest_view(name)
    };
    if stop_after_capture {
        let db = crate::db::SmolvmDb::open()?;
        if !db.dependent_clones(name)?.is_empty() {
            return Err(Error::agent_conflict(
                "pause machine",
                "cannot pause a machine while branches depend on its live state",
            ));
        }
    }
    let control = crate::agent::fork::control_socket_path(name);
    // A store capture consumes the runtime's RAM image and deletes it: on
    // tmpfs it never reaches (or queues behind) the disk.
    let runtime_capture = if options.store_dir.is_some() {
        runtime_capture_dir_preferring_tmpfs(name, vm)?
    } else {
        RuntimeCapture::from(runtime_capture_dir(name, vm)?)
    };
    let runtime_snapshot = runtime_capture.path().join(ASSET_DIR);
    // The capture directory is the VMM's to write (it saves its RAM there),
    // so it is held open now, while it is the one just made, and what the
    // VMM saved is read through it ([`runtime_snapshot_file`]).
    let capture_dir = pin_last(runtime_capture.path())
        .map_err(|e| Error::agent("hold runtime checkpoint directory", e.to_string()))?;
    #[cfg(target_os = "linux")]
    let mut memory_reservation = Some(
        crate::agent::fork::ForkLineageMemoryReservation::checkpoint(name, &runtime_snapshot)?,
    );
    let retain = cfg!(target_os = "linux")
        && options
            .prepared_cache_budget_bytes
            .is_some_and(|bytes| bytes > 0)
        && smolvm_pack::extract::shared_extract_enabled();
    let sparse_capable =
        cfg!(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )) && crate::agent::fork::control_socket_cmd(&control, "SAVE_SPARSE_CAPABILITIES")?.trim()
            == "OK sparse-stream-v1 ownership-v1";
    let max_memory_image =
        max_checkpoint_memory_image(vm.mem, mounts_image_layers(vm), vm.gpu_window_mib)?;
    // A pause that will write only what has changed since the image the
    // machine was resumed from leaves the guest's memory where it lies.
    // Compacting it and hinting its free pages make a whole image smaller;
    // here they made the changes larger, since every page compaction moves is
    // a changed page (a pause straight after a resume, nothing written
    // between, wrote 5 GB), and the hint costs its wait besides.
    //
    // The image it was resumed from still has a name ([`RESUMED_BASE_DIR`]):
    // the kept image for the next resume is a copy of that one, sharing its
    // blocks, with the changes written over it. Chosen only when there is
    // room for a whole image, since the answer cannot be packed and a pause
    // that could not keep it would fail; and chosen here, before the machine
    // is captured, because the capture differs: one that is only written out
    // copies the changed pages and no others.
    #[cfg(target_os = "linux")]
    let resumed_base = (sparse_capable && stop_after_capture && stored.is_none() && !retain)
        .then(|| open_resumed_base(&crate::agent::vm_data_dir(name)))
        .flatten()
        .filter(|_| {
            free_bytes(&crate::agent::vm_data_dir(name)).is_some_and(|free| {
                free >= max_memory_image.saturating_add(KEPT_RESUME_DISK_RESERVE)
            })
        })
        .filter(|(base, _, _)| {
            crate::agent::vm_data_dir(name)
                .parent()
                .is_some_and(|dir| shares_blocks(base, dir))
        })
        .filter(|_| {
            crate::agent::fork::control_socket_cmd(&control, "SAVE_DELTA_CAPABILITIES")
                .is_ok_and(|reply| reply.trim() == "OK delta-stream-v1")
        });
    #[cfg(not(target_os = "linux"))]
    let resumed_base: Option<(std::fs::File, u64, u64)> = None;
    let writes_changes_only = resumed_base.is_some();
    // A frozen guest was synced when it froze, and cannot free pages now.
    if !frozen {
        crate::agent::fork::sync_fork_source(name)?;
        log_phase(name, "capture_sync", &mut phase);
        crate::agent::fork::trim_guest_disks(name);
        log_phase(name, "capture_trim", &mut phase);
        if !writes_changes_only {
            release_free_guest_memory(name, &control, stop_after_capture);
        }
        log_phase(name, "capture_free_memory_hint", &mut phase);
        if stop_after_capture {
            crate::remote_volume::hold_filesystems(name, &vm.remote_volumes);
            log_phase(name, "capture_hold_filesystems", &mut phase);
        }
    }
    if stop_after_capture {
        remove_paused_disks_marker(&crate::agent::vm_data_dir(name))?;
        remove_paused_resume(&crate::agent::vm_data_dir(name))?;
        publish_resume_point(PauseCaptureStage::Capturing)?;
    }
    let snapshot_dir = staging_dir.join(ASSET_DIR);
    let pause_started = std::time::Instant::now();
    // Deferred RAM capture rebases the live source's mappings. A packed
    // image's virtio-fs DAX window contains file mappings that must remain
    // intact for the source to keep executing after the checkpoint.
    // WHP only implements the eager, frozen save. Send SAVE directly rather
    // than probing deferred commands that the Windows VMM cannot handle.
    let use_deferred_save = !frozen
        && !cfg!(target_os = "windows")
        && (!cfg!(all(target_os = "linux", target_arch = "x86_64")) || !mounts_image_layers(vm));
    // A capture that stops the VM keeps it paused until the RAM is written, so
    // libkrun can read RAM it cannot retain as a generation (a fork clone's)
    // in place instead of falling back to a synchronous save.
    // A pause never resumes the source, so a VMM that reads a held guest's
    // device windows in place can save a packed machine without the
    // synchronous SAVE's extra copy. Older VMMs would rebase first, so packed
    // machines use it only when the VMM says so.
    let held_in_place = !use_deferred_save
        && stop_after_capture
        && crate::agent::fork::control_socket_cmd(&control, "SAVE_HELD_CAPABILITIES")
            .is_ok_and(|reply| reply.trim() == "OK held-windows-in-place-v1");
    // A packed machine whose RAM is a layered generation (a branch) can take
    // the deferred save after all: capturing a generation never rebases its
    // device windows. The VMM declines when the RAM is not layered, and an
    // older VMM does not know the command; both fall back to SAVE below. SAVE
    // read a branch's RAM through its mapping, which filled the source's RAM
    // and DAX-window files, and paused the guest for the whole write.
    let layered_deferred_save = !use_deferred_save
        && !frozen
        && !held_in_place
        && !stop_after_capture
        && !cfg!(target_os = "windows");
    // A frozen source is saved as it stands and never resumed: its branches
    // map its RAM.
    let command = if frozen {
        "SAVE_FROZEN"
    } else if held_in_place {
        "PREPARE_SAVE_HELD"
    } else if layered_deferred_save {
        "PREPARE_SAVE_LAYERED"
    } else if !use_deferred_save {
        "SAVE"
    } else if writes_changes_only {
        "PREPARE_SAVE_STOPPING"
    } else if stop_after_capture {
        "PREPARE_SAVE_HELD"
    } else {
        "PREPARE_SAVE"
    };
    let send = |command: &str| {
        crate::agent::fork::control_socket_cmd_with_timeout(
            &control,
            &format!("{command} {}", runtime_snapshot.display()),
            std::time::Duration::from_secs(30 * 60),
        )
    };
    // A live checkpoint resumes the source and packs SAVE's files into its own
    // durable artifact, so syncing them first would only hold the source paused
    // at the host disk's flush rate. A pause stops the source on those files,
    // so it keeps the durable SAVE. An older VMM without SAVE_UNSYNCED gets SAVE.
    let synchronous_save = || -> Result<String> {
        if stop_after_capture {
            return send("SAVE");
        }
        let reply = send("SAVE_UNSYNCED")?;
        if reply.trim() == "ERR EINVAL unknown command" {
            return send("SAVE");
        }
        Ok(reply)
    };
    let mut reply = if command == "SAVE" {
        synchronous_save()?
    } else {
        send(command)?
    };
    if frozen && reply.trim() == "ERR EINVAL unknown command" {
        return Err(Error::agent_conflict(
            "checkpoint machine",
            format!(
                "machine '{name}' is frozen as a branch base and its libkrun cannot checkpoint it; restart it under a newer smolvm"
            ),
        ));
    }
    // An older VMM captures a machine that will stop as it does any other.
    if command == "PREPARE_SAVE_STOPPING" && reply.trim() == "ERR EINVAL unknown command" {
        reply = send("PREPARE_SAVE_HELD")?;
    }
    if matches!(command, "PREPARE_SAVE_HELD" | "PREPARE_SAVE_STOPPING")
        && !held_in_place
        && reply.trim() == "ERR EINVAL unknown command"
    {
        reply = send("PREPARE_SAVE")?;
    }
    let prepared =
        (use_deferred_save || held_in_place || layered_deferred_save) && reply.starts_with("OK");
    tracing::info!(machine = name, command, reply = ?reply.trim(), "checkpoint memory protocol reply");
    // A packed machine whose held save failed goes back to SAVE, never to the
    // rebasing PREPARE_SAVE.
    if !frozen && !prepared && (held_in_place || declined_deferred_save(&reply)) {
        reply = synchronous_save()?;
        tracing::info!(machine = name, command = "SAVE", reply = ?reply.trim(), "checkpoint memory protocol reply");
    }
    if !reply.starts_with("OK") {
        let vmm_alive = vm.pid.map(crate::process::is_alive);
        return Err(Error::agent(
            "checkpoint machine",
            describe_failed_save(&reply, vmm_alive),
        ));
    }
    let mut pause = SavedVmPause {
        control,
        prepared_save: prepared.then(|| runtime_snapshot.clone()),
        // Resuming a frozen source would write RAM its branches still map.
        armed: !frozen,
    };
    #[cfg(target_os = "linux")]
    if prepared {
        memory_reservation.as_mut().unwrap().checkpoint_prepared()?;
    }
    log_phase(
        name,
        if prepared {
            "capture_prepare_memory_deferred"
        } else {
            "capture_prepare_memory_synchronous"
        },
        &mut phase,
    );
    // The source is quiesced: its disks are what the checkpoint captures.
    #[cfg(unix)]
    let captured_disks = stop_after_capture
        .then(|| disk_chain_identity(&crate::agent::vm_data_dir(name)))
        .transpose()?;
    #[cfg(not(unix))]
    let captured_disks: Option<String> = None;
    // A pause references shared fork layers rather than copying them into
    // every artifact. Stored captures reuse unchanged backing chunks by inode.
    #[cfg(unix)]
    let mut pins = (stop_after_capture && stored.is_none())
        .then(|| LayerPins::new(&crate::agent::vm_data_dir(name)))
        .transpose()?;
    #[cfg(not(unix))]
    let mut pins: Option<LayerPins> = None;
    let mut linked_heads = std::collections::HashMap::new();
    // A storage disk on a volume is not among the machine's files: what it
    // holds is copied from the volume once the source runs again. A pause
    // keeps the volume, and one asked to names it, or a clone of it.
    #[cfg(unix)]
    let carries_storage_volume = !stop_after_capture
        && !options.name_storage_volume
        && options.keep_storage_volume_as.is_none()
        && crate::mighty_volume::storage_disk_on_volume(&crate::agent::vm_data_dir(name));
    #[cfg(not(unix))]
    let carries_storage_volume = false;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let (mut checkpoint_disks, deferred_backings) = stage_disk_chains_with_links(
        &crate::agent::vm_data_dir(name),
        &snapshot_dir,
        pins.as_mut(),
        stored.is_some().then_some(&mut linked_heads),
        cache_disk.as_ref().map(|(base, _)| base.as_path()),
        stop_after_capture && stored.is_none() && !retain,
        carries_storage_volume,
    )?;
    // Its volumes too, at this same boundary: a snapshot of each, which waits
    // for what the volume has not yet sent to its store. A pause takes none:
    // the machine stops and its volumes stay as they are, and the artifact
    // names them for whoever resumes it, here or on another host.
    #[cfg(unix)]
    let mut checkpoint_volumes = if stop_after_capture {
        crate::mighty_volume::of_paused(&crate::agent::vm_data_dir(name))?
    } else {
        crate::mighty_volume::snapshot_for_checkpoint(&crate::agent::vm_data_dir(name))?
    };
    #[cfg(not(unix))]
    let checkpoint_volumes = Vec::new();
    if !stop_after_capture {
        pause.resume()?;
    }
    #[cfg(unix)]
    let storage_copy = if carries_storage_volume {
        let copy = crate::mighty_volume::StorageDiskCopy::at_checkpoint(
            &crate::agent::vm_data_dir(name),
            &mut checkpoint_volumes,
        )?;
        checkpoint_disks.insert(0, copied_storage_disk(copy.size()?)?);
        Some(copy)
    } else {
        None
    };
    #[cfg(unix)]
    let storage_volume_kept = match options.keep_storage_volume_as.as_deref() {
        Some(kept) if !stop_after_capture => crate::mighty_volume::keep_volume(
            &crate::agent::vm_data_dir(name),
            &mut checkpoint_volumes,
            "/",
            kept,
        )?,
        _ => false,
    };
    #[cfg(unix)]
    for (path, kept) in &options.keep_volumes_as {
        let dir = crate::agent::vm_data_dir(name);
        if !crate::mighty_volume::keep_volume(&dir, &mut checkpoint_volumes, path, kept)? {
            return Err(Error::config(
                "checkpoint volume names",
                format!("the machine has no volume at '{path}'"),
            ));
        }
    }
    #[cfg(not(unix))]
    let storage_volume_kept = false;
    log_phase(
        name,
        if stop_after_capture {
            "capture_disks_held"
        } else {
            "capture_disks_and_resume"
        },
        &mut phase,
    );
    let source_pause = pause_started.elapsed();
    // The store ingests the staging tree, so it needs every layer as a file.
    // A packed artifact takes backing layers straight from the source.
    let deferred_backings = if stored.is_some() {
        deferred_backings.stage_copies()?;
        log_phase(name, "capture_backings", &mut phase);
        None
    } else {
        Some(deferred_backings)
    };

    // Only a prepared save is streamed, so only one can be asked for its
    // changes alone.
    let resumed_base = resumed_base.filter(|_| prepared);
    let mut sparse_socket = if prepared && sparse_capable {
        let stream = connect_control(&pause.control)
            .map_err(|e| Error::agent("connect sparse checkpoint stream", e))?;
        let mut stream = MemoryStream::new(stream)
            .map_err(|e| Error::agent("configure sparse checkpoint stream", e.to_string()))?;
        match &resumed_base {
            Some((_, device, inode)) => writeln!(
                stream.socket,
                "FINISH_SAVE_DELTA {device} {inode} {}",
                runtime_snapshot.display()
            ),
            None => writeln!(
                stream.socket,
                "FINISH_SAVE_SPARSE {}",
                runtime_snapshot.display()
            ),
        }
        .map_err(|e| Error::agent("request sparse checkpoint stream", e.to_string()))?;
        Some(stream)
    } else {
        None
    };
    let mut streamed_memory = match sparse_socket.as_mut() {
        Some(stream) => {
            let memory_due = stream.memory_due.clone();
            let memory =
                smolvm_pack::checkpoint_stream::CheckpointStream::read(stream, max_memory_image)
                    .map_err(|e| Error::agent("read sparse checkpoint boundary", e.to_string()))?;
            // The VMM has scanned its RAM to send that map: only the RAM follows.
            memory_due.store(true, std::sync::atomic::Ordering::Relaxed);
            Some(memory)
        }
        None => None,
    };
    // Retention needs the unpacked RAM image the streamed path never writes, so
    // the stream writes it too: only the pages in use, beside the staging tree
    // so packing does not pick it up. Sparse, it is a fraction of full RAM.
    let prepared_memory = temp_dir.path().join("prepared-memory.bin");
    if let Some(stream) = streamed_memory.as_mut().filter(|_| retain) {
        match create_private_file(&prepared_memory) {
            Ok(file) => stream.copy_memory_to(file),
            Err(error) => tracing::warn!(%error, "streamed checkpoint will not be retained"),
        }
    }

    // A pause keeps its resume inputs unpacked beside the machine as it packs
    // them, so a resume on this host installs them without decoding the
    // artifact. Only a streamed RAM image can be copied as it is packed, and
    // only while the host keeps a reserve of disk beyond the whole RAM size.
    #[cfg(target_os = "linux")]
    let room_to_keep = |stream: &smolvm_pack::checkpoint_stream::CheckpointStream<'_>| {
        free_bytes(&crate::agent::vm_data_dir(name)).is_some_and(|free| {
            free >= stream.memory_len().saturating_add(KEPT_RESUME_DISK_RESERVE)
        })
    };
    #[cfg(not(target_os = "linux"))]
    let room_to_keep = |_: &smolvm_pack::checkpoint_stream::CheckpointStream<'_>| false;
    // A pause on this host writes the machine's RAM once, to the image its
    // resume maps, and its artifact says the RAM is there and does not hold
    // it too: written twice, a pause took twice as long as its disk needed
    // (8 GiB in 46 s on a disk that writes 390 MB/s).
    let mut kept_memory: Option<std::fs::File> = None;
    let kept_resume = match streamed_memory.as_ref() {
        Some(stream)
            if stop_after_capture && stored.is_none() && !retain && room_to_keep(stream) =>
        {
            match KeptResume::begin(&crate::agent::vm_data_dir(name)) {
                Ok((kept, memory)) => {
                    kept_memory = Some(memory);
                    Some(kept)
                }
                Err(error) => {
                    tracing::warn!(%error, "pause will resume by extracting its artifact");
                    None
                }
            }
        }
        _ => None,
    };
    // Only the changes came: they are laid over a copy of the image they
    // were taken from, and without one there is nothing to pause to.
    if streamed_memory
        .as_ref()
        .is_some_and(|stream| stream.is_delta())
    {
        let (Some(kept), Some((base, _, _))) = (kept_resume.as_ref(), resumed_base.as_ref()) else {
            return Err(Error::agent(
                "pause machine",
                "the runtime sent only the changed RAM and the image to lay it over could not be kept",
            ));
        };
        kept_memory = Some(kept.memory_from(base)?);
    }

    let mut stored = stored;
    let hold_memory = hold_memory && (streamed_memory.is_some() || !prepared);
    // RAM the VMM saved to a file, held for another host as it is.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut held_file: Option<crate::memory_handoff::Input> = None;
    let stored_memory = if let Some((_, writer)) = stored.as_mut() {
        if hold_memory {
            #[cfg(target_os = "linux")]
            if !prepared {
                let file = runtime_snapshot_file(&capture_dir, "memory.bin")
                    .map_err(|e| Error::agent("read checkpoint memory", e.to_string()))?;
                let input = crate::memory_handoff::Input::file(file)
                    .map_err(|e| Error::agent("read checkpoint memory", e.to_string()))?;
                if input.image_len() == 0 || input.image_len() > max_memory_image {
                    return Err(Error::agent(
                        "hold checkpoint memory",
                        "checkpoint RAM image exceeds configured memory layout",
                    ));
                }
                held_file = Some(input);
            }
            None
        } else if let Some(stream) = streamed_memory.as_mut() {
            let memory = writer
                .ingest_sparse_memory(stream)
                .map_err(|e| Error::agent("store sparse checkpoint memory", e.to_string()))?;
            pause.prepared_save = None;
            Some(memory)
        } else if prepared {
            let stream = connect_control(&pause.control)
                .map_err(|e| Error::agent("connect checkpoint stream", e))?;
            let mut stream = MemoryStream::new(stream)
                .map_err(|e| Error::agent("configure checkpoint stream", e.to_string()))?;
            writeln!(
                stream.socket,
                "FINISH_SAVE_STREAM {}",
                runtime_snapshot.display()
            )
            .map_err(|e| Error::agent("request checkpoint stream", e.to_string()))?;
            // This stream has no map: the VMM sends nothing until its copy of
            // the RAM is complete, and the RAM straight after its first byte.
            let mut first = [0; 1];
            stream
                .read_exact(&mut first)
                .map_err(|e| Error::agent("store checkpoint memory", e.to_string()))?;
            stream
                .memory_due
                .store(true, std::sync::atomic::Ordering::Relaxed);
            let memory = writer
                .ingest_memory(&mut first.as_slice().chain(&mut stream), max_memory_image)
                .map_err(|e| Error::agent("store checkpoint memory", e.to_string()))?;
            let mut reply = String::new();
            stream
                .take(4096)
                .read_to_string(&mut reply)
                .map_err(|e| Error::agent("complete checkpoint stream", e.to_string()))?;
            tracing::info!(machine = name, command = "FINISH_SAVE_STREAM", reply = ?reply.trim(), "checkpoint memory protocol reply");
            if !reply.starts_with("OK saved (") {
                return Err(Error::agent("complete checkpoint stream", reply));
            }
            pause.prepared_save = None;
            Some(memory)
        } else {
            let mut file = runtime_snapshot_file(&capture_dir, "memory.bin")
                .map_err(|e| Error::agent("read checkpoint memory", e.to_string()))?;
            let size = file
                .metadata()
                .map_err(|e| Error::agent("inspect checkpoint memory", e.to_string()))?
                .len();
            if size == 0 || size > max_memory_image {
                return Err(Error::agent(
                    "store checkpoint memory",
                    "checkpoint RAM image exceeds configured memory layout",
                ));
            }
            Some(
                writer
                    .ingest_sparse_file("checkpoint/memory.bin", 0o600, &mut file)
                    .map_err(|e| Error::agent("store checkpoint memory", e.to_string()))?,
            )
        }
    } else {
        if prepared && streamed_memory.is_none() {
            let reply = crate::agent::fork::control_socket_cmd_with_timeout(
                &pause.control,
                &format!("FINISH_SAVE {}", runtime_snapshot.display()),
                std::time::Duration::from_secs(30 * 60),
            )?;
            tracing::info!(machine = name, command = "FINISH_SAVE", reply = ?reply.trim(), "checkpoint memory protocol reply");
            if !reply.starts_with("OK") {
                return Err(Error::agent("finish checkpoint", reply));
            }
            pause.prepared_save = None;
        }
        None
    };
    log_phase(
        name,
        if streamed_memory.is_some() {
            "capture_stream_boundary"
        } else {
            "capture_finish_memory"
        },
        &mut phase,
    );
    #[cfg(target_os = "linux")]
    if streamed_memory.is_none() {
        drop(memory_reservation.take());
    }
    // Export sparse files after resume; streamed RAM is already in the store.
    for file in ["checkpoint.bin", "memory.bin", "manifest.bin"] {
        if file == "memory.bin"
            && (stored_memory.is_some() || streamed_memory.is_some() || held_file.is_some())
        {
            continue;
        }
        if let Some(stream) = &streamed_memory {
            let bytes = match file {
                "checkpoint.bin" => stream.state(),
                "manifest.bin" => stream.layout(),
                _ => unreachable!("memory payload is streamed separately"),
            };
            // The VMM may write this directory too: replace, never write
            // through a link it left.
            crate::nofollow::replace_file(&snapshot_dir.join(file), bytes, 0o600)
                .map_err(|e| Error::agent("stage streamed checkpoint metadata", e.to_string()))?;
            continue;
        }
        // What the VMM saved, as the VMM's own regular file in the held
        // capture directory: never a link it left, nor a FIFO.
        let source = runtime_snapshot_file(&capture_dir, file)
            .map_err(|e| Error::agent("stage checkpoint files", format!("{file}: {e}")))?;
        let saved = capture_dir
            .pin(ASSET_DIR, false)
            .map_err(|e| Error::agent("stage checkpoint files", e.to_string()))?;
        if file == "memory.bin"
            && prepared
            && link_completed_memory(&saved.join(file), &snapshot_dir.join(file))?
        {
            continue;
        }
        // A tree that is only packed reads the saved RAM where it is, rather
        // than copying gigabytes the packer reads once anyway.
        if file == "memory.bin"
            && discard_staging
            && std::fs::hard_link(saved.join(file), snapshot_dir.join(file)).is_ok()
        {
            if same_file(&source, &snapshot_dir.join(file)) {
                continue;
            }
            let _ = std::fs::remove_file(snapshot_dir.join(file));
        }
        crate::disk_utils::clone_or_copy_file(
            &crate::disk_utils::descriptor_path(&source, &saved.join(file)),
            &snapshot_dir.join(file),
        )?;
    }
    log_phase(name, "capture_stage_memory", &mut phase);

    let assets = crate::pack_export::FromVmAssets {
        mode: PackMode::Vm,
        image: None,
        image_env: Vec::new(),
        image_user: None,
        layer_bytes: 0,
    };
    let platform = format!("linux/{}", crate::platform::Arch::current().oci_arch());
    let host_platform = crate::platform::Platform::current()
        .host_oci_platform()
        .to_string();
    let mut manifest = PackManifest::new(
        format!("vm://{name}"),
        "none".to_string(),
        platform,
        host_platform.clone(),
    );
    crate::pack_export::seed_manifest_from_vm(&mut manifest, vm, &assets);
    // A normal VM-mode pack supplies `/bin/sh` when the source has no explicit
    // entrypoint because it packages a flattened rootfs. A live checkpoint must
    // preserve the exact OCI launch vector instead: injecting `/bin/sh` turns a
    // valid `python3 ...` workload into the invalid `/bin/sh python3 ...` after
    // the restored machine's first ordinary cold restart.
    manifest.entrypoint = vm.entrypoint.clone();
    manifest.cpus = vm.cpus;
    manifest.mem = vm.mem;
    let host_image = checkpoint_host_image(vm, &snapshot_dir)?;
    let credential_ca = checkpoint_credential_ca(name, vm, &snapshot_dir)?;
    let host_mounts = if options.host_mounts {
        checkpoint_host_mounts(vm)
    } else {
        Vec::new()
    };
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut storage_gib = vm
        .storage_gb
        .unwrap_or(crate::storage::DEFAULT_STORAGE_SIZE_GIB);
    // A volume has the size it was made with, whatever the record says.
    #[cfg(unix)]
    if let Some(copy) = &storage_copy {
        storage_gib = copy.size()?.div_ceil(1 << 30);
    }
    manifest.checkpoint = Some(PortableCheckpointManifest {
        memory_kept_beside: hold_memory || (streamed_memory.is_some() && kept_memory.is_some()),
        volumes: checkpoint_volumes,
        version: FORMAT_VERSION,
        runtime_abi: captured_runtime_abi(&host_platform, &snapshot_dir.join("checkpoint.bin"))?
            .to_string(),
        host_platform,
        cpu_contract: checkpoint_cpu_contract()?,
        cpus: vm.cpus,
        memory_mib: vm.mem,
        gpu_window_mib: vm.gpu_window_mib,
        // Persist the effective sizes, not the optional user overrides. This
        // keeps the artifact self-describing if runtime defaults change before
        // it is restored on another host.
        storage_gib: Some(storage_gib),
        overlay_gib: Some(
            vm.overlay_gb
                .unwrap_or(crate::storage::DEFAULT_OVERLAY_SIZE_GIB),
        ),
        disk_durability: Some(
            match vm.disk_durability {
                crate::data::resources::DiskDurability::Full => "full",
                crate::data::resources::DiskDurability::Deferred => "deferred",
            }
            .to_string(),
        ),
        device_profile: checkpoint_device_profile(
            packed_layers.is_some() || host_image.is_some(),
            host_image
                .as_ref()
                .is_some_and(|image| image.archive.is_some()),
            &host_mounts,
            !vm.remote_volumes.is_empty(),
        )
        .to_string(),
        state: describe_asset(
            &snapshot_dir.join("checkpoint.bin"),
            "checkpoint/checkpoint.bin",
        )?,
        // Guest RAM is a sparse logical image and may be many GiB even when
        // very little is resident. The pack container verifies its compressed
        // bytes; hashing the expanded holes again makes import scale with the
        // configured RAM limit instead of the checkpoint's physical size.
        memory: match stored_memory.as_ref() {
            Some(memory) => CheckpointAsset {
                path: "checkpoint/memory.bin".into(),
                size: crate::checkpoint_store::logical_size(memory),
                sha256: String::new(),
            },
            None => match &streamed_memory {
                Some(stream) => CheckpointAsset {
                    path: "checkpoint/memory.bin".into(),
                    size: stream.memory_len(),
                    sha256: String::new(),
                },
                None if held_file.is_some() => CheckpointAsset {
                    path: "checkpoint/memory.bin".into(),
                    size: held_file.as_ref().map_or(0, |input| input.image_len()),
                    sha256: String::new(),
                },
                None => describe_sparse_asset(
                    &snapshot_dir.join("memory.bin"),
                    "checkpoint/memory.bin",
                )?,
            },
        },
        layout: describe_asset(
            &snapshot_dir.join("manifest.bin"),
            "checkpoint/manifest.bin",
        )?,
        disks: checkpoint_disks,
        workload: checkpoint_workload(name, vm),
        network: Some(checkpoint_network(vm)),
        host_mounts,
        remote_volumes: crate::remote_volume::describe(&vm.remote_volumes),
        packed_layers,
        host_image,
        lineage: Some(smolvm_pack::format::CheckpointLineage {
            id: checkpoint_id.clone(),
            parent: vm.checkpoint_head.clone(),
            machine: name.to_string(),
            created_at: checkpoint_created_at.clone(),
        }),
        payload: Default::default(),
        history: Vec::new(),
        base: None,
        credential_ca,
        clock,
        guest_cpu_features,
        cache_disk: cache_disk.map(|(_, identity)| identity),
        agent_rootfs_digest: Some(agent_rootfs_digest),
        nested_virt: vm.nested_virt.unwrap_or(false),
        settings: checkpoint_settings(vm),
    });
    manifest.assets = collector.into_inventory();
    log_phase(name, "capture_manifest", &mut phase);
    // Everything consumed below is capture-owned. Packaging and publication
    // must not serialize new branches or other operations on the live source.
    if !stop_after_capture {
        #[cfg(target_os = "linux")]
        if streamed_memory.is_some() {
            // Pause keeps this lock through durability and shutdown. Marking
            // it released would make reservation cleanup lock it a second time.
            memory_reservation
                .as_mut()
                .unwrap()
                .allow_concurrent_branches();
        }
        drop(source_lock.take());
        release_source.take().unwrap()();
    }
    #[cfg(unix)]
    if let Some(copy) = storage_copy {
        copy.write_to(&snapshot_dir.join("disks/storage/0"))?;
        log_phase(name, "capture_storage_volume", &mut phase);
    }

    if let Some((directory, mut writer)) = stored {
        // A restored machine's read-only disk bases are inodes of the tree
        // it was restored from; their chunks are already known.
        let known = match (options.store_dir.as_ref(), vm.checkpoint_head.as_deref()) {
            (Some(store), Some(parent)) => crate::checkpoint_delta::known_files_for(store, parent),
            _ => Default::default(),
        };
        let mut files = writer
            .ingest_tree_known(&staging_dir, &known, &linked_heads)
            .map_err(|e| Error::agent("store checkpoint assets", e.to_string()))?;
        match stored_memory {
            Some(memory) => files.push(memory),
            None if hold_memory => {}
            None => unreachable!("stored capture has a RAM index"),
        }
        log_phase(name, "capture_store_assets", &mut phase);
        // Only compressed objects and the index are published. Keeping these
        // assets inside owned staging also makes interrupted captures reclaimable.
        temp_dir
            .close()
            .map_err(|e| Error::agent("remove checkpoint staging", e.to_string()))?;
        // Keep the parent's generations in this checkpoint so it can restore
        // any point in its history on its own; unchanged chunks are links.
        let store = options
            .store_dir
            .as_ref()
            .and_then(|store| store.canonicalize().ok());
        if let (Some(store), Some(parent)) = (store.as_ref(), vm.checkpoint_head.as_deref()) {
            match crate::checkpoint_store::find_generation_source(store, parent) {
                Ok(Some((source, own))) => {
                    let start = (!own).then_some(parent);
                    match writer.retain_generations_from(directory.path(), &source, start, history)
                    {
                        Ok(retained) => {
                            tracing::info!(retained, parent, "checkpoint history retained")
                        }
                        Err(error) => {
                            tracing::warn!(%error, parent, "checkpoint history not retained")
                        }
                    }
                }
                Ok(None) => tracing::info!(
                    parent,
                    "parent checkpoint not in this store; history starts here"
                ),
                Err(error) => {
                    tracing::warn!(%error, parent, "checkpoint lineage index unreadable")
                }
            }
        }
        let stats = writer
            .write_index(directory.path(), manifest, files)
            .map_err(|e| Error::agent("finish checkpoint index", e.to_string()))?;
        tracing::info!(
            new_logical_bytes = stats.new_logical_bytes,
            new_compressed_bytes = stats.new_bytes,
            reused_bytes = stats.reused_bytes,
            zero_bytes = stats.zero_bytes,
            "checkpoint objects stored"
        );
        let unpublished = UnpublishedCheckpoint {
            directory,
            writer,
            output: output.to_path_buf(),
            store,
            record: crate::checkpoint_store::LineageRecord {
                id: checkpoint_id.clone(),
                parent: vm.checkpoint_head.clone(),
                machine: name.to_string(),
                created_at: checkpoint_created_at.clone(),
                path: String::new(),
            },
        };
        let published = match defer_publish {
            Some(deferred) => {
                *deferred = Some(unpublished);
                false
            }
            None => {
                unpublished.publish(false)?;
                log_phase(name, "capture_store_publish", &mut phase);
                true
            }
        };
        if stop_after_capture {
            publish_resume_point(PauseCaptureStage::Durable)?;
            pause.stop(name)?;
            record_paused_disks(
                &crate::agent::vm_data_dir(name),
                output,
                captured_disks.as_deref(),
            );
        }
        if published {
            set_checkpoint_head(name, &checkpoint_id);
        }
        let held_memory = if hold_memory {
            let input = match (held_file, streamed_memory.take()) {
                (Some(input), _) => input,
                (None, Some(stream)) => {
                    let len = stream.memory_len();
                    let ranges = stream.into_ranges().ok_or_else(|| {
                        Error::agent("hold checkpoint memory", "the RAM stream was already read")
                    })?;
                    let socket = sparse_socket
                        .take()
                        .expect("streamed RAM comes from its socket");
                    crate::memory_handoff::Input::stream(len, ranges, Box::new(socket))
                }
                (None, None) => unreachable!("held RAM is streamed or saved to a file"),
            };
            // The VMM finishes the save as it is read, or drops it when its
            // socket closes. Until then its memory is accounted for, and the
            // directory it writes its own files to is kept.
            pause.prepared_save = None;
            #[cfg(target_os = "linux")]
            let accounted = memory_reservation.take();
            let reservation = memory_hold.take().expect("reserved before the capture");
            Some(crate::memory_handoff::hold(
                reservation,
                input,
                move || {
                    #[cfg(target_os = "linux")]
                    drop(accounted);
                    drop(runtime_capture);
                },
            )?)
        } else {
            None
        };
        return Ok(CaptureResult {
            held_memory,
            storage_volume_kept,
            size_bytes: stats.new_bytes,
            reused_bytes: stats.reused_bytes,
            source_pause: if stop_after_capture {
                pause_started.elapsed()
            } else {
                source_pause
            },
            elapsed: started.elapsed(),
        });
    }

    let mut collector = AssetCollector::new(staging_dir.clone())
        .map_err(|error| Error::agent("collect checkpoint assets", error.to_string()))?;
    // Retention keeps the staging tree as this artifact's extraction, so it
    // gets the layers as files too, but only after the artifact is published.
    let retained_backings = match deferred_backings {
        Some(deferred) => {
            let copies = retain.then(|| deferred.try_clone()).transpose()?;
            deferred.pack_from_source(&mut collector)?;
            copies
        }
        None => None,
    };
    #[cfg(not(target_os = "linux"))]
    let _ = retained_backings;
    let packer = Packer::new(manifest)
        .with_asset_collector(collector)
        .with_direct_artifact_io();
    let kept_beside = match (streamed_memory.as_mut(), kept_memory.as_ref()) {
        (Some(stream), Some(memory)) => {
            let written = stream
                .write_memory_over(memory)
                .map_err(|error| Error::agent("keep paused RAM", error.to_string()))?;
            tracing::info!(
                machine = name,
                written_bytes = written,
                changed_only = stream.is_delta(),
                "paused RAM written to its kept image"
            );
            true
        }
        _ => false,
    };
    let (info, identity) = if kept_beside {
        packer.pack_artifact(output).map(|info| (info, None))
    } else if let Some(stream) = streamed_memory.as_mut() {
        packer
            .pack_checkpoint_stream(output, stream)
            .map(|info| (info, None))
    } else if retain {
        packer
            .pack_artifact_with_identity(output)
            .map(|(info, identity)| (info, Some(identity)))
    } else {
        packer.pack_artifact(output).map(|info| (info, None))
    }
    .map_err(|error| Error::agent("pack checkpoint", error.to_string()))?;
    if let Some(kept) = kept_resume {
        let copied = kept_beside
            || streamed_memory
                .as_ref()
                .is_some_and(|stream| stream.memory_copied());
        kept.finish(copied, &snapshot_dir, output);
        if kept_beside {
            // The image is the only copy: it is on the disk, and its record
            // with it, before the pause says the machine may stop.
            wait_for_kept_resume_publication();
            let record =
                paused_resume_dir(&crate::agent::vm_data_dir(name))?.join(PAUSED_RESUME_RECORD);
            if std::fs::symlink_metadata(&record).is_err() {
                return Err(Error::agent(
                    "pause machine",
                    "the paused RAM image could not be made durable",
                ));
            }
        }
    }
    // A streamed capture is retainable only once its RAM copy is complete.
    #[cfg(target_os = "linux")]
    let retain = retain
        && streamed_memory
            .as_ref()
            .is_none_or(|stream| stream.memory_copied());
    #[cfg(target_os = "linux")]
    let streamed = streamed_memory.is_some();
    if streamed_memory.is_some() {
        pause.prepared_save = None;
        #[cfg(target_os = "linux")]
        drop(memory_reservation.take());
    }
    log_phase(name, "capture_pack", &mut phase);
    #[cfg(not(target_os = "linux"))]
    let _ = identity;
    #[cfg(not(target_os = "linux"))]
    let _ = defer_retain;
    #[cfg(target_os = "linux")]
    if retain {
        let budget = options.prepared_cache_budget_bytes.unwrap_or(0);
        let job = DeferredRetain(Box::new(move |artifact: &Path| {
            if let Some(Err(error)) = retained_backings.map(DeferredBackings::stage_copies) {
                tracing::warn!(%error, "prepared checkpoint unavailable; durable artifact remains usable");
                return;
            }
            if streamed {
                if let Err(error) =
                    std::fs::rename(&prepared_memory, snapshot_dir.join("memory.bin"))
                {
                    tracing::warn!(%error, "prepared checkpoint unavailable; durable artifact remains usable");
                    return;
                }
            }
            if let Err(error) = crate::artifact_cache::retain_prepared_checkpoint_with_identity(
                artifact,
                &staging_dir,
                identity.as_ref(),
            ) {
                tracing::warn!(%error, "prepared checkpoint unavailable; durable artifact remains usable");
            }
            match crate::artifact_cache::prune_prepared_checkpoints(budget) {
                Ok(true) => {}
                Ok(false) => tracing::info!(
                    "prepared checkpoints not pruned: the cache is in use; the next capture prunes"
                ),
                Err(error) => tracing::warn!(%error, "could not prune prepared checkpoints"),
            }
            // The staging tree is consumed by retention or discarded here.
            drop(temp_dir);
        }));
        match defer_retain {
            Some(slot) => *slot = Some(job),
            None => job.run(output),
        }
        log_phase(name, "capture_retain_prepared", &mut phase);
    }
    if stop_after_capture {
        #[cfg(unix)]
        if let Some(pins) = &pins {
            pins.commit(output)?;
        }
        publish_resume_point(PauseCaptureStage::Durable)?;
        pause.stop(name)?;
        record_paused_disks(
            &crate::agent::vm_data_dir(name),
            output,
            captured_disks.as_deref(),
        );
    }
    set_checkpoint_head(name, &checkpoint_id);
    crate::usage::on_checkpoint(
        name,
        crate::db::SmolvmDb::open()
            .ok()
            .and_then(|db| db.get_vm(name).ok().flatten())
            .as_ref(),
    );
    Ok(CaptureResult {
        held_memory: None,
        storage_volume_kept,
        reused_bytes: 0,
        size_bytes: info.total_size,
        source_pause: if stop_after_capture {
            pause_started.elapsed()
        } else {
            source_pause
        },
        elapsed: started.elapsed(),
    })
}

fn checkpoint_workload(name: &str, vm: &VmRecord) -> Option<CheckpointWorkload> {
    // A host-fetched image is named by the registry reference it came from:
    // its local archive exists only on this host.
    let image = vm.host_fetched_origin().or_else(|| vm.image.clone())?;
    Some(CheckpointWorkload {
        image,
        user: vm.user.clone(),
        overlay_owner: crate::workload::persistent_overlay_owner_with_lineage(
            name,
            vm.golden.as_deref(),
            vm.overlay_lineage(),
        ),
        restart_policy: vm.restart.policy.to_string(),
        restart_max_retries: vm.restart.max_retries,
        restart_max_backoff_secs: vm.restart.max_backoff_secs,
    })
}

/// Return the strict host CPU feature fingerprint used for snapshot matching.
pub fn cpu_fingerprint() -> Result<String> {
    let mut identity = format!(
        "platform={}\n",
        crate::platform::Platform::current().host_oci_platform()
    );
    #[cfg(target_os = "linux")]
    {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|error| Error::agent("fingerprint CPU", error.to_string()))?;
        let accepted = [
            "vendor_id",
            "cpu family",
            "model",
            "stepping",
            "flags",
            "Features",
            "CPU implementer",
            "CPU architecture",
            "CPU variant",
            "CPU part",
            "CPU revision",
        ];
        for line in cpuinfo.lines().take_while(|line| !line.trim().is_empty()) {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if accepted.contains(&key.trim()) {
                identity.push_str(key.trim());
                identity.push('=');
                identity.push_str(
                    value
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .as_str(),
                );
                identity.push('\n');
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new(MACOS_SYSCTL)
            .args(["-n", "machdep.cpu.brand_string", "hw.model"])
            .output()
            .map_err(|error| Error::agent("fingerprint CPU", error.to_string()))?;
        if !output.status.success() {
            return Err(Error::agent(
                "fingerprint CPU",
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        identity.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    #[cfg(target_os = "windows")]
    {
        identity.push_str(&std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default());
        identity.push('\n');
        identity.push_str(&std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_default());
    }
    Ok(hex::encode(Sha256::digest(identity.as_bytes())))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn linux_cpu_vendor(cpuinfo: &str) -> Option<String> {
    cpuinfo
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "vendor_id")
                .then(|| value.trim().to_string())
                .filter(|vendor| !vendor.is_empty() && vendor.len() <= 64)
        })
}

fn cpu_vendor() -> Result<Option<String>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|error| Error::agent("identify CPU vendor", error.to_string()))?;
        Ok(linux_cpu_vendor(&cpuinfo))
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        Ok(None)
    }
}

/// Architectural features a guest on this aarch64 host can use, by name.
///
/// The guest sees the host's own ID registers, so the host's feature set is the
/// guest's feature set — with one deliberate subtraction: libkrun masks SME out
/// of `ID_AA64PFR1_EL1` before the guest runs, because a guest that sees SME
/// "will break after enabling the MMU". Anything SME is therefore invisible to
/// the guest on every host and must not enter the contract, or checkpoints would
/// be refused over a feature no guest can reach.
///
/// Names are the ARM `FEAT_*` identifiers, which both platforms already speak:
/// macOS publishes them through `sysctl hw.optional.arm.*`, Linux through the
/// `Features` line in `/proc/cpuinfo`.
#[cfg(target_arch = "aarch64")]
fn aarch64_guest_features() -> Result<Vec<String>> {
    // The host's CPU does not change under a running process, and a restore
    // or resume asks more than once.
    static FEATURES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    if let Some(features) = FEATURES.get() {
        return Ok(features.clone());
    }
    let mut features = collect_aarch64_host_features()?;
    features.retain(|name| !is_masked_from_guest(name));
    features.sort();
    features.dedup();
    Ok(FEATURES.get_or_init(|| features).clone())
}

/// Features the VMM removes before the guest ever sees them. Keep in step with
/// libkrun's vCPU setup.
#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
fn is_masked_from_guest(name: &str) -> bool {
    // libkrun: `val & !AA64PFR1_EL1_SMEMASK`. Covers FEAT_SME, FEAT_SME2 and
    // every SME_* sub-feature.
    name.contains("SME")
}

/// sysctl lives in /usr/sbin, which a daemon's or service's PATH often lacks.
#[cfg(target_os = "macos")]
const MACOS_SYSCTL: &str = "/usr/sbin/sysctl";

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
fn collect_aarch64_host_features() -> Result<Vec<String>> {
    // Only the `hw.optional` subtree is read below, and asking for it alone
    // is several times quicker than `sysctl -a`.
    let output = std::process::Command::new(MACOS_SYSCTL)
        .arg("hw.optional")
        .output()
        .map_err(|error| Error::agent("read CPU features", error.to_string()))?;
    if !output.status.success() {
        return Err(Error::agent(
            "read CPU features",
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    Ok(parse_macos_features(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Pull the enabled `FEAT_*` names out of `sysctl hw.optional`.
///
/// macOS reports one line per feature, `hw.optional.arm.FEAT_X: 1`, where 0
/// means the silicon lacks it. Separated from the command so the parsing is
/// testable against recorded output from real machines.
// The two parsers below are pure string functions. They are compiled on every
// aarch64 host and under `cfg(test)` everywhere, so macOS CI exercises the Linux
// parser and vice versa; each is used by exactly one OS at runtime, hence the
// dead-code allowance.
#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
fn parse_macos_features(sysctl_output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in sysctl_output.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "hw.optional.floatingpoint" && value.trim() == "1" {
            out.push("FEAT_FP".to_string());
        }
        let Some(name) = key.trim().strip_prefix("hw.optional.arm.") else {
            continue;
        };
        if value.trim() == "1" && !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn collect_aarch64_host_features() -> Result<Vec<String>> {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
        .map_err(|error| Error::agent("read CPU features", error.to_string()))?;
    let mut features = parse_linux_features(&cpuinfo);
    // Linux hides SSBS from its own programs on cores with erratum 3194386
    // (Neoverse V2, such as Google Axion), but KVM still gives it to guests. A
    // guest's features are what KVM offers, so ask it.
    if !features.iter().any(|name| name == "FEAT_SSBS")
        && kvm_guest_id_aa64pfr1().is_some_and(id_aa64pfr1_has_ssbs)
    {
        features.push("FEAT_SSBS".to_string());
    }
    Ok(features)
}

/// Whether `ID_AA64PFR1_EL1` reports SSBS (field bits 7:4, non-zero).
#[cfg(any(all(target_arch = "aarch64", target_os = "linux"), test))]
#[allow(dead_code)]
fn id_aa64pfr1_has_ssbs(value: u64) -> bool {
    (value >> 4) & 0xf != 0
}

/// `ID_AA64PFR1_EL1` as KVM presents it to a guest on this host, read from a
/// scratch vCPU, or `None` when KVM is unavailable. Read once per process: the
/// host's CPUs do not change under it.
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn kvm_guest_id_aa64pfr1() -> Option<u64> {
    static VALUE: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *VALUE.get_or_init(read_kvm_guest_id_aa64pfr1)
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn read_kvm_guest_id_aa64pfr1() -> Option<u64> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // From <linux/kvm.h> for arm64. `Ioctl` is the request type of this libc
    // (glibc and musl differ).
    const KVM_CREATE_VM: libc::Ioctl = 0xAE01;
    const KVM_CREATE_VCPU: libc::Ioctl = 0xAE41;
    const KVM_ARM_PREFERRED_TARGET: libc::Ioctl = 0x8020_AEAF_u32 as libc::Ioctl;
    const KVM_ARM_VCPU_INIT: libc::Ioctl = 0x4020_AEAE;
    const KVM_GET_ONE_REG: libc::Ioctl = 0x4010_AEAB;
    // KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | op0=3, op1=0,
    // CRn=0, CRm=4, op2=1 (ID_AA64PFR1_EL1).
    const ID_AA64PFR1_EL1: u64 = 0x6030_0000_0013_C021;

    #[repr(C)]
    #[derive(Default)]
    struct VcpuInit {
        target: u32,
        features: [u32; 7],
    }
    #[repr(C)]
    struct OneReg {
        id: u64,
        addr: u64,
    }

    let owned = |fd: libc::c_int| (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
    // SAFETY: plain open(2) of a NUL-terminated path; the fd is owned below.
    let kvm = owned(unsafe { libc::open(c"/dev/kvm".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) })?;
    // SAFETY: each ioctl gets the fd it is defined on and, where it takes one,
    // a pointer to a live, correctly sized `repr(C)` value; every returned fd
    // is owned (and closed) by an `OwnedFd`.
    unsafe {
        let vm = owned(libc::ioctl(kvm.as_raw_fd(), KVM_CREATE_VM, 0))?;
        let vcpu = owned(libc::ioctl(vm.as_raw_fd(), KVM_CREATE_VCPU, 0))?;
        let mut init = VcpuInit::default();
        if libc::ioctl(vm.as_raw_fd(), KVM_ARM_PREFERRED_TARGET, &mut init) != 0 {
            return None;
        }
        if libc::ioctl(vcpu.as_raw_fd(), KVM_ARM_VCPU_INIT, &init) != 0 {
            return None;
        }
        let mut value: u64 = 0;
        let reg = OneReg {
            id: ID_AA64PFR1_EL1,
            addr: &mut value as *mut u64 as u64,
        };
        if libc::ioctl(vcpu.as_raw_fd(), KVM_GET_ONE_REG, &reg) != 0 {
            return None;
        }
        Some(value)
    }
}

/// Pull the HWCAP names out of `/proc/cpuinfo`'s `Features` line.
///
/// Linux prints lowercase HWCAP tokens (`asimd`, `bf16`, `i8mm`) rather than
/// ARM's `FEAT_*` spelling, so they are normalised to a common form. Only the
/// first processor block is read: every core in a machine smolvm will run on
/// presents the same features.
fn parse_linux_features(cpuinfo: &str) -> Vec<String> {
    for line in cpuinfo.lines().take_while(|line| !line.trim().is_empty()) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() != "Features" {
            continue;
        }
        return value
            .split_whitespace()
            .map(|token| format!("FEAT_{}", token.to_ascii_uppercase()))
            .collect();
    }
    Vec::new()
}

/// What the running guest tells about itself that a restore on another
/// platform needs: whether its kernel follows a change of counter rate, and
/// the CPU features it was given. Both `None` on x86_64, where the TSC and
/// CPUID contracts cover them.
/// The guest view recorded when the guest cannot be asked: the host counter
/// rate, no assumption that the guest follows it, and no CPU feature list.
fn unanswered_guest_view() -> (
    Option<smolvm_pack::format::CheckpointClock>,
    Option<Vec<String>>,
) {
    let clock = host_counter_hz().map(|counter_hz| smolvm_pack::format::CheckpointClock {
        counter_hz,
        follows_counter_rate: false,
    });
    (clock, None)
}

fn checkpoint_guest_view(
    name: &str,
) -> (
    Option<smolvm_pack::format::CheckpointClock>,
    Option<Vec<String>>,
) {
    let Some(counter_hz) = host_counter_hz() else {
        return (None, None);
    };
    let client = crate::agent::AgentManager::for_vm(name)
        .and_then(|manager| crate::agent::AgentClient::connect(manager.vsock_socket()));
    let Ok(mut client) = client else {
        let clock = smolvm_pack::format::CheckpointClock {
            counter_hz,
            follows_counter_rate: false,
        };
        return (Some(clock), None);
    };
    let follows_counter_rate = client
        .supports_capability(smolvm_protocol::COUNTER_RATE_FOLLOW_CAPABILITY)
        .unwrap_or(false);
    let features = client
        .vm_exec(
            vec!["cat".into(), "/proc/cpuinfo".into()],
            Vec::new(),
            None,
            Some(std::time::Duration::from_secs(10)),
            None,
        )
        .ok()
        .filter(|(code, _, _)| *code == 0)
        .map(|(_, stdout, _)| {
            let mut features = parse_linux_features(&String::from_utf8_lossy(&stdout));
            features.sort();
            features
        })
        .filter(|features| !features.is_empty());
    (
        Some(smolvm_pack::format::CheckpointClock {
            counter_hz,
            follows_counter_rate,
        }),
        features,
    )
}

/// The host's system counter frequency (`CNTFRQ_EL0`), readable from user
/// space on Linux and macOS.
#[cfg(target_arch = "aarch64")]
fn host_counter_hz() -> Option<u64> {
    let hz: u64;
    // SAFETY: reads a system register EL0 is allowed to read; no memory access.
    unsafe { std::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz) };
    (hz != 0).then_some(hz)
}

#[cfg(not(target_arch = "aarch64"))]
fn host_counter_hz() -> Option<u64> {
    None
}

/// libkrun's tag on VM state written by its macOS backend, which other
/// backends translate rather than parse (see libkrun's `VmCheckpoint`).
const HVF_STATE_TAG: &[u8; 8] = b"SMVCHVF1";
const KVM_ARM_STATE_TAG: &[u8; 8] = b"SMVCKVM1";

fn state_tag(state: &Path) -> Result<Vec<u8>> {
    let mut tag = Vec::with_capacity(8);
    std::fs::File::open(state)
        .and_then(|file| file.take(8).read_to_end(&mut tag))
        .map_err(|error| Error::agent("read checkpoint state tag", error.to_string()))?;
    Ok(tag)
}

/// Select the reader contract from the captured bytes, including when an
/// older, still-running VM writes a legacy checkpoint after an engine update.
fn captured_runtime_abi(host_platform: &str, state: &Path) -> Result<&'static str> {
    if state_tag(state)? == KVM_ARM_STATE_TAG {
        if host_platform != "linux/arm64" {
            return Err(Error::agent(
                "capture checkpoint",
                "tagged ARM KVM state requires a linux/arm64 source",
            ));
        }
        Ok(KVM_ARM_RUNTIME_ABI)
    } else {
        Ok(RUNTIME_ABI)
    }
}

fn validate_runtime_abi(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    match checkpoint.runtime_abi.as_str() {
        RUNTIME_ABI => Ok(()),
        KVM_ARM_RUNTIME_ABI if checkpoint.host_platform == "linux/arm64" => Ok(()),
        _ => Err(Error::agent(
            "restore checkpoint",
            format!(
                "checkpoint requires runtime ABI '{}' for '{}'; this runtime supports '{}' and '{}' (linux/arm64 source only)",
                checkpoint.runtime_abi, checkpoint.host_platform, RUNTIME_ABI, KVM_ARM_RUNTIME_ABI
            ),
        )),
    }
}

fn foreign_state_tag(source: &str, host: &str) -> Option<&'static [u8; 8]> {
    match (source, host) {
        ("darwin/arm64", "linux/arm64") => Some(HVF_STATE_TAG),
        ("linux/arm64", "darwin/arm64") => Some(KVM_ARM_STATE_TAG),
        _ => None,
    }
}

/// Refuse VM state from another platform that its runtime did not tag for
/// translation. A Mac machine started by an older libkrun writes untagged
/// state, which this host's runtime would misread as its own format.
fn validate_state_origin(checkpoint: &PortableCheckpointManifest, state: &Path) -> Result<()> {
    validate_runtime_abi(checkpoint)?;
    let tag = state_tag(state)?;
    if (tag == KVM_ARM_STATE_TAG) != (checkpoint.runtime_abi == KVM_ARM_RUNTIME_ABI) {
        return Err(Error::agent(
            "restore checkpoint",
            "the checkpoint's VM state does not match its runtime ABI; capture it again with a newer smolvm",
        ));
    }
    let host_platform = crate::platform::Platform::current()
        .host_oci_platform()
        .to_string();
    if checkpoint.host_platform == host_platform {
        return Ok(());
    }
    let tagged = foreign_state_tag(&checkpoint.host_platform, &host_platform)
        .is_some_and(|expected| tag == expected);
    if tagged {
        return Ok(());
    }
    Err(Error::agent(
        "restore checkpoint",
        "the checkpoint's VM state was written by a runtime that cannot be restored on this platform; restart the machine with a newer smolvm and checkpoint it again",
    ))
}

/// Whether a checkpoint captured on `source` may be restored on `host`. An
/// arm64 Mac checkpoint restores on arm64 Linux, and a checkpoint retaining
/// that Mac board can return: libkrun validates and recreates the saved board,
/// while CPU, clock and state-origin checks cover the rest.
fn host_platform_compatible(source: &str, host: &str) -> bool {
    source == host || foreign_state_tag(source, host).is_some()
}

/// Refuse a restore whose guest would keep time at the wrong rate.
fn validate_clock(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    let Some(host_hz) = host_counter_hz() else {
        return Ok(());
    };
    let Some(clock) = checkpoint.clock else {
        // Captured before the clock was recorded: the counter rate is unknown,
        // which only a same-platform restore has always assumed away.
        let host_platform = crate::platform::Platform::current()
            .host_oci_platform()
            .to_string();
        if checkpoint.host_platform != host_platform {
            return Err(Error::agent(
                "restore checkpoint",
                "the checkpoint does not record its guest clock; capture it again with a newer smolvm",
            ));
        }
        return Ok(());
    };
    if clock.counter_hz != host_hz && !clock.follows_counter_rate {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "this host's clock runs at {host_hz} Hz but the checkpoint's guest kernel \
                 only keeps time at {} Hz; restart the machine with a newer smolvm and \
                 checkpoint it again",
                clock.counter_hz
            ),
        ));
    }
    Ok(())
}

/// Have the guest hand its free memory to the host before the capture.
///
/// Memory a guest frees keeps whatever it last held, so after a build or a
/// garbage collection most of a VM's RAM is stale data that a checkpoint would
/// hash, compress and ship. The balloon's free page hinting gives the host
/// every free block to discard, and the capture then skips it as zeros. Best
/// effort: a VMM without `HINT_FREE` or a guest without the feature only makes
/// the checkpoint bigger.
///
/// The guest holds every block it hints until the host says the round is
/// over, and then frees them from a work queue on its own schedule. Captured
/// before that, the guest frees them after the resume instead, where its free
/// page reporting hands gigabytes back to the host one block at a time and the
/// first commands wait seconds for it. So the capture waits, briefly, until the
/// guest has its free memory back.
fn release_free_guest_memory(name: &str, control: &Path, wait_for_return: bool) {
    crate::agent::fork::compact_guest_memory(name);
    let free_before = wait_for_return.then(|| guest_free_kib(name)).flatten();
    match crate::agent::fork::control_socket_cmd_with_timeout(
        control,
        "HINT_FREE 2000",
        std::time::Duration::from_secs(5),
    ) {
        Ok(reply) => tracing::info!(machine = name, reply = ?reply.trim(), "free page hint"),
        Err(error) => {
            tracing::debug!(machine = name, %error, "free page hint unavailable");
            return;
        }
    }
    // Only a capture that stops the machine waits: one that leaves it running
    // would make every checkpoint of a live machine up to three seconds longer
    // for the sake of a copy that may never be resumed.
    if !wait_for_return {
        return;
    }
    if let Some(before) = free_before {
        let started = std::time::Instant::now();
        let after = wait_for_guest_free_kib(name, hinted_memory_returned_kib(before));
        tracing::info!(machine = name, free_before_kib = before, free_after_kib = ?after, elapsed_ms = started.elapsed().as_millis() as u64, "hinted memory returned");
    }
}

/// How long the capture waits for the guest to free what it hinted.
const HINT_RETURN_WAIT_SECS: u32 = 3;

/// The free memory, in KiB, at which the guest has freed what it held for the
/// hint: what it had before, less a little for whatever ran meanwhile.
fn hinted_memory_returned_kib(before_kib: u64) -> u64 {
    before_kib.saturating_sub((before_kib / 64).max(64 * 1024))
}

fn guest_exec_stdout(name: &str, script: String) -> Option<String> {
    let socket = crate::agent::vm_data_dir(name).join("agent.sock");
    let mut client = crate::agent::AgentClient::connect_with_retry(&socket).ok()?;
    match client.vm_exec(
        vec!["/bin/sh".to_string(), "-c".to_string(), script],
        Vec::new(),
        None,
        Some(std::time::Duration::from_secs(
            u64::from(HINT_RETURN_WAIT_SECS) + 5,
        )),
        None,
    ) {
        Ok((0, stdout, _)) => Some(String::from_utf8_lossy(&stdout).into_owned()),
        _ => None,
    }
}

/// `MemFree` from a guest's `/proc/meminfo`, in KiB.
fn parse_mem_free_kib(meminfo: &str) -> Option<u64> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemFree:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn guest_free_kib(name: &str) -> Option<u64> {
    parse_mem_free_kib(&guest_exec_stdout(name, "cat /proc/meminfo".to_string())?)
}

/// Wait in the guest, at most [`HINT_RETURN_WAIT_SECS`], until it has
/// `target_kib` free; returns what it then has. One exec, polling inside the
/// guest, so the wait is not a host round trip per sample.
fn wait_for_guest_free_kib(name: &str, target_kib: u64) -> Option<u64> {
    let polls = HINT_RETURN_WAIT_SECS * 50;
    let script = format!(
        "i=0; while [ $i -lt {polls} ]; do \
         f=$(awk '/^MemFree:/ {{print $2}}' /proc/meminfo); \
         [ \"$f\" -ge {target_kib} ] && break; sleep 0.02; i=$((i+1)); done; \
         cat /proc/meminfo"
    );
    parse_mem_free_kib(&guest_exec_stdout(name, script)?)
}

fn checkpoint_cpu_contract() -> Result<CheckpointCpuContract> {
    if cpu_vendor()?.as_deref() == Some("GenuineIntel") {
        return Ok(CheckpointCpuContract::LinuxKvmIntelPortableV1);
    }
    #[cfg(target_arch = "aarch64")]
    {
        return Ok(CheckpointCpuContract::Aarch64FeaturesV1 {
            features: aarch64_guest_features()?,
        });
    }
    #[allow(unreachable_code)]
    Ok(CheckpointCpuContract::ExactV1 {
        fingerprint: cpu_fingerprint()?,
    })
}

/// Accept a checkpoint whose recorded features this host also provides.
///
/// A superset is enough: extra features on the destination are harmless, since
/// the guest already decided at boot what it would use. Anything missing is
/// named, because "does not match this host" gives an operator nothing to act
/// on, while "missing FEAT_BF16, FEAT_I8MM" says which machines can take it.
///
/// Note this is a genuine set comparison, not a generation ordering. Newer
/// silicon is not automatically a superset: an M4 Max provides twenty features
/// an M1 Pro lacks, yet lacks FEAT_SSBS that the M1 Pro has, so neither
/// direction is safe between them and both are correctly refused.
#[cfg(target_arch = "aarch64")]
fn validate_aarch64_features(required: &[String]) -> Result<()> {
    let available = aarch64_guest_features()?;
    let missing = missing_features(required, &available);
    if missing.is_empty() {
        return Ok(());
    }
    Err(Error::agent(
        "restore checkpoint",
        format!(
            "this host does not provide {} the checkpoint's guest was given: {}",
            if missing.len() == 1 {
                "a CPU feature"
            } else {
                "CPU features"
            },
            missing.join(", ")
        ),
    ))
}

/// On a non-aarch64 host an aarch64 feature contract can never be satisfied;
/// the architecture check upstream already refuses it, so this only keeps the
/// match exhaustive.
#[cfg(not(target_arch = "aarch64"))]
fn validate_aarch64_features(_required: &[String]) -> Result<()> {
    Err(Error::agent(
        "restore checkpoint",
        "checkpoint requires an aarch64 host",
    ))
}

/// Recorded features this host does not provide. Pure, so the comparison is
/// testable against feature sets captured from real machines.
///
/// Gated to match its only caller — the aarch64 validator — plus tests, so a
/// non-aarch64 cross build does not see it as dead code.
#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
fn missing_features(required: &[String], available: &[String]) -> Vec<String> {
    let have: std::collections::HashSet<String> = available
        .iter()
        .flat_map(|name| arm_feature_components(name))
        .collect();
    required
        .iter()
        .filter(|name| {
            arm_feature_components(name)
                .iter()
                .any(|part| !have.contains(part))
        })
        .cloned()
        .collect()
}

/// Compare existing checkpoint spellings without changing their on-disk
/// contract. Linux uses HWCAP names; Apple's sysctls use architecture names.
/// See Linux's arch/arm64/elf_hwcaps documentation for the ID-register fields.
#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
fn arm_feature_components(name: &str) -> Vec<String> {
    let upper = name.to_ascii_uppercase();
    let parts: &[&str] = match upper.as_str() {
        "ADVSIMD" => &["FEAT_ASIMD"],
        "FEAT_ATOMICS" => &["FEAT_LSE"],
        "FEAT_ASIMDDP" => &["FEAT_DOTPROD"],
        "FEAT_ASIMDFHM" => &["FEAT_FHM"],
        "FEAT_ASIMDRDM" => &["FEAT_RDM"],
        "FEAT_ILRCPC" => &["FEAT_LRCPC2"],
        "FEAT_USCAT" => &["FEAT_LSE2"],
        "FEAT_DCPOP" => &["FEAT_DPB"],
        "FEAT_DCPODP" => &["FEAT_DPB2"],
        "FEAT_SHA2" => &["FEAT_SHA256"],
        "FEAT_FRINT" => &["FEAT_FRINTTS"],
        // FP16 covers scalar and SIMD half-precision arithmetic; requiring
        // both avoids accepting a host that reports only one Linux HWCAP.
        "FEAT_FP16" => &["FEAT_FPHP", "FEAT_ASIMDHP"],
        // These describe the retained Linux guest kernel: ID-register
        // emulation at EL0 and generic-timer event-stream configuration,
        // respectively, rather than optional host CPU instructions. The
        // timer register state and counter-rate contract are checked separately.
        "FEAT_CPUID" | "FEAT_EVTSTRM" => &[],
        // RPRES adds no instruction: it only sharpens FRECPE and FRSQRTE when
        // FPCR.AH is set, so a guest given it keeps running on a host without it.
        "FEAT_RPRES" => &[],
        _ => return vec![upper],
    };
    parts.iter().map(|part| (*part).to_string()).collect()
}

fn validate_cpu_compatibility(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    match &checkpoint.cpu_contract {
        CheckpointCpuContract::ExactV1 { fingerprint } => {
            if fingerprint == &cpu_fingerprint()? {
                return Ok(());
            }
            return Err(Error::agent(
                "restore checkpoint",
                "checkpoint CPU feature contract does not match this host",
            ));
        }
        CheckpointCpuContract::Aarch64FeaturesV1 { features } => {
            let host = crate::platform::Platform::current().host_oci_platform();
            return validate_aarch64_features(checkpoint_arm_features(checkpoint, features, host)?);
        }
        CheckpointCpuContract::LinuxKvmIntelPortableV1 => {
            let current_vendor = cpu_vendor()?.ok_or_else(|| {
                Error::agent(
                    "restore checkpoint",
                    "checkpoint CPU contract requires Linux KVM on x86_64",
                )
            })?;
            if current_vendor != "GenuineIntel" {
                return Err(Error::agent(
                    "restore checkpoint",
                    format!("checkpoint requires an Intel KVM host, found '{current_vendor}'"),
                ));
            }
        }
    }

    // The durable vCPU state contains the exact guest CPUID and MSR contract.
    // libkrun compares the instruction sets and XCR0 components in that CPUID
    // with this host's KVM_GET_SUPPORTED_CPUID before applying it
    // (KVM_SET_CPUID2 itself accepts features the host lacks), and
    // KVM_SET_MSRS refuses MSRs it cannot hold, so a destination missing a
    // required architectural feature fails closed with it named, even though
    // host model/stepping differences are accepted here.
    Ok(())
}

fn checkpoint_arm_features<'a>(
    checkpoint: &'a PortableCheckpointManifest,
    host_features: &'a [String],
    host: &str,
) -> Result<&'a [String]> {
    // Host features can include capabilities the hypervisor hides, or features
    // absent from a guest that booted elsewhere. In both cross-platform
    // directions require the actual guest's recorded instruction set.
    if checkpoint.host_platform == host {
        return Ok(host_features);
    }
    checkpoint.guest_cpu_features.as_deref().ok_or_else(|| {
        Error::agent(
            "restore checkpoint",
            "the checkpoint does not record its guest's CPU features; capture it again with a newer smolvm",
        )
    })
}

/// Whether a machine mounts image layers from the host over the packed-layers
/// virtio-fs device: a `.smolmachine`'s layers, or a local image archive or
/// directory (including a registry image the host fetched for it).
/// What a failed save reply tells the user. The VMM answers every command, so
/// an empty reply means its control socket closed mid-save: the VM process
/// died, most often killed for memory. That used to read "libkrun save failed: "
/// with nothing after it.
fn describe_failed_save(reply: &str, vmm_alive: Option<bool>) -> String {
    let reply = reply.trim();
    if !reply.is_empty() {
        return format!("libkrun save failed: {reply}");
    }
    match vmm_alive {
        Some(false) => "libkrun save failed: the VM process exited during the save, most likely killed for memory; the machine is stopped and can be started again".to_string(),
        _ => "libkrun save failed: the VM process closed its control socket without answering".to_string(),
    }
}

fn mounts_image_layers(vm: &VmRecord) -> bool {
    vm.packed_layer_source().is_some() || vm.local_image_layers_dir().is_some()
}

/// Whether a checkpoint names no host-side image layers: no pack to mount and
/// no host-fetched image to serve. Capture refuses a machine that mounts a
/// `local:` image from the host unless one of those two names it, so a
/// checkpoint of a machine with a `local:` image and neither one captured a
/// machine whose image was prepared on its own storage disk, which the
/// checkpoint carries.
pub fn carries_no_host_layers(checkpoint: &PortableCheckpointManifest) -> bool {
    checkpoint.packed_layers.is_none() && checkpoint.host_image.is_none()
}

/// Mark a restored machine's image as living on its storage disk when the
/// checkpoint says so (see [`carries_no_host_layers`]). The record does not
/// travel with the checkpoint, so without this the restored machine mounts the
/// capturing host's `local:` archive path, which this host does not have.
pub fn mark_image_on_storage(checkpoint: &PortableCheckpointManifest, record: &mut VmRecord) {
    if carries_no_host_layers(checkpoint) && record.local_image_layers_dir().is_some() {
        record.packed_image_on_storage = true;
    }
}

/// Carry the archive the guest's image device reads, including locally built
/// images that have never been published to a registry.
fn checkpoint_host_image(
    vm: &VmRecord,
    snapshot_dir: &Path,
) -> Result<Option<CheckpointHostImage>> {
    if vm.source_smolmachine.is_some() || vm.local_image_layers_dir().is_none() {
        return Ok(None);
    }
    let reference = vm
        .host_fetched_origin()
        .unwrap_or_else(|| vm.image.clone().unwrap());
    let archive = vm
        .image
        .as_deref()
        .and_then(crate::data::image_source::archive_file_for_ref)
        .ok_or_else(|| Error::agent("checkpoint machine", "image archive has no cache entry"))?;
    let host = stage_checkpoint_host_image(&archive, &reference, snapshot_dir)?;
    let key = crate::data::image_source::local_archive_hash(vm.image.as_deref().unwrap())
        .and_then(|key| key.split('-').next())
        .unwrap_or_default();
    if host
        .archive
        .as_ref()
        .is_none_or(|asset| asset.sha256 != key)
    {
        return Err(Error::agent(
            "checkpoint machine",
            "image archive no longer matches the image the machine booted",
        ));
    }
    Ok(Some(host))
}

fn stage_checkpoint_host_image(
    archive: &Path,
    reference: &str,
    snapshot_dir: &Path,
) -> Result<CheckpointHostImage> {
    let (archive_size, archive_mtime) = crate::data::image_source::archive_signature(archive)?;
    if archive_size == 0 || archive_size > crate::data::image_source::max_archive_bytes() {
        return Err(Error::agent(
            "checkpoint machine",
            "image archive exceeds the supported size",
        ));
    }
    let staged = snapshot_dir.join("image-archive.tar");
    // Never link a caller's image into a durable checkpoint: local imports may
    // share an inode with a file the caller later overwrites.
    crate::disk_utils::clone_or_copy_file(archive, &staged)?;
    let asset = describe_asset(&staged, IMAGE_ARCHIVE_ASSET)?;
    if asset.size != archive_size
        || crate::data::image_source::archive_signature(archive)? != (archive_size, archive_mtime)
    {
        return Err(Error::agent(
            "checkpoint machine",
            "image archive changed during capture",
        ));
    }
    Ok(CheckpointHostImage {
        reference: reference.to_owned(),
        config_digest: String::new(),
        archive_size,
        archive_mtime,
        archive: Some(asset),
    })
}

/// The machine image to boot after restoring a checkpoint whose machine booted
/// a host-fetched registry image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredHostImage {
    /// The `local:` reference serving the archive the captured guest read.
    pub local: String,
    /// The registry reference it came from, as the checkpoint names it.
    pub origin: String,
    /// The manifest digest this host fetched.
    pub digest: String,
}

impl RestoredHostImage {
    /// Point a restored machine's record at this image.
    pub fn apply(self, record: &mut VmRecord) {
        record.image = Some(self.local);
        record.image_origin = Some(self.origin);
        record.image_origin_digest = (!self.digest.is_empty()).then_some(self.digest);
    }
}

/// Fetch the registry image a checkpoint's machine booted from a host-fetched
/// archive, whatever the restored machine's network, and serve it the way the
/// captured guest read it. The guest's state holds that archive's virtio-fs
/// device and keys its flattened image on the archive's size and time, so the
/// restore needs the same image at the same size and time. Returns `None` when
/// the checkpoint has no host-fetched image.
///
/// The checkpoint names the reference, so `auth` is a login the caller passed
/// for this restore and never `PullAuth::FromConfig`: this host's saved logins
/// are not the file's to use (see `VmRecord::image_from_artifact`).
pub async fn fetch_checkpoint_host_image(
    checkpoint: &PortableCheckpointManifest,
    auth: &crate::registry::PullAuth,
) -> Result<Option<RestoredHostImage>> {
    let Some(host) = &checkpoint.host_image else {
        return Ok(None);
    };
    if host.archive.is_some() {
        return Err(Error::agent(
            "restore checkpoint",
            "embedded image archive requires the installed checkpoint",
        ));
    }
    // The reference is the checkpoint file's, so whoever wrote the file picks
    // where this host fetches from, through the API or `machine create --from`
    // alike. It may not be a private or loopback host the operator did not
    // configure.
    let settings = crate::settings::SmolSettings::load()?;
    crate::registry::refuse_private_registry_pull(&settings.machines, &host.reference)
        .await
        .map_err(|why| Error::agent("restore checkpoint", why))?;
    let fetched = crate::image_store::fetch_checkpoint_image(&host.reference, auth)
        .await
        .map_err(|error| {
            Error::agent(
                "restore checkpoint",
                format!(
                    "fetch {} for the restored machine's image: {error}{}",
                    host.reference,
                    match auth {
                        crate::registry::PullAuth::Anonymous =>
                            ". This older checkpoint does not carry its image, and a checkpoint \
                             cannot use the registry logins saved on this host; if the image is \
                             private, take a new checkpoint of the machine, which carries it",
                        _ => "",
                    }
                ),
            )
        })?;
    let host = host.clone();
    tokio::task::spawn_blocking(move || serve_checkpoint_host_image(&host, fetched))
        .await
        .map_err(|error| Error::agent("restore checkpoint", error.to_string()))?
        .map(Some)
}

/// [`fetch_checkpoint_host_image`] for a synchronous caller, who has no login
/// to pass: the image is fetched as anyone could fetch it.
pub fn fetch_checkpoint_host_image_blocking(
    checkpoint: &PortableCheckpointManifest,
) -> Result<Option<RestoredHostImage>> {
    if checkpoint.host_image.is_none() {
        return Ok(None);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::agent("restore checkpoint", error.to_string()))?
        .block_on(fetch_checkpoint_host_image(
            checkpoint,
            // The file chose the reference and its guest gets the image: a
            // login saved on this host would fetch a private image for
            // whoever wrote the file.
            &crate::registry::PullAuth::Anonymous,
        ))
}

/// Restore a carried archive without registry access, or fetch a legacy image.
/// `vm_data` is the machine directory populated by [`install`].
pub async fn restore_checkpoint_host_image(
    checkpoint: &PortableCheckpointManifest,
    vm_data: &Path,
    auth: &crate::registry::PullAuth,
) -> Result<Option<RestoredHostImage>> {
    if let Some(host) = checkpoint
        .host_image
        .as_ref()
        .filter(|host| host.archive.is_some())
    {
        let host = host.clone();
        let path = vm_data.join(INSTALLED_DIR).join("image-archive.tar");
        return tokio::task::spawn_blocking(move || restore_embedded_host_image(&host, &path))
            .await
            .map_err(|error| Error::agent("restore checkpoint", error.to_string()))?
            .map(Some);
    }
    fetch_checkpoint_host_image(checkpoint, auth).await
}

/// Synchronous variant of [`restore_checkpoint_host_image`].
pub fn restore_checkpoint_host_image_blocking(
    checkpoint: &PortableCheckpointManifest,
    vm_data: &Path,
) -> Result<Option<RestoredHostImage>> {
    if let Some(host) = checkpoint
        .host_image
        .as_ref()
        .filter(|host| host.archive.is_some())
    {
        return restore_embedded_host_image(
            host,
            &vm_data.join(INSTALLED_DIR).join("image-archive.tar"),
        )
        .map(Some);
    }
    fetch_checkpoint_host_image_blocking(checkpoint)
}

fn restore_embedded_host_image(
    host: &CheckpointHostImage,
    path: &Path,
) -> Result<RestoredHostImage> {
    validate_embedded_image(host)?;
    let asset = host.archive.as_ref().expect("validated embedded archive");
    // In the machine's directory, which its user may own: opened once, no link
    // followed, and the file hashed is the file imported (through its
    // descriptor), whatever the name is swapped for meanwhile.
    let integrity = || {
        Error::agent(
            "restore checkpoint",
            "embedded image archive failed integrity verification",
        )
    };
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(integrity)?;
    let file = path
        .parent()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
        .and_then(pin_last)
        .and_then(|dir| dir.open_file(name, false))
        .map_err(|_| integrity())?;
    if !file.metadata()?.is_file() || describe_open_asset(&file, IMAGE_ARCHIVE_ASSET)? != *asset {
        return Err(integrity());
    }
    let checked = crate::disk_utils::descriptor_path(&file, path);
    let resolved =
        crate::data::image_source::resolve(crate::data::image_source::ImageSource::Archive(
            crate::data::image_source::ArchiveInput::File(checked),
        ))?;
    let crate::data::image_source::ResolvedImage::Local { reference, .. } = resolved else {
        return Err(Error::agent(
            "restore checkpoint",
            "embedded image did not resolve locally",
        ));
    };
    let restored = RestoredHostImage {
        local: crate::data::image_source::archive_with_mtime(&reference, host.archive_mtime)?,
        origin: host.reference.clone(),
        digest: host
            .reference
            .rsplit_once("@sha256:")
            .map(|(_, hash)| format!("sha256:{hash}"))
            .unwrap_or_default(),
    };
    let final_path = crate::data::image_source::archive_file_for_ref(&restored.local)
        .ok_or_else(|| Error::agent("restore checkpoint", "restored archive is missing"))?;
    if describe_asset(&final_path, IMAGE_ARCHIVE_ASSET)? != *asset {
        return Err(Error::agent(
            "restore checkpoint",
            "cached image archive failed integrity verification",
        ));
    }
    Ok(restored)
}

fn validate_embedded_image(host: &CheckpointHostImage) -> Result<()> {
    let Some(asset) = &host.archive else {
        return Ok(());
    };
    if asset.path != IMAGE_ARCHIVE_ASSET
        || asset.size == 0
        || asset.size != host.archive_size
        || asset.size > crate::data::image_source::max_archive_bytes()
        || asset.sha256.len() != 64
        || !asset.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || host.archive_mtime > i64::MAX as u64
        || std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(host.archive_mtime))
            .is_none()
    {
        return Err(Error::agent(
            "restore checkpoint",
            "invalid embedded image archive descriptor",
        ));
    }
    Ok(())
}

fn serve_checkpoint_host_image(
    host: &CheckpointHostImage,
    fetched: crate::image_store::FetchedImage,
) -> Result<RestoredHostImage> {
    let archive = crate::data::image_source::archive_file_for_ref(&fetched.local)
        .ok_or_else(|| Error::agent("restore checkpoint", "fetched image has no cache entry"))?;
    let config = crate::image_store::archive_config_digest(&archive)?;
    let (size, _) = crate::data::image_source::archive_signature(&archive)?;
    if config != host.config_digest || size != host.archive_size {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "{} is no longer the image this checkpoint was captured with \
                 (config {config}, {size} bytes; expected {}, {} bytes)",
                host.reference, host.config_digest, host.archive_size
            ),
        ));
    }
    Ok(RestoredHostImage {
        local: crate::data::image_source::archive_with_mtime(&fetched.local, host.archive_mtime)?,
        origin: host.reference.clone(),
        digest: fetched.digest,
    })
}

// A registry blob can age out while its extracted layers are still mounted.
// Only use a completed shared extraction tied to the exact digest the machine
// booted from. A registry tag alone could now identify a different pack.
fn evicted_registry_pack(
    sidecar: &Path,
    shared: &Path,
    registry_ref: Option<&str>,
) -> Option<(String, u32)> {
    registry_ref.filter(|s| !s.is_empty())?;
    let digest = smolvm_pack::extract::read_shared_artifact_sha256(shared).ok()?;
    if sidecar.file_name()?.to_str()? != format!("sha256_{digest}")
        || !smolvm_pack::extract::is_extracted(shared)
        || !crate::agent::shared_layers_populated(&shared.join("layers"))
    {
        return None;
    }
    let checksum = u32::from_str_radix(shared.file_name()?.to_str()?, 16).ok()?;
    Some((digest, checksum))
}

/// Identify the pack a machine mounts its image layers from, if any, so a
/// restore can attach the same layers again.
fn checkpoint_packed_layers(name: &str, vm: &VmRecord) -> Result<Option<CheckpointPackedLayers>> {
    if vm.packed_image_on_storage {
        return Ok(None);
    }
    let Some(sidecar) = vm.source_smolmachine.as_deref() else {
        return Ok(None);
    };
    let sidecar = Path::new(sidecar);
    let layers_cache_dir = crate::agent::machine_layers_cache_dir(name);
    #[cfg(target_os = "linux")]
    crate::agent::reclaim_shared_pack_pointer(&layers_cache_dir, sidecar);
    let shared = crate::agent::read_shared_pack_pointer(&layers_cache_dir);
    let (artifact_sha256, footer_checksum) = if sidecar.try_exists()? {
        let footer = smolvm_pack::packer::read_footer_from_sidecar(sidecar)
            .map_err(|error| Error::agent("read pack footer", error.to_string()))?;
        let recorded = shared
            .as_ref()
            .and_then(|shared| smolvm_pack::extract::read_shared_artifact_sha256(shared).ok());
        let artifact_sha256 = match recorded {
            Some(digest) => digest,
            None => sha256_file(sidecar)?,
        };
        let digest = format!(
            "sha256:{}",
            artifact_sha256
                .trim_start_matches("sha256:")
                .to_ascii_lowercase()
        );
        let cache = smolvm_registry::BlobCache::open_default()
            .map_err(|error| Error::agent("open pack cache", error.to_string()))?;
        if cache.get(&digest).is_none() {
            cache
                .put_file_verified(&digest, sidecar)
                .map_err(|error| Error::agent("cache checkpoint pack", error.to_string()))?;
        }
        (artifact_sha256, footer.checksum)
    } else {
        shared.as_deref().and_then(|path| evicted_registry_pack(sidecar, path, vm.source_registry_ref.as_deref()))
            .ok_or_else(|| Error::agent_conflict("checkpoint machine",
                "the source pack is missing and its identity cannot be recovered from the mounted layers. Restore the original pack and retry"))?
    };
    // The window this machine's running guest booted with, when recorded for
    // its current VMM; otherwise restores use the legacy window.
    let dax_window_bytes = vm.pid.zip(vm.pid_start_time).and_then(|(pid, start)| {
        crate::agent::virtiofs::running_window(&crate::agent::vm_data_dir(name), pid as u32, start)
    });
    Ok(Some(CheckpointPackedLayers {
        artifact_sha256,
        footer_checksum,
        registry_ref: vm.source_registry_ref.clone(),
        dax_window_bytes,
    }))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).map_err(|error| Error::agent("hash pack", error.to_string()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)
        .map_err(|error| Error::agent("hash pack", error.to_string()))?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// The locally cached `.smolmachine` a checkpoint's layers came from, found by
/// its content digest so no registry is involved when this host has it.
pub fn cached_checkpoint_pack(packed: &CheckpointPackedLayers) -> Option<PathBuf> {
    let cache = smolvm_registry::BlobCache::open_default().ok()?;
    cache.get(&format!("sha256:{}", packed.artifact_sha256))
}

/// Confirm that `sidecar` is the pack a checkpoint was captured with.
pub fn verify_checkpoint_pack(sidecar: &Path, packed: &CheckpointPackedLayers) -> Result<()> {
    let footer = smolvm_pack::packer::read_footer_from_sidecar(sidecar)
        .map_err(|error| Error::agent("read pack footer", error.to_string()))?;
    if footer.checksum != packed.footer_checksum {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "pack {} is not the one this checkpoint was captured with",
                sidecar.display()
            ),
        ));
    }
    Ok(())
}

/// Serve a pack's image layers to a machine: extracted once per host into the
/// shared store where it is available, otherwise into the machine's own
/// directory. Used both when a machine is created from a pack and when a
/// checkpoint of one is restored.
pub fn materialize_pack_layers(name: &str, sidecar: &Path) -> Result<()> {
    materialize_pack_layers_with_options(
        name,
        sidecar,
        smolvm_pack::extract::SharedExtractOptions::default(),
    )
}

/// Extract a single-file checkpoint sidecar into `dest`, skipping the runtime
/// libraries, storage template, and (when this host already has the pinned
/// rootfs) `agent-rootfs.tar` that [`install`] never reads and
/// [`discard_transport_pack`] deletes immediately afterwards.
///
/// Uses [`smolvm_pack::extract::extract_verified_checkpoint_sidecar`] so the
/// full sidecar checksum is still verified in one sequential read before any
/// extracted file is installed.
pub fn extract_checkpoint_for_restore(
    sidecar: &Path,
    dest: &Path,
    footer: &smolvm_pack::PackFooter,
    manifest: &smolvm_pack::PackManifest,
    checkpoint: &PortableCheckpointManifest,
) -> Result<()> {
    let (skip, required) = restore_extract_filter(manifest, checkpoint, false, &[]);
    smolvm_pack::extract::extract_verified_checkpoint_sidecar(
        sidecar, dest, footer, &skip, &required,
    )
    .map_err(|error| Error::agent("extract checkpoint sidecar", error.to_string()))
}

/// Build the `(skip, required)` path lists for selective checkpoint sidecar
/// extraction.
///
/// The host boots its own runtime libraries and storage template, so those
/// stay packed. `agent-rootfs.tar` is skipped whenever the host already has
/// the checkpoint's pinned rootfs digest, and extracted (without unpacking it
/// into `agent-rootfs/`) only when `pin_restore_rootfs` needs it to populate
/// the rootfs store or learn a legacy checkpoint's digest.
fn restore_extract_filter(
    manifest: &smolvm_pack::PackManifest,
    checkpoint: &PortableCheckpointManifest,
    keep_disks: bool,
    pinned: &[PinnedLayer],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let rootfs_available = pinned_rootfs_available(checkpoint);
    restore_extract_filter_with_rootfs(manifest, checkpoint, keep_disks, pinned, rootfs_available)
}

fn restore_extract_filter_with_rootfs(
    manifest: &smolvm_pack::PackManifest,
    checkpoint: &PortableCheckpointManifest,
    keep_disks: bool,
    pinned: &[PinnedLayer],
    rootfs_available: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut skip: Vec<PathBuf> = manifest
        .assets
        .libraries
        .iter()
        .map(|asset| PathBuf::from(&asset.path))
        .collect();
    skip.push(PathBuf::from("lib"));
    if rootfs_available {
        skip.push(PathBuf::from(&manifest.assets.agent_rootfs.path));
    }
    if let Some(template) = &manifest.assets.storage_template {
        skip.push(PathBuf::from(&template.path));
    }
    if keep_disks {
        skip.push(PathBuf::from("checkpoint/disks"));
    }

    let mut required: Vec<PathBuf> = expected_assets(checkpoint)
        .into_iter()
        .map(|(_, path)| PathBuf::from(path))
        .collect();
    if let Some(asset) = &checkpoint.credential_ca {
        required.push(PathBuf::from(&asset.path));
    }
    if let Some(host_image) = &checkpoint.host_image {
        if let Some(archive) = &host_image.archive {
            required.push(PathBuf::from(&archive.path));
        }
    }
    if !rootfs_available {
        required.push(PathBuf::from(&manifest.assets.agent_rootfs.path));
    }
    if !keep_disks {
        required.extend(
            checkpoint
                .disks
                .iter()
                .flat_map(|disk| disk.files.iter())
                .filter(|file| {
                    !pinned
                        .iter()
                        .any(|layer| layer.archive_path == file.asset.path)
                })
                .map(|file| PathBuf::from(&file.asset.path)),
        );
    }
    (skip, required)
}

/// [`materialize_pack_layers`] with the shortcuts a restore can take: a
/// SHA-256 already known for the artifact's inode (see
/// [`VerifiedSidecar::digest_proof`]), and, for a long-lived server, leaving
/// checkpoint RAM to reach the disk in the background.
pub fn materialize_pack_layers_with_options(
    name: &str,
    sidecar: &Path,
    mut options: smolvm_pack::extract::SharedExtractOptions,
) -> Result<()> {
    // The machine boots this host's agent. One restored while it runs may have
    // the image's layers mounted as the host unpacked them, or its own copy of
    // them: the entry chosen for this version serves both.
    options.agent_version = Some(env!("CARGO_PKG_VERSION"));
    let cache_dir = crate::agent::machine_layers_cache_dir(name);
    let footer = smolvm_pack::packer::read_footer_from_sidecar(sidecar)
        .map_err(|error| Error::agent("read sidecar footer", error.to_string()))?;
    if smolvm_pack::extract::shared_extract_enabled() {
        #[cfg(target_os = "linux")]
        {
            crate::artifact_cache::materialize_shared_pack_lease_with_options(
                sidecar, &footer, &cache_dir, false, options,
            )
            .map_err(|error| Error::agent("extract sidecar (shared)", error.to_string()))?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("shared pack extraction is Linux-only")
    }
    // A chunked checkpoint was prepared once into its shared tree (see
    // checkpoint_delta::prepare_restore); its payload is the store, not the
    // files a machine installs. Point the machine at that tree, as a shared
    // extraction would, instead of extracting the store privately.
    let prepared = smolvm_pack::extract::shared_pack_dir(
        &crate::agent::shared_pack_cache_root(),
        footer.checksum,
    );
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(sidecar).ok();
    let chunked = manifest
        .as_ref()
        .and_then(|manifest| manifest.checkpoint.as_ref())
        .is_some_and(|checkpoint| {
            checkpoint.payload == smolvm_pack::format::CheckpointLayout::Chunked
        });
    if chunked && smolvm_pack::extract::is_extracted(&prepared) {
        std::fs::create_dir_all(&cache_dir)
            .map_err(|error| Error::agent("point at prepared checkpoint", error.to_string()))?;
        // Beside the machine's data, which its VMM may own: replaced, never
        // written through a link at the name, and kept from that owner as a
        // lease's pointer is (one handed to it would not be followed).
        let pointer = crate::agent::shared_pack_pointer_path(&cache_dir);
        #[cfg(target_os = "linux")]
        let published = crate::artifact_cache::atomic_publish_pointer(&pointer, &prepared);
        #[cfg(not(target_os = "linux"))]
        let published =
            crate::nofollow::replace_file(&pointer, prepared.as_os_str().as_encoded_bytes(), 0o644);
        published
            .map_err(|error| Error::agent("point at prepared checkpoint", error.to_string()))?;
        return Ok(());
    }
    // A private extraction neither hashes the artifact nor defers its sync.
    drop(options);
    smolvm_pack::extract::force_detach_layers_volume(&cache_dir);
    match std::fs::remove_dir_all(&cache_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::agent("clear packed layers cache", error.to_string())),
    }
    if let Some(manifest) = manifest.as_ref() {
        if let Some(checkpoint) = manifest.checkpoint.as_ref() {
            if checkpoint.payload != smolvm_pack::format::CheckpointLayout::Chunked {
                return extract_checkpoint_for_restore(
                    sidecar, &cache_dir, &footer, manifest, checkpoint,
                );
            }
        }
    }
    smolvm_pack::extract::extract_sidecar_for_machine(sidecar, &cache_dir, &footer)
        .map_err(|error| Error::agent("extract sidecar", error.to_string()))
}

/// After a checkpoint is installed, mount the pack its image layers came from,
/// using this host's copy. Returns the sidecar and registry reference to record
/// on the restored machine, or `None` when the checkpoint mounts no pack.
pub fn attach_cached_checkpoint_pack(
    name: &str,
    checkpoint: &PortableCheckpointManifest,
) -> Result<Option<(String, Option<String>)>> {
    let Some(packed) = &checkpoint.packed_layers else {
        return Ok(None);
    };
    let sidecar = cached_checkpoint_pack(packed).ok_or_else(|| {
        let source = packed
            .registry_ref
            .as_deref()
            .map(|reference| format!(" ({reference})"))
            .unwrap_or_default();
        Error::agent(
            "restore checkpoint",
            format!(
                "this checkpoint mounts image layers from pack sha256:{}{source}, which this \
                 host does not have; pull that pack first",
                packed.artifact_sha256
            ),
        )
    })?;
    verify_checkpoint_pack(&sidecar, packed)?;
    materialize_pack_layers(name, &sidecar)?;
    Ok(Some((
        sidecar.to_string_lossy().into_owned(),
        packed.registry_ref.clone(),
    )))
}

/// Reject host-bound device state that cannot yet be resumed from an artifact.
///
/// `host_mounts` admits host directory mounts: the capture records them and a
/// restore re-attaches their directories, whose contents must be transferred
/// separately to move hosts. Staged mounts stay unsupported either way.
pub fn validate_capture_profile(vm: &VmRecord, host_mounts: bool) -> Result<()> {
    validate_capture_profile_of(vm, host_mounts, false)
}

/// [`validate_capture_profile`], and whether the capture stops the machine (a
/// pause): its mighty volumes then stay where they are, attached to nothing
/// until it is resumed, and need no capture of their own. A bucket or account
/// filesystem goes along too: its client is in the saved memory and carries on
/// as the same writer, which a copy that runs beside the original must not.
fn validate_capture_profile_of(vm: &VmRecord, host_mounts: bool, stops: bool) -> Result<()> {
    let mut unsupported = Vec::new();
    if vm.network_backend == Some(crate::network::NetworkBackend::Host) {
        unsupported.push("host networking");
    }
    if (!vm.mounts.is_empty() && !host_mounts) || !vm.staged_mounts.is_empty() {
        unsupported.push("host mounts");
    }
    if !vm.published_sockets.is_empty() {
        unsupported.push("published sockets");
    }
    if !vm.remote_volumes.is_empty() && !stops {
        unsupported.push("a mounted filesystem or bucket");
    }
    if !vm.secret_refs.is_empty() {
        unsupported.push("host secret references");
    }
    // A `.smolmachine` source is recorded in the checkpoint and attached again
    // on restore, and so is a registry image the host fetched for a machine
    // with no network. Layers found only under a host path named by the image
    // are not, so they stay unsupported.
    if vm.source_smolmachine.is_none()
        && vm
            .image
            .as_deref()
            .and_then(crate::data::image_source::archive_file_for_ref)
            .is_none()
        && vm.local_image_layers_dir().is_some()
    {
        unsupported.push("host-backed image layers");
    }
    if vm.dns.is_some() {
        unsupported.push("custom DNS");
    }
    if vm.network_name.is_some() {
        unsupported.push("named inter-VM networking");
    }
    if vm.gpu.unwrap_or(false) {
        unsupported.push("Vulkan GPU state");
    }
    if vm.cuda {
        unsupported.push("CUDA state");
    }
    if vm.rosetta.unwrap_or(false) {
        unsupported.push("Rosetta");
    }
    if vm.ssh_agent {
        unsupported.push("SSH agent forwarding");
    }
    if vm.docker_socket {
        unsupported.push("Docker socket forwarding");
    }
    // An attached host disk is a device the restored guest would find
    // missing; its contents never travel with the checkpoint.
    if !vm.disks.is_empty() {
        unsupported.push("attached host disks");
    }
    if unsupported.is_empty() {
        return Ok(());
    }
    // The machine's own settings, not a fault: nothing was saved and it runs on.
    Err(Error::agent_conflict(
        "checkpoint machine",
        format!(
            "a running machine cannot be saved with {}; `machine stop` keeps its disks",
            unsupported.join(", ")
        ),
    ))
}

/// The host directory mounts a checkpoint restores, as `(host, guest, read_only)`
/// volume tuples, after checking that every host directory exists here. A
/// checkpoint captured with host mounts is bound to hosts that have them.
pub fn restored_host_mounts(
    checkpoint: &PortableCheckpointManifest,
) -> Result<Vec<(String, String, bool)>> {
    Ok(restored_host_mounts_at(checkpoint, &[])?
        .iter()
        .map(crate::data::storage::HostMount::to_storage_tuple)
        .collect())
}

/// Reattach captured devices in their original order, each at the host
/// directory the restoring user names for it. The caller must transfer the
/// directory contents; a checkpoint does not include them. Guest paths and
/// access stay fixed. A checkpoint is its author's, so it never chooses which
/// host directory a guest gets: a captured mount the user does not name is
/// refused, with the `-v` that would name it.
pub(crate) fn restored_host_mounts_at(
    checkpoint: &PortableCheckpointManifest,
    destinations: &[crate::data::storage::HostMount],
) -> Result<Vec<crate::data::storage::HostMount>> {
    use crate::data::storage::HostMount;

    HostMount::ensure_unique_targets(destinations)?;
    let mut targets = std::collections::HashSet::new();
    for mount in &checkpoint.host_mounts {
        if !targets.insert(Path::new(&mount.guest_path)) {
            return Err(Error::config(
                "restore checkpoint volume mounts",
                format!("duplicate captured mount target: {}", mount.guest_path),
            ));
        }
    }
    for destination in destinations {
        let captured = checkpoint
            .host_mounts
            .iter()
            .find(|mount| Path::new(&mount.guest_path) == destination.target)
            .ok_or_else(|| {
                Error::config(
                    "restore checkpoint volume mounts",
                    format!(
                        "{} is not a captured guest mount; restore can only relocate existing mounts",
                        destination.target.display()
                    ),
                )
            })?;
        if destination.staged
            || destination.read_only != captured.read_only
            || (destination.recorded_ownership && !captured.recorded_ownership)
            || (destination.owner.is_some() && destination.owner != captured.owner)
        {
            return Err(Error::config(
                "restore checkpoint volume mounts",
                format!(
                    "{} must keep its captured access and ownership settings; only its host directory can change",
                    destination.target.display()
                ),
            ));
        }
    }
    checkpoint
        .host_mounts
        .iter()
        .map(|mount| {
            let Some(host) = destinations
                .iter()
                .find(|destination| destination.target == Path::new(&mount.guest_path))
                .map(|destination| destination.source.as_path())
            else {
                return Err(Error::config(
                    "restore checkpoint volume mounts",
                    format!(
                        "this checkpoint mounts a host directory at {guest}; a checkpoint does not \
                         choose what this host shares, so name it: -v {host}:{guest}{access}",
                        guest = mount.guest_path,
                        host = mount.host_path,
                        access = if mount.read_only { ":ro" } else { "" },
                    ),
                ));
            };
            if !host.is_dir() {
                return Err(Error::config(
                    "restore checkpoint",
                    format!(
                        "this checkpoint mounts host directory {} at {}, which does not exist on \
                         this host; transfer its contents here or map the guest mount to their new host directory",
                        host.display(), mount.guest_path
                    ),
                ));
            }
            Ok(HostMount {
                source: host.to_path_buf(),
                target: mount.guest_path.clone().into(),
                read_only: mount.read_only,
                staged: false,
                recorded_ownership: mount.recorded_ownership,
                owner: mount.owner,
            })
        })
        .collect()
}

/// Host directory mounts of `vm` as the checkpoint records them.
fn checkpoint_host_mounts(vm: &VmRecord) -> Vec<smolvm_pack::format::CheckpointHostMount> {
    vm.host_mounts()
        .into_iter()
        .filter(|mount| !mount.staged)
        .map(|mount| smolvm_pack::format::CheckpointHostMount {
            host_path: mount.source.to_string_lossy().into_owned(),
            guest_path: mount.target.to_string_lossy().into_owned(),
            read_only: mount.read_only,
            // Keep the persisted policy, not the host-specific flag that
            // `host_mounts` derives for an owner on Linux. Restoring that
            // derived flag as global policy would change unrelated mounts.
            recorded_ownership: vm.recorded_ownership,
            owner: mount.owner,
        })
        .collect()
}

/// The disk durability a checkpoint was captured with. One captured before it
/// was recorded restores with the default, `full`.
pub(crate) fn restored_disk_durability(
    checkpoint: &PortableCheckpointManifest,
) -> Result<crate::data::resources::DiskDurability> {
    match checkpoint.disk_durability.as_deref() {
        None | Some("full") => Ok(crate::data::resources::DiskDurability::Full),
        Some("deferred") => Ok(crate::data::resources::DiskDurability::Deferred),
        Some(other) => Err(Error::agent(
            "restore checkpoint",
            format!("checkpoint uses unknown disk durability '{other}'"),
        )),
    }
}

/// Parse the effective network backend persisted by a version-two checkpoint.
pub fn restored_network_backend(
    checkpoint: &PortableCheckpointManifest,
) -> Result<Option<crate::network::NetworkBackend>> {
    let Some(label) = checkpoint
        .network
        .as_ref()
        .and_then(|network| network.backend.as_deref())
    else {
        return Ok(None);
    };
    match label {
        "host" => Err(Error::agent(
            "restore checkpoint",
            "host-network checkpoints are not supported",
        )),
        "tsi" => Ok(Some(crate::network::NetworkBackend::Tsi)),
        "virtio-net" => Ok(Some(crate::network::NetworkBackend::VirtioNet)),
        other => Err(Error::agent(
            "restore checkpoint",
            format!("checkpoint uses unknown network backend '{other}'"),
        )),
    }
}

/// Artifact path of a captured machine's credential CA.
const CREDENTIAL_CA_ASSET: &str = "checkpoint/credential-ca.json";
/// The exported CAs are the machine CA and each added for a host it does not
/// permit, each a name, one certificate, its hosts and one key; anything larger
/// is not that.
const MAX_CREDENTIAL_CA_BYTES: u64 = 1024 * 1024;
/// The most smolvm 1.36 and earlier read back, which also restore only the
/// machine CA.
const LEGACY_CREDENTIAL_CA_BYTES: u64 = 64 * 1024;

/// Stage the machine's credential CAs beside the captured state: its CA and
/// every CA added for a host bound after it. The guest in this checkpoint
/// trusts them (its trust bundle is in the captured RAM), so a restore must
/// keep signing with them; a freshly minted CA would make every request to its
/// hosts fail TLS. `None` without a credential policy or before the CA was
/// first created.
fn checkpoint_credential_ca(
    name: &str,
    vm: &VmRecord,
    snapshot_dir: &Path,
) -> Result<Option<CheckpointAsset>> {
    let Some(launch) = crate::credentials::CredentialLaunch::for_record(name, vm) else {
        return Ok(None);
    };
    stage_credential_ca(&launch, snapshot_dir)
}

/// [`checkpoint_credential_ca`] for the machine `launch` describes.
fn stage_credential_ca(
    launch: &crate::credentials::CredentialLaunch,
    snapshot_dir: &Path,
) -> Result<Option<CheckpointAsset>> {
    // The machine's directory is its user's while it runs: never export a key linked in from elsewhere.
    if !crate::credentials::ca_exists(&launch.ca_dir) {
        return Ok(None);
    }
    let trusted = crate::credentials::recorded_guest_trust(&launch.machine);
    let document = crate::credentials::export_cas(
        &launch.ca_dir,
        &launch.ca_owner,
        &launch.policy,
        trusted.as_deref(),
    )
    .map_err(|e| Error::agent("capture credential CA", e.to_string()))?;
    let size = document.len() as u64;
    if size > MAX_CREDENTIAL_CA_BYTES {
        return Err(Error::agent(
            "capture credential CA",
            format!(
                "the machine's credential CAs take {size} bytes, more than the {MAX_CREDENTIAL_CA_BYTES} a checkpoint carries: too many hosts were bound to it while it ran"
            ),
        ));
    }
    if size > LEGACY_CREDENTIAL_CA_BYTES {
        tracing::warn!(
            machine = %launch.machine,
            size,
            "this checkpoint's credential CAs exceed 64 KiB: smolvm 1.36 and earlier refuse to restore it"
        );
    }
    let path = snapshot_dir.join("credential-ca.json");
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&path)
            .and_then(|mut file| file.write_all(document.as_bytes()))
            .map_err(|e| Error::agent("stage credential CA", e.to_string()))?;
    }
    describe_asset(&path, CREDENTIAL_CA_ASSET).map(Some)
}

/// Install a checkpoint's credential CAs as the restored machine's own, so its
/// interceptor signs with the CAs the captured guest already trusts. The staged
/// copy is removed once the CAs are in place. `policy` is the bindings the
/// checkpoint was captured with, which a machine CA from before CAs recorded
/// their hosts was generated for.
fn install_credential_ca(
    extracted: &Path,
    vm_data_dir: &Path,
    partial: &Path,
    asset: &CheckpointAsset,
    policy: &crate::credentials::CredentialPolicy,
) -> Result<()> {
    if asset.path != CREDENTIAL_CA_ASSET {
        return Err(Error::agent(
            "install checkpoint",
            format!("unexpected credential CA asset '{}'", asset.path),
        ));
    }
    if asset.size > MAX_CREDENTIAL_CA_BYTES {
        return Err(Error::agent(
            "install checkpoint",
            format!(
                "the checkpoint's credential CAs take {} bytes, more than the {MAX_CREDENTIAL_CA_BYTES} a checkpoint carries",
                asset.size
            ),
        ));
    }
    let staged = partial.join("credential-ca.json");
    copy_verified(&extracted.join(CREDENTIAL_CA_ASSET), &staged, asset, false)?;
    let document = zeroize::Zeroizing::new(
        std::fs::read_to_string(&staged)
            .map_err(|e| Error::agent("read checkpoint credential CA", e.to_string()))?,
    );
    let _ = std::fs::remove_file(&staged);
    // The machine's directory may be its user's (a paused machine resumed from this checkpoint): never write a key,
    // or anything else, through a link left in it.
    crate::credentials::import_cas(
        &document,
        &vm_data_dir.join(crate::credentials::CA_DIR_NAME),
        policy,
    )
    .map_err(|e| Error::agent("install checkpoint credential CA", e.to_string()))
}

fn checkpoint_network(vm: &VmRecord) -> CheckpointNetwork {
    let effective = vm.launch_network_plan();
    // The backend the saved guest runs on, as launched; a plan made here could
    // differ (a machine started from the CLI runs TSI, but this may be `serve`,
    // which defaults to virtio-net), and a restore on the wrong backend leaves
    // every socket in the guest pointing at a relay that is not there.
    let backend = match vm.running_network_backend() {
        crate::network::EffectiveNetworkBackend::None => None,
        running => Some(running.label().to_string()),
    };
    CheckpointNetwork {
        enabled: effective.has_network(),
        ports: vm
            .ports
            .iter()
            .map(|(host, guest)| CheckpointPort {
                host: *host,
                guest: *guest,
            })
            .collect(),
        udp_ports: vm
            .udp_ports
            .iter()
            .map(|(host, guest)| CheckpointPort {
                host: *host,
                guest: *guest,
            })
            .collect(),
        backend,
        dns: vm.dns.map(|dns| dns.to_string()),
        dns_options: vm.dns_options.clone(),
        network_name: vm.network_name.clone(),
        guest_subnet: vm.guest_subnet.clone(),
        allowed_cidrs: vm.allowed_cidrs.clone(),
        egress_rules: vm.egress_rules.clone(),
        mediated_egress_required: vm.mediated_egress_required,
        external_interceptor_required: vm.external_interceptor_required,
        dns_filter_hosts: vm.dns_filter_hosts.clone(),
        // The block is enforced on the host, outside the guest, so a restore
        // without it would quietly open the private ranges to the workload.
        block_private: vm.block_private.clone(),
        // The captured workload holds its placeholders (in its environment and
        // possibly its RAM), so the policy and the exact placeholders must
        // travel with the checkpoint or the restored machine runs with no
        // interceptor and the workload's requests carry the bare placeholder
        // upstream. Bindings and placeholders are not secret; the value is
        // resolved from the restore host's environment.
        credential_policy: vm.credential_policy.clone().filter(|p| !p.is_empty()),
        credential_placeholders: vm.credential_placeholders.clone(),
    }
}

/// Host-side settings the restored machine keeps from the captured one.
fn checkpoint_settings(vm: &VmRecord) -> smolvm_pack::format::CheckpointSettings {
    smolvm_pack::format::CheckpointSettings {
        stop_signal: vm.stop_signal.clone(),
        stop_timeout_secs: vm.stop_timeout_secs,
        stop_on_exit: vm.stop_on_exit,
        shm_size: vm.shm_size.clone(),
        health_cmd: vm.health_cmd.clone(),
        health_interval_secs: vm.health_interval_secs,
        health_timeout_secs: vm.health_timeout_secs,
        health_retries: vm.health_retries,
        health_startup_grace_secs: vm.health_startup_grace_secs,
        extra_ca_roots_mount: vm.extra_ca_roots.is_some() || vm.extra_ca_roots_mount,
    }
}

/// The backing name a captured cache chain's deepest layer carries in place of
/// the capturing host's base path. A restore points it at the restoring host's
/// copy of the same base.
const CACHE_BASE_TARGET: &str = ".smolcheckpoint-cache-base";

/// The disk roles a checkpoint captures, in the order the VM attaches them.
fn checkpoint_disk_roles(cache: bool) -> Vec<(&'static str, &'static str)> {
    let mut roles = vec![
        ("storage", crate::storage::STORAGE_DISK_FILENAME),
        ("overlay", crate::storage::OVERLAY_DISK_FILENAME),
    ];
    if cache {
        roles.push(("cache", crate::data::storage::CACHE_DISK_FILENAME));
    }
    roles
}

/// The storage disk of a machine that keeps it on a volume, as a checkpoint
/// carries it: one raw image of what the volume held, `size` bytes long.
#[cfg(unix)]
fn copied_storage_disk(size: u64) -> Result<CheckpointDisk> {
    Ok(CheckpointDisk {
        role: "storage".to_string(),
        files: vec![CheckpointDiskFile {
            asset: CheckpointAsset {
                path: "checkpoint/disks/storage/0".to_string(),
                size,
                sha256: String::new(),
            },
            target: disk_target("storage", 0, "raw")?,
            format: "raw".to_string(),
        }],
    })
}

fn disk_target(role: &str, index: usize, format: &str) -> Result<String> {
    if index == 0 {
        return match (role, format) {
            ("storage", "qcow2") => Ok("storage.qcow2".to_string()),
            ("storage", "raw") => Ok("storage.raw".to_string()),
            ("overlay", "qcow2") => Ok("overlay.qcow2".to_string()),
            ("overlay", "raw") => Ok("overlay.raw".to_string()),
            ("cache", "qcow2") => Ok("cache.qcow2".to_string()),
            _ => Err(Error::agent(
                "checkpoint disk",
                format!("invalid disk role/format {role}/{format}"),
            )),
        };
    }
    if role != "storage" && role != "overlay" && !(role == "cache" && format == "qcow2") {
        return Err(Error::agent(
            "checkpoint disk",
            format!("invalid disk role/format {role}/{format}"),
        ));
    }
    if format != "raw" && format != "qcow2" {
        return Err(Error::agent(
            "checkpoint disk",
            format!("invalid disk format '{format}'"),
        ));
    }
    if index >= 64 {
        return Err(Error::agent(
            "checkpoint disk",
            format!("{role} backing chain is too deep"),
        ));
    }
    // Backings live beside the active top layer because qcow2 backing paths
    // are relative to the image that references them. Use an explicit reserved
    // namespace: the earlier single-character names eventually collided with
    // live-fork's `d/` disk-generation directory at deeper lineage depths.
    Ok(format!(".smolcheckpoint-{role}-{index}.{format}"))
}

fn inspect_qcow2(path: &Path) -> Result<(Option<String>, Option<String>)> {
    let qcow = Qcow2::<ImagoFile>::builder_path(path)
        .backing(None)
        .data_file(None)
        // The gate opens only the explicitly supplied top-level path here;
        // backing and external-data auto-open are both disabled above. It
        // never blocks on a FIFO a VMM put at the name.
        .open_sync(crate::disk_grants::RegularFileGate)
        .map_err(|error| Error::agent("inspect checkpoint qcow2", error.to_string()))?;
    if qcow.requires_external_data_file() {
        return Err(Error::agent(
            "checkpoint disk",
            format!("{} uses an unsupported external data file", path.display()),
        ));
    }
    Ok((
        qcow.implicit_backing_file().cloned(),
        qcow.implicit_backing_format().cloned(),
    ))
}

/// Largest disk a restored checkpoint may declare. The size in a qcow2
/// header is the checkpoint author's, and later work on the disk (a branch
/// compacting its chain) costs in proportion to it.
const MAX_RESTORED_DISK_BYTES: u64 = 16 << 40;

/// Largest volume a restored machine may have as its storage disk: 1 PiB.
const MAX_VOLUME_BYTES: u64 = 1 << 50;

/// The virtual size a qcow2 header declares.
fn qcow2_declared_size(path: &Path) -> Result<u64> {
    use imago::format::drivers::FormatDriverInstance;
    let qcow = Qcow2::<ImagoFile>::builder_path(path)
        .backing(None)
        .data_file(None)
        .open_sync(crate::disk_grants::RegularFileGate)
        .map_err(|error| Error::agent("inspect checkpoint qcow2", error.to_string()))?;
    Ok(qcow.size())
}

fn detect_disk_format(path: &Path, declared: Option<&str>) -> Result<&'static str> {
    match declared {
        Some("raw" | "file") => return Ok("raw"),
        Some("qcow2") => return Ok("qcow2"),
        Some(other) => {
            return Err(Error::agent(
                "checkpoint disk",
                format!("unsupported backing format '{other}'"),
            ));
        }
        None => {}
    }
    // A machine's disk may sit in a directory its VMM owns: never block on a
    // FIFO put at the name, and read only a regular file.
    let mut file = crate::disk_utils::open_disk_nonblocking(path)
        .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
    let mut magic = [0_u8; 4];
    let count = file
        .read(&mut magic)
        .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
    Ok(if count == magic.len() && magic == *b"QFI\xfb" {
        "qcow2"
    } else {
        "raw"
    })
}

fn resolve_backing_path(image: &Path, backing: &str) -> PathBuf {
    let backing = PathBuf::from(backing);
    if backing.is_absolute() {
        backing
    } else {
        image
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(backing)
    }
}

/// The first MiB of qcow2 image `path` with its backing name replaced by
/// `backing`, as [`rewrite_qcow2_backing`] would leave it, without touching
/// the file. `None` when the image is shorter than a qcow2 header or its
/// header cluster extends past the first MiB.
fn qcow2_head_with_backing(path: &Path, backing: &str) -> Result<Option<Vec<u8>>> {
    const HEAD: u64 = 1024 * 1024;
    let size = std::fs::metadata(path)
        .map_err(|error| Error::agent("inspect qcow2", error.to_string()))?
        .len();
    let mut head = vec![0_u8; size.min(HEAD) as usize];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .map_err(|error| Error::agent("read qcow2 header", error.to_string()))?;
    if head.len() < 104 {
        return Ok(None);
    }
    let cluster_bits = u32::from_be_bytes(head[20..24].try_into().unwrap());
    if !(9..=20).contains(&cluster_bits) || (1_u64 << cluster_bits) > head.len() as u64 {
        return Ok(None);
    }
    // Apply the exact file rewrite to a scratch copy of the header cluster.
    let scratch = tempfile::NamedTempFile::new()
        .map_err(|error| Error::agent("stage qcow2 header", error.to_string()))?;
    std::fs::write(scratch.path(), &head[..1 << cluster_bits])
        .map_err(|error| Error::agent("stage qcow2 header", error.to_string()))?;
    rewrite_qcow2_backing(scratch.path(), backing)?;
    let cluster = std::fs::read(scratch.path())
        .map_err(|error| Error::agent("stage qcow2 header", error.to_string()))?;
    head[..cluster.len()].copy_from_slice(&cluster);
    Ok(Some(head))
}

pub(crate) fn rewrite_qcow2_backing(path: &Path, backing: &str) -> Result<()> {
    // Only ever a layer root staged: never written through a link at its
    // name, nor opened blocking on a FIFO, nor anything but a regular file.
    let mut file = crate::disk_utils::open_disk(path, true)
        .map_err(|error| Error::agent("rewrite qcow2 backing", error.to_string()))?;
    for (offset, bytes) in qcow2_backing_patches(&mut file, path, backing)? {
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(&bytes))
            .map_err(|error| Error::agent("rewrite qcow2 backing", error.to_string()))?;
    }
    file.sync_all()
        .map_err(|error| Error::agent("rewrite qcow2 backing", error.to_string()))
}

/// Have the qcow2 layer at `path` declare the format of the cache base it is
/// put over. A base on a volume is raw whatever its first bytes say.
fn set_qcow2_backing_format(path: &Path, base: &Path) -> Result<()> {
    const BACKING_FORMAT: [u8; 4] = 0xE279_2ACA_u32.to_be_bytes();
    let fail = |error: std::io::Error| Error::agent("declare cache base format", error.to_string());
    let on_volume = crate::cache_volume::is_base(base);
    let format: &[u8] = if on_volume {
        b"raw"
    } else {
        detect_disk_format(base, None)?.as_bytes()
    };
    let mut file = crate::disk_utils::open_disk(path, true).map_err(fail)?;
    let mut header = [0_u8; 104];
    file.read_exact(&mut header).map_err(fail)?;
    let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let mut at = match version {
        3 => u64::from(u32::from_be_bytes(header[100..104].try_into().unwrap())),
        _ => 72,
    };
    let end = u64::from_be_bytes(header[8..16].try_into().unwrap());
    while at + 8 <= end {
        let mut extension = [0_u8; 8];
        file.seek(SeekFrom::Start(at)).map_err(fail)?;
        file.read_exact(&mut extension).map_err(fail)?;
        if extension[..4] == [0; 4] {
            break;
        }
        let length = u64::from(u32::from_be_bytes(extension[4..].try_into().unwrap()));
        if extension[..4] == BACKING_FORMAT && (1..=8).contains(&length) && at + 16 <= end {
            // Every name of a format fits the eight bytes one is padded to.
            let mut value = [0_u8; 12];
            value[..4].copy_from_slice(&(format.len() as u32).to_be_bytes());
            value[4..4 + format.len()].copy_from_slice(format);
            file.seek(SeekFrom::Start(at + 4)).map_err(fail)?;
            file.write_all(&value).map_err(fail)?;
            return file.sync_all().map_err(fail);
        }
        at += 8 + length.div_ceil(8) * 8;
    }
    if on_volume {
        return Err(Error::agent(
            "declare cache base format",
            format!("{} declares no format for its backing", path.display()),
        ));
    }
    Ok(())
}

/// The `(offset, bytes)` writes that make the qcow2 image in `file` name
/// `backing` as its backing file. Only the header's backing name, its
/// zero padding and its length field change.
fn qcow2_backing_patches(
    file: &mut std::fs::File,
    path: &Path,
    backing: &str,
) -> Result<Vec<(u64, Vec<u8>)>> {
    file.seek(SeekFrom::Start(0))
        .map_err(|error| Error::agent("read qcow2 header", error.to_string()))?;
    let mut header = [0_u8; 104];
    file.read_exact(&mut header)
        .map_err(|error| Error::agent("read qcow2 header", error.to_string()))?;
    if header[..4] != *b"QFI\xfb" {
        return Err(Error::agent(
            "rewrite qcow2 backing",
            format!("{} is not qcow2", path.display()),
        ));
    }
    let offset = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let old_len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let cluster_bits = u32::from_be_bytes(header[20..24].try_into().unwrap());
    let header_len = match version {
        2 => 72,
        3 => u64::from(u32::from_be_bytes(header[100..104].try_into().unwrap())),
        _ => 0,
    };
    if !(9..=21).contains(&cluster_bits)
        || header_len < if version == 3 { 104 } else { 72 }
        || offset < header_len
        || old_len == 0
        || old_len > 1023
        || backing.is_empty()
        || backing.len() > 1023
    {
        return Err(Error::agent(
            "rewrite qcow2 backing",
            format!(
                "{} cannot replace its {}-byte backing name with {} bytes",
                path.display(),
                old_len,
                backing.len()
            ),
        ));
    }
    let end = offset
        .checked_add(old_len.max(backing.len()) as u64)
        .ok_or_else(|| Error::agent("rewrite qcow2 backing", "header offset overflow"))?;
    if end > (1_u64 << cluster_bits)
        || end
            > file
                .metadata()
                .map_err(|e| Error::agent("inspect qcow2", e.to_string()))?
                .len()
    {
        return Err(Error::agent(
            "rewrite qcow2 backing",
            "backing filename lies outside the qcow2 header cluster or file",
        ));
    }
    // QCOW2 stores extensions before the backing name, which may grow into
    // the remaining first-cluster padding. Never overwrite another cluster
    // or non-padding bytes when rebasing a staged copy.
    let mut extension = header_len;
    while extension < offset {
        if offset - extension < 8 {
            return Err(Error::agent(
                "rewrite qcow2 backing",
                "truncated header extension",
            ));
        }
        let mut ext = [0_u8; 8];
        file.seek(SeekFrom::Start(extension))
            .and_then(|_| file.read_exact(&mut ext))
            .map_err(|e| Error::agent("read qcow2 extension", e.to_string()))?;
        if ext[..4] == [0; 4] {
            break;
        }
        let size = u64::from(u32::from_be_bytes(ext[4..8].try_into().unwrap()));
        extension += 8 + ((size + 7) & !7);
        if extension > offset {
            return Err(Error::agent(
                "rewrite qcow2 backing",
                "backing filename overlaps a header extension",
            ));
        }
    }
    if backing.len() > old_len {
        let mut padding = vec![0_u8; backing.len() - old_len];
        file.seek(SeekFrom::Start(offset + old_len as u64))
            .and_then(|_| file.read_exact(&mut padding))
            .map_err(|e| Error::agent("read qcow2 padding", e.to_string()))?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(Error::agent(
                "rewrite qcow2 backing",
                "backing filename would overwrite non-padding bytes",
            ));
        }
    }
    let mut name = backing.as_bytes().to_vec();
    name.resize(old_len.max(backing.len()), 0);
    Ok(vec![
        (offset, name),
        (16, (backing.len() as u32).to_be_bytes().to_vec()),
    ])
}

/// Identity of every file in a machine's storage and overlay disk chains, top
/// to base, one line each: role, format, device, inode, size, modification
/// and status change times, and path. Any write to a file changes its line.
/// The status change time of a backing only the service can write, such as a
/// storage template, is left out: staging hard-links raw backings, which
/// changes it. So is that of a backing another machine owns, such as a fork's
/// golden: every pause of every fork pins it with a hard link.
#[cfg(unix)]
fn disk_chain_identity(vm_data: &Path) -> Result<String> {
    use std::fmt::Write as _;
    use std::os::unix::fs::MetadataExt;
    let own = vm_data.canonicalize()?;
    let mut identity = String::new();
    for (role, raw_name) in checkpoint_disk_roles(true) {
        let (mut source, initial_format) = crate::agent::resolve_disk_image(vm_data, raw_name);
        // The machine's own disk, never what a link it left at the name names.
        if !std::fs::symlink_metadata(&source).is_ok_and(|metadata| metadata.is_file()) {
            continue;
        }
        let mut format = match initial_format {
            crate::data::disk::DiskFormat::Raw => "raw",
            crate::data::disk::DiskFormat::Qcow2 => "qcow2",
        };
        for index in 0..64 {
            let metadata = std::fs::metadata(&source)
                .map_err(|error| Error::agent("inspect machine disk", error.to_string()))?;
            let service_only =
                metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0;
            let anothers = source
                .canonicalize()
                .is_ok_and(|source| !source.starts_with(&own));
            let changed = if index == 0 || !(service_only || anothers) {
                format!("{}.{}", metadata.ctime(), metadata.ctime_nsec())
            } else {
                "-".to_string()
            };
            // A cache chain ends at its shared base, which a checkpoint does
            // not capture: kept in the identity, apart from the captured shape.
            let backing = match format {
                "qcow2" => inspect_qcow2(&source)?,
                _ => (None, None),
            };
            let label = if role == "cache" && backing.0.is_none() {
                "cache-base"
            } else {
                role
            };
            let _ = writeln!(
                identity,
                "{label}\t{format}\t{}\t{}\t{}\t{}.{}\t{changed}\t{}",
                metadata.dev(),
                metadata.ino(),
                metadata.size(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                source.display()
            );
            let (Some(backing), backing_format) = backing else {
                break;
            };
            let backing_source = resolve_backing_path(&source, &backing);
            format = detect_disk_format(&backing_source, backing_format.as_deref())?;
            source = backing_source;
        }
    }
    Ok(identity)
}

/// After a pause has stopped the machine, record that its own disk chains are
/// still exactly what the checkpoint captured, so resume can keep them rather
/// than install the checkpoint's copies. Nothing is recorded if they changed.
#[cfg(unix)]
fn record_paused_disks(vm_data: &Path, artifact: &Path, captured: Option<&str>) {
    let Some(captured) = captured else {
        return;
    };
    let result = (|| -> Result<()> {
        if disk_chain_identity(vm_data)? != captured {
            tracing::info!(vm_data = %vm_data.display(), "disks changed after capture; resume installs the checkpoint's");
            return Ok(());
        }
        let marker = paused_disks_marker(vm_data)?;
        let partial = marker.with_extension(format!("{}", std::process::id()));
        // Private regardless of the umask: resume trusts this record only when
        // no one else can write it, and under a group-writable umask (002, the
        // Ubuntu default) a plainly created file failed that check, which sent
        // every resume down the slower path that installs the checkpoint's disks.
        let _ = std::fs::remove_file(&partial);
        let mut file = create_private_file(&partial)?;
        writeln!(file, "{}", artifact.display())?;
        file.write_all(captured.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&partial, &marker)?;
        Ok(())
    })();
    if let Err(error) = result {
        tracing::warn!(vm_data = %vm_data.display(), %error, "could not record paused disks; resume installs the checkpoint's");
        let _ = remove_paused_disks_marker(vm_data);
    }
}

/// Where [`record_paused_disks`] keeps a machine's record: beside its data
/// directory, which its VMM's uid owns, so that the VMM cannot write it.
fn paused_disks_marker(vm_data: &Path) -> Result<PathBuf> {
    match (vm_data.parent(), vm_data.file_name()) {
        (Some(parent), Some(name)) => {
            Ok(parent.join(format!(".{}{PAUSED_DISKS_SUFFIX}", name.to_string_lossy())))
        }
        _ => Err(Error::agent(
            "record paused disks",
            format!("{} has no parent", vm_data.display()),
        )),
    }
}

/// The data directory name a paused-disks record belongs to, or `None` when
/// `path` is not one.
pub(crate) fn paused_disks_marker_owner(path: &Path) -> Option<&str> {
    path.file_name()?
        .to_str()?
        .strip_prefix('.')?
        .strip_suffix(PAUSED_DISKS_SUFFIX)
        .filter(|name| !name.is_empty())
}

fn remove_paused_disks_marker(vm_data: &Path) -> Result<()> {
    match std::fs::remove_file(paused_disks_marker(vm_data)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Where a paused machine pins the backing layers its artifact references:
/// beside its data directory, like [`paused_disks_marker`], so its VMM cannot
/// replace them.
pub(crate) fn paused_layers_dir(vm_data: &Path) -> Result<PathBuf> {
    match (vm_data.parent(), vm_data.file_name()) {
        (Some(parent), Some(name)) => {
            Ok(parent.join(format!(".{}{PAUSED_LAYERS_SUFFIX}", name.to_string_lossy())))
        }
        _ => Err(Error::agent(
            "pin paused layers",
            format!("{} has no parent", vm_data.display()),
        )),
    }
}

/// The data directory name a paused-layers directory belongs to, or `None`
/// when `path` is not one.
pub(crate) fn paused_layers_owner(path: &Path) -> Option<&str> {
    path.file_name()?
        .to_str()?
        .strip_prefix('.')?
        .strip_suffix(PAUSED_LAYERS_SUFFIX)
        .filter(|name| !name.is_empty())
}

/// The data directory name a paused export's work directory belongs to, or
/// `None` when `path` is not one.
pub(crate) fn paused_export_owner(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?.strip_prefix('.')?;
    let (owner, _) = name.split_once(PAUSED_EXPORT_INFIX)?;
    (!owner.is_empty()).then_some(owner)
}

/// Where a pause writes the machine's checkpoint artifact: a directory beside
/// its data directory, made by this process and private to it (`0700`), like
/// [`paused_layers_dir`]. The data directory is the VMM's user's, which is
/// still running while the artifact is written and could swap it for a link
/// before it is read back for the resume.
pub(crate) fn pause_artifact_dir(vm_data: &Path) -> Result<PathBuf> {
    let dir = match (vm_data.parent(), vm_data.file_name()) {
        (Some(parent), Some(name)) => parent.join(format!(
            ".{}{PAUSE_ARTIFACT_SUFFIX}",
            name.to_string_lossy()
        )),
        _ => {
            return Err(Error::agent(
                "pause machine",
                format!("{} has no parent", vm_data.display()),
            ))
        }
    };
    #[cfg(unix)]
    let builder = {
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    match builder.create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(Error::agent("pause machine", error.to_string())),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(&dir)?;
        // SAFETY: geteuid has no preconditions.
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(Error::agent(
                "pause machine",
                format!("{} is not this process's private directory", dir.display()),
            ));
        }
    }
    Ok(dir)
}

/// Drop a machine's pause artifacts ([`pause_artifact_dir`]).
pub(crate) fn remove_pause_artifacts(vm_data: &Path) -> Result<()> {
    let dir = match (vm_data.parent(), vm_data.file_name()) {
        (Some(parent), Some(name)) => parent.join(format!(
            ".{}{PAUSE_ARTIFACT_SUFFIX}",
            name.to_string_lossy()
        )),
        _ => return Ok(()),
    };
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Drop a machine's pinned layers. A layer stays on disk while its owner or
/// any other pin still links it.
pub(crate) fn remove_paused_layers(vm_data: &Path) -> Result<()> {
    match std::fs::remove_dir_all(paused_layers_dir(vm_data)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Where a paused machine keeps its resume inputs unpacked: beside its data
/// directory, like [`paused_disks_marker`], so its VMM cannot replace them.
fn paused_resume_dir(vm_data: &Path) -> Result<PathBuf> {
    match (vm_data.parent(), vm_data.file_name()) {
        (Some(parent), Some(name)) => {
            Ok(parent.join(format!(".{}{PAUSED_RESUME_SUFFIX}", name.to_string_lossy())))
        }
        _ => Err(Error::agent(
            "keep paused resume inputs",
            format!("{} has no parent", vm_data.display()),
        )),
    }
}

/// The data directory name a kept-resume directory belongs to, or `None`
/// when `path` is not one.
pub(crate) fn paused_resume_owner(path: &Path) -> Option<&str> {
    path.file_name()?
        .to_str()?
        .strip_prefix('.')?
        .strip_suffix(PAUSED_RESUME_SUFFIX)
        .filter(|name| !name.is_empty())
}

/// Drop a machine's kept resume inputs.
pub(crate) fn remove_paused_resume(vm_data: &Path) -> Result<()> {
    match std::fs::remove_dir_all(paused_resume_dir(vm_data)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The resume inputs a pause keeps unpacked while it packs them: its RAM
/// image, copied from the stream, and the small files beside it in staging.
/// The record naming the artifact is written last, so a directory without it
/// is never used.
struct KeptResume {
    dir: PathBuf,
}

impl KeptResume {
    /// Start a fresh directory and open the file the RAM image is copied to.
    fn begin(vm_data: &Path) -> Result<(Self, std::fs::File)> {
        let dir = paused_resume_dir(vm_data)?;
        remove_paused_resume(vm_data)?;
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(dir.join(ASSET_DIR))?;
        let memory = create_private_file(&dir.join(ASSET_DIR).join("memory.bin"))?;
        Ok((Self { dir }, memory))
    }

    /// The image file again, now a copy of `base` (sharing its blocks where
    /// the filesystem can, a plain copy where it cannot), for the changes
    /// since `base` to be written over.
    #[cfg(unix)]
    fn memory_from(&self, base: &std::fs::File) -> Result<std::fs::File> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = self.dir.join(ASSET_DIR).join("memory.bin");
        // From the checked descriptor, not a second lookup of its name.
        crate::disk_utils::clone_or_copy_file(
            Path::new(&format!("/proc/self/fd/{}", base.as_raw_fd())),
            &path,
        )?;
        // Where the blocks cannot be shared the copy has the base's own mode,
        // read-only, and could not be opened to write (every pause after the
        // first failed so on ext4). The file is this call's, just made in a
        // directory only this user reaches.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        Ok(file)
    }

    #[cfg(not(unix))]
    fn memory_from(&self, _base: &std::fs::File) -> Result<std::fs::File> {
        Err(Error::agent(
            "keep paused resume inputs",
            "not supported on this platform",
        ))
    }

    /// Complete the directory once the artifact is packed, or remove it when
    /// the RAM copy did not finish. The small inputs are copied before the
    /// staging tree goes; flushing the RAM image runs on its own thread so the
    /// pause does not wait on it, and the record follows only once it is
    /// durable. Best-effort: until then, resume extracts the artifact.
    fn finish(self, copied: bool, staged: &Path, artifact: &Path) {
        let inputs = self.dir.join(ASSET_DIR);
        let copy_small = || -> Result<()> {
            if !copied {
                return Err(Error::agent(
                    "keep paused resume inputs",
                    "RAM copy incomplete",
                ));
            }
            for file in ["checkpoint.bin", "manifest.bin", "credential-ca.json"] {
                let source = staged.join(file);
                if !source.exists() {
                    continue;
                }
                let mut input = std::fs::File::open(&source)?;
                let mut output = create_private_file(&inputs.join(file))?;
                std::io::copy(&mut input, &mut output)?;
                output.sync_all()?;
            }
            // The image archive of a machine that booted an image fetched on
            // this host: the installer reads it with the rest, and the check
            // of these inputs counts it among them. Left out, such a machine
            // could be paused and never resumed or exported ("the paused RAM
            // image is lost", with the RAM image there and whole). The staged
            // file is this checkpoint's own copy, so a link keeps it at no
            // cost; copied where a link is refused.
            let archive = staged.join("image-archive.tar");
            if archive.exists() {
                let kept = inputs.join("image-archive.tar");
                if std::fs::hard_link(&archive, &kept).is_err() {
                    let mut input = std::fs::File::open(&archive)?;
                    let mut output = create_private_file(&kept)?;
                    std::io::copy(&mut input, &mut output)?;
                    output.sync_all()?;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o600))?;
                }
            }
            Ok(())
        };
        let identity = copy_small().and_then(|()| paused_artifact_identity(artifact));
        let artifact = artifact.to_path_buf();
        let publish = move || {
            let result = identity.and_then(|identity| -> Result<()> {
                let memory = std::fs::File::open(inputs.join("memory.bin"))?;
                memory.sync_all()?;
                // A resume maps this file as the machine's RAM base: nothing
                // may write it again, the user's own tools included.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    memory.set_permissions(std::fs::Permissions::from_mode(0o400))?;
                }
                std::fs::File::open(&inputs)?.sync_all()?;
                // Written whole, then renamed into place: a resume that finds
                // the record must never read it half-written.
                let staged = self.dir.join(format!("{PAUSED_RESUME_RECORD}.partial"));
                let mut record = create_private_file(&staged)?;
                writeln!(record, "{}", artifact.display())?;
                record.write_all(identity.as_bytes())?;
                record.sync_all()?;
                std::fs::rename(&staged, self.dir.join(PAUSED_RESUME_RECORD))?;
                std::fs::File::open(&self.dir)?.sync_all()?;
                Ok(())
            });
            if let Err(error) = result {
                tracing::warn!(%error, "pause will resume by extracting its artifact");
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        };
        match std::thread::Builder::new()
            .name("keep-paused-resume".into())
            .spawn(publish)
        {
            Ok(handle) => KEPT_RESUME_PUBLISHING
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(handle),
            Err(error) => {
                tracing::warn!(%error, "pause will resume by extracting its artifact")
            }
        }
    }
}

/// Publications of kept resume inputs still running on their own threads.
static KEPT_RESUME_PUBLISHING: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// Wait for every kept-resume publication this process started. A process
/// that exits right after a pause (the CLI) calls this, or its thread dies
/// unfinished and every resume extracts the artifact instead.
pub fn wait_for_kept_resume_publication() {
    let handles = std::mem::take(
        &mut *KEPT_RESUME_PUBLISHING
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    for handle in handles {
        let _ = handle.join();
    }
}

#[cfg(unix)]
/// The identity of a pause artifact this service wrote: its inode and size.
/// Only a regular file this service owns and no one else can write counts,
/// so the manifest read from it at resume is the one packed.
fn paused_artifact_identity(artifact: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(artifact)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(Error::agent(
            "keep paused resume inputs",
            "artifact is not a private file of this service",
        ));
    }
    Ok(format!(
        "{} {} {}",
        metadata.dev(),
        metadata.ino(),
        metadata.len()
    ))
}

#[cfg(unix)]
/// The directory of resume inputs a pause kept for `artifact`, if they are
/// complete, service-owned and match the checkpoint they will install.
fn kept_resume_inputs(
    vm_data: &Path,
    artifact: &Path,
    checkpoint: &PortableCheckpointManifest,
) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let dir = paused_resume_dir(vm_data).ok()?;
    let owned = |path: &Path, mask: u32| {
        std::fs::symlink_metadata(path).ok().filter(|metadata| {
            metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & mask == 0
        })
    };
    owned(&dir, 0o077).filter(|metadata| metadata.is_dir())?;
    let record = std::fs::read_to_string(dir.join(PAUSED_RESUME_RECORD)).ok()?;
    owned(&dir.join(PAUSED_RESUME_RECORD), 0o022)?;
    let (recorded_artifact, recorded_identity) = record.split_once('\n')?;
    if Path::new(recorded_artifact) != artifact
        || paused_artifact_identity(artifact).ok()? != recorded_identity
    {
        return None;
    }
    let assets = expected_assets(checkpoint)
        .into_iter()
        .map(|(asset, path)| (asset, path.to_string()))
        .chain(
            checkpoint
                .credential_ca
                .iter()
                .map(|asset| (asset, asset.path.clone())),
        );
    for (asset, path) in assets {
        let metadata = owned(&dir.join(path), 0o022)?;
        if !metadata.is_file() || metadata.len() != asset.size {
            return None;
        }
    }
    Some(dir)
}

#[cfg(not(unix))]
fn paused_artifact_identity(_artifact: &Path) -> Result<String> {
    Err(Error::agent(
        "keep paused resume inputs",
        "not supported on this platform",
    ))
}

#[cfg(not(unix))]
fn kept_resume_inputs(
    _vm_data: &Path,
    _artifact: &Path,
    _checkpoint: &PortableCheckpointManifest,
) -> Option<PathBuf> {
    None
}

/// A backing layer a pause artifact references rather than carries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedLayer {
    /// The artifact path the layer would have been packed under.
    archive_path: String,
    /// The pin's file name in the paused-layers directory.
    pin: String,
    /// The backing filename to write into a qcow2 layer when it is installed.
    next_target: Option<String>,
    dev: u64,
    ino: u64,
    size: u64,
}

/// Backing layers another machine owns that a pause links instead of
/// packing.
///
/// A fork's chain ends in layers its source (a golden) owns. Every pause of
/// every fork would otherwise compress the same immutable bytes into its own
/// artifact again. A hard link keeps the layer alive however its owner fares,
/// at no cost, and the artifact carries only what the machine itself wrote.
/// Resume reads none of it while the machine's own disks are intact; when they
/// are not, it installs the layer from its pin. Off-host export needs a
/// complete artifact, built from the pins on demand.
#[cfg(unix)]
struct LayerPins {
    vm_data: PathBuf,
    dir: PathBuf,
    layers: Vec<PinnedLayer>,
}

#[cfg(unix)]
impl LayerPins {
    /// Pins for a pause of the machine whose data directory is `vm_data`,
    /// dropping any a failed earlier pause left.
    fn new(vm_data: &Path) -> Result<Self> {
        remove_paused_layers(vm_data)?;
        Ok(Self {
            vm_data: vm_data.canonicalize()?,
            dir: paused_layers_dir(vm_data)?,
            layers: Vec::new(),
        })
    }

    /// Pin another machine's layer or a service-owned immutable restore base.
    /// `false` means the caller packs it as before.
    fn pin(
        &mut self,
        source: &Path,
        admitted: &crate::disk_grants::Admitted,
        layer: &std::fs::File,
        archive_path: &str,
        next_target: Option<&str>,
    ) -> Result<bool> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        // A restore may put a link to an immutable base inside the VM
        // directory. Check the admitted descriptor, never a filename pattern.
        match source.canonicalize() {
            Ok(source) if !source.starts_with(&self.vm_data) => {}
            #[cfg(target_os = "linux")]
            Ok(_) if next_target.is_none() && crate::process::is_checkpoint_backing(layer) => {}
            _ => return Ok(false),
        }
        // Created on the first attempt, not the first success: a layer that cannot
        // be linked (another filesystem, as an install's templates on the boot
        // disk are beside an XFS data disk) leaves no pin, and the next layer must
        // reuse the directory rather than fail creating it again.
        match std::fs::DirBuilder::new().mode(0o700).create(&self.dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(Error::agent("pin paused layers", error.to_string())),
        }
        let pin = archive_path.replace('/', "-");
        if let Err(error) = std::fs::hard_link(source, self.dir.join(&pin)) {
            tracing::info!(%error, layer = archive_path, "backing layer packed: it cannot be pinned");
            return Ok(false);
        }
        // A resume installs the pin as the machine's own layer, so it must be
        // the file the walk admitted, not whatever the name led to since.
        refuse_unadmitted_link(&self.dir.join(&pin), admitted)?;
        let metadata = std::fs::metadata(self.dir.join(&pin))
            .map_err(|error| Error::agent("pin paused layers", error.to_string()))?;
        let original = layer.metadata()?;
        if (original.dev(), original.ino()) != (metadata.dev(), metadata.ino()) {
            return Err(Error::agent(
                "pin paused layers",
                "backing changed while pinning",
            ));
        }
        self.layers.push(PinnedLayer {
            archive_path: archive_path.to_string(),
            pin,
            next_target: next_target.map(str::to_string),
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.len(),
        });
        Ok(true)
    }

    /// Durably record the pins for `artifact`, before it becomes the
    /// machine's resume point.
    fn commit(&self, artifact: &Path) -> Result<()> {
        if self.layers.is_empty() {
            return Ok(());
        }
        let mut index = format!("{}\n", artifact.display());
        for layer in &self.layers {
            index.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                layer.archive_path,
                layer.pin,
                layer.next_target.as_deref().unwrap_or(""),
                layer.dev,
                layer.ino,
                layer.size
            ));
        }
        let path = self.dir.join(PAUSED_LAYERS_INDEX);
        let partial = path.with_extension(format!("{}", std::process::id()));
        let mut file = std::fs::File::create(&partial)?;
        file.write_all(index.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&partial, &path)?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

/// Without Unix file identities nothing is pinned: pauses pack every layer.
#[cfg(not(unix))]
struct LayerPins;

#[cfg(not(unix))]
impl LayerPins {
    fn pin(
        &mut self,
        _: &Path,
        _: &crate::disk_grants::Admitted,
        _: &std::fs::File,
        _: &str,
        _: Option<&str>,
    ) -> Result<bool> {
        Ok(false)
    }
}

/// The layers pinned for `artifact`, the machine's current pause. None when
/// it pinned nothing, or the pins belong to another pause.
fn paused_layers(vm_data: &Path, artifact: &Path) -> Result<Vec<PinnedLayer>> {
    let dir = paused_layers_dir(vm_data)?;
    let index = match std::fs::read_to_string(dir.join(PAUSED_LAYERS_INDEX)) {
        Ok(index) => index,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let invalid = || Error::agent("read paused layers", "malformed pinned-layer index");
    let mut lines = index.lines();
    if lines.next().map(Path::new) != Some(artifact) {
        return Ok(Vec::new());
    }
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [archive_path, pin, next_target, dev, ino, size] = fields[..] else {
                return Err(invalid());
            };
            if pin.contains('/') || pin.starts_with('.') {
                return Err(invalid());
            }
            Ok(PinnedLayer {
                archive_path: archive_path.to_string(),
                pin: pin.to_string(),
                next_target: (!next_target.is_empty()).then(|| next_target.to_string()),
                dev: dev.parse().map_err(|_| invalid())?,
                ino: ino.parse().map_err(|_| invalid())?,
                size: size.parse().map_err(|_| invalid())?,
            })
        })
        .collect()
}

/// A paused machine's saved execution as a self-contained artifact, for use
/// on another host: the artifact itself when its pause pinned nothing, or the
/// inputs to build one with the pinned layers packed back in. Building costs
/// what packing those layers at pause would have, paid only by a pause that
/// leaves the host.
pub(crate) enum PausedExport {
    Ready(std::fs::File),
    Build(PausedExportBuild),
}

impl PausedExport {
    /// Caller holds the saved-execution and fork-source locks until all inputs are pinned.
    pub(crate) fn prepare(record: &VmRecord) -> Result<Self> {
        record.require_snapshot_capable_device()?;
        if record.state != RecordState::Paused || record.is_process_alive() {
            return Err(Error::agent_conflict(
                "download paused checkpoint",
                "machine must be paused",
            ));
        }
        let path = record.paused_checkpoint.as_deref().ok_or_else(|| {
            Error::agent_conflict(
                "download paused checkpoint",
                "machine has no saved execution",
            )
        })?;
        verified_sidecar_footer(path)?;
        // A download leaves the host, so it carries the layers a pause pinned.
        // Only linking its inputs needs the locks: building it can take as long
        // as the pause did, and a resume waiting on them waited that long too.
        prepare_paused_export(&crate::agent::vm_data_dir(&record.name), path)
    }

    /// Publish only a complete file, without overwriting an existing checkpoint.
    pub(crate) fn write_to(self, output: &Path) -> Result<()> {
        let parent = output
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let stage = tempfile::tempdir_in(parent)?;
        let path = stage.path().join("export.smolcheckpoint");
        match self {
            Self::Ready(mut source) => {
                let mut dest = create_private_file(&path)?;
                std::io::copy(&mut source, &mut dest)?;
            }
            Self::Build(build) => build.pack_to(&path)?,
        }
        std::fs::hard_link(path, output)?;
        Ok(())
    }
}

/// A complete artifact's inputs, linked where nothing else touches them: the
/// pause artifact and its pinned layers. Building from these needs none of the
/// machine's locks, so a resume does not wait out the extract and repack.
pub(crate) struct PausedExportBuild {
    work: tempfile::TempDir,
    artifact: PathBuf,
    pins: PathBuf,
    layers: Vec<PinnedLayer>,
    /// The RAM image the pause kept beside the machine and left out of its
    /// artifact, under a name of this export's own; `None` when the artifact
    /// holds its RAM.
    kept_memory: Option<PathBuf>,
}

/// Take what an off-host export of a paused machine needs while the caller
/// holds the machine's saved-execution lock: hard links to the artifact and
/// each pinned layer, checked against what the pause recorded. A resume or
/// delete may then remove the originals; the links keep the same bytes, and
/// the layers are another machine's, which nothing writes.
pub(crate) fn prepare_paused_export(vm_data: &Path, artifact: &Path) -> Result<PausedExport> {
    let layers = paused_layers(vm_data, artifact)?;
    // A pause on this host wrote the machine's RAM once, beside the machine,
    // and its artifact says so and does not hold it. An export leaves the
    // host: it has to carry that RAM, or what arrives elsewhere can never be
    // resumed. (For one release it did not, and the export of every paused
    // machine was 27 MiB of everything but its memory.)
    // An artifact whose manifest cannot be read here is handed on as it is,
    // as before: building the export reads it again and says why.
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(artifact).ok();
    if manifest
        .as_ref()
        .and_then(|m| m.checkpoint.as_ref())
        .is_some_and(|cp| cp.volumes.iter().any(|v| v.moves && v.handoff.is_none()))
    {
        return Err(Error::agent("export paused checkpoint","the pause has no verified disk identity; check the volume daemon and capture a new pause"));
    }
    let kept_source = match manifest.as_ref().and_then(|m| m.checkpoint.as_ref()) {
        Some(checkpoint) if checkpoint.memory_kept_beside => Some(
            kept_resume_inputs(vm_data, artifact, checkpoint)
                .map(|dir| dir.join(&checkpoint.memory.path))
                .ok_or_else(|| {
                    Error::agent(
                        "export paused checkpoint",
                        "the machine's paused RAM image is missing or is not as the pause left it, so there is nothing whole to export",
                    )
                })?,
        ),
        _ => None,
    };
    if layers.is_empty() && kept_source.is_none() {
        return Ok(PausedExport::Ready(std::fs::File::open(artifact)?));
    }
    // Beside the data directory, like the pins, so the links are on their
    // filesystem and outside the tree a launch hands to the machine's own uid:
    // a resume can launch while this builds, and its chown would otherwise
    // give the machine the golden's pinned layers through these links.
    let (Some(parent), Some(owner)) = (vm_data.parent(), vm_data.file_name()) else {
        return Err(Error::agent(
            "export paused checkpoint",
            format!("{} has no parent", vm_data.display()),
        ));
    };
    let work = tempfile::Builder::new()
        .prefix(&format!(
            ".{}{PAUSED_EXPORT_INFIX}",
            owner.to_string_lossy()
        ))
        .tempdir_in(parent)?;
    let linked = work.path().join("paused.smolcheckpoint");
    std::fs::hard_link(artifact, &linked)
        .map_err(|error| Error::agent("link paused checkpoint", error.to_string()))?;
    let pins = work.path().join("pins");
    std::fs::create_dir(&pins)?;
    let source = paused_layers_dir(vm_data)?;
    for layer in &layers {
        let pin = source.join(&layer.pin);
        check_pinned_layer(&pin, layer)?;
        std::fs::hard_link(&pin, pins.join(&layer.pin))
            .map_err(|error| Error::agent("link pinned layer", error.to_string()))?;
    }
    // Another name for the kept image, taken under the caller's lock like
    // the rest: a resume may consume the original while this builds.
    let kept_memory = match kept_source {
        Some(source) => {
            let link = work.path().join("kept-memory.bin");
            std::fs::hard_link(&source, &link)
                .map_err(|error| Error::agent("link paused RAM image", error.to_string()))?;
            Some(link)
        }
        None => None,
    };
    Ok(PausedExport::Build(PausedExportBuild {
        work,
        artifact: linked,
        pins,
        layers,
        kept_memory,
    }))
}

impl PausedExportBuild {
    /// Build the complete artifact, open and already unlinked.
    pub(crate) fn build(self) -> Result<std::fs::File> {
        let output = self.work.path().join("complete.smolcheckpoint");
        self.pack_to(&output)?;
        // The open file outlives the work directory.
        Ok(std::fs::File::open(output)?)
    }

    fn pack_to(&self, output: &Path) -> Result<()> {
        let footer = ensure_checkpoint_layout(&self.artifact)?;
        let mut manifest = smolvm_pack::packer::read_manifest_from_sidecar(&self.artifact)
            .map_err(|error| Error::agent("read paused checkpoint", error.to_string()))?;
        let staging = self.work.path().join("assets");
        // A resume removes the pause artifact's own name meanwhile.
        smolvm_pack::extract::extract_linked_checkpoint_sidecar(
            &self.artifact,
            &staging,
            &footer,
            &[],
            &[],
        )
        .map_err(|error| Error::agent("extract paused checkpoint", error.to_string()))?;
        for layer in &self.layers {
            install_pinned_layer_from(&self.pins, layer, &staging)?;
        }
        // The RAM the artifact left out goes in where a pause that packed it
        // would have put it, and the artifact stops saying it is elsewhere.
        if let Some(kept) = &self.kept_memory {
            let checkpoint = manifest.checkpoint.as_mut().ok_or_else(|| {
                Error::agent(
                    "export paused checkpoint",
                    "artifact has no execution state",
                )
            })?;
            let target = staging.join(&checkpoint.memory.path);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if std::fs::hard_link(kept, &target).is_err() {
                crate::disk_utils::clone_or_copy_file(kept, &target)?;
            }
            checkpoint.memory_kept_beside = false;
        }
        let collector = AssetCollector::new(staging)
            .map_err(|error| Error::agent("collect checkpoint assets", error.to_string()))?;
        Packer::new(manifest)
            .with_asset_collector(collector)
            .with_direct_artifact_io()
            .pack_artifact(output)
            .map_err(|error| Error::agent("pack checkpoint", error.to_string()))?;
        Ok(())
    }
}

/// Put a pinned layer where extraction would have: at its archive path under
/// `extracted`, with its backing filename rewritten as packing would have.
#[cfg(unix)]
fn install_pinned_layer(vm_data: &Path, layer: &PinnedLayer, extracted: &Path) -> Result<()> {
    install_pinned_layer_from(&paused_layers_dir(vm_data)?, layer, extracted)
}

/// Fail unless `pin` is the file the pause recorded for `layer`. A hard link
/// is the same file, so a linked copy of a pin passes too.
#[cfg(unix)]
fn check_pinned_layer(pin: &Path, layer: &PinnedLayer) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(pin)
        .map_err(|error| Error::agent("install pinned layer", error.to_string()))?;
    if !metadata.is_file()
        || (metadata.dev(), metadata.ino(), metadata.len()) != (layer.dev, layer.ino, layer.size)
    {
        return Err(Error::agent(
            "install pinned layer",
            format!("{} is not the layer that was pinned", pin.display()),
        ));
    }
    Ok(())
}

/// [`install_pinned_layer`] from the pins in `pins`.
#[cfg(unix)]
fn install_pinned_layer_from(pins: &Path, layer: &PinnedLayer, extracted: &Path) -> Result<()> {
    let pin = pins.join(&layer.pin);
    check_pinned_layer(&pin, layer)?;
    let destination = extracted.join(&layer.archive_path);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match &layer.next_target {
        Some(target) => {
            use std::os::unix::fs::PermissionsExt;
            crate::disk_utils::clone_or_copy_file(&pin, &destination)?;
            // The copy keeps the pin's mode, and a pin is another machine's
            // immutable layer, often read-only (0400): opening it to rewrite
            // the backing name failed with EACCES, and the paused branch could
            // never resume. Make the private copy writable for the header
            // rewrite, then give it back the pin's mode.
            // By descriptor, never through a link left at the copy's name.
            let copy = crate::disk_utils::open_disk(&destination, false)?;
            let mode = copy.metadata()?.permissions().mode();
            copy.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            rewrite_qcow2_backing(&destination, target)?;
            copy.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        // A raw layer has nothing to rewrite, and installs as a link.
        None => {
            if std::fs::hard_link(&pin, &destination).is_err() {
                crate::disk_utils::clone_or_copy_file(&pin, &destination)?;
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn install_pinned_layer(_vm_data: &Path, _layer: &PinnedLayer, _extracted: &Path) -> Result<()> {
    Err(Error::agent(
        "install pinned layer",
        "pinned layers are Unix-only",
    ))
}

#[cfg(not(unix))]
fn check_pinned_layer(_pin: &Path, _layer: &PinnedLayer) -> Result<()> {
    Err(Error::agent(
        "install pinned layer",
        "pinned layers are Unix-only",
    ))
}

#[cfg(not(unix))]
fn install_pinned_layer_from(_pins: &Path, _layer: &PinnedLayer, _extracted: &Path) -> Result<()> {
    Err(Error::agent(
        "install pinned layer",
        "pinned layers are Unix-only",
    ))
}

/// Whether a paused machine's own disk chains are still the ones `artifact`
/// captured: recorded when it stopped, unchanged since, and shaped as the
/// checkpoint's chains are.
#[cfg(unix)]
fn paused_disks_intact(vm_data: &Path, artifact: &Path, disks: &[CheckpointDisk]) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(marker) = paused_disks_marker(vm_data) else {
        return false;
    };
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(marker)
    else {
        return false;
    };
    // Only a record this service wrote counts.
    match file.metadata() {
        Ok(metadata)
            if metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0 => {}
        _ => return false,
    }
    let mut recorded = String::new();
    if file.read_to_string(&mut recorded).is_err() {
        return false;
    }
    let Some((recorded_artifact, recorded)) = recorded.split_once('\n') else {
        return false;
    };
    if Path::new(recorded_artifact) != artifact {
        return false;
    }
    match disk_chain_identity(vm_data) {
        Ok(current) if current == recorded => {}
        _ => return false,
    }
    let shape: Vec<(&str, &str)> = recorded
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            Some((fields.next()?, fields.next()?))
        })
        .filter(|(role, _)| *role != "cache-base")
        .collect();
    let expected: Vec<(&str, &str)> = disks
        .iter()
        .flat_map(|disk| {
            disk.files
                .iter()
                .map(|file| (disk.role.as_str(), file.format.as_str()))
        })
        .collect();
    shape == expected
}

/// Without Unix file identities there is no record: resume installs disks.
#[cfg(not(unix))]
fn record_paused_disks(_vm_data: &Path, _artifact: &Path, _captured: Option<&str>) {}

#[cfg(not(unix))]
fn paused_disks_intact(_vm_data: &Path, _artifact: &Path, _disks: &[CheckpointDisk]) -> bool {
    false
}

/// Stage exact, self-contained disk chains without flattening them.
///
/// Each layer is rebased to a reserved relative filename. This preserves the
/// block backend's allocation/topology state, avoids multi-gigabyte logical
/// scans, and prevents restored images from retaining absolute references to
/// the capture host.
///
/// Only each chain's writable top is copied here, while the source is paused:
/// it is the one layer that changes once the source resumes. Backing layers
/// are immutable. Raw ones are hard-linked; on Linux qcow2 ones are held open
/// and staged by [`DeferredBackings`] after the source resumes, so the pause
/// does not grow with the data a restored machine inherited from its
/// checkpoint.
///
/// Backing layers that `pins` takes are pinned instead of staged: their
/// manifest entries stay, but their bytes are not packed.
#[cfg(all(test, target_os = "linux"))]
fn stage_disk_chains(
    vm_data: &Path,
    checkpoint_dir: &Path,
    pins: Option<&mut LayerPins>,
) -> Result<(Vec<CheckpointDisk>, DeferredBackings)> {
    stage_disk_chains_with_links(vm_data, checkpoint_dir, pins, None, None, false, false)
}

/// Stage immutable qcow2 backing layers by hard link for stored captures;
/// record the patched header separately so their shared source stays intact.
///
/// With `cache_base`, the machine's cache disk is captured too: its layers
/// down to that shared base, which is not, the deepest naming
/// [`CACHE_BASE_TARGET`] in its place.
///
/// With `storage_apart`, the storage disk is a volume and the caller stages
/// it ([`copied_storage_disk`]); the file beside the volume is unused.
fn stage_disk_chains_with_links(
    vm_data: &Path,
    checkpoint_dir: &Path,
    mut pins: Option<&mut LayerPins>,
    mut linked_heads: Option<&mut std::collections::HashMap<String, Vec<u8>>>,
    cache_base: Option<&Path>,
    held_through_pack: bool,
    storage_apart: bool,
) -> Result<(Vec<CheckpointDisk>, DeferredBackings)> {
    let mut disks = Vec::new();
    let mut deferred = DeferredBackings::default();
    for (role, raw_name) in checkpoint_disk_roles(cache_base.is_some()) {
        if role == "storage" && storage_apart {
            continue;
        }
        let (mut source, initial_format) = crate::agent::resolve_disk_image(vm_data, raw_name);
        if !source.is_file() {
            continue;
        }
        let mut format = match initial_format {
            crate::data::disk::DiskFormat::Raw => "raw",
            crate::data::disk::DiskFormat::Qcow2 => "qcow2",
        };
        // The machine's VMM can rewrite its layers' headers and swap their
        // names, so every layer staged below is read through a descriptor
        // whose identity this walk admitted.
        let owner = crate::disk_grants::machine_owner(vm_data);
        let admitted = if format == "qcow2" {
            crate::disk_grants::admit_chain(&source, owner, "checkpoint capture")?
        } else {
            crate::disk_grants::admit_raw(&source, owner, "checkpoint capture")?
        };
        let disk_staging = checkpoint_dir.join("disks").join(role);
        std::fs::create_dir_all(&disk_staging)
            .map_err(|error| Error::agent("stage checkpoint disk", error.to_string()))?;
        let mut files = Vec::new();
        let mut reached_cache_base = false;
        for index in 0..64 {
            let started = std::time::Instant::now();
            let target = disk_target(role, index, format)?;
            let artifact_path = format!("checkpoint/disks/{role}/{index}");
            let staged = disk_staging.join(index.to_string());
            let layer = admitted.open(&source)?;
            let view = descriptor_path(&layer, &source);

            let next = if format == "qcow2" {
                let (backing, backing_format) = inspect_qcow2(&view)?;
                match backing {
                    Some(backing)
                        if role == "cache"
                            && cache_base.is_some_and(|base| {
                                resolve_backing_path(&source, &backing)
                                    .canonicalize()
                                    .is_ok_and(|backing| backing == base)
                            }) =>
                    {
                        reached_cache_base = true;
                        None
                    }
                    Some(backing) => {
                        let backing_source = resolve_backing_path(&source, &backing);
                        if !backing_source.is_file() {
                            return Err(Error::agent(
                                "stage checkpoint disk",
                                format!("missing qcow2 backing image {}", backing_source.display()),
                            ));
                        }
                        let next_format =
                            detect_disk_format(&backing_source, backing_format.as_deref())?;
                        // Every layer above a cache base is qcow2; anything
                        // else is a base, and not the one the machine records.
                        if role == "cache" && next_format != "qcow2" {
                            return Err(cache_layers_off_base(cache_base, &backing_source));
                        }
                        let next_target = disk_target(role, index + 1, next_format)?;
                        Some((backing_source, next_format, next_target))
                    }
                    None => None,
                }
            } else {
                None
            };
            let next_target = match &next {
                Some((_, _, target)) => Some(target.clone()),
                None if reached_cache_base => Some(CACHE_BASE_TARGET.to_string()),
                None => None,
            };
            let pinned = match pins.as_deref_mut() {
                Some(pins) if index > 0 => pins.pin(
                    &source,
                    &admitted,
                    &layer,
                    &artifact_path,
                    next_target.as_deref(),
                )?,
                _ => false,
            };
            let linked = match (linked_heads.as_deref_mut(), next_target.as_deref()) {
                (Some(heads), Some(target)) if index > 0 && format == "qcow2" => {
                    match qcow2_head_with_backing(&view, target)? {
                        Some(head) if link_admitted(&source, &staged, &admitted)? => {
                            heads.insert(artifact_path.clone(), head);
                            true
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            let method = if pinned {
                "pinned"
            } else if linked {
                "linked"
            } else if cfg!(target_os = "linux")
                && ((index > 0 && format == "qcow2")
                    || (held_through_pack && index == 0 && format == "raw"))
            {
                // A local pause holds the VMM until the archive is durable.
                // Read its raw top from the admitted descriptor once. Live
                // captures and retained trees need a separate frozen copy.
                let file = layer
                    .try_clone()
                    .map_err(|error| Error::agent("stage checkpoint disk", error.to_string()))?;
                deferred.0.push(DeferredBacking {
                    file,
                    source: source.clone(),
                    staged: staged.clone(),
                    archive_path: artifact_path.clone(),
                    next_target,
                });
                "deferred"
            } else {
                let method =
                    stage_checkpoint_disk_layer(&source, &view, &admitted, &staged, index, format)?;
                if let Some(next_target) = &next_target {
                    rewrite_qcow2_backing(&staged, next_target)?;
                }
                method
            };

            let metadata = layer
                .metadata()
                .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
            tracing::info!(
                role,
                index,
                format,
                method,
                bytes = allocated_bytes(&metadata),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "checkpoint disk layer staged"
            );
            // The pack footer authenticates the entire compressed asset blob.
            // Avoid hashing a 20 GiB logical raw backing full of sparse holes.
            let asset = CheckpointAsset {
                path: artifact_path,
                size: metadata.len(),
                sha256: String::new(),
            };
            files.push(CheckpointDiskFile {
                asset,
                target,
                format: format.to_string(),
            });
            match next {
                Some((next_source, next_format, _)) => {
                    source = next_source;
                    format = next_format;
                }
                None => break,
            }
        }
        if files.is_empty() || files.len() == 64 {
            return Err(Error::agent(
                "stage checkpoint disk",
                format!("invalid or unterminated {role} disk chain"),
            ));
        }
        if role == "cache" && !reached_cache_base {
            return Err(cache_layers_off_base(cache_base, &source));
        }
        disks.push(CheckpointDisk {
            role: role.to_string(),
            files,
        });
    }
    if disks.len() != 2 + usize::from(cache_base.is_some()) - usize::from(storage_apart) {
        return Err(Error::agent(
            "stage checkpoint disk",
            "portable checkpoints require storage and overlay disks, and the cache disk of a machine with one",
        ));
    }
    Ok((disks, deferred))
}

/// What a capture refuses when a machine's cache layers end somewhere other
/// than the base it records.
const CACHE_LAYERS_OFF_BASE: &str = "the cache disk's layers do not sit on its recorded base";

/// The refusal for a cache chain that ends at `bottom` instead of on `base`.
///
/// A checkpoint names the cache base instead of carrying it, so such a chain
/// cannot be captured, now or on any retry: it is the request that cannot be
/// served (400), not a node fault, and the message says where the chain ends.
fn cache_layers_off_base(base: Option<&Path>, bottom: &Path) -> Error {
    let base = base.map_or_else(|| "(none)".into(), |base| base.display().to_string());
    Error::config(
        "checkpoint cache disk",
        format!(
            "{CACHE_LAYERS_OFF_BASE} {base}: they end at {}. A checkpoint names that base \
             instead of carrying it, so this machine cannot be checkpointed and retrying \
             will not help; a machine created on the cache disk again can be",
            bottom.display()
        ),
    )
}

/// Refuse, before the source is paused, a cache disk whose layers do not end
/// on `base`: staging would fail on it after the guest's memory was saved.
fn ensure_cache_layers_on_base(vm_data: &Path, base: &Path) -> Result<()> {
    let (mut layer, _) =
        crate::agent::resolve_disk_image(vm_data, crate::data::storage::CACHE_DISK_FILENAME);
    if !layer.is_file() {
        // Staging reports a missing cache layer as the incomplete disk set.
        return Ok(());
    }
    for _ in 0..64 {
        if layer.canonicalize().is_ok_and(|layer| layer == base) {
            return Ok(());
        }
        if detect_disk_format(&layer, None)? != "qcow2" {
            break;
        }
        match inspect_qcow2(&layer)?.0 {
            Some(backing) => layer = resolve_backing_path(&layer, &backing),
            None => break,
        }
    }
    Err(cache_layers_off_base(Some(base), &layer))
}

/// Bytes a file occupies on disk, which for a sparse image is its data.
fn allocated_bytes(metadata: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        metadata.len()
    }
}

/// A qcow2 backing layer held open while the source was paused. Backing
/// layers are never written, so the open file keeps exactly the captured
/// bytes even if the source's chain is later rotated or merged.
struct DeferredBacking {
    file: std::fs::File,
    source: PathBuf,
    staged: PathBuf,
    archive_path: String,
    next_target: Option<String>,
}

/// Layers read through admitted descriptors. Writable raw tops are only
/// eligible when the source stays paused for the entire pack.
#[derive(Default)]
#[must_use]
struct DeferredBackings(Vec<DeferredBacking>);

impl DeferredBackings {
    /// Pack each layer straight from its open file with its backing name
    /// patched in the archive. Nothing is copied and the layer itself is
    /// never modified. For a staging tree that is packed and then discarded.
    fn pack_from_source(self, collector: &mut AssetCollector) -> Result<()> {
        for mut layer in self.0 {
            let patches = match &layer.next_target {
                Some(target) => qcow2_backing_patches(&mut layer.file, &layer.source, target)?,
                None => Vec::new(),
            };
            collector
                .add_patched_file(smolvm_pack::assets::PatchedFile {
                    archive_path: layer.archive_path,
                    source: layer.file,
                    mode: 0o600,
                    patches,
                })
                .map_err(|error| Error::agent("stage checkpoint disk", error.to_string()))?;
        }
        Ok(())
    }

    /// The same layers through new handles to the same open files.
    fn try_clone(&self) -> Result<Self> {
        self.0
            .iter()
            .map(|layer| {
                Ok(DeferredBacking {
                    file: layer.file.try_clone().map_err(|error| {
                        Error::agent("stage checkpoint disk", error.to_string())
                    })?,
                    source: layer.source.clone(),
                    staged: layer.staged.clone(),
                    archive_path: layer.archive_path.clone(),
                    next_target: layer.next_target.clone(),
                })
            })
            .collect::<Result<_>>()
            .map(Self)
    }

    /// Stage a private, rebased copy of each layer in the staging tree, for
    /// a staging tree that outlives packing.
    fn stage_copies(self) -> Result<()> {
        for layer in self.0 {
            let started = std::time::Instant::now();
            copy_open_file(&layer.file, &layer.staged)?;
            if let Some(target) = &layer.next_target {
                rewrite_qcow2_backing(&layer.staged, target)?;
            }
            tracing::info!(
                path = %layer.archive_path,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "checkpoint disk layer copied after resume"
            );
        }
        Ok(())
    }
}

/// Copy the file behind `file` to `destination`, keeping its holes.
#[cfg(target_os = "linux")]
fn copy_open_file(file: &std::fs::File, destination: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    crate::disk_utils::clone_or_copy_file(
        Path::new(&format!("/proc/self/fd/{}", file.as_raw_fd())),
        destination,
    )
}

/// Only Linux defers backing layers.
#[cfg(not(target_os = "linux"))]
fn copy_open_file(_file: &std::fs::File, _destination: &Path) -> Result<()> {
    Err(Error::agent(
        "stage checkpoint disk",
        "deferred backing layers are Linux-only",
    ))
}

/// Stage the layer at `source`, read through `view` (its admitted descriptor
/// on Linux), into `staged`.
fn stage_checkpoint_disk_layer(
    source: &Path,
    view: &Path,
    admitted: &crate::disk_grants::Admitted,
    staged: &Path,
    index: usize,
    format: &str,
) -> Result<&'static str> {
    if index == 0 || format == "qcow2" {
        // The active top is writable, and every qcow2 layer below it has a
        // backing filename that is rewritten for the self-contained artifact.
        // Both therefore need a private inode. Hard-linking a qcow2 backing and
        // editing its header corrupts the live source's disk chain.
        crate::disk_utils::clone_or_copy_file(view, staged)?;
        return Ok("copy");
    }

    // Terminal raw backings are immutable and carry no header to rewrite. An
    // owned hard link is an exact O(1) snapshot and survives source deletion.
    match std::fs::hard_link(source, staged) {
        Ok(()) => {
            refuse_unadmitted_link(staged, admitted)?;
            Ok("link")
        }
        Err(error) if link_refused_copy_instead(&error) => {
            crate::disk_utils::clone_or_copy_file(view, staged)?;
            Ok("copy")
        }
        Err(error) => Err(Error::agent("stage checkpoint disk", error.to_string())),
    }
}

/// A path that reads the file behind `file`, which was opened from `path`:
/// its descriptor on Linux, so a name swapped since it was opened and
/// checked is never followed.
fn descriptor_path(file: &std::fs::File, path: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = path;
        PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        path.to_path_buf()
    }
}

/// Remove the hard link root just made at `link` unless it is a file the
/// walk admitted: the name it linked may have been swapped since.
fn refuse_unadmitted_link(link: &Path, admitted: &crate::disk_grants::Admitted) -> Result<()> {
    if let Err(error) = admitted.check_path(link) {
        let _ = std::fs::remove_file(link);
        return Err(error);
    }
    Ok(())
}

/// Hard-link the layer at `source` to `staged`. `false` when it cannot be
/// linked; an error when what got linked is not a file the walk admitted.
fn link_admitted(
    source: &Path,
    staged: &Path,
    admitted: &crate::disk_grants::Admitted,
) -> Result<bool> {
    if std::fs::hard_link(source, staged).is_err() {
        return Ok(false);
    }
    refuse_unadmitted_link(staged, admitted)?;
    Ok(true)
}

/// Whether a failed hard link of an immutable checkpoint input should be
/// replaced by a copy, which is the same snapshot at the cost of the bytes.
/// Besides another filesystem (EXDEV), Linux refuses to link a file the
/// caller does not own (`fs.protected_hardlinks`: EPERM), as when root
/// expanded the shared disk template that a user's machine is built on; that
/// failed the user's checkpoint capture outright.
fn link_refused_copy_instead(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EXDEV | libc::EPERM | libc::EACCES | libc::EMLINK | libc::EOPNOTSUPP)
    )
}

/// Build an integrity entry for a staged checkpoint payload.
pub fn describe_asset(path: &Path, relative_path: &str) -> Result<CheckpointAsset> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect checkpoint payload", error.to_string()))?;
    if !metadata.file_type().is_file() {
        return Err(Error::agent(
            "inspect checkpoint payload",
            format!("{} is not a regular file", path.display()),
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| Error::agent("open checkpoint payload", error.to_string()))?;
    describe_open_asset(&file, relative_path)
}

/// [`describe_asset`] of a file already opened and checked.
fn describe_open_asset(mut file: &std::fs::File, relative_path: &str) -> Result<CheckpointAsset> {
    let size = file
        .metadata()
        .map_err(|error| Error::agent("inspect checkpoint payload", error.to_string()))?
        .len();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::agent("hash checkpoint payload", error.to_string()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(CheckpointAsset {
        path: relative_path.to_string(),
        size,
        sha256: hex::encode(hasher.finalize()),
    })
}

fn describe_sparse_asset(path: &Path, relative_path: &str) -> Result<CheckpointAsset> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect checkpoint payload", error.to_string()))?;
    if !metadata.file_type().is_file() {
        return Err(Error::agent(
            "inspect checkpoint payload",
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(CheckpointAsset {
        path: relative_path.to_string(),
        size: metadata.len(),
        sha256: String::new(),
    })
}

/// Bound a RAM image by configured guest RAM and the devices' mapped windows.
/// Capture and restore must use the same bound for packed-layer machines.
fn max_checkpoint_memory_image(
    memory_mib: u32,
    packed_layers: bool,
    gpu_window_mib: Option<u32>,
) -> Result<u64> {
    // Bound by the largest window a packed-layer guest has booted with, so
    // checkpoints taken before the window shrank still pass.
    let packed_layers_window = if packed_layers {
        crate::agent::virtiofs::legacy_packed_layers_dax_window()
    } else {
        0
    };
    u64::from(memory_mib)
        .checked_mul(1024 * 1024)
        .and_then(|bytes| bytes.checked_add(FIXED_MEMORY_OVERHEAD_BYTES))
        .and_then(|bytes| bytes.checked_add(packed_layers_window))
        .and_then(|bytes| bytes.checked_add(gpu_window_bytes(gpu_window_mib)))
        .ok_or_else(|| Error::agent("checkpoint memory", "memory size overflow"))
}

/// How far a virtio-gpu window can extend the guest's address space, and with
/// it the RAM image: the window itself, placed above RAM after the 32-bit gap
/// and any other shared windows, so up to [`GPU_WINDOW_PLACEMENT_BYTES`] past
/// where RAM ends. Without the device, nothing. A display machine's pause was
/// refused as an invalid stream because this was missing (4 GiB window at
/// 4.5 GiB against a limit of RAM plus 2 GiB).
fn gpu_window_bytes(gpu_window_mib: Option<u32>) -> u64 {
    gpu_window_mib.map_or(0, |mib| {
        (u64::from(mib) << 20).saturating_add(GPU_WINDOW_PLACEMENT_BYTES)
    })
}

/// Whether a checkpoint's machine had the packed-layers virtio-fs device.
fn mounts_checkpoint_image_layers(checkpoint: &PortableCheckpointManifest) -> bool {
    checkpoint.packed_layers.is_some() || checkpoint.host_image.is_some()
}

/// Whether a checkpoint's `local:` image is on its storage disk rather than
/// mounted from a host pack or archive.
pub fn checkpoint_image_on_storage(checkpoint: &PortableCheckpointManifest) -> bool {
    !mounts_checkpoint_image_layers(checkpoint)
        && checkpoint
            .workload
            .as_ref()
            .is_some_and(|workload| crate::data::image_source::is_local_ref(&workload.image))
}

/// Every id a checkpoint file declares is later joined into a path in the
/// node store, so each must have the form of a checkpoint id before any is
/// used: an id of `../x` or `/etc/x` would otherwise name a place outside it.
fn validate_lineage_ids(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    let lineage = checkpoint
        .lineage
        .iter()
        .chain(checkpoint.history.iter().map(|g| &g.lineage));
    let ids = lineage
        .flat_map(|lineage| std::iter::once(&lineage.id).chain(lineage.parent.as_ref()))
        .chain(checkpoint.base.as_ref().map(|base| &base.id));
    for id in ids {
        if !crate::checkpoint_store::is_checkpoint_id(id) {
            return Err(Error::agent(
                "restore checkpoint",
                "invalid checkpoint lineage id: ids are 32 lowercase hex characters",
            ));
        }
    }
    Ok(())
}

/// [`validate_compatibility`] for making a machine from `checkpoint`, which
/// also needs its RAM in the file. A pause's own file leaves the RAM beside the
/// paused machine, so only that machine's resume can use it; restored anywhere
/// else it failed late, with a bare "No such file or directory".
pub fn validate_restorable(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    validate_compatibility(checkpoint)?;
    if checkpoint.memory_kept_beside {
        return Err(Error::config(
            "restore checkpoint",
            "this file was saved by pausing a machine, and the machine's memory stayed on the \
             computer that paused it; take a file that restores anywhere with `machine \
             checkpoint`, or, if `smol machine move` uploaded this one, update smol and move \
             the machine again",
        ));
    }
    Ok(())
}

/// Validate that a checkpoint may be restored by this host and runtime.
pub fn validate_compatibility(checkpoint: &PortableCheckpointManifest) -> Result<()> {
    let required = match checkpoint.payload {
        smolvm_pack::format::CheckpointLayout::Assets => FORMAT_VERSION,
        smolvm_pack::format::CheckpointLayout::Chunked if checkpoint.base.is_some() => {
            DELTA_FORMAT_VERSION
        }
        smolvm_pack::format::CheckpointLayout::Chunked => HISTORY_FORMAT_VERSION,
    };
    if checkpoint.version != required {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "unsupported checkpoint version {} (runtime requires {})",
                checkpoint.version, required
            ),
        ));
    }
    validate_runtime_abi(checkpoint)?;
    validate_lineage_ids(checkpoint)?;
    let host_platform = crate::platform::Platform::current()
        .host_oci_platform()
        .to_string();
    if !host_platform_compatible(&checkpoint.host_platform, &host_platform) {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "checkpoint host platform '{}' does not match '{}'",
                checkpoint.host_platform, host_platform
            ),
        ));
    }
    validate_clock(checkpoint)?;
    if checkpoint.packed_layers.is_some() && checkpoint.host_image.is_some() {
        return Err(Error::agent(
            "restore checkpoint",
            "checkpoint names both a pack and a fetched image as its image layers",
        ));
    }
    if let Some(host) = &checkpoint.host_image {
        validate_embedded_image(host)?;
    }
    if let Some(first) = checkpoint.host_mounts.first() {
        if checkpoint
            .host_mounts
            .iter()
            .any(|mount| mount.recorded_ownership != first.recorded_ownership)
        {
            return Err(Error::config(
                "restore checkpoint mount ownership",
                "mixed recorded-ownership policies cannot be represented by this runtime",
            ));
        }
    }
    let expected_profile = checkpoint_device_profile(
        mounts_checkpoint_image_layers(checkpoint),
        checkpoint
            .host_image
            .as_ref()
            .is_some_and(|host| host.archive.is_some()),
        &checkpoint.host_mounts,
        !checkpoint.remote_volumes.is_empty(),
    );
    if checkpoint.device_profile != expected_profile {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "unsupported checkpoint device profile '{}'",
                checkpoint.device_profile
            ),
        ));
    }
    if checkpoint.version >= 2 {
        let network = checkpoint.network.as_ref().ok_or_else(|| {
            Error::agent(
                "restore checkpoint",
                "version-two checkpoint is missing its network descriptor",
            )
        })?;
        let backend = restored_network_backend(checkpoint)?;
        // The file chooses these host ports, so it is held to the cap `-p`
        // has: each mapping is a listener the restoring host keeps open.
        let mappings = network.ports.len() + network.udp_ports.len();
        if mappings > crate::data::network::MAX_PORT_MAPPINGS {
            return Err(Error::agent(
                "restore checkpoint",
                format!(
                    "checkpoint maps {mappings} ports; the maximum per machine is {}",
                    crate::data::network::MAX_PORT_MAPPINGS
                ),
            ));
        }
        for ports in [&network.ports, &network.udp_ports] {
            let mut hosts = std::collections::HashSet::new();
            for port in ports {
                if port.host == 0 || port.guest == 0 || !hosts.insert(port.host) {
                    return Err(Error::agent(
                        "restore checkpoint",
                        "checkpoint contains an invalid or duplicate port mapping",
                    ));
                }
            }
        }
        if !network.ports.is_empty() && backend != Some(crate::network::NetworkBackend::VirtioNet) {
            return Err(Error::agent(
                "restore checkpoint",
                "checkpoint port mappings require the virtio-net backend",
            ));
        }
        if !network.enabled && (!network.ports.is_empty() || backend.is_some()) {
            return Err(Error::agent(
                "restore checkpoint",
                "checkpoint network descriptor is internally inconsistent",
            ));
        }
        if let Some(workload) = checkpoint.workload.as_ref() {
            if workload.image.trim().is_empty() {
                return Err(Error::agent(
                    "restore checkpoint",
                    "checkpoint workload image is empty",
                ));
            }
            if crate::data::validate_vm_name(&workload.overlay_owner, "overlay owner").is_err() {
                return Err(Error::agent(
                    "restore checkpoint",
                    "checkpoint workload overlay owner is invalid",
                ));
            }
            if workload
                .restart_policy
                .parse::<crate::config::RestartPolicy>()
                .is_err()
            {
                return Err(Error::agent(
                    "restore checkpoint",
                    "checkpoint workload restart policy is invalid",
                ));
            }
        }
    }
    if checkpoint.cpus == 0 || checkpoint.memory_mib == 0 {
        return Err(Error::agent(
            "restore checkpoint",
            "checkpoint has invalid zero CPU or memory resources",
        ));
    }
    // A storage disk kept as a volume is not made here: it has the size the
    // volume has, up to the largest there is.
    let on_volume = checkpoint
        .volumes
        .iter()
        .any(|volume| volume.target == crate::volume_spec::STORAGE_DISK);
    let most_storage = if on_volume {
        MAX_VOLUME_BYTES
    } else {
        MAX_RESTORED_DISK_BYTES
    };
    let past = |gib: Option<u64>, most| gib.is_some_and(|gib| gib.saturating_mul(1 << 30) > most);
    if past(checkpoint.storage_gib, most_storage)
        || past(checkpoint.overlay_gib, MAX_RESTORED_DISK_BYTES)
    {
        return Err(Error::agent(
            "restore checkpoint",
            format!(
                "checkpoint disk sizes exceed the {} GiB limit for a restored disk",
                most_storage >> 30
            ),
        ));
    }
    // Reject resource-exhaustion artifacts before extracting or mapping their
    // memory image. The current device profile maps configured RAM plus rootfs
    // DAX and small fixed regions; 2 GiB is a deliberately generous ceiling
    // for those non-configured mappings.
    const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_LAYOUT_BYTES: u64 = 1024 * 1024;
    let max_memory_image = max_checkpoint_memory_image(
        checkpoint.memory_mib,
        mounts_checkpoint_image_layers(checkpoint),
        checkpoint.gpu_window_mib,
    )?;
    if checkpoint.state.size == 0
        || checkpoint.state.size > MAX_STATE_BYTES
        || checkpoint.layout.size == 0
        || checkpoint.layout.size > MAX_LAYOUT_BYTES
        || checkpoint.memory.size == 0
        || checkpoint.memory.size > max_memory_image
    {
        return Err(Error::agent(
            "restore checkpoint",
            "checkpoint payload sizes are inconsistent with the captured machine",
        ));
    }
    validate_cpu_compatibility(checkpoint)
}

fn expected_assets(
    checkpoint: &PortableCheckpointManifest,
) -> Vec<(&CheckpointAsset, &'static str)> {
    let mut assets = vec![
        (&checkpoint.state, "checkpoint/checkpoint.bin"),
        (&checkpoint.memory, "checkpoint/memory.bin"),
        (&checkpoint.layout, "checkpoint/manifest.bin"),
    ];
    if let Some(archive) = checkpoint
        .host_image
        .as_ref()
        .and_then(|host| host.archive.as_ref())
    {
        assets.push((archive, IMAGE_ARCHIVE_ASSET));
    }
    assets
}

fn validate_disk_manifest(disks: &[CheckpointDisk], cache: bool) -> Result<()> {
    let roles = checkpoint_disk_roles(cache);
    if disks.len() != roles.len() {
        return Err(Error::agent(
            "install checkpoint",
            if cache {
                "checkpoint must contain storage, overlay and cache disk chains"
            } else {
                "checkpoint must contain storage and overlay disk chains"
            },
        ));
    }
    for ((expected_role, _), disk) in roles.into_iter().zip(disks) {
        if disk.role != expected_role || disk.files.is_empty() {
            return Err(Error::agent(
                "install checkpoint",
                format!("invalid {} disk chain", disk.role),
            ));
        }
        for (index, file) in disk.files.iter().enumerate() {
            if file.format != "raw" && file.format != "qcow2" {
                return Err(Error::agent(
                    "install checkpoint",
                    format!("unsupported checkpoint disk format '{}'", file.format),
                ));
            }
            let expected_target = disk_target(&disk.role, index, &file.format)?;
            let expected_path = format!("checkpoint/disks/{}/{index}", disk.role);
            if file.target != expected_target || file.asset.path != expected_path {
                return Err(Error::agent(
                    "install checkpoint",
                    format!(
                        "invalid checkpoint disk mapping '{} -> {}'",
                        file.asset.path, file.target
                    ),
                ));
            }
            if file.format == "raw" && index + 1 != disk.files.len() {
                return Err(Error::agent(
                    "install checkpoint",
                    "a raw disk must terminate its image chain",
                ));
            }
        }
    }
    Ok(())
}

fn copy_verified(
    source: &Path,
    destination: &Path,
    asset: &CheckpointAsset,
    writable: bool,
) -> Result<()> {
    let metadata = std::fs::symlink_metadata(source)
        .map_err(|error| Error::agent("inspect checkpoint payload", error.to_string()))?;
    if !metadata.file_type().is_file() || metadata.len() != asset.size {
        return Err(Error::agent(
            "verify checkpoint payload",
            format!("{} has an unexpected type or size", source.display()),
        ));
    }
    if asset.sha256.is_empty() {
        if !writable {
            return Err(Error::agent(
                "verify checkpoint payload",
                format!("{} is missing its SHA-256 digest", source.display()),
            ));
        }
    } else if writable {
        // The RAM image is sparse and as long as the manifest says, so a
        // digest over it reads every hole: hours for a file of kilobytes.
        // Captures leave it empty and rely on the container, as for disks.
        return Err(Error::agent(
            "verify checkpoint payload",
            "the RAM image must use container-level integrity, not a SHA-256 digest",
        ));
    } else {
        let mut input = std::fs::File::open(source)
            .map_err(|error| Error::agent("open checkpoint payload", error.to_string()))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 1024 * 1024];
        loop {
            let read = input
                .read(&mut buffer)
                .map_err(|error| Error::agent("read checkpoint payload", error.to_string()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if hex::encode(hasher.finalize()) != asset.sha256 {
            return Err(Error::agent(
                "verify checkpoint payload",
                format!("SHA-256 mismatch for {}", source.display()),
            ));
        }
    }

    if writable || cfg!(target_os = "linux") {
        // Restored guest RAM is mapped writable and becomes backing for future
        // forks. It must never alias the immutable extraction cache. Prefer a
        // filesystem reflink so even a multi-GiB sparse image stays cheap; the
        // fallback preserves holes while copying only allocated extents.
        // Linux also chowns device/layout metadata to each isolated VMM UID.
        // Sharing those inodes would transfer ownership away from a sibling
        // during concurrent startup, denying it access under a private umask.
        crate::disk_utils::clone_or_copy_file(source, destination)?;
        // FlushFileBuffers on Windows requires a writable handle. These
        // payloads are private writable copies, so reopen them for writing.
        #[cfg(target_os = "windows")]
        let copied = std::fs::OpenOptions::new().write(true).open(destination);
        #[cfg(not(target_os = "windows"))]
        let copied = std::fs::File::open(destination);
        copied
            .and_then(|file| file.sync_all())
            .map_err(|error| Error::agent("sync checkpoint payload", error.to_string()))?;
        return Ok(());
    }

    // VM/device state and the memory-layout manifest stay read-only. Keep an
    // owned hard link when the extraction cache shares this filesystem; cache
    // eviction unlinks only its name.
    match std::fs::hard_link(source, destination) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
            let mut input = std::fs::File::open(source)
                .map_err(|error| Error::agent("open checkpoint payload", error.to_string()))?;
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)
                .map_err(|error| Error::agent("create checkpoint payload", error.to_string()))?;
            std::io::copy(&mut input, &mut output)
                .map_err(|error| Error::agent("copy checkpoint payload", error.to_string()))?;
            output
                .sync_all()
                .map_err(|error| Error::agent("sync checkpoint payload", error.to_string()))?;
            Ok(())
        }
        Err(error) => Err(Error::agent("link checkpoint payload", error.to_string())),
    }
}

// Copying a read-only extraction across filesystems preserves its mode.
// Only the new private disk may be made writable, never a shared backing.
#[cfg(target_os = "linux")]
fn writable_checkpoint_copy(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::agent(
            "install checkpoint disk",
            "expected a private disk copy",
        ));
    }
    if meta.mode() & 0o7777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
    }
    Ok(())
}

fn copy_verified_sparse(source: &Path, destination: &Path, asset: &CheckpointAsset) -> Result<()> {
    let metadata = std::fs::symlink_metadata(source)
        .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
    if !metadata.file_type().is_file() || metadata.len() != asset.size {
        return Err(Error::agent(
            "verify checkpoint disk",
            format!("size/type mismatch for {}", source.display()),
        ));
    }
    // Disk assets are already covered by the pack's whole-blob SHA-256. A
    // second logical-file hash would read every sparse hole and turn a small
    // qcow2 chain into minutes of CPU work.
    if !asset.sha256.is_empty() {
        return Err(Error::agent(
            "verify checkpoint disk",
            "sparse disk assets must use container-level integrity",
        ));
    }
    crate::disk_utils::clone_or_copy_file(source, destination)?;
    #[cfg(target_os = "windows")]
    let copied = std::fs::OpenOptions::new().write(true).open(destination);
    #[cfg(not(target_os = "windows"))]
    let copied = std::fs::File::open(destination);
    copied
        .and_then(|file| file.sync_all())
        .map_err(|error| Error::agent("sync checkpoint disk", error.to_string()))?;
    Ok(())
}

/// Publish an immutable backing image without copying its sparse address space.
///
/// Extracted artifacts and VM data normally share a filesystem, so a hard link
/// makes even a multi-gigabyte sparse raw backing an O(1) install. The VM owns a
/// second link after the extraction cache is pruned. Cross-filesystem/private
/// extraction falls back to the ordinary reflink/sparse-copy path.
fn link_or_copy_verified_sparse(
    source: &Path,
    destination: &Path,
    asset: &CheckpointAsset,
) -> Result<()> {
    // Only service-owned, explicitly immutable inodes can retain shared
    // ownership across isolated Linux launches; all other inputs stay private.
    #[cfg(target_os = "linux")]
    if share_service_owned_backing(source, destination, asset)? {
        return Ok(());
    }
    if cfg!(target_os = "linux") {
        return copy_verified_sparse(source, destination, asset);
    }
    let metadata = std::fs::symlink_metadata(source)
        .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
    if !metadata.file_type().is_file() || metadata.len() != asset.size {
        return Err(Error::agent(
            "verify checkpoint disk",
            format!("size/type mismatch for {}", source.display()),
        ));
    }
    if !asset.sha256.is_empty() {
        return Err(Error::agent(
            "verify checkpoint disk",
            "sparse disk assets must use container-level integrity",
        ));
    }
    match std::fs::hard_link(source, destination) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
            copy_verified_sparse(source, destination, asset)
        }
        Err(error) => Err(Error::agent("link checkpoint disk", error.to_string())),
    }
}

#[cfg(target_os = "linux")]
fn share_service_owned_backing(
    source: &Path,
    destination: &Path,
    asset: &CheckpointAsset,
) -> Result<bool> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if !crate::process::vm_uid_drop_active() {
        return Ok(false);
    }
    let input = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() || metadata.len() != asset.size || !asset.sha256.is_empty() {
        return Err(Error::agent(
            "share checkpoint backing",
            "invalid verified disk asset",
        ));
    }
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Ok(false);
    }
    let parent = source
        .parent()
        .ok_or_else(|| Error::agent("share checkpoint backing", "missing cache directory"))?;
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() || parent_metadata.uid() != 0 {
        return Ok(false);
    }
    // Protect the cache's original name before making this inode readable.
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    std::fs::File::open(parent)?.sync_all()?;
    if !crate::process::mark_checkpoint_backing(&input)? {
        return Ok(false);
    }
    // The parent cache and each VM directory remain private. Read access here
    // lets each isolated VMM use its own link; root ownership denies chmod/write.
    input.set_permissions(std::fs::Permissions::from_mode(0o444))?;
    match std::fs::hard_link(source, destination) {
        Ok(()) => {}
        // A different filesystem, or a base already linked into as many
        // machines as the filesystem allows (ext4: 65,000), gets a private copy.
        Err(error) if matches!(error.raw_os_error(), Some(libc::EXDEV | libc::EMLINK)) => {
            return Ok(false)
        }
        Err(error) => return Err(error.into()),
    }
    let linked = std::fs::symlink_metadata(destination)?;
    if linked.dev() != metadata.dev() || linked.ino() != metadata.ino() {
        let _ = std::fs::remove_file(destination);
        return Err(Error::agent(
            "share checkpoint backing",
            "source changed during publication",
        ));
    }
    input.sync_all()?;
    Ok(true)
}

/// Retention may link a source-VMM-owned raw backing. Replace only the cache
/// name, never chown that shared inode or change the source machine's access.
#[cfg(target_os = "linux")]
fn promote_retained_backing(
    extracted: &Path,
    source: &Path,
    asset: &CheckpointAsset,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !crate::process::vm_uid_drop_active() || std::fs::symlink_metadata(source)?.uid() == 0 {
        return Ok(());
    }
    let Some(_lock) = crate::artifact_cache::lock_checkpoint_entry(extracted)? else {
        return Ok(());
    };
    promote_retained_backing_locked(extracted, source, asset, |source, destination| {
        copy_verified_sparse(source, destination, asset)
    })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn promote_retained_backing_locked(
    extracted: &Path,
    source: &Path,
    asset: &CheckpointAsset,
    copy: impl FnOnce(&Path, &Path) -> Result<()>,
) -> Result<bool> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = source
        .parent()
        .ok_or_else(|| Error::agent("promote checkpoint disk", "missing parent"))?;
    if !parent.starts_with(extracted) {
        return Err(Error::agent(
            "promote checkpoint disk",
            "disk is outside the cache",
        ));
    }
    let mut directory = parent;
    loop {
        let metadata = std::fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Ok(false);
        }
        if directory == extracted {
            break;
        }
        directory = directory
            .parent()
            .ok_or_else(|| Error::agent("promote checkpoint disk", "invalid cache path"))?;
    }
    let input = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() || metadata.len() != asset.size || !asset.sha256.is_empty() {
        return Err(Error::agent(
            "promote checkpoint disk",
            "invalid verified disk asset",
        ));
    }
    if metadata.uid() == 0 {
        return Ok(false);
    }
    let identity = SidecarIdentity::of(&input)?;
    // The entry lock excludes another promotion. Reclaim only our abandoned
    // staging directories; interrupted copies must not grow a leased cache.
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".checkpoint-disk-")
        {
            let metadata = std::fs::symlink_metadata(entry.path())?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
                return Err(Error::agent(
                    "promote checkpoint disk",
                    "invalid abandoned staging directory",
                ));
            }
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    let staging = tempfile::Builder::new()
        .prefix(".checkpoint-disk-")
        .tempdir_in(parent)?;
    let staged = staging.path().join("disk");
    copy(source, &staged)?;
    let current = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)?;
    if SidecarIdentity::of(&input)? != identity || SidecarIdentity::of(&current)? != identity {
        return Err(Error::agent(
            "promote checkpoint disk",
            "source changed while preparing immutable backing",
        ));
    }
    let output = std::fs::File::open(&staged)?;
    if output.metadata()?.len() != asset.size || output.metadata()?.uid() != 0 {
        return Err(Error::agent(
            "promote checkpoint disk",
            "invalid promoted backing",
        ));
    }
    if !crate::process::mark_checkpoint_backing(&output)? {
        return Ok(false);
    }
    // All cache parents stay private before the immutable inode becomes readable.
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    std::fs::File::open(parent)?.sync_all()?;
    output.set_permissions(std::fs::Permissions::from_mode(0o444))?;
    output.sync_all()?;
    std::fs::rename(&staged, source)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(true)
}

/// Make the restore private before publishing readable shared backing links.
#[cfg(target_os = "linux")]
fn protect_restore_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    directory.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    // Persist privacy before any globally readable immutable inode acquires a
    // name here. Waiting until VMM launch leaves stopped restores exposed.
    directory.sync_all()?;
    Ok(())
}

/// Whether a restore may give the captured writable disk a copy-on-write top
/// instead of copying it. On by default; `SMOLVM_RESTORE_COW_DISK=0` restores
/// the full copy.
#[cfg(target_os = "linux")]
/// Deepest captured chain a restore still layers over instead of copying its
/// top. Each such restore adds one layer, so this bounds the chain's depth.
#[cfg(target_os = "linux")]
const MAX_COW_CHAIN_FILES: usize = 4;

/// Refuse a file the manifest lists as raw that is in fact a qcow2 image. Only
/// files listed as qcow2 have their backing checked, while the layer above can
/// declare its backing qcow2 (or leave it to a reader that probes), so a qcow2
/// listed as raw would be parsed as qcow2 anyway, with a backing file of the
/// checkpoint author's choosing: any host file the restoring user can read.
fn refuse_qcow2_listed_as_raw(path: &Path, target: &str) -> Result<()> {
    let mut magic = [0_u8; 4];
    let read = std::fs::File::open(path)
        .and_then(|mut file| file.read(&mut magic))
        .map_err(|error| Error::agent("inspect checkpoint disk", error.to_string()))?;
    if read == magic.len() && magic == *b"QFI\xfb" {
        return Err(Error::agent(
            "install checkpoint",
            format!("disk '{target}' is listed as raw but is a qcow2 image"),
        ));
    }
    Ok(())
}

/// Check that the qcow2 `staged` (file `index` of `disk`) is backed by exactly
/// the next file of the captured chain.
fn verify_qcow2_backing(staged: &Path, disk: &CheckpointDisk, index: usize) -> Result<()> {
    let (backing, _) = inspect_qcow2(staged)?;
    let declared = qcow2_declared_size(staged)?;
    if declared > MAX_RESTORED_DISK_BYTES {
        return Err(Error::agent(
            "install checkpoint",
            format!(
                "qcow2 '{}' declares {declared} bytes, past the {MAX_RESTORED_DISK_BYTES}-byte limit for a restored disk",
                disk.files[index].target
            ),
        ));
    }
    let expected = match disk.files.get(index + 1) {
        Some(next) => Some(next.target.as_str()),
        // A cache chain's deepest layer sits on the base it was captured over.
        None if disk.role == "cache" => Some(CACHE_BASE_TARGET),
        None => None,
    };
    if backing.as_deref() != expected {
        return Err(Error::agent(
            "install checkpoint",
            format!(
                "qcow2 '{}' references {:?}, expected {:?}",
                disk.files[index].target, backing, expected
            ),
        ));
    }
    Ok(())
}

/// The stored checkpoint an install serves its disks from lazily, when lazy
/// restores are on and `extracted` came from one. An extraction that left its
/// disks out for a lazy restore gets them now if this install copies instead.
#[cfg(unix)]
fn lazy_restore_source(extracted: &Path, keep_disks: bool) -> Result<Option<PathBuf>> {
    if keep_disks {
        return Ok(None);
    }
    let source = crate::lazy_disk::tree_source(extracted);
    if crate::lazy_disk::enabled() && source.is_some() {
        return Ok(source);
    }
    if extracted
        .join(crate::lazy_disk::TREE_WITHOUT_DISKS)
        .exists()
    {
        let source = source.ok_or_else(|| {
            Error::agent(
                "install checkpoint",
                "the restore tree left out its disks and does not name their checkpoint",
            )
        })?;
        crate::checkpoint_store::materialize_missing(&source, extracted, &|_| true)
            .map_err(|error| Error::agent("materialize checkpoint disks", error.to_string()))?;
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
fn cow_restore_enabled() -> bool {
    std::env::var("SMOLVM_RESTORE_COW_DISK").map_or(true, |value| value != "0")
}

/// Whether two paths name the same file.
#[cfg(target_os = "linux")]
fn same_inode(a: &Path, b: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (std::fs::metadata(a)?, std::fs::metadata(b)?);
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// The restoring host's copy of the base a checkpoint's cache disk was
/// captured over: `cache`, the base the restore was given, checked against the
/// checkpoint. A checkpoint without a cache disk takes none, since a restored
/// guest keeps the devices it was captured with.
pub fn resolve_cache_base(
    checkpoint: &PortableCheckpointManifest,
    cache: Option<&crate::data::disk::CacheDisk>,
) -> Result<Option<PathBuf>> {
    match (&checkpoint.cache_disk, cache) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(Error::config(
            "cache disk",
            "a machine restored from a checkpoint keeps the disks it was captured with; add a cache disk to a fresh machine",
        )),
        (Some(captured), None) => Err(Error::config(
            "cache disk",
            format!(
                "this checkpoint was captured with a cache disk at {} over base {} (sha256 {}); restore it with that base",
                captured.mount_path, captured.base, captured.sha256
            ),
        )),
        (Some(captured), Some(cache)) => {
            if cache.mount_path != captured.mount_path {
                return Err(Error::config(
                    "cache disk",
                    format!(
                        "this checkpoint's cache disk is mounted at {}, not {}",
                        captured.mount_path, cache.mount_path
                    ),
                ));
            }
            // A slot was never mounted, so its captured layers hold nothing of
            // the base: any cache that fits the device the guest saw can go
            // under them.
            if captured.slot {
                let size = cache.virtual_size()?;
                if let Some(slot) = captured.slot_bytes {
                    if size > slot {
                        return Err(Error::config(
                            "cache disk",
                            format!(
                                "{} is {size} bytes, larger than the {slot}-byte cache slot this checkpoint was captured with",
                                cache.base.display()
                            ),
                        ));
                    }
                }
                let base = cache.base.canonicalize().map_err(|error| {
                    Error::agent("cache disk", format!("{}: {error}", cache.base.display()))
                })?;
                return Ok(Some(base));
            }
            let digest = cache.base_digest()?;
            if !digest.eq_ignore_ascii_case(&captured.sha256) {
                return Err(Error::config(
                    "cache disk",
                    format!(
                        "{} is not the base this checkpoint was captured over ({}, sha256 {}; this base has sha256 {digest})",
                        cache.base.display(),
                        captured.base,
                        captured.sha256
                    ),
                ));
            }
            let base = cache.base.canonicalize().map_err(|error| {
                Error::agent("cache disk", format!("{}: {error}", cache.base.display()))
            })?;
            Ok(Some(base))
        }
    }
}

/// Install verified checkpoint state before a machine is launched.
///
/// A checkpoint of a machine with a cache disk installs over `cache_base`, the
/// restoring host's copy of the base it was captured over (see
/// [`resolve_cache_base`]).
pub fn install(
    extracted: &Path,
    vm_data_dir: &Path,
    checkpoint: &PortableCheckpointManifest,
    cache_base: Option<&Path>,
) -> Result<()> {
    install_with(extracted, vm_data_dir, checkpoint, false, cache_base, None)
}

/// [`install`], leaving any write-back of RAM the extraction deferred to
/// `deferred`, for the caller to start once the install is done.
pub fn install_deferring_sync(
    extracted: &Path,
    vm_data_dir: &Path,
    checkpoint: &PortableCheckpointManifest,
    cache_base: Option<&Path>,
    deferred: &mut DeferredRestoreSync,
) -> Result<()> {
    install_with(
        extracted,
        vm_data_dir,
        checkpoint,
        false,
        cache_base,
        Some(deferred),
    )
}

/// [`install`]; with `keep_disks`, the machine keeps the disk chains it has,
/// which must be the ones the checkpoint captured, and none are extracted.
fn install_with(
    extracted: &Path,
    vm_data_dir: &Path,
    checkpoint: &PortableCheckpointManifest,
    keep_disks: bool,
    cache_base: Option<&Path>,
    deferred: Option<&mut DeferredRestoreSync>,
) -> Result<()> {
    install_with_input(
        extracted,
        vm_data_dir,
        checkpoint,
        keep_disks,
        cache_base,
        deferred,
        false,
    )
}

/// [`install_with`]; with `own_readonly`, a RAM image this user owns may serve
/// as the machine's read-only restore input when its launch is branchable, so
/// the VMM maps it and faults pages in as the guest touches them instead of
/// copying all of it first.
fn install_with_input(
    extracted: &Path,
    vm_data_dir: &Path,
    checkpoint: &PortableCheckpointManifest,
    keep_disks: bool,
    cache_base: Option<&Path>,
    mut deferred: Option<&mut DeferredRestoreSync>,
    own_readonly: bool,
) -> Result<()> {
    validate_compatibility(checkpoint)?;
    validate_disk_manifest(&checkpoint.disks, checkpoint.cache_disk.is_some())?;
    let cache_base = match (&checkpoint.cache_disk, cache_base) {
        (Some(_), Some(base)) => Some(base.to_str().ok_or_else(|| {
            Error::agent(
                "install checkpoint",
                format!("cache base path {} is not UTF-8", base.display()),
            )
        })?),
        (Some(cache), None) if !keep_disks => {
            return Err(Error::config(
                "install checkpoint",
                format!(
                    "this checkpoint was captured with a cache disk over base {} (sha256 {}); restore it with that base",
                    cache.base, cache.sha256
                ),
            ))
        }
        _ => None,
    };
    #[cfg(target_os = "linux")]
    protect_restore_directory(vm_data_dir)?;
    let destination = vm_data_dir.join(INSTALLED_DIR);
    if std::fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::agent(
            "install checkpoint",
            format!("{} already exists", destination.display()),
        ));
    }
    let partial_name = format!(".{INSTALLED_DIR}-{}-partial", std::process::id());
    let partial_named = vm_data_dir.join(&partial_name);
    let _ = std::fs::remove_dir_all(&partial_named);
    std::fs::create_dir(&partial_named)
        .map_err(|error| Error::agent("create checkpoint directory", error.to_string()))?;
    // The machine's directory may belong to a uid a live VMM of its lineage
    // runs as, which could swap the staging directory for a link: it is held
    // open from here on and everything below is staged through that
    // ([`crate::nofollow::PinnedDir`]); the published one is checked to be it.
    let staging = crate::nofollow::pin_dir(vm_data_dir, &[&partial_name], false)
        .map_err(|error| Error::agent("create checkpoint directory", error.to_string()))?;
    let partial = staging.path().to_path_buf();

    let result = (|| -> Result<()> {
        // The restore launches from this directory: record the window its
        // guest booted with, so the restored VM maps at least that much.
        if let Some(packed) = &checkpoint.packed_layers {
            crate::agent::virtiofs::record_snapshot_window(
                &staging,
                packed
                    .dax_window_bytes
                    .unwrap_or(crate::agent::virtiofs::LEGACY_PACKED_LAYERS_DAX_WINDOW),
            )
            .map_err(|e| Error::agent("record checkpoint DAX window", e.to_string()))?;
        }
        for (asset, expected) in expected_assets(checkpoint) {
            let started = std::time::Instant::now();
            if asset.path != expected {
                return Err(Error::agent(
                    "install checkpoint",
                    format!("unexpected checkpoint asset path '{}'", asset.path),
                ));
            }
            let filename = Path::new(expected)
                .file_name()
                .expect("fixed checkpoint asset path");
            #[cfg(unix)]
            if expected == crate::lazy_disk::MEMORY_ASSET {
                if let Some(stored) = crate::lazy_disk::tree_source(extracted) {
                    // RAM handed over by the capturing host is not in the store.
                    let handed_over = extracted.join(expected).exists()
                        && crate::checkpoint_store::ChunkedFile::open(&stored, expected).is_err();
                    if crate::lazy_disk::memory_enabled() && !handed_over {
                        // The VMM rebuilds RAM from the store as the guest
                        // touches it; nothing is copied before boot.
                        crate::lazy_disk::write_memory_descriptor(&stored, expected, &partial)
                            .map_err(|error| Error::agent("stage lazy RAM", error.to_string()))?;
                        tracing::info!(
                            asset = expected,
                            elapsed_ms = started.elapsed().as_millis(),
                            method = "lazy",
                            "checkpoint payload installed"
                        );
                        continue;
                    }
                    // A lazy restore's tree left RAM out; this one copies it.
                    if !extracted.join(expected).exists() {
                        crate::checkpoint_store::materialize_missing(&stored, extracted, &|path| {
                            path == crate::lazy_disk::MEMORY_ASSET
                        })
                        .map_err(|error| {
                            Error::agent("materialize checkpoint RAM", error.to_string())
                        })?;
                    }
                }
            }
            if expected == "checkpoint/memory.bin"
                && stage_readonly_memory(
                    &extracted.join(expected),
                    vm_data_dir,
                    asset,
                    smolvm_pack::extract::memory_sync_pending(extracted),
                    deferred.as_deref_mut(),
                    own_readonly,
                )?
            {
                std::fs::write(partial.join(READONLY_INPUT_MARKER), b"1\n")?;
                tracing::info!(
                    asset = expected,
                    elapsed_ms = started.elapsed().as_millis(),
                    method = "readonly_link",
                    "checkpoint payload installed"
                );
                continue;
            }
            copy_verified(
                &extracted.join(expected),
                &partial.join(filename),
                asset,
                expected == "checkpoint/memory.bin",
            )?;
            tracing::info!(
                asset = expected,
                elapsed_ms = started.elapsed().as_millis(),
                method = "copy_or_link",
                "checkpoint payload installed"
            );
        }
        if let Some(asset) = &checkpoint.credential_ca {
            let policy = checkpoint
                .network
                .as_ref()
                .and_then(|network| network.credential_policy.clone())
                .unwrap_or_default();
            install_credential_ca(extracted, vm_data_dir, &partial, asset, &policy)?;
        }
        validate_state_origin(checkpoint, &partial.join("checkpoint.bin"))?;

        // Names to move into the machine directory, and the copy-on-write tops
        // to create over a captured writable disk once its base is in place.
        let mut staged_names: Vec<String> = Vec::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut cow_tops: Vec<crate::agent::DiskOverlaySpec> = Vec::new();
        // Disks served from the stored checkpoint as the guest reads them,
        // by target name, with the file of the checkpoint each one is.
        #[cfg(unix)]
        let mut lazy_staged: Vec<(String, String)> = Vec::new();
        #[cfg(unix)]
        let lazy_source = lazy_restore_source(extracted, keep_disks)?;
        if !keep_disks {
            let staged_disks = partial.join("disks");
            std::fs::create_dir(&staged_disks)
                .map_err(|error| Error::agent("stage checkpoint disks", error.to_string()))?;
            for disk in &checkpoint.disks {
                for (index, file) in disk.files.iter().enumerate() {
                    let started = std::time::Instant::now();
                    let staged = staged_disks.join(&file.target);
                    let source = extracted.join(&file.asset.path);
                    #[cfg(unix)]
                    if let Some(stored) = lazy_source
                        .as_deref()
                        .filter(|_| crate::lazy_disk::is_lazy_asset(&file.asset.path))
                    {
                        crate::lazy_disk::stage(stored, &file.asset.path, &staged)
                            .map_err(|error| Error::agent("stage lazy disk", error.to_string()))?;
                        if file.format == "raw" {
                            refuse_qcow2_listed_as_raw(&staged, &file.target)?;
                        } else {
                            verify_qcow2_backing(&staged, disk, index)?;
                        }
                        lazy_staged.push((file.target.clone(), file.asset.path.clone()));
                        tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), method = "lazy", "checkpoint disk installed");
                        continue;
                    }
                    if file.format == "raw" {
                        refuse_qcow2_listed_as_raw(&source, &file.target)?;
                    }
                    #[cfg(target_os = "linux")]
                    if index == 0
                        && disk.files.len() == 1
                        && file.format == "raw"
                        && disk.role != "cache"
                        && cow_restore_enabled()
                    {
                        // Copying the captured disk is most of a restore. Share it
                        // as an immutable base instead, like a deeper layer, and
                        // give this machine a thin qcow2 top of its own. Only a
                        // base that really is shared earns the extra layer; a
                        // private copy is simply this machine's writable disk.
                        let base_name = format!(".smolcheckpoint-{}-base.raw", disk.role);
                        let staged_base = staged_disks.join(&base_name);
                        promote_retained_backing(extracted, &source, &file.asset)?;
                        link_or_copy_verified_sparse(&source, &staged_base, &file.asset)?;
                        if same_inode(&source, &staged_base)? {
                            cow_tops.push((
                                vm_data_dir.join(Path::new(&file.target).with_extension("qcow2")),
                                vm_data_dir.join(&base_name),
                                crate::data::disk::DiskFormat::Raw,
                            ));
                            staged_names.push(base_name);
                            tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), method = "cow_top", "checkpoint disk installed");
                        } else {
                            writable_checkpoint_copy(&staged_base)?;
                            std::fs::rename(&staged_base, &staged).map_err(|error| {
                                Error::agent("stage checkpoint disk", error.to_string())
                            })?;
                            staged_names.push(file.target.clone());
                            tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), writable = true, "checkpoint disk installed");
                        }
                        continue;
                    }
                    // A captured chain's top is copied in full so it stays
                    // private, which is most of the restore. Like the single-file
                    // case above, share it as one more immutable layer instead and
                    // give this machine a thin top of its own. Bounded, so repeated
                    // rewinds can't deepen the chain without limit.
                    #[cfg(target_os = "linux")]
                    if index == 0
                        && file.format == "qcow2"
                        && (2..=MAX_COW_CHAIN_FILES).contains(&disk.files.len())
                        && disk.role != "cache"
                        && cow_restore_enabled()
                    {
                        let layer_name = format!(
                            ".smolcheckpoint-{}-layer{}.qcow2",
                            disk.role,
                            disk.files.len()
                        );
                        if !disk.files.iter().any(|f| f.target == layer_name) {
                            let staged_layer = staged_disks.join(&layer_name);
                            promote_retained_backing(extracted, &source, &file.asset)?;
                            link_or_copy_verified_sparse(&source, &staged_layer, &file.asset)?;
                            if same_inode(&source, &staged_layer)? {
                                verify_qcow2_backing(&staged_layer, disk, index)?;
                                cow_tops.push((
                                    vm_data_dir.join(&file.target),
                                    vm_data_dir.join(&layer_name),
                                    crate::data::disk::DiskFormat::Qcow2,
                                ));
                                staged_names.push(layer_name);
                                tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), method = "cow_top", "checkpoint disk installed");
                                continue;
                            }
                            // Not shared with the cache, so it's a private copy
                            // already: use it as the writable top.
                            writable_checkpoint_copy(&staged_layer)?;
                            std::fs::rename(&staged_layer, &staged).map_err(|error| {
                                Error::agent("stage checkpoint disk", error.to_string())
                            })?;
                            verify_qcow2_backing(&staged, disk, index)?;
                            staged_names.push(file.target.clone());
                            tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), writable = true, "checkpoint disk installed");
                            continue;
                        }
                    }
                    staged_names.push(file.target.clone());
                    // A cache chain's deepest layer is pointed at this host's
                    // base below, so it is a private copy too.
                    let rebased = disk.role == "cache" && index + 1 == disk.files.len();
                    if index == 0 || rebased {
                        // The active top layer is writable after resume and must
                        // never alias the immutable extraction cache.
                        copy_verified_sparse(&source, &staged, &file.asset)?;
                        #[cfg(target_os = "linux")]
                        writable_checkpoint_copy(&staged)?;
                    } else {
                        // Backings remain immutable. Linking them avoids scanning
                        // tens of GiB of sparse holes during every import.
                        #[cfg(target_os = "linux")]
                        if file.format == "raw" {
                            promote_retained_backing(extracted, &source, &file.asset)?;
                        }
                        link_or_copy_verified_sparse(&source, &staged, &file.asset)?;
                    }
                    if file.format == "qcow2" {
                        verify_qcow2_backing(&staged, disk, index)?;
                    }
                    if let (true, Some(base)) = (rebased, cache_base) {
                        rewrite_qcow2_backing(&staged, base)?;
                        // A slot's layers may go over a base of another format
                        // than the one they were captured over.
                        set_qcow2_backing_format(&staged, Path::new(base))?;
                    }
                    tracing::info!(asset = %file.asset.path, elapsed_ms = started.elapsed().as_millis(), writable = index == 0, "checkpoint disk installed");
                }
            }
        }
        pin_restore_rootfs(extracted, checkpoint, &partial)?;
        std::fs::write(partial.join(PENDING_MARKER), b"1\n")
            .map_err(|error| Error::agent("mark checkpoint pending", error.to_string()))?;
        std::fs::rename(&partial_named, &destination)
            .map_err(|error| Error::agent("publish checkpoint", error.to_string()))?;
        if !same_directory(&staging, &destination) {
            return Err(Error::agent(
                "publish checkpoint",
                "the staged checkpoint directory was replaced while it was staged",
            ));
        }
        // From here on the published directory is reached through the held
        // one where its path follows the rename (Linux), elsewhere by the
        // name just checked to be it.
        let destination = if staging.path_follows_renames() {
            staging.path()
        } else {
            destination.clone()
        };
        let destination = destination.as_path();

        // The machine's disks now belong to this resume, kept or replaced.
        remove_paused_disks_marker(vm_data_dir)?;
        if keep_disks {
            return Ok(());
        }
        // Publish the exact captured block chains into the paths the launcher
        // attaches. Creation is still private/uncommitted at this point, so a
        // failure causes the entire machine reservation to be rolled back.
        for (_, raw_name) in checkpoint_disk_roles(true) {
            for path in [
                vm_data_dir.join(raw_name),
                vm_data_dir.join(Path::new(raw_name).with_extension("qcow2")),
            ] {
                if path.exists() {
                    std::fs::remove_file(&path).map_err(|error| {
                        Error::agent("replace checkpoint disk", error.to_string())
                    })?;
                }
            }
        }
        // The staged chain is already private (top) or has an owned hard link
        // (immutable backing). Move those exact inodes into the launcher's disk
        // namespace instead of copying them again.
        for name in &staged_names {
            std::fs::rename(destination.join("disks").join(name), vm_data_dir.join(name))
                .map_err(|error| Error::agent("publish checkpoint disk", error.to_string()))?;
        }
        #[cfg(unix)]
        if let (Some(stored), false) = (&lazy_source, lazy_staged.is_empty()) {
            let lazy = |error: std::io::Error| Error::agent("publish lazy disk", error.to_string());
            // Recorded before any descriptor exists: only the record says
            // which checkpoint the machine may read.
            crate::lazy_disk::record(&crate::checkpoint_delta::node_store(), vm_data_dir, stored)
                .map_err(lazy)?;
            for (name, asset) in &lazy_staged {
                crate::lazy_disk::publish(
                    stored,
                    asset,
                    &destination.join("disks").join(name),
                    &vm_data_dir.join(name),
                )
                .map_err(lazy)?;
                staged_names.push(name.clone());
            }
        }
        // Each installed layer's header was checked against the checkpoint's
        // chain, and no VMM runs on these disks yet.
        for name in &staged_names {
            crate::disk_grants::record_named(&vm_data_dir.join(name));
        }
        crate::agent::create_disk_overlays(&cow_tops)?;
        // A resume installs into a directory the paused machine's VMM owned,
        // which may have left a link at a marker's name.
        for disk in checkpoint.disks.iter().filter(|disk| disk.role != "cache") {
            let marker = vm_data_dir.join(format!("{}.formatted", disk.role));
            crate::nofollow::replace_file(&marker, b"1", 0o644).map_err(|error| {
                Error::agent("mark checkpoint disk formatted", error.to_string())
            })?;
        }
        Ok(())
    })();
    if result.is_err() {
        // by their names in the machine's directory: std's removal unlinks a
        // link there rather than following it
        drop(staging);
        let _ = std::fs::remove_dir_all(&partial_named);
        let _ = std::fs::remove_dir_all(&destination);
        let _ = remove_readonly_input(vm_data_dir);
    }
    result
}

/// Remove the extracted pack used only to transport a portable checkpoint.
///
/// All checkpoint state and disk chains have their own links or private copies
/// in the machine data directory after [`install`] succeeds. Leaving the pack
/// marker behind is not harmless: the generic restart path interprets any
/// extracted pack as OCI layers and attaches an extra virtio-fs device. That
/// changes the captured device/IRQ topology and makes the restored guest unable
/// to receive its vsock interrupt.
pub fn discard_transport_pack(vm_data_dir: &Path) -> Result<()> {
    let pack_dir = vm_data_dir.join("pack");
    smolvm_pack::extract::force_detach_layers_volume(&pack_dir);
    match std::fs::remove_dir_all(&pack_dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::agent(
            "discard checkpoint transport pack",
            error.to_string(),
        )),
    }
}

/// Finish a portable live restore before exposing the machine to callers.
///
/// The restored guest still contains the source machine's live container and
/// per-machine identity. Rejuvenation re-mints that identity and records the
/// inherited crun container ID so later `machine exec` calls join the restored
/// workload instead of silently creating a second container.
pub fn finalize_live_restore(name: &str, record: &VmRecord) -> Result<()> {
    let mut phase = std::time::Instant::now();
    // A clone gets its own identity; a resumed or rewound machine keeps its own,
    // so nothing has run a program in it yet: confirm one runs before the
    // restore is reported, since a guest whose userland changed under it
    // answers the agent's ping and fails every exec.
    if record.paused_checkpoint.is_none() && !record.keep_identity {
        crate::agent::fork::rejuvenate_clone(name, record)?;
        log_phase(name, "restore_rejuvenate", &mut phase);
    } else {
        crate::agent::fork::probe_restored_guest(name)?;
        log_phase(name, "restore_probe", &mut phase);
    }
    crate::agent::fork::release_forkpoint(name, &record.fork_env)?;
    log_phase(name, "restore_release_forkpoint", &mut phase);
    // A checkpoint captured with a cache slot mounts the cache this restore
    // put under it; any other machine skips this inside the guest.
    if record.cache_disk.is_some() {
        crate::agent::fork::mount_cache_slot(name)?;
        log_phase(name, "restore_mount_cache_slot", &mut phase);
    }
    Ok(())
}

/// Whether a same-machine resume launches with branchable RAM. On Linux x86_64
/// it does, so libkrun can map the kept RAM image as the machine's read-only
/// restore input instead of copying it; the install and the launch must agree.
pub(crate) fn resume_launches_branchable() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64"))
}

/// Prepare an explicit same-machine resume. The durable artifact stays intact
/// if extraction, installation, or the subsequent boot fails.
/// Whether `record`'s machine is paused with its RAM kept beside it and that
/// image gone or changed: a pause that can never be resumed. An artifact that
/// holds its RAM, or cannot be read at all, is not such a pause.
pub fn paused_memory_lost(record: &VmRecord) -> bool {
    let Some(artifact) = record.paused_checkpoint.as_ref() else {
        return false;
    };
    // Its volumes changed under it: the memory is there and is of no use.
    #[cfg(unix)]
    if crate::mighty_volume::pause_lost(&crate::agent::vm_data_dir(&record.name)) {
        return true;
    }
    let Ok(manifest) = smolvm_pack::packer::read_manifest_from_sidecar(artifact) else {
        return false;
    };
    manifest.checkpoint.as_ref().is_some_and(|checkpoint| {
        checkpoint.memory_kept_beside
            && kept_resume_inputs(
                &crate::agent::vm_data_dir(&record.name),
                artifact,
                checkpoint,
            )
            .is_none()
    })
}

/// Give up a pause whose RAM image is lost ([`paused_memory_lost`]): the
/// machine is left stopped, with its disks as they are, and what the pause
/// kept is removed. Returns whether there was such a pause. Nothing else lets
/// a paused machine be started fresh, and this does only because the
/// execution it would discard is already gone.
pub fn give_up_lost_pause(name: &str) -> Result<bool> {
    let db = crate::db::SmolvmDb::open()?;
    let Some(record) = db.get_vm(name)? else {
        return Ok(false);
    };
    if !paused_memory_lost(&record) {
        return Ok(false);
    }
    let artifact = record.paused_checkpoint.clone();
    db.finish_saved_execution(name, |record| {
        record.paused_checkpoint = None;
        record.state = RecordState::Stopped;
    })?;
    let vm_data = crate::agent::vm_data_dir(name);
    #[cfg(unix)]
    if let Err(error) = crate::mighty_volume::forget_pause(&vm_data) {
        tracing::warn!(%error, "could not remove a given-up pause's volume marks");
    }
    if let Some(path) = artifact {
        if let Err(error) = std::fs::remove_file(&path) {
            tracing::warn!(%error, path = %path.display(), "could not remove a given-up pause's artifact");
        }
    }
    for (what, result) in [
        ("pinned layers", remove_paused_layers(&vm_data)),
        ("kept resume inputs", remove_paused_resume(&vm_data)),
        ("disks marker", remove_paused_disks_marker(&vm_data)),
    ] {
        if let Err(error) = result {
            tracing::warn!(%error, what, "could not remove what a given-up pause kept");
        }
    }
    Ok(true)
}

pub(crate) fn prepare_paused_restore(record: &VmRecord) -> Result<Option<RestoredHostImage>> {
    let artifact = record.paused_checkpoint.as_ref().ok_or_else(|| {
        Error::agent_conflict("resume machine", "machine has no saved execution state")
    })?;
    if record.is_process_alive() {
        return Err(Error::agent_conflict(
            "resume machine",
            "source VM has not stopped",
        ));
    }
    let footer = ensure_checkpoint_layout(artifact)?;
    // Treat this manifest as untrusted until extraction verifies the full
    // sidecar checksum. No machine state changes before that verification.
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(artifact)
        .map_err(|e| Error::agent("read paused checkpoint", e.to_string()))?;
    let checkpoint = manifest
        .checkpoint
        .as_ref()
        .ok_or_else(|| Error::agent("resume machine", "artifact has no execution state"))?;
    validate_compatibility(checkpoint)?;
    let cache_base = resolve_cache_base(checkpoint, record.cache_disk.as_ref())?;
    let vm_data = crate::agent::vm_data_dir(&record.name);
    // Before anything of the machine is touched: its volumes, taken back only
    // if they are as its saved memory knows them.
    #[cfg(unix)]
    crate::mighty_volume::attach_as_left(&vm_data)?;
    // A pause leaves the machine's own disks exactly as captured unless
    // something wrote to them since; then they need not be installed again.
    let keep_disks = paused_disks_intact(&vm_data, artifact, &checkpoint.disks);
    // The pause wrote the machine's RAM once, to the image it kept beside the
    // machine, and this artifact does not hold it: without that image, whole
    // and this service's own, there is no execution state to resume.
    let kept_inputs = kept_resume_inputs(&vm_data, artifact, checkpoint);
    if checkpoint.memory_kept_beside && kept_inputs.is_none() {
        return Err(Error::agent(
            "resume machine",
            "the machine's paused RAM image is missing or is not as the pause left it, so it cannot be resumed; `machine stop` gives the pause up and leaves the machine stopped with its disks as they are",
        ));
    }
    // Resuming here uses this host's runtime, so the libraries and storage
    // template the artifact carries for other hosts stay packed. The agent
    // rootfs too, unless the guest booted on one this host no longer has: then
    // the carried copy is extracted and installed in the rootfs store.
    let rootfs_available = pinned_rootfs_available(checkpoint);
    // The pause kept what the installer reads unpacked: install it from there
    // rather than decoding the artifact, which is only needed elsewhere.
    if keep_disks && rootfs_available {
        if let Some(kept) = kept_inputs.as_ref() {
            tracing::info!(machine = %record.name, phase = "extract", kept = true, elapsed_ms = 0, "paused resume phase completed");
            clear_stale_restore_state(&vm_data)?;
            install_with_input(
                kept,
                &vm_data,
                checkpoint,
                keep_disks,
                cache_base.as_deref(),
                None,
                resume_launches_branchable(),
            )?;
            return if checkpoint
                .host_image
                .as_ref()
                .is_some_and(|host| host.archive.is_some())
            {
                restore_checkpoint_host_image_blocking(checkpoint, &vm_data)
            } else {
                Ok(None)
            };
        }
    }
    // Layers the pause pinned rather than packed come from their pins.
    let pinned = if keep_disks {
        Vec::new()
    } else {
        paused_layers(&vm_data, artifact)?
    };
    let (skip, mut required) = restore_extract_filter_with_rootfs(
        &manifest,
        checkpoint,
        keep_disks,
        &pinned,
        rootfs_available,
    );
    if checkpoint.memory_kept_beside {
        required.retain(|path| path != Path::new(checkpoint.memory.path.as_str()));
    }
    let extract_and_install = |parent: &Path| -> Result<Option<RestoredHostImage>> {
        let staged = tempfile::Builder::new()
            .prefix("resume-")
            .tempdir_in(parent)?;
        let extract_started = std::time::Instant::now();
        // An off-host export may be linking this artifact meanwhile.
        smolvm_pack::extract::extract_linked_checkpoint_sidecar(
            artifact,
            staged.path(),
            &footer,
            &skip,
            &required,
        )
        .map_err(|e| Error::agent("extract paused checkpoint", e.to_string()))?;
        for layer in &pinned {
            install_pinned_layer(&vm_data, layer, staged.path())?;
        }
        if let Some(kept) = kept_inputs
            .as_ref()
            .filter(|_| checkpoint.memory_kept_beside)
        {
            // The RAM the artifact left out, beside what was extracted.
            crate::disk_utils::clone_or_copy_file(
                &kept.join(&checkpoint.memory.path),
                &staged.path().join(&checkpoint.memory.path),
            )?;
        }
        tracing::info!(machine = %record.name, phase = "extract", staging = %parent.display(), elapsed_ms = extract_started.elapsed().as_millis(), "paused resume phase completed");
        clear_stale_restore_state(&vm_data)?;
        install_with_input(
            staged.path(),
            &vm_data,
            checkpoint,
            keep_disks,
            cache_base.as_deref(),
            None,
            resume_launches_branchable(),
        )?;
        if checkpoint
            .host_image
            .as_ref()
            .is_some_and(|host| host.archive.is_some())
        {
            restore_checkpoint_host_image_blocking(checkpoint, &vm_data)
        } else {
            Ok(None)
        }
    };
    // Stage on tmpfs when there is room, so the RAM image handed to the VMM
    // is never written to disk. Its RAM is freed once the VMM has read it.
    // Pinned layers are not in the artifact's size, and link only on disk.
    #[cfg(target_os = "linux")]
    if let Some(root) = restore_tmpfs_root()
        .filter(|_| pinned.is_empty())
        // The kept RAM image is on the disk already; it is not copied into memory to be read from there.
        .filter(|_| !checkpoint.memory_kept_beside)
    {
        let rootfs_bytes = if rootfs_available {
            0
        } else {
            manifest.assets.agent_rootfs.size
        };
        let needed = paused_restore_staging_bytes(footer.assets_size, checkpoint, keep_disks)
            .saturating_add(rootfs_bytes);
        let available = free_bytes(&root);
        tracing::info!(machine = %record.name, needed_bytes = needed, available_bytes = available, "paused resume tmpfs admission");
        if available.is_some_and(|free| free >= needed) {
            match extract_and_install(&root) {
                Ok(image) => return Ok(image),
                Err(error) => {
                    tracing::warn!(machine = %record.name, %error, "restore on tmpfs failed; staging on disk");
                    clear_stale_restore_state(&vm_data)?;
                }
            }
        }
    }
    extract_and_install(&vm_data)
}

#[cfg(target_os = "linux")]
fn paused_restore_staging_bytes(
    compressed_bytes: u64,
    checkpoint: &PortableCheckpointManifest,
    keep_disks: bool,
) -> u64 {
    let mut logical_bytes = expected_assets(checkpoint)
        .into_iter()
        .map(|(asset, _)| asset.size)
        .chain(checkpoint.credential_ca.iter().map(|asset| asset.size))
        .fold(0u64, u64::saturating_add);
    if !keep_disks {
        logical_bytes = checkpoint
            .disks
            .iter()
            .flat_map(|disk| &disk.files)
            .map(|file| file.asset.size)
            .fold(logical_bytes, u64::saturating_add);
    }
    compressed_bytes
        .saturating_mul(4)
        .min(logical_bytes)
        .saturating_add(64 << 20)
}

/// Remove what an earlier restore left in a stopped machine's data dir before
/// installing a new checkpoint: a partial installation from a failed restore,
/// and the memory backing a previous restore retained as the machine's RAM. No
/// VMM is alive (the caller checked), so nothing maps that backing any more —
/// and leaving it makes the new restore refuse to retain its own, so a machine
/// restored from a checkpoint could be paused but never resumed.
fn clear_stale_restore_state(vm_data: &Path) -> Result<()> {
    match std::fs::remove_dir_all(vm_data.join(INSTALLED_DIR)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    remove_readonly_input(vm_data)?;
    remove_resumed_base(vm_data);
    match std::fs::remove_file(vm_data.join(RETAINED_MEMORY_BACKING)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// The file in a pending restore naming the agent rootfs digest it boots with.
const ROOTFS_PIN: &str = "agent-rootfs.sha256";

/// The agent rootfs digest the pending restore in `vm_data_dir` must boot
/// with, when the install pinned one (see [`pin_restore_rootfs`]).
pub fn pinned_rootfs_digest(vm_data_dir: &Path) -> Option<String> {
    pending_dir(vm_data_dir)?;
    let digest = crate::nofollow::read(vm_data_dir, &[INSTALLED_DIR, ROOTFS_PIN], 256).ok()?;
    let digest = String::from_utf8(digest).ok()?;
    let digest = digest.trim();
    (!digest.is_empty()).then(|| digest.to_string())
}

/// Pin the rootfs a restore from `extracted` boots with, writing its digest
/// into the pending directory `partial`: the digest the checkpoint recorded,
/// else that of the rootfs the artifact carries (a checkpoint from before the
/// digest was recorded). When the host's installed rootfs has another digest,
/// the carried copy goes into the rootfs store, where the launch finds it. The
/// captured processes keep their userland mapped, so booting them on another
/// one leaves every program they start dying with a signal. Returns the digest,
/// or `None` for an artifact that neither recorded one nor carries a rootfs.
fn pin_restore_rootfs(
    extracted: &Path,
    checkpoint: &PortableCheckpointManifest,
    partial: &Path,
) -> Result<Option<String>> {
    pin_restore_rootfs_in(
        extracted,
        checkpoint,
        partial,
        &crate::agent::rootfs_store::host(),
        crate::agent::rootfs_store::installed_default_digest(),
    )
}

/// [`pin_restore_rootfs`] against `store`, where `default` is the digest of
/// the host's installed rootfs.
fn pin_restore_rootfs_in(
    extracted: &Path,
    checkpoint: &PortableCheckpointManifest,
    partial: &Path,
    store: &crate::agent::rootfs_store::Store,
    default: Option<String>,
) -> Result<Option<String>> {
    let carried_dir = extracted.join("agent-rootfs");
    let carried_tar = extracted.join("agent-rootfs.tar");
    let digest = match &checkpoint.agent_rootfs_digest {
        Some(digest) => digest.clone(),
        None if carried_dir.is_dir() => smolvm_pack::assets::agent_rootfs_digest(&carried_dir)
            .map_err(|e| Error::agent("read carried agent rootfs", e.to_string()))?,
        None if carried_tar.is_file() => {
            // Unpack to learn what it ran on; the tree is kept unless the
            // host's installed rootfs turns out to be the same.
            store.install_tar_unless(&carried_tar, default.as_deref())?
        }
        None => return Ok(None),
    };
    if default.as_deref() != Some(digest.as_str()) && store.installed(&digest).is_none() {
        if carried_dir.is_dir() {
            store.install_from_dir(&digest, &carried_dir)?;
        } else if carried_tar.is_file() {
            store.install_from_tar(&digest, &carried_tar)?;
        } else {
            tracing::warn!(
                digest,
                "the checkpoint carries no agent rootfs and the host's differs; its launch will refuse unless the store has one"
            );
        }
    }
    std::fs::write(partial.join(ROOTFS_PIN), format!("{digest}\n"))
        .map_err(|error| Error::agent("pin checkpoint rootfs", error.to_string()))?;
    Ok(Some(digest))
}

/// Whether a resume of `checkpoint` can boot without the rootfs its artifact
/// carries: the host's installed rootfs or the store already has the digest.
fn pinned_rootfs_available(checkpoint: &PortableCheckpointManifest) -> bool {
    match &checkpoint.agent_rootfs_digest {
        Some(digest) => {
            crate::agent::rootfs_store::installed_default_digest().as_deref()
                == Some(digest.as_str())
                || crate::agent::rootfs_store::host()
                    .installed(digest)
                    .is_some()
        }
        // what it ran on is only known from the carried copy
        None => false,
    }
}

/// Whether the restore in `dir` rebuilds its RAM from the store.
fn has_lazy_memory(dir: &Path) -> bool {
    #[cfg(unix)]
    return crate::lazy_disk::has_lazy_memory(dir);
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

/// Return the pending one-shot checkpoint directory for a machine, if any.
pub fn pending_dir(vm_data_dir: &Path) -> Option<PathBuf> {
    let dir = vm_data_dir.join(INSTALLED_DIR);
    // The machine's directory is its own user's: the pending directory and
    // its files count only as themselves, never through a link.
    let pinned = crate::nofollow::pin_dir(vm_data_dir, &[INSTALLED_DIR], false).ok()?;
    if pinned.is_file(PENDING_MARKER)
        && pinned.is_file("checkpoint.bin")
        && (pinned.is_file("memory.bin") || has_readonly_memory(&dir) || has_lazy_memory(&dir))
        && pinned.is_file("manifest.bin")
    {
        Some(dir)
    } else {
        None
    }
}

/// Consume a successfully restored checkpoint so later starts cold-boot from
/// the machine's current disks rather than replaying stale live state.
pub fn consume(vm_data_dir: &Path) -> Result<()> {
    consume_with_retained_backing(vm_data_dir, cfg!(target_os = "macos"))
}

fn consume_with_retained_backing(vm_data_dir: &Path, retain_memory: bool) -> Result<()> {
    let Some(dir) = pending_dir(vm_data_dir) else {
        return Ok(());
    };
    // Held open: everything below is done in the machine's own pending
    // directory, never in one a link put at its name names.
    let pinned = crate::nofollow::pin_dir(vm_data_dir, &[INSTALLED_DIR], false)
        .map_err(|error| Error::agent("consume checkpoint", error.to_string()))?;
    let mut retained_memory = None;
    let readonly_input = has_readonly_memory(&dir);
    if retain_memory && !readonly_input {
        let source = pinned.join("memory.bin");
        let destination = vm_data_dir.join(RETAINED_MEMORY_BACKING);
        if std::fs::symlink_metadata(&destination).is_ok() {
            return Err(Error::agent(
                "consume checkpoint",
                format!(
                    "retained memory backing already exists: {}",
                    destination.display()
                ),
            ));
        }
        std::fs::rename(&source, &destination)
            .map_err(|error| Error::agent("retain checkpoint memory", error.to_string()))?;
        retained_memory = Some((source, destination));
    }
    std::fs::remove_file(pinned.join(PENDING_MARKER)).map_err(|error| {
        if let Some((source, destination)) = retained_memory.as_ref() {
            if let Err(rollback_error) = std::fs::rename(destination, source) {
                tracing::warn!(
                    source = %source.display(),
                    destination = %destination.display(),
                    %rollback_error,
                    "failed to roll back retained checkpoint memory"
                );
            }
        }
        Error::agent("consume checkpoint", error.to_string())
    })?;
    if readonly_input {
        keep_resumed_base(vm_data_dir);
        if let Err(error) = remove_readonly_input(vm_data_dir) {
            tracing::warn!(%error, "checkpoint consumed but retained RAM cleanup failed");
        }
    }
    drop(pinned);
    if let Err(error) = crate::nofollow::remove_tree(vm_data_dir, &[INSTALLED_DIR]) {
        tracing::warn!(path = %dir.display(), %error, "checkpoint consumed but payload cleanup failed");
    }
    Ok(())
}

/// The settings a checkpoint of `vm` records, for tests.
#[cfg(test)]
pub(crate) fn test_checkpoint_settings(vm: &VmRecord) -> smolvm_pack::format::CheckpointSettings {
    checkpoint_settings(vm)
}

/// A minimal checkpoint manifest this runtime accepts, for tests.
#[cfg(test)]
pub(crate) fn test_checkpoint_manifest() -> PortableCheckpointManifest {
    PortableCheckpointManifest {
        memory_kept_beside: false,
        volumes: Vec::new(),
        host_mounts: Vec::new(),
        remote_volumes: Vec::new(),
        version: FORMAT_VERSION,
        runtime_abi: RUNTIME_ABI.to_string(),
        host_platform: crate::platform::Platform::current()
            .host_oci_platform()
            .to_string(),
        cpu_contract: checkpoint_cpu_contract().unwrap(),
        cpus: 1,
        memory_mib: 512,
        gpu_window_mib: None,
        storage_gib: None,
        overlay_gib: None,
        disk_durability: None,
        device_profile: DEVICE_PROFILE.to_string(),
        state: CheckpointAsset {
            path: "checkpoint/checkpoint.bin".to_string(),
            size: 1,
            sha256: "00".repeat(32),
        },
        memory: CheckpointAsset {
            path: "checkpoint/memory.bin".to_string(),
            size: 1,
            sha256: "00".repeat(32),
        },
        layout: CheckpointAsset {
            path: "checkpoint/manifest.bin".to_string(),
            size: 1,
            sha256: "00".repeat(32),
        },
        disks: Vec::new(),
        workload: None,
        network: Some(CheckpointNetwork::default()),
        packed_layers: None,
        host_image: None,
        lineage: None,
        payload: Default::default(),
        history: Vec::new(),
        base: None,
        credential_ca: None,
        clock: None,
        guest_cpu_features: None,
        cache_disk: None,
        agent_rootfs_digest: None,
        nested_virt: false,
        settings: Default::default(),
    }
}

#[cfg(test)]
mod launched_backend_tests {
    use crate::config::VmRecord;

    /// A machine launched on TSI (started from the CLI) keeps TSI in its
    /// checkpoint even where this process would plan virtio-net for it (here
    /// its ports force that plan), so a restore boots the backend its saved
    /// guest's sockets are wired to.
    #[test]
    fn a_checkpoint_carries_the_backend_the_guest_was_launched_with() {
        let mut vm = VmRecord::new("m".into(), 1, 512, vec![], vec![(8080, 80)], true);
        assert_eq!(
            vm.launch_network_plan().backend,
            crate::network::EffectiveNetworkBackend::VirtioNet,
            "ports plan virtio-net"
        );
        vm.launched_network_backend = Some("tsi".into());
        assert_eq!(
            vm.running_network_backend(),
            crate::network::EffectiveNetworkBackend::Tsi
        );
        assert_eq!(
            super::checkpoint_network(&vm).backend.as_deref(),
            Some("tsi")
        );

        // A record no engine recorded a launch for falls back to the plan.
        vm.launched_network_backend = None;
        assert_eq!(
            super::checkpoint_network(&vm).backend.as_deref(),
            Some("virtio-net")
        );
    }

    #[test]
    fn every_backend_label_round_trips() {
        use crate::network::EffectiveNetworkBackend as B;
        for b in [B::None, B::Tsi, B::VirtioNet, B::Host] {
            assert_eq!(B::from_label(b.label()), Some(b));
        }
        assert_eq!(B::from_label("bogus"), None);
    }
}

#[cfg(test)]
mod hinted_memory_tests {
    use super::*;

    #[test]
    fn mem_free_is_read_from_meminfo() {
        let meminfo = "MemTotal:       12288000 kB\nMemFree:        11142208 kB\nMemAvailable:   11500000 kB\n";
        assert_eq!(parse_mem_free_kib(meminfo), Some(11_142_208));
        assert_eq!(parse_mem_free_kib("MemTotal: 1 kB\n"), None);
        assert_eq!(parse_mem_free_kib("MemFree: x kB\n"), None);
    }

    #[test]
    fn the_wait_allows_for_what_ran_meanwhile() {
        // 64 MiB at least, a sixty-fourth of what was free on bigger machines.
        assert_eq!(
            hinted_memory_returned_kib(1024 * 1024),
            1024 * 1024 - 64 * 1024
        );
        assert_eq!(hinted_memory_returned_kib(11_142_208), 11_142_208 - 174_097);
        assert_eq!(hinted_memory_returned_kib(1024), 0);
    }
}

#[cfg(test)]
mod readonly_input_owner_tests {
    use super::input_owner_trusted;

    #[test]
    fn root_owned_input_is_trusted_either_way() {
        assert!(input_owner_trusted(0, true, 0));
        assert!(input_owner_trusted(0, false, 1000));
    }

    #[test]
    fn own_input_is_trusted_only_without_the_uid_drop() {
        // Without the drop the VMM runs as this user, so their own file adds
        // nothing; under the drop only root's file is immutable to the VMM.
        assert!(input_owner_trusted(1000, false, 1000));
        assert!(!input_owner_trusted(1000, true, 1000));
        assert!(!input_owner_trusted(2000000, true, 0));
    }

    #[test]
    fn another_users_input_is_never_trusted() {
        assert!(!input_owner_trusted(1001, false, 1000));
        assert!(!input_owner_trusted(1001, true, 1000));
    }

    /// A kept RAM image of `size` bytes, as a pause leaves one: this user's,
    /// read-only, in a directory only this user reaches.
    #[cfg(target_os = "linux")]
    fn kept_image(dir: &std::path::Path, size: usize, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("memory.bin");
        let bytes: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[cfg(target_os = "linux")]
    fn asset(size: u64) -> super::CheckpointAsset {
        super::CheckpointAsset {
            path: "checkpoint/memory.bin".into(),
            size,
            sha256: String::new(),
        }
    }

    /// The machine's read-only input, if one was staged.
    #[cfg(target_os = "linux")]
    fn staged_input(vm_dir: &std::path::Path) -> Option<std::path::PathBuf> {
        super::readonly_input_dirs(vm_dir)
            .into_iter()
            .map(|dir| dir.join("memory.bin"))
            .find(|path| path.exists())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_kept_ram_image_becomes_the_read_only_input_by_a_link_only_when_it_may() {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        let uid_drop = crate::process::vm_uid_drop_active();
        let root = tempfile::tempdir().unwrap();
        let image = kept_image(&root.path().join("kept"), 8192, 0o400);
        let stage = |vm: &str, source: &std::path::Path, size: u64, own: bool| {
            let vm_dir = root.path().join(vm);
            std::fs::create_dir_all(&vm_dir).unwrap();
            let staged = super::link_readonly_memory(
                source,
                &vm_dir,
                &asset(size),
                false,
                None,
                own && !uid_drop,
                true,
            );
            (vm_dir, staged)
        };

        // Not asked to take the user's own: the rule as it was, root's file only.
        let (vm_dir, staged) = stage("as-before", &image, 8192, false);
        assert_eq!(staged.unwrap(), euid == 0);
        assert_eq!(staged_input(&vm_dir).is_some(), euid == 0);

        // Asked to: the user's own file, unless each machine has a uid of its own.
        let image = kept_image(&root.path().join("kept-own"), 8192, 0o400);
        let (vm_dir, staged) = stage("own", &image, 8192, true);
        let taken = euid == 0 || !uid_drop;
        assert_eq!(staged.unwrap(), taken);
        if taken {
            let input = staged_input(&vm_dir).expect("the input is in the machine");
            let (kept, linked) = (
                std::fs::metadata(&image).unwrap(),
                std::fs::metadata(&input).unwrap(),
            );
            assert_eq!(
                (kept.dev(), kept.ino()),
                (linked.dev(), linked.ino()),
                "a link, not a copy"
            );
            assert!(super::open_readonly_memory(&vm_dir).is_ok());
        }

        // A runtime that cannot take a read-only input: never.
        let vm_dir = root.path().join("unable");
        std::fs::create_dir_all(&vm_dir).unwrap();
        let staged =
            super::link_readonly_memory(&image, &vm_dir, &asset(8192), false, None, true, false);
        assert!(!staged.unwrap());
        assert!(staged_input(&vm_dir).is_none());

        // Anyone else may write it: never.
        let loose = kept_image(&root.path().join("loose"), 8192, 0o464);
        let (vm_dir, staged) = stage("loose", &loose, 8192, true);
        assert!(!staged.unwrap());
        assert!(staged_input(&vm_dir).is_none());

        // Already under a second name (another restore's, or an export's
        // while it is built): taken, from a directory only this user may write.
        if taken {
            let (vm_dir, staged) = stage("second-name", &image, 8192, true);
            assert!(staged.unwrap());
            assert!(staged_input(&vm_dir).is_some());
        }

        // Under a second name in a directory others may write: refused.
        if taken {
            use std::os::unix::fs::PermissionsExt;
            let open = root.path().join("open-dir");
            let image = kept_image(&open, 8192, 0o400);
            std::fs::hard_link(&image, root.path().join("open-dir-other")).unwrap();
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
            let (vm_dir, staged) = stage("open-dir-vm", &image, 8192, true);
            assert!(staged.is_err());
            assert!(staged_input(&vm_dir).is_none());
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Another machine's uid owns it: copied by the caller, never shared,
        // and never a reason to refuse the restore.
        if euid == 0 {
            let taken = kept_image(&root.path().join("taken"), 8192, 0o600);
            std::os::unix::fs::chown(&taken, Some(2_000_000), Some(2_000_000)).unwrap();
            let (vm_dir, staged) = stage("taken-vm", &taken, 8192, false);
            assert!(!staged.unwrap());
            assert!(staged_input(&vm_dir).is_none());
        }

        // Not the size the checkpoint says: refused outright.
        let image = kept_image(&root.path().join("kept-size"), 8192, 0o400);
        let (vm_dir, staged) = stage("size", &image, 4096, true);
        assert!(staged.is_err());
        assert!(staged_input(&vm_dir).is_none());

        // A link at the name is not followed to the file it names.
        let link = root.path().join("link.bin");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        let (vm_dir, staged) = stage("link", &link, 8192, true);
        assert!(!matches!(staged, Ok(true)));
        assert!(staged_input(&vm_dir).is_none());
    }

    /// The image a machine was resumed from is a checkpoint's own, under a
    /// second name. A launch drops that name before the machine's directory
    /// changes hands, so the image stays this service's for the next restore.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_launch_leaves_the_shared_image_with_its_owner() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let shared = kept_image(&root.path().join("shared"), 8192, 0o600);
        let owner = std::fs::metadata(&shared).unwrap().uid();
        let vm_dir = root.path().join("vm");
        std::fs::create_dir_all(vm_dir.join(super::READONLY_INPUT_DIR)).unwrap();
        std::fs::hard_link(
            &shared,
            vm_dir.join(super::READONLY_INPUT_DIR).join("memory.bin"),
        )
        .unwrap();
        super::keep_resumed_base(&vm_dir);
        super::remove_readonly_input(&vm_dir).unwrap();
        assert_eq!(std::fs::metadata(&shared).unwrap().nlink(), 2);

        super::remove_resumed_base(&vm_dir);
        assert_eq!(std::fs::metadata(&shared).unwrap().nlink(), 1);
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            crate::process::chown_tree(&vm_dir, 2_000_000, 2_000_000).unwrap();
        }
        assert_eq!(std::fs::metadata(&shared).unwrap().uid(), owner);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_resume_that_fails_after_the_link_leaves_the_kept_image_as_it_was() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if crate::process::vm_uid_drop_active() {
            eprintln!("skipped: each machine has a uid of its own here");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let image = kept_image(&root.path().join("kept"), 1 << 20, 0o400);
        let before = std::fs::read(&image).unwrap();
        let vm_dir = root.path().join("vm");
        std::fs::create_dir_all(&vm_dir).unwrap();
        assert!(super::link_readonly_memory(
            &image,
            &vm_dir,
            &asset(1 << 20),
            false,
            None,
            true,
            true
        )
        .unwrap());
        // The resume gets no further: what it staged is cleared, as the next
        // attempt clears it.
        super::clear_stale_restore_state(&vm_dir).unwrap();
        assert!(
            staged_input(&vm_dir).is_none(),
            "the failed attempt's input is gone"
        );
        let kept = std::fs::metadata(&image).unwrap();
        assert!(
            std::fs::read(&image).unwrap() == before,
            "the kept image is byte for byte what it was"
        );
        assert_eq!(kept.permissions().mode() & 0o777, 0o400);
        assert_eq!(kept.nlink(), 1, "and nothing else names it");
        // And it can be resumed from again.
        assert!(super::link_readonly_memory(
            &image,
            &vm_dir,
            &asset(1 << 20),
            false,
            None,
            true,
            true
        )
        .unwrap());
        assert!(super::open_readonly_memory(&vm_dir).is_ok());
    }

    /// An export of a paused machine links its kept RAM image while it builds,
    /// and the owner may resume meanwhile (a pause then an immediate resume
    /// does, while the control uploads the pause): the resume takes the image.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_resume_while_an_export_links_the_kept_image_takes_it() {
        if crate::process::vm_uid_drop_active() {
            eprintln!("skipped: each machine has a uid of its own here");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let image = kept_image(&root.path().join("kept"), 1 << 20, 0o400);
        let export = tempfile::tempdir_in(root.path()).unwrap();
        std::fs::hard_link(&image, export.path().join("kept-memory.bin")).unwrap();
        let vm_dir = root.path().join("vm");
        std::fs::create_dir_all(&vm_dir).unwrap();
        assert!(super::link_readonly_memory(
            &image,
            &vm_dir,
            &asset(1 << 20),
            false,
            None,
            true,
            true
        )
        .unwrap());
        assert!(super::open_readonly_memory(&vm_dir).is_ok());
    }
}

#[cfg(test)]
mod tests {

    /// A display (or `--gpu`) machine maps a virtio-gpu window above its RAM,
    /// so its RAM image reaches past the plain limit. Seen on a 1 GiB machine:
    /// a 4 GiB window at 4.5 GiB, against a limit of 3 GiB, refused the pause.
    #[test]
    fn a_gpu_window_widens_the_ram_image_a_checkpoint_may_hold() {
        const GIB: u64 = 1 << 30;
        let plain = max_checkpoint_memory_image(1024, false, None).unwrap();
        assert_eq!(plain, 3 * GIB);
        let display = max_checkpoint_memory_image(1024, false, Some(4096)).unwrap();
        assert!(
            display >= 8 * GIB + GIB / 2,
            "the window observed at 4.5 GiB must fit"
        );
        assert_eq!(display, plain + 4 * GIB + GPU_WINDOW_PLACEMENT_BYTES);
    }
    #[test]
    fn a_save_with_no_reply_says_the_vm_process_died() {
        assert_eq!(
            describe_failed_save("ERR EIO capture VM: boom\n", Some(true)),
            "libkrun save failed: ERR EIO capture VM: boom"
        );
        assert!(describe_failed_save("", Some(false)).contains("VM process exited during the save"));
        assert!(describe_failed_save("  \n", None).contains("closed its control socket"));
        assert!(!describe_failed_save("", Some(false)).ends_with(": "));
    }

    #[test]
    fn a_declined_deferred_save_falls_back_to_a_synchronous_one() {
        // libkrun's reply for a fork clone, whose RAM has no file generation.
        assert!(declined_deferred_save(
            "ERR ENOTSUP deferred durable save requires file-backed guest RAM\n"
        ));
        assert!(declined_deferred_save("ERR EINVAL unknown command\n"));
        assert!(!declined_deferred_save("OK prepared\n"));
        assert!(!declined_deferred_save("ERR EIO save failed\n"));
    }

    #[test]
    fn a_node_policy_recorded_by_a_server_is_what_other_processes_use() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(RestoreCache::node_policy_in(root.path()), None);
        let server = RestoreCache {
            entries: 32,
            max_bytes: 256 * 1024 * 1024 * 1024,
        };
        server.persist_in(root.path()).unwrap();
        assert_eq!(RestoreCache::node_policy_in(root.path()), Some(server));
        // A damaged record falls back to the default rather than failing.
        std::fs::write(root.path().join(NODE_RESTORE_CACHE_POLICY), b"{").unwrap();
        assert_eq!(RestoreCache::node_policy_in(root.path()), None);
    }

    use super::*;

    #[test]
    fn a_refused_hard_link_of_a_checkpoint_input_falls_back_to_a_copy() {
        for errno in [
            libc::EXDEV,
            libc::EPERM,
            libc::EACCES,
            libc::EMLINK,
            libc::EOPNOTSUPP,
        ] {
            assert!(link_refused_copy_instead(
                &std::io::Error::from_raw_os_error(errno)
            ));
        }
        // A missing source or a full disk is a real failure, not a reason to copy.
        for errno in [libc::ENOENT, libc::ENOSPC, libc::EIO] {
            assert!(!link_refused_copy_instead(
                &std::io::Error::from_raw_os_error(errno)
            ));
        }
    }

    // A checkpoint can list a qcow2 layer as raw: install never inspects a raw
    // file, so its backing path would reach a host file through the layer
    // above. Such a file is refused.
    #[test]
    fn a_qcow2_listed_as_raw_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw.img");
        std::fs::write(&raw, vec![0_u8; 4096]).unwrap();
        assert!(refuse_qcow2_listed_as_raw(&raw, "storage.raw").is_ok());
        let disguised = dir.path().join("disguised.img");
        let mut bytes = b"QFI\xfb".to_vec();
        bytes.resize(4096, 0);
        std::fs::write(&disguised, bytes).unwrap();
        let error = refuse_qcow2_listed_as_raw(&disguised, "storage.raw").unwrap_err();
        assert!(error.to_string().contains("listed as raw"), "{error}");
        let tiny = dir.path().join("tiny.img");
        std::fs::write(&tiny, b"QF").unwrap();
        assert!(refuse_qcow2_listed_as_raw(&tiny, "storage.raw").is_ok());
    }

    /// `/proc/cpuinfo` of an M4 Max guest booted with pointer authentication off.
    const M4_MAX_GUEST_CPUINFO: &str = "processor\t: 0\nFeatures\t: fp asimd evtstrm aes \
        pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 \
        asimddp sha512 asimdfhm dit uscat ilrcpc flagm sb dcpodp flagm2 frint bf16 afp\n\n";

    /// `/proc/cpuinfo` Features of a Google Axion (c4a) host.
    const AXION_CPUINFO: &str = "processor\t: 0\nFeatures\t: fp asimd evtstrm aes pmull sha1 \
        sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 \
        asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes \
        svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh rng bti \
        ecv afp wfxt\n\n";

    #[test]
    fn an_m4_max_guest_fits_an_axion_host() {
        let guest = parse_linux_features(M4_MAX_GUEST_CPUINFO);
        assert!(guest.contains(&"FEAT_ATOMICS".to_string()));
        let host = parse_linux_features(AXION_CPUINFO);
        assert_eq!(missing_features(&guest, &host), Vec::<String>::new());
    }

    #[test]
    fn an_m4_max_guest_names_what_a_cortex_a72_lacks() {
        let guest = parse_linux_features(M4_MAX_GUEST_CPUINFO);
        let pi = parse_linux_features("Features\t: fp asimd evtstrm crc32 cpuid\n");
        let missing = missing_features(&guest, &pi);
        assert!(missing.contains(&"FEAT_ATOMICS".to_string()), "{missing:?}");
        assert!(missing.contains(&"FEAT_USCAT".to_string()), "{missing:?}");
    }

    #[test]
    fn foreign_state_must_carry_the_translation_tag() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("checkpoint.bin");
        let mut checkpoint = minimal_checkpoint_manifest();

        // Untagged legacy state remains valid on its original platform.
        std::fs::write(&state, b"untagged").unwrap();
        validate_state_origin(&checkpoint, &state).unwrap();

        checkpoint.host_platform = "other/arch".into();
        let err = validate_state_origin(&checkpoint, &state).unwrap_err();
        assert!(err.to_string().contains("newer smolvm"), "{err}");

        let mut tagged = HVF_STATE_TAG.to_vec();
        tagged.extend_from_slice(b"rest of the state");
        std::fs::write(&state, tagged).unwrap();
        assert!(validate_state_origin(&checkpoint, &state).is_err());
    }

    #[test]
    fn arm64_cross_platform_state_requires_the_source_backend_tag() {
        assert_eq!(
            foreign_state_tag("darwin/arm64", "linux/arm64"),
            Some(HVF_STATE_TAG)
        );
        assert_eq!(
            foreign_state_tag("linux/arm64", "darwin/arm64"),
            Some(KVM_ARM_STATE_TAG)
        );
        assert_eq!(foreign_state_tag("other/arch", "darwin/arm64"), None);
        assert_eq!(foreign_state_tag("linux/amd64", "darwin/arm64"), None);
    }

    #[test]
    fn tagged_arm_kvm_capture_requires_a_distinct_reader_abi() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("checkpoint.bin");
        for bytes in [b"legacy".as_slice(), HVF_STATE_TAG.as_slice()] {
            std::fs::write(&state, bytes).unwrap();
            for platform in ["linux/arm64", "darwin/arm64", "linux/amd64"] {
                assert_eq!(captured_runtime_abi(platform, &state).unwrap(), RUNTIME_ABI);
            }
        }
        std::fs::write(&state, [KVM_ARM_STATE_TAG.as_slice(), b"state"].concat()).unwrap();
        let abi = captured_runtime_abi("linux/arm64", &state).unwrap();
        assert_eq!(abi, KVM_ARM_RUNTIME_ABI);
        assert_ne!(abi, RUNTIME_ABI, "released readers must reject this ABI");
        assert!(captured_runtime_abi("darwin/arm64", &state).is_err());
        assert!(captured_runtime_abi("linux/amd64", &state).is_err());
        std::fs::remove_file(&state).unwrap();
        assert!(captured_runtime_abi("linux/arm64", &state).is_err());
    }

    #[test]
    fn tagged_arm_kvm_abi_requires_matching_source_and_state() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("checkpoint.bin");
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.host_platform = "linux/arm64".into();
        checkpoint.runtime_abi = KVM_ARM_RUNTIME_ABI.into();
        validate_runtime_abi(&checkpoint).unwrap();
        for bytes in [b"legacy".as_slice(), HVF_STATE_TAG.as_slice(), b"SMVCKVM"] {
            std::fs::write(&state, bytes).unwrap();
            let error = validate_state_origin(&checkpoint, &state).unwrap_err();
            assert!(error.to_string().contains("does not match its runtime ABI"));
        }
        std::fs::write(&state, KVM_ARM_STATE_TAG).unwrap();
        #[cfg(target_arch = "aarch64")]
        validate_state_origin(&checkpoint, &state).unwrap();
        checkpoint.runtime_abi = RUNTIME_ABI.into();
        let error = validate_state_origin(&checkpoint, &state).unwrap_err();
        assert!(error.to_string().contains("does not match its runtime ABI"));
        checkpoint.runtime_abi = KVM_ARM_RUNTIME_ABI.into();
        for platform in ["darwin/arm64", "linux/amd64", "other/arch"] {
            checkpoint.host_platform = platform.into();
            assert!(validate_runtime_abi(&checkpoint).is_err());
        }
        checkpoint.runtime_abi = "libkrun-portable-snapshot-arm-kvm-v999".into();
        checkpoint.host_platform = "linux/arm64".into();
        assert!(validate_runtime_abi(&checkpoint).is_err());
    }

    #[test]
    fn only_arm64_mac_and_linux_cross_platforms() {
        assert!(host_platform_compatible("darwin/arm64", "darwin/arm64"));
        assert!(host_platform_compatible("darwin/arm64", "linux/arm64"));
        assert!(host_platform_compatible("linux/arm64", "darwin/arm64"));
        assert!(!host_platform_compatible("darwin/arm64", "linux/amd64"));
        assert!(!host_platform_compatible("linux/amd64", "linux/arm64"));
    }

    #[test]
    fn cross_platform_arm_restore_requires_recorded_guest_features() {
        let mut checkpoint = minimal_checkpoint_manifest();
        let host_features = vec!["FEAT_SVE".into(), "FEAT_AES".into()];
        let guest_features = vec!["FEAT_AES".into()];
        for (source, host) in [
            ("darwin/arm64", "linux/arm64"),
            ("linux/arm64", "darwin/arm64"),
        ] {
            checkpoint.host_platform = source.into();
            checkpoint.guest_cpu_features = None;
            assert!(checkpoint_arm_features(&checkpoint, &host_features, host).is_err());
            checkpoint.guest_cpu_features = Some(guest_features.clone());
            assert_eq!(
                checkpoint_arm_features(&checkpoint, &host_features, host).unwrap(),
                guest_features
            );
            assert_eq!(
                checkpoint_arm_features(&checkpoint, &host_features, source).unwrap(),
                host_features
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_denied_root_only_restore_tmpfs_is_not_a_cleanup_failure() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let staged = Path::new(RESTORE_TMPFS_ROOT).join("abc.restore-input");
        let expected = unsafe { libc::geteuid() } != 0;
        assert_eq!(staged_by_root_only(&staged, &denied), expected);
        // Anywhere else, and any other error, still fails cleanup.
        assert!(!staged_by_root_only(
            Path::new("/var/lib/vm/.restore-input"),
            &denied
        ));
        let other = std::io::Error::from(std::io::ErrorKind::Other);
        assert!(!staged_by_root_only(&staged, &other));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn paused_restore_tmpfs_estimate_is_capped_by_the_inputs_we_extract() {
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.memory.size = 8 << 30;
        checkpoint.state.size = 4096;
        checkpoint.layout.size = 4096;
        checkpoint.credential_ca = Some(CheckpointAsset {
            path: "checkpoint/credential-ca.bin".into(),
            size: 2048,
            sha256: String::new(),
        });
        assert_eq!(
            paused_restore_staging_bytes(4 << 30, &checkpoint, true),
            (8 << 30) + 10240 + (64 << 20)
        );
        assert_eq!(
            paused_restore_staging_bytes(128 << 20, &checkpoint, true),
            (512 << 20) + (64 << 20)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn paused_restore_tmpfs_estimate_counts_disks_only_when_extracting_them() {
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.disks = vec![CheckpointDisk {
            role: "storage".into(),
            files: vec![CheckpointDiskFile {
                asset: CheckpointAsset {
                    path: "checkpoint/disks/storage/0".into(),
                    size: 16 << 30,
                    sha256: String::new(),
                },
                target: "storage.raw".into(),
                format: "raw".into(),
            }],
        }];
        assert_eq!(
            paused_restore_staging_bytes(8 << 30, &checkpoint, true),
            3 + (64 << 20)
        );
        assert_eq!(
            paused_restore_staging_bytes(8 << 30, &checkpoint, false),
            (16 << 30) + 3 + (64 << 20)
        );
        checkpoint.memory.size = u64::MAX;
        assert_eq!(
            paused_restore_staging_bytes(u64::MAX, &checkpoint, false),
            u64::MAX
        );
    }

    #[test]
    fn checkpoints_are_written_as_dot_checkpoint_and_the_earlier_name_still_works() {
        for name in [
            "a.checkpoint",
            "A.CHECKPOINT",
            "dir/a.checkpoint",
            "a.smolcheckpoint",
        ] {
            assert!(has_checkpoint_extension(Path::new(name)), "{name}");
        }
        for name in ["a.smolmachine", "a", "a.checkpoint.tmp", "checkpoint"] {
            assert!(!has_checkpoint_extension(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn a_checkpoint_has_nothing_outside_its_checksummed_bytes() {
        let footer = smolvm_pack::format::PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 1000,
            manifest_offset: 1000,
            manifest_size: 200,
            checksum: 0,
        };
        let exact = 1000 + 200 + smolvm_pack::format::FOOTER_SIZE as u64;
        assert!(check_checkpoint_layout(&footer, exact).is_ok());
        assert!(
            check_checkpoint_layout(&footer, exact + 1).is_err(),
            "bytes between the manifest and the footer are not checksummed"
        );
        let shifted = smolvm_pack::format::PackFooter {
            assets_offset: 8,
            ..footer
        };
        assert!(check_checkpoint_layout(&shifted, exact).is_err());
        let gap = smolvm_pack::format::PackFooter {
            manifest_offset: 1008,
            ..footer
        };
        assert!(check_checkpoint_layout(&gap, exact).is_err());
        let stub = smolvm_pack::format::PackFooter {
            stub_size: 4096,
            ..footer
        };
        assert!(check_checkpoint_layout(&stub, exact).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_received_checkpoint_is_verified_from_its_stream_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let assets: Vec<u8> = (0..1000_u32).map(|i| (i * 13 % 251) as u8).collect();
        let manifest = vec![b'm'; 200];
        let mut prefix = assets.clone();
        prefix.extend_from_slice(&manifest);
        // The CRC the stream reports for these bytes followed by any footer.
        let mut probe = smolvm_pack::extract::ArtifactStreamHasher::new();
        probe.update(&prefix);
        probe.update(&[0; smolvm_pack::format::FOOTER_SIZE]);
        let checksum = probe.finish().crc32_before_footer.unwrap();
        let footer = smolvm_pack::format::PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: assets.len() as u64,
            manifest_offset: assets.len() as u64,
            manifest_size: manifest.len() as u64,
            checksum,
        };
        let mut bytes = prefix.clone();
        bytes.extend_from_slice(&footer.to_bytes());
        let artifact = dir.path().join("upload.smolcheckpoint");
        std::fs::write(&artifact, &bytes).unwrap();
        let streamed = |data: &[u8]| {
            let mut hasher = smolvm_pack::extract::ArtifactStreamHasher::new();
            for chunk in data.chunks(97) {
                hasher.update(chunk);
            }
            hasher.finish()
        };
        let hashes = streamed(&bytes);

        let verified = verified_from_received(&artifact, &hashes, true).expect("verified");
        assert_eq!(verified.footer().checksum, checksum);
        assert!(verified.covers(&artifact));
        assert!(verified.digest_proof().is_some());
        // The full-read verification agrees with the streamed one.
        assert!(verify_sidecar_pinned(&artifact).is_ok());

        // Anything that breaks the correspondence falls back to a real read.
        assert!(verified_from_received(&artifact, &hashes, false).is_none());
        let mut wrong = hashes.clone();
        wrong.crc32_before_footer = Some(checksum ^ 1);
        assert!(verified_from_received(&artifact, &wrong, true).is_none());
        let mut short = hashes.clone();
        short.len -= 1;
        assert!(verified_from_received(&artifact, &short, true).is_none());
        let mut padded = bytes.clone();
        padded.insert(prefix.len(), 0);
        std::fs::write(&artifact, &padded).unwrap();
        assert!(verified_from_received(&artifact, &streamed(&padded), true).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_received_verification_stops_covering_a_rewritten_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let mut probe = smolvm_pack::extract::ArtifactStreamHasher::new();
        probe.update(b"payload");
        probe.update(&[0; smolvm_pack::format::FOOTER_SIZE]);
        let footer = smolvm_pack::format::PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 7,
            manifest_offset: 7,
            manifest_size: 0,
            checksum: probe.finish().crc32_before_footer.unwrap(),
        };
        let mut bytes = b"payload".to_vec();
        bytes.extend_from_slice(&footer.to_bytes());
        let artifact = dir.path().join("upload.smolcheckpoint");
        std::fs::write(&artifact, &bytes).unwrap();
        let mut hasher = smolvm_pack::extract::ArtifactStreamHasher::new();
        hasher.update(&bytes);
        let verified = verified_from_received(&artifact, &hasher.finish(), true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&artifact, &bytes).unwrap();
        assert!(!verified.covers(&artifact));
        assert!(verified.digest_proof().is_none());
    }

    #[test]
    fn resuming_clears_the_memory_a_previous_restore_retained() {
        let vm = tempfile::tempdir().unwrap();
        std::fs::write(vm.path().join(RETAINED_MEMORY_BACKING), b"old guest ram").unwrap();
        std::fs::create_dir_all(vm.path().join(INSTALLED_DIR)).unwrap();
        clear_stale_restore_state(vm.path()).unwrap();
        assert!(!vm.path().join(RETAINED_MEMORY_BACKING).exists());
        assert!(!vm.path().join(INSTALLED_DIR).exists());
        // Nothing to clear is not an error.
        clear_stale_restore_state(vm.path()).unwrap();
    }

    #[test]
    fn single_file_checkpoints_hold_one_generation() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("one.smolcheckpoint");
        std::fs::write(&file, b"not really a checkpoint").unwrap();
        assert_eq!(resolve_generation(&file, None).unwrap(), None);
        assert_eq!(resolve_generation(&file, Some("~0")).unwrap(), None);
        assert_eq!(resolve_generation(&file, Some(" ")).unwrap(), None);
        assert!(resolve_generation(&file, Some("~1")).is_err());
        assert!(resolve_generation(&file, Some("0123456789ab")).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn completed_memory_staging_preserves_owned_inode_after_source_removal() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("runtime-memory");
        let staged = dir.path().join("staged-memory");
        std::fs::write(&source, b"captured RAM").unwrap();
        let linked = link_completed_memory(&source, &staged).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(!linked);
            assert!(!staged.exists());
            return;
        }
        assert!(linked);
        assert_eq!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&staged).unwrap().ino()
        );
        let metadata = std::fs::metadata(&staged).unwrap();
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(source).unwrap();
        assert_eq!(std::fs::read(staged).unwrap(), b"captured RAM");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn completed_memory_staging_declines_preexisting_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::write(&source, b"RAM").unwrap();
        std::fs::hard_link(&source, dir.path().join("alias")).unwrap();
        let staged = dir.path().join("staged");
        assert!(!link_completed_memory(&source, &staged).unwrap());
        assert!(!staged.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn completed_memory_staging_never_clobbers_destination() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let staged = dir.path().join("staged");
        std::fs::write(&source, b"RAM").unwrap();
        std::fs::write(&staged, b"existing").unwrap();
        let result = link_completed_memory(&source, &staged);
        if unsafe { libc::geteuid() } == 0 {
            assert!(result.is_err());
        } else {
            assert!(!result.unwrap());
        }
        assert_eq!(std::fs::read(staged).unwrap(), b"existing");
    }

    fn packed_sidecar(dir: &Path, name: &str, tag: &str) -> PathBuf {
        let artifact = dir.join(name);
        let manifest = smolvm_pack::format::PackManifest::new(
            format!("vm://{tag}"),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        Packer::new(manifest).pack_artifact(&artifact).unwrap();
        artifact
    }

    /// A registry-cache hit on the artifact being verified must leave the
    /// verification stable. The hit used to set the blob's atime for LRU, which
    /// moves ctime on Linux, so a burst of creates from one cached pack failed
    /// with "changed while it was being verified" whenever two overlapped.
    #[cfg(unix)]
    #[test]
    fn registry_cache_hit_during_checksum_keeps_verification_stable() {
        let dir = tempfile::tempdir().unwrap();
        let cache = smolvm_registry::BlobCache::open(dir.path().to_path_buf(), u64::MAX).unwrap();
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let staged = packed_sidecar(dir.path(), "staged.smolcheckpoint", "cache-hit");
        let blob = cache.blob_path_for(digest);
        std::fs::rename(&staged, &blob).unwrap();

        let outcome = classify_sidecar_verification_after_read(&blob, || {
            for _ in 0..8 {
                assert_eq!(cache.get(digest).as_deref(), Some(blob.as_path()));
            }
        })
        .unwrap();
        assert!(
            matches!(outcome, SidecarVerification::Stable(_)),
            "a concurrent cache hit must not invalidate the verification"
        );
    }

    #[cfg(unix)]
    #[test]
    fn link_during_checksum_requires_new_proof_not_corruption_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "concurrent-link");
        let alias = dir.path().join("second-reader");
        let outcome = classify_sidecar_verification_after_read(&artifact, || {
            std::fs::hard_link(&artifact, &alias).unwrap();
        })
        .unwrap();
        assert!(matches!(outcome, SidecarVerification::ChangedDuringRead));
        assert!(verified_sidecar_footer(&artifact).is_ok());
        assert!(verified_sidecar_footer(&alias).is_ok());
    }

    /// Creates from one private pack verify it once, not on every create
    /// (#1454); any change to the pack or to who may write it ends the reuse.
    #[cfg(unix)]
    #[test]
    fn a_private_sidecar_is_verified_once_per_unchanged_inode() {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "verified-once");
        std::fs::set_permissions(&artifact, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(remembered_verification(&artifact).is_none());
        let footer = verified_sidecar_footer(&artifact).unwrap();
        assert_eq!(
            remembered_verification(&artifact).map(|known| known.checksum),
            Some(footer.checksum)
        );

        // Once others may write it, the earlier verification no longer
        // vouches for its bytes, even after it is made private again.
        std::fs::set_permissions(&artifact, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(remembered_verification(&artifact).is_none());
        std::fs::set_permissions(&artifact, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(remembered_verification(&artifact).is_none());
        verified_sidecar_footer(&artifact).unwrap();
        assert!(remembered_verification(&artifact).is_some());

        // A write in place is caught by a fresh verification.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&artifact)
            .unwrap();
        file.seek(SeekFrom::Start(footer.assets_offset)).unwrap();
        file.write_all(b"corrupt").unwrap();
        drop(file);
        assert!(remembered_verification(&artifact).is_none());
        assert!(verified_sidecar_footer(&artifact).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_after_checksum_cannot_produce_a_reusable_proof() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "changed-bytes");
        let outcome = classify_sidecar_verification_after_read(&artifact, || {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&artifact)
                .unwrap()
                .write_all(b"invalid")
                .unwrap();
        })
        .unwrap();
        assert!(matches!(outcome, SidecarVerification::ChangedDuringRead));
        assert!(verified_sidecar_footer(&artifact).is_err());
    }

    #[cfg(unix)]
    #[cfg(unix)]
    #[test]
    fn a_layer_that_cannot_be_pinned_does_not_fail_the_next_pin() {
        let root = tempfile::tempdir().unwrap();
        let vm_data = root.path().join("vm");
        std::fs::create_dir(&vm_data).unwrap();
        // Another machine's layers, outside this machine's data directory.
        let owner = root.path().join("owner");
        std::fs::create_dir(&owner).unwrap();
        let unlinkable = owner.join("dir-layer");
        std::fs::create_dir(&unlinkable).unwrap(); // hard_link of a directory fails
        let layer = owner.join("overlay-template.ext4");
        std::fs::write(&layer, b"template").unwrap();

        let mut pins = LayerPins::new(&vm_data).unwrap();
        assert!(!pins
            .pin(
                &unlinkable,
                &crate::disk_grants::Admitted::unchecked(),
                &std::fs::File::open(&unlinkable).unwrap(),
                "disks/storage/1",
                None
            )
            .unwrap());
        assert!(pins
            .pin(
                &layer,
                &crate::disk_grants::Admitted::unchecked(),
                &std::fs::File::open(&layer).unwrap(),
                "disks/overlay/1",
                None
            )
            .unwrap());
        assert_eq!(pins.layers.len(), 1);
    }

    #[test]
    fn pinned_verification_covers_only_the_unchanged_inode() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "pinned");
        let link = dir.path().join("link");
        std::fs::hard_link(&artifact, &link).unwrap();
        let verified = verify_sidecar_pinned(&link).unwrap();
        assert_eq!(
            verified.footer().checksum,
            smolvm_pack::packer::read_footer_from_sidecar(&artifact)
                .unwrap()
                .checksum
        );
        // Every name of the verified inode is covered; a different, equally
        // valid artifact is not, whatever path it sits at.
        assert!(verified.covers(&link));
        assert!(verified.covers(&artifact));
        let other = packed_sidecar(dir.path(), "other.smolcheckpoint", "other");
        assert!(verified_sidecar_footer(&other).is_ok());
        assert!(!verified.covers(&other));
        // Replacement between validation and use: the new file at `link` is a
        // different inode, and losing the `link` name moved the verified
        // inode's ctime, so even its surviving name is no longer covered
        // (conservative: a fresh verification of it still passes).
        std::fs::rename(&other, &link).unwrap();
        assert!(!verified.covers(&link));
        assert!(!verified.covers(&artifact));
        assert!(verified_sidecar_footer(&artifact).is_ok());
        // In-place mutation of the pinned inode through another name.
        let verified = verify_sidecar_pinned(&artifact).unwrap();
        assert!(verified.covers(&artifact));
        std::thread::sleep(std::time::Duration::from_millis(50));
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&artifact)
                .unwrap();
            file.write_all(b"x").unwrap();
        }
        assert!(!verified.covers(&artifact));
        assert!(verified_sidecar_footer(&artifact).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pinned_verification_is_conservative_across_eviction() {
        // Unlinking another name (cache eviction or a cache put that relinks)
        // changes the inode's ctime, so a handed-over verification stops
        // covering it and the caller falls back to a full verification.
        let dir = tempfile::tempdir().unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "evict");
        let staged = dir.path().join("staged");
        std::fs::hard_link(&artifact, &staged).unwrap();
        let verified = verify_sidecar_pinned(&staged).unwrap();
        assert!(verified.covers(&staged));
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::remove_file(&artifact).unwrap();
        assert!(!verified.covers(&staged));
        // The staged link is still a valid artifact; fresh verification passes.
        assert!(verified_sidecar_footer(&staged).is_ok());
    }

    #[test]
    fn pinned_verification_rejects_a_corrupt_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = packed_sidecar(dir.path(), "a.smolcheckpoint", "corrupt");
        let mut bytes = std::fs::read(&artifact).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&artifact, &bytes).unwrap();
        let error = verify_sidecar_pinned(&artifact).unwrap_err().to_string();
        assert!(error.contains("checksum mismatch"), "{error}");
        std::fs::write(&artifact, b"short").unwrap();
        assert!(verify_sidecar_pinned(&artifact).is_err());
    }

    #[test]
    fn readonly_restore_consumption_preserves_shared_input() {
        let machine = tempfile::tempdir().unwrap();
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"checkpoint RAM").unwrap();
        let snapshot = machine.path().join(INSTALLED_DIR);
        std::fs::create_dir(&snapshot).unwrap();
        for name in [
            PENDING_MARKER,
            READONLY_INPUT_MARKER,
            "checkpoint.bin",
            "manifest.bin",
        ] {
            std::fs::write(snapshot.join(name), b"").unwrap();
        }
        let retained = machine.path().join(READONLY_INPUT_DIR);
        std::fs::create_dir(&retained).unwrap();
        std::fs::hard_link(source.path(), retained.join("memory.bin")).unwrap();
        assert_eq!(pending_dir(machine.path()), Some(snapshot));
        consume_with_retained_backing(machine.path(), false).unwrap();
        assert!(pending_dir(machine.path()).is_none());
        assert!(!retained.exists());
        assert_eq!(std::fs::read(source.path()).unwrap(), b"checkpoint RAM");
        consume_with_retained_backing(machine.path(), false).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn readonly_restore_rejects_directory_symlink() {
        let machine = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(target.path(), machine.path().join(READONLY_INPUT_DIR)).unwrap();
        assert!(open_readonly_memory(machine.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn readonly_restore_rejects_unprotected_directory() {
        use std::os::unix::fs::PermissionsExt;
        let machine = tempfile::tempdir().unwrap();
        let retained = machine.path().join(READONLY_INPUT_DIR);
        std::fs::create_dir(&retained).unwrap();
        std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(retained.join("memory.bin"), b"RAM").unwrap();
        assert!(open_readonly_memory(machine.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root for per-VM ownership validation"]
    fn readonly_restore_rejects_mutable_input_and_retains_opened_inode() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let machine = tempfile::tempdir().unwrap();
        let retained = machine.path().join(READONLY_INPUT_DIR);
        std::fs::create_dir(&retained).unwrap();
        std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"original immutable RAM").unwrap();
        let input = retained.join("memory.bin");

        std::os::unix::fs::symlink(source.path(), &input).unwrap();
        assert!(open_readonly_memory(machine.path()).is_err());
        std::fs::remove_file(&input).unwrap();
        std::fs::hard_link(source.path(), &input).unwrap();
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(open_readonly_memory(machine.path()).is_err());
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::chown(&input, Some(2000000), Some(2000000)).unwrap();
        assert!(open_readonly_memory(machine.path()).is_err());
        std::os::unix::fs::chown(&input, Some(0), Some(0)).unwrap();

        let mut opened = open_readonly_memory(machine.path()).unwrap();
        // Cache eviction or path replacement cannot redirect an already
        // retained descriptor to a different generation's bytes.
        std::fs::remove_file(&input).unwrap();
        std::fs::write(&input, b"replacement generation").unwrap();
        source.close().unwrap();
        let mut bytes = Vec::new();
        opened.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"original immutable RAM");
        assert_eq!(std::fs::read(&input).unwrap(), b"replacement generation");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root for per-VM ownership validation"]
    fn readonly_restore_root_isolation_and_fallback() {
        use std::os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, PermissionsExt},
        };
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let machine = tempfile::tempdir().unwrap();
        let retained = machine.path().join(READONLY_INPUT_DIR);
        std::fs::create_dir(&retained).unwrap();
        std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"immutable RAM").unwrap();
        let input = retained.join("memory.bin");
        std::fs::hard_link(source.path(), &input).unwrap();
        crate::process::chown_tree_except(machine.path(), 2000000, 2000000, &[&retained]).unwrap();
        assert_eq!(std::fs::metadata(&retained).unwrap().uid(), 0);
        assert_eq!(std::fs::metadata(&input).unwrap().uid(), 0);
        let opened = open_readonly_memory(machine.path()).unwrap();
        assert_eq!(
            unsafe { libc::fcntl(opened.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
            libc::O_RDONLY
        );
        let snapshot = machine.path().join(INSTALLED_DIR);
        std::fs::create_dir(&snapshot).unwrap();
        std::fs::write(snapshot.join(READONLY_INPUT_MARKER), b"").unwrap();
        prepare_memory_backend(&snapshot, false).unwrap();
        assert!(!has_readonly_memory(&snapshot));
        assert!(!retained.exists());
        std::fs::write(snapshot.join("memory.bin"), b"private RAM").unwrap();
        assert_eq!(std::fs::read(source.path()).unwrap(), b"immutable RAM");
    }

    #[test]
    fn restore_checks_sidecar_checksum_before_manifest_or_machine_creation() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("state.checkpoint");
        let manifest = PackManifest::new(
            "vm://checksum-test".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        Packer::new(manifest).pack_artifact(&artifact).unwrap();
        let db = crate::db::SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let error = restore_from_path(&db, "checksum-test", &artifact).unwrap_err();
        assert!(error.to_string().contains("is not a checkpoint"), "{error}");
        let original = std::fs::read(&artifact).unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&artifact).unwrap();
        for offset in [0, footer.manifest_offset as usize] {
            let mut damaged = original.clone();
            damaged[offset] ^= 0xff;
            std::fs::write(&artifact, damaged).unwrap();
            let error = restore_from_path(&db, "checksum-test", &artifact).unwrap_err();
            assert!(error.to_string().contains("checksum mismatch"), "{error}");
            assert!(db.get_vm("checksum-test").unwrap().is_none());
        }
    }

    // Concurrent captures share tmpfs: each reservation counts the others, so
    // a burst cannot promise the same free bytes twice, and a finished capture
    // gives its share back.
    #[test]
    fn a_capture_stages_on_tmpfs_only_within_the_vm_slice() {
        let gib = 1u64 << 30;
        // 362 GiB of free tmpfs but a slice with 20 GiB left: the slice decides,
        // so a 41 GiB capture image goes to disk instead.
        let room = capture_tmpfs_room(Some(362 * gib), Some(20 * gib)).unwrap();
        assert_eq!(room, 20 * gib);
        assert!(reserve_tmpfs(41 * gib, room).is_none());
        assert_eq!(capture_tmpfs_room(Some(362 * gib), None), Some(362 * gib));
        assert_eq!(
            capture_tmpfs_room(Some(8 * gib), Some(20 * gib)),
            Some(8 * gib)
        );
        assert_eq!(capture_tmpfs_room(None, Some(20 * gib)), None);
    }

    #[test]
    fn tmpfs_reservations_cannot_oversubscribe_free_space() {
        let gib = 1u64 << 30;
        let base = TMPFS_RESERVED.load(std::sync::atomic::Ordering::Acquire);
        let free = base + 10 * gib;
        let first = reserve_tmpfs(4 * gib, free).expect("fits alone");
        let second = reserve_tmpfs(4 * gib, free).expect("fits beside the first");
        assert!(
            reserve_tmpfs(4 * gib, free).is_none(),
            "a third would overflow"
        );
        drop(first);
        let third = reserve_tmpfs(4 * gib, free).expect("fits once the first ended");
        drop((second, third));
        assert_eq!(
            TMPFS_RESERVED.load(std::sync::atomic::Ordering::Acquire),
            base
        );
    }

    #[test]
    fn only_old_checkpoint_scratch_is_swept() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["checkpoint-staging-old", "checkpoint-transfer-new", "vms"] {
            std::fs::create_dir_all(root.path().join(dir).join("inner")).unwrap();
            std::fs::write(root.path().join(dir).join("inner/file"), b"x").unwrap();
        }
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7 * 3600);
        for path in [
            root.path().join("checkpoint-staging-old/inner/file"),
            root.path().join("checkpoint-staging-old/inner"),
            root.path().join("checkpoint-staging-old"),
            root.path().join("vms/inner/file"),
            root.path().join("vms/inner"),
            root.path().join("vms"),
        ] {
            std::fs::File::options()
                .read(true)
                .open(&path)
                .or_else(|_| std::fs::File::open(&path))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let removed = sweep_abandoned_scratch_in(
            root.path(),
            &["checkpoint-staging-", "checkpoint-transfer-"],
            ABANDONED_SCRATCH_AGE,
        );
        assert_eq!(removed, 1);
        assert!(!root.path().join("checkpoint-staging-old").exists());
        assert!(
            root.path().join("checkpoint-transfer-new").exists(),
            "recent scratch stays"
        );
        assert!(
            root.path().join("vms").exists(),
            "other directories are never touched"
        );
    }

    #[test]
    fn runtime_capture_is_private_machine_local_and_removed_on_drop() {
        let data = tempfile::tempdir().unwrap();
        let capture = runtime_capture_dir_at(data.path(), None).unwrap();
        let path = capture.path().to_path_buf();
        assert_eq!(path.parent(), Some(data.path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::create_dir(path.join(ASSET_DIR)).unwrap();
        std::fs::write(path.join(ASSET_DIR).join("memory.bin"), b"private state").unwrap();
        drop(capture);
        assert!(!path.exists());
    }

    #[test]
    fn a_checkpoint_credential_ca_becomes_the_restored_machines_ca() {
        let extracted = tempfile::tempdir().unwrap();
        std::fs::create_dir(extracted.path().join(ASSET_DIR)).unwrap();
        let source = extracted.path().join(CREDENTIAL_CA_ASSET);
        let original =
            smolvm_credentials::MachineCa::generate("cred", &["httpbin.org".to_string()]).unwrap();
        std::fs::write(&source, original.export().as_bytes()).unwrap();
        let asset = describe_asset(&source, CREDENTIAL_CA_ASSET).unwrap();
        assert!(!asset.sha256.is_empty(), "the CA asset is checksummed");

        let machine = tempfile::tempdir().unwrap();
        let partial = tempfile::tempdir().unwrap();
        install_credential_ca(
            extracted.path(),
            machine.path(),
            partial.path(),
            &asset,
            &Default::default(),
        )
        .unwrap();
        let ca_dir = machine.path().join(crate::credentials::CA_DIR_NAME);
        let installed = smolvm_credentials::MachineCa::load(&ca_dir, "cred-restored").unwrap();
        assert_eq!(installed.certificate_pem(), original.certificate_pem());
        assert!(
            std::fs::read_dir(partial.path()).unwrap().next().is_none(),
            "the staged copy holding the key is removed"
        );

        // A tampered CA fails its checksum; a CA under another path is refused.
        std::fs::write(&source, b"{}").unwrap();
        let other = tempfile::tempdir().unwrap();
        assert!(install_credential_ca(
            extracted.path(),
            other.path(),
            partial.path(),
            &asset,
            &Default::default()
        )
        .is_err());
        let misplaced = CheckpointAsset {
            path: "checkpoint/memory.bin".into(),
            ..asset
        };
        assert!(install_credential_ca(
            extracted.path(),
            other.path(),
            partial.path(),
            &misplaced,
            &Default::default()
        )
        .is_err());
    }

    /// A restored machine's directory may already be its user's: installing the CA never writes the key, or
    /// anything else, through a link left there.
    #[cfg(unix)]
    #[test]
    fn a_checkpoint_credential_ca_is_never_installed_through_a_link() {
        let extracted = tempfile::tempdir().unwrap();
        std::fs::create_dir(extracted.path().join(ASSET_DIR)).unwrap();
        let source = extracted.path().join(CREDENTIAL_CA_ASSET);
        let original =
            smolvm_credentials::MachineCa::generate("cred", &["httpbin.org".to_string()]).unwrap();
        std::fs::write(&source, original.export().as_bytes()).unwrap();
        let asset = describe_asset(&source, CREDENTIAL_CA_ASSET).unwrap();

        let machine = tempfile::tempdir().unwrap();
        let partial = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path(),
            machine.path().join(crate::credentials::CA_DIR_NAME),
        )
        .unwrap();
        assert!(install_credential_ca(
            extracted.path(),
            machine.path(),
            partial.path(),
            &asset,
            &Default::default()
        )
        .is_err());
        assert!(
            std::fs::read_dir(elsewhere.path())
                .unwrap()
                .next()
                .is_none(),
            "the key was written through a linked directory"
        );
    }

    /// A checkpoint carries every CA the captured guest trusts, those added for hosts bound after the machine CA
    /// too, with the hosts each permits: the restored machine signs each host with the CA the guest already trusts,
    /// and its CA file is the source's. Resumed in place, a machine keeps the CAs it holds without duplicating them.
    #[test]
    fn a_checkpoint_carries_every_added_ca_and_its_hosts() {
        let notion =
            crate::credentials::parse_credential_flag("notion=NOTION_KEY@api.notion.com").unwrap();
        let github =
            crate::credentials::parse_credential_flag("gh=GH_TOKEN@api.github.com").unwrap();
        let first = crate::credentials::CredentialPolicy {
            credentials: vec![notion.clone()],
        };
        let grown = crate::credentials::CredentialPolicy {
            credentials: vec![notion, github],
        };
        let source = tempfile::tempdir().unwrap();
        let mut launch = crate::credentials::CredentialLaunch::from_parts(
            "cred",
            &grown,
            &Default::default(),
            &Default::default(),
            None,
        )
        .unwrap();
        launch.ca_dir = source.path().join("credentials");
        smolvm_credentials::MachineCa::generate("cred", &["api.notion.com".to_string()])
            .unwrap()
            .save(&launch.ca_dir)
            .unwrap();
        // github bound while the machine ran: a CA of its own
        assert!(
            crate::credentials::ensure_cas_for(&launch.ca_dir, "cred", &grown, &first).unwrap()
        );
        let guest_file = |dir: &Path| {
            std::fs::read_to_string(
                smolvm_credentials::MachineCa::guest_dir(dir)
                    .join(smolvm_credentials::ca::GUEST_CA_FILE),
            )
            .unwrap()
        };

        let expected = guest_file(&launch.ca_dir);
        // a sibling sharing the directory bound openai: its CA (and key) is not this machine's to carry
        let sibling = crate::credentials::CredentialPolicy {
            credentials: vec![
                crate::credentials::parse_credential_flag("oa=OA@api.openai.com").unwrap(),
            ],
        };
        crate::credentials::ensure_cas_for(&launch.ca_dir, "cred", &sibling, &first).unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        std::fs::create_dir(snapshot.path().join(ASSET_DIR)).unwrap();
        let staged = stage_credential_ca(&launch, &snapshot.path().join(ASSET_DIR))
            .unwrap()
            .expect("a CA to capture");
        let machine = tempfile::tempdir().unwrap();
        let partial = tempfile::tempdir().unwrap();
        install_credential_ca(
            snapshot.path(),
            machine.path(),
            partial.path(),
            &staged,
            &grown,
        )
        .unwrap();

        let restored = machine.path().join(crate::credentials::CA_DIR_NAME);
        let extras = crate::credentials::load_extra_cas(&restored, "cred-restored");
        let source_extras = crate::credentials::load_extra_cas(&launch.ca_dir, "cred");
        assert_eq!(
            extras.len(),
            1,
            "the CA added for api.github.com travels, not the sibling's openai one"
        );
        assert_eq!(
            extras[0].certificate_pem(),
            source_extras[0].certificate_pem(),
            "with the key the captured guest trusts, not a new one"
        );
        assert!(extras[0].permits("api.github.com") && !extras[0].permits("api.notion.com"));
        let primary = smolvm_credentials::MachineCa::load(&restored, "cred-restored").unwrap();
        assert!(primary.permits("api.notion.com") && !primary.permits("api.github.com"));
        assert_eq!(guest_file(&restored), expected);
        // the restored machine's next start finds every host covered: no CA is minted anew
        assert!(
            !crate::credentials::ensure_cas_for(&restored, "cred-restored", &grown, &grown)
                .unwrap()
        );

        // resumed in place: the same CAs, not a second copy of each
        install_credential_ca(
            snapshot.path(),
            machine.path(),
            partial.path(),
            &staged,
            &grown,
        )
        .unwrap();
        assert_eq!(
            crate::credentials::load_extra_cas(&restored, "cred-restored").len(),
            1
        );
        assert_eq!(guest_file(&restored), expected);
    }

    /// A checkpoint from before CAs recorded their hosts names none for its machine CA. Restored afresh, the CA
    /// permits the hosts of the bindings the checkpoint was captured with, never none (which would mint a CA for every
    /// host); resumed in place, it keeps the hosts its directory recorded, even when bindings changed while it was
    /// paused. CAs too large for a checkpoint are refused by size, not as an unknown asset.
    #[test]
    fn a_checkpoint_ca_without_its_hosts_keeps_the_hosts_it_was_made_for() {
        let notion =
            crate::credentials::parse_credential_flag("notion=NOTION_KEY@api.notion.com").unwrap();
        let captured = crate::credentials::CredentialPolicy {
            credentials: vec![notion.clone()],
        };
        let original =
            smolvm_credentials::MachineCa::generate("cred", &["api.notion.com".to_string()])
                .unwrap();
        let mut legacy: serde_json::Value = serde_json::from_str(&original.export()).unwrap();
        legacy.as_object_mut().unwrap().remove("permitted");
        let extracted = tempfile::tempdir().unwrap();
        std::fs::create_dir(extracted.path().join(ASSET_DIR)).unwrap();
        let source = extracted.path().join(CREDENTIAL_CA_ASSET);
        std::fs::write(&source, legacy.to_string()).unwrap();
        let asset = describe_asset(&source, CREDENTIAL_CA_ASSET).unwrap();
        let partial = tempfile::tempdir().unwrap();

        let fresh = tempfile::tempdir().unwrap();
        install_credential_ca(
            extracted.path(),
            fresh.path(),
            partial.path(),
            &asset,
            &captured,
        )
        .unwrap();
        let ca_dir = fresh.path().join(crate::credentials::CA_DIR_NAME);
        let restored = smolvm_credentials::MachineCa::load(&ca_dir, "cred").unwrap();
        assert_eq!(restored.permitted(), ["api.notion.com".to_string()]);

        // resumed in place after github was bound while paused: the recorded hosts stay the machine CA's
        let grown = crate::credentials::CredentialPolicy {
            credentials: vec![
                notion,
                crate::credentials::parse_credential_flag("gh=GH@api.github.com").unwrap(),
            ],
        };
        crate::credentials::ensure_cas_for(&ca_dir, "cred", &grown, &captured).unwrap();
        install_credential_ca(
            extracted.path(),
            fresh.path(),
            partial.path(),
            &asset,
            &grown,
        )
        .unwrap();
        let resumed = smolvm_credentials::MachineCa::load(&ca_dir, "cred").unwrap();
        assert!(resumed.permits("api.notion.com") && !resumed.permits("api.github.com"));
        assert_eq!(crate::credentials::load_extra_cas(&ca_dir, "cred").len(), 1);

        let oversized = CheckpointAsset {
            size: MAX_CREDENTIAL_CA_BYTES + 1,
            ..asset
        };
        let refused = install_credential_ca(
            extracted.path(),
            fresh.path(),
            partial.path(),
            &oversized,
            &grown,
        )
        .unwrap_err()
        .to_string();
        assert!(refused.contains("a checkpoint carries"), "{refused}");
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_keeps_the_verified_booted_rootfs_after_an_app_update() {
        let temp = tempfile::tempdir().unwrap();
        let booted = temp.path().join("previous-extraction");
        std::fs::create_dir_all(booted.join("sbin")).unwrap();
        std::fs::create_dir_all(booted.join("usr/local/bin")).unwrap();
        let agent = booted.join("usr/local/bin/smolvm-agent");
        std::fs::write(&agent, b"the agent this live machine booted").unwrap();
        std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", booted.join("sbin/init"))
            .unwrap();
        let mut record = VmRecord::new("upgrade".into(), 1, 256, vec![], vec![], false);
        record.agent_rootfs_digest =
            Some(smolvm_pack::assets::agent_rootfs_digest(&booted).unwrap());
        record.agent_rootfs_path = Some(booted.clone());

        // An upgrade need not retain the previous bundle at the default path:
        // its immutable extraction remains the source of this live userland.
        assert_eq!(
            checkpoint_rootfs_dir(&CaptureOptions::default(), &record).unwrap(),
            booted
        );

        // A recorded path alone is not authority to pack different userland.
        std::fs::write(&agent, b"replacement agent with different bytes and size").unwrap();
        assert_ne!(
            checkpoint_rootfs_dir(&CaptureOptions::default(), &record).ok(),
            Some(booted)
        );
    }

    /// An extracted checkpoint with raw storage and overlay disks, ready to install.
    #[cfg(unix)]
    #[test]
    fn a_restore_pins_the_rootfs_it_carries_and_keeps_a_copy_only_when_the_host_differs() {
        let temp = tempfile::tempdir().unwrap();
        let store = crate::agent::rootfs_store::Store::at(temp.path().join("store"));
        let make = |name: &str, agent: &[u8]| {
            let dir = temp.path().join(name);
            std::fs::create_dir_all(dir.join("sbin")).unwrap();
            std::fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
            std::fs::write(dir.join("usr/local/bin/smolvm-agent"), agent).unwrap();
            std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", dir.join("sbin/init"))
                .unwrap();
            dir
        };
        // what a `create --from` extraction looks like: the carried tar, unpacked
        let extracted = temp.path().join("extracted");
        let carried = make("extracted/agent-rootfs", b"agent v1");
        let digest = smolvm_pack::assets::agent_rootfs_digest(&carried).unwrap();
        let mut checkpoint = minimal_checkpoint_manifest();
        let partial = temp.path().join("partial");
        std::fs::create_dir(&partial).unwrap();

        // an old artifact records no digest: the carried copy's counts, and the
        // host's rootfs is another, so the copy is kept
        assert_eq!(
            pin_restore_rootfs_in(
                &extracted,
                &checkpoint,
                &partial,
                &store,
                Some("sha256:other".into())
            )
            .unwrap()
            .as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            std::fs::read_to_string(partial.join(ROOTFS_PIN))
                .unwrap()
                .trim(),
            digest
        );
        assert!(store.installed(&digest).is_some());

        // a recorded digest the host still has: pinned, nothing installed
        let store2 = crate::agent::rootfs_store::Store::at(temp.path().join("store2"));
        checkpoint.agent_rootfs_digest = Some(digest.clone());
        let partial2 = temp.path().join("partial2");
        std::fs::create_dir(&partial2).unwrap();
        pin_restore_rootfs_in(
            &extracted,
            &checkpoint,
            &partial2,
            &store2,
            Some(digest.clone()),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(partial2.join(ROOTFS_PIN))
                .unwrap()
                .trim(),
            digest
        );
        assert!(store2.installed(&digest).is_none());

        // a recorded digest that names another rootfs than the one carried is refused
        assert!(
            std::fs::symlink_metadata(carried.join("sbin/init")).is_ok(),
            "the carried tree is copied, not moved"
        );
        let partial3 = temp.path().join("partial3");
        std::fs::create_dir(&partial3).unwrap();
        checkpoint.agent_rootfs_digest = Some(format!("sha256:{}", "1".repeat(64)));
        let err = pin_restore_rootfs_in(&extracted, &checkpoint, &partial3, &store2, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has digest"), "{err}");

        // an artifact with neither a digest nor a carried rootfs pins nothing
        let bare = temp.path().join("bare");
        std::fs::create_dir(&bare).unwrap();
        checkpoint.agent_rootfs_digest = None;
        assert_eq!(
            pin_restore_rootfs_in(&bare, &checkpoint, &partial3, &store2, None).unwrap(),
            None
        );
        assert!(!partial3.join(ROOTFS_PIN).exists());
    }

    #[test]
    fn restore_extract_skips_runtime_libs_and_agent_rootfs_when_host_has_it() {
        let (staging, checkpoint) = installable_checkpoint();
        std::fs::create_dir_all(staging.path().join("lib")).unwrap();
        std::fs::write(staging.path().join("lib/libkrun.dylib"), b"runtime-lib").unwrap();
        std::fs::write(staging.path().join("agent-rootfs.tar"), b"rootfs-tar").unwrap();
        std::fs::write(staging.path().join("storage-template.ext4"), b"template").unwrap();

        let mut manifest = smolvm_pack::format::PackManifest::new(
            "vm://bare".into(),
            "none".into(),
            "linux/arm64".into(),
            "darwin/arm64".into(),
        );
        manifest.assets.libraries = vec![smolvm_pack::format::AssetEntry {
            path: "lib/libkrun.dylib".into(),
            size: 11,
        }];
        manifest.assets.agent_rootfs = smolvm_pack::format::AssetEntry {
            path: "agent-rootfs.tar".into(),
            size: 10,
        };
        manifest.assets.storage_template = Some(smolvm_pack::format::AssetEntry {
            path: "storage-template.ext4".into(),
            size: 8,
        });
        manifest.checkpoint = Some(checkpoint.clone());

        let out = tempfile::tempdir().unwrap();
        let sidecar = out.path().join("checkpoint.smolmachine");
        let collector =
            smolvm_pack::assets::AssetCollector::new(staging.path().to_path_buf()).unwrap();
        Packer::new(manifest.clone())
            .with_asset_collector(collector)
            .pack_artifact(&sidecar)
            .unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&sidecar).unwrap();

        // When the host already has the pinned rootfs, skip agent-rootfs.tar,
        // runtime libs, and storage template while still extracting checkpoint
        // state and disks.
        let (skip_with_rootfs, required_with_rootfs) =
            restore_extract_filter_with_rootfs(&manifest, &checkpoint, false, &[], true);
        let dest_skip = out.path().join("dest-skip");
        smolvm_pack::extract::extract_verified_checkpoint_sidecar(
            &sidecar,
            &dest_skip,
            &footer,
            &skip_with_rootfs,
            &required_with_rootfs,
        )
        .unwrap();
        assert!(dest_skip.join("checkpoint/checkpoint.bin").is_file());
        assert!(dest_skip.join("checkpoint/memory.bin").is_file());
        assert!(dest_skip.join("checkpoint/disks/storage/0").is_file());
        assert!(dest_skip.join("checkpoint/disks/overlay/0").is_file());
        assert!(!dest_skip.join("agent-rootfs.tar").exists());
        assert!(!dest_skip.join("agent-rootfs").exists());
        assert!(!dest_skip.join("lib/libkrun.dylib").exists());
        assert!(!dest_skip.join("storage-template.ext4").exists());

        // When the host lacks the pinned rootfs (or the checkpoint is legacy),
        // extract agent-rootfs.tar as a file (without unpacking agent-rootfs/)
        // while still skipping runtime libs and storage template.
        let (skip_need_rootfs, required_need_rootfs) =
            restore_extract_filter_with_rootfs(&manifest, &checkpoint, false, &[], false);
        let dest_need = out.path().join("dest-need");
        smolvm_pack::extract::extract_verified_checkpoint_sidecar(
            &sidecar,
            &dest_need,
            &footer,
            &skip_need_rootfs,
            &required_need_rootfs,
        )
        .unwrap();
        assert!(dest_need.join("agent-rootfs.tar").is_file());
        assert!(!dest_need.join("agent-rootfs").exists());
        assert!(!dest_need.join("lib/libkrun.dylib").exists());
        assert!(!dest_need.join("storage-template.ext4").exists());
    }

    fn installable_checkpoint() -> (tempfile::TempDir, PortableCheckpointManifest) {
        let extracted = tempfile::tempdir().unwrap();
        let source = extracted.path().join(ASSET_DIR);
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("checkpoint.bin"), b"state").unwrap();
        std::fs::write(source.join("memory.bin"), b"memory").unwrap();
        std::fs::write(source.join("manifest.bin"), b"layout").unwrap();
        for role in ["storage", "overlay"] {
            let disk_dir = source.join("disks").join(role);
            std::fs::create_dir_all(&disk_dir).unwrap();
            std::fs::write(disk_dir.join("0"), format!("{role}-disk")).unwrap();
        }
        let disk = |role: &str, target: &str| CheckpointDisk {
            role: role.to_string(),
            files: vec![CheckpointDiskFile {
                asset: CheckpointAsset {
                    path: format!("checkpoint/disks/{role}/0"),
                    size: std::fs::metadata(source.join("disks").join(role).join("0"))
                        .unwrap()
                        .len(),
                    sha256: String::new(),
                },
                target: target.to_string(),
                format: "raw".to_string(),
            }],
        };
        let metadata = PortableCheckpointManifest {
            memory_kept_beside: false,
            volumes: Vec::new(),
            host_mounts: Vec::new(),
            remote_volumes: Vec::new(),
            version: FORMAT_VERSION,
            runtime_abi: RUNTIME_ABI.to_string(),
            host_platform: crate::platform::Platform::current()
                .host_oci_platform()
                .to_string(),
            cpu_contract: checkpoint_cpu_contract().unwrap(),
            cpus: 2,
            memory_mib: 512,
            gpu_window_mib: None,
            storage_gib: None,
            overlay_gib: None,
            disk_durability: None,
            device_profile: DEVICE_PROFILE.to_string(),
            state: describe_asset(&source.join("checkpoint.bin"), "checkpoint/checkpoint.bin")
                .unwrap(),
            memory: describe_sparse_asset(&source.join("memory.bin"), "checkpoint/memory.bin")
                .unwrap(),
            layout: describe_asset(&source.join("manifest.bin"), "checkpoint/manifest.bin")
                .unwrap(),
            disks: vec![
                disk("storage", "storage.raw"),
                disk("overlay", "overlay.raw"),
            ],
            workload: None,
            network: Some(CheckpointNetwork::default()),
            packed_layers: None,
            host_image: None,
            lineage: None,
            payload: Default::default(),
            history: Vec::new(),
            base: None,
            credential_ca: None,
            clock: None,
            guest_cpu_features: None,
            cache_disk: None,
            agent_rootfs_digest: None,
            nested_virt: false,
            settings: Default::default(),
        };
        (extracted, metadata)
    }

    #[test]
    fn install_verifies_and_consumes_checkpoint() {
        let (extracted, metadata) = installable_checkpoint();
        let source = extracted.path().join(ASSET_DIR);
        let machine = tempfile::tempdir().unwrap();
        install(extracted.path(), machine.path(), &metadata, None).unwrap();
        assert!(metadata.memory.sha256.is_empty());
        assert!(pending_dir(machine.path()).is_some());
        assert_eq!(
            std::fs::read(machine.path().join("storage.raw")).unwrap(),
            b"storage-disk"
        );
        assert_eq!(
            std::fs::read(machine.path().join("overlay.raw")).unwrap(),
            b"overlay-disk"
        );
        assert!(machine.path().join("storage.formatted").is_file());
        assert!(machine.path().join("overlay.formatted").is_file());
        // A base this host cannot share stays a private writable copy: no
        // copy-on-write layer, and never an alias of the extraction cache.
        #[cfg(target_os = "linux")]
        let shared = crate::process::vm_uid_drop_active();
        #[cfg(not(target_os = "linux"))]
        let shared = false;
        if !shared {
            assert!(!machine.path().join("storage.qcow2").exists());
            assert!(!machine
                .path()
                .join(".smolcheckpoint-storage-base.raw")
                .exists());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !shared {
                assert_ne!(
                    std::fs::metadata(source.join("disks/storage/0"))
                        .unwrap()
                        .ino(),
                    std::fs::metadata(machine.path().join("storage.raw"))
                        .unwrap()
                        .ino()
                );
            }
            assert_ne!(
                std::fs::metadata(source.join("memory.bin")).unwrap().ino(),
                std::fs::metadata(machine.path().join(INSTALLED_DIR).join("memory.bin"))
                    .unwrap()
                    .ino()
            );
        }
        std::fs::write(
            machine.path().join(INSTALLED_DIR).join("memory.bin"),
            b"private",
        )
        .unwrap();
        assert_eq!(std::fs::read(source.join("memory.bin")).unwrap(), b"memory");
        consume(machine.path()).unwrap();
        assert!(pending_dir(machine.path()).is_none());
        assert_eq!(
            machine.path().join(RETAINED_MEMORY_BACKING).exists(),
            cfg!(target_os = "macos")
        );
        assert_eq!(
            std::fs::read(machine.path().join("storage.raw")).unwrap(),
            b"storage-disk"
        );

        let mut remote = metadata.clone();
        let mut source_record = VmRecord::new(
            "remote-source".into(),
            2,
            512,
            Vec::new(),
            Vec::new(),
            false,
        );
        source_record.image = Some("alpine:3.20".into());
        remote.workload = checkpoint_workload(&source_record.name, &source_record);
        let manifest = PackManifest::new(
            "vm://remote-source".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        remote.lineage = Some(smolvm_pack::format::CheckpointLineage {
            id: "0123456789abcdef0123456789abcdef".into(),
            parent: None,
            machine: "remote-source".into(),
            created_at: "2026-09-22T00:00:00Z".into(),
        });
        remote.network = Some(CheckpointNetwork {
            enabled: true,
            backend: Some("virtio-net".into()),
            guest_subnet: Some("10.200.0.0/30".into()),
            dns_options: vec!["timeout:1".into(), "use-vc".into()],
            ..Default::default()
        });
        let restored = restored_record("local-restore", &manifest, &remote).unwrap();
        // The restored guest still has its captured address, so the host side
        // must come back on the same subnet.
        assert_eq!(restored.guest_subnet.as_deref(), Some("10.200.0.0/30"));
        // It also keeps the resolv.conf it wrote at boot, and later cold boots
        // write the same options from the record.
        assert_eq!(restored.dns_options, ["timeout:1", "use-vc"]);
        // The artifact is untrusted: an option `--dns-option` would refuse is
        // refused on restore too.
        remote.network.as_mut().unwrap().dns_options = vec!["options rotate".into()];
        assert!(restored_record("local-restore", &manifest, &remote).is_err());
        // The restored machine continues the checkpoint's history.
        assert_eq!(
            restored.checkpoint_head.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            restored.fork_overlay_owner.as_deref(),
            Some("remote-source")
        );
        assert_eq!(restored.vm_uid_owner(), Some("local-restore"));
        let roundtrip: VmRecord =
            serde_json::from_str(&serde_json::to_string(&restored).unwrap()).unwrap();
        assert_eq!(roundtrip.vm_uid_owner(), Some("local-restore"));

        let mut oversized = metadata.clone();
        oversized.memory.size =
            u64::from(oversized.memory_mib) * 1024 * 1024 + 2 * 1024 * 1024 * 1024 + 1;
        assert!(validate_compatibility(&oversized).is_err());

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            validate_compatibility(&metadata).expect("capturing host satisfies its CPU contract");
            match cpu_vendor().unwrap().as_deref() {
                Some("GenuineIntel") => assert_eq!(
                    metadata.cpu_contract,
                    CheckpointCpuContract::LinuxKvmIntelPortableV1
                ),
                _ => assert_eq!(
                    metadata.cpu_contract,
                    CheckpointCpuContract::ExactV1 {
                        fingerprint: cpu_fingerprint().unwrap(),
                    }
                ),
            }
        }

        let mut exact_mismatch = metadata.clone();
        exact_mismatch.cpu_contract = CheckpointCpuContract::ExactV1 {
            fingerprint: "different-host".to_string(),
        };
        assert!(validate_compatibility(&exact_mismatch).is_err());

        let mut incompatible = metadata;
        incompatible.runtime_abi.push_str("-other");
        assert!(validate_compatibility(&incompatible).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_installed_checkpoint_restores_with_the_window_its_guest_booted_with() {
        if crate::agent::virtiofs::legacy_packed_layers_dax_window() == 0 {
            return;
        }
        let (extracted, mut metadata) = installable_checkpoint();
        metadata.device_profile = DEVICE_PROFILE_PACKED_LAYERS.to_string();
        let mut installed_window = |dax_window_bytes: Option<u64>| {
            metadata.packed_layers = Some(CheckpointPackedLayers {
                artifact_sha256: "ab".repeat(32),
                footer_checksum: 7,
                registry_ref: None,
                dax_window_bytes,
            });
            let machine = tempfile::tempdir().unwrap();
            install_with(
                extracted.path(),
                machine.path(),
                &metadata,
                true,
                None,
                None,
            )
            .unwrap();
            let pending = pending_dir(machine.path()).unwrap();
            crate::agent::virtiofs::packed_layers_window_for_launch(Some(&pending))
        };
        // A guest that booted in the small window restores into it.
        assert_eq!(
            installed_window(Some(crate::agent::virtiofs::PACKED_LAYERS_DAX_WINDOW)),
            crate::agent::virtiofs::PACKED_LAYERS_DAX_WINDOW
        );
        // A checkpoint taken before windows were recorded gets the legacy window.
        assert_eq!(
            installed_window(None),
            crate::agent::virtiofs::LEGACY_PACKED_LAYERS_DAX_WINDOW
        );
        // So does one recording a window libkrun cannot map.
        assert_eq!(
            installed_window(Some(12345)),
            crate::agent::virtiofs::LEGACY_PACKED_LAYERS_DAX_WINDOW
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_private_metadata_does_not_share_ownership_with_cache_or_siblings() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("checkpoint.bin");
        std::fs::write(&source, b"device state").unwrap();
        let asset = describe_asset(&source, "checkpoint/checkpoint.bin").unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        copy_verified(&source, &first, &asset, false).unwrap();
        copy_verified(&source, &second, &asset, false).unwrap();
        assert_ne!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&first).unwrap().ino()
        );
        assert_ne!(
            std::fs::metadata(&first).unwrap().ino(),
            std::fs::metadata(&second).unwrap().ino()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writable_checkpoint_copy_never_changes_shared_backings() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let link = dir.path().join("link");
        let top = dir.path().join("top");
        std::fs::write(&base, b"original").unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::hard_link(&base, &link).unwrap();
        assert!(writable_checkpoint_copy(&link).is_err());
        std::fs::copy(&base, &top).unwrap();
        writable_checkpoint_copy(&top).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&top), 0o600);
        assert_eq!(mode(&base), 0o444);
        std::fs::write(&top, b"changed").unwrap();
        assert_eq!(std::fs::read(&base).unwrap(), b"original");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_disk_backings_have_independent_ownership() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("backing.raw");
        let file = std::fs::File::create(&source).unwrap();
        file.set_len(1024 * 1024).unwrap();
        // Writable or untrusted input is never eligible for immutable sharing.
        file.set_permissions(std::fs::Permissions::from_mode(0o666))
            .unwrap();
        let asset = describe_sparse_asset(&source, "checkpoint/disks/storage/1").unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        link_or_copy_verified_sparse(&source, &first, &asset).unwrap();
        link_or_copy_verified_sparse(&source, &second, &asset).unwrap();
        assert_ne!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&first).unwrap().ino()
        );
        assert_ne!(
            std::fs::metadata(&first).unwrap().ino(),
            std::fs::metadata(&second).unwrap().ino()
        );
        std::fs::write(&first, b"private change").unwrap();
        assert_eq!(std::fs::metadata(&source).unwrap().len(), asset.size);
        assert_eq!(std::fs::metadata(&second).unwrap().len(), asset.size);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_directory_is_private_and_does_not_follow_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("restore");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alias = root.path().join("alias");
        symlink(&directory, &alias).unwrap();
        assert!(protect_restore_directory(&alias).is_err());
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o755
        );
        protect_restore_directory(&directory).unwrap();
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to exercise retained VMM ownership"]
    fn retained_backing_promotion_preserves_source_and_reuses_cache_inode() {
        use std::os::unix::fs::MetadataExt;
        assert!(crate::process::vm_uid_drop_active());
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        let live = root.path().join("live.raw");
        let source = cache.join("disk");
        std::fs::write(&live, b"immutable snapshot").unwrap();
        crate::process::chown_tree(&live, 2_000_000, 2_000_000).unwrap();
        std::fs::hard_link(&live, &source).unwrap();
        let abandoned = cache.join(".checkpoint-disk-abandoned");
        std::fs::create_dir(&abandoned).unwrap();
        std::fs::set_permissions(
            &abandoned,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        std::fs::write(abandoned.join("disk"), b"incomplete").unwrap();
        let asset = CheckpointAsset {
            path: "disk".into(),
            size: 18,
            sha256: String::new(),
        };
        let before = std::fs::metadata(&live).unwrap();
        assert!(
            promote_retained_backing_locked(&cache, &source, &asset, |s, d| copy_verified_sparse(
                s, d, &asset
            ))
            .unwrap()
        );
        let promoted = std::fs::metadata(&source).unwrap();
        assert!(!abandoned.exists());
        assert_ne!(promoted.ino(), before.ino());
        assert_eq!(promoted.uid(), 0);
        assert_eq!(promoted.mode() & 0o777, 0o444);
        let after = std::fs::metadata(&live).unwrap();
        assert_eq!(
            (after.ino(), after.uid(), after.mode()),
            (before.ino(), before.uid(), before.mode())
        );
        assert_eq!(
            std::fs::read(&source).unwrap(),
            std::fs::read(&live).unwrap()
        );
        assert!(
            !promote_retained_backing_locked(&cache, &source, &asset, |_, _| panic!(
                "second restore must not copy"
            ))
            .unwrap()
        );
        let child = root.path().join("child.raw");
        assert!(share_service_owned_backing(&source, &child, &asset).unwrap());
        std::fs::remove_file(&source).unwrap();
        assert_eq!(std::fs::read(&child).unwrap(), b"immutable snapshot");
        std::fs::write(&live, b"source-owned data!").unwrap();
        assert_eq!(std::fs::read(&child).unwrap(), b"immutable snapshot");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to exercise retained VMM ownership"]
    fn retained_backing_promotion_refuses_changed_source_and_cleans_partial_copy() {
        use std::os::unix::fs::MetadataExt;
        assert!(crate::process::vm_uid_drop_active());
        for changed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let source = root.path().join("disk");
            std::fs::write(&source, b"before").unwrap();
            crate::process::chown_tree(&source, 2_000_000, 2_000_000).unwrap();
            let before = std::fs::metadata(&source).unwrap().ino();
            let asset = CheckpointAsset {
                path: "disk".into(),
                size: 6,
                sha256: String::new(),
            };
            let result = promote_retained_backing_locked(root.path(), &source, &asset, |s, d| {
                copy_verified_sparse(s, d, &asset)?;
                if changed {
                    std::fs::write(s, b"after!")?;
                    Ok(())
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into())
                }
            });
            assert!(result.is_err());
            assert_eq!(std::fs::metadata(&source).unwrap().ino(), before);
            assert_eq!(std::fs::metadata(&source).unwrap().uid(), 2_000_000);
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to exercise isolated VMM ownership"]
    fn shared_backings_remain_readonly_across_uid_changes_and_cache_eviction() {
        use std::os::unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        };
        assert!(crate::process::vm_uid_drop_active());
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
        let cache = root.path().join("cache");
        let unrelated = root.path().join("ordinary-readonly-file");
        std::fs::write(&unrelated, b"ordinary file").unwrap();
        std::fs::set_permissions(&unrelated, std::fs::Permissions::from_mode(0o444)).unwrap();
        crate::process::chown_tree(&unrelated, 2_000_000, 2_000_000).unwrap();
        assert_eq!(std::fs::metadata(&unrelated).unwrap().uid(), 2_000_000);
        std::fs::create_dir(&cache).unwrap();
        let source = cache.join("disk");
        std::fs::write(&source, b"immutable disk").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
        let asset = describe_sparse_asset(&source, "checkpoint/disks/storage/1").unwrap();
        for uid in [2_000_000, 2_000_001] {
            let vm = root.path().join(uid.to_string());
            std::fs::create_dir(&vm).unwrap();
            std::fs::set_permissions(&vm, std::fs::Permissions::from_mode(0o755)).unwrap();
            protect_restore_directory(&vm).unwrap();
            assert!(share_service_owned_backing(&source, &vm.join("disk"), &asset).unwrap());
            // The VM is not launched yet: even its future UID must not read
            // the checkpoint until ownership is deliberately transferred.
            assert!(!std::process::Command::new("/bin/cat")
                .arg(vm.join("disk"))
                .uid(uid)
                .gid(uid)
                .output()
                .unwrap()
                .status
                .success());
            crate::process::chown_tree(&vm, uid, uid).unwrap();
        }
        let first = root.path().join("2000000/disk");
        let second = root.path().join("2000001/disk");
        assert_eq!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&first).unwrap().ino()
        );
        assert_eq!(std::fs::metadata(&first).unwrap().uid(), 0);
        assert_eq!(std::fs::metadata(&cache).unwrap().mode() & 0o777, 0o700);
        let owner_read = std::process::Command::new("/bin/cat")
            .arg(&first)
            .uid(2_000_000)
            .gid(2_000_000)
            .output()
            .unwrap();
        assert!(owner_read.status.success());
        assert_eq!(owner_read.stdout, b"immutable disk");
        assert!(!std::process::Command::new("/bin/chmod")
            .args(["600"])
            .arg(&first)
            .uid(2_000_000)
            .gid(2_000_000)
            .output()
            .unwrap()
            .status
            .success());
        assert!(!std::process::Command::new("/bin/sh")
            .args(["-c", "printf bad > \"$1\"", "--"])
            .arg(&first)
            .uid(2_000_000)
            .gid(2_000_000)
            .output()
            .unwrap()
            .status
            .success());
        assert!(!std::process::Command::new("/bin/cat")
            .arg(&second)
            .uid(2_000_000)
            .gid(2_000_000)
            .output()
            .unwrap()
            .status
            .success());
        std::fs::remove_file(source).unwrap();
        std::fs::remove_file(second).unwrap();
        crate::process::chown_tree(first.parent().unwrap(), 2_000_000, 2_000_000).unwrap();
        assert_eq!(std::fs::metadata(&first).unwrap().uid(), 0);
        assert_eq!(std::fs::read(first).unwrap(), b"immutable disk");
    }

    #[test]
    fn immutable_checkpoint_payload_requires_digest() {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"state").unwrap();
        let destination_dir = tempfile::tempdir().unwrap();
        let destination = destination_dir.path().join("state-copy");
        let asset = CheckpointAsset {
            path: "checkpoint/checkpoint.bin".to_string(),
            size: 5,
            sha256: String::new(),
        };

        let error = copy_verified(source.path(), &destination, &asset, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("missing its SHA-256 digest"), "{error}");
    }

    #[test]
    fn checkpoint_transport_pack_is_removed_after_install() {
        let machine = tempfile::tempdir().unwrap();
        let pack = machine.path().join("pack");
        std::fs::create_dir(&pack).unwrap();
        std::fs::write(pack.join(".smolvm-extracted"), b"").unwrap();
        std::fs::write(pack.join("transport-only"), b"payload").unwrap();

        discard_transport_pack(machine.path()).unwrap();

        assert!(!pack.exists());
    }

    #[cfg(unix)]
    #[test]
    fn qcow2_backing_staging_never_aliases_the_live_header() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let qcow_staged = dir.path().join("qcow-staged");
        let raw_staged = dir.path().join("raw-staged");
        std::fs::write(&source, b"disk-layer").unwrap();

        stage_checkpoint_disk_layer(
            &source,
            &source,
            &crate::disk_grants::Admitted::unchecked(),
            &qcow_staged,
            1,
            "qcow2",
        )
        .unwrap();
        assert_ne!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&qcow_staged).unwrap().ino()
        );

        stage_checkpoint_disk_layer(
            &source,
            &source,
            &crate::disk_grants::Admitted::unchecked(),
            &raw_staged,
            1,
            "raw",
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&source).unwrap().ino(),
            std::fs::metadata(&raw_staged).unwrap().ino()
        );
    }

    /// Create a 64 MiB qcow2 image at `path` over `backing`.
    #[cfg(target_os = "linux")]
    fn create_qcow2(path: &Path, backing: &str, format: &str) {
        use imago::FormatCreateBuilder;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        let file = ImagoFile::try_from(file).unwrap();
        let builder = Qcow2::<ImagoFile>::create_builder(file)
            .size(64 * 1024 * 1024)
            .backing(backing.to_string(), format.to_string());
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(builder.create())
            .unwrap();
    }

    /// A storage chain like a restored machine's: a writable qcow2 top over
    /// the checkpoint's former top over its raw base, and a raw overlay.
    #[cfg(target_os = "linux")]
    fn restored_disk_chain(vm: &Path) -> Vec<u8> {
        let create = create_qcow2;
        std::fs::create_dir_all(vm).unwrap();
        let base = vm.join(".smolcheckpoint-storage-1.raw");
        let file = std::fs::File::create(&base).unwrap();
        file.set_len(64 * 1024 * 1024).unwrap();
        std::fs::write(vm.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        let layer = vm.join(".smolcheckpoint-storage-layer2.qcow2");
        create(&layer, ".smolcheckpoint-storage-1.raw", "raw");
        // Data past the header the archive must carry unchanged.
        let mut bytes = std::fs::read(&layer).unwrap();
        bytes.extend((0..200_000_u32).map(|i| (i % 251) as u8));
        std::fs::write(&layer, &bytes).unwrap();
        create(
            &vm.join("storage.qcow2"),
            ".smolcheckpoint-storage-layer2.qcow2",
            "qcow2",
        );
        bytes
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pause_packs_sparse_raw_tops_from_the_admitted_files() {
        use std::os::unix::fs::FileExt;

        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        let staging = dir.path().join("staging");
        let checkpoint = staging.join("checkpoint");
        let end = 4 << 20;
        for role in ["storage", "overlay"] {
            let file = std::fs::File::create(vm.join(format!("{role}.raw"))).unwrap();
            file.write_all_at(role.as_bytes(), 0).unwrap();
            file.write_all_at(b"tail", end).unwrap();
        }
        let (disks, deferred) =
            stage_disk_chains_with_links(&vm, &checkpoint, None, None, None, true, false).unwrap();
        assert_eq!(disks.len(), 2);
        assert_eq!(deferred.0.len(), 2);
        for disk in &disks {
            assert!(!staging.join(&disk.files[0].asset.path).exists());
            // A replacement at the original path must never enter the archive.
            let path = vm.join(&disk.files[0].target);
            std::fs::remove_file(&path).unwrap();
            std::fs::write(path, b"replacement").unwrap();
        }
        let mut collector = AssetCollector::new(staging).unwrap();
        deferred.pack_from_source(&mut collector).unwrap();
        let archive = dir.path().join("assets.tar.zst");
        collector.compress(&archive, false).unwrap();
        let out = dir.path().join("out");
        smolvm_pack::assets::decompress_assets_from_file(&archive, &out).unwrap();
        for disk in disks {
            let bytes = std::fs::read(out.join(&disk.files[0].asset.path)).unwrap();
            assert_eq!(&bytes[..7], disk.role.as_bytes());
            assert!(bytes[7..end as usize].iter().all(|b| *b == 0));
            assert_eq!(&bytes[end as usize..], b"tail");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn backing_layers_are_packed_from_the_source_with_their_names_patched() {
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        let live = restored_disk_chain(&vm);
        let layer = vm.join(".smolcheckpoint-storage-layer2.qcow2");
        let staging = dir.path().join("staging");
        let (disks, deferred) = stage_disk_chains(&vm, &staging.join("checkpoint"), None).unwrap();
        let storage = &disks[0].files;
        assert_eq!(
            storage
                .iter()
                .map(|f| f.format.as_str())
                .collect::<Vec<_>>(),
            ["qcow2", "qcow2", "raw"]
        );
        assert_eq!(deferred.0.len(), 1, "the qcow2 backing was not deferred");
        // Only the writable top is copied while the source is paused.
        let staged = staging.join("checkpoint/disks/storage");
        assert!(!staged.join("1").exists());
        assert_eq!(
            inspect_qcow2(&staged.join("0")).unwrap().0.as_deref(),
            Some(storage[1].target.as_str())
        );

        let mut collector = AssetCollector::new(staging.clone()).unwrap();
        deferred.pack_from_source(&mut collector).unwrap();
        let archive = dir.path().join("assets.tar.zst");
        collector.compress(&archive, false).unwrap();
        assert_eq!(
            std::fs::read(&layer).unwrap(),
            live,
            "the live layer changed"
        );

        let out = dir.path().join("out");
        smolvm_pack::assets::decompress_assets_from_file(&archive, &out).unwrap();
        let packed = out.join("checkpoint/disks/storage/1");
        assert_eq!(
            inspect_qcow2(&packed).unwrap(),
            (Some(storage[2].target.clone()), Some("raw".to_string()))
        );
        // Exactly what the earlier copy-then-rewrite staging produced.
        let expected = dir.path().join("expected");
        std::fs::write(&expected, &live).unwrap();
        rewrite_qcow2_backing(&expected, &storage[2].target).unwrap();
        assert_eq!(
            std::fs::read(&packed).unwrap(),
            std::fs::read(&expected).unwrap()
        );
        assert_eq!(storage[1].asset.size, live.len() as u64);
    }

    /// Stage `vm`'s disks as a capture (`pins` empty) or a pause would, with
    /// walks enforced against `grants` as under the uid drop.
    #[cfg(target_os = "linux")]
    fn stage_enforced(
        vm: &Path,
        checkpoint: &Path,
        grants: &Path,
        pins: Option<&mut LayerPins>,
    ) -> Result<Vec<CheckpointDisk>> {
        crate::disk_grants::enforce_on_this_thread(Some(grants.to_path_buf()));
        let staged = stage_disk_chains(vm, checkpoint, pins).map(|(disks, _)| disks);
        crate::disk_grants::enforce_on_this_thread(None);
        staged
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_capture_or_pause_refuses_a_backing_root_did_not_attach() {
        let passwd = Path::new("/etc/passwd");
        if unsafe { libc::geteuid() } == 0 || !passwd.is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let grants = dir.path().join("grants");
        let vm = dir.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        std::fs::write(vm.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        // The VMM names a root-owned host file as its storage's backing.
        create_qcow2(&vm.join("storage.qcow2"), "/etc/passwd", "raw");

        let checkpoint = dir.path().join("capture/checkpoint");
        let error = stage_enforced(&vm, &checkpoint, &grants, None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("did not attach"), "{error}");
        assert!(!checkpoint.join("disks/storage/1").exists());

        // A pause would pin it beside the machine and install it on resume.
        let mut pins = LayerPins::new(&vm).unwrap();
        let checkpoint = dir.path().join("pause/checkpoint");
        let error = stage_enforced(&vm, &checkpoint, &grants, Some(&mut pins))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("did not attach"), "{error}");
        assert!(pins.layers.is_empty());
        let pinned = std::fs::read_dir(paused_layers_dir(&vm).unwrap())
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(pinned, 0, "a refused backing was pinned");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_capture_refuses_a_disk_its_machine_swapped_for_a_link() {
        let passwd = Path::new("/etc/passwd");
        if unsafe { libc::geteuid() } == 0 || !passwd.is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        restored_disk_chain(&vm);
        let overlay = vm.join(crate::storage::OVERLAY_DISK_FILENAME);
        std::fs::remove_file(&overlay).unwrap();
        std::os::unix::fs::symlink(passwd, &overlay).unwrap();
        let checkpoint = dir.path().join("staging/checkpoint");
        let error = stage_enforced(&vm, &checkpoint, &dir.path().join("grants"), None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("symbolic link"), "{error}");
        assert!(!checkpoint.join("disks/overlay/0").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_chain_its_machine_owns_is_captured_under_enforcement() {
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        restored_disk_chain(&vm);
        let checkpoint = dir.path().join("staging/checkpoint");
        let disks = stage_enforced(&vm, &checkpoint, &dir.path().join("grants"), None).unwrap();
        assert_eq!(disks[0].files.len(), 3);
        assert!(checkpoint.join("disks/storage/0").is_file());
        assert!(checkpoint.join("disks/overlay/0").is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_pause_pins_the_layers_another_machine_owns_instead_of_packing_them() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        // A golden's chain, and a fork whose own top is backed by it.
        let golden = dir.path().join("golden");
        let live = restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        std::fs::write(fork.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );

        // Owned by the golden's VMM, not the service alone.
        for entry in std::fs::read_dir(&golden).unwrap() {
            use std::os::unix::fs::PermissionsExt;
            let path = entry.unwrap().path();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        }
        let captured = disk_chain_identity(&fork).unwrap();

        let checkpoint = dir.path().join("staging/checkpoint");
        let mut pins = LayerPins::new(&fork).unwrap();
        let (disks, deferred) = stage_disk_chains(&fork, &checkpoint, Some(&mut pins)).unwrap();
        // Pinning, by this pause or another fork's, leaves the fork's disks as
        // captured, so resume still keeps them.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::hard_link(golden.join("storage.qcow2"), dir.path().join("other-pin")).unwrap();
        assert_eq!(disk_chain_identity(&fork).unwrap(), captured);
        let storage = &disks[0].files;
        assert_eq!(storage.len(), 4, "the manifest still lists the whole chain");
        assert!(deferred.0.is_empty(), "a pinned layer was also deferred");
        // The fork's own top and its overlay are staged; the golden's are not.
        assert!(checkpoint.join("disks/storage/0").is_file());
        assert!(checkpoint.join("disks/overlay/0").is_file());
        for index in 1..4 {
            assert!(!checkpoint.join(format!("disks/storage/{index}")).exists());
        }
        assert_eq!(
            pins.layers
                .iter()
                .map(|layer| layer.archive_path.as_str())
                .collect::<Vec<_>>(),
            [
                "checkpoint/disks/storage/1",
                "checkpoint/disks/storage/2",
                "checkpoint/disks/storage/3"
            ]
        );
        let artifact = fork.join("pause-1.smolcheckpoint");
        pins.commit(&artifact).unwrap();

        // The golden can go: its pinned layers stay.
        std::fs::remove_dir_all(&golden).unwrap();
        let layers = paused_layers(&fork, &artifact).unwrap();
        assert_eq!(layers, pins.layers);
        assert!(paused_layers(&fork, &fork.join("pause-2.smolcheckpoint"))
            .unwrap()
            .is_empty());

        // Installing one puts it where extraction would have, patched as
        // packing would have.
        let extracted = dir.path().join("extracted");
        for layer in &layers {
            install_pinned_layer(&fork, layer, &extracted).unwrap();
        }
        let installed = extracted.join("checkpoint/disks/storage/2");
        assert_eq!(
            inspect_qcow2(&installed).unwrap(),
            (Some(storage[3].target.clone()), Some("raw".to_string()))
        );
        let expected = dir.path().join("expected");
        std::fs::write(&expected, &live).unwrap();
        rewrite_qcow2_backing(&expected, &storage[3].target).unwrap();
        assert_eq!(
            std::fs::read(&installed).unwrap(),
            std::fs::read(&expected).unwrap()
        );
        // A raw base is installed as the pinned inode itself.
        let pin = paused_layers_dir(&fork).unwrap().join(&layers[2].pin);
        assert_eq!(
            std::fs::metadata(extracted.join("checkpoint/disks/storage/3"))
                .unwrap()
                .ino(),
            std::fs::metadata(&pin).unwrap().ino()
        );

        // A pin that is not the recorded layer is refused.
        std::fs::remove_file(&pin).unwrap();
        std::fs::write(&pin, b"other").unwrap();
        assert!(install_pinned_layer(&fork, &layers[2], &dir.path().join("again")).is_err());

        remove_paused_layers(&fork).unwrap();
        assert!(!paused_layers_dir(&fork).unwrap().exists());
    }

    /// smolvm#2477: a branch's pinned layer that is read-only (a golden's
    /// immutable base) still installs. The copy used to keep the pin's 0400
    /// mode, the backing rewrite then failed with EACCES, and a paused branch
    /// on a host without reflinks could only be deleted.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_only_pinned_layer_installs_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        let live = restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        std::fs::write(fork.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );
        for entry in std::fs::read_dir(&golden).unwrap() {
            let path = entry.unwrap().path();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let checkpoint = dir.path().join("staging/checkpoint");
        let mut pins = LayerPins::new(&fork).unwrap();
        let (disks, _) = stage_disk_chains(&fork, &checkpoint, Some(&mut pins)).unwrap();
        let artifact = fork.join("pause-1.smolcheckpoint");
        pins.commit(&artifact).unwrap();

        let extracted = dir.path().join("extracted");
        for layer in &paused_layers(&fork, &artifact).unwrap() {
            install_pinned_layer(&fork, layer, &extracted).unwrap();
        }
        let installed = extracted.join("checkpoint/disks/storage/2");
        let expected = dir.path().join("expected");
        std::fs::write(&expected, &live).unwrap();
        rewrite_qcow2_backing(&expected, &disks[0].files[3].target).unwrap();
        assert_eq!(
            std::fs::read(&installed).unwrap(),
            std::fs::read(&expected).unwrap()
        );
        assert_eq!(
            std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
            0o400,
            "the installed backing keeps the pin's mode"
        );
    }

    /// smolvm#2477: the record that lets resume keep a paused machine's own
    /// disks is private whatever the umask. Created plainly, it was
    /// group-writable under umask 002, resume refused to trust it, and every
    /// resume took the path that installs the checkpoint's disks.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_paused_disks_record_is_private_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );
        let captured = disk_chain_identity(&fork).unwrap();
        let artifact = fork.join("pause-1.smolcheckpoint");
        record_paused_disks(&fork, &artifact, Some(&captured));
        let marker = paused_disks_marker(&fork).unwrap();
        assert_eq!(
            std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        remove_paused_disks_marker(&fork).unwrap();
    }

    /// An off-host export links its inputs while the machine is locked and
    /// builds from the links after: a resume that then deletes the pause
    /// artifact and drops the pins leaves the export everything it needs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_paused_export_keeps_its_inputs_when_a_resume_removes_them() {
        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        let live = restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        std::fs::write(fork.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );
        let checkpoint = dir.path().join("staging/checkpoint");
        let mut pins = LayerPins::new(&fork).unwrap();
        let (disks, _) = stage_disk_chains(&fork, &checkpoint, Some(&mut pins)).unwrap();
        let artifact = fork.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"saved execution").unwrap();
        pins.commit(&artifact).unwrap();

        let PausedExport::Build(build) = prepare_paused_export(&fork, &artifact).unwrap() else {
            panic!("a pause with pinned layers needs a build");
        };
        // What a resume does once the locks are free.
        std::fs::remove_file(&artifact).unwrap();
        remove_paused_layers(&fork).unwrap();
        std::fs::remove_dir_all(&golden).unwrap();

        assert_eq!(std::fs::read(&build.artifact).unwrap(), b"saved execution");
        let extracted = dir.path().join("extracted");
        for layer in &build.layers {
            install_pinned_layer_from(&build.pins, layer, &extracted).unwrap();
        }
        let installed = extracted.join("checkpoint/disks/storage/2");
        let expected = dir.path().join("expected");
        std::fs::write(&expected, &live).unwrap();
        rewrite_qcow2_backing(&expected, &disks[0].files[3].target).unwrap();
        assert_eq!(
            std::fs::read(&installed).unwrap(),
            std::fs::read(&expected).unwrap()
        );
    }

    /// What an export links is out of reach of the machine's own data
    /// directory, which every launch chowns to the machine's uid: a resume that
    /// launches while the export builds must not take over the golden's layers.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_paused_export_links_nothing_inside_the_machines_data_directory() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        std::fs::write(fork.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );
        let mut pins = LayerPins::new(&fork).unwrap();
        let (_, _deferred) = stage_disk_chains(
            &fork,
            &dir.path().join("staging/checkpoint"),
            Some(&mut pins),
        )
        .unwrap();
        let artifact = fork.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"saved execution").unwrap();
        pins.commit(&artifact).unwrap();

        let PausedExport::Build(build) = prepare_paused_export(&fork, &artifact).unwrap() else {
            panic!("a pause with pinned layers needs a build");
        };
        assert!(!build.work.path().starts_with(&fork));
        assert_eq!(paused_export_owner(build.work.path()), Some("fork"));
        let mut linked: Vec<(u64, u64)> = std::fs::read_dir(&build.pins)
            .unwrap()
            .map(|entry| {
                let meta = entry.unwrap().metadata().unwrap();
                (meta.dev(), meta.ino())
            })
            .collect();
        assert!(!linked.is_empty());
        let meta = std::fs::metadata(&build.artifact).unwrap();
        linked.push((meta.dev(), meta.ino()));
        fn walk(dir: &Path, found: &mut Vec<(u64, u64, PathBuf)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let meta = entry.metadata().unwrap();
                if meta.is_dir() {
                    walk(&entry.path(), found);
                } else {
                    found.push((meta.dev(), meta.ino(), entry.path()));
                }
            }
        }
        let mut inside = Vec::new();
        walk(&fork, &mut inside);
        let artifact_inode = (meta.dev(), meta.ino());
        for (dev, ino, path) in inside {
            // The pause artifact itself is the machine's; only its new names
            // and the golden's layers must stay out.
            if (dev, ino) == artifact_inode && path == artifact {
                continue;
            }
            assert!(
                !linked.contains(&(dev, ino)),
                "{} is linked by the export",
                path.display()
            );
        }
    }

    /// A pin that is no longer the recorded layer is refused before anything
    /// is linked, and a pause that pinned nothing exports as it is.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_paused_export_refuses_a_replaced_pin_and_passes_an_unpinned_pause() {
        let dir = tempfile::tempdir().unwrap();
        let golden = dir.path().join("golden");
        restored_disk_chain(&golden);
        let fork = dir.path().join("fork");
        std::fs::create_dir(&fork).unwrap();
        std::fs::write(fork.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        create_qcow2(
            &fork.join("storage.qcow2"),
            golden.join("storage.qcow2").to_str().unwrap(),
            "qcow2",
        );
        let mut pins = LayerPins::new(&fork).unwrap();
        let (_, _deferred) = stage_disk_chains(
            &fork,
            &dir.path().join("staging/checkpoint"),
            Some(&mut pins),
        )
        .unwrap();
        let artifact = fork.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"saved execution").unwrap();
        pins.commit(&artifact).unwrap();
        let layers = paused_layers(&fork, &artifact).unwrap();
        let pin = paused_layers_dir(&fork).unwrap().join(&layers[0].pin);
        std::fs::remove_file(&pin).unwrap();
        std::fs::write(&pin, b"other").unwrap();
        assert!(prepare_paused_export(&fork, &artifact).is_err());

        let unpinned = dir.path().join("unpinned");
        std::fs::create_dir(&unpinned).unwrap();
        let own = unpinned.join("pause-1.smolcheckpoint");
        std::fs::write(&own, b"whole").unwrap();
        let PausedExport::Ready(mut file) = prepare_paused_export(&unpinned, &own).unwrap() else {
            panic!("a pause that pinned nothing is already complete");
        };
        let mut read = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut read).unwrap();
        assert_eq!(read, b"whole");
    }

    #[cfg(unix)]
    #[test]
    fn a_pause_does_not_pin_its_own_layers() {
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        std::fs::write(vm.join("own.raw"), b"own").unwrap();
        let mut pins = LayerPins::new(&vm).unwrap();
        assert!(!pins
            .pin(
                &vm.join("own.raw"),
                &crate::disk_grants::Admitted::unchecked(),
                &std::fs::File::open(vm.join("own.raw")).unwrap(),
                "checkpoint/disks/storage/1",
                None
            )
            .unwrap());
        pins.commit(&vm.join("pause-1.smolcheckpoint")).unwrap();
        assert!(!paused_layers_dir(&vm).unwrap().exists());
        assert_eq!(
            paused_layers_owner(&paused_layers_dir(&vm).unwrap()),
            Some("vm")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_pause_only_pins_marked_service_backings() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let vm = root.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        let path = vm.join("base.raw");
        std::fs::write(&path, b"verified").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let admitted = crate::disk_grants::Admitted::unchecked();
        let mut pins = LayerPins::new(&vm).unwrap();
        let asset = "checkpoint/disks/storage/1";
        file.set_permissions(std::fs::Permissions::from_mode(0o444))
            .unwrap();
        assert!(!pins.pin(&path, &admitted, &file, asset, None).unwrap());
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        if !crate::process::mark_checkpoint_backing(&file).unwrap() {
            return;
        }
        assert!(!pins.pin(&path, &admitted, &file, asset, None).unwrap());
        file.set_permissions(std::fs::Permissions::from_mode(0o444))
            .unwrap();
        let pinned = pins.pin(&path, &admitted, &file, asset, None).unwrap();
        assert_eq!(pinned, crate::process::vm_uid_drop_active());
        if pinned {
            std::fs::remove_file(path).unwrap();
            let output = root.path().join("restored");
            install_pinned_layer_from(&pins.dir, &pins.layers[0], &output).unwrap();
            assert_eq!(std::fs::read(output.join(asset)).unwrap(), b"verified");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kept_staging_gets_private_rebased_copies_of_backing_layers() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("vm");
        let live = restored_disk_chain(&vm);
        let layer = vm.join(".smolcheckpoint-storage-layer2.qcow2");
        let checkpoint = dir.path().join("staging/checkpoint");
        let (disks, deferred) = stage_disk_chains(&vm, &checkpoint, None).unwrap();
        // The source may be replaced after it resumes; the held file is not.
        std::fs::rename(&layer, vm.join("rotated")).unwrap();
        deferred.stage_copies().unwrap();
        let staged = checkpoint.join("disks/storage/1");
        assert_ne!(
            std::fs::metadata(&staged).unwrap().ino(),
            std::fs::metadata(vm.join("rotated")).unwrap().ino()
        );
        assert_eq!(
            inspect_qcow2(&staged).unwrap().0.as_deref(),
            Some(disks[0].files[2].target.as_str())
        );
        assert_eq!(std::fs::read(vm.join("rotated")).unwrap(), live);
    }

    #[cfg(unix)]
    #[test]
    fn paused_disks_are_kept_only_while_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let vm = &dir.path().join("0123abcd");
        std::fs::create_dir(vm).unwrap();
        std::fs::write(vm.join(crate::storage::STORAGE_DISK_FILENAME), b"storage").unwrap();
        std::fs::write(vm.join(crate::storage::OVERLAY_DISK_FILENAME), b"overlay").unwrap();
        let artifact = vm.join("pause-1.smolcheckpoint");
        let disk = |role: &str| CheckpointDisk {
            role: role.to_string(),
            files: vec![CheckpointDiskFile {
                asset: CheckpointAsset {
                    path: format!("checkpoint/disks/{role}/0"),
                    size: 7,
                    sha256: String::new(),
                },
                target: format!("{role}.raw"),
                format: "raw".to_string(),
            }],
        };
        let disks = [disk("storage"), disk("overlay")];

        let captured = disk_chain_identity(vm).unwrap();
        record_paused_disks(vm, &artifact, Some(&captured));
        assert!(paused_disks_intact(vm, &artifact, &disks));
        assert!(!paused_disks_intact(
            vm,
            &vm.join("other.smolcheckpoint"),
            &disks
        ));
        assert!(!paused_disks_intact(vm, &artifact, &disks[..1]));

        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(vm.join(crate::storage::STORAGE_DISK_FILENAME), b"written").unwrap();
        assert!(!paused_disks_intact(vm, &artifact, &disks));

        // Disks that changed between capture and stop are never recorded.
        remove_paused_disks_marker(vm).unwrap();
        record_paused_disks(vm, &artifact, Some(&captured));
        assert!(!paused_disks_marker(vm).unwrap().exists());
        assert_eq!(
            paused_disks_marker_owner(&paused_disks_marker(vm).unwrap()),
            Some("0123abcd")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_pause_keeps_the_image_archive_of_a_machine_that_booted_a_host_fetched_image() {
        let dir = tempfile::tempdir().unwrap();
        let vm = &dir.path().join("0123abcd");
        std::fs::create_dir(vm).unwrap();
        let artifact = vm.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"artifact").unwrap();
        let staged = dir.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("checkpoint.bin"), b"s").unwrap();
        std::fs::write(staged.join("manifest.bin"), b"l").unwrap();
        std::fs::write(staged.join("image-archive.tar"), b"archive").unwrap();
        let mut checkpoint = test_checkpoint_manifest();
        checkpoint.host_image = Some(CheckpointHostImage {
            reference: "local:abc".into(),
            config_digest: String::new(),
            archive_size: 7,
            archive_mtime: 42,
            archive: Some(CheckpointAsset {
                path: IMAGE_ARCHIVE_ASSET.into(),
                size: 7,
                sha256: "ab".repeat(32),
            }),
        });

        let (kept, mut memory) = KeptResume::begin(vm).unwrap();
        memory.write_all(b"m").unwrap();
        drop(memory);
        kept.finish(true, &staged, &artifact);
        wait_for_kept_resume_publication();
        // Without the archive among the kept inputs this was None: the pause
        // could not be resumed or exported, though its RAM image was whole.
        assert_eq!(
            kept_resume_inputs(vm, &artifact, &checkpoint),
            Some(paused_resume_dir(vm).unwrap())
        );
        // The staged tree goes after packing; what was kept stays.
        std::fs::remove_dir_all(&staged).unwrap();
        assert_eq!(
            std::fs::read(paused_resume_dir(vm).unwrap().join(IMAGE_ARCHIVE_ASSET)).unwrap(),
            b"archive"
        );
        assert!(kept_resume_inputs(vm, &artifact, &checkpoint).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn exporting_a_local_pause_packs_ram_and_preserves_the_resume_point() {
        let dir = tempfile::tempdir().unwrap();
        let vm = dir.path().join("machine");
        std::fs::create_dir(&vm).unwrap();
        let pause = vm.join("pause.smolcheckpoint");
        let (assets, mut checkpoint) = installable_checkpoint();
        checkpoint.memory_kept_beside = true;
        let memory = assets.path().join(&checkpoint.memory.path);
        let bytes = std::fs::read(&memory).unwrap();
        std::fs::remove_file(memory).unwrap();
        let mut manifest = smolvm_pack::format::PackManifest::new(
            "vm://bare".into(),
            "none".into(),
            "linux/amd64".into(),
            checkpoint.host_platform.clone(),
        );
        manifest.checkpoint = Some(checkpoint.clone());
        Packer::new(manifest)
            .with_asset_collector(AssetCollector::new(assets.path().to_path_buf()).unwrap())
            .pack_artifact(&pause)
            .unwrap();

        let refused = validate_restorable(&checkpoint).unwrap_err().to_string();
        assert!(refused.contains("memory stayed on"), "{refused}");
        validate_compatibility(&checkpoint).expect("its own machine still resumes from it");

        assert!(prepare_paused_export(&vm, &pause).is_err());
        let (kept, mut image) = KeptResume::begin(&vm).unwrap();
        image.write_all(&bytes).unwrap();
        drop(image);
        kept.finish(true, &assets.path().join(ASSET_DIR), &pause);
        wait_for_kept_resume_publication();

        let output = dir.path().join("move.smolcheckpoint");
        prepare_paused_export(&vm, &pause)
            .unwrap()
            .write_to(&output)
            .unwrap();
        assert!(kept_resume_inputs(&vm, &pause, &checkpoint).is_some());
        remove_paused_resume(&vm).unwrap();
        std::fs::remove_file(pause).unwrap();

        let exported = smolvm_pack::packer::read_manifest_from_sidecar(&output).unwrap();
        validate_restorable(&exported.checkpoint.unwrap()).unwrap();
        let extracted = dir.path().join("other-host");
        let footer = verified_sidecar_footer(&output).unwrap();
        smolvm_pack::extract::extract_checkpoint_sidecar(
            &output,
            &extracted,
            &footer,
            &[],
            &[PathBuf::from(&checkpoint.memory.path)],
        )
        .unwrap();
        assert_eq!(
            std::fs::read(extracted.join(checkpoint.memory.path)).unwrap(),
            bytes
        );
    }

    #[test]
    fn exporting_a_complete_pause_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let pause = dir.path().join("pause");
        let output = dir.path().join("export");
        std::fs::write(&pause, b"original").unwrap();
        let export = || PausedExport::Ready(std::fs::File::open(&pause).unwrap()).write_to(&output);
        export().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"original");
        std::fs::write(&output, b"other").unwrap();
        assert!(export().is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"other");
        assert_eq!(std::fs::read(&pause).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn kept_resume_inputs_serve_only_their_own_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let vm = &dir.path().join("0123abcd");
        std::fs::create_dir(vm).unwrap();
        let artifact = vm.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"artifact").unwrap();
        let staged = dir.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("checkpoint.bin"), b"s").unwrap();
        std::fs::write(staged.join("manifest.bin"), b"l").unwrap();
        let checkpoint = test_checkpoint_manifest();

        let (kept, mut memory) = KeptResume::begin(vm).unwrap();
        memory.write_all(b"m").unwrap();
        drop(memory);
        // An unfinished directory has no record and is never used.
        assert!(kept_resume_inputs(vm, &artifact, &checkpoint).is_none());
        kept.finish(true, &staged, &artifact);
        // A process about to exit (the CLI) waits, and the inputs are then
        // published: no polling, and the RAM base can no longer be written.
        wait_for_kept_resume_publication();
        let record = paused_resume_dir(vm).unwrap().join(PAUSED_RESUME_RECORD);
        assert!(record.exists());
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(
                paused_resume_dir(vm)
                    .unwrap()
                    .join(ASSET_DIR)
                    .join("memory.bin"),
            )
            .unwrap()
            .permissions()
            .mode();
            assert_eq!(mode & 0o777, 0o400);
        }
        assert_eq!(
            kept_resume_inputs(vm, &artifact, &checkpoint),
            Some(paused_resume_dir(vm).unwrap())
        );
        assert!(kept_resume_inputs(vm, &vm.join("other.smolcheckpoint"), &checkpoint).is_none());
        let mut bigger = test_checkpoint_manifest();
        bigger.memory.size = 2;
        assert!(kept_resume_inputs(vm, &artifact, &bigger).is_none());

        // A replaced artifact is a different file, even at the same path.
        let replacement = vm.join("replacement");
        std::fs::write(&replacement, b"artifact").unwrap();
        std::fs::rename(&replacement, &artifact).unwrap();
        assert!(kept_resume_inputs(vm, &artifact, &checkpoint).is_none());

        assert_eq!(
            paused_resume_owner(&paused_resume_dir(vm).unwrap()),
            Some("0123abcd")
        );
        remove_paused_resume(vm).unwrap();
        assert!(!paused_resume_dir(vm).unwrap().exists());
        remove_paused_resume(vm).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_incomplete_ram_copy_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let vm = &dir.path().join("0123abcd");
        std::fs::create_dir(vm).unwrap();
        let artifact = vm.join("pause-1.smolcheckpoint");
        std::fs::write(&artifact, b"artifact").unwrap();
        let (kept, _) = KeptResume::begin(vm).unwrap();
        kept.finish(false, dir.path(), &artifact);
        for _ in 0..500 {
            if !paused_resume_dir(vm).unwrap().exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!paused_resume_dir(vm).unwrap().exists());
    }

    fn qcow2_header_fixture() -> Vec<u8> {
        let old = disk_target("storage", 9, "qcow2").unwrap();
        let mut bytes = vec![0_u8; 8192];
        bytes[..4].copy_from_slice(b"QFI\xfb");
        bytes[4..8].copy_from_slice(&3_u32.to_be_bytes());
        bytes[8..16].copy_from_slice(&128_u64.to_be_bytes());
        bytes[16..20].copy_from_slice(&(old.len() as u32).to_be_bytes());
        bytes[20..24].copy_from_slice(&12_u32.to_be_bytes());
        bytes[100..104].copy_from_slice(&104_u32.to_be_bytes());
        bytes[128..128 + old.len()].copy_from_slice(old.as_bytes());
        bytes[4096..].fill(0xa5);
        bytes
    }

    #[test]
    fn checkpoint_backing_name_can_grow_across_ten_layers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        let new = disk_target("storage", 10, "qcow2").unwrap();
        let mut bytes = qcow2_header_fixture();
        std::fs::write(&path, &bytes).unwrap();

        rewrite_qcow2_backing(&path, &new).unwrap();

        bytes[16..20].copy_from_slice(&(new.len() as u32).to_be_bytes());
        bytes[128..128 + new.len()].copy_from_slice(new.as_bytes());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        rewrite_qcow2_backing(&path, "x").unwrap();
        bytes[16..20].copy_from_slice(&1_u32.to_be_bytes());
        bytes[128..128 + new.len()].fill(0);
        bytes[128] = b'x';
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn checkpoint_backing_growth_reopens_with_qcow2_driver() {
        use imago::FormatCreateBuilder;

        let image = tempfile::NamedTempFile::new().unwrap();
        let file = ImagoFile::try_from(image.reopen().unwrap()).unwrap();
        let builder = Qcow2::<ImagoFile>::create_builder(file)
            .size(1024 * 1024)
            .backing("a".to_string(), "raw".to_string());
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(builder.create())
            .unwrap();
        let before = std::fs::read(image.path()).unwrap();
        let target = disk_target("storage", 10, "raw").unwrap();
        rewrite_qcow2_backing(image.path(), &target).unwrap();
        assert_eq!(
            inspect_qcow2(image.path()).unwrap(),
            (Some(target), Some("raw".to_string()))
        );
        let after = std::fs::read(image.path()).unwrap();
        assert_eq!(&before[65536..], &after[65536..]);
    }

    #[test]
    fn checkpoint_backing_rewrite_rejects_unsafe_growth_without_modification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        let new = disk_target("storage", 10, "qcow2").unwrap();
        for case in 0..8 {
            let mut bytes = qcow2_header_fixture();
            match case {
                0 => bytes[159] = 1, // Growth would overwrite non-padding data.
                1 => bytes[8..16].copy_from_slice(&4090_u64.to_be_bytes()),
                2 => bytes[20..24].copy_from_slice(&64_u32.to_be_bytes()),
                3 => bytes[8..16].copy_from_slice(&32_u64.to_be_bytes()),
                4 => bytes[100..104].copy_from_slice(&4096_u32.to_be_bytes()),
                5 => bytes[4..8].copy_from_slice(&4_u32.to_be_bytes()),
                6 => bytes.truncate(159),
                7 => {
                    bytes[104..108].copy_from_slice(&1_u32.to_be_bytes());
                    bytes[108..112].copy_from_slice(&32_u32.to_be_bytes());
                }
                _ => unreachable!(),
            }
            std::fs::write(&path, &bytes).unwrap();
            assert!(rewrite_qcow2_backing(&path, &new).is_err(), "case {case}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "case {case}");
        }
    }

    #[test]
    fn checkpoint_backings_do_not_collide_with_runtime_directories() {
        for role in ["storage", "overlay"] {
            for index in 1..64 {
                let target = disk_target(role, index, "qcow2").unwrap();
                assert_ne!(target, "d");
                assert_ne!(target, "s");
                assert!(target.starts_with(".smolcheckpoint-"));
            }
        }
    }

    #[test]
    fn consume_can_retain_a_live_memory_backing() {
        let machine = tempfile::tempdir().unwrap();
        let pending = machine.path().join(INSTALLED_DIR);
        std::fs::create_dir(&pending).unwrap();
        std::fs::write(pending.join(PENDING_MARKER), b"1\n").unwrap();
        std::fs::write(pending.join("checkpoint.bin"), b"state").unwrap();
        std::fs::write(pending.join("manifest.bin"), b"layout").unwrap();
        std::fs::write(pending.join("memory.bin"), b"live-memory").unwrap();

        consume_with_retained_backing(machine.path(), true).unwrap();

        assert!(pending_dir(machine.path()).is_none());
        assert!(!pending.exists());
        assert_eq!(
            std::fs::read(machine.path().join(RETAINED_MEMORY_BACKING)).unwrap(),
            b"live-memory"
        );
    }

    /// A pending checkpoint whose directory the machine's user swapped for
    /// a link to another one (another machine's) is not taken as pending,
    /// and consuming leaves that other directory alone.
    #[cfg(unix)]
    #[test]
    fn a_linked_pending_checkpoint_is_neither_found_nor_consumed_through() {
        let machine = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let pending = other.path().join(INSTALLED_DIR);
        std::fs::create_dir(&pending).unwrap();
        for (name, body) in [
            (PENDING_MARKER, &b"1\n"[..]),
            ("checkpoint.bin", b"state"),
            ("manifest.bin", b"layout"),
            ("memory.bin", b"another machine's RAM"),
            (ROOTFS_PIN, b"abc\n"),
        ] {
            std::fs::write(pending.join(name), body).unwrap();
        }
        assert!(pending_dir(other.path()).is_some());
        std::os::unix::fs::symlink(&pending, machine.path().join(INSTALLED_DIR)).unwrap();
        assert!(pending_dir(machine.path()).is_none());
        assert!(pinned_rootfs_digest(machine.path()).is_none());
        consume_with_retained_backing(machine.path(), true).unwrap();
        assert!(pending.join(PENDING_MARKER).exists());
        assert!(pending.join("memory.bin").exists());
        assert!(!machine.path().join(RETAINED_MEMORY_BACKING).exists());
    }

    /// What a VMM saved into its capture directory is read only as its own
    /// regular file: a link it left there, or a FIFO, is refused at once.
    #[cfg(unix)]
    #[test]
    fn runtime_snapshot_files_refuse_links_and_fifos() {
        let machine = tempfile::tempdir().unwrap();
        let capture = machine.path().join("checkpoint-capture-x");
        std::fs::create_dir_all(capture.join(ASSET_DIR)).unwrap();
        let held = pin_last(&capture).unwrap();
        let saved = capture.join(ASSET_DIR);
        std::fs::write(saved.join("checkpoint.bin"), b"state").unwrap();
        assert!(runtime_snapshot_file(&held, "checkpoint.bin").is_ok());

        let victim = machine.path().join("victim");
        std::fs::write(&victim, b"root-only").unwrap();
        std::os::unix::fs::symlink(&victim, saved.join("memory.bin")).unwrap();
        assert!(runtime_snapshot_file(&held, "memory.bin").is_err());
        let fifo = std::ffi::CString::new(saved.join("manifest.bin").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(runtime_snapshot_file(&held, "manifest.bin").is_err());

        // the checkpoint directory itself swapped for a link
        std::fs::remove_dir_all(&saved).unwrap();
        let elsewhere = machine.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("checkpoint.bin"), b"other").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &saved).unwrap();
        assert!(runtime_snapshot_file(&held, "checkpoint.bin").is_err());
    }

    /// A capture on tmpfs is a VMM-owned directory under a root-owned one: what
    /// the VMM saved there is its own file and is read; a file of another user
    /// is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_snapshot_files_of_a_capture_under_a_root_directory_are_the_vmms() {
        use std::os::unix::fs::chown;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let (vmm, other) = (2_999_000_u32, 2_999_001_u32);
        let root_owned = tempfile::tempdir().unwrap();
        let capture = root_owned.path().join("checkpoint-capture-x");
        let saved = capture.join(ASSET_DIR);
        std::fs::create_dir_all(&saved).unwrap();
        for (path, uid) in [(&capture, vmm), (&saved, vmm)] {
            chown(path, Some(uid), Some(uid)).unwrap();
        }
        let held = pin_last(&capture).unwrap();
        {
            use std::os::unix::fs::MetadataExt;
            let parent = std::fs::metadata(root_owned.path()).unwrap();
            assert_eq!(parent.uid(), 0, "the capture's parent is root's");
        }
        for (name, uid) in [("memory.bin", vmm), ("manifest.bin", other)] {
            std::fs::write(saved.join(name), b"saved").unwrap();
            chown(saved.join(name), Some(uid), Some(uid)).unwrap();
        }
        assert!(runtime_snapshot_file(&held, "memory.bin").is_ok());
        assert!(runtime_snapshot_file(&held, "manifest.bin").is_err());
    }

    /// A disk probe never blocks on a FIFO put at a disk's name.
    #[cfg(unix)]
    #[test]
    fn a_fifo_at_a_probed_disk_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("storage.qcow2");
        let fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(detect_disk_format(&fifo_path, None).is_err());
        assert!(inspect_qcow2(&fifo_path).is_err());
        assert!(rewrite_qcow2_backing(&fifo_path, "base.raw").is_err());
    }

    #[test]
    fn common_image_service_is_checkpoint_eligible() {
        let mut record = VmRecord::new(
            "image-service".to_string(),
            2,
            1024,
            Vec::new(),
            vec![(18080, 8080)],
            true,
        );
        record.image = Some("python:3.12-alpine".to_string());
        record.network_backend = Some(crate::network::NetworkBackend::VirtioNet);
        record.restart.policy = crate::config::RestartPolicy::OnFailure;
        record.restart.max_retries = 7;
        record.restart.max_backoff_secs = 19;
        record.guest_subnet = Some("10.200.0.0/30".to_string());
        record.dns_options = vec!["timeout:1".into(), "use-vc".into()];

        validate_capture_profile(&record, false).expect("image + network + ports must be portable");
        let workload = checkpoint_workload(&record.name, &record).unwrap();
        assert_eq!(workload.image, "python:3.12-alpine");
        assert_eq!(workload.overlay_owner, "image-service");
        assert_eq!(workload.restart_policy, "on-failure");
        assert_eq!(workload.restart_max_retries, 7);
        assert_eq!(workload.restart_max_backoff_secs, 19);
        let network = checkpoint_network(&record);
        assert!(network.enabled);
        assert_eq!(network.backend.as_deref(), Some("virtio-net"));
        assert_eq!(network.guest_subnet.as_deref(), Some("10.200.0.0/30"));
        assert_eq!(network.dns_options, ["timeout:1", "use-vc"]);
        assert_eq!(
            network.ports,
            vec![CheckpointPort {
                host: 18080,
                guest: 8080
            }]
        );
    }

    #[test]
    fn a_restored_checkpoint_keeps_the_disk_durability_it_was_captured_with() {
        use crate::data::resources::DiskDurability;
        let with = |durability: Option<&str>| PortableCheckpointManifest {
            memory_kept_beside: false,
            volumes: Vec::new(),
            disk_durability: durability.map(str::to_string),
            ..minimal_checkpoint_manifest()
        };
        assert_eq!(
            restored_disk_durability(&with(Some("deferred"))).unwrap(),
            DiskDurability::Deferred
        );
        assert_eq!(
            restored_disk_durability(&with(Some("full"))).unwrap(),
            DiskDurability::Full
        );
        // Captured before durability was recorded: the default it ran with.
        assert_eq!(
            restored_disk_durability(&with(None)).unwrap(),
            DiskDurability::Full
        );
        assert!(restored_disk_durability(&with(Some("none"))).is_err());
    }

    #[test]
    fn a_credentialed_machine_records_the_virtio_net_backend_it_runs_on() {
        // `--net` alone launches on TSI, but a credential policy steers the
        // default backend to virtio-net. The checkpoint must record the
        // backend the machine actually ran on, or the restore launches TSI and
        // libkrun cannot match the snapshot's virtio-net device.
        let mut record = VmRecord::new(
            "credentialed".to_string(),
            1,
            512,
            Vec::new(),
            Vec::new(),
            true,
        );
        assert_eq!(checkpoint_network(&record).backend.as_deref(), Some("tsi"));

        record.credential_policy = Some(crate::credentials::CredentialPolicy {
            credentials: vec![crate::credentials::parse_credential_flag(
                "mytok=MY_API_TOKEN@httpbin.org",
            )
            .unwrap()],
        });
        let network = checkpoint_network(&record);
        assert_eq!(network.backend.as_deref(), Some("virtio-net"));
        assert_eq!(
            restored_network_backend(&PortableCheckpointManifest {
                memory_kept_beside: false,
                volumes: Vec::new(),
                network: Some(network),
                ..minimal_checkpoint_manifest()
            })
            .unwrap(),
            Some(crate::network::NetworkBackend::VirtioNet)
        );
    }

    #[test]
    fn host_bound_attachments_remain_ineligible() {
        let mut record = VmRecord::new(
            "host-bound".to_string(),
            2,
            1024,
            vec![("/host".to_string(), "/guest".to_string(), true)],
            Vec::new(),
            false,
        );
        record.image = Some("alpine:3.20".to_string());
        let error = validate_capture_profile(&record, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("host mounts"), "{error}");

        // Opting in keeps the mounts: they are recorded and re-attached on
        // restore, which binds the artifact to hosts that have the paths.
        validate_capture_profile(&record, true).expect("host mounts are admitted on request");
        assert_eq!(
            checkpoint_host_mounts(&record),
            vec![smolvm_pack::format::CheckpointHostMount {
                host_path: "/host".to_string(),
                guest_path: "/guest".to_string(),
                read_only: true,
                ..Default::default()
            }]
        );
        // Staged mounts are copies the restore cannot reproduce, with or without.
        record.staged_mounts = vec![(0, "/host".to_string(), "/staged".to_string())];
        let error = validate_capture_profile(&record, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("host mounts"), "{error}");
        record.staged_mounts.clear();

        // A pack source is recorded in the checkpoint and reattached on restore.
        record.mounts.clear();
        validate_capture_profile(&record, false).unwrap();

        // A machine with a bucket or filesystem mounted is saved only when it
        // stops there: two running copies would be the same writer.
        record.remote_volumes =
            vec![crate::remote_volume::from_parts("s3://bucket", "/data", false).unwrap()];
        validate_capture_profile_of(&record, true, true).unwrap();
        let refused = validate_capture_profile(&record, true).unwrap_err();
        assert!(refused.to_string().contains("filesystem or bucket"));
        assert!(matches!(
            crate::api::error::ApiError::from(refused),
            crate::api::error::ApiError::Conflict(_)
        ));
        record.remote_volumes.clear();
        record.source_smolmachine = Some("/tmp/source.smolmachine".to_string());
        validate_capture_profile(&record, false).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn a_ram_image_with_a_digest_is_refused_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("memory.bin");
        let file = std::fs::File::create(&source).unwrap();
        // sparse: reading it in full would hash a terabyte of holes
        file.set_len(1 << 40).unwrap();
        let asset = CheckpointAsset {
            path: "checkpoint/memory.bin".into(),
            size: 1 << 40,
            sha256: "0".repeat(64),
        };
        let started = std::time::Instant::now();
        let error = copy_verified(&source, &dir.path().join("out"), &asset, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("container-level integrity"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_restored_disk_may_not_declare_more_than_the_limit() {
        use imago::FormatCreateBuilder;
        let dir = tempfile::tempdir().unwrap();
        let create = |name: &str, size: u64| {
            let path = dir.path().join(name);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            let builder =
                Qcow2::<ImagoFile>::create_builder(ImagoFile::try_from(file).unwrap()).size(size);
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(builder.create())
                .unwrap();
            path
        };
        let disk = CheckpointDisk {
            role: "storage".into(),
            files: vec![smolvm_pack::format::CheckpointDiskFile {
                asset: smolvm_pack::format::CheckpointAsset {
                    path: "checkpoint/disks/storage/0".into(),
                    size: 0,
                    sha256: String::new(),
                },
                target: "storage.qcow2".into(),
                format: "qcow2".into(),
            }],
        };
        verify_qcow2_backing(&create("fits", MAX_RESTORED_DISK_BYTES), &disk, 0).unwrap();
        let error = verify_qcow2_backing(&create("huge", 512 << 40), &disk, 0)
            .unwrap_err()
            .to_string();
        assert!(error.contains("limit for a restored disk"), "{error}");
        // the manifest's own sizes are held to the same limit
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.storage_gib = Some((MAX_RESTORED_DISK_BYTES >> 30) + 1);
        assert!(validate_compatibility(&checkpoint).is_err());
        // unless the disk is a volume, which is not made here
        checkpoint
            .volumes
            .push(smolvm_pack::format::CheckpointVolume {
                name: "kept".into(),
                snapshot: String::new(),
                target: crate::volume_spec::STORAGE_DISK.into(),
                read_only: false,
                filesystem: "xfs".into(),
                moves: false,
                handoff: None,
            });
        checkpoint.storage_gib = Some(1 << 20);
        validate_compatibility(&checkpoint).unwrap();
        checkpoint.storage_gib = Some((1 << 20) + 1);
        assert!(validate_compatibility(&checkpoint).is_err());
        checkpoint.storage_gib = Some(20);
        checkpoint.overlay_gib = Some(u64::MAX);
        assert!(validate_compatibility(&checkpoint).is_err());
    }

    #[test]
    fn a_checkpoints_port_mappings_are_held_to_the_per_machine_cap() {
        let mut checkpoint = minimal_checkpoint_manifest();
        let ports = |count: usize, from: u16| -> Vec<smolvm_pack::format::CheckpointPort> {
            (0..count)
                .map(|i| smolvm_pack::format::CheckpointPort {
                    host: from + i as u16,
                    guest: from + i as u16,
                })
                .collect()
        };
        let half = crate::data::network::MAX_PORT_MAPPINGS / 2;
        checkpoint.network = Some(CheckpointNetwork {
            enabled: true,
            backend: Some("virtio-net".into()),
            ports: ports(half, 10_000),
            udp_ports: ports(half, 10_000),
            ..Default::default()
        });
        validate_compatibility(&checkpoint).expect("at the cap");
        checkpoint
            .network
            .as_mut()
            .unwrap()
            .udp_ports
            .push(smolvm_pack::format::CheckpointPort {
                host: 60_000,
                guest: 1,
            });
        let error = validate_compatibility(&checkpoint).unwrap_err().to_string();
        assert!(error.contains("maximum per machine"), "{error}");
        // A UDP mapping is checked like a TCP one.
        let network = checkpoint.network.as_mut().unwrap();
        network.ports.clear();
        network.udp_ports = vec![
            smolvm_pack::format::CheckpointPort {
                host: 9000,
                guest: 1,
            },
            smolvm_pack::format::CheckpointPort {
                host: 9000,
                guest: 2,
            },
        ];
        let error = validate_compatibility(&checkpoint).unwrap_err().to_string();
        assert!(error.contains("duplicate port mapping"), "{error}");
    }

    #[test]
    fn checkpoint_mount_ownership_round_trips_and_requires_an_aware_profile() {
        let host = tempfile::tempdir().unwrap();
        let mut record = VmRecord::new(
            "owned".into(),
            1,
            512,
            vec![(host.path().display().to_string(), "/data".into(), false)],
            Vec::new(),
            false,
        );
        record.recorded_ownership = true;
        record.mount_owners = vec![(0, 42001, 42002)];
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.host_mounts = checkpoint_host_mounts(&record);
        assert!(checkpoint.host_mounts[0].recorded_ownership);
        assert_eq!(checkpoint.host_mounts[0].owner, Some((42001, 42002)));
        // Ownership cannot be attached to an old profile that old readers accept.
        assert!(validate_compatibility(&checkpoint).is_err());
        checkpoint.device_profile = capture_device_profile(&record).into();
        assert_eq!(checkpoint.device_profile, DEVICE_PROFILE_MOUNT_OWNERSHIP);
        validate_compatibility(&checkpoint).unwrap();
        let wire = serde_json::to_vec(&checkpoint).unwrap();
        let checkpoint: PortableCheckpointManifest = serde_json::from_slice(&wire).unwrap();
        let manifest = PackManifest::new(
            "bare".into(),
            "sha256:0".into(),
            "linux/amd64".into(),
            String::new(),
        );
        let restored = restored_record_with(
            "owned-restored",
            &manifest,
            &checkpoint,
            named_mounts(&checkpoint),
        )
        .unwrap();
        assert!(restored.recorded_ownership);
        assert_eq!(restored.mount_owners, record.mount_owners);
        assert_eq!(restored.host_mounts()[0].owner, Some((42001, 42002)));
        let mut stripped = checkpoint;
        stripped.host_mounts[0].recorded_ownership = false;
        stripped.host_mounts[0].owner = None;
        // Removing the settings without changing the profile is also inconsistent.
        assert!(validate_compatibility(&stripped).is_err());
    }

    #[test]
    fn checkpoint_mount_owner_does_not_change_other_mounts_ownership_policy() {
        let host = tempfile::tempdir().unwrap();
        let path = host.path().display().to_string();
        let mut record = VmRecord::new(
            "mixed-owners".into(),
            1,
            512,
            vec![
                (path.clone(), "/owned".into(), false),
                (path, "/plain".into(), false),
            ],
            Vec::new(),
            false,
        );
        record.mount_owners = vec![(0, 42001, 42002)];
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.host_mounts = checkpoint_host_mounts(&record);
        assert!(checkpoint
            .host_mounts
            .iter()
            .all(|mount| !mount.recorded_ownership));
        checkpoint.device_profile = capture_device_profile(&record).into();
        let manifest = PackManifest::new(
            "bare".into(),
            "sha256:0".into(),
            "linux/amd64".into(),
            String::new(),
        );
        let restored = restored_record_with(
            "mixed-restored",
            &manifest,
            &checkpoint,
            named_mounts(&checkpoint),
        )
        .unwrap();
        assert!(!restored.recorded_ownership);
        assert_eq!(restored.mount_owners, record.mount_owners);
        assert!(!restored.host_mounts()[1].recorded_ownership);
        assert_eq!(
            restored.host_mounts()[0].recorded_ownership,
            cfg!(target_os = "linux")
        );
        // Current records have one global policy: refuse an unrepresentable
        // artifact instead of enabling virtual ownership on unrelated mounts.
        checkpoint.host_mounts[0].recorded_ownership = true;
        assert!(validate_compatibility(&checkpoint)
            .unwrap_err()
            .to_string()
            .contains("mixed recorded-ownership"));
    }

    #[test]
    fn checkpoint_mount_ownership_profiles_retain_each_image_topology() {
        let mut mount = smolvm_pack::format::CheckpointHostMount::default();
        for (packed, archive, plain, owned) in [
            (false, false, DEVICE_PROFILE, DEVICE_PROFILE_MOUNT_OWNERSHIP),
            (
                true,
                false,
                DEVICE_PROFILE_PACKED_LAYERS,
                DEVICE_PROFILE_PACKED_MOUNT_OWNERSHIP,
            ),
            (
                true,
                true,
                DEVICE_PROFILE_IMAGE_ARCHIVE,
                DEVICE_PROFILE_ARCHIVE_MOUNT_OWNERSHIP,
            ),
        ] {
            for (recorded, owner) in [
                (false, None),
                (true, None),
                (false, Some((42, 43))),
                (true, Some((42, 43))),
            ] {
                mount.recorded_ownership = recorded;
                mount.owner = owner;
                let profile =
                    checkpoint_device_profile(packed, archive, std::slice::from_ref(&mount), false);
                assert_eq!(
                    profile,
                    if recorded || owner.is_some() {
                        owned
                    } else {
                        plain
                    }
                );
                assert!(SUPPORTED_DEVICE_PROFILES.contains(&profile));
            }
        }
        let old: smolvm_pack::format::CheckpointHostMount =
            serde_json::from_value(serde_json::json!({
                "host_path": "/old", "guest_path": "/data", "read_only": false,
            }))
            .unwrap();
        assert!(!old.recorded_ownership);
        assert_eq!(old.owner, None);
        assert_eq!(
            serde_json::to_value(old).unwrap(),
            serde_json::json!({
                "host_path": "/old", "guest_path": "/data", "read_only": false,
            })
        );
    }

    /// A restore spec naming every captured mount at its captured directory,
    /// as the restoring user does.
    fn named_mounts(checkpoint: &PortableCheckpointManifest) -> crate::machine_spec::CreateSpec {
        crate::machine_spec::CreateSpec {
            mounts: checkpoint
                .host_mounts
                .iter()
                .map(|mount| crate::data::storage::HostMount {
                    source: mount.host_path.clone().into(),
                    target: mount.guest_path.clone().into(),
                    read_only: mount.read_only,
                    staged: false,
                    recorded_ownership: false,
                    owner: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn restored_host_mounts_require_the_directories_to_exist() {
        let present = tempfile::tempdir().unwrap();
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.host_mounts = vec![smolvm_pack::format::CheckpointHostMount {
            host_path: present.path().display().to_string(),
            guest_path: "/workspace".to_string(),
            read_only: false,
            ..Default::default()
        }];
        // The checkpoint alone never attaches a host directory.
        let error = restored_host_mounts(&checkpoint).unwrap_err().to_string();
        assert!(
            error.contains(&format!("-v {}:/workspace", present.path().display())),
            "{error}"
        );
        let named = crate::data::storage::HostMount {
            source: present.path().to_path_buf(),
            target: "/workspace".into(),
            read_only: false,
            staged: false,
            recorded_ownership: false,
            owner: None,
        };
        let mounts = restored_host_mounts_at(&checkpoint, std::slice::from_ref(&named)).unwrap();
        assert_eq!(mounts[0].source, present.path());
        let missing = crate::data::storage::HostMount {
            source: present.path().join("missing"),
            ..named
        };
        let error = restored_host_mounts_at(&checkpoint, &[missing])
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not exist on this host"), "{error}");
        assert!(error.contains("/workspace"), "{error}");
    }

    fn no_network_machine(image: &str) -> VmRecord {
        let mut record = VmRecord::new(
            "fetched".to_string(),
            2,
            1024,
            Vec::new(),
            Vec::new(),
            false,
        );
        record.image = Some(image.to_string());
        record
    }

    // A machine created on a Mac from a `.smolmachine` of a local archive has its
    // image on its storage disk under a `local:` reference, and its checkpoint
    // names no pack and no fetched image. Restored elsewhere it must keep
    // booting that disk, not look for the capturing host's archive cache.
    #[test]
    fn a_local_image_on_storage_stays_on_storage_after_restore() {
        let checkpoint = minimal_checkpoint_manifest();
        assert!(carries_no_host_layers(&checkpoint));
        let mut restored = no_network_machine("local:caa470fc");
        assert!(restored.local_image_layers_dir().is_some());
        mark_image_on_storage(&checkpoint, &mut restored);
        assert!(restored.packed_image_on_storage);
        assert!(restored.local_image_layers_dir().is_none());

        // A registry image is left alone.
        let mut registry = no_network_machine("alpine:3.20");
        mark_image_on_storage(&checkpoint, &mut registry);
        assert!(!registry.packed_image_on_storage);

        // A checkpoint that names its host layers keeps mounting them.
        let mut with_image = checkpoint.clone();
        with_image.host_image = Some(CheckpointHostImage {
            reference: "alpine:3.20@sha256:feedface".to_string(),
            config_digest: "sha256:c0ffee".to_string(),
            archive_size: 1,
            archive_mtime: 1,
            archive: None,
        });
        assert!(!carries_no_host_layers(&with_image));
        let mut fetched = no_network_machine("local:caa470fc");
        mark_image_on_storage(&with_image, &mut fetched);
        assert!(!fetched.packed_image_on_storage);
    }

    #[test]
    fn a_host_fetched_registry_image_can_be_captured() {
        let mut record = no_network_machine("python:3.12-slim-bookworm");
        record.pin_host_fetched_image("local:abc".to_string(), "sha256:feedface".to_string());
        validate_capture_profile(&record, false)
            .expect("a host-fetched registry image is portable");
        assert!(mounts_image_layers(&record));
        // The checkpoint names the registry image at the fetched digest, never
        // this host's archive.
        let workload = checkpoint_workload(&record.name, &record).unwrap();
        assert_eq!(workload.image, "python:3.12-slim-bookworm@sha256:feedface");
    }

    #[test]
    fn evicted_pack_needs_an_exact_extraction_and_registry_source() {
        use smolvm_pack::extract;
        let root = tempfile::tempdir().unwrap();
        let shared = extract::shared_pack_dir(root.path(), 0x1234);
        let digest = "a".repeat(64);
        let missing = root.path().join(format!("sha256_{digest}"));
        let source = Some("registry.example/team/app:latest");
        std::fs::create_dir_all(shared.join("layers")).unwrap();
        std::fs::write(extract::shared_artifact_sha256_path(&shared), &digest).unwrap();
        assert!(evicted_registry_pack(&missing, &shared, source).is_none());
        extract::mark_extracted(&shared).unwrap();
        assert!(evicted_registry_pack(&missing, &shared, source).is_none());
        std::fs::create_dir(shared.join("layers/base")).unwrap();
        assert_eq!(
            evicted_registry_pack(&missing, &shared, source),
            Some((digest, 0x1234))
        );
        assert!(evicted_registry_pack(&missing, &shared, None).is_none());
        std::fs::write(
            extract::shared_artifact_sha256_path(&shared),
            "b".repeat(64),
        )
        .unwrap();
        assert!(evicted_registry_pack(&missing, &shared, source).is_none());
    }

    #[test]
    fn a_storage_seed_checkpoint_needs_no_pack_or_host_layer_device() {
        let mut record = no_network_machine("alpine:latest");
        record.source_smolmachine = Some("missing-pack.smolmachine".into());
        record.packed_image_on_storage = true;
        assert!(!mounts_image_layers(&record));
        assert_eq!(
            checkpoint_packed_layers(&record.name, &record).unwrap(),
            None
        );
        validate_capture_profile(&record, false).unwrap();
        record.packed_image_on_storage = false;
        assert!(mounts_image_layers(&record));
        assert!(checkpoint_packed_layers(&record.name, &record).is_err());

        // A pack prepared on the storage disk from a `local:` image keeps that
        // reference across checkpoint capture and restore, without mounting the
        // host's archive on restore or refusing a subsequent capture.
        let mut local_seed = no_network_machine("local:abc");
        local_seed.source_smolmachine = Some("missing-pack.smolmachine".into());
        local_seed.packed_image_on_storage = true;
        assert!(!mounts_image_layers(&local_seed));
        validate_capture_profile(&local_seed, false).unwrap();
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.workload = Some(checkpoint_workload(&local_seed.name, &local_seed).unwrap());
        assert!(checkpoint_image_on_storage(&checkpoint));
        let manifest = PackManifest::new(
            "local:abc".into(),
            "sha256:0".into(),
            "linux/arm64".into(),
            "darwin/arm64".into(),
        );
        let restored = restored_record("restored", &manifest, &checkpoint).unwrap();
        assert!(restored.packed_image_on_storage);
        assert_eq!(restored.local_image_layers_dir(), None);
        assert!(!mounts_image_layers(&restored));
        validate_capture_profile(&restored, false).unwrap();
    }

    #[test]
    fn local_archives_are_portable_but_mutable_rootfs_directories_are_not() {
        validate_capture_profile(&no_network_machine("local:abc"), false).unwrap();
        let record = no_network_machine("local-dir:/srv/rootfs");
        assert!(validate_capture_profile(&record, false)
            .unwrap_err()
            .to_string()
            .contains("host-backed image layers"));
        let mut local = no_network_machine("./saved.tar");
        local.pin_host_fetched_image("local:abc".to_string(), "sha256:aa".to_string());
        validate_capture_profile(&local, false).unwrap();
    }

    #[test]
    fn embedded_image_descriptors_require_their_own_profile_and_safe_assets() {
        let mut checkpoint = minimal_checkpoint_manifest();
        let host = CheckpointHostImage {
            reference: "local:abc".into(),
            config_digest: "sha256:abc".into(),
            archive_size: 512,
            archive_mtime: 42,
            archive: Some(CheckpointAsset {
                path: IMAGE_ARCHIVE_ASSET.into(),
                size: 512,
                sha256: "ab".repeat(32),
            }),
        };
        checkpoint.host_image = Some(host.clone());
        checkpoint.device_profile = DEVICE_PROFILE_PACKED_LAYERS.into();
        assert!(validate_compatibility(&checkpoint).is_err());
        checkpoint.device_profile = DEVICE_PROFILE_IMAGE_ARCHIVE.into();
        validate_compatibility(&checkpoint).unwrap();
        assert!(expected_assets(&checkpoint)
            .iter()
            .any(|(_, path)| *path == IMAGE_ARCHIVE_ASSET));
        let mut old_reader = checkpoint.clone();
        old_reader.host_image.as_mut().unwrap().archive = None;
        assert!(validate_compatibility(&old_reader).is_err());
        for path in ["../image.tar", "/etc/passwd", "checkpoint/other.tar"] {
            let mut invalid = host.clone();
            invalid.archive.as_mut().unwrap().path = path.into();
            assert!(validate_embedded_image(&invalid).is_err());
        }
        let mut invalid = host.clone();
        invalid.archive_size += 1;
        assert!(validate_embedded_image(&invalid).is_err());
        invalid = host.clone();
        invalid.archive.as_mut().unwrap().sha256.clear();
        assert!(validate_embedded_image(&invalid).is_err());
        invalid = host;
        invalid.archive_mtime = u64::MAX;
        assert!(validate_embedded_image(&invalid).is_err());
    }

    #[test]
    fn embedded_image_survives_source_removal_and_refuses_tampering() {
        const CHILD: &str = "SMOLVM_TEST_EMBEDDED_IMAGE";
        if std::env::var_os(CHILD).is_none() {
            let isolated = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "portable_checkpoint::tests::embedded_image_survives_source_removal_and_refuses_tampering", "--nocapture"])
                .env(CHILD, "1").env("SMOLVM_DATA_DIR", isolated.path()).env("HOME", isolated.path()).env("XDG_CACHE_HOME", isolated.path().join("cache")).spawn().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("embedded archive regression timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            return;
        }
        let source = tempfile::tempdir().unwrap();
        let staged = tempfile::tempdir().unwrap();
        let archive = source.path().join("image.tar");
        let manifest = br#"[{"Config":"abcd.json","Layers":[]}]"#;
        let mut tar = tar::Builder::new(std::fs::File::create(&archive).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "manifest.json", &manifest[..])
            .unwrap();
        tar.into_inner().unwrap();
        crate::data::image_source::set_archive_mtime(&archive, 42).unwrap();
        let host =
            stage_checkpoint_host_image(&archive, "local:unpublished", staged.path()).unwrap();
        let expected = std::fs::read(&archive).unwrap();
        std::fs::write(&archive, b"caller replaced the image").unwrap();
        source.close().unwrap();
        let carried = staged.path().join("image-archive.tar");
        let restored = restore_embedded_host_image(&host, &carried).unwrap();
        let cached = crate::data::image_source::archive_file_for_ref(&restored.local).unwrap();
        assert_eq!(std::fs::read(&cached).unwrap(), expected);
        assert_eq!(
            crate::data::image_source::archive_signature(&cached).unwrap(),
            (expected.len() as u64, 42)
        );
        let mut vm = no_network_machine("local:unpublished");
        restored.apply(&mut vm);
        assert_eq!(vm.image_origin_digest, None);
        let mut bytes = std::fs::read(&carried).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&carried, bytes).unwrap();
        assert!(restore_embedded_host_image(&host, &carried)
            .unwrap_err()
            .to_string()
            .contains("integrity"));
    }

    // A checkpoint without an archive names the registry image the host fetches
    // for its guest. The file's author picks that reference, so a login saved
    // on this host must not be what fetches it.
    #[test]
    fn a_checkpoint_named_image_is_fetched_without_this_hosts_registry_login() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const CHILD: &str = "SMOLVM_TEST_CHECKPOINT_IMAGE_LOGIN";
        if std::env::var_os(CHILD).is_none() {
            let isolated = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "portable_checkpoint::tests::a_checkpoint_named_image_is_fetched_without_this_hosts_registry_login",
                    "--nocapture",
                ])
                .env(CHILD, isolated.path().join("config.toml"))
                .env("SMOLVM_CONFIG", isolated.path().join("config.toml"))
                .env("SMOLVM_DATA_DIR", isolated.path())
                .env("HOME", isolated.path())
                .env("XDG_CACHE_HOME", isolated.path().join("cache"))
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let server = runtime.block_on(MockServer::start());
        // A private registry: the image is there for the saved login only.
        let manifest = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#;
        runtime.block_on(async {
            Mock::given(method("GET"))
                .and(path("/v2/team/private/manifests/v1"))
                .and(header("authorization", "Bearer host-secret"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/vnd.oci.image.manifest.v1+json")
                        .set_body_bytes(manifest.to_vec()),
                )
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
                .with_priority(5)
                .mount(&server)
                .await;
        });
        let registry = server.uri().strip_prefix("http://").unwrap().to_string();
        std::fs::write(
            std::env::var_os(CHILD).unwrap(),
            format!(
                "[images.registries.\"{registry}\"]\nusername = \"token\"\npassword = \"host-secret\"\n[machines.registries.\"{registry}\"]\n"
            ),
        )
        .unwrap();
        let reference = format!("{registry}/team/private:v1");

        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.host_image = Some(CheckpointHostImage {
            reference: reference.clone(),
            config_digest: format!("sha256:{}", "0".repeat(64)),
            archive_size: 1,
            archive_mtime: 1,
            archive: None,
        });
        let error = fetch_checkpoint_host_image_blocking(&checkpoint)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("for the restored machine's image"),
            "{error}"
        );
        let requests = runtime.block_on(server.received_requests()).unwrap();
        assert!(!requests.is_empty(), "the registry was never asked");
        assert!(
            requests
                .iter()
                .all(|request| !request.headers.contains_key("authorization")),
            "the checkpoint's image was requested with this host's login"
        );

        // The same login does open the image to a pull this host's user asks for.
        runtime
            .block_on(crate::image_store::authorized_digest(
                &reference,
                &crate::registry::PullAuth::FromConfig,
            ))
            .expect("the saved login is the one the registry accepts");
    }

    #[test]
    fn a_registry_image_the_guest_pulled_keeps_its_reference() {
        let record = no_network_machine("alpine:3.20");
        assert!(!mounts_image_layers(&record));
        let workload = checkpoint_workload(&record.name, &record).unwrap();
        assert_eq!(workload.image, "alpine:3.20");
    }

    #[test]
    fn a_host_image_checkpoint_needs_the_packed_layers_device_profile() {
        let host_image = CheckpointHostImage {
            reference: "python:3.12-slim-bookworm@sha256:feedface".to_string(),
            config_digest: "sha256:c0ffee".to_string(),
            archive_size: 42,
            archive_mtime: 7,
            archive: None,
        };
        let mut metadata = minimal_checkpoint_manifest();
        metadata.host_image = Some(host_image.clone());
        // Without the profile, a runtime would resume without the device.
        let error = validate_compatibility(&metadata).unwrap_err().to_string();
        assert!(error.contains("device profile"), "{error}");

        metadata.device_profile = DEVICE_PROFILE_PACKED_LAYERS.to_string();
        validate_compatibility(&metadata).unwrap();
        metadata.memory.size =
            max_checkpoint_memory_image(metadata.memory_mib, true, None).unwrap();
        validate_compatibility(&metadata).unwrap();
        metadata.memory.size = 1;

        // A runtime that predates host images expects a pack with this
        // profile, so it refuses the checkpoint rather than resume without
        // the image's device.
        let mut older = metadata.clone();
        older.host_image = None;
        let error = validate_compatibility(&older).unwrap_err().to_string();
        assert!(error.contains("device profile"), "{error}");

        // Never both a pack and a fetched image.
        metadata.packed_layers = Some(CheckpointPackedLayers {
            artifact_sha256: "ab".repeat(32),
            footer_checksum: 7,
            registry_ref: None,
            dax_window_bytes: None,
        });
        assert!(validate_compatibility(&metadata).is_err());

        // The manifest round-trips the image, and omits it when absent.
        metadata.packed_layers = None;
        let json = serde_json::to_value(&metadata).unwrap();
        assert_eq!(
            json["host_image"]["reference"],
            "python:3.12-slim-bookworm@sha256:feedface"
        );
        let back: PortableCheckpointManifest = serde_json::from_value(json).unwrap();
        assert_eq!(back.host_image, Some(host_image));
        let json = serde_json::to_value(minimal_checkpoint_manifest()).unwrap();
        assert!(json.get("host_image").is_none());
    }

    #[test]
    fn a_restored_host_image_points_the_record_at_its_archive() {
        let mut record = no_network_machine("python:3.12-slim-bookworm@sha256:feedface");
        RestoredHostImage {
            local: "local:abc".to_string(),
            origin: "python:3.12-slim-bookworm@sha256:feedface".to_string(),
            digest: "sha256:feedface".to_string(),
        }
        .apply(&mut record);
        assert_eq!(record.image.as_deref(), Some("local:abc"));
        assert_eq!(
            record.display_image(),
            Some("python:3.12-slim-bookworm@sha256:feedface")
        );
        // A restored machine can be captured again under the same reference.
        validate_capture_profile(&record, false).unwrap();
        assert_eq!(
            checkpoint_workload(&record.name, &record).unwrap().image,
            "python:3.12-slim-bookworm@sha256:feedface"
        );
    }

    #[test]
    fn a_packed_layers_checkpoint_needs_its_own_device_profile() {
        let packed = CheckpointPackedLayers {
            artifact_sha256: "ab".repeat(32),
            footer_checksum: 7,
            registry_ref: Some("registry.example/library/alpine:latest".to_string()),
            dax_window_bytes: None,
        };
        let mut metadata = minimal_checkpoint_manifest();
        validate_compatibility(&metadata).unwrap();

        // The pack without the profile that says a restore must reattach it.
        metadata.packed_layers = Some(packed.clone());
        let error = validate_compatibility(&metadata).unwrap_err().to_string();
        assert!(error.contains("device profile"), "{error}");

        metadata.device_profile = DEVICE_PROFILE_PACKED_LAYERS.to_string();
        validate_compatibility(&metadata).unwrap();
        metadata.memory.size =
            max_checkpoint_memory_image(metadata.memory_mib, true, None).unwrap();
        validate_compatibility(&metadata).unwrap();
        metadata.memory.size += 1;
        assert!(validate_compatibility(&metadata).is_err());
        metadata.memory.size = 1;

        // And the profile without a pack to reattach.
        metadata.packed_layers = None;
        let error = validate_compatibility(&metadata).unwrap_err().to_string();
        assert!(error.contains("device profile"), "{error}");
    }

    #[test]
    fn checkpoints_without_a_pack_still_read_and_write_the_same() {
        let metadata = minimal_checkpoint_manifest();
        let json = serde_json::to_value(&metadata).unwrap();
        assert!(json.get("packed_layers").is_none());
        let back: PortableCheckpointManifest = serde_json::from_value(json).unwrap();
        assert_eq!(back.packed_layers, None);
    }

    /// A machine's raw storage and overlay disks and its cache layers over
    /// `base`: `cache.qcow2`, over a frozen branch layer when `branched`.
    #[cfg(target_os = "linux")]
    fn cache_disk_machine(vm: &Path, base: &Path, branched: bool) {
        std::fs::create_dir_all(vm).unwrap();
        for name in [
            crate::storage::STORAGE_DISK_FILENAME,
            crate::storage::OVERLAY_DISK_FILENAME,
        ] {
            std::fs::File::create(vm.join(name))
                .unwrap()
                .set_len(1 << 20)
                .unwrap();
        }
        let base = base.to_str().unwrap();
        if branched {
            create_qcow2(&vm.join("cache-parent.qcow2"), base, "raw");
            create_qcow2(&vm.join("cache.qcow2"), "cache-parent.qcow2", "qcow2");
        } else {
            create_qcow2(&vm.join("cache.qcow2"), base, "raw");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_cache_disk_is_captured_down_to_its_base_and_not_the_base() {
        for branched in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("bases/deps-v1.raw");
            std::fs::create_dir_all(base.parent().unwrap()).unwrap();
            std::fs::File::create(&base)
                .unwrap()
                .set_len(64 << 20)
                .unwrap();
            let vm = dir.path().join("vm");
            cache_disk_machine(&vm, &base, branched);
            let checkpoint = dir.path().join("staging/checkpoint");
            let (disks, deferred) = stage_disk_chains_with_links(
                &vm,
                &checkpoint,
                None,
                None,
                Some(&base.canonicalize().unwrap()),
                false,
                false,
            )
            .unwrap();
            let roles: Vec<_> = disks.iter().map(|disk| disk.role.as_str()).collect();
            assert_eq!(roles, ["storage", "overlay", "cache"]);
            let cache = &disks[2];
            assert_eq!(cache.files.len(), if branched { 2 } else { 1 });
            assert!(cache.files.iter().all(|file| file.format == "qcow2"));
            assert_eq!(cache.files[0].target, "cache.qcow2");
            validate_disk_manifest(&disks, true).unwrap();
            assert!(validate_disk_manifest(&disks, false).is_err());
            assert!(validate_disk_manifest(&disks[..2], true).is_err());
            // The deepest layer names the placeholder, never this host's base.
            let mut collector = AssetCollector::new(dir.path().join("staging")).unwrap();
            deferred.pack_from_source(&mut collector).unwrap();
            let archive = dir.path().join("assets.tar.zst");
            collector.compress(&archive, false).unwrap();
            let out = dir.path().join("out");
            smolvm_pack::assets::decompress_assets_from_file(&archive, &out).unwrap();
            let deepest = cache.files.len() - 1;
            let packed = out.join(format!("checkpoint/disks/cache/{deepest}"));
            let packed = if packed.exists() {
                packed
            } else {
                checkpoint.join(format!("disks/cache/{deepest}"))
            };
            assert_eq!(
                inspect_qcow2(&packed).unwrap().0.as_deref(),
                Some(CACHE_BASE_TARGET)
            );
            for (index, _) in cache.files.iter().enumerate() {
                let staged = out.join(format!("checkpoint/disks/cache/{index}"));
                let staged = if staged.exists() {
                    staged
                } else {
                    checkpoint.join(format!("disks/cache/{index}"))
                };
                verify_qcow2_backing(&staged, cache, index).unwrap();
            }
            // A pause's record of the disks keeps the base apart from the
            // chains the checkpoint holds.
            let identity = disk_chain_identity(&vm).unwrap();
            let base_lines: Vec<_> = identity
                .lines()
                .filter(|line| line.starts_with("cache-base\t"))
                .collect();
            assert_eq!(base_lines.len(), 1, "{identity}");
            assert!(base_lines[0].ends_with(base.to_str().unwrap()));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_cache_layer_that_left_its_base_is_not_captured() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("deps-v1.raw");
        let other = dir.path().join("deps-v2.raw");
        for path in [&base, &other] {
            std::fs::File::create(path)
                .unwrap()
                .set_len(1 << 20)
                .unwrap();
        }
        let vm = dir.path().join("vm");
        cache_disk_machine(&vm, &base, false);
        let Err(error) = stage_disk_chains_with_links(
            &vm,
            &dir.path().join("checkpoint"),
            None,
            None,
            Some(&other.canonicalize().unwrap()),
            false,
            false,
        ) else {
            panic!("a cache layer over another base was captured");
        };
        // No retry can capture it: refused as the request, naming the bottom.
        assert!(matches!(error, Error::Config { .. }), "{error:?}");
        let message = error.to_string();
        assert!(message.contains(CACHE_LAYERS_OFF_BASE), "{message}");
        assert!(message.contains("deps-v1.raw"), "{message}");
    }

    /// A cache chain a flatten folded its base into (a layer with no backing)
    /// is refused before the source is paused, naming where the chain ends,
    /// while a chain that reaches its base, branched or not, passes.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cache_chain_off_its_base_is_refused_before_the_pause() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("cdisk-v87.raw");
        std::fs::File::create(&base)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        let base = base.canonicalize().unwrap();
        for branched in [false, true] {
            let vm = dir.path().join(format!("vm-{branched}"));
            cache_disk_machine(&vm, &base, branched);
            ensure_cache_layers_on_base(&vm, &base).unwrap();
        }
        // No cache layer yet: left to staging.
        let bare = dir.path().join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        ensure_cache_layers_on_base(&bare, &base).unwrap();

        let vm = dir.path().join("flattened");
        std::fs::create_dir_all(vm.join("d/456c85d3")).unwrap();
        let folded = vm.join("d/456c85d3/cache.base.qcow2");
        std::fs::File::create(&folded)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        create_qcow2(&vm.join("cache.qcow2"), folded.to_str().unwrap(), "raw");
        let error = ensure_cache_layers_on_base(&vm, &base).unwrap_err();
        assert!(matches!(error, Error::Config { .. }), "{error:?}");
        let message = error.to_string();
        assert!(message.contains(CACHE_LAYERS_OFF_BASE), "{message}");
        assert!(message.contains("d/456c85d3/cache.base.qcow2"), "{message}");
        assert!(message.contains("cdisk-v87.raw"), "{message}");
    }

    /// A slot captured over a file and restored over a base on a volume reads it
    /// as raw, even one a machine wrote a qcow2 header into, and back again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_restored_cache_layer_declares_the_format_of_the_base_under_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cd-v1.qcow2");
        create_qcow2(&file, "", "");
        let volume = dir.path().join(".volumes/cd-v2.qcow2/mnt/cd-v2.qcow2");
        std::fs::create_dir_all(volume.parent().unwrap()).unwrap();
        std::fs::copy(&file, &volume).unwrap();
        let layer = dir.path().join("cache.qcow2");
        create_qcow2(&layer, file.to_str().unwrap(), "qcow2");
        for (base, format) in [(&volume, "raw"), (&file, "qcow2")] {
            set_qcow2_backing_format(&layer, base).unwrap();
            let (backing, declared) = inspect_qcow2(&layer).unwrap();
            assert_eq!(backing.as_deref(), file.to_str());
            assert_eq!(declared.as_deref(), Some(format));
        }
    }

    #[test]
    fn a_cache_disk_checkpoint_restores_only_over_the_same_base() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("deps-v1.raw");
        std::fs::write(&base, b"the published cache").unwrap();
        let cache = crate::data::disk::CacheDisk {
            base: base.clone(),
            mount_path: "/cache".into(),
            slot: false,
        };
        let captured = PortableCheckpointManifest {
            memory_kept_beside: false,
            volumes: Vec::new(),
            cache_disk: Some(smolvm_pack::format::CheckpointCacheDisk {
                base: "deps-v1.raw".into(),
                sha256: cache.base_digest().unwrap(),
                mount_path: "/cache".into(),
                slot: false,
                slot_bytes: None,
            }),
            ..minimal_checkpoint_manifest()
        };
        let plain = minimal_checkpoint_manifest();

        assert_eq!(resolve_cache_base(&plain, None).unwrap(), None);
        assert_eq!(
            resolve_cache_base(&captured, Some(&cache)).unwrap(),
            Some(base.canonicalize().unwrap())
        );
        // A cache disk the checkpoint's guest never had.
        assert!(resolve_cache_base(&plain, Some(&cache)).is_err());
        // No base, or another one, for a guest that has one.
        let missing = resolve_cache_base(&captured, None).unwrap_err().to_string();
        assert!(missing.contains("deps-v1.raw"), "{missing}");
        let elsewhere = crate::data::disk::CacheDisk {
            mount_path: "/mnt/cache".into(),
            ..cache.clone()
        };
        assert!(resolve_cache_base(&captured, Some(&elsewhere)).is_err());
        let other = dir.path().join("deps-v2.raw");
        std::fs::write(&other, b"a later cache").unwrap();
        let wrong = crate::data::disk::CacheDisk {
            base: other,
            mount_path: "/cache".into(),
            slot: false,
        };
        let error = resolve_cache_base(&captured, Some(&wrong))
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not the base"), "{error}");
        // The install itself expects the cache chain such a checkpoint holds.
        let installed = install_with(dir.path(), dir.path(), &captured, false, None, None)
            .unwrap_err()
            .to_string();
        assert!(installed.contains("cache disk chains"), "{installed}");
    }

    /// A slot was never mounted, so any cache that fits the device the guest
    /// saw restores under it; one that does not fit, or mounts elsewhere, is refused.
    #[test]
    fn a_cache_slot_checkpoint_restores_with_any_cache_that_fits() {
        let dir = tempfile::tempdir().unwrap();
        let slot_base = dir.path().join("slot.raw");
        std::fs::write(&slot_base, vec![0u8; 64]).unwrap();
        let captured = PortableCheckpointManifest {
            memory_kept_beside: false,
            volumes: Vec::new(),
            cache_disk: Some(smolvm_pack::format::CheckpointCacheDisk {
                base: "slot.raw".into(),
                sha256: "00".repeat(32),
                mount_path: "/cache".into(),
                slot: true,
                slot_bytes: Some(64),
            }),
            ..minimal_checkpoint_manifest()
        };
        let project = dir.path().join("project-a.raw");
        std::fs::write(&project, vec![7u8; 48]).unwrap();
        let fits = crate::data::disk::CacheDisk {
            base: project.clone(),
            mount_path: "/cache".into(),
            slot: false,
        };
        assert_eq!(
            resolve_cache_base(&captured, Some(&fits)).unwrap(),
            Some(project.canonicalize().unwrap())
        );
        let big = dir.path().join("project-b.raw");
        std::fs::write(&big, vec![7u8; 65]).unwrap();
        let too_big = crate::data::disk::CacheDisk {
            base: big,
            ..fits.clone()
        };
        let error = resolve_cache_base(&captured, Some(&too_big))
            .unwrap_err()
            .to_string();
        assert!(error.contains("larger than"), "{error}");
        let elsewhere = crate::data::disk::CacheDisk {
            mount_path: "/mnt/cache".into(),
            ..fits
        };
        assert!(resolve_cache_base(&captured, Some(&elsewhere)).is_err());
    }

    /// The smallest manifest this host accepts, for tests of the validator.
    fn minimal_checkpoint_manifest() -> PortableCheckpointManifest {
        super::test_checkpoint_manifest()
    }

    #[test]
    fn credential_bindings_survive_capture_and_restore() {
        let mut record = VmRecord::new("cred".to_string(), 2, 1024, Vec::new(), Vec::new(), true);
        record.image = Some("alpine:3.20".to_string());
        let policy: smolvm_protocol::CredentialPolicy = serde_json::from_str(
            r#"{"credentials":[{"name":"mytok","environment_variable":"MY_API_TOKEN","allowed_hosts":["httpbin.org"]}]}"#,
        )
        .unwrap();
        record.credential_policy = Some(policy.clone());
        record.credential_placeholders =
            [("mytok".to_string(), "SMOL_PLACEHOLDER_MYTOK_AA".to_string())].into();

        // Capture: the envelope carries the policy and the exact placeholders
        // the captured workload holds.
        let network = checkpoint_network(&record);
        assert_eq!(network.credential_policy.as_ref(), Some(&policy));
        assert_eq!(
            network
                .credential_placeholders
                .get("mytok")
                .map(String::as_str),
            Some("SMOL_PLACEHOLDER_MYTOK_AA")
        );

        // Restore: the record gets them back unchanged, so a placeholder the
        // workload kept (in captured RAM or a config file) still matches the
        // interceptor instead of traveling upstream verbatim.
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.network = Some(network);
        let manifest = smolvm_pack::format::PackManifest::new(
            "alpine:3.20".to_string(),
            "sha256:0".to_string(),
            "linux/arm64".to_string(),
            "darwin/arm64".to_string(),
        );
        let restored = restored_record("cred-restored", &manifest, &checkpoint).unwrap();
        assert_eq!(restored.credential_policy.as_ref(), Some(&policy));
        // The artifact named the variables, so this host's environment is
        // never read for them: values come only from supply_credential_values.
        assert!(restored.credentials_supplied_by_api);
        assert!(
            crate::credentials::CredentialLaunch::for_record("cred-restored", &restored)
                .unwrap()
                .supplied_only
        );
        assert_eq!(
            restored.credential_placeholders,
            record.credential_placeholders
        );

        // A hand-edited artifact carrying a policy `create` would refuse is
        // refused at restore too.
        let bad: smolvm_protocol::CredentialPolicy = serde_json::from_str(
            r#"{"credentials":[{"name":"mytok","environment_variable":"MY_API_TOKEN","allowed_hosts":["*"]}]}"#,
        )
        .unwrap();
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.network = Some(CheckpointNetwork {
            credential_policy: Some(bad),
            ..CheckpointNetwork::default()
        });
        assert!(restored_record("cred-restored", &manifest, &checkpoint).is_err());
    }

    #[test]
    fn an_interceptor_requirement_survives_checkpoint_restore() {
        let mut record = VmRecord::new("intercepted".into(), 2, 1024, Vec::new(), Vec::new(), true);
        record.external_interceptor_required = true;
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.network = Some(checkpoint_network(&record));
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://intercepted".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let restored = restored_record("intercepted-restored", &manifest, &checkpoint).unwrap();
        assert!(restored.external_interceptor_required);
        assert!(!restored.mediated_egress_required);

        record.external_interceptor_required = false;
        checkpoint.network = Some(checkpoint_network(&record));
        let restored = restored_record("plain-restored", &manifest, &checkpoint).unwrap();
        assert!(!restored.external_interceptor_required);
    }

    #[test]
    fn mediated_rules_and_rebind_requirement_survive_checkpoint_restore() {
        let mut record = VmRecord::new("mediated".into(), 2, 1024, Vec::new(), Vec::new(), true);
        record.egress_rules = vec![smolvm_protocol::EgressRule {
            transport: Some(smolvm_protocol::FlowTransport::Tcp),
            cidr: Some("1.1.1.1/32".into()),
            ports: None,
            action: smolvm_protocol::RuleAction::Redirect,
        }];
        record.mediated_egress_required = true;
        let mut checkpoint = minimal_checkpoint_manifest();
        checkpoint.network = Some(checkpoint_network(&record));
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://mediated".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let restored = restored_record("mediated-restored", &manifest, &checkpoint).unwrap();
        assert_eq!(restored.egress_rules, record.egress_rules);
        assert!(restored.mediated_egress_required && restored.external_interceptor_required);

        checkpoint.network.as_mut().unwrap().egress_rules[0].cidr = Some("invalid".into());
        assert!(restored_record("bad-mediated", &manifest, &checkpoint).is_err());
    }

    /// A restore resolves as embedded for every caller, an API client too, so
    /// roots named on a restore reach the guest only, never the interceptor.
    #[test]
    fn roots_named_on_a_restore_do_not_extend_the_interceptors_trust() {
        let mut checkpoint = minimal_checkpoint_manifest();
        // Captured with the roots mount, so roots may be named again.
        checkpoint.settings.extra_ca_roots_mount = true;
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://roots".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        let restored = restored_record_with(
            "roots-restored",
            &manifest,
            &checkpoint,
            crate::machine_spec::CreateSpec {
                extra_ca_roots: Some(pem),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(restored.extra_ca_roots.is_some());
        assert!(!restored.operator_ca_roots);
    }

    #[test]
    fn unreleased_checkpoint_versions_are_rejected() {
        let mut metadata = minimal_checkpoint_manifest();
        validate_compatibility(&metadata).unwrap();
        metadata.version = FORMAT_VERSION - 1;
        assert!(validate_compatibility(&metadata).is_err());
        // A history file needs its own version, and only that version.
        metadata.payload = smolvm_pack::format::CheckpointLayout::Chunked;
        metadata.version = FORMAT_VERSION;
        assert!(validate_compatibility(&metadata).is_err());
        metadata.version = HISTORY_FORMAT_VERSION;
        validate_compatibility(&metadata).unwrap();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn linux_cpu_vendor_parser_is_bounded_and_first_processor_only() {
        assert_eq!(
            linux_cpu_vendor(
                "processor: 0\nvendor_id: GenuineIntel\n\nprocessor: 1\nvendor_id: Other\n"
            ),
            Some("GenuineIntel".to_string())
        );
        assert_eq!(linux_cpu_vendor("processor: 0\nmodel: 1\n\n"), None);
        let oversized = "x".repeat(65);
        assert_eq!(
            linux_cpu_vendor(&format!("vendor_id: {oversized}\n\n")),
            None
        );
    }
}

#[cfg(test)]
mod aarch64_feature_contract_tests {
    //! Fixtures are real `sysctl -a` output shapes from an M1 Pro
    //! (MacBookPro18,3) and an M4 Max (Mac16,6), captured 2026-08-30.
    use super::missing_features;

    /// Asking for the `hw.optional` subtree reads the same features as
    /// parsing all of `sysctl -a`, and a repeat answers from the cache.
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn host_features_match_a_full_sysctl_read() {
        let all = std::process::Command::new(super::MACOS_SYSCTL)
            .arg("-a")
            .output()
            .unwrap();
        let mut expected = super::parse_macos_features(&String::from_utf8_lossy(&all.stdout));
        expected.retain(|name| !super::is_masked_from_guest(name));
        expected.sort();
        expected.dedup();
        assert!(!expected.is_empty());
        assert_eq!(super::aarch64_guest_features().unwrap(), expected);
        assert_eq!(super::aarch64_guest_features().unwrap(), expected);
    }

    fn v(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// The twenty features an M4 Max has that an M1 Pro does not, minus SME
    /// (masked from every guest), leaves these ten.
    const M4_ONLY: &[&str] = &[
        "FEAT_AFP",
        "FEAT_BF16",
        "FEAT_BTI",
        "FEAT_ECV",
        "FEAT_FPAC",
        "FEAT_FPACCOMBINE",
        "FEAT_I8MM",
        "FEAT_PAuth2",
        "FEAT_RPRES",
        "FEAT_WFxT",
    ];
    /// The one feature an M1 Pro has that an M4 Max does not.
    const M1_ONLY: &[&str] = &["FEAT_SSBS"];
    const SHARED: &[&str] = &["FEAT_LSE", "FEAT_FP16", "FEAT_DotProd", "FEAT_PAuth"];

    fn m4() -> Vec<String> {
        let mut f = v(SHARED);
        f.extend(v(M4_ONLY));
        f
    }
    fn m1() -> Vec<String> {
        let mut f = v(SHARED);
        f.extend(v(M1_ONLY));
        f
    }

    #[test]
    fn a_host_with_the_same_features_accepts_the_checkpoint() {
        assert!(missing_features(&m4(), &m4()).is_empty());
    }

    /// Extra features on the destination are harmless: the guest already decided
    /// at boot what it would use.
    #[test]
    fn a_richer_host_accepts_a_leaner_checkpoint() {
        let lean = v(SHARED);
        assert!(missing_features(&lean, &m4()).is_empty());
    }

    /// The case the whole contract exists for: a guest that probed an M4 cannot
    /// resume where those instructions do not exist.
    #[test]
    fn an_m4_checkpoint_is_refused_on_an_m1() {
        let missing = missing_features(&m4(), &m1());
        // RPRES is not required, so an M4 checkpoint also restores on
        // Neoverse V2 cloud hosts, which lack it.
        let mut expected = v(M4_ONLY);
        expected.retain(|name| name != "FEAT_RPRES");
        assert_eq!(
            missing, expected,
            "every M4-only feature that adds instructions must be reported"
        );
        assert!(missing.contains(&"FEAT_BF16".to_string()));
        assert!(missing.contains(&"FEAT_I8MM".to_string()));
    }

    /// Newer is NOT automatically a superset, so "older to newer is safe" is
    /// wrong as a rule. The M4 Max lacks FEAT_SSBS, which the M1 Pro has — these
    /// two are unordered and both directions must be refused.
    #[test]
    fn newer_silicon_is_not_automatically_a_superset() {
        let missing = missing_features(&m1(), &m4());
        assert_eq!(
            missing,
            v(M1_ONLY),
            "an M1 checkpoint must be refused on an M4 over FEAT_SSBS"
        );
    }

    /// SME must never reach the contract: libkrun masks it out of every guest,
    /// so recording it would refuse checkpoints over a feature no guest can use.
    #[test]
    fn sme_is_excluded_from_the_contract() {
        use super::is_masked_from_guest;
        for name in [
            "FEAT_SME",
            "FEAT_SME2",
            "FEAT_SME_F64F64",
            "SME_I8I32",
            "SME_B16F32",
        ] {
            assert!(is_masked_from_guest(name), "{name} must be masked");
        }
        for name in ["FEAT_BF16", "FEAT_I8MM", "FEAT_SSBS", "FEAT_LSE"] {
            assert!(!is_masked_from_guest(name), "{name} must be kept");
        }
    }

    /// SSBS is `ID_AA64PFR1_EL1` bits 7:4; the bits either side (BT, MTE)
    /// must not count.
    #[test]
    fn ssbs_is_read_from_its_id_register_field() {
        use super::id_aa64pfr1_has_ssbs;
        assert!(id_aa64pfr1_has_ssbs(0x10));
        assert!(id_aa64pfr1_has_ssbs(0x20));
        assert!(!id_aa64pfr1_has_ssbs(0x0));
        assert!(
            !id_aa64pfr1_has_ssbs(0x1 | 0x100),
            "BT and MTE are not SSBS"
        );
    }

    #[test]
    fn macos_sysctl_output_is_parsed() {
        use super::parse_macos_features;
        let out = "hw.optional.arm.FEAT_BF16: 1\n\
                   hw.optional.arm.FEAT_SSBS: 0\n\
                   hw.optional.arm.FEAT_I8MM: 1\n\
                   hw.optional.floatingpoint: 1\n\
                   hw.memsize: 38654705664\n";
        let got = parse_macos_features(out);
        assert_eq!(
            got,
            vec![
                "FEAT_BF16".to_string(),
                "FEAT_I8MM".to_string(),
                "FEAT_FP".to_string()
            ]
        );
    }

    #[test]
    fn linux_guest_features_match_mac_names_without_accepting_missing_instructions() {
        let linux = v(&[
            "FEAT_FP",
            "FEAT_ASIMD",
            "FEAT_ATOMICS",
            "FEAT_ASIMDDP",
            "FEAT_ASIMDFHM",
            "FEAT_ASIMDRDM",
            "FEAT_FPHP",
            "FEAT_ASIMDHP",
            "FEAT_ILRCPC",
            "FEAT_USCAT",
            "FEAT_DCPOP",
            "FEAT_DCPODP",
            "FEAT_SHA2",
            "FEAT_FLAGM",
            "FEAT_FLAGM2",
            "FEAT_FRINT",
            "FEAT_CPUID",
            "FEAT_EVTSTRM",
        ]);
        let mac = v(&[
            "FEAT_FP",
            "AdvSIMD",
            "FEAT_LSE",
            "FEAT_DotProd",
            "FEAT_FHM",
            "FEAT_RDM",
            "FEAT_FP16",
            "FEAT_LRCPC2",
            "FEAT_LSE2",
            "FEAT_DPB",
            "FEAT_DPB2",
            "FEAT_SHA256",
            "FEAT_FlagM",
            "FEAT_FlagM2",
            "FEAT_FRINTTS",
        ]);
        assert!(missing_features(&linux, &mac).is_empty());
        assert!(missing_features(&mac, &linux).is_empty());
        let no_lse: Vec<_> = mac
            .iter()
            .filter(|name| name.as_str() != "FEAT_LSE")
            .cloned()
            .collect();
        assert_eq!(missing_features(&linux, &no_lse), v(&["FEAT_ATOMICS"]));
        let mut future = linux;
        future.extend(v(&["FEAT_BF16", "FEAT_I8MM", "FEAT_FUTURE_UNKNOWN"]));
        assert_eq!(
            missing_features(&future, &mac),
            v(&["FEAT_BF16", "FEAT_I8MM", "FEAT_FUTURE_UNKNOWN"])
        );
        assert_eq!(
            missing_features(&v(&["FEAT_FP16"]), &v(&["FEAT_FPHP"])),
            v(&["FEAT_FP16"])
        );
        assert_eq!(
            missing_features(&v(&["FEAT_FP16"]), &v(&["FEAT_ASIMDHP"])),
            v(&["FEAT_FP16"])
        );
    }

    #[test]
    fn linux_cpuinfo_features_are_normalised() {
        use super::parse_linux_features;
        let cpuinfo = "processor\t: 0\n\
                       Features\t: fp asimd bf16 i8mm\n\
                       CPU part\t: 0xd4f\n\
                       \n\
                       processor\t: 1\n\
                       Features\t: fp\n";
        let got = parse_linux_features(cpuinfo);
        assert_eq!(
            got,
            vec![
                "FEAT_FP".to_string(),
                "FEAT_ASIMD".to_string(),
                "FEAT_BF16".to_string(),
                "FEAT_I8MM".to_string()
            ],
            "only the first processor block, upper-cased"
        );
    }
}

#[cfg(test)]
mod aarch64_live_host_tests {
    /// Enumerates THIS machine. Proves the contract is built from real hardware
    /// rather than only from fixtures, and that SME never reaches it.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn this_host_reports_a_usable_feature_set() {
        let features = super::aarch64_guest_features().expect("enumerate host features");
        assert!(
            features.len() > 10,
            "expected a real feature set, got {features:?}"
        );
        assert!(
            !features.iter().any(|f| f.contains("SME")),
            "SME is masked from guests and must not be in the contract: {features:?}"
        );
        let mut sorted = features.clone();
        sorted.sort();
        assert_eq!(sorted, features, "contract must be sorted for stability");
        eprintln!("host provides {} guest-visible features", features.len());
    }
}

#[cfg(test)]
mod lineage_id_tests {
    use super::*;
    use smolvm_pack::format::{CheckpointBase, CheckpointGeneration, CheckpointLineage};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn lineage(id: &str, parent: Option<&str>) -> CheckpointLineage {
        CheckpointLineage {
            id: id.into(),
            parent: parent.map(Into::into),
            machine: "m".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn a_lineage_id_that_is_not_a_checkpoint_id_is_rejected() {
        let mut good = test_checkpoint_manifest();
        good.lineage = Some(lineage(ID, Some(ID)));
        good.base = Some(CheckpointBase {
            id: ID.into(),
            index_sha256: "x".into(),
        });
        good.history = vec![CheckpointGeneration {
            lineage: lineage(ID, Some(ID)),
            data_bytes: 0,
        }];
        validate_lineage_ids(&good).unwrap();

        for bad in [
            "/etc/planted",
            "../escape",
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "/dev/zero",
        ] {
            let mut id = good.clone();
            id.lineage = Some(lineage(bad, None));
            let mut parent = good.clone();
            parent.lineage = Some(lineage(ID, Some(bad)));
            let mut base = good.clone();
            base.base = Some(CheckpointBase {
                id: bad.into(),
                index_sha256: "x".into(),
            });
            let mut history = good.clone();
            history.history[0].lineage = lineage(ID, Some(bad));
            for manifest in [id, parent, base, history] {
                assert!(validate_lineage_ids(&manifest).is_err(), "{bad:?} accepted");
                assert!(
                    validate_compatibility(&manifest).is_err(),
                    "{bad:?} accepted"
                );
            }
        }
    }
}

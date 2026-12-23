//! Disk image helpers: sparse creation, template/copy-on-write cloning, and
//! resizing of the raw VM disk images.

use crate::data::consts::BYTES_PER_GIB;
use crate::data::disk::DiskType;
use crate::error::{Error, Result};
use crate::platform::Os;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

mod backing_rewrite;

#[cfg(test)]
pub(crate) use backing_rewrite::interrupt_backing_rewrite_for_test;

/// Complete a backing-path update interrupted during migration before its
/// possibly partial header is inspected. Migration serializes these operations.
pub(crate) fn recover_qcow2_backing_rewrite(path: &Path) -> Result<()> {
    backing_rewrite::recover(path)
        .map_err(|e| Error::storage("recover qcow2 backing", e.to_string()))
}

/// Common search paths for e2fsprogs tools (mkfs.ext4, e2fsck, resize2fs).
const E2FSPROGS_PATH_PREFIXES: &[&str] = &[
    "/opt/homebrew/opt/e2fsprogs/sbin", // macOS ARM (Homebrew)
    "/usr/local/opt/e2fsprogs/sbin",    // macOS Intel (Homebrew)
    "/opt/homebrew/sbin",               // macOS ARM (Homebrew alt)
    "/usr/local/sbin",                  // macOS Intel (Homebrew alt)
    "/sbin",                            // Linux
    "/usr/sbin",                        // Linux alt
];

/// Find an e2fsprogs tool by name (e.g., "mkfs.ext4", "e2fsck", "resize2fs").
///
/// Searches common installation paths, then falls back to PATH lookup.
pub(crate) fn find_e2fsprogs_tool(name: &str) -> Option<String> {
    for prefix in E2FSPROGS_PATH_PREFIXES {
        let path = format!("{}/{}", prefix, name);
        if Path::new(&path).exists() {
            return Some(path);
        }
    }

    if std::process::Command::new(name)
        // Every e2fsprogs tool we care about supports `--version`; this is
        // the cheapest non-destructive probe that confirms the binary is
        // present on PATH and executable before we try to use it for real.
        .arg("--version")
        .output()
        .is_ok()
    {
        return Some(name.to_string());
    }

    None
}

/// Create a sparse disk image file.
pub(crate) fn create_sparse_disk<D: DiskType>(path: &Path, size_bytes: u64) -> Result<()> {
    use std::fs::OpenOptions;

    tracing::info!(
        path = %path.display(),
        disk_type = D::NAME,
        size_gb = size_bytes / BYTES_PER_GIB,
        "creating sparse {} disk",
        D::NAME,
    );

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::storage("create sparse disk", e.to_string()))?;
    write_last_byte(
        &mut file,
        size_bytes,
        "seek to create disk",
        "write disk tail",
    )
}

/// Copy a disk from a pre-formatted template, resizing to target size.
///
/// On macOS, uses `clonefile()` for instant APFS copy-on-write cloning.
/// On Linux, uses reflinks when available. Both platforms fall back to a
/// sparse copy when the destination cannot share the source extents.
pub(crate) fn copy_disk_from_template<D: DiskType>(
    disk_path: &Path,
    size_bytes: u64,
    template_path: &Path,
) -> Result<()> {
    tracing::info!(
        template = %template_path.display(),
        target = %disk_path.display(),
        disk_type = D::NAME,
        "copying {} from template",
        D::NAME,
    );

    if let Some(parent) = disk_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Error::storage("create directory", e.to_string()))?;
    }

    clone_or_copy_file(template_path, disk_path)?;
    // Everything below goes through the copy's own descriptor: the machine's
    // directory may belong to its VMM, which could swap the name for a link.
    let copy = open_disk(disk_path, false)
        .map_err(|e| Error::storage("open copied disk", e.to_string()))?;
    // The machine's own disk is writable by its owner whatever mode the template
    // carries. A clone keeps the source's mode, and a template left 0444 made every
    // new disk read-only: a VMM that drops to its machine's uid refused to boot
    // them (2026-11-25), and a non-root host could not even resize the copy below.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        copy.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| Error::storage("set copied disk mode", e.to_string()))?;
    }
    // The same file, now writable, reopened through its descriptor.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(descriptor_path(&copy, disk_path))
        .map_err(|e| Error::storage("open for resize", e.to_string()))?;

    // The default overlay may already have a full-size ext4. With a compact
    // template the guest grows the filesystem to the requested size at boot.
    let current_size = file
        .metadata()
        .map_err(|e| Error::storage("read copied disk metadata", e.to_string()))?
        .len();
    if current_size < size_bytes {
        write_last_byte(&mut file, size_bytes, "seek for resize", "extend disk")?;
    } else if current_size > size_bytes {
        // A request below the template's size is a promise about an upper
        // bound (a quota, a dense host), so it is honored rather than rounded
        // up. The disk has to be cut down here, before the first boot: the
        // guest grows the filesystem to its block device at every boot, so a
        // file left at the template size would simply grow back.
        //
        // The shipped template is a small filesystem at the front of a large
        // sparse file, so the filesystem usually fits already and cutting the
        // file is enough; the guest grows it to the disk. Only a filesystem
        // that really is larger than the request needs resize2fs.
        let opened = descriptor_path(&file, disk_path);
        let fits = ext4_filesystem_bytes(&opened).is_some_and(|fs| fs <= size_bytes);
        if fits {
            file.set_len(size_bytes)
                .map_err(|e| Error::storage("truncate disk", e.to_string()))?;
        } else {
            shrink_ext4_image::<D>(&file, &opened, size_bytes)?;
        }
    }

    tracing::info!(
        path = %disk_path.display(),
        disk_type = D::NAME,
        "{} copied from template",
        D::NAME
    );
    Ok(())
}

/// Size in bytes of the ext4 filesystem at the start of `disk_path`, read from
/// its superblock, or `None` when there is no ext4 filesystem there.
pub(crate) fn ext4_filesystem_bytes(disk_path: &Path) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    const SUPERBLOCK_OFFSET: u64 = 1024;
    const EXT4_MAGIC: u16 = 0xEF53;
    const INCOMPAT_64BIT: u32 = 0x80;
    let mut sb = [0u8; 1024];
    let mut file = std::fs::File::open(disk_path).ok()?;
    file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET)).ok()?;
    file.read_exact(&mut sb).ok()?;
    let u16_at = |o: usize| u16::from_le_bytes([sb[o], sb[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes(sb[o..o + 4].try_into().expect("4 bytes"));
    if u16_at(0x38) != EXT4_MAGIC {
        return None;
    }
    let log_block_size = u32_at(0x18);
    if log_block_size > 6 {
        return None;
    }
    let block_size = 1024u64 << log_block_size;
    let mut blocks = u64::from(u32_at(0x04));
    if u32_at(0x60) & INCOMPAT_64BIT != 0 {
        blocks |= u64::from(u32_at(0x150)) << 32;
    }
    blocks.checked_mul(block_size)
}

/// Shrink the ext4 filesystem in `disk_path` to `size_bytes` and truncate
/// the sparse file to match, so the guest's block device and filesystem
/// agree on the requested size. `disk_path` reads the file behind `file`
/// (its descriptor, see [`descriptor_path`]), so resize2fs never follows a
/// name a machine's VMM swapped.
fn shrink_ext4_image<D: DiskType>(
    file: &std::fs::File,
    disk_path: &Path,
    size_bytes: u64,
) -> Result<()> {
    let resize2fs = find_e2fsprogs_tool("resize2fs").ok_or_else(|| {
        let hint = if Os::current().is_macos() {
            "On macOS, install with: brew install e2fsprogs"
        } else {
            "On Linux, install with: apt install e2fsprogs (or equivalent)"
        };
        Error::storage(
            "find resize2fs",
            format!(
                "resize2fs not found - required to create a {} disk smaller than the {} GiB template.\n  {}",
                D::NAME,
                D::DEFAULT_SIZE_GIB,
                hint
            ),
        )
    })?;
    tracing::info!(
        path = %disk_path.display(),
        disk_type = D::NAME,
        size_gib = size_bytes / BYTES_PER_GIB,
        "shrinking {} filesystem below the template size",
        D::NAME
    );
    // Kibibytes keep the request exact for any block size; `-f` skips the
    // fsck requirement, which a freshly cloned, never-mounted template meets.
    let output = std::process::Command::new(&resize2fs)
        .arg("-f")
        .arg(disk_path)
        .arg(format!("{}K", size_bytes / 1024))
        .output()
        .map_err(|e| Error::storage("run resize2fs", e.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = if stderr.contains("No space left") {
            format!(
                "{} GiB cannot hold the template filesystem's contents; ask for a larger disk",
                size_bytes / BYTES_PER_GIB
            )
        } else {
            stderr.trim().to_string()
        };
        return Err(Error::storage(
            "shrink disk",
            format!("resize2fs failed for {}: {detail}", disk_path.display()),
        ));
    }
    file.set_len(size_bytes)
        .map_err(|e| Error::storage("truncate disk", e.to_string()))?;
    Ok(())
}

/// Open the disk at `path`, for writing when `write`, never through a link at
/// its name and only a regular file: a machine's disks sit in a directory its
/// VMM may own.
pub(crate) fn open_disk(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    let file = crate::nofollow::open_file(path, write)?;
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Open `path` read-only to inspect it, never blocking on a FIFO put at the
/// name, and only a regular file. Unlike [`open_disk`] a link at the name is
/// followed: a backing a chain names by a linked path is still read.
pub(crate) fn open_disk_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// A path another process (resize2fs, mkfs) can open to reach the file
/// behind `file`, which was opened from `path`: this process's descriptor on
/// Linux, so a name swapped since is never followed; elsewhere `path`.
pub(crate) fn descriptor_path(file: &std::fs::File, path: &Path) -> std::path::PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = path;
        std::path::PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            file.as_raw_fd()
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        path.to_path_buf()
    }
}

/// Expand a sparse disk image file to a new size.
pub(crate) fn expand_sparse_disk<D: DiskType>(path: &Path, new_size_gb: u64) -> Result<()> {
    // Use checked_mul so an absurd request (e.g. 2^34 GiB) returns a clean
    // error instead of overflowing u64 — which would debug-panic or, in release,
    // wrap to a tiny/zero byte count and silently truncate the sparse file.
    let new_size_bytes = new_size_gb.checked_mul(BYTES_PER_GIB).ok_or_else(|| {
        Error::storage(
            "expand disk",
            format!(
                "requested size {} GiB is too large (overflows the maximum addressable byte count)",
                new_size_gb
            ),
        )
    })?;
    // One descriptor for every read and write below: the machine's directory
    // may be its VMM's, which could swap the disk's name for a link.
    let mut file = open_disk(path, true)
        .map_err(|e| Error::storage("open disk for expansion", e.to_string()))?;
    // A qcow2 disk's size is its header's virtual size, not its file length:
    // lengthening the file only pads the image and the guest never sees it.
    if let Some(current_size) = qcow2_virtual_size(&mut file)? {
        if new_size_bytes == current_size {
            return Ok(());
        }
        if new_size_bytes < current_size {
            return Err(Error::storage(
                "expand disk",
                format!(
                    "new size ({} GiB) must be larger than current size ({} GiB). Shrinking is not supported.",
                    new_size_gb,
                    current_size / BYTES_PER_GIB
                ),
            ));
        }
        tracing::info!(
            path = %path.display(),
            disk_type = D::NAME,
            current_gb = current_size / BYTES_PER_GIB,
            new_gb = new_size_gb,
            "expanding {} qcow2 disk",
            D::NAME
        );
        return set_qcow2_virtual_size(&mut file, new_size_bytes);
    }
    let current_size = file
        .metadata()
        .map_err(|e| Error::storage("get disk metadata", e.to_string()))?
        .len();

    if new_size_bytes == current_size {
        // Already at target size — idempotent. This handles retries after a
        // partial failure where the disk was expanded but the DB wasn't updated.
        return Ok(());
    }
    if new_size_bytes < current_size {
        return Err(Error::storage(
            "expand disk",
            format!(
                "new size ({} GiB) must be larger than current size ({} GiB). Shrinking is not supported.",
                new_size_gb,
                current_size / BYTES_PER_GIB
            ),
        ));
    }

    tracing::info!(
        path = %path.display(),
        disk_type = D::NAME,
        current_gb = current_size / BYTES_PER_GIB,
        new_gb = new_size_gb,
        "expanding {} disk",
        D::NAME
    );

    write_last_byte(
        &mut file,
        new_size_bytes,
        "seek to expand",
        "write to expand",
    )?;
    file.sync_all()
        .map_err(|e| Error::storage("sync after expand", e.to_string()))?;

    tracing::info!(
        path = %path.display(),
        disk_type = D::NAME,
        new_gb = new_size_gb,
        "{} disk expanded successfully",
        D::NAME
    );
    Ok(())
}

/// Format a disk with mkfs.ext4 (requires e2fsprogs).
pub(crate) fn format_disk_with_mkfs<D: DiskType>(disk_path: &Path) -> Result<()> {
    tracing::info!(
        path = %disk_path.display(),
        disk_type = D::NAME,
        "formatting {} disk with mkfs.ext4",
        D::NAME
    );

    let mkfs_path = find_e2fsprogs_tool("mkfs.ext4").ok_or_else(|| {
        let hint = if Os::current().is_macos() {
            "On macOS, install with: brew install e2fsprogs"
        } else {
            "On Linux, install with: apt install e2fsprogs (or equivalent)"
        };
        Error::storage(
            "find mkfs.ext4",
            format!(
                "mkfs.ext4 not found - required for {} disk formatting.\n  {}",
                D::NAME,
                hint
            ),
        )
    })?;

    // mkfs reaches the disk through this process's descriptor of it, never
    // by a name a machine's VMM could have swapped for a link.
    let disk =
        open_disk(disk_path, false).map_err(|e| Error::storage("open disk", e.to_string()))?;
    let opened = descriptor_path(&disk, disk_path);
    let path_str = opened
        .to_str()
        .ok_or_else(|| Error::storage("validate path", "disk path contains invalid characters"))?;

    let output = std::process::Command::new(mkfs_path)
        .args([
            // Force creation on a regular file rather than requiring a block
            // device. Our "disk" here is a raw sparse image file on the host.
            "-F",
            // Quiet mode keeps stderr/stdout small on success. We only need the
            // detailed mkfs output when the command fails.
            "-q",
            // Set the reserved-blocks percentage flag.
            "-m",
            // Reserve 0% of blocks for root. This is a VM-owned data disk, not
            // a host root filesystem, so holding capacity back for root is just
            // wasted space.
            "0",
            // Specify ext4 feature flags explicitly.
            "-O",
            // Disable the journal. These disks are scratch/data images managed
            // by a VM, and dropping the journal reduces write amplification and
            // space overhead for our use case.
            "^has_journal",
            // Set the filesystem label.
            "-L",
            // The label lets the guest-side tooling distinguish storage and
            // overlay disks in logs and inspection output.
            D::VOLUME_LABEL,
            // The target sparse image file to format.
            path_str,
        ])
        .output()
        .map_err(|e| Error::storage("run mkfs.ext4", e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::storage("format with mkfs.ext4", stderr.to_string()));
    }

    tracing::info!(
        path = %disk_path.display(),
        disk_type = D::NAME,
        "{} disk formatted successfully",
        D::NAME
    );
    Ok(())
}

/// Byte offset of the virtual disk size in a qcow2 header (big-endian u64).
const QCOW2_SIZE_OFFSET: u64 = 24;

/// The virtual size recorded in a qcow2 header, or `None` for any other file.
fn qcow2_virtual_size(file: &mut std::fs::File) -> Result<Option<u64>> {
    use std::io::Read;
    let mut header = [0u8; 32];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| Error::storage("read disk header", e.to_string()))?;
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(Error::storage("read disk header", e.to_string())),
    }
    if header[..4] != *b"QFI\xfb" {
        return Ok(None);
    }
    Ok(Some(u64::from_be_bytes(header[24..32].try_into().unwrap())))
}

/// Grow a qcow2 image by rewriting its header's virtual size. Clusters past
/// the old end are unallocated, so they read through to any backing file and
/// as zeros past its end; the L1 table grows on the first write that needs it.
fn set_qcow2_virtual_size(file: &mut std::fs::File, new_size_bytes: u64) -> Result<()> {
    file.seek(SeekFrom::Start(QCOW2_SIZE_OFFSET))
        .and_then(|_| file.write_all(&new_size_bytes.to_be_bytes()))
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::storage("write qcow2 size", e.to_string()))
}

pub(crate) fn write_last_byte(
    file: &mut std::fs::File,
    size_bytes: u64,
    seek_context: &str,
    write_context: &str,
) -> Result<()> {
    assert!(size_bytes > 0, "disk size must be greater than 0");

    // On Windows/NTFS a file is dense by default: seeking past the end and
    // writing a tail byte allocates every block in between (a 20 GiB disk would
    // need 20 GiB free, failing with ERROR_DISK_FULL). Mark the file sparse
    // first so only written extents consume host space — matching the implicit
    // sparse behavior of Unix filesystems.
    #[cfg(windows)]
    mark_file_sparse(file).map_err(|e| Error::storage("mark disk sparse", e.to_string()))?;

    file.seek(SeekFrom::Start(size_bytes - 1))
        .map_err(|e| Error::storage(seek_context, e.to_string()))?;
    file.write_all(&[0])
        .map_err(|e| Error::storage(write_context, e.to_string()))?;
    Ok(())
}

/// Mark an open file as sparse (Windows/NTFS) so writing a tail byte at a large
/// offset doesn't allocate every intermediate block. No-op semantics elsewhere
/// (Unix filesystems are sparse by default and never call this).
#[cfg(windows)]
fn mark_file_sparse(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    // FSCTL_SET_SPARSE control code (winioctl.h).
    const FSCTL_SET_SPARSE: u32 = 0x000900C4;
    let mut returned: u32 = 0;
    // SAFETY: `file` is a valid open handle; FSCTL_SET_SPARSE uses no in/out buffers.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Clone a file using the platform-optimal copy method.
///
/// - macOS: `clonefile()` for instant APFS copy-on-write
/// - Linux: `FICLONE` reflink
/// - macOS/Linux fallback: copy data extents, or scan and skip zero chunks if
///   the source filesystem does not support extent queries
/// - Other platforms: their native copy fallback
///
/// Disk templates are sparse files (~500KB actual data in a 512MB logical file).
/// `std::fs::copy()` copies all bytes including zero regions. The sparse copy
/// path skips holes, reducing copy time from ~400ms to ~5ms.
pub fn clone_or_copy_file(src: &Path, dst: &Path) -> Result<()> {
    clone_or_copy_inner(src, dst, None)
}

/// Keep an already validated template open across both the native clone and
/// its sparse fallback. The supplied path is only for diagnostics on Unix.
pub(crate) fn clone_or_copy_pinned(src: &Path, file: &std::fs::File, dst: &Path) -> Result<()> {
    clone_or_copy_inner(src, dst, Some(file))
}

fn clone_or_copy_inner(src: &Path, dst: &Path, pinned: Option<&std::fs::File>) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;

        // clonefile() creates through a link left at its destination name, and
        // the destination may sit in a directory a VMM owns: clone to a fresh
        // name beside it and rename that over whatever is at `dst`.
        let staging = dst.with_file_name(format!(
            ".{}.clone-{}-{}",
            dst.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default(),
        ));
        let src_c = CString::new(src.to_string_lossy().as_bytes())
            .map_err(|e| Error::storage("clonefile src path", e.to_string()))?;
        let staging_c = CString::new(staging.to_string_lossy().as_bytes())
            .map_err(|e| Error::storage("clonefile dst path", e.to_string()))?;

        let ret = if let Some(file) = pinned {
            use std::os::fd::AsRawFd;
            // SAFETY: the file and terminated destination path live through the call.
            unsafe { libc::fclonefileat(file.as_raw_fd(), libc::AT_FDCWD, staging_c.as_ptr(), 0) }
        } else {
            unsafe { libc::clonefile(src_c.as_ptr(), staging_c.as_ptr(), 0) }
        };
        if ret == 0 {
            if let Err(error) = std::fs::rename(&staging, dst) {
                let _ = std::fs::remove_file(&staging);
                return Err(Error::storage("publish cloned file", error.to_string()));
            }
            tracing::debug!(src = %src.display(), dst = %dst.display(), "clonefile succeeded");
            return Ok(());
        }

        tracing::debug!(
            src = %src.display(),
            errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            "clonefile unavailable, falling back to sparse copy"
        );
        // The sparse copy refuses a link at `dst`; take one out of its way.
        if std::fs::symlink_metadata(dst).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            let _ = std::fs::remove_file(dst);
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // FICLONE snapshots the file's extents without copying payload bytes.
        // This is especially important for durable live checkpoints: the VM is
        // paused only while its disks become immutable, not while tens of GiB
        // are flattened and packed. Unsupported filesystems return EXDEV /
        // EOPNOTSUPP and fall through to the portable sparse copier.
        const FICLONE: libc::c_ulong = 0x4004_9409;
        // A dangling link counts too: the create below refuses any name in use.
        if std::fs::symlink_metadata(dst).is_ok() {
            let _ = std::fs::remove_file(dst);
        }
        let reflink = (|| -> std::io::Result<()> {
            let source = match pinned {
                Some(file) => file.try_clone()?,
                None => open_copy_source(src)?,
            };
            let destination = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dst)?;
            // Safety: both descriptors are live regular files owned by this
            // scope; FICLONE reads the source fd and clones into destination.
            let result =
                unsafe { libc::ioctl(destination.as_raw_fd(), FICLONE as _, source.as_raw_fd()) };
            if result != 0 {
                return Err(std::io::Error::last_os_error());
            }
            destination.sync_all()?;
            Ok(())
        })();
        match reflink {
            Ok(()) => {
                tracing::debug!(src = %src.display(), dst = %dst.display(), "FICLONE reflink succeeded");
                return Ok(());
            }
            Err(error) => {
                let _ = std::fs::remove_file(dst);
                tracing::debug!(src = %src.display(), %error, "FICLONE unavailable, falling back to sparse copy");
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Do not retry an I/O failure as a dense copy: that can hide a damaged
        // source or turn a nearly empty VM disk into gigabytes of allocations.
        let bytes = match pinned {
            Some(file) => file
                .try_clone()
                .and_then(|file| sparse_copy_open(file, dst)),
            None => sparse_copy(src, dst),
        }
        .map_err(|e| Error::storage("copy sparse file", e.to_string()))?;
        tracing::debug!(src = %src.display(), dst = %dst.display(), bytes_copied = bytes, "sparse copy succeeded");
        Ok(())
    }

    #[cfg(windows)]
    {
        // std::fs::copy materialises holes on NTFS, so a large-virtual sparse
        // template (e.g. a 10 GiB overlay with ~50 MB of real data) balloons to
        // its full logical size. Copy sparsely instead, mirroring the Linux path.
        match sparse_copy_windows(src, dst, pinned) {
            Ok(bytes) => {
                tracing::debug!(
                    src = %src.display(), dst = %dst.display(),
                    bytes_copied = bytes, "windows sparse copy succeeded"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(src = %src.display(), error = %e, "windows sparse copy failed, falling back to fs::copy");
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if let Some(mut file) = pinned {
            use std::io::Seek;
            let mut copy = || -> std::io::Result<()> {
                file.rewind()?;
                match std::fs::remove_file(dst) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let mut target = std::fs::File::create_new(dst)?;
                std::io::copy(&mut file, &mut target)?;
                Ok(())
            };
            copy().map_err(|e| Error::storage("copy template", e.to_string()))?;
        } else {
            std::fs::copy(src, dst).map_err(|e| Error::storage("copy file", e.to_string()))?;
        }
        Ok(())
    }
}

/// Copy a sparse file on Windows/NTFS by replicating only its allocated regions,
/// leaving holes as holes — the Win32 analogue of the Linux `SEEK_HOLE`/`SEEK_DATA`
/// path. A scan-and-skip-zeros copy would have to read the whole logical size
/// (20+ GiB for a disk image) and, worse, allocate any non-zero region it finds;
/// `FSCTL_QUERY_ALLOCATED_RANGES` reports exactly the regions NTFS has backed, so
/// a 20 GiB image holding a few MB copies a few MB.
#[cfg(windows)]
fn sparse_copy_windows(
    src: &Path,
    dst: &Path,
    pinned: Option<&std::fs::File>,
) -> std::io::Result<u64> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // FSCTL_QUERY_ALLOCATED_RANGES (winioctl.h) + its in/out record. LARGE_INTEGER
    // fields are signed 64-bit byte counts.
    const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
    const ERROR_MORE_DATA: i32 = 234;
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AllocatedRange {
        file_offset: i64,
        length: i64,
    }

    let mut src_file = match pinned {
        Some(file) => file.try_clone()?,
        None => std::fs::File::open(src)?,
    };
    let src_len = src_file.metadata()?.len();
    if dst.exists() {
        std::fs::remove_file(dst)?;
    }
    let mut dst_file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dst)?;
    if src_len == 0 {
        return Ok(0);
    }
    // Mark sparse BEFORE extending so the holes are never allocated.
    mark_file_sparse(&dst_file)?;
    dst_file.set_len(src_len)?;

    let mut total: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut out: Vec<AllocatedRange> = vec![
        AllocatedRange {
            file_offset: 0,
            length: 0
        };
        1024
    ];
    // Query allocated ranges starting at 0; the FSCTL fills as many as fit, and
    // signals ERROR_MORE_DATA when there are more (resume past the last range).
    let mut query = AllocatedRange {
        file_offset: 0,
        length: src_len as i64,
    };
    loop {
        let mut returned: u32 = 0;
        // SAFETY: src handle is live; `query` is a valid input record; `out` is a
        // valid, correctly-sized output array; `returned` is a writable out-param.
        let ok = unsafe {
            DeviceIoControl(
                src_file.as_raw_handle(),
                FSCTL_QUERY_ALLOCATED_RANGES,
                &query as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<AllocatedRange>() as u32,
                out.as_mut_ptr() as *mut core::ffi::c_void,
                (out.len() * std::mem::size_of::<AllocatedRange>()) as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        let more =
            ok == 0 && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA);
        if ok == 0 && !more {
            return Err(std::io::Error::last_os_error());
        }
        let count = returned as usize / std::mem::size_of::<AllocatedRange>();
        if count == 0 {
            break;
        }
        let mut resume = query.file_offset;
        for r in &out[..count] {
            let mut pos = r.file_offset as u64;
            let end = (r.file_offset + r.length) as u64;
            while pos < end {
                let want = std::cmp::min((end - pos) as usize, buf.len());
                src_file.seek(SeekFrom::Start(pos))?;
                src_file.read_exact(&mut buf[..want])?;
                dst_file.seek(SeekFrom::Start(pos))?;
                dst_file.write_all(&buf[..want])?;
                pos += want as u64;
                total += want as u64;
            }
            resume = r.file_offset + r.length;
        }
        if !more {
            break;
        }
        query.file_offset = resume;
        query.length = src_len as i64 - resume;
        if query.length <= 0 {
            break;
        }
    }
    tracing::debug!(total, "sparse_copy_windows: allocated-range copy done");
    Ok(total)
}

/// [`sparse_copy`] for callers that must never fall back to a full copy:
/// writing every hole of a large disk image would cost more than the work the
/// copy was meant to save.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn sparse_copy_file(src: &Path, dst: &Path) -> Result<u64> {
    sparse_copy(src, dst).map_err(|e| {
        let _ = std::fs::remove_file(dst);
        Error::storage("sparse copy", e.to_string())
    })
}

/// Open a copy's source to read: never blocking on a FIFO put at its name,
/// and only a regular file. A caller whose source sits in a directory a VMM
/// owns passes the descriptor path of a file it has already checked
/// ([`descriptor_path`]), so no link at the name is followed either.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_copy_source(src: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(src)?;
    if !source.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", src.display()),
        ));
    }
    Ok(source)
}

/// Copy data extents without materializing holes, including across APFS volumes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sparse_copy(src: &Path, dst: &Path) -> std::io::Result<u64> {
    sparse_copy_open(open_copy_source(src)?, dst)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sparse_copy_open(mut source: std::fs::File, dst: &Path) -> std::io::Result<u64> {
    use std::os::unix::{fs::MetadataExt, io::AsRawFd};
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() > i64::MAX as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sparse copy source must be a regular file with a supported length",
        ));
    }
    // Never through a link at the destination's name: copies land in machine
    // directories a VMM may own.
    let mut destination = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dst)?
    };
    let target = destination.metadata()?;
    if metadata.dev() == target.dev() && metadata.ino() == target.ino() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sparse copy source and destination are the same file",
        ));
    }
    // Truncate first: skipped zero chunks must not retain an older copy's data.
    destination.set_len(0)?;
    destination.set_len(metadata.len())?;
    let fd = source.as_raw_fd();
    let copied = {
        #[cfg(target_os = "macos")]
        let mut output = SparseFileOutput(&mut destination);
        #[cfg(target_os = "linux")]
        let mut output = &mut destination;
        let copied =
            copy_sparse_contents(&mut source, &mut output, metadata.len(), |offset, kind| {
                loop {
                    // SAFETY: fd belongs to source, which remains open throughout copying.
                    let result = unsafe { libc::lseek(fd, offset, kind) };
                    if result >= 0 {
                        return Ok(result);
                    }
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            })?;
        #[cfg(target_os = "macos")]
        output.seek(SeekFrom::Start(metadata.len()))?;
        copied
    };
    if source.metadata()?.len() != metadata.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "sparse source length changed during copy",
        ));
    }
    destination.set_permissions(metadata.permissions())?;
    Ok(copied)
}

/// This writer is used only for a freshly truncated sparse-copy destination:
/// every forward seek skips bytes already known to be zero. Preserve those
/// holes before APFS writeback can allocate them alongside nearby data.
#[cfg(target_os = "macos")]
struct SparseFileOutput<'a>(&'a mut std::fs::File);

#[cfg(target_os = "macos")]
impl Write for SparseFileOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(target_os = "macos")]
impl Seek for SparseFileOutput<'_> {
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        let previous = self.0.stream_position()?;
        let next = self.0.seek(position)?;
        if next > previous {
            tar::punch_sparse_hole(self.0, previous, next)?;
        }
        Ok(next)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_sparse_contents(
    source: &mut (impl std::io::Read + Seek),
    destination: &mut (impl Write + Seek),
    size: u64,
    mut extent: impl FnMut(i64, libc::c_int) -> std::io::Result<i64>,
) -> std::io::Result<u64> {
    let unsupported = |e: &std::io::Error| {
        e.raw_os_error().is_some_and(|code| {
            [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS].contains(&code)
        })
    };
    let mut offset = 0i64;
    let mut copied = 0;
    let mut buffer = vec![0; 256 * 1024];
    while (offset as u64) < size {
        let range = (|| {
            let start = match extent(offset, libc::SEEK_DATA) {
                Err(error) if error.raw_os_error() == Some(libc::ENXIO) => return Ok(None),
                result => result?,
            };
            let end = extent(start, libc::SEEK_HOLE)?.min(size as i64);
            if start < offset || start >= end {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid sparse source extent",
                ));
            }
            Ok(Some((start, end)))
        })();
        let (start, end) = match range {
            Ok(Some(range)) => range,
            Ok(None) => break,
            Err(error) if offset == 0 && unsupported(&error) => {
                // Some network/FUSE filesystems cannot enumerate extents. Scan
                // once, preserving zero chunks, instead of allocating holes.
                source.seek(SeekFrom::Start(0))?;
                destination.seek(SeekFrom::Start(0))?;
                copy_extent_exact(source, destination, size, &mut buffer)?;
                return Ok(size);
            }
            Err(error) => return Err(error),
        };
        source.seek(SeekFrom::Start(start as u64))?;
        destination.seek(SeekFrom::Start(start as u64))?;
        let length = (end - start) as u64;
        copy_extent_exact(source, destination, length, &mut buffer)?;
        copied += length;
        offset = end;
    }
    Ok(copied)
}

/// Copy `remaining` bytes, seeking past chunks that are all zeros instead of
/// writing them. The destination is already sized and reads as zeros there, so
/// the result is identical, but written zeros in the source (a template that
/// was copied with a tool that fills holes) stay holes in the copy instead of
/// becoming gigabytes of dirty page cache the guest's first flush must sync.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_extent_exact(
    source: &mut impl std::io::Read,
    destination: &mut (impl std::io::Write + std::io::Seek),
    mut remaining: u64,
    buffer: &mut [u8],
) -> std::io::Result<()> {
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..count])?;
        if buffer[..count].iter().all(|&byte| byte == 0) {
            destination.seek(std::io::SeekFrom::Current(count as i64))?;
        } else {
            destination.write_all(&buffer[..count])?;
        }
        remaining -= count as u64;
    }
    Ok(())
}

/// Move a file, falling back to copy then delete when `src` and `dst` are on
/// different filesystems. Machine directories live under the data dir and
/// seeds and staging under the cache dir, which need not share a volume.
/// The copy goes through [`clone_or_copy_file`], so sparse disks stay sparse.
pub fn rename_or_move(src: &Path, dst: &Path) -> Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(error) if is_cross_device(&error) => {
            clone_or_copy_file(src, dst)?;
            std::fs::remove_file(src).map_err(|e| Error::storage("move file", e.to_string()))
        }
        Err(error) => Err(Error::storage("move file", error.to_string())),
    }
}

fn is_cross_device(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(windows)]
    {
        // ERROR_NOT_SAME_DEVICE
        error.raw_os_error() == Some(17)
    }
}

/// The backing file a qcow2 image names in its header, with the offset and
/// length of the stored string. `None` when the file is not a qcow2 or names
/// no backing file.
pub fn qcow2_backing_entry(path: &Path) -> Option<(std::path::PathBuf, u64, usize)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 20];
    file.read_exact(&mut header).ok()?;
    if header[..4] != *b"QFI\xfb" {
        return None;
    }
    let offset = u64::from_be_bytes(header[8..16].try_into().ok()?);
    let len = u32::from_be_bytes(header[16..20].try_into().ok()?) as usize;
    if offset == 0 || len == 0 || len > 4096 {
        return None;
    }
    let mut name = vec![0u8; len];
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(&mut name).ok()?;
    #[cfg(unix)]
    let backing = {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&name))
    };
    #[cfg(not(unix))]
    let backing = std::path::PathBuf::from(String::from_utf8_lossy(&name).into_owned());
    Some((backing, offset, len))
}

/// Rewrite a qcow2 image's backing file name in place.
///
/// The new name must fit the stored one or the zero padding after it in the
/// header cluster. A durable intent beside the image lets migration replay
/// both the name and length after an interruption; the intent is removed only
/// after the image is synced. Callers must serialize updates, as the migration
/// lock does. The image's inode and sparse data stay in place, including any
/// hard links to it.
pub fn rewrite_qcow2_backing(path: &Path, new_backing: &str) -> Result<()> {
    backing_rewrite::rewrite(path, new_backing)
        .map_err(|e| Error::storage("rewrite qcow2 backing", e.to_string()))
}

#[cfg(all(test, unix))]
mod sparse_archive_tests;

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Seek, SeekFrom, Write};

    /// A copy whose source a VMM swapped for a FIFO fails at once instead of
    /// blocking root's copy, and an inspected disk that is one is refused.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_fifo_source_never_blocks_a_copy_or_an_inspection() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("memory.bin");
        let fifo = std::ffi::CString::new(src.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(clone_or_copy_file(&src, &dir.path().join("copy")).is_err());
        assert!(open_disk_nonblocking(&src).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_extent_copy_retries_partial_writes_and_interruptions() {
        struct ShortWriter {
            bytes: Vec<u8>,
            interrupt: bool,
        }
        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.interrupt) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let count = bytes.len().min(3);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Seek for ShortWriter {
            fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
                unreachable!("the input has no all-zero chunk")
            }
        }
        let input = b"every byte in this extent must survive";
        let mut source = &input[..];
        let mut destination = ShortWriter {
            bytes: Vec::new(),
            interrupt: true,
        };
        copy_extent_exact(
            &mut source,
            &mut destination,
            input.len() as u64,
            &mut [0; 8],
        )
        .unwrap();
        assert_eq!(destination.bytes, input);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_extent_copy_rejects_truncated_input() {
        let error = copy_extent_exact(
            &mut &b"short"[..],
            &mut std::io::Cursor::new(Vec::new()),
            6,
            &mut [0; 8],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_extent_copy_rejects_stalled_output() {
        let error = copy_extent_exact(
            &mut &b"data"[..],
            &mut std::io::Cursor::new(&mut [][..]),
            4,
            &mut [0; 8],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
    }

    /// A template whose free space is written zeros rather than holes (what
    /// `scp` or a plain `cp` leaves) must still copy as a sparse file, or every
    /// machine created from it starts with its whole disk dirty in page cache.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_copy_leaves_written_zeros_as_holes() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.img");
        let dst = dir.path().join("dst.img");
        let zeros = 64 * 1024 * 1024;
        {
            let mut file = std::fs::File::create(&src).unwrap();
            file.write_all(b"superblock").unwrap();
            file.write_all(&vec![0u8; zeros]).unwrap();
            file.write_all(b"tail").unwrap();
            file.sync_all().unwrap();
        }
        assert!(
            std::fs::metadata(&src).unwrap().blocks() * 512 >= zeros as u64,
            "the source must really hold its zeros"
        );

        sparse_copy(&src, &dst).unwrap();

        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&dst).unwrap());
        let allocated = std::fs::metadata(&dst).unwrap().blocks() * 512;
        assert!(
            allocated < 4 * 1024 * 1024,
            "the copy allocated {allocated} bytes for {zeros} bytes of zeros"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_copy_preserves_large_logical_disks_and_overwrites_old_data() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("source");
        let dst = root.path().join("destination");
        let size = 32 * 1024 * 1024 * 1024;
        let mut file = std::fs::File::create(&src).unwrap();
        file.set_len(size).unwrap();
        file.write_all(b"HEAD").unwrap();
        file.seek(SeekFrom::Start(size - 4)).unwrap();
        file.write_all(b"TAIL").unwrap();
        file.sync_all().unwrap();
        std::fs::write(&dst, vec![1; 1024 * 1024]).unwrap();
        let copied = sparse_copy(&src, &dst).unwrap();
        let metadata = std::fs::metadata(&dst).unwrap();
        assert_eq!(metadata.len(), size);
        assert!(metadata.blocks() * 512 < 4 * 1024 * 1024);
        assert!(copied < 4 * 1024 * 1024, "copy scanned {copied} bytes");
        let mut file = std::fs::File::open(&dst).unwrap();
        let mut bytes = [0; 4];
        for (position, expected) in [(0, *b"HEAD"), (512 * 1024, [0; 4]), (size - 4, *b"TAIL")] {
            file.seek(SeekFrom::Start(position)).unwrap();
            file.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
        }
        println!(
            "32 GiB sparse fallback: read {copied} bytes, allocated {} bytes",
            metadata.blocks() * 512
        );
        let alias = root.path().join("alias");
        std::fs::hard_link(&src, &alias).unwrap();
        assert!(sparse_copy(&src, &alias).is_err());
        assert_eq!(std::fs::metadata(&src).unwrap().len(), size);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_copy_scans_only_when_extent_queries_are_unsupported() {
        use std::io::Cursor;
        let mut bytes = vec![0; 1024 * 1024];
        bytes[..4].copy_from_slice(b"HEAD");
        bytes[1024 * 1024 - 4..].copy_from_slice(b"TAIL");
        // Exercise both a filesystem without SEEK_DATA and one which supports
        // SEEK_DATA but not SEEK_HOLE. Both must preserve complete contents.
        for fail_data in [true, false] {
            let mut output = Cursor::new(vec![0; bytes.len()]);
            copy_sparse_contents(
                &mut Cursor::new(&bytes),
                &mut output,
                bytes.len() as u64,
                |_, kind| {
                    if fail_data || kind == libc::SEEK_HOLE {
                        Err(std::io::Error::from_raw_os_error(libc::EINVAL))
                    } else {
                        Ok(0)
                    }
                },
            )
            .unwrap();
            assert_eq!(output.into_inner(), bytes);
        }
        // A read/extent failure is not permission to skip data or retry densely.
        for code in [libc::EIO, libc::EACCES, libc::ENOSPC, libc::ENXIO] {
            let mut output = Cursor::new(Vec::new());
            let error = copy_sparse_contents(
                &mut Cursor::new(&bytes),
                &mut output,
                bytes.len() as u64,
                |_, kind| {
                    if kind == libc::SEEK_DATA {
                        Ok(0)
                    } else {
                        Err(std::io::Error::from_raw_os_error(code))
                    }
                },
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert!(output.into_inner().is_empty());
        }
        let mut output = Cursor::new(Vec::new());
        let error = copy_sparse_contents(
            &mut Cursor::new(&bytes),
            &mut output,
            bytes.len() as u64,
            |_, _| Err(std::io::Error::from_raw_os_error(libc::EIO)),
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert!(output.into_inner().is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sparse_copy_rejects_late_extent_failures_and_truncated_streams() {
        use std::io::Cursor;
        let mut output = Cursor::new(Vec::new());
        let error = copy_sparse_contents(
            &mut Cursor::new(b"first-second"),
            &mut output,
            12,
            |offset, kind| match (offset, kind) {
                (0, libc::SEEK_DATA) => Ok(0),
                (0, libc::SEEK_HOLE) => Ok(5),
                _ => Err(std::io::Error::from_raw_os_error(libc::EIO)),
            },
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(output.into_inner(), b"first");
        for unsupported in [true, false] {
            let error = copy_sparse_contents(
                &mut Cursor::new(b"short"),
                &mut Cursor::new(Vec::new()),
                12,
                |_, kind| {
                    if unsupported {
                        Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
                    } else if kind == libc::SEEK_DATA {
                        Ok(0)
                    } else {
                        Ok(12)
                    }
                },
            )
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }

    /// `clone_or_copy_file` must reproduce a sparse file byte-for-byte on every
    /// platform — including the Windows sparse-copy path, which skips zero runs.
    /// We build a file with a head data region, a large hole, and a tail data
    /// region, then assert the clone's length and full contents match.
    #[test]
    fn clone_or_copy_preserves_sparse_contents() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.img");
        let dst = dir.path().join("dst.img");

        // Small gaps exercise APFS allocation during writeback, which must
        // not turn the sparse fallback into a dense copy.
        let logical_len: u64 = 8 * 1024 * 1024; // 8 MiB logical
        let head = b"HEAD-DATA-REGION";
        let tail = b"TAIL-DATA-REGION";
        {
            let mut f = std::fs::File::create(&src).unwrap();
            f.write_all(head).unwrap();
            f.set_len(logical_len).unwrap();
            f.seek(SeekFrom::Start(logical_len - tail.len() as u64))
                .unwrap();
            f.write_all(tail).unwrap();
        }

        clone_or_copy_file(&src, &dst).expect("clone_or_copy_file");

        let src_bytes = std::fs::read(&src).unwrap();
        let dst_bytes = std::fs::read(&dst).unwrap();
        assert_eq!(
            dst_bytes.len() as u64,
            logical_len,
            "clone must preserve logical length"
        );
        assert_eq!(
            src_bytes, dst_bytes,
            "clone must be byte-identical to source"
        );
        assert_eq!(&dst_bytes[..head.len()], head);
        assert_eq!(&dst_bytes[dst_bytes.len() - tail.len()..], tail);

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::fs::MetadataExt;
            // Exercise the fallback even on a filesystem supporting reflinks.
            let sparse_dst = dir.path().join("sparse.img");
            sparse_copy(&src, &sparse_dst).unwrap();
            assert_eq!(std::fs::read(&sparse_dst).unwrap(), src_bytes);
            std::fs::File::open(&sparse_dst)
                .unwrap()
                .sync_all()
                .unwrap();
            assert!(std::fs::metadata(&sparse_dst).unwrap().blocks() * 512 < logical_len / 2);
        }

        // On Windows the whole point is that the clone stays sparse — the 8 MiB
        // hole must NOT be allocated on disk. GetCompressedFileSizeW reports the
        // real on-disk allocation; assert it's a tiny fraction of the logical size.
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::GetCompressedFileSizeW;
            let wide: Vec<u16> = dst
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut high: u32 = 0;
            // SAFETY: `wide` is a valid NUL-terminated path; `high` is a writable out-param.
            let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
            let allocated = ((high as u64) << 32) | (low as u64);
            assert!(
                allocated < logical_len / 2,
                "sparse clone must not allocate the full {logical_len} bytes (got {allocated} allocated)"
            );
        }
    }

    /// A machine's disks sit in a directory its VMM may own once it has run:
    /// a disk it swapped for a link is never grown, created or chmodded
    /// through it.
    #[cfg(unix)]
    #[test]
    fn a_disk_swapped_for_a_link_is_not_resized_or_created_through_it() {
        let temp = tempfile::tempdir().unwrap();
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        let disk = temp.path().join("storage.raw");
        std::os::unix::fs::symlink(&victim, &disk).unwrap();
        assert!(expand_sparse_disk::<crate::storage::Storage>(&disk, 1).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");

        // A dangling link where a new disk is copied: the disk takes the
        // link's place, and nothing is created where it pointed.
        let template = temp.path().join("template.raw");
        std::fs::write(&template, vec![1_u8; 4096]).unwrap();
        let missing = temp.path().join("created-by-root");
        let overlay = temp.path().join("overlay.raw");
        std::os::unix::fs::symlink(&missing, &overlay).unwrap();
        let copied =
            copy_disk_from_template::<crate::storage::Overlay>(&overlay, 1 << 20, &template);
        assert!(!missing.exists());
        if copied.is_ok() {
            let disk = std::fs::symlink_metadata(&overlay).unwrap();
            assert!(disk.is_file() && disk.len() == 1 << 20);
        }
    }

    /// Regression: `expand_sparse_disk` must reject a size whose byte count
    /// overflows u64 with a clean `Err`, never a panic (debug) or a wrapped /
    /// zero-length sparse file (release). `2^34 GiB * 2^30 bytes/GiB = 2^64`,
    /// which is exactly the u64 overflow boundary.
    /// A request below the template's size yields a disk of exactly that
    /// size, filesystem and file alike, instead of the template's size.
    #[test]
    fn template_copy_shrinks_to_a_smaller_request() {
        let (Some(mkfs), Some(_)) = (
            find_e2fsprogs_tool("mkfs.ext4"),
            find_e2fsprogs_tool("resize2fs"),
        ) else {
            eprintln!("skipping template_copy_shrinks_to_a_smaller_request: e2fsprogs not found");
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        // A 64 MiB "template" formatted the way the shipped one is.
        let template = temp.path().join("template.ext4");
        std::fs::File::create(&template)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let status = std::process::Command::new(mkfs)
            .args(["-q", "-F"])
            .arg(&template)
            .status()
            .unwrap();
        assert!(status.success());

        let disk = temp.path().join("storage.raw");
        let want = 32 * 1024 * 1024;
        copy_disk_from_template::<crate::storage::Storage>(&disk, want, &template).unwrap();
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), want);
        if let Some(dumpe2fs) = find_e2fsprogs_tool("dumpe2fs") {
            let out = std::process::Command::new(dumpe2fs)
                .arg("-h")
                .arg(&disk)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let blocks: u64 = text
                .lines()
                .find_map(|l| l.strip_prefix("Block count:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("block count");
            let block_size: u64 = text
                .lines()
                .find_map(|l| l.strip_prefix("Block size:"))
                .and_then(|v| v.trim().parse().ok())
                .expect("block size");
            assert_eq!(blocks * block_size, want);
        }

        // Too small to hold the template's contents is an error, not a corrupt disk.
        let tiny = temp.path().join("tiny.raw");
        let err = copy_disk_from_template::<crate::storage::Storage>(&tiny, 1024 * 1024, &template)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot hold") || err.contains("resize2fs failed"),
            "{err}"
        );
    }

    /// The shipped template is a small filesystem in a large sparse file. A
    /// smaller disk only needs the file cut down, since the filesystem already
    /// fits; resize2fs is not run (it would have grown the filesystem to the
    /// disk), so hosts without e2fsprogs can create small disks.
    #[test]
    fn a_smaller_disk_from_a_small_filesystem_template_needs_no_resize() {
        let Some(mkfs) = find_e2fsprogs_tool("mkfs.ext4") else {
            eprintln!("skipping: mkfs.ext4 not found");
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let template = temp.path().join("template.ext4");
        let fs_bytes: u64 = 8 * 1024 * 1024;
        std::fs::File::create(&template)
            .unwrap()
            .set_len(fs_bytes)
            .unwrap();
        let status = std::process::Command::new(mkfs)
            .args(["-q", "-F", "-b", "4096"])
            .arg(&template)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(ext4_filesystem_bytes(&template), Some(fs_bytes));
        // Like the shipped template: the file is far larger than its filesystem.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&template)
            .unwrap()
            .set_len(256 * 1024 * 1024)
            .unwrap();

        let disk = temp.path().join("storage.raw");
        let want = 32 * 1024 * 1024;
        copy_disk_from_template::<crate::storage::Storage>(&disk, want, &template).unwrap();
        assert_eq!(std::fs::metadata(&disk).unwrap().len(), want);
        assert_eq!(
            ext4_filesystem_bytes(&disk),
            Some(fs_bytes),
            "the filesystem is left for the guest to grow"
        );
    }

    #[test]
    fn ext4_size_is_none_for_a_disk_without_ext4() {
        let temp = tempfile::tempdir().unwrap();
        let blank = temp.path().join("blank.raw");
        std::fs::File::create(&blank)
            .unwrap()
            .set_len(1024 * 1024)
            .unwrap();
        assert_eq!(ext4_filesystem_bytes(&blank), None);
        assert_eq!(ext4_filesystem_bytes(&temp.path().join("missing")), None);
    }

    /// A qcow2 disk grows by its header's virtual size; its file (and so every
    /// cluster and the backing reference) is left exactly as it was.
    #[test]
    fn expand_grows_a_qcow2_disk_by_its_virtual_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("storage.qcow2");
        let mut image = vec![0u8; 4096];
        image[..4].copy_from_slice(b"QFI\xfb");
        image[4..8].copy_from_slice(&3u32.to_be_bytes());
        image[24..32].copy_from_slice(&(80 * BYTES_PER_GIB).to_be_bytes());
        image[512..520].copy_from_slice(b"backing!");
        std::fs::write(&path, &image).unwrap();

        expand_sparse_disk::<crate::data::disk::Storage>(&path, 100).unwrap();
        let grown = std::fs::read(&path).unwrap();
        assert_eq!(
            grown.len(),
            image.len(),
            "the file itself must not be padded"
        );
        assert_eq!(
            u64::from_be_bytes(grown[24..32].try_into().unwrap()),
            100 * BYTES_PER_GIB
        );
        assert_eq!(grown[..24], image[..24]);
        assert_eq!(grown[32..], image[32..]);

        // Idempotent at the same size, and never shrinks.
        expand_sparse_disk::<crate::data::disk::Storage>(&path, 100).unwrap();
        let err = expand_sparse_disk::<crate::data::disk::Storage>(&path, 90).unwrap_err();
        assert!(format!("{err}").contains("Shrinking is not supported"));
        assert_eq!(
            u64::from_be_bytes(std::fs::read(&path).unwrap()[24..32].try_into().unwrap()),
            100 * BYTES_PER_GIB
        );
    }

    #[test]
    fn expand_rejects_overflowing_size_gb() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("overflow.img");
        // The path need not exist: the overflow check runs before any file I/O,
        // so this must fail on the multiply, not on a missing-file error.
        let overflow_gb: u64 = 1u64 << 34; // * BYTES_PER_GIB (2^30) == 2^64
        let err = expand_sparse_disk::<crate::data::disk::Storage>(&path, overflow_gb)
            .expect_err("overflowing size_gb must return Err, not panic or truncate");
        let msg = format!("{}", err);
        assert!(
            msg.contains("too large") && msg.contains("overflow"),
            "expected an overflow error, got: {msg}"
        );
        assert!(
            !path.exists(),
            "no disk file should be created when the size overflows"
        );
    }

    /// A merely-large-but-valid size must not be rejected by the overflow guard
    /// (it will fail later on the missing file, proving the multiply succeeded).
    #[test]
    fn expand_allows_large_but_valid_size_gb() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.img");
        // 1 GiB below the overflow boundary — the multiply is fine; the call
        // then fails reading metadata of the nonexistent path.
        let big_gb: u64 = (1u64 << 34) - 1;
        let err = expand_sparse_disk::<crate::data::disk::Storage>(&path, big_gb)
            .expect_err("nonexistent path should fail after a successful multiply");
        let msg = format!("{}", err);
        assert!(
            !msg.contains("too large"),
            "a valid (non-overflowing) size must not trip the overflow guard: {msg}"
        );
    }
    /// A read-only template still gives a machine a disk it can write: the copy's
    /// mode is set, not inherited.
    #[cfg(unix)]
    #[test]
    fn a_disk_copied_from_a_read_only_template_is_writable_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let template = temp.path().join("template.ext4");
        std::fs::File::create(&template)
            .unwrap()
            .set_len(1024 * 1024)
            .unwrap();
        std::fs::set_permissions(&template, std::fs::Permissions::from_mode(0o444)).unwrap();
        let disk = temp.path().join("storage.raw");
        let want = 4 * 1024 * 1024;
        copy_disk_from_template::<crate::storage::Storage>(&disk, want, &template).unwrap();
        let meta = std::fs::metadata(&disk).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert_eq!(meta.len(), want);
        assert_eq!(
            std::fs::metadata(&template).unwrap().permissions().mode() & 0o777,
            0o444,
            "the template itself is left as it was"
        );
    }

    fn qcow2_with_backing(dir: &Path, backing: &[u8]) -> std::path::PathBuf {
        let mut image = vec![0u8; 512];
        image[..4].copy_from_slice(b"QFI\xfb");
        image[8..16].copy_from_slice(&256u64.to_be_bytes());
        image[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        image[256..256 + backing.len()].copy_from_slice(backing);
        let path = dir.join("disk.qcow2");
        std::fs::write(&path, &image).unwrap();
        path
    }

    #[test]
    fn backing_rewrite_shortens_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = qcow2_with_backing(dir.path(), b"/very/long/absolute/seed/path.qcow2");
        rewrite_qcow2_backing(&path, "storage.seed.qcow2").unwrap();
        let (backing, offset, len) = qcow2_backing_entry(&path).unwrap();
        assert_eq!(backing, std::path::PathBuf::from("storage.seed.qcow2"));
        assert_eq!(offset, 256);
        assert_eq!(len, "storage.seed.qcow2".len());
    }

    #[test]
    fn backing_rewrite_grows_only_into_header_padding() {
        let dir = tempfile::tempdir().unwrap();
        let path = qcow2_with_backing(dir.path(), b"short");
        // No header layout to check the padding against.
        let mut image = std::fs::read(&path).unwrap();
        assert!(rewrite_qcow2_backing(&path, "much-longer-name").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), image);
        // Version 3 with 64 KiB clusters: the name is followed by padding.
        image[4..8].copy_from_slice(&3u32.to_be_bytes());
        image[20..24].copy_from_slice(&16u32.to_be_bytes());
        image[100..104].copy_from_slice(&104u32.to_be_bytes());
        std::fs::write(&path, &image).unwrap();
        rewrite_qcow2_backing(&path, "much-longer-name").unwrap();
        assert_eq!(
            qcow2_backing_entry(&path).unwrap().0,
            Path::new("much-longer-name")
        );
        // A byte after the name that is not padding is never overwritten.
        image[256 + b"short".len()] = 1;
        std::fs::write(&path, &image).unwrap();
        assert!(rewrite_qcow2_backing(&path, "much-longer-name").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), image);
    }

    #[test]
    fn backing_rewrite_rejects_non_qcow2() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.raw");
        std::fs::write(&path, b"not a qcow2 at all").unwrap();
        assert!(rewrite_qcow2_backing(&path, "x").is_err());
    }
}

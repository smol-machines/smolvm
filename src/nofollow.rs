//! Reading and writing below a directory another user may control, without
//! following links.
//!
//! A machine's data directory belongs to the machine's own user while it runs
//! under per-VM uid isolation, and the host (root under `serve`) still reads
//! and writes files there: its credential CAs, its running configuration. A
//! process escaped from the machine could swap any of them, or a directory on
//! the way, for a link to somewhere only root can reach, a hard link to a file
//! elsewhere, or a FIFO that hangs the reader. So every component below the
//! base directory is opened relative to its parent's descriptor without
//! following a link, directories with `O_DIRECTORY`, files only when regular
//! and never blocking on open. The base itself is the trusted path to the
//! machine's directory: its ancestors (a linked cache or runtime directory)
//! are followed as usual. A file read, or opened to lock, must have one name
//! only and belong to this process's user, root or the base directory's
//! owner, and reads are capped. What root creates below the base takes the
//! owner of the directory it is created in, so the machine's own process can
//! still read it.

use std::path::Path;

/// `path` as a trusted base directory and the one name below it.
fn base_and_name(path: &Path) -> std::io::Result<(&Path, &str)> {
    match (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(base), Some(name)) => Ok((base, name)),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} names no file in a directory", path.display()),
        )),
    }
}

/// [`read`] of the file at `path`, whose directory is the trusted base: a
/// file in a machine's directory, say, which its VMM may have swapped.
pub(crate) fn read_file(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let (base, name) = base_and_name(path)?;
    read(base, &[name], max)
}

/// Mode of a file this process keeps to itself in a directory another user
/// owns ([`read_kept_file`]): read-only, and closed to everyone else. Nothing
/// this process merely creates there has it whatever the umask (a log it
/// opens for a machine is at least writable by its owner), so a file with it
/// is one published as kept, not another of root's files moved to its name.
#[cfg(unix)]
pub(crate) const KEPT_FILE_MODE: u32 = 0o400;

/// [`read_file`] of a file this process keeps to itself in a directory
/// another user may own, and acts on for that user: it says what root gives
/// the machine, so the machine's user must not have written it. That user can
/// remove the file or put another at its name, but cannot make one that
/// belongs to this process's user or root and has [`KEPT_FILE_MODE`]. Owner
/// alone is not enough: root leaves other files of its own there (the log a
/// VMM's stderr goes to, a checkpoint's shared disk backing), whose bytes the
/// machine chose and any of which can be renamed to this name.
#[cfg(unix)]
pub(crate) fn read_kept_file(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    read_capped(&open_kept_file(path)?, max)
}

#[cfg(not(unix))]
pub(crate) fn read_kept_file(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    read_file(path, max)
}

/// Give the file at `path` [`KEPT_FILE_MODE`] while it is still kept
/// ([`read_kept_file`]), before its directory is handed to another user: one
/// published in a directory that was this process's own needed no mode to be
/// kept there. A missing file, or one that is not kept, is left as it is.
#[cfg(target_os = "linux")]
pub(crate) fn keep_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(file) = open_kept_file(path) {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(KEPT_FILE_MODE));
    }
}

/// Open the file at `path` as [`open_read_file`] does, refusing one this
/// process does not keep to itself ([`read_kept_file`]).
#[cfg(unix)]
fn open_kept_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    let (base, name) = base_and_name(path)?;
    let (dir, owner) = unix::open_dirs(base, &[], false)?;
    let file = std::fs::File::from(unix::open_at(
        &dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?);
    unix::check_file(&file, owner.uid)?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !unix::kept(meta.uid(), meta.mode(), me, owner.uid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "not a file this user or root keeps to itself in another user's directory",
        ));
    }
    Ok(file)
}

/// [`write_replacing`] of the file at `path`, whose directory is the trusted
/// base: a link at the name is replaced, never written through.
pub(crate) fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let (base, name) = base_and_name(path)?;
    write_replacing(base, &[name], bytes, mode)
}

/// [`open_lock_file`] of the file at `path`, whose directory is the trusted
/// base.
pub(crate) fn lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    let (base, name) = base_and_name(path)?;
    open_lock_file(base, &[name])
}

/// Open the file at `path`, whose directory is the trusted base, to read
/// from where the caller chooses (a log it tails or follows): never through a
/// link, never blocking on a FIFO, and only a regular file with one name that
/// belongs to this user, root or the directory's owner, as [`read`] checks.
#[cfg(unix)]
pub(crate) fn open_read_file(path: &Path) -> std::io::Result<std::fs::File> {
    let (base, name) = base_and_name(path)?;
    let (dir, owner) = unix::open_dirs(base, &[], false)?;
    let file = std::fs::File::from(unix::open_at(
        &dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?);
    unix::check_file(&file, owner.uid)?;
    Ok(file)
}

/// Open the file at `path` to read, where other names of the same file are
/// expected: the read-only RAM image every restore of one checkpoint shares by
/// hard link. A second name is harmless only when nobody but root or this user
/// could have made it, so the file's directory must belong to root or this user
/// and be writable by neither its group nor others, and the file must belong to
/// root or this user: `None` for one that belongs to anyone else, which the
/// caller may copy but not share. Never through a link, never blocking on a
/// FIFO. Only the Linux restore shares a RAM image this way.
#[cfg(all(unix, any(target_os = "linux", test)))]
pub(crate) fn open_shared_read_file(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::fs::MetadataExt;
    let (base, name) = base_and_name(path)?;
    let (dir, _) = unix::open_dirs(base, &[], false)?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let trusted = |uid: u32| uid == 0 || uid == me;
    let parent = std::fs::File::from(dir.try_clone()?).metadata()?;
    if !trusted(parent.uid()) || parent.mode() & 0o022 != 0 {
        return Err(std::io::Error::other(
            "a shared file in a directory others may write",
        ));
    }
    let file = std::fs::File::from(unix::open_at(
        &dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(trusted(meta.uid()).then_some(file))
}

#[cfg(not(unix))]
pub(crate) fn open_read_file(path: &Path) -> std::io::Result<std::fs::File> {
    let (base, name) = base_and_name(path)?;
    let file = std::fs::File::open(windows::checked_path(base, &[name], false)?)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// The last `max` bytes at most of the file at `path` ([`open_read_file`]):
/// a log that may have grown past what is worth holding in memory.
pub(crate) fn read_file_tail(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = open_read_file(path)?;
    let len = file.metadata()?.len();
    if len > max {
        file.seek(SeekFrom::Start(len - max))?;
    }
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Open the file at `path` without following a link at its name, and
/// without blocking on a FIFO there, for a caller that checks what it got
/// (a disk whose size and owner it knows). A terminal there never becomes
/// this process's controlling one, which whoever holds its other end could
/// hang up to kill a server that leads its session.
#[cfg(unix)]
pub(crate) fn open_file(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(not(unix))]
pub(crate) fn open_file(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let (base, name) = base_and_name(path)?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .open(windows::checked_path(base, &[name], false)?)
}

/// Create a new file at `path`, dropping whatever name was there first, and
/// never through a link: a name recreated in between fails the create.
#[cfg(unix)]
pub(crate) fn create_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Read `base/<components…>`, at most `max` bytes. A longer file is an error,
/// never a truncated read.
#[cfg(unix)]
pub(crate) fn read(base: &Path, components: &[&str], max: u64) -> std::io::Result<Vec<u8>> {
    let (name, dirs) = split(components)?;
    let (dir, base_owner) = unix::open_dirs(base, dirs, false)?;
    let base_owner = base_owner.uid;
    let file = std::fs::File::from(unix::open_at(
        &dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?);
    unix::check_file(&file, base_owner)?;
    read_capped(&file, max)
}

#[cfg(not(unix))]
pub(crate) fn read(base: &Path, components: &[&str], max: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(windows::checked_path(base, components, false)?)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    read_capped(&file, max)
}

fn read_capped(file: &std::fs::File, max: u64) -> std::io::Result<Vec<u8>> {
    let too_long = || std::io::Error::other(format!("larger than {max} bytes"));
    // a file that says it is longer is refused unread
    if file.metadata()?.len() > max {
        return Err(too_long());
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, max + 1), &mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(too_long());
    }
    Ok(bytes)
}

/// Whether `base/<components…>` is a regular file, its own name and every
/// directory on the way not a link.
#[cfg(unix)]
pub(crate) fn is_file(base: &Path, components: &[&str]) -> bool {
    let Ok((name, dirs)) = split(components) else {
        return false;
    };
    unix::open_dirs(base, dirs, false)
        .and_then(|(dir, _)| unix::stat_at(&dir, name))
        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFREG)
}

#[cfg(not(unix))]
pub(crate) fn is_file(base: &Path, components: &[&str]) -> bool {
    windows::checked_path(base, components, false)
        .and_then(std::fs::symlink_metadata)
        .is_ok_and(|meta| meta.is_file())
}

/// The names in directory `base/<components…>`, which must not be a link nor
/// lie below one.
#[cfg(unix)]
pub(crate) fn list(base: &Path, components: &[&str]) -> std::io::Result<Vec<String>> {
    let (dir, _) = unix::open_dirs(base, components, false)?;
    unix::list(dir)
}

#[cfg(not(unix))]
pub(crate) fn list(base: &Path, components: &[&str]) -> std::io::Result<Vec<String>> {
    Ok(
        std::fs::read_dir(windows::checked_path(base, components, false)?)?
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect(),
    )
}

/// Remove `base/<components…>`, a file, socket or link (never what a link
/// names), no directory on the way followed if it is a link. Missing is not
/// an error.
#[cfg(all(unix, any(target_os = "linux", test)))]
pub(crate) fn remove(base: &Path, components: &[&str]) -> std::io::Result<()> {
    let (name, dirs) = split(components)?;
    let dir = match unix::open_dirs(base, dirs, false) {
        Ok((dir, _)) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match unix::unlink_at(&dir, name) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(not(unix))]
pub(crate) fn remove(base: &Path, components: &[&str]) -> std::io::Result<()> {
    match std::fs::remove_file(windows::checked_path(base, components, false)?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Remove directory `base/<components…>` and everything in it, no
/// directory on the way or inside followed if it is a link: a link is
/// removed itself, never what it names. Missing is not an error.
#[cfg(unix)]
pub(crate) fn remove_tree(base: &Path, components: &[&str]) -> std::io::Result<()> {
    let (name, dirs) = split(components)?;
    let parent = match unix::open_dirs(base, dirs, false) {
        Ok((dir, _)) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    unix::remove_tree_at(&parent, name)
}

#[cfg(not(unix))]
pub(crate) fn remove_tree(base: &Path, components: &[&str]) -> std::io::Result<()> {
    match std::fs::remove_dir_all(windows::checked_path(base, components, false)?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The bytes the files in directory `base` and below take on disk (their
/// blocks, not their lengths: disks are sparse), walked without following a
/// link, entered no deeper than [`MAX_TREE_DEPTH`] directories and over no
/// more than [`MAX_TREE_ENTRIES`] names. What cannot be read, or lies past
/// either limit, counts nothing.
#[cfg(target_os = "linux")]
pub(crate) fn tree_blocks(base: &Path) -> u64 {
    let mut entries = MAX_TREE_ENTRIES;
    let blocks = match unix::open_dirs(base, &[], false) {
        Ok((dir, _)) => unix::tree_blocks_at(&dir, MAX_TREE_DEPTH, &mut entries),
        Err(_) => 0,
    };
    if entries == 0 {
        tracing::warn!(
            dir = %base.display(),
            "over {MAX_TREE_ENTRIES} names in a directory tree; the rest counts no disk use"
        );
    }
    blocks
}

/// How deep [`tree_blocks`] walks.
#[cfg(target_os = "linux")]
const MAX_TREE_DEPTH: usize = 16;

/// How many names [`tree_blocks`] reads, in all the directories of one walk
/// together. The tree is a machine's, as wide as its owner made it, so the
/// walk has an end of its own: an unpacked image runs to hundreds of
/// thousands of names, and this many are read and examined in a few seconds.
#[cfg(target_os = "linux")]
const MAX_TREE_ENTRIES: usize = 1 << 20;

/// Replace `base/<components…>` with `bytes`, mode `mode` from its creation:
/// written to a new file beside it and renamed over it, so a reader never sees
/// it partly written. Missing directories on the way are made (mode `0o755`).
/// No component is followed if it is a link, and a link at the file's own
/// name is replaced, never written through.
#[cfg(unix)]
pub(crate) fn write_replacing(
    base: &Path,
    components: &[&str],
    bytes: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    use std::io::Write;
    let (name, dirs) = split(components)?;
    let (dir, owner) = unix::open_dirs(base, dirs, true)?;
    let (tmp, fd) = unique_temp(name, |tmp| {
        unix::open_at(
            &dir,
            tmp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            mode,
        )
    })?;
    let written = Ok::<_, std::io::Error>(std::fs::File::from(fd))
        .and_then(|mut file| {
            unix::adopt(owner, &file)?;
            // its final mode whatever the umask was
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            file.write_all(bytes)
        })
        .and_then(|()| unix::rename_at(&dir, &tmp, name));
    if written.is_err() {
        let _ = unix::unlink_at(&dir, &tmp);
    }
    written
}

/// Windows has no per-VM user to defend against: this only refuses a link or
/// junction on the way and otherwise replaces the file as Unix does.
#[cfg(not(unix))]
pub(crate) fn write_replacing(
    base: &Path,
    components: &[&str],
    bytes: &[u8],
    _mode: u32,
) -> std::io::Result<()> {
    let path = windows::checked_path(base, components, true)?;
    let (name, _) = split(components)?;
    let (tmp, file) = unique_temp(name, |tmp| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.with_file_name(tmp))
    })?;
    let tmp = path.with_file_name(tmp);
    let written = Ok::<_, std::io::Error>(file)
        .and_then(|mut file| std::io::Write::write_all(&mut file, bytes))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// A directory below a trusted base, reached without following a link and
/// held open: what is done by name in it lands in that very directory,
/// whatever its path is swapped for meanwhile.
///
/// A machine's subdirectories (its fork snapshots `s/<id>`, disk generations
/// `d/<id>`, pack layers) belong to the machine's own user under per-VM uid
/// isolation, which could swap one for a link to any directory between root's
/// check and its use. [`PinnedDir::path`] names the held directory itself
/// (`/proc/self/fd/N` on Linux), so path-based code below it (`std::fs`
/// calls, `remove_dir_all`, a disk library) stays inside it; only the last
/// name is still looked up, so opens there use `O_NOFOLLOW` (or the
/// [`PinnedDir`] methods) and modes and owners are changed by descriptor.
/// The path is valid in this process only, while the `PinnedDir` lives:
/// never stored, never handed to another process.
pub(crate) struct PinnedDir {
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    #[cfg(unix)]
    owner: unix::Owner,
    path: std::path::PathBuf,
}

/// Open directory `base/<components…>` as a [`PinnedDir`]; with `create`,
/// missing directories on the way are made (root hands them to `base`'s
/// owner, as [`write_replacing`] does).
pub(crate) fn pin_dir(
    base: &Path,
    components: &[&str],
    create: bool,
) -> std::io::Result<PinnedDir> {
    #[cfg(unix)]
    {
        let (fd, owner) = unix::open_dirs(base, components, create)?;
        let checked = components
            .iter()
            .fold(base.to_path_buf(), |path, name| path.join(name));
        Ok(PinnedDir::held(fd, owner, checked))
    }
    #[cfg(not(unix))]
    {
        let path = windows::checked_path(base, components, create)?;
        if create {
            match std::fs::create_dir(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        // A missing directory fails `NotFound`, as the Unix open does; callers make it on that.
        if !std::fs::symlink_metadata(&path)?.is_dir() {
            return Err(std::io::ErrorKind::NotADirectory.into());
        }
        Ok(PinnedDir { path })
    }
}

impl PinnedDir {
    /// Hold the open directory `fd`, last reached at `checked`. On Linux its
    /// path names the descriptor itself through `/proc/self/fd`.
    #[cfg(unix)]
    fn held(fd: std::os::fd::OwnedFd, owner: unix::Owner, checked: std::path::PathBuf) -> Self {
        #[cfg(target_os = "linux")]
        let path = {
            use std::os::fd::AsRawFd;
            let pinned = std::path::PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
            // no /proc: the checked path, as on other systems
            if pinned.is_dir() {
                pinned
            } else {
                checked
            }
        };
        #[cfg(not(target_os = "linux"))]
        let path = checked;
        PinnedDir { fd, owner, path }
    }

    /// Whether [`PinnedDir::path`] keeps naming the held directory after it
    /// is renamed: through `/proc/self/fd/N` on Linux, or where its
    /// descriptor is now on macOS, rather than the name it was opened by.
    pub(crate) fn path_follows_renames(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.current_path().is_some() {
            return true;
        }
        self.path.starts_with("/proc/self/fd")
    }

    /// A path naming the held directory itself, for this process only.
    ///
    /// On Linux it names the open directory through `/proc/self/fd`. On macOS
    /// it is where the open directory is now, asked of the kernel each time
    /// (`F_GETPATH`), so a directory moved away and replaced by a link is
    /// still the one named, not the link's target.
    pub(crate) fn path(&self) -> std::path::PathBuf {
        #[cfg(target_os = "macos")]
        if let Some(current) = self.current_path() {
            return current;
        }
        self.path.clone()
    }

    /// `name` in the held directory (see [`PinnedDir::path`]).
    pub(crate) fn join(&self, name: impl AsRef<Path>) -> std::path::PathBuf {
        self.path().join(name)
    }

    /// Where the held directory is now, from its descriptor.
    #[cfg(target_os = "macos")]
    fn current_path(&self) -> Option<std::path::PathBuf> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        let mut buffer = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes into the buffer.
        let result =
            unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) };
        if result == -1 {
            return None;
        }
        let end = buffer.iter().position(|&b| b == 0)?;
        Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
            &buffer[..end],
        )))
    }

    /// The held directory, opened as a file (to sync it, or `fstat` it).
    #[cfg(unix)]
    pub(crate) fn open(&self) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            Ok(std::fs::File::from(self.fd.try_clone()?))
        }
        #[cfg(not(unix))]
        {
            std::fs::File::open(&self.path)
        }
    }

    /// Open `name` in the held directory, read-only or read-write, never
    /// through a link at it and never blocking on a FIFO there.
    pub(crate) fn open_file(&self, name: &str, write: bool) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            let flags = if write { libc::O_RDWR } else { libc::O_RDONLY };
            Ok(std::fs::File::from(unix::open_at(
                &self.fd,
                name,
                flags | libc::O_NONBLOCK,
                0,
            )?))
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new()
                .read(true)
                .write(write)
                .open(windows::checked_path(&self.path, &[name], false)?)
        }
    }

    /// Create `name` in the held directory, which must not exist yet (a link
    /// left there fails the create, never redirects it), mode `mode`.
    #[cfg(unix)]
    pub(crate) fn create_new(&self, name: &str, mode: u32) -> std::io::Result<std::fs::File> {
        #[cfg(unix)]
        {
            Ok(std::fs::File::from(unix::open_at(
                &self.fd,
                name,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                mode,
            )?))
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(windows::checked_path(&self.path, &[name], false)?)
        }
    }

    /// Read `name` in the held directory as [`read`] does: regular, one
    /// name, an allowed owner, at most `max` bytes.
    #[cfg(unix)]
    pub(crate) fn read(&self, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
        #[cfg(unix)]
        {
            let file = std::fs::File::from(unix::open_at(
                &self.fd,
                name,
                libc::O_RDONLY | libc::O_NONBLOCK,
                0,
            )?);
            unix::check_file(&file, self.owner.uid)?;
            read_capped(&file, max)
        }
        #[cfg(not(unix))]
        {
            read(&self.path, &[name], max)
        }
    }

    /// Whether `name` in the held directory is a regular file (not a link).
    pub(crate) fn is_file(&self, name: &str) -> bool {
        #[cfg(unix)]
        {
            unix::stat_at(&self.fd, name)
                .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFREG)
        }
        #[cfg(not(unix))]
        {
            is_file(&self.path, &[name])
        }
    }

    /// Whether `name` in the held directory is a directory (not a link).
    #[cfg(unix)]
    pub(crate) fn is_dir(&self, name: &str) -> bool {
        #[cfg(unix)]
        {
            unix::stat_at(&self.fd, name)
                .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
        }
        #[cfg(not(unix))]
        {
            std::fs::symlink_metadata(self.path.join(name)).is_ok_and(|meta| meta.is_dir())
        }
    }

    /// The names in the held directory.
    #[cfg(unix)]
    pub(crate) fn list(&self) -> std::io::Result<Vec<String>> {
        #[cfg(unix)]
        {
            unix::list(self.fd.try_clone()?)
        }
        #[cfg(not(unix))]
        {
            list(&self.path, &[])
        }
    }

    /// The directory `name` in the held one, held in turn; with `create`,
    /// made first when missing.
    pub(crate) fn pin(&self, name: &str, create: bool) -> std::io::Result<PinnedDir> {
        #[cfg(unix)]
        {
            let (fd, owner) =
                unix::open_dirs_from(self.fd.try_clone()?, self.owner, &[name], create)?;
            Ok(PinnedDir::held(fd, owner, self.join(name)))
        }
        #[cfg(not(unix))]
        {
            pin_dir(&self.path, &[name], create)
        }
    }

    /// Remove `name` (a file, socket or link) from the held directory;
    /// missing is not an error.
    pub(crate) fn remove(&self, name: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            match unix::unlink_at(&self.fd, name) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                result => result,
            }
        }
        #[cfg(not(unix))]
        {
            remove(&self.path, &[name])
        }
    }

    /// Remove `name` and everything below it from the held directory, no link
    /// followed ([`remove_tree`]); missing is not an error.
    pub(crate) fn remove_tree(&self, name: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            unix::remove_tree_at(&self.fd, name)
        }
        #[cfg(not(unix))]
        {
            remove_tree(&self.path, &[name])
        }
    }

    /// Rename `from` to `to`, both in the held directory.
    #[cfg(unix)]
    pub(crate) fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            unix::rename_at(&self.fd, from, to)
        }
        #[cfg(not(unix))]
        {
            std::fs::rename(self.path.join(from), self.path.join(to))
        }
    }

    /// Set the mode of `name` in the held directory, a file or directory
    /// that is not a link (a link is refused), by descriptor.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_mode(&self, name: &str, mode: u32) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::File::from(unix::open_at(
                &self.fd,
                name,
                libc::O_RDONLY | libc::O_NONBLOCK,
                0,
            )?);
            file.set_permissions(std::fs::Permissions::from_mode(mode))
        }
        #[cfg(not(unix))]
        {
            let _ = (name, mode);
            Ok(())
        }
    }
}

/// Open `base/<components…>` to hold an advisory lock on, read and write,
/// creating it (mode `0o600`, handed to the base directory's owner when root
/// creates it) and any directory on the way when missing. An existing one must
/// be regular, have one name only and belong to this user, root or the base
/// directory's owner; a FIFO in its place never blocks the open. No component
/// is followed if it is a link.
#[cfg(unix)]
pub(crate) fn open_lock_file(base: &Path, components: &[&str]) -> std::io::Result<std::fs::File> {
    let (name, dirs) = split(components)?;
    let (dir, owner) = unix::open_dirs(base, dirs, true)?;
    let flags = libc::O_RDWR | libc::O_NONBLOCK;
    let file = match unix::open_at(&dir, name, flags | libc::O_CREAT | libc::O_EXCL, 0o600) {
        Ok(created) => {
            let file = std::fs::File::from(created);
            unix::adopt(owner, &file)?;
            file
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::File::from(unix::open_at(&dir, name, flags, 0)?)
        }
        Err(e) => return Err(e),
    };
    unix::check_file(&file, owner.uid)?;
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_lock_file(base: &Path, components: &[&str]) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(windows::checked_path(base, components, true)?)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// A socket file found in a machine's directory without following a link.
#[cfg(unix)]
pub(crate) struct SocketFile {
    /// The socket file itself, opened `O_PATH`, to connect to through
    /// `/proc/self/fd`: what is reached is then the inode checked here,
    /// whatever its name is swapped for meanwhile.
    #[cfg(target_os = "linux")]
    path_fd: std::os::fd::OwnedFd,
    /// Device and inode of the socket file.
    pub(crate) id: (u64, u64),
    /// Owner of the directory holding it: the machine's own user.
    pub(crate) dir_owner: u32,
}

#[cfg(unix)]
impl SocketFile {
    /// A short path naming exactly this socket file, where the platform has
    /// one (`/proc/self/fd/N` on Linux, when `/proc` is mounted).
    pub(crate) fn pinned_path(&self) -> Option<std::path::PathBuf> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let path =
                std::path::PathBuf::from(format!("/proc/self/fd/{}", self.path_fd.as_raw_fd()));
            if path.exists() {
                return Some(path);
            }
        }
        None
    }
}

/// Find socket `name` in directory `base` without following a link: it must
/// be a socket, have one name only (a hard link to a socket elsewhere has
/// two) and belong to this user, root or `base`'s owner.
#[cfg(unix)]
pub(crate) fn socket(base: &Path, name: &str) -> std::io::Result<SocketFile> {
    let (dir, owner) = unix::open_dirs(base, &[], false)?;
    let dir_owner = owner.uid;
    // (is a socket, names, owner, device, inode), read off the file itself, never a link's target
    #[cfg(target_os = "linux")]
    let (path_fd, (is_socket, nlink, uid, dev, ino)) = {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let fd = unix::open_at(&dir, name, libc::O_PATH, 0)?;
        let meta = std::fs::File::from(fd.try_clone()?).metadata()?;
        let status = (
            meta.file_type().is_socket(),
            meta.nlink(),
            meta.uid(),
            meta.dev(),
            meta.ino(),
        );
        (fd, status)
    };
    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unnecessary_cast)] // the field types differ between platforms
    let (is_socket, nlink, uid, dev, ino) = {
        let stat = unix::stat_at(&dir, name)?;
        (
            stat.st_mode & libc::S_IFMT == libc::S_IFSOCK,
            stat.st_nlink as u64,
            stat.st_uid,
            stat.st_dev as u64,
            stat.st_ino as u64,
        )
    };
    if !is_socket {
        return Err(std::io::Error::other("not a socket"));
    }
    if nlink != 1 {
        return Err(std::io::Error::other("a socket with more than one name"));
    }
    // SAFETY: geteuid has no preconditions.
    if !unix::owner_allowed(uid, unsafe { libc::geteuid() }, dir_owner) {
        return Err(std::io::Error::other(
            "a socket owned by neither this user, root nor the directory's owner",
        ));
    }
    Ok(SocketFile {
        #[cfg(target_os = "linux")]
        path_fd,
        id: (dev, ino),
        dir_owner,
    })
}

fn split<'a>(components: &'a [&'a str]) -> std::io::Result<(&'a str, &'a [&'a str])> {
    components
        .split_last()
        .map(|(name, dirs)| (*name, dirs))
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

/// Create a temporary file beside `name` with `create` (which must refuse an
/// existing file), under a name unique to this call: this process, a counter
/// and random bytes, so a name left by a crash or planted by another user is
/// skipped, never reused.
fn unique_temp<T>(
    name: &str,
    mut create: impl FnMut(&str) -> std::io::Result<T>,
) -> std::io::Result<(String, T)> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut last = None;
    for _ in 0..16 {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let tmp = format!(
            ".{name}.{}.{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            u64::from_ne_bytes(random)
        );
        match create(&tmp) {
            Ok(made) => return Ok((tmp, made)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => last = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| std::io::ErrorKind::AlreadyExists.into()))
}

#[cfg(unix)]
mod unix {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    fn c_name(name: &[u8]) -> std::io::Result<std::ffi::CString> {
        std::ffi::CString::new(name).map_err(|_| std::io::ErrorKind::InvalidInput.into())
    }

    /// One name, never a path: no separator, and not `.` or `..`.
    fn component(name: &str) -> std::io::Result<std::ffi::CString> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        c_name(name.as_bytes())
    }

    fn owned(fd: libc::c_int) -> std::io::Result<OwnedFd> {
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a descriptor the caller just received and now owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn open_at(
        dir: &OwnedFd,
        name: &str,
        flags: libc::c_int,
        mode: u32,
    ) -> std::io::Result<OwnedFd> {
        let name = component(name)?;
        // SAFETY: a NUL-terminated name and a live directory descriptor.
        owned(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        })
    }

    /// The owner of a machine's directory: what root hands the files and
    /// directories it creates below it to.
    #[derive(Clone, Copy)]
    pub(crate) struct Owner {
        pub(crate) uid: u32,
        pub(crate) gid: u32,
    }

    /// `base` (its own path followed as usual: it and its ancestors are
    /// trusted), then each of `dirs` below it, opened as directories without
    /// following a link, with the owner of `base` as it was opened. With
    /// `create`, a missing one is made first; one root makes for another
    /// user is handed to `base`'s owner ([`make_dir_handed_over`]).
    pub(super) fn open_dirs(
        base: &Path,
        dirs: &[&str],
        create: bool,
    ) -> std::io::Result<(OwnedFd, Owner)> {
        let path = c_name(base.as_os_str().as_bytes())?;
        // SAFETY: a NUL-terminated path.
        let dir = owned(unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        })?;
        let meta = std::fs::File::from(dir.try_clone()?).metadata()?;
        let owner = Owner {
            uid: meta.uid(),
            gid: meta.gid(),
        };
        open_dirs_from(dir, owner, dirs, create)
    }

    /// [`open_dirs`] from the open directory `dir`, whose owner is `owner`:
    /// each of `dirs` is entered without following a link, never by path.
    pub(super) fn open_dirs_from(
        mut dir: OwnedFd,
        owner: Owner,
        dirs: &[&str],
        create: bool,
    ) -> std::io::Result<(OwnedFd, Owner)> {
        let open =
            |dir: &OwnedFd, name: &str| open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0);
        for name in dirs {
            dir = match open(&dir, name) {
                Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                    // SAFETY: geteuid has no preconditions.
                    match adopted_owner(unsafe { libc::geteuid() }, owner.uid, owner.gid) {
                        Some((uid, gid)) => make_dir_handed_over(&dir, name, uid, gid)?,
                        None => {
                            make_dir_at(&dir, name, 0o755).or_else(|e| {
                                if e.kind() == std::io::ErrorKind::AlreadyExists {
                                    Ok(())
                                } else {
                                    Err(e)
                                }
                            })?;
                            open(&dir, name)?
                        }
                    }
                }
                opened => opened?,
            };
        }
        Ok((dir, owner))
    }

    fn make_dir_at(dir: &OwnedFd, name: &str, mode: libc::mode_t) -> std::io::Result<()> {
        let c = component(name)?;
        // SAFETY: a NUL-terminated name and a live directory descriptor.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn remove_dir_at(dir: &OwnedFd, name: &str) -> std::io::Result<()> {
        let name = component(name)?;
        // SAFETY: a NUL-terminated name and a live directory descriptor.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Make directory `name` in `parent` (which another user may write to),
    /// owned by `uid`:`gid`, and open it. A directory is only ever handed
    /// over on a descriptor known to be the one just made: it is made inside
    /// a new staging directory private to this process, which nobody else
    /// can enter to swap it, then renamed into place. Handing over whatever
    /// is at `name` once made would let the other user rename one of root's
    /// own directories there first. Should `name` appear meanwhile, that one
    /// is opened as it is, not handed over.
    pub(super) fn make_dir_handed_over(
        parent: &OwnedFd,
        name: &str,
        uid: u32,
        gid: u32,
    ) -> std::io::Result<OwnedFd> {
        let (stage_name, ()) = super::unique_temp(name, |tmp| make_dir_at(parent, tmp, 0o700))?;
        let made = (|| {
            let stage = open_at(parent, &stage_name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            // whatever is at the staging name now, nobody else may enter it
            let meta = std::fs::File::from(stage.try_clone()?).metadata()?;
            // SAFETY: geteuid has no preconditions.
            if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                return Err(std::io::Error::other("staging directory is not private"));
            }
            make_dir_at(&stage, name, 0o755)?;
            let child = open_at(&stage, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            // SAFETY: a live descriptor.
            if unsafe { libc::fchown(child.as_raw_fd(), uid, gid) } != 0 {
                let error = std::io::Error::last_os_error();
                let _ = remove_dir_at(&stage, name);
                return Err(error);
            }
            let (from, to) = (component(name)?, component(name)?);
            // SAFETY: NUL-terminated names and live directory descriptors.
            if unsafe {
                libc::renameat(
                    stage.as_raw_fd(),
                    from.as_ptr(),
                    parent.as_raw_fd(),
                    to.as_ptr(),
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                let _ = remove_dir_at(&stage, name);
                return match error.raw_os_error() {
                    Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => {
                        open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                    }
                    _ => Err(error),
                };
            }
            Ok(child)
        })();
        let _ = remove_dir_at(parent, &stage_name);
        made
    }

    /// An opened file may be read or written: regular, one name only (a hard
    /// link to a file elsewhere has two), and owned by this process's user,
    /// root or `base_owner` ([`owner_allowed`]), never by anyone else.
    pub(super) fn check_file(file: &std::fs::File, base_owner: u32) -> std::io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        if meta.nlink() != 1 {
            return Err(std::io::Error::other("a file with more than one name"));
        }
        // SAFETY: geteuid has no preconditions.
        if !owner_allowed(meta.uid(), unsafe { libc::geteuid() }, base_owner) {
            return Err(std::io::Error::other(
                "a file owned by neither this user, root nor the directory's owner",
            ));
        }
        Ok(())
    }

    /// Whether a file `owner` owns may be trusted by a process running as `me`
    /// below a directory `base_owner` owns: its own, root's (a machine
    /// directory a root process wrote into) or the directory owner's (the
    /// machine's own user), never a third user's.
    pub(super) fn owner_allowed(owner: u32, me: u32, base_owner: u32) -> bool {
        owner == me || owner == 0 || owner == base_owner
    }

    /// Whether a file `owner` owns with mode `mode` is one a process running
    /// as `me` keeps to itself below a directory `base_owner` owns: its own
    /// or root's, and, unless the directory is that same user's (nobody to
    /// keep it from), with [`KEPT_FILE_MODE`](super::KEPT_FILE_MODE) exactly.
    pub(super) fn kept(owner: u32, mode: u32, me: u32, base_owner: u32) -> bool {
        (owner == me || owner == 0)
            && (owner == base_owner || mode & 0o7777 == super::KEPT_FILE_MODE)
    }

    /// Give `made`, a file this process just created below a machine's
    /// directory, that directory's `owner` when this process is root and the
    /// directory is another user's: a file root writes there stays readable
    /// by the machine's own process, as everything else there is, whoever
    /// owns the directory it is created in (one an older root left behind).
    pub(super) fn adopt(owner: Owner, made: &std::fs::File) -> std::io::Result<()> {
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        match adopted_owner(me, owner.uid, owner.gid) {
            // SAFETY: a live descriptor.
            Some((uid, gid)) if unsafe { libc::fchown(made.as_raw_fd(), uid, gid) } != 0 => {
                Err(std::io::Error::last_os_error())
            }
            _ => Ok(()),
        }
    }

    /// The owner a file created by `me` in a directory `dir_uid`:`dir_gid`
    /// owns is given, when it is not left as created: only root hands a file
    /// over, and only to another user.
    pub(super) fn adopted_owner(me: u32, dir_uid: u32, dir_gid: u32) -> Option<(u32, u32)> {
        (me == 0 && dir_uid != 0).then_some((dir_uid, dir_gid))
    }

    /// The status of `name` in `dir`, itself when it is a link.
    pub(super) fn stat_at(dir: &OwnedFd, name: &str) -> std::io::Result<libc::stat> {
        let name = component(name)?;
        // SAFETY: plain data the call fills in.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a NUL-terminated name, a live directory descriptor and a buffer of the right type.
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(stat)
    }

    pub(super) fn list(dir: OwnedFd) -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        each_name(dir, |name| {
            if let Ok(name) = name.to_str() {
                names.push(name.to_string());
            }
            true
        })?;
        Ok(names)
    }

    /// Hand `visit` each name in `dir` but `.` and `..` as it is read, until
    /// `visit` returns `false`.
    fn each_name(
        dir: OwnedFd,
        mut visit: impl FnMut(&std::ffi::CStr) -> bool,
    ) -> std::io::Result<()> {
        let fd = dir.into_raw_fd();
        // SAFETY: a live directory descriptor, owned by the stream from here on.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = std::io::Error::last_os_error();
            // SAFETY: fdopendir failed, so the descriptor is still ours.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        loop {
            // SAFETY: a live directory stream.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: readdir returned a live entry whose name is NUL-terminated.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            if !matches!(name.to_bytes(), b"." | b"..") && !visit(name) {
                break;
            }
        }
        // SAFETY: a live directory stream, closed once.
        unsafe { libc::closedir(stream) };
        Ok(())
    }

    pub(super) fn unlink_at(dir: &OwnedFd, name: &str) -> std::io::Result<()> {
        let name = component(name)?;
        // SAFETY: a NUL-terminated name and a live directory descriptor.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// [`super::tree_blocks`] of the open directory `dir`, over no more than
    /// `entries` names here and below; `entries` is left at what the walk did
    /// not use. Each name is examined as it is read, never collected first:
    /// the directory is as long as its owner made it.
    #[cfg(target_os = "linux")]
    pub(super) fn tree_blocks_at(dir: &OwnedFd, depth: usize, entries: &mut usize) -> u64 {
        let Ok(names) = dir.try_clone() else {
            return 0;
        };
        let mut total = 0u64;
        let _ = each_name(names, |name| {
            if *entries == 0 {
                return false;
            }
            *entries -= 1;
            let Ok(name) = name.to_str() else {
                return true;
            };
            let Ok(stat) = stat_at(dir, name) else {
                return true;
            };
            if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                if depth > 0 {
                    if let Ok(child) = open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
                        total = total.saturating_add(tree_blocks_at(&child, depth - 1, entries));
                    }
                }
            } else {
                // st_blocks is in 512-byte units regardless of the fs block size.
                #[allow(clippy::unnecessary_cast)] // the field type differs between platforms
                let blocks = stat.st_blocks as u64;
                total = total.saturating_add(blocks.saturating_mul(512));
            }
            true
        });
        total
    }

    /// Remove `name` in `dir`: a directory with everything in it, entered
    /// only without following a link; anything else unlinked itself. The
    /// directory is emptied without a call and a descriptor for each level
    /// ([`crate::util::empty_dir_flat`]): its depth is the choice of whoever
    /// can write there, a machine's own user as much as smolvm.
    pub(super) fn remove_tree_at(dir: &OwnedFd, name: &str) -> std::io::Result<()> {
        let child = match open_at(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            // a link (ELOOP), or not a directory: the name itself goes
            Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                return match unlink_at(dir, name) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                };
            }
            Err(e) => return Err(e),
        };
        crate::util::empty_dir_flat(&child)?;
        match remove_dir_at(dir, name) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub(super) fn rename_at(dir: &OwnedFd, from: &str, to: &str) -> std::io::Result<()> {
        let (from, to) = (component(from)?, component(to)?);
        // SAFETY: NUL-terminated names and a live directory descriptor.
        if unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) }
            != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod windows {
    use std::path::{Path, PathBuf};

    /// `base/<components…>`, refusing a link or junction at `base` or any
    /// component; with `create`, missing directories on the way are made.
    pub(super) fn checked_path(
        base: &Path,
        components: &[&str],
        create: bool,
    ) -> std::io::Result<PathBuf> {
        fn refuse_link(path: &Path) -> std::io::Result<()> {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            match std::fs::symlink_metadata(path) {
                Ok(meta)
                    if meta.file_type().is_symlink()
                        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
                {
                    Err(std::io::Error::other(format!(
                        "{} is a link",
                        path.display()
                    )))
                }
                Ok(_) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            }
        }
        refuse_link(base)?;
        let mut path = base.to_path_buf();
        for (index, name) in components.iter().enumerate() {
            if name.is_empty() || *name == "." || *name == ".." || name.contains(['/', '\\']) {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            path.push(name);
            refuse_link(&path)?;
            if create && index + 1 < components.len() {
                match std::fs::create_dir(&path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(path)
    }
}

/// Whether `open` leaves a process that leads a session without a
/// controlling terminal, as a server a service manager started does, with
/// one. `open` is given the name of a terminal, and runs in a child that has
/// just started a session of its own.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn takes_controlling_terminal(open: impl FnOnce(&Path)) -> bool {
    let (mut master, mut slave) = (-1, -1);
    let mut name = [0_u8; 64];
    // SAFETY: valid out-pointers, and a buffer of the length given for the
    // terminal's name.
    let named = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 0
            && libc::ttyname_r(slave, name.as_mut_ptr().cast(), name.len()) == 0
    };
    assert!(named, "no pseudo-terminal");
    let name = std::ffi::CStr::from_bytes_until_nul(&name).unwrap();
    let terminal = Path::new(name.to_str().unwrap());
    // SAFETY: the child runs `open` on the thread that forked, opens one
    // more file and exits; it never returns into the test runner.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // SAFETY: as above; `_exit` runs no inherited destructor.
        unsafe {
            if libc::setsid() < 0 {
                libc::_exit(2);
            }
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| open(terminal))).is_err() {
                libc::_exit(2);
            }
            // `/dev/tty` opens only for a process with a controlling terminal
            let tty = libc::open(c"/dev/tty".as_ptr(), libc::O_RDONLY | libc::O_NOCTTY);
            libc::_exit(i32::from(tty >= 0));
        }
    }
    let mut status = 0;
    // SAFETY: the child just forked, and both ends of the terminal, which
    // nothing else here holds.
    unsafe {
        libc::waitpid(pid, &mut status, 0);
        libc::close(slave);
        libc::close(master);
    }
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) < 2,
        "the child did not get to open anything, status={status:#x}"
    );
    libc::WEXITSTATUS(status) == 1
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A terminal at a name [`open_file`] is given (a qcow2 header's backing
    /// name, which a VMM writes) is not taken as the controlling terminal of
    /// a process that leads a session without one, as a server does.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_terminal_at_a_files_name_never_becomes_the_controlling_one() {
        assert!(!takes_controlling_terminal(|terminal| {
            let _ = open_file(terminal, false);
        }));
        assert!(
            takes_controlling_terminal(|terminal| {
                let _ = std::fs::File::open(terminal);
            }),
            "a plain open takes it, or this test shows nothing"
        );
    }

    /// A file named by its path in a machine's directory: a link at the name
    /// is never read, written, opened or created through.
    #[test]
    fn a_link_at_a_files_name_is_replaced_never_used() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        let name = dir.path().join("storage.formatted");
        std::os::unix::fs::symlink(&victim, &name).unwrap();

        assert!(read_file(&name, 64).is_err());
        assert!(open_file(&name, true).is_err());
        replace_file(&name, b"1", 0o644).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");
        assert!(!std::fs::symlink_metadata(&name).unwrap().is_symlink());
        assert_eq!(read_file(&name, 64).unwrap(), b"1");

        std::fs::remove_file(&name).unwrap();
        std::os::unix::fs::symlink(&victim, &name).unwrap();
        create_file(&name).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");
        assert_eq!(std::fs::read(&name).unwrap(), b"");

        let lock = dir.path().join("egress-update.lock");
        std::os::unix::fs::symlink(&victim, &lock).unwrap();
        assert!(lock_file(&lock).is_err());
    }

    /// A file every restore links (a shared RAM image) is read with its other
    /// names, but only from a directory nobody else may write; the ordinary
    /// open still refuses it.
    #[test]
    fn a_shared_file_with_other_names_is_read_only_from_a_trusted_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let image = dir.path().join("memory.bin");
        std::fs::write(&image, b"ram").unwrap();
        std::fs::hard_link(&image, dir.path().join("restored-machine-link")).unwrap();

        let mut read = String::new();
        let mut shared = open_shared_read_file(&image).unwrap().unwrap();
        std::io::Read::read_to_string(&mut shared, &mut read).unwrap();
        assert_eq!(read, "ram");
        assert!(
            open_read_file(&image).is_err(),
            "the strict open keeps refusing it"
        );

        // Others may add names here: a second name could be anyone's.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_shared_read_file(&image).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        // Never through a link at the name.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&image, &link).unwrap();
        assert!(open_shared_read_file(&link).is_err());
    }

    /// Nothing is read through a link, on the way or at the file's name; a
    /// FIFO never blocks the reader; a file with a second name is refused;
    /// and a file past the cap is refused rather than read whole.
    #[test]
    fn reads_refuse_links_fifos_hard_links_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("plain"), b"hello").unwrap();
        assert_eq!(read(dir.path(), &["plain"], 16).unwrap(), b"hello");
        assert!(is_file(dir.path(), &["plain"]));
        assert!(read(dir.path(), &["plain"], 4).is_err(), "over the cap");

        std::os::unix::fs::symlink(dir.path().join("plain"), dir.path().join("link")).unwrap();
        assert!(read(dir.path(), &["link"], 16).is_err());
        assert!(!is_file(dir.path(), &["link"]));

        let fifo = std::ffi::CString::new(dir.path().join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(
            read(dir.path(), &["fifo"], 16).is_err(),
            "refused, not blocked"
        );
        assert!(!is_file(dir.path(), &["fifo"]));

        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(&sub, dir.path().join("linked")).unwrap();
        assert!(read(dir.path(), &["linked", "f"], 16).is_err());
        // the base is the trusted path itself: a link above the machine's directory is followed
        assert_eq!(read(&dir.path().join("linked"), &["f"], 16).unwrap(), b"x");
        assert!(list(dir.path(), &["linked"]).is_err());
        assert_eq!(list(dir.path(), &["sub"]).unwrap(), ["f"]);

        std::fs::hard_link(dir.path().join("plain"), sub.join("second")).unwrap();
        let err = read(&sub, &["second"], 64).unwrap_err();
        assert!(err.to_string().contains("more than one name"), "{err}");
        // replaced by name, never written through to the file it shares
        write_replacing(&sub, &["second"], b"x", 0o644).unwrap();
        assert_eq!(std::fs::read(dir.path().join("plain")).unwrap(), b"hello");
    }

    /// A file owned by anyone but this user or the directory's owner is never
    /// trusted (planting one takes root, so the rule is checked directly).
    #[test]
    fn files_of_a_third_user_are_refused() {
        assert!(unix::owner_allowed(0, 0, 5001));
        assert!(unix::owner_allowed(5001, 0, 5001));
        assert!(!unix::owner_allowed(5002, 0, 5001));
        assert!(unix::owner_allowed(1000, 1000, 1000));
        // root's file in a user's directory (written by an earlier `sudo smolvm`) stays readable
        assert!(unix::owner_allowed(0, 1000, 1000));
        assert!(!unix::owner_allowed(5001, 1000, 1000));
    }

    /// A file is kept from a directory's owner only as this user's or root's
    /// with the kept mode: the owner's own file is not, nor is another of
    /// root's files there, which that owner can rename to any name (handing
    /// one over takes root, so the rule is checked directly).
    #[test]
    fn a_kept_file_is_this_users_or_roots_and_read_only_to_it_alone() {
        assert!(unix::kept(0, 0o100400, 0, 5001));
        // the machine's own file at the name
        assert!(!unix::kept(5001, 0o100400, 0, 5001));
        assert!(!unix::kept(5001, 0o100600, 0, 5001));
        // root's log for the machine, as umasks 022 and 077 leave it, and a
        // checkpoint's shared disk backing
        assert!(!unix::kept(0, 0o100644, 0, 5001));
        assert!(!unix::kept(0, 0o100600, 0, 5001));
        assert!(!unix::kept(0, 0o100444, 0, 5001));
        assert!(!unix::kept(5002, 0o100400, 0, 5001));
        // nobody to keep it from in a directory of its owner's own
        assert!(unix::kept(0, 0o100644, 0, 0));
        assert!(unix::kept(1000, 0o100644, 1000, 1000));
        assert!(!unix::kept(5001, 0o100644, 1000, 1000));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept");
        assert_eq!(
            read_kept_file(&path, 16).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        std::fs::write(&path, b"mine").unwrap();
        assert_eq!(read_kept_file(&path, 16).unwrap(), b"mine");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &path).unwrap();
        assert!(read_kept_file(&path, 16).is_err());
    }

    /// Root hands what it creates in a machine's directory to the directory's
    /// owner; anyone else, or root in its own directory, leaves it as created.
    #[test]
    fn only_root_hands_what_it_creates_to_the_directorys_owner() {
        assert_eq!(unix::adopted_owner(0, 5001, 5001), Some((5001, 5001)));
        assert_eq!(unix::adopted_owner(0, 0, 0), None);
        assert_eq!(unix::adopted_owner(1000, 1000, 1000), None);
        assert_eq!(unix::adopted_owner(1000, 5001, 5001), None);
        // as this test's user, a new file and directory stay its own
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        write_replacing(dir.path(), &["d", "f"], b"x", 0o600).unwrap();
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        assert_eq!(std::fs::metadata(dir.path().join("d/f")).unwrap().uid(), me);
    }

    /// A directory handed to another owner is made in a private staging
    /// directory and renamed into place: it ends up at its name, owned as
    /// asked, with no staging directory left; a directory already at the
    /// name is opened as it is, never replaced.
    #[test]
    fn a_handed_over_directory_is_made_privately_then_moved_into_place() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let (parent, owner) = unix::open_dirs(dir.path(), &[], false).unwrap();
        let made = unix::make_dir_handed_over(&parent, "ca", owner.uid, owner.gid).unwrap();
        let meta = std::fs::metadata(dir.path().join("ca")).unwrap();
        assert!(meta.is_dir());
        assert_eq!((meta.uid(), meta.gid()), (owner.uid, owner.gid));
        assert_eq!(
            std::fs::File::from(made).metadata().unwrap().ino(),
            meta.ino(),
            "the descriptor is the directory now at the name"
        );
        assert_eq!(list(dir.path(), &[]).unwrap(), ["ca"], "no staging left");

        std::fs::create_dir(dir.path().join("taken")).unwrap();
        std::fs::write(dir.path().join("taken/keep"), b"x").unwrap();
        let taken = unix::make_dir_handed_over(&parent, "taken", owner.uid, owner.gid).unwrap();
        assert_eq!(
            std::fs::File::from(taken).metadata().unwrap().ino(),
            std::fs::metadata(dir.path().join("taken")).unwrap().ino()
        );
        assert!(dir.path().join("taken/keep").exists());
        let mut names = list(dir.path(), &[]).unwrap();
        names.sort();
        assert_eq!(names, ["ca", "taken"], "no staging left");
    }

    /// A socket is found only when it is one, under its own single name.
    #[test]
    fn sockets_are_found_only_unlinked_and_under_one_name() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(dir.path().join("s")).unwrap();
        let found = socket(dir.path(), "s").unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!(found.dir_owner, unsafe { libc::geteuid() });
        std::fs::write(dir.path().join("f"), b"x").unwrap();
        assert!(socket(dir.path(), "f").is_err());
        std::os::unix::fs::symlink(dir.path().join("s"), dir.path().join("l")).unwrap();
        assert!(socket(dir.path(), "l").is_err());
        let _other = std::os::unix::net::UnixListener::bind(elsewhere.path().join("o")).unwrap();
        std::fs::hard_link(elsewhere.path().join("o"), dir.path().join("h")).unwrap();
        assert!(socket(dir.path(), "h").is_err());
    }

    /// Writers in many threads at once never share a temporary file: every
    /// write lands whole, and none is left behind.
    #[test]
    fn concurrent_writes_never_collide() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let base = base.clone();
                std::thread::spawn(move || {
                    let body = vec![b'a' + (i as u8 % 26); 4096];
                    for _ in 0..20 {
                        write_replacing(&base, &["shared"], &body, 0o644).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let content = std::fs::read(base.join("shared")).unwrap();
        assert_eq!(content.len(), 4096);
        assert!(content.iter().all(|b| *b == content[0]));
        assert_eq!(list(&base, &[]).unwrap(), ["shared"]);
    }

    /// A write never goes through a link: a linked directory on the way is
    /// refused, and a link at the file's own name is replaced, not followed.
    #[test]
    fn writes_never_go_through_links() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write_replacing(dir.path(), &["a", "b", "file"], b"one", 0o600).unwrap();
        let file = dir.path().join("a/b/file");
        assert_eq!(std::fs::read(&file).unwrap(), b"one");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        write_replacing(dir.path(), &["a", "b", "file"], b"two", 0o600).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");

        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("linked")).unwrap();
        assert!(write_replacing(dir.path(), &["linked", "file"], b"x", 0o644).is_err());
        assert!(std::fs::read_dir(elsewhere.path())
            .unwrap()
            .next()
            .is_none());

        let target = elsewhere.path().join("target");
        std::fs::write(&target, b"root's").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("swapped")).unwrap();
        write_replacing(dir.path(), &["swapped"], b"new", 0o644).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"root's");
        let swapped = dir.path().join("swapped");
        assert!(std::fs::symlink_metadata(&swapped).unwrap().is_file());
        assert_eq!(std::fs::read(&swapped).unwrap(), b"new");

        assert!(write_replacing(dir.path(), &["..", "escape"], b"x", 0o644).is_err());
    }

    /// A log opened to read from an offset, or read from its end, is never a
    /// link, a FIFO or a second name for another file; its tail is its last
    /// bytes.
    #[test]
    fn logs_are_opened_only_as_the_directorys_own_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let secret = elsewhere.path().join("secret");
        std::fs::write(&secret, b"root only").unwrap();
        let log = dir.path().join("agent-console.log");
        std::fs::write(&log, b"line one\nline two\n").unwrap();
        assert_eq!(read_file_tail(&log, 9).unwrap(), b"line two\n");
        assert_eq!(read_file_tail(&log, 4096).unwrap(), b"line one\nline two\n");
        assert!(open_read_file(&log).is_ok());

        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&secret, &log).unwrap();
        assert!(open_read_file(&log).is_err());
        assert!(read_file_tail(&log, 4096).is_err());

        std::fs::remove_file(&log).unwrap();
        let fifo = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(open_read_file(&log).is_err(), "refused, not blocked");

        std::fs::remove_file(&log).unwrap();
        std::fs::hard_link(&secret, &log).unwrap();
        assert!(open_read_file(&log).is_err(), "a second name");
    }

    /// Removing a name never reaches what a link names, on the way or at the
    /// name; a tree is removed without entering a linked directory.
    #[test]
    fn removals_never_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(other.path().join("0a1b2c3d")).unwrap();
        std::fs::write(other.path().join("0a1b2c3d/g"), b"other machine's").unwrap();
        std::fs::write(other.path().join("keep"), b"x").unwrap();
        // `s` swapped for a link to another machine's directory
        std::os::unix::fs::symlink(other.path(), dir.path().join("s")).unwrap();
        assert!(remove(dir.path(), &["s", "0a1b2c3d", "g"]).is_err());
        assert!(remove_tree(dir.path(), &["s", "0a1b2c3d"]).is_err());
        assert!(other.path().join("0a1b2c3d/g").exists());
        // the link itself goes, not what it names
        remove_tree(dir.path(), &["s"]).unwrap();
        assert!(!dir.path().join("s").exists());
        assert!(other.path().join("keep").exists());

        // a real tree with a link inside: the link goes, its target stays
        std::fs::create_dir_all(dir.path().join("d/c")).unwrap();
        std::fs::write(dir.path().join("d/c/layer"), b"x").unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("d/c/escape")).unwrap();
        remove_tree(dir.path(), &["d"]).unwrap();
        assert!(!dir.path().join("d").exists());
        assert!(other.path().join("keep").exists());
        // missing is fine
        remove_tree(dir.path(), &["d"]).unwrap();
        remove(dir.path(), &["nothing"]).unwrap();
    }

    /// A tree is removed whatever its depth, which whoever can write there
    /// chooses: here on a stack that a call for each level would overflow,
    /// and with no descriptor held for each level either. Its links are
    /// still not followed.
    #[test]
    fn a_tree_of_any_depth_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("keep"), b"x").unwrap();
        let top = dir.path().join("s");
        std::fs::create_dir_all(top.join("0a1b2c3d/c/c")).unwrap();
        std::fs::write(top.join("0a1b2c3d/c/layer"), b"x").unwrap();
        std::os::unix::fs::symlink(other.path(), top.join("0a1b2c3d/c/c/escape")).unwrap();
        // a name that is no text goes like any other
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::OsStr::from_bytes(b"\xff");
            std::fs::write(top.join("0a1b2c3d").join(name), b"x").unwrap();
        }
        // far longer than a path may be, so made as a machine would make it:
        // each level in the one before
        let mut deep = pin_dir(dir.path(), &["s"], false).unwrap();
        // macOS takes far longer over each level the deeper it is
        for _ in 0..if cfg!(target_os = "linux") {
            3000
        } else {
            2000
        } {
            deep = deep.pin("d", true).unwrap();
        }
        drop(deep);
        let base = dir.path().to_path_buf();
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || remove_tree(&base, &["s"]))
            .unwrap()
            .join()
            .expect("removal must not overflow its stack")
            .unwrap();
        assert!(!top.exists());
        assert!(other.path().join("keep").exists());
    }

    /// The blocks below a directory are counted without entering a linked
    /// directory.
    #[cfg(target_os = "linux")]
    #[test]
    fn tree_blocks_count_the_tree_not_what_links_name() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("big"), vec![1u8; 1 << 20]).unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/small"), vec![1u8; 4096]).unwrap();
        let alone = tree_blocks(dir.path());
        assert!((4096..1 << 20).contains(&alone), "{alone}");
        std::os::unix::fs::symlink(other.path(), dir.path().join("linked")).unwrap();
        assert!(
            tree_blocks(dir.path()) < 1 << 20,
            "a linked directory is not entered"
        );
    }

    /// One walk reads a bounded number of names, whichever directories of the
    /// tree they are in: a machine cannot make the walk of its directory as
    /// long as it likes by filling it with names.
    #[cfg(target_os = "linux")]
    #[test]
    fn tree_blocks_stop_at_the_entry_budget() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["a", "b"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            for file in 0..5 {
                let path = dir.path().join(sub).join(file.to_string());
                std::fs::write(path, vec![1u8; 4096]).unwrap();
            }
        }
        let walk = |entries: &mut usize| {
            let (root, _) = unix::open_dirs(dir.path(), &[], false).unwrap();
            unix::tree_blocks_at(&root, MAX_TREE_DEPTH, entries)
        };
        // two directories and ten files: the whole tree fits
        let mut entries = 100;
        let whole = walk(&mut entries);
        assert_eq!(entries, 88);
        assert_eq!(whole, tree_blocks(dir.path()));
        assert!(whole >= 10 * 4096, "{whole}");
        // enough for one of the directories and its files: the walk ends
        // there, the other directory unread
        let mut entries = 6;
        let part = walk(&mut entries);
        assert_eq!(entries, 0);
        assert!((5 * 4096..whole).contains(&part), "{part} of {whole}");
        // and with nothing to spend it counts nothing
        assert_eq!(walk(&mut 0), 0);
    }

    /// What is done in a pinned directory lands in that directory even after
    /// its path is swapped for a link to another one.
    #[test]
    fn a_pinned_directory_stays_put_when_its_path_is_swapped() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("s/gen")).unwrap();
        std::fs::write(dir.path().join("s/gen/manifest.bin"), b"ours").unwrap();
        let pinned = pin_dir(dir.path(), &["s", "gen"], false).unwrap();
        // swap: the machine moves its directory away and links another in
        std::fs::rename(dir.path().join("s"), dir.path().join("s.moved")).unwrap();
        std::fs::create_dir_all(other.path().join("gen")).unwrap();
        std::fs::write(other.path().join("gen/manifest.bin"), b"theirs").unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("s")).unwrap();

        assert_eq!(pinned.read("manifest.bin", 64).unwrap(), b"ours");
        assert_eq!(
            std::fs::read(pinned.join("manifest.bin")).unwrap(),
            b"ours",
            "a path below the pinned directory is the pinned directory's"
        );
        pinned.create_new("new", 0o600).unwrap();
        assert!(dir.path().join("s.moved/gen/new").exists());
        assert!(!other.path().join("gen/new").exists());
        pinned.remove("manifest.bin").unwrap();
        assert_eq!(
            std::fs::read(other.path().join("gen/manifest.bin")).unwrap(),
            b"theirs"
        );

        // a fresh pin refuses the link on the way
        assert!(pin_dir(dir.path(), &["s", "gen"], false).is_err());

        // modes and owners change by descriptor, never through a link
        std::fs::write(other.path().join("victim"), b"x").unwrap();
        std::os::unix::fs::symlink(other.path().join("victim"), pinned.join("partial")).unwrap();
        #[cfg(target_os = "linux")]
        assert!(pinned.set_mode("partial", 0o777).is_err());
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            std::fs::metadata(other.path().join("victim"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o777
        );
        assert!(pinned.is_file("new"));
        assert!(!pinned.is_file("partial"));
    }
}

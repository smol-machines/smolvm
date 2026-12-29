//! Files below an extraction directory another user may control.
//!
//! A machine's own pack extraction lives in its data directory, which under
//! per-VM uid isolation belongs to the machine's user while root still
//! extracts into it, reads its markers and locks beside it. A process escaped
//! from the machine could swap the extraction directory, a directory in it or
//! a marker for a link to somewhere only root can reach, or a FIFO that hangs
//! the reader. So the extraction directory is opened without following a link
//! at its own name (its parent is trusted), every directory below it likewise
//! relative to its parent's descriptor, and the file at the end is never
//! followed either: written to a new file renamed over it, read only when
//! regular and never blocking on open.

use std::path::Path;

/// Largest marker or index read back.
pub(crate) const MAX_MARKER_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
mod unix {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    fn owned(fd: libc::c_int) -> std::io::Result<OwnedFd> {
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a descriptor just returned to this process, owned from here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn name(name: &str) -> std::io::Result<CString> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        CString::new(name).map_err(|_| std::io::ErrorKind::InvalidInput.into())
    }

    pub(super) fn open_at(
        dir: &OwnedFd,
        name: &CString,
        flags: libc::c_int,
        mode: u32,
    ) -> std::io::Result<OwnedFd> {
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        owned(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        })
    }

    /// `base` (not followed if it is a link; its parent is trusted), then
    /// each of `dirs` below it, none followed.
    pub(super) fn open_dirs(base: &Path, dirs: &[&str]) -> std::io::Result<OwnedFd> {
        let path = CString::new(base.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: a NUL-terminated path.
        let mut dir = owned(unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        for component in dirs {
            dir = open_at(
                &dir,
                &name(component)?,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
        }
        Ok(dir)
    }

    pub(super) fn stat_at(dir: &OwnedFd, name: &CString) -> std::io::Result<libc::stat> {
        // SAFETY: plain data the call fills in.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a live directory descriptor, a NUL-terminated name, a buffer of the right type.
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

    pub(super) fn unlink_at(dir: &OwnedFd, name: &CString) -> std::io::Result<()> {
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn rename_at(dir: &OwnedFd, from: &CString, to: &CString) -> std::io::Result<()> {
        // SAFETY: a live directory descriptor and NUL-terminated names.
        if unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) }
            != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

fn split<'a>(rel: &'a [&'a str]) -> std::io::Result<(&'a str, &'a [&'a str])> {
    rel.split_last()
        .map(|(name, dirs)| (*name, dirs))
        .ok_or_else(|| std::io::ErrorKind::InvalidInput.into())
}

/// Replace `base/<rel…>` with `bytes`: a new file beside it renamed over it,
/// so a link at the name is replaced, never written through.
#[cfg(unix)]
pub(crate) fn write(base: &Path, rel: &[&str], bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let (file_name, dirs) = split(rel)?;
    let dir = unix::open_dirs(base, dirs)?;
    let target = unix::name(file_name)?;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = unix::name(&format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))?;
    let _ = unix::unlink_at(&dir, &tmp);
    let fd = unix::open_at(
        &dir,
        &tmp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    )?;
    let written = std::fs::File::from(fd)
        .write_all(bytes)
        .and_then(|()| unix::rename_at(&dir, &tmp, &target));
    if written.is_err() {
        let _ = unix::unlink_at(&dir, &tmp);
    }
    written
}

/// Replace `base/<rel…>` with `bytes`: a new file beside it renamed over it,
/// so another process reading the name sees the old bytes or the new ones,
/// never a file half written.
#[cfg(not(unix))]
pub(crate) fn write(base: &Path, rel: &[&str], bytes: &[u8]) -> std::io::Result<()> {
    let (file_name, dirs) = split(rel)?;
    let dir = dirs.iter().fold(base.to_path_buf(), |p, n| p.join(n));
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let written =
        std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, dir.join(file_name)));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Read `base/<rel…>`, a regular file of at most `max` bytes, never through a
/// link and never blocking on a FIFO.
#[cfg(unix)]
pub(crate) fn read(base: &Path, rel: &[&str], max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let (file_name, dirs) = split(rel)?;
    let dir = unix::open_dirs(base, dirs)?;
    let file = std::fs::File::from(unix::open_at(
        &dir,
        &unix::name(file_name)?,
        libc::O_RDONLY | libc::O_NONBLOCK,
        0,
    )?);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
pub(crate) fn read(base: &Path, rel: &[&str], max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let path = rel.iter().fold(base.to_path_buf(), |p, n| p.join(n));
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(bytes)
}

/// [`read`] as text.
pub(crate) fn read_to_string(base: &Path, rel: &[&str]) -> std::io::Result<String> {
    String::from_utf8(read(base, rel, MAX_MARKER_BYTES)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Whether `base/<rel…>` is a regular file, no link on the way or at it.
#[cfg(unix)]
pub(crate) fn is_file(base: &Path, rel: &[&str]) -> bool {
    let Ok((file_name, dirs)) = split(rel) else {
        return false;
    };
    unix::open_dirs(base, dirs)
        .and_then(|dir| unix::stat_at(&dir, &unix::name(file_name)?))
        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFREG)
}

#[cfg(not(unix))]
pub(crate) fn is_file(base: &Path, rel: &[&str]) -> bool {
    std::fs::symlink_metadata(rel.iter().fold(base.to_path_buf(), |p, n| p.join(n)))
        .is_ok_and(|meta| meta.is_file())
}

/// Remove `base/<rel…>` (the name itself, never what a link there names);
/// missing is not an error.
#[cfg(unix)]
pub(crate) fn remove(base: &Path, rel: &[&str]) -> std::io::Result<()> {
    let (file_name, dirs) = split(rel)?;
    let result =
        unix::open_dirs(base, dirs).and_then(|dir| unix::unlink_at(&dir, &unix::name(file_name)?));
    match result {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(not(unix))]
pub(crate) fn remove(base: &Path, rel: &[&str]) -> std::io::Result<()> {
    match std::fs::remove_file(rel.iter().fold(base.to_path_buf(), |p, n| p.join(n))) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Open the lock file at `path` (beside an extraction, which for a machine's
/// own is in the machine's directory), creating it when missing: never
/// through a link at its name, never blocking on a FIFO, only a regular file
/// with one name.
///
/// The callers wait for the lock without a deadline, so under per-VM uid
/// isolation it must be one only root can hold. The machine's directory
/// belongs to the machine's user, and a launch hands every file in it to that
/// user, who could hold the lock from a process that outlives its VMM and
/// keep root waiting for as long as that process lives. So root creates the
/// file private and replaces one that another user owns: whoever has the old
/// file open holds a lock nobody waits for.
#[cfg(unix)]
pub(crate) fn open_lock(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let private = crate::extract::per_vm_uid_drop_active();
    // The name may be filled again after a removal: by another root process
    // replacing the same file, whose lock is then the one to share, or by the
    // directory's owner, whose file is replaced in turn.
    for _ in 0..LOCK_REPLACEMENTS {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(if private { 0o600 } else { 0o666 })
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !private || meta.uid() == 0 {
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(std::io::Error::other(format!(
                    "{} is not a regular lock file",
                    path.display()
                )));
            }
            return Ok(file);
        }
        // Only the file just opened is removed: one that another root process
        // has put at the name since then stays, to be opened on the next turn.
        match std::fs::symlink_metadata(path) {
            Ok(now) if (now.dev(), now.ino()) == (meta.dev(), meta.ino()) => {
                match std::fs::remove_file(path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Err(std::io::Error::other(format!(
        "{} keeps being replaced by another user",
        path.display()
    )))
}

/// How many times [`open_lock`] opens a name whose lock file it had to
/// replace before it gives up.
#[cfg(unix)]
const LOCK_REPLACEMENTS: usize = 8;

#[cfg(not(unix))]
pub(crate) fn open_lock(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
}

/// Read the file at `path` (beside an extraction, in a trusted directory):
/// never through a link at its name, never blocking on a FIFO, a regular
/// file of at most `max` bytes.
#[cfg(unix)]
pub(crate) fn read_path(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!("larger than {max} bytes")));
    }
    Ok(bytes)
}

#[cfg(not(unix))]
pub(crate) fn read_path(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    read(dir, &[name], max)
}

/// Open the file at `path` to read, never through a link at its name and
/// never blocking on a FIFO, only when it is a regular file.
#[cfg(target_os = "linux")]
pub(crate) fn open_path(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Set the mode of what is at `path` itself, never of what a link there names
/// (a link is left alone): through a descriptor of the entry opened without
/// following it.
#[cfg(target_os = "linux")]
pub(crate) fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let entry = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)?;
    if entry.metadata()?.file_type().is_symlink() {
        return Err(std::io::Error::other("a link"));
    }
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", entry.as_raw_fd()),
        std::fs::Permissions::from_mode(mode),
    )
}

/// Directory `base/<rel…>`, none of it followed (`base` itself included,
/// whose parent is trusted), held open: the path returned names that very
/// directory (`/proc/self/fd/N`) while the descriptor lives.
#[cfg(target_os = "linux")]
pub(crate) fn pin(
    base: &Path,
    rel: &[&str],
) -> std::io::Result<(std::os::fd::OwnedFd, std::path::PathBuf)> {
    use std::os::fd::AsRawFd;
    let dir = unix::open_dirs(base, rel)?;
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    Ok((dir, path))
}

/// What [`walk`] does with each entry: its path through its parent's
/// descriptor, and its status.
#[cfg(target_os = "linux")]
pub(crate) type Visit<'a> = dyn FnMut(&Path, &std::fs::Metadata) -> std::io::Result<()> + 'a;

/// What [`walk`] does with each directory once listed: its path through its
/// own descriptor, and its entries' names and status.
#[cfg(target_os = "linux")]
pub(crate) type DirDone<'a> =
    dyn FnMut(&Path, &[(std::ffi::OsString, std::fs::Metadata)]) -> std::io::Result<()> + 'a;

/// Walk entry `base/<rel…>` and everything below it, depth first, a
/// directory before what is in it, without following a link anywhere:
/// every directory is entered through a descriptor of it, and `visit` gets
/// each entry as a path through its parent's descriptor
/// (`/proc/self/fd/N/<name>`), so whatever it does by that path (an
/// `lchown`, an `lsetxattr`, [`set_mode`]) lands on that entry, wherever a
/// directory on the way is moved meanwhile. `dir_done` gets each directory
/// (by such a path) with its entries' names and status, while it is held.
#[cfg(target_os = "linux")]
pub(crate) fn walk(
    base: &Path,
    rel: &[&str],
    visit: &mut Visit<'_>,
    dir_done: &mut DirDone<'_>,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::rc::Rc;
    let (file_name, dirs) = split(rel)?;
    let parent = Rc::new(unix::open_dirs(base, dirs)?);
    let mut pending: Vec<(Rc<std::os::fd::OwnedFd>, std::ffi::OsString)> =
        vec![(parent, file_name.into())];
    while let Some((parent, name)) = pending.pop() {
        let path =
            std::path::PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(&name);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() {
            let c_name = std::ffi::CString::new(name.as_bytes())
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let child = Rc::new(unix::open_at(
                &parent,
                &c_name,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?);
            let held = std::path::PathBuf::from(format!("/proc/self/fd/{}", child.as_raw_fd()));
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(&held)? {
                let entry_name = entry?.file_name();
                if let Ok(entry_meta) = std::fs::symlink_metadata(held.join(&entry_name)) {
                    entries.push((entry_name, entry_meta));
                }
            }
            dir_done(&held, &entries)?;
            for (entry_name, _) in entries {
                pending.push((child.clone(), entry_name));
            }
        }
        visit(&path, &meta)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// An artifact's index file (`layers/layer-order`) is read whole, so a
    /// pack carrying a huge one must be refused, not loaded into memory.
    #[test]
    fn an_index_past_the_marker_limit_is_refused_not_loaded() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("layers")).unwrap();
        let index = root.path().join("layers/layer-order");
        std::fs::write(&index, "x\n".repeat(16)).unwrap();
        assert!(read_to_string(root.path(), &["layers", "layer-order"]).is_ok());
        let file = std::fs::File::create(&index).unwrap();
        file.set_len(MAX_MARKER_BYTES + 1).unwrap();
        let error = read_to_string(root.path(), &["layers", "layer-order"]).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");
    }

    /// A link at an extraction, a directory in it or a marker is never read,
    /// written or locked through; a FIFO never blocks the reader.
    #[test]
    fn links_and_fifos_below_an_extraction_are_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let victim = root.path().join("victim");
        std::fs::write(&victim, b"root's").unwrap();
        let cache = root.path().join("pack");
        std::fs::create_dir(&cache).unwrap();

        write(&cache, &["marker"], b"x").unwrap();
        assert_eq!(read_to_string(&cache, &["marker"]).unwrap(), "x");
        assert!(is_file(&cache, &["marker"]));

        std::os::unix::fs::symlink(&victim, cache.join("linked")).unwrap();
        assert!(read(&cache, &["linked"], 64).is_err());
        assert!(!is_file(&cache, &["linked"]));
        write(&cache, &["linked"], b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"root's");
        remove(&cache, &["linked"]).unwrap();

        // a linked directory below the extraction is not entered
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, cache.join("layers")).unwrap();
        assert!(write(&cache, &["layers", "layer-order"], b"a").is_err());
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());

        // the extraction directory itself swapped for a link
        let swapped = root.path().join("swapped");
        std::os::unix::fs::symlink(&elsewhere, &swapped).unwrap();
        assert!(write(&swapped, &["marker"], b"a").is_err());
        assert!(!is_file(&swapped, &["marker"]));

        let fifo = std::ffi::CString::new(cache.join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(read(&cache, &["fifo"], 64).is_err(), "refused, not blocked");

        let lock = root.path().join("pack.lock");
        std::os::unix::fs::symlink(&victim, &lock).unwrap();
        assert!(open_lock(&lock).is_err());
        std::fs::remove_file(&lock).unwrap();
        // SAFETY: a NUL-terminated path.
        let fifo_lock = std::ffi::CString::new(lock.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_lock.as_ptr(), 0o600) }, 0);
        assert!(open_lock(&lock).is_err(), "refused, not blocked");
    }

    /// Under per-VM uid isolation root never waits for a lock file another
    /// user owns, and so may be holding: it locks a private file of its own.
    /// Needs root to mean anything.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_replaces_a_lock_another_user_owns() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        if !crate::extract::per_vm_uid_drop_active() {
            return;
        }
        let try_lock = |file: &std::fs::File| {
            // SAFETY: a live descriptor.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }
        };
        // as a launch leaves a machine's directory: the machine's user's,
        // with every file in it, and that user holds the lock
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("pack.lock");
        std::fs::write(&lock, b"").unwrap();
        for path in [root.path(), lock.as_path()] {
            std::os::unix::fs::chown(path, Some(2_000_000), Some(2_000_000)).unwrap();
        }
        let theirs = std::fs::File::open(&lock).unwrap();
        assert_eq!(try_lock(&theirs), 0);

        let ours = open_lock(&lock).unwrap();
        assert_eq!(try_lock(&ours), 0, "not the file they hold");
        let meta = ours.metadata().unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o777), (0, 0o600));
        // root's own is the file at the name, which the next caller waits on
        let next = open_lock(&lock).unwrap();
        assert_eq!(next.metadata().unwrap().ino(), meta.ino());
        assert_ne!(try_lock(&next), 0);
    }

    /// The walk never leaves the tree through a link, and a mode set by path
    /// never reaches what a link names.
    #[cfg(target_os = "linux")]
    #[test]
    fn walks_and_modes_stay_inside_the_tree() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        std::fs::set_permissions(
            outside.join("secret"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let cache = root.path().join("pack");
        std::fs::create_dir_all(cache.join("layers/a/sub")).unwrap();
        std::fs::write(cache.join("layers/a/sub/f"), b"y").unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("layers/a/escape")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), cache.join("layers/a/file-link"))
            .unwrap();

        let mut seen = Vec::new();
        walk(
            &cache,
            &["layers", "a"],
            &mut |path, meta| {
                seen.push(path.file_name().unwrap().to_owned());
                if !meta.file_type().is_symlink() {
                    set_mode(path, 0o700).unwrap();
                } else {
                    assert!(set_mode(path, 0o777).is_err());
                }
                Ok(())
            },
            &mut |_, _| Ok(()),
        )
        .unwrap();
        seen.sort();
        assert_eq!(seen, ["a", "escape", "f", "file-link", "sub"]);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&outside.join("secret")),
            0o600,
            "never chmodded through a link"
        );
        assert_eq!(mode(&cache.join("layers/a/sub/f")), 0o700);
        // an entry swapped for a link is not entered
        std::fs::remove_dir_all(cache.join("layers/a")).unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("layers/a")).unwrap();
        let mut entered = false;
        walk(&cache, &["layers", "a"], &mut |_, _| Ok(()), &mut |_, _| {
            entered = true;
            Ok(())
        })
        .unwrap();
        assert!(!entered);
    }
}

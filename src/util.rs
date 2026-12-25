//! Shared utility functions.

use std::time::{SystemTime, UNIX_EPOCH};

// Re-export retry utilities from the protocol crate for convenience.
// This provides a single source of truth for retry logic across the codebase.
pub use smolvm_protocol::retry::{
    is_transient_io_error, is_transient_network_error, retry_with_backoff, RetryConfig,
};

/// Workload marker set when smolvm's best-effort CUDA graph policy is enabled.
pub const CUDA_AUTO_GRAPH_ENV: &str = "SMOLVM_CUDA_AUTO_GRAPH";

/// PyTorch Inductor switch for CUDA graphs in compatible compiled regions.
pub const TORCHINDUCTOR_CUDAGRAPHS_ENV: &str = "TORCHINDUCTOR_CUDAGRAPHS";

/// Generate a short random ID for auto-naming machines.
///
/// Produces an 8-character hex string (e.g., "a1b2c3d4") from 4 bytes
/// of OS entropy. Falls back to time+pid if /dev/urandom is unavailable.
pub fn generate_short_id() -> String {
    let mut buf = [0u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut buf)
        })
        .is_ok()
    {
        return format!("{:08x}", u32::from_le_bytes(buf));
    }
    // Fallback: time + pid (less random but functional)
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:08x}", (nanos as u32) ^ std::process::id())
}

/// Generate an auto machine name (e.g., "vm-a1b2c3d4").
pub fn generate_machine_name() -> String {
    format!("vm-{}", generate_short_id())
}

/// Get current timestamp as seconds since Unix epoch.
pub fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Get the filename of libkrunfw dynamic lib
pub fn libkrunfw_filename() -> &'static str {
    #[cfg(target_os = "macos")]
    let lib_name = "libkrunfw.5.dylib";
    #[cfg(target_os = "linux")]
    let lib_name = "libkrunfw.so.5";
    #[cfg(target_os = "windows")]
    let lib_name = "libkrunfw.dll";
    lib_name
}

/// Get the filename of the libkrun dynamic lib
pub fn libkrun_filename() -> &'static str {
    #[cfg(target_os = "macos")]
    let lib_name = "libkrun.dylib";
    #[cfg(target_os = "linux")]
    let lib_name = "libkrun.so";
    #[cfg(target_os = "windows")]
    let lib_name = "krun.dll";
    lib_name
}

/// Parse a single environment variable specification.
///
/// - `KEY=VALUE` → `Some((KEY, VALUE))`.
/// - `KEY` (no `=`) → forwards the host's current value for `KEY` (Docker
///   `-e KEY` semantics); `None` if the host variable is unset.
/// - empty key (`=VALUE`) or empty spec → `None`.
pub fn parse_env_spec(spec: &str) -> Option<(String, String)> {
    match spec.split_once('=') {
        Some((key, value)) => {
            if key.is_empty() {
                None
            } else {
                Some((key.to_string(), value.to_string()))
            }
        }
        None => {
            if spec.is_empty() {
                None
            } else {
                // Key-only form: forward the value from the host environment.
                std::env::var(spec).ok().map(|v| (spec.to_string(), v))
            }
        }
    }
}

/// Image and pack defaults may set literal values only. A bare name
/// carries no value and never asks for the caller's environment.
pub fn artifact_env_entry(spec: &str) -> Option<(String, String)> {
    let (key, value) = spec.split_once('=')?;
    (!key.is_empty()).then(|| (key.to_owned(), value.to_owned()))
}

/// Parse `KEY=VALUE` entries that arrived in an API request.
///
/// Unlike [`parse_env_list`], every entry must name its value: a bare `KEY`
/// is an error, never a copy of this process's own variable (the server's
/// environment is not the caller's to read), and a malformed entry is an
/// error rather than silently dropped. Errors name the entry by position so a
/// value is never echoed back.
pub fn parse_request_env_list(env: &[String]) -> Result<Vec<(String, String)>, String> {
    env.iter()
        .enumerate()
        .map(|(index, spec)| match spec.split_once('=') {
            Some((key, value)) if !key.is_empty() => Ok((key.to_string(), value.to_string())),
            _ => Err(format!(
                "env entry {index} must be KEY=VALUE with a non-empty KEY"
            )),
        })
        .collect()
}

/// Parse a list of `KEY=VALUE` strings into `(key, value)` tuples.
///
/// Silently skips malformed entries (empty key), and forwards a bare `KEY`
/// from this process's environment: for the CLI's own `-e`, never API input.
pub fn parse_env_list(env_args: &[String]) -> Vec<(String, String)> {
    env_args.iter().filter_map(|e| parse_env_spec(e)).collect()
}

/// Enable best-effort CUDA graphs in a parsed workload environment.
///
/// Existing values are replaced so an explicit auto-graph request has one
/// canonical result. Frameworks remain responsible for deciding which regions
/// are safe to capture.
pub fn enable_cuda_auto_graph_env(env: &mut Vec<(String, String)>) {
    for name in [CUDA_AUTO_GRAPH_ENV, TORCHINDUCTOR_CUDAGRAPHS_ENV] {
        env.retain(|(existing, _)| existing != name);
        env.push((name.to_string(), "1".to_string()));
    }
}

/// Enable best-effort CUDA graphs in `KEY=VALUE` workload specifications.
pub fn enable_cuda_auto_graph_env_specs(env: &mut Vec<String>) {
    for name in [CUDA_AUTO_GRAPH_ENV, TORCHINDUCTOR_CUDAGRAPHS_ENV] {
        env.retain(|spec| spec.split_once('=').map_or(spec.as_str(), |(key, _)| key) != name);
        env.push(format!("{name}=1"));
    }
}

/// Parse a byte size like `16GiB`, `16G`, `512M`, or a plain byte count
/// (`17179869184`). Suffixes are binary (1K = 1024); `K/M/G/T`, optionally with
/// a trailing `i` and/or `B`, are accepted case-insensitively.
pub fn parse_size_bytes(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("size must not be empty".to_string());
    }
    let split = t
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let value: f64 = num
        .parse()
        .map_err(|_| format!("'{s}' is not a valid size (expected a number, optional K/M/G/T)"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "ki" | "kib" | "kb" => 1 << 10,
        "m" | "mi" | "mib" | "mb" => 1 << 20,
        "g" | "gi" | "gib" | "gb" => 1 << 30,
        "t" | "ti" | "tib" | "tb" => 1u64 << 40,
        other => {
            return Err(format!(
                "invalid size unit '{other}' in '{s}' (use K, M, G, or T)"
            ))
        }
    };
    let bytes = if !num.contains('.') {
        num.parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(mult))
            .ok_or_else(|| format!("size '{s}' is too large (exceeds maximum u64 bytes)"))?
    } else {
        let scaled = value * mult as f64;
        // 2^64 is exact in f64; any value >= 2^64 overflows u64 and would
        // otherwise saturate to u64::MAX on `as u64`.
        if !scaled.is_finite() || scaled >= 18_446_744_073_709_551_616.0 {
            return Err(format!(
                "size '{s}' is too large (exceeds maximum u64 bytes)"
            ));
        }
        scaled as u64
    };
    if bytes == 0 {
        return Err(format!("size '{s}' must be greater than zero"));
    }
    Ok(bytes)
}

/// Parse repeated `--label key=value` pairs into machine labels.
///
/// Lives in the library rather than a front end because both CLIs and SDK
/// callers set labels: two parsers would eventually disagree about where the key
/// ends, and a label the writer and the reader parse differently is worse than
/// no label at all.
///
/// Split on the FIRST `=` only, so values may contain `=` (base64, query
/// strings). An empty key is rejected: it would be unaddressable, and silently
/// keeping it would corrupt `machine ls --json` for the caller reading it back.
pub fn parse_labels(raw: &[String]) -> crate::Result<std::collections::BTreeMap<String, String>> {
    let mut labels = std::collections::BTreeMap::new();
    for entry in raw {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(crate::Error::config(
                "--label",
                format!("expected KEY=VALUE, got '{entry}'"),
            ));
        };
        if key.is_empty() {
            return Err(crate::Error::config(
                "--label",
                format!("label key cannot be empty (in '{entry}')"),
            ));
        }
        labels.insert(key.to_string(), value.to_string());
    }
    Ok(labels)
}

/// Remove the directory tree at `path`, like [`std::fs::remove_dir_all`], at
/// any depth, without recursion.
///
/// `std`'s Unix implementation recurses once per directory level, and a tree a
/// guest built through a shared folder can be nested deeper than any thread's
/// stack (a guest only needs `mkdir d && cd d` in a loop). Here every
/// subdirectory with something in it is first moved up into `path` itself
/// under a fresh name, then emptied, so the walk never goes more than one
/// level below `path`, holds at most two directories open and needs no path
/// longer than one name. Symlinks are removed, never followed. A directory
/// whose mode keeps its owner out, as one unpacked from somebody's archive can
/// have, gets the owner's access back first, where `std` fails and leaves the
/// tree. A missing `path` is `NotFound`, as with `std`.
#[cfg(unix)]
pub fn remove_dir_all_flat(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return std::fs::remove_file(path);
    }
    let open = || {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
    };
    let owner_only = || std::fs::Permissions::from_mode(0o700);
    let root = match open() {
        // Its own mode keeps its owner out. Never so for root, which must not
        // change a mode by name: the name may be a machine's to swap.
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            std::fs::set_permissions(path, owner_only())?;
            open()?
        }
        opened => opened?,
    };
    if root.metadata()?.mode() & 0o700 != 0o700 {
        // Failure shows when an entry cannot be removed.
        let _ = root.set_permissions(owner_only());
    }
    empty_dir_flat(&root.into())?;
    std::fs::remove_dir(path)
}

/// Remove everything in the open directory `root`, the way
/// [`remove_dir_all_flat`] does: for a caller that reached the directory by a
/// descriptor and removes its name itself ([`crate::nofollow`]). As in `std`,
/// an entry that is gone when its turn comes is no error, and one that
/// appears after its directory was read is left for the `rmdir` that follows
/// to report.
#[cfg(unix)]
pub(crate) fn empty_dir_flat(root: &std::os::fd::OwnedFd) -> std::io::Result<()> {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// Names read per directory scan. A scan that read this many is followed
    /// by another, so a huge directory is processed in bounded batches.
    const BATCH: usize = 1024;

    fn cstr(bytes: &[u8]) -> io::Result<CString> {
        CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    /// Give the owner full access to the directory `name` in `parent`.
    fn restore_access(parent: libc::c_int, name: &CStr) -> bool {
        // SAFETY: valid descriptor (or AT_FDCWD) and C string.
        unsafe { libc::fchmodat(parent, name.as_ptr(), 0o700, 0) == 0 }
    }

    fn open_dir_at(parent: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
        let dir = match open_dir_as_is(parent, name) {
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && restore_access(parent, name) =>
            {
                open_dir_as_is(parent, name)?
            }
            opened => opened?,
        };
        // SAFETY: `stat` is plain old data filled in by fstat.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor and out pointer.
        if unsafe { libc::fstat(dir.as_raw_fd(), &mut stat) } == 0 && stat.st_mode & 0o700 != 0o700
        {
            // Failure shows when an entry cannot be removed.
            // SAFETY: valid descriptor.
            unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) };
        }
        Ok(dir)
    }

    fn open_dir_as_is(parent: libc::c_int, name: &CStr) -> io::Result<OwnedFd> {
        // SAFETY: `name` is a valid C string; the returned descriptor is owned.
        let fd = unsafe {
            libc::openat(
                parent,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and is owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Up to `BATCH` entries of `dir` (not `.` or `..`), each with whether it
    /// is a directory (not following symlinks).
    fn scan(dir: &OwnedFd) -> io::Result<Vec<(CString, bool)>> {
        // fdopendir takes ownership of its descriptor, so give it a duplicate.
        // SAFETY: plain descriptor duplication.
        let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // A duplicate shares the offset, which the last scan left at its end:
        // start from the beginning. Not `rewinddir`, which on macOS and the
        // BSDs returns to the offset the stream was opened at.
        // SAFETY: plain seek on a descriptor we own.
        if unsafe { libc::lseek(dup, 0, libc::SEEK_SET) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: `dup` is still ours to close.
            unsafe { libc::close(dup) };
            return Err(error);
        }
        // SAFETY: `dup` is a valid directory descriptor that the stream now owns.
        let stream = unsafe { libc::fdopendir(dup) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so `dup` is still ours to close.
            unsafe { libc::close(dup) };
            return Err(error);
        }
        let mut entries = Vec::new();
        let result = loop {
            if entries.len() >= BATCH {
                break Ok(());
            }
            // SAFETY: errno is thread-local; reset it to tell end from error.
            unsafe { *errno_location() = 0 };
            // SAFETY: `stream` is a live directory stream.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                // SAFETY: reading thread-local errno.
                let errno = unsafe { *errno_location() };
                break if errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(errno))
                };
            }
            // SAFETY: readdir returned a valid entry, live until the next call.
            let (name, d_type) = unsafe {
                (
                    CStr::from_ptr((*entry).d_name.as_ptr()).to_owned(),
                    (*entry).d_type,
                )
            };
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            let is_dir = match d_type {
                libc::DT_DIR => true,
                libc::DT_UNKNOWN => {
                    // SAFETY: `stat` is plain old data filled in by fstatat.
                    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                    // SAFETY: valid descriptor, C string and out pointer.
                    let rc = unsafe {
                        libc::fstatat(
                            dir.as_raw_fd(),
                            name.as_ptr(),
                            &mut stat,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    rc == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR
                }
                _ => false,
            };
            entries.push((name, is_dir));
        };
        // SAFETY: closes the stream and its duplicate descriptor exactly once.
        unsafe { libc::closedir(stream) };
        result.map(|()| entries)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe fn errno_location() -> *mut libc::c_int {
        // SAFETY: always valid for the calling thread.
        unsafe { libc::__errno_location() }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    unsafe fn errno_location() -> *mut libc::c_int {
        // SAFETY: always valid for the calling thread.
        unsafe { libc::__error() }
    }

    /// Remove `name` from `dir`; one that is already gone is removed.
    fn unlink_at(dir: &OwnedFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        // SAFETY: valid descriptor and C string.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } == 0 {
            return Ok(());
        }
        match io::Error::last_os_error() {
            error if error.kind() == io::ErrorKind::NotFound => Ok(()),
            error => Err(error),
        }
    }

    let mut moved = 0u64;
    loop {
        let entries = scan(root)?;
        // Scanned again only for what this scan had no room for or moves up.
        // Not until nothing is found: whoever keeps adding to the tree would
        // keep that going for ever.
        let mut again = entries.len() == BATCH;
        for (name, is_dir) in entries {
            if !is_dir {
                unlink_at(root, &name, 0)?;
                continue;
            }
            // Empty this child one level deep: its subdirectories move up
            // into the root, to be emptied by a later scan.
            let child = match open_dir_at(root.as_raw_fd(), &name) {
                Ok(child) => child,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            loop {
                let inner = scan(&child)?;
                let last = inner.len() < BATCH;
                for (entry, entry_is_dir) in inner {
                    if !entry_is_dir {
                        unlink_at(&child, &entry, 0)?;
                        continue;
                    }
                    // An empty one goes where it is, and only one with
                    // something in it moves: that takes write access to the
                    // directory moved, and `std` removes an empty one its
                    // user cannot write to (an unpacked `/proc`, mode 0555).
                    if unlink_at(&child, &entry, libc::AT_REMOVEDIR).is_ok() {
                        continue;
                    }
                    let mut opened_up = false;
                    loop {
                        moved += 1;
                        let fresh = cstr(format!(".smolvm-rm-{moved}").as_bytes())?;
                        // SAFETY: valid descriptors and C strings.
                        let rc = unsafe {
                            libc::renameat(
                                child.as_raw_fd(),
                                entry.as_ptr(),
                                root.as_raw_fd(),
                                fresh.as_ptr(),
                            )
                        };
                        if rc == 0 {
                            again = true;
                            break;
                        }
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::NotFound {
                            break;
                        }
                        // Moving a directory rewrites its `..`, so it has to be
                        // writable itself.
                        if error.kind() == io::ErrorKind::PermissionDenied
                            && !std::mem::replace(&mut opened_up, true)
                            && restore_access(child.as_raw_fd(), &entry)
                        {
                            continue;
                        }
                        // The fresh name is taken by a non-empty directory
                        // (EEXIST on some systems) or by a file: try the next.
                        if !matches!(
                            error.raw_os_error(),
                            Some(libc::ENOTEMPTY) | Some(libc::EEXIST) | Some(libc::ENOTDIR)
                        ) {
                            return Err(error);
                        }
                    }
                }
                if last {
                    break;
                }
            }
            drop(child);
            unlink_at(root, &name, libc::AT_REMOVEDIR)?;
        }
        if !again {
            return Ok(());
        }
    }
}

/// A temporary directory that somebody else's archive is unpacked into. Its
/// directories have the modes the archive gives them, which can keep
/// [`tempfile::TempDir`] from removing them.
pub struct ForeignTempDir(tempfile::TempDir);

impl From<tempfile::TempDir> for ForeignTempDir {
    fn from(directory: tempfile::TempDir) -> Self {
        Self(directory)
    }
}

impl ForeignTempDir {
    /// Where the directory is.
    pub fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}

impl Drop for ForeignTempDir {
    fn drop(&mut self) {
        let path = self.0.path();
        match remove_dir_all_flat(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(path = %path.display(), %error, "could not remove a temporary directory")
            }
            _ => {}
        }
    }
}

/// Off Unix, `std`'s removal: its Windows implementation keeps its own list
/// of open directories instead of recursing.
#[cfg(not(unix))]
pub fn remove_dir_all_flat(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(path)
}

#[cfg(all(test, unix))]
mod remove_tree_tests {
    use super::remove_dir_all_flat;
    use std::ffi::CString;

    /// Nest `depth` directories named `d` under `root`, one level at a time
    /// through descriptors, as a guest can (no path is ever longer than "d").
    fn nest(root: &std::path::Path, depth: usize) {
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new("d").unwrap();
        let root_c = CString::new(root.as_os_str().as_bytes()).unwrap();
        // SAFETY: plain descriptor calls on valid C strings; every descriptor
        // opened here is closed before the next level is opened.
        unsafe {
            let mut fd = libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
            assert!(fd >= 0);
            for _ in 0..depth {
                assert_eq!(libc::mkdirat(fd, name.as_ptr(), 0o755), 0);
                let next = libc::openat(fd, name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                assert!(next >= 0);
                libc::close(fd);
                fd = next;
            }
            let file = CString::new("leaf").unwrap();
            let leaf = libc::openat(fd, file.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644);
            assert!(leaf >= 0);
            libc::close(leaf);
            libc::close(fd);
        }
    }

    #[test]
    fn a_tree_deeper_than_any_stack_is_removed_on_a_small_one() {
        // std's recursive removal needs a stack frame per level. Run on a
        // 128 KiB stack to show this one needs none. Fewer levels on macOS,
        // where each directory made that deep costs far more: still enough to
        // overflow that stack at 64 bytes a level.
        let depth = if cfg!(target_os = "linux") {
            50_000
        } else {
            2_000
        };
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir(&root).unwrap();
        nest(&root, depth);
        std::fs::write(root.join("top.txt"), b"x").unwrap();
        let target = root.clone();
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || remove_dir_all_flat(&target))
            .unwrap()
            .join()
            .expect("removal must not overflow its stack")
            .unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn symlinks_are_removed_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a/b/link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("toplink")).unwrap();
        std::fs::write(root.join(".smolvm-rm-1"), b"a file with a reserved name").unwrap();
        std::fs::create_dir_all(root.join(".smolvm-rm-2/x")).unwrap();
        remove_dir_all_flat(&root).unwrap();
        assert!(!root.exists());
        assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
    }

    /// Run as a user modes apply to; root removes these anyway.
    #[test]
    fn directories_that_keep_their_owner_out_are_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tree");
        let mut made = Vec::new();
        for mode in [0o000, 0o500, 0o400, 0o300] {
            for at in [format!("{mode:o}"), format!("a/b/{mode:o}")] {
                let at = root.join(at);
                std::fs::create_dir_all(at.join("in/ner")).unwrap();
                std::fs::write(at.join("in/file"), b"x").unwrap();
                made.push((at.join("in"), mode));
                made.push((at, mode));
            }
        }
        made.push((root.clone(), 0o500));
        for (at, mode) in made {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        drop(super::ForeignTempDir::from(
            tempfile::tempdir_in(dir.path()).unwrap(),
        ));
        remove_dir_all_flat(&root).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_missing_path_is_not_found_and_a_file_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let missing = remove_dir_all_flat(&dir.path().join("nope")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        remove_dir_all_flat(&file).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn an_empty_directory_its_user_cannot_write_to_is_removed() {
        // As `std` removes it: `rmdir` asks nothing of the directory itself,
        // while moving it up first would (of anyone but root).
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vol");
        std::fs::create_dir_all(root.join("rootfs/proc")).unwrap();
        std::fs::create_dir_all(root.join("rootfs/usr/lib/empty")).unwrap();
        for locked in ["rootfs/proc", "rootfs/usr/lib/empty"] {
            std::fs::set_permissions(root.join(locked), std::fs::Permissions::from_mode(0o555))
                .unwrap();
        }
        remove_dir_all_flat(&root).unwrap();
        assert!(!root.exists());
    }
}

#[cfg(test)]
mod tests {
    /// API env entries must carry their value: a bare name must never pull the
    /// server's own variable into a caller's machine, and a malformed entry is
    /// refused rather than dropped.
    #[test]
    fn artifact_defaults_are_literal() {
        assert_eq!(artifact_env_entry("PATH"), None);
        assert_eq!(
            artifact_env_entry("A=b=c"),
            Some(("A".into(), "b=c".into()))
        );
        assert_eq!(artifact_env_entry("A="), Some(("A".into(), String::new())));
    }

    #[test]
    fn request_env_needs_explicit_values_and_never_reads_the_server_env() {
        std::env::set_var("SMOLVM_TEST_SERVER_ONLY", "server-secret");
        let env = |specs: &[&str]| {
            super::parse_request_env_list(&specs.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            env(&["A=1", "B=x=y", "C="]).unwrap(),
            [
                ("A".into(), "1".into()),
                ("B".into(), "x=y".into()),
                ("C".into(), String::new())
            ]
        );
        let bare = env(&["A=1", "SMOLVM_TEST_SERVER_ONLY"]).unwrap_err();
        assert!(bare.contains("entry 1"), "{bare}");
        assert!(!bare.contains("server-secret"));
        assert!(env(&["=secret"]).unwrap_err().contains("entry 0"));
        assert!(!env(&["=secret"]).unwrap_err().contains("secret"));
        assert!(env(&[""]).is_err());
        // The CLI keeps forwarding a bare name from its own shell.
        assert_eq!(
            super::parse_env_list(&["SMOLVM_TEST_SERVER_ONLY".to_string()]),
            [(
                "SMOLVM_TEST_SERVER_ONLY".to_string(),
                "server-secret".to_string()
            )]
        );
    }

    #[test]
    fn parses_labels_and_keeps_values_containing_equals() {
        let labels = super::parse_labels(&[
            "owner=exo".to_string(),
            // Values are opaque to smolvm, so `=` inside one must survive.
            "token=abc=def==".to_string(),
            "empty=".to_string(),
        ])
        .expect("valid labels");
        assert_eq!(labels.get("owner").map(String::as_str), Some("exo"));
        assert_eq!(labels.get("token").map(String::as_str), Some("abc=def=="));
        assert_eq!(labels.get("empty").map(String::as_str), Some(""));
    }

    #[test]
    fn rejects_labels_that_could_not_be_read_back() {
        // No separator: treating this as a valueless key would hand the caller
        // back something they never wrote.
        assert!(super::parse_labels(&["notakeyvalue".to_string()]).is_err());
        // Empty key is unaddressable.
        assert!(super::parse_labels(&["=value".to_string()]).is_err());
    }

    #[test]
    fn later_label_wins_for_a_repeated_key() {
        let labels = super::parse_labels(&["k=first".to_string(), "k=second".to_string()])
            .expect("valid labels");
        assert_eq!(labels.get("k").map(String::as_str), Some("second"));
    }

    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parse_env_spec_key_value() {
        assert_eq!(
            parse_env_spec("FOO=bar"),
            Some(("FOO".to_string(), "bar".to_string()))
        );
        // Empty value is allowed.
        assert_eq!(
            parse_env_spec("FOO="),
            Some(("FOO".to_string(), String::new()))
        );
        // Empty key is rejected.
        assert_eq!(parse_env_spec("=bar"), None);
        assert_eq!(parse_env_spec(""), None);
    }

    #[test]
    fn auto_graph_env_replaces_conflicting_values() {
        let mut env = vec![
            ("KEEP".to_string(), "yes".to_string()),
            (TORCHINDUCTOR_CUDAGRAPHS_ENV.to_string(), "0".to_string()),
            (CUDA_AUTO_GRAPH_ENV.to_string(), "old".to_string()),
        ];

        enable_cuda_auto_graph_env(&mut env);

        assert_eq!(
            env,
            vec![
                ("KEEP".to_string(), "yes".to_string()),
                (CUDA_AUTO_GRAPH_ENV.to_string(), "1".to_string()),
                (TORCHINDUCTOR_CUDAGRAPHS_ENV.to_string(), "1".to_string()),
            ]
        );
    }

    #[test]
    fn auto_graph_env_specs_replaces_conflicting_values() {
        let mut env = vec![
            "KEEP=yes".to_string(),
            "TORCHINDUCTOR_CUDAGRAPHS=0".to_string(),
            "SMOLVM_CUDA_AUTO_GRAPH".to_string(),
        ];

        enable_cuda_auto_graph_env_specs(&mut env);

        assert_eq!(
            env,
            vec![
                "KEEP=yes".to_string(),
                "SMOLVM_CUDA_AUTO_GRAPH=1".to_string(),
                "TORCHINDUCTOR_CUDAGRAPHS=1".to_string(),
            ]
        );
    }

    #[test]
    fn parse_env_spec_key_only_forwards_host_value() {
        let key = "SMOLVM_TEST_ENV_FWD_XYZ";
        std::env::set_var(key, "host_value");
        assert_eq!(
            parse_env_spec(key),
            Some((key.to_string(), "host_value".to_string()))
        );
        std::env::remove_var(key);
        // Unset host var → skipped.
        assert_eq!(parse_env_spec(key), None);
    }

    #[test]
    fn test_generate_ids() {
        // Generate 100 IDs and validate all of them
        let ids: Vec<String> = (0..100).map(|_| generate_short_id()).collect();

        for id in &ids {
            assert_eq!(id.len(), 8, "should be 8 hex chars: {id}");
            assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {id}");
        }

        // All unique
        let unique: HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), 100, "100 IDs should all be unique");

        // Machine name wraps the ID correctly
        let name = generate_machine_name();
        assert!(name.starts_with("vm-"), "prefix: {name}");
        assert_eq!(name.len(), 11, "length: {name}");
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

        // Two names differ
        assert_ne!(generate_machine_name(), generate_machine_name());
    }
}

/// Add `layer` over `env`: a variable it sets replaces the earlier value
/// rather than appearing twice.
pub fn layer_env(env: &mut Vec<(String, String)>, layer: Vec<(String, String)>) {
    for (name, value) in layer {
        env.retain(|(existing, _)| existing != &name);
        env.push((name, value));
    }
}

#[cfg(test)]
mod layer_env_tests {
    use super::layer_env;

    #[test]
    fn a_later_layer_replaces_a_variable_instead_of_repeating_it() {
        let mut env = vec![
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
        ];
        layer_env(
            &mut env,
            vec![
                ("B".to_string(), "3".to_string()),
                ("C".to_string(), "4".to_string()),
            ],
        );
        assert_eq!(
            env,
            vec![
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "3".to_string()),
                ("C".to_string(), "4".to_string()),
            ]
        );
    }
}

#[cfg(test)]
mod parse_size_bytes_tests {
    use super::parse_size_bytes;

    #[test]
    fn accepts_u64_max_and_largest_whole_tib() {
        assert_eq!(parse_size_bytes("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_size_bytes("18446744073709551615B"), Ok(u64::MAX));
        assert_eq!(
            parse_size_bytes("16777215T"),
            Ok(16_777_215u64 * (1u64 << 40))
        );
        assert_eq!(
            parse_size_bytes("18014398509481983K"),
            Ok(18_014_398_509_481_983u64 * 1024)
        );
    }

    #[test]
    fn rejects_u64_overflow_and_non_finite_values() {
        for input in [
            "18446744073709551616",
            "18446744073709551616B",
            "18014398509481984K",
            "16777216T",
            "99999999999999T",
            "999999999999999999999999999999999999999T",
        ] {
            let err = parse_size_bytes(input).unwrap_err();
            assert!(
                err.contains("too large"),
                "expected overflow error for {input:?}, got: {err}"
            );
        }
    }
}

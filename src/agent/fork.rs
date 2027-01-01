//! Live fork mechanics shared by the CLI (`machine fork`) and the serve API
//! (`POST /api/v1/machines/{id}/fork`).
//!
//! A fork snapshots a running, forkable machine's RAM, device state, and disks,
//! gives the clone private copy-on-write layers, and lets the caller boot the
//! clone from that exact boundary. Linux and macOS resume the source
//! immediately on new private layers; Windows retains a frozen CoW base.
//! The boot itself differs between callers (the CLI uses `start_vm_named`; the
//! API uses `AgentManager`), so it stays out of here; everything up to and
//! including the snapshot + disk clone is shared so the two entry points can
//! never silently diverge.

use crate::agent::{resolve_disk_image, vm_data_dir, AgentClient};
use crate::config::VmRecord;
use crate::data::validate_vm_name;
use crate::db::SmolvmDb;
use crate::{Error, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod compact;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use compact::{
    copy_onto, disk_size, flatten_standalone, flatten_to_raw, write_changes_onto,
};

/// Bound how many generations of ancestors a branch may have. Disk chains no
/// longer grow with lineage (compaction keeps them under
/// `MAX_FORK_DISK_CHAIN_DEPTH`), so this only stops a runaway or corrupted
/// lineage: walking it, deleting it deepest-first and reconciling it at startup
/// all stay cheap at this depth.
const MAX_FORK_LINEAGE_DEPTH: usize = 256;

#[cfg(unix)]
mod inherited_lock;

type ForkDisk = (&'static str, PathBuf, crate::data::disk::DiskFormat);

/// Set the modes of a snapshot or disk-generation index `root` (`<machine>/s`
/// or `<machine>/d`, held open) and of its generation `generation`.
///
/// The machine's directory belongs to its VMM's uid, which could swap either
/// for a link to a host directory: both modes are set by descriptor, on the
/// directories reached without following a link ([`crate::nofollow::PinnedDir`]).
#[cfg(target_os = "linux")]
fn prepare_isolated_snapshot_permissions(
    root: &crate::nofollow::PinnedDir,
    generation: &str,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // The service owns the index directory; the VMM owns only its generation.
    // Explicit modes avoid a restrictive service umask blocking the VMM's path
    // traversal, without exposing other generations' names or contents.
    root.set_mode(generation, 0o700)?;
    root.open()?
        .set_permissions(std::fs::Permissions::from_mode(0o711))
}

/// Hold `name`, a directory directly in the machine directory `machine` (its
/// trusted path), without following a link at it; with `create`, root makes
/// it first when missing (left root's, as an index of generations is).
fn pin_machine_subdir(
    machine: &Path,
    name: &str,
    create: bool,
) -> std::io::Result<crate::nofollow::PinnedDir> {
    match crate::nofollow::pin_dir(machine, &[name], false) {
        Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(machine.join(name)) {
                Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(error)
                }
                _ => {}
            }
            crate::nofollow::pin_dir(machine, &[name], false)
        }
        pinned => pinned,
    }
}

/// A held index cannot be redirected by renaming it. Its children must
/// also stay put during privileged preparation. Older starts handed the
/// index itself to the VMM along with its generation directories.
#[cfg(target_os = "linux")]
fn protect_generation_index(
    index: &crate::nofollow::PinnedDir,
    vm_uid: u32,
) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = index.open()?;
    let owner = dir.metadata()?.uid();
    let service = unsafe { libc::geteuid() };
    if owner != service {
        if owner != vm_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unexpected disk generation index owner",
            ));
        }
        std::os::unix::fs::fchown(&dir, Some(service), None)?;
    }
    dir.set_permissions(std::fs::Permissions::from_mode(0o711))
}

/// Remove a snapshot or disk generation `<machine>/<root>/<id>` (a path as
/// smolvm names it, never a held one) with everything in it, no link on the
/// way or inside followed: a machine's `s` swapped for a link to another
/// machine's must not get that one's generations removed. Missing is fine.
fn remove_snapshot_tree(dir: &Path) -> std::io::Result<()> {
    match snapshot_parts(dir) {
        Some((machine, root, id)) => crate::nofollow::remove_tree(machine, &[root, id]),
        None => match std::fs::remove_dir_all(dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

/// Whether `<snapshot>/<name>` is a regular file, reached without following
/// a link on the way ([`snapshot_parts`]).
fn snapshot_has(snapshot: &Path, name: &str) -> bool {
    match snapshot_parts(snapshot) {
        Some((machine, root, id)) => crate::nofollow::is_file(machine, &[root, id, name]),
        None => crate::nofollow::is_file(snapshot, &[name]),
    }
}

/// Read `<snapshot>/<name>`, at most `max` bytes, as [`crate::nofollow::read`]
/// does from the machine's directory down.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_snapshot_file(snapshot: &Path, name: &str, max: u64) -> std::io::Result<Vec<u8>> {
    match snapshot_parts(snapshot) {
        Some((machine, root, id)) => crate::nofollow::read(machine, &[root, id, name], max),
        None => crate::nofollow::read(snapshot, &[name], max),
    }
}

/// The generation directories in a snapshot index `<machine>/s` (as paths
/// smolvm names), listed without following a link at the index or at an
/// entry: an entry that is a link or a file is left out.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn list_snapshot_dirs(snapshot_root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let pinned = match (
        snapshot_root.parent(),
        snapshot_root.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(machine), Some(root)) => crate::nofollow::pin_dir(machine, &[root], false)?,
        _ => crate::nofollow::pin_dir(snapshot_root, &[], false)?,
    };
    Ok(pinned
        .list()?
        .into_iter()
        .filter(|name| pinned.is_dir(name))
        .map(|name| snapshot_root.join(name))
        .collect())
}

/// Largest generation disk manifest read: three short lines.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const MAX_GENERATION_MANIFEST_BYTES: u64 = 64 * 1024;

/// Cross-process guard for one source machine's fork or checkpoint transaction.
///
/// The in-process API/SDK lifecycle locks cannot serialize a separate CLI
/// process. Without this guard, two first forks can both wait in the guest;
/// after one freezes it, the other remains blocked in the now-paused VM. The
/// lock spans readiness, checkpointing, clone boot, and any rollback.
pub struct ForkSourceLock {
    /// Held for as long as the operation is a start, and released before the
    /// lock itself; see [`lock_fork_source_to_start`].
    _start: Option<File>,
    _file: File,
}

impl ForkSourceLock {
    fn acquire_at(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::agent("fork source lock", error.to_string()))?;
        }
        #[cfg(unix)]
        let inherited = inherited_lock::take_matching(path)
            .map_err(|error| Error::agent("inherited operation lock", error.to_string()))?;
        #[cfg(not(unix))]
        let inherited: Option<File> = None;
        let file = match inherited {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(path)
                .map_err(|error| Error::agent("fork source lock", error.to_string()))?,
        };
        lock_file_exclusive(&file)
            .map_err(|error| Error::agent("fork source lock", error.to_string()))?;
        Ok(Self {
            _start: None,
            _file: file,
        })
    }

    fn try_acquire_at(path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::agent("fork source lock", error.to_string()))?;
        }
        #[cfg(unix)]
        let inherited = inherited_lock::take_matching(path)
            .map_err(|error| Error::agent("inherited operation lock", error.to_string()))?;
        #[cfg(not(unix))]
        let inherited: Option<File> = None;
        let file = match inherited {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(path)
                .map_err(|error| Error::agent("fork source lock", error.to_string()))?,
        };
        match try_lock_file_exclusive(&file) {
            Ok(()) => Ok(Some(Self {
                _start: None,
                _file: file,
            })),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(Error::agent("fork source lock", error.to_string())),
        }
    }
}

/// Serialize source-state capture for `source` across CLI, SDK, and serve
/// processes. A fork retains the guard for its complete transaction; a portable
/// checkpoint releases it once the source resumes. The sibling lock file lives
/// outside the removable machine data directory, so concurrent deletion cannot
/// replace its inode.
pub fn lock_fork_source(source: &str) -> Result<ForkSourceLock> {
    validate_vm_name(source, "fork source").map_err(|error| Error::config("fork source", error))?;
    ForkSourceLock::acquire_at(&fork_source_lock_path(source))
}

/// [`lock_fork_source`] for a start, which waits on the guest it booted for as
/// long as an image pull or a workload launch takes. Marking it as a start
/// lets a forced stop or delete end it instead of queueing behind it
/// ([`end_start_in_progress`]); a fork, a checkpoint or anything else holding
/// the lock is never cut short. The mark is a lock file too, so it goes with
/// the process that holds it.
pub fn lock_fork_source_to_start(source: &str) -> Result<ForkSourceLock> {
    let mut lock = lock_fork_source(source)?;
    let mark = open_lock_file(&start_mark_path(source))?;
    // Only an instant's check by a forced stop or delete is ever in the way.
    mark.lock()
        .map_err(|error| Error::agent("start operation lock", error.to_string()))?;
    lock._start = Some(mark);
    Ok(lock)
}

/// How long a forced stop or delete waits for a start to finish by itself.
pub const START_PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// How often it then looks for a start to end, until it has the locks: one
/// that was still booting has no process to end yet.
pub const START_END_RETRY: std::time::Duration = std::time::Duration::from_millis(500);

/// [`lock_fork_source`] for a forced stop or delete: a start still holding the
/// lock after [`START_PATIENCE`] is ended, if `may_end` agrees.
pub fn lock_fork_source_by_force(
    source: &str,
    may_end: impl Fn() -> bool + Send,
) -> Result<ForkSourceLock> {
    std::thread::scope(|scope| {
        let (locked, waiting) = std::sync::mpsc::channel::<()>();
        scope.spawn(move || {
            let mut wait = START_PATIENCE;
            while waiting.recv_timeout(wait) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                if may_end() {
                    end_start_in_progress(source);
                }
                wait = START_END_RETRY;
            }
        });
        // Queued on the lock rather than polling for it, so that a run of
        // other short holders cannot keep it from ever being free.
        let lock = lock_fork_source(source);
        drop(locked);
        lock
    })
}

/// Kill the VMM of `source` if a start of it is in progress, which fails that
/// start and frees its locks. The guest is what it waits on, and may never
/// answer. Returns whether a process was killed.
pub fn end_start_in_progress(source: &str) -> bool {
    if !start_in_progress(&start_mark_path(source)) {
        return false;
    }
    let dir = vm_data_dir(source);
    let Some((pid, Some(start_time))) =
        crate::process::read_machine_pid_file(&dir.join("agent.pid"))
    else {
        return false;
    };
    #[cfg(target_os = "linux")]
    let killed = crate::process::kill_machine_named_pid(&dir, pid, start_time);
    #[cfg(not(target_os = "linux"))]
    let killed = crate::process::kill_verified(pid, Some(start_time));
    if killed {
        tracing::warn!(machine = %source, pid, "ended a start to stop its machine by force");
    }
    killed
}

/// Whether a start holds the mark at `path`. Shared, so that two forced
/// operations looking at once do not take each other for a start.
fn start_in_progress(path: &Path) -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .is_ok_and(|mark| {
            matches!(
                mark.try_lock_shared(),
                Err(std::fs::TryLockError::WouldBlock)
            )
        })
}

fn open_lock_file(path: &Path) -> Result<File> {
    std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|error| Error::agent("start operation lock", error.to_string()))
}

/// Serialize pause/resume retries before taking the capture's source lock.
pub(crate) fn lock_saved_execution(source: &str) -> Result<ForkSourceLock> {
    validate_vm_name(source, "saved execution")
        .map_err(|error| Error::config("saved execution", error))?;
    ForkSourceLock::acquire_at(&saved_execution_lock_path(source))
}

pub(crate) fn try_lock_fork_source(source: &str) -> Result<Option<ForkSourceLock>> {
    validate_vm_name(source, "fork source").map_err(|error| Error::config("fork source", error))?;
    ForkSourceLock::try_acquire_at(&fork_source_lock_path(source))
}

#[cfg(unix)]
pub(crate) fn try_lock_saved_execution(source: &str) -> Result<Option<ForkSourceLock>> {
    validate_vm_name(source, "saved execution")
        .map_err(|error| Error::config("saved execution", error))?;
    ForkSourceLock::try_acquire_at(&saved_execution_lock_path(source))
}

/// Preserve the same locked file descriptions through an owned startup child.
/// The caller must keep both guards alive through spawn and cleanup.
#[cfg(unix)]
pub(crate) fn inherit_operation_locks(
    command: &mut std::process::Command,
    locks: &[&ForkSourceLock],
) -> std::io::Result<()> {
    inherited_lock::configure(command, locks.iter().map(|lock| &lock._file))
}

fn fork_source_lock_path(source: &str) -> PathBuf {
    let data_dir = vm_data_dir(source);
    data_dir
        .parent()
        .expect("a VM data directory always has a parent")
        .join(format!(".{source}.fork-operation.lock"))
}

/// The pause/resume lock of [`lock_saved_execution`]: a sibling of the
/// machine's fork-source lock, for the same reason.
fn saved_execution_lock_path(source: &str) -> PathBuf {
    fork_source_lock_path(source).with_extension("pause-operation.lock")
}

/// The mark of [`lock_fork_source_to_start`], beside the machine's
/// fork-source lock.
fn start_mark_path(source: &str) -> PathBuf {
    fork_source_lock_path(source).with_extension("start-operation.lock")
}

#[cfg(unix)]
pub(crate) fn lock_file_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub(crate) fn lock_file_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let result = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if result != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Turn a control-socket refusal into something the person who ran the command
/// can act on.
///
/// The VMM answers in its own vocabulary — `ERR EINVAL no memfd-backed RAM
/// (start the VM with SMOLVM_FORKABLE=1)` — which leaks an errno and points at
/// an internal environment variable rather than the flag a person types. Every
/// caller (CLI and serve API alike) funnels through here, so the mapping is
/// written once. An unrecognised reply is passed through verbatim rather than
/// guessed at, so a new VMM error is never disguised as a known one.
fn explain_fork_reply(golden: &str, reply: &str) -> String {
    if reply.contains("no memfd-backed RAM") {
        return format!(
            "machine '{golden}' was not started as branchable, so it has no copy-on-write \
             memory to branch from. Restart it with `smolvm machine start --name {golden} \
             --branchable`; branchability is decided at start time and cannot be turned on \
             for an already-running machine."
        );
    }
    format!("branching '{golden}' failed: {reply}")
}

/// Non-blocking [`lock_file_exclusive`]: fails immediately when the lock is held
/// instead of waiting for it. Lets a cleanup sweep tell "no fork is running for
/// this machine" from "one is in flight" without ever stalling behind a fork.
#[cfg(unix)]
fn try_lock_file_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn try_lock_file_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let result = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if result != 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION as i32)
        {
            Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, error))
        } else {
            Err(error)
        }
    }
}

/// The machine name a fork-source, pause- or start-operation lock file belongs to, or
/// `None` when the path is none of them. The inverse of the names
/// [`fork_source_lock_path`], [`saved_execution_lock_path`] and
/// [`start_mark_path`] build.
fn fork_source_lock_owner(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?.strip_prefix('.')?;
    let source = file_name
        .strip_suffix(".fork-operation.pause-operation.lock")
        .or_else(|| file_name.strip_suffix(".fork-operation.start-operation.lock"))
        .or_else(|| file_name.strip_suffix(".fork-operation.lock"))?;
    (!source.is_empty()).then(|| source.to_string())
}

/// Remove fork-source and pause-operation lock files whose machine no longer
/// exists.
///
/// [`fork_source_lock_path`] deliberately puts the lock file *beside* the
/// machine's data directory rather than inside it, so deleting a machine cannot
/// unlink the inode a live fork holds and let the next fork create a fresh file
/// and run in parallel with it. The cost of that choice is that removing the
/// data directory no longer removes the lock, so a node that creates and deletes
/// machines accumulates one zero-byte file per machine name, forever.
///
/// Sweeping is safe here only because both conditions must hold: the machine's
/// data directory is gone, *and* the lock can be taken without blocking, which
/// no in-flight fork, checkpoint, pause, resume or saved-execution download
/// would permit. A file failing either check is left for a later sweep rather
/// than raced against.
///
/// Best-effort by design, like [`crate::agent::prune_orphaned_ready_markers`]:
/// a lock this process cannot open or unlink is simply left in place.
///
/// A paused machine's disk record lives beside its data directory for the
/// same reason, and is removed here too once that directory is gone.
pub fn prune_orphaned_fork_source_locks() {
    prune_orphaned_fork_source_locks_in(&crate::agent::vm_cache_root());
}

fn prune_orphaned_fork_source_locks_in(vms_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(vms_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // A paused machine's disk record outlives nothing it describes.
        if let Some(dir) = crate::portable_checkpoint::paused_disks_marker_owner(&path) {
            if !vms_dir.join(dir).is_dir() {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        // So are the layers its pause pinned, and the resume inputs it kept.
        if let Some(dir) = crate::portable_checkpoint::paused_layers_owner(&path)
            .or_else(|| crate::portable_checkpoint::paused_resume_owner(&path))
        {
            if !vms_dir.join(dir).is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            }
            continue;
        }
        // An export's work directory lives only while the export builds, which
        // takes minutes: one whose machine is gone, or a day old, was left by
        // an export that never finished.
        if let Some(dir) = crate::portable_checkpoint::paused_export_owner(&path) {
            let stale = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age > std::time::Duration::from_secs(24 * 60 * 60));
            if stale || !vms_dir.join(dir).is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            }
            continue;
        }
        let owner = fork_source_lock_owner(&path)
            .map(|source| vms_dir.join(crate::agent::vm_dir_hash(&source)));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let owner = owner.or_else(|| compact::disk_lock_owner(&path));
        let Some(owner) = owner else {
            continue;
        };
        if owner.is_dir() {
            continue;
        }
        let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path) else {
            continue;
        };
        if try_lock_file_exclusive(&file).is_err() {
            continue;
        }
        let _ = std::fs::remove_file(&path);
    }
}

/// Path to a forkable machine's control socket (pause/resume/checkpoint/FORK).
pub fn control_socket_path(name: &str) -> PathBuf {
    vm_data_dir(name).join("control.sock")
}

/// Send a single line command to a VM control socket and return its reply line.
pub fn control_socket_cmd(sock: &Path, cmd: &str) -> Result<String> {
    control_socket_cmd_with_timeout(sock, cmd, std::time::Duration::from_secs(60))
}

/// Send a control command with an operation-specific read timeout.
///
/// Durable saves stream configured guest RAM before replying and therefore
/// need a much larger bound than ordinary pause/fork/status operations.
pub fn control_socket_cmd_with_timeout(
    sock: &Path,
    cmd: &str,
    timeout: std::time::Duration,
) -> Result<String> {
    use std::io::Write;

    let started = std::time::Instant::now();
    let timed_out = || {
        Error::agent(
            "read control socket",
            format!(
                "no reply to {} within {} s",
                verb_of(cmd),
                timeout.as_secs()
            ),
        )
    };
    let remaining = || {
        timeout
            .checked_sub(started.elapsed())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(timed_out)
    };
    #[cfg(target_os = "windows")]
    let mut stream = {
        // libkrun's Windows control listener uses loopback TCP.
        let port = std::fs::read_to_string(sock)
            .map_err(|e| Error::agent("read control port", e.to_string()))?
            .trim()
            .parse::<u16>()
            .map_err(|e| Error::agent("parse control port", e.to_string()))?;
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            remaining()?,
        )
        .map_err(|e| Error::agent("connect control socket", e.to_string()))?
    };
    // The control socket is in the machine's directory, which the machine's
    // own user controls under per-VM uid isolation: a link there to another
    // machine's control socket would send it this machine's FORK, ROLLBACK or
    // SHARE commands. It is connected only as the directory's own socket,
    // served by the machine's own process ([`crate::agent::connect_socket_in`]).
    #[cfg(not(target_os = "windows"))]
    let mut stream = {
        let (dir, name) = match (sock.parent(), sock.file_name().and_then(|n| n.to_str())) {
            (Some(dir), Some(name)) => (dir, name),
            _ => {
                return Err(Error::agent(
                    "connect control socket",
                    format!("{} names no socket in a directory", sock.display()),
                ))
            }
        };
        crate::agent::connect_socket_in(dir, name, remaining()?)
            .map_err(|e| Error::agent("connect control socket", e.to_string()))?
    };
    stream
        .set_write_timeout(Some(remaining()?))
        .map_err(|e| Error::agent("write control socket", e.to_string()))?;
    stream
        .write_all(format!("{cmd}\n").as_bytes())
        .map_err(|e| Error::agent("write control socket", e.to_string()))?;
    // SHARE_LIST includes UTF-8 host paths. Turning each byte into a char
    // corrupts those paths; decode only after the complete frame is received.
    // The largest supported inventory (64 paths) fits well below this cap.
    const MAX_REPLY: usize = 1024 * 1024;
    let mut reply = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        match read_control_chunk(&mut stream, &mut buffer, remaining()?) {
            Ok(0) => {
                return Err(Error::agent(
                    "read control socket",
                    "incomplete control reply",
                ))
            }
            Ok(read) => {
                let end = buffer[..read].iter().position(|byte| *byte == b'\n');
                let size = end.unwrap_or(read);
                if size > MAX_REPLY - reply.len() {
                    return Err(Error::agent(
                        "read control socket",
                        "control reply exceeds byte limit",
                    ));
                }
                reply.extend_from_slice(&buffer[..size]);
                if end.is_some() {
                    return String::from_utf8(reply).map_err(|_| {
                        Error::agent("read control socket", "control reply is not UTF-8")
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timed_out())
            }
            Err(e) => return Err(Error::agent("read control socket", e.to_string())),
        }
    }
}

#[cfg(target_os = "windows")]
type ControlStream = std::net::TcpStream;
#[cfg(not(target_os = "windows"))]
type ControlStream = crate::platform::uds::UdsStream;

fn read_control_chunk(
    stream: &mut ControlStream,
    buffer: &mut [u8],
    timeout: Duration,
) -> std::io::Result<usize> {
    use std::io::Read;
    if timeout.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    // socket2 truncates Unix timeouts to microseconds; a positive remainder
    // smaller than one microsecond must not become zero (an unlimited wait).
    let socket_timeout = timeout.max(Duration::from_micros(1));
    let configured = stream.set_read_timeout(Some(socket_timeout));
    #[cfg(not(target_os = "macos"))]
    configured?;
    #[cfg(target_os = "macos")]
    if let Err(error) = configured {
        // Darwin rejects SO_RCVTIMEO after a Unix peer closes, including when
        // its complete reply is already buffered. Drain only immediately
        // available bytes; never turn a failed timeout into an unbounded read.
        if error.raw_os_error() == Some(libc::EINVAL) {
            use std::os::fd::AsRawFd;
            // SAFETY: the live stream owns the descriptor and buffer is writable
            // for its length. MSG_DONTWAIT cannot block on a still-open peer.
            let read = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if read >= 0 {
                return Ok(read as usize);
            }
            let read_error = std::io::Error::last_os_error();
            if read_error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(read_error);
            }
        }
        return Err(error);
    }
    stream.read(buffer)
}

/// The command word of a control command, without its arguments (paths).
fn verb_of(cmd: &str) -> &str {
    cmd.split_whitespace().next().unwrap_or(cmd)
}

/// How long a branch waits for its source's checkpoint. The capture copies
/// what the source has written since its last one, so a large or busy machine
/// on a loaded host can take far longer than the 60 s other commands get: a
/// capture that was still progressing used to fail at 60 s and fail every
/// branch waiting on it. Capped below the control plane's 600 s wait for a
/// branch, so the node answers before its caller gives up.
pub fn fork_capture_timeout(mem_mib: u32) -> Duration {
    const BASE_SECS: u64 = 60;
    const SECS_PER_GIB: u64 = 20;
    const MAX_SECS: u64 = 540;
    let gib = u64::from(mem_mib).div_ceil(1024);
    Duration::from_secs((BASE_SECS + SECS_PER_GIB * gib).min(MAX_SECS))
}

/// Workload preparation choices inherited by every clone of one golden.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ForkpointProfile {
    /// Load the golden's staged CUDA modules while each clone worker boots.
    pub cuda_preload_modules: bool,
}

fn parse_forkpoint_profile(marker: &[u8]) -> ForkpointProfile {
    let hint = smolvm_protocol::forkpoint::CUDA_PRELOAD_MODULES_HINT.as_bytes();
    ForkpointProfile {
        cuda_preload_modules: marker.split(|byte| *byte == b'\n').any(|line| line == hint),
    }
}

fn persist_forkpoint_profile(golden: &str, profile: ForkpointProfile) -> Result<()> {
    let updated = SmolvmDb::open()?.update_vm(golden, |record| {
        record.cuda_preload_modules = profile.cuda_preload_modules;
    })?;
    if updated.is_none() {
        return Err(Error::vm_not_found(golden));
    }
    Ok(())
}

/// Connect to a machine's agent and insist on the branch protocol. There is
/// one protocol; a machine whose agent does not speak it is refused with a
/// message that says what to update, never driven through an older mechanism.
fn branch_client(machine: &str, what: &str) -> Result<AgentClient> {
    let socket = vm_data_dir(machine).join("agent.sock");
    let mut client = AgentClient::connect_with_retry(&socket)
        .map_err(|e| Error::agent(what, format!("agent connect: {e}")))?;
    if !client
        .supports_typed_branchpoint()
        .map_err(|e| Error::agent(what, e.to_string()))?
    {
        return Err(Error::agent(
            what,
            format!(
                "machine '{machine}' runs a guest agent without the branch protocol \
                 ({}); update its agent rootfs to this smolvm version",
                smolvm_protocol::forkpoint::TYPED_BRANCHPOINT_CAPABILITY
            ),
        ));
    }
    Ok(client)
}

/// A portable restore releases the inherited branchpoint through this same
/// protocol, even when the source did not declare a workload branch barrier.
pub(crate) fn validate_checkpoint_agent(machine: &str) -> Result<()> {
    branch_client(machine, "checkpoint machine").map(drop)
}

/// Wait until the golden workload reaches the standard live-fork boundary.
///
/// The workload signals this by calling `smolvm-fork-ready`, which writes the
/// marker and blocks. Keeping the wait in the VM namespace avoids coupling the
/// host to container logs, PIDs, or workload-specific files.
pub fn wait_for_forkpoint(golden: &str, timeout: Duration) -> Result<()> {
    // A frozen source cannot answer guest-agent requests. Its retained
    // checkpoint is validated when preparation reuses it below.
    let status = control_socket_cmd(&control_socket_path(golden), "STATUS")?;
    if fork_base_already_paused(&status) {
        return Ok(());
    }
    let mut client = branch_client(golden, "wait for forkpoint")?;
    match client
        .branchpoint_wait(timeout)
        .map_err(|e| Error::agent("wait for forkpoint", e.to_string()))?
    {
        Ok(contents) => {
            let profile = parse_forkpoint_profile(contents.as_bytes());
            persist_forkpoint_profile(golden, profile)
        }
        Err(f) => Err(Error::agent(
            "wait for forkpoint",
            format!(
                "source '{golden}' did not reach a branchpoint within {}s: {f}\n\
                 A batch branch checkpoints the source at a point its workload declares by running \
                 `smolvm-branch-ready` after setup (see README, \"Branch a running machine\"). \
                 If the workload never calls it, either add the call, raise --ready-timeout, pass \
                 --no-wait-ready to checkpoint the source where it is (what the API does by default), \
                 or take single `--name` branches, which do the same.",
                timeout.as_secs_f64()
            ),
        )),
    }
}

/// Put the workload's helper into its restore-safe wait just before capture.
/// A branchable machine without a helper remains a valid immediate checkpoint
/// source, reported as `Ok(false)`.
fn arm_forkpoint_for_capture(golden: &str) -> Result<bool> {
    use smolvm_protocol::forkpoint::typed_error;
    let mut client = branch_client(golden, "arm branchpoint")?;
    match client
        .branchpoint_arm()
        .map_err(|e| Error::agent("arm branchpoint", e.to_string()))?
    {
        Ok(()) => Ok(true),
        // No branchpoint declared: a branchable machine without a helper is
        // a valid immediate snapshot source.
        Err(f) if f.code.as_deref() == Some(typed_error::NOT_READY) => Ok(false),
        Err(f) if f.code.as_deref() == Some(typed_error::NO_ACK) => Err(Error::agent(
            "arm branchpoint",
            format!("source '{golden}' did not acknowledge the capture arm marker: {f}"),
        )),
        Err(f) => Err(Error::agent(
            "arm branchpoint",
            format!("source '{golden}': {f}"),
        )),
    }
}

/// Park the continued source after capture. Failure is reported to the caller,
/// which can retain the valid snapshot while making the performance fault
/// visible instead of corrupting a completed branch generation.
fn park_forkpoint_after_capture(golden: &str) -> Result<()> {
    let mut client = branch_client(golden, "park branchpoint")?;
    match client
        .branchpoint_park()
        .map_err(|e| Error::agent("park branchpoint", e.to_string()))?
    {
        Ok(()) => Ok(()),
        Err(f) => Err(Error::agent(
            "park branchpoint",
            format!("source '{golden}': {f}"),
        )),
    }
}

fn fork_base_already_paused(status: &str) -> bool {
    status.trim() == "OK paused"
}

fn policy_allows_snapshot_reuse(
    source_policy: ForkSourcePolicy,
    golden_was_paused: bool,
    reuse_live_snapshot: bool,
) -> bool {
    (golden_was_paused || reuse_live_snapshot)
        && (source_policy != ForkSourcePolicy::Freeze || golden_was_paused)
}

/// Linux/KVM and macOS/HVF can atomically checkpoint a fork generation and
/// resume the source on private RAM and disk layers. Other hosts retain the
/// established frozen fork-base behavior.
///
/// aarch64 Linux joined this once libkrun could stream a retained RAM
/// generation there; the generation copy itself is host-side and carries no
/// architecture of its own. Without it a branch left the source frozen, which
/// is a different machine than the one the caller branched — and a frozen
/// source cannot be exec'd, only stopped or deleted.
///
pub fn fork_continue_enabled() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// How a branch operation leaves its source machine after the checkpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ForkSourcePolicy {
    /// Resume the source where the host supports it.
    #[default]
    PlatformDefault,
    /// Retain the checkpoint and leave the source paused for repeated branches.
    Freeze,
}

impl ForkSourcePolicy {
    /// Whether this policy requests a running source after capture.
    pub fn continues(self) -> bool {
        self == Self::PlatformDefault && fork_continue_enabled()
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn kernel_fault_userfaultfd_available() -> bool {
    crate::process::open_kernel_userfaultfd().is_ok()
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn kernel_fault_userfaultfd_available() -> bool {
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveBranchRamMode {
    /// Map every clone from one materialized memfd generation. Clean pages stay
    /// physically shared across active siblings and only writes allocate RAM.
    Shared,
    /// Leave clone RAM empty and fetch pages from the generation guardian as
    /// they are first touched. Best for one sparse/idle child, but every child
    /// that reads a page materializes its own copy.
    Paged,
}

fn select_live_branch_ram_mode(
    userfaultfd_available: bool,
    requested: Option<&str>,
) -> Result<LiveBranchRamMode> {
    match requested.unwrap_or("auto") {
        // Every child can become active, including a held pool slot after it is
        // leased. Compilers, browsers, and other dense workloads can turn a
        // later generation into minutes of serialized fault delivery, so auto
        // always selects the sparse materialized generation. Demand paging is
        // retained as an explicit operator/debugging choice.
        "auto" => Ok(LiveBranchRamMode::Shared),
        "shared" => Ok(LiveBranchRamMode::Shared),
        "paged" if userfaultfd_available => Ok(LiveBranchRamMode::Paged),
        "paged" => Err(Error::agent(
            "fork",
            "SMOLVM_BRANCH_RAM_MODE=paged requires kernel-fault userfaultfd; run a privileged SmolVM service or grant it read/write access to /dev/userfaultfd",
        )),
        value => Err(Error::config(
            "fork",
            format!("SMOLVM_BRANCH_RAM_MODE must be auto, shared, or paged (got '{value}')"),
        )),
    }
}

fn branch_admission_value(name: &str, default: u64) -> Result<u64> {
    match std::env::var(name) {
        Ok(value) => value.parse::<u64>().map_err(|_| {
            Error::config(
                "fork memory admission",
                format!("{name} must be a non-negative integer MiB value"),
            )
        }),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(Error::config(
            "fork memory admission",
            format!("read {name}: {error}"),
        )),
    }
}

/// What a branch must leave free on the host: a reserve kept for the host and
/// what each child is charged (a fixed boot overhead plus a share of its guest
/// RAM). Shared by the fork-time check and `GET /capacity`, so a control plane
/// that pre-checks a fan-out uses the same numbers this node will enforce.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BranchAdmissionParams {
    /// Host memory a branch must leave free (MiB).
    pub reserve_mib: u64,
    /// Boot overhead charged per child (MiB).
    pub child_overhead_mib: u64,
    /// Share of a child's guest RAM (0..=1) charged per child on top of
    /// `child_overhead_mib`, for the private pages it dirties after the fork.
    pub child_growth_fraction: f64,
}

/// Default [`BranchAdmissionParams::child_growth_fraction`]. A child starts
/// sharing all of its source's RAM, but test-run children dirty a private set
/// over minutes; on 2026-11-09 thousands of 16-32 GiB children admitted at
/// 64 MiB each grew three 755-1511 GiB workers into a global OOM. A quarter of
/// the guest is what a busy child plausibly makes private while keeping
/// copy-on-write density at 4x the guest-RAM sum. Only a default on large
/// serve hosts (see [`branch_admission_defaults`]).
const DEFAULT_BRANCH_CHILD_GROWTH_FRACTION: f64 = 0.25;

/// Hosts at least this large (MiB) get the host-derived branch reserve and the
/// per-child growth charge by default when they run `smolvm serve`. Laptops,
/// dev boxes and CI runners keep the old 5%/4 GiB reserve and 64 MiB per child:
/// they branch a handful of children and a 2 GiB-per-child charge would refuse
/// fan-outs that fit there fine.
const LARGE_SERVE_HOST_MIN_MIB: u64 = 128 * 1024;

/// Set once by `smolvm serve` at startup: this process is a node that admits
/// branches for a control plane, not a local CLI invocation.
static SERVE_BRANCH_ADMISSION: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Mark this process as `smolvm serve`, so a large host uses the stricter
/// branch admission defaults.
pub fn enable_serve_branch_admission() {
    SERVE_BRANCH_ADMISSION.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The default `(reserve_mib, child_growth_fraction)` for a host with
/// `total_mib` of memory that keeps `host_reserved_mib` out of reach of VMs.
/// Only `smolvm serve` on a host of at least [`LARGE_SERVE_HOST_MIN_MIB`]
/// raises the reserve to the host reserve and charges child growth; everywhere
/// else the old defaults hold. Explicit env vars override both either way.
fn branch_admission_defaults(
    total_mib: u64,
    under_serve: bool,
    host_reserved_mib: u64,
) -> (u64, f64) {
    if under_serve && total_mib >= LARGE_SERVE_HOST_MIN_MIB {
        (
            default_branch_reserve_mib(total_mib, host_reserved_mib),
            DEFAULT_BRANCH_CHILD_GROWTH_FRACTION,
        )
    } else {
        (default_branch_reserve_mib(total_mib, 0), 0.0)
    }
}

/// `SMOLVM_BRANCH_CHILD_GROWTH_FRACTION`, clamped to `0..=1`, or `default`
/// when unset.
fn branch_child_growth_fraction(configured: Option<&str>, default: f64) -> Result<f64> {
    let Some(value) = configured else {
        return Ok(default);
    };
    match value.trim().parse::<f64>() {
        Ok(fraction) if !fraction.is_nan() => Ok(fraction.clamp(0.0, 1.0)),
        _ => Err(Error::config(
            "fork memory admission",
            "SMOLVM_BRANCH_CHILD_GROWTH_FRACTION must be a number from 0 to 1",
        )),
    }
}

/// What admission charges one child (MiB): the fixed boot overhead plus
/// `growth_fraction` of its guest RAM, rounded up.
fn branch_child_charge_mib(child_overhead_mib: u64, growth_fraction: f64, guest_mib: u64) -> u64 {
    let growth_mib = (guest_mib as f64 * growth_fraction).ceil() as u64;
    child_overhead_mib.saturating_add(growth_mib)
}

/// Growth admission already promised to running branch children and not yet
/// taken (MiB): for each, its charge less the private memory it holds now.
/// Host free memory counts only what children have written so far, so a
/// burst of batches admitted a minute apart each saw the same free memory and
/// together promised far more than the host had (2026-11-15: 244 children of
/// 16 GiB, 976 GiB of promised growth, on a host with 722 GiB free).
/// Each child is `(guest_mib, private_mib)`.
pub(crate) fn branch_growth_owed_mib(
    children: impl IntoIterator<Item = (u64, u64)>,
    child_overhead_mib: u64,
    growth_fraction: f64,
) -> u64 {
    children
        .into_iter()
        .map(|(guest_mib, private_mib)| {
            branch_child_charge_mib(child_overhead_mib, growth_fraction, guest_mib)
                .saturating_sub(private_mib)
        })
        .fold(0u64, u64::saturating_add)
}

/// The running branch children among `records`, as `(guest_mib, private_mib)`
/// for [`branch_growth_owed_mib`]. Private memory is the VMM's anonymous
/// resident memory from `/proc/<pid>/status`, which costs microseconds per
/// VMM, unlike `smaps_rollup`.
pub(crate) fn running_branch_children<'a>(
    records: impl IntoIterator<Item = &'a VmRecord>,
) -> Vec<(u64, u64)> {
    const MIB: u64 = 1024 * 1024;
    records
        .into_iter()
        .filter(|r| {
            r.golden.is_some()
                && !r.forkable
                && r.state == crate::config::RecordState::Running
                && r.is_process_alive()
        })
        .map(|r| {
            let private_mib = r
                .pid
                .and_then(crate::process::process_memory_counters)
                .and_then(|stats| stats.anon_bytes)
                .map(|bytes| bytes / MIB)
                .unwrap_or(0);
            (u64::from(r.mem), private_mib)
        })
        .collect()
}

/// The branch admission parameters for a host with `total_mib` of effective
/// memory, or `None` when admission is turned off with
/// `SMOLVM_BRANCH_MEMORY_ADMISSION=0`.
pub fn branch_admission_params(total_mib: u64) -> Result<Option<BranchAdmissionParams>> {
    if std::env::var("SMOLVM_BRANCH_MEMORY_ADMISSION").as_deref() == Ok("0") {
        return Ok(None);
    }
    let (default_reserve_mib, default_growth_fraction) = branch_admission_defaults(
        total_mib,
        SERVE_BRANCH_ADMISSION.load(std::sync::atomic::Ordering::Relaxed),
        crate::systemd_scope::configured_host_reserved_memory_mib(total_mib),
    );
    let reserve_mib =
        branch_admission_value("SMOLVM_HOST_MEMORY_RESERVE_MIB", default_reserve_mib)?;
    // H100 and ordinary Linux QA put a booted, idle VMM at roughly 39–42 MiB.
    // Reserve 64 MiB to include thread stacks and transient launch state.
    let child_overhead_mib = branch_admission_value("SMOLVM_BRANCH_ADMISSION_MIB_PER_CHILD", 64)?;
    let child_growth_fraction = branch_child_growth_fraction(
        std::env::var("SMOLVM_BRANCH_CHILD_GROWTH_FRACTION")
            .ok()
            .as_deref(),
        default_growth_fraction,
    )?;
    Ok(Some(BranchAdmissionParams {
        reserve_mib,
        child_overhead_mib,
        child_growth_fraction,
    }))
}

/// 5% of the host, at least 512 MiB and at most 4 GiB, never more than half;
/// raised to `host_reserved_mib`, the memory the host keeps out of reach of
/// VMs (see [`crate::systemd_scope::host_reserved_memory_mib`]). A fixed 4 GiB
/// let a 755 GiB host admit branches down to its last 4 GiB, which its own
/// services and the children's later growth could not live with.
fn default_branch_reserve_mib(total_mib: u64, host_reserved_mib: u64) -> u64 {
    (total_mib / 20)
        .clamp(512, 4096)
        .min(total_mib / 2)
        .max(host_reserved_mib)
}

/// The memory a branch may count on (MiB): the host's available memory, or
/// the VM slice's room with the reserve added back when that is less (the cap
/// already leaves the reserve out), less the growth promised to running
/// children and the tmpfs that captures in flight have claimed but may not
/// have written yet. A capture's RAM image on tmpfs is charged to the slice:
/// on 2026-12-03 four captures of 32 GiB branches each wrote 35 GB to tmpfs
/// after their branches were admitted against the same free memory, and the
/// slice hit its cap.
fn branch_available_mib(
    host_mib: u64,
    slice_free_mib: Option<u64>,
    reserve_mib: u64,
    owed_mib: u64,
    capture_tmpfs_mib: u64,
) -> u64 {
    slice_free_mib
        .map(|slice| host_mib.min(slice.saturating_add(reserve_mib)))
        .unwrap_or(host_mib)
        .saturating_sub(owed_mib)
        .saturating_sub(capture_tmpfs_mib)
}

fn branch_admission_required_mib(
    children: usize,
    per_child_mib: u64,
    reserve_mib: u64,
    materialized_generation_mib: u64,
) -> Option<u64> {
    u64::try_from(children)
        .ok()?
        .checked_mul(per_child_mib)?
        .checked_add(reserve_mib)?
        .checked_add(materialized_generation_mib)
}

/// What the VM slice can still take before it hits `memory.max`, in bytes:
/// the cap less what the slice holds that reclaim cannot give back (its
/// charge less its reclaimable page cache, `file` without `shmem`). `None`
/// when the slice has no finite cap or its files do not parse.
pub(crate) fn slice_free_bytes(max: &str, current: &str, stat: &str) -> Option<u64> {
    let max = crate::api::memory_pressure::parse_memory_max(max)?;
    let current: u64 = current.trim().parse().ok()?;
    let field = |name: &str| {
        stat.lines().find_map(|l| {
            let (k, v) = l.split_once(' ')?;
            (k == name).then(|| v.trim().parse::<u64>().ok())?
        })
    };
    let reclaimable = field("file")?.saturating_sub(field("shmem").unwrap_or(0));
    Some(max.saturating_sub(current.saturating_sub(reclaimable)))
}

/// [`slice_free_bytes`] for the running VM slice; `None` without one (macOS,
/// a host whose VMs run outside the slice, a slice not created yet).
pub(crate) fn vm_slice_free_bytes() -> Option<u64> {
    let dir = std::path::Path::new("/sys/fs/cgroup").join(crate::systemd_scope::VM_SLICE);
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).ok();
    slice_free_bytes(
        &read("memory.max")?,
        &read("memory.current")?,
        &read("memory.stat")?,
    )
}

/// Refuse a fan-out before capture if it would consume the host/cgroup's safe
/// headroom. Each child is charged its VMM boot overhead plus a share of its
/// guest RAM for the private pages it will dirty (not its whole configured
/// guest, which would erase COW density), on top of what a fresh shared
/// generation copies—the source's private pages since its last capture. The
/// growth already promised to running children (`owed_children`, see
/// [`branch_growth_owed_mib`]) is held back from the free memory first. The
/// VM slice's memory cap and the memory pressure guard bound what children
/// write beyond that.
fn admit_branch_memory(
    record: &VmRecord,
    children: usize,
    materializes_shared_generation: bool,
    owed_children: &[(u64, u64)],
) -> Result<()> {
    let Some(memory) = crate::process::host_memory_stats() else {
        return Ok(());
    };
    const MIB: u64 = 1024 * 1024;
    let total_mib = memory.total_bytes / MIB;
    let Some(BranchAdmissionParams {
        reserve_mib,
        child_overhead_mib,
        child_growth_fraction,
    }) = branch_admission_params(total_mib)?
    else {
        return Ok(());
    };
    let owed_mib = branch_growth_owed_mib(
        owed_children.iter().copied(),
        child_overhead_mib,
        child_growth_fraction,
    );
    // The VMs run in the slice, so the slice's cap is where they are killed:
    // 2026-11-17 x86-metal-worker-0 OOM-killed 27 VMs at its 710 GiB
    // `memory.max` while host memory was free. The cap already leaves the host
    // reserve out, so the slice's room counts with the reserve added back.
    let available_mib = branch_available_mib(
        memory.available_bytes / MIB,
        vm_slice_free_bytes().map(|b| b / MIB),
        reserve_mib,
        owed_mib,
        crate::portable_checkpoint::capture_tmpfs_reserved_bytes() / MIB,
    );
    let materialized_generation_mib = if materializes_shared_generation {
        record
            .pid
            .and_then(crate::process::process_memory_stats)
            .and_then(|stats| stats.anon_bytes.or(stats.pss_bytes))
            .map(|bytes| (bytes.saturating_add(MIB - 1)) / MIB)
            .unwrap_or(u64::from(record.mem))
            .min(u64::from(record.mem))
    } else {
        0
    };
    // Children inherit the source's guest RAM size.
    let per_child_mib = branch_child_charge_mib(
        child_overhead_mib,
        child_growth_fraction,
        u64::from(record.mem),
    );
    let required_mib = branch_admission_required_mib(
        children,
        per_child_mib,
        reserve_mib,
        materialized_generation_mib,
    )
    .ok_or_else(|| Error::agent("fork memory admission", "memory estimate overflow"))?;
    if available_mib < required_mib {
        return Err(Error::vm_creation(format!(
            "branch needs at least {required_mib} MiB of effective host headroom for {children} children, but only {available_mib} MiB is available after {owed_mib} MiB promised to running branch children; reduce the batch, free memory, or tune SMOLVM_HOST_MEMORY_RESERVE_MIB/SMOLVM_BRANCH_ADMISSION_MIB_PER_CHILD/SMOLVM_BRANCH_CHILD_GROWTH_FRACTION"
        )));
    }
    tracing::debug!(
        children,
        available_mib,
        required_mib,
        reserve_mib,
        child_overhead_mib,
        child_growth_fraction,
        per_child_mib,
        materialized_generation_mib,
        owed_mib,
        "branch memory admission passed"
    );
    Ok(())
}

pub(crate) fn retained_snapshot_source_continues(snapshot: &RetainedForkSnapshot) -> bool {
    snapshot_has(&snapshot.path, "source-continues-v1")
}

pub(super) fn restart_blocking_dependent_clones_in(
    db: &SmolvmDb,
    golden: &str,
    snapshot_root: &Path,
) -> Result<Vec<String>> {
    let mut blocking = db
        .list_vms()?
        .into_iter()
        .filter_map(|(name, record)| {
            if record.golden.as_deref() != Some(golden) {
                return None;
            }
            let safe_live_generation =
                record.fork_generation.as_deref().is_some_and(|generation| {
                    snapshot_has(&snapshot_root.join(generation), "source-continues-v1")
                });
            (!safe_live_generation).then_some(name)
        })
        .collect::<Vec<_>>();
    blocking.sort();
    Ok(blocking)
}

/// Return clones whose disk lineage still requires their source to remain
/// frozen. Live fork-and-continue generations pivot the source onto a new CoW
/// overlay before it resumes, so restarting that source cannot mutate a
/// clone's backing disk; older frozen generations retain the strict guard.
pub fn restart_blocking_dependent_clones(db: &SmolvmDb, golden: &str) -> Result<Vec<String>> {
    restart_blocking_dependent_clones_in(db, golden, &vm_data_dir(golden).join("s"))
}

/// The clones that keep a frozen source from stopping: those whose VMM is
/// alive. A stopped clone maps none of the source's memory and boots from its
/// own disk overlay, whose backing files a stop leaves in place (retained
/// checkpoints and referenced generations are kept while any clone exists),
/// and the launch guard still refuses to run the source again while any clone
/// depends on it. Refusing the stop anyway left every ancestor of a stopped
/// clone frozen and holding its vCPUs and memory on its node.
pub fn stop_blocking_dependent_clones(db: &SmolvmDb, golden: &str) -> Result<Vec<String>> {
    stop_blocking_dependent_clones_in(db, golden, &vm_data_dir(golden).join("s"))
}

pub(super) fn stop_blocking_dependent_clones_in(
    db: &SmolvmDb,
    golden: &str,
    snapshot_root: &Path,
) -> Result<Vec<String>> {
    let mut live = Vec::new();
    for clone in restart_blocking_dependent_clones_in(db, golden, snapshot_root)? {
        // an unreadable record counts as live: never stop a source on a guess
        let alive = db
            .get_vm(&clone)
            .ok()
            .flatten()
            .is_none_or(|record| record.is_process_alive());
        if alive {
            live.push(clone);
        }
    }
    Ok(live)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fork_continue_snapshot(snapshot_dir: &Path) -> bool {
    snapshot_has(snapshot_dir, "generation-disks.tsv")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn fork_continue_snapshot(_snapshot_dir: &Path) -> bool {
    false
}

/// Publish `contents` at `path`, a file in a snapshot generation
/// `<machine>/s/<id>`, whole and once (an existing file fails it).
///
/// The generation belongs to the machine's VMM uid, which could swap the
/// generation or its index for a link: the generation is held open without
/// following one ([`crate::nofollow::pin_dir`]), the partial file is created
/// in it no-follow and handed to the generation's owner by descriptor, and
/// published by a hard link inside that same directory.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn atomic_write_snapshot_file(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::agent("publish snapshot metadata", "metadata path has no parent"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::agent("publish snapshot metadata", "metadata path has no name"))?;
    let directory = match snapshot_parts(parent) {
        Some((machine, root, id)) => crate::nofollow::pin_dir(machine, &[root, id], false),
        None => crate::nofollow::pin_dir(parent, &[], false),
    }
    .map_err(|error| Error::agent("open snapshot directory", error.to_string()))?;
    let partial = Path::new(name)
        .with_extension(format!(
            "{}.partial",
            Path::new(name)
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or("tmp")
        ))
        .to_string_lossy()
        .into_owned();
    let mut published = false;
    let result = (|| {
        let mut file = directory
            .create_new(&partial, 0o600)
            .map_err(|error| Error::agent("create snapshot metadata", error.to_string()))?;
        // The service writes metadata after handing the generation to the VMM.
        // Keep it private, but readable by that generation's owner (read off
        // the held directory itself).
        let owner = directory
            .open()
            .and_then(|directory| directory.metadata())
            .map_err(|error| Error::agent("inspect snapshot owner", error.to_string()))?;
        use std::os::unix::fs::MetadataExt;
        std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()))
            .map_err(|error| Error::agent("hand snapshot metadata to VMM", error.to_string()))?;
        file.write_all(contents)
            .map_err(|error| Error::agent("write snapshot metadata", error.to_string()))?;
        file.sync_all()
            .map_err(|error| Error::agent("sync snapshot metadata", error.to_string()))?;
        std::fs::hard_link(directory.join(&partial), directory.join(name))
            .map_err(|error| Error::agent("publish snapshot metadata", error.to_string()))?;
        published = true;
        let _ = directory.remove(&partial);
        directory
            .open()
            .and_then(|directory| directory.sync_all())
            .map_err(|error| Error::agent("sync snapshot directory", error.to_string()))
    })();
    if result.is_err() {
        if published {
            let _ = directory.remove(name);
        }
        let _ = directory.remove(&partial);
    }
    result
}

#[cfg(target_os = "linux")]
const GUARDIAN_MANIFEST_MAGIC: u64 = 0x534d4f4c4752444e;
#[cfg(target_os = "linux")]
const GUARDIAN_SOCKET_NAME: &str = "g";

/// A fork snapshot directory `<machine>/s/<generation>` as the machine's
/// directory, its trusted path, and the two names below it, so what is in it
/// is reached without following a link the machine left on the way
/// ([`crate::nofollow`]).
fn snapshot_parts(snapshot_dir: &Path) -> Option<(&Path, &str, &str)> {
    let generation = snapshot_dir.file_name()?.to_str()?;
    let root = snapshot_dir.parent()?;
    Some((root.parent()?, root.file_name()?.to_str()?, generation))
}

/// Largest snapshot manifest read: a RAM guardian manifest is a fixed header
/// and a socket path, but a fork manifest at the same name lists every memfd
/// region with its path.
#[cfg(target_os = "linux")]
const MAX_GUARDIAN_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(target_os = "linux")]
fn snapshot_guardian_identity(snapshot_dir: &Path) -> Result<Option<(i32, u64, PathBuf)>> {
    let read = match snapshot_parts(snapshot_dir) {
        Some((machine, root, generation)) => crate::nofollow::read(
            machine,
            &[root, generation, "manifest.bin"],
            MAX_GUARDIAN_MANIFEST_BYTES,
        ),
        None => crate::nofollow::read_file(
            &snapshot_dir.join("manifest.bin"),
            MAX_GUARDIAN_MANIFEST_BYTES,
        ),
    };
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // a link or a file where the snapshot directory should be: no guardian of ours
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) =>
        {
            tracing::warn!(path = %snapshot_dir.display(), %error, "ignoring a fork snapshot that is not a directory");
            return Ok(None);
        }
        Err(error) => {
            return Err(Error::agent(
                "read RAM guardian manifest",
                error.to_string(),
            ));
        }
    };
    if bytes.len() < 72 {
        return Ok(None);
    }
    let magic = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    if magic != GUARDIAN_MANIFEST_MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let pid = i32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let reserved = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let start_time = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let socket_len = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
    let socket_end = 72_usize
        .checked_add(socket_len)
        .ok_or_else(|| Error::agent("read RAM guardian manifest", "socket length overflow"))?;
    if version != 1
        || flags != 0
        || reserved != 0
        || pid <= 0
        || start_time == 0
        || socket_len == 0
        || socket_len > 100
        || socket_end > bytes.len()
    {
        return Err(Error::agent(
            "read RAM guardian manifest",
            "invalid guardian process metadata",
        ));
    }
    #[cfg(unix)]
    let socket_path = {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(bytes[72..socket_end].to_vec()))
    };
    if socket_path != snapshot_dir.join(GUARDIAN_SOCKET_NAME) {
        return Err(Error::agent(
            "read RAM guardian manifest",
            "guardian socket escapes its snapshot directory",
        ));
    }
    Ok(Some((pid, start_time, socket_path)))
}

#[cfg(target_os = "linux")]
fn stop_snapshot_guardian(snapshot_dir: &Path) -> Result<()> {
    let Some((pid, start_time, socket_path)) = snapshot_guardian_identity(snapshot_dir)? else {
        return Ok(());
    };
    // The manifest is in the machine's directory, which its VMM's user may
    // write: a pid named there is signalled only when that process runs as
    // the machine's own user, so a planted manifest gets no other process
    // killed ([`crate::process::kill_machine_named_pid`]).
    let machine_dir = snapshot_parts(snapshot_dir).map_or(snapshot_dir, |(machine, _, _)| machine);
    if crate::process::is_our_process_strict(pid, Some(start_time))
        && !crate::process::machine_named_pid_trusted(machine_dir, pid)
    {
        tracing::warn!(
            pid,
            path = %snapshot_dir.display(),
            "not signalling a RAM guardian manifest's process: it does not run as the machine's own user"
        );
    } else if crate::process::is_our_process_strict(pid, Some(start_time)) {
        // The guardian inherits libkrun's SIGTERM handler from its source VMM,
        // so graceful termination can be consumed without exiting. The
        // versioned manifest, exact private socket path, executable identity,
        // PID, process start time and its user jointly authenticate the
        // target; use SIGKILL directly so generation cleanup is deterministic.
        if !crate::process::kill_machine_named_pid(machine_dir, pid, start_time) {
            return Err(Error::agent(
                "stop RAM guardian",
                format!("failed to terminate verified guardian PID {pid}"),
            ));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while crate::process::is_our_process_strict(pid, Some(start_time))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if crate::process::is_our_process_strict(pid, Some(start_time)) {
            return Err(Error::agent(
                "stop RAM guardian",
                format!("verified guardian PID {pid} did not exit after SIGKILL"),
            ));
        }
    }
    let removed = match snapshot_parts(snapshot_dir) {
        Some((machine, root, generation)) => {
            crate::nofollow::remove(machine, &[root, generation, GUARDIAN_SOCKET_NAME])
        }
        None => match std::fs::remove_file(&socket_path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    };
    removed.map_err(|error| Error::agent("remove RAM guardian socket", error.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn stop_snapshot_guardian(_snapshot_dir: &Path) -> Result<()> {
    Ok(())
}

fn stop_snapshot_guardians(snapshot_root: &Path) -> Result<()> {
    // Listed without following a link at the root: a machine's `s` swapped
    // for a link to another machine's must not reach that one's guardians.
    let listed = match (
        snapshot_root.parent(),
        snapshot_root.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(machine), Some(root)) => crate::nofollow::list(machine, &[root]),
        _ => crate::nofollow::list(snapshot_root, &[]),
    };
    let entries = match listed {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(Error::agent("list RAM guardians", error.to_string())),
    };
    for entry in entries {
        // A name that is not a directory has no manifest to read and is skipped there.
        stop_snapshot_guardian(&snapshot_root.join(entry))?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn prepare_running_disk_generation(
    gdir: &Path,
    snapshot_dir: &Path,
    vm_ids: Option<(u32, u32)>,
) -> Result<()> {
    use crate::data::disk::DiskFormat;

    // The running source's disks become its branches' backing files, so a
    // lazily restored one must hold every chunk first.
    crate::lazy_disk::settle(gdir)?;
    ensure_fork_disk_chain_is_bounded(gdir)?;
    // The uid the source's chains belong to: its VMM's.
    let owner = vm_ids
        .map(|(uid, _)| uid)
        .or_else(|| crate::disk_grants::machine_owner(gdir));

    let generation_id = snapshot_dir.file_name().ok_or_else(|| {
        Error::agent(
            "fork-continue disk generation",
            "snapshot directory has no generation id",
        )
    })?;
    let generation_name = generation_id.to_str().ok_or_else(|| {
        Error::agent(
            "fork-continue disk generation",
            "generation id is not UTF-8",
        )
    })?;
    // `d` is held without following a link at it, and the generation is named
    // through it: the source's VMM owns its directory and could swap `d` for a
    // link to a host directory between root's create, rename and chown.
    let disk_root = pin_machine_subdir(gdir, "d", true)
        .map_err(|error| Error::agent("create disk generation root", error.to_string()))?;
    #[cfg(target_os = "linux")]
    if let Some((uid, _)) = vm_ids {
        protect_generation_index(&disk_root, uid)
            .map_err(|error| Error::agent("secure disk generation index", error.to_string()))?;
    }
    let generation_disk_dir = disk_root.join(generation_name);
    std::fs::create_dir(&generation_disk_dir)
        .map_err(|error| Error::agent("create disk generation", error.to_string()))?;
    #[cfg(unix)]
    let storage_on_volume = crate::mighty_volume::storage_disk_on_volume(gdir);
    #[cfg(not(unix))]
    let storage_on_volume = false;
    let mut overlays = Vec::new();
    let mut pivot_lines = Vec::new();
    let mut generation_lines = Vec::new();
    let mut rotations = Vec::new();
    let mut compacted = Vec::new();
    for (id, raw) in FORK_DISK_ROLES {
        let (base, format) = resolve_disk_image(gdir, raw);
        if !base.exists() {
            continue;
        }
        let active = gdir.join(Path::new(raw).with_extension("qcow2"));
        let base = if format == DiskFormat::Qcow2 {
            let generation_base = generation_disk_dir.join(format!("{id}.base.qcow2"));
            let pinned = match stage_relocated_qcow2_backings(&base, &generation_base, owner) {
                Ok(file) => file,
                Err(error) => {
                    rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                    return Err(error);
                }
            };
            if let Err(error) = std::fs::rename(&base, &generation_base) {
                rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                return Err(Error::agent(
                    "rotate fork-continue disk",
                    format!(
                        "{} -> {}: {error}",
                        base.display(),
                        generation_base.display()
                    ),
                ));
            }
            rotations.push((generation_base.clone(), base));
            if let Err(error) = verify_rotated_layer(&pinned, &generation_base) {
                rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                return Err(error);
            }
            generation_base
        } else {
            base
        };
        // A raw base is the source's own disk file, which its VMM could have
        // swapped for a link to any host file: it must be the file itself and
        // admitted before its real path becomes every branch's backing.
        let admitted = if format == DiskFormat::Raw {
            match refuse_linked_disk(&base)
                .and_then(|()| crate::disk_grants::admit_raw(&base, owner, "branch generation"))
            {
                Ok(admitted) => Some(admitted),
                Err(error) => {
                    rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                    return Err(error);
                }
            }
        } else {
            None
        };
        let base = match base.canonicalize() {
            Ok(base) => base,
            Err(error) => {
                rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                return Err(Error::agent("fork-continue disk base", error.to_string()));
            }
        };
        if let Some(Err(error)) = admitted.map(|admitted| admitted.check_path(&base)) {
            rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
            return Err(error);
        }
        if format == DiskFormat::Qcow2 {
            compacted.push((id, base.clone()));
        }
        overlays.push((active.clone(), base.clone(), format));
        // A storage disk on a volume stays on its device: the running source
        // is not moved onto the file beside it, which it does not use. Its
        // branches get a clone of the volume as it was snapshotted.
        if !(id == "storage" && storage_on_volume) {
            pivot_lines.push((id, active));
        }
        generation_lines.push((raw, base, format));
    }
    if overlays.is_empty() {
        let _ = std::fs::remove_dir(&generation_disk_dir);
        return Err(Error::agent(
            "fork-continue",
            "source has no block disks to pivot",
        ));
    }

    if let Err(error) = crate::agent::create_disk_overlays(&overlays) {
        rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
        return Err(error);
    }
    if let Some((uid, gid)) = vm_ids {
        #[cfg(target_os = "linux")]
        if let Err(error) = prepare_isolated_snapshot_permissions(&disk_root, generation_name)
            .and_then(|()| crate::process::chown_tree(&generation_disk_dir, uid, gid))
        {
            rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
            return Err(Error::agent(
                "hand disk generation to source VMM",
                error.to_string(),
            ));
        }
        for (active, _, _) in &overlays {
            if let Err(error) = crate::process::chown_tree(active, uid, gid) {
                rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
                return Err(Error::agent(
                    "hand live-fork disk to source VMM",
                    format!("{}: {error}", active.display()),
                ));
            }
        }
    }
    let write_result = (|| {
        let mut pivots = String::new();
        for (id, active) in &pivot_lines {
            let active = active
                .canonicalize()
                .map_err(|error| Error::agent("fork-continue active disk", error.to_string()))?;
            pivots.push_str(id);
            pivots.push('\t');
            pivots.push_str(&active.to_string_lossy());
            pivots.push('\n');
        }
        atomic_write_snapshot_file(&snapshot_dir.join("block-pivots.tsv"), pivots.as_bytes())?;

        let mut generation = String::new();
        for (raw, base, format) in &generation_lines {
            let format = match format {
                DiskFormat::Raw => "raw",
                DiskFormat::Qcow2 => "qcow2",
            };
            generation.push_str(raw);
            generation.push('\t');
            generation.push_str(&base.to_string_lossy());
            generation.push('\t');
            generation.push_str(format);
            generation.push('\n');
        }
        atomic_write_snapshot_file(
            &snapshot_dir.join("generation-disks.tsv"),
            generation.as_bytes(),
        )
    })();
    if let Err(error) = write_result {
        rollback_prepared_disk_generation(&overlays, &rotations, &generation_disk_dir);
        return Err(error);
    }
    for (id, base) in &compacted {
        if let Err(error) = compact::maybe_start_compaction(gdir, id, base, vm_ids) {
            tracing::warn!(%error, "could not start merging a branch source's disk chain");
        }
    }
    Ok(())
}

/// The oldest smolvm release whose running machines this engine branches.
///
/// A roll replaces the engine under running machines, which keep the VM
/// process they started with, so a branch after a roll has this engine read
/// state an older one wrote: the source's VM process saves its CPU and device
/// state (the CPU state carries the feature set the guest booted with), this
/// engine's VM process restores it, and the child boots the agent rootfs its
/// source runs on, not the installed one. Machines started by 1.35.0 and every
/// release since are branched through an in-place upgrade to this engine
/// before it ships. Raise the floor to the release that makes the change when
/// one stops this engine reading what an older VM process writes.
pub const BRANCH_SOURCE_FLOOR: &str = "1.35.0";

/// The `major.minor.patch` release an engine build (`1.37.6+1da10925cec6`) or
/// version names, `None` when it does not start with one.
fn release_of(build: &str) -> Option<(u64, u64, u64)> {
    let version = build.split(['+', '-']).next()?;
    let mut parts = version.split('.').map(|part| part.parse::<u64>().ok());
    let release = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(release)
}

/// Why this engine does not branch a running machine another engine started,
/// `None` when it does. A machine this build started is always branched. One
/// started by another build is branched when its release is no older than
/// [`BRANCH_SOURCE_FLOOR`] and no newer than this engine, and its record names
/// the agent rootfs it runs on. The rest are refused, since their children
/// would not run: before the rootfs was recorded a child booted the installed
/// one and its workload died at once (one customer's batch of 7 on
/// 2026-10-22), and an engine does not know what a newer one writes. The
/// record names the build that started the VM ([`crate::ENGINE_BUILD`]): the
/// same release installed as two files (a CLI's embedded engine and an SDK's
/// cached one) is one build. A record without a build comes from an engine
/// older than the floor, told apart from this one by the executable its
/// process runs ([`super::manager::vm_boot_executable`], run as `_boot-vm`,
/// which for an embedding SDK is its helper, not the host process); that
/// comparison is Linux only, and a process or file it cannot read is not
/// refused.
fn source_engine_refusal(record: &VmRecord) -> Option<String> {
    let pid = record.pid?;
    let Some(build) = record.engine_build.as_deref() else {
        return process_runs_another_boot_binary(pid)
            .then(|| format!("a smolvm older than {BRANCH_SOURCE_FLOOR}"));
    };
    if build == crate::ENGINE_BUILD {
        return None;
    }
    source_release_refusal(build, crate::VERSION, record.agent_rootfs_digest.is_some())
}

/// [`source_engine_refusal`] for a source started by `build`, another build
/// than this engine, whose release is `own`.
fn source_release_refusal(build: &str, own: &str, records_rootfs: bool) -> Option<String> {
    let (Some(source), Some(own), Some(floor)) = (
        release_of(build),
        release_of(own),
        release_of(BRANCH_SOURCE_FLOOR),
    ) else {
        return Some(format!("smolvm {build}, a build with no release number"));
    };
    if source > own {
        return Some(format!("smolvm {build}, which is newer than this engine"));
    }
    if source < floor {
        return Some(format!("smolvm {build}"));
    }
    if !records_rootfs {
        return Some(format!(
            "smolvm {build}, which did not record the agent rootfs it runs on"
        ));
    }
    None
}

#[cfg(target_os = "linux")]
fn process_runs_another_boot_binary(pid: i32) -> bool {
    match super::manager::vm_boot_executable() {
        Ok(boot) => process_runs_another_binary(pid, &boot),
        Err(_) => false,
    }
}

/// Whether process `pid` runs a file other than `binary`.
#[cfg(target_os = "linux")]
fn process_runs_another_binary(pid: i32, binary: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (
        std::fs::metadata(format!("/proc/{pid}/exe")),
        std::fs::metadata(binary),
    ) {
        (Ok(vm), Ok(own)) => (vm.dev(), vm.ino()) != (own.dev(), own.ino()),
        _ => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn process_runs_another_boot_binary(_pid: i32) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const MAX_FORK_DISK_CHAIN_DEPTH: usize = 32;

/// The depth at which a live branch is refused: reached only when flattening
/// a chain past `MAX_FORK_DISK_CHAIN_DEPTH` has failed branch after branch.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const HARD_FORK_DISK_CHAIN_DEPTH: usize = 2 * MAX_FORK_DISK_CHAIN_DEPTH;

/// Every block disk a branch carries, as `(block id, role filename)`: the id
/// libkrun pivots the running device by, and the `.raw` name its image is
/// resolved from. A disk the machine does not have is skipped by whoever
/// walks this, so a machine without a cache disk branches as before.
const FORK_DISK_ROLES: [(&str, &str); 3] = [
    ("storage", crate::data::storage::STORAGE_DISK_FILENAME),
    ("overlay", crate::data::storage::OVERLAY_DISK_FILENAME),
    (
        crate::agent::launcher::CACHE_BLOCK_ID,
        crate::data::storage::CACHE_DISK_FILENAME,
    ),
];

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qcow2_backing_depth(path: &Path) -> Result<usize> {
    let mut current = path.canonicalize().map_err(|error| {
        Error::agent(
            "inspect fork disk chain",
            format!("{}: {error}", path.display()),
        )
    })?;
    let mut seen = HashSet::new();
    let mut depth = 0_usize;
    loop {
        if !seen.insert(current.clone()) {
            return Err(Error::agent(
                "inspect fork disk chain",
                format!("cycle at {}", current.display()),
            ));
        }
        let Some(backing) = qcow2_backing_name(&current)? else {
            return Ok(depth);
        };
        // A backing declared raw is a guest's disk: it ends the chain, whatever
        // header its own bytes hold.
        let backing_is_raw =
            qcow2_backing_format(&current)? == Some(crate::data::disk::DiskFormat::Raw);
        let next = if backing.is_absolute() {
            backing
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(backing)
        };
        current = next.canonicalize().map_err(|error| {
            Error::agent(
                "inspect fork disk chain",
                format!("backing of {}: {error}", current.display()),
            )
        })?;
        depth = depth
            .checked_add(1)
            .ok_or_else(|| Error::agent("inspect fork disk chain", "backing depth overflow"))?;
        if backing_is_raw {
            return Ok(depth);
        }
        if depth > 4 * MAX_FORK_DISK_CHAIN_DEPTH {
            return Err(Error::agent(
                "inspect fork disk chain",
                "backing chain exceeds inspection limit",
            ));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn disk_chain_depth_at(directory: &Path) -> Result<Option<usize>> {
    let mut maximum = None;
    for (_, raw) in FORK_DISK_ROLES {
        let (disk, format) = resolve_disk_image(directory, raw);
        // the name itself: a link there is refused when its header is read
        match std::fs::symlink_metadata(&disk) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(Error::agent("inspect fork disk chain", error.to_string())),
        }
        let depth = match format {
            crate::data::disk::DiskFormat::Raw => 0,
            crate::data::disk::DiskFormat::Qcow2 => qcow2_backing_depth(&disk)?,
        };
        maximum = Some(maximum.unwrap_or(0).max(depth));
    }
    Ok(maximum)
}

pub(crate) fn disk_chain_depth(name: &str) -> Option<usize> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match disk_chain_depth_at(&vm_data_dir(name)) {
            Ok(depth) => depth,
            Err(error) => {
                tracing::debug!(%name, %error, "could not measure disk backing depth");
                None
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = name;
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qcow2_backing_name(path: &Path) -> Result<Option<PathBuf>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = open_disk_header(path).map_err(|error| {
        Error::agent(
            "inspect fork disk chain",
            format!("{}: {error}", path.display()),
        )
    })?;
    let mut header = [0_u8; 20];
    file.read_exact(&mut header).map_err(|error| {
        Error::agent(
            "inspect fork disk chain",
            format!("{}: {error}", path.display()),
        )
    })?;
    if header[..4] != *b"QFI\xfb" {
        return Ok(None);
    }
    let offset = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let length = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    if offset == 0 && length == 0 {
        return Ok(None);
    }
    if offset == 0 || length == 0 || length > 4096 {
        return Err(Error::agent(
            "inspect fork disk chain",
            format!("{} has invalid qcow2 backing metadata", path.display()),
        ));
    }
    let end = offset
        .checked_add(length as u64)
        .ok_or_else(|| Error::agent("inspect fork disk chain", "backing offset overflow"))?;
    if end
        > file
            .metadata()
            .map_err(|error| Error::agent("inspect fork disk chain", error.to_string()))?
            .len()
    {
        return Err(Error::agent(
            "inspect fork disk chain",
            format!("{} has a truncated qcow2 backing name", path.display()),
        ));
    }
    let mut name = vec![0_u8; length];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut name))
        .map_err(|error| Error::agent("inspect fork disk chain", error.to_string()))?;
    let backing = std::str::from_utf8(&name).map_err(|error| {
        Error::agent(
            "inspect fork disk chain",
            format!("{} has a non-UTF-8 backing name: {error}", path.display()),
        )
    })?;
    Ok(Some(PathBuf::from(backing)))
}

/// The format a qcow2 layer declares for its backing file (header extension
/// `0xE2792ACA`), or `None` when it declares none. A backing's own first
/// bytes cannot say: a raw backing is a guest's disk, which may start with any
/// header the guest wrote. A header too short or malformed to carry
/// extensions declares nothing.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn qcow2_backing_format(path: &Path) -> Result<Option<crate::data::disk::DiskFormat>> {
    use crate::data::disk::DiskFormat;
    use std::io::{Read, Seek, SeekFrom};

    const BACKING_FORMAT: u32 = 0xE279_2ACA;
    let fail = |reason: String| {
        Error::agent(
            "inspect fork disk chain",
            format!("{}: {reason}", path.display()),
        )
    };
    let mut file = open_disk_header(path).map_err(|error| fail(error.to_string()))?;
    let mut header = Vec::with_capacity(104);
    (&mut file)
        .take(104)
        .read_to_end(&mut header)
        .map_err(|error| fail(error.to_string()))?;
    if header.len() < 72 || header[..4] != *b"QFI\xfb" {
        return Ok(None);
    }
    let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let header_length = if version >= 3 {
        if header.len() < 104 {
            return Ok(None);
        }
        u32::from_be_bytes(header[100..104].try_into().unwrap()) as u64
    } else {
        72
    };
    let cluster_bits = u32::from_be_bytes(header[20..24].try_into().unwrap());
    if !(9..=21).contains(&cluster_bits) {
        return Ok(None);
    }
    let cluster_size = 1_u64 << cluster_bits;
    if header_length < 72 || header_length >= cluster_size {
        return Ok(None);
    }
    // Extensions follow the header, within its first cluster.
    let mut offset = header_length;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| fail(error.to_string()))?;
    while offset + 8 <= cluster_size {
        let mut extension = [0_u8; 8];
        if file.read_exact(&mut extension).is_err() {
            return Ok(None);
        }
        let kind = u32::from_be_bytes(extension[..4].try_into().unwrap());
        let length = u32::from_be_bytes(extension[4..].try_into().unwrap()) as u64;
        if kind == 0 {
            return Ok(None);
        }
        let padded = length.div_ceil(8) * 8;
        if offset + 8 + padded > cluster_size {
            return Ok(None);
        }
        if kind == BACKING_FORMAT {
            let mut name = vec![0_u8; length as usize];
            file.read_exact(&mut name)
                .map_err(|error| fail(error.to_string()))?;
            return match name.as_slice() {
                b"raw" => Ok(Some(DiskFormat::Raw)),
                b"qcow2" => Ok(Some(DiskFormat::Qcow2)),
                other => Err(fail(format!(
                    "unsupported backing format '{}'",
                    String::from_utf8_lossy(other)
                ))),
            };
        }
        file.seek(SeekFrom::Current(padded as i64))
            .map_err(|error| fail(error.to_string()))?;
        offset += 8 + padded;
    }
    Ok(None)
}

/// Refuse a disk that is a link, or not a regular file: a machine's own disks
/// are files in its directory, and a link there is one its VMM made.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn refuse_linked_disk(disk: &Path) -> Result<()> {
    match std::fs::symlink_metadata(disk) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(Error::storage(
            "fork disk",
            format!("{} is a link or not a regular file", disk.display()),
        )),
        Err(error) => Err(Error::storage(
            "fork disk",
            format!("{}: {error}", disk.display()),
        )),
    }
}

/// Compare the installed name to the still-open source before publishing it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn verify_rotated_layer(file: &File, dest: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let inspect = |e: std::io::Error| Error::agent("check rotated disk", e.to_string());
    let original = file.metadata().map_err(inspect)?;
    let installed = dest.symlink_metadata().map_err(inspect)?;
    if !installed.is_file()
        || (installed.dev(), installed.ino()) != (original.dev(), original.ino())
    {
        return Err(Error::agent(
            "check rotated disk",
            "disk changed during rotation",
        ));
    }
    Ok(())
}

/// Open a disk layer to read its header: never through a link at its name,
/// never blocking on a FIFO, only a regular file. A layer's header names the
/// next one, and its VMM may have written any path there, so what is at the
/// name is looked at before it is opened: opening a device can itself have
/// an effect.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_disk_header(path: &Path) -> std::io::Result<File> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let file = crate::nofollow::open_file(path, false)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Mark a clone's disk formatted when its golden's is. A marker says so only
/// by existing, so its bytes are not copied: the golden's VMM owns that
/// directory and could have made the marker a link to any host file, whose
/// copy would land in the clone's directory and pass to the clone's uid.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn copy_formatted_marker(golden: &Path, clone: &Path) {
    if std::fs::symlink_metadata(golden).is_ok_and(|marker| marker.is_file()) {
        let _ = crate::nofollow::replace_file(clone, b"1", 0o644);
    }
}

/// Preserve relative backing names when an active qcow2 image is moved into a
/// fork-generation directory. Portable checkpoint disks deliberately use
/// compact relative names (`0`, `1`, ...); moving only the top image would make
/// those names resolve inside the new directory and break the first fork of a
/// restored machine. Hard-linking the immutable backing chain keeps the move
/// O(metadata) and does not duplicate disk contents.
#[cfg(any(target_os = "linux", target_os = "macos"))]
///
/// Every link lands in the machine's own directory, which its uid owns and a
/// later launch hands to it, so each must be a backing root attached: the
/// chain is walked first (`owner` is the machine's uid) and a link to any
/// file the walk did not admit is removed and refused.
fn stage_relocated_qcow2_backings(
    source_top: &Path,
    relocated_top: &Path,
    owner: Option<u32>,
) -> Result<File> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let top =
        open_disk_header(source_top).map_err(|e| Error::agent("pin fork disk", e.to_string()))?;
    let admitted = crate::disk_grants::admit_chain(source_top, owner, "branch relocation")?;
    admitted.check(&top, source_top)?;
    let mut source = source_top.canonicalize().map_err(|error| {
        Error::agent(
            "stage fork disk backing",
            format!("{}: {error}", source_top.display()),
        )
    })?;
    let mut relocated = relocated_top.to_path_buf();
    let mut seen = HashSet::new();
    for _ in 0..4 * MAX_FORK_DISK_CHAIN_DEPTH {
        if !seen.insert(source.clone()) {
            return Err(Error::agent(
                "stage fork disk backing",
                format!("cycle at {}", source.display()),
            ));
        }
        let Some(backing) = qcow2_backing_name(&source)? else {
            return Ok(top);
        };
        let backing_is_raw =
            qcow2_backing_format(&source)? == Some(crate::data::disk::DiskFormat::Raw);
        if backing.is_absolute() {
            return Ok(top);
        }
        if !backing
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        {
            return Err(Error::agent(
                "stage fork disk backing",
                format!(
                    "{} has unsafe relative backing name {}",
                    source.display(),
                    backing.display()
                ),
            ));
        }
        let source_next = source
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&backing)
            .canonicalize()
            .map_err(|error| {
                Error::agent(
                    "stage fork disk backing",
                    format!("backing of {}: {error}", source.display()),
                )
            })?;
        let relocated_next = relocated
            .parent()
            .ok_or_else(|| Error::agent("stage fork disk backing", "missing parent directory"))?
            .join(&backing);
        if let Some(parent) = relocated_next.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| Error::agent("stage fork disk backing", error.to_string()))?;
        }
        let pinned = admitted.open(&source_next)?;
        // Generation ownership is handed to the VM. Preserve hard links for
        // its own files and tagged immutable checkpoint layers only.
        #[cfg(target_os = "linux")]
        {
            let meta = pinned
                .metadata()
                .map_err(|e| Error::agent("inspect backing", e.to_string()))?;
            if owner.is_some_and(|uid| uid != 0 && uid != meta.uid())
                && !crate::process::is_checkpoint_backing(&pinned)
            {
                if relocated_next.symlink_metadata().is_ok() {
                    return Err(Error::agent(
                        "stage fork disk backing",
                        "backing name in use",
                    ));
                }
                crate::disk_utils::clone_or_copy_pinned(&source_next, &pinned, &relocated_next)?;
                if backing_is_raw {
                    return Ok(top);
                }
                source = source_next;
                relocated = relocated_next;
                continue;
            }
        }
        let linked = match std::fs::hard_link(&source_next, &relocated_next) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let source_meta = std::fs::metadata(&source_next).map_err(|inspect| {
                    Error::agent("stage fork disk backing", inspect.to_string())
                })?;
                let relocated_meta = std::fs::metadata(&relocated_next).map_err(|inspect| {
                    Error::agent("stage fork disk backing", inspect.to_string())
                })?;
                if source_meta.dev() != relocated_meta.dev()
                    || source_meta.ino() != relocated_meta.ino()
                {
                    return Err(Error::agent(
                        "stage fork disk backing",
                        format!(
                            "{} already exists for a different backing file",
                            relocated_next.display()
                        ),
                    ));
                }
                false
            }
            Err(error) => {
                return Err(Error::agent(
                    "stage fork disk backing",
                    format!(
                        "{} -> {}: {error}",
                        source_next.display(),
                        relocated_next.display()
                    ),
                ));
            }
        };
        // The name was resolved apart from the walk, and the VMM may have
        // swapped it since: only a file the walk admitted may stay linked.
        if let Err(error) = verify_rotated_layer(&pinned, &relocated_next) {
            if linked {
                let _ = std::fs::remove_file(&relocated_next);
            }
            return Err(error);
        }
        // A raw backing is linked like any other, but never read as qcow2.
        if backing_is_raw {
            return Ok(top);
        }
        source = source_next;
        relocated = relocated_next;
    }
    Err(Error::agent(
        "stage fork disk backing",
        format!(
            "{} exceeds the backing depth a chain can be inspected to",
            source_top.display()
        ),
    ))
}

/// Refuse a live branch only when compaction has kept failing. A chain past
/// `MAX_FORK_DISK_CHAIN_DEPTH` that nothing beneath the active disk could fold
/// (a machine branched from frozen sources before they were kept short) still
/// branches: the branch turns the active disk into a generation this machine
/// owns, and that generation is flattened as soon as the branch commits. Only
/// a chain twice as deep, which takes that flatten failing many times over,
/// is refused.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ensure_fork_disk_chain_is_bounded(gdir: &Path) -> Result<()> {
    for (_, raw) in FORK_DISK_ROLES {
        let (disk, format) = resolve_disk_image(gdir, raw);
        let is_file = std::fs::symlink_metadata(&disk).is_ok_and(|metadata| metadata.is_file());
        if !is_file || format != crate::data::disk::DiskFormat::Qcow2 {
            continue;
        }
        let depth = qcow2_backing_depth(&disk)?;
        if depth >= HARD_FORK_DISK_CHAIN_DEPTH {
            // A limit the caller clears by packing the machine, not a fault.
            return Err(Error::agent_conflict(
                "fork-continue",
                format!(
                    "{} already has {depth} qcow2 backing layers and flattening could not \
                     shorten it; the limit is {HARD_FORK_DISK_CHAIN_DEPTH}. Stop and pack this \
                     machine into a new root before creating another live fork",
                    disk.display()
                ),
            ));
        }
        if depth >= MAX_FORK_DISK_CHAIN_DEPTH {
            tracing::warn!(disk = %disk.display(), depth, "branching a deep disk chain; its new generation is flattened once the branch commits");
        }
    }
    Ok(())
}

/// Undo file preparation when the VMM never published its commit marker.
///
/// The source must first be proven running. The VMM protocol guarantees it
/// cannot resume after switching to the new active overlays until the marker
/// is durable, so a running source without the marker still owns the rotated
/// base files and this operation is safe and idempotent.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rollback_uncommitted_disk_generation(gdir: &Path, snapshot_dir: &Path) -> Result<()> {
    use crate::data::disk::DiskFormat;

    let generation_id = snapshot_dir.file_name().ok_or_else(|| {
        Error::agent(
            "recover disk generation",
            "snapshot directory has no generation id",
        )
    })?;
    let generation_name = generation_id
        .to_str()
        .ok_or_else(|| Error::agent("recover disk generation", "generation id is not UTF-8"))?;
    // The generation is named through its held directory: the VMM owns `d`
    // and could swap it for a link to another machine's generations.
    let generation_disk_dir = match crate::nofollow::pin_dir(gdir, &["d", generation_name], false) {
        Ok(pinned) => Some(pinned),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(Error::agent("recover disk generation", error.to_string())),
    };
    let contents = read_snapshot_file(
        snapshot_dir,
        "generation-disks.tsv",
        MAX_GENERATION_MANIFEST_BYTES,
    )
    .map_err(|error| Error::agent("recover disk generation", error.to_string()))?;
    let contents = String::from_utf8(contents)
        .map_err(|_| Error::agent("recover disk generation", "manifest is not UTF-8"))?;
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, line) in contents.lines().enumerate() {
        let mut fields = line.split('\t');
        let raw = fields.next().unwrap_or_default();
        let _recorded_base = fields.next().unwrap_or_default();
        let format = fields.next().unwrap_or_default();
        if fields.next().is_some() {
            return Err(Error::agent(
                "recover disk generation",
                format!("line {} has extra fields", line_number + 1),
            ));
        }
        let (raw, role) = match raw {
            crate::data::storage::STORAGE_DISK_FILENAME => {
                (crate::data::storage::STORAGE_DISK_FILENAME, "storage")
            }
            crate::data::storage::OVERLAY_DISK_FILENAME => {
                (crate::data::storage::OVERLAY_DISK_FILENAME, "overlay")
            }
            crate::data::storage::CACHE_DISK_FILENAME => (
                crate::data::storage::CACHE_DISK_FILENAME,
                crate::agent::launcher::CACHE_BLOCK_ID,
            ),
            _ => {
                return Err(Error::agent(
                    "recover disk generation",
                    format!("line {} has unknown disk role", line_number + 1),
                ));
            }
        };
        if !seen.insert(raw) {
            return Err(Error::agent(
                "recover disk generation",
                format!("line {} duplicates {raw}", line_number + 1),
            ));
        }
        let format = match format {
            "raw" => DiskFormat::Raw,
            "qcow2" => DiskFormat::Qcow2,
            _ => {
                return Err(Error::agent(
                    "recover disk generation",
                    format!("line {} has unknown disk format", line_number + 1),
                ));
            }
        };
        records.push((raw, role, format));
    }
    if records.is_empty() {
        return Err(Error::agent("recover disk generation", "manifest is empty"));
    }

    for (raw, role, format) in records {
        let active = gdir.join(Path::new(raw).with_extension("qcow2"));
        match format {
            DiskFormat::Raw => match std::fs::remove_file(&active) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(Error::agent("recover disk generation", error.to_string()));
                }
            },
            DiskFormat::Qcow2 => {
                let base_name = format!("{role}.base.qcow2");
                let base = generation_disk_dir
                    .as_ref()
                    .filter(|directory| directory.is_file(&base_name))
                    .map(|directory| directory.join(&base_name));
                if let Some(base) = base {
                    match std::fs::remove_file(&active) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(Error::agent("recover disk generation", error.to_string()));
                        }
                    }
                    std::fs::rename(&base, &active).map_err(|error| {
                        Error::agent("recover disk generation", error.to_string())
                    })?;
                } else if std::fs::symlink_metadata(&active).is_err() {
                    return Err(Error::agent(
                        "recover disk generation",
                        format!(
                            "both rotated base {base_name} and active disk {} are missing",
                            active.display()
                        ),
                    ));
                }
            }
        }
    }
    drop(generation_disk_dir);
    if let Err(error) = crate::nofollow::remove_tree(gdir, &["d", generation_name]) {
        return Err(Error::agent(
            "recover disk generation",
            format!("remove disk generation {generation_name} after rollback: {error}"),
        ));
    }
    File::open(gdir)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| Error::agent("sync recovered disk generation", error.to_string()))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn recover_uncommitted_generations(
    db: &SmolvmDb,
    golden: &str,
    gdir: &Path,
    snapshot_root: &Path,
) -> Result<()> {
    let entries = match list_snapshot_dirs(snapshot_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::agent("recover fork generations", error.to_string()));
        }
    };
    let retained = db.retained_fork_snapshot(golden)?;
    for snapshot in entries {
        if !fork_continue_snapshot(&snapshot) || snapshot_has(&snapshot, "source-continues-v1") {
            continue;
        }
        rollback_uncommitted_disk_generation(gdir, &snapshot)?;
        stop_snapshot_guardian(&snapshot)?;
        remove_snapshot_tree(&snapshot)
            .map_err(|error| Error::agent("recover fork generation", error.to_string()))?;
        if retained
            .as_ref()
            .is_some_and(|value| value.path == snapshot)
        {
            db.remove_retained_fork_snapshot(golden)?;
        }
    }
    Ok(())
}

fn snapshot_generation_id(snapshot: &Path) -> Option<&str> {
    snapshot
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.len() == 8 && name.as_bytes().iter().all(u8::is_ascii_hexdigit))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn gc_unreferenced_fork_generations(
    db: &SmolvmDb,
    golden: &str,
    snapshot_root: &Path,
    retained: Option<&RetainedForkSnapshot>,
) -> Result<()> {
    let live_generations = db
        .list_vms()?
        .into_iter()
        .filter_map(|(_, record)| {
            (record.golden.as_deref() == Some(golden))
                .then_some(record.fork_generation)
                .flatten()
        })
        .collect::<HashSet<_>>();
    let entries = match list_snapshot_dirs(snapshot_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::agent("collect fork generations", error.to_string()));
        }
    };
    for snapshot in entries {
        let Some(generation) = snapshot_generation_id(&snapshot) else {
            continue;
        };
        if !snapshot_has(&snapshot, "source-continues-v1")
            || retained.is_some_and(|retained| retained.path == snapshot)
            || live_generations.contains(generation)
        {
            continue;
        }
        stop_snapshot_guardian(&snapshot)?;
        remove_snapshot_tree(&snapshot)
            .map_err(|error| Error::agent("collect fork generation", error.to_string()))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn referenced_fork_generation_count(
    db: &SmolvmDb,
    golden: &str,
    snapshot_root: &Path,
    retained: Option<&RetainedForkSnapshot>,
) -> Result<u64> {
    let mut generations = db
        .list_vms()?
        .into_iter()
        .filter_map(|(_, record)| {
            (record.golden.as_deref() == Some(golden))
                .then_some(record.fork_generation)
                .flatten()
        })
        .filter(|generation| {
            generation.len() == 8
                && generation.as_bytes().iter().all(u8::is_ascii_hexdigit)
                && snapshot_has(&snapshot_root.join(generation), "source-continues-v1")
        })
        .collect::<HashSet<_>>();
    if let Some(retained) = retained {
        if reusable_snapshot_path(snapshot_root, &retained.path)
            && retained_snapshot_source_continues(retained)
        {
            if let Some(generation) = snapshot_generation_id(&retained.path) {
                generations.insert(generation.to_string());
            }
        }
    }
    u64::try_from(generations.len())
        .map_err(|_| Error::agent("fork memory accounting", "generation count overflow"))
}

#[cfg(target_os = "linux")]
fn fork_lineage_memory_limit_bytes(record: &VmRecord, additional_ram_units: u64) -> Result<u64> {
    let guest_bytes = u64::from(record.mem)
        .checked_mul(1024 * 1024)
        .ok_or_else(|| Error::agent("fork memory accounting", "guest memory size overflow"))?;
    crate::process::vmm_memory_limit_bytes(record.mem, record.cuda, true)
        .checked_add(
            additional_ram_units
                .checked_mul(guest_bytes)
                .ok_or_else(|| {
                    Error::agent("fork memory accounting", "lineage RAM size overflow")
                })?,
        )
        .ok_or_else(|| Error::agent("fork memory accounting", "lineage memory limit overflow"))
}

#[cfg(target_os = "linux")]
fn fork_lineage_memory_budget(
    record: &VmRecord,
    additional_ram_units: u64,
) -> Result<crate::process::VmmMemoryBudget> {
    let base = crate::process::vmm_memory_budget(record.mem, record.cuda, true);
    let max_bytes = fork_lineage_memory_limit_bytes(record, additional_ram_units)?;
    Ok(crate::process::VmmMemoryBudget {
        high_bytes: max_bytes - (base.max_bytes - base.high_bytes),
        max_bytes,
    })
}

/// Compute the complete live-growth budget while the caller holds the source
/// lock. Old generations are conservatively charged at the new guest size;
/// never omit their allowance when raising a branch source's usable RAM.
#[cfg(target_os = "linux")]
pub(crate) fn live_resize_memory_budget(
    db: &SmolvmDb,
    name: &str,
    record: &VmRecord,
    target_mib: u32,
) -> Result<crate::process::VmmMemoryBudget> {
    let retained = db.retained_fork_snapshot(name)?;
    let generations = referenced_fork_generation_count(
        db,
        name,
        &vm_data_dir(name).join("s"),
        retained.as_ref(),
    )?;
    let mut target = record.clone();
    target.mem = target_mib;
    fork_lineage_memory_budget(
        &target,
        generations + u64::from(source_has_private_ram_backing(record)),
    )
}

#[cfg(target_os = "linux")]
fn source_has_private_ram_backing(record: &VmRecord) -> bool {
    record.pid_start_time.is_some() && record.fork_lineage_pid_start_time == record.pid_start_time
}

#[cfg(target_os = "linux")]
fn set_fork_lineage_memory_limit(
    golden: &str,
    record: &VmRecord,
    generations: u64,
) -> Result<bool> {
    let Some(pid) = record.pid else {
        return Ok(false);
    };
    if !crate::process::is_our_process_strict(pid, record.pid_start_time) {
        return Ok(false);
    }
    let reply = control_socket_cmd_with_timeout(
        &control_socket_path(golden),
        "SAVE_STATUS",
        std::time::Duration::from_secs(2),
    )?;
    let pending = checkpoint_memory_units(&reply)?;
    // The query must not lend a replacement process the previous VM's budget.
    if !crate::process::is_our_process_strict(pid, record.pid_start_time) {
        return Ok(false);
    }
    let generations = generations
        .checked_add(pending)
        .ok_or_else(|| Error::agent("checkpoint memory accounting", "RAM unit count overflow"))?;
    let budget = fork_lineage_memory_budget(record, generations)?;
    let limit = budget.max_bytes;
    let updated =
        crate::process::set_managed_vmm_memory_limit(golden, pid, limit, budget.high_bytes)?;
    if updated {
        tracing::debug!(%golden, generations, memory_max_bytes = limit, "sized live-branch lineage cgroup");
    }
    Ok(updated)
}

#[cfg(target_os = "linux")]
fn checkpoint_memory_units(reply: &str) -> Result<u64> {
    match reply.trim() {
        "OK memory_released" => Ok(0),
        "OK preparing" | "OK ready" | "OK finishing" => Ok(1),
        // Older runtimes cannot release the source lock during streamed packing.
        // Their existing serialized capture path still owns the reservation.
        "ERR EINVAL unknown command" | "ERR EINVAL snapshot dir required" => Ok(0),
        other => Err(Error::agent(
            "checkpoint memory accounting",
            format!("runtime ownership is unknown; refusing to resize memory: {other}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn reconcile_fork_lineage_memory_limit(
    db: &SmolvmDb,
    golden: &str,
    record: &VmRecord,
    snapshot_root: &Path,
    retained: Option<&RetainedForkSnapshot>,
) -> Result<()> {
    let generations = referenced_fork_generation_count(db, golden, snapshot_root, retained)?;
    let additional_ram_units = generations + u64::from(source_has_private_ram_backing(record));
    set_fork_lineage_memory_limit(golden, record, additional_ram_units).map(|_| ())
}

/// Reserve one generation's worst-case resident RAM before the source resumes.
///
/// All immutable generation pages stay charged to the cgroup that originally
/// faulted the source RAM. A raw-forked guardian cannot fix that by moving to a
/// different cgroup because cgroup v2 does not migrate existing page charges.
/// Size the owned VM scope for the source, every referenced generation, and
/// the source's persistent private-over-memfd backing, then reconcile it on
/// drop after success or rollback.
#[cfg(target_os = "linux")]
pub(crate) struct ForkLineageMemoryReservation {
    golden: String,
    record: VmRecord,
    snapshot_dir: PathBuf,
    previous_ram_units: u64,
    source_rebased: bool,
    managed: bool,
    source_released: bool,
}

#[cfg(target_os = "linux")]
impl ForkLineageMemoryReservation {
    /// Caller must hold the source lock until the memory worker has finished
    /// or been cancelled; otherwise another operation could resize this scope.
    pub(crate) fn checkpoint(golden: &str, snapshot_dir: &Path) -> Result<Self> {
        let db = SmolvmDb::open()?;
        let record = db
            .get_vm(golden)?
            .ok_or_else(|| Error::vm_not_found(golden))?;
        let retained = db.retained_fork_snapshot(golden)?;
        let generations = referenced_fork_generation_count(
            &db,
            golden,
            &vm_data_dir(golden).join("s"),
            retained.as_ref(),
        )?;
        Self::reserve(golden, &record, snapshot_dir, generations)
    }

    pub(crate) fn checkpoint_prepared(&mut self) -> Result<()> {
        self.mark_source_rebased();
        let db = SmolvmDb::open()?;
        let identity = self.record.pid_start_time;
        db.update_vm(&self.golden, |record| {
            // Do not carry an allowance into a replacement VMM.
            if record.pid == self.record.pid && record.pid_start_time == identity {
                record.fork_lineage_pid_start_time = identity;
            }
        })?;
        Ok(())
    }

    /// The runtime owns the pending-memory record while output runs. Future
    /// branch/resizing operations include it via SAVE_STATUS. Drop must now
    /// reconcile the current lineage, not the pre-capture generation count.
    pub(crate) fn allow_concurrent_branches(&mut self) {
        self.source_released = true;
    }

    fn reserve(
        golden: &str,
        record: &VmRecord,
        snapshot_dir: &Path,
        previous_generations: u64,
    ) -> Result<Self> {
        let already_rebased = source_has_private_ram_backing(record);
        let previous_ram_units = previous_generations
            .checked_add(u64::from(already_rebased))
            .ok_or_else(|| Error::agent("fork memory accounting", "RAM unit count overflow"))?;
        // Reserve the new immutable generation plus the source's persistent
        // private-over-memfd backing on its first continue capture. The first
        // generation overlaps that backing, so this is conservatively one
        // guest above physical use until the original generation is collected.
        let reserved = previous_ram_units
            .checked_add(1)
            .and_then(|units| units.checked_add(u64::from(!already_rebased)))
            .ok_or_else(|| Error::agent("fork memory accounting", "RAM unit count overflow"))?;
        let managed = set_fork_lineage_memory_limit(golden, record, reserved)?;
        Ok(Self {
            golden: golden.to_string(),
            record: record.clone(),
            snapshot_dir: snapshot_dir.to_path_buf(),
            previous_ram_units,
            source_rebased: false,
            managed,
            source_released: false,
        })
    }

    fn mark_source_rebased(&mut self) {
        self.source_rebased = true;
    }
}

#[cfg(target_os = "linux")]
impl Drop for ForkLineageMemoryReservation {
    fn drop(&mut self) {
        if !self.managed {
            return;
        }
        if self.source_released {
            let result = (|| -> Result<()> {
                let _lock = lock_fork_source(&self.golden)?;
                let db = SmolvmDb::open()?;
                let Some(record) = db.get_vm(&self.golden)? else {
                    return Ok(());
                };
                if record.pid != self.record.pid
                    || record.pid_start_time != self.record.pid_start_time
                {
                    return Ok(());
                }
                let retained = db.retained_fork_snapshot(&self.golden)?;
                reconcile_fork_lineage_memory_limit(
                    &db,
                    &self.golden,
                    &record,
                    &vm_data_dir(&self.golden).join("s"),
                    retained.as_ref(),
                )
            })();
            if let Err(error) = result {
                tracing::warn!(golden = %self.golden, %error, "retaining checkpoint memory allowance until ownership can be reconciled");
            }
            return;
        }
        // A published commit marker means the new generation really can retain
        // one guest's worth of charged pages. Keep its bounded reservation;
        // DB-backed reconciliation after publication and GC makes it exact.
        if snapshot_has(&self.snapshot_dir, "source-continues-v1") {
            return;
        }
        let rollback_units = self.previous_ram_units.saturating_add(u64::from(
            self.source_rebased && !source_has_private_ram_backing(&self.record),
        ));
        let result =
            set_fork_lineage_memory_limit(&self.golden, &self.record, rollback_units).map(|_| ());
        if let Err(error) = result {
            // A stale high ceiling is safer than lowering below live charged
            // memory. The next branch or child-GC pass reconciles it again.
            tracing::warn!(golden = %self.golden, %error, "could not reconcile live-branch lineage cgroup");
        }
    }
}

/// Collect generations made unreachable by deleting a child. Non-blocking lock
/// acquisition avoids deadlocking a cascading parent delete that already owns
/// the same cross-process source lock; that path removes the whole snapshot
/// tree moments later.
#[doc(hidden)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn collect_parent_generations_after_child_delete(db: &SmolvmDb, parent: &str) -> Result<()> {
    let Some(_lock) = try_lock_fork_source(parent)? else {
        tracing::debug!(%parent, "deferred fork-generation GC while source transaction is active");
        return Ok(());
    };
    let record = db.get_vm(parent)?;
    if record.is_none() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if let Err(error) = release_shared_layers_after_child_delete(db, parent) {
        tracing::warn!(%parent, %error, "could not release shared layers volume");
    }
    let snapshot_root = vm_data_dir(parent).join("s");
    let retained = db.retained_fork_snapshot(parent)?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    gc_unreferenced_fork_generations(db, parent, &snapshot_root, retained.as_ref())?;
    // The child's disk chain is gone too, so the parent's disk layers only it
    // read can go, now that the snapshots it pinned have been collected above.
    let machine_dirs: Vec<PathBuf> = db
        .list_vms()?
        .into_iter()
        .map(|(name, _)| vm_data_dir(&name))
        .collect();
    if let Err(error) = compact::collect_unreachable_layers(&vm_data_dir(parent), &machine_dirs) {
        tracing::warn!(%parent, %error, "could not collect unreachable branch disk layers");
    }
    #[cfg(target_os = "linux")]
    reconcile_fork_lineage_memory_limit(
        db,
        parent,
        record.as_ref().unwrap(),
        &snapshot_root,
        retained.as_ref(),
    )?;
    Ok(())
}

#[doc(hidden)]
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn collect_parent_generations_after_child_delete(_db: &SmolvmDb, _parent: &str) -> Result<()> {
    Ok(())
}

/// A deleted child linked its `pack` dir to the macOS layers volume of the
/// machine at the root of its fork chain. Stopping that machine kept the volume
/// mounted for its children, so once the last one is gone and the owner is not
/// running, nothing else would unmount it until the owner's next stop/delete.
#[cfg(target_os = "macos")]
fn release_shared_layers_after_child_delete(db: &SmolvmDb, parent: &str) -> Result<()> {
    let mut owner = parent.to_string();
    let mut seen = HashSet::new();
    while seen.insert(owner.clone()) {
        let Some(record) = db.get_vm(&owner)? else {
            return Ok(());
        };
        let layers = crate::agent::machine_layers_cache_dir(&owner);
        let linked = layers
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink());
        if !linked {
            if record.source_smolmachine.is_some() && !record.is_process_alive() {
                smolvm_pack::extract::release_unused_machine_layers_volume(&layers);
            }
            return Ok(());
        }
        let Some(golden) = record.golden else {
            return Ok(());
        };
        owner = golden;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rollback_prepared_disk_generation(
    overlays: &[(PathBuf, PathBuf, crate::data::disk::DiskFormat)],
    rotations: &[(PathBuf, PathBuf)],
    generation_disk_dir: &Path,
) {
    for (active, _, _) in overlays {
        let _ = std::fs::remove_file(active);
    }
    for (generation_base, original) in rotations.iter().rev() {
        let _ = std::fs::rename(generation_base, original);
    }
    let _ = std::fs::remove_dir_all(generation_disk_dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
///
/// The manifest is in the golden's snapshot generation, which its VMM's uid
/// owns and could rewrite: a base it names is taken only when it is the file
/// the branch itself recorded there, the golden's own raw disk or a rotated
/// base in the golden's own disk generation, by real path.
fn read_generation_fork_disks(gdir: &Path, snapshot_dir: &Path) -> Result<Option<Vec<ForkDisk>>> {
    use crate::data::disk::DiskFormat;

    let contents = match read_snapshot_file(
        snapshot_dir,
        "generation-disks.tsv",
        MAX_GENERATION_MANIFEST_BYTES,
    ) {
        Ok(contents) => String::from_utf8(contents)
            .map_err(|_| Error::agent("read generation disk manifest", "manifest is not UTF-8"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::agent(
                "read generation disk manifest",
                error.to_string(),
            ));
        }
    };
    let golden_dir = gdir
        .canonicalize()
        .map_err(|error| Error::agent("read generation disk manifest", error.to_string()))?;
    let generation = snapshot_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::agent("read generation disk manifest", "no generation id"))?;
    let mut disks = Vec::new();
    let mut seen = HashSet::new();
    for (line_number, line) in contents.lines().enumerate() {
        let mut fields = line.split('\t');
        let raw = fields.next().unwrap_or_default();
        let base = fields.next().unwrap_or_default();
        let format = fields.next().unwrap_or_default();
        if fields.next().is_some() {
            return Err(Error::agent(
                "read generation disk manifest",
                format!("line {} has extra fields", line_number + 1),
            ));
        }
        let raw = match raw {
            crate::data::storage::STORAGE_DISK_FILENAME => {
                crate::data::storage::STORAGE_DISK_FILENAME
            }
            crate::data::storage::OVERLAY_DISK_FILENAME => {
                crate::data::storage::OVERLAY_DISK_FILENAME
            }
            crate::data::storage::CACHE_DISK_FILENAME => crate::data::storage::CACHE_DISK_FILENAME,
            _ => {
                return Err(Error::agent(
                    "read generation disk manifest",
                    format!("line {} has unknown disk role", line_number + 1),
                ));
            }
        };
        if !seen.insert(raw) {
            return Err(Error::agent(
                "read generation disk manifest",
                format!("line {} duplicates {raw}", line_number + 1),
            ));
        }
        let format = match format {
            "raw" => DiskFormat::Raw,
            "qcow2" => DiskFormat::Qcow2,
            _ => {
                return Err(Error::agent(
                    "read generation disk manifest",
                    format!("line {} has unknown disk format", line_number + 1),
                ));
            }
        };
        let base = PathBuf::from(base).canonicalize().map_err(|error| {
            Error::agent(
                "read generation disk manifest",
                format!("line {}: {error}", line_number + 1),
            )
        })?;
        let expected = match format {
            DiskFormat::Raw => golden_dir.join(raw),
            DiskFormat::Qcow2 => {
                let id = FORK_DISK_ROLES
                    .iter()
                    .find(|(_, role)| *role == raw)
                    .map(|(id, _)| *id)
                    .unwrap_or_default();
                golden_dir
                    .join("d")
                    .join(generation)
                    .join(format!("{id}.base.qcow2"))
            }
        };
        if base != expected {
            return Err(Error::storage(
                "read generation disk manifest",
                format!(
                    "line {} names {}, not the golden's own disk",
                    line_number + 1,
                    base.display()
                ),
            ));
        }
        disks.push((raw, base, format));
    }
    if disks.is_empty() {
        return Err(Error::agent(
            "read generation disk manifest",
            "manifest is empty",
        ));
    }
    Ok(Some(disks))
}

/// How long a guest `sync` may take before a capture or branch gives up.
///
/// `sync` sleeps in the kernel until the guest's dirty pages reach its disks,
/// so the agent cannot kill it or answer early. Its time is the host disk's
/// time: a second normally, minutes when many machines on the worker are
/// capturing or restoring at once. Giving up there fails a capture that would
/// have succeeded, so the limit only catches a guest whose disk is wedged.
const SYNC_FORK_SOURCE_TIMEOUT: Duration = Duration::from_secs(300);

/// Keep a source's staged mounts on its branch without their host binding.
///
/// The branch's cloned storage disk already holds the working copies; keeping
/// the mounts recorded makes a restart find and keep them instead of pruning
/// them as stale. What a branch must not do is synchronize them back: the host
/// directories are the source's, and two descendants writing one tree would
/// interleave their changes. `staged_mounts_detached_from` names the machine
/// that still may, through every generation of branches.
pub(crate) fn detach_staged_mounts(clone_rec: &mut VmRecord, golden: &str, golden_rec: &VmRecord) {
    if golden_rec.staged_mounts.is_empty() {
        return;
    }
    clone_rec.staged_mounts_detached_from = Some(
        golden_rec
            .staged_mounts_detached_from
            .clone()
            .unwrap_or_else(|| golden.to_string()),
    );
}

/// Flush guest filesystems before capturing a new live checkpoint.
///
/// A branch sees dirty guest page-cache state through the RAM snapshot, but a
/// later stop/restart of the source can only reopen its host disk images. If we
/// freeze before `sync`, that restart silently loses writes that every live
/// branch appeared to inherit. Restored children also need this boundary to
/// avoid capturing an overlayfs mount whose first lookup can block. Complete
/// the guest-visible durability boundary before libkrun drains block workers
/// and freezes the vCPUs for every newly captured checkpoint.
pub fn sync_fork_source(name: &str) -> Result<()> {
    let socket = vm_data_dir(name).join("agent.sock");
    let mut client = AgentClient::connect_with_retry(&socket)
        .map_err(|error| Error::agent("sync fork source", error.to_string()))?;
    match client.vm_exec(
        vec!["/bin/sync".to_string()],
        Vec::new(),
        None,
        Some(SYNC_FORK_SOURCE_TIMEOUT),
        None,
    ) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, _, stderr)) => Err(Error::agent(
            "sync fork source",
            format!(
                "guest sync exited {code}: {}",
                String::from_utf8_lossy(&stderr).trim()
            ),
        )),
        Err(error) => Err(Error::agent("sync fork source", error.to_string())),
    }
}

/// Selects one mount point per writable virtio disk from `/proc/mounts`; a disk
/// mounted twice is trimmed once.
const WRITABLE_GUEST_DISKS: &str =
    r#"$1 ~ "^/dev/vd" && $4 ~ /(^|,)rw(,|$)/ && !seen[$1]++ { print $2 }"#;

/// Tell the guest's writable disks which blocks its filesystems no longer use.
///
/// A deleted file's blocks stay written in the host's disk image until the
/// guest discards them, so a checkpoint would save them and the host would keep
/// the space. A trim punches them out of the image, which the capture then
/// skips as holes. Best effort: an older agent or a disk without discard just
/// keeps its blocks.
pub fn trim_guest_disks(name: &str) {
    let socket = vm_data_dir(name).join("agent.sock");
    let Ok(mut client) = AgentClient::connect_with_retry(&socket) else {
        return;
    };
    let _ = client.vm_exec(
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "awk '{WRITABLE_GUEST_DISKS}' /proc/mounts | \
                 while read -r mount; do fstrim \"$mount\"; done"
            ),
        ],
        Vec::new(),
        None,
        Some(SYNC_FORK_SOURCE_TIMEOUT),
        None,
    );
}

/// Join the guest's scattered free pages into the large blocks free page
/// hinting can hand over. Best effort: an older agent or a kernel without
/// compaction just leaves memory as it is.
pub fn compact_guest_memory(name: &str) {
    let socket = vm_data_dir(name).join("agent.sock");
    let Ok(mut client) = AgentClient::connect_with_retry(&socket) else {
        return;
    };
    let _ = client.vm_exec(
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo 1 > /proc/sys/vm/compact_memory".to_string(),
        ],
        Vec::new(),
        None,
        Some(SYNC_FORK_SOURCE_TIMEOUT),
        None,
    );
}

/// Release the workload restored in `clone` after its identity and per-fork
/// environment are installed. The state directory is private guest RAM, so a
/// release marker wakes only this clone even though every clone inherited the
/// same blocked helper process. Success means the helper also acknowledged the
/// marker and left the fork boundary; callers may safely vend the clone.
/// Release a restored clone's parked helper. `env` is the clone's identity,
/// the same parameters [`write_fork_env`] installed; a typed agent carries it
/// inside the release marker so the helper receives both in one atomic step.
pub fn release_forkpoint(clone: &str, env: &[(String, String)]) -> Result<()> {
    let mut client = branch_client(clone, "release forkpoint")?;
    match client
        .branchpoint_release(&render_fork_env(env))
        .map_err(|e| Error::agent("release forkpoint", e.to_string()))?
    {
        Ok(()) => Ok(()),
        Err(f) => Err(Error::agent(
            "release forkpoint",
            format!("clone '{clone}': {f}"),
        )),
    }
}

/// Roll back a golden after every clone prepared from its snapshot has been
/// torn down. A completed fork checkpoint must be reapplied before resuming;
/// if capture failed before producing one, an ordinary resume is sufficient.
fn golden_resume_command(snapshot_dir: &Path) -> Result<String> {
    let checkpoint = snapshot_dir.join("checkpoint.bin");
    match std::fs::symlink_metadata(&checkpoint) {
        Ok(metadata) if metadata.file_type().is_file() => {
            Ok(format!("ROLLBACK_FORK {}", snapshot_dir.display()))
        }
        Ok(_) => Err(Error::agent(
            "resume golden",
            format!(
                "refusing non-regular rollback checkpoint {}",
                checkpoint.display()
            ),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("RESUME".to_string()),
        Err(error) => Err(Error::agent(
            "resume golden",
            format!("inspect rollback checkpoint: {error}"),
        )),
    }
}

/// Resume a failed fork's golden, restoring its completed checkpoint when one exists.
pub fn resume_golden(golden: &str, snapshot_dir: &Path) -> Result<()> {
    let command = golden_resume_command(snapshot_dir)?;
    let reply = control_socket_cmd(&control_socket_path(golden), &command)?;
    if reply.starts_with("OK") {
        Ok(())
    } else {
        Err(Error::agent(
            "resume golden",
            format!("golden '{golden}' RESUME failed: {reply}"),
        ))
    }
}

/// Remove every retained RAM checkpoint for a golden whose VMM is confirmed
/// dead and which has no dependent clones. A checkpoint is tied to the exact
/// golden PID/memfd identity and can never be valid after that process exits.
pub(crate) fn discard_retained_snapshots_at(
    db: &SmolvmDb,
    golden: &str,
    snapshot_root: &Path,
) -> Result<()> {
    match std::fs::symlink_metadata(snapshot_root) {
        Ok(metadata) if metadata.file_type().is_dir() => {
            stop_snapshot_guardians(snapshot_root)?;
            // the index itself, never a directory a link swapped in names
            match (
                snapshot_root.parent(),
                snapshot_root.file_name().and_then(|name| name.to_str()),
            ) {
                (Some(machine), Some(root)) => crate::nofollow::remove_tree(machine, &[root]),
                _ => std::fs::remove_dir_all(snapshot_root),
            }
            .map_err(|error| Error::agent("remove retained fork snapshots", error.to_string()))?;
        }
        Ok(_) => {
            return Err(Error::agent(
                "remove retained fork snapshots",
                format!(
                    "refusing to remove non-directory {}",
                    snapshot_root.display()
                ),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::agent(
                "inspect retained fork snapshots",
                error.to_string(),
            ));
        }
    }
    db.remove_retained_fork_snapshot(golden)?;
    Ok(())
}

/// The result of preparing a fork: the source checkpoint and the clone's DB
/// record + copy-on-write disks exist on disk. The caller boots the clone from
/// `snapshot_dir`, then calls [`rejuvenate_clone`].
pub struct PreparedFork {
    /// Retain through identity reset, readiness publication, and rollback.
    /// Shared ownership lets batch callers keep every child locked until the
    /// whole transaction finishes, including children already booted by workers.
    pub startup_lock: std::sync::Arc<ForkSourceLock>,
    /// Directory holding the golden's checkpoint + memfd manifest. Pass it as the
    /// clone's `LaunchFeatures::snapshot_dir` to boot from it instead of cold.
    pub snapshot_dir: PathBuf,
    /// The clone's freshly-inserted DB record (golden's config, remapped ports).
    pub clone_record: VmRecord,
    /// Per-port inbound remap as `(golden_host, guest, clone_host)`, for the
    /// caller to log. Empty when the golden has no forwards. When ports were
    /// pinned, `golden_host == clone_host`.
    pub port_remaps: Vec<(u16, u16, u16)>,
    /// The same for UDP forwards, which are always remapped.
    pub udp_port_remaps: Vec<(u16, u16, u16)>,
    /// Whether the source resumed after this checkpoint.
    pub source_continues: bool,
}

/// A checkpoint that may be reused by a frozen source or an explicit pool
/// refill while the exact same source process remains alive. The PID start time
/// prevents an old checkpoint from being applied after restart or PID reuse.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct RetainedForkSnapshot {
    /// Directory containing the libkrun checkpoint and memfd manifest.
    pub(crate) path: PathBuf,
    /// Host process that produced the checkpoint.
    pub(crate) golden_pid: i32,
    /// Kernel process start time paired with `golden_pid`.
    pub(crate) golden_pid_start_time: u64,
}

/// Prepared batch plus the checkpoint identity that can service later refills.
pub(crate) struct PreparedForkBatch {
    /// Clones registered from one checkpoint.
    pub(crate) forks: Vec<PreparedFork>,
    /// Checkpoint bound to the current golden process, when its identity is
    /// strong enough to reuse safely.
    pub(crate) retained_snapshot: Option<RetainedForkSnapshot>,
}

/// Parameters for one clone in a single-snapshot fork operation.
pub struct ForkSpec<'a> {
    /// New machine name.
    pub clone: &'a str,
    /// Explicit inbound port mappings, or empty to remap the golden's ports.
    pub pinned_ports: &'a [(u16, u16)],
    /// Whether the clone should itself be forkable.
    pub clone_forkable: bool,
    /// Per-clone environment delivered before the workload is released.
    pub fork_env: &'a [(String, String)],
    /// Per-clone secret references resolved by later execs.
    pub fork_secrets: &'a BTreeMap<String, crate::secrets::SecretRef>,
    /// Keep the restored workload parked at its inherited forkpoint until a
    /// later assignment explicitly releases it.
    pub hold: bool,
    /// Labels set on the clone over the ones it inherits from the golden.
    pub labels: &'a [(String, String)],
    /// The names the caller gives the clone's volumes, by guest path (`/` for
    /// the machine's own disk). A volume named here is the caller's to delete.
    pub volume_names: &'a BTreeMap<String, String>,
}

/// Freeze a running, forkable `golden`, snapshot it, register `clone` in the DB
/// with copy-on-write disks, and return everything the caller needs to boot the
/// clone. Launch-agnostic: the actual boot is the caller's job (CLI via
/// `start_vm_named`, API via `AgentManager`), keyed off the returned
/// `snapshot_dir`.
///
/// On any failure after the clone record is inserted, the record and its data
/// directory are cleaned up before returning the error, so a failed fork leaves
/// no half-registered clone behind.
#[allow(clippy::too_many_arguments)]
pub fn prepare_fork(
    db: &SmolvmDb,
    golden: &str,
    clone: &str,
    pinned_ports: &[(u16, u16)],
    clone_forkable: bool,
    fork_env: &[(String, String)],
    fork_secrets: &BTreeMap<String, crate::secrets::SecretRef>,
    labels: &[(String, String)],
    source_policy: ForkSourcePolicy,
) -> Result<PreparedFork> {
    let mut prepared = prepare_forks(
        db,
        golden,
        &[ForkSpec {
            clone,
            pinned_ports,
            clone_forkable,
            fork_env,
            fork_secrets,
            hold: false,
            labels,
            volume_names: &BTreeMap::new(),
        }],
        source_policy,
    )?;
    Ok(prepared.remove(0))
}

/// Prepare one clean clone that remains parked at the inherited forkpoint.
/// Held slots are deliberately non-forkable and one-shot.
#[allow(clippy::too_many_arguments)]
pub fn prepare_held_fork(
    db: &SmolvmDb,
    golden: &str,
    clone: &str,
    pinned_ports: &[(u16, u16)],
    fork_env: &[(String, String)],
    fork_secrets: &BTreeMap<String, crate::secrets::SecretRef>,
    labels: &[(String, String)],
    source_policy: ForkSourcePolicy,
) -> Result<PreparedFork> {
    let mut prepared = prepare_forks(
        db,
        golden,
        &[ForkSpec {
            clone,
            pinned_ports,
            clone_forkable: false,
            fork_env,
            fork_secrets,
            hold: true,
            labels,
            volume_names: &BTreeMap::new(),
        }],
        source_policy,
    )?;
    Ok(prepared.remove(0))
}

/// A clone starts with the golden's labels; a label given at branch time
/// replaces the inherited value of the same key.
pub(crate) fn apply_clone_labels(
    labels: &mut std::collections::BTreeMap<String, String>,
    overrides: &[(String, String)],
) {
    for (key, value) in overrides {
        labels.insert(key.clone(), value.clone());
    }
}

/// Capture one golden generation and prepare every requested clone from it.
/// Preparation is transactional: if any clone fails, all clone records and
/// disks created by this call are removed.
///
/// Linux and macOS resume the source after atomically rotating its
/// writable disks; other hosts retain the source in its paused copy-on-write
/// state. A later direct fork captures current state; explicit pool
/// replenishment can reuse its retained generation.
pub fn prepare_forks(
    db: &SmolvmDb,
    golden: &str,
    specs: &[ForkSpec<'_>],
    source_policy: ForkSourcePolicy,
) -> Result<Vec<PreparedFork>> {
    let retained = db
        .retained_fork_snapshot(golden)
        .map_err(|error| Error::agent("read retained fork checkpoint", error.to_string()))?;
    Ok(prepare_forks_reusing(
        db,
        golden,
        specs,
        retained.as_ref(),
        true,
        false,
        source_policy,
    )?
    .forks)
}

/// Prepare a batch, optionally reusing a proven checkpoint that still belongs
/// to the exact source process. Invalid or stale hints fall back to a fresh
/// checkpoint; they can never restore state from a restarted source.
pub(crate) fn prepare_forks_reusing(
    db: &SmolvmDb,
    golden: &str,
    specs: &[ForkSpec<'_>],
    retained: Option<&RetainedForkSnapshot>,
    persist_snapshot: bool,
    reuse_live_snapshot: bool,
    source_policy: ForkSourcePolicy,
) -> Result<PreparedForkBatch> {
    #[cfg(target_os = "windows")]
    if source_policy != ForkSourcePolicy::Freeze {
        return Err(Error::config(
            "branch",
            "Windows currently requires --freeze-source; source continuation after a branch is not implemented",
        ));
    }
    let preparation_started = std::time::Instant::now();
    db.require_completed_resize(golden)?;
    if specs.is_empty() {
        return Err(Error::config("fork", "at least one clone is required"));
    }

    let mut names = HashSet::with_capacity(specs.len());
    let mut startup_locks = Vec::with_capacity(specs.len());
    let mut reserved_ports = ReservedPorts::default();
    for spec in specs {
        validate_vm_name(spec.clone, "clone name").map_err(|e| Error::config("clone name", e))?;
        validate_fork_env(spec.fork_env)?;
        if !names.insert(spec.clone) {
            return Err(Error::config(
                "fork",
                format!("duplicate clone name '{}'", spec.clone),
            ));
        }
        if spec.hold && spec.clone_forkable {
            return Err(Error::agent(
                "fork",
                "a held pool slot cannot be forkable; release or replenish held slots instead",
            ));
        }
        if db.get_vm(spec.clone)?.is_some() {
            return Err(Error::agent(
                "fork",
                format!("machine '{}' already exists", spec.clone),
            ));
        }
        // The caller already owns the source lock. Never block while acquiring
        // targets: overlapping or reciprocal requests must fail instead of
        // each waiting for a name held by the other. Reserve every target
        // before changing the source or publishing any clone record.
        let lock = try_lock_fork_source(spec.clone)?.ok_or_else(|| {
            Error::agent_conflict(
                "prepare fork",
                format!(
                    "machine '{}' has an active lifecycle operation; retry the fork",
                    spec.clone
                ),
            )
        })?;
        startup_locks.push(std::sync::Arc::new(lock));
        for (host, _) in spec.pinned_ports {
            if !reserved_ports.tcp.insert(*host) {
                return Err(Error::config(
                    "fork",
                    format!("host port {host} is assigned to more than one clone"),
                ));
            }
        }
    }

    // Reserve every port the engine has already handed out, including the
    // golden's own. Clone ports are auto-allocated below, and the allocator
    // only probes whether a port is listening *right now* - which a stopped
    // machine is not, even though it still owns its port. Without this, a
    // clone can be given a stopped machine's port and that machine then fails
    // to bind when it restarts.
    let recorded = db.list_vms()?;
    reserve_recorded_host_ports(
        recorded.iter().map(|(_, record)| record.ports.as_slice()),
        &mut reserved_ports.tcp,
    );
    reserve_recorded_host_ports(
        recorded
            .iter()
            .map(|(_, record)| record.udp_ports.as_slice()),
        &mut reserved_ports.udp,
    );

    let golden_rec = db
        .get_vm(golden)?
        .ok_or_else(|| Error::vm_not_found(golden))?;
    golden_rec.require_snapshot_capable_device()?;
    #[cfg(target_os = "linux")]
    let mut golden_rec = golden_rec;
    for spec in specs {
        check_pinned_ports_keep_network_backend(golden, &golden_rec, spec.pinned_ports)?;
    }
    let child_depth = db
        .fork_lineage_depth(golden)?
        .checked_add(1)
        .ok_or_else(|| Error::agent("fork", "fork lineage depth overflow"))?;
    if child_depth > MAX_FORK_LINEAGE_DEPTH {
        return Err(Error::agent(
            "fork",
            format!(
                "fork lineage would exceed {MAX_FORK_LINEAGE_DEPTH} generations; compact this state into a new root first"
            ),
        ));
    }
    if golden_rec.cuda && specs.iter().any(|spec| spec.clone_forkable) {
        return Err(Error::agent(
            "fork",
            "CUDA fork descendants are not supported yet; create a leaf clone without `forkable`",
        ));
    }
    if let Some(started_by) = source_engine_refusal(&golden_rec) {
        // A caller-fixable refusal: a restart puts the source on this engine.
        return Err(Error::agent_conflict(
            "fork",
            format!(
                "machine '{golden}' was started by a different smolvm engine than this \
                 server can branch from ({started_by}); this engine ({}) branches machines \
                 started by smolvm {BRANCH_SOURCE_FLOOR} up to its own release. Restart it \
                 (stop, then start) to branch it",
                crate::VERSION
            ),
        ));
    }
    let ctl = control_socket_path(golden);
    if !ctl.exists() {
        return Err(Error::agent(
            "fork",
            format!("golden '{golden}' is not running forkable; start it with `machine start --forkable --name {golden}`"),
        ));
    }
    let status = control_socket_cmd(&ctl, "STATUS").map_err(|e| {
        Error::agent(
            "fork",
            format!("golden '{golden}' control socket not responding ({e}); start it with `machine start --forkable --name {golden}`"),
        )
    })?;
    if !status.starts_with("OK") {
        return Err(Error::agent(
            "fork",
            format!("golden '{golden}' is not ready to fork: {status}"),
        ));
    }
    let golden_was_paused = fork_base_already_paused(&status);
    tracing::info!(%golden, phase = "source_ready", elapsed_ms = preparation_started.elapsed().as_millis() as u64, "fork preparation progress");
    let fork_continue = source_policy.continues();
    let userfaultfd_available = kernel_fault_userfaultfd_available();
    let requested_ram_mode = std::env::var("SMOLVM_BRANCH_RAM_MODE").ok();
    let live_ram_mode = fork_continue
        .then(|| select_live_branch_ram_mode(userfaultfd_available, requested_ram_mode.as_deref()))
        .transpose()?;

    let gdir = vm_data_dir(golden);
    // Keep this path short and independent of clone names. libkrun and its
    // control transport encounter platform path ceilings well below PATH_MAX;
    // a long XDG_CACHE_HOME plus `fork-snapshots/<clone>` otherwise makes a
    // valid golden fail restore with EINVAL. The 8-hex component keeps the
    // snapshot path no longer than the already-required `agent.sock` path.
    // Never remove a colliding random directory because a live clone may still
    // be using an older snapshot.
    let snapshot_root = gdir.join("s");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if fork_continue && !golden_was_paused {
        recover_uncommitted_generations(db, golden, &gdir, &snapshot_root)?;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    compact::compact_if_near_limit(&gdir, None)?;
    let reusable = retained.filter(|snapshot| {
        policy_allows_snapshot_reuse(source_policy, golden_was_paused, reuse_live_snapshot)
            && retained_snapshot_is_reusable(
                &golden_rec,
                golden_was_paused,
                &snapshot_root,
                snapshot,
            )
    });
    #[cfg(target_os = "linux")]
    let reusable = match (reusable, live_ram_mode) {
        (Some(snapshot), Some(wanted)) if !golden_was_paused => {
            let retained_mode = if snapshot_guardian_identity(&snapshot.path)?.is_some() {
                LiveBranchRamMode::Paged
            } else {
                LiveBranchRamMode::Shared
            };
            if retained_mode == wanted {
                Some(snapshot)
            } else {
                tracing::debug!(
                    ?wanted,
                    ?retained_mode,
                    "fork: refreshing retained RAM generation for requested sharing policy"
                );
                None
            }
        }
        (snapshot, _) => snapshot,
    };
    if golden_was_paused && reusable.is_none() {
        return Err(Error::agent(
            "fork",
            format!("golden '{golden}' is already paused; a valid retained checkpoint is required"),
        ));
    }
    admit_branch_memory(
        &golden_rec,
        specs.len(),
        reusable.is_none() && live_ram_mode == Some(LiveBranchRamMode::Shared),
        &running_branch_children(recorded.iter().map(|(_, record)| record)),
    )?;
    let (snapshot_dir, snapshot_reused) = if let Some(snapshot) = reusable {
        tracing::info!(
            golden,
            path = %snapshot.path.display(),
            clones = specs.len(),
            "fork: reusing retained golden RAM checkpoint"
        );
        (snapshot.path.clone(), true)
    } else {
        // `s` is held without following a link at it: the golden's VMM owns
        // its directory and could swap `s` for a link to a host directory.
        let pinned_root = pin_machine_subdir(&gdir, "s", true)
            .map_err(|e| Error::agent("create snapshot root", e.to_string()))?;
        let snapshot_dir = (0..128)
            .find_map(|_| {
                let suffix = match host_random_hex(8) {
                    Ok(suffix) => suffix,
                    Err(error) => return Some(Err(std::io::Error::other(error.to_string()))),
                };
                let candidate = snapshot_root.join(&suffix);
                match std::fs::create_dir(pinned_root.join(&suffix)) {
                    Ok(()) => Some(Ok(candidate)),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
                    Err(error) => Some(Err(error)),
                }
            })
            .transpose()
            .map_err(|e| Error::agent("create snapshot dir", e.to_string()))?
            .ok_or_else(|| Error::agent("create snapshot dir", "could not allocate a unique id"))?;
        let uid_owner = golden_rec.vm_uid_owner().unwrap_or(golden);
        let uid_owner_dir = vm_data_dir(uid_owner);
        let vm_ids = crate::process::vm_drop_ids(
            &crate::agent::vm_uid_registry_dir(),
            &gdir,
            None,
            Some(&uid_owner_dir),
        )
        .transpose()
        .map_err(|e| Error::agent("fork: resolve golden uid", e.to_string()))?;
        if let Some((uid, gid)) = vm_ids {
            let generation = snapshot_dir
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| Error::agent("create snapshot dir", "generation id is not UTF-8"))?;
            #[cfg(target_os = "linux")]
            prepare_isolated_snapshot_permissions(&pinned_root, generation)
                .map_err(|e| Error::agent("fork: prepare snapshot permissions", e.to_string()))?;
            // through the held index, so the walk starts in the real generation
            crate::process::chown_tree(&pinned_root.join(generation), uid, gid)
                .map_err(|e| Error::agent("fork: chown snapshot dir", e.to_string()))?;
        }
        drop(pinned_root);

        if let Err(error) = sync_fork_source(golden) {
            let _ = remove_snapshot_tree(&snapshot_dir);
            return Err(error);
        }
        tracing::info!(%golden, phase = "guest_synced", elapsed_ms = preparation_started.elapsed().as_millis() as u64, "fork preparation progress");

        let forkpoint_armed = match arm_forkpoint_for_capture(golden) {
            Ok(armed) => armed,
            Err(error) => {
                // An acknowledgement timeout may still have left the helper in
                // its capture loop. Best-effort parking keeps a failed capture
                // from turning into a permanent host-CPU leak.
                let _ = park_forkpoint_after_capture(golden);
                let _ = remove_snapshot_tree(&snapshot_dir);
                return Err(error);
            }
        };

        if fork_continue {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if let Err(error) = prepare_running_disk_generation(&gdir, &snapshot_dir, vm_ids) {
                if forkpoint_armed {
                    let _ = park_forkpoint_after_capture(golden);
                }
                let _ = remove_snapshot_tree(&snapshot_dir);
                return Err(error);
            }
        }

        tracing::info!(%golden, phase = "disk_generation_ready", elapsed_ms = preparation_started.elapsed().as_millis() as u64, "fork preparation progress");
        #[cfg(target_os = "linux")]
        let mut lineage_memory_reservation = if fork_continue {
            let reservation =
                gc_unreferenced_fork_generations(db, golden, &snapshot_root, retained)
                    .and_then(|()| {
                        referenced_fork_generation_count(db, golden, &snapshot_root, retained)
                    })
                    .and_then(|generations| {
                        ForkLineageMemoryReservation::reserve(
                            golden,
                            &golden_rec,
                            &snapshot_dir,
                            generations,
                        )
                    });
            match reservation {
                Ok(reservation) => Some(reservation),
                Err(error) => {
                    if forkpoint_armed {
                        let _ = park_forkpoint_after_capture(golden);
                    }
                    let _ = remove_snapshot_tree(&snapshot_dir);
                    return Err(error);
                }
            }
        } else {
            None
        };

        let t_snap = std::time::Instant::now();
        tracing::info!(%golden, phase = "memory_reserved", elapsed_ms = preparation_started.elapsed().as_millis() as u64, "fork preparation progress");
        // Active children map one shared immutable generation so CPU- and
        // I/O-heavy work never serializes behind page-by-page delivery.
        // Held pool slots use the same shared generation because they may run a
        // dense workload as soon as they are leased. The environment override
        // remains an operator and debugging escape hatch.
        let fork_verb = if fork_continue {
            match live_ram_mode.expect("fork-continue mode selected before capture") {
                LiveBranchRamMode::Shared => "FORK_CONTINUE",
                LiveBranchRamMode::Paged => "FORK_CONTINUE_PAGED",
            }
        } else {
            "FORK"
        };
        // A source that goes on running has its volumes copied before the
        // capture, at the instant the capture will be of: it is paused here
        // with its devices drained, its volumes are snapshotted, and the fork
        // that follows captures that same paused machine and starts it again.
        #[cfg(unix)]
        let volumes_held = fork_continue && crate::mighty_volume::on_volumes(&gdir);
        #[cfg(not(unix))]
        let volumes_held = false;
        #[cfg(unix)]
        if volumes_held {
            let held = control_socket_cmd(&ctl, "PAUSE_QUIESCED").and_then(|reply| {
                if reply.starts_with("OK") {
                    Ok(())
                } else if reply.trim() == "ERR EINVAL unknown command" {
                    Err(Error::agent_conflict(
                        "branching",
                        format!(
                            "machine '{golden}' mounts volumes and runs on a runtime that cannot hold it still for their copy; branch it with its source frozen (--freeze-source), or restart it under this smolvm"
                        ),
                    ))
                } else {
                    Err(Error::agent("fork", explain_fork_reply(golden, &reply)))
                }
            });
            let copied = held.and_then(|()| {
                crate::mighty_volume::snapshot_for_branches(&gdir).inspect_err(|_| {
                    let _ = control_socket_cmd(&ctl, "RESUME");
                })
            });
            if let Err(error) = copied {
                if forkpoint_armed {
                    let _ = park_forkpoint_after_capture(golden);
                }
                return Err(rollback_new_snapshot(
                    db,
                    golden,
                    &snapshot_dir,
                    false,
                    error,
                ));
            }
        }
        let reply = control_socket_cmd_with_timeout(
            &ctl,
            &format!("{fork_verb} {}", snapshot_dir.display()),
            fork_capture_timeout(golden_rec.mem),
        );
        // A fork that did not happen leaves the source as this left it.
        if volumes_held && !reply.as_ref().is_ok_and(|reply| reply.starts_with("OK")) {
            let _ = control_socket_cmd(&ctl, "RESUME");
        }
        if fork_continue && forkpoint_armed {
            if let Err(error) = park_forkpoint_after_capture(golden) {
                tracing::warn!(%golden, %error, "continued source did not park after capture");
            }
        }
        #[cfg(target_os = "linux")]
        if fork_continue && fork_continue_snapshot(&snapshot_dir) {
            if let Some(reservation) = lineage_memory_reservation.as_mut() {
                reservation.mark_source_rebased();
            }
            let pid_start_time = golden_rec.pid_start_time;
            let persisted = db
                .update_vm(golden, |record| {
                    record.fork_lineage_pid_start_time = pid_start_time;
                })
                .map_err(|error| Error::agent("persist fork RAM lineage", error.to_string()))
                .and_then(|record| record.ok_or_else(|| Error::vm_not_found(golden)));
            if let Err(error) = persisted {
                return Err(rollback_new_snapshot(
                    db,
                    golden,
                    &snapshot_dir,
                    false,
                    error,
                ));
            }
            golden_rec.fork_lineage_pid_start_time = pid_start_time;
        }
        let reply = match reply {
            Ok(reply) if reply.starts_with("OK") => reply,
            Ok(reply) => {
                return Err(rollback_new_snapshot(
                    db,
                    golden,
                    &snapshot_dir,
                    false,
                    Error::agent("fork", explain_fork_reply(golden, &reply)),
                ));
            }
            Err(error) => {
                return Err(rollback_new_snapshot(
                    db,
                    golden,
                    &snapshot_dir,
                    false,
                    error,
                ));
            }
        };
        tracing::info!(
            elapsed_ms = t_snap.elapsed().as_millis() as u64,
            clones = specs.len(),
            response = %reply,
            "fork: golden RAM checkpoint written"
        );
        // A source frozen by this capture writes nothing more: its volumes
        // are snapshotted now, as its branches' memory knows them. (One that
        // goes on running had them snapshotted before the capture, above.)
        // Every branch of this capture is given a clone of that snapshot.
        #[cfg(unix)]
        if !volumes_held {
            if let Err(error) = crate::mighty_volume::snapshot_for_branches(&gdir) {
                return Err(rollback_new_snapshot(
                    db,
                    golden,
                    &snapshot_dir,
                    false,
                    error,
                ));
            }
        }
        // The generation this branch made is immutable now that the source
        // runs on its new overlay. A chain still past the limit (nothing below
        // the old active disk could be folded) is flattened through it before
        // any clone opens it. A failure leaves a deep but valid chain.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if fork_continue_snapshot(&snapshot_dir) {
            if let Err(error) =
                compact::compact_if_deeper_than(&gdir, vm_ids, MAX_FORK_DISK_CHAIN_DEPTH)
            {
                tracing::warn!(%golden, %error, "could not flatten a deep disk chain after branching");
            }
        }
        // Clones restore the golden's guest, so they need the packed-layer DAX
        // window it booted with. Without a record they use the legacy window.
        if let Some(window) =
            golden_rec
                .pid
                .zip(golden_rec.pid_start_time)
                .and_then(|(pid, start)| {
                    super::virtiofs::running_window(
                        &crate::agent::vm_data_dir(golden),
                        pid as u32,
                        start,
                    )
                })
        {
            // The generation is the VMM's by now, and so is the machine
            // directory above its index: it is entered from there without
            // following a link, as everything else in it is.
            let recorded = match snapshot_parts(&snapshot_dir) {
                Some((machine, root, id)) => crate::nofollow::pin_dir(machine, &[root, id], false),
                None => crate::nofollow::pin_dir(&snapshot_dir, &[], false),
            }
            .and_then(|held| super::virtiofs::record_snapshot_window(&held, window));
            if let Err(error) = recorded {
                tracing::warn!(%golden, %error, "could not record the snapshot DAX window; clones use the legacy window");
            }
        }
        (snapshot_dir, false)
    };

    let retained_snapshot =
        golden_rec
            .pid
            .zip(golden_rec.pid_start_time)
            .map(|(golden_pid, golden_pid_start_time)| RetainedForkSnapshot {
                path: snapshot_dir.clone(),
                golden_pid,
                golden_pid_start_time,
            });
    if persist_snapshot && !snapshot_reused {
        let persisted = retained_snapshot
            .as_ref()
            .ok_or_else(|| {
                Error::agent(
                    "fork",
                    format!("golden '{golden}' process identity is unavailable"),
                )
            })
            .and_then(|snapshot| {
                db.set_retained_fork_snapshot(golden, snapshot)
                    .map_err(|error| {
                        Error::agent("persist retained fork checkpoint", error.to_string())
                    })
            });
        if let Err(error) = persisted {
            return Err(rollback_new_snapshot(
                db,
                golden,
                &snapshot_dir,
                false,
                error,
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        gc_unreferenced_fork_generations(db, golden, &snapshot_root, retained_snapshot.as_ref())?;
        #[cfg(target_os = "linux")]
        if let Err(error) = reconcile_fork_lineage_memory_limit(
            db,
            golden,
            &golden_rec,
            &snapshot_root,
            retained_snapshot.as_ref(),
        ) {
            // The reservation already raised the cap before capture. Failing to
            // shrink a stale allowance must not roll back a valid live branch.
            tracing::warn!(%golden, %error, "could not shrink live-branch lineage cgroup after GC");
        }
    }

    let preparation_error = |error: Error| {
        if snapshot_reused || golden_was_paused {
            return error;
        }
        let state = if fork_continue_snapshot(&snapshot_dir) {
            "continues running"
        } else {
            "remains frozen"
        };
        Error::agent("fork", format!(
            "{error}; source '{golden}' {state} at its retained checkpoint so the fork can be retried safely"
        ))
    };
    #[cfg(unix)]
    let targets: Vec<_> = specs
        .iter()
        .map(|spec| {
            Ok(crate::mighty_volume::CloneTarget {
                vm_dir: vm_data_dir(spec.clone),
                machine: spec.clone,
                names: crate::mighty_volume::branch_volume_names(&gdir, spec.volume_names)?,
            })
        })
        .collect::<Result<_>>()
        .map_err(preparation_error)?;
    #[cfg(unix)]
    let cloned_volumes =
        crate::mighty_volume::clone_for_branches(&gdir, &targets).map_err(preparation_error)?;
    let mut prepared = Vec::with_capacity(specs.len());
    // Keep the reservations here as well as in each returned clone: a failed
    // preparation drops its own guard before removing partial files/records.
    for (spec, startup_lock) in specs.iter().zip(startup_locks.iter().cloned()) {
        match prepare_clone_from_snapshot(
            db,
            golden,
            &golden_rec,
            &gdir,
            &snapshot_dir,
            spec,
            &mut reserved_ports,
            startup_lock,
        ) {
            Ok(clone) => prepared.push(clone),
            Err(error) => {
                for clone in &prepared {
                    let _ = db.remove_vm(&clone.clone_record.name);
                    let _ = std::fs::remove_dir_all(vm_data_dir(&clone.clone_record.name));
                }
                #[cfg(unix)]
                if cloned_volumes {
                    // Includes targets whose local preparation never started.
                    for target in &targets {
                        crate::mighty_volume::delete_cloned(&target.vm_dir);
                        crate::mighty_volume::forget(&target.vm_dir);
                    }
                }
                return Err(preparation_error(error));
            }
        }
    }
    Ok(PreparedForkBatch {
        forks: prepared,
        retained_snapshot,
    })
}

/// Restore an initially-running golden after a failed clone finalization and
/// discard the checkpoint that produced that clone. Callers must ensure no
/// successfully booted clone depends on `snapshot_dir` before invoking this.
pub(crate) fn rollback_retained_fork_snapshot(
    db: &SmolvmDb,
    golden: &str,
    snapshot_dir: &Path,
    persisted: bool,
) -> Result<()> {
    let dependent_clones = db.dependent_clones(golden)?;
    if !dependent_clones.is_empty() {
        return Err(Error::agent(
            "fork rollback",
            format!(
                "refusing to resume golden '{golden}': {} live clone(s) still depend on its checkpoint ({})",
                dependent_clones.len(),
                dependent_clones.join(", ")
            ),
        ));
    }

    let mut rollback_errors = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let source_continues = fork_continue_snapshot(snapshot_dir);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let source_continues = false;
    if source_continues {
        let status = control_socket_cmd(&control_socket_path(golden), "STATUS").map_err(|error| {
            Error::agent(
                "fork rollback",
                format!(
                    "could not prove continuing source state ({error}); preserved checkpoint {} for recovery",
                    snapshot_dir.display()
                ),
            )
        })?;
        if status.trim() != "OK running" {
            return Err(Error::agent(
                "fork rollback",
                format!(
                    "source '{golden}' is not proven running ({status}); preserved checkpoint {} for recovery",
                    snapshot_dir.display()
                ),
            ));
        }
        if !snapshot_has(snapshot_dir, "source-continues-v1") {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            rollback_uncommitted_disk_generation(&vm_data_dir(golden), snapshot_dir)?;
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            unreachable!("this platform cannot carry fork-continue disk metadata");
        }
    } else if let Err(resume_error) = resume_golden(golden, snapshot_dir) {
        return Err(Error::agent(
            "fork rollback",
            format!(
                "golden rollback failed: {resume_error}; preserved checkpoint {} for recovery",
                snapshot_dir.display()
            ),
        ));
    }
    if persisted {
        if let Err(remove_error) = db.remove_retained_fork_snapshot(golden) {
            tracing::warn!(%golden, %remove_error, "failed to remove rolled-back retained fork checkpoint");
            rollback_errors.push(format!(
                "retained-checkpoint cleanup failed: {remove_error}"
            ));
        }
    }
    if let Err(stop_error) = stop_snapshot_guardian(snapshot_dir) {
        tracing::warn!(path = %snapshot_dir.display(), %stop_error, "failed to stop rolled-back RAM guardian");
        rollback_errors.push(format!("RAM guardian cleanup failed: {stop_error}"));
    } else if let Err(remove_error) = remove_snapshot_tree(snapshot_dir) {
        tracing::warn!(path = %snapshot_dir.display(), %remove_error, "failed to remove rolled-back fork snapshot");
        if remove_error.kind() != std::io::ErrorKind::NotFound {
            rollback_errors.push(format!("snapshot cleanup failed: {remove_error}"));
        }
    }
    if rollback_errors.is_empty() {
        Ok(())
    } else {
        Err(Error::agent("fork rollback", rollback_errors.join("; ")))
    }
}

fn rollback_new_snapshot(
    db: &SmolvmDb,
    golden: &str,
    snapshot_dir: &Path,
    persisted: bool,
    error: Error,
) -> Error {
    match rollback_retained_fork_snapshot(db, golden, snapshot_dir, persisted) {
        Ok(()) => error,
        Err(rollback_error) => Error::agent("fork", format!("{error}; {rollback_error}")),
    }
}

fn reusable_snapshot_path(snapshot_root: &Path, snapshot: &Path) -> bool {
    snapshot.parent() == Some(snapshot_root)
        && snapshot
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.len() == 8 && name.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or(false)
        && snapshot
            .symlink_metadata()
            .map(|metadata| metadata.file_type().is_dir())
            .unwrap_or(false)
}

fn retained_snapshot_is_reusable(
    golden: &VmRecord,
    golden_was_paused: bool,
    snapshot_root: &Path,
    snapshot: &RetainedForkSnapshot,
) -> bool {
    (golden_was_paused || retained_snapshot_source_continues(snapshot))
        && retained_snapshot_matches_golden(golden, snapshot_root, snapshot)
}

/// Return whether a retained checkpoint belongs to the exact live golden
/// process recorded in the registry and still occupies an owned snapshot path.
/// State probing uses this to recognize a deliberately paused fork base even
/// between pool fills, when it temporarily has no dependent clone rows.
pub(crate) fn retained_snapshot_matches_golden(
    golden: &VmRecord,
    snapshot_root: &Path,
    snapshot: &RetainedForkSnapshot,
) -> bool {
    golden.pid == Some(snapshot.golden_pid)
        && golden.pid_start_time == Some(snapshot.golden_pid_start_time)
        && reusable_snapshot_path(snapshot_root, &snapshot.path)
}

#[allow(clippy::too_many_arguments)]
fn prepare_clone_from_snapshot(
    db: &SmolvmDb,
    golden: &str,
    golden_rec: &VmRecord,
    golden_dir: &Path,
    snapshot_dir: &Path,
    spec: &ForkSpec<'_>,
    reserved_ports: &mut ReservedPorts,
    startup_lock: std::sync::Arc<ForkSourceLock>,
) -> Result<PreparedFork> {
    let clone = spec.clone;
    let clone_dir = vm_data_dir(clone);
    let result = (|| {
        if clone_dir.exists() {
            std::fs::remove_dir_all(&clone_dir)
                .map_err(|e| Error::agent("clear orphan clone dir", e.to_string()))?;
        }
        std::fs::create_dir_all(&clone_dir)
            .map_err(|e| Error::agent("create clone dir", e.to_string()))?;

        let golden_layers = crate::agent::machine_layers_cache_dir(golden);
        #[cfg(target_os = "linux")]
        {
            use crate::artifact_cache::LeaseUse;
            let clone_layers = crate::agent::machine_layers_cache_dir(clone);
            // The source may have been up since before this engine: its lease
            // is taken back first. One made from a checkpoint names no pack,
            // so nothing of its clone's is mounted from the lease.
            let lease_use = match golden_rec.source_smolmachine.as_deref() {
                Some(sidecar) => {
                    super::reclaim_shared_pack_pointer(&golden_layers, Path::new(sidecar));
                    LeaseUse::Mount
                }
                None => LeaseUse::Retain,
            };
            let copied_shared_lease = crate::artifact_cache::copy_shared_pack_lease(
                &golden_layers,
                &clone_layers,
                lease_use,
            )
            .map_err(|e| Error::agent("copy shared pack lease", e.to_string()))?;
            if copied_shared_lease.is_none() && smolvm_pack::extract::is_extracted(&golden_layers) {
                std::os::unix::fs::symlink(&golden_layers, &clone_layers)
                    .map_err(|e| Error::agent("link clone pack dir", e.to_string()))?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        if smolvm_pack::extract::is_extracted(&golden_layers) {
            #[cfg(unix)]
            {
                let clone_layers = crate::agent::machine_layers_cache_dir(clone);
                std::os::unix::fs::symlink(&golden_layers, &clone_layers)
                    .map_err(|e| Error::agent("link clone pack dir", e.to_string()))?;
            }
        }

        let mut clone_rec = golden_rec.clone();
        clone_rec.name = clone.to_string();
        // The record exists before its restored VMM does. Never inherit the
        // source's Running/Unreachable state: start must treat this as a clean
        // launch, and only persist Running after the clone answers its agent
        // readiness probe.
        clone_rec.state = crate::config::RecordState::Created;
        clone_rec.pid = None;
        clone_rec.pid_start_time = None;
        // The clone is a new machine: report when it was created, not when its
        // source was, so age-based cleanup never mistakes it for an old one.
        clone_rec.created_at = crate::util::current_timestamp();
        if !spec.fork_env.is_empty() {
            clone_rec
                .env
                .retain(|(k, _)| !spec.fork_env.iter().any(|(fk, _)| fk == k));
            clone_rec.env.extend(spec.fork_env.iter().cloned());
        }
        for (key, secret) in spec.fork_secrets {
            clone_rec.secret_refs.insert(key.clone(), secret.clone());
        }
        apply_clone_labels(&mut clone_rec.labels, spec.labels);

        // Ports the source's run picked for itself stay with that run.
        clone_rec.allocated_ports.clear();
        let mut port_remaps = Vec::new();
        if !spec.pinned_ports.is_empty() {
            clone_rec.ports = spec.pinned_ports.to_vec();
            for (host, guest) in &clone_rec.ports {
                port_remaps.push((*host, *guest, *host));
            }
        } else if !clone_rec.ports.is_empty() {
            let mut remapped = Vec::with_capacity(clone_rec.ports.len());
            for (golden_host, guest) in &clone_rec.ports {
                match alloc_free_host_port_excluding(&mut reserved_ports.tcp) {
                    Some(host) => {
                        port_remaps.push((*golden_host, *guest, host));
                        remapped.push((host, *guest));
                    }
                    None => tracing::warn!(
                        guest,
                        "could not allocate a host port for fork clone; dropping forward"
                    ),
                }
            }
            clone_rec.ports = remapped;
        }
        // The source keeps its UDP host ports, so a child always gets fresh ones
        // (branch pins name TCP ports only).
        let mut udp_port_remaps = Vec::new();
        if !clone_rec.udp_ports.is_empty() {
            let mut remapped = Vec::with_capacity(clone_rec.udp_ports.len());
            for (golden_host, guest) in &clone_rec.udp_ports {
                match alloc_free_udp_host_port_excluding(&mut reserved_ports.udp) {
                    Some(host) => {
                        udp_port_remaps.push((*golden_host, *guest, host));
                        remapped.push((host, *guest));
                    }
                    None => tracing::warn!(
                        guest,
                        "could not allocate a host UDP port for fork clone; dropping forward"
                    ),
                }
            }
            clone_rec.udp_ports = remapped;
        }
        clone_rec.fork_overlay_owner = Some(
            golden_rec
                .fork_overlay_owner
                .as_deref()
                .or(golden_rec.golden.as_deref())
                .unwrap_or(golden)
                .to_string(),
        );
        clone_rec.golden = Some(golden.to_string());
        detach_staged_mounts(&mut clone_rec, golden, golden_rec);
        clone_rec.fork_generation = snapshot_generation_id(snapshot_dir).map(str::to_string);
        clone_rec.fork_lineage_pid_start_time = None;
        // Forkability is explicit per clone. Either way the clone is a
        // copy-on-write view of its source's generation; a forkable clone
        // additionally gets a control socket, and branching it later captures
        // only the pages it has written since.
        clone_rec.forkable = spec.clone_forkable;
        clone_rec.forkpoint_held = spec.hold;
        clone_rec.fork_env = spec.fork_env.to_vec();
        clone_rec = db.insert_vm_for_launch(clone, &clone_rec)?;

        let t_disk = std::time::Instant::now();
        clone_fork_disks(golden_dir, snapshot_dir, &clone_dir)?;
        tracing::info!(
            clone,
            elapsed_ms = t_disk.elapsed().as_millis() as u64,
            "fork: clone disk overlays created"
        );
        Ok(PreparedFork {
            startup_lock,
            snapshot_dir: snapshot_dir.to_path_buf(),
            clone_record: clone_rec,
            port_remaps,
            udp_port_remaps,
            source_continues: fork_continue_snapshot(snapshot_dir),
        })
    })();

    if result.is_err() {
        let _ = db.remove_vm(clone);
        let _ = std::fs::remove_dir_all(&clone_dir);
    }
    result
}

/// Undo a prepared branch that never came up: its volumes, its record and its
/// directory. Its VM must already be stopped. The volumes were cloned for it
/// and may be attached, and what names them is kept outside its directory, so
/// removing only the record and directory leaves them attached for good and
/// their names taken from the next branch called the same.
pub fn discard_clone(db: &SmolvmDb, clone: &str) {
    let dir = vm_data_dir(clone);
    #[cfg(unix)]
    crate::mighty_volume::discard_branch(&dir);
    let _ = db.remove_vm(clone);
    let _ = std::fs::remove_dir_all(dir);
}

/// Give the clone its own disks. The source's block workers were quiesced and
/// flushed at the checkpoint boundary, so the generation is a consistent
/// backing even when the source has resumed. On Linux and Windows each
/// disk is a qcow2 copy-on-write overlay over the golden's — filesystem
/// independent, so the overlay starts near-empty and the fork is O(metadata)
/// regardless of how much data the golden holds. Windows keeps the source
/// frozen; macOS clonefiles the disks (APFS CoW). Either way the `.formatted`
/// marker is copied so the clone never reformats and wipes the inherited
/// filesystem.
fn clone_fork_disks(gdir: &Path, snapshot_dir: &Path, clone_dir: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    let _ = snapshot_dir;
    // The clone's disks are backed by the source's, so a lazily restored
    // source must hold every chunk first.
    #[cfg(unix)]
    crate::lazy_disk::settle(gdir)?;
    // The golden's actual disks that exist, resolved by file presence (`.qcow2`
    // if the golden is itself a clone, else `.raw`) — the same single source of
    // truth the agent manager uses. Each entry pairs the canonical `.raw`
    // filename (for naming the clone's disk) with the golden's real backing file
    // and its format.
    let fallback_disks = || -> Vec<ForkDisk> {
        FORK_DISK_ROLES
            .into_iter()
            .map(|(_, raw)| raw)
            .map(|raw| {
                let (src, fmt) = resolve_disk_image(gdir, raw);
                (raw, src, fmt)
            })
            .filter(|(_, src, _)| src.exists())
            .collect()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let (disks, _gc_guards) = match read_generation_fork_disks(gdir, snapshot_dir)? {
        Some(disks) => (disks, Vec::new()),
        // A frozen source's active disks are the clone's base. Nothing may
        // replace them while branches read them, so a base whose chain has
        // grown deep is swapped for a short one before the clone stacks on it.
        None => {
            let mut guards = Vec::new();
            let mut disks = fallback_disks();
            for (raw, src, format) in &mut disks {
                if *format != crate::data::disk::DiskFormat::Qcow2 {
                    continue;
                }
                let Some((id, _)) = FORK_DISK_ROLES.iter().find(|(_, role)| role == raw) else {
                    continue;
                };
                let (base, guard) = compact::shallow_clone_base(gdir, id, src)?;
                *src = base;
                guards.extend(guard);
            }
            (disks, guards)
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let disks = fallback_disks();

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        // Each clone disk is a qcow2 CoW overlay over the golden's disk. Build
        // all overlay specs first so libkrun is loaded once for the batch
        // (absolute backing path: it's written verbatim into the overlay
        // header), then copy the `.formatted` markers so the clone never
        // reformats and wipes the inherited filesystem.
        let mut specs = Vec::with_capacity(disks.len());
        // The golden's VMM owns the files these name: each base becomes the
        // clone's recorded backing only once admitted as the golden's own
        // disk (no link, a chain root attached), by the real path checked.
        let owner = crate::disk_grants::machine_owner(gdir);
        for (raw, src, fmt) in &disks {
            refuse_linked_disk(src)?;
            let admitted = match fmt {
                crate::data::disk::DiskFormat::Raw => {
                    crate::disk_grants::admit_raw(src, owner, "branch")?
                }
                crate::data::disk::DiskFormat::Qcow2 => {
                    crate::disk_grants::admit_chain(src, owner, "branch")?
                }
            };
            let base = src
                .canonicalize()
                .map_err(|e| Error::agent("clone disk", format!("{}: {e}", src.display())))?;
            admitted.check_path(&base)?;
            let overlay = clone_dir.join(Path::new(raw).with_extension("qcow2"));
            specs.push((overlay, base, *fmt));
        }
        crate::agent::create_disk_overlays(&specs)?;
        for (raw, _, _) in &disks {
            // Marker basename is the disk stem + ".formatted" (same for the
            // golden's `.raw`/`.qcow2` and the clone's `.qcow2`).
            let marker = Path::new(raw).with_extension("formatted");
            copy_formatted_marker(&gdir.join(&marker), &clone_dir.join(&marker));
        }
    }
    #[cfg(target_os = "macos")]
    {
        // macOS uses clonefile (APFS CoW) over the immutable generation disk,
        // keeping its source format while the running VM writes a new overlay.
        for (raw, src, format) in &disks {
            let dst = match format {
                crate::data::disk::DiskFormat::Raw => clone_dir.join(raw),
                crate::data::disk::DiskFormat::Qcow2 => {
                    clone_dir.join(Path::new(raw).with_extension("qcow2"))
                }
            };
            // A restored checkpoint's disk names its lower layer relative to
            // its own directory, so a copy in the clone's directory could not
            // open it. Layer the clone over it with an absolute path instead.
            let relative_backing = matches!(format, crate::data::disk::DiskFormat::Qcow2)
                && qcow2_backing_name(src)?.is_some_and(|backing| backing.is_relative());
            if relative_backing {
                let base = src
                    .canonicalize()
                    .map_err(|e| Error::agent("clone disk", format!("{}: {e}", src.display())))?;
                crate::agent::create_disk_overlays(&[(
                    dst,
                    base,
                    crate::data::disk::DiskFormat::Qcow2,
                )])?;
            } else {
                crate::disk_utils::clone_or_copy_file(src, &dst)
                    .map_err(|e| Error::agent("clone disk", format!("{}: {e}", src.display())))?;
            }
            let marker = Path::new(raw).with_extension("formatted");
            copy_formatted_marker(&gdir.join(&marker), &clone_dir.join(&marker));
        }
    }
    Ok(())
}

/// Number of times we try to confirm a clone's identity rejuvenation before
/// giving up and failing the fork. `connect_with_retry` already rides out the
/// agent's boot; these extra attempts cover a momentarily-busy agent whose
/// `vm_exec` errors or exits non-zero transiently.
const REJUVENATE_ATTEMPTS: usize = 3;

/// The marker a failed re-mint leaves when the machine's own disk has no room.
const REJUVENATE_DISK_FULL: &str = "disk-full";

/// What a branch or restore of a machine with a full disk is told. The control
/// plane recognises it by its first words.
const MACHINE_DISK_FULL: &str = "the machine's disk is full, so its copy could not be given an \
     identity of its own; free some space in the machine and try again";

/// Shell that names a full disk as the reason a re-mint failed. A shell builtin
/// whose write fails exits 1 and says nothing, so on failure this writes one
/// block where the identity files live and leaves [`REJUVENATE_DISK_FULL`] when
/// the disk refuses it. The script's exit status is kept.
fn rejuvenation_full_disk_trap(root: &str) -> String {
    format!(
        "trap 'S=$?; if [ \"$S\" -ne 0 ]; then \
             W=$(dd if=/dev/zero of={root}/etc/.smolvm-space bs=4096 count=1 2>&1) || true; \
             rm -f {root}/etc/.smolvm-space; \
             case \"$W\" in *\"No space left\"*) echo rejuvenate-stage={REJUVENATE_DISK_FULL} >&2 ;; esac; \
         fi; exit \"$S\"' EXIT; "
    )
}

/// Why one re-mint attempt failed.
#[derive(Debug, PartialEq, Eq)]
enum RejuvenateError {
    /// The machine's own disk is full, which another attempt does not change.
    DiskFull,
    Failed(String),
}

impl std::fmt::Display for RejuvenateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DiskFull => f.write_str(MACHINE_DISK_FULL),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// The failure behind a re-mint that exited `code`, from what it reported.
fn rejuvenation_exit_error(code: i32, stderr: &[u8]) -> RejuvenateError {
    if stage_reported(stderr, REJUVENATE_DISK_FULL) {
        return RejuvenateError::DiskFull;
    }
    RejuvenateError::Failed(format!(
        "re-mint script exited {code}: {}",
        String::from_utf8_lossy(stderr).trim()
    ))
}

/// How long one re-mint may run. The agent enforces it: a VM exec runs in its
/// own session and the whole group is killed at the deadline.
///
/// The script itself takes well under a second, but it writes files and
/// generates SSH host keys, so on a worker whose disk is saturated (a burst of
/// restores and captures) it can take tens of seconds. Killing it there turns a
/// slow restore into a failed one, and on guests whose init cannot page its
/// code back in, the reaped children reboot the VM. So the limit only catches
/// a guest that is truly stuck.
const REJUVENATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// The re-mint runs as a plain shell, with nothing that outlives it.
///
/// It must never leave an orphan behind. An orphan is reparented to the
/// guest's PID 1, libkrun's `init.krun`, and reaping it wakes init for the
/// first time since boot. init's code is mapped from a one-shot virtio-fs
/// entry that is gone once it has been exec'd (and, after a restore, is served
/// by a different libkrun build), so in a guest whose memory pressure evicted
/// those pages the wake-up faults with SIGBUS, init dies and the guest
/// reboots. Wrapping the script in busybox `timeout` did exactly that: its
/// watcher is a daemonized grandchild that outlives the script, so every
/// branch and restore of such a guest rebooted a second after it resumed.
fn rejuvenation_command(script: String) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), script]
}

/// Mount the cache a restore put under a cache slot. The guest learns its slot
/// from `SMOLVM_CACHE_DISK` in PID 1's boot environment, preserved in the
/// restored RAM, so the host passes nothing. Does nothing for a machine with no
/// slot or one already mounted, so it is safe on every restore.
///
/// The guest's boot partition scan may have cached blocks of the empty slot,
/// so that device's buffers are flushed before the filesystem is read; the
/// rest of the page cache is kept. The cache is mounted at
/// the slot's staging path and guest path, then into the mount namespace of
/// every container that was running when the checkpoint was taken, through
/// the agent's own namespace helper so no tool from the image is needed.
pub const CACHE_SLOT_MOUNT_SCRIPT: &str = r#"set -e
spec=$(tr '\0' '\n' < /proc/1/environ | sed -n 's/^SMOLVM_CACHE_DISK=//p')
case "$spec" in *:slot) ;; *) exit 0 ;; esac
spec=${spec%:slot}
dev=${spec%%:*}
staging=/run/smolvm/virtiofs/smolvm_cache
if grep -q " $staging ext4 " /proc/mounts; then exit 0; fi
# Block majors are allocated at boot, so read the device's own numbers.
majmin=$(cat "/sys/class/block/${dev#/dev/}/dev")
major=${majmin%:*}
minor=${majmin#*:}
if [ ! -b "$dev" ]; then mknod "$dev" b "$major" "$minor"; fi
# Drop only this device's cached blocks: the rest of the page cache is the
# warm state the checkpoint was restored for.
blockdev --flushbufs "$dev"
magic=$(dd if="$dev" bs=1 skip=1080 count=2 2>/dev/null | od -An -tx1 | tr -d ' \n')
if [ "$magic" != "53ef" ]; then
  mkfs.ext4 -F -q -O ^has_journal -L smolvm-cache "$dev"
fi
mount -t ext4 -o noatime,nosuid,nodev "$dev" "$staging"
path=${spec#*:}
mount --bind "$staging" "$path"
/usr/local/bin/smolvm-agent ns-file mount-cache-all "$path" "$major" "$minor"
"#;

/// Run [`CACHE_SLOT_MOUNT_SCRIPT`] in a restored machine.
pub fn mount_cache_slot(name: &str) -> Result<()> {
    let sock = vm_data_dir(name).join("agent.sock");
    let mut client = AgentClient::connect_with_retry(&sock)
        .map_err(|e| Error::agent("mount cache slot", format!("agent connect: {e}")))?;
    match client.vm_exec(
        rejuvenation_command(CACHE_SLOT_MOUNT_SCRIPT.to_string()),
        vec![],
        None,
        Some(REJUVENATE_TIMEOUT),
        None,
    ) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, stdout, stderr)) => Err(Error::agent(
            "mount cache slot",
            format!(
                "exited {code}: {} {}",
                String::from_utf8_lossy(&stdout).trim(),
                String::from_utf8_lossy(&stderr).trim()
            ),
        )),
        Err(e) => Err(Error::agent("mount cache slot", e.to_string())),
    }
}

// Called from the restore identity reset, before the restored marker is
// published. The inherited container may keep running without another overlay
// preparation, so the clone hostname must be mapped here as well.
fn rejuvenation_hosts_script(root: &str, clone: &str) -> String {
    format!(
        "HOSTS='{root}/etc/hosts'; \
         if [ -f \"$HOSTS\" ]; then \
             if ! /usr/bin/awk -v host='{clone}' \
                 '$1 !~ /^#/ {{ for (i=2; i<=NF; i++) {{ if ($i ~ /^#/) break; if ($i == host) found=1 }} }} END {{ exit !found }}' \
                 \"$HOSTS\"; then \
                 printf '\\n127.0.1.1\\t%s\\n' '{clone}' >> \"$HOSTS\" \
                     || echo 'rejuvenate-stage=hosts-failed' >&2; \
             fi; \
         else \
             printf '127.0.0.1\\tlocalhost\\n::1\\tlocalhost\\n127.0.1.1\\t%s\\n' '{clone}' > \"$HOSTS\" \
                 || echo 'rejuvenate-stage=hosts-failed' >&2; \
         fi"
    )
}

/// Reseed the clone's kernel random generator from `seed`. `agent` is the guest's
/// agent binary, the one program there that can issue the ioctls.
///
/// A source started by an older release boots its clones with that release's
/// agent, which has no reseed mode and would start a second agent. `--version`
/// makes it exit instead, and its answer selects the plain write: the seed is
/// used at the kernel's next timed reseed.
fn rejuvenation_rng_script(agent: &str, seed: &str) -> String {
    format!(
        "RNG=$(printf '%s' '{seed}' | {agent} {mode} --version); \
         if [ \"$RNG\" != '{done}' ]; then \
             echo 'rejuvenate-stage=rng-reseed-unsupported' >&2; \
             printf '%s' '{seed}' > /dev/urandom 2>/dev/null || true; \
         fi",
        mode = smolvm_protocol::forkpoint::RESEED_RNG_ARG,
        done = smolvm_protocol::forkpoint::RESEED_RNG_DONE,
    )
}

/// Build the shell script that re-mints a clone's on-disk identity. Kept as a
/// pure function of `(clone, seed, host_epoch)` so the security-critical
/// contents (fresh machine-id, regenerated SSH host keys, wall-clock re-stamp)
/// are unit-tested without a live VM.
///
/// `clone` is a validated machine name (alphanumeric + dashes) and `seed` is
/// hex, so single-quoting both is injection-safe.
///
/// NOTE: this deliberately does NOT touch `/storage/overlays`. The clone's
/// inherited exec overlay stays under the GOLDEN's id and the restored guest
/// may still hold it mounted (or have a restored workload container running
/// from it) — renaming it on disk poisons that live overlayfs mount (ESTALE
/// in every subsequent container exec). Hosts alias the overlay lookup
/// instead (`crate::workload::persistent_overlay_owner`).
///
/// The script is fail-hard on the *unambiguously per-machine* identity material
/// (`set -e`): if a clone cannot get its own machine-id, SSH host keys or random
/// numbers, the fork must fail rather than vend a clone that impersonates the
/// golden. Steps that are legitimately absent on minimal/library images (no
/// sshd, no dbus, no cloud-init) are guarded so they no-op instead of failing.
///
/// The wall-clock re-stamp is a deliberate fail-*soft* step: a skewed
/// clock breaks apt/TLS validity but is recoverable and is not an isolation
/// breach, so it must not tear the clone down, it only leaves a `clock-failed`
/// stage marker.
fn build_rejuvenation_script(
    clone: &str,
    seed: &str,
    host_epoch: u64,
    record: &VmRecord,
    keep_machine_id: bool,
) -> String {
    // An image machine's identity files live in the workload container's
    // rootfs, NOT the VM rootfs the agent execs in — writing them unprefixed
    // strands them where no workload will ever read them, leaving the clone on
    // the golden's SSH host keys. Reach the container through its overlayfs
    // `merged` mount, exactly as [`write_fork_env`] does and for the same
    // reason: a container exec would recycle the workload the fork just
    // restored. A bare VM (no image) keeps the plain VM-rootfs paths.
    let (root, require_root, runtime_hostname, restored_container) = match record.image {
        Some(_) => {
            let owner = crate::workload::persistent_overlay_owner_with_lineage(
                clone,
                record.golden.as_deref(),
                record.overlay_lineage(),
            );
            let merged = format!("/storage/overlays/persistent-{owner}/merged");
            let container_id = format!("/storage/overlays/persistent-{owner}/main_container_id");
            let require = format!(
                "if [ ! -d {merged} ]; then echo \"missing {merged}; overlays:\" >&2; \
                 ls /storage/overlays >&2; exit 41; fi; "
            );
            // A restored keep-alive container has its own UTS namespace. The
            // plain `hostname` call below updates the VM/agent namespace, but
            // not that inherited namespace, so `hostname(2)` inside the clone
            // otherwise keeps reporting the golden's name. Enter only the
            // live container's UTS namespace and update it in place: no process
            // restart, heap loss, or overlay remount. A missing/stale crun state
            // is harmless because the next exec will rebuild the container; its
            // OCI spec reads the rejuvenated VM hostname (see `container_hostname`).
            let runtime_hostname = format!(
                "if [ -s '{container_id}' ]; then \
                     CID=$(cat '{container_id}'); \
                     PID=$(/usr/bin/crun --root /storage/containers/crun \
                         --cgroup-manager disabled state \"$CID\" 2>/dev/null \
                         | /usr/bin/jq -r '.pid // empty' 2>/dev/null || true); \
                     case \"$PID\" in \
                       ''|*[!0-9]*) ;; \
                       *) if [ -e \"/proc/$PID/ns/uts\" ]; then \
                            /usr/bin/nsenter --uts=\"/proc/$PID/ns/uts\" \
                                /bin/hostname '{clone}'; \
                          fi ;; \
                     esac; \
                 fi; "
            );
            let restored_container = format!(
                "mkdir -p '{state_dir}'; \
                 if [ -s '{container_id}' ]; then \
                     cat '{container_id}' > '{restored_container_path}'; \
                 else \
                     rm -f '{restored_container_path}'; \
                 fi; ",
                restored_container_path = smolvm_protocol::forkpoint::RESTORED_CONTAINER_PATH,
                state_dir = smolvm_protocol::forkpoint::STATE_DIR,
            );
            (merged, require, runtime_hostname, restored_container)
        }
        None => (String::new(), String::new(), String::new(), String::new()),
    };
    // `ssh-keygen -A` writes to a hardcoded /etc/ssh, so regenerating the
    // container's keys means running the container's own binary under chroot.
    // Both tools are probed by absolute path: the agent's exec PATH does not
    // necessarily carry /usr/sbin, and a bare `command -v chroot` that misses
    // aborts the script under `set -e` — after the old keys are already gone.
    //
    // The chroot also needs device nodes: the workload's /dev is a tmpfs mounted
    // inside the container's mount namespace, so from the agent's namespace the
    // merged rootfs has an empty /dev and `ssh-keygen` finds no entropy source.
    // Nodes this creates are removed again; the container's own /dev tmpfs hides
    // them from the workload either way.
    //
    // Availability is checked BEFORE anything is deleted so that an
    // unsatisfiable clone fails the same way on every retry. Otherwise attempt
    // one removes the keys, fails, and attempt two finds no keys to rotate and
    // reports success — laundering the failure the retry loop exists to catch.
    let ssh_block = if root.is_empty() {
        "if ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then \
             KG=''; for k in /usr/bin/ssh-keygen /bin/ssh-keygen /usr/local/bin/ssh-keygen; do \
                 if [ -x \"$k\" ]; then KG=\"$k\"; break; fi; \
             done; \
             if [ -z \"$KG\" ]; then echo 'no ssh-keygen to rotate the host keys' >&2; exit 42; fi; \
             rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; \
             \"$KG\" -A >/dev/null 2>&1 || true; \
             if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then \
                 echo 'host key rotation produced no keys' >&2; exit 42; \
             fi; \
         fi"
            .to_string()
    } else {
        format!(
            "if ls {root}/etc/ssh/ssh_host_*_key >/dev/null 2>&1; then \
                 CH=''; for c in /usr/sbin/chroot /sbin/chroot /usr/bin/chroot; do \
                     if [ -x \"$c\" ]; then CH=\"$c\"; break; fi; \
                 done; \
                 KG=''; for k in /usr/bin/ssh-keygen /bin/ssh-keygen /usr/local/bin/ssh-keygen; do \
                     if [ -x {root}\"$k\" ]; then KG=\"$k\"; break; fi; \
                 done; \
                 if [ -z \"$CH\" ] || [ -z \"$KG\" ]; then \
                     echo 'no chroot/ssh-keygen to rotate the workload host keys' >&2; exit 42; \
                 fi; \
                 rm -f {root}/etc/ssh/ssh_host_*_key {root}/etc/ssh/ssh_host_*_key.pub; \
                 MADE=''; mkdir -p {root}/dev; \
                 for d in 'urandom c 1 9' 'random c 1 8' 'null c 1 3'; do \
                     set -- $d; \
                     if [ ! -e {root}/dev/$1 ] && mknod -m 666 {root}/dev/$1 $2 $3 $4 2>/dev/null; then \
                         MADE=\"$MADE {root}/dev/$1\"; \
                     fi; \
                 done; \
                 \"$CH\" {root} \"$KG\" -A >/dev/null 2>&1 || true; \
                 if [ -n \"$MADE\" ]; then rm -f $MADE; fi; \
                 if ! ls {root}/etc/ssh/ssh_host_*_key >/dev/null 2>&1; then \
                     echo 'host key rotation produced no keys' >&2; exit 42; \
                 fi; \
             fi"
        )
    };
    // Re-stamp the wall clock to the host's time at fork. A CoW fork restores
    // the golden's guest RAM, which carries the golden's CLOCK_REALTIME frozen
    // at forkpoint-bake time; on Linux/KVM nothing re-seeds it (the boot-time
    // seeder ran only in the golden's now-past `main()`, and libkrun pushes no
    // timesync on KVM), so the clone reads `forkpoint_bake + clone_uptime` and
    // stays that far behind real time forever — breaking apt's `Release`
    // "not valid yet" check and TLS `notBefore` inside the clone. kvmclock keeps
    // the *rate* correct, so a one-shot offset fix is sufficient (no continuous
    // pusher needed). `date` here is the VM-rootfs busybox, which accepts
    // `-s @<epoch>`; the set targets the (non-namespaced) kernel CLOCK_REALTIME,
    // so the workload container sees it too.
    //
    // FAIL-SOFT (unlike the identity scrub above): it must not abort `set -e`
    // and tear the clone down over a `date` hiccup, but it stays observable via
    // the `clock-failed` marker rather than a silent `|| true`, so a failure is
    // diagnosable instead of reproducing the very silent-skew bug this fixes.
    let clock_block = if host_epoch > 0 {
        format!(
            "date -u -s @{host_epoch} >/dev/null 2>&1 || echo 'rejuvenate-stage=clock-failed' >&2"
        )
    } else {
        "echo 'rejuvenate-stage=clock-skipped' >&2".to_string()
    };
    let hosts_block = rejuvenation_hosts_script(&root, clone);
    let rng_block = rejuvenation_rng_script("/usr/local/bin/smolvm-agent", seed);
    // `keep_machine_id` is the one opt-out of the fail-hard identity set: a
    // same-tenant fan-out may keep the source's machine-id so per-machine caches
    // keyed by it (Nx names its cache database after it) survive the fork. SSH
    // host keys and the hostname are never kept.
    let machine_id_block = if keep_machine_id {
        "echo 'rejuvenate-stage=machine-id-kept' >&2; ".to_string()
    } else {
        format!(
            "printf '%s\\n' \"$MID\" > {root}/etc/machine-id; \
             if [ -f {root}/var/lib/dbus/machine-id ] && [ ! -L {root}/var/lib/dbus/machine-id ]; then \
                 printf '%s\\n' \"$MID\" > {root}/var/lib/dbus/machine-id; \
             fi; "
        )
    };
    let full_disk_trap = rejuvenation_full_disk_trap(&root);
    format!(
        "set -e; \
         {full_disk_trap}\
         echo 'rejuvenate-stage=overlay' >&2; \
         {require_root}\
         echo 'rejuvenate-stage=clock' >&2; \
         {clock_block}; \
         echo 'rejuvenate-stage=hostname' >&2; \
         hostname '{c}' 2>/dev/null || true; \
         {runtime_hostname}\
         {restored_container}\
         echo 'rejuvenate-stage=identity' >&2; \
         {rng_block}; \
         MID=$(printf '%.32s' '{s}'); \
         printf '%s\\n' '{c}' > {root}/etc/hostname; \
         {hosts_block}; \
         {machine_id_block}\
         {ssh_block}; \
         rm -rf {root}/var/lib/cloud/instance {root}/var/lib/cloud/instances/* {root}/var/lib/cloud/data/instance-id 2>/dev/null || true; \
         umask 077; \
         mkdir -p '{state_dir}'; \
         printf '%s\n' smolvm-forkpoint-restored-v1 > '{restored}'; \
         true",
        c = clone,
        s = seed,
        clock_block = clock_block,
        hosts_block = hosts_block,
        machine_id_block = machine_id_block,
        runtime_hostname = runtime_hostname,
        restored_container = restored_container,
        state_dir = smolvm_protocol::forkpoint::STATE_DIR,
        restored = smolvm_protocol::forkpoint::RESTORED_PATH,
    )
}

fn rejuvenation_host_epoch() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn stage_reported(stderr: &[u8], stage: &str) -> bool {
    stderr
        .split(|byte| *byte == b'\n')
        .any(|line| line.strip_prefix(b"rejuvenate-stage=") == Some(stage.as_bytes()))
}

/// Per-clone identity rejuvenation after a fork. A fork CoW-clones the golden's
/// disks wholesale, so every per-machine on-disk secret (machine-id, SSH host
/// keys, dbus id, cloud-init instance state) is byte-identical in the clone —
/// and clones can belong to *different tenants*. Left unchanged, that is a
/// cross-tenant impersonation / MITM hole (identical SSH host keys) and a
/// duplicate-identity bug. This runs over the freshly-booted clone's agent to
/// give it a fresh hostname, machine-id, SSH host keys, to re-stamp its wall
/// clock to the host's time on Linux/KVM (a fork inherits the golden's frozen
/// CLOCK_REALTIME there), and to reseed the kernel RNG from fresh host entropy so
/// the random streams diverge. HVF/WHP use libkrun's host time-sync pusher
/// instead and must not be stepped backward by a second clock source here.
///
/// FAIL-CLOSED: this returns `Err` if the reset could not be *confirmed* (agent
/// unreachable, or the re-mint script exited non-zero) after
/// [`REJUVENATE_ATTEMPTS`] tries. Callers MUST treat that as a fork failure and
/// tear the clone down — a clone that still carries the golden's identity must
/// never be vended (see [`fail_closed_on_rejuvenation`]).
///
/// The wall-clock re-stamp is fail-*soft* (a skewed clock is recoverable and not
/// an impersonation vector): it cannot fail the rejuvenation, only emit a
/// `clock-failed` stage marker. The RNG reseed must succeed, except on a guest
/// whose agent predates it, which leaves `rng-reseed-unsupported`.
///
/// RESIDUAL LIMITATION (out of scope, intentional): this rejuvenates only
/// *on-disk* identity. It cannot scrub the golden's *in-RAM* secrets — a
/// session token, JWT, or TLS private key held in a golden-resident process's
/// memory is CoW-inherited identically by every clone. That is intrinsic to
/// fork-from-warm and is not fixable here; the mitigation is a product
/// constraint (goldens must be prepacked library base images that mint no
/// per-instance boot secrets in RAM, and/or restart key daemons post-fork), not
/// disk rejuvenation. Likewise a generator a process seeded in its own memory
/// before the fork (Python's `random`, an OpenSSL DRBG) stays inherited. The
/// network is not re-addressed either (MAC/IP; safe under the default TSI
/// backend), a follow-up.
pub fn rejuvenate_clone(clone: &str, record: &VmRecord) -> Result<()> {
    rejuvenate_clone_with(clone, record, false)
}

/// [`rejuvenate_clone`] with the machine-id opt-out: `keep_machine_id` leaves
/// `/etc/machine-id` (and the dbus copy) as the source's. Everything else
/// (hostname, SSH host keys, cloud-init state, clock, RNG) is still re-minted
/// and still fail-closed. Only for clones that stay within the source's tenant.
pub fn rejuvenate_clone_with(clone: &str, record: &VmRecord, keep_machine_id: bool) -> Result<()> {
    let sock = vm_data_dir(clone).join("agent.sock");
    let seed = host_random_hex(64)?;

    let mut last_err = String::from("unknown error");
    for attempt in 1..=REJUVENATE_ATTEMPTS {
        match rejuvenate_once(&sock, clone, &seed, record, keep_machine_id) {
            Ok(()) => return Ok(()),
            Err(e) => {
                tracing::warn!(
                    clone,
                    attempt,
                    error = %e,
                    "clone rejuvenation attempt failed"
                );
                if e == RejuvenateError::DiskFull {
                    return Err(Error::agent_conflict("rejuvenate clone", e.to_string()));
                }
                last_err = e.to_string();
                if attempt < REJUVENATE_ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        }
    }
    Err(Error::agent(
        "rejuvenate clone",
        format!(
            "identity reset could not be confirmed after {REJUVENATE_ATTEMPTS} attempts: {last_err}"
        ),
    ))
}

/// Confirm a restored guest that keeps its identity (a resume, a rewind) can
/// run a program, before its restore is reported as done. The agent answers
/// its ping from memory, so a guest whose agent rootfs changed under its frozen
/// processes looks alive while every program it starts dies with a signal; a
/// clone finds that out from its re-mint script, this is the same check for a
/// guest that runs none.
pub fn probe_restored_guest(name: &str) -> Result<()> {
    let sock = vm_data_dir(name).join("agent.sock");
    let failed = |detail: String| {
        Error::agent(
            "probe restored guest",
            format!(
                "the restored guest cannot run a program ({detail}); its live state was captured \
                 on an agent rootfs this host does not boot it with, so stop the machine and \
                 start it cold, or restore the checkpoint again"
            ),
        )
    };
    let mut client = AgentClient::connect_with_retry(&sock)
        .map_err(|e| failed(format!("agent connect: {e}")))?;
    match client.vm_exec(
        vec!["/bin/true".into()],
        vec![],
        None,
        Some(REJUVENATE_TIMEOUT),
        None,
    ) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, _, stderr)) => Err(failed(format!(
            "/bin/true exited {code}{}",
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {}", String::from_utf8_lossy(&stderr).trim())
            }
        ))),
        Err(e) => Err(failed(format!("exec: {e}"))),
    }
}

/// One attempt: connect to the clone's agent and run the re-mint script. Any
/// connect error, exec error, or non-zero exit is a failure (fail-closed).
fn rejuvenate_once(
    sock: &Path,
    clone: &str,
    seed: &str,
    record: &VmRecord,
    keep_machine_id: bool,
) -> std::result::Result<(), RejuvenateError> {
    let mut client = AgentClient::connect_with_retry(sock)
        .map_err(|e| RejuvenateError::Failed(format!("agent connect: {e}")))?;
    // Capture after connection backoff and rebuild on every outer attempt. This
    // keeps the Linux/KVM correction within the exec round-trip of host time
    // instead of reusing an epoch made stale by retries. Other hosts pass zero:
    // their libkrun time-sync pusher already owns CLOCK_REALTIME correction.
    let script = build_rejuvenation_script(
        clone,
        seed,
        rejuvenation_host_epoch(),
        record,
        keep_machine_id,
    );
    match client.vm_exec(
        rejuvenation_command(script),
        vec![],
        None,
        Some(REJUVENATE_TIMEOUT),
        None,
    ) {
        Ok((0, _, stderr)) => {
            if stage_reported(&stderr, "clock-failed") {
                tracing::warn!(
                    clone,
                    "clone rejuvenation succeeded but the Linux/KVM wall-clock reset failed"
                );
            }
            if stage_reported(&stderr, "rng-reseed-unsupported") {
                tracing::warn!(
                    clone,
                    "the source's guest agent is too old to reseed the clone's random generator; \
                     clones of one checkpoint may draw the same random numbers for about a minute"
                );
            }
            Ok(())
        }
        Ok((code, _, stderr)) => Err(rejuvenation_exit_error(code, &stderr)),
        Err(e) => Err(RejuvenateError::Failed(format!("exec: {e}"))),
    }
}

/// Guest path of the per-fork parameter file, dotenv format (`KEY=VALUE`
/// lines). A forked clone's workload resumed mid-flight from the golden's
/// snapshot, so its process env cannot carry per-clone values — sweep and
/// rollout workloads read this file instead (typically after their GO gate).
///
/// Lives under `/etc` (the workload container's overlay filesystem), NOT
/// `/run`: `/run` is a per-container-instance tmpfs, so a file there vanishes
/// if the restored container is recycled — the overlay is the only surface
/// shared by every instance and the running workload alike.
pub const FORK_ENV_GUEST_PATH: &str = smolvm_protocol::forkpoint::FORK_ENV_PATH;
/// Guest path of the same per-fork parameters in a form a POSIX shell can
/// `.`-source: every pair exported and single-quoted (see [`render_branch_env`]).
/// Not an alias of [`FORK_ENV_GUEST_PATH`]: that file stays plain dotenv for
/// machine readers; this one is for a workload that continues after
/// `smolvm-branch-ready` and needs its identity in its own environment.
pub const BRANCH_ENV_GUEST_PATH: &str = smolvm_protocol::forkpoint::BRANCH_ENV_PATH;

/// Validate per-fork parameters: keys must be non-empty `[A-Za-z_][A-Za-z0-9_]*`
/// (they double as env var names for exec sessions) and values must be free of
/// newlines (one `KEY=VALUE` per line in the delivered file).
pub fn validate_fork_env(env: &[(String, String)]) -> Result<()> {
    for (k, v) in env {
        let mut chars = k.chars();
        let head_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if !head_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(Error::config(
                "fork env",
                format!("invalid key '{k}': must match [A-Za-z_][A-Za-z0-9_]*"),
            ));
        }
        if v.contains('\n') || v.contains('\r') {
            return Err(Error::config(
                "fork env",
                format!("value for '{k}' must not contain newlines"),
            ));
        }
    }
    Ok(())
}

/// Render per-fork parameters as the dotenv file content.
pub fn render_fork_env(env: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in env {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

/// Render per-fork parameters as a file a POSIX shell can `.`-source directly.
///
/// The dotenv form is not safely sourceable: a bare `KEY=VALUE` line neither
/// exports the variable (so an `exec`'d workload never sees it) nor survives a
/// value with spaces (`NOTE=a=b c` runs `c` as a command). This form exports
/// every pair and single-quotes every value, escaping embedded quotes, so
/// `. /etc/smolvm/branch-env` is correct for any value the validator admits.
pub fn render_branch_env(env: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in env {
        out.push_str("export ");
        out.push_str(k);
        out.push_str("='");
        out.push_str(&v.replace('\'', "'\\''"));
        out.push_str("'\n");
    }
    out
}

/// Shell fragment that writes the sourceable branch env to `path`.
///
/// Delivered inside the same install script as the dotenv file. A quoted
/// heredoc performs no expansion, and no rendered line can equal the
/// delimiter (every line starts with `export`), so the embedded content is
/// injection-safe for any value the validator admits.
///
/// The `&& mv` sits on the heredoc's own command line: the body follows that
/// line, so this keeps the caller's `&&` chain intact — `write_fork_env` has
/// no `set -e`, and that chain is its only error handling. A rename into
/// place makes the swap atomic for any reader. The fragment ends with the
/// delimiter on a line of its own, newline-terminated: a heredoc terminator
/// must be the whole line, so a caller continues on the next line and must
/// not append `;` or `&&` to the fragment.
fn branch_env_install_fragment(path: &str, env: &[(String, String)]) -> String {
    format!(
        "cat > '{path}.tmp' <<'SMOLVM_BRANCH_ENV_EOF' && mv '{path}.tmp' '{path}'\n{content}SMOLVM_BRANCH_ENV_EOF\n",
        content = render_branch_env(env)
    )
}

/// Merge assignment-time parameters into a held slot's initial fork
/// parameters. Later values replace same-named earlier values while preserving
/// stable ordering for every untouched entry.
pub fn merge_fork_env(
    initial: &[(String, String)],
    assignment: &[(String, String)],
) -> Vec<(String, String)> {
    let mut merged = initial.to_vec();
    for (key, value) in assignment {
        merged.retain(|(existing, _)| existing != key);
        merged.push((key.clone(), value.clone()));
    }
    merged
}

/// Persist the state transition after a held slot has been released
/// successfully. Kept in one shared helper so the CLI and HTTP API cannot
/// disagree about the one-shot flag or assignment environment.
pub fn record_fork_activation(
    record: &mut VmRecord,
    assignment: &[(String, String)],
    merged: Vec<(String, String)>,
) {
    let assignment_keys: HashSet<&str> = assignment.iter().map(|(key, _)| key.as_str()).collect();
    record.forkpoint_held = false;
    record.fork_env = merged;
    record
        .env
        .retain(|(key, _)| !assignment_keys.contains(key.as_str()));
    record.env.extend(assignment.iter().cloned());
}

/// Deliver per-fork parameters into a freshly-booted clone at
/// [`FORK_ENV_GUEST_PATH`], via a VM-namespace write THROUGH the workload
/// container's overlayfs `merged` mount. Deliberately not a container exec:
/// the restored workload container can look stale to the exec path right
/// after a fork, and exec'ing would recycle it — killing the very workload
/// that is waiting for these parameters. Writing through the merged mount
/// reaches the running container's rootfs without touching the container
/// runtime at all. Bare VMs (no image) get the file in the VM rootfs.
///
/// FAIL-CLOSED by the caller: if the user asked for parameters and they can't
/// be delivered, the fork must fail rather than vend a clone that silently
/// runs with the golden's (or a sibling's) parameters.
pub fn write_fork_env(clone: &str, record: &VmRecord, env: &[(String, String)]) -> Result<()> {
    if env.is_empty() {
        return Ok(());
    }
    let content = render_fork_env(env);
    // Overlay owner is a validated machine name (alphanumeric + dashes), so
    // splicing it into the script is injection-safe — same contract as the
    // rejuvenation script's clone name.
    let owner = crate::workload::persistent_overlay_owner_with_lineage(
        clone,
        record.golden.as_deref(),
        record.overlay_lineage(),
    );
    let merged = format!("/storage/overlays/persistent-{owner}/merged");
    let sock = vm_data_dir(clone).join("agent.sock");
    let mut client = AgentClient::connect_with_retry(&sock)
        .map_err(|e| Error::agent("fork env: agent connect", e.to_string()))?;
    // The workload reads these files, and it may run as any account the
    // image or the machine names, so they are world-readable inside the VM
    // (single-tenant), not root-only.
    // Image machines MUST land the file in the workload container's rootfs
    // (the overlay merged dir): falling through silently would strand it in
    // the agent rootfs where no workload will ever look. Fail with the actual
    // overlay listing so a layout change is diagnosable, not silent.
    let script = if record.image.is_some() {
        format!(
            "if [ ! -d {merged} ]; then echo \"missing {merged}; overlays:\" >&2; \
             ls /storage/overlays >&2; exit 41; fi; \
             mkdir -p {merged}/etc/smolvm && umask 022 && \
             cat > {merged}{FORK_ENV_GUEST_PATH} && {branch_env}",
            branch_env =
                branch_env_install_fragment(&format!("{merged}{BRANCH_ENV_GUEST_PATH}"), env)
        )
    } else {
        format!(
            "mkdir -p /etc/smolvm && umask 022 && cat > {FORK_ENV_GUEST_PATH} && {branch_env}",
            branch_env = branch_env_install_fragment(BRANCH_ENV_GUEST_PATH, env)
        )
    };
    match client.vm_exec(
        vec!["/bin/sh".into(), "-c".into(), script],
        vec![],
        None,
        Some(std::time::Duration::from_secs(10)),
        Some(content),
    ) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, _, stderr)) => Err(Error::agent(
            "fork env",
            format!(
                "write exited {code}: {}",
                String::from_utf8_lossy(&stderr).trim()
            ),
        )),
        Err(e) => Err(Error::agent("fork env", format!("vm exec: {e}"))),
    }
}

/// Assign and release one clean, already-booted fork-pool slot.
///
/// The guest performs the state check, fork-env replacement, and release-marker
/// publication in one agent exec. A slot can therefore be released only once;
/// a completed training worker is never reset or reused with dirty optimizer,
/// RNG, allocator, or dataset state. Callers replenish the pool by deleting the
/// consumed clone and forking a fresh held slot from its still-frozen golden.
///
/// Returns the complete merged fork parameter set that the caller should
/// persist after success.
pub fn activate_held_fork(
    clone: &str,
    record: &VmRecord,
    assignment: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    validate_fork_env(assignment)?;
    let merged = merge_fork_env(&record.fork_env, assignment);
    let content = render_fork_env(&merged);
    let owner = crate::workload::persistent_overlay_owner_with_lineage(
        clone,
        record.golden.as_deref(),
        record.overlay_lineage(),
    );
    let merged_root = format!("/storage/overlays/persistent-{owner}/merged");
    let env_path = if record.image.is_some() {
        format!("{merged_root}{FORK_ENV_GUEST_PATH}")
    } else {
        FORK_ENV_GUEST_PATH.to_string()
    };
    let branch_env_path = if record.image.is_some() {
        format!("{merged_root}{BRANCH_ENV_GUEST_PATH}")
    } else {
        BRANCH_ENV_GUEST_PATH.to_string()
    };
    // The token makes this operation safe to repeat after an ambiguous socket
    // timeout. A release can wake a CUDA-heavy workload before the guest agent's
    // reply reaches the host; without an idempotency receipt, retrying could vend
    // the same clean slot twice while failing immediately could discard a slot
    // that was actually released successfully.
    let activation_token = format!(
        "{}{}",
        crate::util::generate_short_id(),
        crate::util::generate_short_id()
    );
    let (require_dir, env_dir) = if record.image.is_some() {
        (
            Some(merged_root.clone()),
            format!("{merged_root}/etc/smolvm"),
        )
    } else {
        (None, "/etc/smolvm".to_string())
    };
    let activation = crate::agent::client::BranchpointActivation {
        env_dotenv: content,
        env_sourceable: render_branch_env(&merged),
        env_path,
        branch_env_path,
        require_dir,
        env_dir,
        activation_token,
    };
    use smolvm_protocol::forkpoint::typed_error;
    for attempt in 1..=2 {
        let mut client = match branch_client(clone, "activate held fork") {
            Ok(client) => client,
            Err(error) if attempt == 1 => {
                tracing::warn!(
                    clone,
                    %error,
                    "held-fork activation connect was ambiguous; retrying idempotently"
                );
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(error) => return Err(error),
        };
        match client.branchpoint_activate(activation.clone()) {
            // A repeat with the same token after an ambiguous reply is the
            // partial commit completing, not a second activation.
            Ok(Ok(_already_done)) => return Ok(merged),
            Ok(Err(f)) if f.code.as_deref() == Some(typed_error::TOKEN_MISMATCH) => {
                return Err(Error::agent(
                    "activate held fork",
                    format!("clone '{clone}' was already released"),
                ));
            }
            Ok(Err(f)) if f.code.as_deref() == Some(typed_error::NOT_READY) => {
                return Err(Error::agent(
                    "activate held fork",
                    format!("clone '{clone}' is not parked at a forkpoint"),
                ));
            }
            Ok(Err(f)) if attempt == 1 => {
                tracing::warn!(
                    clone,
                    error = %f,
                    "held-fork activation attempt failed; retrying idempotently"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(Err(f)) => {
                return Err(Error::agent(
                    "activate held fork",
                    format!("clone '{clone}': {f}"),
                ));
            }
            Err(error) if attempt == 1 => {
                tracing::warn!(
                    clone,
                    %error,
                    "held-fork activation reply was ambiguous; retrying idempotently"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                return Err(Error::agent(
                    "activate held fork",
                    format!("clone '{clone}': {error}"),
                ));
            }
        }
    }
    Err(Error::agent(
        "activate held fork",
        format!("clone '{clone}' activation did not complete"),
    ))
}

/// Guest env key telling a workload how long it has to publish readiness.
pub const WORKER_READY_TIMEOUT_ENV: &str = "SMOLVM_WORKER_READY_TIMEOUT_SECS";

/// A fresh 64-hex readiness token for a child that has no external
/// idempotency key to derive one from.
pub fn random_worker_ready_token() -> Result<String> {
    use std::io::Read as _;
    let mut bytes = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .map_err(|error| Error::agent("worker readiness", format!("generate token: {error}")))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Put the readiness contract into a child's parameters: the token its
/// `smolvm-worker-ready` call must echo and the window it has to do so.
/// Refuses parameters that already use those keys, since a caller-supplied
/// token could never be verified.
pub fn add_worker_ready_assignment(
    env: &mut Vec<(String, String)>,
    token: &str,
    timeout: Duration,
) -> Result<()> {
    for reserved in [
        smolvm_protocol::forkpoint::WORKER_READY_TOKEN_ENV,
        WORKER_READY_TIMEOUT_ENV,
    ] {
        if env.iter().any(|(key, _)| key == reserved) {
            return Err(Error::config(
                "worker readiness",
                format!("{reserved} is reserved for smolvm worker readiness"),
            ));
        }
    }
    env.push((
        smolvm_protocol::forkpoint::WORKER_READY_TOKEN_ENV.to_string(),
        token.to_string(),
    ));
    env.push((
        WORKER_READY_TIMEOUT_ENV.to_string(),
        timeout.as_secs().to_string(),
    ));
    Ok(())
}

/// The readiness token a child's parameters carry, if any.
pub fn worker_ready_token_of(env: &[(String, String)]) -> Option<&str> {
    env.iter()
        .find(|(key, _)| key == smolvm_protocol::forkpoint::WORKER_READY_TOKEN_ENV)
        .map(|(_, token)| token.as_str())
}

/// Wait until a released workload proves that clone-local preparation finished.
pub fn wait_for_worker_ready(clone: &str, token: &str, timeout: Duration) -> Result<()> {
    use smolvm_protocol::forkpoint::typed_error;
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::config(
            "worker readiness",
            "token must contain exactly 64 hexadecimal characters",
        ));
    }
    if timeout.is_zero() {
        return Err(Error::config(
            "worker readiness",
            "timeout must be positive",
        ));
    }
    let mut client = branch_client(clone, "wait for worker readiness")?;
    match client
        .branchpoint_wait_worker_ready(&token.to_ascii_lowercase(), timeout)
        .map_err(|error| {
            Error::agent(
                "wait for worker readiness",
                format!("clone '{clone}': {error}"),
            )
        })? {
        Ok(()) => Ok(()),
        Err(f) if f.code.as_deref() == Some(typed_error::NO_ACK) => Err(Error::agent(
            "wait for worker readiness",
            format!(
                "clone '{clone}' did not signal readiness within {} seconds",
                timeout.as_secs()
            ),
        )),
        Err(f) if f.code.as_deref() == Some(typed_error::TOKEN_MISMATCH) => Err(Error::agent(
            "wait for worker readiness",
            format!("clone '{clone}' published a stale or invalid readiness token"),
        )),
        Err(f) => Err(Error::agent(
            "wait for worker readiness",
            format!("clone '{clone}': {f}"),
        )),
    }
}

/// Fail-closed fork finalizer. A clone whose identity could not be rejuvenated
/// MUST NOT be vended (it would share the golden's machine-id/hostname/SSH host
/// keys across tenants), so on any rejuvenation `Err` this runs `teardown`
/// (stop + remove the clone) and propagates the error, turning a rejuvenation
/// failure into a fork failure. On `Ok` it does nothing and the caller proceeds
/// to mark the clone ready. Extracted as a pure decision so the fail-closed
/// behavior is unit-tested independently of the VM/agent machinery.
pub fn fail_closed_on_rejuvenation<F: FnOnce()>(
    rejuvenation: Result<()>,
    teardown: F,
) -> Result<()> {
    match rejuvenation {
        Ok(()) => Ok(()),
        Err(e) => {
            teardown();
            Err(e)
        }
    }
}

/// Lowest port handed out to a clone. Linux allocates ephemeral ports from
/// 32768 upward, so staying below that keeps the kernel from handing the same
/// number to an unrelated outbound connection.
const CLONE_PORT_FLOOR: u16 = 20_000;
/// One past the highest port handed out to a clone.
const CLONE_PORT_CEILING: u16 = 32_000;

/// Allocate a host TCP port for a clone's inbound forward.
///
/// Binding port 0 and reading the assignment back is the obvious way to do
/// this and the wrong one: that yields an *ephemeral* port, and dropping the
/// listener returns the number to the kernel's pool. Anything the host dials
/// between here and the clone's own bind — an image pull, most reliably — can
/// be given that exact port, and the clone then fails to start with "Address
/// already in use". Allocating below the ephemeral range instead means only
/// another deliberate bind can collide, which the free check below catches.
fn alloc_free_host_port() -> Option<u16> {
    alloc_free_port_where(|port| std::net::TcpListener::bind(("127.0.0.1", port)).is_ok())
}

fn alloc_free_udp_host_port() -> Option<u16> {
    alloc_free_port_where(|port| std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok())
}

fn alloc_free_port_where(free: impl Fn(u16) -> bool) -> Option<u16> {
    let span = u32::from(CLONE_PORT_CEILING - CLONE_PORT_FLOOR);
    for _ in 0..256 {
        let offset = host_random_u16()? % span as u16;
        let port = CLONE_PORT_FLOOR + offset;
        // Binding confirms the port is free; dropping it immediately is safe
        // here because nothing else will be *assigned* this number.
        if free(port) {
            return Some(port);
        }
    }
    None
}

/// Host ports a batch of branches must not hand out, TCP and UDP apart.
#[derive(Default)]
struct ReservedPorts {
    tcp: HashSet<u16>,
    udp: HashSet<u16>,
}

/// Two random bytes from the host RNG, for choosing a clone's host port.
fn host_random_u16() -> Option<u16> {
    use std::io::Read;
    let mut bytes = [0u8; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(test)]
mod clone_port_tests {
    use super::*;

    #[test]
    fn a_clone_port_never_comes_from_the_ephemeral_range() {
        // The kernel allocates ephemeral ports from 32768 up. A clone port
        // drawn from there is handed back on close and can be taken by any
        // outbound connection before the clone binds it.
        for _ in 0..64 {
            let port = alloc_free_host_port().expect("a free port");
            assert!(
                (CLONE_PORT_FLOOR..CLONE_PORT_CEILING).contains(&port),
                "{port} is outside the reserved range"
            );
        }
    }

    #[test]
    fn distinct_clones_are_given_distinct_ports() {
        let mut reserved = HashSet::new();
        let ports: Vec<u16> = (0..8)
            .map(|_| alloc_free_host_port_excluding(&mut reserved).expect("a free port"))
            .collect();
        let unique: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(unique.len(), ports.len(), "ports repeated: {ports:?}");
    }
}

/// Add every recorded host port to `reserved`, whatever state its machine is
/// in, so the auto-allocator never hands out a port another machine owns.
fn reserve_recorded_host_ports<'a>(
    recorded: impl Iterator<Item = &'a [(u16, u16)]>,
    reserved: &mut HashSet<u16>,
) {
    for ports in recorded {
        for (host, _guest) in ports {
            reserved.insert(*host);
        }
    }
}

fn alloc_free_host_port_excluding(reserved: &mut HashSet<u16>) -> Option<u16> {
    for _ in 0..128 {
        let port = alloc_free_host_port()?;
        if reserved.insert(port) {
            return Some(port);
        }
    }
    None
}

fn alloc_free_udp_host_port_excluding(reserved: &mut HashSet<u16>) -> Option<u16> {
    for _ in 0..128 {
        let port = alloc_free_udp_host_port()?;
        if reserved.insert(port) {
            return Some(port);
        }
    }
    None
}

/// Read `hex_len/2` random bytes from the host RNG, hex-encoded. Used to seed
/// each clone's RNG with distinct host entropy.
fn host_random_hex(hex_len: usize) -> Result<String> {
    if hex_len == 0 || !hex_len.is_multiple_of(2) {
        return Err(Error::agent(
            "seed clone identity",
            "random hex length must be a non-zero even number",
        ));
    }
    let mut buf = vec![0u8; hex_len / 2];
    getrandom::fill(&mut buf).map_err(|e| Error::agent("seed clone identity", e.to_string()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Refuses pinned ports that would launch a clone on a different network
/// backend than its golden's. A clone resumes the golden's running guest,
/// whose network stack was set up for the golden's backend at boot, so a
/// clone on another backend has no working network at all: no route out, and
/// inbound connections accepted on the host but never answered. Publishing a
/// port moves a machine from TSI (or no network) to virtio-net, so only a
/// golden that already runs on virtio-net, as one with a published port does,
/// can have its clones pin ports.
fn check_pinned_ports_keep_network_backend(
    golden: &str,
    golden_rec: &VmRecord,
    pinned_ports: &[(u16, u16)],
) -> Result<()> {
    use crate::network::EffectiveNetworkBackend;
    if pinned_ports.is_empty() {
        return Ok(());
    }
    let golden_backend = golden_rec.running_network_backend();
    let mut clone_rec = golden_rec.clone();
    clone_rec.ports = pinned_ports.to_vec();
    if clone_rec.launch_network_plan().backend == golden_backend {
        return Ok(());
    }
    let runs = match golden_backend {
        EffectiveNetworkBackend::None => "has no network",
        EffectiveNetworkBackend::Host => "shares host ports directly",
        EffectiveNetworkBackend::Tsi => "runs on TSI networking because it publishes no ports",
        EffectiveNetworkBackend::VirtioNet => "runs on virtio-net networking",
    };
    Err(Error::config(
        "fork",
        format!(
            "cannot branch '{golden}' with --port: it {runs}, and a branch keeps the network its source booted with, so the branch could not publish a port and would have no network; publish a port on '{golden}' itself (machine create -p HOST:GUEST) to branch it with ports, or branch without --port"
        ),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn the_trim_reaches_each_writable_guest_disk_once() {
        let mounts = "\
/dev/vda /storage ext4 rw,noatime 0 0
/dev/vdb /oldroot/mnt/overlay ext4 rw,noatime 0 0
/dev/vda /storage/workspace ext4 rw,noatime 0 0
/dev/vdc /mnt/layers ext4 ro,noatime 0 0
none / overlay rw,relatime 0 0
tmpfs /tmp tmpfs rw 0 0
";
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), mounts).unwrap();
        let output = std::process::Command::new("awk")
            .arg(super::WRITABLE_GUEST_DISKS)
            .arg(file.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "/storage\n/oldroot/mnt/overlay\n"
        );
    }

    #[test]
    fn clone_labels_override_inherited_ones_and_keep_the_rest() {
        let mut labels = std::collections::BTreeMap::from([
            ("owner".to_string(), "source".to_string()),
            ("tier".to_string(), "gold".to_string()),
        ]);
        super::apply_clone_labels(
            &mut labels,
            &[
                ("owner".to_string(), "child".to_string()),
                ("job".to_string(), "7".to_string()),
            ],
        );
        assert_eq!(labels["owner"], "child");
        assert_eq!(labels["tier"], "gold");
        assert_eq!(labels["job"], "7");
        super::apply_clone_labels(&mut labels, &[]);
        assert_eq!(labels.len(), 3);
    }

    use super::*;

    /// An export work directory left beside a machine that no longer exists is
    /// swept; one beside a machine that still exists is left to its export.
    #[test]
    fn a_left_export_directory_is_swept_once_its_machine_is_gone() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let vms = tempfile::tempdir().unwrap();
        std::fs::create_dir(vms.path().join("live")).unwrap();
        let live = vms.path().join(".live.export-abc123");
        let gone = vms.path().join(".gone.export-def456");
        for dir in [&live, &gone] {
            std::fs::create_dir_all(dir.join("pins")).unwrap();
        }
        prune_orphaned_fork_source_locks_in(vms.path());
        assert!(
            live.exists(),
            "an export of a live machine is still building"
        );
        assert!(!gone.exists());
    }

    #[test]
    fn a_branch_keeps_staged_mounts_but_not_their_host_binding() {
        let mut source = VmRecord::new("src".into(), 1, 512, vec![], vec![], false);
        source.staged_mounts = vec![(0, "/home/me/project".into(), "/workspace".into())];
        let mut child = source.clone();
        detach_staged_mounts(&mut child, "src", &source);
        assert_eq!(child.staged_mounts, source.staged_mounts);
        assert_eq!(child.staged_mounts_detached_from.as_deref(), Some("src"));
        assert!(source.staged_mounts_sync_to_host());
        assert!(!child.staged_mounts_sync_to_host());
        // A branch of the branch still names the original owner.
        let mut grandchild = child.clone();
        detach_staged_mounts(&mut grandchild, "child", &child);
        assert_eq!(
            grandchild.staged_mounts_detached_from.as_deref(),
            Some("src")
        );
        // No staged mounts: nothing to detach.
        let plain = VmRecord::new("p".into(), 1, 512, vec![], vec![], false);
        let mut plain_child = plain.clone();
        detach_staged_mounts(&mut plain_child, "p", &plain);
        assert!(plain_child.staged_mounts_detached_from.is_none());
    }

    #[test]
    fn pinned_ports_need_a_golden_already_on_the_port_capable_backend() {
        let with_port = VmRecord::new("web".into(), 1, 512, vec![], vec![(18_080, 80)], true);
        assert!(
            check_pinned_ports_keep_network_backend("web", &with_port, &[(18_081, 80)]).is_ok()
        );
        // A guest port the golden does not publish is fine too: same backend.
        assert!(
            check_pinned_ports_keep_network_backend("web", &with_port, &[(18_082, 8080)]).is_ok()
        );

        let outbound_only = VmRecord::new("tsi".into(), 1, 512, vec![], vec![], true);
        let err = check_pinned_ports_keep_network_backend("tsi", &outbound_only, &[(18_083, 80)])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("runs on TSI networking because it publishes no ports"),
            "{err}"
        );
        assert!(err.contains("machine create -p HOST:GUEST"), "{err}");

        let offline = VmRecord::new("offline".into(), 1, 512, vec![], vec![], false);
        let err = check_pinned_ports_keep_network_backend("offline", &offline, &[(18_084, 80)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("has no network"), "{err}");

        // Without pinned ports a branch keeps (and remaps) its golden's own forwards.
        assert!(check_pinned_ports_keep_network_backend("tsi", &outbound_only, &[]).is_ok());
    }

    #[test]
    fn a_stopped_machines_port_is_still_reserved_against_clones() {
        // The allocator's bind probe cannot see a stopped machine's port, so
        // the reservation has to come from the record, not from the kernel.
        let running: [(u16, u16); 1] = [(23_996, 80)];
        let stopped: [(u16, u16); 1] = [(24_100, 8080)];
        let mut reserved = HashSet::new();
        reserve_recorded_host_ports(
            [running.as_slice(), stopped.as_slice()].into_iter(),
            &mut reserved,
        );
        assert!(reserved.contains(&23_996));
        assert!(reserved.contains(&24_100));

        for _ in 0..64 {
            let Some(port) = alloc_free_host_port_excluding(&mut reserved) else {
                break;
            };
            assert_ne!(port, 23_996);
            assert_ne!(port, 24_100);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn isolated_snapshot_permissions_allow_traversal_but_keep_contents_private() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("s");
        let snapshot = root.join("generation");
        std::fs::create_dir_all(&snapshot).unwrap();
        let payload = snapshot.join("memory.bin");
        std::fs::write(&payload, b"private state").unwrap();
        std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o600)).unwrap();
        for original_mode in [0o700, 0o755] {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(original_mode))
                .unwrap();
            std::fs::set_permissions(&snapshot, std::fs::Permissions::from_mode(original_mode))
                .unwrap();
            let pinned = crate::nofollow::pin_dir(temp.path(), &["s"], false).unwrap();
            prepare_isolated_snapshot_permissions(&pinned, "generation").unwrap();
            assert_eq!(
                std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o711
            );
            assert_eq!(
                std::fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&payload).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    /// A machine's first fork makes its snapshot index: without it no
    /// generation directory can be created and no branch is made.
    #[test]
    fn pinning_a_missing_snapshot_index_makes_it() {
        let machine = tempfile::tempdir().unwrap();
        let root = pin_machine_subdir(machine.path(), "s", true).unwrap();
        std::fs::create_dir(root.join("generation")).unwrap();
        assert!(machine.path().join("s").join("generation").is_dir());
    }

    /// The modes are set on the directories themselves: an index swapped
    /// for a link to a host directory is refused, never chmodded through.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to verify generation index ownership"]
    fn generation_index_reclaims_only_the_current_machines_directory() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let machine = tempfile::tempdir().unwrap();
        let index = pin_machine_subdir(machine.path(), "d", true).unwrap();
        let dir = index.open().unwrap();
        std::os::unix::fs::fchown(&dir, Some(2_000_000), None).unwrap();
        assert!(protect_generation_index(&index, 2_000_001).is_err());
        assert_eq!(dir.metadata().unwrap().uid(), 2_000_000);
        protect_generation_index(&index, 2_000_000).unwrap();
        let metadata = dir.metadata().unwrap();
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.mode() & 0o777, 0o711);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn generation_index_is_secured_through_its_handle() {
        use std::os::unix::fs::PermissionsExt;
        let machine = tempfile::tempdir().unwrap();
        let root = pin_machine_subdir(machine.path(), "d", true).unwrap();
        let moved = machine.path().join("previous");
        std::fs::rename(machine.path().join("d"), &moved).unwrap();
        let other = tempfile::tempdir().unwrap();
        let original = other.path().metadata().unwrap().permissions().mode();
        std::os::unix::fs::symlink(other.path(), machine.path().join("d")).unwrap();
        protect_generation_index(&root, 2000000).unwrap();
        assert_eq!(
            moved.metadata().unwrap().permissions().mode() & 0o777,
            0o711
        );
        assert_eq!(
            other.path().metadata().unwrap().permissions().mode(),
            original
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_permissions_never_follow_a_linked_index_or_generation() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("host");
        std::fs::create_dir(&host).unwrap();
        std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o750)).unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir(&machine).unwrap();
        std::os::unix::fs::symlink(&host, machine.join("s")).unwrap();
        assert!(pin_machine_subdir(&machine, "s", true).is_err());
        std::fs::remove_file(machine.join("s")).unwrap();
        let root = pin_machine_subdir(&machine, "s", true).unwrap();
        std::os::unix::fs::symlink(&host, machine.join("s").join("generation")).unwrap();
        assert!(prepare_isolated_snapshot_permissions(&root, "generation").is_err());
        assert_eq!(
            std::fs::metadata(&host).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }

    /// Removing a generation, listing generations and reading their markers
    /// never go through a machine's `s` swapped for a link to another
    /// machine's: the other machine's generation survives.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_linked_snapshot_index_reaches_no_other_machines_generations() {
        let temp = tempfile::tempdir().unwrap();
        let other = temp.path().join("other");
        let victim = other.join("s").join("0123abcd");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("source-continues-v1"), b"").unwrap();
        std::fs::write(victim.join("generation-disks.tsv"), b"x").unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir(&machine).unwrap();
        std::os::unix::fs::symlink(other.join("s"), machine.join("s")).unwrap();
        let named = machine.join("s").join("0123abcd");

        assert!(!snapshot_has(&named, "source-continues-v1"));
        assert!(!fork_continue_snapshot(&named));
        assert!(read_snapshot_file(&named, "generation-disks.tsv", 64).is_err());
        assert!(list_snapshot_dirs(&machine.join("s")).is_err());
        assert!(remove_snapshot_tree(&named).is_err());
        assert!(victim.join("source-continues-v1").exists());

        // a generation that is itself a link is listed as nothing
        std::fs::remove_file(machine.join("s")).unwrap();
        std::fs::create_dir(machine.join("s")).unwrap();
        std::os::unix::fs::symlink(&victim, machine.join("s").join("0123abcd")).unwrap();
        assert!(list_snapshot_dirs(&machine.join("s")).unwrap().is_empty());
        remove_snapshot_tree(&named).unwrap();
        assert!(
            victim.join("source-continues-v1").exists(),
            "only the link went"
        );
    }

    /// Snapshot metadata is never published through a generation swapped for
    /// a link, and a link left at the partial's name fails the write.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn snapshot_metadata_is_never_written_through_a_link() {
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("host");
        std::fs::create_dir(&host).unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir_all(machine.join("s")).unwrap();
        std::os::unix::fs::symlink(&host, machine.join("s").join("0123abcd")).unwrap();
        let path = machine.join("s").join("0123abcd").join("block-pivots.tsv");
        assert!(atomic_write_snapshot_file(&path, b"x").is_err());
        assert_eq!(std::fs::read_dir(&host).unwrap().count(), 0);

        std::fs::remove_file(machine.join("s").join("0123abcd")).unwrap();
        std::fs::create_dir(machine.join("s").join("0123abcd")).unwrap();
        let victim = host.join("victim");
        std::fs::write(&victim, b"host").unwrap();
        std::os::unix::fs::symlink(
            &victim,
            machine
                .join("s")
                .join("0123abcd")
                .join("block-pivots.tsv.partial"),
        )
        .unwrap();
        assert!(atomic_write_snapshot_file(&path, b"x").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"host");
    }

    /// A generation manifest naming any file but the golden's own disk (a
    /// host file, another machine's disk) is refused, so it never becomes a
    /// clone's backing.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_generation_manifest_naming_a_foreign_base_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let golden = temp.path().join("golden");
        let generation = golden.join("s").join("0123abcd");
        std::fs::create_dir_all(&generation).unwrap();
        std::fs::create_dir_all(golden.join("d").join("0123abcd")).unwrap();
        let own = golden.join(crate::data::storage::STORAGE_DISK_FILENAME);
        std::fs::write(&own, b"disk").unwrap();
        let foreign = temp.path().join("secret");
        std::fs::write(&foreign, b"secret").unwrap();
        let manifest = |base: &Path| {
            std::fs::write(
                generation.join("generation-disks.tsv"),
                format!(
                    "{}\t{}\traw\n",
                    crate::data::storage::STORAGE_DISK_FILENAME,
                    base.display()
                ),
            )
            .unwrap()
        };
        manifest(&foreign);
        let error = read_generation_fork_disks(&golden, &generation).unwrap_err();
        assert!(
            error.to_string().contains("not the golden's own disk"),
            "{error}"
        );
        manifest(&own);
        let disks = read_generation_fork_disks(&golden, &generation)
            .unwrap()
            .unwrap();
        assert_eq!(disks[0].1, own.canonicalize().unwrap());
        // the golden's raw disk swapped for a link is refused before it is admitted
        std::fs::remove_file(&own).unwrap();
        std::os::unix::fs::symlink(&foreign, &own).unwrap();
        assert!(refuse_linked_disk(&own).is_err());
    }

    #[test]
    fn live_branch_ram_auto_shares_active_sibling_pages() {
        assert_eq!(
            select_live_branch_ram_mode(true, None).unwrap(),
            LiveBranchRamMode::Shared
        );
        assert_eq!(
            select_live_branch_ram_mode(false, Some("auto")).unwrap(),
            LiveBranchRamMode::Shared
        );
    }

    #[test]
    fn live_branch_ram_auto_shares_single_children_and_pool_slots() {
        assert_eq!(
            select_live_branch_ram_mode(true, None).unwrap(),
            LiveBranchRamMode::Shared
        );
    }

    #[test]
    fn live_branch_ram_override_is_validated() {
        assert_eq!(
            select_live_branch_ram_mode(true, Some("paged")).unwrap(),
            LiveBranchRamMode::Paged
        );
        assert!(select_live_branch_ram_mode(false, Some("paged")).is_err());
        assert!(select_live_branch_ram_mode(true, Some("copy-everything")).is_err());
    }

    #[test]
    fn captures_in_flight_count_against_branch_headroom() {
        // Host 100 GiB available, slice room 40 GiB plus a 4 GiB reserve.
        assert_eq!(
            branch_available_mib(102_400, Some(40_960), 4096, 0, 0),
            45_056
        );
        // Promised growth and a capture's unwritten tmpfs both come off.
        assert_eq!(
            branch_available_mib(102_400, Some(40_960), 4096, 1024, 0),
            44_032
        );
        assert_eq!(
            branch_available_mib(102_400, Some(40_960), 4096, 1024, 41_984),
            2048
        );
        // Without a slice the host decides; never below zero.
        assert_eq!(branch_available_mib(8192, None, 4096, 0, 41_984), 0);
    }

    #[test]
    fn branch_memory_admission_scales_with_children_and_new_generation() {
        assert_eq!(branch_admission_required_mib(8, 64, 1024, 512), Some(2048));
        assert_eq!(branch_admission_required_mib(8, 64, 1024, 0), Some(1536));
        assert_eq!(
            branch_admission_required_mib(usize::MAX, u64::MAX, 1, 1),
            None
        );
    }

    #[test]
    fn branch_reserve_defaults_to_five_percent_within_bounds() {
        assert_eq!(default_branch_reserve_mib(64 * 1024, 0), 3276);
        assert_eq!(default_branch_reserve_mib(256 * 1024, 0), 4096);
        assert_eq!(default_branch_reserve_mib(4 * 1024, 0), 512);
        assert_eq!(default_branch_reserve_mib(800, 0), 400);
    }

    #[test]
    fn branch_reserve_keeps_the_host_reserve_on_big_hosts() {
        let host = 755 * 1024;
        let host_reserved = crate::systemd_scope::host_reserved_memory_mib(host, None);
        assert_eq!(default_branch_reserve_mib(host, host_reserved), 46387);
        // The host reserve never lowers the old default.
        assert_eq!(default_branch_reserve_mib(64 * 1024, 1024), 3276);
        assert_eq!(default_branch_reserve_mib(64 * 1024, 8192), 8192);
    }

    #[test]
    fn each_child_is_charged_its_overhead_plus_a_share_of_its_guest() {
        // A 32 GiB child at the default quarter: 64 + 8192 MiB.
        assert_eq!(
            branch_child_charge_mib(64, DEFAULT_BRANCH_CHILD_GROWTH_FRACTION, 32 * 1024),
            8256
        );
        assert_eq!(branch_child_charge_mib(64, 0.0, 32 * 1024), 64);
        assert_eq!(branch_child_charge_mib(64, 1.0, 1000), 1064);
        // Rounded up so a tiny share is never free.
        assert_eq!(branch_child_charge_mib(0, 0.25, 3), 1);
        // A 755 GiB host at 200 GiB free fits 19 such children above its reserve.
        let required = |n| branch_admission_required_mib(n, 8256, 46387, 0).unwrap();
        assert!(required(19) <= 200 * 1024);
        assert!(required(20) > 200 * 1024);
    }

    #[test]
    fn the_slices_room_is_its_cap_less_what_reclaim_cannot_free() {
        const GIB: u64 = 1 << 30;
        // worker-0 at the kill: 710 GiB cap, 709 GiB charged, of which 100 GiB
        // file pages but 90 GiB of those shmem (guest RAM): 10 GiB reclaimable
        let stat = format!(
            "anon {}\nfile {}\nshmem {}\n",
            600 * GIB,
            100 * GIB,
            90 * GIB
        );
        let free = slice_free_bytes(
            &format!("{}\n", 710 * GIB),
            &format!("{}\n", 709 * GIB),
            &stat,
        );
        assert_eq!(free, Some(11 * GIB));
        assert_eq!(
            slice_free_bytes("max\n", "1", &stat),
            None,
            "no cap, no bound"
        );
        assert_eq!(
            slice_free_bytes("10", "1", "anon 1\n"),
            None,
            "no file line, no guess"
        );
    }

    #[test]
    fn growth_owed_is_each_childs_charge_less_what_it_already_holds() {
        // 16 GiB children charged 64 MiB + 25%: 4160 MiB each.
        let charge = branch_child_charge_mib(64, 0.25, 16384);
        assert_eq!(charge, 4160);
        // Fresh, half grown, and grown past its charge (owes nothing, never negative).
        let children = [(16384, 0), (16384, 2080), (16384, 9000)];
        assert_eq!(branch_growth_owed_mib(children, 64, 0.25), 4160 + 2080);
        // No growth charge (laptops): only the boot overhead is owed until used.
        assert_eq!(
            branch_growth_owed_mib([(16384, 0), (16384, 100)], 64, 0.0),
            64
        );
        assert_eq!(branch_growth_owed_mib(std::iter::empty(), 64, 0.25), 0);
    }

    #[test]
    fn a_burst_of_batches_is_refused_once_promised_growth_fills_the_host() {
        // 2026-11-15: 722 GiB free, 45 GiB reserve, 16 GiB children charged
        // 4160 MiB each. Without the owed growth every batch saw 722 GiB free
        // and all 244 children got in; with it admission stops near 162.
        let available_mib = 722 * 1024;
        let reserve_mib = 45 * 1024;
        let per_child = branch_child_charge_mib(64, 0.25, 16384);
        let mut running: Vec<(u64, u64)> = Vec::new();
        let mut admitted = 0;
        for _batch in 0..61 {
            let owed = branch_growth_owed_mib(running.iter().copied(), 64, 0.25);
            let free = u64::saturating_sub(available_mib, owed);
            let required = branch_admission_required_mib(4, per_child, reserve_mib, 0).unwrap();
            if free >= required {
                running.extend([(16384, 0); 4]);
                admitted += 4;
            }
        }
        assert!(admitted < 244, "admitted {admitted}");
        assert!(
            admitted as u64 * per_child <= available_mib - reserve_mib,
            "promised {} MiB of {} MiB",
            admitted as u64 * per_child,
            available_mib - reserve_mib
        );
    }

    #[test]
    fn child_growth_fraction_defaults_clamps_and_rejects_junk() {
        assert_eq!(branch_child_growth_fraction(None, 0.25).unwrap(), 0.25);
        assert_eq!(branch_child_growth_fraction(None, 0.0).unwrap(), 0.0);
        // An explicit value wins over either default.
        assert_eq!(branch_child_growth_fraction(Some("0.5"), 0.0).unwrap(), 0.5);
        assert_eq!(
            branch_child_growth_fraction(Some(" 0 "), 0.25).unwrap(),
            0.0
        );
        assert_eq!(branch_child_growth_fraction(Some("3"), 0.25).unwrap(), 1.0);
        assert_eq!(branch_child_growth_fraction(Some("-1"), 0.25).unwrap(), 0.0);
        assert!(branch_child_growth_fraction(Some("NaN"), 0.25).is_err());
        assert!(branch_child_growth_fraction(Some("lots"), 0.25).is_err());
    }

    #[test]
    fn only_serve_on_a_large_host_gets_the_stricter_branch_defaults() {
        let host_reserved = |total| crate::systemd_scope::host_reserved_memory_mib(total, None);
        // 755 GiB worker under serve: host reserve + quarter-guest growth.
        let worker = 755 * 1024;
        assert_eq!(
            branch_admission_defaults(worker, true, host_reserved(worker)),
            (46387, 0.25)
        );
        // The same host from the CLI keeps the old defaults.
        assert_eq!(
            branch_admission_defaults(worker, false, host_reserved(worker)),
            (4096, 0.0)
        );
        // A 64 GiB dev box keeps them even under serve.
        let dev = 64 * 1024;
        assert_eq!(
            branch_admission_defaults(dev, true, host_reserved(dev)),
            (3276, 0.0)
        );
        // 128 GiB is the threshold.
        let edge = 128 * 1024;
        assert_eq!(
            branch_admission_defaults(edge, true, host_reserved(edge)),
            (8192, 0.25)
        );
        assert_eq!(
            branch_admission_defaults(edge - 1, true, host_reserved(edge - 1)),
            (4096, 0.0)
        );
        // SMOLVM_HOST_RESERVED_MEMORY_MB=0 leaves the old reserve on a worker.
        assert_eq!(branch_admission_defaults(worker, true, 0), (4096, 0.25));
    }

    #[test]
    fn worker_ready_assignment_carries_a_fresh_token_and_refuses_a_forged_one() {
        let token = random_worker_ready_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(token, random_worker_ready_token().unwrap());

        let mut env = vec![("LR".to_string(), "3e-4".to_string())];
        add_worker_ready_assignment(&mut env, &token, Duration::from_secs(90)).unwrap();
        assert_eq!(worker_ready_token_of(&env), Some(token.as_str()));
        assert!(env.contains(&(WORKER_READY_TIMEOUT_ENV.to_string(), "90".to_string())));

        let mut forged = vec![(
            smolvm_protocol::forkpoint::WORKER_READY_TOKEN_ENV.to_string(),
            "0".repeat(64),
        )];
        let error = add_worker_ready_assignment(&mut forged, &token, Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(error.contains("reserved"), "{error}");
        assert!(worker_ready_token_of(&[]).is_none());
    }
    use std::cell::Cell;

    #[cfg(target_os = "linux")]
    fn write_test_qcow2(path: &Path, backing: Option<&str>) {
        let mut bytes = vec![0_u8; 20];
        bytes[..4].copy_from_slice(b"QFI\xfb");
        if let Some(backing) = backing {
            bytes[8..16].copy_from_slice(&20_u64.to_be_bytes());
            bytes[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
            bytes.extend_from_slice(backing.as_bytes());
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fork_disk_depth_resolves_relative_backings_and_rejects_cycles() {
        let temp = tempfile::tempdir().unwrap();
        let raw = temp.path().join("base.raw");
        std::fs::write(&raw, vec![0_u8; 20]).unwrap();
        let middle = temp.path().join("middle.qcow2");
        let top = temp.path().join("top.qcow2");
        write_test_qcow2(&middle, Some("base.raw"));
        write_test_qcow2(&top, Some("middle.qcow2"));
        assert_eq!(qcow2_backing_depth(&top).unwrap(), 2);

        write_test_qcow2(&middle, Some("top.qcow2"));
        assert!(qcow2_backing_depth(&top)
            .unwrap_err()
            .to_string()
            .contains("cycle"));
    }

    /// A layer's VMM can name a terminal it holds as the layer's backing. The
    /// server that measures the chain refuses it without taking it as its
    /// controlling terminal, which the VMM could then hang up to kill it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_terminal_named_as_a_backing_is_refused_and_never_the_controlling_one() {
        let temp = tempfile::tempdir().unwrap();
        let top = temp.path().join("storage.qcow2");
        assert!(!crate::nofollow::takes_controlling_terminal(|terminal| {
            write_test_qcow2(&top, Some(terminal.to_str().unwrap()));
            assert!(qcow2_backing_depth(&top).is_err());
            assert!(open_disk_header(terminal).is_err());
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocating_for_another_owner_keeps_shared_layers_private() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let raw = temp.path().join("0");
        std::fs::write(&raw, [0u8; 512]).unwrap();
        let top = temp.path().join("storage.qcow2");
        write_test_qcow2(&top, Some("0"));
        let dest = temp.path().join("gen/disk");
        let meta = raw.metadata().unwrap();
        let file = stage_relocated_qcow2_backings(&top, &dest, Some(meta.uid() + 1)).unwrap();
        let private = temp.path().join("gen/0");
        assert_ne!(meta.ino(), private.metadata().unwrap().ino());
        assert_eq!(
            std::fs::read(&raw).unwrap(),
            std::fs::read(private).unwrap()
        );
        std::fs::write(&dest, []).unwrap();
        assert!(verify_rotated_layer(&file, &dest).is_err());
        std::fs::rename(top, &dest).unwrap();
        verify_rotated_layer(&file, &dest).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocating_qcow2_keeps_its_relative_backing_chain_valid() {
        use std::os::unix::fs::MetadataExt;

        let temp = tempfile::tempdir().unwrap();
        let raw = temp.path().join("0");
        std::fs::write(&raw, vec![0_u8; 20]).unwrap();
        let top = temp.path().join("storage.qcow2");
        write_test_qcow2(&top, Some("0"));

        let generation = temp.path().join("d/generation");
        std::fs::create_dir_all(&generation).unwrap();
        let relocated = generation.join("storage.base.qcow2");
        stage_relocated_qcow2_backings(&top, &relocated, None).unwrap();
        std::fs::rename(&top, &relocated).unwrap();

        assert_eq!(qcow2_backing_depth(&relocated).unwrap(), 1);
        assert_eq!(
            std::fs::metadata(&raw).unwrap().ino(),
            std::fs::metadata(generation.join("0")).unwrap().ino(),
            "backing should be preserved without copying its contents"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_clone_gets_a_formatted_marker_but_never_what_a_link_names() {
        let temp = tempfile::tempdir().unwrap();
        let golden = temp.path().join("golden");
        let clone = temp.path().join("clone");
        std::fs::create_dir_all(&golden).unwrap();
        std::fs::create_dir_all(&clone).unwrap();
        let secret = temp.path().join("secret");
        std::fs::write(&secret, b"host secret").unwrap();

        // The golden's VMM made its marker a link to a host file.
        std::os::unix::fs::symlink(&secret, golden.join("storage.formatted")).unwrap();
        copy_formatted_marker(
            &golden.join("storage.formatted"),
            &clone.join("storage.formatted"),
        );
        assert!(!clone.join("storage.formatted").exists());

        std::fs::write(golden.join("overlay.formatted"), b"1").unwrap();
        // And left a link where the clone's marker goes.
        std::os::unix::fs::symlink(&secret, clone.join("overlay.formatted")).unwrap();
        copy_formatted_marker(
            &golden.join("overlay.formatted"),
            &clone.join("overlay.formatted"),
        );
        assert_eq!(
            std::fs::read(clone.join("overlay.formatted")).unwrap(),
            b"1"
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"host secret");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocating_refuses_to_link_a_backing_root_did_not_attach() {
        let passwd = Path::new("/etc/passwd");
        if unsafe { libc::geteuid() } == 0 || !passwd.is_file() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        // A relative name that is a link the VMM left to a root-owned file:
        // the link would land in the machine's own directory, and the next
        // launch hands that directory, links and all, to the machine's uid.
        std::os::unix::fs::symlink(passwd, temp.path().join("0")).unwrap();
        let top = temp.path().join("storage.qcow2");
        write_test_qcow2(&top, Some("0"));
        // As long as a real qcow2 header.
        let mut header = std::fs::read(&top).unwrap();
        header.resize(512, 0);
        std::fs::write(&top, header).unwrap();
        let generation = temp.path().join("d/generation");
        std::fs::create_dir_all(&generation).unwrap();
        let relocated = generation.join("storage.base.qcow2");

        crate::disk_grants::enforce_on_this_thread(Some(temp.path().join("grants")));
        let refused = stage_relocated_qcow2_backings(&top, &relocated, None);
        let linked_anyway = generation.join("0").exists();
        // A chain the machine owns still relocates.
        std::fs::remove_file(temp.path().join("0")).unwrap();
        std::fs::write(temp.path().join("0"), vec![0_u8; 20]).unwrap();
        let kept = stage_relocated_qcow2_backings(&top, &relocated, None);
        crate::disk_grants::enforce_on_this_thread(None);

        let error = refused.unwrap_err().to_string();
        assert!(error.contains("did not attach"), "{error}");
        assert!(!linked_anyway, "a refused backing was linked");
        kept.unwrap();
        assert!(generation.join("0").is_file());
    }

    /// A running record carrying a build id, as every engine now writes.
    fn running_on_build(pid: u32, build: Option<&str>) -> VmRecord {
        let mut record = VmRecord::new("golden".into(), 1, 128, vec![], vec![], false);
        record.pid = Some(pid as i32);
        record.engine_build = build.map(str::to_string);
        record
    }

    /// Spawn a process that runs another binary than this test, waiting past
    /// the window between spawn() and its exec in which it is still a copy of
    /// this binary.
    #[cfg(target_os = "linux")]
    fn spawn_another_binary() -> std::process::Child {
        let other = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let own = std::fs::read_link("/proc/self/exe").unwrap();
        for _ in 0..200 {
            match std::fs::read_link(format!("/proc/{}/exe", other.id())) {
                Ok(exe) if exe != own => break,
                _ => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        other
    }

    /// The build that started the source decides, not the file its process
    /// runs: the same release installed twice (a CLI's embedded engine and an
    /// SDK's cached copy) is one build, and a source on it is branched from
    /// the other file, whatever else its record holds.
    #[test]
    fn a_source_this_build_started_is_branched() {
        assert_eq!(
            source_engine_refusal(&running_on_build(
                std::process::id(),
                Some(crate::ENGINE_BUILD)
            )),
            None
        );
        #[cfg(target_os = "linux")]
        {
            let mut other = spawn_another_binary();
            let same_build_other_file =
                source_engine_refusal(&running_on_build(other.id(), Some(crate::ENGINE_BUILD)));
            let _ = other.kill();
            let _ = other.wait();
            assert_eq!(same_build_other_file, None);
        }
        let mut stopped = running_on_build(std::process::id(), Some("0.0.1+000000000000"));
        stopped.pid = None;
        assert_eq!(
            source_engine_refusal(&stopped),
            None,
            "a record without a process is not refused here"
        );
    }

    /// A source an older engine started is branched after a roll, as long as
    /// that engine is no older than the floor and recorded the agent rootfs
    /// the machine runs on; one from before the floor, from a newer engine, or
    /// without a rootfs on record is refused and names the build.
    #[test]
    fn a_source_another_build_started_is_branched_within_the_supported_releases() {
        let refusal =
            |build: &str, own: &str, rootfs: bool| source_release_refusal(build, own, rootfs);
        assert_eq!(refusal("1.35.0+22a315c544e0", "1.37.6", true), None);
        assert_eq!(refusal("1.37.5+aaaaaaaaaaaa", "1.37.6", true), None);
        assert_eq!(
            refusal("1.37.6+aaaaaaaaaaaa", "1.37.6", true),
            None,
            "two builds of one release"
        );
        assert_eq!(refusal(BRANCH_SOURCE_FLOOR, "2.0.0", true), None);
        assert_eq!(
            refusal("1.9.0+aaaaaaaaaaaa", "1.37.6", true).as_deref(),
            Some("smolvm 1.9.0+aaaaaaaaaaaa"),
            "releases compare as numbers, not text"
        );
        assert!(refusal("1.34.4+aaaaaaaaaaaa", "1.37.6", true).is_some());
        assert!(refusal("1.37.7+aaaaaaaaaaaa", "1.37.6", true)
            .unwrap()
            .contains("newer than this engine"));
        assert!(refusal("1.35.0+22a315c544e0", "1.37.6", false)
            .unwrap()
            .contains("agent rootfs"));
        for unreadable in ["", "unknown", "1.37", "1.37.6.1+aaaa", "v1.37.6"] {
            assert!(
                refusal(unreadable, "1.37.6", true).is_some(),
                "{unreadable}"
            );
        }

        let mut record = running_on_build(std::process::id(), Some("0.0.1+000000000000"));
        record.agent_rootfs_digest = Some(format!("sha256:{}", "1".repeat(64)));
        assert_eq!(
            source_engine_refusal(&record).as_deref(),
            Some("smolvm 0.0.1+000000000000")
        );
    }

    #[test]
    fn a_release_is_read_from_a_build_or_a_version() {
        assert_eq!(release_of("1.37.6+1da10925cec6"), Some((1, 37, 6)));
        assert_eq!(release_of("1.37.6"), Some((1, 37, 6)));
        assert_eq!(release_of("1.38.0-rc.1+abc"), Some((1, 38, 0)));
        assert_eq!(release_of(crate::ENGINE_BUILD), release_of(crate::VERSION));
        assert!(release_of(crate::VERSION) >= release_of(BRANCH_SOURCE_FLOOR));
        assert_eq!(release_of("1.37"), None);
        assert_eq!(release_of("unknown"), None);
    }

    /// A record from an engine that did not record its build falls back to the
    /// binary: a process running this very binary is this engine's; one running
    /// any other binary, as a VM left over from before an upgrade does, is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_source_on_another_engine_binary_is_told_apart() {
        assert_eq!(
            source_engine_refusal(&running_on_build(std::process::id(), None)),
            None
        );
        let mut other = spawn_another_binary();
        let differs = source_engine_refusal(&running_on_build(other.id(), None));
        let sleep_bin = std::fs::read_link(format!("/proc/{}/exe", other.id())).unwrap();
        // An embedding SDK boots VMs with its helper, not the host process: a
        // VM running that helper is this engine's, whatever the host runs.
        let helper_is_this_engine = !process_runs_another_binary(other.id() as i32, &sleep_bin);
        let host_is_not_the_helper =
            process_runs_another_binary(std::process::id() as i32, &sleep_bin);
        let _ = other.kill();
        let _ = other.wait();
        assert!(differs.is_some());
        assert!(helper_is_this_engine);
        assert!(host_is_not_the_helper);
        assert_eq!(
            source_engine_refusal(&running_on_build(i32::MAX as u32, None)),
            None,
            "an unreadable process is not refused"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_fork_refuses_an_unbounded_disk_chain() {
        let chain_of = |depth: usize| {
            let temp = tempfile::tempdir().unwrap();
            let raw = temp.path().join("base.raw");
            std::fs::write(&raw, vec![0_u8; 20]).unwrap();
            let mut backing = "base.raw".to_string();
            for index in 0..depth {
                let name = if index + 1 == depth {
                    crate::data::storage::STORAGE_DISK_FILENAME.replace(".raw", ".qcow2")
                } else {
                    format!("layer-{index}.qcow2")
                };
                write_test_qcow2(&temp.path().join(&name), Some(&backing));
                backing = name;
            }
            temp
        };
        // Past the depth compaction keeps chains under, a branch still goes
        // ahead: the generation it makes is flattened once it commits.
        let deep = chain_of(MAX_FORK_DISK_CHAIN_DEPTH);
        ensure_fork_disk_chain_is_bounded(deep.path()).unwrap();
        let runaway = chain_of(HARD_FORK_DISK_CHAIN_DEPTH);
        let error = ensure_fork_disk_chain_is_bounded(runaway.path()).unwrap_err();
        assert!(error.to_string().contains("the limit is 64"), "{error}");
        assert!(matches!(
            error,
            Error::Agent {
                kind: crate::error::AgentErrorKind::Conflict,
                ..
            }
        ));
    }

    #[cfg(target_os = "linux")]
    fn write_test_guardian_manifest(snapshot_dir: &Path, pid: i32, start_time: u64) {
        let socket = snapshot_dir.join(GUARDIAN_SOCKET_NAME);
        let socket = std::os::unix::ffi::OsStrExt::as_bytes(socket.as_os_str());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&GUARDIAN_MANIFEST_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&pid.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&start_time.to_le_bytes());
        bytes.extend_from_slice(&(socket.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&[7_u8; 32]);
        bytes.extend_from_slice(socket);
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        bytes.extend_from_slice(&4096_u64.to_le_bytes());
        std::fs::write(snapshot_dir.join("manifest.bin"), bytes).unwrap();
    }

    /// A machine's control socket swapped for a link to another machine's
    /// is refused: no command reaches the other machine.
    #[cfg(unix)]
    #[test]
    fn a_linked_control_socket_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let other = temp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(other.join("control.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir(&machine).unwrap();
        std::os::unix::fs::symlink(other.join("control.sock"), machine.join("control.sock"))
            .unwrap();
        let error = control_socket_cmd_with_timeout(
            &machine.join("control.sock"),
            "STATUS",
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("connect control socket"),
            "{error}"
        );
        assert!(
            listener.accept().is_err(),
            "nothing connected to the other socket"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_cleanup_terminates_only_the_recorded_guardian_generation() {
        use std::process::Command;

        let temp = tempfile::tempdir().unwrap();
        // in a machine directory of this user's, as smolvm lays snapshots out
        let snapshot = temp.path().join("machine").join("s").join("generation");
        std::fs::create_dir_all(&snapshot).unwrap();
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        let start_time = crate::process::process_start_time(pid).unwrap();
        write_test_guardian_manifest(&snapshot, pid, start_time);
        let reaper = std::thread::spawn(move || child.wait().unwrap());

        stop_snapshot_guardian(&snapshot).unwrap();
        let status = reaper.join().unwrap();
        assert!(!status.success());
        assert!(!crate::process::is_alive(pid));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guardian_cleanup_rejects_a_socket_outside_the_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let snapshot = temp.path().join("generation");
        std::fs::create_dir(&snapshot).unwrap();
        write_test_guardian_manifest(&snapshot, std::process::id() as i32, 1);
        let mut bytes = std::fs::read(snapshot.join("manifest.bin")).unwrap();
        let socket = b"/tmp/escaped.sock";
        bytes[32..36].copy_from_slice(&(socket.len() as u32).to_le_bytes());
        bytes.truncate(72);
        bytes.extend_from_slice(socket);
        std::fs::write(snapshot.join("manifest.bin"), bytes).unwrap();
        assert!(snapshot_guardian_identity(&snapshot).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn fork_source_lock_serializes_independent_open_handles() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source.lock");
        let first = ForkSourceLock::acquire_at(&path).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let waiter_path = path.clone();
        let waiter = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let _second = ForkSourceLock::acquire_at(&waiter_path).unwrap();
            acquired_tx.send(()).unwrap();
        });

        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            acquired_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "a second fork transaction must wait for the first"
        );
        drop(first);
        acquired_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();
    }

    /// A forced stop or delete ends a start that holds the lock, by killing the
    /// process its machine booted, but nothing else that holds it, and not when
    /// the delete is going to be refused.
    #[test]
    #[cfg(unix)]
    fn only_a_start_is_ended_to_take_its_lock_by_force() {
        let name = format!("forced-lock-{}", std::process::id());
        let dir = vm_data_dir(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut vmm = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        let pid = vmm.id() as i32;
        let started = crate::process::process_start_time(pid).unwrap();
        std::fs::write(dir.join("agent.pid"), format!("{pid}\n{started}\n")).unwrap();

        let fork = lock_fork_source(&name).unwrap();
        assert!(!end_start_in_progress(&name), "a fork is never cut short");
        drop(fork);
        let start = lock_fork_source_to_start(&name).unwrap();
        drop(start);
        assert!(!end_start_in_progress(&name), "the mark goes with the lock");

        let start = lock_fork_source_to_start(&name).unwrap();
        let (kept, ended) = std::thread::scope(|scope| {
            let refused = scope.spawn(|| drop(lock_fork_source_by_force(&name, || false)));
            std::thread::sleep(START_PATIENCE + Duration::from_secs(1));
            let kept = vmm.try_wait().unwrap().is_none();
            let forced = scope.spawn(|| drop(lock_fork_source_by_force(&name, || true)));
            let ended = std::time::Instant::now();
            // The start waits on its guest, and fails once that is gone.
            vmm.wait().unwrap();
            let ended = ended.elapsed();
            drop(start);
            forced.join().unwrap();
            refused.join().unwrap();
            (kept, ended)
        });
        assert!(kept, "a start was ended for a delete that is refused");
        assert!(ended >= START_PATIENCE, "ended after only {ended:?}");
        assert!(ended < START_PATIENCE * 6, "ended after {ended:?}");

        std::fs::remove_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(start_mark_path(&name));
        let _ = std::fs::remove_file(fork_source_lock_path(&name));
    }

    /// A lock file names its machine, and the sweep must recover that name the
    /// same way the path builds it -- including names containing dots, which the
    /// `.<name>.fork-operation.lock` shape makes ambiguous to a naive split.
    #[test]
    fn a_lock_files_owner_round_trips_through_its_path() {
        for source in [
            "golden",
            "worker.one",
            "a.b.c",
            "trailing.lock",
            "odd.fork-operation",
            "odd.fork-operation.pause-operation",
        ] {
            assert_eq!(
                fork_source_lock_owner(&fork_source_lock_path(source)).as_deref(),
                Some(source)
            );
            assert_eq!(
                fork_source_lock_owner(&saved_execution_lock_path(source)).as_deref(),
                Some(source)
            );
            assert_eq!(
                fork_source_lock_owner(&start_mark_path(source)).as_deref(),
                Some(source)
            );
        }
        assert_eq!(fork_source_lock_owner(Path::new("/vms/notalock")), None);
        assert_eq!(
            fork_source_lock_owner(Path::new("/vms/.fork-operation.lock")),
            None
        );
    }

    /// The leak this sweep exists to stop: the lock outlives its machine because
    /// it is deliberately a sibling of the data directory, so deleting the
    /// machine never takes it.
    #[test]
    fn an_orphaned_lock_is_swept() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(".gone.fork-operation.lock");
        std::fs::write(&lock, b"").unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(
            !lock.exists(),
            "a lock whose machine is gone must be removed"
        );
    }

    /// Pausing a machine takes a second sibling lock, which its deletion must
    /// not leave behind either.
    #[test]
    fn an_orphaned_pause_operation_lock_is_swept() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join(".gone.fork-operation.pause-operation.lock");
        let alive = dir
            .path()
            .join(".alive.fork-operation.pause-operation.lock");
        std::fs::write(&gone, b"").unwrap();
        std::fs::write(&alive, b"").unwrap();
        std::fs::create_dir_all(dir.path().join(crate::agent::vm_dir_hash("alive"))).unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(
            !gone.exists(),
            "a pause lock whose machine is gone must be removed"
        );
        assert!(
            alive.exists(),
            "a live machine's pause lock must not be swept"
        );
    }

    /// An in-flight pause or resume holds its lock after the machine is gone
    /// as well, and the sweep must leave it to them.
    #[cfg(unix)]
    #[test]
    fn a_held_pause_operation_lock_is_never_swept() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(".busy.fork-operation.pause-operation.lock");
        std::fs::write(&lock, b"").unwrap();
        let held = ForkSourceLock::acquire_at(&lock).unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(lock.exists(), "an in-flight pause's lock must not be swept");
        drop(held);
        prune_orphaned_fork_source_locks_in(dir.path());
        assert!(!lock.exists(), "once released it is sweepable");
    }

    /// A machine that still exists is still forkable, so its lock must survive.
    /// The data directory is hash-named, so the sweep has to hash the recovered
    /// name rather than look for a directory called after it.
    #[test]
    fn a_live_machines_lock_survives_the_sweep() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(".alive.fork-operation.lock");
        std::fs::write(&lock, b"").unwrap();
        std::fs::create_dir_all(dir.path().join(crate::agent::vm_dir_hash("alive"))).unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(lock.exists(), "a live machine's lock must not be swept");
    }

    /// The race the sibling placement exists to prevent: unlinking a lock that a
    /// fork is holding would let the next fork create a fresh inode and run in
    /// parallel. Holding it must therefore veto the sweep even when the machine
    /// directory is already gone -- which is exactly the ordering a delete
    /// racing an in-flight fork produces.
    ///
    /// Note this holds *within* one process too: flock conflicts with the holder
    /// across a second descriptor, not just across processes. `delete_vm` takes
    /// this same lock for its whole transaction, so it must drop the guard before
    /// sweeping or it vetoes the very file it is trying to clean up.
    #[cfg(unix)]
    #[test]
    fn a_held_lock_is_never_swept_even_without_its_machine() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join(".busy.fork-operation.lock");
        std::fs::write(&lock, b"").unwrap();
        let held = ForkSourceLock::acquire_at(&lock).unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(lock.exists(), "an in-flight fork's lock must not be swept");
        drop(held);
        prune_orphaned_fork_source_locks_in(dir.path());
        assert!(!lock.exists(), "once released it is sweepable");
    }

    /// Unrelated files sharing the directory must be left alone -- the sweep
    /// runs in the VM cache root, which holds every machine's data directory.
    #[test]
    fn the_sweep_touches_nothing_but_lock_files() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bystanders = [".hidden", "machine-dir-ish", "name.lock", "_shared"];
        for f in bystanders {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }

        prune_orphaned_fork_source_locks_in(dir.path());

        for f in bystanders {
            assert!(dir.path().join(f).exists(), "{f} must survive the sweep");
        }
    }

    #[test]
    fn a_paused_disks_record_is_swept_with_its_machine() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("0123abcd");
        std::fs::create_dir(&live).unwrap();
        let kept = dir.path().join(".0123abcd.paused-disks");
        let orphan = dir.path().join(".4567ef01.paused-disks");
        std::fs::write(&kept, b"x").unwrap();
        std::fs::write(&orphan, b"x").unwrap();

        prune_orphaned_fork_source_locks_in(dir.path());

        assert!(kept.exists(), "a live machine's record must survive");
        assert!(
            !orphan.exists(),
            "a deleted machine's record must be removed"
        );
    }

    #[test]
    fn dotted_machine_names_have_distinct_fork_locks() {
        assert_ne!(
            fork_source_lock_path("worker.one"),
            fork_source_lock_path("worker.two")
        );
    }

    // Per-fork parameters double as env var names and dotenv file lines, so
    // keys must be valid identifiers and values single-line — anything else
    // must be rejected up front, before the golden is frozen.
    #[test]
    fn fork_env_validation_accepts_identifiers_and_rejects_junk() {
        let ok = vec![
            ("LR".to_string(), "3e-4".to_string()),
            ("_SEED".to_string(), "42".to_string()),
            (
                "TASK_2".to_string(),
                "spaces and = are fine in values".to_string(),
            ),
        ];
        assert!(validate_fork_env(&ok).is_ok());

        for (k, v) in [
            ("2LR", "x"),
            ("", "x"),
            ("A-B", "x"),
            ("K", "line1\nline2"),
            ("K", "cr\rvalue"),
        ] {
            assert!(
                validate_fork_env(&[(k.to_string(), v.to_string())]).is_err(),
                "expected rejection for key={k:?} value={v:?}"
            );
        }
    }

    #[test]
    fn paused_golden_reuses_the_proven_forkpoint_for_refill() {
        assert!(fork_base_already_paused("OK paused\n"));
        assert!(!fork_base_already_paused("OK running\n"));
        assert!(!fork_base_already_paused("ERR not forkable\n"));
    }

    #[test]
    fn golden_rollback_reapplies_a_completed_checkpoint_only() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(golden_resume_command(temp.path()).unwrap(), "RESUME");

        std::fs::write(temp.path().join("checkpoint.bin"), b"checkpoint").unwrap();
        assert_eq!(
            golden_resume_command(temp.path()).unwrap(),
            format!("ROLLBACK_FORK {}", temp.path().display())
        );

        std::fs::remove_file(temp.path().join("checkpoint.bin")).unwrap();
        std::fs::create_dir(temp.path().join("checkpoint.bin")).unwrap();
        assert!(golden_resume_command(temp.path()).is_err());
    }

    #[test]
    fn golden_rollback_refuses_to_invalidate_a_live_clones_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let golden = VmRecord::new("golden".into(), 2, 1024, vec![], vec![], false);
        db.insert_vm("golden", &golden).unwrap();
        let mut clone = VmRecord::new("clone".into(), 2, 1024, vec![], vec![], false);
        clone.golden = Some("golden".into());
        db.insert_vm("clone", &clone).unwrap();
        let snapshot = temp.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();

        let error = rollback_retained_fork_snapshot(&db, "golden", &snapshot, true)
            .expect_err("a live clone must keep its checkpoint");

        assert!(error.to_string().contains("1 live clone(s)"));
        assert!(snapshot.exists());
    }

    #[test]
    fn forkpoint_profile_parses_optional_cuda_preload_hint() {
        assert_eq!(
            parse_forkpoint_profile(b"smolvm-forkpoint-v1\n"),
            ForkpointProfile::default()
        );
        assert!(
            parse_forkpoint_profile(b"smolvm-forkpoint-v1\ncuda-preload-modules\n")
                .cuda_preload_modules
        );
        assert!(!parse_forkpoint_profile(b"cuda-preload-modules-extra\n").cuda_preload_modules);
    }

    #[test]
    fn retained_snapshot_requires_the_same_paused_golden_process() {
        let temp = tempfile::tempdir().unwrap();
        let snapshot_root = temp.path().join("s");
        let snapshot_path = snapshot_root.join("a1b2c3d4");
        std::fs::create_dir_all(&snapshot_path).unwrap();
        let snapshot = RetainedForkSnapshot {
            path: snapshot_path,
            golden_pid: 123,
            golden_pid_start_time: 456,
        };
        let mut golden = VmRecord::new("golden".into(), 2, 1024, vec![], vec![], false);
        golden.pid = Some(123);
        golden.pid_start_time = Some(456);

        assert!(retained_snapshot_is_reusable(
            &golden,
            true,
            &snapshot_root,
            &snapshot
        ));
        assert!(retained_snapshot_matches_golden(
            &golden,
            &snapshot_root,
            &snapshot
        ));
        assert!(!retained_snapshot_is_reusable(
            &golden,
            false,
            &snapshot_root,
            &snapshot
        ));
        std::fs::write(
            snapshot.path.join("source-continues-v1"),
            b"source-continues-v1\n",
        )
        .unwrap();
        assert!(retained_snapshot_is_reusable(
            &golden,
            false,
            &snapshot_root,
            &snapshot
        ));
        golden.pid_start_time = Some(457);
        assert!(!retained_snapshot_matches_golden(
            &golden,
            &snapshot_root,
            &snapshot
        ));
        assert!(!retained_snapshot_is_reusable(
            &golden,
            true,
            &snapshot_root,
            &snapshot
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncommitted_disk_generation_rollback_is_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        let gdir = temp.path().join("golden");
        let snapshot = gdir.join("s").join("0123abcd");
        let generation = gdir.join("d").join("0123abcd");
        std::fs::create_dir_all(&snapshot).unwrap();
        std::fs::create_dir_all(&generation).unwrap();
        let active = gdir.join("overlay.qcow2");
        let base = generation.join("overlay.base.qcow2");
        std::fs::write(&active, b"unused-overlay").unwrap();
        std::fs::write(&base, b"live-source-disk").unwrap();
        std::fs::write(
            snapshot.join("generation-disks.tsv"),
            format!("overlay.raw\t{}\tqcow2\n", base.display()),
        )
        .unwrap();

        rollback_uncommitted_disk_generation(&gdir, &snapshot).unwrap();
        assert_eq!(std::fs::read(&active).unwrap(), b"live-source-disk");
        assert!(!generation.exists());

        rollback_uncommitted_disk_generation(&gdir, &snapshot).unwrap();
        assert_eq!(std::fs::read(&active).unwrap(), b"live-source-disk");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_removes_only_uncommitted_generations() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let gdir = temp.path().join("golden");
        let snapshot_root = gdir.join("s");
        let abandoned = snapshot_root.join("0123abcd");
        let committed = snapshot_root.join("89abcdef");
        let abandoned_disk = gdir.join("d").join("0123abcd");
        std::fs::create_dir_all(&abandoned).unwrap();
        std::fs::create_dir_all(&committed).unwrap();
        std::fs::create_dir_all(&abandoned_disk).unwrap();
        let active = gdir.join("overlay.qcow2");
        let base = abandoned_disk.join("overlay.base.qcow2");
        std::fs::write(&active, b"unused").unwrap();
        std::fs::write(&base, b"source").unwrap();
        for snapshot in [&abandoned, &committed] {
            std::fs::write(
                snapshot.join("generation-disks.tsv"),
                format!("overlay.raw\t{}\tqcow2\n", base.display()),
            )
            .unwrap();
        }
        std::fs::write(
            committed.join("source-continues-v1"),
            b"source-continues-v1\n",
        )
        .unwrap();
        db.set_retained_fork_snapshot(
            "golden",
            &RetainedForkSnapshot {
                path: abandoned.clone(),
                golden_pid: 1,
                golden_pid_start_time: 1,
            },
        )
        .unwrap();

        recover_uncommitted_generations(&db, "golden", &gdir, &snapshot_root).unwrap();

        assert!(!abandoned.exists());
        assert!(committed.exists());
        assert_eq!(std::fs::read(active).unwrap(), b"source");
        assert!(db.retained_fork_snapshot("golden").unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn generation_gc_preserves_retained_and_live_clone_snapshots() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let snapshot_root = temp.path().join("s");
        let retained_path = snapshot_root.join("11111111");
        let live_path = snapshot_root.join("22222222");
        let stale_path = snapshot_root.join("33333333");
        for path in [&retained_path, &live_path, &stale_path] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::write(path.join("source-continues-v1"), b"source-continues-v1\n").unwrap();
        }
        let mut clone = VmRecord::new("clone".into(), 1, 128, vec![], vec![], false);
        clone.golden = Some("golden".into());
        clone.fork_generation = Some("22222222".into());
        db.insert_vm("clone", &clone).unwrap();
        let retained = RetainedForkSnapshot {
            path: retained_path.clone(),
            golden_pid: 1,
            golden_pid_start_time: 1,
        };

        gc_unreferenced_fork_generations(&db, "golden", &snapshot_root, Some(&retained)).unwrap();

        assert!(retained_path.exists());
        assert!(live_path.exists());
        assert!(!stale_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lineage_accounting_counts_only_referenced_committed_generations() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let root = temp.path().join("s");
        for generation in ["11111111", "22222222"] {
            let path = root.join(generation);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("source-continues-v1"), b"source-continues-v1\n").unwrap();
        }
        std::fs::create_dir_all(root.join("33333333")).unwrap();
        let malformed = root.join("not-a-generation");
        std::fs::create_dir_all(&malformed).unwrap();
        std::fs::write(
            malformed.join("source-continues-v1"),
            b"source-continues-v1\n",
        )
        .unwrap();

        let mut child = VmRecord::new("child".into(), 1, 128, vec![], vec![], false);
        child.golden = Some("golden".into());
        child.fork_generation = Some("11111111".into());
        db.insert_vm("child", &child).unwrap();
        let retained = RetainedForkSnapshot {
            path: root.join("22222222"),
            golden_pid: 1,
            golden_pid_start_time: 1,
        };

        assert_eq!(
            referenced_fork_generation_count(&db, "golden", &root, Some(&retained)).unwrap(),
            2
        );
        db.remove_vm("child").unwrap();
        assert_eq!(
            referenced_fork_generation_count(&db, "golden", &root, Some(&retained)).unwrap(),
            1,
            "unreferenced committed directories must not expand a VM's cgroup"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lineage_memory_ceiling_includes_each_retained_guest_generation() {
        let mut record = VmRecord::new("golden".into(), 2, 1024, vec![], vec![], false);
        assert_eq!(
            fork_lineage_memory_limit_bytes(&record, 2).unwrap(),
            4864 * 1024 * 1024
        );

        record.cuda = true;
        assert_eq!(
            fork_lineage_memory_limit_bytes(&record, 2).unwrap(),
            4864 * 1024 * 1024
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checkpoint_memory_ownership_is_counted_and_unknown_status_fails_closed() {
        for state in ["preparing", "ready", "finishing"] {
            assert_eq!(
                checkpoint_memory_units(&format!("OK {state}\n")).unwrap(),
                1
            );
        }
        for reply in [
            "OK memory_released\n",
            "ERR EINVAL unknown command\n",
            "ERR EINVAL snapshot dir required\n",
        ] {
            assert_eq!(checkpoint_memory_units(reply).unwrap(), 0);
        }
        for reply in [
            "",
            "OK",
            "OK durable",
            "ERR EIO disconnected",
            "OK finishing\nOK memory_released",
        ] {
            assert!(checkpoint_memory_units(reply).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lineage_reclaim_threshold_tracks_growth_and_collection() {
        let record = VmRecord::new("golden".into(), 2, 1024, vec![], vec![], false);
        let base = fork_lineage_memory_budget(&record, 0).unwrap();
        for generations in [1, 2, 8, 32, 8, 2, 0] {
            let budget = fork_lineage_memory_budget(&record, generations).unwrap();
            let retained = generations * 1024 * 1024 * 1024;
            assert_eq!(budget.high_bytes, base.high_bytes + retained);
            assert_eq!(budget.max_bytes, base.max_bytes + retained);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_ram_backing_belongs_only_to_the_recorded_vmm_process() {
        let mut record = VmRecord::new("golden".into(), 2, 1024, vec![], vec![], false);
        assert!(!source_has_private_ram_backing(&record));

        record.pid_start_time = Some(123);
        record.fork_lineage_pid_start_time = Some(123);
        assert!(source_has_private_ram_backing(&record));

        record.pid_start_time = Some(124);
        assert!(
            !source_has_private_ram_backing(&record),
            "a restarted VMM must not inherit the previous process's RAM allowance"
        );
    }

    #[test]
    fn a_frozen_source_may_stop_once_its_clones_are_stopped() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let snapshot_root = temp.path().join("s");

        let mut stopped = VmRecord::new("stopped".into(), 1, 128, vec![], vec![], false);
        stopped.golden = Some("golden".into());
        stopped.fork_generation = Some("22222222".into());
        db.insert_vm("stopped", &stopped).unwrap();
        assert_eq!(
            restart_blocking_dependent_clones_in(&db, "golden", &snapshot_root).unwrap(),
            vec!["stopped".to_string()],
            "the source still may not run again under it"
        );
        assert!(
            stop_blocking_dependent_clones_in(&db, "golden", &snapshot_root)
                .unwrap()
                .is_empty(),
            "a stopped clone maps nothing of the source"
        );

        // a clone whose VMM is alive (this test process stands in for it)
        let pid = std::process::id();
        let mut running = VmRecord::new("running".into(), 1, 128, vec![], vec![], false);
        running.golden = Some("golden".into());
        running.fork_generation = Some("22222222".into());
        running.pid = Some(pid as _);
        running.pid_start_time = crate::process::process_start_time(pid as _);
        db.insert_vm("running", &running).unwrap();
        assert_eq!(
            stop_blocking_dependent_clones_in(&db, "golden", &snapshot_root).unwrap(),
            vec!["running".to_string()]
        );
    }

    #[test]
    fn restart_guard_allows_live_pivoted_generations_and_blocks_legacy_ones() {
        let temp = tempfile::tempdir().unwrap();
        let db = SmolvmDb::open_at(&temp.path().join("test.db")).unwrap();
        let snapshot_root = temp.path().join("s");
        let live_generation = snapshot_root.join("11111111");
        std::fs::create_dir_all(&live_generation).unwrap();
        std::fs::write(
            live_generation.join("source-continues-v1"),
            b"source-continues-v1\n",
        )
        .unwrap();

        let mut safe = VmRecord::new("safe".into(), 1, 128, vec![], vec![], false);
        safe.golden = Some("golden".into());
        safe.fork_generation = Some("11111111".into());
        db.insert_vm("safe", &safe).unwrap();

        let mut legacy = VmRecord::new("legacy".into(), 1, 128, vec![], vec![], false);
        legacy.golden = Some("golden".into());
        legacy.fork_generation = Some("22222222".into());
        db.insert_vm("legacy", &legacy).unwrap();

        assert_eq!(
            restart_blocking_dependent_clones_in(&db, "golden", &snapshot_root).unwrap(),
            vec!["legacy".to_string()]
        );

        db.remove_vm("legacy").unwrap();
        assert!(
            restart_blocking_dependent_clones_in(&db, "golden", &snapshot_root)
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn atomic_snapshot_metadata_never_overwrites_a_published_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("generation-disks.tsv");
        atomic_write_snapshot_file(&path, b"first\n").unwrap();
        let error = atomic_write_snapshot_file(&path, b"second\n").unwrap_err();
        assert!(error.to_string().contains("snapshot metadata"));
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = std::fs::metadata(&path).unwrap();
        let parent = std::fs::metadata(temp.path()).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.uid(), parent.uid());
        assert_eq!(metadata.gid(), parent.gid());
        assert!(!temp.path().join("generation-disks.tsv.partial").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to verify isolated VMM ownership"]
    fn snapshot_metadata_is_readable_only_by_its_isolated_owner() {
        use std::os::unix::{fs::PermissionsExt, process::CommandExt};
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
        let root = temp.path().join("s");
        let generation = root.join("generation");
        std::fs::create_dir_all(&generation).unwrap();
        let pinned = crate::nofollow::pin_dir(temp.path(), &["s"], false).unwrap();
        prepare_isolated_snapshot_permissions(&pinned, "generation").unwrap();
        crate::process::chown_tree(&generation, 2_000_000, 2_000_000).unwrap();
        let metadata = generation.join("block-pivots.tsv");
        atomic_write_snapshot_file(&metadata, b"storage\t/private/disk\n").unwrap();
        let read = |uid| {
            std::process::Command::new("/bin/cat")
                .arg(&metadata)
                .uid(uid)
                .gid(uid)
                .output()
                .unwrap()
        };
        let owner = read(2_000_000);
        assert!(owner.status.success(), "{:?}", owner.stderr);
        assert_eq!(owner.stdout, b"storage\t/private/disk\n");
        assert!(!read(2_000_001).status.success());
    }

    #[test]
    fn retained_snapshot_path_must_be_a_direct_real_checkpoint_directory() {
        let temp = tempfile::tempdir().unwrap();
        let snapshot_root = temp.path().join("s");
        std::fs::create_dir_all(&snapshot_root).unwrap();
        let valid = snapshot_root.join("0123abcd");
        std::fs::create_dir(&valid).unwrap();

        assert!(reusable_snapshot_path(&snapshot_root, &valid));
        assert!(!reusable_snapshot_path(
            &snapshot_root,
            &snapshot_root.join("short")
        ));
        assert!(!reusable_snapshot_path(
            &snapshot_root,
            &temp.path().join("0123abcd")
        ));
    }

    #[test]
    fn fork_env_renders_one_pair_per_line() {
        let env = vec![
            ("LR".to_string(), "3e-4".to_string()),
            ("NOTE".to_string(), "a=b c".to_string()),
        ];
        assert_eq!(render_fork_env(&env), "LR=3e-4\nNOTE=a=b c\n");
        assert_eq!(render_fork_env(&[]), "");
    }

    /// The sourceable form must survive the values the dotenv form cannot:
    /// spaces, `=`, and single quotes — and export everything, so an `exec`'d
    /// workload sees it after a plain `. /etc/smolvm/branch-env`.
    #[test]
    fn branch_env_is_exported_and_quoted_for_any_admissible_value() {
        let env = vec![
            ("SMOLVM_BRANCH_NAME".to_string(), "agent-3".to_string()),
            ("NOTE".to_string(), "a=b c".to_string()),
            ("Q".to_string(), "it's".to_string()),
        ];
        assert_eq!(
            render_branch_env(&env),
            "export SMOLVM_BRANCH_NAME='agent-3'\nexport NOTE='a=b c'\nexport Q='it'\\''s'\n"
        );
        assert_eq!(render_branch_env(&[]), "");
        // The install fragment embeds it in a quoted heredoc and moves it into place atomically.
        let frag = branch_env_install_fragment("/etc/smolvm/branch-env", &env);
        // `&& mv` on the heredoc line, body after it, delimiter last: the
        // rename is conditional on the write, and a caller's `&&` chain holds.
        assert!(frag.starts_with(
            "cat > '/etc/smolvm/branch-env.tmp' <<'SMOLVM_BRANCH_ENV_EOF' && mv '/etc/smolvm/branch-env.tmp' '/etc/smolvm/branch-env'\n"
        ));
        assert!(frag.contains("export NOTE='a=b c'\n"));
        assert!(frag.ends_with("SMOLVM_BRANCH_ENV_EOF\n"));
        // And it really runs: a failed write must not leave the target behind.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("branch-env");
        let ok = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &branch_env_install_fragment(target.to_str().unwrap(), &env),
            ])
            .status()
            .unwrap();
        assert!(ok.success());
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            render_branch_env(&env)
        );
        assert!(
            !target.with_extension("tmp").exists() && !dir.path().join("branch-env.tmp").exists()
        );
    }

    #[test]
    fn assignment_env_overrides_only_matching_pool_values() {
        let initial = vec![
            ("SMOLVM_FORK_INDEX".to_string(), "2".to_string()),
            ("LR".to_string(), "1e-4".to_string()),
        ];
        let assignment = vec![
            ("LR".to_string(), "3e-4".to_string()),
            ("DATASET".to_string(), "math".to_string()),
        ];
        assert_eq!(
            merge_fork_env(&initial, &assignment),
            vec![
                ("SMOLVM_FORK_INDEX".to_string(), "2".to_string()),
                ("LR".to_string(), "3e-4".to_string()),
                ("DATASET".to_string(), "math".to_string()),
            ]
        );
    }

    #[cfg(unix)]
    #[cfg(unix)]
    #[cfg(unix)]
    #[test]
    fn successful_activation_is_persisted_as_one_shot() {
        let mut record = VmRecord::new("slot-0".to_string(), 2, 1024, vec![], vec![], false);
        record.forkpoint_held = true;
        record.env = vec![
            ("BASE".to_string(), "keep".to_string()),
            ("LR".to_string(), "1e-4".to_string()),
        ];
        let assignment = vec![("LR".to_string(), "3e-4".to_string())];
        let merged = vec![("LR".to_string(), "3e-4".to_string())];

        record_fork_activation(&mut record, &assignment, merged.clone());

        assert!(!record.forkpoint_held);
        assert_eq!(record.fork_env, merged);
        assert_eq!(
            record.env,
            vec![
                ("BASE".to_string(), "keep".to_string()),
                ("LR".to_string(), "3e-4".to_string()),
            ]
        );
    }

    // Fix 1: the re-mint script must regenerate the per-machine on-disk secrets
    // that a wholesale CoW disk clone would otherwise share across tenants —
    // above all the SSH host keys.
    fn bare_vm_record() -> VmRecord {
        VmRecord::new("clone-a".to_string(), 1, 512, vec![], vec![], false)
    }

    fn image_record() -> VmRecord {
        let mut record = bare_vm_record();
        record.image = Some("alpine:latest".to_string());
        record
    }

    #[test]
    fn rejuvenation_runs_a_plain_shell_that_leaves_no_orphan() {
        let script =
            build_rejuvenation_script("clone-a", "deadbeef", 1_700_000_000, &image_record(), false);
        let command = rejuvenation_command(script.clone());

        // Anything that outlives the script is reparented to init.krun, and
        // reaping it can reboot the guest; the agent enforces the deadline.
        assert_eq!(command[..2], ["/bin/sh".to_string(), "-c".to_string()]);
        assert_eq!(command[2], script);
        assert_eq!(command.len(), 3);
        assert!(!script.contains("timeout"), "{script}");
        assert!(!script.contains("nohup"), "{script}");
        assert!(!script.contains(" & "), "{script}");
    }

    /// A write that fails for want of space ends the script with exit 1 and no
    /// reason; the machine's owner has to be told which it was.
    #[cfg(unix)]
    #[test]
    fn a_re_mint_that_fails_on_a_full_disk_says_so() {
        use std::os::unix::fs::PermissionsExt;
        let run = |dd: &str, body: &str| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("etc")).unwrap();
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            std::fs::write(bin.join("dd"), format!("#!/bin/sh\n{dd}\n")).unwrap();
            std::fs::set_permissions(bin.join("dd"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let trap = rejuvenation_full_disk_trap(dir.path().to_str().unwrap());
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("set -e; {trap}{body}")])
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .output()
                .unwrap();
            let left = dir.path().join("etc/.smolvm-space").exists();
            assert!(!left, "nothing is left behind");
            (out.status.code().unwrap(), out.stderr)
        };
        let full = "echo 'dd: error writing: No space left on device' >&2; exit 1";

        let (code, said) = run(full, "false; true");
        assert_eq!(code, 1);
        assert_eq!(
            rejuvenation_exit_error(code, &said),
            RejuvenateError::DiskFull
        );
        // Another failure keeps its own status and reason.
        let (code, said) = run("exit 0", "echo 'no ssh-keygen' >&2; exit 42");
        assert_eq!(
            rejuvenation_exit_error(code, &said),
            RejuvenateError::Failed("re-mint script exited 42: no ssh-keygen".into())
        );
        // A re-mint that worked is not probed.
        let (code, said) = run(full, "true");
        assert_eq!((code, said.as_slice()), (0, &b""[..]));

        let script =
            build_rejuvenation_script("clone-a", "deadbeef", 1_700_000_000, &image_record(), false);
        assert!(script.contains("/merged/etc/.smolvm-space"), "{script}");
    }

    #[test]
    fn rejuvenation_script_keeps_machine_id_only_when_asked() {
        let kept = build_rejuvenation_script(
            "clone-a",
            "deadbeef",
            1_700_000_000,
            &bare_vm_record(),
            true,
        );
        assert!(
            !kept.contains("/etc/machine-id") && !kept.contains("/var/lib/dbus/machine-id"),
            "keep_machine_id must leave both machine-id files untouched: {kept}"
        );
        assert!(kept.contains("rejuvenate-stage=machine-id-kept"));
        // Everything else is still re-minted: hostname, SSH host keys, cloud-init.
        assert!(kept.contains("> /etc/hostname"));
        assert!(kept.contains(r#""$KG" -A"#));
        assert!(kept.contains("/var/lib/cloud/instance"));

        let image =
            build_rejuvenation_script("clone-a", "deadbeef", 1_700_000_000, &image_record(), true);
        assert!(
            !image.contains("machine-id;"),
            "image clones keep it too: {image}"
        );
    }

    #[test]
    fn rejuvenation_script_regenerates_per_machine_secrets() {
        let script = build_rejuvenation_script(
            "clone-a",
            "deadbeef",
            1_700_000_000,
            &bare_vm_record(),
            false,
        );

        // SSH host keys: delete the golden's, then regenerate fresh ones.
        assert!(
            script.contains("ssh_host_"),
            "script must remove the golden's SSH host keys: {script}"
        );
        assert!(
            script.contains("/usr/bin/ssh-keygen"),
            "script must locate ssh-keygen by absolute path: {script}"
        );
        assert!(
            script.contains(r#""$KG" -A"#),
            "script must regenerate SSH host keys: {script}"
        );
        // Fresh machine-id, hostname, and dbus id.
        assert!(script.contains("> /etc/machine-id"));
        assert!(script.contains("> /etc/hostname"));
        assert!(script.contains("/var/lib/dbus/machine-id"));
        assert!(script.contains("MID=$(printf '%.32s' 'deadbeef')"));
        assert!(
            script.find("smolvm-agent reseed-rng").unwrap() < script.find(r#""$KG" -A"#).unwrap(),
            "the RNG must be reseeded before SSH keys are generated: {script}"
        );
        // The clone name and RNG seed are threaded through.
        assert!(script.contains("clone-a"));
        assert!(script.contains("deadbeef"));
        assert!(script.contains(&format!(
            "mkdir -p '{}'",
            smolvm_protocol::forkpoint::STATE_DIR
        )));
        assert!(script.contains(smolvm_protocol::forkpoint::RESTORED_PATH));
        // Guarded so it fails hard on core identity but no-ops when sshd/dbus
        // are absent (minimal library images).
        assert!(script.contains("set -e"));
        // Probed by absolute path, not `command -v`: the agent's exec PATH need
        // not carry the directory, and a miss under `set -e` would abort the
        // script after the old keys were already deleted.
        assert!(!script.contains("command -v ssh-keygen"));
    }

    // The rejuvenation script must NOT touch the inherited exec overlay: the
    // restored guest may still hold it mounted, and renaming a live
    // overlayfs's backing directories breaks every subsequent container exec
    // (ESTALE). Overlay adoption is a host-side lookup alias instead.
    #[test]
    fn rejuvenation_script_leaves_the_inherited_overlay_alone() {
        let script =
            build_rejuvenation_script("clone-a", "deadbeef", 1_700_000_000, &image_record(), false);
        // Writing files THROUGH the merged mount is how the workload's rootfs is
        // reached (same as `write_fork_env`); what breaks a live overlayfs is
        // renaming or removing its backing dirs.
        // Paths *inside* the merged mount are the workload's own files; what must
        // never happen is the overlay root itself being renamed or removed.
        let merged = "/storage/overlays/persistent-clone-a/merged";
        for destructive in [
            format!("mv {merged}"),
            format!("rmdir {merged}"),
            format!("rm -rf {merged} "),
            format!("rm -rf {merged};"),
        ] {
            assert!(
                !script.contains(&destructive),
                "script must not rename/remove the overlay root: {script}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejuvenation_maps_clone_hostname_without_replacing_custom_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("etc")).unwrap();
        let path = tmp.path().join("etc/hosts");
        let original = "127.0.0.1 localhost\n10.0.0.9 pinned # keep";
        std::fs::write(&path, original).unwrap();
        let script = super::rejuvenation_hosts_script(tmp.path().to_str().unwrap(), "clone-a");
        for _ in 0..2 {
            assert!(std::process::Command::new("/bin/sh")
                .args(["-ec", &script])
                .status()
                .unwrap()
                .success());
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{original}\n127.0.1.1\tclone-a\n")
        );
        std::fs::write(&path, "10.0.0.9 clone-a # custom\n").unwrap();
        assert!(std::process::Command::new("/bin/sh")
            .args(["-ec", &script])
            .status()
            .unwrap()
            .success());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "10.0.0.9 clone-a # custom\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejuvenation_creates_hosts_when_image_has_none() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("etc")).unwrap();
        let script = super::rejuvenation_hosts_script(tmp.path().to_str().unwrap(), "clone-b");
        assert!(std::process::Command::new("/bin/sh")
            .args(["-ec", &script])
            .status()
            .unwrap()
            .success());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("etc/hosts")).unwrap(),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\tclone-b\n"
        );
    }

    // The regression this guards: identity files written unprefixed land in the
    // VM rootfs, where no workload reads them, so every clone of an image
    // machine kept the golden's SSH host keys.
    #[test]
    fn image_clones_rejuvenate_identity_inside_the_workload_rootfs() {
        let script =
            build_rejuvenation_script("clone-a", "deadbeef", 1_700_000_000, &image_record(), false);
        let merged = "/storage/overlays/persistent-clone-a/merged";
        assert!(
            script.contains(&format!("{merged}/etc/hostname")),
            "hostname must be written into the workload rootfs: {script}"
        );
        assert!(
            script.contains(&format!("{merged}/etc/machine-id")),
            "machine-id must be written into the workload rootfs: {script}"
        );
        assert!(
            script.contains(&format!("{merged}/etc/ssh/ssh_host_")),
            "SSH host keys must be replaced inside the workload rootfs: {script}"
        );
        // The container's own ssh-keygen, since `-A` writes to a fixed /etc/ssh.
        assert!(
            script.contains(&format!(r#""$CH" {merged}"#)),
            "keys must be regenerated by the container's own binary: {script}"
        );
        assert!(script.contains("/usr/sbin/chroot"));
        // The inherited container has a private UTS namespace. Update it in
        // place so gethostname()/`hostname` agree with the on-disk identity
        // without restarting the warm workload.
        assert!(script.contains("main_container_id"));
        assert!(script.contains(smolvm_protocol::forkpoint::RESTORED_CONTAINER_PATH));
        assert!(script.contains("--root /storage/containers/crun"));
        assert!(script.contains("/usr/bin/nsenter --uts="));
        assert!(script.contains("/bin/hostname 'clone-a'"));
        // Fail-closed: a missing overlay, or keys that could not be regenerated,
        // must abort rather than vend a clone on the golden's identity.
        assert!(
            script.contains("exit 41"),
            "missing overlay must abort: {script}"
        );
        assert!(
            script.contains("exit 42"),
            "unregenerated keys must abort: {script}"
        );
    }

    // A bare VM has no workload container, so paths stay VM-rootfs relative.
    #[test]
    fn bare_vm_clones_keep_plain_vm_paths() {
        let script = build_rejuvenation_script(
            "clone-a",
            "deadbeef",
            1_700_000_000,
            &bare_vm_record(),
            false,
        );
        assert!(script.contains("> /etc/hostname"));
        assert!(!script.contains("/storage/overlays"));
        assert!(script.contains(r#""$KG" -A"#));
        // No chroot on the bare-VM path: the VM rootfs is the workload's rootfs.
        assert!(!script.contains("chroot"));
    }

    // A fork restores the golden's guest RAM, so the clone inherits the golden's
    // CLOCK_REALTIME frozen at forkpoint-bake time and — on Linux/KVM, where
    // nothing re-seeds it — reads `forkpoint_bake + uptime` forever behind real
    // time. The rejuvenation script must re-stamp the wall clock to the host
    // time captured at vend, or apt's `Release` "not valid yet" check and TLS
    // `notBefore` validation break inside every clone.
    #[test]
    fn rejuvenation_script_restamps_the_wall_clock() {
        let script = build_rejuvenation_script(
            "clone-a",
            "deadbeef",
            1_700_000_000,
            &bare_vm_record(),
            false,
        );
        assert!(
            script.contains("date -u -s @1700000000"),
            "script must re-stamp the wall clock from the host epoch: {script}"
        );
        // FAIL-SOFT: unlike the identity scrub, a `date` failure must not abort
        // `set -e` (which tears the clone down), but must stay observable — not a
        // silent `|| true` that would reproduce the very silent-skew bug.
        assert!(
            script.contains("|| echo 'rejuvenate-stage=clock-failed' >&2"),
            "clock re-stamp must be fail-soft with an observable marker: {script}"
        );
        // Corrected before the identity writes so the RESTORED marker and the
        // rewritten identity files carry the corrected time.
        assert!(
            script.find("date -u -s @").unwrap()
                < script.find("rejuvenate-stage=identity").unwrap(),
            "clock must be re-stamped before identity files are written: {script}"
        );
        // A zero / unavailable host epoch skips rather than setting the guest to
        // 1970 (which would be worse than a stale-but-plausible inherited clock).
        let skip = build_rejuvenation_script("clone-a", "deadbeef", 0, &bare_vm_record(), false);
        assert!(skip.contains("rejuvenate-stage=clock-skipped"));
        assert!(!skip.contains("date -u -s @"));
    }

    #[test]
    fn rejuvenation_clock_reset_is_limited_to_linux_kvm_hosts() {
        let epoch = rejuvenation_host_epoch();
        #[cfg(target_os = "linux")]
        assert!(epoch >= 1_577_836_800, "Linux must provide a current epoch");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(epoch, 0, "non-KVM hosts use libkrun time synchronization");
    }

    #[test]
    fn clock_reset_failure_marker_is_detected_on_successful_exec() {
        assert!(stage_reported(
            b"rejuvenate-stage=clock\nrejuvenate-stage=clock-failed\nrejuvenate-stage=hostname\n",
            "clock-failed"
        ));
        assert!(!stage_reported(
            b"rejuvenate-stage=clock\nrejuvenate-stage=hostname\n",
            "clock-failed"
        ));
    }

    // Clones that keep the checkpoint's generator hand out the same random
    // numbers, so only an agent too old to reseed may leave it, and visibly.
    #[cfg(unix)]
    #[test]
    fn rng_reseed_fails_the_clone_unless_the_agent_predates_it() {
        for (case, agent, succeeds, marker) in [
            (
                "reseeded",
                "[ $(cat) = c0ffee ] && echo reseeded",
                true,
                false,
            ),
            ("older agent", "echo 1.45.0", true, true),
            ("ioctl failed", "exit 1", false, false),
        ] {
            let script = rejuvenation_rng_script(&format!("/bin/sh -c '{agent}'"), "c0ffee");
            let out = std::process::Command::new("/bin/sh")
                .args(["-ec", &script])
                .output()
                .unwrap();
            assert_eq!(out.status.success(), succeeds, "{case}: {out:?}");
            assert_eq!(
                stage_reported(&out.stderr, "rng-reseed-unsupported"),
                marker,
                "{case}: {out:?}"
            );
        }
    }

    #[test]
    fn clone_identity_seed_is_exact_and_never_silently_zero_filled() {
        let seed = host_random_hex(64).expect("host RNG must be available");
        assert_eq!(seed.len(), 64);
        assert!(seed.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(host_random_hex(0).is_err());
        assert!(host_random_hex(3).is_err());
    }

    // Fix 2 (fail-closed): an Err rejuvenation must tear the clone down and
    // propagate the error — never leave it live/ready.
    #[test]
    fn rejuvenation_failure_tears_down_and_errors() {
        let torn_down = Cell::new(false);
        let result = fail_closed_on_rejuvenation(
            Err(Error::agent("rejuvenate clone", "agent unreachable")),
            || torn_down.set(true),
        );
        assert!(result.is_err(), "a rejuvenation failure must fail the fork");
        assert!(
            torn_down.get(),
            "a rejuvenation failure must tear the clone down"
        );
    }

    // Success path: the clone is kept (no teardown) and the fork proceeds.
    #[test]
    fn rejuvenation_success_keeps_clone_live() {
        let torn_down = Cell::new(false);
        let result = fail_closed_on_rejuvenation(Ok(()), || torn_down.set(true));
        assert!(result.is_ok());
        assert!(
            !torn_down.get(),
            "a successful rejuvenation must not tear the clone down"
        );
    }

    #[test]
    fn a_branch_waits_longer_for_a_bigger_source_but_not_past_the_control_plane() {
        assert_eq!(fork_capture_timeout(0), Duration::from_secs(60));
        assert_eq!(fork_capture_timeout(2048), Duration::from_secs(100));
        assert_eq!(fork_capture_timeout(8192), Duration::from_secs(220));
        assert_eq!(fork_capture_timeout(8193), Duration::from_secs(240));
        assert_eq!(fork_capture_timeout(65536), Duration::from_secs(540));
    }

    #[cfg(unix)]
    #[test]
    fn a_control_command_with_no_reply_says_which_command_timed_out() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // Accept and hold the connection without answering, like a VMM
        // still working on a capture.
        let held = std::thread::spawn(move || listener.accept().map(|(stream, _)| stream));
        let error = control_socket_cmd_with_timeout(
            &sock,
            "FORK /var/lib/smolvm/vms/x/s/abcd1234",
            Duration::from_secs(1),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("no reply to FORK within 1 s"), "{error}");
        assert!(
            !error.contains("/var/lib"),
            "the path stays out of the message: {error}"
        );
        drop(held.join());
    }

    #[test]
    fn freeze_source_disables_source_resume() {
        assert!(!ForkSourcePolicy::Freeze.continues());
        assert_eq!(
            ForkSourcePolicy::PlatformDefault.continues(),
            fork_continue_enabled()
        );
    }

    #[test]
    fn freeze_source_captures_again_before_reusing_a_live_checkpoint() {
        assert!(!policy_allows_snapshot_reuse(
            ForkSourcePolicy::Freeze,
            false,
            true
        ));
        assert!(policy_allows_snapshot_reuse(
            ForkSourcePolicy::Freeze,
            true,
            true
        ));
        assert!(policy_allows_snapshot_reuse(
            ForkSourcePolicy::PlatformDefault,
            false,
            true
        ));
    }
    #[cfg(unix)]
    #[test]
    fn control_replies_preserve_utf8_and_refuse_partial_invalid_or_oversized_frames() {
        use std::io::{BufRead, Write};
        for (reply, expected) in [
            (
                "OK a=/tmp/é a= b \n".as_bytes().to_vec(),
                Some("OK a=/tmp/é a= b "),
            ),
            (b"OK partial".to_vec(), None),
            (b"OK \xff\n".to_vec(), None),
            (vec![b'x'; 1024 * 1024 + 1], None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("control.sock");
            let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut command = String::new();
                std::io::BufReader::new(&mut stream)
                    .read_line(&mut command)
                    .unwrap();
                assert_eq!(command, "SHARE_LIST mounts\n");
                for chunk in reply.chunks(137) {
                    if stream.write_all(chunk).is_err() {
                        break;
                    }
                }
            });
            let result =
                control_socket_cmd_with_timeout(&sock, "SHARE_LIST mounts", Duration::from_secs(5));
            if let Some(expected) = expected {
                assert_eq!(result.unwrap(), expected);
            } else {
                assert!(result.is_err());
            }
            server.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_closed_control_peer_keeps_its_buffered_reply_and_eof() {
        use std::io::Write;
        for reply in [b"".as_slice(), "OK /tmp/é= value\n".as_bytes()] {
            let (mut client, mut server) = crate::platform::uds::UdsStream::pair().unwrap();
            server.write_all(reply).unwrap();
            drop(server); // Deterministically close before setting any read timeout.
            let mut received = Vec::new();
            let mut buffer = [0; 3];
            loop {
                let count =
                    read_control_chunk(&mut client, &mut buffer, Duration::from_secs(1)).unwrap();
                if count == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..count]);
            }
            assert_eq!(received, reply);
            assert!(read_control_chunk(&mut client, &mut buffer, Duration::ZERO).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_submicrosecond_control_deadline_never_disables_the_socket_timeout() {
        use std::io::Write;
        let (mut client, mut server) = crate::platform::uds::UdsStream::pair().unwrap();
        server.write_all(b"x").unwrap();
        let mut buffer = [0; 1];
        assert_eq!(
            read_control_chunk(&mut client, &mut buffer, Duration::from_nanos(1)).unwrap(),
            1
        );
        assert_eq!(buffer, *b"x");
        assert!(client
            .read_timeout()
            .unwrap()
            .is_some_and(|timeout| !timeout.is_zero()));
    }

    #[cfg(unix)]
    #[test]
    fn control_reply_deadline_does_not_restart_when_bytes_keep_arriving() {
        use std::io::{BufRead, Write};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = String::new();
            std::io::BufReader::new(&mut stream)
                .read_line(&mut command)
                .unwrap();
            for _ in 0..100 {
                if stream.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let started = std::time::Instant::now();
        let error =
            control_socket_cmd_with_timeout(&sock, "SHARE_LIST mounts", Duration::from_millis(150))
                .unwrap_err();
        assert!(
            error.to_string().contains("no reply to SHARE_LIST"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }
}

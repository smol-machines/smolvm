//! Host → guest fsnotify propagation for `-v` mounts.
//!
//! virtiofs serves file *contents* to the guest, but it does not deliver
//! host-side change *notifications*. A file-watcher inside the guest (Vite,
//! webpack, nodemon, `inotifywait`) therefore never fires when a mounted file is
//! edited on the host — the classic reason "hot reload doesn't work in a
//! container on macOS". Because smolvm ships its own guest kernel (libkrunfw),
//! we can close this gap end to end:
//!
//! 1. This watcher runs on the host, watching each mounted source directory via
//!    the OS-native mechanism (FSEvents on macOS, inotify on Linux).
//! 2. For every change it maps the host path to the guest-side virtiofs path and
//!    sends it to the agent over a dedicated vsock connection
//!    ([`AgentRequest::FsNotify`]).
//! 3. The agent writes it to `/proc/smolvm-fsnotify` (a libkrunfw kernel patch),
//!    which fires the matching fsnotify event on the guest inode.
//!
//! Because the container's view of a `-v` mount is a bind of the same virtiofs
//! inode, a watcher inside the container wakes up exactly as if the change had
//! happened locally.
//!
//! The watcher is best-effort and follows the VM lifetime: pending changes are
//! bounded and coalesced, and a dropped agent connection is retried. A kernel
//! without the injection hook still serves mount reads. Dropping
//! [`FsNotifyWatcher`] stops the thread.

use crate::agent::AgentClient;
use crate::data::storage::HostMount;
#[cfg(all(test, unix))]
use notify::{Event, EventKind};
use notify::{RecursiveMode, Watcher};
use smolvm_protocol::{fsnotify_mask, FsNotifyEvent};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
#[cfg(test)]
use std::time::Instant;
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

mod queue;
use queue::{EventQueue, Work};
mod reconcile;
mod scan;
use reconcile::{Change, Sink, Snapshot};

/// Whether host directories are watched at all. Setting SMOL_NO_HOT_RELOAD
/// disables it (e.g. very large trees, or privacy preference); the launcher
/// asks too, since a share may only keep negative entries while it is watched.
pub fn watching_enabled() -> bool {
    std::env::var_os("SMOL_NO_HOT_RELOAD").is_none()
}

/// Guest mountpoint root for virtiofs devices. MUST match the agent's
/// `paths::VIRTIOFS_MOUNT_ROOT` — the agent stages each `-v` device at
/// `<root>/smolvm{index}` and binds it into the container, so events fired on
/// that path reach the container's bind of the same inode.
const GUEST_VIRTIOFS_ROOT: &str = "/run/smolvm/virtiofs";

/// Watcher startup is independent of VM readiness. Poll in short increments so
/// a failed launch can tear down immediately instead of joining a sleeping
/// exponential-backoff thread.
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const MAX_BATCH_EVENTS: usize = 256;
/// Removed names checked at a time.
const REMOVED_BATCH: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
/// How far before the watcher's start an entry's change time may fall and
/// still be treated as possibly after it: covers file systems with coarse
/// times (FAT keeps two seconds) and a little clock disagreement on network
/// file systems, whose times come from the server.
const UNSETTLED_MARGIN: Duration = Duration::from_secs(2);

/// A single watched mount: host source directory → guest virtiofs staging base.
struct WatchTarget {
    host_source: PathBuf,
    /// e.g. `/run/smolvm/virtiofs/smolvm0`
    guest_base: String,
}

/// Propagates host file changes under `-v` mounts into the guest as fsnotify
/// events for the lifetime of the value. Drop to stop.
pub struct FsNotifyWatcher {
    queue: Arc<EventQueue>,
    handle: Option<JoinHandle<()>>,
}

impl FsNotifyWatcher {
    /// Start watching the source directory of every mount and replaying changes
    /// into the guest. `mounts` must be in the same order passed to VM start, so
    /// index `i` maps to virtiofs tag `smolvm{i}`.
    ///
    /// Returns at once: the guest boots while the watcher records the tree and
    /// registers its watches, which for millions of files takes longer than a
    /// boot may stall. Returns `None` (non-fatal) when there is nothing to
    /// watch or the watcher thread cannot start — the mount still works, only
    /// live change notifications are unavailable.
    pub fn start(socket_path: PathBuf, mounts: &[HostMount]) -> Option<Self> {
        Self::start_tagged(
            socket_path,
            mounts
                .iter()
                .enumerate()
                // A staged mount intentionally has no live host/guest
                // coherence. Watching it would promise invalidations that the
                // guest-local working copy cannot observe.
                .filter(|(_, mount)| !mount.staged)
                .map(|(i, mount)| (mount.source.clone(), HostMount::mount_tag(i))),
        )
    }

    /// Start a watcher for launch paths that already resolved their virtiofs
    /// tags (notably packed/sidecar VMs).
    #[doc(hidden)]
    pub fn start_tagged(
        socket_path: PathBuf,
        mounts: impl IntoIterator<Item = (PathBuf, String)>,
    ) -> Option<Self> {
        Self::start_with(socket_path, mounts, false)
    }

    /// [`Self::start_tagged`] for a process forked from a multithreaded parent
    /// without exec. On macOS the native watcher (FSEvents) uses CoreFoundation,
    /// which the Objective-C runtime aborts in such a child, so changes are
    /// polled instead. Elsewhere this is the native watcher.
    #[doc(hidden)]
    pub fn start_tagged_after_fork(
        socket_path: PathBuf,
        mounts: impl IntoIterator<Item = (PathBuf, String)>,
    ) -> Option<Self> {
        Self::start_with(socket_path, mounts, cfg!(target_os = "macos"))
    }

    fn start_with(
        socket_path: PathBuf,
        mounts: impl IntoIterator<Item = (PathBuf, String)>,
        poll: bool,
    ) -> Option<Self> {
        if !watching_enabled() {
            return None;
        }

        // Only directories can be recursively watched; a file-target mount (rare)
        // is skipped. Read-only mounts are still watched: the host may edit them
        // (that is exactly the read-only-source hot-reload case).
        let targets: Vec<WatchTarget> = mounts
            .into_iter()
            .filter_map(|(source, tag)| {
                // FSEvents reports resolved paths (e.g. /private/var for
                // /var). Match the same directory even if the caller used an
                // alias; virtiofs holds that directory for the mount lifetime.
                let host_source = source.canonicalize().ok()?;
                host_source.is_dir().then_some(WatchTarget {
                    host_source,
                    guest_base: format!("{GUEST_VIRTIOFS_ROOT}/{tag}"),
                })
            })
            .collect();
        if targets.is_empty() {
            return None;
        }

        // Taken before the guest can read anything: an entry that changed at or
        // after it may have been read by the guest before the change.
        let unsettled_since = SystemTime::now()
            .checked_sub(UNSETTLED_MARGIN)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let stop = Arc::new(AtomicBool::new(false));
        let queue = Arc::new(EventQueue::new(stop));
        let queue_thread = queue.clone();
        let (registered, ready) = mpsc::sync_channel(1);
        let handle = std::thread::Builder::new()
            .name("fsnotify-watch".into())
            .spawn(move || {
                run_watch(
                    socket_path,
                    targets,
                    queue_thread,
                    poll,
                    unsettled_since,
                    registered,
                )
            })
            .ok()?;
        let watcher = Self {
            queue,
            handle: Some(handle),
        };
        // The watches are in place before the guest boots, so every change it
        // could have seen has its own event. Nothing here waits for the walk:
        // the baseline marks what changed since `unsettled_since` as unknown,
        // so no edit made after boot is absorbed, and a removal the walk never
        // saw is reported from its event.
        ready.recv().ok()?;
        Some(watcher)
    }
}

impl Drop for FsNotifyWatcher {
    fn drop(&mut self) {
        self.queue.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Watcher thread body: owns the OS watcher + a dedicated agent connection.
/// How often the polling watcher (forked children on macOS) rescans.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

struct StopOnExit(Option<Arc<EventQueue>>);
impl Drop for StopOnExit {
    fn drop(&mut self) {
        if let Some(queue) = &self.0 {
            queue.shutdown();
        }
    }
}

fn run_watch(
    socket_path: PathBuf,
    targets: Vec<WatchTarget>,
    queue: Arc<EventQueue>,
    poll: bool,
    unsettled_since: SystemTime,
    registered: mpsc::SyncSender<()>,
) {
    run_with_registration(
        socket_path,
        targets,
        queue,
        unsettled_since,
        // Polling compares modification times to the second, so it misses an
        // edit made in the second it scanned the file: look once more after
        // the walk. Native watchers report every change once they are in.
        poll,
        move |queue, targets, stop| {
            let watcher = register_watches(queue, targets, stop, poll);
            if watcher.is_some() {
                let _ = registered.send(());
            }
            watcher
        },
    );
}

/// Register mounts alongside delivery; native callbacks only mark dirty paths
/// and never wait for the guest or for recovery scans.
fn run_with_registration<R: Send>(
    socket_path: PathBuf,
    targets: Vec<WatchTarget>,
    rx: Arc<EventQueue>,
    unsettled_since: SystemTime,
    look_again: bool,
    register: impl FnOnce(Arc<EventQueue>, &[WatchTarget], &Arc<AtomicBool>) -> Option<R> + Send,
) {
    let stop = rx.stop_flag().clone();
    let mut snapshot = match Snapshot::new() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            warn!(%error,"cannot initialize host notification recovery");
            return;
        }
    };
    // Walked once the watches are in place, while the guest boots: every
    // change after that has its own event, so one walk suffices. Entries
    // changed since `unsettled_since` are recorded as unknown, so the change
    // that reaches them is reported.
    let roots = watched_roots(&targets);
    let baseline = |snapshot: &mut Snapshot| {
        #[cfg(test)]
        tests::hold_baseline();
        let started = unsettled_since
            .checked_add(UNSETTLED_MARGIN)
            .unwrap_or(unsettled_since);
        if let Err(error) = snapshot.baseline(&roots, &stop, unsettled_since, started) {
            if stop.load(Ordering::SeqCst) {
                return false;
            }
            warn!(%error,"initial host notification snapshot was incomplete");
        }
        true
    };

    std::thread::scope(|scope| {
        let (installed, wait_installed) = mpsc::sync_channel(1);
        let (rx_ref, targets_ref, stop_ref) = (&rx, &targets, &stop);
        let registration = std::thread::Builder::new()
            .name("fsnotify-register".into())
            .spawn_scoped(scope, move || {
                let (rx, targets, stop) = (rx_ref, targets_ref, stop_ref);
                // Failed or panicked setup must also release the delivery
                // worker, including while it waits for a cold guest.
                let mut failed = StopOnExit(Some(rx.clone()));
                let watcher = register(rx.clone(), targets, stop);
                if watcher.is_some() {
                    failed.0.take();
                    if look_again {
                        rx.retry_all();
                    }
                    let _ = installed.send(());
                }
                watcher
            });
        let registration = match registration {
            Ok(handle) => handle,
            Err(error) => {
                warn!(%error, "failed to start host watch registration");
                return;
            }
        };
        // Declared after the handle: on return or unwinding, unblock callbacks
        // before joining setup or destroying its returned OS watcher. The
        // registration thread exits after setup; its result owns the watcher
        // for the rest of this VM's lifetime.
        let _stop_on_exit = StopOnExit(Some(rx.clone()));
        if wait_installed.recv().is_ok() && baseline(&mut snapshot) {
            run_delivery(&socket_path, &targets, &stop, &rx, &mut snapshot);
        }
        drop(_stop_on_exit);
        if registration.join().is_err() {
            warn!("host watch registration panicked");
        }
    });
}

fn register_watches(
    queue: Arc<EventQueue>,
    targets: &[WatchTarget],
    stop: &Arc<AtomicBool>,
    poll: bool,
) -> Option<Box<dyn Watcher + Send>> {
    let events = queue.clone();
    let handler = move |res| events.push(res);
    let watcher: notify::Result<Box<dyn Watcher + Send>> = if poll {
        notify::PollWatcher::new(
            handler,
            notify::Config::default().with_poll_interval(POLL_INTERVAL),
        )
        .map(|w| Box::new(w) as Box<dyn Watcher + Send>)
    } else {
        notify::recommended_watcher(handler).map(|w| Box::new(w) as Box<dyn Watcher + Send>)
    };
    let mut watcher = match watcher {
        Ok(w) => w,
        Err(e) => {
            warn!(error = %e, "failed to create host fs watcher; hot-reload propagation disabled");
            return None;
        }
    };
    // If a backend panics in watch(), release its callback before unwinding
    // destroys the OS watcher and joins the callback thread.
    let mut failed = StopOnExit(Some(queue));

    for t in targets {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        if let Err(e) = watcher.watch(&t.host_source, RecursiveMode::Recursive) {
            warn!(path = %t.host_source.display(), error = %e, "failed to watch mount source");
        }
    }
    failed.0.take();
    Some(watcher)
}

fn run_delivery(
    socket_path: &Path,
    targets: &[WatchTarget],
    stop: &AtomicBool,
    rx: &EventQueue,
    snapshot: &mut Snapshot,
) {
    let Some(mut client) = connect_to_agent(socket_path, stop) else {
        return;
    };
    info!(
        mounts = targets.len(),
        "host→guest fsnotify delivery connected (hot-reload)"
    );
    let mut last_error = None;
    while !stop.load(Ordering::SeqCst) {
        let Some(work) = rx.wait() else {
            return;
        };
        // Before the work: a name the queue let go of (overflow, or folded
        // into its directory) that is gone is reported from its own event.
        let reconciled = deliver_removed(&mut client, socket_path, targets, stop, rx, snapshot);
        let changed = matches!(work, Work::Paths(_));
        let roots: Vec<PathBuf> = match work {
            Work::All => watched_roots(targets),
            Work::Paths(paths) => paths
                .into_iter()
                .filter(|p| matching_target(p, targets).is_some())
                .collect(),
        };
        let reconciled = reconciled.and_then(|()| {
            if roots.is_empty() {
                return Ok(());
            }
            let sink = Delivery {
                client: &mut client,
                socket_path,
                targets,
                stop,
                batch: Vec::new(),
                recheck: !changed,
            };
            if changed {
                snapshot.reconcile_changed(&roots, stop, sink)
            } else {
                snapshot.reconcile_sink(&roots, stop, sink)
            }
        });
        match reconciled {
            Ok(()) => last_error = None,
            Err(error) => {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let message = error.to_string();
                if last_error.as_ref() != Some(&message) {
                    warn!(%error,"host file reconciliation incomplete; retrying");
                    last_error = Some(message);
                }
                rx.retry_all();
                // Back off a failing filesystem/database while keeping teardown
                // responsive; permission errors never become synthetic deletes.
                for _ in 0..10 {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(CONNECT_RETRY_INTERVAL);
                }
            }
        }
    }
}

/// Report every name the host said it removed that is still gone, whether or
/// not the snapshot recorded it. Names a failed delivery did not report are
/// put back.
fn deliver_removed(
    client: &mut AgentClient,
    socket_path: &Path,
    targets: &[WatchTarget],
    stop: &AtomicBool,
    rx: &EventQueue,
    snapshot: &mut Snapshot,
) -> Result<(), reconcile::Error> {
    loop {
        let names = rx.take_removed(REMOVED_BATCH);
        if names.is_empty() {
            return Ok(());
        }
        let gone: Vec<PathBuf> = names
            .into_iter()
            .filter(|path| {
                matching_target(path, targets).is_some()
                    && std::fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            })
            .collect();
        if gone.is_empty() {
            continue;
        }
        let sink = Delivery {
            client,
            socket_path,
            targets,
            stop,
            batch: Vec::new(),
            recheck: false,
        };
        if let Err(error) = snapshot.reconcile_changed(&gone, stop, sink) {
            rx.put_back(&gone);
            return Err(error);
        }
    }
}

struct Delivery<'a> {
    client: &'a mut AgentClient,
    socket_path: &'a Path,
    targets: &'a [WatchTarget],
    stop: &'a AtomicBool,
    batch: Vec<FsNotifyEvent>,
    /// A pass over whole trees: a directory found changed may have lost
    /// names that no event reported, so the guest checks what it holds there.
    recheck: bool,
}
impl Delivery<'_> {
    fn flush(&mut self) -> bool {
        if self.batch.is_empty() {
            return !self.stop.load(Ordering::SeqCst);
        }
        dedup(&mut self.batch);
        let success = deliver(self.client, &self.batch, self.socket_path, self.stop);
        self.batch.clear();
        success
    }
}
impl Sink for Delivery<'_> {
    fn emit(&mut self, change: Change) -> bool {
        let recheck = self.recheck
            && matches!(
                change,
                Change::Present {
                    created: false,
                    directory: true,
                    ..
                }
            );
        for mut event in translate_change(change, self.targets) {
            if recheck {
                event.mask |= fsnotify_mask::SMOLVM_RECHECK;
            }
            self.batch.push(event);
            if self.batch.len() == MAX_BATCH_EVENTS && !self.flush() {
                return false;
            }
        }
        !self.stop.load(Ordering::SeqCst)
    }
    fn finish(&mut self) -> bool {
        self.flush()
    }
}

fn translate_change(change: Change, targets: &[WatchTarget]) -> Vec<FsNotifyEvent> {
    let (host_path, mask, removed) = match change {
        Change::Present {
            path,
            created,
            directory,
        } => {
            let mask = fsnotify_mask::FS_MODIFY
                | fsnotify_mask::FS_ATTRIB
                | if created { fsnotify_mask::FS_CREATE } else { 0 }
                | if directory {
                    fsnotify_mask::FS_ISDIR
                } else {
                    0
                };
            (path, mask, false)
        }
        Change::Removed { path, directory } => (
            path,
            fsnotify_mask::FS_DELETE
                | if directory {
                    fsnotify_mask::FS_ISDIR
                } else {
                    0
                },
            true,
        ),
        // The guest acts on it only if it holds the name, and then wakes the
        // parent itself; an extra parent event would wake watchers for a name
        // they never saw.
        Change::Vanished { path } => (path, fsnotify_mask::FS_DELETE, false),
    };
    let mut events = Vec::new();
    // Each virtiofs mount has its own guest inode/cache namespace, including
    // repeated or overlapping host sources. Every matching view must wake.
    for target in targets {
        let Ok(relative) = host_path.strip_prefix(&target.host_source) else {
            continue;
        };
        if reached_through_link(&target.host_source, relative) {
            continue;
        }
        events.push(FsNotifyEvent {
            path: join_guest(&target.guest_base, relative),
            mask,
        });
        if removed {
            if let Some(parent) = relative.parent() {
                events.push(FsNotifyEvent {
                    path: join_guest(&target.guest_base, parent),
                    mask: fsnotify_mask::FS_MODIFY | fsnotify_mask::FS_ISDIR,
                });
            }
        }
    }
    events
}

/// Whether `relative` under `root` is reached through a symbolic link: a
/// directory on the way to it is a link. The OS watcher follows links in the
/// tree, and one the guest planted in a writable mount names any host
/// directory; its activity is not the mount's and must not reach the guest.
fn reached_through_link(root: &Path, relative: &Path) -> bool {
    let Some(parent) = relative.parent() else {
        return false;
    };
    let mut path = root.to_path_buf();
    parent.components().any(|component| {
        path.push(component);
        std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink())
    })
}

fn watched_roots(targets: &[WatchTarget]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for target in targets {
        if roots
            .iter()
            .any(|root| target.host_source.starts_with(root))
        {
            continue;
        }
        roots.retain(|root| !root.starts_with(&target.host_source));
        roots.push(target.host_source.clone());
    }
    roots
}

fn connect_to_agent(socket_path: &Path, stop: &AtomicBool) -> Option<AgentClient> {
    let mut last_error = None;
    // A cold boot can spend more than ten seconds preparing disks before the
    // guest accepts connections. The VM process owns this watcher: only its
    // shutdown signal, not an arbitrary startup deadline, ends the watch.
    while !stop.load(Ordering::SeqCst) {
        match AgentClient::connect_for_sampling(socket_path, CONNECT_TIMEOUT) {
            Ok(client) => return Some(client),
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(CONNECT_RETRY_INTERVAL);
    }
    if let Some(error) = last_error {
        debug!(%error, "fsnotify watcher stopped before the agent became available");
    }
    None
}

fn deliver(
    client: &mut AgentClient,
    batch: &[FsNotifyEvent],
    socket_path: &Path,
    stop: &AtomicBool,
) -> bool {
    while !stop.load(Ordering::SeqCst) {
        match client.fsnotify(batch.to_vec()) {
            Ok(()) => return true,
            Err(error) => {
                debug!(%error, "fsnotify connection lost; reconnecting before replaying events");
                std::thread::sleep(CONNECT_RETRY_INTERVAL);
                let Some(next) = connect_to_agent(socket_path, stop) else {
                    return false;
                };
                *client = next;
            }
        }
    }
    false
}

fn matching_target<'a>(path: &Path, targets: &'a [WatchTarget]) -> Option<&'a WatchTarget> {
    targets
        .iter()
        .filter(|target| path.starts_with(&target.host_source))
        .max_by_key(|target| target.host_source.components().count())
}

/// Join a guest base path with a host-relative path, normalizing separators.
fn join_guest(base: &str, rel: &Path) -> String {
    // Host separators differ on Windows; guest paths always use '/'. Keep a
    // literal backslash in a Unix filename instead of replacing it globally.
    let mut path = String::with_capacity(base.len() + rel.as_os_str().len() + 1);
    path.push_str(base);
    for part in rel.components() {
        path.push('/');
        path.push_str(&part.as_os_str().to_string_lossy());
    }
    path
}

/// Sort + drop duplicate (path, mask) pairs produced within one burst.
/// One event per path, carrying every mask the batch had for it: the guest
/// fires all of them from a single write, and expires the entry once.
fn dedup(batch: &mut Vec<FsNotifyEvent>) {
    batch.sort_by(|a, b| a.path.cmp(&b.path));
    batch.dedup_by(|later, kept| {
        if later.path == kept.path {
            kept.mask |= later.mask;
            true
        } else {
            false
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by a test to stop every watcher just before its baseline walk.
    static BASELINE_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(super) fn hold_baseline() {
        drop(BASELINE_GATE.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// The guest boots before the walk of a mounted tree, and an edit made
    /// before the walk reaches the file is still reported, not absorbed into
    /// the baseline (the walk is held to force that order).
    #[cfg(unix)]
    #[test]
    fn the_guest_boots_before_the_walk_and_an_edit_during_it_still_arrives() {
        use smolvm_protocol::{encode_message, AgentRequest, AgentResponse, Envelope};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("agent.sock");
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        for index in 0..64 {
            std::fs::write(source.join(format!("old-{index}")), b"old").unwrap();
        }
        std::fs::write(source.join("late"), b"before").unwrap();
        // Older than the watcher's start, so only the edit below is unsettled.
        std::thread::sleep(UNSETTLED_MARGIN + Duration::from_millis(300));

        let gate = BASELINE_GATE.lock().unwrap_or_else(|e| e.into_inner());
        let started = Instant::now();
        let watcher =
            FsNotifyWatcher::start_tagged(socket.clone(), [(source.clone(), "smolvm0".into())])
                .expect("watcher");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "start waited for the walk"
        );
        // The guest may have read `late` already; the walk has not reached it.
        std::fs::write(source.join("late"), b"after").unwrap();
        // Linux stamps a file with its last clock tick, which can fall before a
        // start read moments earlier.
        std::thread::sleep(Duration::from_millis(100));
        std::fs::write(source.join("made"), b"new").unwrap();
        let has_creation_time = std::fs::metadata(source.join("made"))
            .unwrap()
            .created()
            .is_ok();
        drop(gate);

        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut peer = loop {
            if let Ok((peer, _)) = listener.accept() {
                break peer;
            }
            assert!(Instant::now() < deadline, "watcher did not connect");
            std::thread::sleep(Duration::from_millis(5));
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut seen = std::collections::HashMap::new();
        let guest = |name: &str| format!("/run/smolvm/virtiofs/smolvm0/{name}");
        while !(seen.contains_key(&guest("late")) && seen.contains_key(&guest("made"))) {
            let mut header = [0; 4];
            peer.read_exact(&mut header)
                .expect("the edit made during the walk never arrived");
            let mut frame = vec![0; u32::from_be_bytes(header) as usize];
            peer.read_exact(&mut frame).unwrap();
            let request: Envelope<AgentRequest> = serde_json::from_slice(&frame).unwrap();
            let AgentRequest::FsNotify { events } = request.body else {
                panic!("unexpected request");
            };
            for event in events {
                *seen.entry(event.path).or_insert(0) |= event.mask;
            }
            peer.write_all(&encode_message(&AgentResponse::Ok { data: None }).unwrap())
                .unwrap();
        }
        assert!(
            !seen.keys().any(|path| path.contains("/old-")),
            "unchanged files were reported: {seen:?}"
        );
        let created = |name: &str| seen[&guest(name)] & fsnotify_mask::FS_CREATE != 0;
        assert!(!created("late"), "an edit was reported as a new file");
        assert_eq!(created("made"), has_creation_time, "a file made meanwhile");
        drop(watcher);
    }

    #[test]
    #[cfg(unix)]
    fn activity_reached_through_a_link_in_the_mount_never_reaches_the_guest() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("project");
        let private = dir.path().join("private");
        std::fs::create_dir_all(mount.join("b")).unwrap();
        std::fs::create_dir_all(private.join("taxes")).unwrap();
        std::os::unix::fs::symlink(&private, mount.join("b/x")).unwrap();
        let targets = vec![WatchTarget {
            host_source: mount.clone(),
            guest_base: "/run/smolvm/virtiofs/smolvm0".into(),
        }];
        let change = |path: PathBuf| Change::Present {
            path,
            created: true,
            directory: false,
        };
        assert!(translate_change(change(mount.join("b/x/taxes/payslip.pdf")), &targets).is_empty());
        // the link itself, and files beside it, are the mount's own
        assert!(!translate_change(change(mount.join("b/x")), &targets).is_empty());
        assert!(!translate_change(change(mount.join("b/notes.txt")), &targets).is_empty());
    }

    /// Start a watcher on a tree of old files with its walk held, change the
    /// tree with `change` (the guest may already hold every name), release
    /// the walk, and return what the guest is told once `done` holds.
    #[cfg(unix)]
    fn changes_during_the_walk(
        change: impl FnOnce(&Path),
        done: impl Fn(&[FsNotifyEvent]) -> bool,
    ) -> (Vec<FsNotifyEvent>, usize) {
        use smolvm_protocol::{encode_message, AgentRequest, AgentResponse, Envelope};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("agent.sock");
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        for index in 0..64 {
            std::fs::write(source.join(format!("old-{index}")), b"old").unwrap();
        }
        std::fs::write(source.join("edited"), b"before").unwrap();
        std::fs::write(source.join("deleted"), b"before").unwrap();
        std::thread::sleep(UNSETTLED_MARGIN + Duration::from_millis(300));

        let gate = BASELINE_GATE.lock().unwrap_or_else(|e| e.into_inner());
        let started = Instant::now();
        let watcher =
            FsNotifyWatcher::start_tagged(socket.clone(), [(source.clone(), "smolvm0".into())])
                .expect("watcher");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "start waited for the walk"
        );
        change(&source);
        // Let the OS report the changes before the walk starts.
        std::thread::sleep(Duration::from_millis(500));
        drop(gate);

        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut peer = loop {
            if let Ok((peer, _)) = listener.accept() {
                break peer;
            }
            assert!(Instant::now() < deadline, "watcher did not connect");
            std::thread::sleep(Duration::from_millis(5));
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut seen = Vec::new();
        while !done(&seen) {
            let mut header = [0; 4];
            peer.read_exact(&mut header)
                .unwrap_or_else(|_| panic!("missing events, got {seen:?}"));
            let mut frame = vec![0; u32::from_be_bytes(header) as usize];
            peer.read_exact(&mut frame).unwrap();
            let request: Envelope<AgentRequest> = serde_json::from_slice(&frame).unwrap();
            let AgentRequest::FsNotify { events } = request.body else {
                panic!("unexpected request");
            };
            seen.extend(events);
            peer.write_all(&encode_message(&AgentResponse::Ok { data: None }).unwrap())
                .unwrap();
        }
        let full_passes = watcher.queue.full_passes.load(Ordering::SeqCst);
        drop(watcher);
        (seen, full_passes)
    }

    #[cfg(unix)]
    fn deleted(events: &[FsNotifyEvent]) -> bool {
        events.iter().any(|e| {
            e.path == "/run/smolvm/virtiofs/smolvm0/deleted"
                && e.mask & fsnotify_mask::FS_DELETE != 0
        })
    }

    /// The watches are in place before the guest boots and the walk, so a
    /// name deleted and a file edited before the walk reaches them both reach
    /// the guest, with no second walk of the tree.
    #[cfg(unix)]
    #[test]
    fn one_walk_after_the_watches_misses_nothing() {
        let edited = |events: &[FsNotifyEvent]| {
            events
                .iter()
                .any(|e| e.path == "/run/smolvm/virtiofs/smolvm0/edited")
        };
        let (seen, full_passes) = changes_during_the_walk(
            |source| {
                std::fs::write(source.join("edited"), b"after").unwrap();
                std::fs::remove_file(source.join("deleted")).unwrap();
            },
            |events| edited(events) && deleted(events),
        );
        assert!(
            !seen.iter().any(|e| e.path.contains("/old-")),
            "unchanged files were reported: {seen:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|e| e.mask & fsnotify_mask::SMOLVM_RECHECK != 0),
            "named events need no recheck: {seen:?}"
        );
        assert_eq!(full_passes, 0, "the tree was walked a second time");
    }

    /// More changes during the walk than the queue holds turn into a full
    /// pass, which cannot know a name the walk never recorded; the deleted
    /// name still reaches the guest from its own event, and the changed
    /// directory asks the guest to check the names it holds, which covers a
    /// name whose own event the host's OS lost.
    #[cfg(unix)]
    #[test]
    fn a_name_deleted_during_the_walk_reaches_the_guest_through_overflow() {
        let rechecked = |events: &[FsNotifyEvent]| {
            events.iter().any(|e| {
                e.path == "/run/smolvm/virtiofs/smolvm0"
                    && e.mask & fsnotify_mask::SMOLVM_RECHECK != 0
            })
        };
        let (seen, full_passes) = changes_during_the_walk(
            |source| {
                std::fs::remove_file(source.join("deleted")).unwrap();
                for index in 0..600 {
                    std::fs::write(source.join(format!("new-{index}")), b"new").unwrap();
                }
            },
            |events| deleted(events) && rechecked(events),
        );
        assert!(full_passes > 0, "the queue never overflowed");
        assert!(
            !seen
                .iter()
                .any(|e| e.path.contains("/new-") && e.mask & fsnotify_mask::SMOLVM_RECHECK != 0),
            "only directories are rechecked: {seen:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn registration_can_fill_the_queue_before_finishing_without_blocking_delivery() {
        use smolvm_protocol::{encode_message, AgentRequest, AgentResponse, Envelope};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        struct OwnedWatch(Arc<AtomicBool>);
        impl Drop for OwnedWatch {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("agent.sock");
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        for index in 0..512 {
            std::fs::write(source.join(format!("file-{index}")), b"changed").unwrap();
        }
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let queue = Arc::new(EventQueue::new(stop));
        let stopped = queue.clone();
        let released = Arc::new(AtomicBool::new(false));
        let owned = released.clone();
        let (registered, complete) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            run_with_registration(
                socket,
                vec![WatchTarget {
                    host_source: source,
                    guest_base: "/run/smolvm/virtiofs/smolvm0".into(),
                }],
                stopped,
                // As the watcher takes it: Linux stamps files from a coarse
                // clock that can trail this one by a tick.
                SystemTime::now() - UNSETTLED_MARGIN,
                false,
                move |queue, targets, _| {
                    // Models a backend's callback filling the queue before
                    // watch() can finish registering another mount.
                    for index in 0..512 {
                        let path = targets[0].host_source.join(format!("file-{index}"));
                        std::fs::write(&path, b"changed after baseline").unwrap();
                        queue.push(Ok(Event::new(EventKind::Any).add_path(path)));
                    }
                    registered.send(()).unwrap();
                    Some(OwnedWatch(owned))
                },
            );
        });
        // Own shutdown even if a socket assertion panics.
        let watcher = FsNotifyWatcher {
            queue,
            handle: Some(handle),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut peer = loop {
            if let Ok((peer, _)) = listener.accept() {
                break peer;
            }
            assert!(Instant::now() < deadline, "registration blocked delivery");
            std::thread::sleep(Duration::from_millis(5));
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut seen = std::collections::HashSet::new();
        let file = |index| format!("/run/smolvm/virtiofs/smolvm0/file-{index}");
        // Other entries changed too (the source directory itself), so wait
        // for every file rather than for a count.
        while !(0..512).all(|index| seen.contains(&file(index))) {
            let mut header = [0; 4];
            peer.read_exact(&mut header).unwrap();
            let size = u32::from_be_bytes(header) as usize;
            assert!(size < 1024 * 1024);
            let mut frame = vec![0; size];
            peer.read_exact(&mut frame).unwrap();
            let request: Envelope<AgentRequest> = serde_json::from_slice(&frame).unwrap();
            let AgentRequest::FsNotify { events } = request.body else {
                panic!("unexpected request");
            };
            assert!(events.len() <= MAX_BATCH_EVENTS);
            seen.extend(events.into_iter().map(|event| event.path));
            peer.write_all(&encode_message(&AgentResponse::Ok { data: None }).unwrap())
                .unwrap();
        }
        complete.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(!released.load(Ordering::SeqCst));
        drop(watcher);
        assert!(released.load(Ordering::SeqCst));
    }

    #[test]
    fn failed_registration_stops_delivery_waiting_for_an_absent_guest() {
        for panic in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let socket = root.path().join("absent.sock");
            let stop = Arc::new(AtomicBool::new(false));
            let queue = Arc::new(EventQueue::new(stop));
            let stopped = queue.clone();
            let (finished, done) = mpsc::channel();
            let handle = std::thread::spawn(move || {
                run_with_registration(
                    socket,
                    vec![],
                    stopped,
                    SystemTime::now(),
                    false,
                    move |_, _, _| {
                        assert!(!panic, "injected backend setup panic");
                        None::<()>
                    },
                );
                finished.send(()).unwrap();
            });
            let watcher = FsNotifyWatcher {
                queue,
                handle: Some(handle),
            };
            let result = done.recv_timeout(Duration::from_secs(2));
            drop(watcher);
            result.expect("failed setup left delivery running");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_cold_agent_can_become_ready_after_the_old_ten_second_limit() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let socket = socket.clone();
            let stop = stop.clone();
            std::thread::spawn(move || connect_to_agent(&socket, &stop))
        };
        std::thread::sleep(Duration::from_millis(10_500));
        let waiting = !worker.is_finished();
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let connected = worker.join().unwrap();
        assert!(waiting, "watcher abandoned a VM that was still booting");
        assert!(connected.is_some());
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn a_lost_connection_replays_the_pending_events() {
        use smolvm_protocol::{encode_message, AgentRequest, AgentResponse, Envelope};
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let mut client = AgentClient::connect(&socket).unwrap();
        let (peer, _) = listener.accept().unwrap();
        drop(peer); // A connection accepted before the guest was ready went away.
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                struct Stop(Arc<AtomicBool>);
                impl Drop for Stop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _stop = Stop(stop);
                listener.set_nonblocking(true).unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut peer = loop {
                    if let Ok((peer, _)) = listener.accept() {
                        break peer;
                    }
                    assert!(Instant::now() < deadline, "watcher did not reconnect");
                    std::thread::sleep(Duration::from_millis(5));
                };
                // BSD accepts inherit O_NONBLOCK from the listener.
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut header = [0; 4];
                peer.read_exact(&mut header).unwrap();
                let mut frame = vec![0; u32::from_be_bytes(header) as usize];
                peer.read_exact(&mut frame).unwrap();
                let request: Envelope<AgentRequest> = serde_json::from_slice(&frame).unwrap();
                let AgentRequest::FsNotify { events } = request.body else {
                    panic!("expected fsnotify")
                };
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].path, "/run/smolvm/virtiofs/smolvm0/first.tar");
                peer.write_all(&encode_message(&AgentResponse::Ok { data: None }).unwrap())
                    .unwrap();
            })
        };
        assert!(deliver(
            &mut client,
            &[FsNotifyEvent {
                path: "/run/smolvm/virtiofs/smolvm0/first.tar".into(),
                mask: fsnotify_mask::FS_CREATE,
            }],
            &socket,
            &stop
        ));
        server.join().unwrap();
    }

    #[test]
    fn an_agent_that_never_reads_has_a_bounded_notification_write() {
        let (stream, peer) = crate::platform::uds::UdsStream::pair().unwrap();
        stream.as_socket().set_send_buffer_size(4096).unwrap();
        peer.as_socket().set_recv_buffer_size(4096).unwrap();
        stream.set_write_timeout(Some(CONNECT_TIMEOUT)).unwrap();
        let mut client = AgentClient::from_stream(stream);
        let started = Instant::now();
        let error = client
            .fsnotify(vec![
                FsNotifyEvent {
                    path: format!("/run/smolvm/virtiofs/smolvm0/{}", "x".repeat(4000)),
                    mask: fsnotify_mask::FS_MODIFY,
                };
                MAX_BATCH_EVENTS
            ])
            .unwrap_err();
        assert!(error.to_string().contains("write progress"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn shutting_down_the_vm_cancels_waiting_for_its_agent() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("absent.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let stop = stop.clone();
            std::thread::spawn(move || connect_to_agent(&socket, &stop))
        };
        std::thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        stop.store(true, Ordering::SeqCst);
        assert!(worker.join().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    fn target() -> WatchTarget {
        WatchTarget {
            host_source: PathBuf::from("/host/project"),
            guest_base: "/run/smolvm/virtiofs/smolvm0".to_string(),
        }
    }

    #[test]
    fn join_guest_maps_relative_paths() {
        assert_eq!(
            join_guest(
                "/run/smolvm/virtiofs/smolvm0",
                &Path::new("src").join("app.js")
            ),
            "/run/smolvm/virtiofs/smolvm0/src/app.js"
        );
        assert_eq!(
            join_guest("/run/smolvm/virtiofs/smolvm0", Path::new("")),
            "/run/smolvm/virtiofs/smolvm0"
        );
    }

    #[test]
    fn dedup_collapses_duplicate_events() {
        let mut batch = vec![
            FsNotifyEvent {
                path: "/a".into(),
                mask: fsnotify_mask::FS_MODIFY,
            },
            FsNotifyEvent {
                path: "/a".into(),
                mask: fsnotify_mask::FS_MODIFY,
            },
        ];
        dedup(&mut batch);
        assert_eq!(batch.len(), 1);
    }

    #[test]
    fn dedup_merges_the_masks_of_one_path() {
        let mut batch = vec![
            FsNotifyEvent {
                path: "/a".into(),
                mask: fsnotify_mask::FS_CREATE,
            },
            FsNotifyEvent {
                path: "/b".into(),
                mask: fsnotify_mask::FS_MODIFY,
            },
            FsNotifyEvent {
                path: "/a".into(),
                mask: fsnotify_mask::FS_MODIFY,
            },
        ];
        dedup(&mut batch);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].path, "/a");
        assert_eq!(
            batch[0].mask,
            fsnotify_mask::FS_CREATE | fsnotify_mask::FS_MODIFY
        );
    }

    #[test]
    fn nested_mounts_receive_changes_in_each_guest_view() {
        let targets = vec![
            WatchTarget {
                host_source: "/host/project/vendor".into(),
                guest_base: "/run/smolvm/virtiofs/smolvm1".into(),
            },
            target(),
        ];
        let events = translate_change(
            Change::Present {
                path: "/host/project/vendor/lib.js".into(),
                created: false,
                directory: false,
            },
            &targets,
        );
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .any(|e| e.path == "/run/smolvm/virtiofs/smolvm0/vendor/lib.js"));
        assert!(events
            .iter()
            .any(|e| e.path == "/run/smolvm/virtiofs/smolvm1/lib.js"));
        assert_eq!(
            watched_roots(&targets),
            vec![PathBuf::from("/host/project")]
        );
    }
    #[test]
    fn repeated_host_sources_receive_changes_in_each_guest_view() {
        let targets = vec![
            target(),
            WatchTarget {
                host_source: "/host/project".into(),
                guest_base: "/run/smolvm/virtiofs/smolvm1".into(),
            },
        ];
        let events = translate_change(
            Change::Present {
                path: "/host/project/app.js".into(),
                created: false,
                directory: false,
            },
            &targets,
        );
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .any(|e| e.path == "/run/smolvm/virtiofs/smolvm0/app.js"));
        assert!(events
            .iter()
            .any(|e| e.path == "/run/smolvm/virtiofs/smolvm1/app.js"));
        assert_eq!(
            watched_roots(&targets),
            vec![PathBuf::from("/host/project")]
        );
    }

    #[test]
    fn removed_names_invalidate_the_exact_entry_and_wake_the_parent() {
        let events = translate_change(
            Change::Removed {
                path: "/host/project/src/removed.js".into(),
                directory: false,
            },
            &[target()],
        );
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].path,
            "/run/smolvm/virtiofs/smolvm0/src/removed.js"
        );
        assert_eq!(events[0].mask, fsnotify_mask::FS_DELETE);
        assert_eq!(events[1].path, "/run/smolvm/virtiofs/smolvm0/src");
    }
    #[test]
    fn changes_outside_the_mount_do_not_reach_the_guest() {
        assert!(translate_change(
            Change::Removed {
                path: "/outside/x".into(),
                directory: false
            },
            &[target()]
        )
        .is_empty());
    }
}

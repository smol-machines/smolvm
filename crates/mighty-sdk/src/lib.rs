//! Blocking control client for trusted workers. The socket grants node-wide
//! privileges. Never expose it to guests or forward arbitrary tenant commands.
//! The node owns all object-store access and the VM's block I/O path.
#![cfg(unix)]
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Client {
    socket: PathBuf,
}

/// The most work this process has with the volume daemon and its devices at
/// once. Each piece holds a thread of its caller until the daemon answers, and
/// a daemon that is slow answers late or not at all (a detach is given half an
/// hour). The callers are the host's shared blocking threads, which every
/// machine on the host is served from, volumes or not: with no bound, a daemon
/// whose flushes had stalled took all of them, and the host stopped answering
/// for machines that had no volume (22 file uploads of one account refused in
/// two minutes, 2026-12-21). Past the bound a caller is refused at once and
/// keeps its thread for others; a healthy host has a handful in flight.
pub const MAX_IN_FLIGHT: usize = 64;

static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// One piece of work with the volume daemon or a device it serves, counted
/// until dropped.
#[derive(Debug)]
pub struct InFlight(&'static AtomicUsize);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Count one more piece of volume work, or refuse it when [`MAX_IN_FLIGHT`]
/// are under way. Held by every request to the daemon that takes something
/// (the ones that give something back wait instead, see
/// [`MAX_GIVING_BACK`]); a caller that then
/// reads or writes a volume's device itself (formatting it, filling it) holds
/// one for that too, since the device answers only as fast as the daemon does.
pub fn in_flight() -> io::Result<InFlight> {
    admit(&IN_FLIGHT, MAX_IN_FLIGHT)
}

fn admit(counter: &'static AtomicUsize, most: usize) -> io::Result<InFlight> {
    let before = counter.fetch_add(1, Ordering::SeqCst);
    if before >= most {
        counter.fetch_sub(1, Ordering::SeqCst);
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "the volume daemon is behind: {before} requests of this host are waiting on it; try again"
            ),
        ));
    }
    Ok(InFlight(counter))
}

/// The most requests that give something back (a detach, a delete) this
/// process has with the daemon at once. They are never refused: the caller is
/// tearing a machine down and has no later moment to ask again, so a refused
/// detach is a device left attached for good (460 of 700 machines deleted at
/// once left theirs). The ones past the bound wait their turn instead.
pub const MAX_GIVING_BACK: usize = 64;

/// How often a clone is asked for when the daemon keeps taking it back.
const CLONE_ATTEMPTS: usize = 3;

/// The daemon removes a clone that took so long that the packs it names may
/// have been collected, and says that nothing is left of it. A clone it could
/// not take back is answered otherwise, and its names must not be asked for again.
fn took_back_slow_clone(reply: &str) -> bool {
    reply.starts_with("error the clone took ") && reply.ends_with("nothing was created, try again")
}

struct Turns {
    taken: Mutex<usize>,
    freed: Condvar,
}

static GIVING_BACK: Turns = Turns {
    taken: Mutex::new(0),
    freed: Condvar::new(),
};

/// One request's turn with the daemon, held until dropped.
struct Turn(&'static Turns);

impl Drop for Turn {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        self.0.freed.notify_one();
    }
}

/// Wait until fewer than `most` turns are taken, and take one.
fn turn(turns: &'static Turns, most: usize) -> Turn {
    let mut taken = turns.taken.lock().unwrap_or_else(PoisonError::into_inner);
    while *taken >= most {
        taken = turns
            .freed
            .wait(taken)
            .unwrap_or_else(PoisonError::into_inner);
    }
    *taken += 1;
    Turn(turns)
}

/// Whether the control line gives something back to the daemon.
fn gives_back(line: &str) -> bool {
    matches!(line.split(' ').next(), Some("detach" | "delete"))
}

/// How long a daemon may be silent before a request takes it for down. One
/// being restarted (an upgrade, a crash) is silent for a second or two;
/// without the wait, every machine made or started in that moment failed, and
/// one stopped in it left its volume attached with nothing to release it.
/// Counted from when the request is made, its turn included, or from the last
/// time the daemon was there for any request since (see [`HEARD`]): a daemon that is really down
/// holds each caller this long at most, however many there are.
pub const RESTART_WAIT: Duration = Duration::from_secs(10);

/// The longest a request waits for a restart in all. A daemon told to stop
/// first commits its volumes, for up to a minute when the store is slow, and
/// answers [`STOPPING`] meanwhile: it is waited for past [`RESTART_WAIT`]. Its
/// service ends a stop that takes longer than 90 seconds.
pub const RESTART_LIMIT: Duration = Duration::from_secs(120);
const RESTART_POLL: Duration = Duration::from_millis(50);

/// What the daemon answers to an attach or a detach once it was told to stop.
/// Nothing has been done.
const STOPPING: &str = "error node stopping";

/// When the daemon behind each socket was last there for this process: took a
/// request, answered it, or died with it. Shared, so that a request whose turn
/// comes late knows that the daemon was there a moment ago, and waits for the
/// next one.
static HEARD: Mutex<BTreeMap<PathBuf, Instant>> = Mutex::new(BTreeMap::new());

/// Whether a request that may have reached a daemon that then went away can be
/// sent to the next one. The next daemon serves again what the last one was
/// serving, so a second attach finds the volume attached and a second detach
/// finds it detached. A clone or a snapshot made twice is refused as existing,
/// and a name deleted twice may be another volume's by then: those are not
/// repeated.
fn may_repeat(line: &str) -> bool {
    matches!(
        line.split(' ').next(),
        Some("attach" | "detach" | "ensure" | "inspect" | "stats" | "check-store" | "written")
    )
}

/// What `written` answers, `ok UNIT FIRST+COUNT ...` in units of UNIT bytes.
fn written_ranges(reply: &str) -> Option<Vec<std::ops::Range<u64>>> {
    let mut words = reply.strip_prefix("ok ")?.split(' ');
    let unit: u64 = words.next()?.parse().ok().filter(|unit| *unit > 0)?;
    words
        .map(|run| {
            let (first, count) = run.split_once('+')?;
            let start = first.parse::<u64>().ok()?.checked_mul(unit)?;
            let length = count.parse::<u64>().ok()?.checked_mul(unit)?;
            Some(start..start.checked_add(length)?)
        })
        .collect()
}

/// Whether `error` is what a caller sees of a daemon that is not running, or
/// that stopped running while it was being asked.
fn went_away(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
    )
}

/// Whether `error` is the refusal [`in_flight`] gives when the daemon is behind.
pub fn is_behind(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        && error.to_string().contains("volume daemon is behind")
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceUsage {
    pub namespace: String,
    pub volumes: u64,
    #[serde(alias = "stored_bytes")]
    pub stored_bytes: u64,
}

fn name(s: &str) -> io::Result<&str> {
    if s.is_empty()
        || s.starts_with('.')
        || s.contains("..")
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid volume or snapshot name",
        ));
    }
    Ok(s)
}

impl Client {
    pub fn new(directory: impl AsRef<Path>) -> Self {
        Self {
            socket: directory.as_ref().join("ctl.sock"),
        }
    }

    /// Send one trusted control line. Do not retry a timed-out mutation:
    /// the worker may still finish it. Return the daemon's complete reply,
    /// including an explicit error response for caller-specific handling.
    /// A daemon being restarted is waited for (see [`RESTART_WAIT`]).
    fn request(&self, line: &str, timeout: Duration) -> io::Result<String> {
        self.request_within(line, timeout, RESTART_WAIT, RESTART_LIMIT)
    }

    /// Wait for a daemon until it was silent for `silence`, and for `limit` in
    /// all from when it was first found restarting.
    fn request_within(
        &self,
        line: &str,
        timeout: Duration,
        silence: Duration,
        limit: Duration,
    ) -> io::Result<String> {
        let asked = Instant::now();
        if line.is_empty() || line.contains(['\r', '\n', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one command",
            ));
        }
        let (_turn, _in_flight) = if gives_back(line) {
            (Some(turn(&GIVING_BACK, MAX_GIVING_BACK)), None)
        } else {
            (None, Some(in_flight()?))
        };
        let mut restart_began = None;
        loop {
            let mut sent = false;
            let answer = self.ask(line, timeout, &mut sent);
            let restarting = match &answer {
                Ok(reply) => reply == STOPPING,
                Err(error) => went_away(error) && (!sent || may_repeat(line)),
            };
            let heard = {
                let mut heard = HEARD.lock().unwrap_or_else(PoisonError::into_inner);
                // One that took the request and died was there until now.
                if sent {
                    heard.insert(self.socket.clone(), Instant::now());
                }
                heard.get(&self.socket).map_or(asked, |at| asked.max(*at))
            };
            let began = *restart_began.get_or_insert_with(Instant::now);
            if !restarting || heard.elapsed() >= silence || began.elapsed() >= limit {
                return answer;
            }
            std::thread::sleep(RESTART_POLL);
        }
    }

    /// Ask the daemon that is there now, once. `sent` is set from when the
    /// daemon may have the request.
    fn ask(&self, line: &str, timeout: Duration, sent: &mut bool) -> io::Result<String> {
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        *sent = true;
        writeln!(stream, "{line}")?;
        let mut reply = String::new();
        let mut input = BufReader::new(stream.take(16 * 1024 * 1024));
        if line == "metrics" {
            input.read_to_string(&mut reply)?;
        } else {
            input.read_line(&mut reply)?;
        }
        if !reply.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete worker reply",
            ));
        }
        Ok(reply.trim_end().to_owned())
    }

    fn ack(&self, line: &str, seconds: u64) -> io::Result<()> {
        let reply = self.request(line, Duration::from_secs(seconds))?;
        Self::acknowledged(reply)
    }

    fn acknowledged(reply: String) -> io::Result<()> {
        if reply == "ok" || reply.starts_with("ok ") {
            Ok(())
        } else {
            Err(io::Error::other(reply))
        }
    }

    /// Capture only the attachment this daemon is currently serving.
    pub fn attached_identity(&self, volume: &str) -> io::Result<(u64, u64)> {
        let (id, generation, _, local) = self.inspect(volume)?;
        if local == 0 || local != generation {
            return Err(io::Error::other(
                "the source disk is no longer attached here",
            ));
        }
        Ok((id, generation))
    }

    fn inspect(&self, volume: &str) -> io::Result<(u64, u64, u64, u64)> {
        let reply = self.request(
            &format!("inspect {}", name(volume)?),
            Duration::from_secs(30),
        )?;
        let invalid = || io::Error::other("cannot verify the disk in this volume store");
        if reply.starts_with("error expected ") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "upgrade the Mighty daemon on this host before moving a disk",
            ));
        }
        let fields: Vec<_> = reply.split_ascii_whitespace().collect();
        let ["ok", id, owner, clean, local, _] = fields.as_slice() else {
            return Err(invalid());
        };
        Ok((
            u64::from_str_radix(id, 16).map_err(|_| invalid())?,
            owner.parse().map_err(|_| invalid())?,
            clean.parse().map_err(|_| invalid())?,
            local.parse().map_err(|_| invalid())?,
        ))
    }

    /// A migration must never reuse a live attachment, create a missing disk,
    /// or open a different disk that happens to have the same name.
    pub fn attach_moved(
        &self,
        volume: &str,
        flags: &[String],
        uid: u32,
        expected: (u64, u64),
    ) -> io::Result<Served> {
        let (id, generation, clean, local) = self.inspect(volume)?;
        let changed = || {
            io::Error::other("the disk has changed or has not been released since the checkpoint")
        };
        if expected != (id, generation) || clean != generation || local != 0 {
            return Err(changed());
        }
        let next = generation.checked_add(1).ok_or_else(changed)?;
        let reply = self.volume(
            volume,
            Operation::Attach {
                flags,
                uid,
                only_if_detached: true,
            },
        )?;
        Self::acknowledged(reply)?;
        // Recheck after taking ownership to catch a race with another host.
        let opened = self.attached_identity(volume).and_then(|actual| {
            if actual != (id, next) {
                return Err(changed());
            }
            self.endpoint(volume)
        });
        if opened.is_err() {
            let _ = self.detach(volume);
        }
        opened
    }

    pub fn check_store(&self) -> io::Result<()> {
        self.ack("check-store", 120)
    }

    pub fn clone_volume(&self, source: &str, snapshot: Option<&str>, dest: &str) -> io::Result<()> {
        let from = match snapshot {
            Some(s) => format!("{}@{}", name(source)?, name(s)?),
            None => name(source)?.to_owned(),
        };
        Self::acknowledged(self.clone_request(&format!("clone {from} {}", name(dest)?))?)
    }

    /// Ask for a clone, again when the daemon took back one that was too slow
    /// to be sure of. One stalled request to the store is enough for that, and
    /// the next attempt takes its usual fraction of a second.
    fn clone_request(&self, line: &str) -> io::Result<String> {
        let mut attempt = 1;
        loop {
            let reply = self.request(line, Duration::from_secs(60))?;
            if attempt == CLONE_ATTEMPTS || !took_back_slow_clone(&reply) {
                return Ok(reply);
            }
            attempt += 1;
        }
    }

    /// Clone one snapshot into explicit names. Only an older daemon's
    /// command list returns `Ok(false)`, allowing individual requests.
    /// Never retry on an error, which can include an uncertain outcome; only
    /// a clone the daemon says it took back is asked for again.
    pub fn clone_batch(
        &self,
        source: &str,
        snapshot: &str,
        targets: &[String],
    ) -> io::Result<bool> {
        if !(1..=32).contains(&targets.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1 to 32 clone targets",
            ));
        }
        let mut line = format!("clone-batch {}@{}", name(source)?, name(snapshot)?);
        for target in targets {
            line.push(' ');
            line.push_str(name(target)?);
        }
        let reply = self.clone_request(&line)?;
        if reply.starts_with("error expected clone|usage-by-namespace|check-store|") {
            return Ok(false);
        }
        Self::acknowledged(reply)?;
        Ok(true)
    }

    pub fn snapshot(&self, volume: &str, snapshot: &str) -> io::Result<()> {
        let reply = self.volume(volume, Operation::Snapshot(snapshot))?;
        Self::acknowledged(reply)
    }

    /// Delete a snapshot. Clones made of it keep what they have.
    pub fn delete_snapshot(&self, volume: &str, snapshot: &str) -> io::Result<()> {
        self.ack(
            &format!("snapshot-delete {} {}", name(volume)?, name(snapshot)?),
            60,
        )
    }

    /// The byte ranges, in order, outside which an attached volume reads as zeros.
    /// Writes made meanwhile may be missed. A daemon before 1.6.5 does not know it.
    pub fn written(&self, volume: &str) -> io::Result<Vec<std::ops::Range<u64>>> {
        let reply = self.request(
            &format!("written {}", name(volume)?),
            Duration::from_secs(60),
        )?;
        written_ranges(&reply).ok_or_else(|| io::Error::other(reply))
    }

    pub fn usage_by_namespace(&self) -> io::Result<Vec<NamespaceUsage>> {
        let reply = self.request("usage-by-namespace", Duration::from_secs(600))?;
        if reply.starts_with("error ") {
            return Err(io::Error::other(reply));
        }
        serde_json::from_str(&reply).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Volume operations on the host. Only pass attach flags from trusted
/// worker configuration. The engine may interpret them as host paths.
#[derive(Debug, Clone, Copy)]
enum Operation<'a> {
    Ensure(&'a str),
    Attach {
        flags: &'a [String],
        uid: u32,
        only_if_detached: bool,
    },
    Detach,
    Stats,
    Delete,
    Snapshot(&'a str),
}

impl Operation<'_> {
    fn timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::Detach => 1800,
            Self::Attach { .. } => 600,
            Self::Snapshot(_) => 300,
            _ => 60,
        })
    }

    fn encode(self, volume: &str) -> io::Result<String> {
        let volume = name(volume)?;
        Ok(match self {
            Self::Ensure("") => format!("ensure {volume}"),
            Self::Ensure(size) => format!("ensure {volume} {}", name(size)?),
            Self::Attach {
                flags,
                uid,
                only_if_detached,
            } => {
                let mut line = format!("attach {volume}");
                for flag in flags {
                    if flag.is_empty() || flag.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid attach argument",
                        ));
                    }
                    line.push(' ');
                    line.push_str(flag);
                }
                if uid != 0 {
                    line.push_str(&format!(" --owner {uid}"));
                }
                if only_if_detached {
                    line.push_str(" --if-detached");
                }
                line
            }
            Self::Detach => format!("detach {volume}"),
            Self::Stats => format!("stats {volume}"),
            Self::Delete => format!("delete {volume}"),
            Self::Snapshot(snapshot) => format!("snapshot {volume} {}", name(snapshot)?),
        })
    }
}

impl Client {
    /// Return the node reply verbatim so callers can distinguish e.g. an
    /// already attached disk from an attachment owned by another worker.
    fn volume(&self, volume: &str, operation: Operation<'_>) -> io::Result<String> {
        self.volume_with_timeout(volume, operation, operation.timeout())
    }

    fn volume_with_timeout(
        &self,
        volume: &str,
        operation: Operation<'_>,
        limit: Duration,
    ) -> io::Result<String> {
        let line = operation.encode(volume)?;
        self.request(&line, limit).map_err(|e| {
            if is_behind(&e) {
                return e;
            }
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the volume daemon did not answer `{}` for volume '{volume}' within {} s",
                        line.split_whitespace().next().unwrap_or_default(),
                        limit.as_secs()
                    ),
                )
            } else {
                e
            }
        })
    }
}
/// How the daemon serves an attached volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// A block device of the host's kernel (a daemon run with `--ublk`, which
    /// needs root).
    Device(PathBuf),
    /// The daemon's socket for the volume. The machine's VMM is its client;
    /// nothing of the host's kernel is involved, and nothing needs root.
    Socket(PathBuf),
}
/// Where a volume stood when it was last seen: the commit it was at, and
/// which attachment of it that was. Every attach, by any host, is the next
/// attachment; a commit is made only of writes. A volume found at the same
/// commit and at exactly the next attachment has been had by nobody since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Left {
    pub epoch: u64,
    pub generation: u64,
}

impl Left {
    fn parse(stats: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(stats).ok()?;
        Some(Self {
            epoch: value.get("epoch")?.as_u64()?,
            generation: value.get("generation")?.as_u64()?,
        })
    }

    pub fn from_record(text: &str) -> Option<Self> {
        let (epoch, generation) = text.trim().split_once(' ')?;
        Some(Self {
            epoch: epoch.parse().ok()?,
            generation: generation.parse().ok()?,
        })
    }

    /// Whether `now`, just attached, is this volume untouched since.
    pub fn is_next(self, now: Self) -> bool {
        now.epoch == self.epoch && Some(now.generation) == self.generation.checked_add(1)
    }
}
/// The name of the engine's metric for when its store was last collected.
const COLLECTOR_AGE_METRIC: &str = "mighty_collector_last_run_age_seconds";

/// The collector's age from the engine's metrics, one `name value` to a line.
fn parse_collector_age(metrics: &str) -> Option<u64> {
    metrics.lines().find_map(|line| {
        let (name, value) = line.trim().split_once(' ')?;
        (name == COLLECTOR_AGE_METRIC).then(|| value.trim().parse().ok())?
    })
}

impl Client {
    pub fn reachable(&self) -> bool {
        UnixStream::connect(&self.socket).is_ok()
    }

    /// Whether a daemon answers here, waiting for one that is being restarted
    /// (see [`RESTART_WAIT`]). Counted among the work with the daemon while it
    /// waits, and refused as that is.
    pub fn reachable_after_restart(&self) -> io::Result<bool> {
        self.reachable_within(RESTART_WAIT)
    }

    fn reachable_within(&self, wait: Duration) -> io::Result<bool> {
        if self.reachable() {
            return Ok(true);
        }
        let _in_flight = in_flight()?;
        let until = Instant::now() + wait;
        while Instant::now() < until {
            std::thread::sleep(RESTART_POLL);
            if self.reachable() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn collector_age(&self) -> io::Result<Option<u64>> {
        // Asked to learn whether the engine is up: not waited for.
        let metrics = self.request_within(
            "metrics",
            Duration::from_secs(10),
            Duration::ZERO,
            Duration::ZERO,
        )?;
        if metrics.starts_with("error ") {
            return Err(io::Error::other(metrics));
        }
        Ok(parse_collector_age(&metrics))
    }

    /// Ensure a disk exists. An absent size uses the worker default.
    pub fn ensure(&self, volume: &str, size_gib: Option<u64>) -> io::Result<()> {
        let size = size_gib.map(|gib| format!("{gib}G")).unwrap_or_default();
        Self::acknowledged(self.volume(volume, Operation::Ensure(&size))?)
    }

    /// Whether the store has a volume of this name. A daemon before 1.6.7 does
    /// not know the question, which is an error.
    pub fn exists(&self, volume: &str) -> io::Result<bool> {
        let reply = self.request(
            &format!("exists {}", name(volume)?),
            Duration::from_secs(20),
        )?;
        match reply.trim() {
            "ok yes" => Ok(true),
            "ok no" => Ok(false),
            _ => Err(io::Error::other(reply)),
        }
    }

    pub fn delete(&self, volume: &str) -> io::Result<()> {
        Self::acknowledged(self.volume(volume, Operation::Delete)?)
    }

    /// Resolve a running volume's device or NBD endpoint.
    pub fn endpoint(&self, volume: &str) -> io::Result<Served> {
        let dir = self.socket.with_file_name(name(volume)?);
        let socket = dir.join("nbd.sock");
        if socket.exists() {
            // Long names use a symlink to a shorter socket path.
            return Ok(Served::Socket(
                std::fs::read_link(&socket).unwrap_or(socket),
            ));
        }
        let path = std::fs::read_to_string(dir.join("dev"))?;
        if path.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty device path",
            ));
        }
        Ok(Served::Device(PathBuf::from(path.trim())))
    }

    /// The caller must hold the host's exclusive VM claim. Reuse the local
    /// attachment after a VM restart, preserving the remote ownership check.
    pub fn attach(
        &self,
        volume: &str,
        flags: &[String],
        uid: u32,
        only_if_detached: bool,
    ) -> io::Result<Served> {
        let reply = self.volume(
            volume,
            Operation::Attach {
                flags,
                uid,
                only_if_detached,
            },
        )?;
        if only_if_detached
            && (reply.contains("is attached on another machine")
                || reply.contains("already attached or not cleanly detached"))
        {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, reply));
        }
        if reply != format!("error {volume} is already attached") {
            Self::acknowledged(reply)?;
        }
        self.endpoint(volume)
    }

    pub fn detach(&self, volume: &str) -> io::Result<Option<Left>> {
        let reply = self.volume(volume, Operation::Detach)?;
        if reply == format!("error {volume} is not attached") {
            return Ok(None);
        }
        Self::position(&reply).map(Some)
    }

    pub fn standing(&self, volume: &str) -> io::Result<Left> {
        Self::position(&self.volume(volume, Operation::Stats)?)
    }

    fn position(reply: &str) -> io::Result<Left> {
        if reply.starts_with("error ") {
            return Err(io::Error::other(reply.to_owned()));
        }
        Left::parse(reply).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing volume epoch or attachment generation",
            )
        })
    }
}
#[cfg(test)]
mod tests {
    /// Work past the bound is refused at once, and room comes back as each
    /// piece ends.
    #[test]
    fn written_ranges_are_read_in_bytes_and_anything_else_is_refused() {
        assert_eq!(written_ranges("ok 10 0+2 7+1"), Some(vec![0..20, 70..80]));
        assert_eq!(written_ranges("ok 10"), Some(vec![]), "nothing was written");
        for wrong in [
            "ok",
            "ok 0",
            "ok 10 7",
            "ok 10 7+x",
            "error unknown command",
            "",
        ] {
            assert_eq!(written_ranges(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn work_past_the_bound_is_refused_and_room_returns() {
        use std::sync::atomic::AtomicUsize;
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let held: Vec<_> = (0..3).map(|_| super::admit(&COUNTER, 3).unwrap()).collect();
        let refused = super::admit(&COUNTER, 3).unwrap_err();
        assert!(super::is_behind(&refused), "{refused}");
        assert!(refused.to_string().contains("3 requests"), "{refused}");
        // A refusal takes no room of its own.
        assert!(super::admit(&COUNTER, 3).is_err());
        drop(held);
        let again: Vec<_> = (0..3).map(|_| super::admit(&COUNTER, 3).unwrap()).collect();
        assert!(super::admit(&COUNTER, 3).is_err());
        drop(again);
        assert!(super::admit(&COUNTER, 3).is_ok());
    }

    /// Another error that would block is not taken for the daemon being behind.
    #[test]
    fn a_request_that_gives_back_waits_its_turn_and_is_not_refused() {
        static TURNS: Turns = Turns {
            taken: Mutex::new(0),
            freed: Condvar::new(),
        };
        let first = turn(&TURNS, 1);
        let second = std::thread::spawn(|| drop(turn(&TURNS, 1)));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !second.is_finished(),
            "the second took a turn that was held"
        );
        drop(first);
        second.join().unwrap();
        assert_eq!(*TURNS.taken.lock().unwrap(), 0);

        assert!(gives_back("detach db") && gives_back("delete db"));
        assert!(!gives_back("attach db --owner 0") && !gives_back("ensure db 20G"));
    }

    #[test]
    fn only_the_bounds_refusal_reads_as_the_daemon_being_behind() {
        let other = std::io::Error::new(std::io::ErrorKind::WouldBlock, "socket would block");
        assert!(!super::is_behind(&other));
    }

    use super::*;
    use std::os::unix::net::UnixListener;
    #[test]
    fn a_daemon_that_does_not_answer_is_an_error_and_not_a_wait() {
        let root = std::env::temp_dir().join(format!("mighty-timeout-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(root.join("ctl.sock")).unwrap();
        let client = Client::new(&root);
        let began = std::time::Instant::now();
        let refused = client
            .volume_with_timeout(
                "db",
                Operation::Snapshot("s1"),
                std::time::Duration::from_millis(200),
            )
            .unwrap_err()
            .to_string();
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        assert!(
            refused.contains("did not answer `snapshot` for volume 'db'"),
            "{refused}"
        );
        drop(listener);
        std::fs::remove_file(client.socket).unwrap();
        std::fs::remove_dir(root).unwrap();
        // A machine is held paused for a snapshot, so that waits least.
        let attach = Operation::Attach {
            flags: &[],
            uid: 0,
            only_if_detached: true,
        }
        .timeout();
        assert!(Operation::Snapshot("s").timeout() < attach);
        assert!(attach < Operation::Detach.timeout());
        assert_eq!(Operation::Stats.timeout().as_secs(), 60);
    }
    /// What a stand-in daemon does with one connection.
    enum Turned {
        /// Works on the request for this long and dies with it.
        DiesAfter(Duration),
        /// Reads the request and goes away without a reply.
        Dies,
        Replies(&'static str),
    }

    /// A daemon's directory whose socket appears after `away`, and then answers
    /// one connection as each of `turns` says. Returns the requests it read.
    fn restarted(
        tag: &str,
        away: Duration,
        turns: Vec<Turned>,
    ) -> (PathBuf, std::thread::JoinHandle<Vec<String>>) {
        let root = std::env::temp_dir().join(format!("mighty-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        // What a daemon that is gone leaves: a socket nobody listens on.
        drop(UnixListener::bind(root.join("ctl.sock")).unwrap());
        let dir = root.clone();
        let daemon = std::thread::spawn(move || {
            std::thread::sleep(away);
            let _ = std::fs::remove_file(dir.join("ctl.sock"));
            let listener = UnixListener::bind(dir.join("ctl.sock")).unwrap();
            turns
                .into_iter()
                .map(|turned| {
                    let (stream, _) = listener.accept().unwrap();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).unwrap();
                    match turned {
                        Turned::Dies => {}
                        Turned::DiesAfter(worked) => std::thread::sleep(worked),
                        Turned::Replies(reply) => writeln!(&stream, "{reply}").unwrap(),
                    }
                    line.trim_end().to_owned()
                })
                .collect()
        });
        (root, daemon)
    }

    #[test]
    fn a_request_waits_for_a_daemon_being_restarted() {
        // Down, then stopping, then up: for a request that must not be
        // repeated too, since none of these did anything.
        let (root, daemon) = restarted(
            "down",
            Duration::from_millis(300),
            vec![Turned::Replies(STOPPING), Turned::Replies("ok cloned")],
        );
        Client::new(&root).clone_volume("a", None, "b").unwrap();
        assert_eq!(daemon.join().unwrap(), ["clone a b", "clone a b"]);
        std::fs::remove_dir_all(root).unwrap();

        let (root, daemon) = restarted("reach", Duration::from_millis(300), vec![Turned::Dies]);
        assert!(!Client::new(&root).reachable());
        assert!(Client::new(&root)
            .reachable_within(Duration::from_secs(5))
            .unwrap_or(false));
        daemon.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_a_request_that_can_be_repeated_is_sent_again_after_a_lost_reply() {
        let (root, daemon) = restarted(
            "lost",
            Duration::ZERO,
            vec![Turned::Dies, Turned::Replies("error v is already attached")],
        );
        std::fs::create_dir(root.join("v")).unwrap();
        std::fs::write(root.join("v/dev"), "/dev/ublkb7").unwrap();
        let served = Client::new(&root).attach("v", &[], 0, true).unwrap();
        assert_eq!(served, Served::Device("/dev/ublkb7".into()));
        assert_eq!(daemon.join().unwrap().len(), 2);
        std::fs::remove_dir_all(root).unwrap();

        for (tag, line) in [
            ("clone", "clone a b"),
            ("snapshot", "snapshot a s"),
            ("delete", "delete a"),
        ] {
            let (root, daemon) = restarted(tag, Duration::ZERO, vec![Turned::Dies]);
            let error = Client::new(&root)
                .request(line, Duration::from_secs(5))
                .unwrap_err();
            assert!(went_away(&error), "{line}: {error}");
            assert_eq!(daemon.join().unwrap(), [line]);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn a_daemon_that_takes_long_to_stop_is_waited_for_while_it_says_so() {
        // Stops for longer than it may be silent, and is then replaced.
        let silence = Duration::from_millis(200);
        let mut turns: Vec<_> = (0..12).map(|_| Turned::Replies(STOPPING)).collect();
        turns.push(Turned::Replies("ok"));
        let (root, daemon) = restarted("slow", Duration::ZERO, turns);
        while !root.join("ctl.sock").exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let began = Instant::now();
        let reply = Client::new(&root)
            .request_within("detach v", Duration::from_secs(5), silence, RESTART_LIMIT)
            .unwrap();
        assert_eq!(reply, "ok");
        assert!(began.elapsed() > silence * 2);
        assert_eq!(daemon.join().unwrap().len(), 13);
        std::fs::remove_dir_all(root).unwrap();

        // One that dies with a request it worked on for longer than that was
        // there all along: its successor is waited for.
        let (root, daemon) = restarted(
            "worked",
            Duration::ZERO,
            vec![Turned::DiesAfter(silence * 2), Turned::Replies("ok")],
        );
        std::thread::sleep(silence / 2);
        let reply = Client::new(&root)
            .request_within("detach v", Duration::from_secs(5), silence, silence)
            .unwrap();
        assert_eq!(reply, "ok");
        daemon.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();

        // One that never finishes stopping is not waited for without end.
        let turns = (0..200).map(|_| Turned::Replies(STOPPING)).collect();
        let (root, _daemon) = restarted("stuck", Duration::ZERO, turns);
        let began = Instant::now();
        let reply = Client::new(&root)
            .request_within("detach v", Duration::from_secs(5), silence, silence * 2)
            .unwrap();
        assert_eq!(reply, STOPPING);
        assert!(began.elapsed() >= silence * 2 && began.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_daemon_that_stays_down_is_an_error_once_the_wait_is_over() {
        let root = std::env::temp_dir().join(format!("mighty-gone-{}", std::process::id()));
        let client = Client::new(&root);
        let began = Instant::now();
        let wait = Duration::from_millis(200);
        assert!(client
            .request_within("detach v", Duration::from_secs(5), wait, RESTART_LIMIT)
            .is_err());
        assert!(!client.reachable_within(wait).unwrap());
        assert!(began.elapsed() >= wait * 2 && began.elapsed() < Duration::from_secs(5));
        // Asked how the engine is, it says at once.
        let began = Instant::now();
        assert!(client.collector_age().is_err());
        assert!(began.elapsed() < wait);
    }

    #[test]
    fn the_collectors_age_is_read_from_the_engines_metrics() {
        let metrics = "mighty_volumes_attached 2\nmighty_collector_last_run_age_seconds 1260\nmighty_dirty_mb{volume=\"t1.db\"} 0";
        assert_eq!(parse_collector_age(metrics), Some(1260));
        // A store never collected, or an engine that predates the metric: no line.
        assert_eq!(parse_collector_age("mighty_volumes_attached 0"), None);
        assert_eq!(parse_collector_age(""), None);
        // Not a number, or another metric that only starts with the name.
        assert_eq!(
            parse_collector_age("mighty_collector_last_run_age_seconds soon"),
            None
        );
        assert_eq!(
            parse_collector_age("mighty_collector_last_run_age_seconds_total 5"),
            None
        );
    }

    #[test]
    fn moved_disk_requires_same_identity_and_a_clean_uninterrupted_handoff() {
        let root = std::env::temp_dir().join(format!("mighty-handoff-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let client = Client::new(&root);
        let listener = UnixListener::bind(root.join("ctl.sock")).unwrap();
        std::fs::create_dir(root.join("db")).unwrap();
        std::fs::write(root.join("db/dev"), "/dev/test").unwrap();
        let worker = std::thread::spawn(move || {
            for (command, reply) in [
                ("inspect db", "ok a 1 0 1 -"),
                ("inspect db", "error missing"),
                ("inspect db", "ok b 1 1 0 -"),
                ("inspect db", "ok a 2 2 0 -"),
                ("inspect db", "ok a 1 0 0 -"),
                ("inspect db", "ok a 1 1 0 -"),
                ("attach db --if-detached", "ok"),
                ("inspect db", "ok a 3 1 3 -"),
                ("detach db", "ok"),
                ("inspect db", "ok a 1 1 0 -"),
                ("attach db --if-detached", "ok"),
                ("inspect db", "ok a 2 1 2 -"),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                let line = BufReader::new(&socket).lines().next().unwrap().unwrap();
                assert_eq!(line, command);
                writeln!(socket, "{reply}").unwrap();
            }
        });
        let captured = client.attached_identity("db").unwrap();
        assert_eq!(captured, (10, 1));
        for _ in 0..5 {
            assert!(client.attach_moved("db", &[], 0, captured).is_err());
        }
        assert!(matches!(
            client.attach_moved("db", &[], 0, captured).unwrap(),
            Served::Device(_)
        ));
        worker.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn resume_requires_an_unchanged_disk_and_the_next_attachment() {
        let prior = Client::position(r#"{"epoch":5,"generation":7}"#).unwrap();
        assert!(prior.is_next(Left {
            epoch: 5,
            generation: 8
        }));
        assert!(!prior.is_next(Left {
            epoch: 6,
            generation: 8
        }));
        assert!(!prior.is_next(Left {
            epoch: 5,
            generation: 9
        }));
        assert!(Client::position(r#"{"epoch":5}"#).is_err());
        assert!(Client::position("error unavailable").is_err());
    }

    #[test]
    fn default_size_and_fenced_attach() {
        assert_eq!(Operation::Ensure("").encode("db").unwrap(), "ensure db");
        let attach = Operation::Attach {
            flags: &["--iops-cap".to_string(), "10".to_string()],
            uid: 501,
            only_if_detached: true,
        };
        assert_eq!(
            attach.encode("db").unwrap(),
            "attach db --iops-cap 10 --owner 501 --if-detached"
        );
    }

    #[test]
    fn rejects_control_characters_and_extra_arguments_before_connecting() {
        let client = Client::new("/missing");
        for value in ["", "a\nb", "../outside", "a@b", "x --take"] {
            assert_eq!(
                client
                    .clone_volume("team.db", Some(value), "team.copy")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            client
                .request("stats a\ndelete b", Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn incomplete_and_legacy_responses_never_count_as_success() {
        let dir = std::env::temp_dir().join(format!("mighty-sdk-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let client = Client::new(&dir);
        let socket = UnixListener::bind(&client.socket).unwrap();
        let server = std::thread::spawn(move || {
            for (request, answer) in [
                ("clone-batch team.db@base team.a team.b", "ok\n"),
                (
                    "clone-batch team.db@base team.a team.b",
                    "error expected clone|usage-by-namespace|check-store|inspect\n",
                ),
                ("clone-batch team.db@base team.a team.b", "ok"),
                ("clone team.db@base team.copy", "ok"),
                ("usage-by-namespace", "[]"),
                ("usage-by-namespace", "error expected attach|detach\n"),
                ("check-store", "ok\n"),
            ] {
                let (mut peer, _) = socket.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&peer).read_line(&mut line).unwrap();
                assert_eq!(line.trim(), request);
                peer.write_all(answer.as_bytes()).unwrap();
            }
        });
        let batch = || client.clone_batch("team.db", "base", &["team.a".into(), "team.b".into()]);
        assert!(batch().unwrap());
        assert!(!batch().unwrap());
        assert_eq!(batch().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert!(client
            .clone_volume("team.db", Some("base"), "team.copy")
            .is_err());
        assert!(client.usage_by_namespace().is_err());
        assert!(client.usage_by_namespace().is_err());
        client.check_store().unwrap();
        server.join().unwrap();
        std::fs::remove_file(client.socket).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    /// A clone the daemon took back is asked for again, a few times; one whose
    /// outcome is anything else is not.
    #[test]
    fn a_clone_taken_back_for_being_slow_is_tried_again() {
        const SLOW: &str = "error the clone took 5361 ms, too long to be safe against collection: nothing was created, try again\n";
        const LEFT: &str = "error the clone failed or was too slow, and these could not be taken back and must not be used: team.copy\n";
        let dir = std::env::temp_dir().join(format!("mighty-sdk-slow-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let client = Client::new(&dir);
        let socket = UnixListener::bind(&client.socket).unwrap();
        let answers = [SLOW, "ok\n", SLOW, "ok\n", SLOW, SLOW, SLOW, LEFT];
        let server = std::thread::spawn(move || {
            answers.map(|answer| {
                let (mut peer, _) = socket.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&peer).read_line(&mut line).unwrap();
                peer.write_all(answer.as_bytes()).unwrap();
                line.trim().to_string()
            })
        });
        let clone = || client.clone_volume("team.db", Some("base"), "team.copy");
        clone().unwrap();
        assert!(client
            .clone_batch("team.db", "base", &["team.a".into(), "team.b".into()])
            .unwrap());
        assert!(clone().unwrap_err().to_string().contains("try again"));
        assert!(clone().unwrap_err().to_string().contains("must not"));
        let asked = server.join().unwrap();
        assert_eq!(asked[2], asked[3]);
        assert_eq!(asked[3], "clone-batch team.db@base team.a team.b");
        std::fs::remove_file(client.socket).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

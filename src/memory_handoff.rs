//! A machine's captured RAM handed straight to another host.
//!
//! Moving a running machine to another host goes through a checkpoint: its RAM
//! is hashed, compressed and stored in thousands of objects, uploaded, fetched
//! and put back together. For a machine whose disks are volumes that RAM is
//! nearly all of the checkpoint, and those steps are nearly all of the move:
//! 30 to 60 seconds for 16 GiB that the network carries in 3.
//!
//! Here the capture leaves the RAM out of the artifact and *holds* it: the
//! machine runs on while its VMM keeps the captured image, and the caller gets
//! a [`Ticket`]. The host that restores the machine presents the ticket at this
//! host's peer listener (`serve start --peer-listen`) and reads the image over
//! several mutually authenticated connections into the file its restore maps.
//!
//! A ticket is for one transfer. It names nothing by itself: the key travels
//! only between the services over their own mTLS connections, and an image
//! nobody claims within [`CLAIM_TIMEOUT`] is let go. The artifact says its RAM
//! is elsewhere, so an engine that does not know about tickets refuses it
//! rather than restoring a machine without memory, and any failure costs the
//! caller only a checkpoint taken the ordinary way.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use futures_util::StreamExt;

use crate::error::{Error, Result};

/// How long a held image waits for the host it is meant for.
const CLAIM_TIMEOUT: Duration = Duration::from_secs(60);
/// How long another capture of the same machine leaves it that chance.
const CLAIM_GRACE: Duration = Duration::from_secs(5);
/// How long one block may wait for a connection to take it, and a reader for
/// the next one, before the transfer is given up.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);
/// RAM per frame.
const BLOCK: usize = 1 << 20;
/// Blocks read ahead of the connections.
const READ_AHEAD: usize = 32;
/// Connections a transfer uses: one TLS stream is limited by one core.
const PARTS: usize = 8;
/// Most connections a peer may ask for.
const MAX_PARTS: usize = 32;
/// A frame is its place in the image and its length, then that much RAM.
const FRAME_HEADER: usize = 12;
/// Place given by the frame that ends each connection's share.
const END: u64 = u64::MAX;

const KEY_HEADER: &str = "x-smolvm-memory-key";
const BYTES_HEADER: &str = "x-smolvm-memory-bytes";
const LEN_HEADER: &str = "x-smolvm-memory-len";

/// Port of this host's peer listener, 0 while there is none.
static PEER_PORT: AtomicU16 = AtomicU16::new(0);

/// Say that peers can fetch held images from `port` of this host.
pub fn serve_on(port: u16) {
    PEER_PORT.store(port, Ordering::Relaxed);
}

/// Whether a capture here can hold its RAM for another host.
pub fn available() -> bool {
    cfg!(target_os = "linux") && PEER_PORT.load(Ordering::Relaxed) != 0
}

/// What the restoring host needs to fetch a held image.
#[derive(Clone)]
pub struct Ticket {
    /// Names the image at this host's peer listener.
    pub id: String,
    /// Proves the bearer was given the ticket.
    pub key: String,
    /// The peer listener's port.
    pub port: u16,
    /// RAM the transfer carries; the rest of the image is zeros.
    pub bytes: u64,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("id", &self.id)
            .field("port", &self.port)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// Captured RAM waiting to be sent.
pub struct Input {
    /// Length of the image, its holes included.
    len: u64,
    /// The parts that hold data, in order and apart.
    ranges: Vec<(u64, u64)>,
    source: Source,
}

enum Source {
    /// The VMM sends the ranges in order, then says whether it saved them.
    Stream(Box<dyn Read + Send>),
    /// A file the VMM wrote.
    #[cfg(target_os = "linux")]
    File(std::fs::File),
}

impl Input {
    /// RAM a VMM sends: `ranges` of an image of `len` bytes, then its reply.
    pub fn stream(len: u64, ranges: Vec<(u64, u64)>, source: Box<dyn Read + Send>) -> Self {
        Self {
            len,
            ranges,
            source: Source::Stream(source),
        }
    }

    /// RAM a VMM saved to `file`, sparse where the guest has none.
    #[cfg(target_os = "linux")]
    pub fn file(file: std::fs::File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let len = file.metadata()?.len();
        let seek = |from: u64, whence| -> io::Result<Option<u64>> {
            // SAFETY: seeks an open file by value.
            let at = unsafe { libc::lseek(file.as_raw_fd(), from as libc::off_t, whence) };
            if at >= 0 {
                return Ok(Some(at as u64));
            }
            match io::Error::last_os_error() {
                error if error.raw_os_error() == Some(libc::ENXIO) => Ok(None),
                error => Err(error),
            }
        };
        let mut ranges = Vec::new();
        let mut at = 0;
        while at < len {
            let Some(start) = seek(at, libc::SEEK_DATA)?.filter(|start| *start < len) else {
                break;
            };
            let end = seek(start, libc::SEEK_HOLE)?.unwrap_or(len).min(len);
            ranges.push((start, end - start));
            at = end;
        }
        Ok(Self {
            len,
            ranges,
            source: Source::File(file),
        })
    }

    /// Length of the image, its holes included.
    pub fn image_len(&self) -> u64 {
        self.len
    }

    fn bytes(&self) -> u64 {
        self.ranges.iter().map(|(_, len)| len).sum()
    }

    fn read(&mut self, _at: u64, into: &mut [u8]) -> io::Result<()> {
        match &mut self.source {
            Source::Stream(stream) => stream.read_exact(into),
            #[cfg(target_os = "linux")]
            Source::File(file) => std::os::unix::fs::FileExt::read_exact_at(file, into, _at),
        }
    }

    /// Whether what was read is a whole save.
    fn finish(self) -> io::Result<()> {
        match self.source {
            Source::Stream(mut stream) => {
                smolvm_pack::checkpoint_stream::read_completion_reply(&mut stream, self.len)
            }
            #[cfg(target_os = "linux")]
            Source::File(_) => Ok(()),
        }
    }
}

/// One held image, shared by the thread that reads it and the connections that
/// send it.
struct Held {
    machine: String,
    key: String,
    bytes: u64,
    len: u64,
    claims: Mutex<Claims>,
    claimed: Condvar,
    blocks: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Bytes>>,
    /// Every range was sent and the VMM confirmed the save.
    whole: AtomicBool,
    /// A connection ended early: what it held is lost to the transfer.
    broken: tokio::sync::Notify,
}

#[derive(Default)]
struct Claims {
    /// Connections the transfer uses, set by the first.
    parts: usize,
    taken: HashSet<usize>,
    /// No (more) connections are let in.
    closed: bool,
}

static HELD: LazyLock<Mutex<HashMap<String, Arc<Held>>>> = LazyLock::new(Default::default);
/// Machines whose captured RAM is still being held or sent. A VMM keeps one
/// captured image at a time.
static BUSY: LazyLock<(Mutex<HashMap<String, usize>>, Condvar)> = LazyLock::new(Default::default);

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn random_hex() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| Error::agent("hold checkpoint memory", error.to_string()))?;
    Ok(hex::encode(bytes))
}

/// A capture whose RAM will be held: until it is dropped, or that RAM is sent
/// or let go, other captures of its machine wait ([`wait_until_sent`]).
pub struct Reservation(String);

/// Reserve `machine` for a capture that holds its RAM. Under the lock captures
/// of it take turns with, once [`is_busy`] says no other has it.
pub fn reserve(machine: &str) -> Reservation {
    *locked(&BUSY.0).entry(machine.to_string()).or_default() += 1;
    Reservation(machine.to_string())
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut busy = locked(&BUSY.0);
        if let Some(count) = busy.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                busy.remove(&self.0);
            }
        }
        BUSY.1.notify_all();
    }
}

/// Whether captured RAM of `machine` is held or being sent, or will be.
pub fn is_busy(machine: &str) -> bool {
    locked(&BUSY.0).contains_key(machine)
}

/// Hold `input`, the captured RAM of the reserved machine, for one other host.
/// `done` runs once it has been sent or let go, whichever comes first.
pub fn hold(
    reservation: Reservation,
    input: Input,
    done: impl FnOnce() + Send + 'static,
) -> Result<Ticket> {
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|error| Error::agent("hold checkpoint memory", error.to_string()))?;
    let ticket = Ticket {
        id: random_hex()?[..32].to_string(),
        key: random_hex()?,
        port: PEER_PORT.load(Ordering::Relaxed),
        bytes: input.bytes(),
    };
    let (sender, blocks) = tokio::sync::mpsc::channel(READ_AHEAD);
    let held = Arc::new(Held {
        machine: reservation.0.clone(),
        key: ticket.key.clone(),
        bytes: ticket.bytes,
        len: input.len,
        claims: Default::default(),
        claimed: Condvar::new(),
        blocks: tokio::sync::Mutex::new(blocks),
        whole: AtomicBool::new(false),
        broken: tokio::sync::Notify::new(),
    });
    locked(&HELD).insert(ticket.id.clone(), held.clone());
    let id = ticket.id.clone();
    let spawned = std::thread::Builder::new()
        .name("memory-handoff".into())
        .spawn({
            let held = held.clone();
            move || {
                let started = Instant::now();
                let result = send(&runtime, &id, held.clone(), input, sender);
                match result {
                    Ok(waited) => tracing::info!(
                        machine = held.machine,
                        bytes = held.bytes,
                        waited_ms = waited.as_millis() as u64,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "captured memory sent to another host"
                    ),
                    Err(error) => tracing::warn!(
                        machine = held.machine,
                        bytes = held.bytes,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        %error,
                        "captured memory not sent"
                    ),
                }
                done();
                drop(reservation);
            }
        });
    if let Err(error) = spawned {
        locked(&HELD).remove(&ticket.id);
        return Err(Error::agent("hold checkpoint memory", error.to_string()));
    }
    Ok(ticket)
}

/// Wait until no captured RAM of `machine` is held or being sent any more: its
/// VMM keeps one captured image, and refuses to take another meanwhile. RAM
/// nobody comes for soon is let go: a caller whose restore failed captures the
/// machine again, and must not wait out the time it is held.
pub fn wait_until_sent(machine: &str) {
    let wait = |limit| {
        let (busy, _) = BUSY
            .1
            .wait_timeout_while(locked(&BUSY.0), limit, |busy| busy.contains_key(machine))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        !busy.contains_key(machine)
    };
    if wait(CLAIM_GRACE) {
        return;
    }
    let unclaimed: Vec<_> = locked(&HELD)
        .iter()
        .filter(|(_, held)| held.machine == machine)
        .map(|(id, _)| id.clone())
        .collect();
    unclaimed.iter().for_each(|id| let_go(id));
    wait(CLAIM_TIMEOUT + STALL_TIMEOUT);
}

/// Let go of the image `ticket` names, if nobody has claimed it.
pub fn cancel(ticket: &Ticket) {
    let_go(&ticket.id);
}

fn let_go(id: &str) {
    if let Some(held) = locked(&HELD).remove(id) {
        locked(&held.claims).closed = true;
        held.claimed.notify_all();
    }
}

/// Read the image into the connections that claimed it. Returns how long it
/// waited for them.
fn send(
    runtime: &tokio::runtime::Handle,
    id: &str,
    held: Arc<Held>,
    mut input: Input,
    sender: tokio::sync::mpsc::Sender<Bytes>,
) -> io::Result<Duration> {
    let started = Instant::now();
    let complete = {
        let (mut claims, _) = held
            .claimed
            .wait_timeout_while(locked(&held.claims), CLAIM_TIMEOUT, |claims| {
                !claims.closed && (claims.parts == 0 || claims.taken.len() < claims.parts)
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let complete = claims.parts > 0 && claims.taken.len() == claims.parts;
        claims.closed = true;
        complete
    };
    locked(&HELD).remove(id);
    if !complete {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no host came for it",
        ));
    }
    let waited = started.elapsed();
    let ranges = std::mem::take(&mut input.ranges);
    for (start, len) in ranges {
        let mut at = start;
        let end = start + len;
        while at < end {
            let count = (end - at).min(BLOCK as u64) as usize;
            let mut frame = vec![0; FRAME_HEADER + count];
            frame[..8].copy_from_slice(&at.to_le_bytes());
            frame[8..FRAME_HEADER].copy_from_slice(&(count as u32).to_le_bytes());
            input.read(at, &mut frame[FRAME_HEADER..])?;
            runtime.block_on(async {
                tokio::select! {
                    biased;
                    () = held.broken.notified() => Err(io::ErrorKind::ConnectionAborted.into()),
                    sent = sender.send_timeout(frame.into(), STALL_TIMEOUT) => {
                        sent.map_err(|error| io::Error::other(error.to_string()))
                    }
                }
            })?;
            at += count as u64;
        }
    }
    input.finish()?;
    held.whole.store(true, Ordering::Release);
    Ok(waited)
}

/// Marks the transfer broken if its connection ends before its last frame.
struct Share {
    held: Arc<Held>,
    ended: bool,
}

impl Drop for Share {
    fn drop(&mut self) {
        if !self.ended {
            // Remembered until the sender looks.
            self.held.broken.notify_one();
        }
    }
}

/// Compared by digest, so the time it takes says nothing about the key.
fn same_key(given: &[u8], expected: &[u8]) -> bool {
    let digest = |key| ring::digest::digest(&ring::digest::SHA256, key);
    digest(given).as_ref() == digest(expected).as_ref()
}

/// Query of a peer fetching a held image.
#[derive(Debug, serde::Deserialize)]
pub struct FetchQuery {
    /// Which of the transfer's connections this is, from 0.
    pub part: usize,
    /// How many connections the transfer uses.
    pub parts: usize,
}

/// `GET /p2p/memory/{id}`: one connection's share of a held image.
pub async fn serve(
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<FetchQuery>,
    headers: axum::http::HeaderMap,
) -> std::result::Result<axum::response::Response, axum::http::StatusCode> {
    use axum::http::StatusCode;
    let key = headers.get(KEY_HEADER).map(|key| key.as_bytes());
    // An unknown id and a wrong key are answered alike.
    let held = locked(&HELD)
        .get(&id)
        .filter(|held| key.is_some_and(|key| same_key(key, held.key.as_bytes())))
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    {
        let mut claims = locked(&held.claims);
        let valid = (1..=MAX_PARTS).contains(&query.parts)
            && query.part < query.parts
            && (claims.parts == 0 || claims.parts == query.parts);
        if claims.closed || !valid || !claims.taken.insert(query.part) {
            return Err(StatusCode::CONFLICT);
        }
        claims.parts = query.parts;
    }
    held.claimed.notify_all();
    let response = axum::response::Response::builder()
        .header(BYTES_HEADER, held.bytes)
        .header(LEN_HEADER, held.len);
    let share = Share { held, ended: false };
    let frames = futures_util::stream::unfold(Some(share), |share| async move {
        let mut share = share?;
        let next = share.held.blocks.lock().await.recv().await;
        match next {
            Some(frame) => Some((Ok(frame), Some(share))),
            None if share.held.whole.load(Ordering::Acquire) => {
                share.ended = true;
                let mut end = [0; FRAME_HEADER];
                end[..8].copy_from_slice(&END.to_le_bytes());
                Some((Ok(Bytes::copy_from_slice(&end)), None))
            }
            None => Some((
                Err(io::Error::other("the captured memory could not be read")),
                None,
            )),
        }
    });
    response
        .body(Body::from_stream(frames))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// The routes of the peer listener.
pub fn router() -> axum::Router {
    axum::Router::new().route("/p2p/memory/{id}", axum::routing::get(serve))
}

/// A held image on its way here from the host that captured it.
pub struct Incoming {
    path: PathBuf,
    worker: Option<std::thread::JoinHandle<Result<u64>>>,
}

impl Incoming {
    /// Start fetching the image at `url` (`https://HOST:PORT/p2p/memory/ID`)
    /// with `key` into a new file of `directory`.
    pub fn fetch(url: reqwest::Url, key: String, directory: &Path) -> Result<Self> {
        let client = smolvm_registry::peer::transfer_client()
            .ok_or_else(|| Error::config("fetch machine memory", "this host has no peer identity"))?
            .clone();
        Self::fetch_with(client, url, key, directory)
    }

    fn fetch_with(
        client: reqwest::Client,
        url: reqwest::Url,
        key: String,
        directory: &Path,
    ) -> Result<Self> {
        let path = directory.join(format!(".memory-{}", &random_hex()?[..32]));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options
            .open(&path)
            .map_err(|error| Error::agent("create machine memory", error.to_string()))?;
        let mut incoming = Self { path, worker: None };
        // A runtime of its own: writing gigabytes into files and decrypting them
        // must not hold up the API's.
        incoming.worker = Some(
            std::thread::Builder::new()
                .name("memory-fetch".into())
                .spawn(move || {
                    let started = Instant::now();
                    let bytes = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(PARTS)
                        .thread_name("memory-fetch")
                        .enable_all()
                        .build()
                        .and_then(|runtime| runtime.block_on(receive(client, url, key, file)))
                        .map_err(|error| Error::agent("fetch machine memory", error.to_string()))?;
                    tracing::info!(
                        bytes,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "machine memory received from another host"
                    );
                    Ok(bytes)
                })
                .map_err(|error| Error::agent("fetch machine memory", error.to_string()))?,
        );
        Ok(incoming)
    }

    /// Wait for the whole image and move it to `destination`.
    pub fn place(mut self, destination: &Path) -> Result<()> {
        let worker = self.worker.take().expect("an image is placed once");
        worker
            .join()
            .map_err(|_| Error::agent("fetch machine memory", "the transfer panicked"))??;
        std::fs::rename(&self.path, destination)
            .map_err(|error| Error::agent("place machine memory", error.to_string()))
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        // Gone once placed. One still arriving goes when its descriptor closes.
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn receive(
    client: reqwest::Client,
    url: reqwest::Url,
    key: String,
    file: std::fs::File,
) -> io::Result<u64> {
    let file = Arc::new(Image {
        file,
        sized: Mutex::new(false),
    });
    let mut parts = tokio::task::JoinSet::new();
    for part in 0..PARTS {
        let request = client
            .get(url.clone())
            .query(&[("part", part), ("parts", PARTS)])
            .header(KEY_HEADER, &key);
        parts.spawn(receive_part(request, file.clone()));
    }
    let mut received = 0;
    let mut announced = None;
    while let Some(part) = parts.join_next().await {
        let part = part.map_err(io::Error::other)??;
        received += part.received;
        announced = Some(part.bytes);
    }
    let bytes = announced.ok_or(io::ErrorKind::UnexpectedEof)?;
    if received != bytes {
        return Err(io::Error::other(format!(
            "received {received} of {bytes} bytes"
        )));
    }
    Ok(received)
}

/// The file an image arrives in.
struct Image {
    file: std::fs::File,
    sized: Mutex<bool>,
}

impl Image {
    /// Give the file its length, once and before the first write. XFS waits for
    /// all that was written when a file is lengthened after it, and takes a
    /// second call for a truncation, which it flushes when the file is closed.
    fn size(&self, len: u64) -> io::Result<()> {
        let mut sized = locked(&self.sized);
        if !*sized {
            self.file.set_len(len)?;
            *sized = true;
        }
        Ok(())
    }
}

struct Received {
    received: u64,
    bytes: u64,
}

async fn receive_part(request: reqwest::RequestBuilder, image: Arc<Image>) -> io::Result<Received> {
    let response = request.send().await.map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "the host holding it answered {}",
            response.status()
        )));
    }
    let number = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other(format!("no {name} in the reply")))
    };
    let (bytes, len) = (number(BYTES_HEADER)?, number(LEN_HEADER)?);
    image.size(len)?;
    let mut frames = Frames::new(len);
    let mut body = response.bytes_stream();
    while let Some(chunk) = body.next().await {
        frames.take(&chunk.map_err(io::Error::other)?, &image.file)?;
    }
    if !frames.ended {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Received {
        received: frames.received,
        bytes,
    })
}

/// Puts a connection's frames in their places as they arrive. A frame is
/// written whole: a TLS stream arrives 16 KiB at a time, and writing it so cost
/// more than sending it.
struct Frames {
    len: u64,
    header: Vec<u8>,
    at: u64,
    missing: usize,
    block: Vec<u8>,
    received: u64,
    ended: bool,
}

impl Frames {
    fn new(len: u64) -> Self {
        Self {
            len,
            header: Vec::with_capacity(FRAME_HEADER),
            at: 0,
            missing: 0,
            block: Vec::with_capacity(BLOCK),
            received: 0,
            ended: false,
        }
    }

    fn take(&mut self, mut data: &[u8], file: &std::fs::File) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid memory frame");
        while !data.is_empty() {
            if self.ended {
                return Err(invalid());
            }
            if self.missing == 0 {
                let count = (FRAME_HEADER - self.header.len()).min(data.len());
                self.header.extend_from_slice(&data[..count]);
                data = &data[count..];
                if self.header.len() < FRAME_HEADER {
                    return Ok(());
                }
                self.at = u64::from_le_bytes(self.header[..8].try_into().unwrap());
                let count = u32::from_le_bytes(self.header[8..].try_into().unwrap()) as usize;
                self.header.clear();
                if self.at == END {
                    self.ended = true;
                    continue;
                }
                let end = self.at.checked_add(count as u64);
                if count == 0 || count > BLOCK || end.is_none_or(|end| end > self.len) {
                    return Err(invalid());
                }
                self.missing = count;
                continue;
            }
            let count = self.missing.min(data.len());
            self.block.extend_from_slice(&data[..count]);
            data = &data[count..];
            self.missing -= count;
            if self.missing == 0 {
                write_at(file, &self.block, self.at)?;
                self.received += self.block.len() as u64;
                self.block.clear();
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn write_at(file: &std::fs::File, data: &[u8], at: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, data, at)
}

#[cfg(windows)]
fn write_at(file: &std::fs::File, mut data: &[u8], mut at: u64) -> io::Result<()> {
    while !data.is_empty() {
        let written = std::os::windows::fs::FileExt::seek_write(file, data, at)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[written..];
        at += written as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An image of `len` bytes with data in every other 3 MiB, and its ranges.
    fn image(len: usize) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut image = vec![0u8; len];
        let mut ranges = Vec::new();
        let run = 3 << 20;
        for start in (0..len).step_by(2 * run) {
            let end = (start + run).min(len);
            for (index, byte) in image[start..end].iter_mut().enumerate() {
                *byte = ((start + index) as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) as u8 | 1;
            }
            ranges.push((start as u64, (end - start) as u64));
        }
        (image, ranges)
    }

    /// What a VMM sends for `image`: its data, then its reply.
    fn stream(image: &[u8], ranges: &[(u64, u64)], reply: &str) -> Input {
        let mut sent = Vec::new();
        for &(start, len) in ranges {
            sent.extend_from_slice(&image[start as usize..(start + len) as usize]);
        }
        sent.extend_from_slice(reply.as_bytes());
        Input::stream(
            image.len() as u64,
            ranges.to_vec(),
            Box::new(io::Cursor::new(sent)),
        )
    }

    fn saved(image: &[u8]) -> String {
        format!("OK saved ({} bytes, 2 regions)\n", image.len())
    }

    async fn listen() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router()).await });
        addr
    }

    fn url(addr: std::net::SocketAddr, ticket: &Ticket) -> reqwest::Url {
        format!("http://{addr}/p2p/memory/{}", ticket.id)
            .parse()
            .unwrap()
    }

    async fn fetch(url: reqwest::Url, key: &str, into: PathBuf) -> Result<()> {
        let key = key.to_string();
        tokio::task::spawn_blocking(move || {
            let directory = into.parent().unwrap().to_path_buf();
            Incoming::fetch_with(reqwest::Client::new(), url, key, &directory)?.place(&into)
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_image_arrives_whole_and_only_once() {
        let addr = listen().await;
        let dir = tempfile::tempdir().unwrap();
        let (image, ranges) = image((40 << 20) + 4096);
        let done = Arc::new(AtomicBool::new(false));
        let ticket = hold(reserve("whole"), stream(&image, &ranges, &saved(&image)), {
            let done = done.clone();
            move || done.store(true, Ordering::Release)
        })
        .unwrap();
        let place = dir.path().join("memory.bin");
        // Somebody without the key learns nothing, and spends nothing.
        assert!(fetch(url(addr, &ticket), "guess", place.clone())
            .await
            .is_err());
        fetch(url(addr, &ticket), &ticket.key, place.clone())
            .await
            .unwrap();
        assert!(std::fs::read(&place).unwrap() == image);
        assert!(fetch(url(addr, &ticket), &ticket.key, place).await.is_err());
        tokio::task::spawn_blocking(|| wait_until_sent("whole"))
            .await
            .unwrap();
        assert!(done.load(Ordering::Acquire));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_save_the_vmm_did_not_finish_is_not_an_image() {
        let addr = listen().await;
        let dir = tempfile::tempdir().unwrap();
        let (image, ranges) = image(20 << 20);
        for (name, reply) in [("failed", "ERR EIO torn\n"), ("cut", "")] {
            let ticket = hold(reserve(name), stream(&image, &ranges, reply), || {}).unwrap();
            let place = dir.path().join(name);
            assert!(fetch(url(addr, &ticket), &ticket.key, place).await.is_err());
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_canceled_image_is_let_go_at_once() {
        let addr = listen().await;
        let dir = tempfile::tempdir().unwrap();
        let (image, ranges) = image(8 << 20);
        let (done, let_go) = std::sync::mpsc::channel();
        let ticket = hold(
            reserve("canceled"),
            stream(&image, &ranges, &saved(&image)),
            move || done.send(()).unwrap(),
        )
        .unwrap();
        cancel(&ticket);
        let_go.recv_timeout(Duration::from_secs(5)).unwrap();
        let place = dir.path().join("memory.bin");
        assert!(fetch(url(addr, &ticket), &ticket.key, place).await.is_err());
    }

    /// A host that gives up (its disk is full) frees the machine for the capture
    /// that replaces this one at once, not when the transfer has stalled.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_that_gives_up_frees_the_machine_at_once() {
        let addr = listen().await;
        let (image, ranges) = image(200 << 20);
        let ticket = hold(
            reserve("left"),
            stream(&image, &ranges, &saved(&image)),
            || {},
        )
        .unwrap();
        assert!(is_busy("left"));
        let mut body = reqwest::Client::new()
            .get(url(addr, &ticket))
            .query(&[("part", 0), ("parts", 1)])
            .header(KEY_HEADER, &ticket.key)
            .send()
            .await
            .unwrap()
            .bytes_stream();
        body.next().await.unwrap().unwrap();
        drop(body);
        let started = Instant::now();
        wait_until_sent("left");
        assert!(!is_busy("left"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A connection that ends takes frames with it: the others must not end as
    /// if the image were whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn losing_one_connection_fails_the_transfer() {
        let addr = listen().await;
        let (image, ranges) = image(200 << 20);
        let ticket = hold(
            reserve("lost"),
            stream(&image, &ranges, &saved(&image)),
            || {},
        )
        .unwrap();
        let part = |part: usize| {
            reqwest::Client::new()
                .get(url(addr, &ticket))
                .query(&[("part", part), ("parts", 2)])
                .header(KEY_HEADER, &ticket.key)
                .send()
        };
        let (first, second) = tokio::join!(part(0), part(1));
        let mut first = first.unwrap().bytes_stream();
        first.next().await.unwrap().unwrap();
        drop(first);
        let mut body = second.unwrap().bytes_stream();
        let mut failed = false;
        while let Some(chunk) = body.next().await {
            failed |= chunk.is_err();
        }
        assert!(failed);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_saved_file_is_sent_without_its_holes() {
        use std::os::unix::fs::FileExt;
        let addr = listen().await;
        let dir = tempfile::tempdir().unwrap();
        let (image, ranges) = image((20 << 20) + 8192);
        let file = tempfile::tempfile_in(dir.path()).unwrap();
        for &(start, len) in &ranges {
            file.write_all_at(&image[start as usize..(start + len) as usize], start)
                .unwrap();
        }
        file.set_len(image.len() as u64).unwrap();
        let input = Input::file(file).unwrap();
        assert!(input.bytes() < image.len() as u64);
        let ticket = hold(reserve("file"), input, || {}).unwrap();
        let place = dir.path().join("memory.bin");
        fetch(url(addr, &ticket), &ticket.key, place.clone())
            .await
            .unwrap();
        assert!(std::fs::read(&place).unwrap() == image);
    }

    #[test]
    fn frames_outside_the_image_are_refused() {
        let file = tempfile::tempfile().unwrap();
        for (at, count) in [(4096u64, 4097u32), (0, 0), (u64::MAX - 1, 16), (0, 2 << 20)] {
            let mut frame = at.to_le_bytes().to_vec();
            frame.extend_from_slice(&count.to_le_bytes());
            assert!(Frames::new(8192).take(&frame, &file).is_err());
        }
    }
}

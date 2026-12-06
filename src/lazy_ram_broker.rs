//! One copy of a lazily restored checkpoint's RAM per host.
//!
//! With `serve start --lazy-ram`, a restore's VMM rebuilds guest RAM from the
//! node's checkpoint store as the guest touches it (libkrun's lazy RAM). Each
//! VMM used to rebuild it in a memfd of its own, so N restores of one
//! checkpoint held N copies, charged to whichever VM touched each page first.
//!
//! This broker holds one memfd per stored RAM image instead and is the only
//! one writing it: from its own cgroup, from verified chunks of the store. A
//! VMM presents its restore's token over the broker's socket and receives the
//! memfd, maps it privately (its writes stay its own), and asks the broker for
//! each chunk a fault needs; a chunk another VMM's fault or the background
//! fill already wrote is simply there. Once every chunk is in, the memfd is
//! sealed, the immutable base a branch receives.
//!
//! A token names a published checkpoint of the store, recorded root-only when
//! the restore is staged: what a VMM says names nothing but its token. The
//! memfd is kept while any VMM that opened it stays connected. A serve that
//! restarts reads its tokens back, and a VMM reconnecting hands it the memfd it
//! maps, which it adopts: it goes on filling that one, never a second.
//!
//! Protocol, one line per request and per answer: `OPEN <token>` answers `OK`
//! with the memfd beside it (SCM_RIGHTS); `AUTH <token>` (with the VMM's memfd
//! beside it) answers `OK`; then `ENSURE <chunk>` answers `OK` once the chunk
//! is in, and `WAIT` answers `OK` once every chunk is and the memfd is sealed,
//! else `PENDING`. Failures answer `ERR <why>`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::checkpoint_store::ChunkedFile;

/// Directory of the node's checkpoint store holding the broker's socket and tokens.
const DIR: &str = "lazy-ram";
const SOCKET: &str = "broker.sock";
const TOKENS: &str = "tokens";
/// Threads filling a memfd in the background.
const FILL_THREADS: usize = 4;
/// How long a token is honoured. A fill takes minutes, and a VMM whose memfd
/// is sealed never needs the broker again (libkrun reads the seal itself).
const TOKEN_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// How often expired tokens are pruned.
const PRUNE_EVERY: Duration = Duration::from_secs(60 * 60);
/// Connections served at once: each holds a thread, and a VMM keeps about
/// five (one for its life, the rest pooled by its fault threads).
const MAX_CLIENTS: usize = 1024;

const MISSING: u8 = 0;
const FETCHING: u8 = 1;
const PRESENT: u8 = 2;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// What a token names: a file of a published checkpoint of the store.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    checkpoint: PathBuf,
    file: String,
}

/// One RAM image's memfd and what of it is in.
struct Base {
    image: Image,
    memfd: File,
    chunked: ChunkedFile,
    state: Mutex<Vec<u8>>,
    changed: Condvar,
    missing: AtomicUsize,
    sealed: AtomicBool,
    failure: Mutex<Option<String>>,
    /// VMMs that opened it and are still connected.
    users: AtomicUsize,
    stop: AtomicBool,
}

struct Broker {
    store: PathBuf,
    tokens: Mutex<HashMap<String, Image>>,
    bases: Mutex<HashMap<Image, Arc<Base>>>,
    clients: AtomicUsize,
}

/// Whether the token file at `path` is past [`TOKEN_MAX_AGE`].
fn expired(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > TOKEN_MAX_AGE)
}

static BROKER: OnceLock<Arc<Broker>> = OnceLock::new();

/// The broker's socket in `store`.
pub fn socket_path(store: &Path) -> PathBuf {
    store.join(DIR).join(SOCKET)
}

/// Start the broker for the checkpoint store at `store`, once per process:
/// read back the tokens of restores staged before a restart and listen.
pub fn start(store: &Path) -> io::Result<()> {
    if BROKER.get().is_some() {
        return Ok(());
    }
    let dir = store.join(DIR);
    std::fs::create_dir_all(dir.join(TOKENS))?;
    // The tokens are root's: a VM reads only its own, from its restore.
    std::fs::set_permissions(dir.join(TOKENS), std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
    let mut tokens = HashMap::new();
    for entry in std::fs::read_dir(dir.join(TOKENS))?.flatten() {
        let Some(token) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        match std::fs::read(entry.path())
            .map_err(|e| e.to_string())
            .and_then(|body| serde_json::from_slice::<Image>(&body).map_err(|e| e.to_string()))
        {
            Ok(image) if image.checkpoint.is_dir() && !expired(&entry.path()) => {
                tokens.insert(token, image);
            }
            // Expired, or its checkpoint is gone: nothing to serve for it.
            _ => {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let socket = dir.join(SOCKET);
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    // Every VM's uid connects; its token is what it may have.
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))?;
    let broker = Arc::new(Broker {
        store: store.to_owned(),
        tokens: Mutex::new(tokens),
        bases: Mutex::new(HashMap::new()),
        clients: AtomicUsize::new(0),
    });
    if BROKER.set(broker.clone()).is_err() {
        return Ok(());
    }
    std::thread::Builder::new()
        .name("lazy-ram-broker".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if broker.clients.fetch_add(1, Ordering::AcqRel) >= MAX_CLIENTS {
                    broker.clients.fetch_sub(1, Ordering::AcqRel);
                    let _ = send_line(&stream, "ERR busy");
                    continue;
                }
                let broker = broker.clone();
                let spawned = std::thread::Builder::new()
                    .name("lazy-ram-client".into())
                    .spawn({
                        let broker = broker.clone();
                        move || {
                            broker.serve(stream);
                            broker.clients.fetch_sub(1, Ordering::AcqRel);
                        }
                    });
                if spawned.is_err() {
                    broker.clients.fetch_sub(1, Ordering::AcqRel);
                }
            }
        })?;
    let pruner = BROKER.get().cloned();
    std::thread::Builder::new()
        .name("lazy-ram-prune".into())
        .spawn(move || {
            let Some(broker) = pruner else { return };
            loop {
                std::thread::sleep(PRUNE_EVERY);
                broker.prune();
            }
        })?;
    Ok(())
}

impl Broker {
    /// Forget tokens past [`TOKEN_MAX_AGE`], in memory and on disk.
    fn prune(&self) {
        let dir = self.store.join(DIR).join(TOKENS);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            if expired(&entry.path()) {
                if let Some(token) = entry.file_name().to_str() {
                    lock(&self.tokens).remove(token);
                }
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Whether the broker runs in this process.
pub fn running() -> bool {
    BROKER.get().is_some()
}

/// A token for a restore of `file` of the published checkpoint `checkpoint`,
/// recorded root-only so a restarted serve still honours it.
pub fn register(checkpoint: &Path, file: &str) -> io::Result<String> {
    let broker = BROKER
        .get()
        .ok_or_else(|| io::Error::other("lazy RAM broker is not running"))?;
    let published = broker.store.join("published").canonicalize()?;
    let checkpoint = checkpoint.canonicalize()?;
    if checkpoint.parent() != Some(published.as_path()) {
        return Err(invalid(format!(
            "{} is not a published checkpoint",
            checkpoint.display()
        )));
    }
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let image = Image {
        checkpoint,
        file: file.to_owned(),
    };
    let path = broker.store.join(DIR).join(TOKENS).join(&token);
    std::fs::write(&path, serde_json::to_vec(&image)?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    lock(&broker.tokens).insert(token.clone(), image);
    Ok(token)
}

impl Broker {
    fn serve(&self, stream: UnixStream) {
        let mut opened: Option<Arc<Base>> = None;
        let mut authed: Option<Arc<Base>> = None;
        loop {
            let (line, fd) = match recv_line(&stream) {
                Ok(read) => read,
                Err(_) => break,
            };
            let (verb, arg) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let reply = match verb {
                "OPEN" if opened.is_none() && authed.is_none() => match self.base(arg, None) {
                    Ok(base) => {
                        base.users.fetch_add(1, Ordering::AcqRel);
                        let sent = send_line_with_fd(&stream, "OK", base.memfd.as_raw_fd());
                        opened = Some(base);
                        if sent.is_err() {
                            break;
                        }
                        continue;
                    }
                    Err(error) => format!("ERR {error}"),
                },
                "AUTH" if opened.is_none() && authed.is_none() => match self.base(arg, fd) {
                    Ok(base) => {
                        authed = Some(base);
                        "OK".to_string()
                    }
                    Err(error) => format!("ERR {error}"),
                },
                "ENSURE" => match (opened.as_ref().or(authed.as_ref()), arg.parse::<usize>()) {
                    (Some(base), Ok(i)) if i < base.chunked.chunks() => match base.ensure(i) {
                        Ok(()) => "OK".to_string(),
                        Err(error) => format!("ERR {error}"),
                    },
                    _ => "ERR bad request".to_string(),
                },
                "WAIT" => match opened.as_ref().or(authed.as_ref()) {
                    Some(base) => {
                        if let Some(failure) = lock(&base.failure).clone() {
                            format!("ERR {failure}")
                        } else if base.sealed.load(Ordering::Acquire) {
                            "OK".to_string()
                        } else {
                            "PENDING".to_string()
                        }
                    }
                    None => "ERR bad request".to_string(),
                },
                _ => "ERR bad request".to_string(),
            };
            if send_line(&stream, &reply).is_err() {
                break;
            }
        }
        if let Some(base) = opened {
            self.release(&base);
        }
    }

    /// The base `token` names, made when no VMM holds it yet: adopting
    /// `adopt`, the memfd a VMM that opened it before a restart maps, if given.
    fn base(&self, token: &str, adopt: Option<OwnedFd>) -> io::Result<Arc<Base>> {
        let image = lock(&self.tokens)
            .get(token)
            .cloned()
            .ok_or_else(|| invalid("unknown token"))?;
        let mut bases = lock(&self.bases);
        if let Some(base) = bases.get(&image) {
            return Ok(base.clone());
        }
        let base = Arc::new(Base::new(image.clone(), adopt)?);
        bases.insert(image, base.clone());
        drop(bases);
        base.fill_in_background();
        Ok(base)
    }

    /// One VMM that opened `base` is gone; drop it with the last.
    fn release(&self, base: &Arc<Base>) {
        if base.users.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let mut bases = lock(&self.bases);
        if base.users.load(Ordering::Acquire) == 0
            && bases.get(&base.image).is_some_and(|b| Arc::ptr_eq(b, base))
        {
            bases.remove(&base.image);
            base.stop.store(true, Ordering::Release);
            base.changed.notify_all();
        }
    }
}

impl Base {
    fn new(image: Image, adopt: Option<OwnedFd>) -> io::Result<Self> {
        let chunked = ChunkedFile::open(&image.checkpoint, &image.file)?;
        let (memfd, sealed) = match adopt {
            Some(fd) => {
                let memfd = File::from(fd);
                if memfd.metadata()?.len() != chunked.size() {
                    return Err(invalid("the memfd handed back is not this image's size"));
                }
                let seals = unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_GET_SEALS) };
                (memfd, seals >= 0 && seals & libc::F_SEAL_WRITE != 0)
            }
            None => {
                let fd = unsafe {
                    libc::memfd_create(
                        c"smolvm-lazy-ram".as_ptr(),
                        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let memfd = unsafe { File::from_raw_fd(fd) };
                memfd.set_len(chunked.size())?;
                (memfd, false)
            }
        };
        // An adopted, unsealed memfd may hold some chunks already; writing
        // them again writes the same bytes, which no mapping can tell.
        let state: Vec<u8> = (0..chunked.chunks())
            .map(|i| {
                if sealed || chunked.is_zero(i) {
                    PRESENT
                } else {
                    MISSING
                }
            })
            .collect();
        let missing = state.iter().filter(|s| **s != PRESENT).count();
        Ok(Self {
            image,
            memfd,
            chunked,
            state: Mutex::new(state),
            changed: Condvar::new(),
            missing: AtomicUsize::new(missing),
            sealed: AtomicBool::new(sealed),
            failure: Mutex::new(None),
            users: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        })
    }

    /// Make chunk `i` present in the memfd. Concurrent callers wait for the first.
    fn ensure(&self, i: usize) -> io::Result<()> {
        {
            let mut state = lock(&self.state);
            loop {
                match state[i] {
                    PRESENT => return Ok(()),
                    FETCHING => {
                        state = self
                            .changed
                            .wait_timeout(state, Duration::from_millis(500))
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                    _ => {
                        state[i] = FETCHING;
                        break;
                    }
                }
            }
        }
        let result = crate::lazy_disk::read_arriving(&self.chunked, i, &self.image.checkpoint)
            .and_then(|bytes| match bytes {
                Some(bytes) => self
                    .memfd
                    .write_all_at(&bytes, i as u64 * ChunkedFile::chunk_size()),
                None => Ok(()),
            });
        let mut state = lock(&self.state);
        state[i] = if result.is_ok() { PRESENT } else { MISSING };
        drop(state);
        if result.is_ok() && self.missing.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.seal();
        }
        self.changed.notify_all();
        result
    }

    fn seal(&self) {
        if let Err(error) = seal_memfd(&self.memfd, SEAL_RETRY) {
            *lock(&self.failure) = Some(format!("seal the restored RAM: {error}"));
            return;
        }
        self.sealed.store(true, Ordering::Release);
    }

    fn fill_in_background(self: &Arc<Self>) {
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        let next = Arc::new(AtomicUsize::new(0));
        for _ in 0..FILL_THREADS {
            let (base, next) = (self.clone(), next.clone());
            let _ = std::thread::Builder::new()
                .name("lazy-ram-fill".into())
                .spawn(move || {
                    while !base.stop.load(Ordering::Acquire) {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= base.chunked.chunks() {
                            return;
                        }
                        if let Err(error) = base.ensure(i) {
                            // A fault for this chunk retries it; record why the
                            // fill stopped, for WAIT to report.
                            tracing::warn!(checkpoint = %base.image.checkpoint.display(), chunk = i, %error, "lazy RAM fill failed");
                            *lock(&base.failure) = Some(error.to_string());
                            return;
                        }
                    }
                });
        }
    }
}

/// How long a seal keeps retrying while a page of the memfd is briefly held.
const SEAL_RETRY: Duration = Duration::from_secs(10);

/// Seal `memfd` against writes and resizing. The kernel refuses a write seal
/// (EBUSY) while any page is referenced beyond its mappings: a VMM faulting a
/// page in at that instant, a reader in the middle of a pread. That passes in
/// moments, so EBUSY is retried until `patience` runs out; any other error is
/// returned at once.
fn seal_memfd(memfd: &File, patience: Duration) -> io::Result<()> {
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    let deadline = std::time::Instant::now() + patience;
    loop {
        if unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_ADD_SEALS, seals) } >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EBUSY) || std::time::Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn send_line(mut stream: &UnixStream, line: &str) -> io::Result<()> {
    stream.write_all(format!("{line}\n").as_bytes())
}

/// `line` with descriptor `fd` passed beside it (SCM_RIGHTS).
fn send_line_with_fd(stream: &UnixStream, line: &str, fd: RawFd) -> io::Result<()> {
    let data = format!("{line}\n");
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut _,
        iov_len: data.len(),
    };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u8; space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: the control buffer is CMSG_SPACE for one descriptor.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
    }
    loop {
        if unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) } >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// One request line, with a descriptor if one came beside it. Read through
/// recvmsg a byte at a time, so a descriptor is taken with its line and
/// nothing after the line is consumed.
fn recv_line(stream: &UnixStream) -> io::Result<(String, Option<OwnedFd>)> {
    let mut line = Vec::new();
    let mut fd = None;
    loop {
        let mut byte = [0u8; 1];
        let mut control = [0u8; 64];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
        }
        // SAFETY: the kernel filled `control`; walk it as cmsg headers.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let raw = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
                    fd = Some(OwnedFd::from_raw_fd(raw));
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        if byte[0] == b'\n' {
            return String::from_utf8(line)
                .map(|line| (line, fd))
                .map_err(|e| invalid(e.to_string()));
        }
        if line.len() >= 512 {
            return Err(invalid("request too long"));
        }
        line.push(byte[0]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "checkpoint/memory.bin";
    const MIB: usize = 1024 * 1024;

    /// A checkpoint published in `store` as `name`, holding `data` as its RAM.
    fn publish_checkpoint(store: &Path, name: &str, data: &[u8]) -> PathBuf {
        let stored = store.join("published").join(name);
        std::fs::create_dir_all(&stored).unwrap();
        std::fs::create_dir_all(store.join("cache")).unwrap();
        let mut writer =
            crate::checkpoint_store::Writer::new(&store.join("cache"), &stored).unwrap();
        let file = writer
            .ingest(FILE, data.len() as u64, 0o600, &mut &*data)
            .unwrap();
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://test".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        writer.finish(&stored, manifest, vec![file]).unwrap();
        stored
    }

    /// Chunk `i` holds byte `i + 1`, except chunk 2, all zeros (no object).
    fn pattern(chunks: usize) -> Vec<u8> {
        let mut data = vec![0u8; chunks * MIB];
        for (i, chunk) in data.chunks_mut(MIB).enumerate() {
            if i != 2 {
                chunk.fill(i as u8 + 1);
            }
        }
        data
    }

    fn ask(stream: &UnixStream, line: &str) -> String {
        send_line(stream, line).unwrap();
        recv_line(stream).unwrap().0
    }

    fn open(socket: &Path, token: &str) -> (UnixStream, Option<File>, String) {
        let stream = UnixStream::connect(socket).unwrap();
        send_line(&stream, &format!("OPEN {token}")).unwrap();
        let (reply, fd) = recv_line(&stream).unwrap();
        (stream, fd.map(File::from), reply)
    }

    fn inode(file: &File) -> u64 {
        use std::os::unix::fs::MetadataExt;
        file.metadata().unwrap().ino()
    }

    /// A page held by someone else at the instant of sealing makes the kernel
    /// refuse the seal with EBUSY; the broker waits that out instead of failing
    /// the restore for good (which failed this suite on CI 2026-12-06).
    #[test]
    fn a_seal_refused_while_a_page_is_held_succeeds_once_it_is_released() {
        let fd = unsafe {
            libc::memfd_create(
                c"seal-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        let memfd = unsafe { File::from_raw_fd(fd) };
        let page = 4096usize;
        memfd.set_len(page as u64).unwrap();
        memfd.write_all_at(&[7u8; 4096], 0).unwrap();
        // Hold the page: vmsplice a read-only view of it into a pipe.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        assert_ne!(map, libc::MAP_FAILED);
        let mut pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
        let iov = libc::iovec {
            iov_base: map,
            iov_len: page,
        };
        assert_eq!(
            unsafe { libc::vmsplice(pipe[1], &iov, 1, 0) },
            page as isize
        );
        unsafe { libc::munmap(map, page) };
        let held = seal_memfd(&memfd, Duration::ZERO);
        assert_eq!(
            held.map_err(|e| e.raw_os_error()),
            Err(Some(libc::EBUSY)),
            "a held page refuses the seal"
        );
        // Released a moment later, the retrying seal goes through.
        let reader = pipe[0];
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let mut buf = vec![0u8; page];
            unsafe { libc::read(reader, buf.as_mut_ptr().cast(), page) };
            unsafe { libc::close(reader) };
        });
        seal_memfd(&memfd, Duration::from_secs(5)).unwrap();
        release.join().unwrap();
        unsafe { libc::close(pipe[1]) };
        let seals = unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals & libc::F_SEAL_WRITE != 0);
    }

    #[test]
    fn restores_of_one_checkpoint_share_one_memfd_the_broker_fills_and_seals() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        let data = pattern(6);
        let stored = publish_checkpoint(&store, "ck1", &data);
        start(&store).unwrap();
        let socket = socket_path(&store);

        // A token names only a published checkpoint of the store.
        let outside = root.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(register(&outside, FILE).is_err());

        let first = register(&stored, FILE).unwrap();
        let second = register(&stored, FILE).unwrap();
        assert_ne!(first, second);
        let (a, memfd_a, reply) = open(&socket, &first);
        assert_eq!(reply, "OK");
        let memfd_a = memfd_a.unwrap();
        assert_eq!(memfd_a.metadata().unwrap().len(), data.len() as u64);
        let (_b, memfd_b, reply) = open(&socket, &second);
        assert_eq!(reply, "OK");
        assert_eq!(
            inode(&memfd_a),
            inode(&memfd_b.unwrap()),
            "both restores map the host's one copy"
        );

        // A chunk a fault asks for is in the memfd when the broker answers.
        assert_eq!(ask(&a, "ENSURE 4"), "OK");
        let mut chunk = vec![0u8; MIB];
        memfd_a.read_exact_at(&mut chunk, 4 * MIB as u64).unwrap();
        assert_eq!(chunk, data[4 * MIB..5 * MIB]);
        assert!(ask(&a, "ENSURE 99").starts_with("ERR"));

        // The background fill completes it and seals it.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match ask(&a, "WAIT").as_str() {
                "OK" => break,
                "PENDING" if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                other => panic!("WAIT answered {other}"),
            }
        }
        let mut all = vec![0u8; data.len()];
        memfd_a.read_exact_at(&mut all, 0).unwrap();
        assert_eq!(all, data);
        let seals = unsafe { libc::fcntl(memfd_a.as_raw_fd(), libc::F_GET_SEALS) };
        assert!(seals & libc::F_SEAL_WRITE != 0);

        // A token the broker never issued gets nothing.
        let (_c, fd, reply) = open(&socket, "not-a-token");
        assert!(fd.is_none());
        assert!(reply.starts_with("ERR"), "{reply}");

        // A memfd handed back after a restart, already sealed, is taken as
        // complete: nothing is written into it again.
        let image = Image {
            checkpoint: stored.canonicalize().unwrap(),
            file: FILE.into(),
        };
        let adopted = Base::new(image, Some(OwnedFd::from(memfd_a.try_clone().unwrap()))).unwrap();
        assert!(adopted.sealed.load(Ordering::Acquire));
        assert_eq!(adopted.missing.load(Ordering::Acquire), 0);

        // A token past its age is pruned, on disk and in memory, and refused.
        let old = register(&stored, FILE).unwrap();
        let path = store.join(DIR).join(TOKENS).join(&old);
        let day_ago = std::time::SystemTime::now() - TOKEN_MAX_AGE - Duration::from_secs(60);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(day_ago)
            .unwrap();
        BROKER.get().unwrap().prune();
        assert!(!path.exists());
        let (_d, fd, reply) = open(&socket, &old);
        assert!(fd.is_none() && reply.starts_with("ERR"), "{reply}");
        // A fresh token survives the same prune.
        assert!(store.join(DIR).join(TOKENS).join(&first).exists());
    }
}

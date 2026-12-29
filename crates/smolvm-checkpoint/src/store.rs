//! Content-addressed checkpoint directories. Each directory owns hard links to
//! every object it needs; deleting the cache or an older checkpoint cannot
//! invalidate a newer one. Export materializes a standalone pack on demand.

use serde::{Deserialize, Serialize};
use smolvm_pack::format::PackManifest;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;

const CHUNK_SIZE: usize = 1024 * 1024;
const VERSION: u32 = 1;
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024 * 1024;
const INDEX: &str = "checkpoint.json";
/// Directory inside a stored checkpoint holding the indexes of the ancestor
/// generations it retains (see [`Writer::retain_generations`]).
pub const GENERATIONS: &str = "generations";
/// Directory inside a store recording where each checkpoint id was published.
const LINEAGE_DIR: &str = "lineage";
/// Upper bound on ancestor generations one checkpoint retains.
pub const MAX_RETAINED_GENERATIONS: usize = 256;
const CAPTURE_MARKER: &str = ".capture-owner";
const CAPTURE_MAGIC: &[u8] = b"smolvm-checkpoint-capture-v1\n";
const OBJECT_STAGING_PREFIX: &str = ".checkpoint-object-";

/// A file ingested by [`Writer`], ready to include in a checkpoint index.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredFile {
    path: String,
    size: u64,
    mode: u32,
    // None represents zeros, including a page that was nonzero previously.
    chunks: Vec<Option<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u32,
    chunk_size: usize,
    manifest: PackManifest,
    files: Vec<StoredFile>,
}

/// Byte accounting for a capture; reused and zero bytes are logical sizes.
#[derive(Default, Debug)]
pub struct WriteStats {
    /// Compressed bytes stored as new objects.
    pub new_bytes: u64,
    /// Uncompressed bytes represented by new objects.
    pub new_logical_bytes: u64,
    /// Uncompressed bytes reused from verified existing objects.
    pub reused_bytes: u64,
    /// Zero-filled bytes represented without an object.
    pub zero_bytes: u64,
}

impl WriteStats {
    fn add(&mut self, other: &WriteStats) {
        self.new_bytes += other.new_bytes;
        self.new_logical_bytes += other.new_logical_bytes;
        self.reused_bytes += other.reused_bytes;
        self.zero_bytes += other.zero_bytes;
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn safe_relative(path: &str) -> bool {
    // The index uses byte strings as keys. Each name must have just one
    // spelling on disk, even when the host normalizes separators and dots.
    !path.contains(['\\', '\0'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && Path::new(path)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

#[test]
fn checkpoint_hashes_match_existing_sha256_objects() {
    use sha2::{Digest, Sha256};
    let bytes: Vec<_> = (0..CHUNK_SIZE + 1)
        .map(|index| ((index * 73 + index / 127) & 255) as u8)
        .collect();
    for len in [0, 1, 55, 56, 63, 64, 65, 1024, CHUNK_SIZE, CHUNK_SIZE + 1] {
        assert_eq!(
            digest(&bytes[..len]),
            hex::encode(Sha256::digest(&bytes[..len]))
        );
    }
    assert_eq!(
        digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// Make a freshly written object durable enough to publish.
///
/// On macOS `File::sync_all` is `fcntl(F_FULLFSYNC)`: a flush of the whole
/// drive's write cache, not just this file. Measured on APFS it costs ~4.9 ms
/// per call, so a 1.5 GB incremental capture (~6,000 objects) spent ~30 s of
/// its 64 s doing device flushes one object at a time. A plain `fsync` (~0.2 ms)
/// gets the object's data and metadata to the drive, and [`Writer::finish`]
/// issues the one `F_FULLFSYNC` — through the index's `sync_all` — that pushes
/// the drive cache to stable storage for every object written before it. The
/// index is what makes objects reachable, so nothing can reference an object
/// that the final flush did not cover. Other platforms keep `sync_all`, where
/// it is already a per-file operation.
fn sync_object(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

fn decode_object(path: &Path, size: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > (CHUNK_SIZE + 128 * 1024) as u64
    {
        return Err(invalid("checkpoint object type or length mismatch"));
    }
    let mut bytes = Vec::with_capacity(size);
    let mut decoder = zstd::stream::read::Decoder::new(File::open(path)?)?;
    decoder.window_log_max(23)?;
    decoder.take(size as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != size {
        return Err(invalid("checkpoint object checksum mismatch"));
    }
    Ok(bytes)
}

fn read_object(path: &Path, hash: &str, size: usize) -> io::Result<Vec<u8>> {
    let bytes = decode_object(path, size)?;
    if digest(&bytes) != hash {
        return Err(invalid("checkpoint object checksum mismatch"));
    }
    Ok(bytes)
}

/// Capture already computed the object key from `expected`. Exact byte
/// equality verifies the existing object against that same input without
/// hashing it twice. Restore has no trusted input and must use read_object.
fn verify_object_matches(path: &Path, expected: &[u8]) -> io::Result<()> {
    let bytes = decode_object(path, expected.len())?;
    if bytes != expected {
        return Err(invalid("checkpoint object checksum mismatch"));
    }
    Ok(())
}

/// A capture writes into a private staging directory and publishes it only
/// after the RAM stream, CPU/device state and disk snapshots have completed.
pub struct Writer {
    _lock: File,
    cache: std::path::PathBuf,
    objects: std::path::PathBuf,
    pool: Pool,
    /// Running byte accounting for this writer.
    pub stats: WriteStats,
    /// New objects written but not yet durable, published by [`Self::finish`].
    pending: Vec<(std::path::PathBuf, String)>,
}

/// Capture-local object reuse and durability policy. Normal captures verify
/// every cached object; the node's incremental path may defer verification to
/// restore and batch new-object syncs without changing other captures.
#[derive(Clone, Copy, Debug, Default)]
pub struct WriteOptions {
    /// Reuse an existing object by its digest and file type, deferring its
    /// full content verification until restore.
    pub trust_existing_objects: bool,
    /// Sync new objects together before publishing the checkpoint index.
    pub defer_object_sync: bool,
}

impl Writer {
    /// Start a capture in an existing, empty, private staging directory.
    ///
    /// `cache` and `directory` must reside on the same filesystem so objects
    /// can be hard-linked. Keep both inaccessible to untrusted writers. Hold
    /// this writer until capture completes; drop it before calling [`prune`].
    pub fn new(cache: &Path, directory: &Path) -> io::Result<Self> {
        Self::new_with_options(cache, directory, WriteOptions::default())
    }

    /// Open a capture with policy local to this writer and its worker pool.
    pub fn new_with_options(
        cache: &Path,
        directory: &Path,
        options: WriteOptions,
    ) -> io::Result<Self> {
        fs::create_dir_all(cache)?;
        let lock = cache_lock(cache, false)?;
        let mut marker = File::options()
            .write(true)
            .create_new(true)
            .open(directory.join(CAPTURE_MARKER))?;
        marker.write_all(CAPTURE_MAGIC)?;
        marker.sync_all()?;
        let cache = cache.join("objects");
        fs::create_dir_all(&cache)?;
        let objects = directory.join("objects");
        fs::create_dir(&objects)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(&cache)?.dev() != fs::metadata(&objects)?.dev() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "checkpoint output and store must be on the same filesystem",
                ));
            }
        }
        let pool = Pool::start_with_options(&cache, &objects, options)?;
        Ok(Self {
            _lock: lock,
            cache,
            objects,
            pool,
            stats: WriteStats::default(),
            pending: Vec::new(),
        })
    }

    /// Read exactly `size` bytes under a safe relative path, reusing verified
    /// chunks from previous captures. The caller must supply a stable source.
    pub fn ingest(
        &mut self,
        path: &str,
        size: u64,
        mode: u32,
        source: &mut impl Read,
    ) -> io::Result<StoredFile> {
        if !safe_relative(path) || size > MAX_BYTES {
            return Err(invalid("invalid checkpoint file path or size"));
        }
        let mut remaining = size;
        let chunks = self.ingest_chunks(|buffer| {
            if remaining == 0 {
                return Ok(None);
            }
            let count = remaining.min(CHUNK_SIZE as u64) as usize;
            buffer.resize(count, 0);
            source.read_exact(buffer)?;
            remaining -= count as u64;
            Ok(Some(Job::Data))
        })?;
        Ok(StoredFile {
            path: path.into(),
            size,
            mode: mode & 0o777,
            chunks,
        })
    }

    /// Run one file's chunks through the worker pool. `next` fills the buffer
    /// it is handed with the next chunk in file order, or reports a hole, on
    /// this thread — which stays the only reader of the source — while the
    /// workers hash, compress, persist and link chunks concurrently; results
    /// are put back in file order here. At most `window` chunks are in flight,
    /// so the reader cannot run ahead of the workers into unbounded memory.
    /// The first error stops submission, but every chunk already in flight is
    /// still collected so no worker is left writing into an abandoned capture.
    fn ingest_chunks(
        &mut self,
        mut next: impl FnMut(&mut Vec<u8>) -> io::Result<Option<Job>>,
    ) -> io::Result<Vec<Option<String>>> {
        let window = self.pool.window;
        let (done, results) = mpsc::channel::<Done>();
        let mut pending: Vec<Option<Option<String>>> = Vec::new();
        let mut free: Vec<Vec<u8>> = Vec::new();
        let mut in_flight = 0usize;
        let mut failure: Option<io::Error> = None;
        loop {
            while failure.is_none() && in_flight < window {
                let mut buffer = free.pop().unwrap_or_default();
                buffer.clear();
                match next(&mut buffer) {
                    Ok(Some(Job::Hole(count))) => {
                        self.stats.zero_bytes += count as u64;
                        pending.push(Some(None));
                        free.push(buffer);
                    }
                    Ok(Some(job @ (Job::Data | Job::Read(_)))) => {
                        let read = match job {
                            Job::Read(read) => Some(read),
                            _ => None,
                        };
                        let seq = pending.len();
                        pending.push(None);
                        if self.pool.submit(seq, buffer, read, done.clone()).is_err() {
                            failure = Some(io::Error::other("checkpoint worker pool stopped"));
                            break;
                        }
                        in_flight += 1;
                    }
                    Ok(None) => {
                        free.push(buffer);
                        break;
                    }
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                }
            }
            if in_flight == 0 {
                break;
            }
            let Done { seq, bytes, result } = results
                .recv()
                .map_err(|_| io::Error::other("checkpoint worker exited"))?;
            in_flight -= 1;
            free.push(bytes);
            match result {
                Ok((hash, stats, unsynced)) => {
                    self.stats.add(&stats);
                    if let (Some(path), Some(hash)) = (unsynced, hash.as_ref()) {
                        self.pending.push((path, hash.clone()));
                    }
                    pending[seq] = Some(hash);
                }
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                    pending[seq] = Some(None);
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(pending
            .into_iter()
            .map(|slot| slot.expect("every submitted chunk resolved"))
            .collect())
    }

    /// Consume the libkrun stream before accepting its final success response.
    pub fn ingest_memory(
        &mut self,
        source: &mut impl Read,
        max_size: u64,
    ) -> io::Result<StoredFile> {
        let mut header = [0; 16];
        source.read_exact(&mut header)?;
        if &header[..8] != b"SMOLRAM1" {
            return Err(invalid("runtime does not support checkpoint RAM streaming"));
        }
        let size = u64::from_le_bytes(header[8..].try_into().unwrap());
        if size == 0 || size > max_size.min(MAX_BYTES) {
            return Err(invalid(
                "checkpoint RAM stream exceeds configured memory layout",
            ));
        }
        self.ingest("checkpoint/memory.bin", size, 0o600, source)
    }

    /// Ingest the runtime's sparse RAM stream without sending or scanning
    /// whole-hole chunks. The runtime's final success reply is required before
    /// this file can be included in a published checkpoint.
    pub fn ingest_sparse_memory(
        &mut self,
        source: &mut smolvm_pack::checkpoint_stream::CheckpointStream<'_>,
    ) -> io::Result<StoredFile> {
        let size = source.memory_len();
        if size == 0 || size > MAX_BYTES {
            return Err(invalid(
                "checkpoint RAM stream exceeds configured memory layout",
            ));
        }
        let mut remaining = size;
        let chunks = self.ingest_chunks(|buffer| {
            if remaining == 0 {
                return Ok(None);
            }
            let count = remaining.min(CHUNK_SIZE as u64) as usize;
            let job = if source.read_sparse_chunk(buffer, count)? {
                Job::Data
            } else {
                Job::Hole(count)
            };
            remaining -= count as u64;
            Ok(Some(job))
        })?;
        source.finish_sparse()?;
        Ok(StoredFile {
            path: "checkpoint/memory.bin".into(),
            size,
            mode: 0o600,
            chunks,
        })
    }

    /// Ingest a stable directory tree. Symlinks and special files are rejected.
    pub fn ingest_tree(&mut self, root: &Path) -> io::Result<Vec<StoredFile>> {
        self.ingest_tree_known(root, &KnownFiles::default(), &HashMap::new())
    }

    /// [`Self::ingest_tree`], reusing the recorded chunks of any file that is
    /// one of the `known` read-only inodes instead of reading it. A file named
    /// in `heads` (by relative path) is stored with its first chunk replaced
    /// by those bytes: a linked qcow2 layer whose header names a different
    /// backing file in the checkpoint than on the host.
    pub fn ingest_tree_known(
        &mut self,
        root: &Path,
        known: &KnownFiles,
        heads: &HashMap<String, Vec<u8>>,
    ) -> io::Result<Vec<StoredFile>> {
        fn visit(
            writer: &mut Writer,
            root: &Path,
            dir: &Path,
            result: &mut Vec<StoredFile>,
            known: &KnownFiles,
            heads: &HashMap<String, Vec<u8>>,
        ) -> io::Result<()> {
            #[cfg(not(unix))]
            let _ = known;
            let mut entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    visit(writer, root, &entry.path(), result, known, heads)?;
                } else if kind.is_file() {
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        entry.metadata()?.permissions().mode()
                    };
                    #[cfg(not(unix))]
                    let mode = 0o600;
                    let path = entry.path();
                    let relative = path
                        .strip_prefix(root)
                        .map_err(|_| invalid("checkpoint path escaped staging"))?;
                    let relative = relative
                        .to_str()
                        .ok_or_else(|| invalid("non-UTF8 checkpoint asset"))?;
                    let head = heads.get(relative).map(Vec::as_slice);
                    #[cfg(unix)]
                    if head.is_none() {
                        if let Some(file) = writer.reuse_known(relative, &path, known)? {
                            result.push(file);
                            continue;
                        }
                    }
                    result.push(writer.ingest_file_with_head(
                        relative,
                        mode,
                        &mut File::open(&path)?,
                        head,
                    )?);
                } else {
                    return Err(invalid("checkpoint staging contains a non-regular asset"));
                }
            }
            Ok(())
        }
        let mut files = Vec::new();
        visit(self, root, root, &mut files, known, heads)?;
        Ok(files)
    }

    /// Link the objects of a known, unmodifiable inode instead of reading it.
    #[cfg(unix)]
    fn reuse_known(
        &mut self,
        relative: &str,
        path: &Path,
        known: &KnownFiles,
    ) -> io::Result<Option<StoredFile>> {
        use std::os::unix::fs::MetadataExt;
        if known.is_empty() {
            return Ok(None);
        }
        let metadata = fs::metadata(path)?;
        if metadata.mode() & 0o222 != 0 {
            return Ok(None);
        }
        let Some((mode, chunks)) =
            known
                .files
                .get(&(metadata.dev(), metadata.ino(), metadata.len()))
        else {
            return Ok(None);
        };
        for hash in chunks.iter().flatten() {
            let cached = self.cache.join(hash);
            if !cached.is_file() {
                return Ok(None);
            }
        }
        for (index, hash) in chunks.iter().enumerate() {
            let count = (metadata.len() - index as u64 * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64);
            let Some(hash) = hash else {
                self.stats.zero_bytes += count;
                continue;
            };
            match fs::hard_link(self.cache.join(hash), self.objects.join(hash)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            self.stats.reused_bytes += count;
        }
        Ok(Some(StoredFile {
            path: relative.into(),
            size: metadata.len(),
            mode: *mode,
            chunks: chunks.clone(),
        }))
    }

    /// Ingest a stable file under a safe relative path, skipping its holes
    /// without reading them (a sparse RAM image or disk).
    pub fn ingest_sparse_file(
        &mut self,
        path: &str,
        mode: u32,
        source: &mut File,
    ) -> io::Result<StoredFile> {
        self.ingest_file(path, mode, source)
    }

    // Disk images and templates may be tens of GiB logically but mostly holes.
    // Preserve those holes without reading and scanning their logical zeros.
    fn ingest_file(&mut self, path: &str, mode: u32, source: &mut File) -> io::Result<StoredFile> {
        self.ingest_file_with_head(path, mode, source, None)
    }

    fn ingest_file_with_head(
        &mut self,
        path: &str,
        mode: u32,
        source: &mut File,
        head: Option<&[u8]>,
    ) -> io::Result<StoredFile> {
        let size = source.metadata()?.len();
        if !safe_relative(path) || size > MAX_BYTES {
            return Err(invalid("invalid checkpoint asset"));
        }
        if head.is_some_and(|head| head.len() as u64 != size.min(CHUNK_SIZE as u64)) {
            return Err(invalid("replacement head does not cover the first chunk"));
        }
        let mut offset = 0;
        #[cfg(unix)]
        let mut seek_sparse = true;
        // Workers read their own chunks: positional reads share no cursor.
        #[cfg(unix)]
        let shared = Arc::new(source.try_clone()?);
        let chunks = self.ingest_chunks(|buffer| {
            if offset >= size {
                return Ok(None);
            }
            let count = (size - offset).min(CHUNK_SIZE as u64);
            #[cfg(unix)]
            let hole = if seek_sparse {
                use std::os::fd::AsRawFd;
                let data = unsafe {
                    libc::lseek(source.as_raw_fd(), offset as libc::off_t, libc::SEEK_DATA)
                };
                if data >= 0 {
                    data as u64 >= offset + count
                } else {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(libc::ENXIO) => true,
                        Some(libc::EINVAL) | Some(libc::ENOTSUP) => {
                            seek_sparse = false;
                            false
                        }
                        _ => return Err(error),
                    }
                }
            } else {
                false
            };
            #[cfg(not(unix))]
            let hole = false;
            let job = if let Some(head) = head.filter(|_| offset == 0) {
                buffer.clear();
                buffer.extend_from_slice(head);
                Job::Data
            } else if hole {
                Job::Hole(count as usize)
            } else {
                #[cfg(unix)]
                let job = Job::Read(ChunkRead {
                    file: Arc::clone(&shared),
                    offset,
                    len: count as usize,
                });
                #[cfg(not(unix))]
                let job = {
                    buffer.resize(count as usize, 0);
                    source.seek(SeekFrom::Start(offset))?;
                    source.read_exact(buffer)?;
                    Job::Data
                };
                job
            };
            offset += count;
            Ok(Some(job))
        })?;
        Ok(StoredFile {
            path: path.into(),
            size,
            mode: mode & 0o777,
            chunks,
        })
    }

    /// Write and sync the index in the same directory passed to [`Self::new`].
    ///
    /// Call once, only after every source operation has succeeded. Use
    /// [`publish`] afterwards to atomically expose the completed checkpoint.
    /// Failed staging directories belong to the caller and must be removed.
    pub fn finish(
        &mut self,
        directory: &Path,
        manifest: PackManifest,
        files: Vec<StoredFile>,
    ) -> io::Result<WriteStats> {
        let stats = self.write_index(directory, manifest, files)?;
        self.sync(directory)?;
        Ok(stats)
    }

    /// The first half of [`finish`](Self::finish): the checkpoint in
    /// `directory` is whole for readers on this host, but a crash may still
    /// tear it. [`sync`](Self::sync) it before publishing it.
    pub fn write_index(
        &mut self,
        directory: &Path,
        manifest: PackManifest,
        files: Vec<StoredFile>,
    ) -> io::Result<WriteStats> {
        let index = Index {
            version: VERSION,
            chunk_size: CHUNK_SIZE,
            manifest,
            files,
        };
        validate_index(&index)?;
        // Every chunk is stored by now, so the workers are done.
        self.pool.shutdown();
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(directory.join(INDEX))?;
        file.write_all(&serde_json::to_vec(&index)?)?;
        Ok(std::mem::take(&mut self.stats))
    }

    /// Make the checkpoint [`write_index`](Self::write_index) completed in
    /// `directory` durable, and its new objects available to later captures.
    pub fn sync(&mut self, directory: &Path) -> io::Result<()> {
        // Each new object is made durable in parallel from the same budget,
        // which this capture's idle workers would otherwise hold, leaving tens
        // of thousands of fsyncs to run one at a time.
        self.publish_pending()?;
        File::open(directory.join(INDEX))?.sync_all()?;
        File::open(&self.objects)?.sync_all()?;
        File::open(&self.cache)?.sync_all()?;
        File::open(directory)?.sync_all()
    }
}

impl Writer {
    /// Make every object this capture wrote with deferred durability durable
    /// (all at once, so their journal commits are shared), then publish each
    /// into the store's cache under its digest. An object is reachable by
    /// name only once its bytes are on disk.
    fn publish_pending(&mut self) -> io::Result<()> {
        let pending = std::mem::take(&mut self.pending);
        if pending.is_empty() {
            return Ok(());
        }
        let cache = self.cache.clone();
        for_each_parallel(worker_threads(), pending.into_iter(), |(path, hash)| {
            File::open(&path)?.sync_all()?;
            match fs::hard_link(&path, cache.join(&hash)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            fs::remove_file(&path)
        })?;
        File::open(&self.cache)?.sync_all()
    }

    /// Retain `parent`'s generation, and every generation `parent` retains, in
    /// the checkpoint being written at `directory`: their indexes are copied
    /// under [`GENERATIONS`] and every object they reference is hard-linked
    /// into this checkpoint's `objects`, so any of them can be restored from
    /// this directory alone. Shared chunks cost nothing beyond the link — the
    /// history is stored as differences. Returns how many generations were
    /// retained; `limit` bounds the depth (newest first).
    pub fn retain_generations(
        &mut self,
        directory: &Path,
        parent: &Path,
        limit: usize,
    ) -> io::Result<usize> {
        self.retain_generations_from(directory, parent, None, limit)
    }

    /// [`retain_generations`](Self::retain_generations) starting at generation
    /// `start` within `source`'s history rather than at `source` itself — used
    /// when the parent's own directory is gone but another checkpoint in the
    /// store still retains it.
    pub fn retain_generations_from(
        &mut self,
        directory: &Path,
        source: &Path,
        start: Option<&str>,
        limit: usize,
    ) -> io::Result<usize> {
        let limit = limit.min(MAX_RETAINED_GENERATIONS);
        if limit == 0 {
            return Ok(0);
        }
        let mut sources: Vec<(String, std::path::PathBuf)> = Vec::new();
        let mut started = start.is_none();
        for generation in lineage_of(source)? {
            if !started {
                started = start == Some(generation.id.as_str());
                if !started {
                    continue;
                }
            }
            let path = if generation.retained {
                source.join(GENERATIONS).join(&generation.id).join(INDEX)
            } else {
                source.join(INDEX)
            };
            sources.push((generation.id, path));
        }
        if !started {
            return Err(invalid("start generation is not in the source's history"));
        }
        sources.truncate(limit);
        let parent_objects = source.join("objects");
        let generations = directory.join(GENERATIONS);
        let mut retained = 0;
        for (id, index_path) in sources {
            let index = read_index_from(&index_path)?;
            for hash in index.files.iter().flat_map(|f| f.chunks.iter().flatten()) {
                let destination = self.objects.join(hash);
                if destination.exists() {
                    continue;
                }
                let source = parent_objects.join(hash);
                let source = if source.is_file() {
                    source
                } else {
                    self.cache.join(hash)
                };
                match fs::hard_link(&source, &destination) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            let target = generations.join(&id);
            fs::create_dir_all(&target)?;
            fs::copy(&index_path, target.join(INDEX))?;
            // A retained index is as durable as the checkpoint's own: flush
            // the copy and the directory entry that names it.
            File::open(target.join(INDEX))?.sync_all()?;
            File::open(&target)?.sync_all()?;
            retained += 1;
        }
        if retained > 0 {
            File::open(&generations)?.sync_all()?;
            File::open(&self.objects)?.sync_all()?;
        }
        Ok(retained)
    }
}

/// One generation reachable from a stored checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    /// Checkpoint id of this generation.
    pub id: String,
    /// Id of the generation it continues from, when known.
    pub parent: Option<String>,
    /// Machine the generation was captured from.
    pub machine: String,
    /// When it was published (RFC 3339).
    pub created_at: String,
    /// Bytes of actual data the generation describes (holes and zero chunks
    /// excluded), the figure a restore has to materialize.
    pub data_bytes: u64,
    /// `false` for the checkpoint's own generation, `true` for a retained ancestor.
    pub retained: bool,
}

fn generation_of(index: &Index, retained: bool) -> Option<Generation> {
    let lineage = index.manifest.checkpoint.as_ref()?.lineage.as_ref()?;
    Some(Generation {
        id: lineage.id.clone(),
        parent: lineage.parent.clone(),
        machine: lineage.machine.clone(),
        created_at: lineage.created_at.clone(),
        data_bytes: index.files.iter().map(data_size).sum(),
        retained,
    })
}

/// The checkpoint's own generation followed by the ancestors it retains,
/// newest first along the parent chain. A checkpoint written before lineage
/// was recorded yields an empty list.
pub fn lineage_of(directory: &Path) -> io::Result<Vec<Generation>> {
    let Some(own) = generation_of(&read_index(directory)?, false) else {
        return Ok(Vec::new());
    };
    let mut retained: HashMap<String, Generation> = HashMap::new();
    let generations = directory.join(GENERATIONS);
    if generations.is_dir() {
        for entry in fs::read_dir(&generations)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid_generation_id(&id) || !entry.file_type()?.is_dir() {
                continue;
            }
            if let Some(generation) =
                generation_of(&read_index_from(&entry.path().join(INDEX))?, true)
            {
                if generation.id == id {
                    retained.insert(id, generation);
                }
            }
        }
    }
    let mut chain = vec![own];
    while let Some(parent) = chain.last().and_then(|g| g.parent.clone()) {
        match retained.remove(&parent) {
            Some(generation) => chain.push(generation),
            None => break,
        }
    }
    // Generations kept from an older lineage that this chain no longer links
    // to are still restorable; list them after the chain.
    let mut leftovers: Vec<Generation> = retained.into_values().collect();
    leftovers.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    chain.extend(leftovers);
    Ok(chain)
}

/// Resolve a user-supplied generation reference against `directory`: `~N`
/// (N generations back along the chain; `~0` is the checkpoint itself), a
/// full id, or an unambiguous id prefix of at least eight characters. Returns
/// `None` for the checkpoint's own generation and `Some(id)` for a retained
/// ancestor.
pub fn resolve_generation(directory: &Path, at: &str) -> io::Result<Option<String>> {
    resolve_in(&lineage_of(directory)?, at)
}

/// [`resolve_generation`] against an already-listed history (a directory's
/// [`lineage_of`], or a file's manifest history via [`generations_from_history`]).
pub fn resolve_in(lineage: &[Generation], at: &str) -> io::Result<Option<String>> {
    let at = at.trim();
    let generation = if let Some(depth) = at.strip_prefix('~') {
        let depth: usize = depth
            .parse()
            .map_err(|_| invalid("generation must be ~N, an id, or an id prefix"))?;
        lineage.get(depth).ok_or_else(|| {
            invalid(format!(
                "this checkpoint keeps {} earlier generation(s); ~{depth} is out of range",
                lineage.len().saturating_sub(1)
            ))
        })?
    } else {
        // zsh expands an unquoted `~2` into a directory-stack path before we
        // ever see it, which would otherwise read as a malformed id.
        if at.contains('/') {
            return Err(invalid(format!(
                "generation {at} looks like a path: the shell expanded ~N, quote it as --at '~N'"
            )));
        }
        if at.len() < 8 || !at.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid(
                "generation must be ~N, an id, or an id prefix of 8+ hex characters",
            ));
        }
        let at = at.to_ascii_lowercase();
        let mut matches = lineage.iter().filter(|g| g.id.starts_with(&at));
        let first = matches
            .next()
            .ok_or_else(|| invalid(format!("no generation matches {at}")))?;
        if matches.next().is_some() {
            return Err(invalid(format!("generation prefix {at} is ambiguous")));
        }
        first
    };
    Ok(generation.retained.then(|| generation.id.clone()))
}

/// The history a `Chunked` checkpoint file advertises in its manifest, in the
/// same shape as [`lineage_of`]: the file's own generation first.
pub fn generations_from_history(
    history: &[smolvm_pack::format::CheckpointGeneration],
) -> Vec<Generation> {
    history
        .iter()
        .enumerate()
        .map(|(index, generation)| Generation {
            id: generation.lineage.id.clone(),
            parent: generation.lineage.parent.clone(),
            machine: generation.lineage.machine.clone(),
            created_at: generation.lineage.created_at.clone(),
            data_bytes: generation.data_bytes,
            retained: index > 0,
        })
        .collect()
}

/// An export forwards objects unopened and the packer follows links, so a
/// store entry that is not a regular file is refused here the way
/// [`decode_object`] refuses it on read.
fn require_object_file(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("checkpoint object is not a regular file"));
    }
    Ok(())
}

/// Export `directory` as ONE file that carries its history: the checkpoint's
/// index, the indexes of up to `limit` retained generations, and every object
/// any of them references, packed as a `Chunked` checkpoint. Restoring such a
/// file unpacks it into a directory checkpoint, so `--at` works on it exactly
/// as on the directory. `decorate` lets the caller stamp the outer manifest
/// (format version); the per-generation manifests inside are untouched.
///
/// Returns the file size and how many earlier generations it carries. With no
/// retained generations (or `limit == 0`) this is a plain [`export`].
pub fn export_with_history(
    directory: &Path,
    limit: usize,
    output: &Path,
    decorate: impl FnOnce(&mut PackManifest),
) -> io::Result<(u64, usize)> {
    let lineage = lineage_of(directory)?;
    let retained: Vec<&Generation> = lineage.iter().skip(1).take(limit).collect();
    if retained.is_empty() {
        return export(directory, output).map(|bytes| (bytes, 0));
    }
    if output.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "checkpoint output exists",
        ));
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".checkpoint-export-")
        .tempdir_in(parent)?;
    let staging = temporary.path().join("staging");
    fs::create_dir_all(staging.join("objects"))?;
    let own = read_index(directory)?;
    fs::copy(directory.join(INDEX), staging.join(INDEX))?;
    let objects = directory.join("objects");
    let mut hashes: HashSet<String> = HashSet::new();
    // One index in memory at a time, its objects staged before the next is
    // read: an index may be 256 MiB and may name objects that are not here,
    // and the first of those ends the export.
    let mut stage = |index: &Index| -> io::Result<()> {
        for hash in own_objects(index) {
            if hashes.contains(hash) {
                continue;
            }
            let source = objects.join(hash);
            require_object_file(&source)?;
            let target = staging.join("objects").join(hash);
            if fs::hard_link(&source, &target).is_err() {
                fs::copy(&source, &target)?;
            }
            hashes.insert(hash.to_string());
        }
        Ok(())
    };
    stage(&own)?;
    for generation in &retained {
        let source = directory.join(GENERATIONS).join(&generation.id);
        let target = staging.join(GENERATIONS).join(&generation.id);
        fs::create_dir_all(&target)?;
        fs::copy(source.join(INDEX), target.join(INDEX))?;
        stage(&read_index_from(&source.join(INDEX))?)?;
    }
    let mut manifest = own.manifest;
    {
        let checkpoint = manifest
            .checkpoint
            .as_mut()
            .ok_or_else(|| invalid("stored checkpoint has no live-state manifest"))?;
        checkpoint.payload = smolvm_pack::format::CheckpointLayout::Chunked;
        checkpoint.history = lineage
            .iter()
            .take(retained.len() + 1)
            .map(|generation| smolvm_pack::format::CheckpointGeneration {
                lineage: smolvm_pack::format::CheckpointLineage {
                    id: generation.id.clone(),
                    parent: generation.parent.clone(),
                    machine: generation.machine.clone(),
                    created_at: generation.created_at.clone(),
                },
                data_bytes: generation.data_bytes,
            })
            .collect();
    }
    decorate(&mut manifest);
    let collector =
        smolvm_pack::assets::AssetCollector::new(staging).map_err(|e| invalid(e.to_string()))?;
    let artifact = temporary.path().join("export.smolcheckpoint");
    let info = smolvm_pack::packer::Packer::new(manifest)
        .with_asset_collector(collector)
        .pack_artifact(&artifact)
        .map_err(|e| invalid(e.to_string()))?;
    File::open(&artifact)?.sync_all()?;
    publish(&artifact, output)?;
    Ok((info.total_size, retained.len()))
}

/// Where a checkpoint id was published within a store, so a later capture of
/// the same machine can find its parent and retain it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineageRecord {
    /// Checkpoint id.
    pub id: String,
    /// Id of the checkpoint it continues from, when the source had one.
    #[serde(default)]
    pub parent: Option<String>,
    /// Machine it was captured from.
    pub machine: String,
    /// When it was published (RFC 3339).
    pub created_at: String,
    /// Published checkpoint directory (absolute).
    pub path: String,
}

/// Record a published checkpoint in the store's lineage index.
pub fn record_lineage(store: &Path, record: &LineageRecord) -> io::Result<()> {
    write_lineage(store, record, true).map(|_| ())
}

/// [`record_lineage`] unless the store has a record of this checkpoint
/// already. Returns whether it was recorded.
pub fn record_new_lineage(store: &Path, record: &LineageRecord) -> io::Result<bool> {
    write_lineage(store, record, false)
}

fn write_lineage(store: &Path, record: &LineageRecord, replace: bool) -> io::Result<bool> {
    if !valid_generation_id(&record.id) {
        return Err(invalid("invalid checkpoint generation id"));
    }
    let dir = store.join(LINEAGE_DIR);
    fs::create_dir_all(&dir)?;
    let final_path = dir.join(format!("{}.json", record.id));
    // Overlapping imports of one base may publish the same id. Each needs
    // its own inode so another writer cannot rename a file still being written.
    let mut temp = tempfile::Builder::new()
        .prefix(".lineage-")
        .tempfile_in(&dir)?;
    temp.write_all(&serde_json::to_vec(record)?)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(&final_path).map_err(|error| error.error)?;
    } else if let Err(error) = temp.persist_noclobber(&final_path) {
        return match error.error.kind() {
            io::ErrorKind::AlreadyExists => Ok(false),
            _ => Err(error.error),
        };
    }
    File::open(&dir)?.sync_all()?;
    Ok(true)
}

/// A checkpoint directory in `store` from which generation `id` can still be
/// retained: the checkpoint itself if its directory exists, else the newest
/// checkpoint that retains it. Returns the directory and whether `id` is that
/// directory's own generation.
pub fn find_generation_source(
    store: &Path,
    id: &str,
) -> io::Result<Option<(std::path::PathBuf, bool)>> {
    if let Some(record) = find_lineage(store, id)? {
        let path = std::path::PathBuf::from(&record.path);
        if path.join(INDEX).is_file() {
            return Ok(Some((path, true)));
        }
    }
    let mut records = list_lineage(store)?;
    records.reverse();
    for record in records {
        let path = std::path::PathBuf::from(&record.path);
        if path.join(GENERATIONS).join(id).join(INDEX).is_file() {
            return Ok(Some((path, false)));
        }
    }
    Ok(None)
}

/// Remove checkpoint `id` from the store's lineage index, so no later capture
/// or restore finds it. Returns whether a record was removed.
pub fn remove_lineage(store: &Path, id: &str) -> io::Result<bool> {
    if !valid_generation_id(id) {
        return Ok(false);
    }
    let dir = store.join(LINEAGE_DIR);
    match fs::remove_file(dir.join(format!("{id}.json"))) {
        Ok(()) => {
            File::open(&dir)?.sync_all()?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Look up where a checkpoint id was published in `store`.
pub fn find_lineage(store: &Path, id: &str) -> io::Result<Option<LineageRecord>> {
    if !valid_generation_id(id) {
        return Ok(None);
    }
    let path = store.join(LINEAGE_DIR).join(format!("{id}.json"));
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Every checkpoint ever published into `store`, oldest first. Records whose
/// directory has since been deleted are included; callers check `path`.
pub fn list_lineage(store: &Path) -> io::Result<Vec<LineageRecord>> {
    let dir = store.join(LINEAGE_DIR);
    let mut records = Vec::new();
    if !dir.is_dir() {
        return Ok(records);
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") || name.starts_with('.') {
            continue;
        }
        if let Ok(record) = serde_json::from_slice::<LineageRecord>(&fs::read(entry.path())?) {
            records.push(record);
        }
    }
    records.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(records)
}

/// Bytes of a stored file backed by objects: every non-hole chunk, with the
/// final chunk counted at its real length.
fn data_size(file: &StoredFile) -> u64 {
    let chunks = file.chunks.len();
    file.chunks
        .iter()
        .enumerate()
        .filter(|(_, hash)| hash.is_some())
        .map(|(index, _)| {
            if index + 1 == chunks {
                file.size - index as u64 * CHUNK_SIZE as u64
            } else {
                CHUNK_SIZE as u64
            }
        })
        .sum()
}

/// One chunk of a file, as produced by the reading thread.
enum Job {
    /// A filesystem hole of this many bytes: recorded, never read or stored.
    Hole(usize),
    /// The reader filled the buffer it was handed with this chunk's bytes.
    Data,
    /// A worker reads this chunk itself, into the buffer it is handed. Only
    /// unix files are read this way; elsewhere the reader keeps doing it.
    #[cfg_attr(not(unix), allow(dead_code))]
    Read(ChunkRead),
}

/// A chunk a worker reads with a positional read instead of the reader thread.
/// A sequential reader is bound by the latency of one read at a time: on a
/// network disk with 128 KiB readahead that held a capture to about 330 MB/s
/// on a disk that serves 2.3 GB/s to eight readers at once.
struct ChunkRead {
    file: Arc<File>,
    offset: u64,
    len: usize,
}

fn read_chunk(read: &ChunkRead, buffer: &mut Vec<u8>) -> io::Result<()> {
    buffer.resize(read.len, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        read.file.read_exact_at(buffer, read.offset)
    }
    #[cfg(not(unix))]
    {
        let mut file = &*read.file;
        file.seek(SeekFrom::Start(read.offset))?;
        file.read_exact(buffer)
    }
}

struct Done {
    seq: usize,
    /// The chunk buffer, handed back so the reader can refill it instead of
    /// allocating a fresh megabyte per chunk.
    bytes: Vec<u8>,
    /// `None` when the chunk was all zero bytes.
    result: io::Result<ChunkResult>,
}

type Submission = (usize, Vec<u8>, Option<ChunkRead>, mpsc::Sender<Done>);

/// A stored chunk's object hash (`None` for zeros), its accounting, and, when
/// object durability is deferred, the not yet published object file.
type ChunkResult = (Option<String>, WriteStats, Option<std::path::PathBuf>);

/// Worker threads that turn chunk bytes into store objects. Hashing and
/// compressing are most of a capture's cost and every chunk is independent of
/// every other, so they run across the machine's cores while a single reader
/// thread stays on the (serial) source. `SMOLVM_CHECKPOINT_THREADS` overrides
/// the worker count; `1` reproduces the serial behaviour.
struct Pool {
    jobs: Option<mpsc::SyncSender<Submission>>,
    workers: Vec<thread::JoinHandle<()>>,
    /// Chunks in flight per file: enough to keep every worker busy while the
    /// reader refills, small enough that buffers stay at a few dozen MiB.
    window: usize,
    inline_paths: (std::path::PathBuf, std::path::PathBuf),
    options: WriteOptions,
    // Released only after its workers are joined, by Drop or `shutdown`.
    permit: Option<WorkerPermit>,
}

impl Pool {
    fn start_with_options(cache: &Path, objects: &Path, options: WriteOptions) -> io::Result<Self> {
        Self::start_with_budget_options(cache, objects, process_worker_budget(), options)
    }

    #[cfg(test)]
    fn start_with_budget(
        cache: &Path,
        objects: &Path,
        budget: Arc<WorkerBudget>,
    ) -> io::Result<Self> {
        Self::start_with_budget_options(cache, objects, budget, WriteOptions::default())
    }

    fn start_with_budget_options(
        cache: &Path,
        objects: &Path,
        budget: Arc<WorkerBudget>,
        options: WriteOptions,
    ) -> io::Result<Self> {
        Self::start_with_spawner_options(cache, objects, budget, worker_threads(), options, |job| {
            thread::Builder::new()
                .name("checkpoint-store".into())
                .spawn(job)
        })
    }

    #[cfg(test)]
    fn start_with_spawner(
        cache: &Path,
        objects: &Path,
        budget: Arc<WorkerBudget>,
        requested: usize,
        spawn: impl FnMut(Box<dyn FnOnce() + Send>) -> io::Result<thread::JoinHandle<()>>,
    ) -> io::Result<Self> {
        Self::start_with_spawner_options(
            cache,
            objects,
            budget,
            requested,
            WriteOptions::default(),
            spawn,
        )
    }

    fn start_with_spawner_options(
        cache: &Path,
        objects: &Path,
        budget: Arc<WorkerBudget>,
        requested: usize,
        options: WriteOptions,
        mut spawn: impl FnMut(Box<dyn FnOnce() + Send>) -> io::Result<thread::JoinHandle<()>>,
    ) -> io::Result<Self> {
        let permit = budget.acquire(requested);
        let threads = permit.count;
        let window = (threads * 2).max(1);
        let (jobs, receiver) = mpsc::sync_channel::<Submission>(window);
        let receiver = Arc::new(Mutex::new(receiver));
        let mut workers = Vec::new();
        for _ in 0..threads {
            let receiver = Arc::clone(&receiver);
            let cache = cache.to_path_buf();
            let objects = objects.to_path_buf();
            let worker = spawn(Box::new(move || loop {
                let next = receiver.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok((seq, mut bytes, read, done)) = next else {
                    break;
                };
                let result = worker_result(|| {
                    if let Some(read) = &read {
                        read_chunk(read, &mut bytes)?;
                    }
                    store_chunk(&cache, &objects, &bytes, options)
                });
                // The submitter may already have abandoned this file; its
                // receiver being gone is not an error here.
                let _ = done.send(Done { seq, bytes, result });
            }));
            match worker {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    drop(jobs);
                    for worker in workers {
                        let _ = worker.join();
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            jobs: (threads != 0).then_some(jobs),
            workers,
            window,
            inline_paths: (cache.to_path_buf(), objects.to_path_buf()),
            options,
            permit: Some(permit),
        })
    }

    fn submit(
        &self,
        seq: usize,
        mut bytes: Vec<u8>,
        read: Option<ChunkRead>,
        done: mpsc::Sender<Done>,
    ) -> Result<(), ()> {
        if self.workers.is_empty() {
            let result = worker_result(|| {
                if let Some(read) = &read {
                    read_chunk(read, &mut bytes)?;
                }
                store_chunk(
                    &self.inline_paths.0,
                    &self.inline_paths.1,
                    &bytes,
                    self.options,
                )
            });
            return done.send(Done { seq, bytes, result }).map_err(|_| ());
        }
        self.jobs
            .as_ref()
            .expect("pool sender lives until drop")
            .send((seq, bytes, read, done))
            .map_err(|_| ())
    }
}

// Capture and restore share this budget. A permit is held for a whole capture,
// a minute or more, so an operation gets what is free when it starts, and a
// fair share on top when that is too little. The share has no ceiling: an
// operation left without workers hashes and compresses tens of GiB on its
// caller thread, over a minute of work that takes seconds with a few.
struct WorkerBudget {
    limit: usize,
    used: AtomicUsize,
}

/// The most workers an operation is given while none are free.
const FAIR_SHARE: usize = 8;

impl WorkerBudget {
    fn acquire(self: &Arc<Self>, requested: usize) -> WorkerPermit {
        let previous = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used + self.grant(requested, used))
            })
            .expect("worker reservation always supplies a value");
        WorkerPermit {
            count: self.grant(requested, previous),
            budget: Arc::clone(self),
        }
    }

    /// Workers granted to a request for `requested` while `used` are taken:
    /// everything free, but no less than a quarter of the limit, up to
    /// [`FAIR_SHARE`].
    fn grant(&self, requested: usize, used: usize) -> usize {
        let free = self.limit.saturating_sub(used);
        requested.min(free.max((self.limit / 4).clamp(1, FAIR_SHARE)))
    }
}

struct WorkerPermit {
    count: usize,
    budget: Arc<WorkerBudget>,
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.count, Ordering::AcqRel);
    }
}

fn process_worker_budget() -> Arc<WorkerBudget> {
    static BUDGET: OnceLock<Arc<WorkerBudget>> = OnceLock::new();
    Arc::clone(BUDGET.get_or_init(|| {
        Arc::new(WorkerBudget {
            limit: host_threads(),
            used: AtomicUsize::new(0),
        })
    }))
}

fn worker_result<T>(work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
        .unwrap_or_else(|_| Err(io::Error::other("checkpoint worker panicked")))
}

/// Threads all operations together may use while each gets what it asks for:
/// one per core, or what `SMOLVM_CHECKPOINT_THREADS` says (`1` reproduces the
/// serial behaviour).
fn host_threads() -> usize {
    std::env::var("SMOLVM_CHECKPOINT_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|count| *count > 0)
        .unwrap_or_else(|| {
            thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(4)
        })
}

/// Worker threads one operation asks for.
fn worker_threads() -> usize {
    host_threads().min(32)
}

/// Run `work` over `jobs` on up to `threads` scoped threads. The first error
/// stops new work from starting; jobs already running finish, and the error
/// is returned once every thread has stopped.
fn for_each_parallel<J: Send>(
    threads: usize,
    jobs: impl Iterator<Item = J>,
    work: impl Fn(J) -> io::Result<()> + Sync,
) -> io::Result<()> {
    for_each_with_budget(threads, jobs, work, process_worker_budget())
}

fn for_each_with_budget<J: Send>(
    requested: usize,
    jobs: impl Iterator<Item = J>,
    work: impl Fn(J) -> io::Result<()> + Sync,
    budget: Arc<WorkerBudget>,
) -> io::Result<()> {
    let permit = budget.acquire(requested);
    let threads = permit.count;
    let failure: Mutex<Option<io::Error>> = Mutex::new(None);
    let failed = || failure.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    let (sender, receiver) = mpsc::sync_channel::<J>(threads * 2);
    let receiver = Mutex::new(receiver);
    thread::scope(|scope| {
        for _ in 0..threads {
            let spawned = thread::Builder::new()
                .name("checkpoint-restore".into())
                .spawn_scoped(scope, || loop {
                    let job = receiver.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(job) = job else { break };
                    if failed() {
                        continue;
                    }
                    if let Err(error) = worker_result(|| work(job)) {
                        failure
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get_or_insert(error);
                    }
                });
            if let Err(error) = spawned {
                failure
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert(error);
                break;
            }
        }
        for job in jobs {
            if failed() || sender.send(job).is_err() {
                break;
            }
        }
        // Closing the channel is what lets idle workers exit before the
        // scope joins them.
        drop(sender);
    });
    match failure.into_inner().unwrap_or_else(|e| e.into_inner()) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Write `bytes` at `offset` without moving a shared cursor, so workers can
/// fill one file concurrently.
fn write_at(file: &File, offset: u64, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(bytes, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0;
        while written < bytes.len() {
            let count = file.seek_write(&bytes[written..], offset + written as u64)?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "checkpoint asset write returned zero bytes",
                ));
            }
            written += count;
        }
        Ok(())
    }
}

impl Pool {
    /// Join the workers and return their share of the budget. Later chunks
    /// are stored on the caller's thread.
    fn shutdown(&mut self) {
        self.jobs.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        self.window = 1;
        self.permit.take();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Store one chunk: all-zero chunks are only counted; otherwise hash it, reuse
/// the cached object when it holds these exact bytes, else compress and
/// publish it, then hard-link it into this checkpoint. Two workers (or two
/// concurrent captures) storing the same content race on `persist_noclobber`;
/// the loser verifies and keeps the winner's object.
fn store_chunk(
    cache: &Path,
    objects: &Path,
    bytes: &[u8],
    options: WriteOptions,
) -> io::Result<ChunkResult> {
    let mut stats = WriteStats::default();
    let count = bytes.len() as u64;
    if smolvm_pack::is_zero_filled(bytes) {
        stats.zero_bytes += count;
        return Ok((None, stats, None));
    }
    let hash = digest(bytes);
    let cached = cache.join(&hash);
    let existing = if options.trust_existing_objects {
        match fs::symlink_metadata(&cached) {
            Ok(metadata) if metadata.is_file() && metadata.len() > 0 => Ok(()),
            Ok(_) => Err(invalid("checkpoint object type or length mismatch")),
            Err(error) => Err(error),
        }
    } else {
        verify_object_matches(&cached, bytes)
    };
    match existing {
        Ok(_) => stats.reused_bytes += count,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut temp = tempfile::Builder::new()
                .prefix(OBJECT_STAGING_PREFIX)
                .tempfile_in(cache)?;
            let compressed = zstd::bulk::compress(bytes, 3)?;
            temp.write_all(&compressed)?;
            if options.defer_object_sync {
                let (_, path) = temp.keep().map_err(|error| error.error)?;
                let linked = objects.join(&hash);
                match fs::hard_link(&path, &linked) {
                    Ok(()) => {
                        stats.new_bytes += compressed.len() as u64;
                        stats.new_logical_bytes += count;
                        return Ok((Some(hash), stats, Some(path)));
                    }
                    // Another chunk of this capture had the same bytes.
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        fs::remove_file(&path)?;
                        stats.reused_bytes += count;
                        return Ok((Some(hash), stats, None));
                    }
                    Err(error) => {
                        let _ = fs::remove_file(&path);
                        return Err(error);
                    }
                }
            }
            sync_object(temp.as_file())?;
            match temp.persist_noclobber(&cached) {
                Ok(_) => {
                    stats.new_bytes += compressed.len() as u64;
                    stats.new_logical_bytes += count;
                }
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    verify_object_matches(&cached, bytes)?;
                    stats.reused_bytes += count;
                }
                Err(error) => return Err(error.error),
            }
        }
        Err(error) => return Err(error),
    }
    let linked = objects.join(&hash);
    match fs::hard_link(&cached, &linked) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if !options.trust_existing_objects {
                verify_object_matches(&linked, bytes)?;
            }
        }
        // Cross-device copies would silently remove the storage benefit, so
        // require the store and output on one volume.
        Err(error) => return Err(error),
    }
    Ok((Some(hash), stats, None))
}

fn cache_lock(cache: &Path, exclusive: bool) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    // Whoever can open it can hold it, and every capture waits for it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(cache.join(".lock"))?;
    if exclusive {
        lock.lock()?;
    } else {
        lock.lock_shared()?;
    }
    Ok(lock)
}

/// Remove unpublished capture directories left by a terminated capture. The
/// caller holds the store's exclusive lock, so no capture can own one.
#[cfg(unix)]
fn remove_abandoned_captures(cache: &Path) -> io::Result<()> {
    let staging = cache.join("staging");
    if staging.is_dir() {
        for entry in fs::read_dir(&staging)? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".checkpoint-")
                && fs::read(entry.path().join(CAPTURE_MARKER)).ok().as_deref()
                    == Some(CAPTURE_MAGIC)
            {
                // No capture can hold this store's shared lock here. These are
                // unpublished directories left by a terminated capture.
                fs::remove_dir_all(entry.path())?;
            }
        }
        File::open(&staging)?.sync_all()?;
    }
    Ok(())
}

/// Remove cache objects that no retained checkpoint references. Captures hold
/// a shared lock until all hard links are durable; pruning takes it exclusively.
#[cfg(unix)]
pub fn prune(cache: &Path) -> io::Result<u64> {
    let _lock = cache_lock(cache, true)?;
    remove_abandoned_captures(cache)?;
    let objects = cache.join("objects");
    let mut removed = 0;
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(OBJECT_STAGING_PREFIX) {
            removed += entry.metadata()?.len();
            fs::remove_file(entry.path())?;
            continue;
        }
        if !is_object_name(&name) {
            continue;
        }
        let meta = entry.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() == 1 {
                fs::remove_file(entry.path())?;
                removed += meta.len();
            }
        }
    }
    File::open(&objects)?.sync_all()?;
    Ok(removed)
}

/// How old an interrupted object write must be before a batched prune removes it.
#[cfg(unix)]
const ABANDONED_OBJECT_WRITE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// What [`prune_in_batches`] removed and what the store still holds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PruneStats {
    /// Objects removed: unreferenced ones and interrupted writes.
    pub removed_objects: u64,
    /// Disk space those objects occupied.
    pub removed_bytes: u64,
    /// Objects the store still holds.
    pub kept_objects: u64,
    /// Disk space the objects the store still holds occupy.
    pub kept_bytes: u64,
}

/// Disk space a file occupies: its allocated blocks.
#[cfg(unix)]
fn allocated(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

fn is_object_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// [`prune`] for a store too large to scan under one lock: the objects are
/// scanned `batch` at a time without the lock, and the store's exclusive lock
/// is taken only for a batch that has something to remove, and only while it
/// re-checks and removes that batch's candidates. A capture therefore waits at
/// most one batch, not the whole scan. An object is removed only when the
/// store's own name is its last link, re-checked under the lock, which is the
/// same rule [`prune`] applies. Interrupted object writes (staging-prefixed
/// temporaries) are removed only once a day old: unlike [`prune`], this does
/// not hold the lock across the whole store, so a younger one may belong to a
/// capture that has not finished.
#[cfg(unix)]
pub fn prune_in_batches(cache: &Path, batch: usize) -> io::Result<PruneStats> {
    use std::os::unix::fs::MetadataExt;
    let batch = batch.max(1);
    if !cache.is_dir() {
        return Ok(PruneStats::default());
    }
    {
        let _lock = cache_lock(cache, true)?;
        remove_abandoned_captures(cache)?;
    }
    let objects = cache.join("objects");
    let mut stats = PruneStats::default();
    let mut entries = match fs::read_dir(&objects) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(stats),
        Err(error) => return Err(error),
    };
    let mut removed_any = false;
    loop {
        let mut candidates = Vec::new();
        let mut seen = 0;
        for entry in entries.by_ref() {
            let entry = entry?;
            seen += 1;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let staging = name.starts_with(OBJECT_STAGING_PREFIX);
            if !staging && !is_object_name(&name) {
                if seen >= batch {
                    break;
                }
                continue;
            }
            match entry.metadata() {
                Ok(meta) if meta.is_file() => {
                    let dead_staging = staging
                        && meta.modified().is_ok_and(|at| {
                            at.elapsed().unwrap_or_default() >= ABANDONED_OBJECT_WRITE
                        });
                    if staging && !dead_staging {
                        // Not counted: not yet an object of the store.
                    } else if staging || meta.nlink() == 1 {
                        candidates.push((entry.path(), staging));
                    } else {
                        stats.kept_objects += 1;
                        stats.kept_bytes += allocated(&meta);
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            if seen >= batch {
                break;
            }
        }
        if seen == 0 {
            break;
        }
        if candidates.is_empty() {
            continue;
        }
        let _lock = cache_lock(cache, true)?;
        for (path, staging) in candidates {
            // A capture may have linked it since the unlocked scan.
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() => meta,
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if staging || meta.nlink() == 1 {
                fs::remove_file(&path)?;
                stats.removed_objects += 1;
                stats.removed_bytes += allocated(&meta);
                removed_any = true;
            } else {
                stats.kept_objects += 1;
                stats.kept_bytes += allocated(&meta);
            }
        }
    }
    if removed_any {
        File::open(&objects)?.sync_all()?;
    }
    Ok(stats)
}

/// Stored checkpoint pruning requires Linux or macOS.
#[cfg(not(unix))]
pub fn prune_in_batches(_cache: &Path, _batch: usize) -> io::Result<PruneStats> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "stored checkpoints require Linux or macOS",
    ))
}

/// Objects of the stored checkpoint at `directory` that no other checkpoint
/// links: removing the directory leaves the store's own name their last link,
/// so a prune then reclaims them. Returns their count and disk space.
#[cfg(unix)]
pub fn exclusive_objects(directory: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut count = 0;
    let mut bytes = 0;
    let entries = match fs::read_dir(directory.join("objects")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let meta = match entry?.metadata() {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        // This checkpoint's link and the store's.
        if meta.is_file() && meta.nlink() <= 2 {
            count += 1;
            bytes += allocated(&meta);
        }
    }
    Ok((count, bytes))
}

/// Exclusive object accounting requires Linux or macOS.
#[cfg(not(unix))]
pub fn exclusive_objects(_directory: &Path) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

/// Stored checkpoint creation and pruning require Linux or macOS.
#[cfg(not(unix))]
pub fn prune(_cache: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "stored checkpoints require Linux or macOS",
    ))
}

/// Bytes materializing `index` writes: every stored chunk, holes excluded.
/// Every entry may name the same object, so this can be far more than the
/// objects a checkpoint file carries.
fn written_bytes(index: &Index) -> u64 {
    let chunk = CHUNK_SIZE as u64;
    index
        .files
        .iter()
        .map(|file| {
            file.chunks
                .iter()
                .enumerate()
                .filter(|(_, hash)| hash.is_some())
                .map(|(i, _)| chunk.min(file.size.saturating_sub(i as u64 * chunk)))
                .sum::<u64>()
        })
        .sum()
}

/// Refuse an index whose materialization would write more than the
/// extraction limit an artifact's payload is held to.
fn within_import_budget(index: &Index) -> io::Result<()> {
    let written = written_bytes(index);
    let limit = smolvm_pack::extract::max_extract_bytes();
    if written > limit {
        return Err(invalid(format!(
            "checkpoint would write {written} bytes, over the extraction limit of {limit} \
             (SMOLVM_PACK_MAX_EXTRACT_BYTES)"
        )));
    }
    Ok(())
}

/// Refuse a checkpoint someone else wrote that carries more generation
/// indexes than a capture here retains: every pass over a checkpoint's
/// history costs one index, of up to 256 MiB, per generation.
fn within_retained_generations(retained: usize) -> io::Result<()> {
    if retained > MAX_RETAINED_GENERATIONS {
        return Err(invalid(format!(
            "checkpoint retains more than {MAX_RETAINED_GENERATIONS} generations"
        )));
    }
    Ok(())
}

/// Hold a checkpoint unpacked from a file someone else wrote, its own index
/// and every retained generation's, to the extraction limit: what restoring
/// any of them writes is decided by the index, not by the objects carried.
/// The generations themselves are held to [`MAX_RETAINED_GENERATIONS`].
pub fn check_import_budget(directory: &Path) -> io::Result<()> {
    within_import_budget(&read_index(directory)?)?;
    if let Ok(generations) = fs::read_dir(directory.join(GENERATIONS)) {
        let mut retained = 0;
        for generation in generations {
            let index = generation?.path().join(INDEX);
            if index.is_file() {
                retained += 1;
                within_retained_generations(retained)?;
                within_import_budget(&read_index_from(&index)?)?;
            }
        }
    }
    Ok(())
}

/// Hold a checkpoint unpacked from a file someone else wrote to the entries
/// [`unpack_streamed`] accepts: its index, the indexes of the generations it
/// retains, and objects. The directory is published as it was unpacked, and
/// every other name in it is this host's to write ([`IMPORTING`],
/// [`IMPORT_FAILED`]), not the file's.
pub fn check_import_entries(directory: &Path) -> io::Result<()> {
    // Directories still to read, as the prefix their entries' names take.
    let mut pending = vec![String::new()];
    while let Some(parent) = pending.pop() {
        for entry in fs::read_dir(directory.join(&parent))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = format!("{parent}{}", entry.file_name().to_string_lossy());
            let expected = if kind.is_dir() {
                name == "objects"
                    || name == "layers"
                    || name == GENERATIONS
                    || name
                        .strip_prefix("generations/")
                        .is_some_and(valid_generation_id)
            } else if kind.is_file() {
                name == INDEX
                    || name.strip_prefix("objects/").is_some_and(is_object_name)
                    || name
                        .strip_prefix("generations/")
                        .and_then(|rest| rest.strip_suffix("/checkpoint.json"))
                        .is_some_and(valid_generation_id)
            } else {
                false
            };
            if !expected {
                return Err(invalid(format!("unexpected checkpoint entry {name}")));
            }
            if kind.is_dir() {
                pending.push(format!("{name}/"));
            }
        }
    }
    Ok(())
}

fn validate_index(index: &Index) -> io::Result<()> {
    if index.version != VERSION || index.chunk_size != CHUNK_SIZE || index.files.len() > 100_000 {
        return Err(invalid("unsupported or oversized checkpoint index"));
    }
    let mut paths = HashSet::new();
    let mut total = 0_u64;
    for file in &index.files {
        total = total
            .checked_add(file.size)
            .ok_or_else(|| invalid("checkpoint size overflow"))?;
        if total > MAX_BYTES
            || !safe_relative(&file.path)
            || !paths.insert(&file.path)
            || file.chunks.len() as u64 != file.size.div_ceil(CHUNK_SIZE as u64)
            || file.mode & !0o777 != 0
        {
            return Err(invalid("invalid checkpoint file index"));
        }
        for hash in file.chunks.iter().flatten() {
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid("invalid checkpoint object digest"));
            }
        }
    }
    Ok(())
}

fn read_index_from(path: &Path) -> io::Result<Index> {
    if fs::symlink_metadata(path)?.len() > 256 * 1024 * 1024 {
        return Err(invalid("checkpoint index too large"));
    }
    // Parse from memory: serde_json reading straight from an unbuffered File
    // issues one read() per byte, and every save re-reads each retained
    // generation's index, so that made each save slower than the last.
    let index: Index = serde_json::from_slice(&fs::read(path)?)?;
    validate_index(&index)?;
    Ok(index)
}

fn read_index(directory: &Path) -> io::Result<Index> {
    read_index_from(&directory.join(INDEX))
}

/// Whether `id` has the form of a checkpoint (lineage) id.
pub fn is_checkpoint_id(id: &str) -> bool {
    valid_generation_id(id)
}

fn valid_generation_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Path of the index describing `generation`: the checkpoint's own index for
/// `None`, or the retained copy of an ancestor's index.
fn index_path(directory: &Path, generation: Option<&str>) -> io::Result<std::path::PathBuf> {
    match generation {
        None => Ok(directory.join(INDEX)),
        Some(id) if valid_generation_id(id) => Ok(directory.join(GENERATIONS).join(id).join(INDEX)),
        Some(_) => Err(invalid("invalid checkpoint generation id")),
    }
}

fn read_index_at(directory: &Path, generation: Option<&str>) -> io::Result<Index> {
    read_index_from(&index_path(directory, generation)?)
}

/// Read and validate the object index before allocating restore resources.
pub fn read_manifest(directory: &Path) -> io::Result<PackManifest> {
    read_manifest_at(directory, None)
}

/// [`read_manifest`] for the checkpoint's own generation (`None`) or one of the
/// ancestor generations it retains.
pub fn read_manifest_at(directory: &Path, generation: Option<&str>) -> io::Result<PackManifest> {
    let manifest = read_index_at(directory, generation)?.manifest;
    if manifest.checkpoint.is_none() {
        return Err(invalid("stored checkpoint has no live-state manifest"));
    }
    Ok(manifest)
}

/// Restore into a fresh private directory; never map writable VM memory from
/// an object shared with a retained checkpoint.
pub fn materialize(directory: &Path, output: &Path) -> io::Result<PackManifest> {
    materialize_with_base(directory, output, None)
}

/// [`materialize`] for a retained ancestor generation of `directory`. Every
/// object an ancestor needs was hard-linked into the checkpoint when it was
/// retained, so this works even after the ancestor's own directory is gone.
pub fn materialize_at(
    directory: &Path,
    generation: &str,
    output: &Path,
) -> io::Result<PackManifest> {
    materialize_generation(directory, Some(generation), output, None)
}

/// Restore with a bounded LRU of pristine materializations keyed by the full
/// checkpoint index. Revisiting a checkpoint clones its exact RAM/disk state;
/// a miss can still diff against the most recently used entry or legacy base.
/// The cache owns only clones, never writable VM files. One stable root lock
/// covers selection, cloning, publication and eviction across processes.
/// Cache setup/publication failures degrade to ordinary restoration.
///
/// Retention is bounded by `max_entries` and by `max_bytes` of allocated
/// space; the least recently used entries go first, and an entry larger than
/// the whole budget is not kept.
pub fn materialize_cached(
    directory: &Path,
    output: &Path,
    cache_root: &Path,
    legacy_base: Option<&Path>,
    max_entries: usize,
    max_bytes: u64,
) -> io::Result<PackManifest> {
    if max_entries == 0 {
        return materialize_with_base(directory, output, legacy_base);
    }
    let index = read_index(directory)?;
    let key = digest(&serde_json::to_vec(&index)?);
    let setup = (|| {
        fs::create_dir_all(cache_root)?;
        lock_base(&cache_root.join("cache"), true)
    })();
    let _guard = match setup {
        Ok(guard) => guard,
        Err(error) => {
            tracing::warn!(%error, "restore cache unavailable");
            return materialize_with_base(directory, output, legacy_base);
        }
    };
    let exact = cache_root.join(&key);
    let mut entries = Vec::new();
    for entry in fs::read_dir(cache_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_dir()
            && name.len() == 64
            && name.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let used = fs::metadata(entry.path().join(".used"))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            entries.push((used, entry.path()));
        } else if entry.file_type()?.is_dir()
            && name.split_once('.').is_some_and(|(key, suffix)| {
                key.len() == 64
                    && key.bytes().all(|b| b.is_ascii_hexdigit())
                    && (suffix.starts_with("new-") || suffix.starts_with("old-"))
            })
        {
            // Only our atomic publication leftovers; the root lock excludes
            // another live cache publisher.
            fs::remove_dir_all(entry.path())?;
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let exact_exists = entries.iter().any(|(_, path)| *path == exact);
    let identities = base_identities(&exact);
    let hit = exact_exists
        && read_index(&exact).ok().is_some_and(|cached| {
            serde_json::to_vec(&cached).ok() == serde_json::to_vec(&index).ok()
        })
        && index.files.iter().all(|file| {
            identities
                .get(&file.path)
                .zip(file_identity(&exact.join(&file.path)))
                .is_some_and(|(recorded, current)| *recorded == current)
        });
    // Enforce the limit before allocating a new materialization. Keep the
    // most recent entry as the differential base until it has been consumed.
    let keep_before = max_entries
        .saturating_sub(usize::from(!exact_exists))
        .max(1);
    while entries.len() > keep_before {
        let position = entries
            .iter()
            .position(|(_, path)| *path != exact)
            .unwrap_or(0);
        let (_, victim) = entries.remove(position);
        remove_cache_entry(&victim)?;
    }
    let base = if exact_exists {
        Some(exact.as_path())
    } else {
        entries
            .last()
            .map(|(_, path)| path.as_path())
            .or(legacy_base)
    };
    let started = std::time::Instant::now();
    let manifest = materialize_with_base(directory, output, base)?;
    let materialized_ms = started.elapsed().as_millis();
    let started = std::time::Instant::now();
    let cached = if hit {
        true
    } else {
        match promote_base(directory, output, &exact) {
            Ok(cached) => cached,
            Err(error) => {
                tracing::warn!(%error, "restore cache publication failed");
                false
            }
        }
    };
    if cached {
        if let Err(error) = fs::write(exact.join(".used"), b"") {
            tracing::warn!(%error, "restore cache recency update failed");
        }
        entries.retain(|(_, path)| *path != exact);
        let kept = entry_bytes(&exact);
        let mut total = kept
            + entries
                .iter()
                .map(|(_, path)| entry_bytes(path))
                .sum::<u64>();
        while !entries.is_empty() && (entries.len() >= max_entries || total > max_bytes) {
            let (_, victim) = entries.remove(0);
            total = total.saturating_sub(entry_bytes(&victim));
            if let Err(error) = remove_cache_entry(&victim) {
                tracing::warn!(%error, "restore cache eviction failed");
            }
        }
        // A checkpoint bigger than the whole budget would evict everything
        // and still overrun it; restore it without retaining a copy.
        if kept > max_bytes {
            if let Err(error) = remove_cache_entry(&exact) {
                tracing::warn!(%error, "restore cache eviction failed");
            }
        }
    }
    tracing::info!(
        cache_hit = hit,
        cached,
        materialized_ms,
        promote_ms = started.elapsed().as_millis(),
        "checkpoint restore cache"
    );
    Ok(manifest)
}

/// Space a cache entry holds: allocated blocks, so sparse RAM and disk files
/// count only their data. Clones sharing blocks are counted in full, which
/// errs toward evicting early rather than overrunning the budget.
fn entry_bytes(path: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    total += meta.blocks() * 512;
                }
                #[cfg(not(unix))]
                {
                    total += meta.len();
                }
            }
        }
    }
    total
}

// Call only while holding the cache root's exclusive lock. No cache reader
// can still own this per-entry lock, so its inode can be reclaimed as well.
fn remove_cache_entry(path: &Path) -> io::Result<()> {
    fs::remove_dir_all(path)?;
    let mut lock_name = path
        .file_name()
        .ok_or_else(|| invalid("cache entry"))?
        .to_os_string();
    lock_name.push(".lock");
    match fs::remove_file(path.with_file_name(lock_name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Like [`materialize`], but when `base` holds a pristine materialization of
/// another checkpoint (see [`promote_base`]), every file that exists in both
/// starts as a clone of the base's copy and only the chunks whose content hash
/// differs are decoded and written; chunks that became holes are punched out.
/// A save point typically changes a few MB of a multi-GiB disk, so this turns
/// a restore from "rewrite everything" into "rewrite the difference". Any file
/// that cannot be cloned is materialized in full, so a missing or unusable
/// base only costs speed.
pub fn materialize_with_base(
    directory: &Path,
    output: &Path,
    base: Option<&Path>,
) -> io::Result<PackManifest> {
    materialize_generation(directory, None, output, base)
}

fn materialize_generation(
    directory: &Path,
    generation: Option<&str>,
    output: &Path,
    base: Option<&Path>,
) -> io::Result<PackManifest> {
    let index = read_index_at(directory, generation)?;
    // Hold the base's shared lock for the whole restore: a concurrent
    // promotion takes it exclusively, so the files cloned below always belong
    // to the same base whose index the diff trusts.
    let _base_guard = base.and_then(|base| lock_base(base, false).ok());
    let base = match (&_base_guard, base) {
        (Some(_), Some(base)) => read_index(base)
            .ok()
            .map(|index| (base.to_path_buf(), index, base_identities(base))),
        _ => None,
    };
    fs::create_dir(output)?;
    let objects = directory.join("objects");
    let threads = worker_threads();
    let (mut reused_total, mut written_total) = (0u64, 0u64);
    for entry in &index.files {
        let destination = output.join(&entry.path);
        fs::create_dir_all(
            destination
                .parent()
                .ok_or_else(|| invalid("missing asset parent"))?,
        )?;
        let base_entry = base.as_ref().and_then(|(dir, index, _)| {
            index
                .files
                .iter()
                .find(|file| file.path == entry.path)
                .map(|file| (dir.join(&file.path), file))
        });
        // Unchanged since this process wrote and verified it: the clone of it
        // needs no read-back.
        let trusted = base.as_ref().zip(base_entry.as_ref()).is_some_and(
            |((_, _, identities), (source, _))| {
                identities
                    .get(&entry.path)
                    .zip(file_identity(source))
                    .is_some_and(|(recorded, current)| *recorded == current)
            },
        );
        let mut cloned = match &base_entry {
            Some((source, _)) => clone_file(source, &destination)?,
            None => false,
        };
        // A base file whose size disagrees with its index is not the base
        // the index describes; write this file in full instead.
        if cloned
            && fs::metadata(&destination)?.len()
                != base_entry.as_ref().map_or(0, |(_, base)| base.size)
        {
            fs::remove_file(&destination)?;
            cloned = false;
        }
        // macOS clonefile preserves read-only modes from the pristine base.
        // Only our private clone needs write access while applying the diff;
        // restore the recorded mode below once its contents are complete.
        #[cfg(unix)]
        if cloned {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))?;
        }
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(!cloned)
            .open(&destination)?;
        // Size the file first: ranges no worker writes stay holes (or keep
        // the base's bytes, which the diff below has checked are identical).
        file.set_len(entry.size)?;
        let data_map = (cloned && !trusted)
            .then(|| chunk_data_map(&file, entry.size))
            .flatten();
        let data_map = data_map.as_ref();
        let base_chunks: &[Option<String>] = match (&base_entry, cloned) {
            (Some((_, base)), true) => &base.chunks,
            _ => &[],
        };
        let reused = AtomicU64::new(0);
        let written = AtomicU64::new(0);
        let jobs: Vec<(u64, usize, Option<&String>, bool)> = entry
            .chunks
            .iter()
            .enumerate()
            .filter_map(|(index, hash)| {
                let offset = index as u64 * CHUNK_SIZE as u64;
                let count = (entry.size - offset).min(CHUNK_SIZE as u64) as usize;
                let unchanged = base_chunks.get(index).is_some_and(|base| base == hash);
                if unchanged && trusted {
                    reused.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                match hash {
                    Some(hash) => Some((offset, count, Some(hash), unchanged)),
                    // A hole where the clone still has data must be punched;
                    // a fresh file is already a hole there.
                    None if cloned => Some((offset, count, None, unchanged)),
                    None => None,
                }
            })
            .collect();
        for_each_parallel(
            threads,
            jobs.into_iter(),
            |(offset, count, hash, unchanged)| {
                // The base index describes expected bytes, not proof that
                // its mutable cache file still contains them. Verify our
                // private clone so a later change to the base cannot race
                // verification against use.
                if unchanged
                    && cloned_chunk_matches(
                        &file,
                        data_map,
                        offset,
                        count,
                        hash.map(String::as_str),
                    )?
                {
                    reused.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                match hash {
                    Some(hash) => {
                        let bytes = read_object(&objects.join(hash), hash, count)?;
                        write_at(&file, offset, &bytes)?;
                    }
                    None => punch_hole(&file, offset, count as u64)?,
                }
                written.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )?;
        let reused = reused.load(Ordering::Relaxed);
        let written = written.load(Ordering::Relaxed);
        reused_total += reused;
        written_total += written;
        tracing::debug!(
            path = %entry.path,
            cloned,
            trusted,
            reused_chunks = reused,
            written_chunks = written,
            "checkpoint file materialized"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
        }
    }
    tracing::info!(
        base = base.is_some(),
        reused_chunks = reused_total,
        written_chunks = written_total,
        "checkpoint materialized"
    );
    Ok(index.manifest)
}

/// Keep `materialized` (a fresh, untouched output of [`materialize`] for the
/// checkpoint at `directory`) as the base the next restore diffs against. The
/// base is a filesystem clone, so it costs no space until the machine that
/// shares its blocks diverges, and it is swapped in atomically so a crash
/// leaves either the old base or the new one. Returns `Ok(false)` where the
/// filesystem cannot clone; a base is an accelerator, never a requirement.
pub fn promote_base(directory: &Path, materialized: &Path, base_root: &Path) -> io::Result<bool> {
    let parent = base_root
        .parent()
        .ok_or_else(|| invalid("restore base has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let name = base_root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("restore base name"))?;
    // Lock outside the replaceable directory, before inspecting or removing
    // staging paths. Otherwise a second promotion can delete a live staging
    // directory, or a reader can hold an obsolete generation's lock.
    let _guard = lock_base(base_root, true)?;
    // Leftovers of a promotion that died mid-way are safe to drop: the live
    // base is only ever renamed into place whole.
    for entry in fs::read_dir(parent)?.flatten() {
        let stale = entry.file_name();
        let stale = stale.to_string_lossy();
        if stale.starts_with(&format!("{name}.new-")) || stale.starts_with(&format!("{name}.old-"))
        {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let pid = std::process::id();
    let fresh = parent.join(format!("{name}.new-{pid}"));
    let old = parent.join(format!("{name}.old-{pid}"));
    if !clone_tree(materialized, &fresh)? {
        let _ = fs::remove_dir_all(&fresh);
        return Ok(false);
    }
    fs::copy(directory.join(INDEX), fresh.join(INDEX))?;
    File::create(fresh.join(BASE_LOCK))?;
    // Stamp what we just cloned. Every byte of it came from an object this
    // process verified by hash, so the content is known good here; recording
    // the files' identity lets a later restore prove nothing has touched them
    // since, instead of re-reading gigabytes to learn the same thing.
    let identities: HashMap<String, String> = read_index(directory)
        .map(|index| {
            index
                .files
                .iter()
                .filter_map(|file| {
                    file_identity(&fresh.join(&file.path))
                        .map(|identity| (file.path.clone(), identity))
                })
                .collect()
        })
        .unwrap_or_default();
    fs::write(fresh.join(BASE_IDENTITY), serde_json::to_vec(&identities)?)?;
    // The stable exclusive lock also covers publication and old-base cleanup.
    match fs::rename(base_root, &old) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            let _ = fs::remove_dir_all(&fresh);
            return Err(error);
        }
    }
    if let Err(error) = fs::rename(&fresh, base_root) {
        // Another promotion won the race; its base is as good as ours.
        let _ = fs::remove_dir_all(&fresh);
        let _ = fs::rename(&old, base_root);
        return Err(error);
    }
    let _ = fs::remove_dir_all(&old);
    Ok(true)
}

const BASE_LOCK: &str = ".lock";

/// Which chunks of `file` hold data, from a single walk of its extents.
///
/// Verification only has to tell a hole from data, and `SEEK_DATA` answers
/// that — but it takes the file's lock, so asking once per chunk from every
/// worker turns a second of verification into half a minute of contention on
/// a sparse multi-gigabyte disk. Walking the extents once is a few hundred
/// seeks for the whole file and leaves the workers lock-free.
///
/// `None` where the filesystem cannot report extents: callers then verify by
/// reading, exactly as before.
fn chunk_data_map(file: &File, size: u64) -> Option<Vec<bool>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        let mut has_data = vec![false; size.div_ceil(CHUNK_SIZE as u64) as usize];
        let mut offset = 0i64;
        while (offset as u64) < size {
            let data = unsafe { libc::lseek(fd, offset, libc::SEEK_DATA) };
            if data < 0 {
                // No data at or after this offset: the rest is a hole.
                return match io::Error::last_os_error().raw_os_error() {
                    Some(libc::ENXIO) => Some(has_data),
                    _ => None,
                };
            }
            let end = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
            if end < 0 {
                return None;
            }
            let first = data as u64 / CHUNK_SIZE as u64;
            let last = (end as u64).min(size).div_ceil(CHUNK_SIZE as u64);
            for chunk in has_data.iter_mut().take(last as usize).skip(first as usize) {
                *chunk = true;
            }
            if end <= data {
                return None;
            }
            offset = end;
        }
        Some(has_data)
    }
    #[cfg(not(unix))]
    {
        let _ = (file, size);
        None
    }
}

/// Records what each base file was when this process wrote it, so a later
/// restore can tell "still exactly what we cloned into place" from "something
/// replaced, truncated or rewrote it" without reading the bytes back.
const BASE_IDENTITY: &str = ".identity";

/// Filesystem identity of one base file: device, inode, length and
/// modification time. Any in-place write moves the mtime, any replacement
/// moves the inode, and any truncation moves the length, so a match means the
/// file is byte-for-byte the one whose chunk hashes the index records.
fn file_identity(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).ok()?;
        Some(format!(
            "{}:{}:{}:{}.{}",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec()
        ))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path).ok()?;
        let modified = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some(format!(
            "{}:{}.{}",
            meta.len(),
            modified.as_secs(),
            modified.subsec_nanos()
        ))
    }
}

/// Read the identities recorded for a base, as `path -> identity`.
fn base_identities(base_root: &Path) -> HashMap<String, String> {
    fs::read_to_string(base_root.join(BASE_IDENTITY))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn cloned_chunk_matches(
    file: &File,
    data_map: Option<&Vec<bool>>,
    offset: u64,
    count: usize,
    hash: Option<&str>,
) -> io::Result<bool> {
    // A hole is intrinsically zero, so where the extent map says this range
    // holds none, there is nothing to read back.
    if let (None, Some(map)) = (hash, data_map) {
        let first = (offset / CHUNK_SIZE as u64) as usize;
        let last = ((offset + count as u64).div_ceil(CHUNK_SIZE as u64) as usize).min(map.len());
        if !map[first..last].iter().any(|held| *held) {
            return Ok(true);
        }
    }
    let mut bytes = vec![0; count];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut bytes, offset)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut read = 0;
        while read < count {
            let n = file.seek_read(&mut bytes[read..], offset + read as u64)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short restore base chunk",
                ));
            }
            read += n;
        }
    }
    Ok(match hash {
        Some(hash) => digest(&bytes) == hash,
        None => smolvm_pack::is_zero_filled(&bytes),
    })
}

/// Shared while a restore diffs against the base, exclusive throughout
/// promotion. This sibling inode must never be renamed or deleted with a base.
fn lock_base(base_root: &Path, exclusive: bool) -> io::Result<File> {
    let mut name = base_root
        .file_name()
        .ok_or_else(|| invalid("restore base name"))?
        .to_os_string();
    name.push(".lock");
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options.open(base_root.with_file_name(name))?;
    if exclusive {
        lock.lock()?;
    } else {
        lock.lock_shared()?;
    }
    Ok(lock)
}

/// Clone a whole directory tree without copying payload bytes: one
/// `clonefile` on macOS, a reflink per file on Linux. `Ok(false)` when the
/// filesystem cannot reflink (ext4, tmpfs, Windows).
fn clone_tree(source: &Path, destination: &Path) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        clone_path(source, destination)
    }
    #[cfg(target_os = "linux")]
    {
        fs::create_dir(destination)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let target = destination.join(entry.file_name());
            let kind = entry.file_type()?;
            let ok = if kind.is_dir() {
                clone_tree(&entry.path(), &target)?
            } else if kind.is_file() {
                clone_file(&entry.path(), &target)?
            } else {
                false
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (source, destination);
        Ok(false)
    }
}

/// Clone one file as a copy-on-write reflink. `Ok(false)` when the
/// filesystem cannot, with no partial destination left behind.
fn clone_file(source: &Path, destination: &Path) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        clone_path(source, destination)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let Ok(from) = File::open(source) else {
            return Ok(false);
        };
        let to = File::options()
            .write(true)
            .create_new(true)
            .open(destination)?;
        if unsafe { libc::ioctl(to.as_raw_fd(), FICLONE as _, from.as_raw_fd()) } == 0 {
            Ok(true)
        } else {
            drop(to);
            let _ = fs::remove_file(destination);
            Ok(false)
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (source, destination);
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
fn clone_path(source: &Path, destination: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| invalid("clone source path"))?;
    let to = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| invalid("clone destination path"))?;
    if unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // Not a clonable pair (different volume, non-APFS, missing source):
        // the caller materializes in full instead.
        Some(libc::ENOTSUP) | Some(libc::EXDEV) | Some(libc::ENOENT) | Some(libc::EINVAL) => {
            Ok(false)
        }
        _ => Err(error),
    }
}

/// Turn `[offset, offset + len)` of a cloned file back into a hole. Falls
/// back to writing zeros where the filesystem cannot punch.
fn punch_hole(file: &File, offset: u64, len: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let range = libc::fpunchhole_t {
            fp_flags: 0,
            reserved: 0,
            fp_offset: offset as libc::off_t,
            fp_length: len as libc::off_t,
        };
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &range) } == 0 {
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        if unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                mode,
                offset as libc::off_t,
                len as libc::off_t,
            )
        } == 0
        {
            return Ok(());
        }
    }
    write_at(file, offset, &vec![0; len as usize])
}

/// Uncompressed length of an ingested file, including zero chunks.
pub fn logical_size(file: &StoredFile) -> u64 {
    file.size
}

/// Atomically publish without replacing an existing checkpoint, even when
/// another capture races with the initial existence check.
#[cfg(unix)]
pub fn publish(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let src = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let dst = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
    // Through the system call: the libc crate declares renameat2 for glibc
    // only, and musl has the call all the same.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src.as_ptr(),
            libc::AT_FDCWD,
            dst.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } as libc::c_int;
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = -1;
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
/// Publishing stored checkpoints is unsupported on non-Unix hosts.
pub fn publish(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "stored checkpoints require Linux or macOS",
    ))
}

/// Make a stored directory independently transportable as a single file.
pub fn export(directory: &Path, output: &Path) -> io::Result<u64> {
    export_at(directory, None, output)
}

/// [`export`] for the checkpoint's own generation (`None`) or a retained
/// ancestor. The exported file is a single generation: it keeps its lineage
/// record (id and parent) but retains no ancestors of its own.
pub fn export_at(directory: &Path, generation: Option<&str>, output: &Path) -> io::Result<u64> {
    if output.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "checkpoint output exists",
        ));
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".checkpoint-export-")
        .tempdir_in(parent)?;
    let staging = temporary.path().join("staging");
    let manifest = materialize_generation(directory, generation, &staging, None)?;
    let collector =
        smolvm_pack::assets::AssetCollector::new(staging).map_err(|e| invalid(e.to_string()))?;
    let artifact = temporary.path().join("export.smolcheckpoint");
    let info = smolvm_pack::packer::Packer::new(manifest)
        .with_asset_collector(collector)
        .pack_artifact(&artifact)
        .map_err(|e| invalid(e.to_string()))?;
    File::open(&artifact)?.sync_all()?;
    publish(&artifact, output)?;
    Ok(info.total_size)
}

/// SHA-256 of a stored checkpoint's own index. The index names every object
/// the checkpoint holds, so this digest identifies a delta's base exactly.
pub fn index_digest(directory: &Path) -> io::Result<String> {
    let path = directory.join(INDEX);
    if fs::symlink_metadata(&path)?.len() > 256 * 1024 * 1024 {
        return Err(invalid("checkpoint index too large"));
    }
    Ok(digest(&fs::read(path)?))
}

fn own_objects(index: &Index) -> HashSet<&str> {
    index
        .files
        .iter()
        .flat_map(|file| file.chunks.iter().flatten())
        .map(String::as_str)
        .collect()
}

type KnownFileKey = (u64, u64, u64);
type KnownFileChunks = (u32, Vec<Option<String>>);

/// Immutable files a stored checkpoint already describes, keyed by inode.
/// A capture that stages one of these exact inodes (a restored machine's
/// read-only disk base, linked from the tree it was restored from) reuses
/// its chunk list instead of reading and hashing it again.
#[derive(Debug, Default)]
pub struct KnownFiles {
    files: HashMap<KnownFileKey, KnownFileChunks>,
}

impl KnownFiles {
    /// Number of known files.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether no file is known.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Index the read-only files of `tree`, an untouched materialization of the
/// stored checkpoint at `stored`, by inode. Writable files are skipped: only
/// an inode nobody can modify may stand for the chunks recorded for it.
#[cfg(unix)]
pub fn known_files(stored: &Path, tree: &Path) -> io::Result<KnownFiles> {
    use std::os::unix::fs::MetadataExt;
    let index = read_index(stored)?;
    let mut known = KnownFiles::default();
    for file in index.files {
        let Ok(metadata) = fs::symlink_metadata(tree.join(&file.path)) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() != file.size || metadata.mode() & 0o222 != 0 {
            continue;
        }
        known.files.insert(
            (metadata.dev(), metadata.ino(), file.size),
            (file.mode, file.chunks),
        );
    }
    Ok(known)
}

/// What [`export_chunked`] wrote.
#[derive(Debug, Default, Clone)]
pub struct ExportStats {
    /// Size of the exported file.
    pub bytes: u64,
    /// Objects carried by the file.
    pub objects: usize,
    /// Compressed bytes of the objects carried.
    pub object_bytes: u64,
    /// Objects left out because the base holds them.
    pub base_objects: usize,
}

/// Marker inside a published checkpoint whose objects are still arriving.
pub const IMPORTING: &str = ".importing";
/// Marker inside a published checkpoint whose import stopped short: the
/// objects it lacks will not arrive.
pub const IMPORT_FAILED: &str = ".import-failed";

/// Whether the stored checkpoint at `directory` is still being imported.
pub fn is_importing(directory: &Path) -> bool {
    directory.join(IMPORTING).exists()
}

/// Unpack a chunked checkpoint's payload (the zstd tar a [`export_chunked`]
/// file carries) straight into `directory`, its final place in the store, so
/// a restore can use it before every object has arrived.
///
/// `directory` must not exist. It holds [`IMPORTING`] until the last object is
/// in. Each object appears under its name only once whole, so a reader never
/// sees part of one; one that is not there yet is still coming. `with_index`
/// runs once the index is in, before any object (a delta links its base's
/// objects there). `ready` runs once every object of the files `early` names
/// is present; a file exported in restore order reaches that well before its
/// end; it also waits for the first chunk of every other file, an image's
/// header. On failure the directory is marked [`IMPORT_FAILED`] and kept, since
/// a restore may already read it.
///
/// The payload is held to the entry and byte limits an artifact unpacked in
/// one go is (`SMOLVM_PACK_MAX_ENTRIES`, `SMOLVM_PACK_MAX_EXTRACT_BYTES`).
pub fn unpack_streamed(
    payload: impl Read,
    directory: &Path,
    early: &dyn Fn(&str) -> bool,
    with_index: impl FnOnce(&Path) -> io::Result<()>,
    ready: impl FnOnce(),
) -> io::Result<()> {
    // Its final place, which other users may reach while it fills: never
    // theirs to read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(directory)?;
    fs::write(directory.join(IMPORTING), b"1\n")?;
    let limits = StreamLimits::from_env();
    let result = unpack_streamed_into(payload, directory, early, with_index, ready, limits);
    match &result {
        Ok(()) => fs::remove_file(directory.join(IMPORTING))?,
        Err(_) => {
            let _ = fs::write(directory.join(IMPORT_FAILED), b"1\n");
        }
    }
    result
}

/// Finish an [`unpack_streamed`] that stopped short (its process ended), from
/// the same payload: objects already in are kept, the rest are written as the
/// first time. `directory` must still be marked [`IMPORTING`] and not
/// [`IMPORT_FAILED`]; on failure it is marked failed.
pub fn resume_streamed(payload: impl Read, directory: &Path) -> io::Result<()> {
    if !is_importing(directory) || directory.join(IMPORT_FAILED).exists() {
        return Err(invalid("no import of this checkpoint to resume"));
    }
    // Partial objects the stopped import was writing.
    if let Ok(entries) = fs::read_dir(directory.join("objects")) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".part-") {
                fs::remove_file(entry.path())?;
            }
        }
    }
    let limits = StreamLimits::from_env();
    let result = unpack_streamed_into(payload, directory, &|_| false, |_| Ok(()), || {}, limits);
    match &result {
        Ok(()) => fs::remove_file(directory.join(IMPORTING))?,
        Err(_) => {
            let _ = fs::write(directory.join(IMPORT_FAILED), b"1\n");
        }
    }
    result
}

/// What a streamed payload may carry: the ceilings a payload unpacked in one
/// go is held to (`smolvm_pack::extract::unpack_checkpoint_history`). An index
/// bounds what restoring it writes ([`within_import_budget`]), not the objects
/// the file brings, which need not be ones an index names. A struct so tests
/// can pass small values without changing the process's environment.
#[derive(Clone, Copy)]
struct StreamLimits {
    /// Most tar entries the payload may hold.
    entries: u64,
    /// Most bytes its entries may declare in total.
    bytes: u64,
}

impl StreamLimits {
    fn from_env() -> Self {
        Self {
            entries: smolvm_pack::extract::max_extract_entries(),
            bytes: smolvm_pack::extract::max_extract_bytes(),
        }
    }
}

fn unpack_streamed_into(
    payload: impl Read,
    directory: &Path,
    early: &dyn Fn(&str) -> bool,
    with_index: impl FnOnce(&Path) -> io::Result<()>,
    ready: impl FnOnce(),
    limits: StreamLimits,
) -> io::Result<()> {
    let objects = directory.join("objects");
    fs::create_dir_all(&objects)?;
    let mut archive = tar::Archive::new(zstd::stream::Decoder::new(payload)?);
    let mut with_index = Some(with_index);
    let mut indexes = HashSet::new();
    let mut ready = Some(ready);
    // Objects the early files still wait for, once the index is known.
    let mut waiting: Option<HashSet<String>> = None;
    let mut retained = 0;
    let mut check_ready = |waiting: &Option<HashSet<String>>| {
        if waiting.as_ref().is_some_and(HashSet::is_empty) {
            if let Some(ready) = ready.take() {
                ready();
            }
        }
    };
    let mut entries = 0_u64;
    let mut bytes = 0_u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        // Every entry is charged before any of it is written, an object the
        // store already holds included: it is the file that is bounded, as
        // when it is unpacked in one go.
        entries += 1;
        if entries > limits.entries {
            return Err(invalid(format!(
                "checkpoint carries more than {} entries (SMOLVM_PACK_MAX_ENTRIES)",
                limits.entries
            )));
        }
        bytes = bytes.saturating_add(entry.size());
        if bytes > limits.bytes {
            return Err(invalid(format!(
                "checkpoint carries more than the extraction limit of {} bytes \
                 (SMOLVM_PACK_MAX_EXTRACT_BYTES)",
                limits.bytes
            )));
        }
        let path = entry.path()?.into_owned();
        let name = path.to_string_lossy().trim_end_matches('/').to_string();
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            if name == "objects" || name == "layers" || name == GENERATIONS {
                continue;
            }
            match name.strip_prefix("generations/") {
                Some(id) if valid_generation_id(id) => {
                    fs::create_dir_all(directory.join(&name))?;
                    continue;
                }
                _ => return Err(invalid(format!("unexpected checkpoint entry {name}"))),
            }
        }
        if !kind.is_file() {
            return Err(invalid(format!("unexpected checkpoint entry {name}")));
        }
        if let Some(hash) = name.strip_prefix("objects/") {
            if !is_object_name(hash) || entry.size() > (CHUNK_SIZE + 128 * 1024) as u64 {
                return Err(invalid(format!("unexpected checkpoint object {name}")));
            }
            if waiting.is_none() {
                return Err(invalid("a checkpoint's objects came before its index"));
            }
            // A resumed import, or a delta's base, may already hold it.
            if !objects.join(hash).exists() {
                let part = objects.join(format!(".part-{hash}"));
                write_entry(&mut entry, &part)?;
                fs::rename(&part, objects.join(hash))?;
            }
            if let Some(waiting) = waiting.as_mut() {
                waiting.remove(hash);
            }
            check_ready(&waiting);
            continue;
        }
        let generation_index = name
            .strip_prefix("generations/")
            .and_then(|rest| rest.strip_suffix("/checkpoint.json"))
            .is_some_and(valid_generation_id);
        if name != INDEX && !generation_index {
            return Err(invalid(format!("unexpected checkpoint entry {name}")));
        }
        // The first index may already be serving lazy readers. A resumed
        // import has a fresh set, but each stream can publish each index once.
        if !indexes.insert(name.clone()) {
            return Err(invalid("duplicate checkpoint index"));
        }
        if entry.size() > 256 * 1024 * 1024 {
            return Err(invalid("checkpoint index too large"));
        }
        if generation_index {
            retained += 1;
            within_retained_generations(retained)?;
        }
        let target = directory.join(&name);
        let part = target.with_extension("json.part");
        write_entry(&mut entry, &part)?;
        within_import_budget(&read_index_from(&part)?)?;
        fs::rename(&part, &target)?;
        if name == INDEX {
            let index = read_index(directory)?;
            if let Some(with_index) = with_index.take() {
                with_index(directory)?;
            }
            waiting = Some(
                index
                    .files
                    .iter()
                    .flat_map(|file| chunks_before_resume(file, early(&file.path)))
                    .flatten()
                    .filter(|hash| !objects.join(hash).exists())
                    .cloned()
                    .collect(),
            );
            check_ready(&waiting);
        }
    }
    if waiting.is_none() {
        return Err(invalid("the checkpoint carries no index"));
    }
    let missing = missing_objects(directory)?;
    if !missing.is_empty() {
        return Err(invalid(format!(
            "checkpoint is missing {} object(s)",
            missing.len()
        )));
    }
    check_ready(&waiting);
    Ok(())
}

fn write_entry(entry: &mut impl Read, path: &Path) -> io::Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    // The mode a capture gives its objects: the store links them on from here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    io::copy(entry, &mut file)?;
    Ok(())
}

/// Whether `path` is a storage or overlay disk layer: what a restore can
/// serve from the store as the guest reads it rather than before it boots.
pub fn is_served_disk(path: &str) -> bool {
    path.starts_with("checkpoint/disks/storage/") || path.starts_with("checkpoint/disks/overlay/")
}

/// The chunks of `file` a restore needs before the machine resumes: all of
/// them for an `early` file, otherwise only the first (an image's header,
/// which the restore reads to check its chain).
fn chunks_before_resume(file: &StoredFile, early: bool) -> &[Option<String>] {
    if early {
        &file.chunks
    } else {
        &file.chunks[..file.chunks.len().min(1)]
    }
}

/// The index's objects in the order a restore needs them: guest RAM first,
/// then the rest of what a machine cannot resume without (files that are not
/// [`is_served_disk`], and each disk's header), then the disks it can read as
/// it runs, each from start to end. Each object once, where first needed.
fn restore_order(index: &Index) -> Vec<String> {
    let mut files: Vec<&StoredFile> = index.files.iter().collect();
    files.sort_by_key(|file| !file.path.ends_with("memory.bin"));
    let before_resume = files
        .iter()
        .flat_map(|file| chunks_before_resume(file, !is_served_disk(&file.path)));
    let served = files
        .iter()
        .filter(|file| is_served_disk(&file.path))
        .flat_map(|file| &file.chunks);
    let mut seen = HashSet::new();
    before_resume
        .chain(served)
        .flatten()
        .filter(|hash| seen.insert(hash.as_str()))
        .cloned()
        .collect()
}

/// Export the stored checkpoint at `directory` as one `Chunked` file holding
/// its index and objects. With `base` (another stored checkpoint), every
/// object the base's own index references is left out and the manifest names
/// the base by lineage id and index digest: the file is then a delta that
/// restores only where that base is present. `decorate` stamps the manifest
/// (format version).
pub fn export_chunked(
    directory: &Path,
    base: Option<&Path>,
    output: &Path,
    decorate: impl FnOnce(&mut PackManifest),
) -> io::Result<ExportStats> {
    export_chunked_with(directory, base, output, decorate, true)
}

/// [`export_chunked`] without syncing the artifact's bytes before it is
/// published. The bytes are whole for every reader on this host at once, but
/// the caller owns durability: it must sync the file before relying on it
/// across a crash, and verify a copy it did not see synced.
pub fn export_chunked_deferred_sync(
    directory: &Path,
    base: Option<&Path>,
    output: &Path,
    decorate: impl FnOnce(&mut PackManifest),
) -> io::Result<ExportStats> {
    export_chunked_with(directory, base, output, decorate, false)
}

fn export_chunked_with(
    directory: &Path,
    base: Option<&Path>,
    output: &Path,
    decorate: impl FnOnce(&mut PackManifest),
    durable: bool,
) -> io::Result<ExportStats> {
    if output.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "checkpoint output exists",
        ));
    }
    let own = read_index(directory)?;
    let base_index = base.map(read_index).transpose()?;
    let skip: HashSet<&str> = base_index.as_ref().map(own_objects).unwrap_or_default();
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".checkpoint-export-")
        .tempdir_in(parent)?;
    let staging = temporary.path().join("staging");
    fs::create_dir_all(staging.join("objects"))?;
    fs::copy(directory.join(INDEX), staging.join(INDEX))?;
    let mut stats = ExportStats::default();
    let objects = directory.join("objects");
    for hash in own_objects(&own) {
        if skip.contains(hash) {
            stats.base_objects += 1;
            continue;
        }
        let source = objects.join(hash);
        require_object_file(&source)?;
        let target = staging.join("objects").join(hash);
        if fs::hard_link(&source, &target).is_err() {
            fs::copy(&source, &target)?;
        }
        stats.objects += 1;
        stats.object_bytes += fs::metadata(&target)?.len();
    }
    let order = restore_order(&own);
    let mut manifest = own.manifest;
    {
        let checkpoint = manifest
            .checkpoint
            .as_mut()
            .ok_or_else(|| invalid("stored checkpoint has no live-state manifest"))?;
        checkpoint.payload = smolvm_pack::format::CheckpointLayout::Chunked;
        if let Some(generation) = generation_of(&read_index(directory)?, false) {
            checkpoint.history = vec![smolvm_pack::format::CheckpointGeneration {
                lineage: smolvm_pack::format::CheckpointLineage {
                    id: generation.id,
                    parent: generation.parent,
                    machine: generation.machine,
                    created_at: generation.created_at,
                },
                data_bytes: generation.data_bytes,
            }];
        }
        checkpoint.base = match (base, base_index.as_ref()) {
            (Some(base), Some(index)) => {
                let id = index
                    .manifest
                    .checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.lineage.as_ref())
                    .map(|lineage| lineage.id.clone())
                    .ok_or_else(|| invalid("a delta's base must record its lineage id"))?;
                Some(smolvm_pack::format::CheckpointBase {
                    id,
                    index_sha256: index_digest(base)?,
                })
            }
            _ => None,
        };
    }
    decorate(&mut manifest);
    let mut collector =
        smolvm_pack::assets::AssetCollector::new(staging).map_err(|e| invalid(e.to_string()))?;
    collector.set_object_order(order);
    let artifact = temporary.path().join("export.smolcheckpoint");
    let mut packer = smolvm_pack::packer::Packer::new(manifest).with_asset_collector(collector);
    if !durable {
        packer = packer.with_deferred_artifact_sync();
    }
    let info = packer
        .pack_artifact(&artifact)
        .map_err(|e| invalid(e.to_string()))?;
    if durable {
        File::open(&artifact)?.sync_all()?;
    }
    publish(&artifact, output)?;
    stats.bytes = info.total_size;
    Ok(stats)
}

/// Objects the stored checkpoint at `directory` references but does not hold.
pub fn missing_objects(directory: &Path) -> io::Result<Vec<String>> {
    let index = read_index(directory)?;
    let objects = directory.join("objects");
    let mut missing: Vec<String> = own_objects(&index)
        .into_iter()
        .filter(|hash| !objects.join(hash).is_file())
        .map(str::to_string)
        .collect();
    missing.sort();
    Ok(missing)
}

/// Complete an unpacked delta from its base: hard-link every object the
/// delta's index needs and does not carry from `base`'s objects. The caller
/// has checked that `base` is the exact checkpoint the delta names. Returns
/// how many objects were linked; objects stay verified on every read.
pub fn complete_from_base(directory: &Path, base: &Path) -> io::Result<usize> {
    let objects = directory.join("objects");
    fs::create_dir_all(&objects)?;
    let base_objects = base.join("objects");
    let mut linked = 0;
    for hash in missing_objects(directory)? {
        let source = base_objects.join(&hash);
        if !source.is_file() {
            return Err(invalid(format!(
                "delta checkpoint needs object {hash} that its base does not hold"
            )));
        }
        match fs::hard_link(&source, objects.join(&hash)) {
            Ok(()) => linked += 1,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Ok(linked)
}

/// Link into `directory` every object its index names that it lacks and the
/// stored checkpoint `base` holds: a delta arriving with [`unpack_streamed`],
/// whose other objects are still on their way. Returns how many it linked.
pub fn link_from_base(directory: &Path, base: &Path) -> io::Result<usize> {
    let objects = directory.join("objects");
    let base_objects = base.join("objects");
    let mut linked = 0;
    for hash in missing_objects(directory)? {
        let source = base_objects.join(&hash);
        if !source.is_file() {
            continue;
        }
        match fs::hard_link(&source, objects.join(&hash)) {
            Ok(()) => linked += 1,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Ok(linked)
}

/// Make a stored checkpoint's objects available to later captures through the
/// store's object cache, so a machine restored from it captures only what it
/// changes. Existing cache objects are kept.
pub fn adopt_objects(store: &Path, directory: &Path) -> io::Result<usize> {
    fs::create_dir_all(store)?;
    let _lock = cache_lock(store, false)?;
    let cache = store.join("objects");
    fs::create_dir_all(&cache)?;
    // Only objects this checkpoint's indexes name, each read the way a
    // restore reads it: a later capture reuses a cached object by its name
    // alone, so one whose bytes do not hash to that name would put another
    // file's contents into that capture.
    let expected = indexed_object_sizes(directory)?;
    let adopted = std::sync::atomic::AtomicUsize::new(0);
    let objects = directory.join("objects");
    for_each_parallel(worker_threads(), expected.into_iter(), |(hash, size)| {
        let cached = cache.join(&hash);
        if fs::symlink_metadata(&cached).is_ok() {
            return Ok(());
        }
        let source = objects.join(&hash);
        if fs::symlink_metadata(&source).is_err() {
            return Ok(());
        }
        read_object(&source, &hash, size)?;
        match fs::hard_link(&source, &cached) {
            Ok(()) => {
                adopted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        }
    })?;
    File::open(&cache)?.sync_all()?;
    Ok(adopted.into_inner())
}

/// Every object the checkpoint at `directory` names, in its own index or a
/// retained generation's, and holds, with the length its chunk decodes to.
fn indexed_object_sizes(directory: &Path) -> io::Result<HashMap<String, usize>> {
    let mut paths = vec![directory.join(INDEX)];
    let generations = directory.join(GENERATIONS);
    if generations.is_dir() {
        for entry in fs::read_dir(&generations)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if valid_generation_id(&id) && entry.file_type()?.is_dir() {
                paths.push(entry.path().join(INDEX));
            }
        }
    }
    let objects = directory.join("objects");
    let mut sizes = HashMap::new();
    // One index in memory at a time, and only the objects that are here: an
    // index may be 256 MiB and may name objects the checkpoint does not carry.
    for path in &paths {
        let index = read_index_from(path)?;
        let chunk = index.chunk_size as u64;
        for file in &index.files {
            for (i, hash) in file.chunks.iter().enumerate() {
                let Some(hash) = hash else { continue };
                if !sizes.contains_key(hash) && fs::symlink_metadata(objects.join(hash)).is_err() {
                    continue;
                }
                let start = i as u64 * chunk;
                let size = chunk.min(file.size.saturating_sub(start)) as usize;
                sizes.insert(hash.clone(), size);
            }
        }
    }
    Ok(sizes)
}

/// What [`materialize_over`] did.
#[derive(Debug, Default, Clone)]
pub struct MaterializeStats {
    /// Files hard-linked unchanged from the base tree.
    pub linked_files: usize,
    /// Logical bytes of those files.
    pub linked_bytes: u64,
    /// Chunks copied from the base tree's files.
    pub copied_chunks: u64,
    /// Chunks decoded from objects.
    pub written_chunks: u64,
}

/// Materialize the stored checkpoint at `directory` into the fresh directory
/// `output`, reusing `base`: a stored checkpoint and an untouched
/// materialization of it. A file whose chunks all match one of the base's
/// files (at any path: a disk layer moves down the chain as generations are
/// added) is hard-linked; any other file takes each chunk the base holds
/// from wherever the base holds it (a reflink where the filesystem can) and
/// decodes only chunks the base lacks. Without a base this is a full
/// materialization.
///
/// The base tree is trusted as written by this host; both trees must be
/// immutable once materialized, since they may share inodes.
pub fn materialize_over(
    directory: &Path,
    output: &Path,
    base: Option<(&Path, &Path)>,
) -> io::Result<MaterializeStats> {
    materialize_over_except(directory, output, base, &|_| false)
}

/// [`materialize_over`], leaving out the files `skip` names by index path:
/// a restore serving its disks lazily from the stored checkpoint does not
/// write them. [`materialize_missing`] adds them later if needed.
pub fn materialize_over_except(
    directory: &Path,
    output: &Path,
    base: Option<(&Path, &Path)>,
    skip: &dyn Fn(&str) -> bool,
) -> io::Result<MaterializeStats> {
    let index = read_index(directory)?;
    let base = base
        .map(|(stored, tree)| read_index(stored).map(|index| (index, tree.to_path_buf())))
        .transpose()?;
    // Base files present in the tree with their expected size, by index.
    let mut base_files: Vec<(std::path::PathBuf, &StoredFile)> = Vec::new();
    if let Some((index, tree)) = base.as_ref() {
        for file in &index.files {
            let path = tree.join(&file.path);
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && m.len() == file.size) {
                base_files.push((path, file));
            }
        }
    }
    let mut whole: HashMap<(&[Option<String>], u64, u32), usize> = HashMap::new();
    let mut located: HashMap<&str, (usize, u64)> = HashMap::new();
    for (position, (_, file)) in base_files.iter().enumerate() {
        whole
            .entry((file.chunks.as_slice(), file.size, file.mode))
            .or_insert(position);
        for (chunk, hash) in file.chunks.iter().enumerate() {
            if let Some(hash) = hash {
                let offset = chunk as u64 * CHUNK_SIZE as u64;
                // Only whole chunks: a file's short tail cannot stand in for
                // a full chunk elsewhere.
                if file.size - offset >= CHUNK_SIZE as u64 {
                    located.entry(hash.as_str()).or_insert((position, offset));
                }
            }
        }
    }
    let handles: Vec<Option<File>> = base_files
        .iter()
        .map(|(path, _)| File::open(path).ok())
        .collect();
    fs::create_dir(output)?;
    let objects = directory.join("objects");
    let threads = worker_threads();
    let mut stats = MaterializeStats::default();
    for entry in &index.files {
        if skip(&entry.path) {
            continue;
        }
        let destination = output.join(&entry.path);
        fs::create_dir_all(
            destination
                .parent()
                .ok_or_else(|| invalid("missing asset parent"))?,
        )?;
        if let Some(&position) = whole.get(&(entry.chunks.as_slice(), entry.size, entry.mode)) {
            fs::hard_link(&base_files[position].0, &destination)?;
            stats.linked_files += 1;
            stats.linked_bytes += entry.size;
            continue;
        }
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&destination)?;
        file.set_len(entry.size)?;
        let copied = AtomicU64::new(0);
        let written = AtomicU64::new(0);
        let jobs = entry.chunks.iter().enumerate().filter_map(|(index, hash)| {
            let hash = hash.as_ref()?;
            let offset = index as u64 * CHUNK_SIZE as u64;
            let count = (entry.size - offset).min(CHUNK_SIZE as u64) as usize;
            let from = located
                .get(hash.as_str())
                .filter(|_| count == CHUNK_SIZE)
                .and_then(|&(position, at)| handles[position].as_ref().map(|handle| (handle, at)));
            Some((offset, count, hash, from))
        });
        for_each_parallel(threads, jobs, |(offset, count, hash, from)| {
            match from {
                Some((source, at)) => {
                    copy_range(source, &file, at, offset, count)?;
                    copied.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    let bytes = read_object(&objects.join(hash), hash, count)?;
                    write_at(&file, offset, &bytes)?;
                    written.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(())
        })?;
        stats.copied_chunks += copied.load(Ordering::Relaxed);
        stats.written_chunks += written.load(Ordering::Relaxed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
        }
    }
    tracing::info!(
        base = base.is_some(),
        linked_files = stats.linked_files,
        linked_bytes = stats.linked_bytes,
        copied_chunks = stats.copied_chunks,
        written_chunks = stats.written_chunks,
        "checkpoint materialized over base"
    );
    Ok(stats)
}

/// Keep the parent pinned across creation, publication and cleanup. Imported
/// paths are relative, but an existing directory in the tree may be a link.
#[cfg(unix)]
fn publish_missing(
    output: &Path,
    relative: &str,
    write: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<bool> {
    use rustix::fs::{
        mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, FileType, Mode, OFlags,
    };
    use rustix::io::Errno;
    if !safe_relative(relative) {
        return Err(invalid("invalid asset path"));
    }
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
    let mut dir = open(output, flags, Mode::empty())?;
    let mut parts = Path::new(relative).iter();
    let name = parts
        .next_back()
        .ok_or_else(|| invalid("missing asset name"))?;
    for component in parts {
        dir = match openat(&dir, component, flags, Mode::empty()) {
            Err(Errno::NOENT) => {
                match mkdirat(&dir, component, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                openat(&dir, component, flags, Mode::empty())?
            }
            other => other?,
        };
    }
    match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => return Ok(false),
        Ok(_) => return Err(invalid("unexpected checkpoint asset type")),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    static PARTIALS: AtomicU64 = AtomicU64::new(0);
    let temp = format!(
        ".asset-{}-{}",
        std::process::id(),
        PARTIALS.fetch_add(1, Ordering::Relaxed)
    );
    let file = File::from(openat(
        &dir,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = write(&file).and_then(|()| Ok(renameat(&dir, temp.as_str(), &dir, name)?));
    if result.is_err() {
        let _ = unlinkat(&dir, temp.as_str(), AtFlags::empty());
    }
    result.map(|()| true)
}

#[cfg(not(unix))]
fn publish_missing(
    output: &Path,
    relative: &str,
    write: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<bool> {
    if !safe_relative(relative) {
        return Err(invalid("invalid asset path"));
    }
    let mut parent = output.to_owned();
    let mut parts = Path::new(relative).iter();
    let name = parts
        .next_back()
        .ok_or_else(|| invalid("missing asset name"))?;
    for component in std::iter::once(std::ffi::OsStr::new("")).chain(parts) {
        parent.push(component);
        match fs::create_dir(&parent) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let meta = fs::symlink_metadata(&parent)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err(invalid("unexpected reparse point"));
            }
        }
        if !meta.is_dir() {
            return Err(invalid("invalid asset parent"));
        }
    }
    let destination = parent.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(meta) if meta.is_file() => return Ok(false),
        Ok(_) => return Err(invalid("unexpected checkpoint asset type")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let temp = tempfile::NamedTempFile::new_in(parent)?;
    write(temp.as_file())?;
    temp.persist(destination).map_err(|e| e.error)?;
    Ok(true)
}

#[cfg(all(unix, test))]
#[test]
fn missing_assets_use_only_real_directories() {
    let tree = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(other.path(), tree.path().join("linked")).unwrap();
    assert!(publish_missing(tree.path(), "linked/data", |_| panic!("unexpected write")).is_err());
    assert!(other.path().read_dir().unwrap().next().is_none());
    assert!(publish_missing(tree.path(), "deep/tree/data", |_| Ok(())).unwrap());
    assert!(
        !publish_missing(tree.path(), "deep/tree/data", |_| panic!("overwrote asset")).unwrap()
    );
}

/// Write into the materialization `output` each file of the stored
/// checkpoint at `directory` that `select` names and `output` lacks: the
/// files [`materialize_over_except`] left out. Each appears whole or not at
/// all. Returns how many files were written.
pub fn materialize_missing(
    directory: &Path,
    output: &Path,
    select: &dyn Fn(&str) -> bool,
) -> io::Result<usize> {
    let index = read_index(directory)?;
    let objects = directory.join("objects");
    let threads = worker_threads();
    let mut written = 0;
    for entry in index.files.iter().filter(|entry| select(&entry.path)) {
        if publish_missing(output, &entry.path, |file| {
            file.set_len(entry.size)?;
            let jobs = entry.chunks.iter().enumerate().filter_map(|(index, hash)| {
                let offset = index as u64 * CHUNK_SIZE as u64;
                Some((offset, hash.as_ref()?))
            });
            for_each_parallel(threads, jobs, |(offset, hash)| {
                let count = (entry.size - offset).min(CHUNK_SIZE as u64) as usize;
                write_at(
                    file,
                    offset,
                    &read_object(&objects.join(hash), hash, count)?,
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(entry.mode))?;
            }
            file.sync_all()?;
            Ok(())
        })? {
            written += 1;
        }
    }
    Ok(written)
}

/// One file of a stored checkpoint, read a chunk at a time: what a disk
/// served lazily from the checkpoint reads before its VMM takes over.
pub struct ChunkedFile {
    objects: std::path::PathBuf,
    file: StoredFile,
}

impl ChunkedFile {
    /// The file at index path `path` of the stored checkpoint at `directory`.
    pub fn open(directory: &Path, path: &str) -> io::Result<Self> {
        let file = read_index(directory)?
            .files
            .into_iter()
            .find(|file| file.path == path)
            .ok_or_else(|| invalid("the checkpoint has no such file"))?;
        Ok(Self {
            objects: directory.join("objects"),
            file,
        })
    }

    /// The file's size in bytes.
    pub fn size(&self) -> u64 {
        self.file.size
    }

    /// Bytes per chunk; the last chunk may be shorter.
    pub fn chunk_size() -> u64 {
        CHUNK_SIZE as u64
    }

    /// How many chunks the file has.
    pub fn chunks(&self) -> usize {
        self.file.chunks.len()
    }

    /// Whether chunk `index` is all zeros, held by no object.
    pub fn is_zero(&self, index: usize) -> bool {
        self.file.chunks.get(index).is_some_and(Option::is_none)
    }

    /// Chunk `index`, verified against its digest; `None` when it is zeros.
    pub fn read(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        let hash = self
            .file
            .chunks
            .get(index)
            .ok_or_else(|| invalid("chunk index out of range"))?;
        let Some(hash) = hash else { return Ok(None) };
        let offset = index as u64 * CHUNK_SIZE as u64;
        let count = (self.file.size - offset).min(CHUNK_SIZE as u64) as usize;
        read_object(&self.objects.join(hash), hash, count).map(Some)
    }
}

/// How many of a checkpoint's smallest chunk digests stand for all of them
/// when two checkpoints are compared.
const SKETCH_SIZE: usize = 256;
const BASE_SKETCH: &str = "sketch";
const BASE_TREE: &str = "tree";

/// The `SKETCH_SIZE` smallest distinct chunk digests of `index`, sorted.
fn sketch_of(index: &Index) -> Vec<String> {
    let mut digests: Vec<&str> = index
        .files
        .iter()
        .flat_map(|file| file.chunks.iter().flatten())
        .map(String::as_str)
        .collect();
    digests.sort_unstable();
    digests.dedup();
    digests.truncate(SKETCH_SIZE);
    digests.into_iter().map(str::to_owned).collect()
}

/// Estimated share of chunks two checkpoints have in common (their Jaccard
/// similarity), from their sketches: of the smallest digests across both,
/// the fraction both hold.
fn sketch_similarity(a: &[String], b: &[String]) -> f64 {
    let mut union: Vec<&String> = a.iter().chain(b).collect();
    union.sort_unstable();
    union.dedup();
    union.truncate(SKETCH_SIZE);
    if union.is_empty() {
        return 0.0;
    }
    let shared = union
        .iter()
        .filter(|digest| a.binary_search(digest).is_ok() && b.binary_search(digest).is_ok())
        .count();
    shared as f64 / union.len() as f64
}

/// Record the materialized `tree` of the stored checkpoint at `directory` in
/// `library`, so a later restore can build over it: the entry keeps its own
/// copy of the index, so the tree stays usable after the stored checkpoint is
/// forgotten, and a sketch of its chunks, so a checkpoint with no recorded
/// ancestor (a sibling branched from the same machine) can still find it.
/// Keeps the `keep` most recently used entries; the trees themselves are not
/// touched.
pub fn remember_base(library: &Path, directory: &Path, tree: &Path, keep: usize) -> io::Result<()> {
    remember_base_with_token(library, directory, tree, keep, None)
}

/// Publish the generation identifier atomically with this copy of the index.
pub fn remember_base_with_token(
    library: &Path,
    directory: &Path,
    tree: &Path,
    keep: usize,
    token: Option<&str>,
) -> io::Result<()> {
    let index = read_index(directory)?;
    fs::create_dir_all(library)?;
    let name = digest(tree.as_os_str().as_encoded_bytes());
    let entry = library.join(&name[..32]);
    let staging = tempfile::Builder::new()
        .prefix(".base-")
        .tempdir_in(library)?;
    fs::copy(directory.join(INDEX), staging.path().join(INDEX))?;
    if let Some(token) = token {
        fs::write(staging.path().join("tree-generation"), token)?;
    }
    fs::write(
        staging.path().join(BASE_SKETCH),
        sketch_of(&index).join("\n"),
    )?;
    fs::write(
        staging.path().join(BASE_TREE),
        tree.as_os_str().as_encoded_bytes(),
    )?;
    let _ = fs::remove_dir_all(&entry);
    fs::rename(staging.keep(), &entry)?;
    let mut entries: Vec<(std::time::SystemTime, std::path::PathBuf)> = fs::read_dir(library)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|entry| {
            let used = fs::metadata(entry.path().join(BASE_SKETCH))
                .and_then(|meta| meta.modified())
                .ok()?;
            Some((used, entry.path()))
        })
        .collect();
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    for (_, stale) in entries.into_iter().skip(keep) {
        let _ = fs::remove_dir_all(stale);
    }
    Ok(())
}

/// The base in `library` sharing the most chunks with the stored checkpoint
/// at `directory`: the entry to pass to [`materialize_over`] as the stored
/// side, its tree, and the estimated share of chunks in common. Entries whose
/// tree `alive` rejects are removed. `None` when no live tree shares any.
pub fn closest_base(
    library: &Path,
    directory: &Path,
    alive: impl Fn(&Path) -> bool,
) -> io::Result<Option<(std::path::PathBuf, std::path::PathBuf, f64)>> {
    let entries = match fs::read_dir(library) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let sketch = sketch_of(&read_index(directory)?);
    let mut best: Option<(std::path::PathBuf, std::path::PathBuf, f64)> = None;
    for entry in entries.filter_map(|entry| entry.ok()) {
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let (Ok(tree), Ok(theirs)) = (
            fs::read(path.join(BASE_TREE)),
            fs::read_to_string(path.join(BASE_SKETCH)),
        ) else {
            continue;
        };
        #[cfg(unix)]
        let tree = {
            use std::os::unix::ffi::OsStringExt;
            std::path::PathBuf::from(std::ffi::OsString::from_vec(tree))
        };
        #[cfg(not(unix))]
        let tree = std::path::PathBuf::from(String::from_utf8_lossy(&tree).into_owned());
        if !alive(&tree) {
            let _ = fs::remove_dir_all(&path);
            continue;
        }
        let theirs: Vec<String> = theirs.lines().map(str::to_owned).collect();
        let score = sketch_similarity(&sketch, &theirs);
        if score > 0.0 && best.as_ref().is_none_or(|(_, _, top)| score > *top) {
            best = Some((path, tree, score));
        }
    }
    if let Some((entry, _, _)) = &best {
        // Recently used bases are the last to make room for new ones.
        if let Ok(file) = File::options().write(true).open(entry.join(BASE_SKETCH)) {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
    }
    Ok(best)
}

/// Copy `count` bytes from `source` at `from` to `destination` at `offset`,
/// in the kernel where possible (which also shares blocks on filesystems
/// that can).
fn copy_range(
    source: &File,
    destination: &File,
    from: u64,
    offset: u64,
    count: usize,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut done = 0usize;
        while done < count {
            let mut read_at = (from + done as u64) as libc::loff_t;
            let mut to = (offset + done as u64) as libc::loff_t;
            let copied = unsafe {
                libc::copy_file_range(
                    source.as_raw_fd(),
                    &mut read_at,
                    destination.as_raw_fd(),
                    &mut to,
                    count - done,
                    0,
                )
            };
            if copied < 0 {
                let error = io::Error::last_os_error();
                if done == 0
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::EXDEV) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
                    )
                {
                    break;
                }
                return Err(error);
            }
            if copied == 0 {
                return Err(invalid("checkpoint base file shrank"));
            }
            done += copied as usize;
        }
        if done == count {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut bytes = vec![0; count];
        source.read_exact_at(&mut bytes, from)?;
        write_at(destination, offset, &bytes)
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination, from, offset, count);
        Err(io::Error::other("unsupported"))
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    #[test]
    fn concurrent_imports_publish_complete_lineage_records() {
        let root = tempfile::tempdir().unwrap();
        let store = root.path();
        let record = super::LineageRecord {
            id: "a".repeat(32),
            parent: None,
            machine: "base".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            path: store.join("base.checkpoint").display().to_string(),
        };
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    for _ in 0..8 {
                        super::record_lineage(store, &record).unwrap();
                        assert_eq!(
                            super::find_lineage(store, &record.id).unwrap().as_ref(),
                            Some(&record)
                        );
                    }
                });
            }
        });
        assert_eq!(
            std::fs::read_dir(store.join(super::LINEAGE_DIR))
                .unwrap()
                .count(),
            1
        );
    }

    #[test]
    fn exact_cache_reuses_alternating_checkpoints_and_bounds_retention() {
        let root = tempfile::tempdir().unwrap();
        let objects = root.path().join("objects");
        let cache = root.path().join("restore-cache");
        let sources: Vec<_> = (0..3)
            .map(|i| {
                let saved = root.path().join(format!("saved-{i}"));
                let bytes = vec![i + 1; CHUNK_SIZE + 17];
                capture(&objects, &saved, &bytes);
                (saved, bytes)
            })
            .collect();
        let key = |saved: &Path| digest(&serde_json::to_vec(&read_index(saved).unwrap()).unwrap());
        for (i, (saved, bytes)) in sources.iter().take(2).enumerate() {
            let output = root.path().join(format!("first-{i}"));
            materialize_cached(saved, &output, &cache, None, 2, u64::MAX).unwrap();
            assert_eq!(
                fs::read(output.join("checkpoint/memory.bin")).unwrap(),
                *bytes
            );
        }
        if !cache.join(key(&sources[0].0)).exists() {
            assert!(std::env::var_os("SMOLVM_TEST_REQUIRE_REFLINK").is_none());
            return;
        }
        // Exact revisits must not decode objects, and modifying the restored
        // VM must never modify either the cached snapshot or other restores.
        for i in [0, 1, 0] {
            let (saved, bytes) = &sources[i];
            fs::rename(saved.join("objects"), saved.join("objects-hidden")).unwrap();
            let output = root.path().join(format!("revisit-{i}-{}", rand_suffix()));
            materialize_cached(saved, &output, &cache, None, 2, u64::MAX).unwrap();
            assert_eq!(
                fs::read(output.join("checkpoint/memory.bin")).unwrap(),
                *bytes
            );
            fs::write(output.join("checkpoint/memory.bin"), b"guest modification").unwrap();
            fs::rename(saved.join("objects-hidden"), saved.join("objects")).unwrap();
        }
        materialize_cached(
            &sources[2].0,
            &root.path().join("third"),
            &cache,
            None,
            2,
            u64::MAX,
        )
        .unwrap();
        assert!(cache.join(key(&sources[0].0)).exists());
        assert!(!cache.join(key(&sources[1].0)).exists());
        assert!(cache.join(key(&sources[2].0)).exists());
        // Eviction never invalidates a saved artifact.
        let output = root.path().join("evicted-again");
        materialize_cached(&sources[1].0, &output, &cache, None, 2, u64::MAX).unwrap();
        assert_eq!(
            fs::read(output.join("checkpoint/memory.bin")).unwrap(),
            sources[1].1
        );
    }

    #[test]
    fn byte_budget_evicts_oldest_entries_and_skips_oversized_ones() {
        let root = tempfile::tempdir().unwrap();
        let objects = root.path().join("objects");
        let cache = root.path().join("restore-cache");
        let sources: Vec<_> = (0..2)
            .map(|i| {
                let saved = root.path().join(format!("saved-{i}"));
                // Distinct non-zero bytes so each entry allocates real blocks.
                let bytes: Vec<u8> = (0..CHUNK_SIZE * 2)
                    .map(|n| (n as u8) ^ (i as u8 + 1))
                    .collect();
                capture(&objects, &saved, &bytes);
                (saved, bytes)
            })
            .collect();
        let key = |saved: &Path| digest(&serde_json::to_vec(&read_index(saved).unwrap()).unwrap());
        materialize_cached(
            &sources[0].0,
            &root.path().join("a"),
            &cache,
            None,
            3,
            u64::MAX,
        )
        .unwrap();
        let first = cache.join(key(&sources[0].0));
        if !first.exists() {
            assert!(std::env::var_os("SMOLVM_TEST_REQUIRE_REFLINK").is_none());
            return;
        }
        // Room for one entry: the second restore evicts the first.
        let one = entry_bytes(&first);
        materialize_cached(
            &sources[1].0,
            &root.path().join("b"),
            &cache,
            None,
            3,
            one + one / 2,
        )
        .unwrap();
        assert!(!first.exists());
        assert!(cache.join(key(&sources[1].0)).exists());
        // A budget below one entry keeps nothing, and the restore is still whole.
        let output = root.path().join("c");
        materialize_cached(&sources[0].0, &output, &cache, None, 3, 1).unwrap();
        assert_eq!(
            fs::read(output.join("checkpoint/memory.bin")).unwrap(),
            sources[0].1
        );
        assert!(!cache.join(key(&sources[0].0)).exists());
    }

    fn rand_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[test]
    fn exact_cache_repairs_modified_memory_and_handles_unavailable_cache() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        let cache = root.path().join("restore-cache");
        let bytes = vec![42; CHUNK_SIZE + 7];
        capture(&root.path().join("objects"), &saved, &bytes);
        materialize_cached(
            &saved,
            &root.path().join("first"),
            &cache,
            None,
            1,
            u64::MAX,
        )
        .unwrap();
        let key = digest(&serde_json::to_vec(&read_index(&saved).unwrap()).unwrap());
        let memory = cache.join(key).join("checkpoint/memory.bin");
        if memory.exists() {
            fs::write(&memory, b"corrupt and truncated").unwrap();
            let output = root.path().join("repaired");
            materialize_cached(&saved, &output, &cache, None, 1, u64::MAX).unwrap();
            assert_eq!(
                fs::read(output.join("checkpoint/memory.bin")).unwrap(),
                bytes
            );
            assert_eq!(fs::read(memory).unwrap(), bytes);
        }
        let unavailable = root.path().join("not-a-directory");
        fs::write(&unavailable, b"x").unwrap();
        let output = root.path().join("fallback");
        materialize_cached(&saved, &output, &unavailable, None, 1, u64::MAX).unwrap();
        assert_eq!(
            fs::read(output.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
        let disabled = root.path().join("disabled-cache");
        materialize_cached(
            &saved,
            &root.path().join("disabled"),
            &disabled,
            None,
            0,
            u64::MAX,
        )
        .unwrap();
        assert!(!disabled.exists());
    }

    #[test]
    fn exact_cache_concurrent_restores_and_eviction_preserve_content() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("restore-cache");
        let sources: Vec<_> = (0..3)
            .map(|i| {
                let saved = root.path().join(format!("saved-{i}"));
                let bytes = vec![i + 1; CHUNK_SIZE + 17];
                capture(&root.path().join("objects"), &saved, &bytes);
                (saved, bytes)
            })
            .collect();
        std::thread::scope(|scope| {
            for (i, (saved, bytes)) in sources.iter().enumerate() {
                let cache = &cache;
                let root = root.path();
                scope.spawn(move || {
                    for n in 0..3 {
                        let output = root.join(format!("out-{i}-{n}"));
                        materialize_cached(saved, &output, cache, None, 1, u64::MAX).unwrap();
                        assert_eq!(
                            fs::read(output.join("checkpoint/memory.bin")).unwrap(),
                            *bytes
                        );
                    }
                });
            }
        });
        assert!(
            fs::read_dir(&cache)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_dir())
                .count()
                <= 1
        );
    }

    #[test]
    fn replacing_restore_base_keeps_the_same_lock_domain() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("base");
        fs::create_dir(&base).unwrap();
        File::create(base.join(BASE_LOCK)).unwrap();
        let held = lock_base(&base, false).unwrap();
        fs::rename(&base, root.path().join("old")).unwrap();
        fs::create_dir(&base).unwrap();
        File::create(base.join(BASE_LOCK)).unwrap();
        let next = lock_base(&base, false).unwrap();
        // Test contention with the first reader, not platform-specific
        // semantics for upgrading our own shared lock to an exclusive one.
        next.unlock().unwrap();
        assert!(
            next.try_lock().is_err(),
            "a replaced base bypassed an active reader's lock"
        );
        drop(held);
        next.try_lock().unwrap();
    }

    #[test]
    fn simultaneous_base_promotions_preserve_restore_contents() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let base = root.path().join("base");
        let sources: Vec<_> = (0..4)
            .map(|index| {
                let bytes = vec![index as u8 + 1; CHUNK_SIZE + 17];
                let saved = root.path().join(format!("saved-{index}"));
                capture(&cache, &saved, &bytes);
                let output = root.path().join(format!("initial-{index}"));
                materialize(&saved, &output).unwrap();
                (saved, output, bytes)
            })
            .collect();
        let supported = promote_base(&sources[0].0, &sources[0].1, &base).unwrap();
        if std::env::var_os("SMOLVM_TEST_REQUIRE_REFLINK").is_some() {
            assert!(supported, "this QA gate requires real reflink support");
        }
        if !supported {
            return;
        }
        std::thread::scope(|scope| {
            for (index, (saved, initial, bytes)) in sources.iter().enumerate() {
                let base = &base;
                let root = root.path();
                scope.spawn(move || {
                    for repetition in 0..10 {
                        assert!(promote_base(saved, initial, base).unwrap());
                        let output = root.join(format!("output-{index}-{repetition}"));
                        materialize_with_base(saved, &output, Some(base)).unwrap();
                        assert_eq!(
                            fs::read(output.join("checkpoint/memory.bin")).unwrap(),
                            *bytes
                        );
                    }
                });
            }
        });
    }

    #[test]
    #[ignore = "128 MiB reflink restore benchmark; run on an isolated QA filesystem"]
    fn verified_base_restore_cost() {
        let root = tempfile::tempdir().unwrap();
        let mut state = 0x6a09e667f3bcc909u64;
        let bytes: Vec<u8> = (0..128 * CHUNK_SIZE)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let saved = root.path().join("saved");
        let initial = root.path().join("initial");
        let base = root.path().join("base");
        capture(&root.path().join("cache"), &saved, &bytes);
        materialize(&saved, &initial).unwrap();
        assert!(promote_base(&saved, &initial, &base).unwrap());
        for repetition in 0..3 {
            for use_base in if repetition % 2 == 0 {
                [false, true]
            } else {
                [true, false]
            } {
                let output = root.path().join(format!("restore-{repetition}-{use_base}"));
                let started = std::time::Instant::now();
                materialize_with_base(&saved, &output, use_base.then_some(base.as_path())).unwrap();
                let restored = output.join("checkpoint/memory.bin");
                File::open(&restored).unwrap().sync_all().unwrap();
                let elapsed = started.elapsed();
                assert!(fs::read(&restored).unwrap() == bytes);
                println!(
                    "{}",
                    serde_json::json!({
                        "probe": "128 MiB synthetic stored RAM asset; not VM readiness or Connor",
                        "verified_base": use_base,
                        "repetition": repetition,
                        "cache_state": "warm source, fresh destination, interleaved",
                        "restore_and_file_sync_ms": elapsed.as_secs_f64() * 1000.0,
                        "bytes_verified": bytes.len(),
                    })
                );
                fs::remove_dir_all(output).unwrap();
            }
        }
    }

    /// The extent map is what keeps verification off the per-chunk seek that
    /// serialized every worker on the file's lock: it must call a hole a hole,
    /// call data data, and — because a base whose file disagrees with its
    /// index is exactly what verification exists to catch — still refuse a
    /// range the map reports as holding data.
    #[cfg(unix)]
    #[test]
    fn the_extent_map_distinguishes_holes_from_data_without_reading() {
        use std::os::unix::fs::FileExt;
        // The hole has to be large enough for the filesystem to keep as one:
        // a gap of a chunk or two is smaller than APFS's allocation grain and
        // comes back as data, which is safe (it only costs a read-back) but
        // would make this test assert nothing.
        const CHUNKS: usize = 66;
        const LAST: usize = CHUNKS - 1;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sparse.img");
        let file = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let size = CHUNKS as u64 * CHUNK_SIZE as u64;
        file.set_len(size).unwrap();
        file.write_all_at(&vec![0xA5; CHUNK_SIZE], 0).unwrap();
        file.write_all_at(&vec![0x5A; CHUNK_SIZE], LAST as u64 * CHUNK_SIZE as u64)
            .unwrap();
        file.sync_all().unwrap();

        let Some(map) = chunk_data_map(&file, size) else {
            // A filesystem that cannot report extents falls back to reading,
            // which the sibling test already covers.
            return;
        };
        assert_eq!(map.len(), CHUNKS);
        assert!(map[0] && map[LAST], "written chunks hold data: {map:?}");
        let middle = CHUNKS / 2;
        if map[middle] {
            // This filesystem did not keep the gap as a hole; nothing to assert.
            return;
        }

        // A hole the map knows about needs no read-back.
        let hole_offset = middle as u64 * CHUNK_SIZE as u64;
        assert!(cloned_chunk_matches(&file, Some(&map), hole_offset, CHUNK_SIZE, None).unwrap());
        // A chunk the map reports as data is not accepted as a hole: the
        // caller punches it instead of leaving the base's bytes behind.
        assert!(!cloned_chunk_matches(&file, Some(&map), 0, CHUNK_SIZE, None).unwrap());
        // Data chunks still verify against their hash, map or not.
        let first = vec![0xA5; CHUNK_SIZE];
        assert!(
            cloned_chunk_matches(&file, Some(&map), 0, CHUNK_SIZE, Some(&digest(&first))).unwrap()
        );
        assert!(
            !cloned_chunk_matches(&file, Some(&map), 0, CHUNK_SIZE, Some(&digest(b"other")))
                .unwrap()
        );
    }

    #[test]
    fn cloned_chunk_verification_checks_data_holes_and_short_reads() {
        let file = tempfile::tempfile().unwrap();
        file.set_len((2 * CHUNK_SIZE) as u64).unwrap();
        let bytes = vec![7; CHUNK_SIZE];
        write_at(&file, 0, &bytes).unwrap();
        assert!(cloned_chunk_matches(&file, None, 0, CHUNK_SIZE, Some(&digest(&bytes))).unwrap());
        assert!(cloned_chunk_matches(&file, None, CHUNK_SIZE as u64, CHUNK_SIZE, None).unwrap());
        write_at(&file, 0, &[9]).unwrap();
        assert!(!cloned_chunk_matches(&file, None, 0, CHUNK_SIZE, Some(&digest(&bytes))).unwrap());
        write_at(&file, CHUNK_SIZE as u64, &[9]).unwrap();
        assert!(!cloned_chunk_matches(&file, None, CHUNK_SIZE as u64, CHUNK_SIZE, None).unwrap());
        file.set_len(17).unwrap();
        assert!(cloned_chunk_matches(&file, None, 0, CHUNK_SIZE, Some(&digest(&bytes))).is_err());
    }

    #[test]
    fn changed_base_bytes_are_not_reused_as_verified_checkpoint_data() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        let base = root.path().join("base");
        let output = root.path().join("output");
        let bytes = vec![7; CHUNK_SIZE];
        capture(&root.path().join("cache"), &saved, &bytes);
        materialize(&saved, &output).unwrap();
        let promoted = promote_base(&saved, &output, &base).unwrap();
        if std::env::var_os("SMOLVM_TEST_REQUIRE_REFLINK").is_some() {
            assert!(promoted, "this test gate requires real reflink support");
        }
        if !promoted {
            return;
        }
        // Keep the length and index unchanged: size is not a checksum.
        fs::write(base.join("checkpoint/memory.bin"), vec![9; CHUNK_SIZE]).unwrap();
        let restored = root.path().join("restored");
        materialize_with_base(&saved, &restored, Some(&base)).unwrap();
        let actual = fs::read(restored.join("checkpoint/memory.bin")).unwrap();
        assert!(
            actual == bytes,
            "restore reused changed base bytes without verification"
        );
    }
    use super::*;
    use std::io::{Seek, SeekFrom};

    fn test_budget(limit: usize) -> Arc<WorkerBudget> {
        Arc::new(WorkerBudget {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    #[test]
    fn checkpoint_worker_reservations_share_a_process_budget() {
        let budget = test_budget(3);
        let first = budget.acquire(2);
        let second = budget.acquire(2);
        assert_eq!((first.count, second.count), (2, 1));
        let third = budget.acquire(32);
        assert_eq!(third.count, 1);
        drop(third);
        drop(first);
        assert_eq!(budget.used.load(Ordering::Acquire), 1);
        drop(second);
        let start = std::sync::Barrier::new(16);
        thread::scope(|scope| {
            for _ in 0..16 {
                let budget = Arc::clone(&budget);
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..1000 {
                        let permit = budget.acquire(2);
                        assert!((1..=2).contains(&permit.count));
                        // What was free, then one worker for each of the rest.
                        assert!(budget.used.load(Ordering::Acquire) <= 3 + 16);
                        thread::yield_now();
                    }
                });
            }
        });
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }

    /// Two dozen captures at once: the ones that found no worker free stored
    /// their whole machine on one thread.
    #[test]
    fn every_operation_gets_workers_however_many_run_already() {
        let budget = test_budget(64);
        let permits: Vec<_> = (0..24).map(|_| budget.acquire(32)).collect();
        assert_eq!((permits[0].count, permits[1].count), (32, 32));
        assert!(permits[2..].iter().all(|permit| permit.count == FAIR_SHARE));
        // A request for fewer than the share takes only what it asked for.
        assert_eq!(budget.acquire(2).count, 2);
        drop(permits);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        // A small host's share stays small.
        let small = test_budget(8);
        let _all = small.acquire(32);
        assert_eq!(small.acquire(32).count, 2);
    }

    #[test]
    fn a_shut_down_pool_returns_its_workers_and_stores_inline() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let objects = root.path().join("objects");
        fs::create_dir(&cache).unwrap();
        fs::create_dir(&objects).unwrap();
        let budget = test_budget(4);
        let mut pool = Pool::start_with_budget(&cache, &objects, Arc::clone(&budget)).unwrap();
        assert_eq!(budget.used.load(Ordering::Acquire), worker_threads().min(4));
        pool.shutdown();
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        assert!(pool.workers.is_empty());
        let bytes = vec![7; CHUNK_SIZE];
        let (done, results) = mpsc::channel();
        pool.submit(1, bytes.clone(), None, done).unwrap();
        let result = results
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(result.result.unwrap().0, Some(digest(&bytes)));
        drop(pool);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }

    #[test]
    fn restore_gets_workers_when_capture_holds_worker_budget() {
        let budget = test_budget(2);
        let held = budget.acquire(2);
        let caller = thread::current().id();
        let count = AtomicUsize::new(0);
        for_each_with_budget(
            2,
            0..16,
            |_| {
                assert_ne!(thread::current().id(), caller);
                count.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            Arc::clone(&budget),
        )
        .unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 16);
        assert_eq!(budget.used.load(Ordering::Acquire), 2);
        drop(held);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }

    #[test]
    fn failed_parallel_work_releases_worker_budget() {
        for panic in [false, true] {
            let budget = test_budget(2);
            let result = for_each_with_budget(
                2,
                0..16,
                |_| {
                    if panic {
                        panic!("injected worker failure");
                    }
                    Err(io::Error::other("injected I/O failure"))
                },
                Arc::clone(&budget),
            );
            assert!(result.is_err());
            assert_eq!(budget.used.load(Ordering::Acquire), 0);
            for_each_with_budget(2, 0..4, |_| Ok(()), Arc::clone(&budget)).unwrap();
        }
    }

    #[test]
    fn a_shut_down_pool_stores_inline_without_losing_checks_or_results() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let objects = root.path().join("objects");
        fs::create_dir(&cache).unwrap();
        fs::create_dir(&objects).unwrap();
        let budget = test_budget(2);
        let mut pool = Pool::start_with_budget(&cache, &objects, Arc::clone(&budget)).unwrap();
        pool.shutdown();
        assert!(pool.workers.is_empty());
        assert_eq!(pool.window, 1);
        let bytes = vec![31; CHUNK_SIZE];
        let hash = digest(&bytes);
        let (done, results) = mpsc::channel();
        pool.submit(7, bytes.clone(), None, done).unwrap();
        let result = results
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(result.seq, 7);
        assert_eq!(result.result.unwrap().0, Some(hash.clone()));
        verify_object_matches(&objects.join(&hash), &bytes).unwrap();
        fs::write(cache.join(&hash), b"invalid compressed object").unwrap();
        let (done, results) = mpsc::channel();
        pool.submit(8, bytes, None, done).unwrap();
        assert!(results
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .result
            .is_err());
        drop(pool);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }

    #[test]
    fn trusting_cached_objects_does_not_change_other_captures() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let trusted_dir = root.path().join("trusted");
        let verified_dir = root.path().join("verified");
        fs::create_dir(&trusted_dir).unwrap();
        fs::create_dir(&verified_dir).unwrap();
        let mut trusted = Writer::new_with_options(
            &cache,
            &trusted_dir,
            WriteOptions {
                trust_existing_objects: true,
                defer_object_sync: true,
            },
        )
        .unwrap();
        let bytes = vec![31; CHUNK_SIZE];
        let hash = digest(&bytes);
        fs::write(cache.join("objects").join(&hash), b"damaged object").unwrap();
        trusted
            .ingest(
                "memory.bin",
                bytes.len() as u64,
                0o600,
                &mut bytes.as_slice(),
            )
            .unwrap();

        let mut verified = Writer::new(&cache, &verified_dir).unwrap();
        verified
            .ingest(
                "memory.bin",
                bytes.len() as u64,
                0o600,
                &mut bytes.as_slice(),
            )
            .unwrap_err();
    }

    /// A capture answers before its objects are durable. Until they are, no
    /// other capture may reuse one: a crash could leave it torn under its hash.
    #[test]
    fn an_unsynced_checkpoint_is_readable_and_shares_no_objects() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let staged = root.path().join("staged");
        fs::create_dir(&staged).unwrap();
        let mut writer = Writer::new_with_options(
            &cache,
            &staged,
            WriteOptions {
                trust_existing_objects: true,
                defer_object_sync: true,
            },
        )
        .unwrap();
        let bytes = vec![31; CHUNK_SIZE];
        let hash = digest(&bytes);
        let file = writer
            .ingest(
                "memory.bin",
                bytes.len() as u64,
                0o600,
                &mut bytes.as_slice(),
            )
            .unwrap();
        writer.write_index(&staged, manifest(), vec![file]).unwrap();
        assert!(missing_objects(&staged).unwrap().is_empty());
        verify_object_matches(&staged.join("objects").join(&hash), &bytes).unwrap();
        let shared = cache.join("objects").join(&hash);
        assert!(!shared.exists(), "reusable before it is durable");
        writer.sync(&staged).unwrap();
        verify_object_matches(&shared, &bytes).unwrap();
        let left = fs::read_dir(cache.join("objects"))
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with(OBJECT_STAGING_PREFIX)
            })
            .count();
        assert_eq!(left, 0, "staged object names are gone");
    }

    #[test]
    fn partial_capture_pool_start_joins_workers_before_releasing_capacity() {
        for successful_spawns in 0..3 {
            let root = tempfile::tempdir().unwrap();
            let budget = test_budget(3);
            let finished = Arc::new(AtomicUsize::new(0));
            let mut attempts = 0;
            let result =
                Pool::start_with_spawner(root.path(), root.path(), Arc::clone(&budget), 3, |job| {
                    if attempts == successful_spawns {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    attempts += 1;
                    let finished = Arc::clone(&finished);
                    thread::Builder::new().spawn(move || {
                        job();
                        finished.fetch_add(1, Ordering::Release);
                    })
                });
            assert!(result.is_err());
            assert_eq!(finished.load(Ordering::Acquire), successful_spawns);
            assert_eq!(budget.used.load(Ordering::Acquire), 0);
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        }
    }

    #[test]
    #[cfg(unix)]
    fn prune_reclaims_only_owned_abandoned_captures() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let staging = cache.join("staging");
        fs::create_dir_all(&staging).unwrap();
        let abandoned = staging.join(".checkpoint-abandoned");
        fs::create_dir(&abandoned).unwrap();
        let unrelated = staging.join(".checkpoint-user-data");
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("keep"), b"user data").unwrap();
        let mut writer = Writer::new(&cache, &abandoned).unwrap();
        writer
            .ingest("memory", 32, 0o600, &mut &[1u8; 32][..])
            .unwrap();
        assert_eq!(fs::read_dir(cache.join("objects")).unwrap().count(), 1);
        drop(writer);
        fs::write(
            cache
                .join("objects")
                .join(format!("{OBJECT_STAGING_PREFIX}interrupted")),
            b"partial compressed object",
        )
        .unwrap();
        assert!(prune(&cache).unwrap() > 0);
        assert!(!abandoned.exists());
        assert!(unrelated.join("keep").exists());
        assert_eq!(fs::read_dir(cache.join("objects")).unwrap().count(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn batched_prune_reclaims_only_what_a_removed_checkpoint_held_alone() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let shared = vec![7u8; CHUNK_SIZE];
        let mut first = shared.clone();
        first.extend(vec![1u8; CHUNK_SIZE]);
        first.extend(vec![2u8; CHUNK_SIZE]);
        let mut second = shared.clone();
        second.extend(vec![3u8; CHUNK_SIZE]);
        let old = root.path().join("old");
        let new = root.path().join("new");
        capture(&cache, &old, &first);
        capture(&cache, &new, &second);
        assert_eq!(fs::read_dir(cache.join("objects")).unwrap().count(), 4);
        // Two chunks only the old checkpoint holds; the shared one is linked
        // by both and stays.
        let (count, bytes) = exclusive_objects(&old).unwrap();
        assert_eq!(count, 2);
        assert!(bytes > 0);
        let staged = |name: &str, age: std::time::Duration| {
            let path = cache
                .join("objects")
                .join(format!("{OBJECT_STAGING_PREFIX}{name}"));
            fs::write(&path, b"partial").unwrap();
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - age)
                .unwrap();
            path
        };
        let abandoned = staged("abandoned", ABANDONED_OBJECT_WRITE * 2);
        let in_flight = staged("in-flight", std::time::Duration::ZERO);

        let before = prune_in_batches(&cache, 1).unwrap();
        assert_eq!(before.removed_objects, 1, "only the abandoned write");
        assert!(!abandoned.exists());
        assert!(
            in_flight.exists(),
            "a recent write may still be a capture's"
        );
        fs::remove_file(&in_flight).unwrap();
        assert_eq!(before.kept_objects, 4);

        fs::remove_dir_all(&old).unwrap();
        let after = prune_in_batches(&cache, 1).unwrap();
        assert_eq!(after.removed_objects, 2);
        assert_eq!(after.removed_bytes, bytes);
        assert_eq!(after.kept_objects, 2);
        assert_eq!(fs::read_dir(cache.join("objects")).unwrap().count(), 2);

        let restored = root.path().join("restored");
        materialize(&new, &restored).unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            second
        );
        // Nothing left to reclaim, and a missing store is empty.
        assert_eq!(prune_in_batches(&cache, 1000).unwrap().removed_objects, 0);
        assert_eq!(
            prune_in_batches(&root.path().join("absent"), 10).unwrap(),
            PruneStats::default()
        );
    }

    #[test]
    fn removing_lineage_forgets_only_that_checkpoint() {
        let root = tempfile::tempdir().unwrap();
        let record = |id: &str| LineageRecord {
            id: id.into(),
            parent: None,
            machine: "vm".into(),
            created_at: "2026-10-24T00:00:00Z".into(),
            path: root.path().join(id).to_string_lossy().into_owned(),
        };
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        record_lineage(root.path(), &record(&a)).unwrap();
        record_lineage(root.path(), &record(&b)).unwrap();
        assert!(remove_lineage(root.path(), &a).unwrap());
        assert!(!remove_lineage(root.path(), &a).unwrap());
        assert!(!remove_lineage(root.path(), "../escape").unwrap());
        assert!(find_lineage(root.path(), &a).unwrap().is_none());
        assert_eq!(find_lineage(root.path(), &b).unwrap(), Some(record(&b)));
    }

    fn manifest() -> PackManifest {
        PackManifest::new(
            "vm://test".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        )
    }

    fn capture(cache: &Path, directory: &Path, bytes: &[u8]) -> WriteStats {
        fs::create_dir(directory).unwrap();
        let mut writer = Writer::new(cache, directory).unwrap();
        let file = writer
            .ingest(
                "checkpoint/memory.bin",
                bytes.len() as u64,
                0o600,
                &mut &*bytes,
            )
            .unwrap();
        writer.finish(directory, manifest(), vec![file]).unwrap()
    }

    #[test]
    fn sparse_runtime_memory_skips_whole_holes_and_restores_exact_bytes() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        fs::create_dir(&saved).unwrap();
        let mut writer = Writer::new(&root.path().join("cache"), &saved).unwrap();
        let logical = 4 * CHUNK_SIZE as u64 + 17;
        let ranges = [
            (1024_u64, 512_u64),
            (3 * CHUNK_SIZE as u64 - 512, 1024),
            (3 * CHUNK_SIZE as u64 + 1024, 513),
        ];
        let mut wire = b"SMOLCKS1".to_vec();
        wire.extend_from_slice(&3_u32.to_le_bytes());
        wire.extend_from_slice(&3_u32.to_le_bytes());
        wire.extend_from_slice(b"cpumapSMOLRSP1");
        wire.extend_from_slice(&logical.to_le_bytes());
        wire.extend_from_slice(&4_u32.to_le_bytes());
        for (offset, len) in ranges.into_iter().chain([(logical, 0)]) {
            wire.extend_from_slice(&offset.to_le_bytes());
            wire.extend_from_slice(&len.to_le_bytes());
        }
        wire.extend_from_slice(&[0xA5; 512]);
        wire.extend_from_slice(&[0xC3; 1024]);
        wire.extend_from_slice(&[0x5A; 513]);
        wire.extend_from_slice(format!("OK saved ({logical} bytes, 1 regions)\n").as_bytes());

        let mut input = wire.as_slice();
        let mut stream =
            smolvm_pack::checkpoint_stream::CheckpointStream::read(&mut input, logical).unwrap();
        let file = writer.ingest_sparse_memory(&mut stream).unwrap();
        assert_eq!(file.chunks.len(), 5);
        assert!(file.chunks[1].is_none());
        let stats = writer.finish(&saved, manifest(), vec![file]).unwrap();
        assert_eq!(stats.zero_bytes, CHUNK_SIZE as u64 + 17);
        let restored = root.path().join("restored");
        materialize(&saved, &restored).unwrap();
        let bytes = fs::read(restored.join("checkpoint/memory.bin")).unwrap();
        assert_eq!(bytes.len(), logical as usize);
        assert!(bytes[..1024].iter().all(|byte| *byte == 0));
        assert_eq!(&bytes[1024..1536], &[0xA5; 512]);
        assert_eq!(
            &bytes[3 * CHUNK_SIZE - 512..3 * CHUNK_SIZE + 512],
            &[0xC3; 1024]
        );
        assert_eq!(
            &bytes[3 * CHUNK_SIZE + 1024..3 * CHUNK_SIZE + 1537],
            &[0x5A; 513]
        );
        assert!(bytes[3 * CHUNK_SIZE + 1537..].iter().all(|byte| *byte == 0));
    }

    fn lineage_manifest(id: &str, parent: Option<&str>, created_at: &str) -> PackManifest {
        use smolvm_pack::format::{
            CheckpointAsset, CheckpointCpuContract, CheckpointLineage, PortableCheckpointManifest,
        };
        let mut manifest = manifest();
        let asset = |path: &str| CheckpointAsset {
            path: path.into(),
            size: 0,
            sha256: String::new(),
        };
        manifest.checkpoint = Some(PortableCheckpointManifest {
            memory_kept_beside: false,
            volumes: Vec::new(),
            host_mounts: Vec::new(),
            remote_volumes: Vec::new(),
            version: 1,
            runtime_abi: "test".into(),
            host_platform: "linux/amd64".into(),
            cpu_contract: CheckpointCpuContract::LinuxKvmIntelPortableV1,
            cpus: 1,
            memory_mib: 64,
            gpu_window_mib: None,
            storage_gib: None,
            overlay_gib: None,
            disk_durability: None,
            device_profile: "test".into(),
            state: asset("checkpoint/checkpoint.bin"),
            memory: asset("checkpoint/memory.bin"),
            layout: asset("checkpoint/layout.json"),
            disks: Vec::new(),
            workload: None,
            network: None,
            packed_layers: None,
            host_image: None,
            lineage: Some(CheckpointLineage {
                id: id.into(),
                parent: parent.map(str::to_string),
                machine: "m".into(),
                created_at: created_at.into(),
            }),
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
        });
        manifest
    }

    /// A delta carries only the objects its base lacks, completes from that
    /// base, and materializes to the exact bytes, linking unchanged files and
    /// reusing unchanged chunks from the base's tree wherever they sit.
    #[test]
    fn delta_export_completes_from_base_and_materializes_exact_bytes() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let parent_id = "a".repeat(32);
        let child_id = "b".repeat(32);
        let pattern = |seed: u8, len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| {
                    ((i as u64 * 2654435761 + (seed as u64 + (i / CHUNK_SIZE) as u64 * 17) * 97)
                        >> 7) as u8
                })
                .collect()
        };
        let disk = pattern(1, 3 * CHUNK_SIZE + 5);
        let parent_memory = pattern(2, 4 * CHUNK_SIZE);
        let mut child_memory = parent_memory.clone();
        child_memory[2 * CHUNK_SIZE + 9] ^= 0xff;
        let store = |directory: &Path, id: &str, parent: Option<&str>, files: &[(&str, &[u8])]| {
            fs::create_dir(directory).unwrap();
            let mut writer = Writer::new(&cache, directory).unwrap();
            let stored = files
                .iter()
                .map(|(path, bytes)| {
                    writer
                        .ingest(path, bytes.len() as u64, 0o444, &mut &**bytes)
                        .unwrap()
                })
                .collect();
            writer
                .finish(directory, lineage_manifest(id, parent, "t"), stored)
                .unwrap();
        };
        let parent = root.path().join("parent");
        store(
            &parent,
            &parent_id,
            None,
            &[
                ("disks/0", &disk),
                ("checkpoint/memory.bin", &parent_memory),
            ],
        );
        // The disk moves down the chain: same bytes, new path.
        let child = root.path().join("child");
        store(
            &child,
            &child_id,
            Some(&parent_id),
            &[("disks/1", &disk), ("checkpoint/memory.bin", &child_memory)],
        );
        let delta = root.path().join("delta.checkpoint");
        let stats = export_chunked(&child, Some(&parent), &delta, |_| {}).unwrap();
        assert_eq!(stats.objects, 1, "only the changed chunk travels");
        assert!(stats.base_objects >= 6);
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&delta).unwrap();
        let manifest = smolvm_pack::packer::read_manifest_from_sidecar(&delta).unwrap();
        let base = manifest.checkpoint.unwrap().base.unwrap();
        assert_eq!(base.id, parent_id);
        assert_eq!(base.index_sha256, index_digest(&parent).unwrap());

        let unpacked = root.path().join("unpacked");
        smolvm_pack::extract::unpack_checkpoint_history(&delta, &footer, &unpacked).unwrap();
        assert!(!missing_objects(&unpacked).unwrap().is_empty());
        complete_from_base(&unpacked, &parent).unwrap();
        assert!(missing_objects(&unpacked).unwrap().is_empty());

        let parent_tree = root.path().join("parent-tree");
        materialize_over(&parent, &parent_tree, None).unwrap();
        let child_tree = root.path().join("child-tree");
        let stats =
            materialize_over(&unpacked, &child_tree, Some((&parent, &parent_tree))).unwrap();
        assert_eq!(stats.linked_files, 1);
        assert_eq!(stats.written_chunks, 1);
        assert_eq!(stats.copied_chunks, 3);
        assert_eq!(fs::read(child_tree.join("disks/1")).unwrap(), disk);
        assert_eq!(
            fs::read(child_tree.join("checkpoint/memory.bin")).unwrap(),
            child_memory
        );

        // A delta whose base lacks an object it needs does not complete.
        let other = root.path().join("unpacked-other");
        smolvm_pack::extract::unpack_checkpoint_history(&delta, &footer, &other).unwrap();
        let empty = root.path().join("empty");
        fs::create_dir_all(empty.join("objects")).unwrap();
        assert!(complete_from_base(&other, &empty).is_err());
    }

    /// A deferred-sync export changes only when the bytes reach the disk:
    /// the artifact is byte-for-byte the one a synced export writes, so every
    /// reader (other hosts, older engines) sees the same checkpoint.
    #[test]
    fn a_deferred_sync_export_writes_the_same_artifact() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let directory = root.path().join("stored");
        fs::create_dir(&directory).unwrap();
        let chunks = |base: u8, count: usize| -> Vec<u8> {
            (0..count)
                .flat_map(|i| vec![base + i as u8; CHUNK_SIZE])
                .collect()
        };
        let disk = chunks(10, 3);
        let memory = chunks(20, 2);
        let mut writer = Writer::new(&cache, &directory).unwrap();
        let stored = [
            ("checkpoint/disks/storage/0", &disk),
            ("checkpoint/memory.bin", &memory),
        ]
        .iter()
        .map(|(path, bytes)| {
            writer
                .ingest(path, bytes.len() as u64, 0o600, &mut bytes.as_slice())
                .unwrap()
        })
        .collect();
        writer
            .finish(
                &directory,
                lineage_manifest(&"d".repeat(32), None, "t"),
                stored,
            )
            .unwrap();

        let synced = root.path().join("synced.checkpoint");
        let deferred = root.path().join("deferred.checkpoint");
        // An archive records the second its files were staged in, so only two
        // exports made within one are the same bytes.
        let second = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        let (a, b) = loop {
            let started = second();
            let a = export_chunked(&directory, None, &synced, |_| {}).unwrap();
            let b = export_chunked_deferred_sync(&directory, None, &deferred, |_| {}).unwrap();
            if second() == started {
                break (a, b);
            }
            fs::remove_file(&synced).unwrap();
            fs::remove_file(&deferred).unwrap();
        };
        assert_eq!(a.bytes, b.bytes, "the same size is reported");
        assert_eq!(a.objects, b.objects);
        assert_eq!(
            fs::read(&synced).unwrap(),
            fs::read(&deferred).unwrap(),
            "the same bytes are written"
        );
    }

    #[test]
    fn a_chunked_export_carries_the_index_then_ram_then_disks_in_order() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let directory = root.path().join("stored");
        fs::create_dir(&directory).unwrap();
        // Distinct chunks: disk chunk i holds 10 + i, RAM chunk i holds 20 + i.
        let chunks = |base: u8, count: usize| -> Vec<u8> {
            (0..count)
                .flat_map(|i| vec![base + i as u8; CHUNK_SIZE])
                .collect()
        };
        let disk = chunks(10, 3);
        let memory = chunks(20, 2);
        let mut writer = Writer::new(&cache, &directory).unwrap();
        // The disk is ingested first, so the index lists it before RAM.
        let stored = [
            ("checkpoint/disks/storage/0", &disk),
            ("checkpoint/memory.bin", &memory),
        ]
        .iter()
        .map(|(path, bytes)| {
            writer
                .ingest(path, bytes.len() as u64, 0o600, &mut bytes.as_slice())
                .unwrap()
        })
        .collect();
        writer
            .finish(
                &directory,
                lineage_manifest(&"c".repeat(32), None, "t"),
                stored,
            )
            .unwrap();

        let file = root.path().join("out.checkpoint");
        export_chunked(&directory, None, &file, |_| {}).unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&file).unwrap();
        let payload = File::open(&file).unwrap().take(footer.assets_size);
        let mut archive = tar::Archive::new(zstd::stream::Decoder::new(payload).unwrap());
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name != "layers" && name != "layers/")
            .collect();
        let index = read_index(&directory).unwrap();
        let hashes_of = |path: &str| -> Vec<String> {
            let file = index.files.iter().find(|f| f.path == path).unwrap();
            file.chunks
                .iter()
                .flatten()
                .map(|hash| format!("objects/{hash}"))
                .collect()
        };
        let mut expected = vec![INDEX.to_string(), "objects".to_string()];
        expected.extend(hashes_of("checkpoint/memory.bin"));
        expected.extend(hashes_of("checkpoint/disks/storage/0"));
        let names: Vec<String> = names
            .into_iter()
            .map(|name| name.trim_end_matches('/').to_string())
            .collect();
        assert_eq!(names, expected);
    }

    /// A stored checkpoint with a 3-chunk storage disk and 2-chunk RAM, and
    /// its chunked export.
    fn exported_checkpoint(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let cache = root.join("cache");
        let directory = root.join("stored");
        fs::create_dir(&directory).unwrap();
        let chunks = |base: u8, count: usize| -> Vec<u8> {
            (0..count)
                .flat_map(|i| vec![base + i as u8; CHUNK_SIZE])
                .collect()
        };
        let disk = chunks(10, 3);
        let memory = chunks(20, 2);
        let mut writer = Writer::new(&cache, &directory).unwrap();
        let stored = [
            ("checkpoint/disks/storage/0", &disk),
            ("checkpoint/memory.bin", &memory),
        ]
        .iter()
        .map(|(path, bytes)| {
            writer
                .ingest(path, bytes.len() as u64, 0o600, &mut bytes.as_slice())
                .unwrap()
        })
        .collect();
        writer
            .finish(
                &directory,
                lineage_manifest(&"c".repeat(32), None, "t"),
                stored,
            )
            .unwrap();
        let file = root.join("out.checkpoint");
        export_chunked(&directory, None, &file, |_| {}).unwrap();
        (directory, file)
    }

    fn payload_of(file: &Path) -> io::Take<File> {
        let footer = smolvm_pack::packer::read_footer_from_sidecar(file).unwrap();
        File::open(file).unwrap().take(footer.assets_size)
    }

    #[test]
    fn a_streamed_import_is_ready_before_its_disks_arrive_and_completes() {
        let root = tempfile::tempdir().unwrap();
        let (stored, file) = exported_checkpoint(root.path());
        let index = read_index(&stored).unwrap();
        let disk_objects: Vec<String> = index
            .files
            .iter()
            .filter(|f| is_served_disk(&f.path))
            .flat_map(|f| f.chunks.iter().flatten().cloned())
            .collect();
        let target = root.path().join("published");
        let present_at_ready = std::cell::Cell::new(None);
        let indexed = std::cell::Cell::new(false);
        let mode = |path: &Path| {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        unpack_streamed(
            payload_of(&file),
            &target,
            &|path| !is_served_disk(path),
            |directory| {
                assert!(directory.join(INDEX).is_file());
                // Published while it fills, so closed to other users from the start.
                assert_eq!(mode(directory), 0o700);
                indexed.set(true);
                Ok(())
            },
            || {
                assert!(is_importing(&target));
                let present = disk_objects
                    .iter()
                    .filter(|hash| target.join("objects").join(hash).exists())
                    .count();
                present_at_ready.set(Some(present));
            },
        )
        .unwrap();
        assert!(indexed.get());
        // Only the disk's header is in when the restore may go on.
        assert_eq!(
            present_at_ready.get(),
            Some(1),
            "ready before the disk's body"
        );
        assert!(!is_importing(&target));
        assert!(missing_objects(&target).unwrap().is_empty());
        // Objects get the mode a capture writes them with, whatever the umask.
        for object in fs::read_dir(target.join("objects")).unwrap() {
            assert_eq!(mode(&object.unwrap().path()), 0o600);
        }
        let tree = root.path().join("tree");
        materialize_over(&target, &tree, None).unwrap();
        let original = root.path().join("original");
        materialize_over(&stored, &original, None).unwrap();
        for file in ["checkpoint/memory.bin", "checkpoint/disks/storage/0"] {
            assert_eq!(
                fs::read(tree.join(file)).unwrap(),
                fs::read(original.join(file)).unwrap()
            );
        }
        assert!(fs::read_dir(target.join("objects")).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".part-")));
    }

    #[test]
    fn a_streamed_import_cut_short_is_marked_failed_and_kept() {
        let root = tempfile::tempdir().unwrap();
        let (_, file) = exported_checkpoint(root.path());
        let mut payload = Vec::new();
        payload_of(&file).read_to_end(&mut payload).unwrap();
        payload.truncate(payload.len() / 2);
        let target = root.path().join("published");
        let error =
            unpack_streamed(&payload[..], &target, &|_| true, |_| Ok(()), || {}).unwrap_err();
        assert!(!error.to_string().is_empty());
        assert!(target.join(IMPORT_FAILED).exists());
        assert!(is_importing(&target));
    }

    #[test]
    fn a_streamed_import_stopped_partway_resumes_from_the_same_file() {
        let root = tempfile::tempdir().unwrap();
        // Data that does not compress, so a cut partway through the file falls
        // partway through its objects.
        let noise = |seed: u64, len: usize| -> Vec<u8> {
            let mut state = seed;
            (0..len)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (state >> 33) as u8
                })
                .collect()
        };
        let cache = root.path().join("cache");
        let stored = root.path().join("stored");
        fs::create_dir(&stored).unwrap();
        let mut writer = Writer::new(&cache, &stored).unwrap();
        let disk = noise(1, 4 * CHUNK_SIZE);
        let memory = noise(2, 2 * CHUNK_SIZE);
        let files = [
            ("checkpoint/disks/storage/0", &disk),
            ("checkpoint/memory.bin", &memory),
        ]
        .iter()
        .map(|(path, bytes)| {
            writer
                .ingest(path, bytes.len() as u64, 0o600, &mut bytes.as_slice())
                .unwrap()
        })
        .collect();
        writer
            .finish(&stored, lineage_manifest(&"d".repeat(32), None, "t"), files)
            .unwrap();
        let file = root.path().join("noise.checkpoint");
        export_chunked(&stored, None, &file, |_| {}).unwrap();
        let mut payload = Vec::new();
        payload_of(&file).read_to_end(&mut payload).unwrap();
        let target = root.path().join("published");
        // The process stops partway: the import is left marked as running,
        // with a partial object, and not failed.
        let _ = unpack_streamed(
            &payload[..payload.len() * 3 / 5],
            &target,
            &|_| true,
            |_| Ok(()),
            || {},
        );
        fs::remove_file(target.join(IMPORT_FAILED)).unwrap();
        fs::write(target.join("objects").join(".part-leftover"), b"half").unwrap();
        assert!(is_importing(&target));
        assert!(!missing_objects(&target).unwrap().is_empty());

        resume_streamed(&payload[..], &target).unwrap();
        assert!(!is_importing(&target));
        assert!(missing_objects(&target).unwrap().is_empty());
        assert!(!target.join("objects").join(".part-leftover").exists());
        let tree = root.path().join("tree");
        materialize_over(&target, &tree, None).unwrap();
        let original = root.path().join("original");
        materialize_over(&stored, &original, None).unwrap();
        for path in ["checkpoint/memory.bin", "checkpoint/disks/storage/0"] {
            assert_eq!(
                fs::read(tree.join(path)).unwrap(),
                fs::read(original.join(path)).unwrap()
            );
        }
        // Nothing to resume once complete.
        assert!(resume_streamed(&payload[..], &target).is_err());
    }

    #[test]
    fn checkpoint_paths_have_one_spelling() {
        for bad in ["", "file/", "dir//file", "dir/./file", "dir\\file"] {
            assert!(!safe_relative(bad));
        }
        assert!(safe_relative("checkpoint/disks/storage/data"));
    }

    #[test]
    fn a_stream_cannot_publish_the_same_index_twice() {
        let root = tempfile::tempdir().unwrap();
        let (stored, _) = exported_checkpoint(root.path());
        let mut archive = tar::Builder::new(Vec::new());
        for _ in 0..2 {
            archive
                .append_path_with_name(stored.join(INDEX), INDEX)
                .unwrap();
        }
        let bytes = zstd::encode_all(archive.into_inner().unwrap().as_slice(), 1).unwrap();
        let target = root.path().join("destination");
        let error =
            unpack_streamed(bytes.as_slice(), &target, &|_| true, |_| Ok(()), || {}).unwrap_err();
        assert!(
            error.to_string().contains("duplicate checkpoint index"),
            "{error}"
        );
    }

    #[test]
    fn a_streamed_import_accepts_a_file_in_name_order() {
        let root = tempfile::tempdir().unwrap();
        let (stored, _) = exported_checkpoint(root.path());
        // What an older smolvm wrote: the objects sorted by name.
        let file = root.path().join("unordered.checkpoint");
        {
            let staging = root.path().join("staging");
            fs::create_dir_all(staging.join("objects")).unwrap();
            fs::copy(stored.join(INDEX), staging.join(INDEX)).unwrap();
            for entry in fs::read_dir(stored.join("objects")).unwrap() {
                let entry = entry.unwrap();
                fs::copy(
                    entry.path(),
                    staging.join("objects").join(entry.file_name()),
                )
                .unwrap();
            }
            let manifest = read_index(&stored).unwrap().manifest;
            let collector = smolvm_pack::assets::AssetCollector::new(staging).unwrap();
            smolvm_pack::packer::Packer::new(manifest)
                .with_asset_collector(collector)
                .pack_artifact(&file)
                .unwrap();
        }
        let target = root.path().join("published");
        let ready = std::cell::Cell::new(false);
        unpack_streamed(
            payload_of(&file),
            &target,
            &|_| true,
            |_| Ok(()),
            || ready.set(true),
        )
        .unwrap();
        assert!(ready.get());
        assert!(missing_objects(&target).unwrap().is_empty());
    }

    #[test]
    fn a_streamed_import_is_held_to_the_extraction_limits() {
        let root = tempfile::tempdir().unwrap();
        let (stored, _) = exported_checkpoint(root.path());
        // A whole checkpoint, padded with objects its index does not name.
        let file = root.path().join("padded.checkpoint");
        {
            let staging = root.path().join("staging");
            fs::create_dir_all(staging.join("objects")).unwrap();
            fs::copy(stored.join(INDEX), staging.join(INDEX)).unwrap();
            for entry in fs::read_dir(stored.join("objects")).unwrap() {
                let entry = entry.unwrap();
                fs::copy(
                    entry.path(),
                    staging.join("objects").join(entry.file_name()),
                )
                .unwrap();
            }
            for number in 0..64 {
                let name = format!("{number:064x}");
                fs::write(staging.join("objects").join(name), [0; 4096]).unwrap();
            }
            let manifest = read_index(&stored).unwrap().manifest;
            let collector = smolvm_pack::assets::AssetCollector::new(staging).unwrap();
            smolvm_pack::packer::Packer::new(manifest)
                .with_asset_collector(collector)
                .pack_artifact(&file)
                .unwrap();
        }
        // What the file carries.
        let carried = {
            let mut archive =
                tar::Archive::new(zstd::stream::Decoder::new(payload_of(&file)).unwrap());
            let sizes: Vec<u64> = archive
                .entries()
                .unwrap()
                .map(|entry| entry.unwrap().size())
                .collect();
            StreamLimits {
                entries: sizes.len() as u64,
                bytes: sizes.iter().sum(),
            }
        };
        assert!(carried.bytes > 64 * 4096);
        // The files an import left in `target`, and their bytes.
        let written = |target: &Path| -> (u64, u64) {
            let objects = fs::read_dir(target.join("objects")).unwrap();
            objects
                .map(|entry| entry.unwrap().metadata().unwrap().len())
                .chain(fs::metadata(target.join(INDEX)).map(|index| index.len()))
                .fold((0, 0), |(files, bytes), len| (files + 1, bytes + len))
        };
        let unpack = |target: &Path, limits: StreamLimits| {
            unpack_streamed_into(
                payload_of(&file),
                target,
                &|_| true,
                |_| Ok(()),
                || {},
                limits,
            )
        };

        let target = root.path().join("bytes");
        let limits = StreamLimits {
            bytes: carried.bytes - 1,
            ..carried
        };
        let error = unpack(&target, limits).unwrap_err().to_string();
        assert!(error.contains("SMOLVM_PACK_MAX_EXTRACT_BYTES"), "{error}");
        let (_, bytes) = written(&target);
        assert!(bytes <= limits.bytes, "{bytes} bytes written");

        let target = root.path().join("half");
        let limits = StreamLimits {
            bytes: carried.bytes / 2,
            ..carried
        };
        assert!(unpack(&target, limits).is_err());
        let (_, bytes) = written(&target);
        assert!(bytes <= limits.bytes, "{bytes} bytes written");

        let target = root.path().join("entries");
        let limits = StreamLimits {
            entries: carried.entries - 1,
            ..carried
        };
        let error = unpack(&target, limits).unwrap_err().to_string();
        assert!(error.contains("SMOLVM_PACK_MAX_ENTRIES"), "{error}");
        let (files, _) = written(&target);
        assert!(files <= limits.entries, "{files} files written");

        // Within both, the file is taken as before, as it is under the
        // limits an import reads from the environment.
        let target = root.path().join("within");
        unpack(&target, carried).unwrap();
        assert!(missing_objects(&target).unwrap().is_empty());
        let target = root.path().join("published");
        unpack_streamed(payload_of(&file), &target, &|_| true, |_| Ok(()), || {}).unwrap();
        assert!(!is_importing(&target));
    }

    #[test]
    fn a_sibling_with_no_recorded_ancestor_builds_over_the_tree_it_shares_most_with() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let store = |directory: &Path, files: &[(&str, &[u8])]| {
            fs::create_dir(directory).unwrap();
            let mut writer = Writer::new(&cache, directory).unwrap();
            let stored = files
                .iter()
                .map(|(path, bytes)| {
                    writer
                        .ingest(path, bytes.len() as u64, 0o600, &mut &**bytes)
                        .unwrap()
                })
                .collect();
            writer.finish(directory, manifest(), stored).unwrap();
        };
        let pattern = |seed: u8, len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| (i / 4096) as u8 ^ seed ^ (i % 251) as u8)
                .collect()
        };
        // Two branches of one machine: the same disk, their own memory.
        let disk = pattern(7, 6 * CHUNK_SIZE);
        let mut changed_disk = disk.clone();
        changed_disk[CHUNK_SIZE + 9] ^= 0xFF;
        let first = root.path().join("first");
        store(
            &first,
            &[
                ("disks/0", &disk),
                ("checkpoint/memory.bin", &pattern(1, 2 * CHUNK_SIZE)),
            ],
        );
        let unrelated = root.path().join("unrelated");
        store(&unrelated, &[("disks/0", &pattern(99, 3 * CHUNK_SIZE))]);
        let second = root.path().join("second");
        let second_memory = pattern(2, 2 * CHUNK_SIZE);
        store(
            &second,
            &[
                ("disks/1", &changed_disk),
                ("checkpoint/memory.bin", &second_memory),
            ],
        );

        let library = root.path().join("bases");
        let alive = |tree: &Path| tree.is_dir();
        assert!(closest_base(&library, &second, alive).unwrap().is_none());
        let first_tree = root.path().join("first-tree");
        materialize_over(&first, &first_tree, None).unwrap();
        remember_base(&library, &first, &first_tree, 8).unwrap();
        let unrelated_tree = root.path().join("unrelated-tree");
        materialize_over(&unrelated, &unrelated_tree, None).unwrap();
        remember_base(&library, &unrelated, &unrelated_tree, 8).unwrap();
        // The first branch's stored checkpoint is forgotten; its tree stays.
        fs::remove_dir_all(&first).unwrap();

        let (entry, tree, score) = closest_base(&library, &second, alive).unwrap().unwrap();
        assert_eq!(tree, first_tree);
        assert!(
            score > 0.4,
            "5 of the 11 distinct chunks are shared, estimated {score}"
        );
        let second_tree = root.path().join("second-tree");
        let stats = materialize_over(&second, &second_tree, Some((&entry, &tree))).unwrap();
        assert_eq!(
            stats.copied_chunks, 5,
            "every unchanged disk chunk comes from the sibling"
        );
        assert_eq!(
            stats.written_chunks,
            1 + 2,
            "the changed chunk and the memory"
        );
        assert_eq!(fs::read(second_tree.join("disks/1")).unwrap(), changed_disk);
        assert_eq!(
            fs::read(second_tree.join("checkpoint/memory.bin")).unwrap(),
            second_memory
        );

        // A tree that is gone is never offered and its entry is dropped.
        fs::remove_dir_all(&first_tree).unwrap();
        assert!(closest_base(&library, &second, alive).unwrap().is_none());
        assert_eq!(fs::read_dir(&library).unwrap().count(), 1);
        // The library keeps only the most recently used entries.
        remember_base(&library, &second, &second_tree, 1).unwrap();
        assert_eq!(fs::read_dir(&library).unwrap().count(), 1);
    }

    /// Capture `bytes` as generation `id`, retaining `parent`'s generations.
    fn capture_generation(
        cache: &Path,
        directory: &Path,
        bytes: &[u8],
        id: &str,
        parent: Option<&Path>,
        created_at: &str,
    ) -> usize {
        fs::create_dir(directory).unwrap();
        let mut writer = Writer::new(cache, directory).unwrap();
        let file = writer
            .ingest(
                "checkpoint/memory.bin",
                bytes.len() as u64,
                0o600,
                &mut &*bytes,
            )
            .unwrap();
        let retained = match parent {
            Some(parent) => writer.retain_generations(directory, parent, 32).unwrap(),
            None => 0,
        };
        let parent_id = parent.and_then(|p| lineage_of(p).unwrap().first().map(|g| g.id.clone()));
        writer
            .finish(
                directory,
                lineage_manifest(id, parent_id.as_deref(), created_at),
                vec![file],
            )
            .unwrap();
        retained
    }

    /// The history export moves objects into its staging tree by name and
    /// the packer dereferences links, so an object that is a symlink would put
    /// the target's bytes into the file: it is refused like any other object
    /// that is not a regular file.
    #[test]
    #[cfg(unix)]
    fn a_history_export_refuses_an_object_that_is_not_a_regular_file() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let (first, second) = (root.path().join("first"), root.path().join("second"));
        capture_generation(&cache, &first, &[1u8; 64], G1, None, "2026-01-01T00:00:00Z");
        capture_generation(
            &cache,
            &second,
            &[2u8; 64],
            G2,
            Some(&first),
            "2026-01-02T00:00:00Z",
        );
        let outside = root.path().join("outside");
        fs::write(&outside, b"host secret").unwrap();
        let hash = read_index(&second).unwrap().files[0].chunks[0]
            .clone()
            .unwrap();
        let object = second.join("objects").join(&hash);
        fs::remove_file(&object).unwrap();
        std::os::unix::fs::symlink(&outside, &object).unwrap();
        let file = root.path().join("history.checkpoint");
        let error = export_with_history(&second, 32, &file, |_| {}).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("not a regular file"), "{error}");
        assert!(!file.exists());
    }

    const G1: &str = "11111111111111111111111111111111";
    const G2: &str = "22222222222222222222222222222222";
    const G3: &str = "33333333333333333333333333333333";

    #[test]
    #[cfg(unix)]
    fn a_checkpoint_retains_its_ancestors_and_restores_any_of_them() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let first = root.path().join("first");
        let second = root.path().join("second");
        let third = root.path().join("third");
        let a = vec![0x11u8; CHUNK_SIZE + 10];
        let mut b = a.clone();
        b[CHUNK_SIZE + 3] = 0x22; // only the second chunk changes
        let c = vec![0x33u8; CHUNK_SIZE / 2];

        assert_eq!(
            capture_generation(&cache, &first, &a, G1, None, "2026-01-01T00:00:00Z"),
            0
        );
        assert_eq!(
            capture_generation(
                &cache,
                &second,
                &b,
                G2,
                Some(&first),
                "2026-01-02T00:00:00Z"
            ),
            1
        );
        assert_eq!(
            capture_generation(
                &cache,
                &third,
                &c,
                G3,
                Some(&second),
                "2026-01-03T00:00:00Z"
            ),
            2
        );

        let chain: Vec<(String, Option<String>, bool)> = lineage_of(&third)
            .unwrap()
            .into_iter()
            .map(|g| (g.id, g.parent, g.retained))
            .collect();
        assert_eq!(
            chain,
            vec![
                (G3.into(), Some(G2.into()), false),
                (G2.into(), Some(G1.into()), true),
                (G1.into(), None, true),
            ]
        );
        // The newest checkpoint alone can restore every generation, even after
        // the older directories are gone.
        fs::remove_dir_all(&first).unwrap();
        fs::remove_dir_all(&second).unwrap();
        assert_eq!(resolve_generation(&third, "~0").unwrap(), None);
        assert_eq!(resolve_generation(&third, "~1").unwrap(), Some(G2.into()));
        assert_eq!(
            resolve_generation(&third, "11111111").unwrap(),
            Some(G1.into())
        );
        assert!(resolve_generation(&third, "~3").is_err());
        assert!(resolve_generation(&third, "zz").is_err());
        // An unquoted ~2 that zsh expanded into a directory path.
        let expanded = resolve_generation(&third, "/Users/me/src").unwrap_err();
        assert!(expanded.to_string().contains("quote it as --at '~N'"));
        for (generation, expected) in [(Some(G1), &a), (Some(G2), &b)] {
            let out = root.path().join(format!("restore-{}", generation.unwrap()));
            materialize_generation(&third, generation, &out, None).unwrap();
            assert_eq!(
                fs::read(out.join("checkpoint/memory.bin")).unwrap(),
                *expected
            );
        }
        let own = root.path().join("restore-own");
        materialize(&third, &own).unwrap();
        assert_eq!(fs::read(own.join("checkpoint/memory.bin")).unwrap(), c);
        assert_eq!(
            read_manifest_at(&third, Some(G1))
                .unwrap()
                .checkpoint
                .unwrap()
                .lineage
                .unwrap()
                .id,
            G1
        );
    }

    #[test]
    fn adoption_takes_only_indexed_objects_that_hash_to_their_names() {
        let root = tempfile::tempdir().unwrap();
        let objects = root.path().join("objects");
        let saved = root.path().join("saved");
        capture(&objects, &saved, &vec![0x5A; 2 * CHUNK_SIZE + 17]);
        let index = read_index(&saved).unwrap();
        let named = own_objects(&index).len();
        // a planted object no index names is never adopted
        fs::write(saved.join("objects").join("f".repeat(64)), b"stray").unwrap();
        let store = root.path().join("store");
        assert_eq!(adopt_objects(&store, &saved).unwrap(), named);
        assert!(!store.join("objects").join("f".repeat(64)).exists());

        // an object whose bytes are another chunk's is refused
        let forged = root.path().join("forged");
        capture(&objects, &forged, &vec![0x33; CHUNK_SIZE]);
        let forged_hash = own_objects(&read_index(&forged).unwrap())
            .into_iter()
            .next()
            .unwrap()
            .to_string();
        let other = root.path().join("other");
        capture(&objects, &other, &vec![0x77; CHUNK_SIZE]);
        let other_hash = own_objects(&read_index(&other).unwrap())
            .into_iter()
            .next()
            .unwrap()
            .to_string();
        fs::remove_file(forged.join("objects").join(&forged_hash)).unwrap();
        fs::copy(
            other.join("objects").join(&other_hash),
            forged.join("objects").join(&forged_hash),
        )
        .unwrap();
        let fresh = root.path().join("fresh-store");
        assert!(adopt_objects(&fresh, &forged).is_err());
        assert!(!fresh.join("objects").join(&forged_hash).exists());
    }

    #[test]
    #[cfg(unix)]
    fn retained_generations_survive_prune_and_a_depth_limit_holds() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let first = root.path().join("first");
        let second = root.path().join("second");
        let third = root.path().join("third");
        capture_generation(&cache, &first, &[1u8; 64], G1, None, "2026-01-01T00:00:00Z");
        capture_generation(
            &cache,
            &second,
            &[2u8; 64],
            G2,
            Some(&first),
            "2026-01-02T00:00:00Z",
        );
        fs::create_dir(&third).unwrap();
        let mut writer = Writer::new(&cache, &third).unwrap();
        let file = writer
            .ingest("checkpoint/memory.bin", 64, 0o600, &mut &[3u8; 64][..])
            .unwrap();
        assert_eq!(writer.retain_generations(&third, &second, 1).unwrap(), 1);
        writer
            .finish(
                &third,
                lineage_manifest(G3, Some(G2), "2026-01-03T00:00:00Z"),
                vec![file],
            )
            .unwrap();
        drop(writer);
        fs::remove_dir_all(&first).unwrap();
        fs::remove_dir_all(&second).unwrap();
        prune(&cache).unwrap();
        let ids: Vec<String> = lineage_of(&third)
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, vec![G3.to_string(), G2.to_string()]);
        let out = root.path().join("g2");
        materialize_at(&third, G2, &out).unwrap();
        assert_eq!(
            fs::read(out.join("checkpoint/memory.bin")).unwrap(),
            vec![2u8; 64]
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_deleted_parent_is_retained_from_whichever_checkpoint_still_holds_it() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let (first, second, third) = (
            root.path().join("first"),
            root.path().join("second"),
            root.path().join("third"),
        );
        capture_generation(&cache, &first, &[1u8; 64], G1, None, "2026-01-01T00:00:00Z");
        capture_generation(
            &cache,
            &second,
            &[2u8; 64],
            G2,
            Some(&first),
            "2026-01-02T00:00:00Z",
        );
        for (id, path, parent) in [(G1, &first, None), (G2, &second, Some(G1))] {
            record_lineage(
                &cache,
                &LineageRecord {
                    id: id.into(),
                    parent: parent.map(str::to_string),
                    machine: "m".into(),
                    created_at: "2026-01-01T00:00:00Z".into(),
                    path: path.to_string_lossy().into_owned(),
                },
            )
            .unwrap();
        }
        // A machine restored at G1 captures again after G1's directory is gone:
        // G2 still holds G1, so the new checkpoint continues from it.
        fs::remove_dir_all(&first).unwrap();
        let (source, own) = find_generation_source(&cache, G1).unwrap().unwrap();
        assert_eq!((source.as_path(), own), (second.as_path(), false));
        fs::create_dir(&third).unwrap();
        let mut writer = Writer::new(&cache, &third).unwrap();
        let file = writer
            .ingest("checkpoint/memory.bin", 64, 0o600, &mut &[3u8; 64][..])
            .unwrap();
        assert_eq!(
            writer
                .retain_generations_from(&third, &source, Some(G1), 32)
                .unwrap(),
            1
        );
        assert!(writer
            .retain_generations_from(&third, &source, Some(G3), 32)
            .is_err());
        writer
            .finish(
                &third,
                lineage_manifest(G3, Some(G1), "2026-01-03T00:00:00Z"),
                vec![file],
            )
            .unwrap();
        let ids: Vec<String> = lineage_of(&third)
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, vec![G3.to_string(), G1.to_string()]);
        let out = root.path().join("g1");
        materialize_at(&third, G1, &out).unwrap();
        assert_eq!(
            fs::read(out.join("checkpoint/memory.bin")).unwrap(),
            vec![1u8; 64]
        );
        assert_eq!(find_generation_source(&cache, G3).unwrap(), None);
    }

    #[test]
    #[cfg(unix)]
    fn a_history_file_carries_every_generation_it_was_exported_with() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let (first, second) = (root.path().join("first"), root.path().join("second"));
        let a = vec![0xAAu8; CHUNK_SIZE + 5];
        let mut b = a.clone();
        b[0] = 0xBB;
        capture_generation(&cache, &first, &a, G1, None, "2026-01-01T00:00:00Z");
        capture_generation(
            &cache,
            &second,
            &b,
            G2,
            Some(&first),
            "2026-01-02T00:00:00Z",
        );
        let file = root.path().join("history.checkpoint");
        let (bytes, carried) = export_with_history(&second, 32, &file, |manifest| {
            manifest.checkpoint.as_mut().unwrap().version = 99;
        })
        .unwrap();
        assert!(bytes > 0);
        assert_eq!(carried, 1);
        // The outer manifest is readable without unpacking and lists the history.
        let outer = smolvm_pack::packer::read_manifest_from_sidecar(&file).unwrap();
        let checkpoint = outer.checkpoint.unwrap();
        assert_eq!(
            checkpoint.payload,
            smolvm_pack::format::CheckpointLayout::Chunked
        );
        assert_eq!(checkpoint.version, 99);
        let ids: Vec<&str> = checkpoint
            .history
            .iter()
            .map(|g| g.lineage.id.as_str())
            .collect();
        assert_eq!(ids, vec![G2, G1]);
        assert_eq!(
            resolve_in(&generations_from_history(&checkpoint.history), "~1").unwrap(),
            Some(G1.to_string())
        );
        // Exactly payload, manifest and footer: nothing outside the checksum.
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&file).unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().len(),
            footer.assets_size + footer.manifest_size + smolvm_pack::format::FOOTER_SIZE as u64
        );
        assert_eq!(footer.manifest_offset, footer.assets_size);
        // Unpacked, it is a directory checkpoint again — every generation restores.
        let unpacked = root.path().join("unpacked");
        smolvm_pack::extract::unpack_checkpoint_history(&file, &footer, &unpacked).unwrap();
        check_import_entries(&unpacked).unwrap();
        let ids: Vec<String> = lineage_of(&unpacked)
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, vec![G2.to_string(), G1.to_string()]);
        let out = root.path().join("g1");
        materialize_at(&unpacked, G1, &out).unwrap();
        assert_eq!(fs::read(out.join("checkpoint/memory.bin")).unwrap(), a);
        let own = root.path().join("own");
        materialize(&unpacked, &own).unwrap();
        assert_eq!(fs::read(own.join("checkpoint/memory.bin")).unwrap(), b);
        // With nothing retained the export is the classic single-generation file.
        let single = root.path().join("single.checkpoint");
        assert_eq!(
            export_with_history(&first, 32, &single, |_| {}).unwrap().1,
            0
        );
        let outer = smolvm_pack::packer::read_manifest_from_sidecar(&single).unwrap();
        assert_eq!(
            outer.checkpoint.unwrap().payload,
            smolvm_pack::format::CheckpointLayout::Assets
        );
    }

    #[test]
    fn the_store_lineage_index_round_trips() {
        let root = tempfile::tempdir().unwrap();
        let record = LineageRecord {
            id: G1.into(),
            parent: None,
            machine: "m".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            path: "/tmp/first.smolcheckpoint".into(),
        };
        record_lineage(root.path(), &record).unwrap();
        let child = LineageRecord {
            id: G2.into(),
            parent: Some(G1.into()),
            created_at: "2026-01-02T00:00:00Z".into(),
            ..record.clone()
        };
        record_lineage(root.path(), &child).unwrap();
        assert_eq!(find_lineage(root.path(), G1).unwrap(), Some(record.clone()));
        assert_eq!(find_lineage(root.path(), "nope").unwrap(), None);
        let ids: Vec<String> = list_lineage(root.path())
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids, vec![G1.to_string(), G2.to_string()]);
        assert!(record_lineage(
            root.path(),
            &LineageRecord {
                id: "bad".into(),
                ..record
            }
        )
        .is_err());
    }

    /// A restore against a base only rewrites the chunks that differ; the
    /// result must still be exact in both directions (chunks changed, a chunk
    /// that became a hole, a hole that became data, a file that grew and one
    /// that shrank). Where the filesystem cannot clone, this degrades to a
    /// full materialization and must still be exact.
    #[test]
    fn restoring_against_a_base_is_exact_in_both_directions() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let base = root.path().join("base");
        let mut a = Vec::new();
        for index in 0..16u8 {
            a.extend(std::iter::repeat_n(index + 1, CHUNK_SIZE));
        }
        let mut b = a.clone();
        b[3 * CHUNK_SIZE..4 * CHUNK_SIZE].fill(0xAB);
        b[7 * CHUNK_SIZE..8 * CHUNK_SIZE].fill(0);
        a[12 * CHUNK_SIZE..13 * CHUNK_SIZE].fill(0);
        b.extend(std::iter::repeat_n(0xCD, CHUNK_SIZE / 2));
        let saved_a = root.path().join("saved-a");
        let saved_b = root.path().join("saved-b");
        capture(&cache, &saved_a, &a);
        capture(&cache, &saved_b, &b);

        let out_a = root.path().join("out-a");
        materialize(&saved_a, &out_a).unwrap();
        let promoted = promote_base(&saved_a, &out_a, &base).unwrap();
        let out_b = root.path().join("out-b");
        materialize_with_base(&saved_b, &out_b, Some(&base)).unwrap();
        assert_eq!(fs::read(out_b.join("checkpoint/memory.bin")).unwrap(), b);

        if promoted {
            assert!(promote_base(&saved_b, &out_b, &base).unwrap());
            assert!(base.join(INDEX).is_file());
            assert!(!base.with_extension("new").exists());
            assert!(!base.with_extension("old").exists());
        }
        let out_a2 = root.path().join("out-a2");
        materialize_with_base(&saved_a, &out_a2, Some(&base)).unwrap();
        assert_eq!(fs::read(out_a2.join("checkpoint/memory.bin")).unwrap(), a);

        // A base that is not a checkpoint at all is ignored, not an error.
        let out_a3 = root.path().join("out-a3");
        materialize_with_base(&saved_a, &out_a3, Some(&root.path().join("nope"))).unwrap();
        assert_eq!(fs::read(out_a3.join("checkpoint/memory.bin")).unwrap(), a);
    }

    #[cfg(unix)]
    #[test]
    fn readonly_base_restores_preserve_permissions_and_cached_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let objects = root.path().join("objects");
        let base = root.path().join("base");
        let original = vec![0xAB; 3 * CHUNK_SIZE];
        let mut changed = original.clone();
        changed[..CHUNK_SIZE].fill(0xCD);
        changed[CHUNK_SIZE..2 * CHUNK_SIZE].fill(0);
        let store = |name: &str, bytes: &[u8]| {
            let saved = root.path().join(name);
            capture(&objects, &saved, bytes);
            let mut index = read_index(&saved).unwrap();
            for entry in &mut index.files {
                entry.mode = 0o444;
            }
            fs::write(saved.join(INDEX), serde_json::to_vec(&index).unwrap()).unwrap();
            saved
        };
        let saved = store("saved", &original);
        let updated = store("updated", &changed);
        let first = root.path().join("first");
        materialize(&saved, &first).unwrap();
        if !promote_base(&saved, &first, &base).unwrap() {
            assert!(std::env::var_os("SMOLVM_TEST_REQUIRE_REFLINK").is_none());
            return;
        }
        let asset = "checkpoint/memory.bin";
        let cached_identity = file_identity(&base.join(asset));
        for (i, (checkpoint, expected)) in [
            (&saved, &original),
            (&updated, &changed),
            (&saved, &original),
        ]
        .into_iter()
        .enumerate()
        {
            let output = root.path().join(format!("restored-{i}"));
            materialize_with_base(checkpoint, &output, Some(&base)).unwrap();
            assert_eq!(fs::read(output.join(asset)).unwrap(), *expected);
            assert_eq!(
                fs::metadata(output.join(asset))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o444
            );
            assert_eq!(fs::read(base.join(asset)).unwrap(), original);
            assert_eq!(file_identity(&base.join(asset)), cached_identity);
            assert_eq!(
                fs::metadata(base.join(asset)).unwrap().permissions().mode() & 0o777,
                0o444
            );
        }
    }

    /// A base file whose size disagrees with the base index is not trusted:
    /// that file is written in full and the restore is still exact.
    #[test]
    fn a_base_file_of_the_wrong_size_is_written_in_full() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let base = root.path().join("base");
        let bytes: Vec<u8> = (0..8 * CHUNK_SIZE).map(|i| (i / 977) as u8).collect();
        let saved = root.path().join("saved");
        capture(&cache, &saved, &bytes);
        let out = root.path().join("out");
        materialize(&saved, &out).unwrap();
        if !promote_base(&saved, &out, &base).unwrap() {
            return;
        }
        assert!(base.join(BASE_LOCK).is_file());
        let victim = base.join("checkpoint/memory.bin");
        File::options()
            .write(true)
            .open(&victim)
            .unwrap()
            .set_len(3 * CHUNK_SIZE as u64)
            .unwrap();
        let again = root.path().join("again");
        materialize_with_base(&saved, &again, Some(&base)).unwrap();
        assert_eq!(
            fs::read(again.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }

    /// A base this process wrote and stamped is trusted on the next restore,
    /// which is what keeps a jump from re-reading gigabytes to confirm bytes
    /// it just wrote. Touch the base's file and the stamp no longer matches,
    /// so verification comes back and the corruption is still caught.
    #[test]
    fn a_stamped_base_is_trusted_until_its_file_changes() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let saved = root.path().join("saved");
        let base = root.path().join("base");
        let bytes: Vec<u8> = (0..4 * CHUNK_SIZE).map(|index| (index / 7) as u8).collect();
        capture(&cache, &saved, &bytes);
        let first = root.path().join("first");
        materialize(&saved, &first).unwrap();
        if !promote_base(&saved, &first, &base).unwrap() {
            return;
        }
        let stamped = base_identities(&base);
        assert!(
            stamped.contains_key("checkpoint/memory.bin"),
            "promotion records what it wrote: {stamped:?}"
        );

        // Trusted: restoring again reproduces the bytes.
        let again = root.path().join("again");
        materialize_with_base(&saved, &again, Some(&base)).unwrap();
        assert_eq!(
            fs::read(again.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );

        // Corrupt the base's file. Its identity no longer matches the stamp,
        // so the restore verifies and rewrites from the store rather than
        // handing the caller the damaged bytes.
        let victim = base.join("checkpoint/memory.bin");
        fs::write(&victim, vec![0xEE; bytes.len()]).unwrap();
        assert_ne!(
            stamped.get("checkpoint/memory.bin").cloned(),
            file_identity(&victim),
            "a rewritten file must not keep its recorded identity"
        );
        let third = root.path().join("third");
        materialize_with_base(&saved, &third, Some(&base)).unwrap();
        assert_eq!(
            fs::read(third.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }

    /// Restore decodes chunks concurrently; a corrupted object in the middle
    /// of a many-chunk file must still fail the whole restore.
    #[test]
    fn a_corrupted_chunk_among_many_fails_restore() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let saved = root.path().join("saved");
        let mut bytes = Vec::new();
        for index in 0..24u8 {
            bytes.extend(std::iter::repeat_n(index + 1, CHUNK_SIZE));
        }
        capture(&cache, &saved, &bytes);
        let victim = &bytes[13 * CHUNK_SIZE..14 * CHUNK_SIZE];
        fs::write(
            cache.join("objects").join(digest(victim)),
            zstd::bulk::compress(&vec![0xEE; CHUNK_SIZE], 3).unwrap(),
        )
        .unwrap();
        assert!(materialize(&saved, &root.path().join("restore")).is_err());
        fs::write(
            cache.join("objects").join(digest(victim)),
            zstd::bulk::compress(victim, 3).unwrap(),
        )
        .unwrap();
        let restored = root.path().join("restore-again");
        materialize(&saved, &restored).unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }

    /// Chunks are stored by a pool of workers that finish in any order; the
    /// file must still come back byte-for-byte, holes and duplicates included.
    #[test]
    fn concurrently_stored_chunks_keep_file_order() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let saved = root.path().join("saved");
        let mut bytes = Vec::new();
        for index in 0..24u8 {
            let fill = index.wrapping_mul(37).wrapping_add(1);
            bytes.extend(std::iter::repeat_n(fill, CHUNK_SIZE));
            if index % 5 == 0 {
                bytes.extend(std::iter::repeat_n(0, CHUNK_SIZE));
            }
            if index % 7 == 0 {
                bytes.extend(std::iter::repeat_n(fill, CHUNK_SIZE));
            }
        }
        bytes.extend(std::iter::repeat_n(9, CHUNK_SIZE / 3));
        let stats = capture(&cache, &saved, &bytes);
        assert_eq!(stats.zero_bytes, 5 * CHUNK_SIZE as u64);
        assert_eq!(stats.reused_bytes, 4 * CHUNK_SIZE as u64);
        let restored = root.path().join("restore");
        materialize(&saved, &restored).unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }

    /// Reuse is decided from the object's presence, not by reading it back —
    /// re-verifying content was most of an incremental save's cost — so the
    /// one thing the presence check must still refuse is an object that cannot
    /// be a published one: a zero-length file under a content hash.
    #[test]
    fn a_truncated_cached_object_is_refused_rather_than_reused() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let bytes = vec![0x5A; CHUNK_SIZE];
        let stats = capture(&cache, &root.path().join("first"), &bytes);
        assert_eq!(stats.new_logical_bytes, CHUNK_SIZE as u64);

        let hash = digest(&bytes);
        let object = cache.join("objects").join(&hash);
        assert!(object.is_file(), "object was not published under its hash");
        fs::write(&object, b"").unwrap();

        let again = root.path().join("second");
        fs::create_dir(&again).unwrap();
        let mut writer = Writer::new(&cache, &again).unwrap();
        let error = writer
            .ingest(
                "checkpoint/memory.bin",
                bytes.len() as u64,
                0o600,
                &mut &*bytes,
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// The positive half: an intact object is reused without being rewritten.
    #[test]
    fn an_intact_cached_object_is_reused_without_rewriting() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let bytes = vec![0x5A; CHUNK_SIZE];
        capture(&cache, &root.path().join("first"), &bytes);
        let stats = capture(&cache, &root.path().join("second"), &bytes);
        assert_eq!(stats.reused_bytes, CHUNK_SIZE as u64);
        assert_eq!(stats.new_bytes, 0);
    }

    #[test]
    fn unchanged_chunks_are_reused_and_old_checkpoints_remain_independent() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let first = root.path().join("first");
        let second = root.path().join("second");
        let mut bytes = vec![0x11; 4 * CHUNK_SIZE + 17];
        bytes[CHUNK_SIZE..2 * CHUNK_SIZE].fill(0x22);
        bytes[2 * CHUNK_SIZE..3 * CHUNK_SIZE].fill(0x33);
        bytes[3 * CHUNK_SIZE..4 * CHUNK_SIZE].fill(0x44);
        let original = bytes.clone();
        let initial = capture(&cache, &first, &bytes);
        assert_eq!(initial.new_logical_bytes, bytes.len() as u64);
        assert!(initial.new_bytes < initial.new_logical_bytes);
        bytes[CHUNK_SIZE..2 * CHUNK_SIZE].fill(0);
        bytes[2 * CHUNK_SIZE + 7] = 0xFE;
        let delta = capture(&cache, &second, &bytes);
        assert_eq!(delta.new_logical_bytes, CHUNK_SIZE as u64);
        assert_eq!(delta.zero_bytes, CHUNK_SIZE as u64);
        assert_eq!(delta.reused_bytes, (2 * CHUNK_SIZE + 17) as u64);
        materialize(&first, &root.path().join("restore-first")).unwrap();
        assert_eq!(
            fs::read(root.path().join("restore-first/checkpoint/memory.bin")).unwrap(),
            original
        );
        fs::remove_dir_all(&first).unwrap();
        fs::remove_dir_all(&cache).unwrap();
        materialize(&second, &root.path().join("restore-second")).unwrap();
        assert_eq!(
            fs::read(root.path().join("restore-second/checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }

    #[test]
    fn truncated_capture_never_publishes_an_index_and_retry_works() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let incomplete = root.path().join("incomplete");
        fs::create_dir(&incomplete).unwrap();
        let mut writer = Writer::new(&cache, &incomplete).unwrap();
        let error = writer
            .ingest(
                "memory",
                (2 * CHUNK_SIZE) as u64,
                0o600,
                &mut &[1; CHUNK_SIZE][..],
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(!incomplete.join(INDEX).exists());
        let retry = capture(&cache, &root.path().join("retry"), &vec![1; CHUNK_SIZE]);
        assert_eq!(retry.new_bytes, 0);
        assert_eq!(retry.reused_bytes, CHUNK_SIZE as u64);
    }

    #[test]
    fn reused_objects_require_exact_decoded_bytes() {
        let root = tempfile::tempdir().unwrap();
        let expected = vec![7; CHUNK_SIZE];
        let object = root.path().join(digest(&expected));
        for len in [CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1] {
            let mut contents = vec![7; len];
            if len == CHUNK_SIZE {
                contents[len - 1] = 8;
            }
            fs::write(&object, zstd::bulk::compress(&contents, 3).unwrap()).unwrap();
            assert!(verify_object_matches(&object, &expected).is_err());
            assert!(read_object(&object, &digest(&expected), expected.len()).is_err());
        }
        fs::write(&object, zstd::bulk::compress(&expected, 3).unwrap()).unwrap();
        verify_object_matches(&object, &expected).unwrap();
        assert_eq!(
            read_object(&object, &digest(&expected), expected.len()).unwrap(),
            expected
        );
    }

    #[test]
    fn corruption_is_rejected_on_reuse_and_restore() {
        for corrupt in [
            vec![8; CHUNK_SIZE],
            zstd::bulk::compress(&vec![8; CHUNK_SIZE], 3).unwrap(),
        ] {
            let root = tempfile::tempdir().unwrap();
            let cache = root.path().join("cache");
            let saved = root.path().join("saved");
            let bytes = vec![7; CHUNK_SIZE];
            capture(&cache, &saved, &bytes);
            fs::write(cache.join("objects").join(digest(&bytes)), corrupt).unwrap();
            assert!(materialize(&saved, &root.path().join("restore")).is_err());
            let next = root.path().join("next");
            fs::create_dir(&next).unwrap();
            let mut writer = Writer::new(&cache, &next).unwrap();
            assert!(writer
                .ingest("memory", bytes.len() as u64, 0o600, &mut bytes.as_slice())
                .is_err());
            assert!(!next.join(INDEX).exists());
        }
    }

    #[test]
    fn concurrent_writers_share_objects_without_losing_checkpoints() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        let bytes: Vec<u8> = (0..4)
            .flat_map(|index| std::iter::repeat_n(index + 1, CHUNK_SIZE))
            .chain([5; 5])
            .collect();
        std::thread::scope(|scope| {
            for n in 0..8 {
                let cache = &cache;
                let bytes = &bytes;
                let directory = root.path().join(n.to_string());
                scope.spawn(move || {
                    capture(cache, &directory, bytes);
                });
            }
        });
        std::thread::scope(|scope| {
            for n in 0..8 {
                let bytes = &bytes;
                let directory = root.path().join(n.to_string());
                scope.spawn(move || {
                    let restored = directory.join("restore");
                    materialize(&directory, &restored).unwrap();
                    assert_eq!(
                        fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
                        *bytes
                    );
                });
            }
        });
        assert_eq!(fs::read_dir(cache.join("objects")).unwrap().count(), 5);
    }

    #[test]
    fn an_index_repeating_one_object_is_held_to_the_extraction_limit() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        capture(&root.path().join("cache"), &saved, b"test");
        let mut index = read_index(&saved).unwrap();
        let object = index.files[0].chunks[0].clone().unwrap();
        // holes are free; a short tail counts its own length
        index.files[0].size = 3 * CHUNK_SIZE as u64 + 10;
        index.files[0].chunks = vec![Some(object.clone()), None, None, Some(object.clone())];
        assert_eq!(written_bytes(&index), CHUNK_SIZE as u64 + 10);
        within_import_budget(&index).unwrap();
        // one stored object named for every chunk of a file past the limit
        let chunks = smolvm_pack::extract::max_extract_bytes() / CHUNK_SIZE as u64 + 1;
        index.files[0].size = chunks * CHUNK_SIZE as u64;
        index.files[0].chunks = vec![Some(object); chunks as usize];
        validate_index(&index).unwrap();
        let error = within_import_budget(&index).unwrap_err().to_string();
        assert!(error.contains("extraction limit"), "{error}");
        // and the same index unpacked from a file is refused
        fs::write(saved.join(INDEX), serde_json::to_vec(&index).unwrap()).unwrap();
        assert!(check_import_budget(&saved).is_err());
    }

    /// An unpacked file is published as it is, so it may hold only what a
    /// streamed import takes: not this host's own markers beside them.
    #[test]
    fn an_unpacked_checkpoint_carrying_other_entries_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (_, file) = exported_checkpoint(root.path());
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&file).unwrap();
        let unpacked = root.path().join("unpacked");
        smolvm_pack::extract::unpack_checkpoint_history(&file, &footer, &unpacked).unwrap();
        check_import_entries(&unpacked).unwrap();
        let generation = unpacked.join(GENERATIONS).join("a".repeat(32));
        fs::create_dir_all(&generation).unwrap();
        fs::copy(unpacked.join(INDEX), generation.join(INDEX)).unwrap();
        check_import_entries(&unpacked).unwrap();
        for name in [
            IMPORTING,
            IMPORT_FAILED,
            "objects/.part-0",
            "layers/layer.tar",
            "generations/other",
            "stray",
        ] {
            let path = unpacked.join(name);
            fs::write(&path, b"1\n").unwrap();
            let error = check_import_entries(&unpacked).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
            fs::remove_file(&path).unwrap();
        }
        fs::create_dir(unpacked.join("objects/nested")).unwrap();
        assert!(check_import_entries(&unpacked).is_err());
        fs::remove_dir(unpacked.join("objects/nested")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("objects", unpacked.join(IMPORTING)).unwrap();
            assert!(check_import_entries(&unpacked).is_err());
        }
    }

    #[test]
    fn an_unpacked_checkpoint_is_held_to_the_retained_generation_limit() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        capture(&root.path().join("cache"), &saved, b"test");
        let named = own_objects(&read_index(&saved).unwrap()).len();
        // generations that name an object the checkpoint does not carry
        let mut index = read_index(&saved).unwrap();
        index.files[0].chunks[0] = Some("f".repeat(64));
        let index = serde_json::to_vec(&index).unwrap();
        let retain = |n: usize| {
            let generation = saved.join(GENERATIONS).join(format!("{n:032x}"));
            fs::create_dir_all(&generation).unwrap();
            fs::write(generation.join(INDEX), &index).unwrap();
        };
        (0..MAX_RETAINED_GENERATIONS).for_each(retain);
        check_import_budget(&saved).unwrap();
        // adoption reads them one at a time and takes only what is here
        assert_eq!(indexed_object_sizes(&saved).unwrap().len(), named);
        assert_eq!(
            adopt_objects(&root.path().join("store"), &saved).unwrap(),
            named
        );
        retain(MAX_RETAINED_GENERATIONS);
        let error = check_import_budget(&saved).unwrap_err().to_string();
        assert!(error.contains("generations"), "{error}");

        // and a streamed import stops at the generation past the limit
        let index = fs::read(saved.join(INDEX)).unwrap();
        let mut archive = tar::Builder::new(zstd::stream::Encoder::new(Vec::new(), 0).unwrap());
        let mut append = |name: String, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            if name.ends_with('/') {
                header.set_entry_type(tar::EntryType::Directory);
            }
            header.set_size(data.len() as u64);
            header.set_mode(0o700);
            archive.append_data(&mut header, name, data).unwrap();
        };
        append(INDEX.to_string(), &index);
        for n in 0..=MAX_RETAINED_GENERATIONS {
            append(format!("{GENERATIONS}/{n:032x}/"), &[]);
            append(format!("{GENERATIONS}/{n:032x}/{INDEX}"), &index);
        }
        let payload = archive.into_inner().unwrap().finish().unwrap();
        let target = root.path().join("published");
        let error = unpack_streamed(&payload[..], &target, &|_| true, |_| Ok(()), || {})
            .unwrap_err()
            .to_string();
        assert!(error.contains("generations"), "{error}");
        let streamed = |n: usize| target.join(format!("{GENERATIONS}/{n:032x}/{INDEX}"));
        assert!(streamed(MAX_RETAINED_GENERATIONS - 1).exists());
        assert!(!streamed(MAX_RETAINED_GENERATIONS).exists());
    }

    #[test]
    fn malformed_indices_and_streams_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        capture(&root.path().join("cache"), &saved, b"test");
        let mut index = read_index(&saved).unwrap();
        index.files[0].path = "../outside".into();
        assert!(validate_index(&index).is_err());
        index.files[0].path = "memory".into();
        index.files[0].chunks[0] = Some("../outside".into());
        assert!(validate_index(&index).is_err());
        index.files[0].chunks.clear();
        assert!(validate_index(&index).is_err());
        let dest = root.path().join("stream");
        fs::create_dir(&dest).unwrap();
        let mut writer = Writer::new(&root.path().join("cache"), &dest).unwrap();
        let mut wire = b"SMOLRAM1".to_vec();
        wire.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(writer.ingest_memory(&mut wire.as_slice(), 1024).is_err());
        assert!(writer
            .ingest_memory(&mut &b"ERR ENOTSUP\n"[..], 1024)
            .is_err());
    }

    #[test]
    fn sparse_assets_preserve_unaligned_extents_and_trailing_holes() {
        let root = tempfile::tempdir().unwrap();
        let source_path = root.path().join("sparse.bin");
        let mut source = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        source.set_len((16 * CHUNK_SIZE + 23) as u64).unwrap();
        source
            .seek(SeekFrom::Start((2 * CHUNK_SIZE + 9) as u64))
            .unwrap();
        source.write_all(b"nonzero extent").unwrap();
        let saved = root.path().join("saved");
        fs::create_dir(&saved).unwrap();
        let mut writer = Writer::new(&root.path().join("cache"), &saved).unwrap();
        let entry = writer.ingest_file("disk.bin", 0o600, &mut source).unwrap();
        let stats = writer.finish(&saved, manifest(), vec![entry]).unwrap();
        assert_eq!(stats.new_logical_bytes, CHUNK_SIZE as u64);
        materialize(&saved, &root.path().join("restore")).unwrap();
        assert_eq!(
            fs::read(source_path).unwrap(),
            fs::read(root.path().join("restore/disk.bin")).unwrap()
        );
    }

    #[test]
    fn chunks_workers_read_themselves_restore_in_file_order() {
        let root = tempfile::tempdir().unwrap();
        let source_path = root.path().join("disk.bin");
        let mut source = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        // Every chunk distinct, a hole in the middle and a short last chunk, so
        // a chunk put back out of order or read at the wrong offset shows.
        let chunks = 48;
        for index in 0..chunks {
            if (20..24).contains(&index) {
                continue;
            }
            let bytes: Vec<u8> = (0..CHUNK_SIZE)
                .map(|offset| (index * 31 + offset / 4096) as u8 | 1)
                .collect();
            source
                .seek(SeekFrom::Start((index * CHUNK_SIZE) as u64))
                .unwrap();
            source.write_all(&bytes).unwrap();
        }
        source.write_all(b"short tail").unwrap();
        let saved = root.path().join("saved");
        fs::create_dir(&saved).unwrap();
        let mut writer = Writer::new(&root.path().join("cache"), &saved).unwrap();
        let entry = writer.ingest_file("disk.bin", 0o600, &mut source).unwrap();
        assert_eq!(entry.chunks.len(), chunks + 1);
        assert!(entry.chunks[20..24].iter().all(Option::is_none));
        writer.finish(&saved, manifest(), vec![entry]).unwrap();
        materialize(&saved, &root.path().join("restore")).unwrap();
        assert!(
            fs::read(&source_path).unwrap()
                == fs::read(root.path().join("restore/disk.bin")).unwrap(),
            "restored disk differs from its source"
        );
    }

    #[test]
    fn publish_does_not_replace_existing_directory() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let destination = root.path().join("destination");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        assert!(publish(&source, &destination).is_err());
        assert!(source.is_dir());
    }

    #[test]
    fn pruning_preserves_live_checkpoints_and_reclaims_deleted_ones() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        let cache = root.path().join("cache");
        capture(&cache, &saved, &vec![4; CHUNK_SIZE]);
        assert_eq!(prune(&cache).unwrap(), 0);
        materialize(&saved, &root.path().join("restore")).unwrap();
        fs::remove_dir_all(saved).unwrap();
        assert!(prune(&cache).unwrap() > 0);
        assert_eq!(prune(&cache).unwrap(), 0);
    }

    #[test]
    fn standalone_export_contains_exact_bytes_without_store() {
        let root = tempfile::tempdir().unwrap();
        let saved = root.path().join("saved");
        let cache = root.path().join("cache");
        let bytes = vec![0xA5; CHUNK_SIZE + 23];
        capture(&cache, &saved, &bytes);
        let artifact = root.path().join("export.smolcheckpoint");
        export(&saved, &artifact).unwrap();
        fs::remove_dir_all(&cache).unwrap();
        fs::remove_dir_all(&saved).unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&artifact).unwrap();
        let restored = root.path().join("restore");
        smolvm_pack::extract::extract_sidecar(&artifact, &restored, &footer, false, false).unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            bytes
        );
    }
}

//! Keeps a live-branch source's disk chain shallow.
//!
//! Every live branch freezes the source's active qcow2 into a generation layer and
//! stacks a fresh overlay on it, so a source branched many times would grow its
//! chain without bound. The newest generation stays writable until its branch
//! pivots the VMM onto the new overlay; every generation below it is immutable.
//! Once the chain reaches [`COMPACT_AT_DEPTH`], the newest immutable generation is
//! flattened: its content, and everything beneath it, is written into one new file
//! backed by the disk the machine started from, or standalone when that inherited
//! disk is itself deep (a cache disk's chain never: it is merged onto its
//! shared base, see [`kept_floor`]), which then replaces it at the same path by
//! an atomic rename. A child may also flatten its ancestor's immutable generation. Every
//! chain that names that path reads the same bytes
//! through a short chain from then on, and nothing ever copies a layer a VMM can
//! still write. A process that already opened the old file keeps reading it, and
//! nothing a branch made earlier is deleted while a chain still reaches it.

use super::{qcow2_backing_format, qcow2_backing_name};
use crate::data::disk::DiskFormat;
use crate::{Error, Result};
use imago::file::File as ImagoFile;
use imago::qcow2::Qcow2;
use imago::{
    FormatCreateBuilder, FormatDriverBuilder, Mapping, PermissiveImplicitOpenGate, SyncFormatAccess,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

/// Chain depth at which a background merge starts. The hard refusal sits at
/// `MAX_FORK_DISK_CHAIN_DEPTH`; the gap is how many branches can land while the
/// merge runs.
pub(super) const COMPACT_AT_DEPTH: usize = 16;

/// Chain depth at which a branch merges before freezing the source when no merge
/// is ready or running. A process that exits right after branching, like the CLI,
/// never lets a background merge finish, so this keeps such sources under the limit.
pub(super) const SYNC_COMPACT_AT_DEPTH: usize = 24;

/// Bytes copied per read and write while merging.
const COPY_CHUNK: u64 = 4 << 20;

/// Threads reading the chain while a flatten writes. A cloud disk serves one
/// sequential reader at a fraction of its throughput (256 MB/s against 2.1 GB/s
/// for sixteen on a worker's hyperdisk), and the chain's reads, not the writes,
/// set a flatten's pace. Each reader opens its own view of the chain.
const FLATTEN_READERS: usize = 16;

/// Disks with a merge running, so one source never runs two at once.
static IN_FLIGHT: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
static FINISHED: Condvar = Condvar::new();

/// A file that marks a merge as running to every process until dropped.
struct Busy(PathBuf);

impl Busy {
    fn announce(path: PathBuf) -> Result<Self> {
        // In the machine's merge directory, which its VMM may own: replaced,
        // never written through a link left at the name.
        crate::nofollow::replace_file(&path, std::process::id().to_string().as_bytes(), 0o644)
            .map_err(|e| compact_err("announce merge", e))?;
        Ok(Busy(path))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Holds a disk's place in [`IN_FLIGHT`] until dropped.
struct Claim(PathBuf);

impl Claim {
    fn take(key: PathBuf) -> Option<Self> {
        let mut guard = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        // Build the claim only once the key is ours: a `Claim` dropped here,
        // while `guard` still holds `IN_FLIGHT`, would relock it from its own
        // `Drop` and deadlock this thread and every later merge or layer GC.
        if guard.get_or_insert_with(HashSet::new).insert(key.clone()) {
            Some(Claim(key))
        } else {
            None
        }
    }

    fn wait(key: PathBuf) -> Self {
        let mut guard = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        while !guard.get_or_insert_with(HashSet::new).insert(key.clone()) {
            guard = FINISHED.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        Self(key)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut guard = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = guard.as_mut() {
            set.remove(&self.0);
        }
        FINISHED.notify_all();
    }
}

fn lock_disk_gc(gdir: &Path, operation: libc::c_int) -> Result<Option<std::fs::File>> {
    use std::os::fd::AsRawFd;
    let parent = gdir
        .parent()
        .ok_or_else(|| compact_err("lock disk GC", "machine has no parent directory"))?;
    // Never through a link or FIFO left at the name ([`crate::nofollow::lock_file`]).
    let file = crate::nofollow::lock_file(&parent.join(".disk-chain-gc.lock"))
        .map_err(|error| compact_err("open disk GC lock", error))?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Ok(None),
            _ => return Err(compact_err("lock disk GC", error)),
        }
    }
}

fn compact_err(context: &str, error: impl std::fmt::Display) -> Error {
    Error::agent("compact fork disk chain", format!("{context}: {error}"))
}

fn compact_dir(gdir: &Path) -> PathBuf {
    gdir.join("d").join("c")
}

/// `gdir/d` and its merge directory `gdir/d/c`, made when missing and held
/// without following a link at either ([`super::pin_machine_subdir`]).
fn pin_merge_dir(gdir: &Path) -> Result<(crate::nofollow::PinnedDir, crate::nofollow::PinnedDir)> {
    let disk_root = super::pin_machine_subdir(gdir, "d", true)
        .map_err(|e| compact_err("create merge dir", e))?;
    let merge_dir = super::pin_machine_subdir(&disk_root.path(), "c", true)
        .map_err(|e| compact_err("create merge dir", e))?;
    Ok((disk_root, merge_dir))
}

/// The directory of `layer`, which is `owner` ([`generation_owner`]) or lies
/// below it, held without following a link at any name below `owner`.
fn pin_layer_dir(owner: &Path, layer: &Path) -> Result<crate::nofollow::PinnedDir> {
    let below = layer
        .parent()
        .and_then(|dir| dir.strip_prefix(owner).ok())
        .and_then(|below| {
            below
                .iter()
                .map(|name| name.to_str())
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| {
            compact_err(
                "hold layer dir",
                format!("{} is not under {}", layer.display(), owner.display()),
            )
        })?;
    crate::nofollow::pin_dir(owner, &below, false).map_err(|e| compact_err("hold layer dir", e))
}

fn is_qcow2(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut magic = [0_u8; 4];
    let mut file = super::open_disk_header(path).map_err(|e| compact_err("open layer", e))?;
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"QFI\xfb"),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(compact_err("read layer", e)),
    }
}

/// The chain from `top` downward, each entry canonical, `top` first.
fn chain(top: &Path) -> Result<Vec<PathBuf>> {
    Ok(chain_formats(top, None)?
        .into_iter()
        .map(|(layer, _)| layer)
        .collect())
}

/// [`chain`] with the format each layer is read as. A backing's format is
/// the one the layer above declares for it, so a raw layer ends the chain
/// whatever its own bytes say: it is a guest's disk, and a guest can write a
/// qcow2 header naming any host file into it. Only a layer whose format
/// nothing declares (`top` when `top_format` is `None`, or a backing its
/// parent leaves undeclared) is probed, as imago does.
fn chain_formats(top: &Path, top_format: Option<DiskFormat>) -> Result<Vec<(PathBuf, DiskFormat)>> {
    // Every layer this walk names by path is one the admission walked: a
    // header the VMM rewrites in between cannot steer the walk elsewhere.
    let admitted = if top_format != Some(DiskFormat::Raw) {
        crate::disk_grants::admit_chain(top, None, "compaction")?
    } else {
        crate::disk_grants::Admitted::unchecked()
    };
    let mut layers: Vec<(PathBuf, DiskFormat)> = Vec::new();
    let mut current = top
        .canonicalize()
        .map_err(|e| compact_err("resolve layer", e))?;
    admitted.check_path(&current)?;
    let mut format = match top_format {
        Some(format) => format,
        None => probed_format(&current)?,
    };
    loop {
        if layers.iter().any(|(layer, _)| *layer == current) {
            return Err(compact_err(
                "walk chain",
                format!("cycle at {}", current.display()),
            ));
        }
        layers.push((current.clone(), format));
        if layers.len() > 4 * super::MAX_FORK_DISK_CHAIN_DEPTH {
            return Err(compact_err(
                "walk chain",
                "chain is deeper than any branch can make",
            ));
        }
        if format == DiskFormat::Raw {
            return Ok(layers);
        }
        let Some(backing) = qcow2_backing_name(&current)? else {
            return Ok(layers);
        };
        let declared = qcow2_backing_format(&current)?;
        let next = if backing.is_absolute() {
            backing
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(backing)
        };
        current = next
            .canonicalize()
            .map_err(|e| compact_err("resolve backing", e))?;
        admitted.check_path(&current)?;
        format = match declared {
            Some(format) => format,
            None => probed_format(&current)?,
        };
    }
}

fn probed_format(path: &Path) -> Result<DiskFormat> {
    Ok(if is_qcow2(path)? {
        DiskFormat::Qcow2
    } else {
        DiskFormat::Raw
    })
}

/// A layer this module or a live branch wrote under the source's `d/`, which may
/// be replaced in place. Other files may be read but must never be replaced.
fn is_generation_layer(gdir_d: &Path, id: &str, layer: &Path) -> bool {
    let Some(generation) = layer.parent() else {
        return false;
    };
    if generation.parent() != Some(gdir_d) {
        return false;
    }
    let Some(name) = layer.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if generation.file_name().is_some_and(|name| name == "c") {
        name.starts_with(&format!("{id}.")) && name.ends_with(".qcow2")
    } else {
        super::snapshot_generation_id(generation).is_some()
            && (name == format!("{id}.base.qcow2") || name == format!("{id}.merged.qcow2"))
    }
}

/// A backing layer a checkpoint restore installed beneath a machine's writable
/// top: `.smolcheckpoint-<role>-<n>.qcow2`, or `.smolcheckpoint-<role>-layer<n>.qcow2`
/// for a captured top shared as one more layer. Restore links these from its
/// extraction cache and never writes them, and a live branch hard-links them
/// beside a generation, so like a generation they may be replaced by a file
/// holding the same bytes. The writable top itself is never named this way.
fn is_restored_layer(id: &str, layer: &Path) -> bool {
    let Some(name) = layer.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(index) = name
        .strip_prefix(".smolcheckpoint-")
        .and_then(|rest| rest.strip_prefix(id))
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.strip_suffix(".qcow2"))
    else {
        return false;
    };
    let digits = index.strip_prefix("layer").unwrap_or(index);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && index != "0"
}

/// The machine directory that owns a layer this module may replace in place: a
/// generation under its `d/`, or a layer its checkpoint restore installed.
/// `None` for every other file, which may be read but must never be replaced.
fn generation_owner(id: &str, layer: &Path) -> Option<PathBuf> {
    let generation = layer.parent()?;
    if is_restored_layer(id, layer) {
        let directory = generation.parent()?;
        if directory.file_name()? == "d" && super::snapshot_generation_id(generation).is_some() {
            return Some(directory.parent()?.to_path_buf());
        }
        return Some(generation.to_path_buf());
    }
    let directory = generation.parent()?;
    if directory.file_name()? != "d"
        || !is_generation_layer(directory, id, layer)
        || (generation.file_name()? != "c" && super::snapshot_generation_id(generation).is_none())
    {
        return None;
    }
    Some(directory.parent()?.to_path_buf())
}

/// The layer a flatten of `id`'s chain keeps beneath it instead of folding in.
///
/// A cache disk's chain bottoms out on its shared base, the file the machine
/// records and every checkpoint of it names instead of carrying. Folding that
/// base into a standalone layer keeps the bytes but drops the name: the machine
/// can no longer be checkpointed, and the copy costs the whole base. So a cache
/// chain is only ever merged down onto its bottom. Other disks have no such
/// base and may be flattened standalone.
fn kept_floor(id: &str, layers: &[PathBuf]) -> Option<PathBuf> {
    if id != crate::agent::launcher::CACHE_BLOCK_ID || layers.len() < 2 {
        return None;
    }
    layers.last().cloned()
}

fn compaction_key(gdir: &Path, id: &str, target: &Path) -> PathBuf {
    generation_owner(id, target)
        .unwrap_or_else(|| gdir.to_path_buf())
        .join("d")
        .join(id)
}

fn disk_lock_path(owner: &Path, id: &str) -> PathBuf {
    let mut path = owner.as_os_str().to_os_string();
    path.push(format!(".compact-{id}.lock"));
    PathBuf::from(path)
}

pub(super) fn disk_lock_owner(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    for (id, _) in super::FORK_DISK_ROLES {
        if let Some(owner) = name.strip_suffix(&format!(".compact-{id}.lock")) {
            if !owner.is_empty() {
                return Some(path.with_file_name(owner));
            }
        }
    }
    None
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| compact_err("start runtime", e))
}

/// Open `path` read-only, through its backing chain when `with_backing`.
/// imago opens each backing by the name its parent's header holds then, so
/// every file it opens, `path` included, must be one a walk just admitted.
fn open_readonly(path: &Path, with_backing: bool) -> Result<SyncFormatAccess<ImagoFile>> {
    open_admitted(path, with_backing).map(|(access, _)| access)
}

/// [`open_readonly`], with the walk that admitted the files it opened.
fn open_admitted(
    path: &Path,
    with_backing: bool,
) -> Result<(SyncFormatAccess<ImagoFile>, crate::disk_grants::Admitted)> {
    let admitted = if with_backing {
        crate::disk_grants::admit_chain(path, None, "compaction")?
    } else {
        crate::disk_grants::admit_raw(path, None, "compaction")?
    };
    let builder = Qcow2::<ImagoFile>::builder_path(path).data_file(None);
    let builder = if with_backing {
        builder
    } else {
        builder.backing(None)
    };
    let qcow = builder
        .open_sync(admitted.gate())
        .map_err(|e| compact_err(&format!("open {}", path.display()), e))?;
    let access = SyncFormatAccess::new(qcow).map_err(|e| compact_err("wrap layer", e))?;
    Ok((access, admitted))
}

/// Create `out` as a new empty qcow2 of `size` bytes, backed by `backing`
/// when given, and return it open read-write.
///
/// `out` sits in a directory a machine's VMM may write, which could leave a
/// link at the name: it is created once, never through a link
/// ([`crate::nofollow::create_file`]), and everything after (formatting,
/// writing, its mode and owner, the sync) uses that one descriptor.
fn create_image(
    out: &Path,
    size: u64,
    backing: Option<(&str, DiskFormat)>,
) -> Result<std::fs::File> {
    let file = crate::nofollow::create_file(out)
        .map_err(|e| compact_err(&format!("create {}", out.display()), e))?;
    let storage = writable_storage(&file, out)?;
    runtime()?
        .block_on(async {
            let builder = Qcow2::<ImagoFile>::create_builder(storage).size(size);
            match backing {
                Some((backing, format)) => {
                    let format = match format {
                        DiskFormat::Qcow2 => "qcow2",
                        DiskFormat::Raw => "raw",
                    };
                    builder
                        .backing(backing.to_string(), format.to_string())
                        .create()
                        .await
                }
                None => builder.create().await,
            }
        })
        .map_err(|e| compact_err(&format!("create {}", out.display()), e))?;
    Ok(file)
}

/// `file`, the image root created at `out`, as imago storage to write.
fn writable_storage(file: &std::fs::File, out: &Path) -> Result<ImagoFile> {
    let clone = file
        .try_clone()
        .map_err(|e| compact_err("reopen created image", e))?;
    ImagoFile::from_open_file(
        clone,
        imago::StorageOpenOptions::new().filename(out).write(true),
    )
    .map_err(|e| compact_err("reopen created image", e))
}

/// Create `out` as an empty qcow2 of `size` bytes backed by `backing`, which
/// it is granted only while the name still leads to a file `admitted` holds.
fn create_overlay(
    out: &Path,
    size: u64,
    backing: &Path,
    format: DiskFormat,
    admitted: &crate::disk_grants::Admitted,
) -> Result<std::fs::File> {
    let backing = backing
        .to_str()
        .ok_or_else(|| compact_err("backing path", "not UTF-8"))?;
    let file = create_image(out, size, Some((backing, format)))?;
    crate::disk_grants::record(out, Path::new(backing), admitted);
    Ok(file)
}

/// The guest ranges a layer itself defines (data, compressed data or an explicit
/// zero), as opposed to those it leaves to its backing.
fn defined_ranges(layer: &Path, size: u64, into: &mut Vec<(u64, u64)>) -> Result<()> {
    let access = open_readonly(layer, false)?;
    let mut offset = 0;
    while offset < size {
        let (mapping, length) = access
            .get_mapping_sync(offset, size - offset)
            .map_err(|e| compact_err("map layer", e))?;
        if length == 0 {
            break;
        }
        let defined = match mapping {
            Mapping::Raw { .. } | Mapping::Special { .. } => true,
            Mapping::Zero { explicit, .. } => explicit,
            Mapping::Eof { .. } => break,
            _ => true,
        };
        if defined {
            into.push((offset, offset + length));
        }
        offset += length;
    }
    Ok(())
}

/// The ranges of a raw image that hold data, from the filesystem's own
/// allocation map. A file system without one reports the whole file as data.
fn raw_data_ranges(path: &Path, size: u64, into: &mut Vec<(u64, u64)>) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let file = super::open_disk_header(path).map_err(|e| compact_err("open raw layer", e))?;
    let fd = file.as_raw_fd();
    let end = size.min(
        file.metadata()
            .map_err(|e| compact_err("stat raw", e))?
            .len(),
    );
    let mut offset: u64 = 0;
    while offset < end {
        // SAFETY: fd is open for the lifetime of `file`; lseek takes no pointers.
        let data = unsafe { libc::lseek(fd, offset as libc::off_t, libc::SEEK_DATA) };
        if data < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            into.push((offset, end));
            return Ok(());
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        let hole = if hole < 0 {
            end
        } else {
            (hole as u64).min(end)
        };
        if hole <= data as u64 {
            break;
        }
        into.push((data as u64, hole));
        offset = hole;
    }
    Ok(())
}

/// Write `out` as one self-contained qcow2 that reads exactly as `top` does:
/// no backing file, so it can serve as a new base on its own. Only ranges some
/// layer of the chain holds are copied, and all-zero chunks are left
/// unallocated, so the result is no larger than the data it carries. Calls
/// `copied` after each chunk, so a caller can tell a long flatten from a
/// stuck one.
///
/// `out` holds its final bytes on return but is not yet durable: the caller
/// syncs it before relying on it surviving a crash. A publish reads the file
/// back for its hash and upload while that sync runs, rather than after it.
pub(crate) fn flatten_standalone(top: &Path, out: &Path, copied: &dyn Fn()) -> Result<()> {
    flatten_standalone_file(top, out, copied).map(drop)
}

/// [`flatten_standalone`], returning `out` open read-write.
fn flatten_standalone_file(top: &Path, out: &Path, copied: &dyn Fn()) -> Result<std::fs::File> {
    let ChainData { view, size, ranges } = chain_data(top)?;
    let file = create_image(out, size, None)?;
    drop(view);
    let result = (|| {
        let qcow = Qcow2::<ImagoFile>::builder(writable_storage(&file, out)?)
            .data_file(None)
            .backing(None)
            .write(true)
            .open_sync(PermissiveImplicitOpenGate::default())
            .map_err(|e| compact_err("open flattened image", e))?;
        let writer = SyncFormatAccess::new(qcow).map_err(|e| compact_err("wrap flattened", e))?;
        read_chain_parallel(top, coalesce(ranges), |offset, chunk| {
            if let Some(chunk) = chunk {
                writer
                    .write(chunk, offset)
                    .map_err(|e| compact_err("write data", e))?;
            }
            copied();
            Ok(())
        })?;
        writer
            .flush()
            .map_err(|e| compact_err("flush flattened", e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result.map(|()| file)
}

/// Read `ranges` of `top`'s chain in [`COPY_CHUNK`] chunks with
/// [`FLATTEN_READERS`] threads, each over its own contiguous share, and hand
/// every chunk to `sink` on the calling thread, in no particular order:
/// `None` for an all-zero chunk, which a sparse copy leaves unallocated.
fn read_chain_parallel(
    top: &Path,
    ranges: Vec<(u64, u64)>,
    mut sink: impl FnMut(u64, Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let mut chunks = Vec::new();
    for (start, end) in ranges {
        let mut offset = start;
        while offset < end {
            let length = (end - offset).min(COPY_CHUNK);
            chunks.push((offset, length));
            offset += length;
        }
    }
    if chunks.is_empty() {
        return Ok(());
    }
    let layer_count = chain(top)?.len() as u64;
    let mut limits = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    let descriptor_budget =
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limits.as_mut_ptr()) } == 0 {
            unsafe { limits.assume_init() }.rlim_cur / 4
        } else {
            0
        };
    let readers = usize::try_from(descriptor_budget / layer_count)
        .unwrap_or(usize::MAX)
        .clamp(1, FLATTEN_READERS)
        .min(chunks.len());
    let per = chunks.len().div_ceil(readers);
    // Two chunks in hand per reader keeps every reader busy while the writer
    // drains, and bounds memory at a fixed number of chunks.
    let (send, receive) =
        std::sync::mpsc::sync_channel::<Result<(u64, Option<Vec<u8>>)>>(readers * 2);
    std::thread::scope(|scope| {
        for share in chunks.chunks(per) {
            let send = send.clone();
            scope.spawn(move || {
                let view = match open_readonly(top, true) {
                    Ok(view) => view,
                    Err(e) => {
                        let _ = send.send(Err(e));
                        return;
                    }
                };
                for &(offset, length) in share {
                    let mut chunk = vec![0_u8; length as usize];
                    let read = view
                        .read(&mut chunk[..], offset)
                        .map_err(|e| compact_err("read chain", e))
                        .map(|()| (offset, chunk.iter().any(|byte| *byte != 0).then_some(chunk)));
                    let failed = read.is_err();
                    // A closed channel means the writer stopped; so does this reader.
                    if send.send(read).is_err() || failed {
                        return;
                    }
                }
            });
        }
        drop(send);
        for received in receive {
            let (offset, chunk) = received?;
            sink(offset, chunk.as_deref())?;
        }
        Ok(())
    })
}

/// A read view of a whole chain, its size, and the ranges some layer of the
/// chain holds. Everything outside those ranges reads as zeros.
struct ChainData {
    view: SyncFormatAccess<ImagoFile>,
    size: u64,
    ranges: Vec<(u64, u64)>,
}

fn chain_data(top: &Path) -> Result<ChainData> {
    let layers = chain_formats(top, None)?;
    let view = open_readonly(top, true)?;
    let size = view.size();
    let mut ranges = Vec::new();
    for (layer, format) in &layers {
        match format {
            DiskFormat::Qcow2 => defined_ranges(layer, size, &mut ranges)?,
            DiskFormat::Raw => raw_data_ranges(layer, size, &mut ranges)?,
        }
    }
    Ok(ChainData { view, size, ranges })
}

/// Write `out` as a sparse raw image that reads exactly as `top` does. Only
/// ranges some layer of the chain holds are read, and all-zero chunks stay
/// holes, so a mostly empty 20 GiB disk costs its data, not its size.
pub(crate) fn flatten_to_raw(top: &Path, out: &Path) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let ChainData { view, size, ranges } = chain_data(top)?;
    let result = (|| {
        // a new file, never one a link left at the name points to
        let file = crate::nofollow::create_file(out)
            .map_err(|e| compact_err(&format!("create {}", out.display()), e))?;
        file.set_len(size)
            .map_err(|e| compact_err("size raw image", e))?;
        let mut buffer = vec![0_u8; COPY_CHUNK as usize];
        for (start, end) in coalesce(ranges) {
            let mut offset = start;
            while offset < end {
                let length = (end - offset).min(COPY_CHUNK);
                let chunk = &mut buffer[..length as usize];
                view.read(&mut *chunk, offset)
                    .map_err(|e| compact_err("read chain", e))?;
                if chunk.iter().any(|byte| *byte != 0) {
                    file.write_all_at(chunk, offset)
                        .map_err(|e| compact_err("write data", e))?;
                }
                offset += length;
            }
        }
        file.sync_all()
            .map_err(|e| compact_err("sync raw image", e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result
}

/// How much of a disk's start is written last by [`copy_onto`]: where a
/// filesystem keeps what says it is one.
const WRITTEN_LAST: u64 = 1 << 20;

/// Write onto `out`, a blank disk at least as large (a volume's device, or a
/// file of the size), everything `top`'s chain holds, so it reads exactly as
/// `top` does. Only ranges some layer holds are read and all-zero chunks are
/// not written. The disk's first megabyte is written last: a copy that is cut
/// short leaves a disk that still holds no filesystem, and is copied again.
pub(crate) fn copy_onto(top: &Path, out: &Path) -> Result<()> {
    use std::os::unix::fs::FileExt;
    // A machine that was never branched keeps its disk in a raw file, which
    // is no chain to open: its data is read from the file itself. Nothing
    // writes that file meanwhile: a volume is filled before its machine's
    // first start. Where the filesystem cannot say which ranges hold data,
    // the whole file is one ([`raw_data_ranges`]).
    if probed_format(top)? == DiskFormat::Raw {
        let raw = super::open_disk_header(top).map_err(|e| compact_err("open raw disk", e))?;
        let size = raw
            .metadata()
            .map_err(|e| compact_err("stat raw disk", e))?
            .len();
        let mut ranges = Vec::new();
        raw_data_ranges(top, size, &mut ranges)?;
        return copy_ranges_onto(top, out, size, ranges, |chunk, offset| {
            raw.read_exact_at(chunk, offset)
                .map_err(|e| compact_err("read raw disk", e))
        });
    }
    let ChainData { view, size, ranges } = chain_data(top)?;
    copy_ranges_onto(top, out, size, ranges, |chunk, offset| {
        view.read(chunk, offset)
            .map_err(|e| compact_err("read chain", e))
    })
}

/// [`copy_onto`] for a disk of `size` bytes whose data is in `ranges` and is
/// read with `read`.
fn copy_ranges_onto(
    top: &Path,
    out: &Path,
    size: u64,
    ranges: Vec<(u64, u64)>,
    mut read: impl FnMut(&mut [u8], u64) -> Result<()>,
) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::FileExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(out)
        .map_err(|e| compact_err(&format!("open {}", out.display()), e))?;
    let room = file
        .seek(SeekFrom::End(0))
        .map_err(|e| compact_err("size of the disk copied onto", e))?;
    if room < size {
        return Err(compact_err(
            "copy onto a disk",
            format!(
                "{} holds {room} bytes and {} is {size}",
                out.display(),
                top.display()
            ),
        ));
    }
    let mut buffer = vec![0_u8; COPY_CHUNK as usize];
    let mut copy = |from: u64, to: u64| -> Result<()> {
        let mut offset = from;
        while offset < to {
            let length = (to - offset).min(COPY_CHUNK);
            let chunk = &mut buffer[..length as usize];
            read(&mut *chunk, offset)?;
            if chunk.iter().any(|byte| *byte != 0) {
                file.write_all_at(chunk, offset)
                    .map_err(|e| compact_err("write data", e))?;
            }
            offset += length;
        }
        Ok(())
    };
    let ranges = coalesce(ranges);
    for (start, end) in &ranges {
        if *end > WRITTEN_LAST {
            copy((*start).max(WRITTEN_LAST), *end)?;
        }
    }
    file.sync_all()
        .map_err(|e| compact_err("sync the disk copied onto", e))?;
    for (start, end) in &ranges {
        if *start < WRITTEN_LAST {
            copy(*start, (*end).min(WRITTEN_LAST))?;
        }
    }
    file.sync_all()
        .map_err(|e| compact_err("sync the disk copied onto", e))
}

/// The size of the disk at `path`. `raw` says its bytes are not to be believed
/// if they look like a qcow2 header.
pub(crate) fn disk_size(path: &Path, raw: bool) -> Result<u64> {
    if raw || probed_format(path)? == DiskFormat::Raw {
        return Ok(std::fs::metadata(path)?.len());
    }
    Ok(open_readonly(path, true)?.size())
}

/// Bring `out`, a raw copy of `stop`, to what `top` reads as, where `stop` is a
/// layer of `top`'s chain: only what the layers above it define is written.
/// What they made zero is given back to the filesystem where it can take it.
pub(crate) fn write_changes_onto(top: &Path, stop: &Path, out: &Path) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let layers = chain(top)?;
    let stop = stop
        .canonicalize()
        .map_err(|e| compact_err("resolve stop", e))?;
    let above = layers
        .iter()
        .position(|layer| *layer == stop)
        .ok_or_else(|| {
            compact_err(
                "write changes",
                format!("{} is not in the chain", stop.display()),
            )
        })?;
    let view = open_readonly(top, true)?;
    let size = view.size();
    let mut ranges = Vec::new();
    for layer in &layers[..above] {
        defined_ranges(layer, size, &mut ranges)?;
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(out)
        .map_err(|e| compact_err(&format!("open {}", out.display()), e))?;
    let held = file
        .metadata()
        .map_err(|e| compact_err("size of the image written onto", e))?
        .len();
    if held != size {
        return Err(compact_err(
            "write changes",
            format!("{} holds {held} bytes, not {size}", out.display()),
        ));
    }
    let mut buffer = vec![0_u8; COPY_CHUNK as usize];
    for (start, end) in coalesce(ranges) {
        let mut offset = start;
        while offset < end {
            let length = (end - offset).min(COPY_CHUNK);
            let chunk = &mut buffer[..length as usize];
            view.read(&mut *chunk, offset)
                .map_err(|e| compact_err("read chain", e))?;
            let zero = chunk.iter().all(|byte| *byte == 0);
            if !(zero && punch_hole(&file, offset, length)) {
                file.write_all_at(chunk, offset)
                    .map_err(|e| compact_err("write data", e))?;
            }
            offset += length;
        }
    }
    file.sync_all()
        .map_err(|e| compact_err("sync the image written onto", e))
}

/// Make a range of `file` read as zeros and hold nothing. `false` where the
/// filesystem cannot, and the zeros are to be written.
fn punch_hole(file: &std::fs::File, offset: u64, length: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the descriptor is open for the call, which takes no pointers.
        let rc = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as libc::off_t,
                length as libc::off_t,
            )
        };
        rc == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, length);
        false
    }
}

fn coalesce(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Write `out`, backed by `new_backing`, so it reads exactly as `top` does,
/// given that `new_backing` reads exactly as `stop` (a layer in `top`'s chain).
/// Only the ranges the layers above `stop` define are copied.
#[cfg(test)]
fn merge_onto(top: &Path, stop: &Path, new_backing: &Path, out: &Path) -> Result<()> {
    merge_onto_file(top, stop, new_backing, out).map(drop)
}

/// [`merge_onto`], returning `out` open read-write.
fn merge_onto_file(
    top: &Path,
    stop: &Path,
    new_backing: &Path,
    out: &Path,
) -> Result<std::fs::File> {
    let formats = chain_formats(top, None)?;
    let layers: Vec<PathBuf> = formats.iter().map(|(layer, _)| layer.clone()).collect();
    // The new backing's format is the one the chain declares for it; only a
    // layer outside the chain, which this module wrote, is probed.
    let backing_format = match new_backing
        .canonicalize()
        .ok()
        .and_then(|backing| formats.iter().find(|(layer, _)| *layer == backing))
    {
        Some((_, format)) => *format,
        None => probed_format(new_backing)?,
    };
    let stop = stop
        .canonicalize()
        .map_err(|e| compact_err("resolve stop", e))?;
    let above = layers
        .iter()
        .position(|layer| *layer == stop)
        .ok_or_else(|| compact_err("merge", format!("{} is not in the chain", stop.display())))?;
    let (view, admitted) = open_admitted(top, true)?;
    let size = view.size();
    let mut ranges = Vec::new();
    for layer in &layers[..above] {
        defined_ranges(layer, size, &mut ranges)?;
    }
    // `new_backing` is looked up by name twice more, for its grant and by the
    // writer, which fills a partly written cluster from it. Its machine's VMM
    // may have left a link at the name since the view was opened, so both
    // accept only a file the view's walk admitted.
    let file = create_overlay(out, size, new_backing, backing_format, &admitted)?;
    let result = (|| {
        let qcow = Qcow2::<ImagoFile>::builder(writable_storage(&file, out)?)
            .data_file(None)
            .write(true)
            .open_sync(admitted.gate())
            .map_err(|e| compact_err("open merged layer", e))?;
        let writer = SyncFormatAccess::new(qcow).map_err(|e| compact_err("wrap merged", e))?;
        let mut buffer = vec![0_u8; COPY_CHUNK as usize];
        for (start, end) in coalesce(ranges) {
            let mut offset = start;
            while offset < end {
                let length = (end - offset).min(COPY_CHUNK);
                let chunk = &mut buffer[..length as usize];
                view.read(&mut *chunk, offset)
                    .map_err(|e| compact_err("read chain", e))?;
                if chunk.iter().all(|byte| *byte == 0) {
                    writer
                        .write_zeroes(offset, length)
                        .map_err(|e| compact_err("write zeroes", e))?;
                } else {
                    writer
                        .write(&*chunk, offset)
                        .map_err(|e| compact_err("write data", e))?;
                }
                offset += length;
            }
        }
        writer.flush().map_err(|e| compact_err("flush merged", e))?;
        writer.sync().map_err(|e| compact_err("sync merged", e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(out);
    }
    result.map(|()| file)
}

/// Give `file`, a layer root just wrote, the mode bits of `like` (never its
/// set-id or sticky bits) and the owner `owner`, by descriptor: never by a
/// path a link could redirect to a host file.
fn hand_over_layer(file: &std::fs::File, mode: u32, owner: (u32, u32)) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
        .map_err(|e| compact_err("copy mode", e))?;
    let current = file.metadata().map_err(|e| compact_err("stat layer", e))?;
    if (current.uid(), current.gid()) != owner {
        std::os::unix::fs::fchown(file, Some(owner.0), Some(owner.1))
            .map_err(|e| compact_err("hand layer to its owner", e))?;
    }
    Ok(())
}

/// The immutable layer to flatten in `live`'s chain and the layer it is flattened
/// onto, or `None` while the chain is no deeper than `threshold`.
///
/// `live` is the one layer a VMM may still write (the active disk, or the
/// generation a branch has just renamed it into), so the target is the layer
/// below it: the nearest managed generation whose branch has committed. Frozen
/// ancestors' active disks are skipped, never replaced. A deep inherited root is
/// folded into a standalone target instead of retained.
fn flatten_target(
    gdir: &Path,
    id: &str,
    live: &Path,
    threshold: usize,
) -> Result<Option<(PathBuf, Option<PathBuf>)>> {
    if !is_qcow2(live)? {
        return Ok(None);
    }
    let layers = chain(live)?;
    if layers.len() <= threshold || layers.len() < 3 {
        return Ok(None);
    }
    let gdir = gdir
        .canonicalize()
        .map_err(|e| compact_err("resolve machine", e))?;
    let own = |layer: &Path| generation_owner(id, layer).as_deref() == Some(gdir.as_path());
    let target = &layers[1];
    if !own(target) {
        // The nearest layer some machine may replace that still has a backing
        // to fold in; the chain's bottom has none.
        return Ok(layers[1..layers.len() - 1]
            .iter()
            .find(|layer| generation_owner(id, layer).is_some())
            .map(|target| (target.clone(), None)));
    }
    // The disk the machine started from: the first layer below the target it
    // did not write. A chain it wrote all the way down (a standalone flatten
    // left at its bottom, or a restored checkpoint) folds onto its bottom.
    let root = layers[2..]
        .iter()
        .find(|layer| !own(layer))
        .unwrap_or_else(|| layers.last().expect("chain has at least three layers"));
    let root_depth = layers.iter().position(|layer| layer == root).unwrap();
    if layers.len() - root_depth + 2 > COMPACT_AT_DEPTH {
        return Ok(Some((target.clone(), None)));
    }
    if layers.get(2) == Some(root) {
        return Ok(None);
    }
    Ok(Some((target.clone(), Some(root.clone()))))
}

/// Flatten the newest immutable generation in the background when `live`'s
/// chain is deep and no flatten for this disk is running. Called once a branch
/// has renamed the active disk into `live`, which stays writable until the pivot.
pub(super) fn maybe_start_compaction(
    gdir: &Path,
    id: &str,
    live: &Path,
    vm_ids: Option<(u32, u32)>,
) -> Result<()> {
    if matches!(flatten_target(gdir, id, live, COMPACT_AT_DEPTH), Ok(None)) {
        return Ok(());
    }
    let gc_guard = lock_disk_gc(gdir, libc::LOCK_SH)?;
    let Some((target, root)) = flatten_target(gdir, id, live, COMPACT_AT_DEPTH)? else {
        return Ok(());
    };
    let Some(claim) = Claim::take(compaction_key(gdir, id, &target)) else {
        return Ok(());
    };
    let (gdir, id) = (gdir.to_path_buf(), id.to_string());
    std::thread::Builder::new()
        .name("fork-disk-compact".into())
        .spawn(move || {
            let _gc_guard = gc_guard;
            let _claim = claim;
            if let Err(error) = flatten_in_place(&gdir, &id, &target, root.as_deref(), vm_ids) {
                tracing::warn!(disk = %target.display(), %error, "could not flatten a branch source's disk chain");
            }
        })
        .map_err(|e| compact_err("start flatten", e))?;
    Ok(())
}

/// Flatten before the source freezes when its chain is near the hard limit,
/// waiting for a running merge first. The source keeps running meanwhile: only
/// layers beneath its active disk are read.
pub(super) fn compact_if_near_limit(gdir: &Path, vm_ids: Option<(u32, u32)>) -> Result<()> {
    compact_if_deeper_than(gdir, vm_ids, SYNC_COMPACT_AT_DEPTH)
}

/// [`compact_if_near_limit`] for chains longer than `threshold` layers.
pub(super) fn compact_if_deeper_than(
    gdir: &Path,
    vm_ids: Option<(u32, u32)>,
    threshold: usize,
) -> Result<()> {
    // Folding reads the layers, which lazily restored ones lack until filled.
    #[cfg(unix)]
    crate::lazy_disk::settle(gdir)?;
    for (id, raw) in super::FORK_DISK_ROLES {
        let (active, format) = crate::agent::resolve_disk_image(gdir, raw);
        // A raw active disk is the guest's own and has no chain to fold.
        if format != DiskFormat::Qcow2 || !active.is_file() {
            continue;
        }
        compact_disk(gdir, id, &active, vm_ids, threshold)?;
    }
    Ok(())
}

/// Fold the layer [`flatten_target`] names under `live` when its chain is
/// longer than `threshold` layers, waiting for a merge of it already running.
fn compact_disk(
    gdir: &Path,
    id: &str,
    live: &Path,
    vm_ids: Option<(u32, u32)>,
    threshold: usize,
) -> Result<()> {
    if matches!(flatten_target(gdir, id, live, threshold), Ok(None)) {
        return Ok(());
    }
    let _gc_guard = lock_disk_gc(gdir, libc::LOCK_SH)?;
    let Some((target, _)) = flatten_target(gdir, id, live, threshold)? else {
        return Ok(());
    };
    let _claim = Claim::wait(compaction_key(gdir, id, &target));
    let Some((target, root)) = flatten_target(gdir, id, live, threshold)? else {
        return Ok(());
    };
    flatten_in_place(gdir, id, &target, root.as_deref(), vm_ids)
}

/// Depth of a clone's base from which it is shortened before the clone is
/// layered over it. A clone of a frozen source sits on that source's active
/// disk, which nothing may replace while branches read it, so a lineage of
/// frozen sources (a CI golden that is each run's finished job, frozen and
/// branched again) would otherwise grow one layer per hop that no flatten can
/// fold, until its first live branch is refused. Kept well under
/// [`COMPACT_AT_DEPTH`] so a clone's own live branches merge onto its base
/// rather than each copying the whole disk.
pub(super) const CLONE_BASE_COMPACT_AT_DEPTH: usize = 8;

/// The disk a new clone of a frozen source should be layered over in place of
/// `base`, the source's own `id` disk: `base` itself while its chain is
/// shallow, or once the layers beneath it have been folded in place; else a
/// standalone copy of it that the source owns and every later clone of the
/// same disk shares. `base` is never written: a frozen source cannot run while
/// its branches read it. The returned guard keeps the copy from being
/// collected until the clone's overlay names it.
pub(super) fn shallow_clone_base(
    gdir: &Path,
    id: &str,
    base: &Path,
) -> Result<(PathBuf, Option<std::fs::File>)> {
    let deep = |path: &Path| -> Result<bool> {
        Ok(is_qcow2(path)? && chain(path)?.len() > CLONE_BASE_COMPACT_AT_DEPTH)
    };
    if !deep(base)? {
        return Ok((base.to_path_buf(), None));
    }
    // Folding what lies beneath the base in place shortens every chain that
    // passes through it, so it comes first.
    compact_disk(gdir, id, base, None, CLONE_BASE_COMPACT_AT_DEPTH)?;
    if !deep(base)? {
        return Ok((base.to_path_buf(), None));
    }
    let gc_guard = lock_disk_gc(gdir, libc::LOCK_SH)?;
    let copy = clone_base_copy_path(gdir, id, base)?;
    if !copy.is_file() {
        let _claim = Claim::wait(copy.clone());
        build_clone_base_copy(gdir, id, base, &copy)?;
    }
    Ok((copy, gc_guard))
}

/// Where the shared short copy of `base` lives: under the source's merge
/// directory, so it is a layer the source owns, reachable through its clones
/// and collected once none reads it, named for the exact file it copies.
fn clone_base_copy_path(gdir: &Path, id: &str, base: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(base).map_err(|e| compact_err("stat clone base", e))?;
    let gdir = gdir
        .canonicalize()
        .map_err(|e| compact_err("resolve machine", e))?;
    Ok(compact_dir(&gdir).join(format!(
        "{id}.base-{:x}-{:x}-{:x}-{:x}.qcow2",
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime_nsec() as u64 ^ ((meta.mtime() as u64) << 30),
    )))
}

fn build_clone_base_copy(gdir: &Path, id: &str, base: &Path, copy: &Path) -> Result<()> {
    let started = std::time::Instant::now();
    let _disk_guard = super::ForkSourceLock::acquire_at(&disk_lock_path(gdir, id))?;
    if copy.is_file() {
        return Ok(());
    }
    // `d` and `d/c` are held without following a link at either: the
    // source's VMM owns its directory and could swap one for a link to a host
    // directory before root writes, chmods or renames in it.
    let (disk_root, merge_dir) = pin_merge_dir(gdir)?;
    let dir = merge_dir.path().to_path_buf();
    // A branch's VMM runs as the source's user, not the service's: it must be
    // able to reach the copy whatever the service's umask.
    {
        use std::os::unix::fs::PermissionsExt;
        for traversed in [&disk_root, &merge_dir] {
            let traversed = traversed
                .open()
                .map_err(|e| compact_err("open merge dir", e))?;
            let mode = traversed
                .metadata()
                .map_err(|e| compact_err("stat merge dir", e))?
                .permissions()
                .mode();
            if mode & 0o111 != 0o111 {
                traversed
                    .set_permissions(std::fs::Permissions::from_mode((mode | 0o711) & 0o777))
                    .map_err(|e| compact_err("open merge dir to branches", e))?;
            }
        }
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let _busy = Busy::announce(dir.join(format!("{id}.{}.{stamp}.busy", std::process::id())))?;
    let partial = dir.join(format!("{id}.{}.{stamp}.base.partial", std::process::id()));
    let layers = chain(base)?;
    let depth = layers.len() - 1;
    let floor = kept_floor(id, &layers);
    let result = (|| -> Result<()> {
        let file = match &floor {
            Some(floor) => merge_onto_file(base, floor, floor, &partial)?,
            None => flatten_standalone_file(base, &partial, &|| {})?,
        };
        let meta = std::fs::metadata(base).map_err(|e| compact_err("stat clone base", e))?;
        {
            use std::os::unix::fs::MetadataExt;
            hand_over_layer(&file, meta.mode(), (meta.uid(), meta.gid()))?;
        }
        file.sync_all()
            .map_err(|e| compact_err("sync clone base", e))?;
        // The copy stands for the file it was named after; a base that changed
        // while it was read (it never should) is not what the name promises.
        if clone_base_copy_path(gdir, id, base)? != copy {
            return Err(compact_err(
                "copy clone base",
                format!("{} changed while it was copied", base.display()),
            ));
        }
        let copy_name = copy
            .file_name()
            .ok_or_else(|| compact_err("publish clone base", "copy has no name"))?;
        // into the held merge directory, never one a link swapped in names
        std::fs::rename(&partial, dir.join(copy_name))
            .map_err(|e| compact_err("publish clone base", e))?;
        merge_dir
            .open()
            .and_then(|d| d.sync_all())
            .map_err(|e| compact_err("sync merge dir", e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    result?;
    tracing::info!(
        disk = %base.display(),
        previous_depth = depth,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "copied a frozen source's disk into a short base for its branches"
    );
    Ok(())
}

/// Replace the immutable `target` with one file holding the same bytes, backed
/// directly by `root`, or standalone (a cache chain by its base instead, see
/// [`kept_floor`]): given its owner and mode, synced, then
/// renamed over it. Readers that already opened `target` keep the old file.
fn flatten_in_place(
    gdir: &Path,
    id: &str,
    target: &Path,
    root: Option<&Path>,
    vm_ids: Option<(u32, u32)>,
) -> Result<()> {
    let started = std::time::Instant::now();
    let owner = generation_owner(id, target).unwrap_or_else(|| gdir.to_path_buf());
    let _gc_guard = lock_disk_gc(&owner, libc::LOCK_SH)?;
    let _disk_guard = super::ForkSourceLock::acquire_at(&disk_lock_path(&owner, id))?;
    // The target's directory is its machine's VMM's to rename away, leaving a
    // link to another machine's at its name. It is held without following
    // one, and from here on the target is named in the held directory: the
    // chain read, the file written beside it, the owner and mode it is given
    // and the rename over it are all of that one directory's layer, never of
    // whatever the path leads to by then.
    let target_dir = pin_layer_dir(&owner, target)?;
    let disk = target;
    let target = &target_dir.join(
        target
            .file_name()
            .ok_or_else(|| compact_err("hold layer dir", "layer has no name"))?,
    );
    let layers = chain(target)?;
    if layers.len() == 1 {
        return Ok(());
    }
    let floor = kept_floor(id, &layers);
    let root = root
        .filter(|root| layers.iter().any(|layer| layer == root))
        .or(floor.as_deref());
    if root.is_some_and(|root| layers.get(1).is_some_and(|backing| backing == root)) {
        return Ok(());
    }
    let (_disk_root, merge_dir) = pin_merge_dir(&owner)?;
    let dir = merge_dir.path().to_path_buf();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    // Announce the flatten before reading any layer, so a collection in another
    // process keeps every layer from the first read on.
    let _busy = Busy::announce(dir.join(format!("{id}.{}.{stamp}.busy", std::process::id())))?;
    let partial = target.with_file_name(format!(
        "{}.{}.{stamp}.flatten.partial",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("layer"),
        std::process::id(),
    ));
    let result = (|| -> Result<()> {
        let file = match root {
            Some(root) => merge_onto_file(target, root, root, &partial)?,
            None => flatten_standalone_file(target, &partial, &|| {})?,
        };
        // the layer itself, never what a link left at its name points to
        let meta = std::fs::symlink_metadata(target).map_err(|e| compact_err("stat target", e))?;
        if !meta.is_file() {
            return Err(compact_err("stat target", "not a regular file"));
        }
        {
            use std::os::unix::fs::MetadataExt;
            let vm_ids = vm_ids.filter(|_| gdir.canonicalize().ok().as_ref() == Some(&owner));
            hand_over_layer(
                &file,
                meta.mode(),
                vm_ids.unwrap_or((meta.uid(), meta.gid())),
            )?;
        }
        file.sync_all()
            .map_err(|error| compact_err("sync flat layer and metadata", error))?;
        #[cfg(test)]
        pause_publication_for_qa(gdir, "before-rename");
        // The layers above name the target by path and hold grants for the
        // file about to be replaced. They admit the flattened one before it
        // takes the name, and are moved to it after, so a walk finds a backing
        // its grant names whichever file is at the path.
        crate::disk_grants::expect_replacement(&meta, target, &file);
        std::fs::rename(&partial, target).map_err(|e| compact_err("publish flat layer", e))?;
        crate::disk_grants::rebind_backing(&meta, target);
        #[cfg(test)]
        pause_publication_for_qa(gdir, "after-rename");
        target_dir
            .open()
            .and_then(|d| d.sync_all())
            .map_err(|e| compact_err("sync layer dir", e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    result?;
    tracing::info!(
        disk = %disk.display(),
        previous_depth = layers.len() - 1,
        standalone = root.is_none(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "flattened a branch source's disk chain"
    );
    Ok(())
}

#[cfg(test)]
fn pause_publication_for_qa(directory: &Path, phase: &str) {
    if std::env::var("SMOLVM_COMPACTION_QA_MODE").as_deref() == Ok(phase) {
        std::fs::write(directory.join("ready-to-publish"), phase).unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}

/// How long a merge may be in progress before its partial file is taken as left
/// behind by a process that died.
const STALE_PARTIAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// Every disk layer some machine can still read: the chains under every machine's
/// active disks (cache disks included: their generations live under `d` like
/// the others) and every retained branch snapshot's recorded bases. `None` when
/// a chain cannot be read, which keeps everything.
fn reachable_layers(machine_dirs: &[PathBuf]) -> Option<HashSet<PathBuf>> {
    let mut reachable = HashSet::new();
    let mut walk = |top: &Path, format: Option<DiskFormat>| -> Option<()> {
        reachable.extend(
            chain_formats(top, format)
                .ok()?
                .into_iter()
                .map(|(layer, _)| layer),
        );
        Some(())
    };
    for dir in machine_dirs {
        for (id, raw) in super::FORK_DISK_ROLES {
            let (active, format) = crate::agent::resolve_disk_image(dir, raw);
            if active.exists() {
                walk(&active, Some(format))?;
                // A frozen source's short copy for its branches stays while the
                // disk it copies does, so the next branch need not copy again.
                if let Ok(copy) = clone_base_copy_path(dir, id, &active) {
                    if copy.is_file() {
                        walk(&copy, Some(DiskFormat::Qcow2))?;
                    }
                }
            }
        }
        // listed and read without following a link the machine left on the way
        let Ok(snapshots) = super::list_snapshot_dirs(&dir.join("s")) else {
            continue;
        };
        for snapshot in snapshots {
            let Ok(listing) = super::read_snapshot_file(
                &snapshot,
                "generation-disks.tsv",
                super::MAX_GENERATION_MANIFEST_BYTES,
            ) else {
                continue;
            };
            let listing = String::from_utf8_lossy(&listing);
            for line in listing.lines() {
                let mut fields = line.split('\t').skip(1);
                if let Some(base) = fields.next() {
                    let format = match fields.next() {
                        Some("raw") => DiskFormat::Raw,
                        _ => DiskFormat::Qcow2,
                    };
                    walk(Path::new(base), Some(format))?;
                }
            }
        }
    }
    Some(reachable)
}

/// Whether a merge for this source is running here or, judging by a fresh partial
/// file, in another process. A partial older than [`STALE_PARTIAL`] is removed.
/// `gdir_d` is the source's real `d` path, `disk_root` that directory held.
fn merge_in_progress(gdir_d: &Path, disk_root: Option<&crate::nofollow::PinnedDir>) -> bool {
    {
        let guard = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|set| set.iter().any(|key| key.starts_with(gdir_d)))
        {
            return true;
        }
    }
    let Some(Ok(merge_dir)) = disk_root.map(|disk_root| disk_root.pin("c", false)) else {
        return false;
    };
    let Ok(entries) = merge_dir.list() else {
        return false;
    };
    let mut running = false;
    for name in entries {
        if !name.ends_with(".partial") && !name.ends_with(".busy") {
            continue;
        }
        if name.ends_with(".busy") {
            // read no-follow and capped: the VMM may own this directory
            let dead = merge_dir
                .read(&name, 32)
                .ok()
                .and_then(|pid| String::from_utf8(pid).ok())
                .and_then(|pid| pid.trim().parse::<libc::pid_t>().ok())
                .filter(|pid| *pid > 0)
                .is_some_and(|pid| {
                    (unsafe { libc::kill(pid, 0) }) == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                });
            if dead {
                let _ = merge_dir.remove(&name);
                continue;
            }
        }
        let age = std::fs::symlink_metadata(merge_dir.join(&name))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok());
        match age {
            Some(age) if age > STALE_PARTIAL => {
                let _ = merge_dir.remove(&name);
            }
            _ => running = true,
        }
    }
    running
}

/// Delete the disk layers under `gdir/d` that no machine can read any more, given
/// the data directories of every machine on this host. Returns how many files went.
/// The caller holds this machine's fork-source lock, preventing new generations
/// while reachability is scanned. Ancestor compaction can only shorten existing
/// paths, so scanning before taking the GC lock conservatively keeps extra layers
/// without blocking other machines' compactions during the scan.
///
/// `gdir/d` belongs to the machine's VMM uid, which could swap it (or a
/// generation in it) for a link to another machine's directory: it is held
/// without following a link and walked by descriptor, so only files really in
/// it are ever removed, and each is matched by its real path, `gdir`'s real
/// path joined with the names walked.
pub(super) fn collect_unreachable_layers(gdir: &Path, machine_dirs: &[PathBuf]) -> Result<usize> {
    let Ok(disk_root) = crate::nofollow::pin_dir(gdir, &["d"], false) else {
        return Ok(0);
    };
    let Ok(gdir_d) = gdir.canonicalize().map(|gdir| gdir.join("d")) else {
        return Ok(0);
    };
    if merge_in_progress(&gdir_d, Some(&disk_root)) {
        return Ok(0);
    }
    let Some(reachable) = reachable_layers(machine_dirs) else {
        tracing::debug!(gdir = %gdir.display(), "kept every disk layer: a chain could not be read");
        return Ok(0);
    };
    let Some(_gc_guard) = lock_disk_gc(gdir, libc::LOCK_EX | libc::LOCK_NB)? else {
        return Ok(0);
    };
    if merge_in_progress(&gdir_d, Some(&disk_root)) {
        return Ok(0);
    }
    // A merge marker left by an earlier release names a merge nothing adopts
    // any more; drop it so the merged file goes once no chain reaches it.
    if let Ok(merge_dir) = disk_root.pin("c", false) {
        for name in merge_dir.list().unwrap_or_default() {
            if Path::new(&name).extension().and_then(|e| e.to_str()) == Some("ready") {
                let _ = merge_dir.remove(&name);
            }
        }
    }
    let mut removed = 0;
    let entries = disk_root
        .list()
        .map_err(|e| compact_err("list layers", e))?;
    for name in entries {
        if !disk_root.is_dir(&name) {
            continue;
        }
        let real = gdir_d.join(&name);
        let is_compact = name == "c";
        let is_generation = super::snapshot_generation_id(&real).is_some();
        if !is_compact && !is_generation {
            continue;
        }
        let Ok(dir) = disk_root.pin(&name, false) else {
            continue;
        };
        removed += remove_unreachable_files(&dir, &real, &reachable, is_compact)?;
        drop(dir);
        if is_generation {
            // Only succeeds once nothing in it is reachable.
            let _ = std::fs::remove_dir(disk_root.join(&name));
        }
    }
    if removed > 0 {
        tracing::info!(gdir = %gdir.display(), removed, "removed disk layers no machine reads");
    }
    Ok(removed)
}

/// Remove the files in `dir` (held; its real path `real`) and below that no
/// chain reaches, walking by descriptor without following a link.
fn remove_unreachable_files(
    dir: &crate::nofollow::PinnedDir,
    real: &Path,
    reachable: &HashSet<PathBuf>,
    layers_only: bool,
) -> Result<usize> {
    let mut removed = 0;
    let entries = dir.list().map_err(|e| compact_err("list layer dir", e))?;
    for name in entries {
        let path = real.join(&name);
        if dir.is_dir(&name) {
            if let Ok(child) = dir.pin(&name, false) {
                removed += remove_unreachable_files(&child, &path, reachable, layers_only)?;
            }
            let _ = std::fs::remove_dir(dir.join(&name));
            continue;
        }
        // In the merge directory only finished layers go; markers and partials stay.
        if layers_only && path.extension().and_then(|e| e.to_str()) != Some("qcow2") {
            continue;
        }
        // A link is not a layer: what it names is never matched or removed, the
        // link itself goes like any unreachable name.
        if !reachable.contains(&path) {
            dir.remove(&name)
                .map_err(|e| compact_err("remove layer", e))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collection never goes through a machine's `d`, or a generation in it,
    /// swapped for a link to another machine's directory: nothing there is
    /// removed, however unreachable it looks.
    #[test]
    fn collection_never_follows_a_linked_disk_directory() {
        let temp = tempfile::tempdir().unwrap();
        let other = temp.path().join("other");
        std::fs::create_dir_all(other.join("d/c")).unwrap();
        std::fs::create_dir_all(other.join("d/0123abcd")).unwrap();
        std::fs::write(other.join("d/c/storage.1.qcow2"), b"x").unwrap();
        std::fs::write(other.join("d/0123abcd/storage.base.qcow2"), b"x").unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir(&machine).unwrap();
        std::os::unix::fs::symlink(other.join("d"), machine.join("d")).unwrap();
        assert_eq!(collect_unreachable_layers(&machine, &[]).unwrap(), 0);

        std::fs::remove_file(machine.join("d")).unwrap();
        std::fs::create_dir(machine.join("d")).unwrap();
        std::os::unix::fs::symlink(other.join("d/0123abcd"), machine.join("d/0123abcd")).unwrap();
        std::os::unix::fs::symlink(other.join("d/c"), machine.join("d/c")).unwrap();
        assert_eq!(collect_unreachable_layers(&machine, &[]).unwrap(), 0);
        assert!(other.join("d/c/storage.1.qcow2").exists());
        assert!(other.join("d/0123abcd/storage.base.qcow2").exists());

        // a real generation of its own is still collected
        std::fs::create_dir(machine.join("d/89abcdef")).unwrap();
        std::fs::write(machine.join("d/89abcdef/storage.base.qcow2"), b"x").unwrap();
        assert_eq!(collect_unreachable_layers(&machine, &[]).unwrap(), 1);
        assert!(!machine.join("d/89abcdef").exists());
    }

    /// A flatten never reads, writes or renames through a generation
    /// directory swapped for a link to another machine's, and never takes a
    /// link left at the layer's own name for the layer: the other machine's
    /// layer of that name is left as it was, with nothing written beside it.
    #[test]
    fn a_flatten_never_follows_a_linked_generation_directory() {
        let temp = tempfile::tempdir().unwrap();
        let temp = temp.path().canonicalize().unwrap();
        let (other, machine) = (temp.join("other"), temp.join("machine"));
        std::fs::create_dir(&other).unwrap();
        std::fs::create_dir_all(machine.join("d/89abcdef")).unwrap();
        let bottom = raw_root(&temp);
        let theirs = other.join("storage.base.qcow2");
        create_overlay(&theirs, SIZE, &bottom).unwrap();
        let before = std::fs::read(&theirs).unwrap();

        std::os::unix::fs::symlink(&other, machine.join("d/0123abcd")).unwrap();
        let target = machine.join("d/0123abcd/storage.base.qcow2");
        assert!(flatten_in_place(&machine, "storage", &target, None, None).is_err());
        assert_eq!(std::fs::read(&theirs).unwrap(), before);
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1);

        let target = machine.join("d/89abcdef/storage.base.qcow2");
        std::os::unix::fs::symlink(&theirs, &target).unwrap();
        assert!(flatten_in_place(&machine, "storage", &target, None, None).is_err());
        assert_eq!(std::fs::read(&theirs).unwrap(), before);
        assert_eq!(std::fs::read_link(&target).unwrap(), theirs);
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1);
    }

    /// A layer root writes is created as a new file: a link left at its name
    /// is replaced, never written, chmodded or chowned through.
    #[test]
    fn a_link_at_a_new_layers_name_is_never_written_through() {
        let temp = tempfile::tempdir().unwrap();
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        let out = temp.path().join("layer.flatten.partial");
        std::os::unix::fs::symlink(&victim, &out).unwrap();
        let file = create_image(&out, 1 << 20, None).unwrap();
        hand_over_layer(&file, 0o4755, {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata().unwrap();
            (meta.uid(), meta.gid())
        })
        .unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");
        let meta = std::fs::symlink_metadata(&out).unwrap();
        assert!(meta.is_file());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            meta.permissions().mode() & 0o7777,
            0o755,
            "no set-id bit copied"
        );
        assert!(is_qcow2(&out).unwrap());
    }

    /// [`merge_in_progress`] of the `d` directory at `d`, held when it exists.
    fn merge_in_progress_path(d: &Path) -> bool {
        let pinned = d
            .parent()
            .and_then(|parent| crate::nofollow::pin_dir(parent, &["d"], false).ok());
        merge_in_progress(d, pinned.as_ref())
    }

    /// Tests build their chains from host-written layers, whose format the
    /// probe reads correctly.
    fn create_overlay(out: &Path, size: u64, backing: &Path) -> Result<()> {
        create_overlay_as(out, size, backing, probed_format(backing)?)
    }

    /// An overlay declaring its backing `format`, over whatever file the test
    /// names: no walk is held against it.
    fn create_overlay_as(out: &Path, size: u64, backing: &Path, format: DiskFormat) -> Result<()> {
        let unchecked = crate::disk_grants::Admitted::unchecked();
        super::create_overlay(out, size, backing, format, &unchecked).map(drop)
    }

    /// A guest owns its raw disk's bytes and can make them a qcow2 header
    /// naming any host file. The chain must end at the raw layer the host
    /// declared, never follow that header.
    #[test]
    fn a_raw_disk_that_looks_like_qcow2_ends_its_chain() {
        let temp = tempfile::TempDir::new().unwrap();
        let secret = temp.path().join("host-secret");
        std::fs::write(&secret, b"host-only").unwrap();
        let machine = temp.path().join("machine");
        std::fs::create_dir_all(&machine).unwrap();
        // The guest's raw disk, holding a real qcow2 header backed by the secret.
        let raw = machine.join(crate::data::storage::STORAGE_DISK_FILENAME);
        create_overlay(&raw, SIZE, &secret).unwrap();
        let secret = secret.canonicalize().unwrap();

        let reachable = reachable_layers(std::slice::from_ref(&machine)).unwrap();
        assert!(!reachable.contains(&secret), "{reachable:?}");

        // A branch overlay declares its base raw, and the walk stops there.
        let overlay = temp.path().join("overlay.qcow2");
        create_overlay_as(&overlay, SIZE, &raw, DiskFormat::Raw).unwrap();
        assert_eq!(
            super::super::qcow2_backing_format(&overlay).unwrap(),
            Some(DiskFormat::Raw)
        );
        let layers = chain(&overlay).unwrap();
        assert_eq!(layers.len(), 2);
        assert!(!layers.contains(&secret));
        let formats = chain_formats(&overlay, None).unwrap();
        assert_eq!(formats[1].1, DiskFormat::Raw);
    }

    #[test]
    fn a_qcow2_backing_declares_its_format() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path().join("base.qcow2");
        std::fs::write(temp.path().join("bottom"), vec![0_u8; 4096]).unwrap();
        create_overlay_as(&base, SIZE, &temp.path().join("bottom"), DiskFormat::Raw).unwrap();
        let top = temp.path().join("top.qcow2");
        create_overlay_as(&top, SIZE, &base, DiskFormat::Qcow2).unwrap();
        assert_eq!(
            super::super::qcow2_backing_format(&top).unwrap(),
            Some(DiskFormat::Qcow2)
        );
        assert_eq!(
            super::super::qcow2_backing_format(&temp.path().join("bottom")).unwrap(),
            None
        );
        assert_eq!(chain(&top).unwrap().len(), 3);
    }

    struct TestProcess(std::process::Child);

    impl TestProcess {
        fn spawn(directory: &Path, mode: &str) -> Self {
            Self(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "agent::fork::compact::tests::compaction_process_helper",
                        "--nocapture",
                    ])
                    .env("SMOLVM_COMPACTION_QA_DIRECTORY", directory)
                    .env("SMOLVM_COMPACTION_QA_MODE", mode)
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        }

        fn finish(&mut self) -> std::process::ExitStatus {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    return status;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "compaction process did not finish"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }

    impl Drop for TestProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn compaction_process_helper() {
        let Some(directory) = std::env::var_os("SMOLVM_COMPACTION_QA_DIRECTORY") else {
            return;
        };
        let directory = PathBuf::from(directory);
        match std::env::var("SMOLVM_COMPACTION_QA_MODE").unwrap().as_str() {
            "hold" => {
                let _gc_guard = lock_disk_gc(&directory, libc::LOCK_SH).unwrap();
                let _disk_guard = super::super::ForkSourceLock::acquire_at(&disk_lock_path(
                    &directory, "storage",
                ))
                .unwrap();
                let _busy = Busy::announce(directory.join("d/c/qa.busy")).unwrap();
                std::fs::write(directory.join("ready"), b"ready").unwrap();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
            "limited" => {
                let limit = libc::rlimit {
                    rlim_cur: 512 << 10,
                    rlim_max: 512 << 10,
                };
                unsafe {
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
                }
                assert!(compact_if_near_limit(&directory, None).is_err());
            }
            "low-fd" => {
                let limit = libc::rlimit {
                    rlim_cur: 64,
                    rlim_max: 64,
                };
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
                compact_if_near_limit(&directory, None).unwrap();
            }
            "compact" | "before-rename" | "after-rename" => {
                compact_if_near_limit(&directory, None).unwrap()
            }
            #[cfg(target_os = "linux")]
            "enospc" => full_filesystem_qa(&directory),
            mode => panic!("unknown QA mode: {mode}"),
        }
    }

    #[cfg(target_os = "linux")]
    fn full_filesystem_qa(directory: &Path) {
        use std::io::Write;
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNS) }, 0);
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            },
            0
        );
        let mountpoint = directory.join("full-filesystem");
        std::fs::create_dir(&mountpoint).unwrap();
        let path = std::ffi::CString::new(mountpoint.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    path.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c"size=64m".as_ptr().cast(),
                )
            },
            0
        );
        let (source, live, _) = branched_machine(&mountpoint, 30);
        let before = read_all(&live);
        let depth = super::super::qcow2_backing_depth(&live).unwrap();
        let mut filler = std::fs::File::create(mountpoint.join("filler")).unwrap();
        let mut statistics = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        assert_eq!(
            unsafe { libc::statvfs(path.as_ptr(), statistics.as_mut_ptr()) },
            0
        );
        let statistics = unsafe { statistics.assume_init() };
        let mut remaining = (statistics.f_bavail * statistics.f_frsize).saturating_sub(256 << 10);
        let buffer = vec![0xA5_u8; 1 << 20];
        while remaining > 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            filler.write_all(&buffer[..length]).unwrap();
            remaining -= length as u64;
        }
        filler.sync_all().unwrap();
        let error = compact_if_near_limit(&source, None).unwrap_err();
        eprintln!("full-filesystem compaction failure: {error}");
        assert!(error.to_string().contains("os error 28"), "{error}");
        assert_eq!(super::super::qcow2_backing_depth(&live).unwrap(), depth);
        assert_eq!(read_all(&live), before);
        drop(filler);
        std::fs::remove_file(mountpoint.join("filler")).unwrap();
        compact_if_near_limit(&source, None).unwrap();
        assert_eq!(read_all(&live), before);
        assert!(super::super::qcow2_backing_depth(&live).unwrap() < COMPACT_AT_DEPTH);
    }

    const SIZE: u64 = 8 << 20;
    const CLUSTER: u64 = 64 << 10;

    fn raw_root(dir: &Path) -> PathBuf {
        let path = dir.join("root.raw");
        let mut bytes = vec![0_u8; SIZE as usize];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i / CLUSTER as usize) as u8 | 1;
        }
        std::fs::write(&path, bytes).unwrap();
        path.canonicalize().unwrap()
    }

    fn writable(path: &Path) -> SyncFormatAccess<ImagoFile> {
        let qcow = Qcow2::<ImagoFile>::builder_path(path)
            .data_file(None)
            .write(true)
            .open_sync(PermissiveImplicitOpenGate::default())
            .unwrap();
        SyncFormatAccess::new(qcow).unwrap()
    }

    fn read_all(path: &Path) -> Vec<u8> {
        let access = open_readonly(path, true).unwrap();
        let mut bytes = vec![0_u8; access.size() as usize];
        access.read(&mut bytes[..], 0).unwrap();
        bytes
    }

    /// A stack of layers, each writing one cluster and zeroing another, the way a
    /// source branched many times leaves its disk.
    fn layered(dir: &Path, depth: usize) -> (PathBuf, Vec<PathBuf>) {
        let root = raw_root(dir);
        let mut below = root.clone();
        let mut layers = Vec::new();
        for n in 0..depth {
            let layer = dir.join(format!("l{n}.qcow2"));
            create_overlay(&layer, SIZE, &below).unwrap();
            let access = writable(&layer);
            let at = (n as u64 * 3 % (SIZE / CLUSTER)) * CLUSTER;
            access
                .write(&vec![0xA0 + n as u8; 4096][..], at + 512)
                .unwrap();
            access
                .write_zeroes(((n as u64 * 5 + 1) % (SIZE / CLUSTER)) * CLUSTER, CLUSTER)
                .unwrap();
            access.flush().unwrap();
            drop(access);
            below = layer.canonicalize().unwrap();
            layers.push(below.clone());
        }
        (root, layers)
    }

    /// A machine dir laid out as live branching leaves it: a raw root, then one
    /// generation layer per branch under `d/<8 hex>/storage.base.qcow2`, each
    /// backed by the one before and each writing a cluster, then the live top.
    fn branched_machine(dir: &Path, generations: usize) -> (PathBuf, PathBuf, Vec<PathBuf>) {
        let gdir = dir.join("vm");
        std::fs::create_dir_all(gdir.join("d")).unwrap();
        let root = gdir.join("storage.raw");
        let mut bytes = vec![0_u8; SIZE as usize];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i / CLUSTER as usize) as u8 | 1;
        }
        std::fs::write(&root, bytes).unwrap();
        let mut below = root.canonicalize().unwrap();
        let mut gens = Vec::new();
        for n in 0..generations {
            let path = gdir
                .join("d")
                .join(format!("{n:08x}"))
                .join("storage.base.qcow2");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            create_overlay(&path, SIZE, &below).unwrap();
            let access = writable(&path);
            let at = (n as u64 * 3 % (SIZE / CLUSTER)) * CLUSTER;
            access
                .write(&vec![0x40 + n as u8; 4096][..], at + 512)
                .unwrap();
            access.flush().unwrap();
            drop(access);
            below = path.canonicalize().unwrap();
            gens.push(below.clone());
        }
        let live = gdir.join("storage.qcow2");
        create_overlay(&live, SIZE, &below).unwrap();
        (gdir, live.canonicalize().unwrap(), gens)
    }

    /// The layer flattened is the one right beneath the writable top, onto the
    /// first layer that is not a generation; a shallow chain is left alone.
    #[test]
    fn flatten_to_raw_reads_exactly_as_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let (_, layers) = layered(dir.path(), 4);
        let top = layers.last().unwrap();
        let out = dir.path().join("flat.raw");

        flatten_to_raw(top, &out).unwrap();

        assert_eq!(std::fs::read(&out).unwrap(), read_all(top));
    }

    /// A flatten (compaction, `pack create --from-vm`) writes what it reads to a
    /// file others read, so a chain naming a backing root did not attach, or
    /// one renamed after the walk, is refused; one its machine owns is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_flatten_reads_only_a_chain_root_attached() {
        let passwd = Path::new("/etc/passwd");
        if unsafe { libc::geteuid() } == 0 || !passwd.is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let grants = dir.path().join("grants");
        let (_, layers) = layered(dir.path(), 2);
        let top = layers.last().unwrap();
        let evil = dir.path().join("evil.qcow2");
        create_overlay_as(&evil, SIZE, passwd, DiskFormat::Raw).unwrap();

        crate::disk_grants::enforce_on_this_thread(Some(grants));
        let kept = flatten_to_raw(top, &dir.path().join("kept.raw"));
        let refused = flatten_to_raw(&evil, &dir.path().join("refused.raw"));
        let admitted = crate::disk_grants::admit_chain(top, None, "test").unwrap();
        crate::portable_checkpoint::rewrite_qcow2_backing(top, passwd.to_str().unwrap()).unwrap();
        let swapped = Qcow2::<ImagoFile>::builder_path(top)
            .data_file(None)
            .open_sync(admitted.gate())
            .err()
            .map(|error| error.to_string());
        crate::disk_grants::enforce_on_this_thread(None);

        kept.unwrap();
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("did not attach"), "{error}");
        assert!(!dir.path().join("refused.raw").exists());
        let swapped = swapped.expect("a backing renamed after the walk was opened");
        assert!(
            swapped.contains("not a file of the disk chain"),
            "{swapped}"
        );
    }

    /// A merge looks the backing it keeps up by name again after its chain was
    /// admitted, and the machine's VMM may have left a link at that name by
    /// then: the writer, which copies from the backing, opens only a file the
    /// walk admitted, and no other is granted to the merged layer. A file
    /// outside the chain stands for the link's target.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_merge_keeps_only_a_backing_its_walk_admitted() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let grants = dir.path().join("grants");
        let (root, layers) = layered(dir.path(), 3);
        let top = layers.last().unwrap();
        let host_file = dir.path().join("host-file");
        std::fs::write(&host_file, vec![0x5a_u8; SIZE as usize]).unwrap();
        let merged = dir.path().join("kept.qcow2");

        crate::disk_grants::enforce_on_this_thread(Some(grants.clone()));
        let swapped = merge_onto(top, &root, &host_file, &dir.path().join("swapped.qcow2"));
        let granted = grants.exists() && std::fs::read_dir(&grants).unwrap().next().is_some();
        let kept = merge_onto(top, &root, &root, &merged);
        crate::disk_grants::enforce_on_this_thread(None);

        let error = swapped.unwrap_err().to_string();
        assert!(error.contains("not a file of the disk chain"), "{error}");
        assert!(!dir.path().join("swapped.qcow2").exists());
        assert!(!granted, "a backing outside the chain was granted");
        // the backing the walk admitted is kept, and granted
        kept.unwrap();
        assert_eq!(read_all(&merged), read_all(top));
        assert!(std::fs::read_dir(&grants).unwrap().next().is_some());
    }

    /// A flatten in place renames a new file over a layer the live top and its
    /// branches name, and their grants recorded the old file: the live chain must
    /// still be admitted afterwards, or the source is refused its next fork.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_flatten_in_place_keeps_the_layers_above_it_admitted() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // A uid that owns none of the layers, as a VMM's does not own the
        // generations root made: every backing must be admitted by its grant.
        let vmm = u32::MAX - 1;
        let dir = tempfile::tempdir().unwrap();
        crate::disk_grants::enforce_on_this_thread(Some(dir.path().join("grants")));
        let (gdir, live, _) = branched_machine(dir.path(), 20);
        let before = crate::disk_grants::admit_chain(&live, Some(vmm), "test").map(drop);
        let (target, root) = flatten_target(&gdir, "storage", &live, COMPACT_AT_DEPTH)
            .unwrap()
            .unwrap();
        let replaced = std::fs::metadata(&target).unwrap();
        flatten_in_place(&gdir, "storage", &target, root.as_deref(), None).unwrap();
        let after = crate::disk_grants::admit_chain(&live, Some(vmm), "test").map(drop);
        crate::disk_grants::enforce_on_this_thread(None);

        before.unwrap();
        {
            use std::os::unix::fs::MetadataExt;
            let flattened = std::fs::metadata(&target).unwrap();
            assert_ne!(
                flattened.ino(),
                replaced.ino(),
                "the flatten replaced the file"
            );
        }
        after.unwrap();
    }

    /// A publish flattens with many readers at once: the result must read exactly
    /// as the chain across every reader's share, chunk boundaries and all-zero
    /// spans, and stand alone.
    #[test]
    fn flatten_standalone_reads_exactly_as_the_chain_with_parallel_readers() {
        use std::os::unix::fs::FileExt;
        const SIZE: u64 = 50 * COPY_CHUNK;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root.raw");
        let file = std::fs::File::create(&root).unwrap();
        file.set_len(SIZE).unwrap();
        for chunk in 0..50u64 {
            // Chunks 20..30 stay zero; the rest each carry their own pattern.
            if !(20..30).contains(&chunk) {
                let fill = vec![chunk as u8 + 1; COPY_CHUNK as usize];
                file.write_all_at(&fill, chunk * COPY_CHUNK).unwrap();
            }
        }
        drop(file);
        let top = dir.path().join("top.qcow2");
        create_overlay(&top, SIZE, &root.canonicalize().unwrap()).unwrap();
        let access = writable(&top);
        access
            .write(&[0xEE; 8192][..], 3 * COPY_CHUNK - 4096)
            .unwrap();
        access.write(&[0x00; 65536][..], 7 * COPY_CHUNK).unwrap();
        access
            .write(&[0x5A; 4096][..], 25 * COPY_CHUNK + 12345)
            .unwrap();
        access.flush().unwrap();
        drop(access);
        let out = dir.path().join("flat.qcow2");
        let calls = std::sync::atomic::AtomicUsize::new(0);

        flatten_standalone(&top, &out, &|| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .unwrap();

        assert_eq!(read_all(&out), read_all(&top));
        assert!(
            qcow2_backing_name(&out).unwrap().is_none(),
            "the flattened image must stand alone"
        );
        // Holes in the base are never read: 40 written chunks, plus chunk 25,
        // which only the overlay wrote into.
        assert_eq!(calls.into_inner(), 41, "one progress call per chunk read");
        let failed = dir.path().join("missing.qcow2");
        assert!(flatten_standalone(&dir.path().join("absent.qcow2"), &failed, &|| {}).is_err());
        assert!(!failed.exists(), "a failed flatten leaves nothing behind");
    }

    #[test]
    fn flatten_to_raw_keeps_unwritten_space_as_holes() {
        use std::os::unix::fs::MetadataExt;
        const BIG: u64 = 256 << 20;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root.raw");
        std::fs::File::create(&root).unwrap().set_len(BIG).unwrap();
        let top = dir.path().join("top.qcow2");
        create_overlay(&top, BIG, &root.canonicalize().unwrap()).unwrap();
        let access = writable(&top);
        access.write(&[0xAB; 4096][..], 1 << 20).unwrap();
        access.write(&[0xCD; 4096][..], 200 << 20).unwrap();
        access.flush().unwrap();
        drop(access);
        let out = dir.path().join("flat.raw");

        flatten_to_raw(&top, &out).unwrap();

        let meta = std::fs::metadata(&out).unwrap();
        assert_eq!(meta.len(), BIG);
        assert!(
            meta.blocks() * 512 < 4 << 20,
            "8 KiB of data took {} bytes on disk",
            meta.blocks() * 512
        );
        assert_eq!(std::fs::read(&out).unwrap(), read_all(&top));
    }

    #[test]
    fn copy_onto_a_blank_disk_reads_as_the_chain_and_refuses_a_smaller_one() {
        const BIG: u64 = 64 << 20;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root.raw");
        std::fs::File::create(&root).unwrap().set_len(BIG).unwrap();
        let top = dir.path().join("top.qcow2");
        create_overlay(&top, BIG, &root.canonicalize().unwrap()).unwrap();
        let access = writable(&top);
        // In the first megabyte, across its end, and far from it.
        access.write(&[0xAB; 4096][..], 1024).unwrap();
        access.write(&[0xEF; 8192][..], (1 << 20) - 4096).unwrap();
        access.write(&[0xCD; 4096][..], 40 << 20).unwrap();
        access.flush().unwrap();
        drop(access);

        // A disk larger than the chain: the rest of it stays as it was.
        let out = dir.path().join("device");
        std::fs::File::create(&out)
            .unwrap()
            .set_len(BIG + 4096)
            .unwrap();
        copy_onto(&top, &out).unwrap();
        let copied = std::fs::read(&out).unwrap();
        assert_eq!(copied[..BIG as usize], read_all(&top)[..]);
        assert!(copied[BIG as usize..].iter().all(|byte| *byte == 0));

        let small = dir.path().join("small");
        std::fs::File::create(&small)
            .unwrap()
            .set_len(BIG - 4096)
            .unwrap();
        assert!(copy_onto(&top, &small).is_err());
        assert!(std::fs::read(&small).unwrap().iter().all(|byte| *byte == 0));
    }

    /// A machine that was never branched keeps its storage disk in a raw
    /// file, and that is the disk a new machine on a storage volume has: the
    /// copy onto the volume failed with "Not a qcow2 file" and the volume was
    /// formatted empty, so the guest fetched its image a second time.
    #[test]
    fn copy_onto_takes_a_raw_disk_as_it_takes_a_chain() {
        use std::os::unix::fs::FileExt;
        const BIG: u64 = 64 << 20;
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("storage.raw");
        let file = std::fs::File::create(&raw).unwrap();
        file.set_len(BIG).unwrap();
        // In the first megabyte, across its end, and far from it.
        file.write_all_at(&[0xAB; 4096], 1024).unwrap();
        file.write_all_at(&[0xEF; 8192], (1 << 20) - 4096).unwrap();
        file.write_all_at(&[0xCD; 4096], 40 << 20).unwrap();
        file.sync_all().unwrap();
        let out = dir.path().join("device");
        std::fs::File::create(&out)
            .unwrap()
            .set_len(BIG + 4096)
            .unwrap();
        copy_onto(&raw, &out).unwrap();
        let copied = std::fs::read(&out).unwrap();
        assert_eq!(copied[..BIG as usize], std::fs::read(&raw).unwrap()[..]);
        assert!(copied[BIG as usize..].iter().all(|byte| *byte == 0));
        let small = dir.path().join("small");
        std::fs::File::create(&small)
            .unwrap()
            .set_len(BIG - 4096)
            .unwrap();
        assert!(copy_onto(&raw, &small).is_err());
    }

    #[test]
    fn the_newest_immutable_generation_is_the_flatten_target() {
        let dir = tempfile::tempdir().unwrap();
        let (gdir, live, gens) = branched_machine(dir.path(), 20);
        let (target, root) = flatten_target(&gdir, "storage", &live, COMPACT_AT_DEPTH)
            .unwrap()
            .unwrap();
        assert_eq!(&target, gens.last().unwrap(), "never the live layer itself");
        assert_eq!(root, Some(gdir.join("storage.raw").canonicalize().unwrap()));
        assert!(flatten_target(&gdir, "storage", &live, 64)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_branch_inheriting_a_deep_golden_can_fork_again() {
        let dir = tempfile::tempdir().unwrap();
        let (parent, parent_live, generations) = branched_machine(&dir.path().join("parent"), 31);
        let child = dir.path().join("child");
        std::fs::create_dir_all(&child).unwrap();
        let child_live = child.join("storage.qcow2");
        create_overlay(&child_live, SIZE, generations.last().unwrap()).unwrap();
        let sibling = dir.path().join("sibling.qcow2");
        create_overlay(&sibling, SIZE, generations.last().unwrap()).unwrap();
        let expected = read_all(&child_live);
        let parent_expected = read_all(&parent_live);
        let existing_reader = open_readonly(&parent_live, true).unwrap();
        assert!(super::super::qcow2_backing_depth(&child_live).unwrap() >= 32);

        compact_if_near_limit(&child, None).unwrap();

        super::super::ensure_fork_disk_chain_is_bounded(&child).unwrap();
        assert!(chain(&child_live).unwrap().len() <= COMPACT_AT_DEPTH);
        assert_eq!(read_all(&child_live), expected);
        assert_eq!(read_all(&sibling), expected);
        assert_eq!(read_all(&parent_live), parent_expected);
        let mut existing_bytes = vec![0_u8; SIZE as usize];
        existing_reader.read(&mut existing_bytes, 0).unwrap();
        assert_eq!(existing_bytes, parent_expected);
        assert!(!merge_in_progress_path(&parent.join("d")));
    }

    #[test]
    fn a_failed_flatten_leaves_the_source_disk_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (source, live, _) = branched_machine(dir.path(), 30);
        let before = read_all(&live);
        let depth = super::super::qcow2_backing_depth(&live).unwrap();
        std::fs::write(source.join("d/c"), b"not a directory").unwrap();
        assert!(compact_if_near_limit(&source, None).is_err());
        assert_eq!(super::super::qcow2_backing_depth(&live).unwrap(), depth);
        assert_eq!(read_all(&live), before);
    }

    #[test]
    fn a_local_generation_on_a_deep_inherited_base_becomes_standalone() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, generations) = branched_machine(&dir.path().join("parent"), 25);
        let child = dir.path().join("child");
        let target = child.join("d/00000001/storage.base.qcow2");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        create_overlay(&target, SIZE, generations.last().unwrap()).unwrap();
        let live = child.join("storage.qcow2");
        create_overlay(&live, SIZE, &target).unwrap();
        let access = writable(&live);
        access.write(&[91_u8; 4096][..], 0).unwrap();
        access.flush().unwrap();
        let before = read_all(&live);
        compact_if_near_limit(&child, None).unwrap();
        assert!(qcow2_backing_name(&target).unwrap().is_none());
        assert_eq!(chain(&live).unwrap().len(), 2);
        assert_eq!(read_all(&live), before);
    }

    #[test]
    fn a_deep_fork_waits_for_a_merge_instead_of_hitting_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let (parent, live, _) = branched_machine(dir.path(), 30);
        let claim = Claim::take(parent.canonicalize().unwrap().join("d/storage")).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let source = parent.clone();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            result_tx
                .send(compact_if_near_limit(&source, None))
                .unwrap();
        });
        started_rx.recv().unwrap();
        assert!(matches!(
            result_rx.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        drop(claim);
        result_rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert!(chain(&live).unwrap().len() < COMPACT_AT_DEPTH);
    }

    #[test]
    fn repeated_golden_job_golden_cycles_keep_disks_bounded_and_siblings_intact() {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, _, _) = branched_machine(&dir.path().join("root"), 0);
        let mut siblings = Vec::new();
        let mut deepest = 0;
        for cycle in 0..12 {
            for step in 0..9 {
                compact_if_near_limit(&source, None).unwrap();
                super::super::ensure_fork_disk_chain_is_bounded(&source).unwrap();
                let live = source.join("storage.qcow2");
                let access = writable(&live);
                access
                    .write(&[cycle as u8 + 1; 4096][..], step * CLUSTER)
                    .unwrap();
                if step == 3 {
                    access.write_zeroes(CLUSTER * 20, CLUSTER).unwrap();
                }
                access.flush().unwrap();
                drop(access);
                let target = source.join(format!("d/{step:08x}/storage.base.qcow2"));
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::rename(&live, &target).unwrap();
                create_overlay(&live, SIZE, &target).unwrap();
                deepest = deepest.max(super::super::qcow2_backing_depth(&live).unwrap());
                assert!(deepest < super::super::MAX_FORK_DISK_CHAIN_DEPTH);
            }
            let base = source.join("d/00000008/storage.base.qcow2");
            let expected = read_all(&base);
            let sibling = dir.path().join(format!("sibling-{cycle}.qcow2"));
            create_overlay(&sibling, SIZE, &base).unwrap();
            siblings.push((sibling, expected));
            source = dir.path().join(format!("golden-{cycle}"));
            std::fs::create_dir_all(&source).unwrap();
            create_overlay(&source.join("storage.qcow2"), SIZE, &base).unwrap();
        }
        assert!(deepest >= SYNC_COMPACT_AT_DEPTH);
        for (sibling, expected) in siblings {
            assert_eq!(read_all(&sibling), expected);
        }
    }

    /// A machine as a checkpoint restore installs it: `files` captured layers,
    /// the writable top at `storage.qcow2`, every backing beside it under the
    /// reserved `.smolcheckpoint-storage-<n>` names and named relative to the
    /// layer above, the deepest a raw image. Each layer writes its own cluster.
    fn restored_machine(dir: &Path, files: usize) -> PathBuf {
        let gdir = dir.join("restored");
        std::fs::create_dir_all(&gdir).unwrap();
        let bottom = gdir.join(format!(".smolcheckpoint-storage-{}.raw", files - 1));
        let mut bytes = vec![0_u8; SIZE as usize];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i / CLUSTER as usize) as u8 | 1;
        }
        std::fs::write(&bottom, bytes).unwrap();
        let mut below = bottom;
        for index in (0..files - 1).rev() {
            let layer = if index == 0 {
                gdir.join("storage.qcow2")
            } else {
                gdir.join(format!(".smolcheckpoint-storage-{index}.qcow2"))
            };
            create_overlay(&layer, SIZE, &below.canonicalize().unwrap()).unwrap();
            crate::portable_checkpoint::rewrite_qcow2_backing(
                &layer,
                below.file_name().unwrap().to_str().unwrap(),
            )
            .unwrap();
            let access = writable(&layer);
            let at = (index as u64 * 7 % (SIZE / CLUSTER)) * CLUSTER;
            access
                .write(&vec![0x10 + index as u8; 4096][..], at + 1024)
                .unwrap();
            access.flush().unwrap();
            drop(access);
            below = layer;
        }
        gdir
    }

    fn depth(path: &Path) -> usize {
        super::super::qcow2_backing_depth(path).unwrap()
    }

    /// Production, 2026-11-08: a CI golden restored from a 38-file checkpoint
    /// was frozen and branched; its job machine sat 38 layers deep, and every
    /// live branch of it was refused, because no layer in its chain was one
    /// compaction recognised. The restored layers are folded instead, and the
    /// golden's own active disk, which its branches read, is left alone.
    #[test]
    fn a_job_branched_from_a_golden_restored_from_a_deep_checkpoint_can_branch_live() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let golden = restored_machine(dir.path(), 38);
        let golden_active = golden.join("storage.qcow2");
        assert_eq!(depth(&golden_active), 37);
        let job = dir.path().join("job");
        std::fs::create_dir_all(&job).unwrap();
        let job_active = job.join("storage.qcow2");
        create_overlay(&job_active, SIZE, &golden_active.canonicalize().unwrap()).unwrap();
        let access = writable(&job_active);
        access.write(&[0xEE; 4096][..], 3 * CLUSTER).unwrap();
        access.flush().unwrap();
        drop(access);
        assert_eq!(depth(&job_active), 38);
        let job_expected = read_all(&job_active);
        let golden_expected = read_all(&golden_active);
        let golden_inode = std::fs::metadata(&golden_active).unwrap().ino();

        // What a live branch of the job runs before it freezes the job's disk.
        compact_if_near_limit(&job, None).unwrap();
        super::super::ensure_fork_disk_chain_is_bounded(&job).unwrap();

        assert!(
            depth(&job_active) < COMPACT_AT_DEPTH,
            "{}",
            depth(&job_active)
        );
        assert_eq!(read_all(&job_active), job_expected);
        assert_eq!(read_all(&golden_active), golden_expected);
        assert_eq!(
            std::fs::metadata(&golden_active).unwrap().ino(),
            golden_inode
        );
    }

    /// The restored golden itself folds its checkpoint layers before its first
    /// branch, keeping the layer its writable top names.
    #[test]
    fn a_machine_restored_from_a_deep_checkpoint_compacts_before_branching() {
        let dir = tempfile::tempdir().unwrap();
        let golden = restored_machine(dir.path(), 38);
        let active = golden.join("storage.qcow2");
        let expected = read_all(&active);
        compact_if_near_limit(&golden, None).unwrap();
        assert!(depth(&active) < COMPACT_AT_DEPTH, "{}", depth(&active));
        assert_eq!(read_all(&active), expected);
        assert!(golden.join(".smolcheckpoint-storage-1.qcow2").is_file());
    }

    /// After a standalone flatten the bottom of a chain is a generation the
    /// machine wrote itself. Generations stacked on it later still fold.
    #[test]
    fn generations_on_a_standalone_flattened_bottom_keep_compacting() {
        let dir = tempfile::tempdir().unwrap();
        let (gdir, live, generations) = branched_machine(dir.path(), 30);
        let bottom = &generations[0];
        let flat = dir.path().join("flat.qcow2");
        flatten_standalone(bottom, &flat, &|| {}).unwrap();
        std::fs::rename(&flat, bottom).unwrap();
        assert!(qcow2_backing_name(bottom).unwrap().is_none());
        assert_eq!(depth(&live), 30);
        let expected = read_all(&live);
        compact_if_near_limit(&gdir, None).unwrap();
        assert!(depth(&live) < COMPACT_AT_DEPTH, "{}", depth(&live));
        assert_eq!(read_all(&live), expected);
    }

    /// `count` frozen machines, each a branch of the one before: every one's
    /// active disk is the next one's base, and none may be replaced.
    fn frozen_lineage(dir: &Path, count: usize) -> Vec<PathBuf> {
        let first = dir.join("frozen-0");
        std::fs::create_dir_all(&first).unwrap();
        let root = first.join("storage.raw");
        std::fs::write(&root, vec![1_u8; SIZE as usize]).unwrap();
        let mut below = root.canonicalize().unwrap();
        let mut machines = Vec::new();
        for index in 0..count {
            let machine = dir.join(format!("frozen-{index}"));
            std::fs::create_dir_all(&machine).unwrap();
            let active = machine.join("storage.qcow2");
            create_overlay(&active, SIZE, &below).unwrap();
            let access = writable(&active);
            let at = (index as u64 * 3 % (SIZE / CLUSTER)) * CLUSTER;
            access
                .write(&vec![0x30 + index as u8; 4096][..], at + 2048)
                .unwrap();
            access.flush().unwrap();
            drop(access);
            below = active.canonicalize().unwrap();
            machines.push(machine);
        }
        machines
    }

    /// A clone of the last of 20 frozen sources gets a short base the source
    /// owns, read exactly as its active disk, made once and kept for the next
    /// clone while the disk it copies stays the same; the frozen disks keep
    /// their inodes.
    #[test]
    fn a_clone_of_a_deep_frozen_lineage_gets_a_short_shared_base() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let machines = frozen_lineage(dir.path(), 20);
        let source = machines.last().unwrap();
        let active = source.join("storage.qcow2").canonicalize().unwrap();
        let inode = std::fs::metadata(&active).unwrap().ino();
        let expected = read_all(&active);

        let (base, guard) = shallow_clone_base(source, "storage", &active).unwrap();
        assert!(guard.is_some());
        drop(guard);
        assert_ne!(base, active);
        assert_eq!(chain(&base).unwrap().len(), 1);
        assert_eq!(read_all(&base), expected);
        assert_eq!(std::fs::metadata(&active).unwrap().ino(), inode);
        let built = std::fs::metadata(&base).unwrap().ino();

        let (again, _) = shallow_clone_base(source, "storage", &active).unwrap();
        assert_eq!(again, base);
        assert_eq!(std::fs::metadata(&again).unwrap().ino(), built);
        let dirs: Vec<PathBuf> = machines.clone();
        collect_unreachable_layers(source, &dirs).unwrap();
        assert!(base.is_file(), "kept while the disk it copies is unchanged");

        // A shallow source is left as it is.
        let first = machines[0].join("storage.qcow2").canonicalize().unwrap();
        let (same, guard) = shallow_clone_base(&machines[0], "storage", &first).unwrap();
        assert_eq!(same, first);
        assert!(guard.is_none());
    }

    /// One hundred CI cycles at the engine's level: each run's job is branched
    /// from the previous golden, written, sometimes branched live a few times,
    /// then frozen as the next golden. Restored-checkpoint layers start the
    /// lineage 37 deep. No disk ever reaches the limit, and earlier jobs still
    /// read what they wrote.
    #[test]
    fn a_hundred_frozen_golden_cycles_stay_shallow() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut golden = restored_machine(dir.path(), 38);
        let mut deepest = 0;
        let mut kept = Vec::new();
        for cycle in 0..100_u64 {
            // The branch that freezes the golden compacts it first.
            compact_if_near_limit(&golden, None).unwrap();
            let active = golden.join("storage.qcow2").canonicalize().unwrap();
            let (base, guard) = shallow_clone_base(&golden, "storage", &active).unwrap();
            let job = dir.path().join(format!("job-{cycle}"));
            std::fs::create_dir_all(&job).unwrap();
            let live = job.join("storage.qcow2");
            create_overlay(&live, SIZE, &base).unwrap();
            drop(guard);
            deepest = deepest.max(depth(&live));
            let access = writable(&live);
            access
                .write(&[cycle as u8 + 1; 4096][..], (cycle % 64) * CLUSTER)
                .unwrap();
            access.flush().unwrap();
            drop(access);
            // Every third job fans out: live branches rotate its disk.
            for step in 0..(if cycle % 3 == 0 { 3 } else { 0 }) {
                compact_if_near_limit(&job, None).unwrap();
                super::super::ensure_fork_disk_chain_is_bounded(&job).unwrap();
                let target = job.join(format!("d/{step:08x}/storage.base.qcow2"));
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::rename(&live, &target).unwrap();
                create_overlay(&live, SIZE, &target.canonicalize().unwrap()).unwrap();
                deepest = deepest.max(depth(&live));
            }
            if cycle % 10 == 0 {
                kept.push((live.clone(), read_all(&live)));
            }
            golden = job;
        }
        assert!(
            deepest <= CLONE_BASE_COMPACT_AT_DEPTH + 3,
            "deepest chain was {deepest}"
        );
        for (disk, expected) in kept {
            assert_eq!(read_all(&disk), expected, "{}", disk.display());
        }
    }

    #[test]
    fn measured_depth_includes_cache_disks_and_does_not_truncate_at_32() {
        let dir = tempfile::tempdir().unwrap();
        let (source, live, _) = branched_machine(dir.path(), 35);
        let cache = source
            .join(crate::data::storage::CACHE_DISK_FILENAME)
            .with_extension("qcow2");
        create_overlay(&cache, SIZE, &live).unwrap();
        assert_eq!(
            super::super::disk_chain_depth_at(&source).unwrap(),
            Some(37)
        );
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert_eq!(super::super::disk_chain_depth_at(&empty).unwrap(), None);
        std::fs::write(empty.join("storage.raw"), [0_u8; 32]).unwrap();
        assert_eq!(super::super::disk_chain_depth_at(&empty).unwrap(), Some(0));
    }

    #[test]
    fn a_missing_backing_is_not_reported_as_zero_depth() {
        let dir = tempfile::tempdir().unwrap();
        let (source, _, generations) = branched_machine(dir.path(), 1);
        std::fs::remove_file(&generations[0]).unwrap();
        assert!(super::super::disk_chain_depth_at(&source).is_err());
    }

    #[test]
    fn arbitrary_inherited_layers_are_not_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let (_, layers) = layered(dir.path(), 30);
        let child = dir.path().join("child");
        std::fs::create_dir_all(&child).unwrap();
        let child_live = child.join("storage.qcow2");
        create_overlay(&child_live, SIZE, layers.last().unwrap()).unwrap();
        assert!(
            flatten_target(&child, "storage", &child_live, SYNC_COMPACT_AT_DEPTH)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn generations_behind_frozen_active_disks_compact_without_replacing_them() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let (_, mut live, _) = branched_machine(dir.path(), 24);
        let mut frozen = vec![(live.clone(), std::fs::metadata(&live).unwrap().ino())];
        let mut child = PathBuf::new();
        for index in 0..7 {
            child = dir.path().join(format!("frozen-{index}"));
            std::fs::create_dir(&child).unwrap();
            let next = child.join("storage.qcow2");
            create_overlay(&next, SIZE, &live).unwrap();
            frozen.push((next.clone(), std::fs::metadata(&next).unwrap().ino()));
            live = next;
        }
        let before = read_all(&live);
        assert_eq!(super::super::qcow2_backing_depth(&live).unwrap(), 32);
        compact_if_near_limit(&child, None).unwrap();
        assert_eq!(super::super::qcow2_backing_depth(&live).unwrap(), 8);
        assert_eq!(read_all(&live), before);
        for (disk, inode) in frozen {
            assert_eq!(std::fs::metadata(&disk).unwrap().ino(), inode);
        }
    }

    /// Writes keep landing on the live layer while the layer beneath it is
    /// flattened, and none is lost: the chain afterwards is three files deep and
    /// reads the same as before, plus every write made meanwhile.
    #[test]
    fn writes_to_the_live_layer_during_a_flatten_are_never_lost() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (gdir, live, gens) = branched_machine(dir.path(), 20);
        let before = read_all(&live);
        let (target, root) = flatten_target(&gdir, "storage", &live, COMPACT_AT_DEPTH)
            .unwrap()
            .unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (live, stop) = (live.clone(), stop.clone());
            std::thread::spawn(move || {
                let access = writable(&live);
                let mut written = Vec::new();
                let mut n = 0_u64;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) || n < 64 {
                    let at = (n % (SIZE / CLUSTER)) * CLUSTER + 1024;
                    let stamp = (n as u32).to_le_bytes();
                    access.write(&stamp[..], at).unwrap();
                    access.flush().unwrap();
                    written.push((at, stamp));
                    n += 1;
                }
                written
            })
        };
        flatten_in_place(&gdir, "storage", &target, root.as_deref(), None).unwrap();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let written = writer.join().unwrap();

        assert_eq!(
            chain(&live).unwrap().len(),
            3,
            "live, flattened layer, root"
        );
        let after = read_all(&live);
        let mut expected = before;
        for (at, stamp) in &written {
            expected[*at as usize..*at as usize + 4].copy_from_slice(stamp);
        }
        assert_eq!(
            after, expected,
            "every write made during the flatten survives"
        );
        assert_eq!(
            gens.last().unwrap(),
            &target,
            "the flattened file kept its path"
        );
    }

    /// A reader that opened the target before the flatten keeps the old file and
    /// reads the same bytes it always did.
    #[test]
    fn an_open_reader_keeps_the_file_it_opened() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (gdir, live, _) = branched_machine(dir.path(), 20);
        let (target, root) = flatten_target(&gdir, "storage", &live, COMPACT_AT_DEPTH)
            .unwrap()
            .unwrap();
        let opened = open_readonly(&target, true).unwrap();
        let mut old = vec![0_u8; opened.size() as usize];
        opened.read(&mut old[..], 0).unwrap();
        flatten_in_place(&gdir, "storage", &target, root.as_deref(), None).unwrap();
        let mut again = vec![0_u8; opened.size() as usize];
        opened.read(&mut again[..], 0).unwrap();
        assert_eq!(again, old);
        assert_eq!(read_all(&target), old, "the new file reads the same");
    }

    #[test]
    fn a_merge_onto_the_root_reads_exactly_like_the_chain_it_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let (root, layers) = layered(dir.path(), 20);
        let top = layers.last().unwrap();
        let merged = dir.path().join("merged.qcow2");
        merge_onto(top, &root, &root, &merged).unwrap();
        assert_eq!(read_all(&merged), read_all(top));
        assert_eq!(
            chain(&merged).unwrap().len(),
            2,
            "the merge sits directly on the root"
        );
    }

    #[test]
    fn adopting_a_merge_copies_only_what_was_written_since() {
        let dir = tempfile::tempdir().unwrap();
        let (root, layers) = layered(dir.path(), 20);
        // The background merge covered layer 15; layers 16..19 landed while it ran.
        let compacted = dir.path().join("compacted.qcow2");
        merge_onto(&layers[15], &root, &root, &compacted).unwrap();
        let top = layers.last().unwrap();
        let merged = dir.path().join("since.qcow2");
        merge_onto(top, &layers[15], &compacted, &merged).unwrap();
        assert_eq!(read_all(&merged), read_all(top));
        assert_eq!(chain(&merged).unwrap().len(), 3);
    }

    #[test]
    fn only_layers_written_under_d_are_folded() {
        let gdir_d = Path::new("/vms/m/d");
        assert!(is_generation_layer(
            gdir_d,
            "storage",
            Path::new("/vms/m/d/0123abcd/storage.base.qcow2")
        ));
        assert!(is_generation_layer(
            gdir_d,
            "storage",
            Path::new("/vms/m/d/0123abcd/storage.merged.qcow2")
        ));
        assert!(is_generation_layer(
            gdir_d,
            "storage",
            Path::new("/vms/m/d/c/storage.17.qcow2")
        ));
        assert!(!is_generation_layer(
            gdir_d,
            "storage",
            Path::new("/vms/m/d/0123abcd/.smolcheckpoint-storage-0.qcow2")
        ));
        assert!(!is_generation_layer(
            gdir_d,
            "storage",
            Path::new("/vms/m/storage.raw")
        ));
        assert!(!is_generation_layer(
            gdir_d,
            "overlay",
            Path::new("/vms/m/d/c/storage.17.qcow2")
        ));
        for path in [
            "/vms/m/d/not-a-generation/storage.base.qcow2",
            "/vms/m/d/0123abcd/nested/storage.base.qcow2",
            "/vms/m/d/storage.base.qcow2",
            "/vms/m/d2/0123abcd/storage.base.qcow2",
        ] {
            assert!(
                !is_generation_layer(gdir_d, "storage", Path::new(path)),
                "{path}"
            );
        }
    }

    /// A layer goes once no machine's chain, retained snapshot or pending merge
    /// reaches it; everything something can still read stays.
    #[test]
    fn only_layers_nothing_reads_are_collected() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        let branch = tmp.path().join("branch");
        for dir in [&source, &branch] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let root = source.join("storage.raw");
        std::fs::write(&root, vec![0_u8; SIZE as usize]).unwrap();
        let layer = |path: PathBuf, below: &Path| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            create_overlay(&path, SIZE, below).unwrap();
            path.canonicalize().unwrap()
        };
        let a = layer(source.join("d/aaaaaaaa/storage.base.qcow2"), &root);
        let b = layer(source.join("d/bbbbbbbb/storage.base.qcow2"), &a);
        let compacted = layer(source.join("d/c/storage.1.qcow2"), &root);
        let merged = layer(source.join("d/cccccccc/storage.merged.qcow2"), &compacted);
        layer(source.join("storage.qcow2"), &merged);
        layer(branch.join("storage.qcow2"), &a);

        let both = [source.clone(), branch.clone()];
        assert_eq!(collect_unreachable_layers(&source, &both).unwrap(), 1);
        assert!(
            !b.exists() && !source.join("d/bbbbbbbb").exists(),
            "the orphaned generation goes"
        );
        for kept in [&a, &compacted, &merged, &root] {
            assert!(kept.exists(), "{} is still read", kept.display());
        }

        // A retained snapshot pins its recorded base even with no machine on it.
        let pinned = layer(source.join("d/dddddddd/storage.base.qcow2"), &a);
        std::fs::create_dir_all(source.join("s/dddddddd")).unwrap();
        std::fs::write(
            source.join("s/dddddddd/generation-disks.tsv"),
            format!("storage.raw\t{}\tqcow2\n", pinned.display()),
        )
        .unwrap();
        assert_eq!(collect_unreachable_layers(&source, &both).unwrap(), 0);
        assert!(pinned.exists());

        // An announced merge keeps everything too, before it has written a byte.
        std::fs::write(source.join("d/c/storage.3.busy"), b"").unwrap();
        assert_eq!(
            collect_unreachable_layers(&source, std::slice::from_ref(&source)).unwrap(),
            0
        );
        std::fs::remove_file(source.join("d/c/storage.3.busy")).unwrap();

        // A merge in progress keeps everything, whatever looks unreachable.
        std::fs::remove_dir_all(source.join("s")).unwrap();
        std::fs::write(source.join("d/c/storage.2.qcow2.partial"), b"").unwrap();
        assert_eq!(
            collect_unreachable_layers(&source, std::slice::from_ref(&source)).unwrap(),
            0
        );
        std::fs::remove_file(source.join("d/c/storage.2.qcow2.partial")).unwrap();

        // With the branch gone, the generation only it read goes as well.
        assert_eq!(
            collect_unreachable_layers(&source, std::slice::from_ref(&source)).unwrap(),
            2
        );
        assert!(!a.exists() && !pinned.exists());
        assert!(merged.exists() && compacted.exists());
    }

    /// A cache disk's generations are collected like the others: kept while a
    /// branch's cache chain reads them, never mistaken for orphans.
    #[test]
    fn a_cache_generation_a_branch_reads_is_kept() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        let branch = tmp.path().join("branch");
        for dir in [&source, &branch] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let base = tmp.path().join("cdisk-v4.raw");
        std::fs::write(&base, vec![0_u8; SIZE as usize]).unwrap();
        let layer = |path: PathBuf, below: &Path| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            create_overlay(&path, SIZE, below).unwrap();
            path.canonicalize().unwrap()
        };
        let generation = layer(source.join("d/aaaaaaaa/cache.base.qcow2"), &base);
        layer(source.join("cache.qcow2"), &generation);
        let below_branch = layer(source.join("d/bbbbbbbb/cache.base.qcow2"), &generation);
        layer(branch.join("cache.qcow2"), &below_branch);

        let both = [source.clone(), branch.clone()];
        assert_eq!(collect_unreachable_layers(&source, &both).unwrap(), 0);
        assert!(generation.exists() && below_branch.exists());

        // The source's own cache chain keeps its generation once the branch goes.
        assert_eq!(
            collect_unreachable_layers(&source, std::slice::from_ref(&source)).unwrap(),
            1
        );
        assert!(generation.exists() && !below_branch.exists());
        assert!(base.exists());
    }

    /// A published cache base the way a node holds one: a standalone qcow2 in
    /// the cache disk directory, every cluster written.
    fn cache_base(dir: &Path) -> PathBuf {
        let raw = raw_root(dir);
        let over = dir.join("publish.qcow2");
        create_overlay(&over, SIZE, &raw).unwrap();
        let base = dir.join("cache-disks/cdisk-v87.qcow2");
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        flatten_standalone(&over, &base, &|| {}).unwrap();
        std::fs::remove_file(over).unwrap();
        std::fs::remove_file(raw).unwrap();
        base.canonicalize().unwrap()
    }

    /// A layer at `path` over `below` that writes one cluster of its own.
    fn cache_layer(path: &Path, below: &Path, n: u64) -> PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        create_overlay(path, SIZE, below).unwrap();
        let access = writable(path);
        let at = (n * 3 % (SIZE / CLUSTER)) * CLUSTER;
        access
            .write(&vec![0x50 + n as u8; 4096][..], at + 1024)
            .unwrap();
        access.flush().unwrap();
        path.canonicalize().unwrap()
    }

    /// The 2026-11-11 Specific lineage: a cache-disk machine branched live
    /// (one generation), then frozen and branched again and again. A clone of
    /// the deep end used to fold the root's generation standalone and copy
    /// the whole chain, base included, into its short base: the bytes stayed,
    /// but no chain reached the recorded base, and every checkpoint of a
    /// branch failed with "the cache disk's layers do not sit on its recorded
    /// base". Cache chains now merge down onto their base instead.
    #[test]
    fn a_cache_chain_keeps_its_shared_base_when_a_frozen_lineage_is_shortened() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let base = cache_base(dir.path());
        let root = dir.path().join("root");
        let generation = cache_layer(&root.join("d/1d64752a/cache.base.qcow2"), &base, 0);
        let mut below = cache_layer(&root.join("cache.qcow2"), &generation, 1);
        let mut machines = vec![root];
        for n in 1..10 {
            let machine = dir.path().join(format!("frozen-{n}"));
            below = cache_layer(&machine.join("cache.qcow2"), &below, n + 1);
            machines.push(machine);
        }
        let source = machines.last().unwrap();
        let active = below;
        let frozen: Vec<_> = machines
            .iter()
            .map(|machine| {
                let disk = machine.join("cache.qcow2");
                (disk.clone(), std::fs::metadata(&disk).unwrap().ino())
            })
            .collect();
        let expected = read_all(&active);
        assert!(chain(&active).unwrap().len() > CLONE_BASE_COMPACT_AT_DEPTH);

        let (short, guard) = shallow_clone_base(source, "cache", &active).unwrap();
        drop(guard);
        assert_eq!(read_all(&short), expected);
        assert_eq!(chain(&short).unwrap(), [short.clone(), base.clone()]);
        // Every chain still ends on the base: the generation was not folded.
        assert_eq!(
            chain(&generation).unwrap(),
            [generation.clone(), base.clone()]
        );
        assert_eq!(chain(&active).unwrap().last(), Some(&base));
        assert_eq!(read_all(&active), expected);
        for (disk, inode) in frozen {
            assert_eq!(std::fs::metadata(&disk).unwrap().ino(), inode);
        }

        // Storage disks are still copied standalone.
        let storage = source.join("storage.qcow2");
        create_overlay(&storage, SIZE, &active).unwrap();
        let (copy, _) = shallow_clone_base(source, "storage", &storage).unwrap();
        assert_eq!(chain(&copy).unwrap().len(), 1);
    }

    /// What a publish to a volume writes: a copy of the base taken to what the
    /// machine reads, from its own layers alone, zeros over data included.
    #[test]
    fn a_copy_of_a_base_takes_only_what_the_layers_over_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        // The machine's disk may begin with anything, a qcow2 header too.
        let base = raw_root(dir.path());
        {
            use std::os::unix::fs::FileExt;
            let file = std::fs::File::options().write(true).open(&base).unwrap();
            file.write_all_at(b"QFI\xfb", 0).unwrap();
        }
        let below = dir.path().join("generation.qcow2");
        create_overlay_as(&below, SIZE, &base, DiskFormat::Raw).unwrap();
        {
            let access = writable(&below);
            access
                .write(&vec![0x77_u8; 9000][..], CLUSTER + 100)
                .unwrap();
            access.flush().unwrap();
        }
        let top = dir.path().join("cache.qcow2");
        create_overlay(&top, SIZE, &below).unwrap();
        {
            let access = writable(&top);
            access
                .write(&vec![0_u8; CLUSTER as usize][..], 2 * CLUSTER)
                .unwrap();
            access.write(&vec![0x78_u8; 4096][..], SIZE - 4096).unwrap();
            access.flush().unwrap();
        }
        let out = dir.path().join("next.raw");
        std::fs::copy(&base, &out).unwrap();
        write_changes_onto(&top, &base, &out).unwrap();
        assert_eq!(disk_size(&out, true).unwrap(), SIZE);
        assert!(std::fs::read(&out).unwrap() == read_all(&top));
        // A chain that does not go down to what was copied is refused.
        let other = dir.path().join("other.raw");
        std::fs::copy(&base, &other).unwrap();
        assert!(write_changes_onto(&top, &other, &out).is_err());
    }

    /// A cache generation over a deep inherited cache chain is merged onto the
    /// base rather than made standalone, and reads the same.
    #[test]
    fn a_cache_generation_on_a_deep_inherited_chain_stays_on_its_base() {
        let dir = tempfile::tempdir().unwrap();
        let base = cache_base(dir.path());
        let parent = dir.path().join("parent");
        let mut below = base.clone();
        for n in 0..25 {
            below = cache_layer(
                &parent.join(format!("d/{n:08x}/cache.base.qcow2")),
                &below,
                n,
            );
        }
        let child = dir.path().join("child");
        let target = cache_layer(&child.join("d/00000001/cache.base.qcow2"), &below, 30);
        let live = cache_layer(&child.join("cache.qcow2"), &target, 31);
        let before = read_all(&live);
        compact_if_near_limit(&child, None).unwrap();
        assert_eq!(chain(&live).unwrap(), [live.clone(), target, base]);
        assert_eq!(read_all(&live), before);
    }

    /// A second claim on a disk whose merge is running is refused, and the
    /// refusal neither blocks the caller nor releases the first claim.
    #[test]
    fn a_second_claim_on_a_busy_disk_is_refused_without_blocking() {
        let key = PathBuf::from("/claim-test/d/storage");
        let first = Claim::take(key.clone()).expect("first claim");
        let (done, outcome) = std::sync::mpsc::channel();
        let contender = key.clone();
        std::thread::spawn(move || {
            let _ = done.send(Claim::take(contender).is_none());
        });
        let refused = outcome
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a contended claim returns instead of deadlocking");
        assert!(refused, "the running merge keeps the disk");
        assert!(merge_in_progress_path(Path::new("/claim-test/d")));
        drop(first);
        assert!(
            Claim::take(key).is_some(),
            "the disk is free once the merge ends"
        );
    }

    #[test]
    fn overlapping_ranges_coalesce() {
        assert_eq!(
            coalesce(vec![(5, 9), (0, 2), (1, 4), (9, 10)]),
            vec![(0, 4), (5, 10)]
        );
    }

    #[test]
    fn an_all_zero_sparse_disk_flattens_without_readers() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("empty.raw");
        std::fs::File::create(&raw).unwrap().set_len(SIZE).unwrap();
        let top = dir.path().join("top.qcow2");
        create_overlay(&top, SIZE, &raw).unwrap();
        let flat = dir.path().join("flat.qcow2");
        flatten_standalone(&top, &flat, &|| panic!("an empty disk needs no copying")).unwrap();
        assert_eq!(chain(&flat).unwrap().len(), 1);
        assert_eq!(read_all(&flat), vec![0_u8; SIZE as usize]);
    }

    #[test]
    fn child_identity_does_not_change_ancestor_disk_ownership_or_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let (_, _, generations) = branched_machine(dir.path(), 30);
        let target = generations.last().unwrap();
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(target).unwrap();
        let child = dir.path().join("child");
        std::fs::create_dir(&child).unwrap();
        create_overlay(&child.join("storage.qcow2"), SIZE, target).unwrap();
        compact_if_near_limit(
            &child,
            Some((
                before.uid().saturating_add(1),
                before.gid().saturating_add(1),
            )),
        )
        .unwrap();
        let after = std::fs::metadata(target).unwrap();
        assert_eq!(
            (after.uid(), after.gid(), after.mode()),
            (before.uid(), before.gid(), before.mode())
        );
    }

    #[test]
    fn a_failed_partial_write_keeps_the_old_disk_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (source, live, _) = branched_machine(dir.path(), 30);
        let before = read_all(&live);
        let depth = super::super::qcow2_backing_depth(&live).unwrap();
        let mut worker = TestProcess::spawn(&source, "limited");
        assert!(worker.finish().success());
        assert_eq!(read_all(&live), before);
        assert_eq!(super::super::qcow2_backing_depth(&live).unwrap(), depth);
        assert!(!merge_in_progress_path(&source.join("d")));
        for generation in std::fs::read_dir(source.join("d")).unwrap().flatten() {
            for entry in std::fs::read_dir(generation.path()).unwrap().flatten() {
                assert!(!entry.file_name().to_string_lossy().ends_with(".partial"));
            }
        }
        compact_if_near_limit(&source, None).unwrap();
        assert_eq!(read_all(&live), before);
    }

    #[test]
    fn a_killed_process_releases_gc_and_disk_locks_and_stale_markers() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (source, live, _) = branched_machine(dir.path(), 30);
        let before = read_all(&live);
        std::fs::create_dir(source.join("d/c")).unwrap();
        let mut worker = TestProcess::spawn(&source, "hold");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !source.join("ready").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(lock_disk_gc(&source, libc::LOCK_EX | libc::LOCK_NB)
            .unwrap()
            .is_none());
        assert_eq!(
            collect_unreachable_layers(&source, std::slice::from_ref(&source)).unwrap(),
            0
        );
        worker.0.kill().unwrap();
        assert!(!worker.finish().success());
        assert!(!merge_in_progress_path(&source.join("d")));
        assert!(!source.join("d/c/qa.busy").exists());
        compact_if_near_limit(&source, None).unwrap();
        assert_eq!(read_all(&live), before);
    }

    #[test]
    fn separate_processes_compact_one_shared_ancestor_without_changing_children() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (source, _, generations) = branched_machine(dir.path(), 30);
        let mut workers = Vec::new();
        let mut children = Vec::new();
        for index in 0..4 {
            let child = dir.path().join(format!("child-{index}"));
            std::fs::create_dir(&child).unwrap();
            let disk = child.join("storage.qcow2");
            create_overlay(&disk, SIZE, generations.last().unwrap()).unwrap();
            let writer = writable(&disk);
            writer.write(&vec![index as u8; 4096], 0).unwrap();
            writer.flush().unwrap();
            drop(writer);
            children.push((disk.clone(), read_all(&disk)));
            workers.push(TestProcess::spawn(&child, "compact"));
        }
        for worker in &mut workers {
            assert!(worker.finish().success());
        }
        let mut machines = vec![source.clone()];
        machines.extend(
            children
                .iter()
                .map(|(disk, _)| disk.parent().unwrap().to_path_buf()),
        );
        collect_unreachable_layers(&source, &machines).unwrap();
        for (disk, before) in children {
            assert_eq!(read_all(&disk), before);
            assert!(super::super::qcow2_backing_depth(&disk).unwrap() < COMPACT_AT_DEPTH);
        }
    }

    #[test]
    fn disk_lock_cleanup_keeps_live_and_inflight_owners() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let owner = dir.path().join("machine");
        std::fs::create_dir(&owner).unwrap();
        let path = disk_lock_path(&owner, "storage");
        let guard = super::super::ForkSourceLock::acquire_at(&path).unwrap();
        super::super::prune_orphaned_fork_source_locks_in(dir.path());
        assert!(path.exists());
        std::fs::remove_dir(&owner).unwrap();
        super::super::prune_orphaned_fork_source_locks_in(dir.path());
        assert!(path.exists());
        drop(guard);
        super::super::prune_orphaned_fork_source_locks_in(dir.path());
        assert!(!path.exists());
        assert!(disk_lock_owner(Path::new(".compact-storage.lock")).is_none());
        assert!(disk_lock_owner(Path::new("machine.compact-other.lock")).is_none());
        assert_ne!(
            disk_lock_path(Path::new("vm.one"), "storage"),
            disk_lock_path(Path::new("vm.two"), "storage")
        );
    }

    #[test]
    fn crashing_on_either_side_of_publication_keeps_data_and_retry_safe() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        for phase in ["before-rename", "after-rename"] {
            let dir = tempfile::tempdir().unwrap();
            let (source, _, generations) = branched_machine(dir.path(), 30);
            let target = generations.last().unwrap();
            let inode = std::fs::metadata(target).unwrap().ino();
            let child = dir.path().join("child");
            std::fs::create_dir(&child).unwrap();
            let live = child.join("storage.qcow2");
            create_overlay(&live, SIZE, target).unwrap();
            let before = read_all(&live);
            let existing_reader = open_readonly(&live, true).unwrap();
            let mut worker = TestProcess::spawn(&child, phase);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !child.join("ready-to-publish").exists() {
                assert!(std::time::Instant::now() < deadline, "{phase}");
                assert!(worker.0.try_wait().unwrap().is_none(), "{phase}");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            worker.0.kill().unwrap();
            assert!(!worker.finish().success());
            assert_eq!(
                std::fs::metadata(target).unwrap().ino() == inode,
                phase == "before-rename"
            );
            assert_eq!(read_all(&live), before);
            assert!(!merge_in_progress_path(&source.join("d")));
            let machines = [source.clone(), child.clone()];
            collect_unreachable_layers(&source, &machines).unwrap();
            compact_if_near_limit(&child, None).unwrap();
            collect_unreachable_layers(&source, &machines).unwrap();
            assert_eq!(read_all(&live), before);
            let mut existing = vec![0_u8; SIZE as usize];
            existing_reader.read(&mut existing, 0).unwrap();
            assert_eq!(existing, before);
            assert!(super::super::qcow2_backing_depth(&live).unwrap() < COMPACT_AT_DEPTH);
        }
    }

    #[test]
    fn inherited_flatten_respects_a_low_file_descriptor_limit() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, generations) = branched_machine(dir.path(), 30);
        let child = dir.path().join("child");
        std::fs::create_dir(&child).unwrap();
        let live = child.join("storage.qcow2");
        create_overlay(&live, SIZE, generations.last().unwrap()).unwrap();
        let before = read_all(&live);
        let mut worker = TestProcess::spawn(&child, "low-fd");
        assert!(worker.finish().success());
        assert_eq!(read_all(&live), before);
        assert!(super::super::qcow2_backing_depth(&live).unwrap() < COMPACT_AT_DEPTH);
    }

    #[test]
    fn shallow_sources_do_not_wait_for_other_machines_disk_gc() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (source, _, _) = branched_machine(dir.path(), 0);
        let gc_guard = lock_disk_gc(&source, libc::LOCK_EX).unwrap();
        let (completed, result) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            completed
                .send(compact_if_near_limit(&source, None))
                .unwrap();
        });
        let outcome = result.recv_timeout(std::time::Duration::from_secs(3));
        drop(gc_guard);
        worker.join().unwrap();
        outcome
            .expect("a shallow branch should not take the node GC lock")
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root and a private mount namespace for actual ENOSPC"]
    fn a_full_filesystem_keeps_the_source_readable_and_can_retry() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let dir = tempfile::tempdir().unwrap();
        let mut worker = TestProcess::spawn(dir.path(), "enospc");
        assert!(worker.finish().success());
    }
}

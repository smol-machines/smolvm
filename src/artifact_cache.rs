//! Reference-safe lifecycle management for Linux artifact caches.
//!
//! A machine created from a shared `.smolmachine` owns a small `.pack-shared`
//! pointer in its data directory. That pointer is the durable lease for both the
//! extracted shared pack and any immutable COW disk bases derived from it. The
//! cache-wide flock in this module serializes lease publication with pruning;
//! machine creation remains concurrent because publishers take a shared lock.

use crate::agent::{
    shared_pack_cache_root, shared_pack_pointer_path, vm_cache_root, SHARED_PACK_POINTER,
};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_LOCK_FILENAME: &str = ".artifact-cache.lock";
static POINTER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A validated machine reference to one shared artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedPackLease {
    /// Canonical `_shared/<checksum>` directory used by the machine.
    pub shared_dir: PathBuf,
    /// Full SHA-256 used to key immutable COW disk bases.
    pub artifact_sha256: String,
}

/// One unused artifact selected by reference-aware cache pruning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactCachePruneEntry {
    /// Artifact SHA-256, or `shared:<checksum>` for an old unidentifiable entry.
    pub artifact: String,
    /// Cache directories removed, or that would be removed in a dry run.
    pub paths: Vec<PathBuf>,
    /// Real allocated bytes occupied by the entry, including sparse-file blocks.
    pub allocated_bytes: u64,
}

/// Result of one reference-aware artifact cache prune.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactCachePruneReport {
    /// Unused artifact entries removed, or selected by a dry run.
    pub entries: Vec<ArtifactCachePruneEntry>,
    /// Artifact entries retained because at least one machine references them.
    pub referenced_entries: usize,
}

struct ArtifactCacheLock(fs::File);

/// Keep pruning and another publisher out while replacing a verified cache file.
pub(crate) struct CheckpointEntryLock {
    _entry: ArtifactCacheLock,
    _cache: ArtifactCacheLock,
}

pub(crate) fn lock_checkpoint_entry(shared_dir: &Path) -> io::Result<Option<CheckpointEntryLock>> {
    lock_checkpoint_entry_in(&vm_cache_root(), &shared_pack_cache_root(), shared_dir)
}

fn lock_checkpoint_entry_in(
    vm_root: &Path,
    root: &Path,
    shared_dir: &Path,
) -> io::Result<Option<CheckpointEntryLock>> {
    if shared_dir.parent() != Some(root) {
        return Ok(None);
    }
    let cache = lock_artifact_cache(vm_root, false)?;
    let shared = canonical_shared_dir(shared_dir, root)?;
    for directory in [root, shared.as_path()] {
        let metadata = fs::symlink_metadata(directory)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Ok(None);
        }
    }
    let entry = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(shared.with_extension("lock"))?;
    if unsafe { libc::flock(entry.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // A cache miss is not an invitation to create an unverified extraction.
    if !smolvm_pack::extract::is_extracted(&shared) {
        return Ok(None);
    }
    read_artifact_digest(&shared)?;
    Ok(Some(CheckpointEntryLock {
        _entry: ArtifactCacheLock(entry),
        _cache: cache,
    }))
}

impl Drop for ArtifactCacheLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn lock_artifact_cache(vm_root: &Path, exclusive: bool) -> io::Result<ArtifactCacheLock> {
    let file = open_artifact_cache_lock(vm_root)?;
    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ArtifactCacheLock(file))
}

/// The cache lock, or `None` while someone holds it in a conflicting mode: any
/// holder for an exclusive lock, an exclusive holder for a shared one.
fn try_lock_artifact_cache(
    vm_root: &Path,
    exclusive: bool,
) -> io::Result<Option<ArtifactCacheLock>> {
    let file = open_artifact_cache_lock(vm_root)?;
    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(error);
    }
    Ok(Some(ArtifactCacheLock(file)))
}

fn open_artifact_cache_lock(vm_root: &Path) -> io::Result<fs::File> {
    fs::create_dir_all(vm_root)?;
    let path = vm_root.join(CACHE_LOCK_FILENAME);
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    // Do not trust an older umask or manually-created lock file.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical_shared_dir(shared_dir: &Path, shared_root: &Path) -> io::Result<PathBuf> {
    if !shared_dir.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "shared pack pointer is not absolute: {}",
                shared_dir.display()
            ),
        ));
    }
    validate_real_cache_root(shared_root)?;
    let original_metadata = fs::symlink_metadata(shared_dir)?;
    if !original_metadata.file_type().is_dir() || original_metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "shared pack target is not a real directory: {}",
                shared_dir.display()
            ),
        ));
    }
    let root = shared_root.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "canonicalize shared pack root {}: {error}",
                shared_root.display()
            ),
        )
    })?;
    let shared = shared_dir.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("canonicalize shared pack {}: {error}", shared_dir.display()),
        )
    })?;
    let valid_name = shared
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| is_lower_hex(name, 8));
    if shared.parent() != Some(root.as_path()) || !valid_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "shared pack pointer escapes the cache root: {}",
                shared_dir.display()
            ),
        ));
    }
    Ok(shared)
}

fn read_artifact_digest(shared_dir: &Path) -> io::Result<String> {
    let marker = smolvm_pack::extract::shared_artifact_sha256_path(shared_dir);
    let metadata = fs::symlink_metadata(&marker)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "artifact SHA marker is not a regular file: {}",
                marker.display()
            ),
        ));
    }
    smolvm_pack::extract::read_shared_artifact_sha256(shared_dir)
}

/// Publish `pointer` naming `shared_dir`, as a file this process keeps to
/// itself ([`crate::nofollow::read_kept_file`]): its own, read-only and closed
/// to everyone else, and never handed to the owner of the machine directory
/// it sits in, who can put no other file at the name that is followed
/// ([`crate::agent::read_shared_pack_pointer`]).
pub(crate) fn atomic_publish_pointer(pointer: &Path, shared_dir: &Path) -> io::Result<()> {
    let parent = pointer.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("shared pack pointer has no parent: {}", pointer.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    let sequence = POINTER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        ".{SHARED_PACK_POINTER}.tmp-{}-{sequence}",
        std::process::id()
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(crate::nofollow::KEPT_FILE_MODE)
            .open(&temp)?;
        // its final mode whatever the umask was
        file.set_permissions(fs::Permissions::from_mode(crate::nofollow::KEPT_FILE_MODE))?;
        writeln!(file, "{}", shared_dir.display())?;
        file.sync_all()?;
        fs::rename(&temp, pointer)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn read_lease_from_machine_dir(
    machine_dir: &Path,
    shared_root: &Path,
) -> io::Result<Option<SharedPackLease>> {
    // What the lease names is handed on: to a fork clone or an export helper
    // as its own pack, to a COW disk as its backing. So it is read only from
    // a pointer smolvm published, never from one the machine's user put there.
    read_lease(machine_dir, shared_root, true)
}

/// The lease in `machine_dir`; `published` as in [`read_leased_shared_dir`].
fn read_lease(
    machine_dir: &Path,
    shared_root: &Path,
    published: bool,
) -> io::Result<Option<SharedPackLease>> {
    let Some(shared_dir) = read_leased_shared_dir(machine_dir, shared_root, published)? else {
        return Ok(None);
    };
    let artifact_sha256 = read_artifact_digest(&shared_dir)?;
    Ok(Some(SharedPackLease {
        shared_dir,
        artifact_sha256,
    }))
}

/// The shared extraction a machine directory's pointer names, if it has one.
///
/// `published` refuses a pointer that is not the file smolvm published and
/// kept ([`crate::nofollow::read_kept_file`]): one the machine's user wrote,
/// or moved to the name, could name any other machine's extraction
/// ([`crate::agent::read_shared_pack_pointer`]). Pruning reads without it:
/// there a pointer only ever keeps an extraction from being removed.
fn read_leased_shared_dir(
    machine_dir: &Path,
    shared_root: &Path,
    published: bool,
) -> io::Result<Option<PathBuf>> {
    let pointer = machine_dir.join(SHARED_PACK_POINTER);
    // In a directory the machine's user owns: read in one open that follows
    // no link, never blocks on a FIFO and stops at a pointer's size.
    let read = if published {
        crate::nofollow::read_kept_file
    } else {
        crate::nofollow::read_file
    };
    let raw = match read(&pointer, 4096) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "shared pack pointer is not a small regular file: {}: {error}",
                    pointer.display()
                ),
            ))
        }
    };
    let raw = String::from_utf8_lossy(&raw);
    let target = raw.trim();
    if target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("empty shared pack pointer: {}", pointer.display()),
        ));
    }
    canonical_shared_dir(Path::new(target), shared_root).map(Some)
}

fn touch_lease(lease: &SharedPackLease) {
    let marker = smolvm_pack::extract::shared_artifact_sha256_path(&lease.shared_dir);
    if let Ok(file) = fs::OpenOptions::new().read(true).open(marker) {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// Extract a shared pack and atomically publish the machine lease for it.
///
/// The lease is published while holding the cache's shared flock. An exclusive
/// prune therefore observes either no pointer and the pre-create cache state, or
/// the complete pointer plus its validated SHA marker—never the gap between them.
pub fn materialize_shared_pack_lease(
    sidecar_path: &Path,
    footer: &smolvm_pack::PackFooter,
    machine_layers_dir: &Path,
    debug: bool,
) -> io::Result<SharedPackLease> {
    materialize_shared_pack_lease_with_options(
        sidecar_path,
        footer,
        machine_layers_dir,
        debug,
        smolvm_pack::extract::SharedExtractOptions::default(),
    )
}

/// [`materialize_shared_pack_lease`] with the shortcuts a restore can take
/// (see [`smolvm_pack::extract::SharedExtractOptions`]).
pub fn materialize_shared_pack_lease_with_options(
    sidecar_path: &Path,
    footer: &smolvm_pack::PackFooter,
    machine_layers_dir: &Path,
    debug: bool,
    options: smolvm_pack::extract::SharedExtractOptions,
) -> io::Result<SharedPackLease> {
    let vm_root = vm_cache_root();
    let shared_root = shared_pack_cache_root();
    let _lock = lock_artifact_cache(&vm_root, false)?;
    let shared_dir = smolvm_pack::extract::extract_sidecar_shared_with_options(
        sidecar_path,
        &shared_root,
        footer,
        debug,
        options,
    )?;
    let shared_dir = canonical_shared_dir(&shared_dir, &shared_root)?;
    let artifact_sha256 = read_artifact_digest(&shared_dir)?;
    fs::create_dir_all(machine_layers_dir)?;
    atomic_publish_pointer(&shared_pack_pointer_path(machine_layers_dir), &shared_dir)?;
    let lease = SharedPackLease {
        shared_dir,
        artifact_sha256,
    };
    touch_lease(&lease);
    Ok(lease)
}

/// Extract the container pack at `sidecar_path` into the shared store ahead of
/// the first machine made from it, and give where it now is when this call did
/// the work (`None`: it was there already, or it is not a pack a machine is
/// made from).
///
/// The first machine made from a pack on a node pays for unpacking it: the
/// archive is decompressed, its layers staged and unpacked, its disks written
/// out and all of it synced, before the machine's VM exists. For a 3 GB pack of
/// 258,000 files that is 44 to 65 s of the create on a lab node, after a
/// download of seconds, and nothing is said in the log meanwhile. A
/// pre-warm that only downloaded the pack left that wait where it was. Done
/// here, the same extraction runs when the pack arrives, and a machine made
/// during it waits on the entry's lock for the rest of it, as two machines
/// made at once from one pack do.
///
/// No machine leases the entry yet, so it is kept as the most recently used of
/// the unleased ones ([`trim_unleased_shared_packs`]) and can be trimmed if a
/// node goes through more of those than its policy keeps before the first
/// machine comes.
pub fn prepare_shared_pack(sidecar_path: &Path) -> io::Result<Option<PathBuf>> {
    if !smolvm_pack::extract::shared_extract_enabled() {
        return Ok(None);
    }
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(sidecar_path)
        .map_err(|error| io::Error::other(error.to_string()))?;
    // A checkpoint is prepared by the restore that asks for it.
    if manifest.checkpoint.is_some() {
        return Ok(None);
    }
    let footer = smolvm_pack::packer::read_footer_from_sidecar(sidecar_path)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let vm_root = vm_cache_root();
    let shared_root = shared_pack_cache_root();
    let _lock = lock_artifact_cache(&vm_root, false)?;
    let (shared_dir, agent_version) = smolvm_pack::extract::shared_pack_dir_for_agent(
        sidecar_path,
        &shared_root,
        &footer,
        Some(env!("CARGO_PKG_VERSION")),
    );
    if smolvm_pack::extract::is_extracted(&shared_dir) {
        return Ok(None);
    }
    smolvm_pack::extract::extract_sidecar_shared_with_options(
        sidecar_path,
        &shared_root,
        &footer,
        false,
        smolvm_pack::extract::SharedExtractOptions {
            agent_version,
            ..Default::default()
        },
    )?;
    Ok(Some(shared_dir))
}

/// Publish capture-owned prepared state without racing explicit cache pruning.
pub fn retain_prepared_checkpoint(sidecar: &Path, prepared: &Path) -> io::Result<()> {
    retain_prepared_checkpoint_with_identity(sidecar, prepared, None)
}

/// Retain service-owned capture state with a digest produced by the packer.
pub fn retain_prepared_checkpoint_with_identity(
    sidecar: &Path,
    prepared: &Path,
    identity: Option<&smolvm_pack::packer::PackedArtifactIdentity>,
) -> io::Result<()> {
    let file = fs::symlink_metadata(sidecar)?;
    let parent = fs::metadata(
        sidecar
            .parent()
            .ok_or_else(|| io::Error::other("capture has no parent"))?,
    )?;
    if !file.is_file() || file.uid() != 0 || parent.uid() != 0 || parent.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "prepared retention requires a service-owned capture in a private directory",
        ));
    }
    let _lock = lock_artifact_cache(&vm_cache_root(), false)?;
    smolvm_pack::extract::retain_prepared_checkpoint_with_identity(
        sidecar,
        prepared,
        &shared_pack_cache_root(),
        identity,
    )
}

/// A prepared input pinned against cache pruning for the duration of import.
pub struct PreparedCheckpoint {
    /// Service-owned artifact retaining the capture's verified identity.
    pub path: PathBuf,
    _lock: ArtifactCacheLock,
}

/// Select prepared state only for the exact retained artifact, while excluding pruning.
pub fn open_prepared_checkpoint_for_sidecar(sidecar: &Path) -> io::Result<PreparedCheckpoint> {
    let lock = lock_artifact_cache(&vm_cache_root(), false)?;
    let reference = prepared_checkpoint_reference(sidecar)?;
    let key = reference
        .strip_prefix("checkpoint://")
        .expect("generated reference");
    let (crc, _) = key.split_once('-').expect("generated reference");
    let shared = shared_pack_cache_root().join(crc);
    if !smolvm_pack::extract::is_extracted(&shared) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "prepared checkpoint unavailable",
        ));
    }
    Ok(PreparedCheckpoint {
        path: shared.with_extension("prepared.smolcheckpoint"),
        _lock: lock,
    })
}

/// Return the node-local reference for a retained capture, if still available.
pub fn prepared_checkpoint_reference(sidecar: &Path) -> io::Result<String> {
    let footer =
        smolvm_pack::packer::read_footer_from_sidecar(sidecar).map_err(io::Error::other)?;
    let shared = smolvm_pack::extract::shared_pack_dir(&shared_pack_cache_root(), footer.checksum);
    let digest = read_artifact_digest(&shared)?;
    let source = fs::metadata(sidecar)?;
    let retained = fs::metadata(shared.with_extension("prepared.smolcheckpoint"))?;
    if !retained.is_file() || source.dev() != retained.dev() || source.ino() != retained.ino() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "this capture has no retained prepared checkpoint",
        ));
    }
    Ok(format!("checkpoint://{:08x}-{digest}", footer.checksum))
}

/// Publish a cache alias while preserving verified local capture provenance.
pub fn link_checkpoint_artifact(
    source: &Path,
    destination: &Path,
    replace: bool,
) -> io::Result<()> {
    smolvm_pack::extract::link_checkpoint_artifact(
        source,
        destination,
        &shared_pack_cache_root(),
        replace,
    )
}

/// Finish a private transfer alias; stale identities retain full verification.
pub fn release_checkpoint_artifact_alias(artifact: &Path) {
    #[cfg(target_os = "linux")]
    let _ = smolvm_pack::extract::release_checkpoint_artifact_alias(
        artifact,
        &shared_pack_cache_root(),
    );
    #[cfg(not(target_os = "linux"))]
    let _ = artifact;
}

/// Pin a node-local capture through import so pruning cannot remove its inputs.
pub fn open_prepared_checkpoint(reference: &str) -> io::Result<PreparedCheckpoint> {
    let key = reference.strip_prefix("checkpoint://").unwrap_or("");
    let (crc, digest) = key.split_once('-').unwrap_or(("", ""));
    if crc.len() != 8
        || digest.len() != 64
        || !crc
            .bytes()
            .chain(digest.bytes())
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid prepared checkpoint reference",
        ));
    }
    let lock = lock_artifact_cache(&vm_cache_root(), false)?;
    let shared = shared_pack_cache_root().join(crc);
    if read_artifact_digest(&shared)? != digest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "prepared checkpoint identity mismatch",
        ));
    }
    let path = shared.with_extension("prepared.smolcheckpoint");
    if !path.is_file() || !smolvm_pack::extract::is_extracted(&shared) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "prepared checkpoint evicted; use the durable artifact",
        ));
    }
    Ok(PreparedCheckpoint { path, _lock: lock })
}

/// Publish a machine's pointer again as a file this process keeps
/// ([`read_leased_shared_dir`]) when what it names is proved to be the
/// machine's own pack: an extraction recorded as that of the digest `sidecar`,
/// the registry blob in the machine's record, is named by. Needs neither the
/// blob, which may be evicted by now, nor another extraction. Returns whether
/// it published the pointer.
pub(crate) fn republish_proved_lease(
    machine_layers_dir: &Path,
    sidecar: &Path,
) -> io::Result<bool> {
    republish_proved_lease_in(
        &vm_cache_root(),
        &shared_pack_cache_root(),
        machine_layers_dir,
        sidecar,
    )
}

fn republish_proved_lease_in(
    vm_root: &Path,
    shared_root: &Path,
    machine_layers_dir: &Path,
    sidecar: &Path,
) -> io::Result<bool> {
    let Some(digest) = sidecar
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("sha256_"))
    else {
        return Ok(false);
    };
    let _lock = lock_artifact_cache(vm_root, false)?;
    let machine_dir = machine_layers_dir.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "machine pack dir has no parent",
        )
    })?;
    let Some(shared_dir) = read_leased_shared_dir(machine_dir, shared_root, false)? else {
        return Ok(false);
    };
    if read_artifact_digest(&shared_dir)? != digest {
        return Ok(false);
    }
    atomic_publish_pointer(&shared_pack_pointer_path(machine_layers_dir), &shared_dir)?;
    Ok(true)
}

/// What a fork clone or an export helper does with the lease it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseUse {
    /// The extraction is mounted into it, so only a pointer smolvm published
    /// and kept is copied.
    Mount,
    /// It has no pack of its own to mount (its machine came from a
    /// checkpoint): the lease only keeps the extraction from being pruned, as
    /// the source's own does whoever wrote it.
    Retain,
}

/// Copy a golden machine's shared artifact lease to a fork clone atomically.
///
/// Returns `None` when the golden uses a private extraction rather than the
/// Linux shared store. A malformed existing pointer is an error, not a fallback.
pub fn copy_shared_pack_lease(
    golden_layers_dir: &Path,
    clone_layers_dir: &Path,
    lease_use: LeaseUse,
) -> io::Result<Option<SharedPackLease>> {
    let vm_root = vm_cache_root();
    let shared_root = shared_pack_cache_root();
    copy_shared_pack_lease_in(
        &vm_root,
        &shared_root,
        golden_layers_dir,
        clone_layers_dir,
        lease_use,
    )
}

fn copy_shared_pack_lease_in(
    vm_root: &Path,
    shared_root: &Path,
    golden_layers_dir: &Path,
    clone_layers_dir: &Path,
    lease_use: LeaseUse,
) -> io::Result<Option<SharedPackLease>> {
    let _lock = lock_artifact_cache(vm_root, false)?;
    let golden_machine_dir = golden_layers_dir.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "golden pack dir has no parent")
    })?;
    let published = lease_use == LeaseUse::Mount;
    let Some(lease) = read_lease(golden_machine_dir, shared_root, published)? else {
        return Ok(None);
    };
    fs::create_dir_all(clone_layers_dir)?;
    atomic_publish_pointer(
        &shared_pack_pointer_path(clone_layers_dir),
        &lease.shared_dir,
    )?;
    touch_lease(&lease);
    Ok(Some(lease))
}

pub(crate) fn validate_cow_lease(
    machine_dir: &Path,
    shared_dir: &Path,
    artifact_sha256: &str,
) -> io::Result<()> {
    validate_cow_lease_in(
        machine_dir,
        shared_dir,
        artifact_sha256,
        &shared_pack_cache_root(),
    )
}

fn validate_cow_lease_in(
    machine_dir: &Path,
    shared_dir: &Path,
    artifact_sha256: &str,
    shared_root: &Path,
) -> io::Result<()> {
    let lease = read_lease_from_machine_dir(machine_dir, shared_root)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "COW disk creation requires {}",
                machine_dir.join(SHARED_PACK_POINTER).display()
            ),
        )
    })?;
    let expected_shared = shared_dir.canonicalize()?;
    if lease.shared_dir != expected_shared || lease.artifact_sha256 != artifact_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "COW artifact does not match the machine's shared pack lease",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct CacheCandidate {
    artifact: String,
    digest: Option<String>,
    shared_dirs: Vec<PathBuf>,
    cow_dirs: Vec<PathBuf>,
    metadata_files: Vec<PathBuf>,
    modified: SystemTime,
    allocated_bytes: u64,
}

impl CacheCandidate {
    fn new(artifact: String, digest: Option<String>) -> Self {
        Self {
            artifact,
            digest,
            shared_dirs: Vec::new(),
            cow_dirs: Vec::new(),
            metadata_files: Vec::new(),
            modified: UNIX_EPOCH,
            allocated_bytes: 0,
        }
    }

    fn visible_paths(&self) -> Vec<PathBuf> {
        self.shared_dirs
            .iter()
            .chain(self.cow_dirs.iter())
            .cloned()
            .collect()
    }

    /// Whether this artifact is extracted at `_shared/<checksum>`.
    fn extracted_as(&self, checksum: &str) -> bool {
        self.shared_dirs
            .iter()
            .any(|dir| dir.file_name().is_some_and(|name| name == checksum))
    }
}

fn is_vm_dir_name(name: &str) -> bool {
    is_lower_hex(name, 16)
}

fn collect_machine_leases(
    vm_root: &Path,
    shared_root: &Path,
) -> io::Result<(HashSet<String>, HashSet<PathBuf>)> {
    let mut digests = HashSet::new();
    let mut shared_dirs = HashSet::new();
    let entries = match fs::read_dir(vm_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((digests, shared_dirs));
        }
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_vm_dir_name(name) {
            continue;
        }
        let file_type = entry.file_type()?;
        if !file_type.is_dir() || file_type.is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "VM cache entry is not a real directory: {}",
                    entry.path().display()
                ),
            ));
        }
        // A pointer to an extraction that is already gone protects nothing, and
        // one extracted before artifact digests were recorded is protected by
        // its path alone. Neither may abort the scan: every caller is a cleanup
        // that would otherwise never run again on this host.
        let shared_dir = match read_leased_shared_dir(&entry.path(), shared_root, false) {
            Ok(Some(shared_dir)) => shared_dir,
            Ok(None) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        match read_artifact_digest(&shared_dir) {
            Ok(digest) => {
                digests.insert(digest);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        shared_dirs.insert(shared_dir);
    }
    Ok((digests, shared_dirs))
}

fn metadata_paths_for_shared(shared_dir: &Path) -> Vec<PathBuf> {
    let digest = smolvm_pack::extract::shared_artifact_sha256_path(shared_dir);
    vec![
        shared_dir.with_extension("lock"),
        digest.clone(),
        digest.with_extension("artifact-sha256.lock"),
        shared_dir.with_extension("artifact-source.json"),
        shared_dir.with_extension("prepared.smolcheckpoint"),
        smolvm_pack::extract::unsynced_marker_path(shared_dir),
    ]
}

/// Whether a restore in this boot is still writing `shared_dir`'s RAM back to
/// disk. A marker left by an earlier boot only means the data is suspect, and
/// such an extraction is extracted again on its next use, so it may go.
fn write_back_in_progress(shared_dir: &Path) -> bool {
    let marker = smolvm_pack::extract::unsynced_marker_path(shared_dir);
    marker.exists() && !smolvm_pack::extract::unsynced_before_this_boot(&marker)
}

fn allocated_usage(path: &Path) -> io::Result<u64> {
    let mut bytes = 0u64;
    walk_tree(path, &mut |stat, _| {
        bytes = bytes.saturating_add(allocated_bytes(stat));
        Ok(())
    })?;
    Ok(bytes)
}

/// Visit `path` and, when it is a directory, everything below it: each entry
/// with its `lstat`, a directory also with its open descriptor. No link is
/// followed. A missing `path` has nothing to visit, and an entry that goes
/// away during the walk is passed over.
///
/// An artifact decides how its extraction is nested, and through a link of
/// its own it can unpack a file whose path from the root is longer than
/// `PATH_MAX`. A walk that names each entry by its path cannot stat such a
/// file, and one that recurses or keeps every level open is bounded by the
/// stack or the descriptor limit; either failure used to end every trim and
/// prune of the whole store. Here an entry is named relative to its
/// directory's descriptor, only the directory being listed is open, and the
/// way back up is its `..`, checked to be the directory the walk came from.
fn walk_tree(
    path: &Path,
    visit: &mut dyn FnMut(&libc::stat, Option<&OwnedFd>) -> io::Result<()>,
) -> io::Result<()> {
    let root = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let stat = match stat_at(libc::AT_FDCWD, &root) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !is_dir(&stat) {
        return visit(&stat, None);
    }
    let (mut dir, stat) = open_own_dir(libc::AT_FDCWD, &root)?;
    visit(&stat, Some(&dir))?;
    // For each directory from `path` down to `dir`: what identifies it, and
    // the directories in it still to enter.
    let mut levels = vec![(inode_id(&stat), visit_entries(&dir, visit)?)];
    while let Some((_, pending)) = levels.last_mut() {
        if let Some(name) = pending.pop() {
            let (child, stat) = match open_own_dir(dir.as_raw_fd(), &name) {
                Ok(opened) => opened,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            visit(&stat, Some(&child))?;
            levels.push((inode_id(&stat), visit_entries(&child, visit)?));
            dir = child;
            continue;
        }
        levels.pop();
        let Some((parent_id, _)) = levels.last() else {
            break;
        };
        let parent = open_dir_at(dir.as_raw_fd(), c"..")?;
        if inode_id(&stat_at(parent.as_raw_fd(), c".")?) != *parent_id {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "a directory below {} moved while it was walked",
                    path.display()
                ),
            ));
        }
        dir = parent;
    }
    Ok(())
}

/// Visit what `dir` holds that is not a directory, and return the names of
/// the directories in it.
fn visit_entries(
    dir: &OwnedFd,
    visit: &mut dyn FnMut(&libc::stat, Option<&OwnedFd>) -> io::Result<()>,
) -> io::Result<Vec<CString>> {
    // The stream closes the descriptor it is given, so it gets a duplicate.
    let stream_fd = dir.try_clone()?.into_raw_fd();
    // SAFETY: a live directory descriptor, owned by the stream from here on.
    let stream = unsafe { libc::fdopendir(stream_fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the duplicate is still ours to close.
        unsafe { libc::close(stream_fd) };
        return Err(error);
    }
    let mut dirs = Vec::new();
    let result = loop {
        // SAFETY: errno is thread-local; reset it to tell the end from an error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `stream` is a live directory stream.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            break match error.raw_os_error() {
                Some(0) => Ok(()),
                _ => Err(error),
            };
        }
        // SAFETY: readdir returned a live entry whose name is NUL-terminated
        // and stays valid until the next call on this stream.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let stat = match stat_at(dir.as_raw_fd(), name) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => break Err(error),
        };
        if is_dir(&stat) {
            dirs.push(name.to_owned());
        } else if let Err(error) = visit(&stat, None) {
            break Err(error);
        }
    };
    // SAFETY: closes the stream and its duplicate descriptor exactly once.
    unsafe { libc::closedir(stream) };
    result.map(|()| dirs)
}

/// Open directory `name` in `parent` for [`walk_tree`], not following a link,
/// with its `stat`. One this user owns is given back the owner's bits when
/// an artifact's mode took the read or the search bit away: a single mode-000
/// directory otherwise fails every size check, and with it every trim of the
/// whole store. A VMM running as this user could not serve such a directory
/// anyway.
fn open_own_dir(parent: RawFd, name: &CStr) -> io::Result<(OwnedFd, libc::stat)> {
    let open = || -> io::Result<(OwnedFd, libc::stat)> {
        let dir = open_dir_at(parent, name)?;
        // Through the directory rather than of its descriptor: what the walk
        // does next, reaching the entries and `..`, takes the search bit too.
        let stat = stat_at(dir.as_raw_fd(), c".")?;
        Ok((dir, stat))
    };
    match open() {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let stat = stat_at(parent, name)?;
            if !is_dir(&stat) || stat.st_uid != unsafe { libc::geteuid() } {
                return Err(error);
            }
            let mode = (stat.st_mode & 0o7777) | 0o700;
            // SAFETY: a NUL-terminated name; `parent` is a live directory
            // descriptor or `AT_FDCWD`.
            if unsafe { libc::fchmodat(parent, name.as_ptr(), mode, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            open()
        }
        other => other,
    }
}

fn open_dir_at(parent: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: a NUL-terminated name; `parent` is a live directory descriptor
    // or `AT_FDCWD`.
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

/// `lstat` of `name` in `parent`.
fn stat_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: plain data the call fills in.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated name, a buffer of the right type, and `parent`
    // is a live directory descriptor or `AT_FDCWD`.
    if unsafe { libc::fstatat(parent, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat)
}

fn is_dir(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFDIR
}

#[allow(clippy::unnecessary_cast)] // the field types differ between platforms
fn inode_id(stat: &libc::stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn allocated_bytes(stat: &libc::stat) -> u64 {
    // st_blocks is in 512-byte units regardless of the fs block size.
    (stat.st_blocks as u64).saturating_mul(512)
}

fn path_modified(path: &Path) -> io::Result<SystemTime> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.modified().unwrap_or(UNIX_EPOCH)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(UNIX_EPOCH),
        Err(error) => Err(error),
    }
}

fn add_candidate_path(
    candidate: &mut CacheCandidate,
    path: &Path,
    measure: bool,
) -> io::Result<()> {
    if measure {
        candidate.allocated_bytes = candidate
            .allocated_bytes
            .saturating_add(allocated_usage(path)?);
    }
    candidate.modified = candidate.modified.max(path_modified(path)?);
    Ok(())
}

/// Fill in `allocated_bytes` for an entry listed without `measure`.
fn measure_candidate(candidate: &mut CacheCandidate) -> io::Result<()> {
    let paths = candidate.visible_paths();
    for path in paths.iter().chain(&candidate.metadata_files) {
        candidate.allocated_bytes = candidate
            .allocated_bytes
            .saturating_add(allocated_usage(path)?);
    }
    Ok(())
}

/// Every cache entry, keyed by artifact. With `measure`, each entry's
/// `allocated_bytes` is filled in, which walks every file of every extraction:
/// on a busy node that is over a million files and seconds of work, so callers
/// that only act on a few entries list them without it and measure those.
fn inventory_candidates(
    shared_root: &Path,
    cow_root: &Path,
    referenced_shared: &HashSet<PathBuf>,
    measure: bool,
) -> io::Result<HashMap<String, CacheCandidate>> {
    let mut candidates = HashMap::<String, CacheCandidate>::new();

    if shared_root.exists() {
        validate_real_cache_root(shared_root)?;
        for entry in fs::read_dir(shared_root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !is_lower_hex(name, 8) {
                continue;
            }
            let file_type = entry.file_type()?;
            if !file_type.is_dir() || file_type.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "shared cache candidate is not a real directory: {}",
                        entry.path().display()
                    ),
                ));
            }
            let shared_dir = entry.path().canonicalize()?;
            let digest_result = read_artifact_digest(&shared_dir);
            let (key, digest) = match digest_result {
                Ok(digest) => (digest.clone(), Some(digest)),
                Err(error) if !referenced_shared.contains(&shared_dir) => {
                    tracing::warn!(
                        path = %shared_dir.display(),
                        error = %error,
                        "unreferenced legacy shared cache has no valid artifact SHA"
                    );
                    (format!("shared:{name}"), None)
                }
                // A machine still uses this pre-digest extraction; the lease
                // keeps it, so it needs no digest to be left alone.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    (format!("shared:{name}"), None)
                }
                Err(error) => return Err(error),
            };
            let candidate = candidates
                .entry(key.clone())
                .or_insert_with(|| CacheCandidate::new(key, digest));
            add_candidate_path(candidate, &shared_dir, measure)?;
            candidate.shared_dirs.push(shared_dir.clone());
            for metadata_path in metadata_paths_for_shared(&shared_dir) {
                add_candidate_path(candidate, &metadata_path, measure)?;
                candidate.metadata_files.push(metadata_path);
            }
        }
    }

    if cow_root.exists() {
        validate_real_cache_root(cow_root)?;
        for entry in fs::read_dir(cow_root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !is_lower_hex(name, 64) {
                continue;
            }
            let file_type = entry.file_type()?;
            if !file_type.is_dir() || file_type.is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "COW cache candidate is not a real directory: {}",
                        entry.path().display()
                    ),
                ));
            }
            let digest = name.to_string();
            let cow_dir = entry.path();
            let candidate = candidates
                .entry(digest.clone())
                .or_insert_with(|| CacheCandidate::new(digest.clone(), Some(digest.clone())));
            add_candidate_path(candidate, &cow_dir, measure)?;
            candidate.cow_dirs.push(cow_dir);
        }
    }
    Ok(candidates)
}

fn validate_real_cache_root(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "artifact cache root is not a real directory: {}",
            path.display()
        ),
    ))
}

fn make_tree_owner_writable(path: &Path) -> io::Result<()> {
    // Directories only, and none behind an artifact-owned link: removal
    // unlinks an in-tree symlink rather than traversing it.
    walk_tree(path, &mut |stat, dir| {
        let Some(dir) = dir else {
            return Ok(());
        };
        // SAFETY: a live directory descriptor.
        if unsafe { libc::fchmod(dir.as_raw_fd(), (stat.st_mode & 0o7777) | 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

fn remove_candidate(candidate: &CacheCandidate) -> io::Result<()> {
    for path in &candidate.cow_dirs {
        make_tree_owner_writable(path)?;
        crate::util::remove_dir_all_flat(path)?;
    }
    for path in &candidate.shared_dirs {
        smolvm_pack::extract::force_detach_layers_volume(path);
        make_tree_owner_writable(path)?;
        smolvm_pack::extract::invalidate_extraction(path)?;
        crate::util::remove_dir_all_flat(path)?;
    }
    for path in &candidate.metadata_files {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn prune_artifact_caches_in(
    vm_root: &Path,
    keep: usize,
    dry_run: bool,
) -> io::Result<ArtifactCachePruneReport> {
    prune_selected_in(vm_root, None, keep, dry_run)
}

/// Remove unused artifacts past the `keep` most recent, looking only at the
/// one extracted at `_shared/<only>` when `only` is set.
fn prune_selected_in(
    vm_root: &Path,
    only: Option<&str>,
    keep: usize,
    dry_run: bool,
) -> io::Result<ArtifactCachePruneReport> {
    let _lock = lock_artifact_cache(vm_root, true)?;
    let shared_root = vm_root.join("_shared");
    let cow_root = vm_root.join("_cow-bases");
    let (referenced_digests, referenced_shared) = collect_machine_leases(vm_root, &shared_root)?;
    // Finish the complete reference scan and candidate inventory before the
    // first mutation. Any malformed live pointer therefore fails closed. The
    // listing does not walk the extractions: only what goes is sized, below.
    let candidates = inventory_candidates(&shared_root, &cow_root, &referenced_shared, false)?;
    let mut referenced_entries = 0usize;
    let mut unused = Vec::new();
    for candidate in candidates.into_values() {
        if only.is_some_and(|checksum| !candidate.extracted_as(checksum)) {
            continue;
        }
        let referenced = candidate
            .digest
            .as_ref()
            .is_some_and(|digest| referenced_digests.contains(digest))
            || candidate
                .shared_dirs
                .iter()
                .any(|path| referenced_shared.contains(path));
        if referenced {
            referenced_entries += 1;
        } else {
            unused.push(candidate);
        }
    }
    unused.sort_by(|left, right| {
        right
            .modified
            .cmp(&left.modified)
            .then_with(|| left.artifact.cmp(&right.artifact))
    });

    // Size everything before the first removal, so a failure removes nothing.
    let mut selected: Vec<_> = unused.into_iter().skip(keep).collect();
    for candidate in &mut selected {
        measure_candidate(candidate)?;
    }

    let mut entries = Vec::new();
    for candidate in selected {
        if !dry_run {
            remove_candidate(&candidate)?;
        }
        entries.push(ArtifactCachePruneEntry {
            artifact: candidate.artifact.clone(),
            paths: candidate.visible_paths(),
            allocated_bytes: candidate.allocated_bytes,
        });
    }
    Ok(ArtifactCachePruneReport {
        entries,
        referenced_entries,
    })
}

/// Prune unreferenced Linux shared-pack and immutable COW-base caches.
///
/// `keep` applies only to unused artifacts; every artifact referenced by a
/// machine lease is retained in addition to that count. With `dry_run`, the
/// returned report describes the selection without changing the filesystem.
pub fn prune_artifact_caches(keep: usize, dry_run: bool) -> io::Result<ArtifactCachePruneReport> {
    prune_artifact_caches_in(&vm_cache_root(), keep, dry_run)
}

/// Prune the one artifact extracted at `_shared/<checksum>`, with its COW bases.
///
/// An artifact a machine references is retained and counted in
/// `referenced_entries`, as in [`prune_artifact_caches`].
pub fn prune_artifact_cache(checksum: &str, dry_run: bool) -> io::Result<ArtifactCachePruneReport> {
    prune_selected_in(&vm_cache_root(), Some(checksum), 0, dry_run)
}

/// Bound the shared extractions no machine leases any more.
///
/// A restore extracts its checkpoint into the shared store, links what the
/// machine needs into the machine's own directory, and then drops the lease, so
/// nothing ever referenced the extraction again: every restored checkpoint
/// stayed on disk after its machines were deleted. The most recently used
/// extractions are worth keeping, because restoring the same checkpoint again
/// reuses one without extracting it, so this keeps those the restore cache
/// policy allows ([`crate::portable_checkpoint::RestoreCache`]) and removes the
/// rest. Prepared captures keep their own budget and are left alone.
///
/// Never waits: when another process holds the cache lock (an extraction in
/// progress), it returns `None` and a later call trims instead.
pub fn trim_unleased_shared_packs() -> io::Result<Option<ArtifactCachePruneReport>> {
    let policy = crate::portable_checkpoint::RestoreCache::process();
    trim_unleased_shared_packs_in(&vm_cache_root(), policy.entries, policy.max_bytes)
}

/// A background trim is running in this process.
static TRIM_RUNNING: AtomicBool = AtomicBool::new(false);
/// A trim was asked for since the running one last started a pass.
static TRIM_REQUESTED: AtomicBool = AtomicBool::new(false);

/// [`trim_unleased_shared_packs`] on a background thread, for request paths
/// that must not wait on removing gigabytes.
///
/// One trim runs at a time. Every machine delete asks for one, and each pass
/// sizes the whole cache, so a burst of deletes used to run that many passes
/// at once; now a request made during a pass makes the running thread do one
/// more pass after it instead.
pub fn trim_unleased_shared_packs_soon() {
    TRIM_REQUESTED.store(true, Ordering::SeqCst);
    if TRIM_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("shared-pack-trim".into())
        .spawn(|| loop {
            while TRIM_REQUESTED.swap(false, Ordering::SeqCst) {
                log_trim(trim_unleased_shared_packs());
            }
            TRIM_RUNNING.store(false, Ordering::SeqCst);
            // A request that arrived after the last pass but before the flag
            // cleared saw a running trim and left the work to it.
            if !TRIM_REQUESTED.load(Ordering::SeqCst) || TRIM_RUNNING.swap(true, Ordering::SeqCst) {
                return;
            }
        });
    if let Err(error) = spawned {
        TRIM_RUNNING.store(false, Ordering::SeqCst);
        tracing::warn!(%error, "could not start shared extraction trim");
    }
}

/// Log what a trim removed, or why it could not run.
pub fn log_trim(result: io::Result<Option<ArtifactCachePruneReport>>) {
    match result {
        Ok(Some(report)) if !report.entries.is_empty() => tracing::info!(
            removed = report.entries.len(),
            bytes = report
                .entries
                .iter()
                .map(|entry| entry.allocated_bytes)
                .sum::<u64>(),
            "trimmed unleased shared extractions"
        ),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "could not trim unleased shared extractions"),
    }
}

/// Who still needs a cache entry, as far as a trim is concerned.
#[derive(Debug, PartialEq, Eq)]
enum EntryUse {
    /// A machine leases it.
    Leased,
    /// A prepared capture or a RAM write-back still needs it.
    Busy,
    /// Nothing does: a trim may remove it.
    Unused,
}

fn entry_use(
    candidate: &CacheCandidate,
    referenced_digests: &HashSet<String>,
    referenced_shared: &HashSet<PathBuf>,
) -> EntryUse {
    let referenced = candidate
        .digest
        .as_ref()
        .is_some_and(|digest| referenced_digests.contains(digest))
        || candidate
            .shared_dirs
            .iter()
            .any(|path| referenced_shared.contains(path));
    if referenced {
        return EntryUse::Leased;
    }
    let prepared = candidate
        .shared_dirs
        .iter()
        .any(|dir| dir.with_extension("prepared.smolcheckpoint").is_file());
    let writing_back = candidate
        .shared_dirs
        .iter()
        .any(|dir| write_back_in_progress(dir));
    if prepared || writing_back {
        EntryUse::Busy
    } else {
        EntryUse::Unused
    }
}

/// Bytes under `paths`, or `None` when part of them vanished while being
/// walked, as an extraction's scratch files do under a shared lock.
fn usage_while_shared(
    paths: &[PathBuf],
    usage: fn(&Path) -> io::Result<u64>,
) -> io::Result<Option<u64>> {
    let mut bytes = 0u64;
    for path in paths {
        match usage(path) {
            Ok(used) => bytes = bytes.saturating_add(used),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(bytes))
}

/// Decide under the shared lock and remove under the exclusive one.
///
/// Sizing the unleased extractions walks every file in them, which on a busy
/// node is over a million files and several seconds. Holding the exclusive lock
/// for that stalled every branch of a pack-backed machine, which links its
/// source's extraction under the shared lock, until the walk finished; and
/// every machine delete starts a trim. So the walk shares the lock with them,
/// and the exclusive lock covers only a re-check of the chosen entries, from a
/// listing that does not walk their files, and their removal. An entry that
/// gained a lease, a capture or a write-back, or was used again in between,
/// stays until a later trim.
fn trim_unleased_shared_packs_in(
    vm_root: &Path,
    keep: usize,
    max_bytes: u64,
) -> io::Result<Option<ArtifactCachePruneReport>> {
    trim_unleased_shared_packs_with(vm_root, keep, max_bytes, || {})
}

/// [`trim_unleased_shared_packs_in`], running `after_scan` once the choice is
/// made, while the shared lock is still held, as a publisher would be.
fn trim_unleased_shared_packs_with(
    vm_root: &Path,
    keep: usize,
    max_bytes: u64,
    after_scan: impl FnOnce(),
) -> io::Result<Option<ArtifactCachePruneReport>> {
    let shared_root = vm_root.join("_shared");
    let cow_root = vm_root.join("_cow-bases");
    let (referenced_entries, planned) = {
        let Some(_shared) = try_lock_artifact_cache(vm_root, false)? else {
            return Ok(None);
        };
        let (referenced_digests, referenced_shared) =
            collect_machine_leases(vm_root, &shared_root)?;
        let candidates = inventory_candidates(&shared_root, &cow_root, &referenced_shared, false)?;
        let mut referenced_entries = 0usize;
        let mut unleased = Vec::new();
        for candidate in candidates.into_values() {
            match entry_use(&candidate, &referenced_digests, &referenced_shared) {
                EntryUse::Leased => referenced_entries += 1,
                EntryUse::Unused => unleased.push(candidate),
                EntryUse::Busy => {}
            }
        }
        unleased.sort_by(|left, right| {
            right
                .modified
                .cmp(&left.modified)
                .then_with(|| left.artifact.cmp(&right.artifact))
        });
        let mut kept = 0usize;
        let mut kept_bytes = 0u64;
        let mut planned = Vec::new();
        for mut candidate in unleased {
            let paths: Vec<PathBuf> = candidate
                .visible_paths()
                .into_iter()
                .chain(candidate.metadata_files.iter().cloned())
                .collect();
            // Count only what removal frees: RAM still linked into a live restored
            // machine costs the cache nothing until that machine is deleted.
            let Some(bytes) = usage_while_shared(&paths, unshared_usage)? else {
                continue;
            };
            if kept < keep && bytes <= max_bytes.saturating_sub(kept_bytes) {
                kept += 1;
                kept_bytes += bytes;
                continue;
            }
            let Some(allocated) = usage_while_shared(&paths, allocated_usage)? else {
                continue;
            };
            candidate.allocated_bytes = allocated;
            planned.push(candidate);
        }
        after_scan();
        (referenced_entries, planned)
    };
    if planned.is_empty() {
        return Ok(Some(ArtifactCachePruneReport {
            entries: Vec::new(),
            referenced_entries,
        }));
    }

    let Some(_exclusive) = try_lock_artifact_cache(vm_root, true)? else {
        return Ok(None);
    };
    let (referenced_digests, referenced_shared) = collect_machine_leases(vm_root, &shared_root)?;
    let mut current = inventory_candidates(&shared_root, &cow_root, &referenced_shared, false)?;
    let mut entries = Vec::new();
    for candidate in planned {
        let Some(now) = current.remove(&candidate.artifact) else {
            continue;
        };
        let unchanged = now.shared_dirs == candidate.shared_dirs
            && now.cow_dirs == candidate.cow_dirs
            && now.modified == candidate.modified;
        if !unchanged
            || entry_use(&now, &referenced_digests, &referenced_shared) != EntryUse::Unused
        {
            continue;
        }
        remove_candidate(&now)?;
        entries.push(ArtifactCachePruneEntry {
            artifact: candidate.artifact.clone(),
            paths: candidate.visible_paths(),
            allocated_bytes: candidate.allocated_bytes,
        });
    }
    Ok(Some(ArtifactCachePruneReport {
        entries,
        referenced_entries,
    }))
}

/// Allocated bytes under `path` held only by this tree: a file also linked
/// elsewhere frees nothing when the tree is removed, but one whose every
/// name is inside the tree does, and counts once.
#[allow(clippy::unnecessary_cast)] // the field types differ between platforms
fn unshared_usage(path: &Path) -> io::Result<u64> {
    // (device, inode) -> (names found in the tree, links, allocated bytes)
    let mut linked: HashMap<(u64, u64), (u64, u64, u64)> = HashMap::new();
    let mut bytes = 0u64;
    walk_tree(path, &mut |stat, dir| {
        let own = allocated_bytes(stat);
        let links = stat.st_nlink as u64;
        if dir.is_none() && links > 1 {
            let entry = linked.entry(inode_id(stat)).or_insert((0, links, own));
            entry.0 += 1;
        } else {
            bytes = bytes.saturating_add(own);
        }
        Ok(())
    })?;
    for (seen, links, allocated) in linked.into_values() {
        if seen >= links {
            bytes = bytes.saturating_add(allocated);
        }
    }
    Ok(bytes)
}

/// How long a prune waits for the cache. A machine's create or restore holds
/// it for the milliseconds its lease takes; a pack being unpacked holds it for
/// minutes ([`prepare_shared_pack`], a first machine's create).
const PRUNE_WAITS: std::time::Duration = std::time::Duration::from_secs(5);

/// Bound unused prepared state without removing inputs leased by machines,
/// and say whether it was done. The capture that asks for this waits out a
/// lease being taken ([`PRUNE_WAITS`]) but not an unpack: then it is left for
/// the next capture (`false`). Prepared state is bounded only here, so a
/// prune is not given up because the cache was busy for a moment.
pub fn prune_prepared_checkpoints(max_bytes: u64) -> io::Result<bool> {
    prune_prepared_checkpoints_within(&vm_cache_root(), max_bytes, PRUNE_WAITS)
}

fn prune_prepared_checkpoints_within(
    vm_root: &Path,
    max_bytes: u64,
    wait: std::time::Duration,
) -> io::Result<bool> {
    let deadline = std::time::Instant::now() + wait;
    let _lock = loop {
        if let Some(lock) = try_lock_artifact_cache(vm_root, true)? {
            break lock;
        }
        if std::time::Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    prune_prepared_checkpoints_locked(vm_root, max_bytes).map(|()| true)
}

#[cfg(test)]
fn prune_prepared_checkpoints_in(vm_root: &Path, max_bytes: u64) -> io::Result<()> {
    let _lock = lock_artifact_cache(vm_root, true)?;
    prune_prepared_checkpoints_locked(vm_root, max_bytes)
}

/// [`prune_prepared_checkpoints`] under the cache's exclusive lock, which the
/// caller holds.
fn prune_prepared_checkpoints_locked(vm_root: &Path, max_bytes: u64) -> io::Result<()> {
    let shared = vm_root.join("_shared");
    let (digests, leases) = collect_machine_leases(vm_root, &shared)?;
    // Interrupted publication may leave metadata without a prepared tree.
    // The exclusive cache lock excludes captures and imports while reclaiming it.
    if shared.exists() {
        validate_real_cache_root(&shared)?;
        for entry in fs::read_dir(&shared)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(crc) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".prepared.smolcheckpoint"))
            else {
                continue;
            };
            if is_lower_hex(crc, 8) && !shared.join(crc).exists() {
                for path in metadata_paths_for_shared(&shared.join(crc)) {
                    match fs::remove_file(path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
    let candidates = inventory_candidates(&shared, &vm_root.join("_cow-bases"), &leases, true)?;
    let mut unused: Vec<_> = candidates
        .into_values()
        .filter(|candidate| {
            candidate
                .shared_dirs
                .iter()
                .any(|dir| dir.with_extension("prepared.smolcheckpoint").is_file())
                && !candidate
                    .digest
                    .as_ref()
                    .is_some_and(|digest| digests.contains(digest))
                && !candidate.shared_dirs.iter().any(|dir| leases.contains(dir))
        })
        .collect();
    unused.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.artifact.cmp(&b.artifact))
    });
    let mut retained = 0_u64;
    for candidate in unused {
        if candidate.allocated_bytes <= max_bytes.saturating_sub(retained) {
            retained = retained.saturating_add(candidate.allocated_bytes);
        } else {
            remove_candidate(&candidate)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn machine_dir(root: &Path, suffix: &str) -> PathBuf {
        root.join(format!("00000000000000{suffix}"))
    }

    fn install_artifact(root: &Path, checksum: &str, digest: &str) -> (PathBuf, PathBuf) {
        let shared = root.join("_shared").join(checksum);
        fs::create_dir_all(shared.join("layers")).unwrap();
        fs::write(shared.join("layers/data"), b"shared").unwrap();
        fs::write(
            smolvm_pack::extract::shared_artifact_sha256_path(&shared),
            format!("{digest}\n"),
        )
        .unwrap();
        let cow = root.join("_cow-bases").join(digest).join("overlay-4096");
        fs::create_dir_all(&cow).unwrap();
        fs::write(cow.join("base.raw"), b"base").unwrap();
        fs::set_permissions(&cow, fs::Permissions::from_mode(0o555)).unwrap();
        (shared, root.join("_cow-bases").join(digest))
    }

    fn publish_test_lease(machine: &Path, shared: &Path) {
        fs::create_dir_all(machine.join("pack")).unwrap();
        atomic_publish_pointer(&machine.join(SHARED_PACK_POINTER), shared).unwrap();
    }

    #[test]
    #[ignore = "requires root to exercise service-owned promotion cache"]
    fn promotion_serializes_publishers_and_excludes_pruning() {
        use std::sync::mpsc;
        use std::time::Duration;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        fs::write(shared.join(".smolvm-extracted"), b"done").unwrap();
        let held = lock_checkpoint_entry_in(&root, &root.join("_shared"), &shared)
            .unwrap()
            .unwrap();
        std::thread::scope(|scope| {
            let (publisher_entered, published) = mpsc::channel();
            let (pruner_entered, pruned) = mpsc::channel();
            let root = &root;
            let shared = &shared;
            scope.spawn(move || {
                let _guard = lock_checkpoint_entry_in(root, &root.join("_shared"), shared)
                    .unwrap()
                    .unwrap();
                publisher_entered.send(()).unwrap();
            });
            scope.spawn(move || {
                let _guard = lock_artifact_cache(root, true).unwrap();
                pruner_entered.send(()).unwrap();
            });
            assert!(published.recv_timeout(Duration::from_millis(100)).is_err());
            assert!(pruned.recv_timeout(Duration::from_millis(100)).is_err());
            drop(held);
            published.recv_timeout(Duration::from_secs(5)).unwrap();
            pruned.recv_timeout(Duration::from_secs(5)).unwrap();
        });
    }

    /// A capture that prunes while a pack is being unpacked does not wait the
    /// minutes the unpack holds the cache: it leaves the prune to the next one.
    /// A machine taking its lease holds the cache for a moment, and that never
    /// costs a prune: on a busy node there is nearly always one, and prepared
    /// state is bounded by nothing else.
    #[test]
    fn a_prune_waits_out_a_lease_but_not_an_unpack() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        fs::create_dir_all(&root).unwrap();
        let unpacking = lock_artifact_cache(&root, false).unwrap();
        assert!(!prune_prepared_checkpoints_within(
            &root,
            0,
            std::time::Duration::from_millis(100)
        )
        .unwrap());
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                drop(unpacking);
            });
            assert!(
                prune_prepared_checkpoints_within(&root, 0, std::time::Duration::from_secs(5))
                    .unwrap()
            );
        });
    }

    #[test]
    #[ignore = "requires root to exercise service-owned promotion cache"]
    fn promotion_lock_refuses_incomplete_entries_and_symlinked_locks() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        assert!(
            lock_checkpoint_entry_in(&root, &root.join("_shared"), &shared)
                .unwrap()
                .is_none()
        );
        fs::write(shared.join(".smolvm-extracted"), b"done").unwrap();
        fs::remove_file(shared.with_extension("lock")).unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&outside, shared.with_extension("lock")).unwrap();
        assert!(lock_checkpoint_entry_in(&root, &root.join("_shared"), &shared).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"unchanged");
    }

    #[test]
    fn prepared_budget_evicts_only_unleased_prepared_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (prepared, cow) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (ordinary, ordinary_cow) = install_artifact(&root, "12345678", DIGEST_B);
        fs::write(
            prepared.with_extension("prepared.smolcheckpoint"),
            b"artifact",
        )
        .unwrap();
        let machine = machine_dir(&root, "01");
        publish_test_lease(&machine, &prepared);
        prune_prepared_checkpoints_in(&root, 0).unwrap();
        assert!(prepared.exists() && cow.exists());
        fs::remove_dir_all(machine).unwrap();
        prune_prepared_checkpoints_in(&root, u64::MAX).unwrap();
        assert!(prepared.exists());
        prune_prepared_checkpoints_in(&root, 0).unwrap();
        assert!(!prepared.exists() && !cow.exists());
        assert!(!prepared.with_extension("prepared.smolcheckpoint").exists());
        assert!(ordinary.exists() && ordinary_cow.exists());
    }

    #[test]
    fn prepared_budget_waits_for_active_reader() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (prepared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        fs::write(
            prepared.with_extension("prepared.smolcheckpoint"),
            b"artifact",
        )
        .unwrap();
        let pin = lock_artifact_cache(&root, false).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let root = &root;
            scope.spawn(move || {
                prune_prepared_checkpoints_in(root, 0).unwrap();
                tx.send(()).unwrap();
            });
            assert!(rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err());
            assert!(prepared.exists());
            drop(pin);
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        });
        assert!(!prepared.exists());
    }

    #[test]
    fn prepared_budget_cleans_interrupted_publication() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared = root.join("_shared");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("deadbeef.prepared.smolcheckpoint"), b"orphan").unwrap();
        fs::write(shared.join("deadbeef.artifact-sha256"), DIGEST_A).unwrap();
        prune_prepared_checkpoints_in(&root, u64::MAX).unwrap();
        assert!(!shared.join("deadbeef.prepared.smolcheckpoint").exists());
        assert!(!shared.join("deadbeef.artifact-sha256").exists());
    }

    /// Date every part of an artifact's cache entry, so trims order it.
    fn age_artifact(shared: &Path, digest: &str, seconds_ago: u64) {
        let when = SystemTime::now() - std::time::Duration::from_secs(seconds_ago);
        let root = shared.parent().unwrap().parent().unwrap();
        for path in [
            shared.to_path_buf(),
            smolvm_pack::extract::shared_artifact_sha256_path(shared),
            root.join("_cow-bases").join(digest),
        ] {
            fs::File::open(path).unwrap().set_modified(when).unwrap();
        }
    }

    #[test]
    fn trim_keeps_the_newest_unleased_extractions_and_every_leased_one() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        const DIGEST_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        const DIGEST_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (oldest, oldest_cow) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        let (middle, _) = install_artifact(&root, "bbbbbbbb", DIGEST_B);
        let (newest, _) = install_artifact(&root, "cccccccc", DIGEST_C);
        let (leased, leased_cow) = install_artifact(&root, "dddddddd", DIGEST_D);
        age_artifact(&oldest, DIGEST_A, 300);
        age_artifact(&middle, DIGEST_B, 200);
        age_artifact(&newest, DIGEST_C, 100);
        age_artifact(&leased, DIGEST_D, 400);
        publish_test_lease(&machine_dir(&root, "01"), &leased);

        let report = trim_unleased_shared_packs_in(&root, 2, u64::MAX)
            .unwrap()
            .unwrap();

        assert_eq!(report.referenced_entries, 1);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].artifact, DIGEST_A);
        assert!(!oldest.exists() && !oldest_cow.exists());
        assert!(!smolvm_pack::extract::shared_artifact_sha256_path(&oldest).exists());
        assert!(middle.exists() && newest.exists());
        assert!(leased.exists() && leased_cow.exists());
    }

    #[test]
    fn trim_survives_leases_on_pre_digest_and_vanished_extractions() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        const DIGEST_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (legacy, _) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        let (gone, _) = install_artifact(&root, "bbbbbbbb", DIGEST_B);
        let (stale, stale_cow) = install_artifact(&root, "cccccccc", DIGEST_C);
        age_artifact(&stale, DIGEST_C, 300);
        publish_test_lease(&machine_dir(&root, "01"), &legacy);
        publish_test_lease(&machine_dir(&root, "02"), &gone);
        // Extracted before digests were recorded, and removed out from under
        // its machine: neither may stop the trim.
        fs::remove_file(smolvm_pack::extract::shared_artifact_sha256_path(&legacy)).unwrap();
        fs::remove_dir_all(&gone).unwrap();
        fs::remove_file(smolvm_pack::extract::shared_artifact_sha256_path(&gone)).unwrap();

        let report = trim_unleased_shared_packs_in(&root, 0, u64::MAX)
            .unwrap()
            .unwrap();

        assert!(
            legacy.exists(),
            "a leased extraction is kept without a digest"
        );
        assert!(!stale.exists() && !stale_cow.exists());
        assert!(report
            .entries
            .iter()
            .any(|entry| entry.artifact == DIGEST_C));
    }

    #[test]
    fn trim_budget_counts_only_what_removal_frees() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (restored, _) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        let (older, _) = install_artifact(&root, "bbbbbbbb", DIGEST_B);
        let ram = vec![1u8; 1 << 20];
        fs::write(restored.join("memory.bin"), &ram).unwrap();
        fs::write(older.join("memory.bin"), &ram).unwrap();
        // A live restored machine still links the newer extraction's RAM.
        let machine = machine_dir(&root, "01");
        fs::create_dir_all(&machine).unwrap();
        fs::hard_link(restored.join("memory.bin"), machine.join("memory.bin")).unwrap();
        age_artifact(&restored, DIGEST_A, 100);
        age_artifact(&older, DIGEST_B, 200);

        trim_unleased_shared_packs_in(&root, 8, 512 * 1024)
            .unwrap()
            .unwrap();
        assert!(restored.exists(), "linked RAM frees nothing, so it fits");
        assert!(
            !older.exists(),
            "1 MiB held only by the cache exceeds the budget"
        );

        // Once the machine is gone its RAM is the cache's alone.
        fs::remove_dir_all(&machine).unwrap();
        trim_unleased_shared_packs_in(&root, 8, 512 * 1024)
            .unwrap()
            .unwrap();
        assert!(!restored.exists());
    }

    #[test]
    fn trim_leaves_prepared_captures_and_waits_for_no_one() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (prepared, _) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        fs::write(prepared.with_extension("prepared.smolcheckpoint"), b"x").unwrap();
        let (unleased, _) = install_artifact(&root, "bbbbbbbb", DIGEST_B);

        let busy = lock_artifact_cache(&root, false).unwrap();
        assert!(trim_unleased_shared_packs_in(&root, 0, 0)
            .unwrap()
            .is_none());
        assert!(unleased.exists());
        drop(busy);

        trim_unleased_shared_packs_in(&root, 0, 0).unwrap().unwrap();
        assert!(prepared.exists());
        assert!(!unleased.exists());
    }

    #[test]
    fn a_branch_links_its_source_extraction_while_a_trim_sizes_the_cache() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (leased, _) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        let (unleased, _) = install_artifact(&root, "bbbbbbbb", DIGEST_B);
        let source = machine_dir(&root, "01");
        publish_test_lease(&source, &leased);
        let child = machine_dir(&root, "02");

        let report = trim_unleased_shared_packs_with(&root, 0, 0, || {
            let linked = copy_shared_pack_lease_in(
                &root,
                &root.join("_shared"),
                &source.join("pack"),
                &child.join("pack"),
                LeaseUse::Mount,
            )
            .unwrap();
            assert_eq!(linked.unwrap().shared_dir, leased.canonicalize().unwrap());
        })
        .unwrap()
        .unwrap();

        assert_eq!(report.entries.len(), 1);
        assert!(!unleased.exists() && leased.exists());
    }

    #[test]
    fn trim_keeps_an_extraction_leased_while_it_was_scanning() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "aaaaaaaa", DIGEST_A);

        let report = trim_unleased_shared_packs_with(&root, 0, 0, || {
            publish_test_lease(&machine_dir(&root, "01"), &shared);
        })
        .unwrap()
        .unwrap();

        assert!(report.entries.is_empty());
        assert!(shared.exists() && cow.exists());
    }

    #[test]
    fn trim_keeps_an_extraction_used_again_while_it_was_scanning() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        age_artifact(&shared, DIGEST_A, 300);

        let report = trim_unleased_shared_packs_with(&root, 0, 0, || {
            touch_lease(&SharedPackLease {
                shared_dir: shared.clone(),
                artifact_sha256: DIGEST_A.to_string(),
            });
        })
        .unwrap()
        .unwrap();

        assert!(report.entries.is_empty());
        assert!(shared.exists() && cow.exists());
        trim_unleased_shared_packs_in(&root, 0, 0).unwrap().unwrap();
        assert!(!shared.exists(), "a later trim removes it");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trim_waits_for_a_ram_write_back_and_then_removes_its_marker() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (writing, _) = install_artifact(&root, "aaaaaaaa", DIGEST_A);
        let marker = smolvm_pack::extract::unsynced_marker_path(&writing);
        smolvm_pack::extract::mark_unsynced(&marker).unwrap();

        trim_unleased_shared_packs_in(&root, 0, 0).unwrap().unwrap();
        assert!(
            writing.exists(),
            "an extraction still being written back stays"
        );

        smolvm_pack::extract::clear_unsynced(&marker).unwrap();
        fs::write(&marker, b"an earlier boot\n").unwrap();
        trim_unleased_shared_packs_in(&root, 0, 0).unwrap().unwrap();
        assert!(!writing.exists());
        assert!(!marker.exists(), "the marker goes with its extraction");
    }

    #[test]
    fn leases_protect_both_caches_until_the_last_machine_is_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "deadbeef", DIGEST_A);
        let first = machine_dir(&root, "01");
        let second = machine_dir(&root, "02");
        publish_test_lease(&first, &shared);
        publish_test_lease(&second, &shared);

        let report = prune_artifact_caches_in(&root, 0, false).unwrap();
        assert!(report.entries.is_empty());
        assert_eq!(report.referenced_entries, 1);
        fs::remove_dir_all(&first).unwrap();
        assert!(prune_artifact_caches_in(&root, 0, false)
            .unwrap()
            .entries
            .is_empty());
        assert!(shared.exists());
        assert!(cow.exists());

        fs::remove_dir_all(&second).unwrap();
        let report = prune_artifact_caches_in(&root, 0, false).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert!(!shared.exists());
        assert!(!cow.exists());
        assert!(!smolvm_pack::extract::shared_artifact_sha256_path(&shared).exists());
    }

    #[test]
    fn malformed_live_pointer_fails_closed_before_any_removal() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "deadbeef", DIGEST_A);
        let machine = machine_dir(&root, "01");
        fs::create_dir_all(&machine).unwrap();
        fs::write(machine.join(SHARED_PACK_POINTER), "../../escape\n").unwrap();

        let error = prune_artifact_caches_in(&root, 0, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(shared.exists());
        assert!(cow.exists());
    }

    #[test]
    fn symlinked_digest_marker_fails_closed_for_a_live_lease() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "deadbeef", DIGEST_A);
        let marker = smolvm_pack::extract::shared_artifact_sha256_path(&shared);
        fs::remove_file(&marker).unwrap();
        let outside = temp.path().join("digest");
        fs::write(&outside, format!("{DIGEST_A}\n")).unwrap();
        std::os::unix::fs::symlink(&outside, &marker).unwrap();
        let machine = machine_dir(&root, "01");
        publish_test_lease(&machine, &shared);

        let error = prune_artifact_caches_in(&root, 0, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(shared.exists());
        assert!(cow.exists());
        assert_eq!(
            fs::read(&outside).unwrap(),
            format!("{DIGEST_A}\n").as_bytes()
        );
    }

    #[test]
    fn symlinked_cache_root_is_never_traversed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        fs::create_dir_all(&root).unwrap();
        let outside = temp.path().join("outside-cow");
        fs::create_dir_all(outside.join(DIGEST_A)).unwrap();
        fs::write(outside.join(DIGEST_A).join("keep"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("_cow-bases")).unwrap();

        let error = prune_artifact_caches_in(&root, 0, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read(outside.join(DIGEST_A).join("keep")).unwrap(),
            b"outside"
        );
    }

    #[test]
    fn dry_run_and_keep_apply_only_to_unused_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared_a, cow_a) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (shared_b, cow_b) = install_artifact(&root, "cafebabe", DIGEST_B);
        fs::OpenOptions::new()
            .read(true)
            .open(smolvm_pack::extract::shared_artifact_sha256_path(&shared_b))
            .unwrap()
            .set_modified(SystemTime::now())
            .unwrap();

        let dry = prune_artifact_caches_in(&root, 1, true).unwrap();
        assert_eq!(dry.entries.len(), 1);
        assert_eq!(dry.entries[0].artifact, DIGEST_A);
        assert!(dry.entries[0].allocated_bytes > 0);
        assert!(shared_a.exists() && cow_a.exists());
        assert!(shared_b.exists() && cow_b.exists());

        let real = prune_artifact_caches_in(&root, 1, false).unwrap();
        assert_eq!(real.entries.len(), 1);
        assert!(!shared_a.exists() && !cow_a.exists());
        assert!(shared_b.exists() && cow_b.exists());
    }

    #[test]
    fn targeted_prune_removes_only_the_named_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared_a, cow_a) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (shared_b, cow_b) = install_artifact(&root, "cafebabe", DIGEST_B);

        let dry = prune_selected_in(&root, Some("deadbeef"), 0, true).unwrap();
        assert_eq!(dry.entries.len(), 1);
        assert_eq!(dry.entries[0].artifact, DIGEST_A);
        assert!(dry.entries[0].allocated_bytes > 0);
        assert!(shared_a.exists() && cow_a.exists());

        let real = prune_selected_in(&root, Some("deadbeef"), 0, false).unwrap();
        assert_eq!(real, dry);
        assert!(!shared_a.exists() && !cow_a.exists());
        assert!(shared_b.exists() && cow_b.exists());

        let gone = prune_selected_in(&root, Some("deadbeef"), 0, false).unwrap();
        assert!(gone.entries.is_empty());
        assert_eq!(gone.referenced_entries, 0);
    }

    #[test]
    fn targeted_prune_retains_an_artifact_a_machine_references() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared_a, cow_a) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (shared_b, _) = install_artifact(&root, "cafebabe", DIGEST_B);
        publish_test_lease(&machine_dir(&root, "01"), &shared_a);
        publish_test_lease(&machine_dir(&root, "02"), &shared_b);

        let report = prune_selected_in(&root, Some("deadbeef"), 0, false).unwrap();
        assert!(report.entries.is_empty());
        assert_eq!(report.referenced_entries, 1);
        assert!(shared_a.exists() && cow_a.exists());
    }

    #[test]
    fn prune_sizes_only_the_artifacts_it_removes() {
        // Root reads through the mode that would catch a walk of the kept entry.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared_a, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (shared_b, _) = install_artifact(&root, "cafebabe", DIGEST_B);
        fs::OpenOptions::new()
            .read(true)
            .open(smolvm_pack::extract::shared_artifact_sha256_path(&shared_b))
            .unwrap()
            .set_modified(SystemTime::now())
            .unwrap();
        let unreadable = shared_b.join("layers");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let report = prune_artifact_caches_in(&root, 1, false);
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755)).unwrap();

        let report = report.unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].artifact, DIGEST_A);
        assert!(report.entries[0].allocated_bytes > 0);
        assert!(!shared_a.exists());
        assert!(shared_b.exists());
    }

    #[test]
    fn an_artifacts_unreadable_directory_does_not_stop_the_trim() {
        // Root reads through the mode this is about.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared_a, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (shared_b, _) = install_artifact(&root, "cafebabe", DIGEST_B);
        // The newer entry comes first, so the one that cannot be sized is second.
        fs::OpenOptions::new()
            .read(true)
            .open(smolvm_pack::extract::shared_artifact_sha256_path(&shared_b))
            .unwrap()
            .set_modified(SystemTime::now())
            .unwrap();
        // A pack can carry a mode-000 directory; it used to fail every size
        // check and with it every trim of the store.
        let unreadable = shared_a.join("layers");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        // Nor may one that can be listed but not searched: what is in it
        // cannot be sized.
        let unsearchable = shared_b.join("layers");
        fs::set_permissions(&unsearchable, fs::Permissions::from_mode(0o400)).unwrap();

        let report = prune_artifact_caches_in(&root, 0, false).unwrap();
        assert_eq!(report.entries.len(), 2);
        assert!(!shared_a.exists());
        assert!(!shared_b.exists());
    }

    #[test]
    fn a_file_past_path_max_does_not_stop_the_trim_or_the_prune() {
        if !crate::test_support::in_own_process!() {
            return;
        }
        // A directory almost `PATH_MAX` deep, a link to it beside it, and a
        // file written through the link: the short path an unpack creates it
        // by works, its path from the root does not.
        fn install_file_past_path_max(dir: &Path) {
            let mut deep = dir.to_path_buf();
            while deep.as_os_str().len() < 3850 {
                deep.push("d".repeat(200));
            }
            fs::create_dir_all(&deep).unwrap();
            std::os::unix::fs::symlink(&deep, dir.join("s")).unwrap();
            let name = "f".repeat(255);
            fs::write(dir.join("s").join(&name), vec![1u8; 1 << 16]).unwrap();
            assert_eq!(
                fs::symlink_metadata(deep.join(&name))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENAMETOOLONG)
            );
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        for pass in ["trim", "prune"] {
            let (shared_a, cow_a) = install_artifact(&root, "deadbeef", DIGEST_A);
            let (shared_b, _) = install_artifact(&root, "cafebabe", DIGEST_B);
            install_file_past_path_max(&shared_a.join("layers"));
            assert!(allocated_usage(&shared_a).unwrap() >= 1 << 16, "{pass}");
            assert!(unshared_usage(&shared_a).unwrap() >= 1 << 16, "{pass}");

            let report = if pass == "trim" {
                trim_unleased_shared_packs_in(&root, 0, u64::MAX)
                    .unwrap()
                    .unwrap()
            } else {
                prune_artifact_caches_in(&root, 0, false).unwrap()
            };
            assert_eq!(report.entries.len(), 2, "{pass}");
            assert!(!shared_a.exists() && !cow_a.exists(), "{pass}");
            assert!(!shared_b.exists(), "{pass}");
        }
    }

    #[test]
    fn a_tree_deeper_than_any_stack_is_walked_on_a_small_one() {
        const DEPTH: usize = 5_000;
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        // One level at a time through descriptors, a file in each directory
        // and the directories left read-only: no path could name the lower ones.
        let mut dir = fs::File::open(&tree).unwrap();
        for _ in 0..DEPTH {
            // SAFETY: NUL-terminated names and a live directory descriptor; the
            // new descriptor is owned by the `File` it is put in.
            let next = unsafe {
                let file = libc::openat(dir.as_raw_fd(), c"f".as_ptr(), libc::O_CREAT, 0o600);
                assert!(file >= 0);
                libc::close(file);
                assert_eq!(libc::mkdirat(dir.as_raw_fd(), c"d".as_ptr(), 0o700), 0);
                let next = libc::openat(dir.as_raw_fd(), c"d".as_ptr(), libc::O_DIRECTORY);
                assert!(next >= 0);
                fs::File::from_raw_fd(next)
            };
            dir.set_permissions(fs::Permissions::from_mode(0o500))
                .unwrap();
            dir = next;
        }
        drop(dir);

        let walked = tree.clone();
        let (dirs, files) = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let (mut dirs, mut files) = (0, 0);
                walk_tree(&walked, &mut |_, dir| {
                    *if dir.is_some() { &mut dirs } else { &mut files } += 1;
                    Ok(())
                })
                .unwrap();
                assert_eq!(
                    unshared_usage(&walked).unwrap(),
                    allocated_usage(&walked).unwrap()
                );
                make_tree_owner_writable(&walked).unwrap();
                (dirs, files)
            })
            .unwrap()
            .join()
            .expect("the walk must not overflow its stack");
        assert_eq!((dirs, files), (DEPTH + 1, DEPTH));
        crate::util::remove_dir_all_flat(&tree).unwrap();
        assert!(!tree.exists());
    }

    #[test]
    fn hard_links_inside_a_tree_count_once_and_outside_ones_not_at_all() {
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path().join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("big"), vec![1u8; 1 << 20]).unwrap();
        let alone = unshared_usage(&tree).unwrap();
        // a second name inside the tree: still freed by removing it, once
        fs::hard_link(tree.join("big"), tree.join("again")).unwrap();
        assert_eq!(unshared_usage(&tree).unwrap(), alone);
        // a name outside the tree keeps the file alive
        fs::hard_link(tree.join("big"), temp.path().join("outside")).unwrap();
        assert!(unshared_usage(&tree).unwrap() < alone);
    }

    #[test]
    fn copy_lease_publishes_an_identical_clone_reference() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared_root = root.join("_shared");
        let (shared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let golden = machine_dir(&root, "01");
        let clone = machine_dir(&root, "02");
        publish_test_lease(&golden, &shared);

        let lease = copy_shared_pack_lease_in(
            &root,
            &shared_root,
            &golden.join("pack"),
            &clone.join("pack"),
            LeaseUse::Mount,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            read_lease_from_machine_dir(&clone, &shared_root)
                .unwrap()
                .unwrap(),
            lease
        );
    }

    /// A pointer is published read-only to this user alone whatever the
    /// umask, and a later lease replaces it all the same.
    #[test]
    fn a_pointer_is_published_as_a_kept_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared_root = root.join("_shared");
        let (first, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let (second, _) = install_artifact(&root, "cafef00d", DIGEST_B);
        let machine = machine_dir(&root, "01");
        for shared in [&first, &second] {
            publish_test_lease(&machine, shared);
            let pointer = fs::metadata(machine.join(SHARED_PACK_POINTER)).unwrap();
            assert_eq!(pointer.mode() & 0o7777, crate::nofollow::KEPT_FILE_MODE);
            assert_eq!(
                read_leased_shared_dir(&machine, &shared_root, true).unwrap(),
                Some(shared.canonicalize().unwrap())
            );
        }
    }

    /// A pointer the machine's user owns, or one of root's other files in
    /// the machine's directory that user moved to the name, may name any
    /// machine's extraction: it is no lease to copy to a clone, and still
    /// keeps what it names from being pruned.
    #[test]
    #[ignore = "requires root to hand the pointer to a machine's user"]
    fn a_pointer_the_machines_user_put_there_is_no_lease_to_copy() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared_root = root.join("_shared");
        let (other, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let golden = machine_dir(&root, "01");
        let clone = machine_dir(&root, "02");
        publish_test_lease(&golden, &other);
        // as an earlier engine's uid drop left it, or as that user rewrote it
        crate::process::chown_tree(&golden, 2_000_000, 2_000_000).unwrap();
        let refused = || {
            let error = copy_shared_pack_lease_in(
                &root,
                &shared_root,
                &golden.join("pack"),
                &clone.join("pack"),
                LeaseUse::Mount,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!clone.join(SHARED_PACK_POINTER).exists());
            let (_, retained) = collect_machine_leases(&root, &shared_root).unwrap();
            assert!(retained.contains(&other.canonicalize().unwrap()));
        };
        refused();

        // the log root opened for the VMM's stderr under umask 077
        let pointer = golden.join(SHARED_PACK_POINTER);
        fs::remove_file(&pointer).unwrap();
        fs::write(&pointer, format!("{}\n", other.display())).unwrap();
        fs::set_permissions(&pointer, fs::Permissions::from_mode(0o600)).unwrap();
        refused();
    }

    /// A machine an engine before 1.45.5 started has given its pointer to its
    /// user. Its branches get their lease all the same: from the pack its
    /// record names, though that blob is gone, or, with no pack recorded, one
    /// that only retains the extraction. Another machine's pack is no proof.
    #[test]
    #[ignore = "requires root to hand the pointer to a machine's user"]
    fn a_machine_an_earlier_engine_started_can_be_branched() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared_root = root.join("_shared");
        let (own, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let golden = machine_dir(&root, "01");
        let layers = golden.join("pack");
        publish_test_lease(&golden, &own);
        crate::process::chown_tree(&golden, 2_000_000, 2_000_000).unwrap();
        let blob = |digest: &str| temp.path().join(format!("sha256_{digest}"));
        let branch = |suffix: &str, lease_use| {
            let clone = machine_dir(&root, suffix).join("pack");
            copy_shared_pack_lease_in(&root, &shared_root, &layers, &clone, lease_use)
        };
        let republish = |sidecar: &Path| {
            republish_proved_lease_in(&root, &shared_root, &layers, sidecar).unwrap()
        };

        branch("02", LeaseUse::Mount).unwrap_err();
        let retained = branch("03", LeaseUse::Retain).unwrap().unwrap();
        assert_eq!(retained.shared_dir, own.canonicalize().unwrap());

        assert!(!republish(&blob(DIGEST_B)));
        assert!(!republish(&temp.path().join("app.smolmachine")));
        branch("02", LeaseUse::Mount).unwrap_err();

        assert!(republish(&blob(DIGEST_A)));
        let mounted = branch("02", LeaseUse::Mount).unwrap().unwrap();
        assert_eq!(mounted, retained);
    }

    #[test]
    fn cow_creation_requires_a_matching_machine_lease() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared_root = root.join("_shared");
        let (shared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let machine = machine_dir(&root, "01");
        fs::create_dir_all(&machine).unwrap();

        let missing = validate_cow_lease_in(&machine, &shared, DIGEST_A, &shared_root).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::InvalidData);
        publish_test_lease(&machine, &shared);
        validate_cow_lease_in(&machine, &shared, DIGEST_A, &shared_root).unwrap();
        let mismatch =
            validate_cow_lease_in(&machine, &shared, DIGEST_B, &shared_root).unwrap_err();
        assert_eq!(mismatch.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn prune_waits_for_atomic_lease_publication() {
        use std::sync::mpsc;
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, cow) = install_artifact(&root, "deadbeef", DIGEST_A);
        let machine = machine_dir(&root, "01");
        let publisher = lock_artifact_cache(&root, false).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let prune_root = root.clone();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let result = prune_artifact_caches_in(&prune_root, 0, false);
            done_tx.send(result).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));

        publish_test_lease(&machine, &shared);
        drop(publisher);
        let report = done_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert!(report.entries.is_empty());
        assert!(shared.exists());
        assert!(cow.exists());
    }

    #[test]
    fn prune_unlinks_in_tree_symlinks_without_following_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let (shared, _) = install_artifact(&root, "deadbeef", DIGEST_A);
        let outside = temp.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, shared.join("layers/link")).unwrap();

        let report = prune_artifact_caches_in(&root, 0, false).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
    }

    #[test]
    fn legacy_unreferenced_shared_entry_can_be_pruned_without_a_digest() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("vms");
        let shared = root.join("_shared/deadbeef");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("old"), b"cache").unwrap();

        let report = prune_artifact_caches_in(&root, 0, false).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].artifact, "shared:deadbeef");
        assert!(!shared.exists());
    }
}
#[test]
fn prepared_reference_rejects_paths_and_incomplete_digests() {
    for reference in [
        "checkpoint://../x",
        "checkpoint://12345678-x",
        "checkpoint://12345678/abc",
        "not-a-checkpoint",
    ] {
        assert!(open_prepared_checkpoint(reference).is_err());
    }
}

#[test]
fn prepared_retention_rejects_nonprivate_capture_directory() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let artifact = dir.path().join("capture.smolcheckpoint");
    fs::write(&artifact, b"unchanged").unwrap();
    let error = retain_prepared_checkpoint(&artifact, dir.path()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(artifact).unwrap(), b"unchanged");
}

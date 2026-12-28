//! Incremental checkpoints for the node API.
//!
//! A capture goes through the node's content-addressed checkpoint store, so
//! only chunks the store has not seen are compressed and written. The file
//! handed to the caller holds the stored index and, when the machine was
//! restored from (or last captured to) a checkpoint this node still holds,
//! only the objects that checkpoint lacks: a delta that names its base by
//! lineage id and index digest.
//!
//! A restore imports the file into the store, completing a delta from its
//! base, and materializes the full payload once into the node's shared
//! extraction directory, reusing the base's materialization for every file
//! and chunk that did not change. Later restores of the same checkpoint reuse
//! that tree exactly like any extracted checkpoint.

use crate::checkpoint_store as store;
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// The node's checkpoint store.
pub fn node_store() -> PathBuf {
    crate::agent::vm_cache_root().join("checkpoint-store")
}

fn published_dir(store: &Path) -> PathBuf {
    store.join("published")
}

/// The store's directories that only its owner enters: the object cache,
/// lineage and staging of the checkpoint store, retention's pins, forget
/// requests and trash, the lazy-disk records, and this module's own.
#[cfg(unix)]
const PRIVATE_DIRS: [&str; 9] = [
    "objects",
    "lineage",
    "staging",
    "pins",
    "forget",
    "trash",
    "lazy-disks",
    "materialized",
    "restore-bases",
];

/// Create the node store, closed to every other user.
///
/// It sits in the VM cache root, which every machine's uid traverses on a
/// node that gives each VMM its own, and it holds every machine's RAM and
/// disks. A VMM reads the one checkpoint its lazy disks are served from,
/// through an idmapped mount of that checkpoint's directory, which it reaches
/// by path: so the store and `published` can be traversed but not listed,
/// each published checkpoint is a 0700 directory of its own (like an image
/// seed), and everything else in the store is 0700.
fn create_node_store(store: &Path) -> std::io::Result<()> {
    let published = published_dir(store);
    std::fs::create_dir_all(&published)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for traversed in [store, published.as_path()] {
            std::fs::set_permissions(traversed, std::fs::Permissions::from_mode(0o711))?;
        }
        // Made here, before whoever first writes to one makes it with the
        // umask's mode.
        for name in PRIVATE_DIRS {
            let private = store.join(name);
            std::fs::create_dir_all(&private)?;
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Close a node store an earlier smolvm left open to every user: the
/// checkpoints published in it and whatever else it holds. Called once at
/// serve start; a node with no store yet is not given one.
#[cfg(unix)]
pub fn secure_node_store() -> std::io::Result<()> {
    secure_store(&node_store())
}

#[cfg(unix)]
fn secure_store(store: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !store.is_dir() {
        return Ok(());
    }
    create_node_store(store)?;
    let published = published_dir(store);
    for dir in [store, published.as_path()] {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let (path, kind) = (entry.path(), entry.file_type()?);
            if path == published || kind.is_symlink() {
                continue;
            }
            let mode = if kind.is_dir() { 0o700 } else { 0o600 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// Where the materialized tree of checkpoint `id` is recorded.
///
/// Lineage records written before ids were checked may name anything, so a
/// path is only built for an id of the checkpoint form.
fn materialized_record(store: &Path, id: &str) -> Option<PathBuf> {
    store::is_checkpoint_id(id).then(|| store.join("materialized").join(id))
}

/// Materialized trees a restore can build over, whatever their lineage.
fn restore_bases(store: &Path) -> PathBuf {
    store.join("restore-bases")
}

/// How many trees [`restore_bases`] keeps; each costs a copy of its index.
const RESTORE_BASES_KEPT: usize = 128;

fn io(context: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |error| Error::agent(context, error.to_string())
}

/// Result of an incremental capture.
#[derive(Debug, Clone)]
pub struct IncrementalCapture {
    /// The capture's own timings and pause.
    pub result: crate::portable_checkpoint::CaptureResult,
    /// Lineage id of the new checkpoint.
    pub id: String,
    /// The base the exported file is relative to, when it is a delta.
    pub base: Option<String>,
    /// What the export wrote.
    pub export: store::ExportStats,
    /// Time spent capturing into the store.
    pub store_elapsed: std::time::Duration,
    /// Time spent writing the transport file.
    pub export_elapsed: std::time::Duration,
}

/// Capture `name` into the node store and export it to `artifact`: a delta
/// against the checkpoint the machine continues from when this node holds it,
/// otherwise a complete chunked file. `force_full` exports a complete file
/// even when a base is held, so a caller can bound how long a chain of deltas
/// a restore must import; the capture still lands in the store and the next
/// one can be a delta of it.
///
/// With [`CaptureOptions::hold_memory`] the capture is one for another host to
/// take over at once: its file is complete but for the RAM, which is held for
/// that host, and nothing of it stays here, so the machine's next capture
/// continues from the one before.
///
/// [`CaptureOptions::hold_memory`]: crate::portable_checkpoint::CaptureOptions::hold_memory
pub fn capture(
    name: &str,
    artifact: &Path,
    force_full: bool,
    options: crate::portable_checkpoint::CaptureOptions,
    release_source: impl FnOnce(),
) -> Result<IncrementalCapture> {
    let store = node_store();
    let published = published_dir(&store);
    create_node_store(&store).map_err(io("create checkpoint store"))?;
    // The checkpoint this capture deltas against stays while it is read.
    let head = crate::db::SmolvmDb::open()
        .and_then(|db| db.get_vm(name))
        .ok()
        .flatten()
        .and_then(|record| record.checkpoint_head);
    let _base_pin = match head.as_deref() {
        Some(head) => {
            crate::checkpoint_retention::pin(&store, head).map_err(io("pin checkpoint base"))?
        }
        None => None,
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let output = published.join(format!("{name}-{nanos}.checkpoint"));
    let started = std::time::Instant::now();
    let (result, unpublished) = crate::portable_checkpoint::capture_to_store(
        name,
        &output,
        &store,
        options,
        release_source,
    )?;
    // Let go of again if anything below fails: nobody would come for it.
    let mut held = HeldMemory(result.held_memory.clone());
    let force_full = force_full || held.0.is_some();
    let store_elapsed = started.elapsed();
    let manifest =
        store::read_manifest(unpublished.directory()).map_err(io("read stored checkpoint"))?;
    let lineage = manifest
        .checkpoint
        .as_ref()
        .and_then(|checkpoint| checkpoint.lineage.clone())
        .ok_or_else(|| Error::agent("incremental checkpoint", "capture recorded no lineage"))?;
    // An earlier capture of the machine may have been published, and become the
    // one this capture continues from, after the head was read above.
    let _parent_pin = match lineage.parent.as_deref() {
        Some(parent) if Some(parent) != head.as_deref() => {
            crate::checkpoint_retention::pin(&store, parent).map_err(io("pin checkpoint base"))?
        }
        _ => None,
    };
    let base = match lineage.parent.as_deref() {
        Some(parent) if !force_full => held_checkpoint(&store, parent)?,
        _ => None,
    };
    let started = std::time::Instant::now();
    // Published unsynced: the caller syncs it off the request with
    // `checkpoint_durability::begin` before anything relies on it across a crash.
    let export = store::export_chunked_deferred_sync(
        unpublished.directory(),
        base.as_deref(),
        artifact,
        |manifest| {
            if let Some(checkpoint) = manifest.checkpoint.as_mut() {
                checkpoint.version = if checkpoint.base.is_some() {
                    crate::portable_checkpoint::DELTA_FORMAT_VERSION
                } else {
                    crate::portable_checkpoint::HISTORY_FORMAT_VERSION
                };
            }
        },
    )
    .map_err(io("export checkpoint"))?;
    let export_elapsed = started.elapsed();
    tracing::info!(
        machine = name,
        id = %lineage.id,
        base = ?base.as_ref().and(lineage.parent.as_deref()),
        objects = export.objects,
        object_bytes = export.object_bytes,
        base_objects = export.base_objects,
        bytes = export.bytes,
        store_ms = store_elapsed.as_millis() as u64,
        export_ms = export_elapsed.as_millis() as u64,
        "incremental checkpoint exported"
    );
    if held.0.take().is_some() {
        // Its RAM is not in the store: no later capture can continue from it.
        drop(unpublished);
    } else {
        publish_in_background(&store, &lineage.id, unpublished)?;
    }
    Ok(IncrementalCapture {
        result,
        base: base.and(lineage.parent),
        id: lineage.id,
        export,
        store_elapsed,
        export_elapsed,
    })
}

/// Lets go of a capture's held RAM unless its ticket is handed on.
struct HeldMemory(Option<crate::memory_handoff::Ticket>);

impl Drop for HeldMemory {
    fn drop(&mut self) {
        if let Some(ticket) = self.0.take() {
            crate::memory_handoff::cancel(&ticket);
        }
    }
}

/// Publish a capture whose artifact is already written, off the request: only
/// later captures and restores on this node need the store's copy, and making
/// tens of thousands of objects durable took most of a capture on a busy disk.
/// Until it is published the machine's next capture is taken against the
/// checkpoint before this one.
fn publish_in_background(
    store: &Path,
    id: &str,
    unpublished: crate::portable_checkpoint::UnpublishedCheckpoint,
) -> Result<()> {
    // A request to forget the checkpoint meanwhile is remembered, not lost.
    let pin = crate::checkpoint_retention::pin(store, id).map_err(io("pin checkpoint"))?;
    let id = id.to_owned();
    std::thread::Builder::new()
        .name("checkpoint-publish".into())
        .spawn(move || {
            let started = std::time::Instant::now();
            match unpublished.publish_as_head() {
                Ok(()) => tracing::info!(
                    %id,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "checkpoint published to the node store"
                ),
                Err(error) => tracing::warn!(
                    %id,
                    %error,
                    "checkpoint not kept in the node store; its artifact is whole"
                ),
            }
            drop(pin);
            crate::checkpoint_retention::request();
        })
        .map_err(io("start checkpoint publication"))?;
    Ok(())
}

/// The stored directory of checkpoint `id` on this node, if it is complete.
/// Wait while this node streams checkpoint `id` into its store, so a delta of
/// it finds it complete. Returns at once when no import of it is running, and
/// gives up after a while: the delta is then refused as if the base were absent.
#[cfg(unix)]
fn wait_for_import(store: &Path, id: &str) {
    let Ok(Some(record)) = store::find_lineage(store, id) else {
        return;
    };
    let directory = PathBuf::from(record.path);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15 * 60);
    while store::is_importing(&directory)
        && !directory.join(store::IMPORT_FAILED).exists()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn held_checkpoint(store: &Path, id: &str) -> Result<Option<PathBuf>> {
    let Some(record) = store::find_lineage(store, id).map_err(io("read checkpoint lineage"))?
    else {
        return Ok(None);
    };
    let path = PathBuf::from(record.path);
    if !path.join("checkpoint.json").is_file() {
        return Ok(None);
    }
    if !store::missing_objects(&path)
        .map_err(io("inspect stored checkpoint"))?
        .is_empty()
    {
        return Ok(None);
    }
    Ok(Some(path))
}

/// Record a checkpoint captured here unless the store already holds it whole
/// under another directory: a restore that did not wait for the capture to be
/// published imported its artifact. The record stays with that copy, since the
/// restore's extracted tree and lazy disks are tied to its path. Returns
/// whether `record` was written.
pub(crate) fn record_unless_held(
    store: &Path,
    record: &store::LineageRecord,
) -> std::io::Result<bool> {
    if store::record_new_lineage(store, record)? {
        return Ok(true);
    }
    // One still streaming in is held once it is in.
    #[cfg(unix)]
    wait_for_import(store, &record.id);
    // An id is only a file's own claim, so what is held must be the same
    // checkpoint, as the machine's next capture is taken against it.
    let same = held_checkpoint(store, &record.id)
        .ok()
        .flatten()
        .filter(|held| held.as_os_str() != Path::new(&record.path).as_os_str())
        .is_some_and(|held| {
            matches!(
                (store::index_digest(&held), store::index_digest(Path::new(&record.path))),
                (Ok(held), Ok(ours)) if held == ours
            )
        });
    if same {
        return Ok(false);
    }
    store::record_lineage(store, record).map(|()| true)
}

/// File inside a materialized tree holding the token its record repeats.
const MATERIALIZED_TOKEN: &str = ".smolvm-materialized";

/// Treat the in-tree marker as a hint. The node's publication record must
/// identify this exact extraction, including the host-generated token.
#[cfg(unix)]
pub(crate) fn verified_tree_source(store: &Path, tree: &Path) -> Option<PathBuf> {
    let marker = crate::nofollow::read(tree, &[crate::lazy_disk::TREE_SOURCE], 4096).ok()?;
    let source = PathBuf::from(std::str::from_utf8(&marker).ok()?);
    let name = source.file_name()?.to_str()?;
    let stem = name.strip_suffix(".checkpoint")?;
    let published = published_dir(store);
    if source.as_os_str() != published.join(name).as_os_str()
        || !std::fs::symlink_metadata(&source).ok()?.is_dir()
    {
        return None;
    }
    // Local captures may be named after their machine instead of the id.
    let id = if store::is_checkpoint_id(stem) {
        stem.to_owned()
    } else {
        store::read_manifest(&source).ok()?.checkpoint?.lineage?.id
    };
    let bound = materialized_tree(store, &id, &source)?;
    if bound.0.as_os_str() != tree.as_os_str() {
        return None;
    }
    let record = store::find_lineage(store, &id).ok()??;
    (record.id == id && Path::new(&record.path).as_os_str() == source.as_os_str()).then_some(source)
}

/// The materialized tree recorded for checkpoint `id`, if it is still the
/// tree the record was written for, and the token that says so. The tree
/// lives at a path keyed by a CRC32 that a file can choose, and is evicted
/// and re-extracted there by other restores; only the random token written
/// into it at publication and repeated in the record ties the two together.
/// Nothing keeps the tree there once this returns: whoever reads it checks
/// the token again after the last read.
fn materialized_tree(store: &Path, id: &str, source: &Path) -> Option<(PathBuf, String)> {
    let record = std::fs::read_to_string(materialized_record(store, id)?).ok()?;
    let mut lines = record.lines();
    let tree = PathBuf::from(lines.next()?.trim());
    let token = lines.next()?.trim();
    if lines.next()? != store::index_digest(source).ok()? {
        return None;
    }
    holds_materialized_token(&tree, token).then(|| (tree, token.to_owned()))
}

/// Whether `tree` is extracted and is the one `token` was written into.
fn holds_materialized_token(tree: &Path, token: &str) -> bool {
    read_materialized_token(tree).as_deref() == Some(token)
}

/// The token written into the extracted tree at `tree`, if it holds one.
fn read_materialized_token(tree: &Path) -> Option<String> {
    if !smolvm_pack::extract::is_shared_extracted(tree) {
        return None;
    }
    let token = crate::nofollow::read(tree, &[MATERIALIZED_TOKEN], 64).ok()?;
    String::from_utf8(token)
        .ok()
        .filter(|token| !token.is_empty())
}

/// The token of the tree a restore base was taken from, if it is still the
/// one extracted at `tree`.
fn current_restore_base(entry: &Path, tree: &Path) -> Option<String> {
    let expected = crate::nofollow::read(entry, &["tree-generation"], 64).ok()?;
    let expected = String::from_utf8(expected).ok()?;
    (expected.len() == 32 && holds_materialized_token(tree, &expected)).then_some(expected)
}

/// Write a fresh token into the tree at `partial`, replacing any file of that
/// name the checkpoint's index put there, and return it.
fn write_materialized_token(partial: &Path) -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| std::io::Error::other(error.to_string()))?;
    let token = hex::encode(bytes);
    let marker = partial.join(MATERIALIZED_TOKEN);
    match std::fs::remove_file(&marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    use std::io::Write;
    options.open(&marker)?.write_all(token.as_bytes())?;
    Ok(token)
}

/// Read-only files of the materialized tree of checkpoint `parent`, by inode,
/// so a capture of a machine restored from it skips re-reading its shared
/// disk bases. Empty when this node has no untouched tree of it.
#[cfg(unix)]
pub fn known_files_for(store: &Path, parent: &str) -> store::KnownFiles {
    let Ok(Some(stored)) = held_checkpoint(store, parent) else {
        return store::KnownFiles::default();
    };
    let Some((tree, token)) = materialized_tree(store, parent, &stored) else {
        return store::KnownFiles::default();
    };
    let known = store::known_files(&stored, &tree).unwrap_or_default();
    // The tree may have been evicted and another extracted at its path while
    // its inodes were read: those would be the other tree's files.
    if !holds_materialized_token(&tree, &token) {
        return store::KnownFiles::default();
    }
    known
}

/// Windows captures still reuse cached chunks; inode-based disk reuse needs
/// Unix file identities and is unavailable there.
#[cfg(not(unix))]
pub fn known_files_for(_store: &Path, _parent: &str) -> store::KnownFiles {
    store::KnownFiles::default()
}

/// SHA-256 of the index a chunked checkpoint file carries, read without
/// unpacking its objects.
fn carried_index_digest(
    store: &Path,
    artifact: &Path,
    footer: &smolvm_pack::format::PackFooter,
) -> Result<String> {
    let staging_root = store.join("staging");
    std::fs::create_dir_all(&staging_root).map_err(io("create checkpoint staging"))?;
    let staging: crate::util::ForeignTempDir = tempfile::Builder::new()
        .prefix(".index-")
        .tempdir_in(&staging_root)
        .map_err(io("create checkpoint staging"))?
        .into();
    smolvm_pack::extract::extract_checkpoint_sidecar(
        artifact,
        staging.path(),
        footer,
        &[PathBuf::from("objects"), PathBuf::from("generations")],
        &[PathBuf::from("checkpoint.json")],
    )
    .map_err(io("read checkpoint index"))?;
    store::index_digest(staging.path()).map_err(io("read checkpoint index"))
}

/// Refuse to treat the stored `directory` as checkpoint `id` from a file
/// whose index digest is `carried`: ids are random per capture and say
/// nothing about content, so only an equal index means the same checkpoint.
fn ensure_same_checkpoint(id: &str, carried: &str, directory: &Path) -> Result<()> {
    let held = store::index_digest(directory).map_err(io("read stored checkpoint"))?;
    if held != carried {
        return Err(Error::agent_conflict(
            "restore checkpoint",
            format!("this node holds a different checkpoint with id {id}"),
        ));
    }
    Ok(())
}

/// How a chunked checkpoint file became available on this node.
#[derive(Debug, Clone, Default)]
pub struct Imported {
    /// Keeps the stored checkpoint from being forgotten while this is alive.
    pub pin: Option<std::sync::Arc<crate::checkpoint_retention::Pin>>,
    /// Lineage id of the checkpoint.
    pub id: String,
    /// The stored directory holding it.
    pub directory: PathBuf,
    /// Base it was completed from, for a delta.
    pub base: Option<String>,
    /// Objects linked from the base.
    pub base_objects: usize,
    /// The node already held it.
    pub already_held: bool,
}

/// Import a verified chunked checkpoint file into the node store. A delta's
/// base must already be held here with the exact index digest it names;
/// otherwise this fails with a conflict naming the base to import first.
pub fn import(artifact: &Path) -> Result<Option<Imported>> {
    import_with(artifact, false)
}

/// [`import`]; with `streamed`, under lazy restores, return once the file's
/// resume inputs are in and import the rest in the background. Only a restore
/// streams: an import on its own is asked for so the checkpoint is held here,
/// as a later delta's base, and must be complete when it returns.
fn import_with(artifact: &Path, streamed: bool) -> Result<Option<Imported>> {
    #[cfg(not(unix))]
    let _ = streamed;
    let footer = smolvm_pack::packer::read_footer_from_sidecar(artifact)
        .map_err(|e| Error::agent("read checkpoint footer", e.to_string()))?;
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(artifact)
        .map_err(|e| Error::agent("read checkpoint manifest", e.to_string()))?;
    let Some(checkpoint) = manifest.checkpoint.as_ref() else {
        return Ok(None);
    };
    if checkpoint.payload != smolvm_pack::format::CheckpointLayout::Chunked {
        return Ok(None);
    }
    crate::portable_checkpoint::validate_compatibility(checkpoint)?;
    let id = checkpoint
        .lineage
        .as_ref()
        .map(|lineage| lineage.id.clone())
        .ok_or_else(|| Error::config("restore checkpoint", "chunked checkpoint has no id"))?;
    let store = node_store();
    create_node_store(&store).map_err(io("create checkpoint store"))?;
    // Pinned before it is looked up, so a forget either finished first or
    // waits for this restore.
    let pin = crate::checkpoint_retention::pin(&store, &id)
        .map_err(io("pin checkpoint"))?
        .map(std::sync::Arc::new);
    if let Some(directory) = held_checkpoint(&store, &id)? {
        // The id is the file's own claim; the held checkpoint stands in for
        // it only when the index the file carries is the one held.
        let carried = carried_index_digest(&store, artifact, &footer)?;
        ensure_same_checkpoint(&id, &carried, &directory)?;
        return Ok(Some(Imported {
            pin,
            id,
            directory,
            base: checkpoint.base.as_ref().map(|base| base.id.clone()),
            already_held: true,
            ..Default::default()
        }));
    }
    let mut _base_pin = None;
    let base = match checkpoint.base.as_ref() {
        Some(base) => {
            _base_pin = crate::checkpoint_retention::pin(&store, &base.id)
                .map_err(io("pin base checkpoint"))?;
            // A base a restore here is still streaming in is held once it is in.
            #[cfg(unix)]
            wait_for_import(&store, &base.id);
            let Some(directory) = held_checkpoint(&store, &base.id)? else {
                return Err(Error::agent_conflict(
                    "restore checkpoint",
                    format!(
                        "this checkpoint is a delta of checkpoint {}, which this node does not hold; import it first",
                        base.id
                    ),
                ));
            };
            let digest = store::index_digest(&directory).map_err(io("read base checkpoint"))?;
            if digest != base.index_sha256 {
                return Err(Error::agent_conflict(
                    "restore checkpoint",
                    format!(
                        "base checkpoint {} on this node does not match the one this delta was captured against",
                        base.id
                    ),
                ));
            }
            Some((base.id.clone(), directory))
        }
        None => None,
    };
    // A restore serving its disks lazily goes on once the file's resume
    // inputs are in; the disks keep arriving behind it.
    #[cfg(unix)]
    if streamed && crate::lazy_disk::enabled() {
        return import_streamed(artifact, &footer, checkpoint, id, &store, pin, base).map(Some);
    }
    let staging_root = store.join("staging");
    std::fs::create_dir_all(&staging_root).map_err(io("create checkpoint staging"))?;
    let staging: crate::util::ForeignTempDir = tempfile::Builder::new()
        .prefix(".import-")
        .tempdir_in(&staging_root)
        .map_err(io("create checkpoint staging"))?
        .into();
    let unpacked = staging.path().join("checkpoint");
    smolvm_pack::extract::unpack_checkpoint_history(artifact, &footer, &unpacked)
        .map_err(io("unpack checkpoint"))?;
    // Published as unpacked below, so held to what the streamed import takes.
    store::check_import_entries(&unpacked).map_err(io("unpack checkpoint"))?;
    store::check_import_budget(&unpacked).map_err(io("unpack checkpoint"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        own_unpacked_checkpoint(&unpacked).map_err(io("take ownership of checkpoint"))?;
        // Published under a directory other users traverse.
        std::fs::set_permissions(&unpacked, std::fs::Permissions::from_mode(0o700))
            .map_err(io("close checkpoint to other users"))?;
    }
    let base_objects = match &base {
        Some((_, directory)) => {
            store::complete_from_base(&unpacked, directory).map_err(io("complete delta"))?
        }
        None => 0,
    };
    let missing = store::missing_objects(&unpacked).map_err(io("inspect checkpoint"))?;
    if !missing.is_empty() {
        return Err(Error::agent(
            "restore checkpoint",
            format!("checkpoint is missing {} object(s)", missing.len()),
        ));
    }
    let indexed_id = store::read_manifest(&unpacked)
        .map_err(io("read checkpoint index"))?
        .checkpoint
        .and_then(|checkpoint| checkpoint.lineage)
        .map(|lineage| lineage.id);
    if indexed_id.as_deref() != Some(id.as_str()) {
        return Err(Error::agent(
            "restore checkpoint",
            "the checkpoint's index names a different checkpoint id than its manifest",
        ));
    }
    let published = published_dir(&store);
    std::fs::create_dir_all(&published).map_err(io("create checkpoint store"))?;
    let directory = published.join(format!("{id}.checkpoint"));
    match store::publish(&unpacked, &directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let unpacked_digest =
                store::index_digest(&unpacked).map_err(io("read checkpoint index"))?;
            ensure_same_checkpoint(&id, &unpacked_digest, &directory)?;
        }
        Err(error) => return Err(io("publish checkpoint")(error)),
    }
    store::adopt_objects(&store, &directory).map_err(io("adopt checkpoint objects"))?;
    let lineage = checkpoint.lineage.clone().expect("checked above");
    store::record_lineage(
        &store,
        &store::LineageRecord {
            id: id.clone(),
            parent: lineage.parent,
            machine: lineage.machine,
            created_at: lineage.created_at,
            path: directory.to_string_lossy().into_owned(),
        },
    )
    .map_err(io("record checkpoint lineage"))?;
    Ok(Some(Imported {
        pin,
        id,
        directory,
        base_objects,
        base: base.map(|(id, _)| id),
        already_held: false,
    }))
}

/// Where a streamed import records which file it reads until it is complete,
/// so a restart can finish it.
#[cfg(unix)]
fn import_source(store: &Path, id: &str) -> PathBuf {
    store.join("staging").join(format!("{id}.import-source"))
}

/// The identity a recorded import source must still have to be read again.
/// Not ctime: a restore verifying the same file must not see it change, so
/// the import records its path instead of linking it.
#[cfg(unix)]
fn source_identity(metadata: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!(
        "{} {} {} {} {}",
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec()
    )
}

/// Record `artifact` as the source of import `id`; `None` if it cannot be.
#[cfg(unix)]
fn record_import_source(store: &Path, id: &str, artifact: &Path) -> Option<PathBuf> {
    let artifact = std::path::absolute(artifact).ok()?;
    let identity = source_identity(&std::fs::metadata(&artifact).ok()?);
    let record = import_source(store, id);
    std::fs::create_dir_all(store.join("staging")).ok()?;
    let mut body = identity.into_bytes();
    body.push(b'\n');
    body.extend_from_slice(artifact.as_os_str().as_encoded_bytes());
    crate::nofollow::replace_file(&record, &body, 0o600).ok()?;
    Some(record)
}

/// The file `record` names, if it is still the one the import was reading.
#[cfg(unix)]
fn recorded_import_source(record: &Path) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let body = std::fs::read(record).ok()?;
    let newline = body.iter().position(|b| *b == b'\n')?;
    let path = PathBuf::from(std::ffi::OsStr::from_bytes(&body[newline + 1..]));
    let metadata = std::fs::metadata(&path).ok()?;
    (metadata.is_file() && source_identity(&metadata).as_bytes() == &body[..newline])
        .then_some(path)
}

/// Where a streamed import keeps the file it reads once the request that
/// received it is done with it.
#[cfg(unix)]
fn kept_import_source(store: &Path, id: &str) -> PathBuf {
    store.join("staging").join(format!("{id}.import-file"))
}

/// A streamed import still reading a file, by that file's path.
#[cfg(unix)]
struct Reading {
    store: PathBuf,
    id: String,
    kept: bool,
}

#[cfg(unix)]
static READING: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Reading>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(unix)]
fn reading() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<PathBuf, Reading>> {
    READING.lock().unwrap_or_else(|error| error.into_inner())
}

/// Called with checkpoint links locked, just before a request removes
/// `artifact`: if a streamed import is still reading it, keep a link to it
/// where a restart finds it. Linking only then leaves the inode untouched
/// while the request verifies it.
#[cfg(unix)]
pub fn keep_import_source(artifact: &Path) {
    let Ok(artifact) = std::path::absolute(artifact) else {
        return;
    };
    let mut reading = reading();
    let Some(entry) = reading.get_mut(&artifact).filter(|entry| !entry.kept) else {
        return;
    };
    let kept = kept_import_source(&entry.store, &entry.id);
    let _ = std::fs::remove_file(&kept);
    if std::fs::hard_link(&artifact, &kept).is_ok()
        && record_import_source(&entry.store, &entry.id, &kept).is_some()
    {
        entry.kept = true;
    } else {
        let _ = std::fs::remove_file(&kept);
    }
}

/// A streamed import's claim on its source, given up when it is dropped.
#[cfg(unix)]
struct ImportSource {
    artifact: Option<PathBuf>,
    store: PathBuf,
    id: String,
}

#[cfg(unix)]
impl ImportSource {
    fn claim(store: &Path, id: &str, artifact: &Path) -> Self {
        let artifact = std::path::absolute(artifact).ok();
        if let Some(artifact) = &artifact {
            reading().insert(
                artifact.clone(),
                Reading {
                    store: store.to_path_buf(),
                    id: id.to_owned(),
                    kept: false,
                },
            );
            record_import_source(store, id, artifact);
        }
        Self {
            artifact,
            store: store.to_path_buf(),
            id: id.to_owned(),
        }
    }
}

#[cfg(unix)]
impl Drop for ImportSource {
    fn drop(&mut self) {
        crate::api::handlers::machines::with_checkpoint_links_locked(|| {
            if let Some(artifact) = &self.artifact {
                reading().remove(artifact);
            }
            let _ = std::fs::remove_file(kept_import_source(&self.store, &self.id));
        });
        let _ = std::fs::remove_file(import_source(&self.store, &self.id));
    }
}

/// Finish, in the background, every checkpoint a previous process was still
/// streaming in when it stopped, from the file it kept; mark failed any it
/// cannot, so lazily restored disks waiting on it stop waiting. Called once
/// at serve start, before any import of this process begins.
#[cfg(unix)]
pub fn resume_interrupted_imports() {
    let store = node_store();
    let Ok(entries) = std::fs::read_dir(published_dir(&store)) else {
        return;
    };
    for entry in entries.flatten() {
        let directory = entry.path();
        if !store::is_importing(&directory) || directory.join(store::IMPORT_FAILED).exists() {
            continue;
        }
        let id = directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".checkpoint"))
            .map(str::to_owned);
        let record = id.as_deref().map(|id| import_source(&store, id));
        let source = record.as_deref().and_then(recorded_import_source);
        match (id, source) {
            (Some(id), Some(source)) => {
                tracing::warn!(directory = %directory.display(), "resuming a checkpoint import a restart interrupted");
                let store = store.clone();
                std::thread::spawn(move || resume_import(&store, &id, &directory, &source));
            }
            (id, _) => match std::fs::write(directory.join(store::IMPORT_FAILED), b"1\n") {
                Ok(()) => {
                    if let Some(id) = id {
                        drop(ImportSource {
                            artifact: None,
                            store: store.clone(),
                            id,
                        });
                    }
                    tracing::warn!(
                        directory = %directory.display(),
                        "a checkpoint import was interrupted by a restart and cannot be resumed; marked failed"
                    )
                }
                Err(error) => tracing::warn!(
                    directory = %directory.display(),
                    %error,
                    "could not mark an interrupted checkpoint import failed"
                ),
            },
        }
    }
}

#[cfg(unix)]
fn resume_import(store: &Path, id: &str, directory: &Path, source: &Path) {
    let started = std::time::Instant::now();
    let _pin = crate::checkpoint_retention::pin(store, id);
    let result = (|| -> std::io::Result<()> {
        let footer = smolvm_pack::packer::read_footer_from_sidecar(source)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let payload = std::io::Read::take(std::fs::File::open(source)?, footer.assets_size);
        store::resume_streamed(payload, directory)?;
        store::adopt_objects(store, directory)?;
        Ok(())
    })();
    drop(ImportSource {
        artifact: None,
        store: store.to_path_buf(),
        id: id.to_owned(),
    });
    match result {
        Ok(()) => tracing::info!(
            %id,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "interrupted checkpoint import finished"
        ),
        Err(error) => tracing::error!(%id, %error, "interrupted checkpoint import failed"),
    }
}

/// [`import`] that publishes the checkpoint as its objects arrive and returns
/// once everything but its storage and overlay disks is in. The rest is
/// unpacked in the background; a lazily restored disk waits for each object
/// it needs. If the rest fails, the checkpoint is marked so and its readers
/// stop waiting.
#[cfg(unix)]
fn import_streamed(
    artifact: &Path,
    footer: &smolvm_pack::format::PackFooter,
    checkpoint: &smolvm_pack::format::PortableCheckpointManifest,
    id: String,
    store: &Path,
    pin: Option<std::sync::Arc<crate::checkpoint_retention::Pin>>,
    base: Option<(String, PathBuf)>,
) -> Result<Imported> {
    use std::io::Read;
    let published = published_dir(store);
    std::fs::create_dir_all(&published).map_err(io("create checkpoint store"))?;
    let directory = published.join(format!("{id}.checkpoint"));
    if directory.exists() {
        // Not held, so an earlier import of it stopped short. Readers of a
        // failed import already stopped waiting on it.
        if store::is_importing(&directory) && !directory.join(store::IMPORT_FAILED).exists() {
            return Err(Error::agent_conflict(
                "restore checkpoint",
                format!("checkpoint {id} is still being imported here; retry"),
            ));
        }
        let stale = store.join("staging").join(format!(
            ".stale-{id}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(store.join("staging")).map_err(io("create checkpoint staging"))?;
        std::fs::rename(&directory, &stale).map_err(io("move aside an unfinished import"))?;
        let _ = crate::util::remove_dir_all_flat(&stale);
    }
    let payload = std::fs::File::open(artifact)
        .map_err(io("open checkpoint"))?
        .take(footer.assets_size);
    // Which file it is, until every object is in, so a restart of this
    // process finishes the import instead of leaving machines without disks.
    let source = ImportSource::claim(store, &id, artifact);
    let lineage = checkpoint.lineage.clone().expect("checked by import");
    let base_id = base.as_ref().map(|(id, _)| id.clone());
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let started = std::time::Instant::now();
    let tail = {
        let (directory, store, id, pin) = (
            directory.clone(),
            store.to_path_buf(),
            id.clone(),
            pin.clone(),
        );
        std::thread::Builder::new()
            .name("checkpoint-import".into())
            .spawn(move || -> Result<usize> {
                // Held until every object is in, so retention leaves it be.
                let _pin = pin;
                let _source = source;
                let mut base_objects = 0;
                store::unpack_streamed(
                    payload,
                    &directory,
                    // What a restore needs whole before it boots: not the disks
                    // it serves lazily, nor its RAM where that is rebuilt as
                    // the guest touches it. Their chunks are read as they
                    // arrive (`lazy_disk::read_arriving`), so a copy runs while
                    // its RAM is still coming, instead of after all of it.
                    &|path| !store::is_served_disk(path) && !lazy_ram_arrives_later(path),
                    |directory| {
                        let indexed_id = store::read_manifest(directory)?
                            .checkpoint
                            .and_then(|checkpoint| checkpoint.lineage)
                            .map(|lineage| lineage.id);
                        if indexed_id.as_deref() != Some(id.as_str()) {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "the checkpoint's index names a different checkpoint id than its manifest",
                            ));
                        }
                        if let Some((_, base)) = &base {
                            base_objects = store::link_from_base(directory, base)?;
                        }
                        store::record_lineage(
                            &store,
                            &store::LineageRecord {
                                id: id.clone(),
                                parent: lineage.parent.clone(),
                                machine: lineage.machine.clone(),
                                created_at: lineage.created_at.clone(),
                                path: directory.to_string_lossy().into_owned(),
                            },
                        )
                    },
                    || {
                        let _ = ready_tx.send(());
                    },
                )
                .map_err(io("unpack checkpoint"))?;
                store::adopt_objects(&store, &directory).map_err(io("adopt checkpoint objects"))?;
                Ok(base_objects)
            })
            .map_err(io("start checkpoint import"))?
    };
    // The sender drops when the import ends, so a failure before the resume
    // inputs are in surfaces here instead of waiting forever.
    if ready_rx.recv().is_err() {
        return match tail.join() {
            Ok(Err(error)) => Err(error),
            Ok(Ok(_)) => Err(Error::agent(
                "restore checkpoint",
                "import ended before it was ready",
            )),
            Err(_) => Err(Error::agent(
                "restore checkpoint",
                "checkpoint import panicked",
            )),
        };
    }
    let ready_ms = started.elapsed().as_millis() as u64;
    {
        let (id, directory) = (id.clone(), directory.clone());
        std::thread::spawn(move || match tail.join() {
            Ok(Ok(base_objects)) => tracing::info!(
                %id,
                ready_ms,
                complete_ms = started.elapsed().as_millis() as u64,
                base_objects,
                "chunked checkpoint import finished"
            ),
            Ok(Err(error)) => tracing::error!(
                %id,
                directory = %directory.display(),
                %error,
                "chunked checkpoint import failed after its machine was released"
            ),
            Err(_) => tracing::error!(%id, "chunked checkpoint import panicked"),
        });
    }
    tracing::info!(%id, ready_ms, "chunked checkpoint ready to restore");
    Ok(Imported {
        pin,
        id,
        directory,
        base: base_id,
        already_held: false,
        ..Default::default()
    })
}

/// `Some` once `shared` is extracted: the tree for a chunked `artifact`, or
/// `None` inside for a classic one, which takes the ordinary path.
fn already_prepared(artifact: &Path, shared: &Path) -> Result<Option<Option<PathBuf>>> {
    if !smolvm_pack::extract::is_shared_extracted(shared) {
        return Ok(None);
    }
    let manifest = smolvm_pack::packer::read_manifest_from_sidecar(artifact)
        .map_err(|e| Error::agent("read checkpoint manifest", e.to_string()))?;
    let chunked = manifest
        .checkpoint
        .as_ref()
        .is_some_and(|c| c.payload == smolvm_pack::format::CheckpointLayout::Chunked);
    Ok(Some(chunked.then(|| shared.to_path_buf())))
}

/// Give this process the files of a checkpoint unpacked into its store.
///
/// Unpacking as root keeps the owners the archive recorded: the uid of
/// whatever captured it, a laptop user for a moved machine. The store is this
/// host's, and a lazily restored disk's VMM reads its objects through an
/// idmapped mount that maps only this process's ids, so a foreign owner left
/// them unreadable and the guest's disk stalled.
#[cfg(unix)]
fn own_unpacked_checkpoint(root: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.uid() != uid || metadata.gid() != gid {
            std::os::unix::fs::lchown(&path, Some(uid), Some(gid))?;
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(())
}

/// The lock the pack extractor holds while it extracts into `shared`.
fn lock_shared_extraction(shared: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = options
        .open(shared.with_extension("lock"))
        .map_err(io("open shared extraction lock"))?;
    lock.lock().map_err(io("lock shared extraction"))?;
    Ok(lock)
}

/// [`store::materialize_over_except`] over a base that nothing holds in place:
/// the stored checkpoint, its tree, and the token the tree held when it was
/// chosen.
///
/// No lease or cache lock covers the tree while it is read, so a trim may
/// evict it and another checkpoint carrying its CRC32 be extracted at its
/// path meanwhile; the files linked and the chunks copied from there would be
/// that checkpoint's, under the names and hashes of this one's index. Only
/// the token, still there after the last read, says every byte taken was the
/// base's. Without it the build fails, as over any other unusable base.
fn materialize_over_base(
    directory: &Path,
    output: &Path,
    base: Option<&(PathBuf, PathBuf, String)>,
    skip: &dyn Fn(&str) -> bool,
) -> std::io::Result<store::MaterializeStats> {
    let stats = store::materialize_over_except(
        directory,
        output,
        base.map(|(stored, tree, _)| (stored.as_path(), tree.as_path())),
        skip,
    )?;
    match base {
        Some((_, tree, token)) if !holds_materialized_token(tree, token) => Err(
            std::io::Error::other("the restore base was replaced while it was read"),
        ),
        _ => Ok(stats),
    }
}

/// Make a chunked checkpoint file restorable through the ordinary extraction
/// path: import it, then materialize its full payload into the shared
/// extraction directory its footer names, reusing the closest held base's
/// materialization. Returns `None` for classic files.
pub fn prepare_restore(artifact: &Path) -> Result<Option<PathBuf>> {
    prepare_restore_with_digest(artifact, None, None)
}

/// [`prepare_restore`] given the SHA-256 the service took of `artifact` as it
/// received it, so recording the tree's identity does not read it again, and
/// the RAM of a checkpoint whose capture held it apart, on its way here.
pub fn prepare_restore_with_digest(
    artifact: &Path,
    mut digest: Option<smolvm_pack::extract::ArtifactDigestProof>,
    mut memory: Option<crate::memory_handoff::Incoming>,
) -> Result<Option<PathBuf>> {
    let footer = smolvm_pack::packer::read_footer_from_sidecar(artifact)
        .map_err(|e| Error::agent("read checkpoint footer", e.to_string()))?;
    let shared_root = crate::agent::shared_pack_cache_root();
    let shared = smolvm_pack::extract::shared_pack_dir(&shared_root, footer.checksum);
    // A chunked tree becomes visible just before its host binding is
    // published. Wait for the publisher's lock before handing it to readers.
    if let Some(None) = already_prepared(artifact, &shared)? {
        return Ok(None);
    }
    std::fs::create_dir_all(&shared_root).map_err(io("create shared extraction root"))?;
    // Overlapping restores of one checkpoint share the partial directory
    // below and each cleared it on entry, removing the tree another was still
    // writing. The extractor's lock for this checksum makes them take turns;
    // the ones that waited find the tree published and reuse it.
    let _lock = lock_shared_extraction(&shared)?;
    if let Some(prepared) = already_prepared(artifact, &shared)? {
        if prepared.is_none() {
            return Ok(None);
        }
        // A warm tree must already have an independently recorded digest.
        // Never initialize that record from the current caller's file.
        if smolvm_pack::extract::shared_artifact_sha256_path(&shared)
            .try_exists()
            .map_err(io("inspect checkpoint identity"))?
        {
            smolvm_pack::extract::record_shared_artifact_sha256_observed(
                artifact,
                &shared,
                digest.as_mut(),
            )
            .map_err(io("verify cached checkpoint"))?;
            #[cfg(unix)]
            let reusable = !shared.join(crate::lazy_disk::TREE_WITHOUT_DISKS).exists()
                || verified_tree_source(&node_store(), &shared).is_some();
            #[cfg(not(unix))]
            let reusable = true;
            if reusable {
                return Ok(prepared);
            }
        }
        // Older entries without a binding are rebuilt from the verified store.
    }
    let started = std::time::Instant::now();
    let Some(imported) = import_with(artifact, true)? else {
        return Ok(None);
    };
    let import_ms = started.elapsed().as_millis() as u64;
    let store = node_store();
    // The nearest ancestor this node has materialized and still holds.
    let mut base_tree = None;
    let mut _base_pin = None;
    let mut cursor = store::find_lineage(&store, &imported.id)
        .map_err(io("read checkpoint lineage"))?
        .and_then(|record| record.parent);
    for _ in 0..64 {
        let Some(id) = cursor else { break };
        let pinned =
            crate::checkpoint_retention::pin(&store, &id).map_err(io("pin checkpoint base"))?;
        if let Some((stored, (tree, token))) = held_checkpoint(&store, &id)?
            .and_then(|stored| materialized_tree(&store, &id, &stored).map(|tree| (stored, tree)))
        {
            base_tree = Some((stored, tree, token));
            _base_pin = pinned;
            break;
        }
        cursor = store::find_lineage(&store, &id)
            .map_err(io("read checkpoint lineage"))?
            .and_then(|record| record.parent);
    }
    // Without a held ancestor, the tree that shares the most chunks: a
    // branch of the same machine shares nearly all of its disks.
    let mut similarity = None;
    if base_tree.is_none() {
        match store::closest_base(
            &restore_bases(&store),
            &imported.directory,
            smolvm_pack::extract::is_shared_extracted,
        ) {
            Ok(Some((entry, tree, score))) => {
                if let Some(token) = current_restore_base(&entry, &tree) {
                    base_tree = Some((entry, tree, token));
                    similarity = Some(score);
                }
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "could not look for a restore base"),
        }
    }
    let partial = shared_root.join(format!(
        ".{:08x}-materialize-{}",
        footer.checksum,
        std::process::id()
    ));
    let _ = crate::util::remove_dir_all_flat(&partial);
    let started = std::time::Instant::now();
    // Lazy restores serve the machine's disks from the store as the guest
    // reads them, so the tree leaves them out.
    #[cfg(unix)]
    let lazy = crate::lazy_disk::enabled();
    #[cfg(not(unix))]
    let lazy = false;
    #[cfg(unix)]
    let skip = |path: &str| lazy && crate::lazy_disk::left_out_of_tree(path);
    #[cfg(not(unix))]
    let skip = |_: &str| false;
    // RAM written below reaches the disk later, as for a deferred extraction.
    // A tree that leaves RAM out has none to write back; marking it would make
    // the write-back fail and the tree count as unextracted.
    // Only Linux defers the write-back (it needs the host's boot id to tell a
    // later boot that the RAM may be lost); elsewhere the RAM is flushed before
    // the tree is published.
    let ram_in_tree = memory.is_some() || !skip("checkpoint/memory.bin");
    let defer_ram_sync = ram_in_tree && cfg!(target_os = "linux");
    let unsynced = smolvm_pack::extract::unsynced_marker_path(&shared);
    if defer_ram_sync {
        smolvm_pack::extract::mark_unsynced(&unsynced)
            .map_err(io("mark checkpoint memory unsynced"))?;
    } else if let Err(error) = std::fs::remove_file(&unsynced) {
        // One left by an earlier tree for this key would send this one to
        // a write-back of RAM it does not hold.
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(io("clear checkpoint memory unsynced")(error));
        }
    }
    let materialized =
        materialize_over_base(&imported.directory, &partial, base_tree.as_ref(), &skip);
    // A base is only a shortcut: if it fails, build the tree from the objects.
    let materialized = match materialized {
        Err(error) if base_tree.is_some() => {
            tracing::warn!(%error, "building over a restore base failed; materializing in full");
            let _ = crate::util::remove_dir_all_flat(&partial);
            base_tree = None;
            store::materialize_over_except(&imported.directory, &partial, None, &skip)
        }
        other => other,
    };
    let stats = materialized.map_err(|error| {
        let _ = crate::util::remove_dir_all_flat(&partial);
        Error::agent("materialize checkpoint", error.to_string())
    })?;
    if let Some(memory) = memory.take() {
        let place = std::fs::create_dir_all(partial.join("checkpoint"))
            .map_err(io("place machine memory"))
            .and_then(|()| memory.place(&partial.join("checkpoint/memory.bin")));
        if let Err(error) = place {
            let _ = crate::util::remove_dir_all_flat(&partial);
            return Err(error);
        }
    }
    #[cfg(unix)]
    {
        let recorded = crate::nofollow::replace_file(
            &partial.join(crate::lazy_disk::TREE_SOURCE),
            imported.directory.as_os_str().as_encoded_bytes(),
            0o600,
        )
        .and_then(|()| match lazy {
            true => crate::nofollow::replace_file(
                &partial.join(crate::lazy_disk::TREE_WITHOUT_DISKS),
                b"1\n",
                0o600,
            ),
            false => Ok(()),
        });
        if let Err(error) = recorded {
            let _ = crate::util::remove_dir_all_flat(&partial);
            return Err(io("record the checkpoint a restore tree came from")(error));
        }
    }
    let token = write_materialized_token(&partial).map_err(|error| {
        let _ = crate::util::remove_dir_all_flat(&partial);
        io("mark materialized checkpoint")(error)
    })?;
    if ram_in_tree && !defer_ram_sync {
        let flushed = std::fs::File::open(partial.join("checkpoint/memory.bin"))
            .and_then(|memory| memory.sync_all());
        if let Err(error) = flushed {
            let _ = crate::util::remove_dir_all_flat(&partial);
            return Err(io("write checkpoint memory")(error));
        }
    }
    // The tree's paths are the checkpoint's: one may name the marker itself.
    smolvm_pack::extract::mark_extracted(&partial).map_err(|error| {
        let _ = crate::util::remove_dir_all_flat(&partial);
        io("mark checkpoint extracted")(error)
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o700));
    }
    // The key is a CRC32 the file chooses, and the request may still be
    // refused after this returns. Record whose payload the entry holds before
    // it can be found, so another artifact with the same key is refused
    // rather than served this tree.
    smolvm_pack::extract::record_shared_artifact_sha256_observed(
        artifact,
        &shared,
        digest.as_mut(),
    )
    .map_err(|error| {
        let _ = crate::util::remove_dir_all_flat(&partial);
        io("record materialized checkpoint")(error)
    })?;
    match std::fs::rename(&partial, &shared) {
        Ok(()) => {}
        // An earlier tree for this key that no longer counts as extracted (its
        // RAM write-back failed: "extracted again on next use"). Machines hold
        // their own links to what they use from it, so replace it.
        Err(error) if shared.is_dir() => {
            let stale = shared_root.join(format!(
                ".{:08x}-stale-{}",
                footer.checksum,
                std::process::id()
            ));
            let _ = crate::util::remove_dir_all_flat(&stale);
            let replaced =
                std::fs::rename(&shared, &stale).and_then(|()| std::fs::rename(&partial, &shared));
            if let Err(retry) = replaced {
                let _ = crate::util::remove_dir_all_flat(&partial);
                return Err(io("publish materialized checkpoint")(std::io::Error::new(
                    retry.kind(),
                    format!("{error}; replacing the stale tree: {retry}"),
                )));
            }
            tracing::warn!(tree = %shared.display(), "replaced a restore tree that was to be extracted again");
            let _ = crate::util::remove_dir_all_flat(&stale);
        }
        Err(error) => {
            let _ = crate::util::remove_dir_all_flat(&partial);
            return Err(io("publish materialized checkpoint")(error));
        }
    }
    if let Some(record) = materialized_record(&store, &imported.id) {
        if let Some(parent) = record.parent() {
            std::fs::create_dir_all(parent).map_err(io("create materialization records"))?;
        }
        crate::nofollow::replace_file(
            &record,
            format!(
                "{}\n{token}\n{}\n",
                shared.to_string_lossy(),
                store::index_digest(&imported.directory).map_err(io("bind checkpoint index"))?
            )
            .as_bytes(),
            0o600,
        )
        .map_err(io("record materialized checkpoint tree"))?;
    }
    if let Err(error) = store::remember_base_with_token(
        &restore_bases(&store),
        &imported.directory,
        &shared,
        RESTORE_BASES_KEPT,
        Some(&token),
    ) {
        tracing::warn!(%error, "could not keep the restored tree as a base");
    }
    tracing::info!(
        id = %imported.id,
        delta_base = ?imported.base,
        already_held = imported.already_held,
        base_objects = imported.base_objects,
        materialize_base = ?base_tree.as_ref().map(|(_, tree, _)| tree.display().to_string()),
        base_similarity = ?similarity,
        linked_files = stats.linked_files,
        linked_bytes = stats.linked_bytes,
        copied_chunks = stats.copied_chunks,
        written_chunks = stats.written_chunks,
        import_ms,
        materialize_ms = started.elapsed().as_millis() as u64,
        lazy_disks = lazy,
        "chunked checkpoint prepared for restore"
    );
    Ok(Some(shared))
}

/// Whether a restore may boot before all of checkpoint file `path` has
/// arrived: its RAM image, when restores rebuild RAM lazily.
#[cfg(unix)]
fn lazy_ram_arrives_later(path: &str) -> bool {
    path == crate::lazy_disk::MEMORY_ASSET && crate::lazy_disk::memory_enabled()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store sits where every machine's uid can traverse. A VMM reaches
    /// its own checkpoint by path through the store and `published`; no other
    /// user may list or read anything there, in a store this smolvm creates
    /// or in one an earlier smolvm left open.
    #[cfg(unix)]
    #[test]
    fn the_node_store_is_closed_to_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let open = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("checkpoint-store");
        secure_store(&store).unwrap();
        assert!(!store.exists(), "a node without a store was given one");

        create_node_store(&store).unwrap();
        assert_eq!(mode(&store), 0o711);
        assert_eq!(mode(&published_dir(&store)), 0o711);
        for name in PRIVATE_DIRS {
            assert_eq!(mode(&store.join(name)), 0o700, "{name}");
        }

        // What an earlier smolvm left.
        let checkpoint = published_dir(&store).join("0123456789abcdef0123456789abcdef.checkpoint");
        let lock = store.join(".lock");
        std::fs::create_dir(&checkpoint).unwrap();
        std::fs::write(&lock, b"").unwrap();
        let opened = [
            store.clone(),
            published_dir(&store),
            store.join("objects"),
            store.join("lineage"),
            checkpoint.clone(),
        ];
        for path in &opened {
            open(path, 0o755);
        }
        open(&lock, 0o644);
        secure_store(&store).unwrap();
        assert_eq!(mode(&store), 0o711);
        assert_eq!(mode(&published_dir(&store)), 0o711);
        for path in &opened[2..] {
            assert_eq!(mode(path), 0o700, "{}", path.display());
        }
        assert_eq!(mode(&lock), 0o600);
    }

    /// A restore verifies the artifact while it is being imported, so the
    /// import's claim on it must not change the inode; once the request lets
    /// go, a kept link must survive it for a restart, and the import's end
    /// must clean up both.
    #[cfg(unix)]
    #[test]
    fn an_import_keeps_its_source_only_once_the_request_lets_go() {
        use std::os::unix::fs::MetadataExt;
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("store");
        let artifact = root.path().join("upload.smolcheckpoint");
        std::fs::write(&artifact, b"payload").unwrap();
        let inode = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.ino(), m.ctime(), m.ctime_nsec(), m.nlink())
        };
        let before = inode(&artifact);
        let source = ImportSource::claim(&store, ID, &artifact);
        let record = import_source(&store, ID);
        assert_eq!(
            inode(&artifact),
            before,
            "claiming the source changed its inode"
        );
        assert_eq!(
            recorded_import_source(&record).as_deref(),
            Some(artifact.as_path())
        );

        // The request is done with the upload: the import keeps it.
        keep_import_source(&artifact);
        std::fs::remove_file(&artifact).unwrap();
        let kept = kept_import_source(&store, ID);
        assert_eq!(
            recorded_import_source(&record).as_deref(),
            Some(kept.as_path())
        );
        assert_eq!(std::fs::read(&kept).unwrap(), b"payload");

        drop(source);
        assert!(
            !kept.exists() && !record.exists(),
            "the import left its source behind"
        );
        // A request ending after the import must not keep anything.
        std::fs::write(&artifact, b"payload").unwrap();
        keep_import_source(&artifact);
        assert!(!kept.exists());
    }

    /// A different file at the recorded path is not the one being imported.
    #[cfg(unix)]
    #[test]
    fn a_replaced_import_source_is_not_resumed_from() {
        const ID: &str = "fedcba9876543210fedcba9876543210";
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("store");
        let artifact = root.path().join("upload.smolcheckpoint");
        std::fs::write(&artifact, b"payload").unwrap();
        let record = record_import_source(&store, ID, &artifact).unwrap();
        std::fs::remove_file(&artifact).unwrap();
        std::fs::write(&artifact, b"another payload").unwrap();
        assert_eq!(recorded_import_source(&record), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_delta_waits_for_its_base_to_finish_streaming_in() {
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("store");
        let directory = store.join("published").join(format!("{ID}.checkpoint"));
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(store::IMPORTING), b"1\n").unwrap();
        store::record_lineage(
            &store,
            &store::LineageRecord {
                id: ID.into(),
                parent: None,
                machine: "m".into(),
                created_at: "t".into(),
                path: directory.to_string_lossy().into_owned(),
            },
        )
        .unwrap();
        let marker = directory.join(store::IMPORTING);
        let finishes = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            std::fs::remove_file(marker).unwrap();
        });
        let started = std::time::Instant::now();
        wait_for_import(&store, ID);
        assert!(started.elapsed() >= std::time::Duration::from_millis(250));
        finishes.join().unwrap();

        // A failed import is not waited for.
        std::fs::write(directory.join(store::IMPORTING), b"1\n").unwrap();
        std::fs::write(directory.join(store::IMPORT_FAILED), b"1\n").unwrap();
        let started = std::time::Instant::now();
        wait_for_import(&store, ID);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    /// A restore can import a capture's artifact before the capture itself is
    /// published in the background; what the restore is tied to must stay.
    #[test]
    fn a_capture_published_late_leaves_the_copy_a_restore_imported() {
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("store");
        let copy = |name: &str, bytes: &[u8]| {
            let directory = published_dir(&store).join(name);
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).unwrap();
            let mut writer = store::Writer::new(&store, &directory).unwrap();
            let disk = writer
                .ingest("disks/0", bytes.len() as u64, 0o600, &mut &*bytes)
                .unwrap();
            let mut manifest = smolvm_pack::format::PackManifest::new(
                "vm://test".into(),
                "none".into(),
                "linux/amd64".into(),
                "linux/amd64".into(),
            );
            manifest.created = "2026-01-01T00:00:00Z".into();
            writer.finish(&directory, manifest, vec![disk]).unwrap();
            store::LineageRecord {
                id: ID.into(),
                parent: None,
                machine: "m".into(),
                created_at: "t".into(),
                path: directory.to_string_lossy().into_owned(),
            }
        };
        let recorded = || store::find_lineage(&store, ID).unwrap().unwrap().path;
        let captured = copy("m-1.checkpoint", b"captured");
        assert!(record_unless_held(&store, &captured).unwrap());
        assert_eq!(recorded(), captured.path);

        let import = format!("{ID}.checkpoint");
        let imported = copy(&import, b"captured");
        store::record_lineage(&store, &imported).unwrap();
        assert!(!record_unless_held(&store, &captured).unwrap());
        assert_eq!(recorded(), imported.path);

        // One that only claims the id does not stand in for the capture.
        copy(&import, b"another one");
        assert!(record_unless_held(&store, &captured).unwrap());
        assert_eq!(recorded(), captured.path);

        // Nor does one that is gone.
        store::record_lineage(&store, &imported).unwrap();
        std::fs::remove_dir_all(&imported.path).unwrap();
        assert!(record_unless_held(&store, &captured).unwrap());
        assert_eq!(recorded(), captured.path);
    }

    #[test]
    fn a_held_checkpoint_stands_in_only_for_the_same_index() {
        let held = tempfile::TempDir::new().unwrap();
        std::fs::write(held.path().join("checkpoint.json"), b"{\"genuine\":1}").unwrap();
        let same = store::index_digest(held.path()).unwrap();
        ensure_same_checkpoint("id", &same, held.path()).unwrap();

        let forged = tempfile::TempDir::new().unwrap();
        std::fs::write(forged.path().join("checkpoint.json"), b"{\"forged\":1}").unwrap();
        let other = store::index_digest(forged.path()).unwrap();
        let error = ensure_same_checkpoint("id", &other, held.path()).unwrap_err();
        assert!(
            error.to_string().contains("different checkpoint"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn lazy_source_needs_a_host_record_for_this_tree_and_generation() {
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let root = tempfile::tempdir().unwrap();
        let store = root.path().join("store");
        let source = published_dir(&store).join(format!("{ID}.checkpoint"));
        let tree = root.path().join("tree");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        smolvm_pack::extract::mark_extracted(&tree).unwrap();
        std::fs::write(source.join("checkpoint.json"), b"original").unwrap();
        let marker = tree.join(crate::lazy_disk::TREE_SOURCE);
        std::fs::write(&marker, source.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(verified_tree_source(&store, &tree), None);
        let token = write_materialized_token(&tree).unwrap();
        std::fs::create_dir_all(store.join("materialized")).unwrap();
        std::fs::write(
            materialized_record(&store, ID).unwrap(),
            format!(
                "{}\n{token}\n{}\n",
                tree.display(),
                store::index_digest(&source).unwrap()
            ),
        )
        .unwrap();
        store::record_lineage(
            &store,
            &store::LineageRecord {
                id: ID.into(),
                parent: None,
                machine: "test".into(),
                created_at: String::new(),
                path: source.display().to_string(),
            },
        )
        .unwrap();
        assert_eq!(verified_tree_source(&store, &tree), Some(source.clone()));
        std::fs::write(source.join("checkpoint.json"), b"different").unwrap();
        assert_eq!(verified_tree_source(&store, &tree), None);
        std::fs::write(source.join("checkpoint.json"), b"original").unwrap();
        write_materialized_token(&tree).unwrap();
        assert_eq!(verified_tree_source(&store, &tree), None);
    }

    #[test]
    fn a_record_names_only_the_tree_it_was_written_for() {
        const ID: &str = "0123456789abcdef0123456789abcdef";
        let root = tempfile::TempDir::new().unwrap();
        let store = root.path().join("store");
        let tree = root.path().join("_shared").join("0000beef");
        std::fs::create_dir_all(store.join("materialized")).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        let token = write_materialized_token(&tree).unwrap();
        smolvm_pack::extract::mark_extracted(&tree).unwrap();
        let record = materialized_record(&store, ID).unwrap();
        std::fs::write(store.join("checkpoint.json"), b"index").unwrap();
        let digest = store::index_digest(&store).unwrap();
        let write_record =
            |body: String| std::fs::write(&record, format!("{body}{digest}\n")).unwrap();
        assert!(current_restore_base(&store, &tree).is_none());
        std::fs::write(store.join("tree-generation"), &token).unwrap();
        assert!(current_restore_base(&store, &tree).is_some());

        write_record(format!("{}\n{token}\n", tree.display()));
        assert_eq!(
            materialized_tree(&store, ID, &store),
            Some((tree.clone(), token.clone()))
        );

        // A record from before tokens, or naming another token, is ignored.
        write_record(format!("{}\n", tree.display()));
        assert_eq!(materialized_tree(&store, ID, &store), None);
        write_record(format!("{}\n{}\n", tree.display(), "f".repeat(32)));
        assert_eq!(materialized_tree(&store, ID, &store), None);

        // The tree evicted and another extracted at the same path.
        write_record(format!("{}\n{token}\n", tree.display()));
        std::fs::remove_dir_all(&tree).unwrap();
        std::fs::create_dir_all(&tree).unwrap();
        smolvm_pack::extract::mark_extracted(&tree).unwrap();
        assert_eq!(materialized_tree(&store, ID, &store), None);
        write_materialized_token(&tree).unwrap();
        assert!(current_restore_base(&store, &tree).is_none());
        assert_eq!(materialized_tree(&store, ID, &store), None);
    }

    /// An earlier smolvm could leave a cached RAM image with another owner, and
    /// every later restore of that checkpoint was refused.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to give the image another owner"]
    fn a_cached_ram_image_with_another_owner_is_extracted_again() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let root = tempfile::TempDir::new().unwrap();
        let staging = root.path().join("staging");
        std::fs::create_dir_all(staging.join("checkpoint")).unwrap();
        std::fs::write(staging.join("checkpoint/memory.bin"), b"checkpoint RAM").unwrap();
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://test".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let artifact = root.path().join("checkpoint.smolmachine");
        smolvm_pack::packer::Packer::new(manifest)
            .with_asset_collector(smolvm_pack::assets::AssetCollector::new(staging).unwrap())
            .pack_artifact(&artifact)
            .unwrap();
        let footer = smolvm_pack::packer::read_footer_from_sidecar(&artifact).unwrap();
        let restore = || {
            smolvm_pack::extract::extract_sidecar_shared(
                &artifact,
                &root.path().join("_shared"),
                &footer,
                false,
            )
            .unwrap()
        };

        let tree = restore();
        let image = tree.join("checkpoint/memory.bin");
        let mut running = std::fs::File::open(&image).unwrap();
        let token = write_materialized_token(&tree).unwrap();
        assert!(holds_materialized_token(&tree, &token));
        std::os::unix::fs::chown(&image, Some(2_000_000), Some(2_000_000)).unwrap();
        // Nor is another checkpoint's tree built over it.
        assert!(!holds_materialized_token(&tree, &token));

        restore();
        let replaced = std::fs::metadata(&image).unwrap();
        assert_eq!(replaced.uid(), 0);
        assert_ne!(replaced.ino(), running.metadata().unwrap().ino());
        assert_eq!(std::fs::read(&image).unwrap(), b"checkpoint RAM");
        let mut old = Vec::new();
        running.read_to_end(&mut old).unwrap();
        assert_eq!(old, b"checkpoint RAM");
    }

    /// Nothing holds a base in place while a restore builds over it.
    #[test]
    fn a_base_replaced_while_it_is_read_is_not_built_over() {
        let root = tempfile::TempDir::new().unwrap();
        let stored = root.path().join("stored");
        std::fs::create_dir(&stored).unwrap();
        let mut writer = store::Writer::new(&root.path().join("cache"), &stored).unwrap();
        let disk = writer
            .ingest("disks/0", 7, 0o600, &mut &b"trusted"[..])
            .unwrap();
        let manifest = smolvm_pack::format::PackManifest::new(
            "vm://test".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        writer.finish(&stored, manifest, vec![disk]).unwrap();
        let tree = root.path().join("0000beef");
        store::materialize_over(&stored, &tree, None).unwrap();
        let token = write_materialized_token(&tree).unwrap();
        smolvm_pack::extract::mark_extracted(&tree).unwrap();
        let base = (stored.clone(), tree.clone(), token);

        let kept = root.path().join("kept");
        let stats = materialize_over_base(&stored, &kept, Some(&base), &|_| false).unwrap();
        assert_eq!(stats.linked_files, 1);
        assert_eq!(std::fs::read(kept.join("disks/0")).unwrap(), b"trusted");

        // The tree evicted and another file's extracted at the same path,
        // once the build has found the base's files there.
        let replace = |_: &str| {
            std::fs::remove_dir_all(&tree).unwrap();
            std::fs::create_dir_all(tree.join("disks")).unwrap();
            std::fs::write(tree.join("disks/0"), b"planted").unwrap();
            write_materialized_token(&tree).unwrap();
            smolvm_pack::extract::mark_extracted(&tree).unwrap();
            false
        };
        let raced = root.path().join("raced");
        let error = materialize_over_base(&stored, &raced, Some(&base), &replace).unwrap_err();
        assert!(error.to_string().contains("replaced"), "{error}");
        assert_eq!(std::fs::read(raced.join("disks/0")).unwrap(), b"planted");
    }

    #[test]
    fn no_record_path_is_built_for_an_id_of_another_form() {
        let store = Path::new("/store");
        assert!(materialized_record(store, "/dev/zero").is_none());
        assert!(materialized_record(store, "../x").is_none());
        assert_eq!(
            materialized_record(store, "0123456789abcdef0123456789abcdef"),
            Some(store.join("materialized/0123456789abcdef0123456789abcdef"))
        );
    }
}

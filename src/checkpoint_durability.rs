//! Durability of checkpoint artifacts whose sync was deferred off the request.
//!
//! An incremental capture through the API publishes its artifact without
//! syncing it (see `store::export_chunked_deferred_sync`): the bytes are whole
//! for every reader on this host at once, through the page cache, so the
//! request can answer as soon as the artifact is written. [`begin`] then syncs
//! it in the background and records it as written by this process.
//!
//! What a sync protects against is a crash before the bytes reach the disk,
//! which could leave a torn artifact behind the node-local cache entry or the
//! held upload, both hard links to the same file. A crash also ends this
//! process, so an artifact [`written_here`] does not know is one that may
//! predate a crash. The node-local cache verifies every entry before a restore
//! uses it; the held upload must do the same before it publishes the bytes.

#[cfg(unix)]
use std::collections::{HashSet, VecDeque};
use std::path::Path;
#[cfg(unix)]
use std::sync::Mutex;

/// How many artifacts this process remembers writing. An older one is
/// verified before upload, as one from before a restart is.
#[cfg(unix)]
const REMEMBERED: usize = 4096;

#[cfg(unix)]
#[derive(Default)]
struct Written {
    set: HashSet<(u64, u64)>,
    order: VecDeque<(u64, u64)>,
}

#[cfg(unix)]
static WRITTEN: Mutex<Option<Written>> = Mutex::new(None);

#[cfg(unix)]
fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn remember(key: (u64, u64)) {
    let mut guard = WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
    let written = guard.get_or_insert_with(Written::default);
    if written.set.insert(key) {
        written.order.push_back(key);
        while written.order.len() > REMEMBERED {
            if let Some(old) = written.order.pop_front() {
                written.set.remove(&old);
            }
        }
    }
}

/// Take over durability of `artifact`, just published unsynced by this
/// process: remember it as written here and sync it in the background. The
/// file is synced through a descriptor opened now, so the cache and upload
/// links made to it later are covered, whatever happens to this name.
pub fn begin(artifact: &Path) -> std::io::Result<()> {
    let file = std::fs::File::open(artifact)?;
    #[cfg(unix)]
    {
        remember(identity(&file.metadata()?));
        let name = artifact.display().to_string();
        std::thread::Builder::new()
            .name("checkpoint-sync".into())
            .spawn(move || {
                let started = std::time::Instant::now();
                match file.sync_all() {
                    Ok(()) => tracing::debug!(
                        artifact = %name,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "checkpoint artifact synced"
                    ),
                    Err(error) => tracing::warn!(
                        artifact = %name,
                        %error,
                        "checkpoint artifact could not be synced; an upload after a crash verifies it first"
                    ),
                }
            })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        file.sync_all()
    }
}

/// Whether `path` is an artifact this process published and took over with
/// [`begin`]. Its bytes are whole for readers on this host even before the
/// background sync lands. `false` for anything else, including an artifact
/// held from before a restart, which may be one a crash tore.
pub fn written_here(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(metadata) = std::fs::metadata(path) else {
            return false;
        };
        let key = identity(&metadata);
        WRITTEN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|written| written.set.contains(&key))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn an_artifact_taken_over_here_is_known_through_every_link() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("a.smolcheckpoint");
        std::fs::write(&artifact, b"bytes").unwrap();
        let held = dir.path().join("held");
        std::fs::hard_link(&artifact, &held).unwrap();
        assert!(!written_here(&held), "unknown before it is taken over");
        begin(&artifact).unwrap();
        assert!(written_here(&artifact));
        assert!(written_here(&held), "a hard link names the same artifact");
        std::fs::remove_file(&artifact).unwrap();
        assert!(
            written_here(&held),
            "the held link outlives the original name"
        );
    }

    #[test]
    fn a_file_written_elsewhere_is_not_known() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("other");
        std::fs::write(&other, b"bytes").unwrap();
        assert!(!written_here(&other));
        assert!(!written_here(&dir.path().join("missing")));
    }
}

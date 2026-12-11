//! A parallel walk of the mounted trees. Listing directories and reading each
//! entry's metadata is almost all of a walk's time on a tree of millions of
//! files, and it is spread over several threads here; the caller still sees
//! every entry on its own thread, so the snapshot keeps one writer.

use std::{
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Condvar, Mutex,
    },
};

/// Something the walk found.
pub enum Found {
    /// An entry and its metadata, links not followed.
    Entry {
        path: PathBuf,
        metadata: std::fs::Metadata,
    },
    /// What lies at or under `path` could not be read: its metadata, its
    /// listing, or the rest of its listing. Not evidence that anything there
    /// was removed.
    Unreadable { path: PathBuf, error: io::Error },
}

/// Entries handed over at a time: large enough to keep the hand-off cheap,
/// small enough that a directory of a million names is never held at once.
const CHUNK: usize = 1024;
/// Most threads to list with: beyond about this many, the file system's own
/// locks stop the walk from getting faster.
const MAX_WORKERS: usize = 8;

struct Queue {
    directories: Vec<PathBuf>,
    /// Workers listing a directory, which may queue more.
    listing: usize,
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
    abort: AtomicBool,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn abort(&self) {
        // Set under the lock so a worker about to wait cannot miss it.
        let _queue = self.lock();
        self.abort.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    fn aborted(&self) -> bool {
        self.abort.load(Ordering::Relaxed)
    }

    /// The next directory to list, or `None` once every directory is listed
    /// (or the walk is abandoned).
    fn next(&self) -> Option<PathBuf> {
        let mut queue = self.lock();
        loop {
            if self.aborted() {
                return None;
            }
            if let Some(directory) = queue.directories.pop() {
                queue.listing += 1;
                return Some(directory);
            }
            if queue.listing == 0 {
                return None;
            }
            queue = self.changed.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn add(&self, directories: &mut Vec<PathBuf>) {
        if directories.is_empty() {
            return;
        }
        self.lock().directories.append(directories);
        self.changed.notify_all();
    }

    fn listed(&self) {
        let mut queue = self.lock();
        queue.listing -= 1;
        if queue.listing == 0 && queue.directories.is_empty() {
            self.changed.notify_all();
        }
    }
}

/// Walk `roots` and everything under them, links not followed, calling `each`
/// on this thread for every entry. A directory's entry always comes before the
/// entries inside it. Stops at the first error `each` returns.
pub fn walk<E>(
    roots: &[PathBuf],
    stop: &AtomicBool,
    mut each: impl FnMut(Found) -> Result<(), E>,
) -> Result<(), E> {
    let shared = Shared {
        queue: Mutex::new(Queue {
            directories: Vec::new(),
            listing: 0,
        }),
        changed: Condvar::new(),
        abort: AtomicBool::new(false),
    };
    let mut directories = Vec::new();
    for root in roots {
        if let Some(found) = look(root.clone(), &mut directories) {
            each(found)?;
        }
    }
    if directories.is_empty() {
        return Ok(());
    }
    shared.add(&mut directories);
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, MAX_WORKERS);
    std::thread::scope(|scope| {
        let (found, receiver) = mpsc::sync_channel::<Vec<Found>>(workers * 2);
        for _ in 0..workers {
            let found = found.clone();
            let shared = &shared;
            scope.spawn(move || {
                // A worker that panics must not leave the rest waiting for
                // the directory it was listing.
                struct Listed<'a>(&'a Shared);
                impl Drop for Listed<'_> {
                    fn drop(&mut self) {
                        if std::thread::panicking() {
                            self.0.abort();
                        }
                        self.0.listed();
                    }
                }
                while let Some(directory) = shared.next() {
                    let listed = Listed(shared);
                    if !list(directory, &found, shared, stop) {
                        shared.abort();
                    }
                    drop(listed);
                }
            });
        }
        drop(found);
        // Abandoning the walk (an error, or the caller stopping) must release
        // workers waiting for a directory or for room to hand entries over.
        struct AbortOnExit<'a>(&'a Shared);
        impl Drop for AbortOnExit<'_> {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _abort = AbortOnExit(&shared);
        for chunk in receiver {
            for found in chunk {
                each(found)?;
            }
        }
        Ok(())
    })
}

/// The entry at `path`, queueing it if it is a directory. `None` when it is
/// gone.
fn look(path: PathBuf, directories: &mut Vec<PathBuf>) -> Option<Found> {
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.is_dir() {
                directories.push(path.clone());
            }
            Some(Found::Entry { path, metadata })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => Some(Found::Unreadable { path, error }),
    }
}

/// List one directory, handing its entries over in chunks. A subdirectory is
/// queued only after the chunk holding its own entry is handed over. False
/// when the receiver is gone.
fn list(
    directory: PathBuf,
    found: &mpsc::SyncSender<Vec<Found>>,
    shared: &Shared,
    stop: &AtomicBool,
) -> bool {
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
        Err(error) => {
            return found
                .send(vec![Found::Unreadable {
                    path: directory,
                    error,
                }])
                .is_ok()
        }
    };
    let mut chunk = Vec::with_capacity(CHUNK);
    let mut subdirectories = Vec::new();
    for entry in entries {
        if stop.load(Ordering::Relaxed) || shared.aborted() {
            return false;
        }
        match entry {
            Ok(entry) => {
                if let Some(entry) = look(entry.path(), &mut subdirectories) {
                    chunk.push(entry);
                }
            }
            Err(error) => {
                chunk.push(Found::Unreadable {
                    path: directory.clone(),
                    error,
                });
                break;
            }
        }
        if chunk.len() == CHUNK {
            if found.send(std::mem::take(&mut chunk)).is_err() {
                return false;
            }
            shared.add(&mut subdirectories);
        }
    }
    if !chunk.is_empty() && found.send(chunk).is_err() {
        return false;
    }
    shared.add(&mut subdirectories);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    /// A tree with directories wider than one chunk and nested several deep.
    fn tree() -> (tempfile::TempDir, HashSet<PathBuf>) {
        let root = tempfile::tempdir().unwrap();
        let mut expected = HashSet::from([root.path().to_path_buf()]);
        for a in 0..3 {
            let first = root.path().join(format!("a{a}"));
            std::fs::create_dir(&first).unwrap();
            expected.insert(first.clone());
            for index in 0..(CHUNK + 7) {
                let file = first.join(format!("f{index}"));
                std::fs::write(&file, b"").unwrap();
                expected.insert(file);
            }
            let mut deep = first.clone();
            for depth in 0..4 {
                deep = deep.join(format!("d{depth}"));
                std::fs::create_dir(&deep).unwrap();
                expected.insert(deep.clone());
                let file = deep.join("x");
                std::fs::write(&file, b"").unwrap();
                expected.insert(file);
            }
        }
        (root, expected)
    }

    #[test]
    fn every_entry_is_found_once_and_after_its_directory() {
        let (root, expected) = tree();
        let stop = AtomicBool::new(false);
        let mut seen = HashSet::new();
        walk::<()>(&[root.path().to_path_buf()], &stop, |found| {
            let Found::Entry { path, .. } = found else {
                panic!("unreadable entry")
            };
            if path != root.path() {
                assert!(
                    seen.contains(path.parent().unwrap()),
                    "{} came before its directory",
                    path.display()
                );
            }
            assert!(seen.insert(path), "found twice");
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, expected);
    }

    #[test]
    fn an_abandoned_walk_returns_without_waiting_for_the_rest() {
        let (root, _) = tree();
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let mut count = 0;
        let result = walk(&[root.path().to_path_buf()], &stop, |_| {
            count += 1;
            if count == 10 {
                Err("enough")
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err("enough"));
        assert_eq!(count, 10);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_stopped_walk_ends() {
        let (root, _) = tree();
        let stop = AtomicBool::new(true);
        // The caller sees the stop itself; the workers must still finish.
        walk::<()>(&[root.path().to_path_buf()], &stop, |_| Ok(())).unwrap();
    }

    #[test]
    fn a_file_or_missing_root_needs_no_workers() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let stop = AtomicBool::new(false);
        let mut seen = Vec::new();
        walk::<()>(
            &[file.clone(), root.path().join("missing")],
            &stop,
            |found| {
                if let Found::Entry { path, .. } = found {
                    seen.push(path);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, vec![file]);
    }
}

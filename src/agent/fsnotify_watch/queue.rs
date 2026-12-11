//! Bounded, nonblocking dirty paths; overflow requests state reconciliation.
//! Names reported removed are also kept apart, on disk, through overflow: a
//! full pass can only report the removal of a name it once recorded.
use super::reconcile::{decode_path, encode_path};
use notify::Event;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
const CAPACITY: usize = 256;
#[derive(Default)]
struct Pending {
    paths: BTreeSet<PathBuf>,
    all: bool,
    removed: Removed,
}

/// Names the host reported removed or renamed away, not yet checked. Opened
/// on the first; SQLite keeps a bounded cache and spills the rest to a
/// private temporary file.
#[derive(Default)]
struct Removed {
    db: Option<rusqlite::Connection>,
    failed: bool,
}

impl Removed {
    fn record(&mut self, paths: &[PathBuf]) {
        if self.failed {
            return;
        }
        let result = (|| {
            if self.db.is_none() {
                let db = rusqlite::Connection::open("")?;
                db.execute_batch(
                    "PRAGMA temp_store=FILE; PRAGMA cache_size=-512; PRAGMA mmap_size=0;
                     PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
                     CREATE TABLE names(path BLOB PRIMARY KEY) WITHOUT ROWID;",
                )?;
                self.db = Some(db);
            }
            let db = self.db.as_ref().expect("opened above");
            let mut insert = db.prepare_cached("INSERT OR IGNORE INTO names(path) VALUES(?1)")?;
            for path in paths {
                insert.execute([encode_path(path)])?;
            }
            Ok::<_, rusqlite::Error>(())
        })();
        if let Err(error) = result {
            tracing::warn!(%error, "cannot keep removed names; a removal may not reach the guest");
            self.failed = true;
        }
    }

    fn take(&mut self, limit: usize) -> Vec<PathBuf> {
        let Some(db) = &self.db else {
            return Vec::new();
        };
        let result = (|| {
            let names: Vec<Vec<u8>> = db
                .prepare_cached("SELECT path FROM names ORDER BY path LIMIT ?1")?
                .query_map([limit as i64], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            if let Some(last) = names.last() {
                db.execute("DELETE FROM names WHERE path <= ?1", [last])?;
            }
            Ok::<_, rusqlite::Error>(names)
        })();
        match result {
            Ok(names) => names.into_iter().map(decode_path).collect(),
            Err(error) => {
                tracing::warn!(%error, "cannot read removed names; a removal may not reach the guest");
                self.failed = true;
                Vec::new()
            }
        }
    }
}

/// Whether an event can mean a name is gone: a removal, or a rename (the
/// old name is gone, and the backend may not say which side this is).
fn may_remove(kind: &notify::EventKind) -> bool {
    use notify::event::ModifyKind;
    matches!(
        kind,
        notify::EventKind::Remove(_) | notify::EventKind::Modify(ModifyKind::Name(_))
    )
}
pub(super) struct EventQueue {
    pending: Mutex<Pending>,
    changed: Condvar,
    stop: Arc<AtomicBool>,
    /// Full passes handed out, for tests that a watch needs none.
    #[cfg(test)]
    pub full_passes: std::sync::atomic::AtomicUsize,
}
#[derive(Debug)]
pub(super) enum Work {
    Paths(Vec<PathBuf>),
    All,
}
impl EventQueue {
    pub fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            pending: Mutex::new(Pending::default()),
            changed: Condvar::new(),
            stop,
            #[cfg(test)]
            full_passes: Default::default(),
        }
    }
    pub fn push(&self, event: notify::Result<Event>) {
        if self.stop.load(Ordering::SeqCst) {
            return;
        }
        let mut pending = self.pending.lock();
        if let Ok(event) = &event {
            if may_remove(&event.kind) {
                pending.removed.record(&event.paths);
            }
        }
        if pending.all {
            return;
        }
        match event {
            Ok(event) if !event.need_rescan() => {
                if matches!(event.kind, notify::EventKind::Access(_)) {
                    return;
                }
                for path in event.paths {
                    if pending.paths.iter().any(|p| path.starts_with(p)) {
                        continue;
                    }
                    pending.paths.retain(|p| !p.starts_with(&path));
                    if pending.paths.len() == CAPACITY {
                        pending.paths.clear();
                        pending.all = true;
                        break;
                    }
                    pending.paths.insert(path);
                }
            }
            _ => {
                pending.paths.clear();
                pending.all = true;
            }
        }
        self.changed.notify_one();
    }
    /// Up to `limit` names reported removed since the last call, oldest
    /// first in path order. Each is handed out once; [`Self::put_back`]
    /// returns those a failed delivery did not report.
    pub fn take_removed(&self, limit: usize) -> Vec<PathBuf> {
        self.pending.lock().removed.take(limit)
    }

    pub fn put_back(&self, paths: &[PathBuf]) {
        self.pending.lock().removed.record(paths);
    }

    pub fn retry_all(&self) {
        let mut pending = self.pending.lock();
        pending.paths.clear();
        pending.all = true;
        self.changed.notify_one();
    }
    pub fn stop_flag(&self) -> &Arc<AtomicBool> {
        &self.stop
    }
    pub fn shutdown(&self) {
        // Share the consumer's lock so stopping between its predicate check
        // and wait cannot lose the notification and strand teardown.
        let _pending = self.pending.lock();
        self.stop.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }
    pub fn wait(&self) -> Option<Work> {
        self.take_until(None)
    }
    #[cfg(test)]
    pub fn take(&self, timeout: Duration) -> Option<Work> {
        self.take_until(Some(Instant::now() + timeout))
    }
    fn take_until(&self, deadline: Option<Instant>) -> Option<Work> {
        let mut pending = self.pending.lock();
        let mut burst_deadline = None;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return None;
            }
            if pending.all {
                pending.all = false;
                #[cfg(test)]
                self.full_passes.fetch_add(1, Ordering::SeqCst);
                return Some(Work::All);
            }
            if !pending.paths.is_empty() {
                let burst = *burst_deadline.get_or_insert_with(|| {
                    let burst = Instant::now() + Duration::from_millis(25);
                    deadline.map_or(burst, |deadline| burst.min(deadline))
                });
                if let Some(remaining) = burst.checked_duration_since(Instant::now()) {
                    self.changed.wait_for(&mut pending, remaining);
                    continue;
                }
                return Some(Work::Paths(
                    std::mem::take(&mut pending.paths).into_iter().collect(),
                ));
            }
            if let Some(deadline) = deadline {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                self.changed.wait_for(&mut pending, remaining);
            } else {
                self.changed.wait(&mut pending);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn write(p: impl Into<PathBuf>) -> notify::Result<Event> {
        Ok(Event::new(notify::EventKind::Any).add_path(p.into()))
    }
    #[test]
    fn idle_consumer_wakes_for_changes_and_shutdown() {
        let queue = Arc::new(EventQueue::new(Arc::new(AtomicBool::new(false))));
        let consumer = queue.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            tx.send(consumer.wait()).unwrap();
            tx.send(consumer.wait()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(250)).is_err());
        queue.push(write("/source/changed"));
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Some(Work::Paths(paths)) if paths == [PathBuf::from("/source/changed")]
        ));
        queue.shutdown();
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap().is_none());
        worker.join().unwrap();
    }

    #[test]
    fn shutdown_racing_with_wait_never_strands_the_consumer() {
        for _ in 0..64 {
            let queue = Arc::new(EventQueue::new(Arc::new(AtomicBool::new(false))));
            let consumer = queue.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || tx.send(consumer.wait()).unwrap());
            queue.shutdown();
            assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap().is_none());
            worker.join().unwrap();
        }
    }
    #[test]
    fn a_disconnected_consumer_never_blocks_the_native_callback() {
        let q = Arc::new(EventQueue::new(Arc::new(AtomicBool::new(false))));
        let producer = q.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            for i in 0..100000 {
                producer.push(write(format!("/source/file-{i}")));
            }
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("callback waited for guest delivery");
        worker.join().unwrap();
        assert!(q.pending.lock().paths.len() <= CAPACITY);
        assert!(matches!(q.take(Duration::ZERO), Some(Work::All)));
        assert!(q.take(Duration::ZERO).is_none());
    }
    #[test]
    fn changes_during_recovery_and_failed_delivery_remain_pending() {
        let q = EventQueue::new(Arc::new(AtomicBool::new(false)));
        q.retry_all();
        assert!(matches!(q.take(Duration::ZERO), Some(Work::All)));
        q.push(write("/source/after-scan-start"));
        assert!(
            matches!(q.take(Duration::ZERO),Some(Work::Paths(p)) if p==[PathBuf::from("/source/after-scan-start")])
        );
        q.retry_all();
        q.push(write("/source/while-disconnected"));
        assert!(matches!(q.take(Duration::ZERO), Some(Work::All)));
    }
    #[test]
    fn removed_names_outlast_overflow_and_a_full_retry() {
        use notify::event::{ModifyKind, RemoveKind, RenameMode};
        let q = EventQueue::new(Arc::new(AtomicBool::new(false)));
        q.push(Ok(Event::new(notify::EventKind::Remove(RemoveKind::File))
            .add_path("/source/removed".into())));
        for i in 0..(CAPACITY + 10) {
            q.push(write(format!("/source/file-{i}")));
        }
        q.retry_all();
        q.push(Ok(Event::new(notify::EventKind::Modify(ModifyKind::Name(
            RenameMode::From,
        )))
        .add_path("/source/renamed-away".into())));
        assert!(matches!(q.take(Duration::ZERO), Some(Work::All)));
        let first = q.take_removed(1);
        assert_eq!(first, [PathBuf::from("/source/removed")]);
        q.put_back(&first);
        assert_eq!(
            q.take_removed(10),
            [
                PathBuf::from("/source/removed"),
                PathBuf::from("/source/renamed-away")
            ]
        );
        assert!(q.take_removed(10).is_empty());
    }
    #[test]
    fn native_overflow_is_not_mistaken_for_an_empty_event() {
        let q = EventQueue::new(Arc::new(AtomicBool::new(false)));
        q.push(Ok(
            Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan)
        ));
        assert!(matches!(q.take(Duration::ZERO), Some(Work::All)));
    }
    #[test]
    fn parents_coalesce_descendants_but_not_similarly_named_siblings() {
        let q = EventQueue::new(Arc::new(AtomicBool::new(false)));
        q.push(write("/source/a/child"));
        q.push(write("/source/a-sibling"));
        q.push(write("/source/a"));
        assert!(
            matches!(q.take(Duration::ZERO),Some(Work::Paths(p)) if p==[PathBuf::from("/source/a"),PathBuf::from("/source/a-sibling")])
        );
    }
}

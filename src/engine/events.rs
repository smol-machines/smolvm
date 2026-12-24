//! `docker events`: what happened to containers, images, volumes and networks.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Weak};

#[cfg(not(target_os = "macos"))]
use notify::Watcher;
use tokio::sync::watch;

use serde::{Deserialize, Serialize};

use super::filters::Filters;

/// Events kept for clients that ask for `since` in the past.
const HISTORY: usize = 2048;
/// Bytes of event files kept. A container's events carry its labels, and the
/// image chooses their size, so a count alone does not bound the directory.
const HISTORY_BYTES: u64 = 64 * 1024 * 1024;
/// A writer trims the shared directory on its first event and then once per
/// this many events or bytes, whichever comes first, so the history stays
/// bounded when no client reads `/events`.
const PRUNE_INTERVAL: usize = 64;
const PRUNE_BYTES: u64 = HISTORY_BYTES / 16;

#[cfg(target_os = "macos")]
mod macos;

/// One event, in the shape the Docker API streams.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Event {
    #[serde(skip)]
    pub cursor: String,
    #[serde(rename = "Type")]
    pub kind: String,
    #[serde(rename = "Action")]
    pub action: String,
    #[serde(rename = "Actor")]
    pub actor: Actor,
    pub scope: String,
    pub time: i64,
    #[serde(rename = "timeNano")]
    pub time_nano: i64,
    // The pre-1.22 fields, still read by some clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// The object an event is about.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Actor {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Attributes")]
    pub attributes: BTreeMap<String, String>,
}

/// A bounded history shared by the adapter and workload supervisors.
pub(crate) struct Events {
    root: Option<std::path::PathBuf>,
    history: parking_lot::Mutex<VecDeque<Event>>,
    /// Events this writer has persisted, and their bytes since it last
    /// pruned `root`; they pace its pruning.
    persisted: std::sync::atomic::AtomicUsize,
    unpruned: std::sync::atomic::AtomicU64,
    changed: watch::Sender<()>,
    watcher: parking_lot::Mutex<Weak<DirectoryWatch>>,
    #[cfg(test)]
    history_reads: std::sync::atomic::AtomicUsize,
}

/// All HTTP subscribers share one OS watcher, released with the last stream.
/// Supervisors only emit events and never allocate a watcher of their own.
struct DirectoryWatch {
    #[cfg(target_os = "macos")]
    task: tokio::task::AbortHandle,
    #[cfg(not(target_os = "macos"))]
    _watcher: parking_lot::Mutex<notify::RecommendedWatcher>,
    error: Arc<parking_lot::Mutex<Option<String>>>,
}

#[cfg(target_os = "macos")]
impl Drop for DirectoryWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) struct Subscription {
    changed: watch::Receiver<()>,
    directory: Option<Arc<DirectoryWatch>>,
}

impl Subscription {
    fn check(&self) -> std::io::Result<()> {
        if let Some(directory) = &self.directory {
            if let Some(error) = directory.error.lock().as_ref() {
                return Err(std::io::Error::other(error.clone()));
            }
        }
        Ok(())
    }

    pub(crate) async fn changed(&mut self) -> std::io::Result<()> {
        self.check()?;
        self.changed
            .changed()
            .await
            .map_err(std::io::Error::other)?;
        self.check()
    }
}

impl Events {
    pub(crate) fn persistent(root: &std::path::Path) -> crate::Result<Self> {
        let dir = root.join("events");
        std::fs::create_dir_all(&dir)?;
        let mut events = Self::new();
        events.root = Some(dir);
        Ok(events)
    }

    pub(crate) fn new() -> Self {
        let (changed, _) = watch::channel(());
        Self {
            root: None,
            history: parking_lot::Mutex::new(VecDeque::with_capacity(HISTORY)),
            persisted: std::sync::atomic::AtomicUsize::new(0),
            unpruned: std::sync::atomic::AtomicU64::new(0),
            changed,
            watcher: parking_lot::Mutex::new(Weak::new()),
            #[cfg(test)]
            history_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Subscribe before reading history to close the registration/snapshot gap.
    /// Filesystem notifications also observe independent workload supervisors.
    pub(crate) fn subscribe(&self) -> std::io::Result<Subscription> {
        let changed = self.changed.subscribe();
        let directory = if let Some(root) = &self.root {
            let mut shared = self.watcher.lock();
            let directory = match shared.upgrade() {
                Some(directory) => directory,
                None => {
                    #[cfg(target_os = "macos")]
                    let directory = Arc::new(macos::watch(root, self.changed.clone())?);
                    #[cfg(not(target_os = "macos"))]
                    let directory = {
                        let error = Arc::new(parking_lot::Mutex::new(None));
                        let failure = error.clone();
                        let signal = self.changed.clone();
                        let watched = root.canonicalize()?;
                        let watch_path = watched.clone();
                        let mut watcher = notify::recommended_watcher(
                            move |event: notify::Result<notify::Event>| {
                                match event {
                                    Ok(event) => {
                                        if matches!(event.kind, notify::EventKind::Access(_)) {
                                            return;
                                        }
                                        if !watched.is_dir()
                                            || (event.paths.contains(&watched)
                                                && matches!(
                                                    event.kind,
                                                    notify::EventKind::Remove(_)
                                                        | notify::EventKind::Modify(
                                                            notify::event::ModifyKind::Name(_)
                                                        )
                                                ))
                                        {
                                            *failure.lock() = Some(
                                                "The engine event directory was removed or moved"
                                                    .into(),
                                            );
                                        }
                                    }
                                    Err(error) => *failure.lock() = Some(error.to_string()),
                                }
                                signal.send_replace(());
                            },
                        )
                        .map_err(std::io::Error::other)?;
                        watcher
                            .watch(&watch_path, notify::RecursiveMode::NonRecursive)
                            .map_err(std::io::Error::other)?;
                        Arc::new(DirectoryWatch {
                            _watcher: parking_lot::Mutex::new(watcher),
                            error,
                        })
                    };
                    *shared = Arc::downgrade(&directory);
                    directory
                }
            };
            Some(directory)
        } else {
            None
        };
        let subscription = Subscription { changed, directory };
        subscription.check()?;
        Ok(subscription)
    }

    /// Persist an event for current subscribers and reconnecting clients.
    pub(crate) fn emit(
        &self,
        kind: &'static str,
        action: impl Into<String>,
        id: &str,
        attributes: BTreeMap<String, String>,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let action = action.into();
        let container = kind == "container";
        let event = Event {
            cursor: super::util::new_id(),
            kind: kind.into(),
            status: container.then(|| action.clone()),
            id: container.then(|| id.to_string()),
            from: container
                .then(|| attributes.get("image").cloned())
                .flatten(),
            action,
            actor: Actor {
                id: id.to_string(),
                attributes,
            },
            scope: "local".into(),
            time: now.as_secs() as i64,
            time_nano: now.as_nanos() as i64,
        };
        if let Some(root) = &self.root {
            let name = format!("{}-{}.json", event.time_nano, event.cursor);
            let path = root.join(name);
            let temp = path.with_extension("tmp");
            let mut written = 0;
            if let Ok(bytes) = serde_json::to_vec(&event) {
                written = bytes.len() as u64;
                if std::fs::write(&temp, bytes).is_ok() {
                    let _ = std::fs::rename(temp, path);
                }
            }
            // A workload can publish events with no `/events` reader, and a
            // supervisor never has one: the writer must bound the directory.
            use std::sync::atomic::Ordering::Relaxed;
            let persisted = self.persisted.fetch_add(1, Relaxed);
            let unpruned = self.unpruned.fetch_add(written, Relaxed) + written;
            if persisted.is_multiple_of(PRUNE_INTERVAL) || unpruned > PRUNE_BYTES {
                self.unpruned.store(0, Relaxed);
                prune(root, Some(HISTORY_BYTES));
            }
        } else {
            // Persisted events are read from their files.
            let mut history = self.history.lock();
            if history.len() == HISTORY {
                history.pop_front();
            }
            history.push_back(event);
        }
        self.changed.send_replace(());
    }

    /// Past events at or after `since_nanos`.
    #[cfg(test)]
    pub(crate) fn since(&self, since_nanos: i64) -> Vec<Event> {
        self.pending(since_nanos, &mut BTreeSet::new())
    }

    /// Deduplicate by durable identity, not a timestamp watermark: directory
    /// iteration is not an atomic snapshot, and another supervisor can publish
    /// an older timestamp after a newer event has already been delivered.
    /// Remember only identities still in the bounded history.
    pub(crate) fn pending(&self, since_nanos: i64, seen: &mut BTreeSet<String>) -> Vec<Event> {
        if let Some(root) = &self.root {
            #[cfg(test)]
            self.history_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // By count only: this runs on every notification, and the
            // writers keep the bytes.
            let paths = prune(root, None);
            let mut pending = Vec::new();
            for path in &paths {
                let Some(cursor) = path.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                if seen.contains(cursor)
                    || (seen.len() == HISTORY
                        && seen.first().is_some_and(|oldest| cursor < oldest.as_str()))
                {
                    continue;
                }
                let Some(timestamp) = cursor
                    .split_once('-')
                    .and_then(|(s, _)| s.parse::<i64>().ok())
                else {
                    continue;
                };
                if timestamp < since_nanos {
                    continue;
                }
                let Ok(bytes) = std::fs::read(path) else {
                    continue;
                };
                let Ok(mut event) = serde_json::from_slice::<Event>(&bytes) else {
                    continue;
                };
                if event.time_nano < since_nanos {
                    continue;
                }
                event.cursor = cursor.to_string();
                seen.insert(event.cursor.clone());
                // Keep the same newest identities as the on-disk history.
                // Do not forget a delivered ID merely because a concurrent
                // directory mutation made it absent from this enumeration.
                while seen.len() > HISTORY {
                    seen.pop_first();
                }
                pending.push(event);
            }
            return pending;
        }
        let history = self.history.lock();
        let retained: HashSet<_> = history.iter().map(|e| e.cursor.as_str()).collect();
        seen.retain(|cursor| retained.contains(cursor.as_str()));
        history
            .iter()
            .filter(|e| e.time_nano >= since_nanos && seen.insert(e.cursor.clone()))
            .cloned()
            .collect()
    }
}

/// Remove all but the newest `HISTORY` event files, and of those the ones
/// older than the newest `budget` bytes, and return the rest, oldest first.
/// Adapter and supervisors may run this concurrently on one directory.
fn prune(root: &std::path::Path, budget: Option<u64>) -> Vec<std::path::PathBuf> {
    let mut paths: Vec<_> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|s| s == "json"))
        .collect();
    paths.sort();
    let mut excess = paths.len().saturating_sub(HISTORY);
    if let Some(budget) = budget {
        // The newest event stays whatever its size.
        let mut bytes = 0u64;
        for index in (excess..paths.len()).rev() {
            bytes = bytes.saturating_add(paths[index].metadata().map_or(0, |m| m.len()));
            if bytes > budget && index + 1 < paths.len() {
                excess = index + 1;
                break;
            }
        }
    }
    for path in paths.drain(..excess) {
        let _ = std::fs::remove_file(path);
    }
    paths
}

#[cfg(test)]
impl Events {
    pub(super) fn history_reads(&self) -> usize {
        self.history_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Whether `event` passes the `docker events` filters.
pub(crate) fn matches(event: &Event, filters: &Filters) -> bool {
    let attrs = &event.actor.attributes;
    let name = attrs.get("name").map(String::as_str).unwrap_or("");
    filters.any("type", |t| t == event.kind)
        && filters.any("event", |e| {
            e == event.action || event.action.split(':').next() == Some(e)
        })
        && filters.any("container", |c| {
            event.kind == "container" && (event.actor.id.starts_with(c) || name == c)
        })
        && filters.any("image", |i| {
            attrs.get("image").is_some_and(|img| img == i)
                || (event.kind == "image" && event.actor.id == i)
        })
        && filters.any("network", |n| {
            event.kind == "network" && (event.actor.id.starts_with(n) || name == n)
        })
        && filters.any("volume", |v| event.kind == "volume" && event.actor.id == v)
        && filters.labels_match("label", attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_by_type_action_and_label() {
        let events = Events::new();
        let mut attrs = BTreeMap::new();
        attrs.insert("name".into(), "web".into());
        attrs.insert("com.docker.compose.project".into(), "demo".into());
        events.emit("container", "health_status: healthy", "abc", attrs);
        let e = &events.since(0)[0];
        let f = Filters::parse(Some(
            r#"{"type":["container"],"event":["health_status"],"label":["com.docker.compose.project=demo"]}"#,
        ))
        .unwrap();
        assert!(matches(e, &f));
        let f = Filters::parse(Some(r#"{"container":["other"]}"#)).unwrap();
        assert!(!matches(e, &f));
    }
}

#[cfg(test)]
mod persistence_tests {
    use super::*;

    async fn receive(subscription: &mut Subscription) {
        tokio::time::timeout(std::time::Duration::from_secs(5), subscription.changed())
            .await
            .expect("event watch did not wake")
            .expect("event watch failed");
    }

    #[tokio::test]
    async fn in_memory_subscribers_receive_events_without_a_timer() {
        let events = Events::new();
        let mut subscription = events.subscribe().unwrap();
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(150),
            subscription.changed()
        )
        .await
        .is_err());
        events.emit("container", "start", "one", BTreeMap::new());
        receive(&mut subscription).await;
        assert_eq!(events.since(0)[0].actor.id, "one");
    }

    #[tokio::test]
    async fn external_atomic_publication_wakes_every_subscriber_and_releases_the_watcher() {
        let root = tempfile::tempdir().unwrap();
        let reader = Events::persistent(root.path()).unwrap();
        let mut first = reader.subscribe().unwrap();
        let mut second = reader.subscribe().unwrap();
        assert!(Arc::ptr_eq(
            first.directory.as_ref().unwrap(),
            second.directory.as_ref().unwrap()
        ));
        assert!(reader.since(0).is_empty());
        let writer = Events::persistent(root.path()).unwrap();
        // The independent writer never has a filesystem watcher or shares a
        // watch channel with the reader. Only its atomic rename can wake it.
        assert!(writer.watcher.lock().upgrade().is_none());
        writer.emit("container", "start", "one", BTreeMap::new());
        drop(writer);
        receive(&mut first).await;
        receive(&mut second).await;
        // A notification can precede the final rename; wait for publication.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while reader.since(0).is_empty() {
                receive(&mut second).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(reader.since(0)[0].actor.id, "one");
        drop(first);
        assert!(reader.watcher.lock().upgrade().is_some());
        drop(second);
        assert!(reader.watcher.lock().upgrade().is_none());
        // Reconnect recovers history even though there was no watcher active.
        let mut reconnected = reader.subscribe().unwrap();
        assert_eq!(reader.since(0)[0].actor.id, "one");
        let writer = Events::persistent(root.path()).unwrap();
        writer.emit("container", "die", "one", BTreeMap::new());
        receive(&mut reconnected).await;
    }

    #[tokio::test]
    async fn history_reads_do_not_cause_an_idle_notification_loop() {
        let root = tempfile::tempdir().unwrap();
        let events = Events::persistent(root.path()).unwrap();
        let mut subscription = events.subscribe().unwrap();
        events.emit("container", "start", "one", BTreeMap::new());
        receive(&mut subscription).await;
        // Drain coalesced OS write notifications, then require a quiet period
        // despite reading every event file on each notification.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                assert_eq!(events.since(0).len(), 1);
                match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    subscription.changed(),
                )
                .await
                {
                    Err(_) => break,
                    Ok(result) => result.unwrap(),
                }
            }
        })
        .await
        .expect("history reads kept waking an idle stream");
    }

    #[tokio::test]
    async fn removed_directory_fails_stream_instead_of_silently_missing_events() {
        let root = tempfile::tempdir().unwrap();
        let events = Events::persistent(root.path()).unwrap();
        let mut subscription = events.subscribe().unwrap();
        std::fs::remove_dir(root.path().join("events")).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if subscription.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .expect("removed directory left an apparently healthy stream");
        assert!(events.subscribe().is_err());
    }

    #[test]
    fn writers_bound_the_history_without_a_reader() {
        let root = tempfile::tempdir().unwrap();
        let files = || {
            std::fs::read_dir(root.path().join("events"))
                .unwrap()
                .count()
        };
        // A supervisor only emits: nothing ever calls `pending` here.
        let writer = Events::persistent(root.path()).unwrap();
        for n in 0..HISTORY + 3 * PRUNE_INTERVAL {
            writer.emit("container", "start", &n.to_string(), BTreeMap::new());
            assert!(files() < HISTORY + PRUNE_INTERVAL);
        }
        // Another process prunes on its first event, however few it emits.
        let other = Events::persistent(root.path()).unwrap();
        other.emit("container", "die", "last", BTreeMap::new());
        assert_eq!(files(), HISTORY);
        let kept = other.since(0);
        assert_eq!(kept.len(), HISTORY);
        assert_eq!(kept[HISTORY - 1].actor.id, "last");
    }

    #[test]
    fn writers_bound_the_bytes_of_history_without_a_reader() {
        let root = tempfile::tempdir().unwrap();
        let writer = Events::persistent(root.path()).unwrap();
        let seed = |name: &str| {
            // Sparse: as large as the whole budget without writing it.
            let path = root.path().join("events").join(name);
            let file = std::fs::File::create(&path).unwrap();
            file.set_len(HISTORY_BYTES).unwrap();
            path
        };
        // Every event of a container carries the labels its image chose.
        let labels = BTreeMap::from([("description".to_string(), "x".repeat(1 << 20))]);
        let old = seed("0-old.json");
        writer.emit("container", "start", "one", labels.clone());
        assert!(!old.exists());
        // Far fewer than PRUNE_INTERVAL events, but more than PRUNE_BYTES.
        let old = seed("1-old.json");
        let burst = (PRUNE_BYTES >> 20) as usize + 1;
        assert!(burst < PRUNE_INTERVAL);
        for _ in 0..burst {
            writer.emit("container", "health_status: healthy", "one", labels.clone());
        }
        assert!(!old.exists());
        assert_eq!(writer.since(0).len(), 1 + burst);
    }

    #[test]
    fn incomplete_directory_snapshots_do_not_forget_delivered_events() {
        let root = tempfile::tempdir().unwrap();
        let events = Events::persistent(root.path()).unwrap();
        events.emit("container", "start", "one", BTreeMap::new());
        events.emit("container", "start", "two", BTreeMap::new());
        let mut seen = BTreeSet::new();
        let delivered = events.pending(0, &mut seen);
        assert_eq!(delivered.len(), 2);
        let path = root.path().join("events").join(&delivered[0].cursor);
        let hidden = root.path().join("hidden");
        std::fs::rename(&path, &hidden).unwrap();
        assert!(events.pending(0, &mut seen).is_empty());
        std::fs::rename(hidden, path).unwrap();
        assert!(events.pending(0, &mut seen).is_empty());
    }

    #[test]
    fn independent_process_views_recover_events_after_the_emitter_goes_away() {
        let root = tempfile::tempdir().unwrap();
        let writer = Events::persistent(root.path()).unwrap();
        writer.emit("container", "start", "one", BTreeMap::new());
        drop(writer);
        let reader = Events::persistent(root.path()).unwrap();
        let events = reader.since(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor.id, "one");
        assert!(!events[0].cursor.is_empty());
        assert!(serde_json::to_value(&events[0])
            .unwrap()
            .get("cursor")
            .is_none());
    }
}

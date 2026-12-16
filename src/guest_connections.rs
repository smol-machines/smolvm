//! A bound on the connections a guest holds open to one host listener.
//!
//! A host service the guest connects out to (over a vsock port libkrun
//! bridges to a Unix socket in the machine's directory) serves each connection
//! on a thread of its own. The guest decides how many it opens, so each such
//! listener admits connections through [`ConnectionSlots`], which caps the
//! number served at once and so the threads a guest can hold.

use crate::platform::uds::UdsStream;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// What to do with a new connection once `limit` are already served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    /// Close the oldest connection and serve the new one. For a service the
    /// guest keeps one live connection to and reopens after a restore: the
    /// newest is the live one, an old one may be from before the restore.
    CloseOldest,
    /// Refuse the new connection. For a service with many legitimate
    /// connections at once, none of which may be cut off.
    Refuse,
}

/// The connections one listener is serving.
pub struct ConnectionSlots {
    name: &'static str,
    limit: usize,
    when_full: WhenFull,
    /// Served connections, oldest first, each with a handle that shuts it.
    open: Mutex<VecDeque<(u64, UdsStream)>>,
    next_id: AtomicU64,
    /// Connections closed or refused at the limit, for the sampled warning.
    turned_away: AtomicU64,
}

/// One admitted connection; dropping it frees its slot.
pub struct Slot {
    slots: Arc<ConnectionSlots>,
    id: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(id, _)| *id != self.id);
    }
}

impl ConnectionSlots {
    /// Slots for at most `limit` connections at once to the service `name`.
    pub fn new(name: &'static str, limit: usize, when_full: WhenFull) -> Arc<Self> {
        Arc::new(Self {
            name,
            limit: limit.max(1),
            when_full,
            open: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(0),
            turned_away: AtomicU64::new(0),
        })
    }

    /// Admit `stream`, or `None` when it is refused (it is shut down then).
    /// The caller serves an admitted stream on its own thread, holding the
    /// [`Slot`] until it is done.
    pub fn admit(self: &Arc<Self>, stream: &UdsStream) -> Option<Slot> {
        let handle = stream.try_clone().ok()?;
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.len() >= self.limit {
            self.turned_away(match self.when_full {
                WhenFull::CloseOldest => "closed the oldest connection",
                WhenFull::Refuse => "refused a connection",
            });
            match self.when_full {
                WhenFull::Refuse => {
                    let _ = handle.shutdown(std::net::Shutdown::Both);
                    return None;
                }
                WhenFull::CloseOldest => {
                    while open.len() >= self.limit {
                        if let Some((_, oldest)) = open.pop_front() {
                            let _ = oldest.shutdown(std::net::Shutdown::Both);
                        }
                    }
                }
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        open.push_back((id, handle));
        Some(Slot {
            slots: Arc::clone(self),
            id,
        })
    }

    /// Connections served right now.
    pub fn len(&self) -> usize {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether no connection is served.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Warn about the 1st, 2nd, 4th, 8th, ... connection turned away: the
    /// guest sets how often this happens, and the warning lands in a host file.
    fn turned_away(&self, what: &str) {
        let count = self.turned_away.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            tracing::warn!(
                count,
                "{}: {what} to stay within {} at once",
                self.name,
                self.limit
            );
        }
    }
}

/// Serve `stream` with `serve` on a thread named `thread_name` when `slots`
/// admits it. The slot is held until `serve` returns.
pub fn serve_bounded(
    slots: &Arc<ConnectionSlots>,
    stream: UdsStream,
    thread_name: &str,
    serve: impl FnOnce(UdsStream) + Send + 'static,
) {
    let Some(slot) = slots.admit(&stream) else {
        return;
    };
    let spawned = std::thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || {
            let _slot = slot;
            serve(stream);
        });
    if let Err(e) = spawned {
        // The closure (and with it the slot) was dropped with the error.
        tracing::warn!(error = %e, "{}: could not serve a connection", slots.name);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::{Duration, Instant};

    fn wait_until(what: &str, check: impl Fn() -> bool) {
        let started = Instant::now();
        while !check() {
            assert!(started.elapsed() < Duration::from_secs(5), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Serve until the peer closes or the slot's handle shuts the stream.
    fn drain(mut stream: UdsStream) {
        let mut buffer = [0u8; 64];
        while matches!(stream.read(&mut buffer), Ok(n) if n > 0) {}
    }

    #[test]
    fn closing_the_oldest_keeps_at_most_the_limit_served() {
        let slots = ConnectionSlots::new("test", 4, WhenFull::CloseOldest);
        let mut peers = Vec::new();
        for _ in 0..100 {
            let (ours, theirs) = UdsStream::pair().unwrap();
            // Before the stream can be shut: macOS refuses a socket option
            // on a shut-down socket with EINVAL.
            theirs
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            serve_bounded(&slots, ours, "test-conn", drain);
            peers.push(theirs);
            assert!(slots.len() <= 4);
        }
        assert_eq!(slots.len(), 4);
        // The evicted connections were shut: their peers read EOF.
        let mut buffer = [0u8; 1];
        assert_eq!(peers[0].read(&mut buffer).unwrap(), 0);
        drop(peers);
        wait_until("every slot freed", || slots.is_empty());
    }

    #[test]
    fn refusing_keeps_the_served_connections_open() {
        let slots = ConnectionSlots::new("test", 2, WhenFull::Refuse);
        let mut kept = Vec::new();
        for _ in 0..2 {
            let (ours, theirs) = UdsStream::pair().unwrap();
            serve_bounded(&slots, ours, "test-conn", drain);
            kept.push(theirs);
        }
        let (ours, mut refused) = UdsStream::pair().unwrap();
        // Before the refusal shuts it: macOS refuses a socket option on a
        // shut-down socket with EINVAL.
        refused
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        serve_bounded(&slots, ours, "test-conn", drain);
        let mut buffer = [0u8; 1];
        assert_eq!(refused.read(&mut buffer).unwrap(), 0, "refused at once");
        assert_eq!(slots.len(), 2);
        // A served connection is still open.
        kept[0]
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(kept[0].read(&mut buffer).is_err(), "still open, no EOF");
        // Closing one frees a slot for the next.
        drop(kept.remove(0));
        wait_until("a slot freed", || slots.len() == 1);
        let (ours, _theirs) = UdsStream::pair().unwrap();
        serve_bounded(&slots, ours, "test-conn", drain);
        assert_eq!(slots.len(), 2);
    }
}

//! Upstream DNS exchanges for guest queries: cache, coalescing and resends.
//!
//! [`Forwarder`] is the single place a machine's DNS queries leave the host,
//! on either network backend. The virtio-net gateway's relay thread hands it
//! the queries the egress policy allowed (`dns_relay`); for TSI machines the
//! hypervisor routes every guest UDP query on port 53 to a loopback endpoint
//! served by [`serve_loopback`]. In both cases the policy decision is made
//! before a query gets here.
//!
//! For each query it:
//!   * answers from the [`DnsCache`] when a fresh answer is held,
//!   * otherwise joins an exchange already in flight for the same question, so
//!     a burst of one name costs one upstream query,
//!   * otherwise sends the query to the first upstream, and at each of
//!     [`RESEND_AFTER`] to the next one in turn, until an answer arrives or
//!     [`UPSTREAM_TIMEOUT`] passes. A datagram lost on the way would otherwise
//!     cost the guest its own retry timer, 5 s for glibc and Go. (Timing the
//!     resends from each upstream's measured round trip was tried and lost:
//!     a resolver slow under a burst, such as Tailscale's, answered later
//!     without the early copies, not sooner.)
//!
//! Upstreams are the host's resolvers, in the order its resolver config lists
//! them, as glibc tries `resolv.conf` entries. Unlike glibc, a resolver that
//! stays silent while another answers is moved to the back of the order for
//! [`SLOW_UPSTREAM_PENALTY`], so one dead resolver costs the first lookup
//! 250 ms and later lookups nothing. A SERVFAIL or REFUSED answer is held back
//! while an upstream that has not been asked yet can be tried.
//!
//! A query goes upstream under a transaction id drawn here, never the guest's.
//! The id and the socket's port are all that tell the resolver's answer from
//! one sent in its name, and the allow list learns addresses from that answer;
//! the guest knows the id it chose, and so does anyone it tells. Each waiter
//! gets the answer under its own id. A query the cache cannot read shares no
//! exchange, so every copy in flight is one more port a forged answer can
//! land on: only [`MAX_INFLIGHT_UNSHARED`] are, the rest go unanswered.
//!
//! The forwarder owns no thread: its caller polls [`Forwarder::sockets`] and
//! calls [`Forwarder::service`].

use crate::dns_cache::{CacheKey, DnsCache, Query};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// How long an upstream exchange may take, resends included. Shorter than the
/// 5 s a guest resolver waits before its own retry.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(3500);
/// When an unanswered query is sent again, to the next upstream, counted from
/// the first send.
pub const RESEND_AFTER: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_millis(750),
    Duration::from_millis(1500),
    Duration::from_millis(2500),
];
/// How long an upstream that stayed silent while another answered goes to the
/// back of the order.
pub const SLOW_UPSTREAM_PENALTY: Duration = Duration::from_secs(30);
/// Upstream exchanges in flight at once, at most.
pub const MAX_INFLIGHT: usize = 256;
/// Queries waiting on those exchanges, past which a query for a question
/// already in flight is turned away instead of joining it. Each waiter costs
/// a copy of the answer, up to [`DNS_MAX_MSG`], when its exchange ends, and
/// the loopback listener takes whatever its peers send; the virtio-net
/// gateway holds far fewer queries than this at once.
pub const MAX_WAITING: usize = 4096;
/// How many of them may be for queries the cache cannot read. Those are not
/// coalesced and their answers are known by id alone, so each one is a port
/// open to a forged answer; no resolver sends them in bursts.
pub const MAX_INFLIGHT_UNSHARED: usize = 8;
/// Largest DNS message accepted back.
pub const DNS_MAX_MSG: usize = 4096;
/// Receive buffer for the loopback listener.
const LISTENER_RECV_BUFFER: usize = 4 << 20;
/// Datagrams taken from the loopback listener before their senders are
/// checked: as many as there are exchanges for them to start.
const LISTENER_BATCH: usize = MAX_INFLIGHT;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

/// One upstream exchange: its sockets and every query waiting on it.
struct Exchange<W> {
    /// One unconnected socket per address family in use, created on demand.
    sockets: Vec<UdpSocket>,
    /// The bytes sent upstream, resent on retry: the first waiter's query
    /// under an id of this exchange's own.
    query: Vec<u8>,
    /// The id the first waiter sent, put back on its answer.
    guest_id: [u8; 2],
    /// The question sent upstream, when the query is cacheable.
    parsed: Option<Query>,
    /// The first waiter is the one whose query was sent; the rest asked the
    /// same question while it was in flight.
    waiters: Vec<(W, Option<Query>)>,
    /// Upstreams in the order to try them.
    order: Vec<SocketAddr>,
    /// Upstreams sent to so far, in order.
    sent_to: Vec<SocketAddr>,
    /// When the query goes to the next upstream, if it has sends left.
    resend_due: Option<Instant>,
    /// A SERVFAIL or REFUSED answer, delivered only if nothing better comes.
    fallback: Option<Vec<u8>>,
    started: Instant,
}

impl<W> Exchange<W> {
    fn next_resend(&self) -> Option<Instant> {
        self.resend_due
    }

    /// The upstream the next send goes to.
    fn next_target(&self) -> SocketAddr {
        self.order[self.sent_to.len() % self.order.len()]
    }

    fn deadline(&self) -> Instant {
        self.started + UPSTREAM_TIMEOUT
    }

    /// Send the query to the next upstream in turn.
    fn send_next(&mut self) -> std::io::Result<()> {
        let target = self.next_target();
        self.sent_to.push(target);
        self.resend_due = RESEND_AFTER
            .get(self.sent_to.len() - 1)
            .map(|after| self.started + *after);
        let socket = match self.sockets.iter().position(|s| {
            s.local_addr()
                .is_ok_and(|a| a.is_ipv4() == target.is_ipv4())
        }) {
            Some(index) => &self.sockets[index],
            None => {
                self.sockets.push(bind_for(target)?);
                self.sockets.last().expect("just pushed")
            }
        };
        socket.send_to(&self.query, target).map(|_| ())
    }

    /// Whether some upstream has not been asked yet.
    fn untried_left(&self) -> bool {
        self.order.iter().any(|u| !self.sent_to.contains(u))
    }

    /// Whether `bytes` from `from` answers this exchange's query.
    fn accepts(&self, from: SocketAddr, bytes: &[u8]) -> bool {
        self.order.contains(&from)
            && match &self.parsed {
                Some(parsed) => parsed.answered_by(bytes),
                None => bytes.len() >= 2 && bytes[..2] == self.query[..2],
            }
    }
}

/// An unconnected non-blocking socket for upstreams of `target`'s family.
fn bind_for(target: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind: SocketAddr = if target.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn rcode(bytes: &[u8]) -> u8 {
    bytes.get(3).map_or(0, |b| b & 0x0f)
}

/// An answer for one waiter; `None` means no upstream answered.
pub type Answer<W> = (W, Option<Vec<u8>>);

/// Cache plus in-flight exchanges. Not thread-safe; owned by one thread.
pub struct Forwarder<W> {
    cache: DnsCache,
    exchanges: HashMap<u64, Exchange<W>>,
    by_key: HashMap<CacheKey, u64>,
    /// Waiters held by `exchanges`, in all.
    waiting: usize,
    next_slot: u64,
    recv_buf: Vec<u8>,
    /// Upstreams moved to the back of the order, until when.
    penalized: HashMap<SocketAddr, Instant>,
}

impl<W> Default for Forwarder<W> {
    fn default() -> Self {
        Self {
            cache: DnsCache::new(),
            exchanges: HashMap::new(),
            by_key: HashMap::new(),
            waiting: 0,
            next_slot: 0,
            recv_buf: vec![0u8; DNS_MAX_MSG],
            penalized: HashMap::new(),
        }
    }
}

impl<W> Forwarder<W> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take `query` for `waiter`, to be answered by `upstreams` (in order).
    /// Returns the answer at once when it can (a cache hit, a failure to send,
    /// or too much in flight already); otherwise the answer comes out of a
    /// later [`Self::service`].
    pub fn submit(
        &mut self,
        waiter: W,
        mut query: Vec<u8>,
        upstreams: &[SocketAddr],
        now: Instant,
    ) -> Option<Answer<W>> {
        if upstreams.is_empty() {
            return Some((waiter, None));
        }
        // The answer may go to other guests too, now or from the cache.
        crate::dns_cache::strip_cookie(&mut query);
        let parsed = Query::parse(&query, upstreams);
        if let Some(parsed) = &parsed {
            if let Some(answer) = self.cache.get(parsed, now) {
                return Some((waiter, Some(answer)));
            }
            if let Some(exchange) = self
                .by_key
                .get(&parsed.key)
                .and_then(|slot| self.exchanges.get_mut(slot))
            {
                if self.waiting >= MAX_WAITING {
                    return Some((waiter, None));
                }
                exchange.waiters.push((waiter, Some(parsed.clone())));
                self.waiting += 1;
                return None;
            }
        }
        if self.exchanges.len() >= MAX_INFLIGHT || query.len() < 2 {
            return Some((waiter, None));
        }
        // A query the cache cannot read joins no exchange, so copies of one
        // would each wait on a port of their own for the same answer.
        if parsed.is_none() && self.unshared() >= MAX_INFLIGHT_UNSHARED {
            return Some((waiter, None));
        }
        // The guest chose its id and can tell anyone, so an answer carrying
        // it proves nothing about who sent it. Ask under an id known only
        // here; without one to draw, do not ask.
        let guest_id = [query[0], query[1]];
        if getrandom::fill(&mut query[..2]).is_err() {
            return Some((waiter, None));
        }
        let mut exchange = Exchange {
            sockets: Vec::new(),
            // The same question under the id sent, to match the answer to.
            parsed: Query::parse(&query, upstreams),
            query,
            guest_id,
            waiters: vec![(waiter, parsed)],
            order: self.order(upstreams, now),
            sent_to: Vec::new(),
            resend_due: None,
            fallback: None,
            started: now,
        };
        // A send that fails at once (no route to this upstream) moves on to
        // the next; only when every one fails is the guest told nothing.
        while exchange.send_next().is_err() {
            if !exchange.untried_left() {
                let (waiter, _) = exchange.waiters.pop().expect("one waiter");
                return Some((waiter, None));
            }
        }
        let slot = self.next_slot;
        self.next_slot = self.next_slot.wrapping_add(1);
        if let Some(parsed) = &exchange.parsed {
            self.by_key.insert(parsed.key.clone(), slot);
        }
        self.waiting += exchange.waiters.len();
        self.exchanges.insert(slot, exchange);
        None
    }

    /// Exchanges in flight for queries the cache cannot read.
    fn unshared(&self) -> usize {
        self.exchanges
            .values()
            .filter(|e| e.parsed.is_none())
            .count()
    }

    /// `upstreams` in the order to try them now: the configured order, with
    /// the ones recently found silent moved to the back.
    fn order(&mut self, upstreams: &[SocketAddr], now: Instant) -> Vec<SocketAddr> {
        self.penalized.retain(|_, until| *until > now);
        let (mut good, slow): (Vec<_>, Vec<_>) = upstreams
            .iter()
            .copied()
            .partition(|u| !self.penalized.contains_key(u));
        good.extend(slow);
        good
    }

    /// The upstream sockets to poll for readability, each with its slot.
    pub fn sockets(&self) -> impl Iterator<Item = (u64, &UdpSocket)> {
        self.exchanges
            .iter()
            .flat_map(|(slot, e)| e.sockets.iter().map(move |s| (*slot, s)))
    }

    /// When [`Self::service`] next has a resend or a deadline to act on.
    pub fn next_due(&self) -> Option<Instant> {
        self.exchanges
            .values()
            .map(|e| e.next_resend().unwrap_or(e.deadline()).min(e.deadline()))
            .min()
    }

    /// Collect answers from the sockets of `ready` slots, resend what is
    /// overdue and give up on what has run out of time. Returns the answers.
    pub fn service(&mut self, ready: &[u64], now: Instant) -> Vec<Answer<W>> {
        let mut out = Vec::new();
        for slot in ready {
            let Some(exchange) = self.exchanges.get_mut(slot) else {
                continue;
            };
            // A resent query can draw more than one reply; the first good one
            // wins. A failure answer waits while an untried upstream remains.
            let mut answer = None;
            'sockets: for index in 0..exchange.sockets.len() {
                while let Ok((len, from)) = exchange.sockets[index].recv_from(&mut self.recv_buf) {
                    let bytes = &self.recv_buf[..len];
                    if !exchange.accepts(from, bytes) {
                        continue;
                    }
                    let failed = matches!(rcode(bytes), RCODE_SERVFAIL | RCODE_REFUSED);
                    if failed && exchange.untried_left() {
                        exchange.fallback = Some(bytes.to_vec());
                        let _ = exchange.send_next();
                        continue;
                    }
                    answer = Some((from, bytes.to_vec()));
                    break 'sockets;
                }
            }
            if let Some((from, bytes)) = answer {
                let exchange = self.finish(*slot);
                self.note_answer(&exchange, from, now);
                if let Some(parsed) = &exchange.parsed {
                    self.cache.insert(parsed, &bytes, now);
                }
                answer_all(exchange, Some(&bytes), &mut out);
            }
        }
        let slots: Vec<u64> = self.exchanges.keys().copied().collect();
        for slot in slots {
            let expired = self.exchanges[&slot].deadline() <= now;
            if expired {
                let exchange = self.finish(slot);
                tracing::debug!(
                    sends = exchange.sent_to.len(),
                    waiting = exchange.waiters.len(),
                    "DNS upstreams gave no answer"
                );
                let fallback = exchange.fallback.clone();
                answer_all(exchange, fallback.as_deref(), &mut out);
            } else {
                let exchange = self.exchanges.get_mut(&slot).expect("present");
                if exchange.next_resend().is_some_and(|due| due <= now) {
                    let _ = exchange.send_next();
                }
            }
        }
        out
    }

    /// `from` answered: it is healthy, and any upstream asked before it that
    /// stayed silent goes to the back of the order for a while.
    fn note_answer(&mut self, exchange: &Exchange<W>, from: SocketAddr, now: Instant) {
        self.penalized.remove(&from);
        if let Some(first) = exchange.sent_to.iter().position(|u| *u == from) {
            for silent in &exchange.sent_to[..first] {
                if *silent != from {
                    self.penalized.insert(*silent, now + SLOW_UPSTREAM_PENALTY);
                }
            }
        }
    }

    /// Lookups answered from the cache and lookups that were not.
    pub fn cache_stats(&self) -> (u64, u64) {
        self.cache.stats()
    }

    fn finish(&mut self, slot: u64) -> Exchange<W> {
        let exchange = self.exchanges.remove(&slot).expect("present");
        self.waiting -= exchange.waiters.len();
        if let Some(parsed) = &exchange.parsed {
            self.by_key.remove(&parsed.key);
        }
        exchange
    }
}

/// Answer every waiter of a finished exchange. `answer` is the upstream's
/// reply to the first waiter's query, under the id it was sent with: the
/// first waiter gets it under the id it asked with, the others under their
/// own id and question bytes.
fn answer_all<W>(exchange: Exchange<W>, answer: Option<&[u8]>, out: &mut Vec<Answer<W>>) {
    for (index, (waiter, parsed)) in exchange.waiters.into_iter().enumerate() {
        let bytes = match (answer, parsed) {
            (Some(answer), _) if index == 0 => {
                // An accepted answer is never shorter than its id.
                let mut answer = answer.to_vec();
                answer[..2].copy_from_slice(&exchange.guest_id);
                Some(answer)
            }
            (Some(answer), Some(parsed)) => parsed.adopt(answer),
            _ => None,
        };
        out.push((waiter, bytes));
    }
}

/// Open a non-blocking host UDP socket connected to `upstream` and send the
/// query. The single response is collected later.
pub fn start_udp_query(upstream: SocketAddr, query: &[u8]) -> std::io::Result<UdpSocket> {
    let socket = bind_for(upstream)?;
    socket.connect(upstream)?;
    socket.send(query)?;
    Ok(socket)
}

/// How often a forwarder that follows the host reads the host's resolvers
/// again, at most, and only while queries arrive.
pub const UPSTREAM_REFRESH: Duration = Duration::from_secs(1);

/// The resolvers a forwarder asks: a list fixed for its life, or one that
/// follows the host's own ([`crate::ResolverLookup`]).
pub struct Upstreams {
    list: Vec<SocketAddr>,
    lookup: Option<crate::ResolverLookup>,
    checked: Instant,
}

impl Upstreams {
    /// `list` to begin with; with a `lookup`, the host's own from then on.
    pub fn new(list: Vec<SocketAddr>, lookup: Option<crate::ResolverLookup>) -> Self {
        Self {
            list,
            lookup,
            checked: Instant::now(),
        }
    }

    /// The resolvers to ask at `now`, read again from the host when the last
    /// reading is older than [`UPSTREAM_REFRESH`]. A reading that names none
    /// (the host between two networks) keeps the ones there are.
    pub fn current(&mut self, now: Instant) -> &[SocketAddr] {
        if let Some(lookup) = self.lookup {
            if now.saturating_duration_since(self.checked) >= UPSTREAM_REFRESH {
                self.checked = now;
                let mut fresh: Vec<SocketAddr> = Vec::new();
                for addr in (lookup.0)() {
                    if !fresh.contains(&addr) && fresh.len() < crate::MAX_UPSTREAM_RESOLVERS {
                        fresh.push(addr);
                    }
                }
                if !fresh.is_empty() && fresh != self.list {
                    tracing::info!(
                        from = ?self.list,
                        to = ?fresh,
                        "the host's resolvers changed: the DNS forwarder follows them"
                    );
                    self.list = fresh;
                }
            }
        }
        &self.list
    }

    /// Whether these follow the host.
    pub fn follows_host(&self) -> bool {
        self.lookup.is_some()
    }
}

/// Serve DNS for a TSI machine on a loopback UDP port: the hypervisor sends
/// each guest query here and relays the answer back. Queries go to
/// `upstreams`, in order, and with a `lookup` to the host's own resolvers as
/// they change. Returns the bound address; the thread stops once `stop` says
/// so (checked at least every 250 ms).
///
/// The hypervisor runs in this process, and only this process's sockets are
/// served, so another machine's guest that finds the port learns nothing from
/// the cache and holds no exchange. Where they cannot be told from other
/// processes' (not on Unix, or without the descriptor list) every loopback
/// peer is served.
pub fn serve_loopback(
    upstreams: Vec<SocketAddr>,
    lookup: Option<crate::ResolverLookup>,
    stop: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
) -> std::io::Result<SocketAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_nonblocking(true)?;
    // A burst arrives faster than one wakeup drains it, and the default
    // receive buffer holds only a couple of hundred small datagrams.
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(LISTENER_RECV_BUFFER);
    let local = socket.local_addr()?;
    // The listener is itself a UDP socket of this process.
    let own_only = own_udp_sockets().iter().any(|own| bound_to(*own, local));
    if !own_only {
        tracing::warn!(
            "cannot list this process's sockets; the DNS forwarder answers any local process"
        );
    }
    std::thread::Builder::new()
        .name("smolvm-dns".into())
        .spawn(move || run_loopback(socket, Upstreams::new(upstreams, lookup), own_only, stop))?;
    Ok(local)
}

/// The local addresses of this process's UDP sockets, the hypervisor's among
/// them. A loopback source address does not say a datagram came from one:
/// every local process has that, among them another machine's gateway
/// relaying its guest's datagrams to host loopback. A source address one of
/// these sockets is bound to does: the kernel gives a bound port to no other
/// socket unless both asked to share it, which no relay's socket does.
#[cfg(unix)]
fn own_udp_sockets() -> Vec<SocketAddr> {
    use std::os::fd::{BorrowedFd, RawFd};
    let descriptors = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let Ok(descriptors) = std::fs::read_dir(descriptors) else {
        return Vec::new();
    };
    descriptors
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<RawFd>().ok())
        .filter_map(|fd| {
            // SAFETY: the descriptor is only asked what it is and never kept;
            // if another thread closed it meanwhile, the calls fail.
            let fd = unsafe { BorrowedFd::borrow_raw(fd) };
            let socket = socket2::SockRef::from(&fd);
            let local = socket.local_addr().ok()?.as_socket()?;
            socket
                .r#type()
                .is_ok_and(|kind| kind == socket2::Type::DGRAM)
                .then_some(local)
        })
        .collect()
}

/// Without a way to list this process's sockets, none is recognized.
#[cfg(not(unix))]
fn own_udp_sockets() -> Vec<SocketAddr> {
    Vec::new()
}

/// Whether a socket whose local address is `local` sends from `peer`. An
/// unconnected socket bound to the wildcard address keeps reporting it.
fn bound_to(local: SocketAddr, peer: SocketAddr) -> bool {
    local.port() == peer.port()
        && local.is_ipv4() == peer.is_ipv4()
        && (local.ip() == peer.ip() || local.ip().is_unspecified())
}

fn run_loopback(
    socket: UdpSocket,
    mut upstreams: Upstreams,
    own_only: bool,
    stop: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
) {
    use polling::{Event, Events, Poller};
    let Ok(poller) = Poller::new() else {
        return;
    };
    let reply = |socket: &UdpSocket, (peer, answer): Answer<SocketAddr>| {
        if let Some(answer) = answer {
            let _ = socket.send_to(&answer, peer);
        }
    };
    let mut forwarder: Forwarder<SocketAddr> = Forwarder::new();
    let mut buf = vec![0u8; DNS_MAX_MSG];
    let mut queries: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
    // Key 0 is the listener, `index + 1` an upstream socket. (`usize::MAX` is
    // the poller's own notification key and cannot be registered.)
    const LISTENER: usize = 0;
    loop {
        if stop() {
            return;
        }
        let now = Instant::now();
        while queries.len() < LISTENER_BATCH {
            match socket.recv_from(&mut buf) {
                Ok((len, peer)) if peer.ip().is_loopback() => {
                    queries.push((peer, buf[..len].to_vec()));
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if !queries.is_empty() {
            // Only the hypervisor's own sockets are served. They are listed
            // once for the batch, and after it arrived: a socket that sent one
            // of these is still open, waiting for its answer. Listing them for
            // each datagram would let a flood from elsewhere starve the guest.
            let own = if own_only {
                own_udp_sockets()
            } else {
                Vec::new()
            };
            for (peer, query) in queries.drain(..) {
                if own_only && !own.iter().any(|own| bound_to(*own, peer)) {
                    continue;
                }
                if let Some(answer) = forwarder.submit(peer, query, upstreams.current(now), now) {
                    reply(&socket, answer);
                }
            }
        }
        // SAFETY: every socket added here is deleted below before the
        // forwarder can drop it.
        let _ = unsafe { poller.add(&socket, Event::readable(LISTENER)) };
        let slots: Vec<u64> = forwarder.sockets().map(|(slot, _)| slot).collect();
        for (index, (_, sock)) in forwarder.sockets().enumerate() {
            let _ = unsafe { poller.add(sock, Event::readable(index + 1)) };
        }
        let wait = forwarder
            .next_due()
            .map(|due| due.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250));
        let mut events = Events::new();
        let _ = poller.wait(&mut events, Some(wait));
        let ready: Vec<u64> = events
            .iter()
            .filter(|e| e.key != LISTENER)
            .filter_map(|e| slots.get(e.key - 1).copied())
            .collect();
        let _ = poller.delete(&socket);
        for (_, sock) in forwarder.sockets() {
            let _ = poller.delete(sock);
        }
        for answer in forwarder.service(&ready, Instant::now()) {
            reply(&socket, answer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_cache::tests::{answer, query, query_with_cookie};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// How a test resolver treats the queries it gets.
    #[derive(Clone, Copy)]
    enum Mode {
        /// Ignore the first `n`, answer the rest.
        DropFirst(usize),
        /// Answer every query with this RCODE and no records.
        Fail(u8),
        /// Answer every query, echoing its EDNS OPT record (and so its cookie), as a cookie-aware server does.
        EchoOpt,
    }

    struct Resolver {
        addr: SocketAddr,
        seen: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl Drop for Resolver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    /// A loopback resolver that counts what it received.
    fn resolver(mode: Mode) -> Resolver {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen2, stop2) = (seen.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !stop2.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = socket.recv_from(&mut buf) {
                    let count = seen2.fetch_add(1, Ordering::Relaxed);
                    let reply = match mode {
                        Mode::DropFirst(skip) if count < skip => continue,
                        Mode::DropFirst(_) => answer(&buf[..n], &[(60, [10, 0, 0, 7])]),
                        Mode::EchoOpt => {
                            let q = &buf[..n];
                            let mut a = answer(q, &[(60, [10, 0, 0, 7])]);
                            let opt_at = crate::dns_cache::tests::question_end(q);
                            if opt_at < q.len() {
                                a[11] = 1;
                                a.extend_from_slice(&q[opt_at..]);
                            }
                            a
                        }
                        Mode::Fail(rcode) => {
                            let mut a = answer(&buf[..n], &[]);
                            a[3] = (a[3] & 0xf0) | rcode;
                            a
                        }
                    };
                    let _ = socket.send_to(&reply, peer);
                }
            }
        });
        Resolver { addr, seen, stop }
    }

    /// A resolver that never answers.
    fn dead() -> Resolver {
        resolver(Mode::DropFirst(usize::MAX))
    }

    /// Drive a forwarder until `want` answers are out or `limit` passes.
    fn drain<W>(f: &mut Forwarder<W>, want: usize, limit: Duration) -> Vec<Answer<W>> {
        let start = Instant::now();
        let mut out = Vec::new();
        while out.len() < want && start.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(5));
            let ready: Vec<u64> = f.sockets().map(|(slot, _)| slot).collect();
            out.extend(f.service(&ready, Instant::now()));
        }
        out
    }

    /// Resolve one query through `f` and say how long it took.
    fn lookup(
        f: &mut Forwarder<u16>,
        id: u16,
        name: &str,
        up: &[SocketAddr],
    ) -> (Option<Vec<u8>>, Duration) {
        let started = Instant::now();
        if let Some((_, answer)) = f.submit(id, query(id, name, 1, false), up, started) {
            return (answer, started.elapsed());
        }
        let mut answers = drain(f, 1, UPSTREAM_TIMEOUT + Duration::from_secs(1));
        (answers.pop().and_then(|(_, a)| a), started.elapsed())
    }

    #[test]
    fn a_burst_of_one_name_is_one_upstream_query() {
        let r = resolver(Mode::DropFirst(0));
        let mut f: Forwarder<u16> = Forwarder::new();
        let now = Instant::now();
        for id in 0..256u16 {
            assert!(f
                .submit(id, query(id, "svc.example", 1, false), &[r.addr], now)
                .is_none());
        }
        let answers = drain(&mut f, 256, Duration::from_secs(2));
        assert_eq!(answers.len(), 256);
        for (id, bytes) in &answers {
            let bytes = bytes.as_ref().expect("answered");
            assert_eq!(
                &bytes[..2],
                &id.to_be_bytes(),
                "each waiter gets its own id"
            );
        }
        assert_eq!(r.seen.load(Ordering::Relaxed), 1);
        // And the next one is a cache hit.
        let hit = f.submit(
            999,
            query(999, "svc.example", 1, false),
            &[r.addr],
            Instant::now(),
        );
        assert!(matches!(hit, Some((999, Some(_)))));
    }

    #[test]
    fn a_flood_of_one_name_holds_a_bounded_number_of_waiters() {
        let r = resolver(Mode::DropFirst(0));
        let mut f: Forwarder<usize> = Forwarder::new();
        let now = Instant::now();
        let q = query(1, "flood.example", 1, false);
        for n in 0..MAX_WAITING {
            assert!(f.submit(n, q.clone(), &[r.addr], now).is_none());
        }
        // One more is turned away, as a query past MAX_INFLIGHT is.
        let over = f.submit(MAX_WAITING, q, &[r.addr], now);
        assert!(matches!(over, Some((MAX_WAITING, None))));
        // Another question still gets its exchange, but nobody joins it.
        let other = query(2, "other.example", 1, false);
        assert!(f.submit(0, other.clone(), &[r.addr], now).is_none());
        assert!(matches!(
            f.submit(1, other, &[r.addr], now),
            Some((1, None))
        ));
        let answers = drain(&mut f, MAX_WAITING + 1, Duration::from_secs(2));
        assert_eq!(answers.len(), MAX_WAITING + 1);
        assert!(answers.iter().all(|(_, a)| a.is_some()));
        // The finished exchanges gave their places back.
        let again = query(3, "again.example", 1, false);
        assert!(f.submit(0, again.clone(), &[r.addr], now).is_none());
        assert!(f.submit(1, again, &[r.addr], now).is_none());
    }

    #[test]
    fn a_guest_never_gets_another_guests_dns_cookie_back() {
        let r = resolver(Mode::EchoOpt);
        let mut f: Forwarder<u16> = Forwarder::new();
        let (first, second) = ([0xaa; 8], [0xbb; 8]);
        let now = Instant::now();
        assert!(f
            .submit(
                1,
                query_with_cookie(1, "svc.example", first),
                &[r.addr],
                now
            )
            .is_none());
        let answers = drain(&mut f, 1, Duration::from_secs(2));
        let answered = answers[0].1.as_ref().expect("answered");
        // The second guest is answered from the cache.
        let (_, cached) = f
            .submit(
                2,
                query_with_cookie(2, "svc.example", second),
                &[r.addr],
                Instant::now(),
            )
            .expect("a cache hit");
        let cached = cached.expect("answered");
        for bytes in [answered, &cached] {
            assert!(
                !bytes.windows(8).any(|w| w == first || w == second),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn a_lost_query_is_resent_well_before_the_guest_would_retry() {
        let r = resolver(Mode::DropFirst(1));
        let mut f: Forwarder<u16> = Forwarder::new();
        let (answer, took) = lookup(&mut f, 1, "lossy.example", &[r.addr]);
        assert!(answer.is_some());
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(r.seen.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_dead_upstream_answers_every_waiter_with_a_timeout() {
        let r = dead();
        let mut f: Forwarder<u16> = Forwarder::new();
        let now = Instant::now();
        f.submit(1, query(1, "dead.example", 1, false), &[r.addr], now);
        f.submit(2, query(2, "dead.example", 1, false), &[r.addr], now);
        let answers = drain(&mut f, 2, UPSTREAM_TIMEOUT + Duration::from_secs(1));
        assert_eq!(answers.len(), 2);
        assert!(answers.iter().all(|(_, a)| a.is_none()));
        assert!(f.sockets().next().is_none());
    }

    #[test]
    fn a_dead_first_upstream_costs_one_lookup_a_quarter_second_and_the_rest_nothing() {
        let (gone, good) = (dead(), resolver(Mode::DropFirst(0)));
        let up = [gone.addr, good.addr];
        let mut f: Forwarder<u16> = Forwarder::new();
        let (answer, took) = lookup(&mut f, 1, "one.example", &up);
        assert!(answer.is_some());
        assert!(
            took >= RESEND_AFTER[0] && took < Duration::from_millis(600),
            "{took:?}"
        );
        // The silent one now goes last: a new name is answered at once.
        let (answer, took) = lookup(&mut f, 2, "two.example", &up);
        assert!(answer.is_some());
        assert!(took < Duration::from_millis(150), "{took:?}");
        assert_eq!(gone.seen.load(Ordering::Relaxed), 1);
        assert_eq!(good.seen.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn every_upstream_is_tried_before_giving_up() {
        let (a, b, c) = (dead(), dead(), resolver(Mode::DropFirst(0)));
        let mut f: Forwarder<u16> = Forwarder::new();
        let (answer, took) = lookup(&mut f, 1, "third.example", &[a.addr, b.addr, c.addr]);
        assert!(answer.is_some(), "the third resolver answers");
        assert!(took < Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn a_failure_answer_waits_for_the_next_upstream() {
        let (refusing, good) = (resolver(Mode::Fail(5)), resolver(Mode::DropFirst(0)));
        let mut f: Forwarder<u16> = Forwarder::new();
        let (answer, took) = lookup(&mut f, 1, "x.example", &[refusing.addr, good.addr]);
        let answer = answer.expect("answered");
        assert_eq!(answer[3] & 0x0f, 0, "the good upstream's NOERROR wins");
        assert!(
            took < Duration::from_millis(200),
            "no resend timer was needed: {took:?}"
        );
        assert_eq!(refusing.seen.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn when_every_upstream_fails_the_failure_is_passed_on() {
        let (a, b) = (resolver(Mode::Fail(2)), resolver(Mode::Fail(2)));
        let mut f: Forwarder<u16> = Forwarder::new();
        let (answer, took) = lookup(&mut f, 1, "x.example", &[a.addr, b.addr]);
        assert_eq!(answer.expect("answered")[3] & 0x0f, 2);
        assert!(took < Duration::from_millis(200), "{took:?}");
    }

    #[test]
    fn an_answer_from_somewhere_else_is_ignored() {
        let r = dead();
        let mut f: Forwarder<u16> = Forwarder::new();
        let q = query(7, "spoof.example", 1, false);
        f.submit(7, q.clone(), &[r.addr], Instant::now());
        // A third party that learns our socket's port sends a forged answer.
        let (_, sock) = f.sockets().next().unwrap();
        let port = sock.local_addr().unwrap().port();
        let forger = UdpSocket::bind("127.0.0.1:0").unwrap();
        forger
            .send_to(&answer(&q, &[(60, [6, 6, 6, 6])]), ("127.0.0.1", port))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let slots: Vec<u64> = f.sockets().map(|(slot, _)| slot).collect();
        assert!(f.service(&slots, Instant::now()).is_empty());
    }

    /// A forwarder that follows the host reads its resolvers again, no more
    /// than once every `UPSTREAM_REFRESH`; a reading that names none keeps the
    /// ones there are; and one given no lookup keeps its list for its life.
    #[test]
    fn upstreams_follow_the_hosts_resolvers() {
        static HOST: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());
        static READS: AtomicUsize = AtomicUsize::new(0);
        fn host() -> Vec<SocketAddr> {
            READS.fetch_add(1, Ordering::Relaxed);
            HOST.lock().unwrap().clone()
        }
        let home: SocketAddr = "192.168.1.1:53".parse().unwrap();
        let cafe: SocketAddr = "172.21.0.1:53".parse().unwrap();
        let mut followed = Upstreams::new(vec![home], Some(crate::ResolverLookup(host)));
        // counted from after it was made, as its own clock is
        let t = Instant::now();
        *HOST.lock().unwrap() = vec![cafe];
        assert_eq!(
            followed.current(t + Duration::from_millis(500)),
            [home],
            "not read again yet"
        );
        assert_eq!(READS.load(Ordering::Relaxed), 0);
        assert_eq!(
            followed.current(t + UPSTREAM_REFRESH),
            [cafe],
            "the host moved to another network"
        );
        for ms in 1..=9 {
            followed.current(t + UPSTREAM_REFRESH + Duration::from_millis(ms * 100));
        }
        assert_eq!(
            READS.load(Ordering::Relaxed),
            1,
            "one reading for a second of queries"
        );
        // between two networks the host names no resolver: the last ones stay
        HOST.lock().unwrap().clear();
        assert_eq!(followed.current(t + UPSTREAM_REFRESH * 3), [cafe]);
        // back home, with a repeated entry and more than a forwarder takes
        *HOST.lock().unwrap() = vec![
            home,
            home,
            cafe,
            "10.0.0.1:53".parse().unwrap(),
            "10.0.0.2:53".parse().unwrap(),
        ];
        assert_eq!(
            followed.current(t + UPSTREAM_REFRESH * 5).len(),
            crate::MAX_UPSTREAM_RESOLVERS
        );
        assert_eq!(
            followed.current(t + UPSTREAM_REFRESH * 5)[..2],
            [home, cafe]
        );

        let mut pinned = Upstreams::new(vec![home], None);
        assert_eq!(
            pinned.current(t + UPSTREAM_REFRESH * 10),
            [home],
            "--dns is kept for the machine's life"
        );
        assert!(!pinned.follows_host() && followed.follows_host());
    }

    /// The report this fixes: a machine started on one network, the laptop
    /// moved to another, and every name failed until the machine was paused
    /// and resumed. The first network's resolver stops answering and the host
    /// names another: the next name is answered by it, with the server
    /// untouched.
    #[test]
    fn the_loopback_server_follows_the_host_to_another_network() {
        static HOST: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());
        fn host() -> Vec<SocketAddr> {
            HOST.lock().unwrap().clone()
        }
        let home = resolver(Mode::DropFirst(0));
        let cafe = resolver(Mode::DropFirst(0));
        *HOST.lock().unwrap() = vec![home.addr];
        let halt = Arc::new(AtomicBool::new(false));
        let halt2 = halt.clone();
        let addr = serve_loopback(
            vec![home.addr],
            Some(crate::ResolverLookup(host)),
            Arc::new(move || halt2.load(Ordering::Relaxed)),
        )
        .unwrap();
        let ask = |id: u16, name: &str| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.send_to(&query(id, name, 1, false), addr).unwrap();
            let mut buf = [0u8; 512];
            s.recv_from(&mut buf).map(|(n, _)| n).ok()
        };
        assert!(ask(1, "at-home.example").is_some());
        assert_eq!(
            (
                home.seen.load(Ordering::Relaxed),
                cafe.seen.load(Ordering::Relaxed)
            ),
            (1, 0)
        );
        // the laptop moves: the host names the cafe's resolver now
        *HOST.lock().unwrap() = vec![cafe.addr];
        std::thread::sleep(UPSTREAM_REFRESH + Duration::from_millis(100));
        assert!(
            ask(2, "at-the-cafe.example").is_some(),
            "answered without a restart"
        );
        assert_eq!(
            (
                home.seen.load(Ordering::Relaxed),
                cafe.seen.load(Ordering::Relaxed)
            ),
            (1, 1),
            "by the new network's resolver"
        );
        halt.store(true, Ordering::Relaxed);
    }

    /// A query for `name` that the cache cannot read: a byte follows the
    /// question.
    fn unreadable(id: u16, name: &str) -> Vec<u8> {
        let mut q = query(id, name, 1, false);
        q.push(0);
        q
    }

    #[test]
    fn a_query_goes_upstream_under_an_id_the_guest_did_not_choose() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = upstream.local_addr().unwrap();
        let mut f: Forwarder<usize> = Forwarder::new();
        let guest_id = 0x5a17u16.to_be_bytes();
        let queries = [
            query(0x5a17, "a.example", 1, false),
            query(0x5a17, "b.example", 1, true),
            query(0x5a17, "c.example", 28, false),
            unreadable(0x5a17, "d.example"),
        ];
        let mut sent_ids = Vec::new();
        let mut buf = [0u8; 512];
        for (waiter, q) in queries.iter().enumerate() {
            assert!(f
                .submit(waiter, q.clone(), &[addr], Instant::now())
                .is_none());
            let (len, host) = upstream.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[2..len], &q[2..], "nothing but the id is changed");
            sent_ids.push([buf[0], buf[1]]);
            let reply = answer(&buf[..len], &[(60, [10, 0, 0, 7])]);
            upstream.send_to(&reply, host).unwrap();
        }
        // One drawn id in 65536 is the guest's own; four in a row are not.
        assert!(sent_ids.iter().any(|id| *id != guest_id), "{sent_ids:?}");
        let answers = drain(&mut f, queries.len(), Duration::from_secs(2));
        assert_eq!(answers.len(), queries.len());
        for (waiter, bytes) in answers {
            let bytes = bytes.expect("answered");
            assert_eq!(bytes[..2], guest_id, "the guest gets its own id back");
            assert_eq!(
                bytes[2..],
                answer(&queries[waiter], &[(60, [10, 0, 0, 7])])[2..]
            );
        }
        // So does a guest answered from the cache.
        let hit = f.submit(9, queries[0].clone(), &[addr], Instant::now());
        assert_eq!(
            hit.expect("a cache hit").1.expect("answered")[..2],
            guest_id
        );
    }

    #[test]
    fn only_the_id_sent_upstream_answers_an_exchange() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = upstream.local_addr().unwrap();
        let mut buf = [0u8; 512];
        for q in [
            query(7, "spoof.example", 1, false),
            unreadable(7, "spoof.example"),
        ] {
            let mut f: Forwarder<u16> = Forwarder::new();
            f.submit(7, q, &[addr], Instant::now());
            let (len, host) = upstream.recv_from(&mut buf).unwrap();
            // A forger that writes the resolver's address into its packet
            // and hits our port is the resolver, as far as the socket can
            // tell. It knows the question, and the guest's id if the guest
            // told it, but not the id drawn here.
            let mut forged = answer(&buf[..len], &[(60, [6, 6, 6, 6])]);
            forged[0] ^= 0x80;
            upstream.send_to(&forged, host).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let slots: Vec<u64> = f.sockets().map(|(slot, _)| slot).collect();
            assert!(f.service(&slots, Instant::now()).is_empty());
            let reply = answer(&buf[..len], &[(60, [10, 0, 0, 7])]);
            upstream.send_to(&reply, host).unwrap();
            let answers = drain(&mut f, 1, Duration::from_secs(2));
            let bytes = answers[0].1.as_ref().expect("answered");
            assert_eq!(bytes[..2], 7u16.to_be_bytes());
            assert_eq!(bytes[bytes.len() - 4..], [10, 0, 0, 7]);
        }
    }

    #[test]
    fn queries_the_cache_cannot_read_hold_only_a_few_ports_open() {
        let r = dead();
        let mut f: Forwarder<usize> = Forwarder::new();
        let now = Instant::now();
        // The same question each time: nothing about it tells the copies
        // apart, and each one forwarded waits on a socket of its own.
        for waiter in 0..MAX_INFLIGHT {
            let taken = f.submit(waiter, unreadable(7, "odd.example"), &[r.addr], now);
            if waiter < MAX_INFLIGHT_UNSHARED {
                assert!(taken.is_none());
            } else {
                assert!(matches!(taken, Some((_, None))), "left unanswered");
            }
        }
        assert_eq!(f.sockets().count(), MAX_INFLIGHT_UNSHARED);
        // Queries the cache reads are taken as before.
        for waiter in 0..2 {
            let plain = query(7, "plain.example", 1, false);
            assert!(f.submit(waiter, plain, &[r.addr], now).is_none());
        }
        assert_eq!(f.sockets().count(), MAX_INFLIGHT_UNSHARED + 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_loopback_server_answers_a_burst() {
        let r = resolver(Mode::DropFirst(0));
        let halt = Arc::new(AtomicBool::new(false));
        let halt2 = halt.clone();
        let addr = serve_loopback(
            vec![dead().addr, r.addr],
            None,
            Arc::new(move || halt2.load(Ordering::Relaxed)),
        )
        .unwrap();
        let clients: Vec<_> = (0..256u16)
            .map(|id| {
                std::thread::spawn(move || {
                    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                    s.send_to(&query(id, "burst.example", 1, false), addr)
                        .unwrap();
                    let mut buf = [0u8; 512];
                    let (n, _) = s.recv_from(&mut buf).expect("answered within a second");
                    assert_eq!(&buf[..2], &id.to_be_bytes());
                    n
                })
            })
            .collect();
        for client in clients {
            assert!(client.join().unwrap() > 12);
        }
        assert!(r.seen.load(Ordering::Relaxed) <= 2);
        halt.store(true, Ordering::Relaxed);
    }

    /// Another process on the host, such as another machine's gateway relaying
    /// its guest's datagrams to host loopback, is not this machine's
    /// hypervisor: it must learn nothing from the cache and hold no exchange.
    #[cfg(unix)]
    #[test]
    fn the_loopback_server_answers_no_other_process() {
        const FORWARDER: &str = "SMOLVM_TEST_DNS_FORWARDER";
        const UNANSWERED: i32 = 42;
        let ask = |socket: &UdpSocket, name: &str| {
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            socket.send(&query(1, name, 1, false)).unwrap();
            socket.recv(&mut [0u8; 512]).is_ok()
        };
        // The other process: this test, run again with the address to ask. It
        // asks for the cached name and for one that would start an exchange.
        if let Ok(forwarder) = std::env::var(FORWARDER) {
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket.connect(forwarder).unwrap();
            let answered = ask(&socket, "mine.example") || ask(&socket, "other.example");
            std::process::exit(if answered { 1 } else { UNANSWERED });
        }
        let r = resolver(Mode::DropFirst(0));
        let halt = Arc::new(AtomicBool::new(false));
        let halt2 = halt.clone();
        let addr = serve_loopback(
            vec![r.addr],
            None,
            Arc::new(move || halt2.load(Ordering::Relaxed)),
        )
        .unwrap();
        // The hypervisor's way: a socket per query, connected to the forwarder.
        let own = UdpSocket::bind("0.0.0.0:0").unwrap();
        own.connect(addr).unwrap();
        assert!(ask(&own, "mine.example"), "this process is served");
        // The answer is now cached, so the other process would get it at once.
        let other = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "dns_forward::tests::the_loopback_server_answers_no_other_process",
            ])
            .env(FORWARDER, addr.to_string())
            .output()
            .unwrap();
        assert_eq!(other.status.code(), Some(UNANSWERED), "{other:?}");
        assert_eq!(r.seen.load(Ordering::Relaxed), 1, "no exchange was started");
        halt.store(true, Ordering::Relaxed);
    }
}

//! General UDP relay for the virtio-net backend.
//!
//! Context
//! =======
//!
//! DNS (UDP :53) is intercepted and answered by the gateway itself
//! (`stack.rs::process_dns_queries`). Every other guest UDP datagram used to be
//! dropped (`FrameAction::UnsupportedUdp`), which broke QUIC/HTTP-3, NTP, and
//! any DNS on a non-standard port. This module relays those flows to real host
//! UDP sockets, giving virtio-net parity with TSI (whose syscall-level hijack
//! gets UDP for free).
//!
//! Model — a tiny userspace NAT, mirroring the TCP relay's shape:
//!
//! ```text
//! guest datagram to D:port (≠ :53)
//!   -> classify_guest_frame: FrameAction::UdpFlow
//!   -> poll loop: egress check; ensure a smoltcp UDP socket bound to D:port
//!   -> smoltcp ingress delivers the datagram into that socket
//!   -> poll loop drains it and channels (guest, D, payload) to the relay thread
//!   -> relay thread: one connected host UdpSocket per (guest, D) flow; send
//!   -> replies: host socket readable -> channel back -> relay_wake
//!   -> poll loop writes the reply into the D-bound smoltcp socket with
//!      endpoint = guest, local_address = D  (guest sees the reply come from D)
//! ```
//!
//! Flows are connectionless, so lifetime is NAT-style idle expiry: the relay
//! drops host sockets idle for [`FLOW_IDLE_TIMEOUT`]; the poll loop drops
//! destination sockets idle for [`DST_SOCKET_IDLE_TIMEOUT`]. Loss under
//! pressure (full channels / tables) is acceptable UDP semantics — logged,
//! never blocking.

use crate::egress::EgressPolicy;
use crate::queues::WakePipe;
use crate::virtio_net_log;
use polling::{Event, Events};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, Socket as UdpSocket, UdpMetadata};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as HostUdpSocket};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Max in-flight datagrams per direction before drops (UDP may drop).
const CHANNEL_CAPACITY: usize = 256;
/// Max concurrent (guest, destination) flows with live host sockets. Each
/// holds a host UDP port of its own, and a bound UDP port is lost to every
/// other socket on the host (the TCP relay's connections share local ports
/// between destinations). The guest picks both halves of the key, so the cap
/// stays well under the host's ephemeral range.
const MAX_FLOWS: usize = 4_096;
/// The smallest default ephemeral port range among supported hosts: macOS and
/// Windows use 49152-65535; Linux has 28,232 ports.
const SMALLEST_EPHEMERAL_PORT_RANGE: usize = 16_384;
const _: () = assert!(MAX_FLOWS <= SMALLEST_EPHEMERAL_PORT_RANGE / 4);
/// Max destination-keyed smoltcp sockets in the poll loop. Each holds receive
/// and send buffers; past [`FULL_BUFFER_DST_SOCKETS`] they are smaller.
const MAX_DST_SOCKETS: usize = 8_192;
/// Destination sockets that get full-size buffers.
const FULL_BUFFER_DST_SOCKETS: usize = 128;
/// Payload bytes per destination socket buffer beyond the first ones.
const UDP_SMALL_BUFFER_BYTES: usize = 8 * 1024;
/// The shortest gap between two warnings about the same full table.
const FULL_WARNING_INTERVAL: Duration = Duration::from_secs(10);
/// Packet slots per destination socket buffer.
const UDP_PACKET_SLOTS: usize = 16;
/// Payload bytes per destination socket buffer (per direction).
const UDP_BUFFER_BYTES: usize = 64 * 1024;
/// Largest host datagram buffer (the interface reassembles guest fragments).
const MAX_DATAGRAM_BYTES: usize = 65_535;
/// Drop a flow's host socket after this much inactivity.
const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Remove a destination's smoltcp socket after this much inactivity.
const DST_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Relay thread poll ceiling, so shutdown and expiry are noticed promptly.
const RELAY_POLL_MAX_MS: i32 = 1000;

/// One relayed datagram, in either direction.
pub struct UdpDatagram {
    /// Guest-side endpoint (source on egress, reply target on ingress).
    pub guest: SocketAddr,
    /// External destination the guest addressed (and replies come from).
    pub destination: SocketAddr,
    /// Datagram payload.
    pub payload: Vec<u8>,
}

/// Channel pair connecting the poll loop and the relay thread.
pub struct UdpRelayChannels {
    /// Poll loop -> relay thread.
    pub to_relay: SyncSender<UdpDatagram>,
    /// Relay thread -> poll loop.
    pub from_relay: Receiver<UdpDatagram>,
    /// Wakes the relay thread after `to_relay` sends.
    pub relay_thread_wake: WakePipe,
}

/// Start the UDP relay thread. Returns the poll-loop-side channel endpoints.
///
/// `reply_wake` is the smoltcp poll loop's existing relay wake pipe — pulsed
/// whenever a reply is queued so the loop wakes to deliver it to the guest.
/// The thread exits when `shutdown` reports true (checked at least once per
/// [`RELAY_POLL_MAX_MS`]). A datagram to one of `gateway_ips` goes to the
/// host's loopback.
pub fn start_udp_relay(
    gateway_ips: Vec<IpAddr>,
    reply_wake: Arc<WakePipe>,
    shutdown: Arc<dyn Fn() -> bool + Send + Sync>,
) -> UdpRelayChannels {
    start_udp_relay_with_flow_limit(gateway_ips, reply_wake, shutdown, MAX_FLOWS)
}

/// [`start_udp_relay`] with the flow table capped at `max_flows`.
fn start_udp_relay_with_flow_limit(
    gateway_ips: Vec<IpAddr>,
    reply_wake: Arc<WakePipe>,
    shutdown: Arc<dyn Fn() -> bool + Send + Sync>,
    max_flows: usize,
) -> UdpRelayChannels {
    let (to_relay_tx, to_relay_rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let (from_relay_tx, from_relay_rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let relay_thread_wake = WakePipe::new();
    let thread_wake = relay_thread_wake.clone();

    let _ = thread::Builder::new()
        .name("smolvm-udp-relay".into())
        .spawn(move || {
            run_udp_relay(
                gateway_ips,
                to_relay_rx,
                from_relay_tx,
                thread_wake,
                reply_wake,
                shutdown,
                max_flows,
            );
        });

    UdpRelayChannels {
        to_relay: to_relay_tx,
        from_relay: from_relay_rx,
        relay_thread_wake,
    }
}

/// Relay-thread state for one (guest, destination) flow.
struct UdpFlow {
    socket: HostUdpSocket,
    guest: SocketAddr,
    destination: SocketAddr,
    last_active: Instant,
}

fn run_udp_relay(
    gateway_ips: Vec<IpAddr>,
    outbound: Receiver<UdpDatagram>,
    inbound: SyncSender<UdpDatagram>,
    wake: WakePipe,
    reply_wake: Arc<WakePipe>,
    shutdown: Arc<dyn Fn() -> bool + Send + Sync>,
    max_flows: usize,
) {
    // Each flow's socket stays registered in the wake's poller under its own
    // key for the flow's whole life (re-armed after every event, deleted
    // before the socket drops), so a wake costs work only for the sockets
    // that are ready, however many flows are open.
    let mut flows: HashMap<(SocketAddr, SocketAddr), (usize, UdpFlow)> = HashMap::new();
    let mut by_key: HashMap<usize, (SocketAddr, SocketAddr)> = HashMap::new();
    let mut next_key: usize = 0;
    let mut recv_buf = vec![0u8; MAX_DATAGRAM_BYTES];
    let poller = wake.poller().clone();
    let mut events = Events::new();
    let mut full = FullWarning::default();
    let mut socket_failures = FullWarning::default();
    let mut last_expiry = Instant::now();

    loop {
        if shutdown() {
            for (_, (_, flow)) in flows.drain() {
                let _ = poller.delete(&flow.socket);
            }
            return;
        }

        // Outbound: guest datagrams handed over by the poll loop.
        loop {
            match outbound.try_recv() {
                Ok(datagram) => {
                    let key = (datagram.guest, datagram.destination);
                    if !flows.contains_key(&key) {
                        if flows.len() >= max_flows {
                            full.note(|dropped| {
                                virtio_net_log!(
                                    "virtio-net: dropping UDP to new destinations: this machine already has {} UDP flows open, its limit; {} dropped since the last report",
                                    max_flows,
                                    dropped
                                )
                            });
                            continue;
                        }
                        let host = host_connect_addr(&gateway_ips, datagram.destination);
                        let socket = match create_flow_socket(host) {
                            Ok(socket) => socket,
                            Err(err) => {
                                socket_failures.note(|failed| {
                                    virtio_net_log!(
                                        "virtio-net: the host refused a UDP socket for a guest flow to {} ({}) with {} open; {} failed since the last report",
                                        datagram.destination,
                                        err,
                                        flows.len(),
                                        failed
                                    )
                                });
                                continue;
                            }
                        };
                        next_key = next_key.wrapping_add(1);
                        // SAFETY: deleted from the poller before the socket is
                        // dropped (expiry and shutdown below).
                        if unsafe { poller.add(&socket, Event::readable(next_key)) }.is_err() {
                            continue;
                        }
                        by_key.insert(next_key, key);
                        flows.insert(
                            key,
                            (
                                next_key,
                                UdpFlow {
                                    socket,
                                    guest: datagram.guest,
                                    destination: datagram.destination,
                                    last_active: Instant::now(),
                                },
                            ),
                        );
                    }
                    let (_, flow) = flows.get_mut(&key).expect("flow inserted above");
                    flow.last_active = Instant::now();
                    // Best-effort send; UDP loss is allowed.
                    let _ = flow.socket.send(&datagram.payload);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }

        events.clear();
        // The wake is a notify (no key); flow sockets report their own keys.
        let _ = poller.wait(
            &mut events,
            Some(Duration::from_millis(RELAY_POLL_MAX_MS as u64)),
        );

        let mut woke_reply = false;
        for event in events.iter() {
            let Some(flow_key) = by_key.get(&event.key) else {
                continue;
            };
            let Some((poll_key, flow)) = flows.get_mut(flow_key) else {
                continue;
            };
            // Drain everything ready on this socket. WouldBlock ends the drain;
            // ECONNREFUSED (ICMP unreachable surfaced by the connected socket)
            // and friends just mean the flow is dead-ish — idle expiry handles it.
            while let Ok(len) = flow.socket.recv(&mut recv_buf) {
                flow.last_active = Instant::now();
                let reply = UdpDatagram {
                    guest: flow.guest,
                    destination: flow.destination,
                    payload: recv_buf[..len].to_vec(),
                };
                match inbound.try_send(reply) {
                    Ok(()) => woke_reply = true,
                    Err(TrySendError::Full(_)) => {
                        tracing::debug!(guest = %flow.guest, "virtio-net: dropping UDP reply (inbound queue full)");
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            let _ = poller.modify(&flow.socket, Event::readable(*poll_key));
        }
        if woke_reply {
            reply_wake.wake();
        }

        // NAT-style idle expiry, checked about once a second.
        if last_expiry.elapsed() >= Duration::from_millis(RELAY_POLL_MAX_MS as u64) {
            let now = Instant::now();
            last_expiry = now;
            flows.retain(|_, (poll_key, flow)| {
                let keep = now.duration_since(flow.last_active) < FLOW_IDLE_TIMEOUT;
                if !keep {
                    let _ = poller.delete(&flow.socket);
                    by_key.remove(poll_key);
                }
                keep
            });
        }
    }
}

/// Rate-limits a warning about a full table or an exhausted host resource:
/// the first occurrence is reported, then at most one line per interval with
/// how many happened in between.
#[derive(Default)]
pub(crate) struct FullWarning {
    total: u64,
    reported: u64,
    last: Option<Instant>,
}

impl FullWarning {
    pub(crate) fn note(&mut self, report: impl FnOnce(u64)) {
        self.total = self.total.saturating_add(1);
        let now = Instant::now();
        if self
            .last
            .is_some_and(|at| now.duration_since(at) < FULL_WARNING_INTERVAL)
        {
            return;
        }
        report(self.total - self.reported);
        self.reported = self.total;
        self.last = Some(now);
    }
}

/// The host-side address the relay sends a guest flow to: the host's loopback
/// for a gateway address, as `TcpRelayTable::host_connect_addr` maps a TCP
/// flow. The flow keeps the address the guest sent to, so replies come back to
/// it from the gateway.
fn host_connect_addr(gateway_ips: &[IpAddr], destination: SocketAddr) -> SocketAddr {
    if gateway_ips.contains(&destination.ip()) {
        let loopback = if destination.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        return SocketAddr::new(loopback, destination.port());
    }
    destination
}

/// Open a non-blocking host UDP socket connected to `destination`.
///
/// `connect` pins the peer so `send`/`recv` apply and stray traffic from other
/// peers is filtered by the kernel — each flow is its own little NAT pinhole.
fn create_flow_socket(destination: SocketAddr) -> std::io::Result<HostUdpSocket> {
    let bind_addr: SocketAddr = if destination.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = HostUdpSocket::bind(bind_addr)?;
    crate::host_udp::configure(&socket2::SockRef::from(&socket))?;
    socket.connect(destination)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Poll-loop-side table of destination-keyed smoltcp UDP sockets.
///
/// One socket per (destination address, port) — the UDP mirror of
/// `TcpRelayTable::create_tcp_socket`'s destination-keyed listen sockets. The
/// guest's own endpoint comes from receive metadata, so all guest flows to the
/// same destination share one smoltcp socket.
pub struct UdpSocketTable {
    sockets: HashMap<SocketAddr, SocketHandle>,
    last_active: HashMap<SocketAddr, Instant>,
    full: FullWarning,
}

impl UdpSocketTable {
    pub fn new() -> Self {
        Self {
            sockets: HashMap::new(),
            last_active: HashMap::new(),
            full: FullWarning::default(),
        }
    }

    /// Ensure a smoltcp UDP socket exists for `destination` so the staged guest
    /// datagram has somewhere to land. Returns false when the table is full or
    /// the bind fails (the caller drops the frame — UDP semantics).
    pub fn ensure_socket(&mut self, destination: SocketAddr, sockets: &mut SocketSet<'_>) -> bool {
        if self.sockets.contains_key(&destination) {
            self.last_active.insert(destination, Instant::now());
            return true;
        }
        if self.sockets.len() >= MAX_DST_SOCKETS {
            self.full.note(|dropped| {
                virtio_net_log!(
                    "virtio-net: dropping UDP to new destinations: this machine already sends to {} destinations, its limit; {} dropped since the last report",
                    MAX_DST_SOCKETS,
                    dropped
                )
            });
            return false;
        }

        let buffer_bytes = if self.sockets.len() < FULL_BUFFER_DST_SOCKETS {
            UDP_BUFFER_BYTES
        } else {
            UDP_SMALL_BUFFER_BYTES
        };
        let rx = PacketBuffer::new(
            vec![PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
            vec![0u8; buffer_bytes],
        );
        let tx = PacketBuffer::new(
            vec![PacketMetadata::EMPTY; UDP_PACKET_SLOTS],
            vec![0u8; buffer_bytes],
        );
        let mut socket = UdpSocket::new(rx, tx);
        if socket
            .bind(smoltcp::wire::IpListenEndpoint {
                addr: Some(destination.ip().into()),
                port: destination.port(),
            })
            .is_err()
        {
            return false;
        }

        let handle = sockets.add(socket);
        self.sockets.insert(destination, handle);
        self.last_active.insert(destination, Instant::now());
        true
    }

    /// Drain guest datagrams from every destination socket toward the relay
    /// thread. Returns true if anything was forwarded (the caller then wakes
    /// the relay thread).
    pub fn drain_to_relay(
        &mut self,
        sockets: &mut SocketSet<'_>,
        to_relay: &SyncSender<UdpDatagram>,
    ) -> bool {
        let mut forwarded = false;
        for (&bound, &handle) in &self.sockets {
            let socket = sockets.get_mut::<UdpSocket>(handle);
            while socket.can_recv() {
                let Ok((payload, metadata)) = socket.recv() else {
                    break;
                };
                // smoltcp also hands a bound socket the multicast and broadcast
                // datagrams for its port, of either address family, so the
                // destination is the datagram's own, not the socket's. It is
                // relayed only there, and only if it was admitted (`ensure_socket`).
                let destination = match metadata.local_address {
                    Some(address) => SocketAddr::new(address.into(), bound.port()),
                    None => bound,
                };
                if !self.sockets.contains_key(&destination) {
                    continue;
                }
                self.last_active.insert(destination, Instant::now());
                let guest = endpoint_to_socket_addr(metadata.endpoint);
                let datagram = UdpDatagram {
                    guest,
                    destination,
                    payload: payload.to_vec(),
                };
                match to_relay.try_send(datagram) {
                    Ok(()) => forwarded = true,
                    Err(TrySendError::Full(_)) => {
                        tracing::debug!(
                            %destination,
                            "virtio-net: dropping guest UDP datagram (relay queue full)"
                        );
                    }
                    Err(TrySendError::Disconnected(_)) => return forwarded,
                }
            }
        }
        forwarded
    }

    /// Deliver relay replies into the matching destination socket so smoltcp
    /// sends them to the guest, sourced from the original destination address.
    pub fn deliver_replies(
        &mut self,
        sockets: &mut SocketSet<'_>,
        from_relay: &Receiver<UdpDatagram>,
    ) {
        while let Ok(reply) = from_relay.try_recv() {
            let Some(&handle) = self.sockets.get(&reply.destination) else {
                // Destination socket already expired; the reply is late.
                continue;
            };
            self.last_active.insert(reply.destination, Instant::now());
            let socket = sockets.get_mut::<UdpSocket>(handle);
            let metadata = UdpMetadata {
                endpoint: smoltcp::wire::IpEndpoint {
                    addr: reply.guest.ip().into(),
                    port: reply.guest.port(),
                },
                local_address: Some(reply.destination.ip().into()),
                meta: Default::default(),
            };
            if socket.send_slice(&reply.payload, metadata).is_err() {
                tracing::debug!(
                    guest = %reply.guest,
                    "virtio-net: dropping UDP reply (guest socket buffer full)"
                );
            }
        }
    }

    /// Remove destination sockets with no traffic for [`DST_SOCKET_IDLE_TIMEOUT`].
    pub fn expire_idle(&mut self, sockets: &mut SocketSet<'_>) {
        let now = Instant::now();
        let expired: Vec<SocketAddr> = self
            .last_active
            .iter()
            .filter(|(_, last)| now.duration_since(**last) >= DST_SOCKET_IDLE_TIMEOUT)
            .map(|(dst, _)| *dst)
            .collect();
        for destination in expired {
            self.remove_socket(destination, sockets);
        }
    }

    /// Remove the socket for `destination`, if there is one, for a destination
    /// the guest may no longer reach: what the guest queued for it is dropped,
    /// and so is every reply that arrives from it afterwards.
    pub fn remove_socket(&mut self, destination: SocketAddr, sockets: &mut SocketSet<'_>) {
        if let Some(handle) = self.sockets.remove(&destination) {
            sockets.remove(handle);
        }
        self.last_active.remove(&destination);
    }
}

impl Default for UdpSocketTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether the gateway should relay a guest UDP datagram to this destination.
/// DNS (:53) is excluded — it has its own intercept-and-filter path. Egress
/// policy applies exactly as for TCP (static CIDRs + DNS-learned IPs), and
/// name enforcement refuses what no egress rule admits.
///
/// A datagram to one of `gateway_ips` goes to the host's loopback, so the
/// policy has to admit that address too, as `TcpRelayTable::destination_allowed`
/// asks of a TCP flow: a rule that closes host loopback closes this way to it.
pub fn should_relay_udp(
    gateway_ips: &[IpAddr],
    destination: SocketAddr,
    egress: &EgressPolicy,
) -> bool {
    let admits = |address: SocketAddr| {
        egress.allows_flow(
            smolvm_protocol::FlowTransport::Udp,
            address.ip(),
            Some(address.port()),
        ) && !egress.refuses_udp_unnamed(address)
    };
    let host = host_connect_addr(gateway_ips, destination);
    destination.port() != 53 && admits(destination) && (host == destination || admits(host))
}

fn endpoint_to_socket_addr(endpoint: smoltcp::wire::IpEndpoint) -> SocketAddr {
    let ip: std::net::IpAddr = endpoint.addr.into();
    SocketAddr::new(ip, endpoint.port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn relay_udp_socket_carries_maximum_datagrams() {
        let peer = crate::host_udp::peer();
        let flow = create_flow_socket(peer.local_addr().unwrap()).unwrap();
        crate::host_udp::assert_maximum_datagram_round_trip(flow, peer);
    }

    #[test]
    fn flow_socket_round_trip() {
        // Echo server on the host loopback.
        let server = HostUdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();

        let flow = create_flow_socket(server_addr).unwrap();
        flow.send(b"ping").unwrap();

        let mut buf = [0u8; 16];
        let (len, peer) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"ping");
        server.send_to(b"pong", peer).unwrap();

        // Non-blocking: poll briefly for the reply.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match flow.recv(&mut buf) {
                Ok(len) => {
                    assert_eq!(&buf[..len], b"pong");
                    break;
                }
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("no reply: {e}"),
            }
        }
    }

    #[test]
    fn relay_thread_round_trips_a_datagram() {
        round_trip_through_relay(vec![], Ipv4Addr::LOCALHOST.into());
    }

    /// A guest datagram to `destination_ip` reaches a server on the host's
    /// loopback through a relay with `gateway_ips`, and its reply comes back
    /// from the address the guest sent to.
    fn round_trip_through_relay(gateway_ips: Vec<IpAddr>, destination_ip: IpAddr) {
        let server = HostUdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = SocketAddr::new(destination_ip, server.local_addr().unwrap().port());

        let reply_wake = Arc::new(WakePipe::new());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let channels = start_udp_relay(
            gateway_ips,
            reply_wake.clone(),
            Arc::new(move || stop_flag.load(Ordering::Relaxed)),
        );

        let guest: SocketAddr = "100.96.0.2:40000".parse().unwrap();
        channels
            .to_relay
            .send(UdpDatagram {
                guest,
                destination: server_addr,
                payload: b"hello".to_vec(),
            })
            .unwrap();
        channels.relay_thread_wake.wake();

        // Server sees the datagram and answers.
        let mut buf = [0u8; 16];
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (len, peer) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello");
        server.send_to(b"world", peer).unwrap();

        // The reply arrives on the inbound channel addressed to the guest flow.
        let reply = channels
            .from_relay
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        assert_eq!(reply.guest, guest);
        assert_eq!(reply.destination, server_addr);
        assert_eq!(reply.payload, b"world");

        stop.store(true, Ordering::Relaxed);
        channels.relay_thread_wake.wake();
    }

    /// A datagram to the gateway reaches a service on the host's loopback, and
    /// its reply comes back to the guest from the gateway.
    #[test]
    fn relay_thread_takes_a_gateway_datagram_to_host_loopback() {
        let gateway: IpAddr = "100.96.0.1".parse().unwrap();
        round_trip_through_relay(vec![gateway], gateway);
        assert_eq!(
            host_connect_addr(
                &["fd00::1".parse().unwrap()],
                "[fd00::1]:9".parse().unwrap()
            ),
            "[::1]:9".parse().unwrap()
        );
    }

    #[test]
    fn relay_thread_opens_no_host_socket_past_the_flow_limit() {
        const LIMIT: usize = 4;
        let server = HostUdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();

        let reply_wake = Arc::new(WakePipe::new());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let channels = start_udp_relay_with_flow_limit(
            vec![],
            reply_wake,
            Arc::new(move || stop_flag.load(Ordering::Relaxed)),
            LIMIT,
        );

        // The guest picks its own source port, so every datagram here is a
        // new flow to the same destination; an open flow keeps relaying.
        let guest_ports = (40_000..40_000 + 3 * LIMIT as u16).chain([40_000]);
        for port in guest_ports {
            channels
                .to_relay
                .send(UdpDatagram {
                    guest: SocketAddr::from(([100, 96, 0, 2], port)),
                    destination: server_addr,
                    payload: port.to_be_bytes().to_vec(),
                })
                .unwrap();
        }
        channels.relay_thread_wake.wake();

        server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut buf = [0u8; 16];
        let mut host_ports = std::collections::HashSet::new();
        let mut relayed = Vec::new();
        while let Ok((len, peer)) = server.recv_from(&mut buf) {
            host_ports.insert(peer.port());
            relayed.push(u16::from_be_bytes(buf[..len].try_into().unwrap()));
        }
        assert_eq!(host_ports.len(), LIMIT);
        assert_eq!(relayed, [40_000, 40_001, 40_002, 40_003, 40_000]);

        stop.store(true, Ordering::Relaxed);
        channels.relay_thread_wake.wake();
    }

    #[test]
    fn should_relay_respects_dns_carveout_and_policy() {
        let open = EgressPolicy::unrestricted();
        assert!(should_relay_udp(&[], "1.2.3.4:123".parse().unwrap(), &open));
        assert!(!should_relay_udp(&[], "1.2.3.4:53".parse().unwrap(), &open));

        // Public CIDR — a private allow-list entry would be overridden by the
        // egress hard-floor (see egress.rs tests).
        let restricted = EgressPolicy::from_allowed_cidrs(Some(&["8.8.8.0/24".into()]));
        assert!(should_relay_udp(
            &[],
            "8.8.8.3:123".parse().unwrap(),
            &restricted
        ));
        assert!(!should_relay_udp(
            &[],
            "1.2.3.4:123".parse().unwrap(),
            &restricted
        ));
    }
}

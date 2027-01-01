//! Host-side smoltcp runtime for the virtio-net backend.
//!
//! Context
//! =======
//!
//! This file is the in-process "gateway" that sits behind the guest's virtio
//! NIC. It does not configure the guest interface; that already happened inside
//! `smolvm-agent`. Instead, this module:
//! - receives raw Ethernet frames coming out of libkrun
//! - feeds them into smoltcp as if smolvm were the guest's next-hop gateway
//! - forwards guest DNS queries to a host UDP socket
//! - relays guest TCP streams to host `TcpStream`s
//!
//! Conceptually, it plays the role of a tiny virtual router/NAT-side gateway:
//!
//! ```text
//! guest eth0
//!   -> Ethernet frame
//!   -> Frame queues
//!   -> smoltcp Interface (gateway MAC/IP)
//!   -> protocol-specific handling:
//!        - TCP  -> host relay threads
//!        - DNS  -> host UDP socket
//!        - UDP  -> per-flow host socket relay (udp_relay)
//!   -> outbound network
//! ```
//!
//! Poll-loop-centric view:
//!
//! ```text
//! guest_to_host queue
//!   -> VirtioNetworkDevice::stage_next_frame()
//!   -> classify_guest_frame()
//!   -> smoltcp ingress
//!   -> protocol-specific side effects
//!        - TCP SYN  -> create relay/socket state
//!        - DNS UDP  -> gateway UDP socket
//!        - other UDP-> destination-keyed relay socket
//!   -> smoltcp egress
//!   -> host_to_guest queue
//!   -> FrameStream writer
//! ```
//!
//! Runtime control flow:
//!
//! ```text
//! new guest frame         -> guest_wake  -> poll loop
//! host relay has data     -> relay_wake  -> poll loop
//! published host connect  -> relay_wake  -> poll loop
//! smoltcp emitted frames  -> host_wake   -> frame writer
//! ```

use crate::device::VirtioNetworkDevice;
use crate::dns;
use crate::dns_relay::{self, DnsQuery, DnsResponse, DnsTransport};
use crate::egress::EgressPolicy;
use crate::icmp_relay;
use crate::queues::NetworkFrameQueues;
use crate::tcp_listeners::AcceptedTcpConnection;
use crate::tcp_relay::TcpRelayTable;
use crate::udp_relay;
use crate::virtio_net_log;
use smoltcp::iface::{
    Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet,
};
use smoltcp::socket::raw::{
    PacketBuffer as RawPacketBuffer, PacketMetadata as RawPacketMetadata, Socket as RawSocket,
};
use smoltcp::socket::tcp;
use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, Socket as UdpSocket, UdpMetadata};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr,
    IpProtocol, IpVersion, Ipv4Packet, Ipv6ExtHeader, Ipv6Packet, TcpPacket, UdpPacket,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant as StdInstant};

const DNS_SOCKET_PORT: u16 = 53;
const TCP_RELAY_STATS_INTERVAL: Duration = Duration::from_secs(5);
// Room for a burst: 128 concurrent lookups are 256 queries (A and AAAA). The
// queue held 8 queries and 2 KiB of answers, so a burst lost the rest silently
// and each loser waited out the guest resolver's 5 s retry.
const DNS_PACKET_SLOTS: usize = 512;
const DNS_RX_BYTES: usize = 64 * 1024;
const DNS_TX_BYTES: usize = 256 * 1024;
/// Answers held back while the guest-facing DNS socket is full, at most.
const DNS_BACKLOG_MAX: usize = 1024;
/// Poll again this soon while answers are held back.
const DNS_BACKLOG_RETRY: Duration = Duration::from_millis(2);
// DNS-over-TCP to the gateway. Real resolvers (and resolv.conf clients) fall
// back to TCP for truncated answers and EDNS, so the gateway filter must serve
// TCP/53 in addition to UDP/53. A small pool of listening sockets handles
// concurrent connections.
const DNS_TCP_LISTENERS: usize = 4;
const DNS_TCP_RX_BYTES: usize = 4096;
const DNS_TCP_TX_BYTES: usize = 8192;
// Bound how long an idle or stalled connection can hold a listener. Partial
// messages do not extend the deadline (RFC 7766 §6.2.3).
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_TCP_RST_GRACE: Duration = Duration::from_secs(1);
// A length-prefixed DNS message is bounded by a 16-bit length, but the gateway
// only needs to handle ordinary queries/responses; cap to keep buffers small
// and reject a guest that sends a bogus oversized prefix.
const DNS_TCP_MAX_MSG: usize = 4096;
const DEFAULT_IDLE_TIMEOUT_MS: i32 = 100;
/// How often the poll loop refreshes the open-flow summary. Shorter than the
/// launcher's 15 s file flush so a flushed summary is at most this stale.
const FLOW_SUMMARY_INTERVAL: Duration = Duration::from_secs(5);
/// Packet slots per ICMP raw socket buffer (per direction).
const ICMP_PACKET_SLOTS: usize = 16;
/// Payload bytes per ICMP raw socket buffer (per direction).
const ICMP_BUFFER_BYTES: usize = 32 * 1024;

/// Resolved network parameters for one guest NIC.
///
/// These are the host-side parameters for the virtual link. Note that the
/// smoltcp interface is configured with the *gateway* MAC/IP, because the host
/// runtime is acting as the guest-visible gateway endpoint.
#[derive(Debug, Clone, Copy)]
pub struct VirtioPollConfig {
    /// Host-side gateway MAC visible to the guest.
    pub gateway_mac: [u8; 6],
    /// Guest MAC address.
    pub guest_mac: [u8; 6],
    /// Gateway IPv4 address.
    pub gateway_ipv4: Ipv4Addr,
    /// Guest IPv4 address.
    pub guest_ipv4: Ipv4Addr,
    /// IPv4 prefix length of the link the gateway and guest share.
    pub prefix_len4: u8,
    /// Gateway IPv6 (ULA) address.
    pub gateway_ipv6: Ipv6Addr,
    /// Guest IPv6 (ULA) address.
    pub guest_ipv6: Ipv6Addr,
    /// IPv6 prefix length for the virtual link.
    pub prefix_len6: u8,
    /// Upstream resolver the gateway forwards guest DNS queries to.
    pub upstream_dns: Ipv4Addr,
    /// Every upstream resolver, in the order to try them (see
    /// [`crate::GuestNetworkConfig::upstream_resolvers`]).
    pub upstream_resolvers: [Option<IpAddr>; crate::MAX_UPSTREAM_RESOLVERS],
    /// Reads the host's resolvers afresh (see
    /// [`crate::GuestNetworkConfig::upstream_lookup`]).
    pub upstream_lookup: Option<crate::ResolverLookup>,
    /// Dedicated loopback service reachable only at the guest-visible gateway.
    pub host_service: Option<crate::GatewayHostService>,
    /// Host interceptor and the outbound streams routed through it.
    pub intercept: Option<crate::StreamInterception>,
    /// IP-level MTU.
    pub mtu: usize,
}

fn parse_tcp_relay_capacity(value: &str) -> Option<usize> {
    value
        .parse::<usize>()
        .ok()
        .filter(|capacity| (1..=MAX_TCP_RELAY_CAPACITY).contains(capacity))
}

/// Upper bound on `SMOLVM_TCP_RELAY_CAPACITY`: each flow holds a host socket
/// and guest-facing buffers, so even an operator override stays bounded.
const MAX_TCP_RELAY_CAPACITY: usize = 1 << 20;

/// Concurrent guest TCP flows one machine may hold when the operator sets
/// `SMOLVM_TCP_RELAY_CAPACITY`; the default is the relay table's own.
fn tcp_relay_capacity_from_env() -> Option<usize> {
    let value = match std::env::var("SMOLVM_TCP_RELAY_CAPACITY") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return None,
        Err(error) => {
            tracing::warn!(%error, "ignoring invalid SMOLVM_TCP_RELAY_CAPACITY");
            return None;
        }
    };
    match parse_tcp_relay_capacity(&value) {
        Some(capacity) => Some(capacity),
        _ => {
            tracing::warn!(%value, max = MAX_TCP_RELAY_CAPACITY, "SMOLVM_TCP_RELAY_CAPACITY must be between 1 and the max; using default");
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameAction {
    TcpSyn {
        source: SocketAddr,
        destination: SocketAddr,
    },
    /// Any other guest TCP segment: delivered to its flow's own socket set
    /// when it has one, otherwise to the shared set (DNS over TCP, or a
    /// segment for no flow, which smoltcp answers with a reset).
    Tcp {
        source: SocketAddr,
        destination: SocketAddr,
    },
    DnsQuery,
    /// ARP or IPv6 neighbor discovery: TCP flows waiting on the guest's link
    /// address are polled again once it is known.
    Neighbor,
    /// Non-DNS guest UDP, relayed to a host socket (see `udp_relay`).
    UdpFlow {
        destination: SocketAddr,
    },
    /// Destined to another VM on this network's fabric: the raw IP packet is
    /// forwarded to the peer stack and never enters smoltcp (see `fabric`).
    Fabric {
        index: u8,
    },
    Passthrough,
    /// Invalid fragment bounds or headers; do not allocate reassembly state.
    Drop,
}

/// Start the dedicated smoltcp poll thread for the virtio-net backend.
///
/// This creates one long-lived poll loop thread per guest NIC. That thread owns
/// the smoltcp `Interface`, its socket set, and the TCP relay table.
///
/// Ownership boundary:
/// - this thread owns all smoltcp state
/// - relay threads never touch smoltcp sockets directly
/// - frame bridge threads never parse protocols beyond raw Ethernet framing
pub fn start_network_stack(
    queues: Arc<NetworkFrameQueues>,
    config: VirtioPollConfig,
    tcp_receiver: Option<Receiver<AcceptedTcpConnection>>,
    udp_publish: Option<crate::udp_publish::UdpPublishChannels>,
    egress: EgressPolicy,
    fabric: Option<crate::fabric::FabricHandle>,
    #[cfg(unix)] switch: Option<crate::switch::SwitchHandle>,
) -> std::io::Result<JoinHandle<()>> {
    // A restored guest retains TCP state, but this host-side stack is new.
    // Replaying both the port and ISN sequence collides with saved connections
    // and forces a reset followed by the one-second SYN retransmit timer.
    // Obtain entropy here, after a branch/restore, not in saved VM config.
    let mut entropy = [0u8; 10];
    getrandom::fill(&mut entropy)
        .map_err(|error| std::io::Error::other(format!("seed network connections: {error}")))?;
    let sequence_seed = u64::from_ne_bytes(entropy[..8].try_into().unwrap());
    let port_seed = u16::from_ne_bytes(entropy[8..].try_into().unwrap());
    virtio_net_log!(
        "virtio-net: spawning poll thread guest_ip={} gateway_ip={} mtu={}",
        config.guest_ipv4,
        config.gateway_ipv4,
        config.mtu
    );
    thread::Builder::new()
        .name("smolvm-net-poll".into())
        .spawn(move || {
            run_network_stack(
                queues,
                config,
                tcp_receiver,
                udp_publish,
                egress,
                fabric,
                #[cfg(unix)]
                switch,
                sequence_seed,
                port_seed,
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn run_network_stack(
    queues: Arc<NetworkFrameQueues>,
    config: VirtioPollConfig,
    mut tcp_receiver: Option<Receiver<AcceptedTcpConnection>>,
    udp_publish: Option<crate::udp_publish::UdpPublishChannels>,
    egress: EgressPolicy,
    fabric: Option<crate::fabric::FabricHandle>,
    #[cfg(unix)] switch: Option<crate::switch::SwitchHandle>,
    sequence_seed: u64,
    port_seed: u16,
) {
    // Poll loop overview:
    //
    // 1. Drain staged guest Ethernet frames from the guest_to_host queue.
    // 2. Pre-classify them so we can create relay/socket state before smoltcp
    //    consumes the frame.
    // 3. Poll smoltcp ingress/egress.
    // 4. Forward DNS and relay TCP payloads.
    // 5. Sleep in poll(2) on wake pipes until guest frames, relay activity, or
    //    timers require more work.
    //
    // A useful mental model is:
    //
    //   queue input -> classify -> smoltcp -> protocol handling -> queue output
    virtio_net_log!(
        "virtio-net: poll loop started guest_ip={} gateway_ip={}",
        config.guest_ipv4,
        config.gateway_ipv4
    );
    let clock = StdInstant::now();
    let mut device =
        VirtioNetworkDevice::new(queues.clone(), config.mtu).with_egress(egress.clone());
    let mut interface = create_interface(&mut device, &config, sequence_seed);
    let mut sockets = SocketSet::new(vec![]);
    let dns_routing = DnsRouting {
        upstream: config.upstream_dns,
        gateway: config.gateway_ipv4,
        #[cfg(unix)]
        switch: switch.clone(),
    };
    let dns_socket_handle = add_dns_socket(&mut sockets);
    let dns_tcp_handles = add_dns_tcp_sockets(&mut sockets);
    let mut dns_tcp_conns: Vec<DnsTcpConn> = (0..dns_tcp_handles.len())
        .map(|_| DnsTcpConn::default())
        .collect();
    let (icmp4_handle, icmp6_handle) = add_icmp_raw_sockets(&mut sockets);
    // Gateway addresses answer their own pings locally; everything else is
    // relayed out to real host ICMP sockets.
    let gateway_addrs = [
        IpAddr::V4(config.gateway_ipv4),
        IpAddr::V6(config.gateway_ipv6),
        IpAddr::V6(link_local_from_mac(config.gateway_mac)),
    ];
    let relay_wake = Arc::new(queues.relay_wake.clone());
    // One host thread pumps every TCP flow; a flow costs only its host socket.
    let reactor = {
        let shutdown_queues = queues.clone();
        crate::tcp_reactor::RelayReactor::start(
            relay_wake.clone(),
            Arc::new(move || shutdown_queues.is_shutting_down()),
        )
    };
    let mut relays = TcpRelayTable::new(
        tcp_relay_capacity_from_env(),
        egress.clone(),
        gateway_addrs.to_vec(),
        config.host_service,
    )
    .with_published_port_seed(port_seed)
    .with_intercept(config.intercept);
    match reactor {
        Ok(reactor) => relays = relays.with_reactor(reactor),
        Err(error) => virtio_net_log!(
            "virtio-net: could not start the shared TCP relay ({}); each connection gets its own thread",
            error
        ),
    }
    let datagram_egress = if config.intercept.is_some_and(|mode| mode.all_tcp()) {
        egress.deny_all_datagrams()
    } else {
        egress.clone()
    };
    let mut relay_spawn_attempts = 0_u64;
    let mut relay_spawn_successes = 0_u64;
    let mut relay_spawn_failures = 0_u64;
    let mut reported_relay_spawn_failures = 0_u64;
    let mut last_relay_stats = StdInstant::now();
    let mut last_flow_summary: Option<StdInstant> = None;
    let mut udp_sockets = udp_relay::UdpSocketTable::new();
    // Published UDP ports: one gateway-side session per remote client.
    let mut published_udp = crate::udp_publish::PublishedUdpTable::new(
        config.gateway_ipv4,
        config.guest_ipv4,
        port_seed,
    );
    let udp_channels = {
        let shutdown_queues = queues.clone();
        udp_relay::start_udp_relay(
            gateway_addrs.to_vec(),
            relay_wake.clone(),
            Arc::new(move || shutdown_queues.is_shutting_down()),
        )
    };
    let icmp_channels = {
        let shutdown_queues = queues.clone();
        icmp_relay::start_icmp_relay(
            relay_wake.clone(),
            Arc::new(move || shutdown_queues.is_shutting_down()),
        )
    };
    // DNS resolution is offloaded to its own thread so the blocking upstream
    // exchange never stalls this poll loop (which owns every one of the VM's
    // sockets). Egress policy stays here; only the raw forward is offloaded.
    let dns_channels = {
        let shutdown_queues = queues.clone();
        dns_relay::start_dns_relay(
            relay_wake.clone(),
            Arc::new(move || shutdown_queues.is_shutting_down()),
            crate::upstream_list(config.upstream_dns, &config.upstream_resolvers),
            config.upstream_lookup,
        )
    };
    let mut dns_gateway = DnsGateway::new();

    // The smoltcp loop is driven by poller wakeups rather than busy spinning.
    // guest_wake  -> new guest frame or shutdown
    // relay_wake  -> host TCP relay thread produced data or shutdown
    //
    // Both wakes share a single underlying poller (see `NetworkFrameQueues`), so
    // the loop blocks on that one poller and either side unblocks it. The loop
    // re-runs its whole pipeline on every wakeup, so it does not need to know
    // which wake fired.
    let poller = queues.guest_wake.poller().clone();
    let mut events = polling::Events::new();

    loop {
        if queues.is_shutting_down() {
            return;
        }
        let now = smoltcp_now(clock);

        while let Some(frame) = device.stage_next_frame() {
            // The container switch takes packets for other machines on this
            // machine's networks, and answers the guest's ARP for them. It
            // takes every frame of a machine taken off its last network,
            // which has no way out.
            #[cfg(unix)]
            if let Some(handle) = switch.as_ref() {
                match switch_action(frame, handle, config.gateway_mac) {
                    Some(SwitchAction::Forward { src, dst, packet }) => {
                        // Membership is a grant, and a deny wins over it.
                        if !egress.denies_peer_packet(&packet) {
                            handle.forward(src, dst, packet);
                        }
                        device.drop_staged_frame();
                        continue;
                    }
                    Some(SwitchAction::Reply(reply)) => {
                        if queues.host_to_guest.push(reply).is_ok() {
                            queues.host_wake.wake();
                        }
                        device.drop_staged_frame();
                        continue;
                    }
                    Some(SwitchAction::Drop) => {
                        device.drop_staged_frame();
                        continue;
                    }
                    None => {}
                }
            }
            // We inspect the frame before giving it to smoltcp because certain
            // flows need side effects first:
            // - TCP SYN: pre-create a matching smoltcp socket + relay entry
            // - DNS UDP: allow through for gateway-side forwarding
            // - other UDP: pre-create the destination-keyed relay socket
            let action =
                classify_guest_frame(frame, &gateway_addrs, fabric.as_ref().map(|f| f.own_index));
            // Copy the IP packet (everything after the 14-byte Ethernet
            // header) out while the staged frame is still borrowed; the
            // fabric arm below needs it after the device is touched again.
            let fabric_payload = match action {
                FrameAction::Fabric { .. } if frame.len() > 14 => Some(frame[14..].to_vec()),
                _ => None,
            };
            match action {
                FrameAction::Drop => device.drop_staged_frame(),
                FrameAction::Fabric { index } => {
                    if let (Some(handle), Some(packet)) = (fabric.as_ref(), fabric_payload) {
                        // The peer stack re-frames the packet for its own
                        // guest; smoltcp never sees this frame. Membership is
                        // a grant, and a deny wins over it.
                        if !egress.denies_peer_packet(&packet) {
                            handle.forward(index, packet);
                        }
                    }
                    device.drop_staged_frame();
                }
                FrameAction::TcpSyn {
                    source,
                    destination,
                } => {
                    tracing::debug!(
                        "virtio-net: guest TCP SYN source={} destination={}",
                        source,
                        destination
                    );
                    if !relays.has_socket_for(&source, &destination) {
                        relays.create_tcp_socket(source, destination);
                    }
                    // No flow (refused or denied): the shared set has no socket
                    // for it either, so smoltcp answers the SYN with a reset.
                    let result = match relays.flow_for(source, destination) {
                        Some(flow) => relays.ingress(flow, &mut interface, &mut device, now),
                        None => interface.poll_ingress_single(now, &mut device, &mut sockets),
                    };
                    if matches!(result, PollIngressSingleResult::None) {
                        device.drop_staged_frame();
                    }
                }
                FrameAction::Tcp {
                    source,
                    destination,
                } => {
                    let result = match relays.flow_for(source, destination) {
                        Some(flow) => relays.ingress(flow, &mut interface, &mut device, now),
                        None => interface.poll_ingress_single(now, &mut device, &mut sockets),
                    };
                    if matches!(result, PollIngressSingleResult::None) {
                        device.drop_staged_frame();
                    }
                }
                FrameAction::Neighbor => {
                    if matches!(
                        interface.poll_ingress_single(now, &mut device, &mut sockets),
                        PollIngressSingleResult::None
                    ) {
                        device.drop_staged_frame();
                    }
                    relays.touch_all();
                }
                FrameAction::DnsQuery | FrameAction::Passthrough => {
                    if matches!(
                        interface.poll_ingress_single(now, &mut device, &mut sockets),
                        PollIngressSingleResult::None
                    ) {
                        device.drop_staged_frame();
                    }
                }
                FrameAction::UdpFlow { destination }
                    if published_udp.is_session_endpoint(destination) =>
                {
                    // The guest answering a published-port client: deliver it to
                    // that client's session socket. Not egress, so no policy.
                    if matches!(
                        interface.poll_ingress_single(now, &mut device, &mut sockets),
                        PollIngressSingleResult::None
                    ) {
                        device.drop_staged_frame();
                    }
                }
                FrameAction::UdpFlow { destination }
                    if published_udp.is_ended_session(destination) =>
                {
                    // A late answer to a published-port client whose session
                    // ended: nothing to deliver it to, and not a flow to relay.
                    device.drop_staged_frame();
                }
                FrameAction::UdpFlow { destination } => {
                    // Same egress policy as TCP; a denied destination's datagram
                    // is silently dropped (a guest sees a normal UDP black hole),
                    // but the denial is recorded in the boot log — these lines are
                    // the machine's egress audit trail (`read_egress_denials`).
                    let mut relay_allowed =
                        udp_relay::should_relay_udp(&gateway_addrs, destination, &datagram_egress);
                    if !relay_allowed && destination.port() != 53 {
                        egress.record_denial("sendto", &destination);
                    }
                    // A `block` entry drops the datagram like a denial, recorded
                    // only as the watchlist match. The list is re-read while the
                    // machine runs, so every datagram is judged against it, not
                    // only the one that opens the destination's socket; a
                    // destination blocked since then loses that socket, and
                    // with it the replies still on their way to the guest.
                    if relay_allowed && egress.observe_destination(destination) {
                        relay_allowed = false;
                        udp_sockets.remove_socket(destination, &mut sockets);
                    }
                    // Audit only what is actually relayed, after the watchlist had
                    // its say; an audit that cannot be written fails closed.
                    if relay_allowed {
                        relay_allowed = datagram_egress
                            .record_decision("udp", "allow", &destination, "local_policy")
                            .is_ok();
                    }
                    if relay_allowed && udp_sockets.ensure_socket(destination, &mut sockets) {
                        if matches!(
                            interface.poll_ingress_single(now, &mut device, &mut sockets),
                            PollIngressSingleResult::None
                        ) {
                            device.drop_staged_frame();
                        }
                    } else {
                        device.drop_staged_frame();
                    }
                }
            }
        }

        if let Some(channels) = &udp_publish {
            published_udp.deliver_inbound(&mut sockets, &channels.from_host);
        }

        let published_tcp_backlog = relay_accepted_tcp_connection(
            &mut tcp_receiver,
            &mut relays,
            &mut interface,
            config.gateway_ipv4,
            config.guest_ipv4,
        );

        // First egress pass: let smoltcp emit any packets caused by the most
        // recent ingress work before we service higher-level relays.
        flush_interface_egress(&mut interface, &mut device, &mut sockets, now);
        interface.poll_maintenance(now);
        wake_guest_if_needed(&queues, &device);

        // Service the TCP flows with work: payloads to and from their host
        // relays, their output to the guest, and their timers.
        let new_connections = relays.service(&mut interface, &mut device, now);
        wake_guest_if_needed(&queues, &device);
        // Exchange guest DNS queries and answers with the offload thread (or
        // answer blocked queries locally), without blocking on the resolver.
        let mut woke_dns = false;
        woke_dns |= dispatch_dns_udp(
            dns_socket_handle,
            &mut sockets,
            &egress,
            &dns_routing,
            &mut dns_gateway,
            &dns_channels.to_relay,
        );
        // Deliver first so a TCP connection can drain the answer and service
        // its next buffered query in the same poll-loop turn.
        deliver_dns_responses(
            dns_socket_handle,
            &dns_tcp_handles,
            &mut dns_tcp_conns,
            &mut sockets,
            &egress,
            &mut dns_gateway,
            &dns_channels.from_relay,
        );
        woke_dns |= process_dns_tcp(
            &dns_tcp_handles,
            &mut dns_tcp_conns,
            &mut sockets,
            &egress,
            &dns_routing,
            &mut dns_gateway,
            &dns_channels.to_relay,
        );
        if woke_dns {
            dns_channels.relay_thread_wake.wake();
        }

        // General UDP: forward staged guest datagrams to the relay thread,
        // deliver any replies it produced, and expire idle destination sockets.
        if udp_sockets.drain_to_relay(&mut sockets, &udp_channels.to_relay) {
            udp_channels.relay_thread_wake.wake();
        }
        udp_sockets.deliver_replies(&mut sockets, &udp_channels.from_relay);
        udp_sockets.expire_idle(&mut sockets);
        if let Some(channels) = &udp_publish {
            if published_udp.drain_to_host(&mut sockets, &channels.to_host) {
                channels.host_wake.wake();
            }
            published_udp.expire_idle(&mut sockets);
        }

        // ICMP echo: the raw sockets captured any guest echo requests during
        // ingress above. Forward external pings to the relay (answering gateway
        // pings locally), then send back any replies it produced.
        let mut woke_icmp = false;
        woke_icmp |= drain_icmp_echo(
            &mut sockets,
            icmp4_handle,
            false,
            &datagram_egress,
            &gateway_addrs,
            &icmp_channels.to_relay,
        );
        woke_icmp |= drain_icmp_echo(
            &mut sockets,
            icmp6_handle,
            true,
            &datagram_egress,
            &gateway_addrs,
            &icmp_channels.to_relay,
        );
        if woke_icmp {
            icmp_channels.relay_thread_wake.wake();
        }
        deliver_icmp_replies(
            &mut sockets,
            icmp4_handle,
            icmp6_handle,
            &icmp_channels.from_relay,
        );

        // Once the guest-side TCP handshake is established inside smoltcp, we
        // can spawn the corresponding host relay thread.
        for connection in new_connections {
            relay_spawn_attempts = relay_spawn_attempts.saturating_add(1);
            if relays.start_relay(connection, relay_wake.clone()).is_ok() {
                relay_spawn_successes = relay_spawn_successes.saturating_add(1);
            } else {
                relay_spawn_failures = relay_spawn_failures.saturating_add(1);
            }
        }

        // Open-flow telemetry for the machine list, taken from the relay
        // table on a slow cadence so the per-packet path stays untouched.
        if last_flow_summary.is_none_or(|at| at.elapsed() >= FLOW_SUMMARY_INTERVAL) {
            let taken = StdInstant::now();
            queues.publish_flow_summary(relays.flow_summary(taken));
            last_flow_summary = Some(taken);
        }

        let relay_table_under_pressure =
            relays.active_connections() >= relays.capacity().saturating_mul(3) / 4;
        let has_new_spawn_failure = relay_spawn_failures != reported_relay_spawn_failures;
        if (relay_table_under_pressure || has_new_spawn_failure)
            && last_relay_stats.elapsed() >= TCP_RELAY_STATS_INTERVAL
        {
            virtio_net_log!(
                "virtio-net: TCP relay stats active={} capacity={} spawn_attempts={} spawn_successes={} spawn_failures={}",
                relays.active_connections(),
                relays.capacity(),
                relay_spawn_attempts,
                relay_spawn_successes,
                relay_spawn_failures
            );
            reported_relay_spawn_failures = relay_spawn_failures;
            last_relay_stats = StdInstant::now();
        }

        // Second egress pass: DNS responses or relay data may have queued more
        // packets for the guest.
        flush_interface_egress(&mut interface, &mut device, &mut sockets, now);
        rearm_dns_tcp_sockets(&dns_tcp_handles, &mut dns_tcp_conns, &mut sockets);
        wake_guest_if_needed(&queues, &device);

        let shared_delay = interface
            .poll_delay(now, &sockets)
            .map(|d| d.total_millis());
        let flow_delay = relays
            .next_timer()
            .map(|at| at.saturating_sub(now.total_millis()).max(0) as u64);
        let timeout = match (shared_delay, flow_delay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
        .map(|millis| Duration::from_millis(millis.min(u32::MAX as u64)));
        let timeout = match timeout {
            Some(timeout) => Some(timeout),
            None => Some(Duration::from_millis(DEFAULT_IDLE_TIMEOUT_MS as u64)),
        };
        // Held-back DNS answers go out as soon as the socket drains.
        let timeout = if dns_gateway.backlog.is_empty() {
            timeout
        } else {
            timeout.map(|t| t.min(DNS_BACKLOG_RETRY))
        };
        let dns_tcp_delay = dns_tcp_conns
            .iter()
            .filter_map(|conn| conn.deadline)
            .min()
            .map(|deadline| deadline.saturating_duration_since(StdInstant::now()));
        let timeout = timeout.into_iter().chain(dns_tcp_delay).min();
        // Accepted published connections left for the next pass are taken on
        // at once; the wake that announced them may already be spent.
        let timeout = if published_tcp_backlog {
            Some(Duration::ZERO)
        } else {
            timeout
        };

        // Block until either wake notifies the shared poller or the timeout
        // elapses. The wakes are notify-only, so no events are reported; the
        // loop re-runs unconditionally on the next iteration.
        events.clear();
        let _ = poller.wait(&mut events, timeout);
    }
}

fn create_interface(
    device: &mut VirtioNetworkDevice,
    config: &VirtioPollConfig,
    sequence_seed: u64,
) -> Interface {
    // This interface models the host-side gateway endpoint, not the guest NIC.
    //
    // Equivalent conceptual state:
    //   MAC: config.gateway_mac
    //   IP : config.gateway_ipv4/prefix_len4 (a /30 unless the link is wider)
    //        config.gateway_ipv6/64 (ULA) + fe80 link-local
    //
    // The guest IP exists as a peer on the same virtual link; it is not an
    // address owned by this interface.
    let mut interface_config = Config::new(HardwareAddress::Ethernet(EthernetAddress(
        config.gateway_mac,
    )));
    interface_config.random_seed = sequence_seed;
    let mut interface = Interface::new(interface_config, device, Instant::ZERO);
    interface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(
                IpAddress::Ipv4(config.gateway_ipv4),
                config.prefix_len4.clamp(1, 30),
            ))
            .expect("failed to add gateway IPv4 address");
        addresses
            .push(IpCidr::new(
                IpAddress::Ipv6(config.gateway_ipv6),
                config.prefix_len6,
            ))
            .expect("failed to add gateway IPv6 address");
        // RFC-clean NDP wants a link-local peer on the segment; derive the
        // standard EUI-64 link-local from the gateway MAC so the guest kernel
        // can talk NDP to fe80::… as well as to the ULA.
        addresses
            .push(IpCidr::new(
                IpAddress::Ipv6(link_local_from_mac(config.gateway_mac)),
                64,
            ))
            .expect("failed to add gateway IPv6 link-local address");
    });
    // The interface acts as the gateway and may need to answer packets for
    // destinations other than its directly assigned IP, so the route table and
    // "any IP" mode are opened up accordingly.
    interface
        .routes_mut()
        .add_default_ipv4_route(config.gateway_ipv4)
        .expect("failed to add default IPv4 route");
    interface
        .routes_mut()
        .add_default_ipv6_route(config.gateway_ipv6)
        .expect("failed to add default IPv6 route");
    interface.set_any_ip(true);
    interface
}

/// Derive the EUI-64 IPv6 link-local address for a MAC (RFC 4291 appendix A):
/// flip the universal/local bit, insert `ff:fe` in the middle.
fn link_local_from_mac(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        u16::from_be_bytes([mac[0] ^ 0x02, mac[1]]),
        u16::from_be_bytes([mac[2], 0xff]),
        u16::from_be_bytes([0xfe, mac[3]]),
        u16::from_be_bytes([mac[4], mac[5]]),
    )
}

/// add_dns_socket is adding an UDP socket inside smoltcp, so that the guest DNS packet will
/// hit this socket first. It is then proxied to the resolver. Note that this will not cause
/// a host side :53 collesion, because the smoltcp Interface, SocketSet is per VM, and the
/// gateway:53 is for that set of Interface and SocketSet, it is not bind to a host-kernel UDP socket.
///
/// The bind is wildcard (port-only) on purpose: combined with `set_any_ip`, every
/// guest UDP datagram to port 53 — whatever its destination address or family
/// (the v4 gateway, the v6 gateway, or an external resolver IP) — lands on this
/// socket and is answered from that same destination address. That transparently
/// intercepts hardcoded external resolvers too, matching TSI's DNS handling.
fn add_dns_socket(sockets: &mut SocketSet<'_>) -> SocketHandle {
    let rx_meta = vec![PacketMetadata::EMPTY; DNS_PACKET_SLOTS];
    let tx_meta = vec![PacketMetadata::EMPTY; DNS_PACKET_SLOTS];
    let rx_buffer = PacketBuffer::new(rx_meta, vec![0u8; DNS_RX_BYTES]);
    let tx_buffer = PacketBuffer::new(tx_meta, vec![0u8; DNS_TX_BYTES]);
    let mut socket = UdpSocket::new(rx_buffer, tx_buffer);
    socket
        .bind(smoltcp::wire::IpListenEndpoint {
            addr: None,
            port: DNS_SOCKET_PORT,
        })
        .expect("failed to bind gateway DNS socket");
    sockets.add(socket)
}

/// Add the two raw IP sockets that capture guest ICMP echo traffic.
///
/// A `raw::Socket` receives a copy of every matching IP packet *before* the
/// interface's "is this addressed to me?" check, so these capture the guest's
/// echo requests even though their destination is some external host. The same
/// sockets carry the relayed echo *replies* back out, fully addressed (source =
/// the pinged host), letting smoltcp own the Ethernet framing and ARP/NDP.
fn add_icmp_raw_sockets(sockets: &mut SocketSet<'_>) -> (SocketHandle, SocketHandle) {
    fn raw_socket(version: IpVersion, protocol: IpProtocol) -> RawSocket<'static> {
        let rx = RawPacketBuffer::new(
            vec![RawPacketMetadata::EMPTY; ICMP_PACKET_SLOTS],
            vec![0u8; ICMP_BUFFER_BYTES],
        );
        let tx = RawPacketBuffer::new(
            vec![RawPacketMetadata::EMPTY; ICMP_PACKET_SLOTS],
            vec![0u8; ICMP_BUFFER_BYTES],
        );
        RawSocket::new(Some(version), Some(protocol), rx, tx)
    }

    let v4 = sockets.add(raw_socket(IpVersion::Ipv4, IpProtocol::Icmp));
    let v6 = sockets.add(raw_socket(IpVersion::Ipv6, IpProtocol::Icmpv6));
    (v4, v6)
}

/// Drain guest echo requests captured on one ICMP raw socket. Gateway-destined
/// pings are answered locally (the gateway *is* the source), external ones are
/// forwarded to the relay thread subject to egress policy, and denied
/// destinations are dropped. Returns true if anything was sent to the relay.
fn drain_icmp_echo(
    sockets: &mut SocketSet<'_>,
    handle: SocketHandle,
    is_ipv6: bool,
    egress: &EgressPolicy,
    gateway_addrs: &[IpAddr],
    to_relay: &SyncSender<icmp_relay::IcmpEcho>,
) -> bool {
    // Phase 1: drain received requests into owned values so the socket can be
    // re-borrowed below to emit local gateway replies.
    let mut echoes = Vec::new();
    {
        let socket = sockets.get_mut::<RawSocket>(handle);
        while socket.can_recv() {
            let Ok(packet) = socket.recv() else {
                break;
            };
            let parsed = if is_ipv6 {
                icmp_relay::parse_guest_echo_v6(packet)
            } else {
                icmp_relay::parse_guest_echo_v4(packet)
            };
            if let Some(echo) = parsed {
                echoes.push(echo);
            }
        }
    }

    // Phase 2: route each echo.
    let mut woke = false;
    let mut local_replies = Vec::new();
    for echo in echoes {
        if gateway_addrs.contains(&echo.destination) {
            if egress
                .record_decision("icmp", "allow", &echo.destination, "internal_gateway")
                .is_ok()
            {
                local_replies.push(echo);
            }
        } else if !icmp_relay::should_relay_icmp(echo.destination, egress) {
            egress.record_denial("icmp", &echo.destination);
        } else if egress.observe_echo(echo.destination) {
            // A `block` entry drops the echo like a denial, recorded only as
            // the watchlist match.
        } else if egress
            .record_decision("icmp", "allow", &echo.destination, "local_policy")
            .is_ok()
        {
            match to_relay.try_send(echo) {
                Ok(()) => woke = true,
                Err(TrySendError::Full(_)) => {
                    virtio_net_log!("virtio-net: dropping guest ICMP echo (relay queue full)");
                }
                Err(TrySendError::Disconnected(_)) => return woke,
            }
        } else {
            egress.record_denial("icmp", &echo.destination);
        }
    }

    // Phase 3: answer gateway pings straight back out the raw socket.
    if !local_replies.is_empty() {
        let socket = sockets.get_mut::<RawSocket>(handle);
        for reply in local_replies {
            let frame = if is_ipv6 {
                icmp_relay::build_echo_reply_v6(&reply)
            } else {
                icmp_relay::build_echo_reply_v4(&reply)
            };
            if let Some(frame) = frame {
                let _ = socket.send_slice(&frame);
            }
        }
    }
    woke
}

/// Deliver echo replies produced by the relay thread, sending each as a
/// fully-addressed IP packet (source = the pinged host) out the matching raw
/// socket so smoltcp frames it back to the guest.
fn deliver_icmp_replies(
    sockets: &mut SocketSet<'_>,
    icmp4_handle: SocketHandle,
    icmp6_handle: SocketHandle,
    from_relay: &Receiver<icmp_relay::IcmpEcho>,
) {
    while let Ok(reply) = from_relay.try_recv() {
        let (handle, frame) = match reply.guest {
            IpAddr::V4(_) => (icmp4_handle, icmp_relay::build_echo_reply_v4(&reply)),
            IpAddr::V6(_) => (icmp6_handle, icmp_relay::build_echo_reply_v6(&reply)),
        };
        let Some(frame) = frame else {
            continue;
        };
        let socket = sockets.get_mut::<RawSocket>(handle);
        if socket.send_slice(&frame).is_err() {
            virtio_net_log!(
                "virtio-net: dropping ICMP reply to {} (raw socket buffer full)",
                reply.guest
            );
        }
    }
}

/// Accepted published connections taken on per pass of the poll loop, so a
/// client connecting in a loop cannot keep the rest of the machine's traffic
/// waiting (the acceptor's `ACCEPT_BATCH`, on the consuming side).
const PUBLISH_ACCEPTS_PER_PASS: usize = 64;

/// Receive the accepted TCP connection from the tcp_channel, and then relay it to
/// the TcpRelayTable where the TCP network packets will be relayed to the guest.
///
/// Takes at most [`PUBLISH_ACCEPTS_PER_PASS`] connections; true when it stopped
/// there, so more may be queued and the caller must not block before its next
/// pass.
fn relay_accepted_tcp_connection(
    tcp_receiver: &mut Option<Receiver<AcceptedTcpConnection>>,
    relays: &mut TcpRelayTable,
    interface: &mut Interface,
    gateway_ipv4: Ipv4Addr,
    guest_ipv4: Ipv4Addr,
) -> bool {
    // Published-port model:
    //
    // host client -> accepted host TcpStream
    //             -> create guest-facing smoltcp socket from gateway_ip:ephemeral
    //             -> guest sees a normal inbound TCP connection to guest_port
    //             -> once Established, the relay thread bridges payloads
    //
    // The guest does not see the original host peer address here. This path is
    // effectively a small userspace TCP proxy/NAT at the gateway boundary.
    let mut disconnected = false;
    let mut taken = 0;

    if let Some(receiver) = tcp_receiver.as_mut() {
        while taken < PUBLISH_ACCEPTS_PER_PASS {
            match receiver.try_recv() {
                Ok(connection) => {
                    taken += 1;
                    let guest_destination =
                        SocketAddr::new(std::net::IpAddr::V4(guest_ipv4), connection.guest_port);
                    tracing::debug!(
                        "virtio-net: accepted published TCP connection peer={} host_port={} guest_destination={}",
                        connection.peer_addr,
                        connection.host_port,
                        guest_destination
                    );
                    if !relays.create_published_socket(
                        interface,
                        gateway_ipv4,
                        guest_destination,
                        connection.stream,
                    ) {
                        tracing::warn!(
                            host_port = connection.host_port,
                            guest_port = connection.guest_port,
                            peer_addr = %connection.peer_addr,
                            "dropping published TCP connection because the guest relay path could not be created"
                        );
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
    }

    if disconnected {
        *tcp_receiver = None;
    }
    taken == PUBLISH_ACCEPTS_PER_PASS
}

/// Bound on outstanding forwarded DNS queries (UDP context) awaiting an answer
/// from the offload thread. Every enqueued query eventually yields a response
/// (answer or timeout) that clears its entry, so this is only a safety ceiling
/// against a wedged relay; DNS volume is far below it in practice.
const MAX_PENDING_DNS: usize = 512;

/// Poll-loop-side DNS state: the id generator and the reply context for each
/// in-flight *UDP* query. TCP context lives on the owning [`DnsTcpConn`]
/// (`awaiting`), since a DNS/TCP query is pinned to one listener socket.
struct DnsGateway {
    next_id: u64,
    pending_udp: HashMap<u64, PendingDnsUdp>,
    /// UDP answers the guest-facing socket had no room for yet, oldest first.
    /// Dropping one would cost the guest a full resolver timeout.
    backlog: VecDeque<(Vec<u8>, UdpMetadata)>,
}

/// The guest-reply context we must remember while a UDP query is off-thread.
struct PendingDnsUdp {
    endpoint: smoltcp::wire::IpEndpoint,
    local_address: Option<IpAddress>,
    learn: Learn,
}

impl DnsGateway {
    fn new() -> Self {
        Self {
            next_id: 0,
            pending_udp: HashMap::new(),
            backlog: VecDeque::new(),
        }
    }

    /// Queue `answer` for the guest: straight into the socket when nothing is
    /// held back and it fits, otherwise behind the held-back answers.
    fn send_udp(&mut self, socket: &mut UdpSocket<'_>, answer: Vec<u8>, meta: UdpMetadata) {
        self.flush_backlog(socket);
        if self.backlog.is_empty() && socket.send_slice(&answer, meta).is_ok() {
            return;
        }
        if self.backlog.len() >= DNS_BACKLOG_MAX {
            virtio_net_log!("virtio-net: dropping DNS answer (guest socket backlog full)");
            return;
        }
        self.backlog.push_back((answer, meta));
    }

    /// Move held-back answers into the socket while it has room.
    fn flush_backlog(&mut self, socket: &mut UdpSocket<'_>) {
        while let Some((answer, meta)) = self.backlog.front() {
            if socket.send_slice(answer, *meta).is_err() {
                return;
            }
            self.backlog.pop_front();
        }
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }
}

/// Where guest DNS answers come from: the upstream resolver queries are
/// forwarded to, and the gateway address answered for the gateway's own name.
#[derive(Clone)]
struct DnsRouting {
    upstream: Ipv4Addr,
    gateway: Ipv4Addr,
    /// The container switch, whose networks' names this machine resolves.
    #[cfg(unix)]
    switch: Option<crate::switch::SwitchHandle>,
}

/// The decision for a single guest DNS query, made on the poll thread using the
/// egress allow-host policy (no host I/O). Mirrors the previous inline filter.
enum DnsDecision {
    /// Answer the guest immediately with these raw DNS message bytes
    /// (blocked -> NXDOMAIN, unparseable -> SERVFAIL).
    Immediate(Vec<u8>),
    /// Forward the query upstream via the offload thread; `learn` says what the
    /// answer's A/AAAA IPs are kept for when it returns.
    Forward { learn: Learn },
}

/// What the addresses in a DNS answer are kept for.
#[derive(Clone, Copy)]
struct Learn {
    /// The egress allow-list admits them.
    allow: bool,
    /// The egress counter leaves out what is sent to them.
    uncount: bool,
}

impl Learn {
    fn keep(self, egress: &EgressPolicy, answer: &[u8]) {
        if self.allow {
            egress.learn_dns_answer(answer);
        }
        if self.uncount {
            egress.learn_uncounted(answer);
        }
    }
}

/// Classify a query under the allow-host policy. When the DNS filter is
/// inactive everything is forwarded (no learning); otherwise only allow-listed
/// names are forwarded and learned, others get NXDOMAIN and unparseable ones
/// SERVFAIL. Identical policy to the old `filtered_dns_response`.
///
/// The gateway's own name is answered before the filter runs: it names
/// gateway-internal plumbing, not egress, so it must resolve even under a
/// strict allow-host policy.
fn classify_dns_query(query: &[u8], egress: &EgressPolicy, routing: &DnsRouting) -> DnsDecision {
    let gateway_ipv4 = routing.gateway;
    // Every decision below is about the question name, so it has to be the
    // name the resolver is asked. One read through a compression pointer
    // comes from outside the question, where the next hop may read other
    // bytes; no resolver sends that, and it is refused before anything else.
    if dns::question_is_compressed(query) {
        return DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_SERVFAIL));
    }
    // A watchlist match is recorded; a `block` entry also answers the name as
    // nonexistent, so the guest sees an ordinary failed lookup. Otherwise the
    // policy below decides exactly as it would without a watchlist.
    if egress.watching() {
        match dns::question_name(query) {
            Some(name) => {
                if egress.observe_dns(&name) {
                    return DnsDecision::Immediate(dns::error_response(
                        query,
                        dns::DNS_RCODE_NXDOMAIN,
                    ));
                }
            }
            // A question the gateway cannot read may be one the resolver can,
            // so it is never forwarded past a list that blocks names.
            None => {
                let resolver = SocketAddr::new(IpAddr::V4(gateway_ipv4), DNS_SOCKET_PORT);
                if egress.observe_unreadable_dns(resolver) {
                    return DnsDecision::Immediate(dns::error_response(
                        query,
                        dns::DNS_RCODE_SERVFAIL,
                    ));
                }
            }
        }
    }
    if let Some(name) = dns::question_name(query)
        .and_then(|n| dns::normalize_hostname(&n))
        .filter(|n| dns::is_gateway_hostname(n))
    {
        if egress
            .record_decision("dns", "allow", &name, "internal_gateway")
            .is_err()
        {
            return DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_SERVFAIL));
        }
        return DnsDecision::Immediate(dns::gateway_response(query, gateway_ipv4));
    }
    // Names of the machines on this machine's networks are the switch's to
    // answer, before any upstream resolver: they exist only here.
    #[cfg(unix)]
    if let Some(switch) = routing.switch.as_ref() {
        if let Some(ips) = dns::question_name(query)
            .and_then(|n| dns::normalize_hostname(&n))
            .and_then(|n| switch.lookup(&n))
        {
            return DnsDecision::Immediate(dns::addresses_response(
                query,
                &ips,
                crate::switch::NAME_TTL_SECS,
            ));
        }
    }
    if !egress.dns_filter_active() {
        let name = dns::question_name(query).unwrap_or_default();
        if egress
            .record_decision("dns", "allow", &name, "local_policy")
            .is_err()
        {
            return DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_SERVFAIL));
        }
        return DnsDecision::Forward {
            learn: Learn {
                allow: false,
                uncount: egress.uncounted_query(query),
            },
        };
    }
    match dns::question_name(query) {
        // Addresses are learned from the answer, so the question must be a
        // plain query: a message already carrying records could have them
        // echoed back by a resolver that answers malformed input in kind, and
        // a zone transfer is answered with the records of other names.
        Some(_) if !dns::is_plain_query(query) => {
            DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_SERVFAIL))
        }
        Some(name) if egress.hostname_allowed(&name) => DnsDecision::Forward {
            learn: Learn {
                allow: true,
                uncount: egress.uncounted_query(query),
            },
        },
        Some(name) => {
            virtio_net_log!(
                "virtio-net: blocking DNS query by allow-host policy name={}",
                name
            );
            // Standardized marker for the egress audit trail (`read_egress_denials`).
            egress.record_denial("resolve", &name);
            DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_NXDOMAIN))
        }
        None => DnsDecision::Immediate(dns::error_response(query, dns::DNS_RCODE_SERVFAIL)),
    }
}

/// Drain guest UDP/53 queries out of the gateway socket. Blocked queries are
/// answered inline (no host I/O); allowed queries are handed to the DNS offload
/// thread and their reply context remembered. Returns true if anything was
/// enqueued (the caller then wakes the relay thread). Never blocks upstream.
fn dispatch_dns_udp(
    dns_socket_handle: SocketHandle,
    sockets: &mut SocketSet<'_>,
    egress: &EgressPolicy,
    routing: &DnsRouting,
    gateway: &mut DnsGateway,
    to_relay: &SyncSender<DnsQuery>,
) -> bool {
    let mut queued = false;
    let socket = sockets.get_mut::<UdpSocket>(dns_socket_handle);
    while socket.can_recv() {
        // Copy out the query and the Copy reply-context fields, releasing the
        // recv borrow before we may re-borrow the socket to answer inline.
        let (query, endpoint, local_address) = match socket.recv() {
            Ok((q, m)) => (q.to_vec(), m.endpoint, m.local_address),
            Err(_) => break,
        };
        match classify_dns_query(&query, egress, routing) {
            DnsDecision::Immediate(response) => {
                let response_meta = UdpMetadata {
                    endpoint,
                    local_address,
                    meta: Default::default(),
                };
                gateway.send_udp(socket, response, response_meta);
            }
            DnsDecision::Forward { learn } => {
                if gateway.pending_udp.len() >= MAX_PENDING_DNS {
                    virtio_net_log!("virtio-net: dropping guest DNS query (pending table full)");
                    continue;
                }
                let id = gateway.next_id();
                gateway.pending_udp.insert(
                    id,
                    PendingDnsUdp {
                        endpoint,
                        local_address,
                        learn,
                    },
                );
                match to_relay.try_send(DnsQuery {
                    id,
                    transport: DnsTransport::Udp,
                    upstream: routing.upstream,
                    query,
                }) {
                    Ok(()) => queued = true,
                    Err(TrySendError::Full(_)) => {
                        gateway.pending_udp.remove(&id);
                        virtio_net_log!("virtio-net: dropping guest DNS query (relay queue full)");
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        gateway.pending_udp.remove(&id);
                        return queued;
                    }
                }
            }
        }
    }
    queued
}

/// Deliver answers produced by the DNS offload thread back into the guest-facing
/// smoltcp sockets. UDP answers are matched by id to their remembered reply
/// context; TCP answers are matched to the listener whose connection is awaiting
/// that id. A `None` answer (upstream error/timeout) is dropped for UDP (the
/// guest sees a normal DNS timeout) and closes the TCP connection empty-handed.
fn deliver_dns_responses(
    dns_socket_handle: SocketHandle,
    dns_tcp_handles: &[SocketHandle],
    dns_tcp_conns: &mut [DnsTcpConn],
    sockets: &mut SocketSet<'_>,
    egress: &EgressPolicy,
    gateway: &mut DnsGateway,
    from_relay: &Receiver<DnsResponse>,
) {
    gateway.flush_backlog(sockets.get_mut::<UdpSocket>(dns_socket_handle));
    while let Ok(response) = from_relay.try_recv() {
        if let Some(pending) = gateway.pending_udp.remove(&response.id) {
            if let Some(answer) = response.answer {
                pending.learn.keep(egress, &answer);
                let socket = sockets.get_mut::<UdpSocket>(dns_socket_handle);
                let response_meta = UdpMetadata {
                    endpoint: pending.endpoint,
                    local_address: pending.local_address,
                    meta: Default::default(),
                };
                gateway.send_udp(socket, answer, response_meta);
            }
            continue;
        }

        // Otherwise it is a DNS/TCP answer: find the awaiting listener.
        for (handle, conn) in dns_tcp_handles.iter().zip(dns_tcp_conns.iter_mut()) {
            let Some(pending) = conn.awaiting.filter(|pending| pending.id == response.id) else {
                continue;
            };
            conn.awaiting = None;
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            if socket.may_send() {
                let now = StdInstant::now();
                if let Some(answer) = response.answer {
                    pending.learn.keep(egress, &answer);
                    frame_dns_tcp_response(conn, &answer);
                    conn.deadline = Some(now + DNS_TCP_IDLE_TIMEOUT);
                } else {
                    conn.close(socket, now);
                }
            }
            break;
        }
    }
}

/// Append a framed (2-byte length prefix + message) DNS response to a
/// connection's pending TX buffer.
fn frame_dns_tcp_response(conn: &mut DnsTcpConn, response: &[u8]) {
    if let Ok(resp_len) = u16::try_from(response.len()) {
        conn.tx.extend_from_slice(&resp_len.to_be_bytes());
        conn.tx.extend_from_slice(response);
    }
}

/// Create the pool of smoltcp TCP listening sockets bound to the gateway's
/// port 53. Each accepts one DNS-over-TCP connection at a time.
fn add_dns_tcp_sockets(sockets: &mut SocketSet<'_>) -> Vec<SocketHandle> {
    (0..DNS_TCP_LISTENERS)
        .map(|_| {
            let rx_buffer = tcp::SocketBuffer::new(vec![0u8; DNS_TCP_RX_BYTES]);
            let tx_buffer = tcp::SocketBuffer::new(vec![0u8; DNS_TCP_TX_BYTES]);
            let mut socket = tcp::Socket::new(rx_buffer, tx_buffer);
            listen_dns_tcp(&mut socket);
            sockets.add(socket)
        })
        .collect()
}

fn listen_dns_tcp(socket: &mut tcp::Socket<'_>) {
    // smoltcp owns the handshake timeout: a reset during the handshake can
    // return the socket directly to LISTEN and a new SYN can arrive before
    // the DNS service pass observes that transition.
    socket.set_timeout(Some(DNS_TCP_IDLE_TIMEOUT.into()));
    socket
        .listen(DNS_SOCKET_PORT)
        .expect("failed to listen on gateway DNS TCP socket");
}

/// Run after egress, so a closed socket can send any pending RST before reuse.
fn rearm_dns_tcp_sockets(
    handles: &[SocketHandle],
    conns: &mut [DnsTcpConn],
    sockets: &mut SocketSet<'_>,
) {
    for (handle, conn) in handles.iter().zip(conns.iter_mut()) {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if socket.is_open() {
            continue;
        }
        if socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some() {
            // If egress is blocked, give the RST a chance to go out, but don't
            // leave the listener unavailable if the peer is unreachable.
            let now = StdInstant::now();
            if now < *conn.deadline.get_or_insert(now + DNS_TCP_RST_GRACE) {
                continue;
            }
        }
        *conn = DnsTcpConn::default();
        listen_dns_tcp(socket);
    }
}

/// Per-listener state for an in-flight DNS-over-TCP connection: the
/// accumulating length-prefixed query, and the framed response we still owe the
/// guest.
#[derive(Default)]
struct DnsTcpConn {
    /// Guest -> gateway bytes received so far (2-byte length prefix + query).
    rx: Vec<u8>,
    /// Framed response (2-byte length prefix + message) to send to the guest.
    tx: Vec<u8>,
    /// Bytes of `tx` already written to the socket.
    tx_sent: usize,
    /// At most one forwarded query per connection. Subsequent queries wait
    /// in the socket's bounded RX buffer until this answer is queued.
    awaiting: Option<DnsTcpPending>,
    /// Idle/stall deadline, or the deadline for the peer to finish closing.
    deadline: Option<StdInstant>,
}

impl DnsTcpConn {
    fn close(&mut self, socket: &mut tcp::Socket<'_>, now: StdInstant) {
        socket.close();
        self.deadline = Some(now + DNS_TCP_IDLE_TIMEOUT);
    }

    /// Read exactly one frame, leaving any pipelined bytes in the TCP socket.
    /// A partial prefix or body is retained for the next poll.
    fn read_query(&mut self, socket: &mut tcp::Socket<'_>) -> Result<Option<Vec<u8>>, ()> {
        fill_dns_tcp_rx(socket, &mut self.rx, 2);
        if self.rx.len() < 2 {
            return Ok(None);
        }
        let msg_len = u16::from_be_bytes([self.rx[0], self.rx[1]]) as usize;
        if msg_len == 0 || msg_len > DNS_TCP_MAX_MSG {
            return Err(());
        }
        let frame_len = 2 + msg_len;
        fill_dns_tcp_rx(socket, &mut self.rx, frame_len);
        if self.rx.len() < frame_len {
            return Ok(None);
        }
        let query = self.rx[2..].to_vec();
        self.rx.clear();
        Ok(Some(query))
    }
}

fn fill_dns_tcp_rx(socket: &mut tcp::Socket<'_>, rx: &mut Vec<u8>, len: usize) {
    while rx.len() < len && socket.can_recv() {
        let remaining = len - rx.len();
        if socket
            .recv(|data| {
                let n = data.len().min(remaining);
                rx.extend_from_slice(&data[..n]);
                (n, n)
            })
            .unwrap_or(0)
            == 0
        {
            break;
        }
    }
}

/// Correlation state for a DNS/TCP query parked on the offload thread.
#[derive(Clone, Copy)]
struct DnsTcpPending {
    id: u64,
    learn: Learn,
}

/// Service an ordered sequence of length-prefixed DNS queries on each TCP
/// connection. Apply the allow-host filter to every query and relay allowed
/// queries without blocking the poll loop.
fn process_dns_tcp(
    handles: &[SocketHandle],
    conns: &mut [DnsTcpConn],
    sockets: &mut SocketSet<'_>,
    egress: &EgressPolicy,
    routing: &DnsRouting,
    gateway: &mut DnsGateway,
    to_relay: &SyncSender<DnsQuery>,
) -> bool {
    let mut queued = false;
    let now = StdInstant::now();
    for (handle, conn) in handles.iter().zip(conns.iter_mut()) {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);

        if !socket.is_active() || socket.state() == tcp::State::SynReceived {
            continue;
        }
        // The application now owns the timeout; TCP packets or incomplete DNS
        // frames alone must not extend it.
        socket.set_timeout(None);
        if now >= *conn.deadline.get_or_insert(now + DNS_TCP_IDLE_TIMEOUT) {
            if socket.may_send() && conn.tx.is_empty() && socket.send_queue() == 0 {
                conn.close(socket, now);
            } else {
                // A stalled write or FIN must not hold a listener.
                socket.abort();
                conn.deadline = None;
            }
            continue;
        }
        if !socket.may_send() || conn.awaiting.is_some() {
            continue;
        }

        loop {
            if !drain_dns_tcp_tx(socket, conn) {
                break;
            }
            let query = match conn.read_query(socket) {
                Ok(Some(query)) => query,
                Ok(None) if socket.may_recv() => break,
                // Invalid length or peer EOF with no complete query left.
                // Finish any buffered replies before sending our FIN.
                Ok(None) | Err(()) => {
                    conn.close(socket, now);
                    break;
                }
            };
            conn.deadline = Some(now + DNS_TCP_IDLE_TIMEOUT);
            virtio_net_log!(
                "virtio-net: DNS/TCP query query_len={} upstream_dns={}",
                query.len(),
                routing.upstream
            );
            match classify_dns_query(&query, egress, routing) {
                DnsDecision::Immediate(response) => frame_dns_tcp_response(conn, &response),
                DnsDecision::Forward { learn } => {
                    let id = gateway.next_id();
                    match to_relay.try_send(DnsQuery {
                        id,
                        transport: DnsTransport::Tcp,
                        upstream: routing.upstream,
                        query,
                    }) {
                        Ok(()) => {
                            conn.awaiting = Some(DnsTcpPending { id, learn });
                            queued = true;
                        }
                        // Preserve the existing failure behavior: EOF on relay errors.
                        Err(_) => conn.close(socket, now),
                    }
                    break;
                }
            }
        }
    }
    queued
}

/// Drain the pending frame into the socket; return false under backpressure.
fn drain_dns_tcp_tx(socket: &mut tcp::Socket<'_>, conn: &mut DnsTcpConn) -> bool {
    while conn.tx_sent < conn.tx.len() && socket.can_send() {
        match socket.send_slice(&conn.tx[conn.tx_sent..]) {
            Ok(n) if n > 0 => conn.tx_sent += n,
            _ => break,
        }
    }
    if conn.tx_sent < conn.tx.len() {
        return false;
    }
    conn.tx.clear();
    conn.tx_sent = 0;
    true
}

fn flush_interface_egress(
    interface: &mut Interface,
    device: &mut VirtioNetworkDevice,
    sockets: &mut SocketSet<'_>,
    now: Instant,
) {
    // smoltcp may have multiple pending egress packets after a single ingress
    // event or timeout. Keep polling until the interface reports there is no
    // more immediate work.
    loop {
        let result = interface.poll_egress(now, device, sockets);
        if matches!(result, PollResult::None) {
            break;
        }
    }
}

fn wake_guest_if_needed(queues: &NetworkFrameQueues, device: &VirtioNetworkDevice) {
    // The device records only that "some frame was emitted". We convert that
    // sticky bit into one wake for the writer thread and let the writer drain
    // the entire host_to_guest queue.
    if device.frames_emitted.swap(false, Ordering::Relaxed) {
        queues.host_wake.wake();
    }
}

fn smoltcp_now(clock: StdInstant) -> Instant {
    let elapsed = clock.elapsed();
    Instant::from_millis(elapsed.as_millis() as i64)
}

/// What the container switch does with one guest frame.
#[cfg(unix)]
enum SwitchAction {
    /// An IP packet for another machine on one of this machine's networks.
    Forward {
        src: std::net::IpAddr,
        dst: std::net::IpAddr,
        packet: Vec<u8>,
    },
    /// A frame to hand straight back to the guest (an ARP reply or an IPv6
    /// neighbor advertisement).
    Reply(Vec<u8>),
    /// A frame of a machine on no network: it goes nowhere.
    Drop,
}

#[cfg(unix)]
fn switch_action(
    frame: &[u8],
    switch: &crate::switch::SwitchHandle,
    gateway_mac: [u8; 6],
) -> Option<SwitchAction> {
    // Off its last network the machine reaches no peer, and nothing goes on
    // to the relays either: their egress policy dates from its creation.
    if switch.is_detached() {
        return Some(SwitchAction::Drop);
    }
    if frame.len() < 14 {
        return None;
    }
    match [frame[12], frame[13]] {
        [0x08, 0x00] => {
            let packet = &frame[14..];
            let (src, dst) = crate::switch::ipv4_endpoints(packet)?;
            let (src, dst) = (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst));
            (switch.route(dst) == crate::switch::Route::Peer).then(|| SwitchAction::Forward {
                src,
                dst,
                packet: packet.to_vec(),
            })
        }
        [0x86, 0xdd] => {
            if let Some((target, reply)) = crate::switch::ndp_reply(frame, gateway_mac) {
                return switch
                    .answers_ndp_for(target)
                    .then_some(SwitchAction::Reply(reply));
            }
            let packet = &frame[14..];
            let (src, dst) = crate::switch::ipv6_endpoints(packet)?;
            let (src, dst) = (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst));
            (switch.route(dst) == crate::switch::Route::Peer).then(|| SwitchAction::Forward {
                src,
                dst,
                packet: packet.to_vec(),
            })
        }
        [0x08, 0x06] => {
            let (target, reply) = crate::switch::arp_reply(frame, gateway_mac)?;
            switch
                .answers_arp_for(target)
                .then_some(SwitchAction::Reply(reply))
        }
        _ => None,
    }
}

fn classify_guest_frame(
    frame: &[u8],
    gateway_addrs: &[IpAddr],
    fabric_own_index: Option<u8>,
) -> FrameAction {
    let ethernet = match EthernetFrame::new_checked(frame) {
        Ok(frame) => frame,
        Err(_) => return FrameAction::Passthrough,
    };

    // Fabric member: only the leased addresses identify members. Both ends
    // must match the addresses used by peer policy. Forward the whole IP
    // packet regardless of transport protocol (this is routing, so ICMP and
    // encapsulations like VXLAN work the same as TCP/UDP).
    if let Some(own_index) = fabric_own_index {
        if ethernet.ethertype() == EthernetProtocol::Ipv4 {
            if let Ok(ipv4) = Ipv4Packet::new_checked(ethernet.payload()) {
                if let Some(index) = crate::fabric::fabric_index(ipv4.dst_addr()) {
                    if index != own_index && index != 0 {
                        // The deny check reads the packet by its version
                        // field, so that must name the header routed on here.
                        let [a, b] = crate::fabric::FABRIC_OCTETS;
                        if ipv4.version() != 4
                            || ipv4.src_addr().octets() != [a, b, own_index, 2]
                            || ipv4.dst_addr().octets() != [a, b, index, 2]
                        {
                            return FrameAction::Drop;
                        }
                        return FrameAction::Fabric { index };
                    }
                }
            }
        }
    }

    let mut first_fragment = false;
    // Extract (src, dst, transport protocol, transport payload) from either IP
    // family, exactly as smoltcp will when it is handed the frame: a transport
    // header this function does not see is one the egress policy does not see
    // either. Anything else — ARP, and IPv6 extension headers smoltcp does not
    // look behind — passes through to smoltcp untouched.
    let (src_ip, dst_ip, protocol, transport): (IpAddr, IpAddr, _, _) = match ethernet.ethertype() {
        EthernetProtocol::Ipv4 => {
            let ipv4 = match Ipv4Packet::new_checked(ethernet.payload()) {
                Ok(packet) => packet,
                Err(_) => return FrameAction::Passthrough,
            };
            if ipv4.more_frags() || ipv4.frag_offset() != 0 {
                let payload_len = ipv4.payload().len();
                // Bound the alloc-backed reassembler to one legal IPv4 payload.
                if payload_len == 0
                    || usize::from(ipv4.frag_offset()) + payload_len > 65_535 - 20
                    || (ipv4.more_frags() && payload_len % 8 != 0)
                    || ipv4.dont_frag()
                {
                    return FrameAction::Drop;
                }
                if ipv4.frag_offset() != 0 {
                    return FrameAction::Passthrough;
                }
                first_fragment = true;
            }
            (
                IpAddr::V4(ipv4.src_addr()),
                IpAddr::V4(ipv4.dst_addr()),
                ipv4.next_header(),
                ipv4.payload(),
            )
        }
        EthernetProtocol::Ipv6 => {
            let ipv6 = match Ipv6Packet::new_checked(ethernet.payload()) {
                Ok(packet) => packet,
                Err(_) => return FrameAction::Passthrough,
            };
            let (mut protocol, mut transport) = (ipv6.next_header(), ipv6.payload());
            // smoltcp skips one leading hop-by-hop options header and delivers
            // the TCP, UDP or ICMPv6 behind it to the same sockets as a plain
            // packet, so classify what follows it. One it cannot parse is
            // discarded there as well.
            if protocol == IpProtocol::HopByHop {
                let header = match Ipv6ExtHeader::new_checked(transport) {
                    Ok(header) => header,
                    Err(_) => return FrameAction::Drop,
                };
                protocol = header.next_header();
                transport = &transport[8 + 8 * usize::from(header.header_len())..];
            }
            (
                IpAddr::V6(ipv6.src_addr()),
                IpAddr::V6(ipv6.dst_addr()),
                protocol,
                transport,
            )
        }
        EthernetProtocol::Arp => return FrameAction::Neighbor,
        _ => return FrameAction::Passthrough,
    };

    match protocol {
        // Router/neighbor solicitation and advertisement, and redirect.
        smoltcp::wire::IpProtocol::Icmpv6
            if transport
                .first()
                .is_some_and(|kind| (133..=137).contains(kind)) =>
        {
            FrameAction::Neighbor
        }
        smoltcp::wire::IpProtocol::Tcp => {
            let tcp = match TcpPacket::new_checked(transport) {
                Ok(packet) => packet,
                Err(_) => return FrameAction::Passthrough,
            };

            if tcp.syn() && !tcp.ack() {
                // DNS-over-TCP to the gateway itself is intercepted by the local
                // listening sockets (process_dns_tcp), not relayed. TCP/53 to an
                // external resolver (an allow-listed IP) is left to the egress
                // relay so the policy still applies.
                if tcp.dst_port() == DNS_SOCKET_PORT && gateway_addrs.contains(&dst_ip) {
                    FrameAction::Passthrough
                } else {
                    FrameAction::TcpSyn {
                        source: SocketAddr::new(src_ip, tcp.src_port()),
                        destination: SocketAddr::new(dst_ip, tcp.dst_port()),
                    }
                }
            } else {
                FrameAction::Tcp {
                    source: SocketAddr::new(src_ip, tcp.src_port()),
                    destination: SocketAddr::new(dst_ip, tcp.dst_port()),
                }
            }
        }
        smoltcp::wire::IpProtocol::Udp => {
            let udp = if first_fragment {
                // The length field names the complete datagram, so checked
                // parsing rejects an ordinary first fragment. Read only the
                // complete header here; smoltcp checks the reassembled UDP
                // length and checksum before delivering any payload.
                if transport.len() < 8 {
                    return FrameAction::Drop;
                }
                let header = UdpPacket::new_unchecked(transport);
                if header.len() < 8 {
                    return FrameAction::Drop;
                }
                header
            } else {
                match UdpPacket::new_checked(transport) {
                    Ok(packet) => packet,
                    Err(_) => return FrameAction::Passthrough,
                }
            };

            if udp.dst_port() == DNS_SOCKET_PORT {
                FrameAction::DnsQuery
            } else {
                FrameAction::UdpFlow {
                    destination: SocketAddr::new(dst_ip, udp.dst_port()),
                }
            }
        }
        _ => FrameAction::Passthrough,
    }
}

/// Fuzz-only entrypoint for `classify_guest_frame`.
///
/// A malicious guest sends arbitrary ethernet frames over virtio-net, and the
/// host parses every one here — so this MUST NOT panic on any input. Gated
/// behind the `fuzzing` feature so it never ships in a normal build.
#[cfg(feature = "fuzzing")]
pub fn fuzz_classify_guest_frame(frame: &[u8]) {
    let _ = classify_guest_frame(frame, &[], Some(1));
}

#[cfg(test)]
#[path = "stack_fragment_tests.rs"]
mod fragment_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> VirtioPollConfig {
        VirtioPollConfig {
            gateway_mac: [2, 0, 0, 0, 0, 1],
            guest_mac: [2, 0, 0, 0, 0, 2],
            gateway_ipv4: Ipv4Addr::new(100, 96, 0, 1),
            guest_ipv4: Ipv4Addr::new(100, 96, 0, 2),
            prefix_len4: 30,
            gateway_ipv6: "fd00::1".parse().unwrap(),
            guest_ipv6: "fd00::2".parse().unwrap(),
            prefix_len6: 64,
            upstream_dns: Ipv4Addr::new(1, 1, 1, 1),
            upstream_resolvers: [None; crate::MAX_UPSTREAM_RESOLVERS],
            upstream_lookup: None,
            host_service: None,
            intercept: None,
            mtu: 1500,
        }
    }

    /// The guest's ARP request for its gateway, which also teaches the
    /// gateway the guest's MAC.
    fn guest_arp_frame(config: &VirtioPollConfig) -> Vec<u8> {
        let mut arp = Vec::new();
        arp.extend_from_slice(&config.gateway_mac);
        arp.extend_from_slice(&config.guest_mac);
        arp.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&config.guest_mac);
        arp.extend_from_slice(&config.guest_ipv4.octets());
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&config.gateway_ipv4.octets());
        arp
    }

    fn initial_tcp_sequence(seed: u64) -> i32 {
        let config = test_config();
        let queues = NetworkFrameQueues::shared(32);
        let mut device = VirtioNetworkDevice::new(queues.clone(), config.mtu);
        let mut interface = create_interface(&mut device, &config, seed);
        let mut sockets = SocketSet::new(vec![]);

        // Learn the guest's MAC through an ordinary ARP request, so egress can
        // emit the SYN immediately rather than pausing for neighbor discovery.
        queues.guest_to_host.push(guest_arp_frame(&config)).unwrap();
        device.stage_next_frame().unwrap();
        interface.poll_ingress_single(Instant::ZERO, &mut device, &mut sockets);
        while queues.host_to_guest.pop().is_some() {}

        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        );
        socket
            .connect(
                interface.context(),
                (config.guest_ipv4, 8080),
                (config.gateway_ipv4, 49152),
            )
            .unwrap();
        sockets.add(socket);
        interface.poll_egress(Instant::from_millis(1), &mut device, &mut sockets);
        while let Some(frame) = queues.host_to_guest.pop() {
            let ethernet = EthernetFrame::new_checked(&frame).unwrap();
            if ethernet.ethertype() != EthernetProtocol::Ipv4 {
                continue;
            }
            let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
            if ip.next_header() != IpProtocol::Tcp {
                continue;
            }
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.syn());
            return tcp.seq_number().0;
        }
        panic!("interface did not emit its initial SYN");
    }

    #[test]
    fn accepted_published_connections_are_taken_a_bounded_number_per_pass() {
        let gateway = Ipv4Addr::new(100, 96, 0, 1);
        let guest = Ipv4Addr::new(100, 96, 0, 2);
        let mut device = smoltcp::phy::Loopback::new(smoltcp::phy::Medium::Ethernet);
        let mut interface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 1,
            ]))),
            &mut device,
            Instant::ZERO,
        );
        let mut relays = TcpRelayTable::new(None, EgressPolicy::unrestricted(), vec![], None);

        // One more than a pass takes is already queued, as under a client that
        // connects faster than the poll loop takes connections on.
        let queued = PUBLISH_ACCEPTS_PER_PASS + 1;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(queued);
        for _ in 0..queued {
            let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let peer_addr = stream.local_addr().unwrap();
            let connection = AcceptedTcpConnection {
                stream,
                host_port: 8080,
                guest_port: 80,
                peer_addr,
            };
            assert!(sender.try_send(connection).is_ok());
        }
        let mut receiver = Some(receiver);

        // The first pass stops at the bound and reports the rest...
        assert!(relay_accepted_tcp_connection(
            &mut receiver,
            &mut relays,
            &mut interface,
            gateway,
            guest,
        ));
        assert_eq!(relays.active_connections(), PUBLISH_ACCEPTS_PER_PASS);
        // ...which the next pass takes, with nothing left to come back for.
        assert!(!relay_accepted_tcp_connection(
            &mut receiver,
            &mut relays,
            &mut interface,
            gateway,
            guest,
        ));
        assert_eq!(relays.active_connections(), queued);
    }

    #[test]
    fn fresh_interface_seed_changes_the_wire_sequence_number() {
        // Same seed reproduces the old restart behavior for an identical tuple.
        assert_eq!(initial_tcp_sequence(0), initial_tcp_sequence(0));
        assert_ne!(initial_tcp_sequence(123), initial_tcp_sequence(456));
    }

    /// Minimal Ethernet(IPv4(TCP SYN)) frame with no payload. `new_checked`
    /// validates lengths/header fields (not checksums), so dummy checksums are
    /// fine for exercising `classify_guest_frame`.
    fn tcp_syn_frame(dst_ip: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut f = Vec::new();
        // Ethernet: dst MAC, src MAC, ethertype IPv4.
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x08, 0x00]);
        // IPv4: v4/IHL5, DSCP, total_len=40, id, flags/frag, ttl, proto=TCP, csum, src, dst.
        f.extend_from_slice(&[0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 0x40, 0x06, 0, 0]);
        f.extend_from_slice(&[10, 0, 0, 2]); // src ip
        f.extend_from_slice(&dst_ip);
        // TCP: src/dst port, seq, ack, data-offset(5)/flags(SYN), window, csum, urg.
        f.extend_from_slice(&54321u16.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // seq + ack
        f.extend_from_slice(&[0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]); // offset/SYN/window/csum/urg
        f
    }

    #[test]
    fn first_udp_fragment_retains_its_destination() {
        let frame = udp_fragment(0, true, &[0x12, 0x34, 0x23, 0x45, 0x10, 0, 0, 0]);
        assert_eq!(
            classify_guest_frame(&frame, &[], None),
            FrameAction::UdpFlow {
                destination: "1.1.1.1:9029".parse().unwrap(),
            }
        );
    }

    #[test]
    fn later_udp_fragments_are_never_interpreted_as_transport_headers() {
        // These payload bytes happen to look like a complete UDP header.
        let frame = udp_fragment(8, false, &[0x12, 0x34, 0x23, 0x45, 0, 8, 0, 0]);
        assert_eq!(
            classify_guest_frame(&frame, &[], None),
            FrameAction::Passthrough
        );
    }

    fn udp_fragment(offset: u16, more: bool, payload: &[u8]) -> Vec<u8> {
        let mut frame = tcp_syn_frame([1, 1, 1, 1], 0);
        frame.truncate(14 + 20);
        frame.extend_from_slice(payload);
        let mut ip = Ipv4Packet::new_unchecked(&mut frame[14..]);
        ip.set_total_len((20 + payload.len()) as u16);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_frag_offset(offset);
        ip.set_more_frags(more);
        ip.fill_checksum();
        frame
    }

    /// Ethernet(IPv4(UDP)) frame from the guest, with the checksums smoltcp
    /// verifies on ingress.
    fn guest_udp_frame(
        config: &VirtioPollConfig,
        source_port: u16,
        destination: std::net::SocketAddrV4,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&config.gateway_mac);
        frame.extend_from_slice(&config.guest_mac);
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0]);
        frame.extend_from_slice(&config.guest_ipv4.octets());
        frame.extend_from_slice(&destination.ip().octets());
        frame.extend_from_slice(&[0; 8]);
        frame.extend_from_slice(payload);
        let mut ip = Ipv4Packet::new_unchecked(&mut frame[14..]);
        ip.set_total_len((28 + payload.len()) as u16);
        ip.fill_checksum();
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp.set_src_port(source_port);
        udp.set_dst_port(destination.port());
        udp.set_len((8 + payload.len()) as u16);
        udp.fill_checksum(
            &IpAddress::Ipv4(config.guest_ipv4),
            &IpAddress::Ipv4(*destination.ip()),
        );
        frame
    }

    /// Whether the gateway has sent the guest a datagram carrying `payload`
    /// by `deadline`.
    fn guest_receives(queues: &NetworkFrameQueues, payload: &[u8], deadline: StdInstant) -> bool {
        loop {
            while let Some(frame) = queues.host_to_guest.pop() {
                if frame.len() > 42 && frame[23] == 0x11 && &frame[42..] == payload {
                    return true;
                }
            }
            if StdInstant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The watchlist is re-read while the machine runs, and a destination it
    /// comes to block may be one the guest already exchanges datagrams with.
    #[test]
    fn a_udp_destination_blocked_while_in_use_is_refused_from_the_next_datagram() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let signal_log = dir.path().join(crate::EGRESS_SIGNALS_LOG);
        let block = |address: &str| {
            let digest = sha2::Sha256::digest(address.as_bytes());
            format!("c2 ip-sha256:{digest:x} block\n")
        };
        let watchlist = dir.path().join(crate::watchlist::EGRESS_WATCHLIST_FILE);
        std::fs::write(&watchlist, block("192.0.2.99")).unwrap();
        let egress = EgressPolicy::unrestricted()
            .with_host_loopback_allowed()
            .with_watchlist(watchlist, signal_log.clone());

        let server = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let SocketAddr::V4(destination) = server.local_addr().unwrap() else {
            unreachable!("bound to an IPv4 address");
        };
        let config = test_config();
        let queues = NetworkFrameQueues::shared(32);
        let send = |frame: Vec<u8>| {
            queues.guest_to_host.push(frame).unwrap();
            queues.guest_wake.wake();
        };
        send(guest_arp_frame(&config));
        send(guest_udp_frame(&config, 5000, destination, b"before"));
        let poll_thread = start_network_stack(
            queues.clone(),
            config,
            None,
            None,
            egress.clone(),
            None,
            #[cfg(unix)]
            None,
        )
        .unwrap();

        // Unlisted, the destination is reached and its answer comes back.
        let mut received = [0u8; 64];
        let (len, relay) = server.recv_from(&mut received).unwrap();
        assert_eq!(&received[..len], b"before");
        server.send_to(b"answer", relay).unwrap();
        let soon = || StdInstant::now() + Duration::from_secs(5);
        assert!(guest_receives(&queues, b"answer", soon()));
        assert!(!signal_log.exists());

        // Blocked, a datagram from another source port, which the socket the
        // first one opened would carry, is recorded and dropped.
        egress.rewrite_watchlist(&block("127.0.0.1"));
        send(guest_udp_frame(&config, 5001, destination, b"after"));
        let recorded = format!("egress watch c2 {destination}");
        let deadline = soon();
        while !std::fs::read_to_string(&signal_log).is_ok_and(|log| log.contains(&recorded)) {
            assert!(StdInstant::now() < deadline, "the match was not recorded");
            std::thread::sleep(Duration::from_millis(10));
        }
        server
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert!(
            server.recv_from(&mut received).is_err(),
            "a datagram reached the blocked destination"
        );
        // So is what the destination still sends the guest.
        server.send_to(b"late answer", relay).unwrap();
        let shortly = StdInstant::now() + Duration::from_millis(200);
        assert!(!guest_receives(&queues, b"late answer", shortly));

        queues.begin_shutdown();
        poll_thread.join().unwrap();
    }

    #[test]
    fn network_contract_fabric_routes_only_member_addresses() {
        let gw = IpAddr::V4(Ipv4Addr::new(100, 96, 3, 1));
        let mut frame = tcp_syn_frame([100, 96, 5, 2], 443);
        assert_eq!(
            classify_guest_frame(&frame, &[gw], Some(3)),
            FrameAction::Drop
        );
        frame[26..30].copy_from_slice(&[100, 96, 3, 2]);
        assert_eq!(
            classify_guest_frame(&frame, &[gw], Some(3)),
            FrameAction::Fabric { index: 5 }
        );
        // Another member's gateway is not a leased peer address.
        let mut gateway = tcp_syn_frame([100, 96, 5, 1], 443);
        gateway[26..30].copy_from_slice(&[100, 96, 3, 2]);
        assert_eq!(
            classify_guest_frame(&gateway, &[gw], Some(3)),
            FrameAction::Drop
        );
        // A packet routed by its IPv4 header says so in its version field.
        for version in [5, 6] {
            let mut frame = tcp_syn_frame([100, 96, 5, 2], 443);
            frame[14] = version << 4 | 5;
            assert_eq!(
                classify_guest_frame(&frame, &[gw], Some(3)),
                FrameAction::Drop
            );
        }
        // Own subnet stays local (the gateway relay path).
        assert!(matches!(
            classify_guest_frame(&tcp_syn_frame([100, 96, 3, 1], 443), &[gw], Some(3)),
            FrameAction::TcpSyn { .. }
        ));
        // Subnet 0 is the default non-fabric link, never a peer.
        assert!(matches!(
            classify_guest_frame(&tcp_syn_frame([100, 96, 0, 2], 443), &[gw], Some(3)),
            FrameAction::TcpSyn { .. }
        ));
        // Without a fabric, the same frame relays normally.
        assert!(matches!(
            classify_guest_frame(&tcp_syn_frame([100, 96, 5, 2], 443), &[gw], None),
            FrameAction::TcpSyn { .. }
        ));
    }

    /// A machine on the container switch; the engine wrote `members` as its
    /// endpoint file, or wrote none.
    #[cfg(unix)]
    fn switch_handle(
        dir: &std::path::Path,
        id: &str,
        members: Option<&str>,
        queues: &Arc<NetworkFrameQueues>,
    ) -> crate::switch::SwitchHandle {
        let endpoint = crate::switch::SwitchEndpoint {
            dir: dir.to_path_buf(),
            id: id.into(),
        };
        std::fs::create_dir_all(dir.join("ep")).unwrap();
        if let Some(members) = members {
            std::fs::write(endpoint.config_path(), members).unwrap();
        }
        crate::switch::start_switch(
            endpoint,
            queues.clone(),
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_machine_off_its_last_network_has_no_way_out() {
        let dir = tempfile::tempdir().unwrap();
        let queues = NetworkFrameQueues::shared(32);
        let gateway_mac = [2, 0, 0, 0, 0, 1];
        let peer = tcp_syn_frame([172, 17, 0, 3], 443);
        let gateway = tcp_syn_frame([172, 17, 0, 1], 443);
        let outside = tcp_syn_frame([203, 0, 113, 5], 443);
        // On a network, a peer's address is the switch's, and everything else
        // goes on to the relays under the machine's egress policy.
        let on = switch_handle(
            dir.path(),
            "on",
            Some(r#"{"members":[{"network":"n1","ip":"172.17.0.2","prefix":16}]}"#),
            &queues,
        );
        assert!(matches!(
            switch_action(&peer, &on, gateway_mac),
            Some(SwitchAction::Forward { .. })
        ));
        assert!(switch_action(&gateway, &on, gateway_mac).is_none());
        assert!(switch_action(&outside, &on, gateway_mac).is_none());
        // Disconnected from its last network, which the engine writes as an
        // empty list: nothing goes on, whatever the policy would allow.
        let off = switch_handle(dir.path(), "off", Some(r#"{"members":[]}"#), &queues);
        for frame in [&peer, &gateway, &outside, &vec![0xff; 14]] {
            assert!(matches!(
                switch_action(frame, &off, gateway_mac),
                Some(SwitchAction::Drop)
            ));
        }
        // A stopped container's machine booted to copy files has no endpoint
        // file and keeps its default link, to pull its image if it has to.
        let files = switch_handle(dir.path(), "files", None, &queues);
        assert!(switch_action(&outside, &files, gateway_mac).is_none());
        queues.begin_shutdown();
    }

    #[test]
    fn dns_tcp_answers_two_pipelined_queries_on_one_connection() {
        check_dns_tcp_pipeline(false);
    }

    #[test]
    fn dns_tcp_answers_a_split_pipeline_after_peer_half_close() {
        check_dns_tcp_pipeline(true);
    }

    fn check_dns_tcp_pipeline(split_and_half_close: bool) {
        use crate::dns_cache::tests::query;
        use std::sync::mpsc::sync_channel;

        let endpoint = |last_octet| {
            let ip = Ipv4Addr::new(192, 0, 2, last_octet);
            let mac = EthernetAddress([2, 0, 0, 0, 0, last_octet]);
            let queues = NetworkFrameQueues::shared(32);
            let mut device = VirtioNetworkDevice::new(queues.clone(), 1500);
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ethernet(mac)),
                &mut device,
                Instant::ZERO,
            );
            iface
                .update_ip_addrs(|addrs| addrs.push(IpCidr::new(IpAddress::Ipv4(ip), 24)).unwrap());
            (ip, queues, device, iface)
        };
        let (server_ip, server_queues, mut server_dev, mut server_iface) = endpoint(1);
        let (client_ip, client_queues, mut client_dev, mut client_iface) = endpoint(2);
        let mut sockets = SocketSet::new(vec![]);
        let mut client_sockets = SocketSet::new(vec![]);
        let udp = add_dns_socket(&mut sockets);
        let handles = add_dns_tcp_sockets(&mut sockets);
        let mut conns: Vec<_> = handles.iter().map(|_| DnsTcpConn::default()).collect();
        let mut client = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        );
        client
            .connect(
                client_iface.context(),
                (server_ip, DNS_SOCKET_PORT),
                (client_ip, 49152),
            )
            .unwrap();
        let client = client_sockets.add(client);
        let egress = EgressPolicy::new(None, None);
        let routing = DnsRouting {
            upstream: server_ip,
            gateway: server_ip,
            #[cfg(unix)]
            switch: None,
        };
        let mut gateway = DnsGateway::new();
        let (to_relay, queries) = sync_channel(4);
        let (answers, from_relay) = sync_channel(4);
        let queries_on_wire = [
            query(123, "example.com", 1, false),
            query(456, "example.com", 28, false),
        ];
        let mut sent = 0;
        let mut forwarded = Vec::new();
        let mut received = Vec::new();
        let mut expected = Vec::new();
        let frame = |out: &mut Vec<u8>, message: &[u8]| {
            out.extend_from_slice(&(message.len() as u16).to_be_bytes());
            out.extend_from_slice(message);
        };
        let mut pipeline = Vec::new();
        for message in &queries_on_wire {
            frame(&mut pipeline, message);
            frame(
                &mut expected,
                &dns::error_response(message, dns::DNS_RCODE_NXDOMAIN),
            );
        }

        let process =
            |conns: &mut [DnsTcpConn], sockets: &mut SocketSet<'_>, gateway: &mut DnsGateway| {
                process_dns_tcp(
                    &handles, conns, sockets, &egress, &routing, gateway, &to_relay,
                );
            };
        for tick in 0..100 {
            let now = Instant::from_millis(tick * 10);
            while client_dev.stage_next_frame().is_some() {
                client_iface.poll_ingress_single(now, &mut client_dev, &mut client_sockets);
            }
            flush_interface_egress(&mut client_iface, &mut client_dev, &mut client_sockets, now);
            while let Some(frame) = client_queues.host_to_guest.pop() {
                server_queues.guest_to_host.push(frame).unwrap();
            }
            while server_dev.stage_next_frame().is_some() {
                server_iface.poll_ingress_single(now, &mut server_dev, &mut sockets);
            }
            flush_interface_egress(&mut server_iface, &mut server_dev, &mut sockets, now);
            rearm_dns_tcp_sockets(&handles, &mut conns, &mut sockets);
            while let Some(frame) = server_queues.host_to_guest.pop() {
                client_queues.guest_to_host.push(frame).unwrap();
            }

            let socket = client_sockets.get_mut::<tcp::Socket>(client);
            if sent < pipeline.len() && socket.can_send() {
                // Split the first length prefix across two poll-loop turns.
                let end = if split_and_half_close && sent == 0 {
                    1
                } else {
                    pipeline.len()
                };
                assert_eq!(socket.send_slice(&pipeline[sent..end]).unwrap(), end - sent);
                sent = end;
                if split_and_half_close && sent == pipeline.len() {
                    socket.close();
                }
            }
            while socket.can_recv() {
                socket
                    .recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    })
                    .unwrap();
            }
            if sent == pipeline.len() {
                if !socket.may_recv() {
                    assert!(split_and_half_close, "gateway closed the connection early");
                    break;
                }
                if !split_and_half_close
                    && received.len() >= expected.len()
                    && handles
                        .iter()
                        .all(|h| sockets.get::<tcp::Socket>(*h).send_queue() == 0)
                {
                    break;
                }
            }
            deliver_dns_responses(
                udp,
                &handles,
                &mut conns,
                &mut sockets,
                &egress,
                &mut gateway,
                &from_relay,
            );
            process(&mut conns, &mut sockets, &mut gateway);
            while let Ok(query) = queries.try_recv() {
                let answer = dns::error_response(&query.query, dns::DNS_RCODE_NXDOMAIN);
                forwarded.push(query.query);
                answers
                    .send(DnsResponse {
                        id: query.id,
                        answer: Some(answer),
                    })
                    .unwrap();
            }
        }

        assert_eq!(sent, pipeline.len(), "client did not send the pipeline");
        if split_and_half_close {
            assert!(
                !client_sockets.get::<tcp::Socket>(client).may_recv(),
                "gateway did not close after peer EOF"
            );
        }
        assert_eq!(
            received, expected,
            "expected two framed replies on the same connection"
        );
        assert_eq!(forwarded, queries_on_wire);

        if !split_and_half_close {
            let (index, &handle) = handles
                .iter()
                .enumerate()
                .find(|(_, h)| sockets.get::<tcp::Socket>(**h).state() == tcp::State::Established)
                .unwrap();
            // An idle connection gets FIN. If the peer does not finish closing,
            // abort it and re-arm the slot only after egress has sent its RST.
            for (now, state) in [(1000, tcp::State::FinWait1), (11000, tcp::State::Closed)] {
                conns[index].deadline = Some(StdInstant::now());
                process(&mut conns, &mut sockets, &mut gateway);
                assert_eq!(sockets.get::<tcp::Socket>(handle).state(), state);
                rearm_dns_tcp_sockets(&handles, &mut conns, &mut sockets);
                assert_eq!(sockets.get::<tcp::Socket>(handle).state(), state);
                flush_interface_egress(
                    &mut server_iface,
                    &mut server_dev,
                    &mut sockets,
                    Instant::from_millis(now),
                );
            }
            rearm_dns_tcp_sockets(&handles, &mut conns, &mut sockets);
            assert!(sockets.get::<tcp::Socket>(handle).is_listening());
            assert!(conns[index].deadline.is_none());
        }
    }

    // The name the policy decides on is the name the resolver is asked: a
    // query whose question name is a pointer (here into EDNS option data,
    // which the forwarder edits) is refused, whatever name it leads to.
    #[test]
    fn dns_query_with_a_compressed_question_name_is_refused() {
        use crate::dns_cache::tests::query;
        let routing = DnsRouting {
            upstream: Ipv4Addr::new(1, 1, 1, 1),
            gateway: Ipv4Addr::new(100, 96, 0, 1),
            #[cfg(unix)]
            switch: None,
        };
        let mut pointed = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0xc0, 33, 0, 1, 0, 1];
        pointed.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 21]);
        pointed.extend_from_slice(&[0, 10, 0, 17]);
        pointed.extend_from_slice(&query(1, "api.example.com", 1, false)[12..29]);
        assert_eq!(
            dns::question_name(&pointed).as_deref(),
            Some("api.example.com")
        );
        for egress in [
            EgressPolicy::new(None, None),
            EgressPolicy::new(None, Some(&["api.example.com".to_string()])),
        ] {
            assert!(matches!(
                classify_dns_query(&query(1, "api.example.com", 1, true), &egress, &routing),
                DnsDecision::Forward { .. }
            ));
            match classify_dns_query(&pointed, &egress, &routing) {
                DnsDecision::Immediate(answer) => {
                    assert_eq!(u16::from(answer[3] & 0x0f), dns::DNS_RCODE_SERVFAIL)
                }
                DnsDecision::Forward { .. } => panic!("forwarded"),
            }
        }
    }

    // Only addresses the gateway's resolver gave for a named host are left out of
    // the egress counter, and being left out opens nothing the policy closes.
    #[test]
    fn traffic_to_an_uncounted_host_is_not_metered() {
        use crate::dns_cache::tests::query;
        use smoltcp::phy::Device;
        let routing = DnsRouting {
            upstream: Ipv4Addr::new(192, 0, 2, 53),
            gateway: Ipv4Addr::new(100, 96, 0, 1),
            #[cfg(unix)]
            switch: None,
        };
        let answered = |mut message: Vec<u8>, ip: [u8; 4]| {
            message[2] |= 0x80;
            message[7] = 1;
            message.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            message.extend_from_slice(&ip);
            message
        };
        let egress = EgressPolicy::new(Some(&["198.51.100.0/24".to_string()]), None)
            .with_uncounted_hosts(&["Store.example".to_string()]);
        let resolve = |question: Vec<u8>, ip: [u8; 4]| {
            let DnsDecision::Forward { learn } = classify_dns_query(&question, &egress, &routing)
            else {
                panic!("not forwarded");
            };
            learn.keep(&egress, &answered(question, ip));
        };
        resolve(query(1, "STORE.example", 1, false), [203, 0, 113, 1]);
        resolve(query(2, "other.example", 1, false), [203, 0, 113, 2]);
        resolve(query(3, "x.store.example", 1, false), [203, 0, 113, 3]);
        // A record the guest put in its own question teaches nothing.
        let mut forged = answered(query(4, "store.example", 1, false), [203, 0, 113, 4]);
        forged[2] &= 0x7f;
        let DnsDecision::Forward { learn } = classify_dns_query(&forged, &egress, &routing) else {
            panic!("not forwarded");
        };
        assert!(!learn.uncount);

        let queues = NetworkFrameQueues::shared(8);
        let mut device = VirtioNetworkDevice::new(queues.clone(), 1500).with_egress(egress.clone());
        let mut metered = |ip: [u8; 4]| {
            let before = queues.egress_bytes();
            queues.guest_to_host.push(tcp_syn_frame(ip, 443)).unwrap();
            assert!(device.stage_next_frame().is_some());
            drop(device.receive(smoltcp::time::Instant::ZERO).unwrap());
            queues.egress_bytes() > before
        };
        assert!(!metered([203, 0, 113, 1]));
        for counted in [2, 3, 4] {
            assert!(metered([203, 0, 113, counted]), "{counted}");
        }
        assert!(!egress.allows(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
    }

    #[test]
    fn dns_tcp_to_gateway_is_intercepted_not_relayed() {
        let gw = IpAddr::V4(Ipv4Addr::new(100, 96, 0, 1));
        // TCP/53 to the gateway -> handled by the local DNS listeners (Passthrough).
        assert_eq!(
            classify_guest_frame(&tcp_syn_frame([100, 96, 0, 1], 53), &[gw], None),
            FrameAction::Passthrough
        );
    }

    #[test]
    fn dns_tcp_to_external_resolver_still_relayed() {
        let gw = IpAddr::V4(Ipv4Addr::new(100, 96, 0, 1));
        // TCP/53 to an external (allow-listed) resolver must go through the egress
        // relay, NOT be swallowed by the gateway DNS listeners.
        assert!(matches!(
            classify_guest_frame(&tcp_syn_frame([1, 1, 1, 1], 53), &[gw], None),
            FrameAction::TcpSyn { .. }
        ));
    }

    #[test]
    fn non_dns_tcp_to_gateway_still_relayed() {
        let gw = IpAddr::V4(Ipv4Addr::new(100, 96, 0, 1));
        // Only port 53 is intercepted; other gateway ports relay as usual.
        assert!(matches!(
            classify_guest_frame(&tcp_syn_frame([100, 96, 0, 1], 443), &[gw], None),
            FrameAction::TcpSyn { .. }
        ));
    }

    // The watchlist decides before a query is forwarded, so a question it
    // cannot match by name must not be one the resolver still answers: a label
    // that is not UTF-8 is matched by the domains it is under, and a message
    // whose question cannot be read at all is refused where names are.
    #[test]
    fn a_watchlist_block_holds_for_a_question_spelled_so_only_the_resolver_reads_it() {
        use crate::dns_cache::tests::query;
        use sha2::{Digest, Sha256};
        let hex: String = Sha256::digest(b"watched.example")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let signals = dir.path().join(crate::EGRESS_SIGNALS_LOG);
        let watching = |name: &str, entry: String| {
            let list = dir.path().join(name);
            std::fs::write(&list, entry).unwrap();
            EgressPolicy::new(None, None).with_watchlist(list, signals.clone())
        };
        let routing = DnsRouting {
            upstream: Ipv4Addr::new(192, 0, 2, 53),
            gateway: Ipv4Addr::new(100, 96, 0, 1),
            #[cfg(unix)]
            switch: None,
        };
        let rcode = |decision: DnsDecision| match decision {
            DnsDecision::Immediate(answer) => Some(answer[3] & 0x0f),
            DnsDecision::Forward { .. } => None,
        };
        let mut not_utf8 = query(1, "datax.watched.example", 1, false);
        not_utf8[12 + 5] = 0xff;
        let mut two_questions = query(2, "data.watched.example", 1, false);
        two_questions[5] = 2;
        two_questions.extend_from_slice(&[0, 0, 1, 0, 1]);
        let unrelated = query(3, "other.example", 1, false);

        let blocking = watching("block", format!("w1 dns-sha256:{hex} block\n"));
        assert_eq!(
            rcode(classify_dns_query(&not_utf8, &blocking, &routing)),
            Some(dns::DNS_RCODE_NXDOMAIN as u8)
        );
        assert_eq!(
            rcode(classify_dns_query(&two_questions, &blocking, &routing)),
            Some(dns::DNS_RCODE_SERVFAIL as u8)
        );
        assert_eq!(
            rcode(classify_dns_query(&unrelated, &blocking, &routing)),
            None
        );
        let log = std::fs::read_to_string(&signals).unwrap();
        assert!(
            log.contains("egress watch w1 data\u{fffd}.watched.example"),
            "{log}"
        );
        let unreadable = format!(
            "egress watch {} 100.96.0.1:53",
            crate::watchlist::UNREADABLE_QUERY_SIGNAL
        );
        assert!(log.contains(&unreadable), "{log}");
        assert!(!log.contains("other.example"), "{log}");

        // A list that only flags records the same and leaves the policy to decide.
        std::fs::remove_file(&signals).unwrap();
        let flagging = watching("flag", format!("w1 dns-sha256:{hex}\n"));
        for message in [&not_utf8, &two_questions] {
            assert_eq!(
                rcode(classify_dns_query(message, &flagging, &routing)),
                None
            );
        }
        let log = std::fs::read_to_string(&signals).unwrap();
        assert!(
            log.contains("egress watch w1 ") && log.contains(&unreadable),
            "{log}"
        );
    }
}

#[cfg(test)]
mod relay_capacity_tests {
    use super::parse_tcp_relay_capacity;

    #[test]
    fn relay_capacity_rejects_unbounded_or_invalid_values() {
        assert_eq!(parse_tcp_relay_capacity("320"), Some(320));
        assert_eq!(parse_tcp_relay_capacity("4096"), Some(4096));
        assert_eq!(parse_tcp_relay_capacity("200000"), Some(200_000));
        assert_eq!(parse_tcp_relay_capacity("1048576"), Some(1_048_576));
        for value in ["0", "1048577", "-1", "100000000000000000000", "bad"] {
            assert_eq!(parse_tcp_relay_capacity(value), None);
        }
    }
}

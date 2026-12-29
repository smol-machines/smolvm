use super::*;
use crate::udp_publish::{InboundUdpDatagram, PublishedUdpTable};
use std::collections::BTreeMap;
use std::sync::mpsc;

struct Gateway {
    config: VirtioPollConfig,
    queues: Arc<NetworkFrameQueues>,
    device: VirtioNetworkDevice,
    interface: Interface,
    sockets: SocketSet<'static>,
}

impl Gateway {
    fn new() -> Self {
        let config = VirtioPollConfig {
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
        };
        let queues = NetworkFrameQueues::shared(256);
        let mut device = VirtioNetworkDevice::new(queues.clone(), config.mtu);
        let interface = create_interface(&mut device, &config, 7);
        let mut gateway = Self {
            config,
            queues,
            device,
            interface,
            sockets: SocketSet::new(vec![]),
        };
        let mut arp = Vec::new();
        arp.extend_from_slice(&config.gateway_mac);
        arp.extend_from_slice(&config.guest_mac);
        arp.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&config.guest_mac);
        arp.extend_from_slice(&config.guest_ipv4.octets());
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&config.gateway_ipv4.octets());
        gateway.ingress(arp);
        while gateway.queues.host_to_guest.pop().is_some() {}
        gateway
    }

    fn ingress(&mut self, frame: Vec<u8>) {
        self.queues.guest_to_host.push(frame).unwrap();
        self.device.stage_next_frame().unwrap();
        self.interface
            .poll_ingress_single(Instant::ZERO, &mut self.device, &mut self.sockets);
    }

    fn egress(&mut self) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        // Also drive the pending fragmenter after the socket has drained.
        for _ in 0..256 {
            self.interface
                .poll_egress(Instant::ZERO, &mut self.device, &mut self.sockets);
            while let Some(frame) = self.queues.host_to_guest.pop() {
                assert!(frame.len() <= 1514, "fragment exceeds link MTU");
                frames.push(frame);
            }
        }
        frames
    }
}

fn published_fragments(payloads: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut gateway = Gateway::new();
    let mut table =
        PublishedUdpTable::new(gateway.config.gateway_ipv4, gateway.config.guest_ipv4, 123);
    let (tx, rx) = mpsc::sync_channel(payloads.len());
    for (index, payload) in payloads.iter().enumerate() {
        tx.send(InboundUdpDatagram {
            host_port: 9000,
            guest_port: 9001,
            client: SocketAddr::from(([127, 0, 0, 1], 10000 + index as u16)),
            payload: payload.clone(),
        })
        .unwrap();
    }
    table.deliver_inbound(&mut gateway.sockets, &rx);
    gateway.egress()
}

fn reassemble(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut packets: BTreeMap<u16, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
    let mut lengths = BTreeMap::new();
    for frame in frames {
        let ethernet = EthernetFrame::new_checked(&frame).unwrap();
        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        assert!(packets
            .entry(ip.ident())
            .or_default()
            .insert(ip.frag_offset(), ip.payload().to_vec())
            .is_none());
        if !ip.more_frags() {
            lengths.insert(
                ip.ident(),
                usize::from(ip.frag_offset()) + ip.payload().len(),
            );
        }
    }
    packets
        .into_iter()
        .map(|(id, fragments)| {
            let mut packet = Vec::new();
            for (offset, bytes) in fragments {
                assert_eq!(usize::from(offset), packet.len(), "fragment gap for {id}");
                packet.extend_from_slice(&bytes);
            }
            assert_eq!(
                Some(&packet.len()),
                lengths.get(&id),
                "missing final fragment for {id}"
            );
            let udp = UdpPacket::new_checked(&packet).unwrap();
            assert!(udp.verify_checksum(
                &IpAddress::Ipv4(Ipv4Addr::new(100, 96, 0, 1)),
                &IpAddress::Ipv4(Ipv4Addr::new(100, 96, 0, 2)),
            ));
            udp.payload().to_vec()
        })
        .collect()
}

#[test]
fn published_udp_supports_the_maximum_ipv4_payload_at_a_1500_byte_mtu() {
    let payload = (0..65507).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    assert_eq!(
        reassemble(published_fragments(std::slice::from_ref(&payload))),
        vec![payload]
    );
}

#[test]
fn simultaneous_published_datagrams_keep_all_their_fragments() {
    let mut payloads = vec![vec![1; 4096], vec![2; 8192], vec![3; 65507]];
    let mut received = reassemble(published_fragments(&payloads));
    payloads.sort();
    received.sort();
    assert_eq!(received, payloads);
}

fn guest_fragments(gateway: &Gateway, payload: &[u8], id: u16) -> Vec<Vec<u8>> {
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&12345u16.to_be_bytes());
    datagram.extend_from_slice(&9000u16.to_be_bytes());
    datagram.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    datagram.extend_from_slice(&[0, 0]); // IPv4 permits an omitted UDP checksum.
    datagram.extend_from_slice(payload);
    datagram
        .chunks(1480)
        .enumerate()
        .map(|(index, chunk)| {
            let mut frame = vec![0; 14 + 20 + chunk.len()];
            let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
            ethernet.set_dst_addr(EthernetAddress(gateway.config.gateway_mac));
            ethernet.set_src_addr(EthernetAddress(gateway.config.guest_mac));
            ethernet.set_ethertype(EthernetProtocol::Ipv4);
            let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len((20 + chunk.len()) as u16);
            ip.set_ident(id);
            ip.set_frag_offset((index * 1480) as u16);
            ip.set_more_frags((index + 1) * 1480 < datagram.len());
            ip.set_hop_limit(64);
            ip.set_next_header(IpProtocol::Udp);
            ip.set_src_addr(gateway.config.guest_ipv4);
            ip.set_dst_addr(Ipv4Addr::new(1, 1, 1, 1));
            ip.payload_mut().copy_from_slice(chunk);
            ip.fill_checksum();
            frame
        })
        .collect()
}

#[test]
fn out_of_order_guest_fragments_deliver_one_complete_udp_datagram() {
    let mut gateway = Gateway::new();
    let payload = (0..65507).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    let mut frames = guest_fragments(&gateway, &payload, 71);
    // Receive the first fragment last: classification still creates the
    // destination socket before smoltcp completes reassembly.
    frames.reverse();
    let mut table = udp_relay::UdpSocketTable::new();
    let (tx, rx) = mpsc::sync_channel(2);
    let count = frames.len();
    for (index, frame) in frames.into_iter().enumerate() {
        match classify_guest_frame(&frame, &[], None) {
            FrameAction::UdpFlow { destination } => {
                assert!(table.ensure_socket(destination, &mut gateway.sockets));
            }
            FrameAction::Passthrough => {}
            other => panic!("unexpected fragment action: {other:?}"),
        }
        gateway.ingress(frame);
        table.drain_to_relay(&mut gateway.sockets, &tx);
        if index + 1 < count {
            assert!(rx.try_recv().is_err(), "partial UDP payload escaped");
        }
    }
    let received = rx.try_recv().unwrap();
    assert_eq!(received.payload, payload);
    assert_eq!(received.destination, "1.1.1.1:9000".parse().unwrap());
    assert_eq!(received.guest.ip(), IpAddr::V4(gateway.config.guest_ipv4));
    assert!(rx.try_recv().is_err());
}

#[test]
fn malformed_guest_fragment_bounds_are_dropped_before_reassembly() {
    let gateway = Gateway::new();
    let mut frame = guest_fragments(&gateway, &[1; 4096], 72).remove(0);
    // Maximum encoded offset plus a full fragment exceeds a legal IPv4 packet.
    Ipv4Packet::new_unchecked(&mut frame[14..]).set_frag_offset(65528);
    assert_eq!(classify_guest_frame(&frame, &[], None), FrameAction::Drop);
    let mut frame = guest_fragments(&gateway, &[1; 4096], 73).remove(0);
    Ipv4Packet::new_unchecked(&mut frame[14..]).set_dont_frag(true);
    assert_eq!(classify_guest_frame(&frame, &[], None), FrameAction::Drop);
}

/// One Ethernet frame from the guest carrying `ip` (an IPv4 or IPv6 packet).
fn guest_frame(gateway: &Gateway, ethertype: EthernetProtocol, ip: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 14 + ip.len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
    ethernet.set_dst_addr(EthernetAddress(gateway.config.gateway_mac));
    ethernet.set_src_addr(EthernetAddress(gateway.config.guest_mac));
    ethernet.set_ethertype(ethertype);
    ethernet.payload_mut().copy_from_slice(ip);
    frame
}

fn echo_request_v4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, Ipv4Repr};
    let icmp = Icmpv4Repr::EchoRequest {
        ident: 7,
        seq_no: 1,
        data: b"hostile",
    };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Icmp,
        payload_len: icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0; ip.buffer_len() + icmp.buffer_len()];
    let checksum = smoltcp::phy::ChecksumCapabilities::default();
    let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut packet, &checksum);
    icmp.emit(
        &mut Icmpv4Packet::new_unchecked(packet.payload_mut()),
        &checksum,
    );
    bytes
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: IpProtocol, payload: &[u8]) -> Vec<u8> {
    use smoltcp::wire::{Ipv6Packet, Ipv6Repr};
    let ip = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header,
        payload_len: payload.len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0; ip.buffer_len() + payload.len()];
    let mut packet = Ipv6Packet::new_unchecked(&mut bytes[..]);
    ip.emit(&mut packet);
    packet.payload_mut().copy_from_slice(payload);
    bytes
}

fn echo_request_v6(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    use smoltcp::wire::{Icmpv6Packet, Icmpv6Repr};
    let icmp = Icmpv6Repr::EchoRequest {
        ident: 7,
        seq_no: 1,
        data: b"hostile",
    };
    let mut body = vec![0; icmp.buffer_len()];
    icmp.emit(
        &src,
        &dst,
        &mut Icmpv6Packet::new_unchecked(&mut body[..]),
        &smoltcp::phy::ChecksumCapabilities::default(),
    );
    ipv6_packet(src, dst, IpProtocol::Icmpv6, &body)
}

/// Run the gateway's ICMP path over `frames` the way the poll loop does:
/// ingress, drain the raw sockets, then egress. Returns what reached the guest.
fn ping_gateway(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut gateway = Gateway::new();
    let (icmp4, icmp6) = add_icmp_raw_sockets(&mut gateway.sockets);
    let egress = EgressPolicy::unrestricted();
    let gateway_addrs = [
        IpAddr::V4(gateway.config.gateway_ipv4),
        IpAddr::V6(gateway.config.gateway_ipv6),
    ];
    let (to_relay, _from_guest) = mpsc::sync_channel(16);
    for frame in frames {
        gateway.ingress(frame);
    }
    drain_icmp_echo(
        &mut gateway.sockets,
        icmp4,
        false,
        &egress,
        &gateway_addrs,
        &to_relay,
    );
    drain_icmp_echo(
        &mut gateway.sockets,
        icmp6,
        true,
        &egress,
        &gateway_addrs,
        &to_relay,
    );
    gateway.egress()
}

#[test]
fn a_ping_from_the_unspecified_address_is_dropped_not_a_gateway_panic() {
    let gateway = Gateway::new();
    let (gw4, gw6) = (gateway.config.gateway_ipv4, gateway.config.gateway_ipv6);
    let hostile = vec![
        guest_frame(
            &gateway,
            EthernetProtocol::Ipv4,
            &echo_request_v4(Ipv4Addr::UNSPECIFIED, gw4),
        ),
        guest_frame(
            &gateway,
            EthernetProtocol::Ipv4,
            &echo_request_v4(Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(8, 8, 8, 8)),
        ),
        guest_frame(
            &gateway,
            EthernetProtocol::Ipv4,
            &echo_request_v4(Ipv4Addr::BROADCAST, gw4),
        ),
        guest_frame(
            &gateway,
            EthernetProtocol::Ipv6,
            &echo_request_v6(Ipv6Addr::UNSPECIFIED, gw6),
        ),
        guest_frame(
            &gateway,
            EthernetProtocol::Ipv6,
            &echo_request_v6("ff02::1".parse().unwrap(), gw6),
        ),
    ];
    assert!(
        ping_gateway(hostile).is_empty(),
        "no reply goes to an address that cannot receive one"
    );

    // An ordinary ping of the gateway is still answered.
    let gateway = Gateway::new();
    let guest4 = gateway.config.guest_ipv4;
    let replies = ping_gateway(vec![guest_frame(
        &gateway,
        EthernetProtocol::Ipv4,
        &echo_request_v4(guest4, gw4),
    )]);
    assert_eq!(replies.len(), 1, "the gateway answers a normal ping");
}

#[test]
fn a_watchlist_entry_records_a_ping_and_a_block_entry_drops_it() {
    use sha2::{Digest, Sha256};
    let blocked = Ipv4Addr::new(203, 0, 113, 10);
    let watched = Ipv4Addr::new(203, 0, 113, 11);
    let other = Ipv4Addr::new(203, 0, 113, 12);
    let hex = |ip: Ipv4Addr| -> String {
        Sha256::digest(ip.to_string())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let dir = tempfile::tempdir().unwrap();
    let watchlist = dir.path().join(crate::watchlist::EGRESS_WATCHLIST_FILE);
    std::fs::write(
        &watchlist,
        format!(
            "b1 ip-sha256:{} block\nw1 ip-sha256:{}\n",
            hex(blocked),
            hex(watched)
        ),
    )
    .unwrap();
    let signals = dir.path().join(crate::EGRESS_SIGNALS_LOG);
    let denials = dir.path().join("denials");
    let egress = EgressPolicy::unrestricted()
        .with_denial_log(denials.clone())
        .with_watchlist(watchlist, signals.clone());

    let mut gateway = Gateway::new();
    let (icmp4, icmp6) = add_icmp_raw_sockets(&mut gateway.sockets);
    let (guest4, guest6) = (gateway.config.guest_ipv4, gateway.config.guest_ipv6);
    let gateway_addrs = [
        IpAddr::V4(gateway.config.gateway_ipv4),
        IpAddr::V6(gateway.config.gateway_ipv6),
    ];
    let (to_relay, from_guest) = mpsc::sync_channel(16);
    for (ethertype, ip) in [
        (EthernetProtocol::Ipv4, echo_request_v4(guest4, blocked)),
        // The same host, spelled as an IPv4-mapped IPv6 address.
        (
            EthernetProtocol::Ipv6,
            echo_request_v6(guest6, blocked.to_ipv6_mapped()),
        ),
        (EthernetProtocol::Ipv4, echo_request_v4(guest4, watched)),
        (EthernetProtocol::Ipv4, echo_request_v4(guest4, other)),
    ] {
        let frame = guest_frame(&gateway, ethertype, &ip);
        gateway.ingress(frame);
    }
    for (handle, is_ipv6) in [(icmp4, false), (icmp6, true)] {
        drain_icmp_echo(
            &mut gateway.sockets,
            handle,
            is_ipv6,
            &egress,
            &gateway_addrs,
            &to_relay,
        );
    }

    let relayed: Vec<IpAddr> = from_guest.try_iter().map(|echo| echo.destination).collect();
    assert_eq!(
        relayed,
        [IpAddr::V4(watched), IpAddr::V4(other)],
        "a block entry keeps the echo from the relay"
    );
    let log = std::fs::read_to_string(&signals).unwrap();
    for line in [
        format!("egress watch b1 {blocked}\n"),
        format!("egress watch b1 {}\n", blocked.to_ipv6_mapped()),
        format!("egress watch w1 {watched}\n"),
    ] {
        assert!(log.contains(&line), "{log}");
    }
    assert!(!log.contains(&other.to_string()), "{log}");
    assert!(!denials.exists(), "a block is not recorded as a denial");
}

#[test]
fn a_raw_reply_to_the_unspecified_address_is_dropped_by_the_interface() {
    // Even a reply that reaches a raw socket addressed to 0.0.0.0 (or ::) is
    // dropped on egress rather than asserted against, and does not wedge the
    // socket: the next, valid reply still goes out.
    let mut gateway = Gateway::new();
    let (icmp4, icmp6) = add_icmp_raw_sockets(&mut gateway.sockets);
    let gw4 = gateway.config.gateway_ipv4;
    let guest4 = gateway.config.guest_ipv4;
    let echo = |guest: IpAddr, destination: IpAddr, seq: u16| icmp_relay::IcmpEcho {
        guest,
        destination,
        ident: 1,
        seq,
        data: b"x".to_vec(),
    };
    let bad4 = icmp_relay::build_echo_reply_v4(&echo(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(gw4),
        1,
    ))
    .unwrap();
    let bad6 = icmp_relay::build_echo_reply_v6(&echo(
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(gateway.config.gateway_ipv6),
        1,
    ))
    .unwrap();
    let good4 =
        icmp_relay::build_echo_reply_v4(&echo(IpAddr::V4(guest4), IpAddr::V4(gw4), 2)).unwrap();
    {
        let socket = gateway.sockets.get_mut::<RawSocket>(icmp4);
        socket.send_slice(&bad4).unwrap();
        socket.send_slice(&good4).unwrap();
    }
    gateway
        .sockets
        .get_mut::<RawSocket>(icmp6)
        .send_slice(&bad6)
        .unwrap();
    assert_eq!(gateway.egress().len(), 1, "only the valid reply leaves");
}

#[test]
fn an_icmpv6_error_for_an_unspecified_source_is_not_sent() {
    // UDP from :: to a gateway port nothing listens on would make smoltcp
    // answer "port unreachable" to ::, which used to panic choosing a source.
    let mut gateway = Gateway::new();
    let gw6 = gateway.config.gateway_ipv6;
    let mut udp = Vec::new();
    udp.extend_from_slice(&40000u16.to_be_bytes());
    udp.extend_from_slice(&9u16.to_be_bytes());
    udp.extend_from_slice(&12u16.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(b"ping");
    let packet = ipv6_packet(Ipv6Addr::UNSPECIFIED, gw6, IpProtocol::Udp, &udp);
    let frame = guest_frame(&gateway, EthernetProtocol::Ipv6, &packet);
    gateway.ingress(frame);
    assert!(gateway.egress().is_empty());
}

/// One guest UDP datagram to `destination` (IPv4 or IPv6 by its family), from
/// the guest's address of that family.
fn guest_udp(gateway: &Gateway, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    use smoltcp::wire::{Ipv4Repr, UdpRepr};
    let udp = UdpRepr {
        src_port: 12345,
        dst_port: destination.port(),
    };
    let source: IpAddr = match destination {
        SocketAddr::V4(_) => gateway.config.guest_ipv4.into(),
        SocketAddr::V6(_) => gateway.config.guest_ipv6.into(),
    };
    let checksum = smoltcp::phy::ChecksumCapabilities::default();
    let mut body = vec![0; udp.header_len() + payload.len()];
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut body[..]),
        &source.into(),
        &destination.ip().into(),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &checksum,
    );
    match (source, destination.ip()) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            let ip = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: body.len(),
                hop_limit: 64,
            };
            let mut bytes = vec![0; ip.buffer_len() + body.len()];
            let mut packet = Ipv4Packet::new_unchecked(&mut bytes[..]);
            ip.emit(&mut packet, &checksum);
            packet.payload_mut().copy_from_slice(&body);
            guest_frame(gateway, EthernetProtocol::Ipv4, &bytes)
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => guest_frame(
            gateway,
            EthernetProtocol::Ipv6,
            &ipv6_packet(src_addr, dst_addr, IpProtocol::Udp, &body),
        ),
        _ => unreachable!("the source is chosen by the destination's family"),
    }
}

#[test]
fn a_multicast_or_broadcast_datagram_is_not_relayed_to_another_destination_on_its_port() {
    // smoltcp gives a multicast or broadcast datagram, of either family, to
    // the first socket bound to its port. It is relayed to its own
    // destination: attributed to that socket's, an IPv6 one reached an IPv4
    // host, whose reply then panicked the poll thread on egress.
    let mut gateway = Gateway::new();
    let mut table = udp_relay::UdpSocketTable::new();
    let (tx, rx) = mpsc::sync_channel(8);
    let (reply_tx, reply_rx) = mpsc::sync_channel(8);
    let unicast: SocketAddr = "203.0.113.7:9000".parse().unwrap();
    let groups: [SocketAddr; 3] = [
        "[ff02::1]:9000".parse().unwrap(),
        "224.0.0.251:9000".parse().unwrap(),
        "255.255.255.255:9000".parse().unwrap(),
    ];

    // The stack's own order: classify, admit, ingress, drain.
    let mut relay = |gateway: &mut Gateway, destination: SocketAddr, admitted: bool| {
        let frame = guest_udp(gateway, destination, b"payload");
        assert_eq!(
            classify_guest_frame(&frame, &[], None),
            FrameAction::UdpFlow { destination }
        );
        if admitted {
            assert!(table.ensure_socket(destination, &mut gateway.sockets));
        }
        gateway.ingress(frame);
        table.drain_to_relay(&mut gateway.sockets, &tx);
        rx.try_iter().collect::<Vec<_>>()
    };

    let relayed = relay(&mut gateway, unicast, true);
    assert_eq!(relayed.len(), 1);
    assert_eq!(relayed[0].destination, unicast);

    // Not admitted (in the stack such a frame never reaches smoltcp at all):
    // the unicast socket takes the datagram, and nothing is relayed.
    for group in groups {
        assert!(relay(&mut gateway, group, false).is_empty(), "{group}");
    }

    for group in groups {
        let relayed = relay(&mut gateway, group, true);
        assert_eq!(relayed.len(), 1, "{group}");
        assert_eq!(relayed[0].destination, group);
        assert_eq!(relayed[0].guest.is_ipv4(), group.is_ipv4());
        assert_eq!(relayed[0].payload, b"payload");
        reply_tx.send(relayed.into_iter().next().unwrap()).unwrap();
    }

    // Replies to what was relayed leave without a panic.
    table.deliver_replies(&mut gateway.sockets, &reply_rx);
    gateway.egress();
}

#[test]
fn a_published_udp_session_carries_only_datagrams_addressed_to_it() {
    let mut gateway = Gateway::new();
    let mut table =
        PublishedUdpTable::new(gateway.config.gateway_ipv4, gateway.config.guest_ipv4, 123);
    let (tx, rx) = mpsc::sync_channel(1);
    tx.send(InboundUdpDatagram {
        host_port: 9000,
        guest_port: 12345,
        client: SocketAddr::from(([127, 0, 0, 1], 10000)),
        payload: b"request".to_vec(),
    })
    .unwrap();
    table.deliver_inbound(&mut gateway.sockets, &rx);
    let frames = gateway.egress();
    let ip = Ipv4Packet::new_checked(&frames[0][14..]).unwrap();
    let session_port = UdpPacket::new_checked(ip.payload()).unwrap().src_port();

    let (to_host, from_guest) = mpsc::sync_channel(8);
    // A group's datagram on the session's port lands in the session socket,
    // but is no answer to the session's client.
    for group in [Ipv4Addr::new(224, 0, 0, 251), Ipv4Addr::BROADCAST] {
        let frame = guest_udp(&gateway, (group, session_port).into(), b"group");
        gateway.ingress(frame);
        assert!(!table.drain_to_host(&mut gateway.sockets, &to_host));
    }
    let reply = (gateway.config.gateway_ipv4, session_port).into();
    assert!(table.is_session_endpoint(reply));
    let frame = guest_udp(&gateway, reply, b"reply");
    gateway.ingress(frame);
    assert!(table.drain_to_host(&mut gateway.sockets, &to_host));
    assert_eq!(from_guest.try_recv().unwrap().payload, b"reply");
    assert!(from_guest.try_recv().is_err());
}

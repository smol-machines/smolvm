//! CNI netns ↔ virtio-net L2 bridge for the Kubernetes runtime.
//!
//! Kubernetes semantics require the pod to live *in* its CNI-allocated network
//! namespace with the CNI-assigned IP, reachable at L2 from other pods — which
//! the smoltcp NAT gateway ([`crate::frame_stream`]) deliberately does not
//! provide. This module gives the alternative "netns-tap" datapath the
//! containerd shim uses (see docs/kubernetes-runtime.md):
//!
//! ```text
//!  CNI netns                         host (shim)                 guest
//!  ┌─────────┐   ethernet frames   ┌──────────────┐  unixstream ┌────────┐
//!  │  tapX    │◀───────────────────▶│ netns_tap    │◀───────────▶│ libkrun │
//!  │ (vethed  │   raw, no framing   │ frame pump   │  4B-len +   │virtio-  │
//!  │  by CNI) │                     │              │   frame     │  net    │
//!  └─────────┘                     └──────────────┘             └────────┘
//! ```
//!
//! The shim opens a tap **inside the pod netns**, plugs it into the CNI bridge
//! the same way a container veth would be, and pumps raw Ethernet frames
//! between the tap fd and libkrun's unixstream (which uses the
//! `[4-byte BE length][frame]` protocol from [`crate::frame_stream`]). No
//! routing or NAT lives here — the guest configures the CNI address/routes/MTU
//! statically from boot config. Frames toward the guest pass unchanged; every
//! frame the guest emits is checked by [`check_guest_frame`] first, which holds
//! it to the pod's own MAC and IPv4 address and to the cloud-metadata floor.
//!
//! The source checks matter because the redirected frames leave on the pod's
//! veth into the node's CNI bridge. A frame carrying another pod's source MAC
//! would move that MAC to this pod's bridge port in the node's FDB, and an ARP
//! claiming another pod's IP would repoint its neighbours' ARP entries at this
//! pod; either way the victim's traffic would be delivered to this veth and
//! redirected into the guest.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Shutdown};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::egress::is_cloud_metadata_endpoint;
use crate::frame_stream::{read_frame, write_frame};

/// Largest Ethernet frame we relay (jumbo-safe MTU + header + VLAN slack).
const TAP_READ_BUF: usize = 65_536;

/// A running netns-tap bridge. Dropping it signals both pump threads to stop
/// and joins them; the tap fd closes with the bridge.
pub struct NetnsTapBridge {
    stop: Arc<AtomicBool>,
    stream: Arc<UnixStream>,
    wake_sockets: Vec<UnixStream>,
    threads: Vec<JoinHandle<()>>,
}

impl NetnsTapBridge {
    /// Stop the pumps and join. Idempotent; also called on drop.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Closing a duplicated TAP fd does not reliably interrupt a read that
        // is already blocked in another thread. The TAP workers therefore poll
        // dedicated wake sockets, while shutting down the shared Unix stream
        // interrupts any framed read or write already in progress.
        let _ = self.stream.shutdown(Shutdown::Both);
        for wake in &self.wake_sockets {
            let _ = wake.shutdown(Shutdown::Both);
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for NetnsTapBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The addresses the launcher gave the guest NIC on the pod network: the CNI
/// interface's MAC and the pod's IPv4 address. The guest may send only as
/// these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestIdentity {
    /// MAC the guest's virtio-net NIC is configured with.
    pub mac: [u8; 6],
    /// The pod's CNI-assigned IPv4 address.
    pub ipv4: Ipv4Addr,
}

/// Why [`check_guest_frame`] refused a guest frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameDrop {
    /// Shorter than the headers it claims to carry.
    Truncated,
    /// Ethernet source MAC is not the guest's.
    SourceMac,
    /// An EtherType other than IPv4 or ARP (IPv6, VLAN tags, LLC, ...).
    EtherType,
    /// A header that does not parse as well-formed IPv4 or Ethernet/IPv4 ARP.
    Malformed,
    /// IPv4 source address is not the pod's.
    SourceIp,
    /// An IPv4 option other than end, no-op or router alert.
    IpOption,
    /// An IP-in-IP, GRE or similar tunnel packet.
    Tunnel,
    /// Addressed to a cloud metadata endpoint.
    Metadata,
    /// ARP sender hardware or protocol address is not the guest's.
    ArpSender,
}

impl FrameDrop {
    fn as_str(self) -> &'static str {
        match self {
            FrameDrop::Truncated => "truncated",
            FrameDrop::SourceMac => "spoofed source MAC",
            FrameDrop::EtherType => "unsupported ethertype",
            FrameDrop::Malformed => "malformed header",
            FrameDrop::SourceIp => "spoofed source IPv4",
            FrameDrop::IpOption => "disallowed IPv4 option",
            FrameDrop::Tunnel => "tunnel protocol",
            FrameDrop::Metadata => "cloud metadata destination",
            FrameDrop::ArpSender => "spoofed ARP sender",
        }
    }
}

const ETH_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;

/// IP protocols that encapsulate another packet: IP-in-IP (4), IPv6-in-IPv4
/// (41), GRE (47), IPIP (94), EtherIP (97), ENCAP (98), L2TPv3 (115) and
/// MPLS-in-IP (137). A node that decapsulates one would route an inner packet
/// whose destination the floor never saw.
const TUNNEL_PROTOCOLS: [u8; 8] = [4, 41, 47, 94, 97, 98, 115, 137];

/// Decide whether a frame the guest emitted may reach the pod network. Pure
/// and allocation-free; runs once per guest frame.
///
/// Passes only IPv4 and ARP whose Ethernet source is `guest.mac`. IPv4 needs a
/// well-formed header from `guest.ipv4`, a destination that is not a cloud
/// metadata endpoint ([`is_cloud_metadata_endpoint`]), no option but end,
/// no-op and router alert (so no source route names a further hop), and no
/// tunnel protocol. Every fragment carries the full header, so fragments are
/// checked like whole packets. ARP must be Ethernet/IPv4 with `guest.mac` as
/// sender hardware address, `guest.ipv4` as sender protocol address (or
/// `0.0.0.0` in a duplicate-address probe) and no metadata target.
///
/// Everything else is dropped: IPv6, because the launcher is never told the
/// pod's IPv6 address, so neither its source nor its neighbour discovery could
/// be held to the pod's own; VLAN-tagged frames, which the guest NIC is never
/// configured to send; and every other EtherType.
pub fn check_guest_frame(guest: &GuestIdentity, frame: &[u8]) -> Result<(), FrameDrop> {
    if frame.len() < ETH_HEADER {
        return Err(FrameDrop::Truncated);
    }
    if frame[6..12] != guest.mac {
        return Err(FrameDrop::SourceMac);
    }
    let payload = &frame[ETH_HEADER..];
    match u16::from_be_bytes([frame[12], frame[13]]) {
        ETHERTYPE_IPV4 => check_ipv4(guest, payload),
        ETHERTYPE_ARP => check_arp(guest, payload),
        _ => Err(FrameDrop::EtherType),
    }
}

fn check_ipv4(guest: &GuestIdentity, packet: &[u8]) -> Result<(), FrameDrop> {
    if packet.len() < 20 {
        return Err(FrameDrop::Truncated);
    }
    if packet[0] >> 4 != 4 {
        return Err(FrameDrop::Malformed);
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    // Ethernet pads a short packet, so the frame may run past `total_len`.
    if header_len < 20 || total_len < header_len || total_len > packet.len() {
        return Err(FrameDrop::Malformed);
    }
    if packet[12..16] != guest.ipv4.octets() {
        return Err(FrameDrop::SourceIp);
    }
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if is_cloud_metadata_endpoint(IpAddr::V4(dst)) {
        return Err(FrameDrop::Metadata);
    }
    if TUNNEL_PROTOCOLS.contains(&packet[9]) {
        return Err(FrameDrop::Tunnel);
    }
    check_ipv4_options(&packet[20..header_len])
}

/// Allow end-of-list, no-op and router alert (IGMP reports carry it) and
/// refuse the rest, chiefly loose and strict source routes.
fn check_ipv4_options(options: &[u8]) -> Result<(), FrameDrop> {
    const END: u8 = 0;
    const NOOP: u8 = 1;
    const ROUTER_ALERT: u8 = 148;
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            END => return Ok(()),
            NOOP => i += 1,
            ROUTER_ALERT => {
                if options.get(i + 1) != Some(&4) || i + 4 > options.len() {
                    return Err(FrameDrop::Malformed);
                }
                i += 4;
            }
            _ => return Err(FrameDrop::IpOption),
        }
    }
    Ok(())
}

fn check_arp(guest: &GuestIdentity, packet: &[u8]) -> Result<(), FrameDrop> {
    const REQUEST: u16 = 1;
    const REPLY: u16 = 2;
    if packet.len() < 28 {
        return Err(FrameDrop::Truncated);
    }
    let op = u16::from_be_bytes([packet[6], packet[7]]);
    // Ethernet hardware, IPv4 protocol, 6- and 4-byte addresses.
    if packet[0..6] != [0, 1, 8, 0, 6, 4] || !(op == REQUEST || op == REPLY) {
        return Err(FrameDrop::Malformed);
    }
    if packet[8..14] != guest.mac {
        return Err(FrameDrop::ArpSender);
    }
    let sender_ip = &packet[14..18];
    let probe = op == REQUEST && sender_ip == [0, 0, 0, 0];
    if sender_ip != guest.ipv4.octets() && !probe {
        return Err(FrameDrop::ArpSender);
    }
    let target = Ipv4Addr::new(packet[24], packet[25], packet[26], packet[27]);
    if is_cloud_metadata_endpoint(IpAddr::V4(target)) {
        return Err(FrameDrop::Metadata);
    }
    Ok(())
}

/// Pump raw Ethernet frames between a tap fd and libkrun's unixstream.
///
/// `tap` is a TAP device fd opened with `IFF_NO_PI` (no 4-byte packet-info
/// prefix — payloads are bare Ethernet frames). `stream` is the AF_UNIX stream
/// libkrun is given for its virtio-net backend. Two threads run until either
/// side closes or [`NetnsTapBridge::shutdown`] is called:
/// - **tap → stream**: `read()` a frame from the tap, `write_frame` it (adds the
///   4-byte length prefix libkrun expects).
/// - **stream → tap**: `read_frame` (strips the prefix), drop the frame unless
///   [`check_guest_frame`] passes it for `guest`, `write()` it raw to the tap.
pub fn start_netns_tap_bridge(
    stream: UnixStream,
    tap: OwnedFd,
    guest: GuestIdentity,
) -> io::Result<NetnsTapBridge> {
    // TAP writes can otherwise block behind a full device queue after shutdown
    // begins. Both duplicated fds share this file status flag.
    set_nonblocking(tap.as_raw_fd())?;
    let tap_rx = tap.try_clone()?;
    let tap_tx = tap;
    let stream = Arc::new(stream);
    let (tap_wake_worker, tap_wake_control) = UnixStream::pair()?;
    let (stream_wake_worker, stream_wake_control) = UnixStream::pair()?;

    let stop = Arc::new(AtomicBool::new(false));

    let stop_a = stop.clone();
    let stream_tx = stream.clone();
    let t_up = std::thread::Builder::new()
        .name("netns-tap-tx".into())
        .spawn(move || pump_tap_to_stream(tap_rx, stream_tx, tap_wake_worker, &stop_a))?;

    let stop_b = stop.clone();
    let stream_rx = stream.clone();
    let t_down = match std::thread::Builder::new()
        .name("netns-tap-rx".into())
        .spawn(move || pump_stream_to_tap(stream_rx, tap_tx, guest, stream_wake_worker, &stop_b))
    {
        Ok(thread) => thread,
        Err(error) => {
            stop.store(true, Ordering::SeqCst);
            let _ = stream.shutdown(Shutdown::Both);
            let _ = tap_wake_control.shutdown(Shutdown::Both);
            let _ = stream_wake_control.shutdown(Shutdown::Both);
            let _ = t_up.join();
            return Err(error);
        }
    };

    Ok(NetnsTapBridge {
        stop,
        stream,
        wake_sockets: vec![tap_wake_control, stream_wake_control],
        threads: vec![t_up, t_down],
    })
}

fn pump_tap_to_stream(tap: OwnedFd, stream: Arc<UnixStream>, wake: UnixStream, stop: &AtomicBool) {
    let mut buf = vec![0u8; TAP_READ_BUF];
    let fd = tap.as_raw_fd();
    while !stop.load(Ordering::SeqCst) {
        match wait_for_fd(fd, libc::POLLIN, wake.as_raw_fd(), stop) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                if !stop.load(Ordering::SeqCst) {
                    tracing::debug!("netns-tap: tap poll ended: {e}");
                }
                break;
            }
        }
        match read_fd(fd, &mut buf) {
            Ok(0) => break, // tap closed
            Ok(n) => {
                let mut stream = stream.as_ref();
                if let Err(e) = write_frame(&mut stream, &buf[..n]) {
                    if !stop.load(Ordering::SeqCst) {
                        tracing::debug!("netns-tap: stream write ended: {e}");
                    }
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if !stop.load(Ordering::SeqCst) {
                    tracing::debug!("netns-tap: tap read ended: {e}");
                }
                break;
            }
        }
    }
}

fn pump_stream_to_tap(
    stream: Arc<UnixStream>,
    tap: OwnedFd,
    guest: GuestIdentity,
    wake: UnixStream,
    stop: &AtomicBool,
) {
    let fd = tap.as_raw_fd();
    let mut dropped: u64 = 0;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = stream.as_ref();
        match read_frame(&mut stream) {
            Ok(frame) => {
                if let Err(reason) = check_guest_frame(&guest, &frame) {
                    dropped += 1;
                    // Log the 1st, 2nd, 4th, 8th, ... drop, so a guest sending
                    // refused frames in a loop cannot flood the log.
                    if dropped.is_power_of_two() {
                        tracing::warn!(
                            dropped,
                            reason = reason.as_str(),
                            "netns-tap: dropped guest frame"
                        );
                    }
                    continue;
                }
                match write_tap_frame(fd, &frame, wake.as_raw_fd(), stop) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        if !stop.load(Ordering::SeqCst) {
                            tracing::debug!("netns-tap: tap write ended: {e}");
                        }
                        break;
                    }
                }
            }
            Err(e) => {
                if !stop.load(Ordering::SeqCst) {
                    tracing::debug!("netns-tap: stream read ended: {e}");
                }
                break;
            }
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0
        && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait for TAP readiness or an explicit bridge shutdown wakeup.
fn wait_for_fd(fd: RawFd, events: i16, wake_fd: RawFd, stop: &AtomicBool) -> io::Result<bool> {
    while !stop.load(Ordering::SeqCst) {
        let mut fds = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if stop.load(Ordering::SeqCst)
            || fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        {
            return Ok(false);
        }
        if fds[0].revents & (events | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

// Raw fd read/write: the tap fd is a character device, not a std type. Using
// libc directly avoids wrapping it in a File (whose Drop would double-close a
// try_clone'd fd we already own).

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write_tap_frame(fd: RawFd, buf: &[u8], wake_fd: RawFd, stop: &AtomicBool) -> io::Result<bool> {
    loop {
        if !wait_for_fd(fd, libc::POLLOUT, wake_fd, stop)? {
            return Ok(false);
        }
        // One write() call per Ethernet frame (tap semantics are datagram-like).
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock
                || error.kind() == io::ErrorKind::Interrupted
            {
                continue;
            }
            return Err(error);
        }
        if (n as usize) != buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short tap write truncated an ethernet frame",
            ));
        }
        return Ok(true);
    }
}

/// Open a TAP device inside the network namespace at `netns_path` and return
/// its fd. The tap is created with `IFF_TAP | IFF_NO_PI`, named `ifname`, and
/// brought up; the CNI plugin (already run by containerd) owns bridging it into
/// the pod network. The fd remains valid in the caller's process after we
/// switch back to the original netns — only the *device* lives in the pod's
/// netns.
///
/// Requires `CAP_SYS_ADMIN`. Isolated so the frame pump can be unit-tested
/// without root ([`start_netns_tap_bridge`] takes any `OwnedFd`).
#[cfg(target_os = "linux")]
pub fn open_tap_in_netns(netns_path: &str, ifname: &str) -> io::Result<OwnedFd> {
    use std::fs::File;
    use std::os::fd::AsFd;

    if ifname.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }

    // Remember our current netns so we can return to it no matter what.
    let self_ns = File::open("/proc/self/ns/net")?;
    let target = File::open(netns_path)?;

    // setns(CLONE_NEWNET) affects only the calling thread, so do the whole
    // enter → create tap → restore on a dedicated scoped thread. That keeps the
    // caller's thread (and any tokio worker it belongs to) in the host netns.
    let ifname = ifname.to_string();
    std::thread::scope(|s| {
        s.spawn(|| -> io::Result<OwnedFd> {
            enter_netns(target.as_fd().as_raw_fd())?;
            let res = create_tap(&ifname);
            // Always attempt to restore, even on failure — a scoped worker left
            // in the pod netns would be a latent bug if the platform ever
            // pooled it (it does not today, but don't rely on that).
            let _ = enter_netns(self_ns.as_fd().as_raw_fd());
            res
        })
        .join()
        .map_err(|_| io::Error::other("tap-open thread panicked"))?
    })
}

/// Wire a tap (created by [`open_tap_in_netns`]) into the pod's CNI datapath via
/// `tc` mirred redirect: every frame arriving on the CNI interface (`cni_if` —
/// the veth the CNI plugin placed in the netns) is redirected to the tap's
/// egress (into the VM), and every frame the VM emits on the tap is redirected
/// back onto the CNI interface. The guest NIC, configured with the pod's CNI
/// IP+MAC, thus appears on the pod network at L2. This is Kata's "tcfilter" mode
/// and works with any CNI plugin (no assumptions about bridges/veth naming).
///
/// Runs `tc` inside `netns_path` via `nsenter`. Requires CAP_NET_ADMIN; call in
/// the boot subprocess's privileged window, before any uid drop. Both `tc` and
/// `nsenter` (iproute2 + util-linux) must be on PATH — they are on every k8s node.
#[cfg(target_os = "linux")]
pub fn setup_tc_redirect(netns_path: &str, cni_if: &str, tap_if: &str) -> io::Result<()> {
    // An ingress qdisc on each device gives us the ingress hook the mirred
    // redirect attaches to. `matchall` (kernel 4.9+) classifies every frame.
    //
    // This must be idempotent: the tap dies with its fd, but the CNI interface
    // outlives the VM, so a VM restarted in the same pod finds the previous
    // run's qdisc and a redirect to a tap that no longer exists. `replace`
    // keeps an existing qdisc, and our filter sits at its own priority so it
    // can be swapped without touching filters anything else installed.
    let pref = REDIRECT_PREF;
    for dev in [cni_if, tap_if] {
        tc(netns_path, &["qdisc", "replace", "dev", dev, "ingress"])?;
    }
    let stale = tc(
        netns_path,
        &["filter", "show", "dev", cni_if, "ingress", "pref", pref],
    )?;
    if !stale.trim().is_empty() {
        tc(
            netns_path,
            &["filter", "del", "dev", cni_if, "ingress", "pref", pref],
        )?;
    }
    for (from, to) in [(cni_if, tap_if), (tap_if, cni_if)] {
        tc(
            netns_path,
            &[
                "filter", "add", "dev", from, "ingress", "pref", pref, "protocol", "all",
                "matchall", "action", "mirred", "egress", "redirect", "dev", to,
            ],
        )?;
    }
    Ok(())
}

/// tc priority of the redirect filters, chosen so they can be found and
/// replaced on re-attach without disturbing other ingress filters.
#[cfg(target_os = "linux")]
const REDIRECT_PREF: &str = "49152";

#[cfg(target_os = "linux")]
fn tc(netns_path: &str, args: &[&str]) -> io::Result<String> {
    let out = std::process::Command::new("nsenter")
        .arg(format!("--net={netns_path}"))
        .arg("tc")
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "nsenter --net={netns_path} tc {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn enter_netns(ns_fd: RawFd) -> io::Result<()> {
    let rc = unsafe { libc::setns(ns_fd, libc::CLONE_NEWNET) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_tap(ifname: &str) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let tun = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR) };
    if tun < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: tun >= 0 is a fresh owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(tun) };

    #[repr(C)]
    struct Ifreq {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    let mut req = Ifreq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    for (i, b) in ifname.bytes().enumerate() {
        req.name[i] = b as libc::c_char;
    }
    // TUNSETIFF = _IOW('T', 202, int)
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    bring_up(ifname)?;
    Ok(owned)
}

/// `ip link set <ifname> up` via a netlink-free SIOCSIFFLAGS ioctl (we are in
/// the target netns on this thread).
#[cfg(target_os = "linux")]
fn bring_up(ifname: &str) -> io::Result<()> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = scopeguard_close(sock);

    #[repr(C)]
    struct IfreqFlags {
        name: [libc::c_char; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    let mut req = IfreqFlags {
        name: [0; libc::IFNAMSIZ],
        flags: 0,
        _pad: [0; 22],
    };
    for (i, b) in ifname.bytes().enumerate() {
        req.name[i] = b as libc::c_char;
    }
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    if unsafe { libc::ioctl(sock, SIOCGIFFLAGS as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    req.flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if unsafe { libc::ioctl(sock, SIOCSIFFLAGS as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn scopeguard_close(fd: RawFd) -> impl Drop {
    struct Closer(RawFd);
    impl Drop for Closer {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    Closer(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;

    /// A socketpair stands in for both the tap fd and the libkrun stream so the
    /// pump logic runs without root or a real tap.
    fn socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        use std::os::fd::FromRawFd;
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    const GUEST_MAC: [u8; 6] = [0x0a, 0x58, 0x0a, 0x58, 0x00, 0x6c];
    const VICTIM_MAC: [u8; 6] = [0x0a, 0x58, 0x0a, 0x58, 0x00, 0x6d];
    const GATEWAY_MAC: [u8; 6] = [0x0a, 0x58, 0x0a, 0x58, 0x00, 0x01];
    const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 108);
    const VICTIM_IP: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 109);
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const ICMP: u8 = 1;

    fn guest() -> GuestIdentity {
        GuestIdentity {
            mac: GUEST_MAC,
            ipv4: GUEST_IP,
        }
    }

    fn eth(src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = GATEWAY_MAC.to_vec();
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// An IPv4 header plus 8 payload bytes; `frag` is the flags/offset word.
    fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, options: &[u8], frag: u16) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let header_len = 20 + options.len();
        let total = (header_len + 8) as u16;
        let mut p = vec![0x40 | (header_len / 4) as u8, 0];
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34]);
        p.extend_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[64, proto, 0, 0]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(options);
        p.extend_from_slice(&[0xab; 8]);
        p
    }

    fn ipv4_frame(dst: Ipv4Addr, proto: u8) -> Vec<u8> {
        eth(
            GUEST_MAC,
            ETHERTYPE_IPV4,
            &ipv4_packet(GUEST_IP, dst, proto, &[], 0),
        )
    }

    fn arp_packet(op: u16, sha: [u8; 6], spa: Ipv4Addr, tpa: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0, 1, 8, 0, 6, 4];
        p.extend_from_slice(&op.to_be_bytes());
        p.extend_from_slice(&sha);
        p.extend_from_slice(&spa.octets());
        p.extend_from_slice(&[0; 6]);
        p.extend_from_slice(&tpa.octets());
        p
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn passes_the_pods_own_traffic() {
        let g = guest();
        for dst in ["10.88.0.1", "10.88.0.109", "1.1.1.1", "255.255.255.255"] {
            for proto in [TCP, UDP, ICMP] {
                assert_eq!(check_guest_frame(&g, &ipv4_frame(ip(dst), proto)), Ok(()));
            }
        }
        // Link-local pod infrastructure stays reachable: NodeLocal DNSCache
        // and Calico's gateway.
        for dst in ["169.254.20.10", "169.254.1.1"] {
            assert_eq!(check_guest_frame(&g, &ipv4_frame(ip(dst), UDP)), Ok(()));
        }
        // An IGMP report carries router alert; NOP and END padding are fine.
        let igmp = ipv4_packet(GUEST_IP, ip("224.0.0.22"), 2, &[148, 4, 0, 0], 0);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &igmp)),
            Ok(())
        );
        let padded = ipv4_packet(GUEST_IP, ip("1.1.1.1"), TCP, &[1, 1, 0, 7], 0);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &padded)),
            Ok(())
        );
        // Ethernet padding after the IP packet.
        let mut short = ipv4_frame(ip("10.88.0.1"), UDP);
        short.extend_from_slice(&[0; 18]);
        assert_eq!(check_guest_frame(&g, &short), Ok(()));
        // A fragment of an ordinary packet.
        let frag = ipv4_packet(GUEST_IP, ip("1.1.1.1"), UDP, &[], 0x2000 | 185);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &frag)),
            Ok(())
        );
    }

    #[test]
    fn drops_cloud_metadata_for_every_protocol_and_fragment() {
        let g = guest();
        for dst in [
            "169.254.169.254",
            "169.254.169.253",
            "169.254.170.2",
            "169.254.170.23",
            "169.254.0.23",
            "169.254.42.42",
            "100.100.100.200",
        ] {
            for proto in [TCP, UDP, ICMP, 132, 0, 255] {
                assert_eq!(
                    check_guest_frame(&g, &ipv4_frame(ip(dst), proto)),
                    Err(FrameDrop::Metadata),
                    "{dst} proto {proto}"
                );
            }
            // First fragment (MF set) and later fragments (offset set).
            for frag in [0x2000, 0x2000 | 185, 370] {
                let packet = ipv4_packet(GUEST_IP, ip(dst), UDP, &[], frag);
                assert_eq!(
                    check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
                    Err(FrameDrop::Metadata),
                    "{dst} fragment {frag:#x}"
                );
            }
            // Behind NOP options.
            let packet = ipv4_packet(GUEST_IP, ip(dst), TCP, &[1, 1, 1, 1], 0);
            assert_eq!(
                check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
                Err(FrameDrop::Metadata)
            );
        }
    }

    #[test]
    fn drops_ipv6_and_tagged_frames() {
        let g = guest();
        // IPv6 to AWS's metadata address.
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        v6.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(
            &"fd00:ec2::254"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6.extend_from_slice(&[0; 8]);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, 0x86dd, &v6)),
            Err(FrameDrop::EtherType)
        );
        // An 802.1Q / 802.1ad tag around an ordinary IPv4 packet.
        for tpid in [0x8100u16, 0x88a8, 0x9100] {
            let mut tagged = vec![0, 0];
            tagged.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            tagged.extend_from_slice(&ipv4_packet(GUEST_IP, ip("1.1.1.1"), TCP, &[], 0));
            assert_eq!(
                check_guest_frame(&g, &eth(GUEST_MAC, tpid, &tagged)),
                Err(FrameDrop::EtherType)
            );
        }
        // RARP, LLDP and an 802.3 length field.
        for ethertype in [0x8035u16, 0x88cc, 0x0040] {
            assert_eq!(
                check_guest_frame(&g, &eth(GUEST_MAC, ethertype, &[0; 46])),
                Err(FrameDrop::EtherType)
            );
        }
    }

    #[test]
    fn drops_spoofed_sources() {
        let g = guest();
        let packet = ipv4_packet(GUEST_IP, ip("10.88.0.1"), TCP, &[], 0);
        for src in [VICTIM_MAC, GATEWAY_MAC, [0xff; 6], [0; 6]] {
            assert_eq!(
                check_guest_frame(&g, &eth(src, ETHERTYPE_IPV4, &packet)),
                Err(FrameDrop::SourceMac)
            );
        }
        for src in [VICTIM_IP, ip("0.0.0.0"), ip("10.88.0.1")] {
            let packet = ipv4_packet(src, ip("10.88.0.1"), TCP, &[], 0);
            assert_eq!(
                check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
                Err(FrameDrop::SourceIp)
            );
        }
    }

    #[test]
    fn drops_source_routes_and_tunnels() {
        let g = guest();
        // Loose and strict source routes through an allowed first hop.
        for kind in [0x83u8, 0x89] {
            let route = [kind, 7, 4, 169, 254, 169, 254, 0];
            let packet = ipv4_packet(GUEST_IP, ip("10.88.0.1"), TCP, &route, 0);
            assert_eq!(
                check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
                Err(FrameDrop::IpOption)
            );
        }
        // A router alert with the wrong length.
        let packet = ipv4_packet(GUEST_IP, ip("10.88.0.1"), 2, &[148, 8, 0, 0], 0);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
            Err(FrameDrop::Malformed)
        );
        for proto in TUNNEL_PROTOCOLS {
            assert_eq!(
                check_guest_frame(&g, &ipv4_frame(ip("10.88.0.1"), proto)),
                Err(FrameDrop::Tunnel),
                "proto {proto}"
            );
        }
    }

    #[test]
    fn arp_must_speak_for_the_guest_only() {
        let g = guest();
        let arp = |src, op, sha, spa, tpa: &str| {
            check_guest_frame(
                &g,
                &eth(src, ETHERTYPE_ARP, &arp_packet(op, sha, spa, ip(tpa))),
            )
        };
        // Request, gratuitous reply and duplicate-address probe.
        assert_eq!(arp(GUEST_MAC, 1, GUEST_MAC, GUEST_IP, "10.88.0.1"), Ok(()));
        assert_eq!(
            arp(GUEST_MAC, 2, GUEST_MAC, GUEST_IP, "10.88.0.108"),
            Ok(())
        );
        assert_eq!(
            arp(GUEST_MAC, 1, GUEST_MAC, ip("0.0.0.0"), "10.88.0.108"),
            Ok(())
        );
        // Claiming another pod's IP with the guest's own MAC: the poisoning case.
        assert_eq!(
            arp(GUEST_MAC, 2, GUEST_MAC, VICTIM_IP, "10.88.0.1"),
            Err(FrameDrop::ArpSender)
        );
        assert_eq!(
            arp(GUEST_MAC, 1, GUEST_MAC, VICTIM_IP, "10.88.0.1"),
            Err(FrameDrop::ArpSender)
        );
        // Another pod's MAC as sender hardware address.
        assert_eq!(
            arp(GUEST_MAC, 2, VICTIM_MAC, GUEST_IP, "10.88.0.1"),
            Err(FrameDrop::ArpSender)
        );
        assert_eq!(
            arp(VICTIM_MAC, 2, VICTIM_MAC, VICTIM_IP, "10.88.0.1"),
            Err(FrameDrop::SourceMac)
        );
        // The probe address is valid only in a request.
        assert_eq!(
            arp(GUEST_MAC, 2, GUEST_MAC, ip("0.0.0.0"), "10.88.0.1"),
            Err(FrameDrop::ArpSender)
        );
        for target in ["169.254.169.254", "169.254.0.23", "169.254.42.42"] {
            assert_eq!(
                arp(GUEST_MAC, 1, GUEST_MAC, GUEST_IP, target),
                Err(FrameDrop::Metadata),
                "{target}"
            );
        }
        // RARP and InARP opcodes, and a non-Ethernet/IPv4 header.
        for op in [0, 3, 4, 8] {
            assert_eq!(
                arp(GUEST_MAC, op, GUEST_MAC, GUEST_IP, "10.88.0.1"),
                Err(FrameDrop::Malformed)
            );
        }
        let mut odd = arp_packet(1, GUEST_MAC, GUEST_IP, ip("10.88.0.1"));
        odd[1] = 6;
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_ARP, &odd)),
            Err(FrameDrop::Malformed)
        );
    }

    #[test]
    fn refuses_frames_it_cannot_parse() {
        let g = guest();
        assert_eq!(check_guest_frame(&g, &[]), Err(FrameDrop::Truncated));
        let full = ipv4_frame(ip("1.1.1.1"), TCP);
        assert_eq!(
            check_guest_frame(&g, &full[..13]),
            Err(FrameDrop::Truncated)
        );
        assert_eq!(
            check_guest_frame(&g, &full[..33]),
            Err(FrameDrop::Truncated)
        );
        // Total length beyond the frame, as when a frame is cut short.
        assert_eq!(
            check_guest_frame(&g, &full[..full.len() - 1]),
            Err(FrameDrop::Malformed)
        );
        let arp = eth(
            GUEST_MAC,
            ETHERTYPE_ARP,
            &arp_packet(1, GUEST_MAC, GUEST_IP, ip("10.88.0.1")),
        );
        assert_eq!(check_guest_frame(&g, &arp[..41]), Err(FrameDrop::Truncated));

        let mangle = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut packet = ipv4_packet(GUEST_IP, ip("1.1.1.1"), TCP, &[], 0);
            f(&mut packet);
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet))
        };
        // Version 6 under the IPv4 EtherType.
        assert_eq!(mangle(&|p| p[0] = 0x65), Err(FrameDrop::Malformed));
        // Header length below 20 bytes.
        assert_eq!(mangle(&|p| p[0] = 0x44), Err(FrameDrop::Malformed));
        // Header length past the packet (options that are not there).
        assert_eq!(mangle(&|p| p[0] = 0x4f), Err(FrameDrop::Malformed));
        // Total length shorter than the header, and zero.
        assert_eq!(
            mangle(&|p| p[2..4].copy_from_slice(&[0, 19])),
            Err(FrameDrop::Malformed)
        );
        assert_eq!(
            mangle(&|p| p[2..4].copy_from_slice(&[0, 0])),
            Err(FrameDrop::Malformed)
        );
        // An option whose length runs off the header.
        let packet = ipv4_packet(GUEST_IP, ip("1.1.1.1"), TCP, &[1, 1, 1, 148], 0);
        assert_eq!(
            check_guest_frame(&g, &eth(GUEST_MAC, ETHERTYPE_IPV4, &packet)),
            Err(FrameDrop::Malformed)
        );
    }

    #[test]
    fn frames_relay_both_directions() {
        // "tap" side = a socketpair; the pump reads raw bytes from tap_far and
        // length-frames them onto the stream, and vice versa.
        let (tap_near, tap_far) = socketpair();
        let (stream_near_raw, stream_far_raw) = socketpair();
        let stream_near = UnixStream::from(stream_near_raw);
        let mut stream_far = UnixStream::from(stream_far_raw);

        let bridge = start_netns_tap_bridge(stream_near, tap_near, guest()).unwrap();

        // tap → stream: write a raw frame into the tap side; expect it framed on
        // the stream side.
        let frame = b"\xde\xad\xbe\xef hello ethernet";
        let mut tap_far_w = UnixStream::from(tap_far);
        tap_far_w.write_all(frame).unwrap();
        let got = read_frame(&mut stream_far).unwrap();
        assert_eq!(&got, frame);

        // stream → tap: the guest sends a metadata request, a frame as another
        // pod's MAC and an ARP claiming another pod's IP, then an ordinary
        // packet. Only the last reaches the tap.
        let metadata = ipv4_frame(ip("169.254.169.254"), TCP);
        let spoofed_mac = eth(
            VICTIM_MAC,
            ETHERTYPE_IPV4,
            &ipv4_packet(GUEST_IP, ip("10.88.0.1"), TCP, &[], 0),
        );
        let spoofed_arp = eth(
            GUEST_MAC,
            ETHERTYPE_ARP,
            &arp_packet(2, GUEST_MAC, VICTIM_IP, ip("10.88.0.1")),
        );
        for refused in [&metadata, &spoofed_mac, &spoofed_arp] {
            write_frame(&mut stream_far, refused).unwrap();
        }
        let frame2 = ipv4_frame(ip("10.88.0.1"), TCP);
        write_frame(&mut stream_far, &frame2).unwrap();
        let mut buf = vec![0u8; frame2.len()];
        tap_far_w.read_exact(&mut buf).unwrap();
        assert_eq!(buf, frame2);
        // Frames are pumped in order, so the refused ones were handled before
        // the last one arrived: nothing else is waiting on the tap.
        tap_far_w.set_nonblocking(true).unwrap();
        let mut rest = [0u8; 1];
        assert_eq!(
            tap_far_w.read(&mut rest).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Both peer sockets deliberately remain open. Shutdown must wake the
        // idle TAP and stream reads instead of waiting for peer teardown.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(bridge);
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("netns TAP bridge shutdown blocked on idle I/O");
    }
}

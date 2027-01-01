//! Outbound egress policy for the virtio-net gateway.
//!
//! The virtio-net gateway terminates every guest flow and applies this policy
//! before it opens a host connection (`TcpRelayTable::create_tcp_socket`). TSI
//! is rejected for policy-bearing machines because its libkrun filter has not
//! enforced the equivalent policy in empirical tests:
//!
//! - static `allowed_cidrs` (IPv4 or IPv6) are always permitted;
//! - `--allow-host` names are matched by the gateway's DNS interception, and the
//!   A/AAAA records of allowed answers are *learned* as temporarily-allowed IPs
//!   (TTL clamped to [60s, 3600s]) so the follow-up connection passes;
//! - with hosts set but no CIDRs, egress is gated entirely by learned IPs.
//!
//! Disallowed destinations are dropped before any host socket is created. DNS
//! forwarding (gateway-internal) is never gated by this filter.
//!
//! A restricted policy's allow list can be replaced while the machine runs
//! ([`EgressPolicy::replace_allow_list`]), by the host over a socket only it can
//! reach. A replacement can never lift the policy: an empty list admits nothing.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::dns;
use smolvm_protocol::{EgressRule, FlowTransport, RuleAction};

/// Learned-IP TTL clamp, matching libkrun's DNS filter.
const MIN_LEARNED_TTL: u64 = 60;
const MAX_LEARNED_TTL: u64 = 3600;
/// Learned IPs kept at most; the ones learned longest ago go first once it is
/// reached. The guest picks the names it asks and an allowed name's zone picks
/// the answers, so nothing else limits how many addresses they teach.
const MAX_LEARNED_IPS: usize = 4096;

/// A parsed CIDR (IPv4 or IPv6) with cheap containment testing.
#[derive(Clone, Copy, Debug)]
enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    /// Parse `"a.b.c.d"` / `"a.b.c.d/n"` / `"x::y"` / `"x::y/n"`. A bare address
    /// gets a full-length prefix. Returns `None` for malformed input or a prefix
    /// length beyond the address width.
    fn parse(spec: &str) -> Option<Self> {
        let (addr, prefix) = match spec.trim().split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix.parse::<u8>().ok()?)),
            None => (spec.trim(), None),
        };
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => {
                let prefix = prefix.unwrap_or(32);
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) => {
                let prefix = prefix.unwrap_or(128);
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(ip)) => (u32::from(ip) & mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(ip)) => (u128::from(ip) & mask) == *network,
            _ => false,
        }
    }

    /// Whether a Deny rule on this range covers a flow to `ip`. An IPv4-mapped
    /// or NAT64 IPv6 address reaches the same host as its IPv4 form, so a V4
    /// range covers it. A range holding `127.0.0.1` also covers the other spellings
    /// of the host's loopback: `::1`, which the relay dials for a flow to the
    /// IPv6 gateway and where a listener on `[::]` answers as it does on
    /// `127.0.0.1`, and the unspecified addresses, which `connect()` takes to
    /// loopback. `--deny-cidr 127.0.0.0/8` closes the host's loopback only if
    /// it closes those too. Deny only: an allow of `127.0.0.1` opens no IPv6
    /// listener.
    fn denies(&self, ip: IpAddr) -> bool {
        let canonical = reached_as(ip);
        let holds = |loopback: IpAddr| self.contains(loopback);
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        self.contains(ip)
            || self.contains(canonical)
            || ((canonical.is_unspecified() || canonical == v6) && holds(v4))
            || (canonical == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && holds(v6))
    }

    /// Whether an allow on this range admits a flow to `ip`. A Deny holds
    /// against every spelling of a destination; an allow is for the host the
    /// flow reaches, and an IPv4-mapped IPv6 address dials its IPv4 host. So an
    /// IPv4 range admits every spelling of its hosts, and an IPv6 range
    /// (`::/0`) admits no IPv4-mapped address. A NAT64 address is dialed as
    /// written, so a range of either family admits it.
    fn admits(&self, ip: IpAddr) -> bool {
        self.contains(ip.to_canonical()) || self.contains(reached_as(ip))
    }
}

/// The destinations an allow list admits.
struct Rules {
    cidrs: Vec<Cidr>,
    /// Normalized allow-host names. `None` = no DNS hostname filtering.
    allowed_hosts: Option<Vec<String>>,
}

impl Rules {
    fn build(allowed_cidrs: Option<&[String]>, allowed_hosts: Option<&[String]>) -> Self {
        let cidrs = allowed_cidrs
            .unwrap_or(&[])
            .iter()
            .filter_map(|spec| {
                let parsed = Cidr::parse(spec);
                if parsed.is_none() {
                    tracing::warn!(cidr = %spec, "ignoring unparseable egress CIDR");
                }
                parsed
            })
            .collect();
        let allowed_hosts = allowed_hosts.map(|hosts| {
            hosts
                .iter()
                .filter_map(|h| dns::normalize_hostname(h))
                .collect()
        });
        Self {
            cidrs,
            allowed_hosts,
        }
    }

    fn hostname_allowed(&self, hostname: &str) -> bool {
        match &self.allowed_hosts {
            None => true,
            Some(hosts) => dns::hostname_allowed(hostname, hosts),
        }
    }

    /// Whether addresses learned for `name` may be kept. Unlike a DNS query,
    /// which a list with no hosts lets through, an answer needs a host to match.
    fn keeps_learned(&self, name: &str) -> bool {
        self.allowed_hosts
            .as_deref()
            .is_some_and(|hosts| dns::hostname_allowed(name, hosts))
    }
}

/// An IP learned from an allowed DNS answer.
struct Learned {
    expires_at: Instant,
    /// When an answer last carried it: past [`MAX_LEARNED_IPS`] the oldest go.
    learned_at: Instant,
    /// The name whose answer admitted it, so revoking the name revokes it.
    name: Option<String>,
}

struct AllowList {
    rules: RwLock<Arc<Rules>>,
    /// IPs learned from allowed DNS answers, at most [`MAX_LEARNED_IPS`].
    learned: Mutex<HashMap<IpAddr, Learned>>,
}

impl AllowList {
    /// The rules in force.
    fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.rules.read().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Render an allow list for [`EgressPolicy::replace_allow_list`]: one
/// `cidr <range>` or `host <name-or-pattern>` per line, hosts as `machine
/// create` stores them.
pub fn render_live_policy(cidrs: &[String], hosts: &[String]) -> String {
    let mut out = String::from("# smolvm egress allow list\n");
    for cidr in cidrs {
        out.push_str("cidr ");
        out.push_str(cidr.trim());
        out.push('\n');
    }
    for host in hosts {
        out.push_str("host ");
        out.push_str(host.trim());
        out.push('\n');
    }
    out
}

pub fn render_live_rules(rules: &[EgressRule]) -> Result<String, String> {
    let json = serde_json::to_string(rules).map_err(|error| format!("invalid rules: {error}"))?;
    Ok(format!("rules {json}\n"))
}

struct LivePolicy {
    allow_list: Rules,
    rules: Option<Vec<CompiledRule>>,
}

/// Parse a rendered allow list. An absent kind of entry means none of it, and a
/// list with no entries at all admits nothing. An optional `rules <json>` line
/// (see [`render_live_rules`]) carries a replacement ordered rule list; without
/// it the rules are left as they are.
fn parse_live_policy(bytes: &[u8]) -> Result<LivePolicy, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_string())?;
    let mut cidrs = Vec::new();
    let mut hosts = Vec::new();
    let mut rules = None;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once(char::is_whitespace) {
            Some(("cidr", value)) if Cidr::parse(value.trim()).is_some() => {
                cidrs.push(value.trim().to_string())
            }
            Some(("host", value)) if !value.trim().is_empty() => {
                hosts.push(value.trim().to_string())
            }
            Some(("rules", value)) if rules.is_none() => {
                let parsed: Vec<EgressRule> = serde_json::from_str(value.trim())
                    .map_err(|error| format!("line {}: invalid rules: {error}", index + 1))?;
                rules = Some(compile_rules(&parsed)?);
            }
            _ => {
                return Err(format!(
                    "line {}: expected `cidr <range>`, `host <name>` or `rules <list>`",
                    index + 1
                ))
            }
        }
    }
    let allow_list = if cidrs.is_empty() && hosts.is_empty() {
        Rules::build(Some(&[]), Some(&[]))
    } else {
        Rules::build(
            (!cidrs.is_empty()).then_some(cidrs.as_slice()),
            (!hosts.is_empty()).then_some(hosts.as_slice()),
        )
    };
    Ok(LivePolicy { allow_list, rules })
}

fn compile_rules(rules: &[EgressRule]) -> Result<Vec<CompiledRule>, String> {
    let mut compiled = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let cidr = match rule.cidr.as_deref() {
            Some(spec) => Some(
                Cidr::parse(spec).ok_or_else(|| format!("egress rule {index}: invalid CIDR"))?,
            ),
            None => None,
        };
        if let Some(ports) = rule.ports {
            if ports.start == 0
                || ports.end < ports.start
                || rule.transport == Some(FlowTransport::Icmp)
            {
                return Err(format!(
                    "egress rule {index}: invalid port range or transport"
                ));
            }
        }
        if rule.action == RuleAction::Redirect && rule.transport != Some(FlowTransport::Tcp) {
            return Err(format!(
                "egress rule {index}: redirect requires TCP transport"
            ));
        }
        compiled.push(CompiledRule {
            transport: rule.transport,
            cidr,
            ports: rule.ports,
            action: rule.action,
            reopens_private: false,
        });
    }
    Ok(compiled)
}

/// How much of the platform hard-floor applies, chosen once per policy from the
/// deployment context — NOT a default-on blanket deny. Reaching the host's own
/// LAN from a local VM is legitimate and expected, so the broad internal-subnet
/// floor is reserved for the multi-tenant context where it's actually needed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FloorMode {
    /// Trusted single-tenant/local override (`SMOLVM_EGRESS_ALLOW_PRIVATE=1`):
    /// floor nothing — the guest reaches exactly what the host can.
    Off,
    /// Local DEFAULT: deny ONLY the cloud-metadata link-local range, leaving the
    /// host's own loopback reachable (through the gateway or
    /// `host.docker.internal`), so a machine on a developer's computer reaches
    /// the services they run there, as a container under Docker does. A machine
    /// with an allow-list reaches loopback only through a CIDR it names, and
    /// `--deny-cidr 127.0.0.0/8` or `--block-private` closes it.
    MetadataOnly,
    /// Loopback-closed local mode (`SMOLVM_ALLOW_HOST_LOOPBACK=0`): deny the
    /// cloud-metadata link-local range (`169.254.0.0/16`, incl.
    /// `169.254.169.254`) AND the host's own loopback (`127.0.0.0/8`, `::1`,
    /// `0.0.0.0`/`::`), the confused-deputy path onto host debuggers, Docker and
    /// local databases. The host's LAN stays reachable, and an explicit
    /// allow-list entry can re-open loopback (see [`EgressPolicy::allows`]).
    MetadataAndLoopback,
    /// Multi-tenant/fleet (`SMOLVM_PUBLISH_ADDR` set): the full floor — metadata,
    /// host/control internal subnets, loopback, link/unique-local, and the
    /// gateway CGNAT range — so a guest can't steal host credentials, pivot to
    /// the control plane / worker API, or reach co-resident tenants.
    Strict,
    /// A machine that asked for `--block-private`: the same ranges as
    /// `Strict`, except that an explicit allow rule (`--allow-private`) may
    /// re-open one. Cloud metadata stays closed to every rule.
    Private,
}

/// Parse an explicit `SMOLVM_EGRESS_FLOOR` value into a mode. Returns `None`
/// for an absent/unrecognized value so the caller falls back to the inferred
/// default. Pure (no env) so it is unit-testable.
fn parse_floor_override(v: &str) -> Option<FloorMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "strict" => Some(FloorMode::Strict),
        "metadata" | "metadata-only" | "metadataonly" => Some(FloorMode::MetadataOnly),
        "off" | "none" => Some(FloorMode::Off),
        _ => None,
    }
}

/// Resolve the floor from the deployment context. Read once at policy creation
/// (never per-packet): explicit `SMOLVM_EGRESS_FLOOR` override wins, else the
/// `ALLOW_PRIVATE` opt-out, else fleet ⇒ strict, else the metadata-only default.
fn floor_mode() -> FloorMode {
    // Explicit override wins (highest precedence). A multi-tenant node sets
    // `SMOLVM_EGRESS_FLOOR=strict` so the floor is fail-closed and never
    // silently degrades to metadata-only if `SMOLVM_PUBLISH_ADDR` is missing
    // from the environment (a dropped unit override, a new provisioner, or a
    // manual launch must NOT quietly expose the host LAN / control plane /
    // co-tenants to a guest). `metadata`/`off` allow a deliberate downgrade.
    if let Ok(v) = std::env::var("SMOLVM_EGRESS_FLOOR") {
        if let Some(mode) = parse_floor_override(&v) {
            return mode;
        }
    }
    let allow_private = std::env::var("SMOLVM_EGRESS_ALLOW_PRIVATE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if allow_private {
        return FloorMode::Off;
    }
    // Fleet mode is absolute: `SMOLVM_ALLOW_HOST_LOOPBACK` only relaxes the LOCAL
    // default, never Strict, so it can't re-expose the host loopback / control
    // door on a multi-tenant node.
    if std::env::var_os("SMOLVM_PUBLISH_ADDR").is_some() {
        return FloorMode::Strict;
    }
    // A local machine reaches its host's loopback unless that is turned off.
    let allow_host_loopback = std::env::var("SMOLVM_ALLOW_HOST_LOOPBACK")
        .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
        .unwrap_or(true);
    if allow_host_loopback {
        FloorMode::MetadataOnly
    } else {
        FloorMode::MetadataAndLoopback
    }
}

/// The IPv4 address an IPv6 destination reaches, if it is one spelled in
/// IPv6: the IPv4-mapped form (`::ffff:a.b.c.d`), or the NAT64 well-known
/// prefix (`64:ff9b::a.b.c.d`, RFC 6052), which a translator on the host's
/// network carries to `a.b.c.d`. Every check of an IPv4 range against an IPv6
/// address goes through this, so none is passed by spelling.
pub(crate) fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match v6.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            Some(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
        }
        _ => v6.to_ipv4_mapped(),
    }
}

/// `ip` as the IPv4 address it reaches, or as it is when it embeds none.
fn reached_as(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// The cloud-metadata link-local range (`169.254.0.0/16` / `fe80::/10`) and
/// the clouds' IPv6 metadata endpoints — the one destination floored in every
/// mode except `Off`, including via an IPv4-mapped or NAT64 IPv6 address so it
/// can't be smuggled past.
fn is_metadata_or_link_local(ip: IpAddr) -> bool {
    if is_cloud_metadata_endpoint(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xffc0) == 0xfe80
                || CLOUD_METADATA_V6.contains(&v6)
                || embedded_ipv4(v6).is_some_and(|v4| v4.is_link_local())
        }
    }
}

/// The cloud instance-metadata and credential endpoints themselves, for a
/// datapath that cannot floor all of `169.254.0.0/16`: the Kubernetes pod
/// bridge ([`crate::netns_tap`]), where link-local addresses are ordinary pod
/// infrastructure (Calico's `169.254.1.1` gateway, NodeLocal DNSCache's
/// `169.254.20.10`). Covers `169.254.169.0/24` (IMDS on AWS, GCP, Azure,
/// OpenStack, Oracle and most others, plus AWS's resolver and time service),
/// `169.254.170.0/24` (ECS task and EKS Pod Identity credentials), Tencent
/// Cloud's `169.254.0.23` and Scaleway's `169.254.42.42` (single addresses:
/// their neighbours are not metadata), Alibaba's `100.100.100.200`,
/// [`CLOUD_METADATA_V6`] and the IPv4-mapped and NAT64 forms. These are also
/// included in the general metadata floor.
pub fn is_cloud_metadata_endpoint(ip: IpAddr) -> bool {
    fn v4(v4: Ipv4Addr) -> bool {
        matches!(
            v4.octets(),
            [169, 254, 169 | 170, _]
                | [169, 254, 0, 23]
                | [169, 254, 42, 42]
                | [100, 100, 100, 200]
        )
    }
    match ip {
        IpAddr::V4(addr) => v4(addr),
        IpAddr::V6(addr) => {
            CLOUD_METADATA_V6.contains(&addr) || embedded_ipv4(addr).is_some_and(v4)
        }
    }
}

/// IPv6 instance-metadata endpoints outside `fe80::/10`: AWS
/// (`fd00:ec2::254`), Google Cloud (`fd20:ce::254`) and Scaleway
/// (`fd00:42::42`).
const CLOUD_METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 0x42),
];

/// The host's own loopback / unspecified addresses — what `127.0.0.1` and `::1`
/// mean to the guest, but which the gateway forwards to the HOST. Floored in
/// every mode except `Off`; re-openable in the local modes only by an explicit
/// static allow-list entry (never a learned DNS IP, so it can't be reached by
/// rebinding). Covers the IPv4-mapped and NAT64 IPv6 forms so it can't be
/// smuggled past.
fn is_host_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

/// The full multi-tenant IPv4 floor (metadata + internal + loopback + CGNAT).
fn is_reserved_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()        // 127.0.0.0/8
        || v4.is_link_local() // 169.254.0.0/16 — incl. 169.254.169.254 (cloud metadata)
        || v4.is_private()    // 10/8, 172.16/12, 192.168/16 — host/control internal subnet
        || v4.is_unspecified()
        || v4.is_broadcast()
        // 224.0.0.0/4: a group is delivered on the host's LAN, so a guest's
        // datagram to 224.0.0.1 reaches every neighbour. 240.0.0.0/4 is reserved.
        || v4.is_multicast()
        || v4.octets()[0] >= 240
        // 100.64.0.0/10 (CGNAT) — the gateway's own guest/gateway addresses live here.
        || matches!(v4.octets(), [100, b, ..] if (64..=127).contains(&b))
}

/// Whether `ip` is floored under `mode` — the single hard-floor predicate. Also
/// defeats DNS-rebinding (a learned IP in a floored range is still denied).
fn is_floored(ip: IpAddr, mode: FloorMode) -> bool {
    match mode {
        FloorMode::Off => false,
        FloorMode::MetadataOnly => is_metadata_or_link_local(ip),
        FloorMode::MetadataAndLoopback => is_metadata_or_link_local(ip) || is_host_loopback(ip),
        FloorMode::Strict => is_reserved(ip),
        // `--block-private` also keeps the host's own addresses closed: a
        // public IPv6 address on its LAN interface or a tunnel's global
        // address reaches the host's services just as loopback does.
        FloorMode::Private => is_reserved(ip) || crate::host_addresses::host_owns(ip),
    }
}

/// Private, internal, link-local, loopback and multicast addresses, v4 or v6.
fn is_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_reserved_v4(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || v6.is_multicast() // ff00::/8, delivered on the host's LAN
                // 64:ff9b:1::/48 is NAT64 for local use (RFC 8215): a
                // translator carries it to IPv4 addresses of its own network,
                // private ones included, read from bits the network chooses.
                || v6.segments()[..3] == [0x64, 0xff9b, 1]
                || embedded_ipv4(v6).is_some_and(is_reserved_v4)
        }
    }
}

/// What a deny rule needs from a raw IP packet between network members.
#[derive(Debug, PartialEq, Eq)]
struct PeerPacket {
    destination: IpAddr,
    transport: Option<FlowTransport>,
    /// Destination port, when the packet carries the transport header.
    port: Option<u16>,
    /// A TCP SYN, a UDP datagram or an ICMP echo request.
    opens_flow: bool,
}

impl PeerPacket {
    fn parse(packet: &[u8]) -> Option<Self> {
        let (destination, protocol, transport_header) = match packet.first()? >> 4 {
            4 => {
                let header = usize::from(packet[0] & 0x0f) * 4;
                if header < 20 || packet.len() < header {
                    return None;
                }
                let destination = IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                ));
                let fragment_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
                let transport_header = (fragment_offset == 0).then(|| &packet[header..]);
                (destination, packet[9], transport_header)
            }
            6 => {
                if packet.len() < 40 {
                    return None;
                }
                let octets: [u8; 16] = packet[24..40].try_into().ok()?;
                let destination = IpAddr::V6(Ipv6Addr::from(octets));
                let (protocol, transport_header) = ipv6_transport(packet)?;
                (destination, protocol, transport_header)
            }
            _ => return None,
        };
        let header = transport_header.unwrap_or(&[]);
        let port =
            |header: &[u8]| (header.len() >= 4).then(|| u16::from_be_bytes([header[2], header[3]]));
        let (transport, port, opens_flow) = match protocol {
            6 => (
                Some(FlowTransport::Tcp),
                port(header),
                // SYN without ACK.
                header.get(13).is_some_and(|flags| flags & 0x12 == 0x02),
            ),
            17 => (
                Some(FlowTransport::Udp),
                port(header),
                transport_header.is_some(),
            ),
            1 => (Some(FlowTransport::Icmp), None, header.first() == Some(&8)),
            58 => (
                Some(FlowTransport::Icmp),
                None,
                header.first() == Some(&128),
            ),
            _ => (None, None, false),
        };
        Some(Self {
            destination,
            transport,
            port,
            opens_flow,
        })
    }
}

/// The protocol an IPv6 packet carries behind its extension headers, and that
/// protocol's header unless the packet is a later fragment. `None` when the
/// chain is cut short, or continues in another fragment: which deny rule names
/// the packet is then unknown.
fn ipv6_transport(packet: &[u8]) -> Option<(u8, Option<&[u8]>)> {
    let mut next = *packet.get(6)?;
    let mut rest = packet.get(40..)?;
    loop {
        let length = match next {
            // Hop-by-Hop, Routing, Destination Options, Mobility, HIP, Shim6.
            0 | 43 | 60 | 135 | 139 | 140 => (usize::from(*rest.get(1)?) + 1) * 8,
            // Authentication Header, counted in 4-byte units.
            51 => (usize::from(*rest.get(1)?) + 2) * 4,
            // Fragment.
            44 => {
                let header = rest.get(..8)?;
                if u16::from_be_bytes([header[2], header[3]]) >> 3 != 0 {
                    let carried = header[0];
                    let more_headers = matches!(carried, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140);
                    return (!more_headers).then_some((carried, None));
                }
                8
            }
            _ => return Some((next, Some(rest))),
        };
        next = rest[0];
        rest = rest.get(length..)?;
    }
}

/// Outbound egress policy enforced by the gateway before opening a host
/// connection. `unrestricted` allows everything EXCEPT the platform hard-floor
/// (`is_floored`), whose scope is set once by `FloorMode`.
#[derive(Clone)]
pub struct EgressPolicy {
    inner: Option<Arc<AllowList>>,
    rules: Arc<RwLock<Arc<Vec<CompiledRule>>>>,
    /// Hard-floor scope, resolved once from the deployment context at creation.
    floor: FloorMode,
    /// Audit sink for denials. When set, every denied connect/sendto/resolve is
    /// appended here in addition to the runtime's stderr line, so the record
    /// can't be evicted by ordinary connection chatter in the boot log.
    denial_log: Option<Arc<std::path::PathBuf>>,
    /// The operator's egress watchlist for this VM, when one was provisioned:
    /// destinations to flag in `signal_log`, never to block.
    watchlist: Option<Arc<crate::watchlist::WatchlistSource>>,
    /// Audit sink for signals (watchlist matches and stratum handshakes), kept
    /// apart from denials so neither evicts the other. Created on the first
    /// signal only.
    signal_log: Option<Arc<std::path::PathBuf>>,
    decision_log: Option<Arc<DecisionLog>>,
    /// Hold a connection to the names `--allow-host` lists, not only to their
    /// addresses: see [`EgressPolicy::with_sni_enforcement`].
    enforce_sni: bool,
    /// Hosts whose traffic is left out of the egress counter, when any.
    uncounted: Option<Arc<Uncounted>>,
}

/// Hosts whose traffic is the platform's own, such as the store behind a mounted
/// filesystem, and the addresses the gateway's resolver gave for them. A guest
/// picks neither: an answer from a resolver of its own is never learned.
#[derive(Debug)]
struct Uncounted {
    hosts: Vec<String>,
    addresses: Mutex<HashSet<IpAddr>>,
}

/// Addresses kept for [`Uncounted`] at most; past it they are learned afresh.
const MAX_UNCOUNTED_IPS: usize = 4096;

/// Open an audit file in a machine's directory to append to, creating it
/// readable and writable by its owner only (whatever the umask): never through
/// a link left at its name, never blocking on a FIFO there, and only a regular
/// file with one name. The directory is the machine's own user's, and the host
/// reads these files back as root.
fn open_audit_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(std::io::Error::other(format!(
                "{} is not a regular audit file",
                path.display()
            )));
        }
        // an older file created world-writable is narrowed to its owner
        if metadata.mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    if !metadata.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular audit file",
            path.display()
        )));
    }
    Ok(file)
}

/// Append one timestamped line to an audit file, rotating it once past 8 MiB
/// (`.1` suffix) so a workload repeating an event at packet rate can't fill the
/// host disk.
fn append_audit_line(path: &std::path::Path, message: &str) {
    const ROTATE_BYTES: u64 = 8 * 1024 * 1024;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.len() > ROTATE_BYTES) {
        let _ = std::fs::rename(path, path.with_extension("log.1"));
    }
    use std::io::Write;
    if let Ok(mut file) = open_audit_file(path) {
        let _ = writeln!(
            file,
            "{}",
            crate::format_network_log_line(std::time::SystemTime::now(), message)
        );
    }
}

impl std::fmt::Debug for EgressPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EgressPolicy")
            .field("restricted", &self.is_restricted())
            .finish()
    }
}

struct DecisionLog {
    path: std::path::PathBuf,
    machine_id: [u8; 16],
    parent_id: [u8; 16],
    lock: Mutex<()>,
}

#[derive(Clone)]
struct CompiledRule {
    transport: Option<FlowTransport>,
    cidr: Option<Cidr>,
    ports: Option<smolvm_protocol::PortRange>,
    action: RuleAction,
    reopens_private: bool,
}

impl EgressPolicy {
    /// No allow-list — every destination is allowed EXCEPT the platform hard-floor.
    /// The local floor `--allow-host-loopback` selects, for tests.
    #[cfg(test)]
    pub(crate) fn with_host_loopback_allowed(mut self) -> Self {
        self.floor = FloorMode::MetadataOnly;
        self
    }

    /// The local default floor, whatever the test's environment says.
    #[cfg(test)]
    pub(crate) fn floor_for_test_default(&mut self) {
        self.floor = FloorMode::MetadataAndLoopback;
    }

    pub fn unrestricted() -> Self {
        Self {
            inner: None,
            rules: Arc::new(RwLock::new(Arc::new(Vec::new()))),
            floor: floor_mode(),
            denial_log: None,
            watchlist: None,
            signal_log: None,
            decision_log: None,
            enforce_sni: false,
            uncounted: None,
        }
    }

    /// Build from `VmResources::allowed_cidrs` and the `--allow-host` list.
    /// Both `None` → unrestricted. Otherwise a policy is in force: only the
    /// listed CIDRs and IPs learned from allowed DNS answers may be reached
    /// (an empty CIDR list with no hosts denies everything).
    pub fn new(allowed_cidrs: Option<&[String]>, allowed_hosts: Option<&[String]>) -> Self {
        if allowed_cidrs.is_none() && allowed_hosts.is_none() {
            return Self::unrestricted();
        }
        Self {
            inner: Some(Arc::new(AllowList {
                rules: RwLock::new(Arc::new(Rules::build(allowed_cidrs, allowed_hosts))),
                learned: Mutex::new(HashMap::new()),
            })),
            rules: Arc::new(RwLock::new(Arc::new(Vec::new()))),
            floor: floor_mode(),
            denial_log: None,
            watchlist: None,
            signal_log: None,
            decision_log: None,
            enforce_sni: false,
            uncounted: None,
        }
    }

    /// Replace the allow list of a restricted policy with a rendered one (see
    /// [`render_live_policy`]), for every clone of this policy at once. Learned
    /// addresses of names the new list no longer allows are forgotten. When the
    /// message also carries a `rules <json>` line (see [`render_live_rules`]),
    /// it replaces the whole ordered rule list, deny rules included, while the
    /// `--allow-private` exceptions stay; a message without one, sent when the
    /// rules have not changed, keeps them. An unrestricted policy has no list
    /// to replace.
    pub fn replace_allow_list(&self, rendered: &str) -> Result<(), String> {
        let Some(list) = &self.inner else {
            return Err("this machine has no allow list to replace".to_string());
        };
        let LivePolicy { allow_list, rules } = parse_live_policy(rendered.as_bytes())?;
        let next = Arc::new(allow_list);
        if let Some(mut rules) = rules {
            let mut current = self.rules.write().unwrap_or_else(|e| e.into_inner());
            rules.extend(current.iter().filter(|rule| rule.reopens_private).cloned());
            *current = Arc::new(rules);
        }
        // Publish before pruning: `learn` checks the rules in force under the
        // learned lock, so an answer racing this is either refused by the new
        // rules or learned ahead of the prune that forgets it.
        *list.rules.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&next);
        if let Ok(mut learned) = list.learned.lock() {
            learned.retain(|_, entry| {
                entry
                    .name
                    .as_deref()
                    .is_none_or(|name| next.keeps_learned(name))
            });
        }
        Ok(())
    }

    /// Convenience for the CIDR-only case.
    /// Attach the audit sink denials are appended to. The launcher points this
    /// at the machine's data dir so the host can read denials back.
    pub fn with_denial_log(mut self, path: std::path::PathBuf) -> Self {
        self.denial_log = Some(Arc::new(path));
        self
    }

    /// Compile an ordered rule list at launch. Invalid rules fail launch rather
    /// than silently weakening the effective policy.
    pub fn with_rules(mut self, rules: &[EgressRule]) -> Result<Self, String> {
        self.rules = Arc::new(RwLock::new(Arc::new(compile_rules(rules)?)));
        Ok(self)
    }

    fn compiled_rules(&self) -> Arc<Vec<CompiledRule>> {
        Arc::clone(&self.rules.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Block private, internal and link-local destinations for this machine,
    /// keeping the public internet open, except the `exceptions` CIDRs, which
    /// become allow rules after any existing ones. A host already on the strict
    /// floor keeps it, so exceptions never re-open a fleet node's internal ranges.
    pub fn with_private_floor(mut self, exceptions: &[String]) -> Result<Self, String> {
        let mut rules = self.compiled_rules().as_ref().clone();
        for spec in exceptions {
            let cidr = Cidr::parse(spec)
                .ok_or_else(|| format!("--allow-private: invalid CIDR '{spec}'"))?;
            rules.push(CompiledRule {
                transport: None,
                cidr: Some(cidr),
                ports: None,
                action: RuleAction::Allow,
                reopens_private: true,
            });
        }
        self.rules = Arc::new(RwLock::new(Arc::new(rules)));
        if self.floor != FloorMode::Strict {
            self.floor = FloorMode::Private;
        }
        Ok(self)
    }

    /// First matching rule after the platform floor. The strict floor is
    /// absolute; local loopback needs an explicit matching static allow.
    pub fn rule_action(
        &self,
        transport: FlowTransport,
        ip: IpAddr,
        port: Option<u16>,
    ) -> Option<RuleAction> {
        // A Deny holds against every spelling of a destination, a rule that
        // lets the flow on only for the host it reaches (see [`Cidr::denies`]
        // and [`Cidr::admits`]).
        let matches = |rule: &&CompiledRule| {
            rule.transport.is_none_or(|value| value == transport)
                && rule.cidr.is_none_or(|cidr| match rule.action {
                    RuleAction::Deny => cidr.denies(ip),
                    RuleAction::Allow | RuleAction::Redirect => cidr.admits(ip),
                })
                && rule.ports.is_none_or(|ports| {
                    port.is_some_and(|port| (ports.start..=ports.end).contains(&port))
                })
        };
        let rules = self.compiled_rules();
        let first = rules.iter().find(matches)?;
        let action = Some(first.action);
        if !is_floored(ip, self.floor) {
            return action;
        }
        if self.floor == FloorMode::Private {
            let reopened = first.action == RuleAction::Allow
                && !is_metadata_or_link_local(ip)
                && (first.reopens_private
                    || first.transport != Some(FlowTransport::Udp)
                    || rules
                        .iter()
                        .filter(|rule| rule.reopens_private)
                        .any(|rule| matches(&rule)));
            return Some(if reopened {
                RuleAction::Allow
            } else {
                RuleAction::Deny
            });
        }
        if self.floor != FloorMode::Strict
            && is_host_loopback(ip)
            && action == Some(RuleAction::Allow)
        {
            return action;
        }
        Some(RuleAction::Deny)
    }

    /// Whether a deny rule covers traffic to `ip`, for a path that skips the
    /// allow list: a named network's members, whose membership is the grant.
    /// A deny wins over that grant as over every other. `transport` is `None`
    /// for a protocol no rule names; `port` is `None` when the packet does not
    /// carry it (a later fragment), and a port-scoped deny then still covers it.
    pub fn deny_rule_covers(
        &self,
        transport: Option<FlowTransport>,
        ip: IpAddr,
        port: Option<u16>,
    ) -> bool {
        self.compiled_rules().iter().any(|rule| {
            rule.action == RuleAction::Deny
                && rule.transport.is_none_or(|value| transport == Some(value))
                && rule.cidr.is_none_or(|cidr| cidr.denies(ip))
                && rule.ports.is_none_or(|ports| {
                    port.is_none_or(|port| (ports.start..=ports.end).contains(&port))
                })
        })
    }

    /// [`Self::deny_rule_covers`] for a raw IP packet a guest sends to another
    /// member of its network. A denied packet that would open a flow (a TCP
    /// SYN, a UDP datagram, an ICMP echo request) is recorded as a denial.
    /// A packet too malformed to read a destination from cannot be checked
    /// against a deny, so any deny rule covers it.
    pub fn denies_peer_packet(&self, packet: &[u8]) -> bool {
        let Some(peer) = PeerPacket::parse(packet) else {
            return self
                .compiled_rules()
                .iter()
                .any(|rule| rule.action == RuleAction::Deny);
        };
        if !self.deny_rule_covers(peer.transport, peer.destination, peer.port) {
            return false;
        }
        if peer.opens_flow {
            match (peer.transport, peer.port) {
                (Some(FlowTransport::Tcp), Some(port)) => self.record_denial(
                    "connect",
                    &format_args!("to {}", std::net::SocketAddr::new(peer.destination, port)),
                ),
                (Some(FlowTransport::Udp), Some(port)) => {
                    self.record_denial("sendto", &std::net::SocketAddr::new(peer.destination, port))
                }
                _ => self.record_denial("icmp", &peer.destination),
            }
        }
        true
    }

    pub fn allows_flow(&self, transport: FlowTransport, ip: IpAddr, port: Option<u16>) -> bool {
        match self.rule_action(transport, ip, port) {
            Some(RuleAction::Allow | RuleAction::Redirect) => true,
            Some(RuleAction::Deny) => false,
            None => self.allows(ip),
        }
    }

    /// Whether `--block-private` alone keeps TCP from `ip`: the address is
    /// private and no allow rule covers it, so an `--allow-private` range
    /// would reopen it. False for cloud metadata and on the strict floor,
    /// which no exception reopens.
    pub fn private_floor_blocks(&self, ip: IpAddr) -> bool {
        if self.floor != FloorMode::Private
            || !is_floored(ip, self.floor)
            || is_metadata_or_link_local(ip)
        {
            return false;
        }
        !self.compiled_rules().iter().any(|rule| {
            rule.action == RuleAction::Allow
                && rule
                    .transport
                    .is_none_or(|value| value == FlowTransport::Tcp)
                && rule.cidr.is_none_or(|cidr| cidr.admits(ip))
        })
    }

    /// Attach the structured decision record for a host-minted launch.
    pub fn with_mediation_audit(
        mut self,
        path: std::path::PathBuf,
        machine_id: [u8; 16],
        parent_id: [u8; 16],
    ) -> Self {
        self.decision_log = Some(Arc::new(DecisionLog {
            path,
            machine_id,
            parent_id,
            lock: Mutex::new(()),
        }));
        self
    }

    /// Append one host-observed enforcement decision. A caller admitting a
    /// flow must propagate an I/O error rather than dial without its record.
    pub fn record_decision(
        &self,
        transport: &str,
        action: &str,
        destination: &dyn std::fmt::Display,
        reason: &str,
    ) -> std::io::Result<()> {
        let Some(log) = &self.decision_log else {
            return Ok(());
        };
        let _guard = log
            .lock
            .lock()
            .map_err(|_| std::io::Error::other("mediated egress audit lock is poisoned"))?;
        const ROTATE_BYTES: u64 = 8 * 1024 * 1024;
        if std::fs::symlink_metadata(&log.path).is_ok_and(|metadata| metadata.len() >= ROTATE_BYTES)
        {
            std::fs::rename(&log.path, log.path.with_extension("jsonl.1"))?;
        }
        let hex_id = |bytes: &[u8; 16]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let event = serde_json::json!({
            "timestampMs": timestamp_ms,
            "machineId": hex_id(&log.machine_id),
            "parentId": hex_id(&log.parent_id),
            "transport": transport,
            "action": action,
            "destination": destination.to_string(),
            "reason": reason,
        });
        use std::io::Write;
        let mut file = open_audit_file(&log.path)?;
        serde_json::to_writer(&mut file, &event)?;
        file.write_all(b"\n")
    }

    /// Record one denial: a stderr line for anyone tailing the boot log, and —
    /// when a sink is attached — an appended line in the dedicated audit file,
    /// which connection chatter can never evict. Keep the marker text stable:
    /// the host's `read_egress_denials` parses `egress policy denied <op> <dest>`.
    ///
    /// The sink rotates once past 8 MiB (`.1` suffix) so a workload hammering a
    /// denied destination at packet rate can't fill the host disk.
    pub fn record_denial(&self, operation: &str, dest: &dyn std::fmt::Display) {
        let transport = match operation {
            "connect" => "tcp",
            "sendto" => "udp",
            "icmp" => "icmp",
            "resolve" => "dns",
            _ => "unknown",
        };
        if let Err(error) = self.record_decision(transport, "deny", dest, "local_policy") {
            tracing::warn!(%error, "could not record mediated egress denial");
        }
        crate::virtio_net_log!("egress policy denied {} {}", operation, dest);
        if let Some(path) = self.denial_log.as_deref() {
            append_audit_line(path, &format!("egress policy denied {operation} {dest}"));
        }
    }

    /// Attach the operator's watchlist and the file signals are appended to.
    /// `watchlist` is the VM's copy (`EGRESS_WATCHLIST_FILE`); when there is no
    /// copy only the built-in signals, such as a stratum handshake, are
    /// recorded, and the signal log is created only when one is.
    pub fn with_watchlist(
        mut self,
        watchlist: std::path::PathBuf,
        signal_log: std::path::PathBuf,
    ) -> Self {
        self.watchlist = crate::watchlist::WatchlistSource::open(watchlist);
        self.signal_log = Some(Arc::new(signal_log));
        self
    }

    /// Replace the attached watchlist's copy with `text`, loaded at the next
    /// check, for tests of a list that changes while the machine runs.
    #[cfg(test)]
    pub(crate) fn rewrite_watchlist(&self, text: &str) {
        self.watchlist
            .as_deref()
            .expect("a watchlist is attached")
            .rewrite(text);
    }

    /// Leave traffic to `hosts` out of the machine's egress counter. Whether it is
    /// allowed is still the policy's to decide.
    pub fn with_uncounted_hosts(mut self, hosts: &[String]) -> Self {
        let hosts: Vec<String> = hosts
            .iter()
            .filter_map(|host| dns::normalize_hostname(host))
            .collect();
        self.uncounted = (!hosts.is_empty()).then(|| {
            Arc::new(Uncounted {
                hosts,
                addresses: Mutex::new(HashSet::new()),
            })
        });
        self
    }

    /// Whether the answer to `query` names addresses of an uncounted host. As for
    /// the allow list, only a plain query is asked: a resolver that echoed records
    /// the guest wrote into it would let the guest choose the addresses.
    pub(crate) fn uncounted_query(&self, query: &[u8]) -> bool {
        self.uncounted.as_ref().is_some_and(|uncounted| {
            dns::is_plain_query(query)
                && dns::question_name(query)
                    .and_then(|name| dns::normalize_hostname(&name))
                    .is_some_and(|name| uncounted.hosts.contains(&name))
        })
    }

    /// Keep the addresses in the `answer` to an [uncounted query](Self::uncounted_query).
    /// They do not expire: a connection outlives the answer that led to it.
    pub(crate) fn learn_uncounted(&self, answer: &[u8]) {
        let Some(uncounted) = &self.uncounted else {
            return;
        };
        let Ok(mut addresses) = uncounted.addresses.lock() else {
            return;
        };
        if addresses.len() >= MAX_UNCOUNTED_IPS {
            addresses.clear();
        }
        addresses.extend(dns::answer_ip_records(answer).into_iter().map(|(ip, _)| ip));
    }

    /// Whether a guest frame goes to an uncounted host.
    pub(crate) fn uncounted_frame(&self, frame: &[u8]) -> bool {
        use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet, Ipv6Packet};
        let Some(uncounted) = &self.uncounted else {
            return false;
        };
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
            return false;
        };
        let to = match ethernet.ethertype() {
            EthernetProtocol::Ipv4 => Ipv4Packet::new_checked(ethernet.payload())
                .ok()
                .map(|packet| IpAddr::V4(packet.dst_addr())),
            EthernetProtocol::Ipv6 => Ipv6Packet::new_checked(ethernet.payload())
                .ok()
                .map(|packet| IpAddr::V6(packet.dst_addr())),
            _ => None,
        };
        to.is_some_and(|to| {
            uncounted
                .addresses
                .lock()
                .is_ok_and(|addresses| addresses.contains(&to))
        })
    }

    /// Whether a watchlist is attached, so callers can skip work when not.
    pub fn watching(&self) -> bool {
        self.watchlist.is_some()
    }

    /// Note a guest DNS question for `name` against the watchlist, returning
    /// whether a `block` entry refuses it. Otherwise the policy decides.
    pub fn observe_dns(&self, name: &str) -> bool {
        let Some(watchlist) = self.watchlist.as_deref() else {
            return false;
        };
        let verdict = watchlist.observe_dns(name);
        if let Some(label) = &verdict.record {
            self.record_signal(label, &name);
        }
        verdict.block
    }

    /// Note a guest DNS query sent to `resolver` whose question cannot be
    /// read, returning whether the watchlist refuses it: it could ask for any
    /// name, so it is refused when a `block` entry refuses some name.
    pub fn observe_unreadable_dns(&self, resolver: std::net::SocketAddr) -> bool {
        let Some(watchlist) = self.watchlist.as_deref() else {
            return false;
        };
        let verdict = watchlist.observe_unreadable_query(&resolver.to_string());
        if let Some(label) = &verdict.record {
            self.record_signal(label, &resolver);
        }
        verdict.block
    }

    /// Note an outbound destination against the watchlist, like `observe_dns`.
    pub fn observe_destination(&self, destination: std::net::SocketAddr) -> bool {
        self.observe_ip(destination.ip(), &destination)
    }

    /// Note the destination of a guest ICMP echo against the watchlist, like
    /// `observe_destination`. An echo has no port, so the bare address is
    /// what a match records.
    pub fn observe_echo(&self, destination: IpAddr) -> bool {
        self.observe_ip(destination, &destination)
    }

    /// Match `ip` against the watchlist, recording a match as `dest`.
    fn observe_ip(&self, ip: IpAddr, dest: &dyn std::fmt::Display) -> bool {
        let Some(watchlist) = self.watchlist.as_deref() else {
            return false;
        };
        let dest = dest.to_string();
        let verdict = watchlist.observe_ip(ip, &dest);
        if let Some(label) = &verdict.record {
            self.record_signal(label, &dest);
        }
        verdict.block
    }

    /// Enforce the allow-host list by name as well as by address. An address
    /// learned from an allowed DNS answer admits every site served from it
    /// (a shared CDN edge), so with this on a connection must also name an
    /// allowed host in its TLS SNI or HTTP `Host` header.
    ///
    /// This will also cause a connection that doesn't name a host, names one
    /// the list does not allow, or opens with anything else (like a
    /// ClientHello with no SNI) to be refused.
    /// However, connections admitted by an egress rule (see
    /// [`admitted_by_rule`](Self::admitted_by_rule)) are exempt, since no name
    /// admitted them.
    ///
    /// This has no effect without an allow-host list.
    pub fn with_sni_enforcement(mut self, enforce: bool) -> Self {
        self.enforce_sni = enforce;
        self
    }

    /// Whether connections are held to the allowed names.
    pub fn enforces_sni(&self) -> bool {
        self.enforce_sni && self.dns_filter_active()
    }

    /// Whether `name` matches the allow-host list.
    /// This function does not record any decision, that should be done by
    /// the caller.
    fn name_allowed(&self, name: &str) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|list| list.rules().hostname_allowed(name))
    }

    /// Whether an egress rule allows or redirects `transport` to `ip` on
    /// `port` (`--allow-private` and `--allow-udp` open a range with an allow
    /// rule). A rule names an address, not a name, so name enforcement leaves
    /// such a flow alone. A static allow-cidr entry is deliberately not
    /// counted: `--allow-host` stores the addresses it resolves a host to that
    /// way.
    pub fn admitted_by_rule(
        &self,
        transport: FlowTransport,
        ip: IpAddr,
        port: Option<u16>,
    ) -> bool {
        matches!(
            self.rule_action(transport, ip, port),
            Some(RuleAction::Allow | RuleAction::Redirect)
        )
    }

    /// Whether name enforcement refuses a UDP datagram to `destination`.
    /// Nothing in a datagram names a host the way a TLS server name does (a
    /// QUIC server name is encrypted), so no UDP flow to the allow list is
    /// held to a name: it is refused unless an egress rule admits it, which
    /// makes HTTP/3 clients fall back to TCP.
    pub fn refuses_udp_unnamed(&self, destination: std::net::SocketAddr) -> bool {
        self.enforces_sni()
            && !self.admitted_by_rule(
                FlowTransport::Udp,
                destination.ip(),
                Some(destination.port()),
            )
    }

    /// Whether name enforcement refuses a connection to `destination` that
    /// opened as `opening`, recording the denial when it does.
    fn refuses_unnamed(
        &self,
        destination: std::net::SocketAddr,
        opening: &crate::opening::Opening,
    ) -> bool {
        use crate::opening::Opening;
        if !self.enforces_sni()
            || self.admitted_by_rule(
                FlowTransport::Tcp,
                destination.ip(),
                Some(destination.port()),
            )
        {
            return false;
        }
        let named = match opening {
            Opening::ServerName(name) | Opening::HttpHost(name) => Some(name.as_str()),
            Opening::Stratum(_) | Opening::UnreadableHello | Opening::Other => None,
        };
        if named.is_some_and(|name| self.name_allowed(name)) {
            return false;
        }
        self.record_denial(
            "connect",
            &format_args!("to {destination} (server name {})", named.unwrap_or("none")),
        );
        true
    }

    /// Note what a guest's opening bytes on an outbound TCP connection to
    /// `destination` are, returning whether a `block` watchlist entry or name
    /// enforcement (see [`with_sni_enforcement`](Self::with_sni_enforcement))
    /// refuses the connection. A stratum handshake is recorded under
    /// [`STRATUM_SIGNAL`](crate::STRATUM_SIGNAL) with or without a watchlist;
    /// a TLS server name is matched against the watchlist like a DNS question.
    pub fn observe_opening(
        &self,
        destination: std::net::SocketAddr,
        opening: &crate::opening::Opening,
    ) -> bool {
        let watchlist_blocks = match opening {
            crate::opening::Opening::Stratum(_) => {
                self.record_signal(crate::STRATUM_SIGNAL, &destination);
                false
            }
            crate::opening::Opening::ServerName(name) => self.observe_dns(name),
            crate::opening::Opening::UnreadableHello => {
                let Some(watchlist) = self.watchlist.as_deref() else {
                    // No watchlist, but name enforcement still has a say.
                    return self.refuses_unnamed(destination, opening);
                };
                let verdict = watchlist.observe_unreadable_hello(&destination.to_string());
                if let Some(label) = &verdict.record {
                    self.record_signal(label, &destination);
                }
                verdict.block
            }
            crate::opening::Opening::HttpHost(_) | crate::opening::Opening::Other => false,
        };
        // Always evaluated, so a watchlist block and a refusal are both recorded.
        let unnamed = self.refuses_unnamed(destination, opening);
        watchlist_blocks || unnamed
    }

    /// Record one match. Keep the marker text stable: the host's
    /// `read_egress_signals` parses `egress watch <label> <dest>`.
    fn record_signal(&self, label: &str, dest: &dyn std::fmt::Display) {
        crate::virtio_net_log!("egress watch {} {}", label, dest);
        if let Some(path) = self.signal_log.as_deref() {
            append_audit_line(path, &format!("egress watch {label} {dest}"));
        }
    }

    /// A policy that admits no destination and resolves no name (beyond the
    /// gateway's own, which the stack answers itself), for a guest that has a
    /// network device only to serve published ports.
    pub fn deny_all() -> Self {
        Self::new(Some(&[]), Some(&[]))
    }

    pub fn from_allowed_cidrs(allowed: Option<&[String]>) -> Self {
        Self::new(allowed, None)
    }

    /// Deny outbound datagrams while retaining this VM's floor and audit sink.
    /// Full TCP interception uses this for UDP and ICMP so neither protocol can
    /// bypass the interceptor, and denials remain visible in the VM audit log.
    pub fn deny_all_datagrams(&self) -> Self {
        Self {
            // No CIDR admits anything, and DNS filtering stays as it was off.
            inner: Some(Arc::new(AllowList {
                rules: RwLock::new(Arc::new(Rules {
                    cidrs: Vec::new(),
                    allowed_hosts: None,
                })),
                learned: Mutex::new(HashMap::new()),
            })),
            rules: self.rules.clone(),
            floor: self.floor,
            denial_log: self.denial_log.clone(),
            watchlist: self.watchlist.clone(),
            signal_log: self.signal_log.clone(),
            decision_log: self.decision_log.clone(),
            enforce_sni: self.enforce_sni,
            uncounted: self.uncounted.clone(),
        }
    }

    /// Whether any policy is in force (false = allow-all).
    pub fn is_restricted(&self) -> bool {
        self.inner.is_some() || !self.compiled_rules().is_empty()
    }

    /// Whether the gateway should DNS-filter queries (an allow-host list is set).
    pub fn dns_filter_active(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|list| list.rules().allowed_hosts.is_some())
    }

    /// Whether a DNS query for `hostname` should be forwarded upstream. With no
    /// allow-host list, all queries pass (exact + subdomain match otherwise).
    pub fn hostname_allowed(&self, hostname: &str) -> bool {
        let allowed = match &self.inner {
            None => true,
            Some(list) => list.rules().hostname_allowed(hostname),
        };
        allowed
            && self
                .record_decision("dns", "allow", &hostname, "local_policy")
                .is_ok()
    }

    /// Whether an outbound connection to `ip` (v4 or v6) is permitted.
    pub fn allows(&self, ip: IpAddr) -> bool {
        // Platform hard-floor: deny per the resolved FloorMode (metadata + host
        // loopback locally, the full internal floor under fleet mode). The floor
        // is absolute under `Strict`; in the softer local modes an EXPLICIT
        // static allow-list CIDR (`--allow-cidr`, `--outbound-localhost-only`)
        // may deliberately re-open a floored destination — e.g. reaching a dev
        // server on the host's 127.0.0.1. A learned DNS IP never qualifies, so
        // the floor still defeats DNS rebinding.
        if is_floored(ip, self.floor) {
            // Only host loopback, floored by the local default, may be
            // deliberately re-opened by an explicit static CIDR. Cloud-metadata
            // (link-local) and — under Strict — the internal ranges stay
            // absolute: no allow-list entry can re-expose the credential door.
            // Under `--block-private` only `--allow-private` re-opens an
            // address, as a rule checked before this.
            if !matches!(self.floor, FloorMode::Strict | FloorMode::Private) && is_host_loopback(ip)
            {
                return self
                    .inner
                    .as_ref()
                    .is_some_and(|list| list.rules().cidrs.iter().any(|cidr| cidr.admits(ip)));
            }
            return false;
        }
        match &self.inner {
            None => true,
            Some(list) => {
                if list.rules().cidrs.iter().any(|cidr| cidr.admits(ip)) {
                    return true;
                }
                // A restricted machine reaches its host's loopback only through
                // a CIDR it names, never through an answer it learned: a name
                // that resolves to 127.0.0.1 must not open the host's own
                // services (DNS rebinding), whichever local floor applies.
                if is_host_loopback(ip) {
                    return false;
                }
                list.learned
                    .lock()
                    .map(|learned| {
                        learned
                            .get(&ip)
                            .is_some_and(|entry| entry.expires_at > Instant::now())
                    })
                    .unwrap_or(false)
            }
        }
    }

    /// Convenience for IPv4 call sites.
    pub fn allows_v4(&self, ip: Ipv4Addr) -> bool {
        self.allows(IpAddr::V4(ip))
    }

    /// Convenience for IPv6 call sites.
    pub fn allows_v6(&self, ip: Ipv6Addr) -> bool {
        self.allows(IpAddr::V6(ip))
    }

    /// Learn the A/AAAA records of an allowed DNS answer as temporarily-allowed
    /// IPs. TTLs are clamped to [60s, 3600s]; expired entries are pruned, and
    /// past [`MAX_LEARNED_IPS`] the ones learned longest ago. No-op when
    /// unrestricted.
    pub fn learn_ip_records(&self, records: &[(IpAddr, u32)]) {
        self.learn(None, records);
    }

    /// Learn the A/AAAA records of an allowed DNS `answer`, remembering the
    /// name asked so revoking that name later revokes these IPs too. An answer
    /// for a name revoked while the query was in flight is not learned.
    pub fn learn_dns_answer(&self, answer: &[u8]) {
        let name = dns::question_name(answer).and_then(|n| dns::normalize_hostname(&n));
        self.learn(name, &dns::answer_ip_records(answer));
    }

    fn learn(&self, name: Option<String>, records: &[(IpAddr, u32)]) {
        let Some(list) = &self.inner else {
            return;
        };
        let Ok(mut learned) = list.learned.lock() else {
            return;
        };
        // Checked with the lock held, which `replace_allow_list` takes to
        // prune only once its rules are in force: a name it revokes is either
        // refused here or learned before that prune.
        if name
            .as_deref()
            .is_some_and(|name| !list.rules().keeps_learned(name))
        {
            return;
        }
        let now = Instant::now();
        learned.retain(|_, entry| entry.expires_at > now);
        for (ip, ttl) in records {
            let ttl = u64::from(*ttl).clamp(MIN_LEARNED_TTL, MAX_LEARNED_TTL);
            let expires_at = now + Duration::from_secs(ttl);
            let entry = learned.entry(*ip).or_insert(Learned {
                expires_at,
                learned_at: now,
                name: name.clone(),
            });
            entry.learned_at = now;
            if expires_at >= entry.expires_at {
                entry.expires_at = expires_at;
                entry.name = name.clone();
            }
        }
        // Evict by age, not by expiry: the addresses of the answer just learned
        // are the ones the guest is about to connect to, whatever their TTL.
        let excess = learned.len().saturating_sub(MAX_LEARNED_IPS);
        if excess > 0 {
            let mut by_age: Vec<(Instant, IpAddr)> = learned
                .iter()
                .map(|(ip, entry)| (entry.learned_at, *ip))
                .collect();
            by_age.sort_unstable();
            for (_, ip) in by_age.iter().take(excess) {
                learned.remove(ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit files are made owner-only, never appended through a link, and
    /// an old world-writable one is narrowed.
    #[cfg(unix)]
    #[test]
    fn audit_files_are_owner_only_and_never_written_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join(crate::EGRESS_DENIALS_LOG);
        append_audit_line(&log, "egress policy denied connect to 1.2.3.4:80");
        let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o666)).unwrap();
        append_audit_line(&log, "again");
        assert_eq!(
            std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&victim, &log).unwrap();
        append_audit_line(&log, "through the link");
        assert_eq!(std::fs::read(&victim).unwrap(), b"host file");
    }

    #[test]
    fn the_clouds_ipv6_metadata_endpoints_are_floored_in_every_mode() {
        for address in ["fd00:ec2::254", "fd20:ce::254", "fd00:42::42"] {
            let ip: IpAddr = address.parse().unwrap();
            for mode in [
                FloorMode::MetadataOnly,
                FloorMode::MetadataAndLoopback,
                FloorMode::Private,
                FloorMode::Strict,
            ] {
                assert!(is_floored(ip, mode), "{address} open under {mode:?}");
            }
        }
        let neighbour: IpAddr = "fd00:ec2::253".parse().unwrap();
        assert!(!is_floored(neighbour, FloorMode::MetadataOnly));
    }

    #[test]
    fn metadata_endpoints_are_floored_without_the_rest_of_link_local() {
        for address in [
            "169.254.169.254",
            "169.254.169.253",
            "169.254.170.2",
            "169.254.170.23",
            "169.254.0.23",
            "169.254.42.42",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:42::42",
            "::ffff:169.254.169.254",
            "::ffff:169.254.0.23",
            "::ffff:169.254.42.42",
            "::ffff:100.100.100.200",
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert!(is_cloud_metadata_endpoint(ip), "{address}");
            assert!(is_floored(ip, FloorMode::MetadataOnly), "{address}");
        }
        // Link-local pod infrastructure (Calico gateway, NodeLocal DNSCache)
        // and the neighbours of the single-address endpoints.
        for address in [
            "169.254.1.1",
            "169.254.20.10",
            "169.254.0.1",
            "169.254.42.1",
            "10.0.0.1",
            "fd00:ec2::253",
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert!(!is_cloud_metadata_endpoint(ip), "{address}");
        }
    }

    #[test]
    fn a_replaced_allow_list_grants_and_revokes_for_every_clone() {
        let policy = EgressPolicy::new(None, Some(&["api.github.com".into()]));
        let gateway_copy = policy.clone();
        assert!(!gateway_copy.hostname_allowed("pypi.org"));

        policy
            .replace_allow_list(&render_live_policy(
                &[],
                &["api.github.com".into(), "pypi.org".into()],
            ))
            .unwrap();
        assert!(gateway_copy.hostname_allowed("pypi.org"));
        assert!(gateway_copy.hostname_allowed("api.github.com"));

        policy
            .replace_allow_list(&render_live_policy(
                &["8.8.8.0/24".into()],
                &["pypi.org".into()],
            ))
            .unwrap();
        assert!(!gateway_copy.hostname_allowed("api.github.com"));
        assert!(gateway_copy.allows_v4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn an_empty_allow_list_admits_nothing_and_never_lifts_the_policy() {
        let policy = EgressPolicy::new(Some(&["8.8.8.0/24".into()]), None);
        policy.replace_allow_list("# nothing allowed\n").unwrap();
        assert!(policy.is_restricted());
        assert!(!policy.allows_v4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!policy.hostname_allowed("example.com"));
    }

    #[test]
    fn a_bad_allow_list_is_refused_and_the_current_one_kept() {
        let policy = EgressPolicy::new(None, Some(&["api.github.com".into()]));
        assert!(policy.replace_allow_list("allow everything\n").is_err());
        assert!(policy.replace_allow_list("cidr not-a-cidr\n").is_err());
        assert!(policy.hostname_allowed("api.github.com"));
        assert!(!policy.hostname_allowed("pypi.org"));
    }

    #[test]
    fn revoking_a_host_revokes_the_addresses_learned_for_it() {
        let policy = EgressPolicy::new(None, Some(&["api.github.com".into(), "pypi.org".into()]));
        let github = IpAddr::V4(Ipv4Addr::new(140, 82, 112, 6));
        let pypi = IpAddr::V4(Ipv4Addr::new(151, 101, 0, 223));
        policy.learn(Some("api.github.com".into()), &[(github, 300)]);
        policy.learn(Some("pypi.org".into()), &[(pypi, 300)]);
        assert!(policy.allows(github));

        policy
            .replace_allow_list(&render_live_policy(&[], &["pypi.org".into()]))
            .unwrap();
        assert!(!policy.allows(github));
        assert!(policy.allows(pypi));
    }

    #[test]
    fn the_learned_table_stays_bounded() {
        let policy = EgressPolicy::new(None, Some(&["example.com".into()]));
        let address = |i: usize| IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i as u32));
        let learned = |policy: &EgressPolicy| {
            let list = policy.inner.as_ref().unwrap();
            list.learned.lock().unwrap().len()
        };
        // One new subdomain after another, each answered with a new address.
        for i in 0..MAX_LEARNED_IPS + 10 {
            policy.learn(Some(format!("h{i}.example.com")), &[(address(i), 3600)]);
        }
        assert_eq!(learned(&policy), MAX_LEARNED_IPS);
        assert!(!policy.allows(address(0)), "the oldest address went first");
        assert!(policy.allows(address(MAX_LEARNED_IPS + 9)));

        // A full table of long-lived addresses still takes a whole new answer,
        // short TTLs included, and an address learned again is not the oldest.
        policy.learn(Some("h10.example.com".into()), &[(address(10), 3600)]);
        let answer: Vec<_> = (0..4)
            .map(|i| (address(2 * MAX_LEARNED_IPS + i), 1))
            .collect();
        policy.learn(Some("example.com".into()), &answer);
        assert_eq!(learned(&policy), MAX_LEARNED_IPS);
        assert!(answer.iter().all(|(ip, _)| policy.allows(*ip)));
        assert!(policy.allows(address(10)));
        assert!(!policy.allows(address(11)));
    }

    /// A list left with no hosts has no name filter, which passes every name.
    #[test]
    fn replacing_the_last_host_revokes_the_addresses_learned_for_it() {
        let policy = EgressPolicy::new(None, Some(&["api.github.com".into()]));
        let github = IpAddr::V4(Ipv4Addr::new(140, 82, 112, 6));
        policy.learn(Some("api.github.com".into()), &[(github, 300)]);
        assert!(policy.allows(github));

        policy
            .replace_allow_list(&render_live_policy(&["127.0.0.0/8".into()], &[]))
            .unwrap();
        assert!(!policy.allows(github));
    }

    #[test]
    fn an_answer_arriving_after_the_last_host_is_removed_is_not_learned() {
        use crate::dns_cache::tests::{answer, query};
        let policy = EgressPolicy::new(None, Some(&["api.github.com".into()]));
        let late = answer(
            &query(1, "api.github.com", 1, false),
            &[(300, [140, 82, 112, 6])],
        );

        policy
            .replace_allow_list(&render_live_policy(&["127.0.0.0/8".into()], &[]))
            .unwrap();
        policy.learn_dns_answer(&late);
        assert!(!policy.allows(IpAddr::V4(Ipv4Addr::new(140, 82, 112, 6))));
    }

    /// The poll thread learns answers while the control thread replaces the
    /// list: whichever runs first, a revoked name's addresses do not outlive
    /// the replacement.
    #[test]
    fn an_answer_racing_a_revocation_is_not_left_learned() {
        use crate::dns_cache::tests::{answer, query};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let hosts = ["api.github.com".to_string(), "pypi.org".to_string()];
        let policy = EgressPolicy::new(None, Some(&hosts));
        let github = Ipv4Addr::new(140, 82, 112, 6);
        let racing = answer(
            &query(1, "api.github.com", 1, false),
            &[(300, github.octets())],
        );
        // Addresses that stay learned, so the prune takes a while.
        let kept: Vec<_> = (0..4096u32)
            .map(|n| (IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)), 300))
            .collect();
        policy.learn(Some("pypi.org".into()), &kept);
        let stop = Arc::new(AtomicBool::new(false));
        let answers = Arc::new(AtomicUsize::new(0));
        let poll_thread = {
            let (policy, stop, answers) = (policy.clone(), Arc::clone(&stop), Arc::clone(&answers));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    policy.learn_dns_answer(&racing);
                    answers.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let granted = render_live_policy(&[], &hosts);
        let revoked = render_live_policy(&[], &hosts[1..]);
        let mut outlived = 0;
        for _ in 0..50 {
            policy.replace_allow_list(&granted).unwrap();
            while !policy.allows_v4(github) {
                std::thread::yield_now();
            }
            policy.replace_allow_list(&revoked).unwrap();
            // Let the answer in flight during the replacement land.
            let seen = answers.load(Ordering::Relaxed);
            while answers.load(Ordering::Relaxed) < seen + 2 {
                std::thread::yield_now();
            }
            outlived += usize::from(policy.allows_v4(github));
        }
        stop.store(true, Ordering::Relaxed);
        poll_thread.join().unwrap();
        assert_eq!(outlived, 0, "revoked addresses were learned again");
    }

    #[test]
    fn an_unrestricted_policy_has_no_allow_list_to_replace() {
        let open = EgressPolicy::unrestricted();
        assert!(open
            .replace_allow_list(&render_live_policy(&[], &["pypi.org".into()]))
            .is_err());
        assert!(!open.is_restricted());
    }

    #[test]
    fn ordered_rules_match_transport_cidr_and_port_before_legacy_policy() {
        use smolvm_protocol::{EgressRule, FlowTransport, PortRange, RuleAction};
        let policy = EgressPolicy::from_allowed_cidrs(Some(&[]))
            .with_rules(&[
                EgressRule {
                    transport: Some(FlowTransport::Tcp),
                    cidr: Some("1.1.1.0/24".into()),
                    ports: Some(PortRange {
                        start: 443,
                        end: 443,
                    }),
                    action: RuleAction::Deny,
                },
                EgressRule {
                    transport: Some(FlowTransport::Tcp),
                    cidr: Some("1.1.1.0/24".into()),
                    ports: Some(PortRange {
                        start: 400,
                        end: 500,
                    }),
                    action: RuleAction::Allow,
                },
                EgressRule {
                    transport: Some(FlowTransport::Udp),
                    cidr: Some("1.1.1.1".into()),
                    ports: Some(PortRange {
                        start: 123,
                        end: 123,
                    }),
                    action: RuleAction::Allow,
                },
            ])
            .unwrap();
        let target = "1.1.1.1".parse().unwrap();
        assert!(!policy.allows_flow(FlowTransport::Tcp, target, Some(443)));
        assert!(policy.allows_flow(FlowTransport::Tcp, target, Some(444)));
        assert!(!policy.allows_flow(FlowTransport::Tcp, target, Some(123)));
        assert!(policy.allows_flow(FlowTransport::Udp, target, Some(123)));
        assert!(!policy.allows_flow(FlowTransport::Icmp, target, None));
    }

    // A multicast group is delivered on the host's LAN, so it is as private as
    // the LAN itself under --block-private and the strict floor.
    #[test]
    fn the_private_floor_covers_multicast() {
        use smolvm_protocol::FlowTransport;
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        for mode in [FloorMode::Private, FloorMode::Strict] {
            for group in [
                "224.0.0.1",
                "239.255.255.250",
                "ff02::1",
                "ff05::c",
                "::ffff:224.0.0.251",
                "240.0.0.1",
            ] {
                assert!(is_floored(ip(group), mode), "{group} {mode:?}");
            }
            assert!(!is_floored(ip("1.1.1.1"), mode));
        }
        let mut policy = EgressPolicy::unrestricted();
        policy.floor = FloorMode::MetadataAndLoopback;
        let policy = policy.with_private_floor(&[]).unwrap();
        assert!(!policy.allows_flow(FlowTransport::Udp, ip("224.0.0.1"), Some(9)));
        assert!(policy.allows_flow(FlowTransport::Udp, ip("1.1.1.1"), Some(53)));
    }

    #[test]
    fn private_floor_keeps_public_open_and_honors_only_explicit_exceptions() {
        use smolvm_protocol::FlowTransport;
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let mut policy = EgressPolicy::unrestricted();
        policy.floor = FloorMode::MetadataAndLoopback;
        let policy = policy
            .with_private_floor(&["10.20.0.0/16".to_string(), "169.254.0.0/16".to_string()])
            .unwrap();
        let tcp = |addr: &str| policy.allows_flow(FlowTransport::Tcp, ip(addr), Some(443));
        assert!(tcp("1.1.1.1"));
        assert!(tcp("10.20.3.4"), "an explicit exception re-opens its range");
        assert!(!tcp("10.21.0.1"));
        assert!(!tcp("192.168.1.5"));
        assert!(!tcp("100.100.100.100"));
        assert!(!tcp("127.0.0.1"));
        assert!(!tcp("fd00::1"));
        assert!(
            !tcp("169.254.169.254"),
            "metadata stays closed to every rule"
        );

        let mut strict = EgressPolicy::unrestricted();
        strict.floor = FloorMode::Strict;
        let strict = strict
            .with_private_floor(&["10.20.0.0/16".to_string()])
            .unwrap();
        assert!(!strict.allows_flow(FlowTransport::Tcp, ip("10.20.3.4"), Some(443)));
        assert!(EgressPolicy::unrestricted()
            .with_private_floor(&["nope".to_string()])
            .is_err());
    }

    #[test]
    fn v4_deny_rule_also_matches_the_ipv4_mapped_form() {
        use smolvm_protocol::{EgressRule, FlowTransport, RuleAction};
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: None,
                cidr: Some("1.1.1.0/24".into()),
                ports: None,
                action: RuleAction::Deny,
            }])
            .unwrap();
        let v4 = "1.1.1.1".parse().unwrap();
        let mapped = "::ffff:1.1.1.1".parse().unwrap();
        let other = "::ffff:1.0.0.1".parse().unwrap();
        assert!(!policy.allows_flow(FlowTransport::Tcp, v4, Some(443)));
        assert!(!policy.allows_flow(FlowTransport::Tcp, mapped, Some(443)));
        assert!(policy.allows_flow(FlowTransport::Tcp, other, Some(443)));
    }

    #[test]
    fn v4_deny_rule_also_matches_the_nat64_form() {
        use smolvm_protocol::{EgressRule, FlowTransport, RuleAction};
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: None,
                cidr: Some("203.0.113.0/24".into()),
                ports: None,
                action: RuleAction::Deny,
            }])
            .unwrap();
        let nat64: IpAddr = "64:ff9b::203.0.113.7".parse().unwrap();
        let other: IpAddr = "64:ff9b::198.51.100.7".parse().unwrap();
        for transport in [FlowTransport::Tcp, FlowTransport::Udp, FlowTransport::Icmp] {
            assert!(!policy.allows_flow(transport, nat64, Some(443)));
            assert!(policy.allows_flow(transport, other, Some(443)));
        }
        assert!(policy.deny_rule_covers(Some(FlowTransport::Tcp), nat64, Some(443)));
        assert!(!policy.deny_rule_covers(Some(FlowTransport::Tcp), other, Some(443)));
    }

    // The host dials an IPv4-mapped IPv6 address as IPv4, so "any IPv6" beside
    // a few IPv4 ranges must not admit every other IPv4 host by that spelling.
    #[test]
    fn an_ipv6_allow_range_does_not_admit_an_ipv4_mapped_destination() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let cidrs = ["198.51.100.0/24".to_string(), "::/0".to_string()];
        for floor in [FloorMode::MetadataOnly, FloorMode::MetadataAndLoopback] {
            let mut listed = EgressPolicy::new(Some(&cidrs), None);
            listed.floor = floor;
            for refused in ["127.0.0.1", "0.0.0.0", "192.0.2.7", "10.0.0.1"] {
                for address in [ip(refused), ip(&format!("::ffff:{refused}"))] {
                    assert!(!listed.allows(address), "{address} {floor:?}");
                    for transport in [FlowTransport::Tcp, FlowTransport::Udp] {
                        assert!(
                            !listed.allows_flow(transport, address, Some(5432)),
                            "{address} {floor:?}"
                        );
                    }
                }
            }
            // The IPv4 range admits either spelling, and IPv6 stays open.
            assert!(listed.allows(ip("198.51.100.9")), "{floor:?}");
            assert!(listed.allows(ip("::ffff:198.51.100.9")), "{floor:?}");
            assert!(listed.allows(ip("2001:db8::1")), "{floor:?}");
            assert!(listed.allows(ip("::1")), "{floor:?}");
        }

        // Naming the IPv4 loopback range reopens it in either spelling.
        let mut loopback = EgressPolicy::new(Some(&["127.0.0.0/8".to_string()]), None);
        loopback.floor = FloorMode::MetadataAndLoopback;
        assert!(loopback.allows(ip("127.0.0.1")));
        assert!(loopback.allows(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn an_ipv6_allow_rule_does_not_admit_an_ipv4_mapped_destination() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let rule = |cidr: &str, action: RuleAction| EgressRule {
            transport: Some(FlowTransport::Tcp),
            cidr: Some(cidr.to_string()),
            ports: None,
            action,
        };
        let tcp = |policy: &EgressPolicy, address: &str| {
            policy.allows_flow(FlowTransport::Tcp, ip(address), Some(5432))
        };
        let mut policy = EgressPolicy::deny_all()
            .with_rules(&[
                rule("198.51.100.0/24", RuleAction::Allow),
                rule("::/0", RuleAction::Allow),
            ])
            .unwrap();
        policy.floor = FloorMode::MetadataAndLoopback;
        for refused in ["::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:192.0.2.7"] {
            assert!(!tcp(&policy, refused), "{refused}");
        }
        for admitted in ["198.51.100.9", "::ffff:198.51.100.9", "2001:db8::1", "::1"] {
            assert!(tcp(&policy, admitted), "{admitted}");
        }

        // Nor does a redirect on the range hand one to the decider.
        let redirected = EgressPolicy::deny_all()
            .with_rules(&[rule("::/0", RuleAction::Redirect)])
            .unwrap();
        assert!(tcp(&redirected, "2001:db8::1"));
        assert!(!tcp(&redirected, "::ffff:192.0.2.7"));

        // A deny on the same range still holds against the mapped spelling.
        let denied = EgressPolicy::unrestricted()
            .with_rules(&[deny_cidr("::/0")])
            .unwrap();
        assert!(!tcp(&denied, "::ffff:192.0.2.7"));

        // An IPv6 `--allow-private` range reopens no private IPv4 address.
        let mut open = EgressPolicy::unrestricted();
        open.floor = FloorMode::MetadataOnly;
        let private = open.with_private_floor(&["::/0".to_string()]).unwrap();
        assert!(!tcp(&private, "::ffff:10.0.0.1"));
        assert!(private.private_floor_blocks(ip("::ffff:10.0.0.1")));
        assert!(tcp(&private, "fd00::1"));
    }

    #[test]
    fn a_nat64_address_is_floored_as_the_ipv4_address_it_reaches() {
        use smolvm_protocol::FlowTransport;
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        assert_eq!(
            embedded_ipv4("64:ff9b::a00:5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(
            embedded_ipv4("::ffff:10.0.0.5".parse().unwrap()),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        // Only the well-known /96 carries an address in its last 32 bits.
        assert_eq!(embedded_ipv4("64:ff9b:0:1::a00:5".parse().unwrap()), None);
        assert_eq!(embedded_ipv4("2606:4700::1111".parse().unwrap()), None);

        // Cloud metadata, in every mode that floors anything.
        for mode in [
            FloorMode::MetadataOnly,
            FloorMode::MetadataAndLoopback,
            FloorMode::Private,
            FloorMode::Strict,
        ] {
            assert!(is_floored(ip("64:ff9b::169.254.169.254"), mode), "{mode:?}");
            assert!(!is_floored(ip("64:ff9b::8.8.8.8"), mode), "{mode:?}");
        }
        assert!(is_cloud_metadata_endpoint(ip("64:ff9b::169.254.170.2")));
        assert!(is_cloud_metadata_endpoint(ip("64:ff9b::100.100.100.200")));
        assert!(is_floored(
            ip("64:ff9b::127.0.0.1"),
            FloorMode::MetadataAndLoopback
        ));
        assert!(!is_floored(
            ip("64:ff9b::10.0.0.5"),
            FloorMode::MetadataAndLoopback
        ));

        // The private ranges, and the local-use prefix whatever it embeds.
        for mode in [FloorMode::Private, FloorMode::Strict] {
            for address in [
                "64:ff9b::10.0.0.5",
                "64:ff9b::192.168.1.5",
                "64:ff9b::100.64.0.1",
                "64:ff9b:1::10.0.0.5",
                "64:ff9b:1:a00:5::",
            ] {
                assert!(is_floored(ip(address), mode), "{address} under {mode:?}");
            }
        }
        assert!(!is_floored(
            ip("64:ff9b:1::10.0.0.5"),
            FloorMode::MetadataAndLoopback
        ));

        let mut strict = EgressPolicy::unrestricted();
        strict.floor = FloorMode::Strict;
        let mut local = EgressPolicy::unrestricted();
        local.floor = FloorMode::MetadataAndLoopback;
        let blocked = local
            .with_private_floor(&["10.20.0.0/16".to_string()])
            .unwrap();
        for transport in [FlowTransport::Tcp, FlowTransport::Udp, FlowTransport::Icmp] {
            for policy in [&strict, &blocked] {
                assert!(!policy.allows_flow(transport, ip("64:ff9b::10.0.0.5"), Some(443)));
                assert!(!policy.allows_flow(transport, ip("64:ff9b:1::10.0.0.5"), Some(443)));
                assert!(policy.allows_flow(transport, ip("64:ff9b::8.8.8.8"), Some(443)));
            }
        }
        // An `--allow-private` range re-opens its NAT64 form as its IPv4 one.
        assert!(blocked.allows_flow(FlowTransport::Tcp, ip("10.20.3.4"), Some(443)));
        assert!(blocked.allows_flow(FlowTransport::Tcp, ip("64:ff9b::10.20.3.4"), Some(443)));
        assert!(blocked.private_floor_blocks(ip("64:ff9b::10.0.0.5")));
        assert!(!blocked.private_floor_blocks(ip("64:ff9b::10.20.3.4")));
        assert!(!blocked.private_floor_blocks(ip("64:ff9b::169.254.169.254")));
    }

    #[test]
    fn an_ipv4_loopback_deny_rule_also_closes_the_hosts_other_loopback_spellings() {
        use smolvm_protocol::{EgressRule, FlowTransport, PortRange, RuleAction};
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let tcp = |policy: &EgressPolicy, addr: &str| {
            policy.allows_flow(FlowTransport::Tcp, ip(addr), Some(5432))
        };
        let rule = |cidr: &str, action| EgressRule {
            transport: None,
            cidr: Some(cidr.into()),
            ports: None,
            action,
        };
        // `--deny-cidr 127.0.0.0/8` on its own: `::1` is the same host's
        // loopback, where the relay takes a flow to the IPv6 gateway, and
        // `connect()` takes the unspecified addresses there too.
        let policy = EgressPolicy::unrestricted()
            .with_host_loopback_allowed()
            .with_rules(&[rule("127.0.0.0/8", RuleAction::Deny)])
            .unwrap();
        for addr in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "::",
            "0.0.0.0",
            "::ffff:0.0.0.0",
        ] {
            assert!(!tcp(&policy, addr), "{addr}");
            assert!(
                !policy.allows_flow(FlowTransport::Udp, ip(addr), Some(5432)),
                "{addr}"
            );
            assert!(
                !policy.allows_flow(FlowTransport::Icmp, ip(addr), None),
                "{addr}"
            );
            assert!(policy.deny_rule_covers(None, ip(addr), None), "{addr}");
        }
        for addr in ["2001:db8::1", "::2", "1.1.1.1"] {
            assert!(tcp(&policy, addr), "{addr}");
            assert!(!policy.deny_rule_covers(None, ip(addr), None), "{addr}");
        }

        // Only a range holding 127.0.0.1 does, and a port it does not name
        // stays open.
        let elsewhere = EgressPolicy::unrestricted()
            .with_host_loopback_allowed()
            .with_rules(&[rule("127.0.0.2/32", RuleAction::Deny)])
            .unwrap();
        assert!(tcp(&elsewhere, "::1"));
        assert!(tcp(&elsewhere, "0.0.0.0"));
        let one_port = EgressPolicy::unrestricted()
            .with_host_loopback_allowed()
            .with_rules(&[EgressRule {
                transport: Some(FlowTransport::Tcp),
                ports: Some(PortRange {
                    start: 5432,
                    end: 5432,
                }),
                ..rule("127.0.0.1/32", RuleAction::Deny)
            }])
            .unwrap();
        assert!(!tcp(&one_port, "::1"));
        assert!(one_port.allows_flow(FlowTransport::Tcp, ip("::1"), Some(8080)));
        assert!(one_port.allows_flow(FlowTransport::Udp, ip("::1"), Some(5432)));

        // An allow ahead of the deny wins as for any other address, and an
        // allow of 127.0.0.1 does not open `::1`.
        let reopened = EgressPolicy::unrestricted()
            .with_host_loopback_allowed()
            .with_rules(&[
                rule("::1/128", RuleAction::Allow),
                rule("127.0.0.0/8", RuleAction::Deny),
            ])
            .unwrap();
        assert!(tcp(&reopened, "::1"));
        assert!(!tcp(&reopened, "127.0.0.1"));
        let mut v4_only = EgressPolicy::unrestricted()
            .with_rules(&[rule("127.0.0.1/32", RuleAction::Allow)])
            .unwrap();
        v4_only.floor_for_test_default();
        assert!(tcp(&v4_only, "127.0.0.1"));
        assert!(!tcp(&v4_only, "::1"));
    }

    #[test]
    fn invalid_rules_fail_launch_and_strict_floor_cannot_be_overridden() {
        use smolvm_protocol::{EgressRule, FlowTransport, PortRange, RuleAction};
        let allow = |cidr: &str| EgressRule {
            transport: Some(FlowTransport::Tcp),
            cidr: Some(cidr.into()),
            ports: None,
            action: RuleAction::Allow,
        };
        assert!(EgressPolicy::unrestricted()
            .with_rules(&[allow("bad-cidr")])
            .is_err());
        assert!(EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: Some(FlowTransport::Icmp),
                cidr: None,
                ports: Some(PortRange { start: 1, end: 2 }),
                action: RuleAction::Allow
            }])
            .is_err());
        assert!(EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: None,
                cidr: None,
                ports: None,
                action: RuleAction::Redirect
            }])
            .is_err());
        let mut policy = EgressPolicy::unrestricted()
            .with_rules(&[allow("127.0.0.1")])
            .unwrap();
        policy.floor = FloorMode::Strict;
        assert!(!policy.allows_flow(FlowTransport::Tcp, "127.0.0.1".parse().unwrap(), Some(80)));
    }

    #[test]
    fn intercepted_datagrams_are_denied_without_losing_the_audit_sink() {
        let original = EgressPolicy::unrestricted()
            .with_denial_log(std::path::PathBuf::from("/tmp/smolvm-egress-audit-test"));
        let datagrams = original.deny_all_datagrams();
        let destination = "1.1.1.1".parse().unwrap();
        assert!(original.allows(destination));
        assert!(!datagrams.allows(destination));
        assert!(Arc::ptr_eq(
            original.denial_log.as_ref().unwrap(),
            datagrams.denial_log.as_ref().unwrap(),
        ));
    }

    fn udp_allow(cidr: &str, ports: Option<(u16, u16)>) -> EgressRule {
        EgressRule {
            transport: Some(FlowTransport::Udp),
            cidr: Some(cidr.to_string()),
            ports: ports.map(|(start, end)| smolvm_protocol::PortRange { start, end }),
            action: RuleAction::Allow,
        }
    }

    fn deny_cidr(cidr: &str) -> EgressRule {
        EgressRule {
            transport: None,
            cidr: Some(cidr.to_string()),
            ports: None,
            action: RuleAction::Deny,
        }
    }

    /// An IPv4 packet to `dst` carrying `protocol` and `transport` bytes.
    fn ipv4_packet(dst: [u8; 4], protocol: u8, fragment: u16, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[100, 96, 2, 2]);
        packet[16..20].copy_from_slice(&dst);
        packet.extend_from_slice(transport);
        packet
    }

    fn tcp_header(port: u16, flags: u8) -> Vec<u8> {
        let mut header = vec![0u8; 20];
        header[0..2].copy_from_slice(&40_000u16.to_be_bytes());
        header[2..4].copy_from_slice(&port.to_be_bytes());
        header[13] = flags;
        header
    }

    #[test]
    fn loopback_denies_include_unspecified_destinations() {
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[deny_cidr("127.0.0.0/8"), deny_cidr("::1/128")])
            .unwrap();
        for address in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            for protocol in [FlowTransport::Tcp, FlowTransport::Udp] {
                assert!(!policy.allows_flow(protocol, address.parse().unwrap(), Some(80)));
            }
        }
    }

    #[test]
    fn a_deny_rule_covers_named_network_members_whatever_allows_them() {
        let member = [100, 96, 1, 2];
        let other = [100, 96, 3, 2];
        // Unrestricted (named networks imply --net) with one deny.
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[deny_cidr("100.96.1.2/32")])
            .unwrap();
        let syn = ipv4_packet(member, 6, 0, &tcp_header(8080, 0x02));
        assert!(policy.denies_peer_packet(&syn));
        // Every later segment of a flow is dropped too, not only its SYN.
        let ack = ipv4_packet(member, 6, 0, &tcp_header(8080, 0x10));
        assert!(policy.denies_peer_packet(&ack));
        assert!(policy.denies_peer_packet(&ipv4_packet(member, 17, 0, &[0, 1, 0, 53, 0, 8, 0, 0])));
        assert!(policy.denies_peer_packet(&ipv4_packet(member, 1, 0, &[8, 0, 0, 0])));
        // A protocol no rule names is still covered by a CIDR-only deny.
        assert!(policy.denies_peer_packet(&ipv4_packet(member, 47, 0, &[0; 4])));
        assert!(!policy.denies_peer_packet(&ipv4_packet(other, 6, 0, &tcp_header(8080, 0x02))));
        // An allow list never limits members; only a deny does.
        let allow_only = EgressPolicy::new(Some(&["8.8.8.8/32".to_string()]), None);
        assert!(!allow_only.denies_peer_packet(&syn));
        // The IPv6 form of a member, and an IPv4-mapped one.
        let v6 = EgressPolicy::unrestricted()
            .with_rules(&[deny_cidr("fd00:1::/64"), deny_cidr("100.96.1.2/32")])
            .unwrap();
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = 6;
        packet[24..40].copy_from_slice(&"fd00:1::2".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(&tcp_header(80, 0x02));
        assert!(v6.denies_peer_packet(&packet));
        packet[24..40].copy_from_slice(&"::ffff:100.96.1.2".parse::<Ipv6Addr>().unwrap().octets());
        assert!(v6.denies_peer_packet(&packet));
        packet[24..40].copy_from_slice(&"fd00:2::2".parse::<Ipv6Addr>().unwrap().octets());
        assert!(!v6.denies_peer_packet(&packet));
    }

    #[test]
    fn a_scoped_deny_covers_only_its_transport_and_ports_but_every_later_fragment() {
        let member = [100, 96, 1, 2];
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: Some(FlowTransport::Tcp),
                cidr: Some("100.96.1.0/24".to_string()),
                ports: Some(smolvm_protocol::PortRange {
                    start: 5432,
                    end: 5432,
                }),
                action: RuleAction::Deny,
            }])
            .unwrap();
        assert!(policy.denies_peer_packet(&ipv4_packet(member, 6, 0, &tcp_header(5432, 0x02))));
        assert!(!policy.denies_peer_packet(&ipv4_packet(member, 6, 0, &tcp_header(80, 0x02))));
        assert!(!policy.denies_peer_packet(&ipv4_packet(
            member,
            17,
            0,
            &[0, 1, 0x15, 0x38, 0, 8, 0, 0]
        )));
        // A later fragment carries no port: the deny holds rather than guess.
        assert!(policy.denies_peer_packet(&ipv4_packet(member, 6, 185, &[0; 8])));
    }

    /// An IPv6 packet to `fd00:1::2` whose first header is `next`.
    fn ipv6_peer_packet(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = next;
        packet[24..40].copy_from_slice(&"fd00:1::2".parse::<Ipv6Addr>().unwrap().octets());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn a_scoped_deny_covers_ipv6_behind_extension_headers() {
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[EgressRule {
                transport: Some(FlowTransport::Tcp),
                cidr: Some("fd00:1::/64".to_string()),
                ports: Some(smolvm_protocol::PortRange {
                    start: 5432,
                    end: 5432,
                }),
                action: RuleAction::Deny,
            }])
            .unwrap();
        let denied =
            |next, payload: &[u8]| policy.denies_peer_packet(&ipv6_peer_packet(next, payload));
        let chain = |headers: &[&[u8]], port| {
            let mut payload = headers.concat();
            payload.extend_from_slice(&tcp_header(port, 0x02));
            payload
        };
        assert!(denied(6, &chain(&[], 5432)));
        for (kind, header) in [
            (0u8, vec![6, 0, 0, 0, 0, 0, 0, 0]),
            (43, vec![6, 0, 0, 0, 0, 0, 0, 0]),
            (60, [vec![6, 1], vec![0; 14]].concat()),
            (135, vec![6, 0, 0, 0, 0, 0, 0, 0]),
            (51, [vec![6, 1], vec![0; 10]].concat()),
            (44, vec![6, 0, 0, 1, 0, 0, 0, 7]),
        ] {
            assert!(denied(kind, &chain(&[&header], 5432)), "header {kind}");
            assert!(!denied(kind, &chain(&[&header], 80)), "header {kind}");
            // Cut inside the header, any deny covers it.
            assert!(denied(kind, &header[..header.len() - 1]), "cut {kind}");
            assert!(denied(kind, &[]), "missing {kind}");
        }
        let hop_then_options: [&[u8]; 2] = [&[60, 0, 0, 0, 0, 0, 0, 0], &[6, 0, 0, 0, 0, 0, 0, 0]];
        assert!(denied(0, &chain(&hop_then_options, 5432)));
        assert!(!denied(0, &chain(&hop_then_options, 80)));
        // A later fragment has no port; one still inside the extension
        // headers does not even tell its transport.
        assert!(denied(44, &[6, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3, 4]));
        assert!(denied(44, &[60, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3, 4]));
        assert!(!denied(44, &[17, 0, 0, 8, 0, 0, 0, 7, 1, 2, 3, 4]));
        // Another protocol stays outside a TCP deny, whatever precedes it.
        assert!(!denied(60, &[58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0]));
        assert!(!denied(59, &[]));
    }

    #[test]
    fn peer_packets_that_open_a_flow_are_told_apart() {
        let dst = [100, 96, 1, 2];
        let opens = |packet: &[u8]| PeerPacket::parse(packet).unwrap().opens_flow;
        assert!(opens(&ipv4_packet(dst, 6, 0, &tcp_header(80, 0x02))));
        assert!(!opens(&ipv4_packet(dst, 6, 0, &tcp_header(80, 0x12))));
        assert!(!opens(&ipv4_packet(dst, 6, 0, &tcp_header(80, 0x10))));
        assert!(opens(&ipv4_packet(dst, 17, 0, &[0, 1, 0, 53, 0, 8, 0, 0])));
        assert!(opens(&ipv4_packet(dst, 1, 0, &[8, 0, 0, 0])));
        assert!(!opens(&ipv4_packet(dst, 1, 0, &[0, 0, 0, 0])));
        assert_eq!(PeerPacket::parse(&[0x45, 0, 0]), None);
        assert_eq!(PeerPacket::parse(&[]), None);
    }

    #[test]
    fn a_peer_packet_no_deny_can_be_checked_against_is_denied_by_any() {
        let member = [100, 96, 1, 2];
        let policy = EgressPolicy::unrestricted()
            .with_rules(&[deny_cidr("100.96.1.2/32")])
            .unwrap();
        let datagram = ipv4_packet(member, 17, 0, &[0, 1, 0, 53, 0, 8, 0, 0]);
        // A version that is neither IPv4 nor IPv6, a header shorter than
        // IPv4's, and one longer than the packet.
        for first_byte in [0x55, 0x44, 0x4f] {
            let mut packet = datagram.clone();
            packet[0] = first_byte;
            assert_eq!(PeerPacket::parse(&packet), None);
            assert!(policy.denies_peer_packet(&packet));
            // Without a deny, membership is still the grant.
            assert!(!EgressPolicy::unrestricted().denies_peer_packet(&packet));
            let allow_only = EgressPolicy::new(Some(&["8.8.8.8/32".to_string()]), None);
            assert!(!allow_only.denies_peer_packet(&packet));
        }
        assert!(policy.denies_peer_packet(&[]));
    }

    #[test]
    fn intercepted_datagrams_honor_udp_allow_rules_and_deny_everything_else() {
        let mut policy = EgressPolicy::new(Some(&["0.0.0.0/0".to_string()]), None)
            .with_rules(&[
                deny_cidr("192.0.2.128/25"),
                udp_allow("192.0.2.0/24", Some((3478, 3480))),
                udp_allow("198.51.100.7", None),
            ])
            .unwrap();
        policy.floor = FloorMode::MetadataOnly;
        let datagrams = policy.deny_all_datagrams();
        let udp = |destination: &str| {
            crate::udp_relay::should_relay_udp(&[], destination.parse().unwrap(), &datagrams)
        };

        assert!(udp("192.0.2.10:3478"));
        assert!(udp("192.0.2.10:3480"));
        assert!(!udp("192.0.2.10:3477"), "below the port range");
        assert!(!udp("192.0.2.10:3481"), "above the port range");
        assert!(udp("198.51.100.7:9"), "no port range admits every port");
        assert!(!udp("192.0.2.200:3478"), "the deny CIDR wins");
        assert!(
            !udp("203.0.113.5:3478"),
            "the allow list does not open datagrams"
        );
        assert!(!udp("198.51.100.7:53"), "DNS keeps its own path");
        assert!(!datagrams.allows_flow(
            FlowTransport::Tcp,
            "203.0.113.5".parse().unwrap(),
            Some(443)
        ));
        assert!(!datagrams.allows_flow(FlowTransport::Icmp, "192.0.2.10".parse().unwrap(), None));
        assert!(crate::udp_relay::should_relay_udp(
            &[],
            "203.0.113.5:3478".parse().unwrap(),
            &policy
        ));
    }

    /// The relay takes a gateway datagram to the host's loopback, so a rule
    /// that closes loopback closes the way to it through the gateway.
    #[test]
    fn udp_to_the_gateway_needs_host_loopback_open() {
        let gateway = ["100.96.0.1".parse().unwrap()];
        let udp = |destination: &str, policy: &EgressPolicy| {
            crate::udp_relay::should_relay_udp(&gateway, destination.parse().unwrap(), policy)
        };
        let open = EgressPolicy::unrestricted().with_host_loopback_allowed();
        assert!(udp("100.96.0.1:5353", &open));

        let closed = open.with_rules(&[deny_cidr("127.0.0.0/8")]).unwrap();
        assert!(!udp("100.96.0.1:5353", &closed));
        assert!(udp("203.0.113.5:5353", &closed));
    }

    #[test]
    fn udp_allow_rules_never_reopen_the_floor() {
        let mut policy = EgressPolicy::unrestricted()
            .with_rules(&[
                udp_allow("169.254.0.0/16", None),
                udp_allow("10.0.0.0/8", None),
            ])
            .unwrap();
        policy.floor = FloorMode::Strict;
        let datagrams = policy.deny_all_datagrams();
        let udp = |destination: &str| {
            crate::udp_relay::should_relay_udp(&[], destination.parse().unwrap(), &datagrams)
        };
        assert!(!udp("169.254.169.254:123"));
        assert!(!udp("10.1.2.3:123"));

        policy.floor = FloorMode::MetadataOnly;
        let datagrams = policy.deny_all_datagrams();
        let udp = |destination: &str| {
            crate::udp_relay::should_relay_udp(&[], destination.parse().unwrap(), &datagrams)
        };
        assert!(!udp("169.254.169.254:123"), "metadata stays closed");
        assert!(udp("10.1.2.3:123"));
    }

    #[test]
    fn an_allow_list_never_reopens_loopback_under_the_private_floor() {
        for cidrs in [
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            vec!["127.0.0.0/8".to_string(), "::1/128".to_string()],
        ] {
            let mut listed = EgressPolicy::new(Some(&cidrs), None);
            listed.floor = FloorMode::MetadataAndLoopback;
            let closed = listed.clone().with_private_floor(&[]).unwrap();
            let opened = listed
                .clone()
                .with_private_floor(&["127.0.0.0/8".to_string(), "::1/128".to_string()])
                .unwrap();
            for address in ["127.0.0.1", "::1"] {
                let ip: IpAddr = address.parse().unwrap();
                let tcp =
                    |policy: &EgressPolicy| policy.allows_flow(FlowTransport::Tcp, ip, Some(5432));
                assert!(tcp(&listed), "{address}");
                assert!(!tcp(&closed) && !closed.allows(ip), "{address}");
                assert!(tcp(&opened), "{address}");
            }
        }
    }

    #[test]
    fn udp_allow_rules_never_reopen_the_private_floor() {
        for exceptions in [Vec::new(), vec!["10.1.0.0/16".to_string()]] {
            let mut policy = EgressPolicy::unrestricted()
                .with_rules(&[udp_allow("0.0.0.0/0", None)])
                .unwrap();
            policy.floor = FloorMode::MetadataAndLoopback;
            let policy = policy.with_private_floor(&exceptions).unwrap();
            assert_eq!(policy.floor, FloorMode::Private);
            let excepted = !exceptions.is_empty();
            for candidate in [policy.clone(), policy.deny_all_datagrams()] {
                let udp = |destination: &str| {
                    crate::udp_relay::should_relay_udp(
                        &[],
                        destination.parse().unwrap(),
                        &candidate,
                    )
                };
                assert_eq!(udp("10.1.2.3:123"), excepted);
                assert!(!udp("10.2.0.1:123"));
                assert!(!udp("192.168.1.1:443"));
                assert!(!udp("100.64.0.1:443"));
                assert!(!udp("127.0.0.1:123"));
                assert!(!udp("169.254.169.254:123"));
                assert!(udp("203.0.113.5:443"));
            }
        }
    }

    /// The host's own addresses outside the private classes (a public IPv6
    /// address, a tunnel's global address) are closed by `--block-private`,
    /// reopenable like any private range, and left alone without the flag.
    #[test]
    fn the_private_floor_covers_the_hosts_own_public_addresses() {
        // A documentation address stands in for the host's public IPv6, so
        // the check runs on a host that has none.
        let own: IpAddr = "2001:db8:feed::7".parse().unwrap();
        assert!(!is_reserved(own));
        crate::host_addresses::seed_for_test(&[own]);
        let open = EgressPolicy::new(None, None);
        assert!(open.allows_flow(FlowTransport::Tcp, own, Some(22)));

        let blocked = open.clone().with_private_floor(&[]).unwrap();
        assert!(
            !blocked.allows_flow(FlowTransport::Tcp, own, Some(22)),
            "{own}"
        );
        assert!(
            !blocked.allows_flow(FlowTransport::Udp, own, Some(53)),
            "{own}"
        );
        assert!(blocked.private_floor_blocks(own));
        let public: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(blocked.allows_flow(FlowTransport::Tcp, public, Some(443)));

        let reopened = open.with_private_floor(&[ipnet_of(own)]).unwrap();
        assert!(
            reopened.allows_flow(FlowTransport::Tcp, own, Some(22)),
            "{own}"
        );
    }

    fn ipnet_of(addr: IpAddr) -> String {
        match addr {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        }
    }

    #[test]
    fn private_floor_blocks_only_what_an_exception_would_reopen() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let mut local = EgressPolicy::new(Some(&["100.64.0.9/32".to_string()]), None);
        local.floor = FloorMode::MetadataAndLoopback;
        assert!(!local.private_floor_blocks(ip("100.64.0.9")));

        let blocked = local.clone().with_private_floor(&[]).unwrap();
        // Named on the allow list, yet the floor still refuses it.
        assert!(!blocked.allows_flow(FlowTransport::Tcp, ip("100.64.0.9"), Some(443)));
        assert!(blocked.private_floor_blocks(ip("100.64.0.9")));
        assert!(blocked.private_floor_blocks(ip("192.168.1.1")));
        assert!(blocked.private_floor_blocks(ip("fd7a:115c:a1e0::1")));
        assert!(blocked.private_floor_blocks(ip("::ffff:10.0.0.1")));
        assert!(!blocked.private_floor_blocks(ip("203.0.113.5")));
        assert!(!blocked.private_floor_blocks(ip("169.254.169.254")));

        let reopened = local
            .clone()
            .with_private_floor(&[
                "100.64.0.0/10".to_string(),
                "fd7a:115c:a1e0::/48".to_string(),
            ])
            .unwrap();
        assert!(reopened.allows_flow(FlowTransport::Tcp, ip("100.64.0.9"), Some(443)));
        assert!(!reopened.private_floor_blocks(ip("100.64.0.9")));
        assert!(!reopened.private_floor_blocks(ip("fd7a:115c:a1e0::1")));
        assert!(reopened.private_floor_blocks(ip("192.168.1.1")));

        // A UDP rule never reopens a private range for TCP.
        let mut udp_only = EgressPolicy::unrestricted()
            .with_rules(&[udp_allow("10.0.0.0/8", None)])
            .unwrap();
        udp_only.floor = FloorMode::MetadataAndLoopback;
        let udp_only = udp_only.with_private_floor(&[]).unwrap();
        assert!(udp_only.private_floor_blocks(ip("10.1.2.3")));

        // The strict floor is not ours to reopen.
        let mut strict = EgressPolicy::unrestricted();
        strict.floor = FloorMode::Strict;
        let strict = strict.with_private_floor(&[]).unwrap();
        assert!(!strict.private_floor_blocks(ip("10.1.2.3")));
    }

    #[test]
    fn non_udp_allow_rules_keep_reopening_the_private_floor() {
        let any_transport = EgressRule {
            transport: None,
            cidr: Some("10.0.0.0/8".to_string()),
            ports: None,
            action: RuleAction::Allow,
        };
        let tcp_loopback = EgressRule {
            transport: Some(FlowTransport::Tcp),
            cidr: Some("127.0.0.0/8".to_string()),
            ports: Some(smolvm_protocol::PortRange {
                start: 443,
                end: 443,
            }),
            action: RuleAction::Allow,
        };
        let icmp_v6 = EgressRule {
            transport: Some(FlowTransport::Icmp),
            cidr: Some("::/0".to_string()),
            ports: None,
            action: RuleAction::Allow,
        };
        let mut policy = EgressPolicy::unrestricted()
            .with_rules(&[
                tcp_loopback,
                icmp_v6,
                udp_allow("192.168.0.0/16", None),
                any_transport,
            ])
            .unwrap();
        policy.floor = FloorMode::MetadataAndLoopback;
        let policy = policy.with_private_floor(&[]).unwrap();
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };

        for candidate in [policy.clone(), policy.deny_all_datagrams()] {
            assert_eq!(
                candidate.rule_action(FlowTransport::Tcp, ip("10.1.1.1"), Some(443)),
                Some(RuleAction::Allow)
            );
            assert_eq!(
                candidate.rule_action(FlowTransport::Udp, ip("10.1.1.1"), Some(123)),
                Some(RuleAction::Allow)
            );
            assert_eq!(
                candidate.rule_action(FlowTransport::Tcp, ip("127.0.0.1"), Some(443)),
                Some(RuleAction::Allow)
            );
            assert_eq!(
                candidate.rule_action(FlowTransport::Icmp, ip("::1"), None),
                Some(RuleAction::Allow)
            );
            assert_eq!(
                candidate.rule_action(FlowTransport::Udp, ip("192.168.1.1"), Some(123)),
                Some(RuleAction::Deny)
            );
            assert_eq!(
                candidate.rule_action(FlowTransport::Icmp, ip("fe80::1"), None),
                Some(RuleAction::Deny)
            );
        }
    }

    #[test]
    fn a_replaced_rule_list_reaches_every_clone_and_keeps_the_private_exceptions() {
        let allow_list = render_live_policy(&["198.51.100.0/24".to_string()], &[]);
        let mut policy = EgressPolicy::new(Some(&["198.51.100.0/24".to_string()]), None)
            .with_rules(&[deny_cidr("192.0.2.128/25")])
            .unwrap();
        policy.floor = FloorMode::MetadataAndLoopback;
        let policy = policy
            .with_private_floor(&["10.1.0.0/16".to_string()])
            .unwrap();
        let datagrams = policy.deny_all_datagrams();
        let gateway_copy = policy.clone();
        let udp = |destination: &str| {
            crate::udp_relay::should_relay_udp(&[], destination.parse().unwrap(), &datagrams)
        };
        assert!(!udp("192.0.2.10:3478"));
        assert!(udp("10.1.2.3:123"));

        policy
            .replace_allow_list(&format!(
                "{allow_list}{}",
                render_live_rules(&[
                    deny_cidr("192.0.2.128/25"),
                    udp_allow("192.0.2.0/24", Some((3478, 3478))),
                ])
                .unwrap()
            ))
            .unwrap();
        assert!(udp("192.0.2.10:3478"));
        assert!(!udp("192.0.2.10:3479"));
        assert!(!udp("192.0.2.200:3478"), "the deny CIDR still wins");
        assert!(udp("10.1.2.3:123"), "the private exception is kept");
        assert!(!udp("10.2.0.1:123"));
        assert!(gateway_copy.allows_flow(
            FlowTransport::Udp,
            "192.0.2.10".parse().unwrap(),
            Some(3478)
        ));

        policy.replace_allow_list(&allow_list).unwrap();
        assert!(udp("192.0.2.10:3478"), "no rule line keeps the rules");

        assert!(policy.replace_allow_list("rules not-json\n").is_err());
        assert!(policy
            .replace_allow_list(&render_live_rules(&[udp_allow("not-a-cidr", None)]).unwrap())
            .is_err());
        assert!(udp("192.0.2.10:3478"), "a refused list keeps the rules");
        assert!(gateway_copy.allows_v4(Ipv4Addr::new(198, 51, 100, 1)));

        policy
            .replace_allow_list(&format!("{allow_list}{}", render_live_rules(&[]).unwrap()))
            .unwrap();
        assert!(!udp("192.0.2.10:3478"));
        assert!(udp("10.1.2.3:123"));
        assert!(policy.is_restricted());
    }

    #[test]
    fn udp_allow_rules_admit_only_udp_outside_the_interceptor() {
        let policy = EgressPolicy::new(Some(&[]), None)
            .with_rules(&[udp_allow("192.0.2.0/24", Some((443, 443)))])
            .unwrap();
        let ip = "192.0.2.10".parse().unwrap();
        assert!(policy.allows_flow(FlowTransport::Udp, ip, Some(443)));
        assert!(!policy.allows_flow(FlowTransport::Udp, ip, Some(444)));
        assert!(!policy.allows_flow(FlowTransport::Tcp, ip, Some(443)));
        assert!(!policy.allows_flow(FlowTransport::Icmp, ip, None));
    }

    #[test]
    fn mediated_decisions_are_structured_and_dns_fails_closed_without_audit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("decisions.jsonl");
        let policy =
            EgressPolicy::unrestricted().with_mediation_audit(path.clone(), [7; 16], [3; 16]);
        assert!(policy.hostname_allowed("example.com"));
        policy
            .record_decision("tcp", "redirect", &"1.1.1.1:443", "broker_decision")
            .unwrap();
        let events: Vec<serde_json::Value> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["transport"], "dns");
        assert_eq!(events[1]["action"], "redirect");
        assert_eq!(events[1]["machineId"], "07".repeat(16));
        assert_eq!(events[1]["parentId"], "03".repeat(16));

        let unwritable = EgressPolicy::unrestricted().with_mediation_audit(
            dir.path().to_path_buf(),
            [7; 16],
            [0; 16],
        );
        assert!(!unwritable.hostname_allowed("example.com"));
    }

    #[test]
    fn floor_override_parsing() {
        assert_eq!(parse_floor_override("strict"), Some(FloorMode::Strict));
        assert_eq!(parse_floor_override("  STRICT "), Some(FloorMode::Strict));
        assert_eq!(
            parse_floor_override("metadata"),
            Some(FloorMode::MetadataOnly)
        );
        assert_eq!(
            parse_floor_override("metadata-only"),
            Some(FloorMode::MetadataOnly)
        );
        assert_eq!(parse_floor_override("off"), Some(FloorMode::Off));
        assert_eq!(parse_floor_override("none"), Some(FloorMode::Off));
        // Unrecognized falls through to the inferred default (None).
        assert_eq!(parse_floor_override(""), None);
        assert_eq!(parse_floor_override("yes"), None);
    }

    #[test]
    fn deny_all_admits_no_destination_and_resolves_no_name() {
        let policy = EgressPolicy::deny_all();
        assert!(policy.is_restricted());
        assert!(!policy.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.allows_v6("2606:4700::1111".parse().unwrap()));
        assert!(policy.dns_filter_active());
        assert!(!policy.hostname_allowed("example.com"));
    }

    #[test]
    fn unrestricted_allows_everything() {
        let policy = EgressPolicy::unrestricted();
        assert!(!policy.is_restricted());
        assert!(policy.allows_v4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(policy.allows_v6("2001:4860:4860::8888".parse().unwrap()));
        assert!(policy.hostname_allowed("anything.test"));
        assert!(!policy.dns_filter_active());
    }

    #[test]
    fn empty_allowlist_denies_all() {
        let policy = EgressPolicy::from_allowed_cidrs(Some(&[]));
        assert!(policy.is_restricted());
        assert!(!policy.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.allows_v6("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn cidr_membership_v4() {
        // Public CIDRs only — private ranges are denied by the hard-floor below.
        let policy = EgressPolicy::new(Some(&["8.8.8.0/24".into(), "1.1.1.1".into()]), None);
        assert!(policy.allows_v4(Ipv4Addr::new(8, 8, 8, 7)));
        assert!(policy.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.allows_v4(Ipv4Addr::new(1, 1, 1, 2)));
        assert!(!policy.allows_v4(Ipv4Addr::new(9, 0, 0, 1)));
    }

    #[test]
    fn unrestricted_local_floors_metadata_and_reaches_host_loopback() {
        // Local default (no fleet mode): only the cloud-metadata link-local
        // range is denied. The host's own loopback is reachable, as it is from a
        // container under Docker, so a machine reaches the services its
        // developer runs on their computer. The LAN and CGNAT stay reachable.
        let p = EgressPolicy::unrestricted();
        assert!(!p.allows_v4(Ipv4Addr::new(169, 254, 169, 254))); // metadata: denied
        assert!(p.allows_v4(Ipv4Addr::new(127, 0, 0, 1))); // loopback: reachable
        assert!(p.allows_v4(Ipv4Addr::new(10, 0, 0, 4))); // LAN: reachable
        assert!(p.allows_v4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(p.allows_v4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(p.allows_v4(Ipv4Addr::new(100, 96, 0, 1))); // CGNAT: reachable
        assert!(p.allows_v4(Ipv4Addr::new(1, 1, 1, 1))); // public: reachable
    }

    #[test]
    fn explicit_cidr_reopens_loopback_locally_but_learned_ip_does_not() {
        // A developer who deliberately allow-lists loopback CAN reach a host
        // service on 127.0.0.1 in the local modes...
        let local = EgressPolicy::new(Some(&["127.0.0.1/32".into()]), None);
        assert!(local.allows_v4(Ipv4Addr::new(127, 0, 0, 1)));
        // ...but only the named address — a sibling loopback IP stays floored.
        assert!(!local.allows_v4(Ipv4Addr::new(127, 0, 0, 2)));
        // A learned DNS answer for loopback never re-opens it (anti-rebinding):
        // only a static CIDR defeats the floor, and Strict keeps it absolute
        // (see `floor_strict_blocks_internal_and_metadata`).
        let learned = EgressPolicy::new(None, Some(&["evil.test".into()]));
        learned.learn_ip_records(&[(IpAddr::V4(Ipv4Addr::LOCALHOST), 300)]);
        assert!(!learned.allows_v4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn metadata_floor_overrides_allowlist_and_learned_ips() {
        // The metadata range can't be re-opened by allow-listing it...
        let p = EgressPolicy::new(Some(&["169.254.0.0/16".into()]), None);
        assert!(!p.allows_v4(Ipv4Addr::new(169, 254, 169, 254)));
        // ...nor via DNS-rebinding: a learned metadata IP stays denied.
        let p2 = EgressPolicy::new(None, Some(&["evil.test".into()]));
        let meta = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        p2.learn_ip_records(&[(meta, 300)]);
        assert!(!p2.allows(meta));
        // But a LAN IP in the allow-list IS reachable locally.
        let p3 = EgressPolicy::new(Some(&["10.0.0.0/8".into()]), None);
        assert!(p3.allows_v4(Ipv4Addr::new(10, 0, 0, 4)));
    }

    #[test]
    fn metadata_floor_blocks_mapped_and_v6_link_local() {
        let p = EgressPolicy::unrestricted(); // MetadataAndLoopback default
                                              // mapped metadata + v6 link-local are denied...
        assert!(!p.allows_v6("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!p.allows_v6("fe80::1".parse().unwrap()));
        // ...but v6 ULA (the LAN equivalent) and global unicast are reachable.
        assert!(p.allows_v6("fc00::1".parse().unwrap()));
        assert!(p.allows_v6("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn cidr_membership_v6() {
        let policy =
            EgressPolicy::new(Some(&["2606:4700::/32".into(), "2001:db8::1".into()]), None);
        assert!(policy.allows_v6("2606:4700::1111".parse().unwrap()));
        assert!(policy.allows_v6("2606:4700:ffff::1".parse().unwrap()));
        assert!(policy.allows_v6("2001:db8::1".parse().unwrap()));
        assert!(!policy.allows_v6("2001:db8::2".parse().unwrap()));
        assert!(!policy.allows_v6("2607::1".parse().unwrap()));
        // A v6 CIDR never matches a v4 address and vice versa.
        assert!(!policy.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    /// Whether `policy` refuses a connection to `ip` on `port` whose first
    /// bytes classified as `opening`.
    ///
    /// `true` means the flow would be ended, whether by a watchlist `block`
    /// entry or by SNI enforcement, and `false` means it would be relayed.
    /// The address is never actually connected to.
    fn opening_refused(
        policy: &EgressPolicy,
        ip: IpAddr,
        port: u16,
        opening: crate::opening::Opening,
    ) -> bool {
        policy.observe_opening(std::net::SocketAddr::new(ip, port), &opening)
    }

    #[test]
    fn sni_enforcement_refuses_a_connection_that_names_another_site() {
        use crate::opening::Opening::{HttpHost, Other, ServerName, Stratum, UnreadableHello};
        // `--allow-host` stores each address it resolves a host to as an
        // allow-cidr entry. 198.51.100.1 is part of the TEST-NET-2 documentation
        // range (RFC 5737), which is reserved for examples. Here it stands for
        // such an address on a shared CDN edge.
        let resolved = ["198.51.100.1/32".to_string()];
        let hosts = vec!["registry.npmjs.org".to_string()];
        let policy = EgressPolicy::new(Some(&resolved), Some(&hosts)).with_sni_enforcement(true);
        let refused = |opening| opening_refused(&policy, v4(198, 51, 100, 1), 443, opening);
        // The allowed name, a subdomain and its HTTP `Host` get through.
        assert!(!refused(ServerName("registry.npmjs.org".into())));
        assert!(!refused(ServerName("cdn.registry.npmjs.org".into())));
        assert!(!refused(HttpHost("registry.npmjs.org".into())));
        // The issue's case: another customer's name at the allowed address.
        assert!(refused(ServerName("example.com".into())));
        assert!(refused(HttpHost("example.com".into())));
        // Fail closed: nothing names an allowed host. A hello that cannot be
        // read may still name a site to a lenient server, so it is refused too.
        assert!(refused(Other));
        assert!(refused(Stratum("mining.subscribe")));
        assert!(refused(UnreadableHello));
    }

    #[test]
    fn sni_enforcement_refuses_udp_to_the_allow_list_unless_a_rule_admits_it() {
        // 198.51.100.1 is part of the TEST-NET-2 documentation range (RFC 5737),
        // which is reserved for examples. Here it stands for an address on a
        // shared CDN edge that `--allow-host` stored when it resolved a name.
        // 192.0.2.1 is part of the TEST-NET-1 range (RFC 5737), also reserved
        // for examples, and a `--allow-udp` rule names it.
        let resolved = ["198.51.100.1/32".to_string(), "192.0.2.1/32".to_string()];
        let hosts = vec!["registry.npmjs.org".to_string()];
        let policy = EgressPolicy::new(Some(&resolved), Some(&hosts))
            .with_rules(&[udp_allow("192.0.2.1", Some((123, 123)))])
            .unwrap();
        let relayed = |policy: &EgressPolicy, destination: &str| {
            crate::udp_relay::should_relay_udp(&[], destination.parse().unwrap(), policy)
        };
        // Without enforcement the allow list admits the UDP flow (HTTP/3).
        assert!(relayed(&policy, "198.51.100.1:443"));
        let enforcing = policy.with_sni_enforcement(true);
        assert!(!relayed(&enforcing, "198.51.100.1:443"));
        // A rule that names the destination and port opens it on purpose.
        assert!(relayed(&enforcing, "192.0.2.1:123"));
        assert!(!relayed(&enforcing, "192.0.2.1:443"));
    }

    #[test]
    fn sni_enforcement_is_off_unless_asked_for_and_needs_an_allow_host_list() {
        use crate::opening::Opening::{Other, ServerName};
        // 198.51.100.0/24 is the TEST-NET-2 documentation range (RFC 5737),
        // which is reserved for examples.
        let ip = v4(198, 51, 100, 1);
        let hosts = vec!["registry.npmjs.org".to_string()];
        let off = EgressPolicy::new(Some(&[]), Some(&hosts));
        assert!(!off.enforces_sni());
        assert!(!opening_refused(
            &off,
            ip,
            443,
            ServerName("example.com".into())
        ));
        // Without an allow-host list there is no name to enforce.
        let cidr_only = EgressPolicy::new(Some(&["198.51.100.0/24".to_string()]), None)
            .with_sni_enforcement(true);
        assert!(!cidr_only.enforces_sni());
        assert!(!opening_refused(&cidr_only, ip, 443, Other));
        let unrestricted = EgressPolicy::unrestricted().with_sni_enforcement(true);
        assert!(!unrestricted.enforces_sni());
    }

    #[test]
    fn only_an_egress_rule_admits_a_flow_without_a_name() {
        let rule = |transport, cidr: &str, action| EgressRule {
            transport: Some(transport),
            cidr: Some(cidr.into()),
            ports: None,
            action,
        };
        let hosts = vec!["registry.test".to_string()];
        let policy = EgressPolicy::new(Some(&["198.51.100.0/24".to_string()]), Some(&hosts))
            .with_rules(&[
                rule(FlowTransport::Tcp, "203.0.113.0/25", RuleAction::Allow),
                rule(FlowTransport::Tcp, "203.0.113.128/26", RuleAction::Deny),
                rule(FlowTransport::Udp, "192.0.2.0/25", RuleAction::Allow),
            ])
            .unwrap();
        let admitted = |ip: IpAddr| policy.admitted_by_rule(FlowTransport::Tcp, ip, Some(443));
        // 198.51.100.0/24 is part of the TEST-NET-2 documentation range
        // (RFC 5737), which is reserved for examples. It is a static allow-cidr
        // entry, which is not an exemption: `--allow-host` stores resolved
        // addresses that way.
        assert!(!admitted(v4(198, 51, 100, 9)));
        // 203.0.113.0/24 is part of the TEST-NET-3 documentation range
        // (RFC 5737), which is reserved for examples. Its lower half is a TCP
        // allow rule, the way `--allow-private` re-opens a range, and the next
        // quarter is a deny rule, which admits nothing.
        assert!(admitted(v4(203, 0, 113, 9)));
        assert!(!admitted(v4(203, 0, 113, 200)));
        // 192.0.2.0/25 is part of the TEST-NET-1 documentation range
        // (RFC 5737), which is reserved for examples. Only UDP is allowed there,
        // and this is TCP. Nothing names 192.0.2.200, so only a learned DNS
        // answer could admit it.
        assert!(!admitted(v4(192, 0, 2, 9)));
        policy.learn_ip_records(&[(v4(192, 0, 2, 200), 300)]);
        assert!(!admitted(v4(192, 0, 2, 200)));
    }

    #[test]
    fn sni_enforcement_follows_a_replaced_allow_list_and_survives_cloning() {
        use crate::opening::Opening::ServerName;
        let hosts = vec!["a.test".to_string()];
        let policy = EgressPolicy::new(Some(&[]), Some(&hosts)).with_sni_enforcement(true);
        let copy = policy.clone();
        // 192.0.2.1 is part of the TEST-NET-1 documentation range (RFC 5737),
        // which is reserved for examples.
        let refused =
            |name: &str| opening_refused(&copy, v4(192, 0, 2, 1), 443, ServerName(name.into()));
        assert!(!refused("a.test"));
        policy
            .replace_allow_list(&render_live_policy(&[], &["b.test".to_string()]))
            .unwrap();
        assert!(refused("a.test"));
        assert!(!refused("b.test"));
    }

    #[test]
    fn allow_host_gates_dns_and_learns_ips() {
        let policy = EgressPolicy::new(None, Some(&["example.com".into()]));
        assert!(policy.dns_filter_active());
        assert!(policy.hostname_allowed("example.com"));
        assert!(policy.hostname_allowed("www.example.com"));
        assert!(!policy.hostname_allowed("evil.test"));

        let v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let v6: IpAddr = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
            .parse::<Ipv6Addr>()
            .unwrap()
            .into();
        assert!(!policy.allows(v4));
        assert!(!policy.allows(v6));
        policy.learn_ip_records(&[(v4, 300), (v6, 600)]);
        assert!(policy.allows(v4));
        assert!(policy.allows(v6));
    }

    #[test]
    fn learned_ip_respects_min_ttl() {
        // A tiny TTL is clamped up to MIN_LEARNED_TTL, so the entry is live now.
        let policy = EgressPolicy::new(None, Some(&["example.com".into()]));
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        policy.learn_ip_records(&[(ip, 1)]);
        assert!(policy.allows(ip));
    }

    #[test]
    fn unparseable_cidr_is_skipped_not_panicked() {
        let policy = EgressPolicy::new(Some(&["nonsense".into(), "1.1.1.1".into()]), None);
        assert!(policy.allows_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!policy.allows_v4(Ipv4Addr::new(2, 2, 2, 2)));
    }

    #[test]
    fn v6_prefix_bounds_checked() {
        assert!(Cidr::parse("2001:db8::/129").is_none());
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(Cidr::parse("::/0").is_some());
        assert!(Cidr::parse("0.0.0.0/0").is_some());
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn floor_off_blocks_nothing() {
        // Trusted override: even metadata/loopback/private pass.
        for ip in [
            v4(8, 8, 8, 8),
            v4(169, 254, 169, 254),
            v4(192, 168, 1, 5),
            v4(127, 0, 0, 1),
        ] {
            assert!(
                !is_floored(ip, FloorMode::Off),
                "{ip} should not be floored when Off"
            );
        }
    }

    #[test]
    fn floor_default_blocks_link_local_and_loopback() {
        // Local default: the cloud-metadata link-local range AND host loopback /
        // unspecified are denied; the host's LAN and the public internet stay
        // reachable.
        for ip in [
            v4(169, 254, 169, 254),
            v4(169, 254, 0, 1),
            v4(127, 0, 0, 1), // loopback
            v4(127, 1, 2, 3),
            v4(0, 0, 0, 0), // unspecified
        ] {
            assert!(
                is_floored(ip, FloorMode::MetadataAndLoopback),
                "{ip} should be floored locally"
            );
        }
        for ip in [
            v4(8, 8, 8, 8),
            v4(192, 168, 1, 5),
            v4(10, 0, 0, 7),
            v4(172, 16, 5, 5),
        ] {
            assert!(
                !is_floored(ip, FloorMode::MetadataAndLoopback),
                "{ip} should be reachable locally"
            );
        }
        // IPv4-mapped metadata and loopback must not slip past via the v6 form.
        assert!(is_floored(
            "::ffff:169.254.169.254".parse().unwrap(),
            FloorMode::MetadataAndLoopback
        ));
        assert!(is_floored(
            "::1".parse().unwrap(),
            FloorMode::MetadataAndLoopback
        ));
        assert!(is_floored(
            "::ffff:127.0.0.1".parse().unwrap(),
            FloorMode::MetadataAndLoopback
        ));
    }

    #[test]
    fn floor_metadata_only_allows_loopback() {
        // The `--allow-host-loopback` mode floors cloud-metadata but lets a guest
        // reach the host's own 127.0.0.1 on purpose.
        assert!(is_floored(v4(169, 254, 169, 254), FloorMode::MetadataOnly));
        assert!(!is_floored(v4(127, 0, 0, 1), FloorMode::MetadataOnly));
        assert!(!is_floored(v4(0, 0, 0, 0), FloorMode::MetadataOnly));
    }

    #[test]
    fn floor_strict_blocks_internal_and_metadata() {
        // Fleet/multi-tenant: the full floor.
        for ip in [
            v4(169, 254, 169, 254), // metadata
            v4(192, 168, 1, 5),     // RFC1918
            v4(10, 0, 0, 7),
            v4(172, 16, 5, 5),
            v4(127, 0, 0, 1),  // loopback
            v4(100, 64, 0, 1), // CGNAT gateway range
        ] {
            assert!(
                is_floored(ip, FloorMode::Strict),
                "{ip} should be floored under Strict"
            );
        }
        // Public + just-outside-CGNAT stay reachable.
        assert!(!is_floored(v4(8, 8, 8, 8), FloorMode::Strict));
        assert!(!is_floored(v4(100, 128, 0, 1), FloorMode::Strict));
        // IPv6 internal ranges + mapped private.
        assert!(is_floored("fe80::1".parse().unwrap(), FloorMode::Strict));
        assert!(is_floored("fc00::1".parse().unwrap(), FloorMode::Strict));
        assert!(is_floored(
            "::ffff:10.0.0.1".parse().unwrap(),
            FloorMode::Strict
        ));
        assert!(!is_floored(
            "2606:4700::1111".parse().unwrap(),
            FloorMode::Strict
        ));
    }
}

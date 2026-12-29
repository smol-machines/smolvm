//! Minimal DNS wire parsing + allow-host filtering for the virtio-net gateway.
//!
//! This mirrors libkrun's TSI DNS filter (`vsock/dns_filter.rs`) so `--allow-host`
//! behaves identically on both backends: a query is forwarded upstream only when
//! its name matches the allow-host list (exact match or a subdomain), the answer's
//! A and AAAA records are learned as temporarily-allowed egress IPs, and a
//! disallowed name gets an NXDOMAIN. Hostname matching and TTL clamping match the
//! libkrun rules exactly.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const DNS_HEADER_LEN: usize = 12;
const DNS_ID_LEN: usize = 2;
const DNS_U16_LEN: usize = 2;
const DNS_U32_LEN: usize = 4;
const DNS_FLAGS_OFFSET: usize = 2;
const DNS_QDCOUNT_OFFSET: usize = 4;
const DNS_ANCOUNT_OFFSET: usize = 6;
const DNS_NSCOUNT_OFFSET: usize = 8;
const DNS_OPCODE_MASK: u16 = 0x7800;
const DNS_QUESTION_FIXED_LEN: usize = 4;
const DNS_RR_FIXED_LEN: usize = 10;
const DNS_RR_TYPE_OFFSET: usize = 0;
const DNS_RR_CLASS_OFFSET: usize = 2;
const DNS_RR_TTL_OFFSET: usize = 4;
const DNS_RR_RDLEN_OFFSET: usize = 8;
const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_IXFR: u16 = 251;
const DNS_TYPE_AXFR: u16 = 252;
const DNS_A_RDATA_LEN: usize = 4;
const DNS_AAAA_RDATA_LEN: usize = 16;
pub const DNS_RCODE_SERVFAIL: u16 = 2;
pub const DNS_RCODE_NXDOMAIN: u16 = 3;
const DNS_RCODE_MASK: u16 = 0x000f;
const DNS_ONE_QUESTION: u16 = 1;
const DNS_FLAG_RESPONSE: u16 = 0x8000;
const DNS_FLAG_RECURSION_DESIRED: u16 = 0x0100;
const DNS_FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
const DNS_POINTER_TAG: u8 = 0xc0;
const DNS_POINTER_MASK: u8 = 0xc0;
const DNS_POINTER_OFFSET_MASK: u8 = 0x3f;
const DNS_MAX_COMPRESSION_JUMPS: usize = 16;
/// Longest CNAME chain followed from the question name; resolvers give up at
/// about this length themselves.
const DNS_MAX_CNAME_CHAIN: usize = 16;
const DNS_MAX_LABEL_LEN: usize = 63;

/// The gateway's own name: the guest's stand-in for "the host" (a guest flow
/// to the gateway address is relayed to host loopback), answered
/// authoritatively by the gateway so guests need not hardcode its address.
/// Mirrors Docker's `host.docker.internal`.
pub const GATEWAY_HOSTNAME: &str = "host.smolvm.internal";

/// Every name the gateway answers with its own address: its own name, and
/// the names containers conventionally use for the host
/// (`host.docker.internal`) and its gateway (`gateway.docker.internal`), so
/// software that expects them reaches the host unchanged.
pub const GATEWAY_HOSTNAMES: [&str; 3] = [
    GATEWAY_HOSTNAME,
    "host.docker.internal",
    "gateway.docker.internal",
];

/// Whether `name` (already normalized: lowercase, no trailing dot) is one of
/// [`GATEWAY_HOSTNAMES`].
pub fn is_gateway_hostname(name: &str) -> bool {
    GATEWAY_HOSTNAMES.contains(&name)
}

/// TTL for the gateway's self-answer. Short so a stack restart with a
/// different gateway address is picked up quickly.
const GATEWAY_TTL_SECS: u32 = 60;

/// Lowercase + strip a trailing dot. `None` for an empty name.
pub fn normalize_hostname(hostname: &str) -> Option<String> {
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    if hostname.is_empty() {
        None
    } else {
        Some(hostname)
    }
}

/// Match legacy exact-or-subdomain entries and opt-in `=` / `*.` entries.
pub fn hostname_allowed(hostname: &str, allowed_hosts: &[String]) -> bool {
    let Some(hostname) = normalize_hostname(hostname) else {
        return false;
    };
    allowed_hosts
        .iter()
        .any(|allowed| smolvm_protocol::host_pattern::matches(&hostname, allowed))
}

/// The question name in a DNS query (first question only). `None` on malformed input.
pub fn question_name(packet: &[u8]) -> Option<String> {
    if packet.len() < DNS_HEADER_LEN || read_u16(packet, DNS_QDCOUNT_OFFSET)? != DNS_ONE_QUESTION {
        return None;
    }
    let (name, _) = read_name(packet, DNS_HEADER_LEN)?;
    Some(name)
}

/// Whether the name [`question_name`] reads is reached through a compression
/// pointer. A question is the first name in a message and has none before it
/// to point at, so a pointer there leads into bytes that are not a name at all
/// (EDNS option data, say): bytes a forwarder may rewrite and a resolver may
/// read differently. No resolver library sends such a query.
pub fn question_is_compressed(packet: &[u8]) -> bool {
    if read_u16(packet, DNS_QDCOUNT_OFFSET) != Some(DNS_ONE_QUESTION) {
        return false;
    }
    let mut pos = DNS_HEADER_LEN;
    while let Some(&len) = packet.get(pos) {
        if len & DNS_POINTER_MASK == DNS_POINTER_TAG {
            return true;
        }
        if len == 0 || len & DNS_POINTER_MASK != 0 {
            return false;
        }
        pos += 1 + len as usize;
    }
    false
}

/// Extract `(IpAddr, ttl)` pairs from the A and AAAA records in a DNS response
/// that answer its question: those owned by the name asked, or by a name its
/// CNAME chain leads to. A record for any other owner sharing the answer
/// section (a zone transfer lists the whole zone there) is not an address of
/// the name asked.
pub fn answer_ip_records(packet: &[u8]) -> Vec<(IpAddr, u32)> {
    parse_answer_ip_records(packet).unwrap_or_default()
}

/// Whether `packet` is a plain standard query: not a response, opcode QUERY,
/// one question and no answer or authority records, and not a request for a
/// zone transfer, whose reply lists every other name of the zone. Only such a
/// message is forwarded for a name the allow list learns addresses from.
pub fn is_plain_query(packet: &[u8]) -> bool {
    let read = |offset| read_u16(packet, offset);
    packet.len() >= DNS_HEADER_LEN
        && read(DNS_FLAGS_OFFSET)
            .is_some_and(|flags| flags & (DNS_FLAG_RESPONSE | DNS_OPCODE_MASK) == 0)
        && read(DNS_QDCOUNT_OFFSET) == Some(DNS_ONE_QUESTION)
        && read(DNS_ANCOUNT_OFFSET) == Some(0)
        && read(DNS_NSCOUNT_OFFSET) == Some(0)
        && !is_zone_transfer(packet)
}

/// Whether the question asks for a zone transfer (AXFR or IXFR).
fn is_zone_transfer(packet: &[u8]) -> bool {
    question_section_end(packet)
        .and_then(|end| read_u16(packet, end - DNS_QUESTION_FIXED_LEN))
        .is_some_and(|qtype| qtype == DNS_TYPE_AXFR || qtype == DNS_TYPE_IXFR)
}

fn parse_answer_ip_records(packet: &[u8]) -> Option<Vec<(IpAddr, u32)>> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    // Only a successful answer teaches addresses. An error reply (a resolver
    // echoing a malformed query back as FORMERR, say) can carry whatever
    // records the guest put in its own query.
    let flags = read_u16(packet, DNS_FLAGS_OFFSET)?;
    if flags & DNS_FLAG_RESPONSE == 0 || flags & DNS_RCODE_MASK != 0 {
        return None;
    }
    let ancount = read_u16(packet, DNS_ANCOUNT_OFFSET)? as usize;
    // The one question names whose addresses these are. A record's place in
    // the answer section does not: a zone transfer lists every owner there.
    let question = question_name(packet)?;
    let mut offset = question_section_end(packet)?;

    let mut ips = Vec::new();
    let mut aliases = Vec::new();
    for _ in 0..ancount {
        let (owner, after_name) = read_name(packet, offset)?;
        if after_name + DNS_RR_FIXED_LEN > packet.len() {
            return None;
        }
        offset = after_name;

        let rr_type = read_u16(packet, offset + DNS_RR_TYPE_OFFSET)?;
        let class = read_u16(packet, offset + DNS_RR_CLASS_OFFSET)?;
        let ttl = read_u32(packet, offset + DNS_RR_TTL_OFFSET)?;
        let rdlen = read_u16(packet, offset + DNS_RR_RDLEN_OFFSET)? as usize;
        offset += DNS_RR_FIXED_LEN;

        if offset + rdlen > packet.len() {
            return None;
        }
        if class == DNS_CLASS_IN && rr_type == DNS_TYPE_A && rdlen == DNS_A_RDATA_LEN {
            ips.push((
                owner,
                IpAddr::V4(Ipv4Addr::new(
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                )),
                ttl,
            ));
        } else if class == DNS_CLASS_IN && rr_type == DNS_TYPE_AAAA && rdlen == DNS_AAAA_RDATA_LEN {
            let octets: [u8; DNS_AAAA_RDATA_LEN] = packet[offset..offset + DNS_AAAA_RDATA_LEN]
                .try_into()
                .ok()?;
            ips.push((owner, IpAddr::V6(Ipv6Addr::from(octets)), ttl));
        } else if class == DNS_CLASS_IN && rr_type == DNS_TYPE_CNAME {
            // A target that runs past its record is no alias.
            if let Some((target, end)) = read_name(packet, offset) {
                if end <= offset + rdlen {
                    aliases.push((owner, target));
                }
            }
        }
        offset += rdlen;
    }

    // Follow the question's CNAME chain, in whatever order its links came.
    let mut answering = vec![question];
    for _ in 0..DNS_MAX_CNAME_CHAIN {
        let last = &answering[answering.len() - 1];
        let Some((_, target)) = aliases.iter().find(|(owner, _)| owner == last) else {
            break;
        };
        answering.push(target.clone());
    }
    Some(
        ips.into_iter()
            .filter(|(owner, _, _)| answering.contains(owner))
            .map(|(_, ip, ttl)| (ip, ttl))
            .collect(),
    )
}

/// A NOERROR answer for the gateway's own name ([`GATEWAY_HOSTNAME`]): an A
/// query gets the gateway address, any other qtype an empty answer section
/// (AAAA in particular — v6-first resolvers then settle on the A record).
pub fn gateway_response(query: &[u8], gateway: Ipv4Addr) -> Vec<u8> {
    let mut response = error_response(query, 0);
    let Some(end) = question_section_end(query) else {
        return response;
    };
    if read_u16(query, end - DNS_QUESTION_FIXED_LEN) != Some(DNS_TYPE_A) {
        return response;
    }
    response[DNS_ANCOUNT_OFFSET..DNS_ANCOUNT_OFFSET + DNS_U16_LEN]
        .copy_from_slice(&1u16.to_be_bytes());
    // One answer record: a compression pointer to the question name, then
    // A/IN, TTL, and the 4-byte address.
    response.extend_from_slice(&[DNS_POINTER_TAG, DNS_HEADER_LEN as u8]);
    response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    response.extend_from_slice(&GATEWAY_TTL_SECS.to_be_bytes());
    response.extend_from_slice(&(DNS_A_RDATA_LEN as u16).to_be_bytes());
    response.extend_from_slice(&gateway.octets());
    response
}

/// A NOERROR answer with `ips` for an A query, and an empty one for any
/// other type (AAAA: resolvers then use the A records).
pub fn addresses_response(query: &[u8], ips: &[std::net::IpAddr], ttl: u32) -> Vec<u8> {
    let mut response = error_response(query, 0);
    let Some(end) = question_section_end(query) else {
        return response;
    };
    // An A question gets the IPv4 addresses, an AAAA question the IPv6 ones;
    // anything else, or a name without that family, an empty answer.
    let qtype = read_u16(query, end - DNS_QUESTION_FIXED_LEN);
    let rdata: Vec<Vec<u8>> = ips
        .iter()
        .filter_map(|ip| match (qtype, ip) {
            (Some(DNS_TYPE_A), std::net::IpAddr::V4(v4)) => Some(v4.octets().to_vec()),
            (Some(DNS_TYPE_AAAA), std::net::IpAddr::V6(v6)) => Some(v6.octets().to_vec()),
            _ => None,
        })
        .take(32)
        .collect();
    let Some(qtype) = qtype else {
        return response;
    };
    let count = rdata.len() as u16;
    response[DNS_ANCOUNT_OFFSET..DNS_ANCOUNT_OFFSET + DNS_U16_LEN]
        .copy_from_slice(&count.to_be_bytes());
    for data in rdata {
        response.extend_from_slice(&[DNS_POINTER_TAG, DNS_HEADER_LEN as u8]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&(data.len() as u16).to_be_bytes());
        response.extend_from_slice(&data);
    }
    response
}

/// Build a DNS response carrying just an error `rcode` (e.g. NXDOMAIN), echoing
/// the query id and question. Mirrors libkrun's `build_error_response`.
pub fn error_response(query: &[u8], rcode: u16) -> Vec<u8> {
    let id: &[u8] = if query.len() >= DNS_ID_LEN {
        &query[..DNS_ID_LEN]
    } else {
        &[0, 0]
    };
    let req_flags = if query.len() >= DNS_FLAGS_OFFSET + DNS_U16_LEN {
        read_u16(query, DNS_FLAGS_OFFSET).unwrap_or(0)
    } else {
        0
    };
    let flags = DNS_FLAG_RESPONSE
        | (req_flags & DNS_FLAG_RECURSION_DESIRED)
        | DNS_FLAG_RECURSION_AVAILABLE
        | (rcode & DNS_RCODE_MASK);

    // Echo the question section (qdcount stays as in the query) when parseable.
    let question_end = question_section_end(query);
    let qdcount = if question_end.is_some() { 1u16 } else { 0 };

    let mut response = Vec::with_capacity(question_end.unwrap_or(DNS_HEADER_LEN));
    response.extend_from_slice(id);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&qdcount.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes()); // ancount
    response.extend_from_slice(&0u16.to_be_bytes()); // nscount
    response.extend_from_slice(&0u16.to_be_bytes()); // arcount
    if let Some(end) = question_end {
        response.extend_from_slice(&query[DNS_HEADER_LEN..end]);
    }
    response
}

fn question_section_end(packet: &[u8]) -> Option<usize> {
    if packet.len() < DNS_HEADER_LEN || read_u16(packet, DNS_QDCOUNT_OFFSET)? != DNS_ONE_QUESTION {
        return None;
    }
    let (_, after_name) = read_name(packet, DNS_HEADER_LEN)?;
    let end = after_name + DNS_QUESTION_FIXED_LEN;
    if end > packet.len() {
        return None;
    }
    Some(end)
}

/// Parse a DNS name (with compression pointers), returning `(name, next_offset)`.
/// `next_offset` is the byte after the name in the *original* (non-jumped) stream.
fn read_name(packet: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut next_offset = offset;
    let mut jumped = false;
    let mut jumps = 0;

    loop {
        let len = *packet.get(pos)?;
        if len & DNS_POINTER_MASK == DNS_POINTER_TAG {
            let lo = *packet.get(pos + 1)?;
            let pointer = (((len & DNS_POINTER_OFFSET_MASK) as usize) << 8) | lo as usize;
            if pointer >= packet.len() {
                return None;
            }
            if !jumped {
                next_offset = pos + DNS_U16_LEN;
            }
            pos = pointer;
            jumped = true;
            jumps += 1;
            if jumps > DNS_MAX_COMPRESSION_JUMPS {
                return None;
            }
            continue;
        }
        if len & DNS_POINTER_MASK != 0 {
            return None;
        }

        pos += 1;
        if len == 0 {
            if !jumped {
                next_offset = pos;
            }
            break;
        }

        let len = len as usize;
        if len > DNS_MAX_LABEL_LEN || pos + len > packet.len() {
            return None;
        }
        // A label is arbitrary bytes, and a resolver forwards them as they
        // are. One that is not UTF-8 is read with U+FFFD in place of the bad
        // bytes, so policy still sees the domains the name is under.
        let label = String::from_utf8_lossy(&packet[pos..pos + len]);
        labels.push(escape_label(&label).to_ascii_lowercase());
        pos += len;
        if !jumped {
            next_offset = pos;
        }
    }

    Some((labels.join("."), next_offset))
}

/// One wire label as it is written in a dotted name. A label may hold any
/// byte, so a `.` inside one is not a separator: it, and the `\` that escapes
/// it, are written `\DDD` (RFC 1035 §5.1). The decimal form, not `\.`, keeps
/// the dot out of the string the allow-host entries are matched against, so a
/// joined name spells exactly one sequence of labels: the one the upstream
/// resolver answers for.
pub fn escape_label(label: &str) -> String {
    label.replace('\\', "\\092").replace('.', "\\046")
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset + DNS_U16_LEN)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset + DNS_U32_LEN)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `name` with one question (A/IN).
    fn query_for(name: &str) -> Vec<u8> {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        q.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        q
    }

    /// `name`'s query carrying one forged A record in its answer section.
    fn query_with_forged_answer(name: &str) -> Vec<u8> {
        let mut q = query_for(name);
        q[7] = 0x01; // ancount = 1
        q.extend_from_slice(&[0xc0, 0x0c]);
        q.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        q.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        q.extend_from_slice(&3600u32.to_be_bytes());
        q.extend_from_slice(&(DNS_A_RDATA_LEN as u16).to_be_bytes());
        q.extend_from_slice(&[203, 0, 113, 9]);
        q
    }

    // Only a plain query is forwarded for a learned name, and only a
    // successful answer teaches addresses: a resolver that echoes a malformed
    // query back as an error must not hand the guest's own records to the
    // allow list.
    #[test]
    fn addresses_come_only_from_a_successful_answer_to_a_plain_query() {
        assert!(is_plain_query(&query_for("api.example.com")));
        let forged = query_with_forged_answer("api.example.com");
        assert!(!is_plain_query(&forged));
        let mut response = query_for("api.example.com");
        response[2] |= 0x80;
        assert!(!is_plain_query(&response), "a response is not a query");
        let mut notify = query_for("api.example.com");
        notify[2] |= 4 << 3; // opcode NOTIFY
        assert!(!is_plain_query(&notify));
        for qtype in [DNS_TYPE_AXFR, DNS_TYPE_IXFR] {
            let mut transfer = query_for("api.example.com");
            let qtype_offset = transfer.len() - DNS_QUESTION_FIXED_LEN;
            transfer[qtype_offset..qtype_offset + DNS_U16_LEN]
                .copy_from_slice(&qtype.to_be_bytes());
            assert!(!is_plain_query(&transfer), "a transfer lists other names");
        }

        let mut echoed = forged.clone();
        echoed[2] |= 0x80; // QR
        echoed[3] |= 0x01; // FORMERR
        assert!(answer_ip_records(&echoed).is_empty());
        let mut answered = forged;
        answered[2] |= 0x80;
        assert_eq!(answer_ip_records(&answered).len(), 1);
    }

    #[test]
    fn parses_question_name() {
        assert_eq!(
            question_name(&query_for("www.example.com")).as_deref(),
            Some("www.example.com")
        );
    }

    // `[db.prod][example][com]` is a child of example.com: a resolver answers
    // it from example.com's zone (its wildcard, say), so it must not pass for
    // db.prod.example.com or for a subdomain of prod.example.com.
    #[test]
    fn a_dot_inside_a_label_is_not_a_separator() {
        let mut query = query_for("db_prod.example.com");
        query[DNS_HEADER_LEN + 3] = b'.';
        let name = question_name(&query).unwrap();
        assert_eq!(name, "db\\046prod.example.com");
        for entry in [
            "db.prod.example.com",
            "=db.prod.example.com",
            "prod.example.com",
            "*.prod.example.com",
        ] {
            assert!(!hostname_allowed(&name, &[entry.to_string()]), "{entry}");
        }
        assert!(hostname_allowed(&name, &["example.com".to_string()]));

        // Nor is a label's last byte the root's trailing dot.
        let mut query = query_for("db.prod.example.com_");
        let last = query.len() - DNS_QUESTION_FIXED_LEN - 2;
        query[last] = b'.';
        let name = question_name(&query).unwrap();
        assert_eq!(name, "db.prod.example.com\\046");
        assert!(!hostname_allowed(&name, &["example.com".to_string()]));

        // A label that already spells an escape stays distinct from the dot
        // that escape stands for.
        assert_eq!(escape_label("a\\046b"), "a\\092046b");
        assert_eq!(escape_label("a.b"), "a\\046b");
    }

    // Label bytes are the guest's to choose. A name that could not be read
    // would be one no policy can match, and a resolver still resolves it.
    #[test]
    fn a_label_that_is_not_utf8_keeps_its_parent_domains() {
        let mut query = query_for("x.watched.example");
        query[DNS_HEADER_LEN + 1] = 0xff;
        assert_eq!(
            question_name(&query).as_deref(),
            Some("\u{fffd}.watched.example")
        );
        assert!(hostname_allowed(
            &question_name(&query).unwrap(),
            &["watched.example".to_string()]
        ));
        assert!(!hostname_allowed(
            &question_name(&query).unwrap(),
            &["=x.watched.example".to_string()]
        ));
    }

    // A question name reached through a pointer is told apart from one
    // written out, wherever in the name the pointer is.
    #[test]
    fn tells_a_compressed_question_name() {
        let plain = query_for("www.example.com");
        assert!(!question_is_compressed(&plain));
        assert!(!question_is_compressed(&plain[..20]), "cut short");
        assert!(!question_is_compressed(&[0, 1, 2]));

        // The whole name, then only its tail, read from behind the question.
        let mut whole = plain[..12].to_vec();
        whole.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1]);
        whole.extend_from_slice(&plain[12..29]);
        assert_eq!(question_name(&whole).as_deref(), Some("www.example.com"));
        assert!(question_is_compressed(&whole));
        let mut tail = plain.clone();
        tail.splice(16..29, [0xc0, 22]);
        tail.extend_from_slice(&plain[16..29]);
        assert_eq!(question_name(&tail).as_deref(), Some("www.example.com"));
        assert!(question_is_compressed(&tail));
    }

    #[test]
    fn hostname_matching_allows_exact_and_subdomain_only() {
        let allow = vec!["example.com".to_string()];
        assert!(hostname_allowed("example.com", &allow));
        assert!(hostname_allowed("www.example.com", &allow));
        assert!(hostname_allowed("a.b.example.com", &allow));
        assert!(!hostname_allowed("notexample.com", &allow));
        assert!(!hostname_allowed("example.com.evil.com", &allow));
        let exact = vec!["=example.com".to_string()];
        assert!(hostname_allowed("example.com", &exact));
        assert!(!hostname_allowed("www.example.com", &exact));
        let wildcard = vec!["*.example.com".to_string()];
        assert!(!hostname_allowed("example.com", &wildcard));
        assert!(hostname_allowed("www.example.com", &wildcard));
    }

    #[test]
    fn empty_allow_list_blocks_all() {
        assert!(!hostname_allowed("example.com", &[]));
    }

    #[test]
    fn gateway_response_answers_a_with_the_gateway_address() {
        let gw = Ipv4Addr::new(100, 96, 0, 1);
        let response = gateway_response(&query_for(GATEWAY_HOSTNAME), gw);
        assert_eq!(response[..2], [0x12, 0x34]); // id echoed
        assert_eq!(
            read_u16(&response, DNS_FLAGS_OFFSET).unwrap() & DNS_RCODE_MASK,
            0
        );
        let records = answer_ip_records(&response);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, IpAddr::V4(gw));
        assert_eq!(records[0].1, GATEWAY_TTL_SECS);
    }

    #[test]
    fn gateway_response_gives_aaaa_an_empty_noerror() {
        let mut query = query_for(GATEWAY_HOSTNAME);
        let qtype_offset = query.len() - DNS_QUESTION_FIXED_LEN;
        query[qtype_offset..qtype_offset + DNS_U16_LEN]
            .copy_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        let response = gateway_response(&query, Ipv4Addr::new(100, 96, 0, 1));
        assert_eq!(
            read_u16(&response, DNS_FLAGS_OFFSET).unwrap() & DNS_RCODE_MASK,
            0
        );
        assert_eq!(read_u16(&response, DNS_ANCOUNT_OFFSET).unwrap(), 0);
        assert!(answer_ip_records(&response).is_empty());
    }

    #[test]
    fn extracts_a_records_with_ttl() {
        // Response: echo the question, then one A record 93.184.216.34 ttl 300.
        let mut r = query_for("example.com");
        r[2] = 0x81; // QR=1, RD=1
        r[3] = 0x80; // RA=1
        r[6] = 0x00;
        r[7] = 0x01; // ancount = 1
                     // Answer: name pointer to question (0xc00c), type A, class IN, ttl, rdlen, rdata
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        r.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        r.extend_from_slice(&300u32.to_be_bytes());
        r.extend_from_slice(&(DNS_A_RDATA_LEN as u16).to_be_bytes());
        r.extend_from_slice(&[93, 184, 216, 34]);

        let records = answer_ip_records(&r);
        assert_eq!(
            records,
            vec![(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 300)]
        );
    }

    #[test]
    fn extracts_aaaa_records_with_ttl() {
        // Response with one AAAA record 2606:2800:21f:cb07:6820:80da:af6b:8b2c ttl 600.
        let v6: Ipv6Addr = "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap();
        let mut r = query_for("example.com");
        r[2] = 0x81;
        r[3] = 0x80;
        r[6] = 0x00;
        r[7] = 0x01; // ancount = 1
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        r.extend_from_slice(&600u32.to_be_bytes());
        r.extend_from_slice(&(DNS_AAAA_RDATA_LEN as u16).to_be_bytes());
        r.extend_from_slice(&v6.octets());

        let records = answer_ip_records(&r);
        assert_eq!(records, vec![(IpAddr::V6(v6), 600)]);
    }

    #[test]
    fn extracts_mixed_a_and_aaaa_records() {
        let v6: Ipv6Addr = "2606:4700::6810:84e5".parse().unwrap();
        let mut r = query_for("example.com");
        r[2] = 0x81;
        r[3] = 0x80;
        r[6] = 0x00;
        r[7] = 0x02; // ancount = 2
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        r.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        r.extend_from_slice(&300u32.to_be_bytes());
        r.extend_from_slice(&(DNS_A_RDATA_LEN as u16).to_be_bytes());
        r.extend_from_slice(&[104, 16, 132, 229]);
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        r.extend_from_slice(&600u32.to_be_bytes());
        r.extend_from_slice(&(DNS_AAAA_RDATA_LEN as u16).to_be_bytes());
        r.extend_from_slice(&v6.octets());

        let records = answer_ip_records(&r);
        assert_eq!(
            records,
            vec![
                (IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)), 300),
                (IpAddr::V6(v6), 600),
            ]
        );
    }

    /// One IN record: `owner` and `rdata` as wire bytes.
    fn record(owner: &[u8], rr_type: u16, rdata: &[u8]) -> Vec<u8> {
        let mut rr = owner.to_vec();
        rr.extend_from_slice(&rr_type.to_be_bytes());
        rr.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&60u32.to_be_bytes());
        rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        rr.extend_from_slice(rdata);
        rr
    }

    // An answer section can hold records of other owners (a zone transfer
    // lists the whole zone): only the name asked, and the names its CNAME
    // chain leads to, give it addresses.
    #[test]
    fn extracts_only_records_answering_the_question() {
        let apex = [DNS_POINTER_TAG, DNS_HEADER_LEN as u8];
        let mut transfer = query_for("example.com");
        transfer[2] = 0x81;
        transfer[7] = 0x03; // ancount = 3
        transfer.extend(record(&apex, DNS_TYPE_A, &[192, 0, 2, 1]));
        transfer.extend(record(b"\x05admin\xc0\x0c", DNS_TYPE_A, &[192, 0, 2, 2]));
        transfer.extend(record(
            b"\x02db\xc0\x0c",
            DNS_TYPE_AAAA,
            &Ipv6Addr::LOCALHOST.octets(),
        ));
        assert_eq!(
            answer_ip_records(&transfer),
            vec![(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 60)]
        );

        // example.com -> cdn.example.com -> edge.example.com, links out of
        // order and the owner in another case.
        let mut chained = query_for("example.com");
        chained[2] = 0x81;
        chained[7] = 0x04; // ancount = 4
        chained.extend(record(b"\x04EDGE\xc0\x0c", DNS_TYPE_A, &[192, 0, 2, 3]));
        chained.extend(record(
            b"\x03cdn\xc0\x0c",
            DNS_TYPE_CNAME,
            b"\x04edge\xc0\x0c",
        ));
        chained.extend(record(&apex, DNS_TYPE_CNAME, b"\x03cdn\xc0\x0c"));
        chained.extend(record(b"\x05admin\xc0\x0c", DNS_TYPE_A, &[192, 0, 2, 2]));
        assert_eq!(
            answer_ip_records(&chained),
            vec![(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), 60)]
        );
    }

    #[test]
    fn error_response_is_well_formed() {
        let q = query_for("blocked.test");
        let resp = error_response(&q, DNS_RCODE_NXDOMAIN);
        // QR bit set + rcode NXDOMAIN in low nibble of flags.
        let flags = read_u16(&resp, DNS_FLAGS_OFFSET).unwrap();
        assert_eq!(flags & DNS_FLAG_RESPONSE, DNS_FLAG_RESPONSE);
        assert_eq!(flags & DNS_RCODE_MASK, DNS_RCODE_NXDOMAIN);
        assert_eq!(&resp[..2], &q[..2]); // echoed id
    }

    #[test]
    fn malformed_packets_dont_panic() {
        assert_eq!(question_name(&[0, 1, 2]), None);
        assert!(answer_ip_records(&[0xff; 4]).is_empty());
    }
}

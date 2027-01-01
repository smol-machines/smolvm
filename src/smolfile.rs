//! Smolfile support for smolvm.
//!
//! Re-exports all types and parsing from the standalone [`smolfile`] crate,
//! plus smolvm-specific helpers (file loading with smolvm error types,
//! network policy resolution).
//!
//! See the [`smolfile`] crate documentation for the full Smolfile specification.

// Re-export everything from the standalone crate.
pub use smolfile::*;

use std::path::Path;

// ============================================================================
// smolvm-specific loading (wraps crate error into smolvm::Error)
// ============================================================================

/// Load and parse a Smolfile from the given path.
///
/// This is a convenience wrapper that converts [`smolfile::SmolfileError`]
/// into [`crate::Error`] for use within smolvm.
pub fn load(path: &Path) -> crate::Result<Smolfile> {
    smolfile::load(path).map_err(|e| crate::Error::config("load smolfile", e.to_string()))
}

/// [`load`], accepting secrets that are the output of a host command: for a
/// user who has said this Smolfile may run one.
pub fn load_allowing_secret_commands(path: &Path) -> crate::Result<Smolfile> {
    smolfile::load_allowing_secret_commands(path)
        .map_err(|e| crate::Error::config("load smolfile", e.to_string()))
}

// ============================================================================
// Network helpers (smolvm-specific, depend on ipnet and std::net)
// ============================================================================

/// Resolve a hostname or IP address to CIDRs suitable for TSI egress policy.
///
/// IPv4 addresses become `/32` CIDRs; IPv6 addresses become `/128` CIDRs.
/// Hostnames are resolved via the host DNS at VM start time and each result
/// address is formatted with the correct prefix length.
///
/// Rejects `host:port` syntax — port filtering is not supported by the TSI
/// egress policy (all ports to a resolved IP are implicitly allowed).
pub fn resolve_host_to_cidrs(host: &str) -> Result<Vec<String>, String> {
    use ipnet::IpNet;
    use std::net::{IpAddr, ToSocketAddrs};

    // Try parsing as a bare IP first — must come before the ':' check so that
    // IPv6 addresses like "::1" or "2001:db8::1" (which contain ':') are
    // handled correctly rather than being rejected as host:port syntax.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![IpNet::from(ip).to_string()]);
    }

    // Reject host:port syntax (e.g. "example.com:443").
    if host.contains(':') {
        return Err(format!(
            "invalid hostname '{}': port suffixes are not supported. \
             Use the hostname only (all ports are allowed to resolved IPs).",
            host
        ));
    }

    // Resolve hostname with a timeout to avoid hanging on slow/unreachable DNS.
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = format!("{}:0", host_owned)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>());
        let _ = tx.send(result);
    });

    let ips: Vec<IpAddr> = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .map_err(|_| format!("DNS resolution for '{}' timed out after 10 seconds", host))?
        .map_err(|e| format!("failed to resolve '{}': {}", host, e))?;

    if ips.is_empty() {
        return Err(format!("'{}' resolved to no addresses", host));
    }

    remote_answer_cidrs(host, ips)
}

/// Whether a DNS answer names this host itself rather than a remote server:
/// loopback, `0.0.0.0/8` and `::`, and link-local, in their IPv4-mapped forms
/// too. An allowed name's answer never becomes an allow CIDR for one of these:
/// a name must not open the host's own services (DNS rebinding), which only an
/// explicit `--allow-cidr` or `--outbound-localhost-only` does, as a name the
/// guest resolves itself never does.
pub fn is_host_local_answer(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let v4 = |v4: Ipv4Addr| v4.is_loopback() || v4.octets()[0] == 0 || v4.is_link_local();
    match ip {
        IpAddr::V4(addr) => v4(addr),
        IpAddr::V6(addr) => {
            addr.is_loopback()
                || addr.is_unspecified()
                || (addr.segments()[0] & 0xffc0) == 0xfe80
                || addr.to_ipv4_mapped().is_some_and(v4)
        }
    }
}

/// The allow CIDRs for `host`'s resolved addresses, without the host-local
/// ones ([`is_host_local_answer`]). A name that resolves only to those is an
/// error naming the `--allow-cidr` that would admit them deliberately.
fn remote_answer_cidrs(host: &str, ips: Vec<std::net::IpAddr>) -> Result<Vec<String>, String> {
    let (local, remote): (Vec<_>, Vec<_>) =
        ips.into_iter().partition(|ip| is_host_local_answer(*ip));
    let mut local_cidrs: Vec<String> = local
        .iter()
        .map(|ip| ipnet::IpNet::from(*ip).to_string())
        .collect();
    local_cidrs.sort();
    local_cidrs.dedup();
    if remote.is_empty() {
        return Err(format!(
            "'{host}' resolves only to host-local addresses ({}), which an allowed host never \
             opens; use --allow-cidr to allow them on purpose",
            local_cidrs.join(", ")
        ));
    }
    if !local_cidrs.is_empty() {
        tracing::warn!(
            host,
            ignored = %local_cidrs.join(", "),
            "ignoring host-local addresses an allowed host resolves to"
        );
    }
    Ok(remote
        .into_iter()
        .map(|ip| ipnet::IpNet::from(ip).to_string())
        .collect())
}

/// Parse and validate a CIDR specification (e.g., `"10.0.0.0/8"`, `"1.1.1.1"`).
///
/// Accepts `IP/prefix` or bare `IP` (auto-appends /32 for IPv4, /128 for IPv6).
/// Returns the normalized CIDR string.
pub fn parse_cidr(s: &str) -> Result<String, String> {
    use ipnet::IpNet;
    use std::net::IpAddr;

    let net: IpNet = match s.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => match s.parse::<IpAddr>() {
            Ok(ip) => IpNet::from(ip),
            Err(_) => {
                return Err(format!(
                    "invalid CIDR '{}': expected format like 10.0.0.0/8 or 1.1.1.1",
                    s
                ))
            }
        },
    };

    Ok(net.to_string())
}

#[allow(missing_docs)]
pub fn parse_allow_udp(s: &str) -> Result<smolvm_protocol::EgressRule, String> {
    let invalid = |reason: String| {
        format!(
            "invalid UDP allow '{s}': {reason}; expected CIDR[:PORT[-END]], like 10.0.0.0/8, \
             1.1.1.1:123, 192.0.2.0/24:3478-3480 or [2001:db8::1]:443"
        )
    };
    let (cidr, ports) = if let Some(bracketed) = s.strip_prefix('[') {
        let (inside, rest) = bracketed
            .split_once(']')
            .ok_or_else(|| invalid("missing ']'".to_string()))?;
        let ports = match rest {
            "" => None,
            _ => Some(
                rest.strip_prefix(':')
                    .ok_or_else(|| invalid("expected ':' after ']'".to_string()))?,
            ),
        };
        (parse_cidr(inside).map_err(invalid)?, ports)
    } else if let Ok(cidr) = parse_cidr(s) {
        (cidr, None)
    } else {
        let (address, ports) = s
            .rsplit_once(':')
            .ok_or_else(|| invalid("not a CIDR".to_string()))?;
        (parse_cidr(address).map_err(invalid)?, Some(ports))
    };
    let ports = ports
        .map(|spec| parse_udp_port_range(spec).map_err(invalid))
        .transpose()?;
    Ok(smolvm_protocol::EgressRule {
        transport: Some(smolvm_protocol::FlowTransport::Udp),
        cidr: Some(cidr),
        ports,
        action: smolvm_protocol::RuleAction::Allow,
    })
}

fn parse_udp_port_range(spec: &str) -> Result<smolvm_protocol::PortRange, String> {
    let port = |text: &str| match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("'{text}' is not a port from 1 to 65535")),
        Ok(port) => Ok(port),
    };
    let (start, end) = match spec.split_once('-') {
        Some((start, end)) => (port(start)?, port(end)?),
        None => {
            let single = port(spec)?;
            (single, single)
        }
    };
    if end < start {
        return Err(format!("port range {start}-{end} ends before it starts"));
    }
    Ok(smolvm_protocol::PortRange { start, end })
}

#[allow(missing_docs)]
pub fn udp_allow_label(rule: &smolvm_protocol::EgressRule) -> String {
    let cidr = rule.cidr.as_deref().unwrap_or("any");
    match rule.ports {
        None => cidr.to_string(),
        Some(ports) if ports.start == ports.end => format!("{cidr}:{}", ports.start),
        Some(ports) => format!("{cidr}:{}-{}", ports.start, ports.end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_host_bare_ipv4() {
        let cidrs = resolve_host_to_cidrs("1.2.3.4").unwrap();
        assert_eq!(cidrs, vec!["1.2.3.4/32"]);
    }

    #[test]
    fn resolve_host_bare_ipv6() {
        let cidrs = resolve_host_to_cidrs("::1").unwrap();
        assert_eq!(cidrs, vec!["::1/128"]);

        let cidrs = resolve_host_to_cidrs("2001:db8::1").unwrap();
        assert_eq!(cidrs, vec!["2001:db8::1/128"]);
    }

    #[test]
    fn a_hostname_answer_never_becomes_a_host_local_allow_cidr() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        for local in [
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_host_local_answer(ip(local)), "{local}");
        }
        for remote in ["93.184.215.14", "10.0.0.4", "100.96.0.1", "2606:4700::1111"] {
            assert!(!is_host_local_answer(ip(remote)), "{remote}");
        }
        // Only host-local answers: refused, naming the deliberate grant.
        let err = remote_answer_cidrs("evil.test", vec![ip("127.0.0.1"), ip("::1")]).unwrap_err();
        assert!(
            err.contains("host-local") && err.contains("--allow-cidr"),
            "{err}"
        );
        // Mixed answers keep the remote ones only.
        assert_eq!(
            remote_answer_cidrs("mixed.test", vec![ip("127.0.0.1"), ip("93.184.215.14")]).unwrap(),
            vec!["93.184.215.14/32"]
        );
        // `localhost` comes from the hosts file, and is refused the same way.
        assert!(resolve_host_to_cidrs("localhost").is_err());
        // A literal address is the operator's explicit choice, not an answer.
        assert_eq!(
            resolve_host_to_cidrs("127.0.0.1").unwrap(),
            vec!["127.0.0.1/32"]
        );
    }

    #[test]
    fn resolve_host_rejects_port_suffix() {
        let err = resolve_host_to_cidrs("example.com:443").unwrap_err();
        assert!(err.contains("port suffixes are not supported"), "{}", err);

        // Bracketed IPv6 with port must also be rejected.
        let err = resolve_host_to_cidrs("[::1]:80").unwrap_err();
        assert!(err.contains("port suffixes are not supported"), "{}", err);
    }

    #[test]
    fn parse_cidr_valid() {
        assert_eq!(parse_cidr("10.0.0.0/8").unwrap(), "10.0.0.0/8");
        assert_eq!(parse_cidr("1.1.1.1").unwrap(), "1.1.1.1/32");
    }

    #[test]
    fn parse_cidr_invalid() {
        assert!(parse_cidr("not-a-cidr").is_err());
    }

    #[test]
    fn load_basic_smolfile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            r#"
image = "alpine"
cpus = 2
memory = 1024
net = true

[dev]
volumes = ["./src:/app"]
init = ["echo hello"]
"#,
        )
        .unwrap();
        let sf = load(&path).unwrap();
        assert_eq!(sf.image.as_deref(), Some("alpine"));
        assert_eq!(sf.cpus, Some(2));
        assert_eq!(sf.dev.unwrap().volumes, vec!["./src:/app"]);
    }

    #[test]
    fn smolfile_gpu_field() {
        let dir = tempfile::tempdir().unwrap();

        // With gpu = true
        let path = dir.path().join("gpu.smolfile");
        std::fs::write(&path, "image = \"alpine\"\ngpu = true\n").unwrap();
        let sf = load(&path).unwrap();
        assert_eq!(sf.gpu, Some(true));

        // Without gpu field (defaults to None)
        let path = dir.path().join("nogpu.smolfile");
        std::fs::write(&path, "image = \"alpine\"\n").unwrap();
        let sf = load(&path).unwrap();
        assert_eq!(sf.gpu, None);

        // With gpu = false
        let path = dir.path().join("gpuoff.smolfile");
        std::fs::write(&path, "image = \"alpine\"\ngpu = false\n").unwrap();
        let sf = load(&path).unwrap();
        assert_eq!(sf.gpu, Some(false));
    }

    fn udp_allow(cidr: &str, ports: Option<(u16, u16)>) -> smolvm_protocol::EgressRule {
        smolvm_protocol::EgressRule {
            transport: Some(smolvm_protocol::FlowTransport::Udp),
            cidr: Some(cidr.to_string()),
            ports: ports.map(|(start, end)| smolvm_protocol::PortRange { start, end }),
            action: smolvm_protocol::RuleAction::Allow,
        }
    }

    #[test]
    fn allow_udp_takes_a_cidr_with_an_optional_port_or_range() {
        assert_eq!(
            parse_allow_udp("10.0.0.0/8").unwrap(),
            udp_allow("10.0.0.0/8", None)
        );
        assert_eq!(
            parse_allow_udp("1.1.1.1:123").unwrap(),
            udp_allow("1.1.1.1/32", Some((123, 123)))
        );
        assert_eq!(
            parse_allow_udp("192.0.2.0/24:3478-3480").unwrap(),
            udp_allow("192.0.2.0/24", Some((3478, 3480)))
        );
        assert_eq!(
            parse_allow_udp("2001:db8::/32").unwrap(),
            udp_allow("2001:db8::/32", None)
        );
        assert_eq!(
            parse_allow_udp("2001:db8::1").unwrap(),
            udp_allow("2001:db8::1/128", None)
        );
        assert_eq!(
            parse_allow_udp("2001:db8::/32:443").unwrap(),
            udp_allow("2001:db8::/32", Some((443, 443)))
        );
        assert_eq!(
            parse_allow_udp("[2001:db8::1]").unwrap(),
            udp_allow("2001:db8::1/128", None)
        );
        assert_eq!(
            parse_allow_udp("[2001:db8::1]:443").unwrap(),
            udp_allow("2001:db8::1/128", Some((443, 443)))
        );
        assert_eq!(
            parse_allow_udp("[2001:db8::/32]:1000-2000").unwrap(),
            udp_allow("2001:db8::/32", Some((1000, 2000)))
        );
    }

    #[test]
    fn allow_udp_rejects_a_bad_cidr_or_port() {
        for value in [
            "",
            "10.0.0.0/33",
            "example.com",
            "example.com:53",
            "1.1.1.1:",
            "1.1.1.1:0",
            "1.1.1.1:65536",
            "1.1.1.1:dns",
            "1.1.1.1:500-400",
            "1.1.1.1:0-10",
            "1.1.1.1:10-",
            "[2001:db8::1]53",
            "[2001:db8::1:53",
        ] {
            let error = match parse_allow_udp(value) {
                Ok(rule) => panic!("'{value}' must be rejected, got {rule:?}"),
                Err(error) => error,
            };
            assert!(error.contains("CIDR[:PORT[-END]]"), "{value}: {error}");
        }
    }
}

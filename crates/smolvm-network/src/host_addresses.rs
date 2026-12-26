//! The host's own interface addresses, which `--block-private` keeps closed.
//!
//! The private floor blocks address classes: private, loopback, link-local,
//! CGNAT, unique-local. A host also has addresses outside those classes: a
//! public IPv6 address on its LAN interface, a global address on a VPN or
//! tunnel interface. Services listening on the host answer there just as on
//! loopback, so a machine behind `--block-private` could still reach the host
//! through them. Those addresses are the host's, not "the internet", so the
//! floor covers them too.
//!
//! They change while a machine runs (a laptop roams, a VPN comes up), so the
//! set is read again at most every [`REFRESH`], on the first check after it
//! goes stale. Reading it is one `getifaddrs` call.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// How long a read of the host's addresses is trusted.
const REFRESH: Duration = Duration::from_secs(5);

struct Snapshot {
    read_at: Instant,
    addrs: Arc<Vec<IpAddr>>,
}

static SNAPSHOT: RwLock<Option<Snapshot>> = RwLock::new(None);

/// Whether `ip` is one of this host's own interface addresses.
pub(crate) fn host_owns(ip: IpAddr) -> bool {
    owned_or_unknown(ip, &current())
}

// A failed interface enumeration produces an empty snapshot. Keep the
// private floor closed until the next refresh, even for public host IPs.
fn owned_or_unknown(ip: IpAddr, addrs: &[IpAddr]) -> bool {
    (cfg!(unix) && addrs.is_empty()) || addrs.contains(&ip) || addrs.contains(&canonical(ip))
}

/// An IPv4-mapped or NAT64 IPv6 address reaches the same host as its IPv4 form.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => crate::egress::embedded_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn current() -> Arc<Vec<IpAddr>> {
    if let Some(snapshot) = SNAPSHOT.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if snapshot.read_at.elapsed() < REFRESH {
            return Arc::clone(&snapshot.addrs);
        }
    }
    let addrs = Arc::new(interface_addresses());
    *SNAPSHOT.write().unwrap_or_else(|e| e.into_inner()) = Some(Snapshot {
        read_at: Instant::now(),
        addrs: Arc::clone(&addrs),
    });
    addrs
}

/// Test hook: take `extra` as host addresses too, beside the real ones, for
/// the next [`REFRESH`].
#[cfg(test)]
pub(crate) fn seed_for_test(extra: &[IpAddr]) {
    let mut addrs = interface_addresses();
    addrs.extend_from_slice(extra);
    *SNAPSHOT.write().unwrap_or_else(|e| e.into_inner()) = Some(Snapshot {
        read_at: Instant::now(),
        addrs: Arc::new(addrs),
    });
}

/// Every address on every interface of this host. Empty when the host cannot
/// be asked, which leaves the address-class floor as it was.
#[cfg(unix)]
pub(crate) fn interface_addresses() -> Vec<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a list head we free below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "could not read the host's interface addresses"
        );
        return Vec::new();
    }
    let mut addrs = Vec::new();
    let mut entry = head;
    while !entry.is_null() {
        // SAFETY: `entry` is a node of the list getifaddrs returned, live
        // until freeifaddrs; ifa_addr is null or points at a sockaddr whose
        // family says which struct it is.
        unsafe {
            let addr = (*entry).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let v4 = &*(addr as *const libc::sockaddr_in);
                        addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let v6 = &*(addr as *const libc::sockaddr_in6);
                        addrs.push(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            entry = (*entry).ifa_next;
        }
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    addrs.sort();
    addrs.dedup();
    addrs
}

/// Hosts without `getifaddrs` (Windows runs TSI, which has no private floor).
#[cfg(not(unix))]
pub(crate) fn interface_addresses() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_failure_is_temporary_and_closed() {
        let ip = "192.0.2.1".parse().unwrap();
        assert!(owned_or_unknown(ip, &[]));
        assert!(!owned_or_unknown(ip, &["127.0.0.1".parse().unwrap()]));
    }

    #[test]
    fn the_host_owns_its_loopback_and_not_a_documentation_address() {
        let addrs = interface_addresses();
        assert!(addrs.contains(&"127.0.0.1".parse().unwrap()), "{addrs:?}");
        assert!(host_owns("127.0.0.1".parse().unwrap()));
        assert!(
            host_owns("::ffff:127.0.0.1".parse().unwrap()),
            "mapped form"
        );
        assert!(
            host_owns("64:ff9b::127.0.0.1".parse().unwrap()),
            "NAT64 form"
        );
        assert!(!host_owns("203.0.113.77".parse().unwrap()));
        assert!(!host_owns("64:ff9b::203.0.113.77".parse().unwrap()));
    }
}

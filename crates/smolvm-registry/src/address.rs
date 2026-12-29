//! Which addresses a pull made on behalf of someone else may reach.
//!
//! A registry chooses where its own name points, where its redirects go and
//! where its token service is. Checking a name before a request is not enough:
//! the request looks the name up again, and the answer can change in between.
//! So the check sits in the lookup the connection itself uses.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Whether `ip` is not on the public internet: loopback, this-network, private,
/// link-local (cloud metadata), carrier-grade NAT, broadcast, multicast or
/// reserved, and the IPv6 equivalents, with an IPv4 address carried in IPv6
/// (mapped, compatible, NAT64) judged as that IPv4 address.
pub fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (b & 0xc0) == 64)
                || v4.is_broadcast()
                || v4.is_multicast()
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_address(v4.into());
            }
            // IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::/96) carry one too.
            if s[..6] == [0; 6] || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4]) {
                let v4 =
                    Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return is_private_address(v4.into());
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
                || (s[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
        }
    }
}

/// A name refused because of the address it resolves to.
#[derive(Debug, thiserror::Error)]
#[error("'{0}' resolves to a private or loopback address")]
pub(crate) struct PrivateAddress(String);

/// Whether `error` is, somewhere in its chain, a [`PrivateAddress`] refusal.
pub(crate) fn is_private_address_refusal(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(error) = next {
        if error.is::<PrivateAddress>() {
            return true;
        }
        next = error.source();
    }
    false
}

/// Looks names up as the default client does, and refuses a name any of whose
/// addresses is private.
pub(crate) struct PublicAddresses {
    /// The operator's own proxies, which may sit on a private network.
    proxies: Vec<String>,
}

impl PublicAddresses {
    pub(crate) fn new() -> Self {
        let proxies = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"]
            .iter()
            .flat_map(|name| [name.to_string(), name.to_ascii_lowercase()])
            .filter_map(|name| std::env::var(name).ok())
            .filter_map(|value| proxy_host(&value))
            .collect();
        Self { proxies }
    }
}

/// The host of a proxy setting, which may leave out the scheme.
fn proxy_host(value: &str) -> Option<String> {
    let url = if value.contains("://") {
        reqwest::Url::parse(value)
    } else {
        reqwest::Url::parse(&format!("http://{value}"))
    };
    url.ok()?.host_str().map(str::to_ascii_lowercase)
}

/// `addrs`, or a refusal when any of them is private. One is enough: the
/// connection tries them in turn.
fn public_only(
    name: &str,
    addrs: Vec<SocketAddr>,
) -> std::result::Result<Vec<SocketAddr>, PrivateAddress> {
    if addrs.iter().any(|addr| is_private_address(addr.ip())) {
        return Err(PrivateAddress(name.to_string()));
    }
    Ok(addrs)
}

impl reqwest::dns::Resolve for PublicAddresses {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_string();
        let proxy = self.proxies.iter().any(|p| p.eq_ignore_ascii_case(&name));
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let allowed = if proxy {
                found
            } else {
                public_only(&name, found)?
            };
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_private_address_among_public_ones_refuses_the_name() {
        let addrs = |list: &[&str]| -> Vec<SocketAddr> {
            list.iter()
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 0))
                .collect()
        };
        assert_eq!(
            public_only("r.example", addrs(&["8.8.8.8", "2606:4700::1111"]))
                .unwrap()
                .len(),
            2
        );
        for private in [
            "127.0.0.1",
            "10.128.0.5",
            "169.254.169.254",
            "0.0.0.0",
            "100.100.1.1",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "fd00::1",
        ] {
            assert!(
                public_only("r.example", addrs(&["8.8.8.8", private])).is_err(),
                "{private}"
            );
        }
    }

    #[test]
    fn a_proxy_setting_names_its_host_with_or_without_a_scheme() {
        assert_eq!(
            proxy_host("http://u:p@Proxy.corp:3128/").as_deref(),
            Some("proxy.corp")
        );
        assert_eq!(proxy_host("proxy.corp:3128").as_deref(), Some("proxy.corp"));
        assert_eq!(proxy_host(""), None);
    }
}

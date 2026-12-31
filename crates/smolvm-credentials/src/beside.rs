//! Connections that share an address with a credential host.
//!
//! The interceptor tells a credential host by the TLS server name, which the
//! guest writes. A server may answer a connection that names nothing, or a
//! host it does not know, as the site it is: relayed untouched, that hands the
//! guest a value a binding sent there. So at an address a credential host is
//! served from, another connection is relayed only when the server proves it
//! serves the name given too, with a certificate valid for it. Real neighbours
//! at a shared address, such as other sites of a CDN, have one.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls_pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Longest a lookup of the credential hosts is waited for.
const LOOKUP_WAIT: Duration = Duration::from_secs(2);
/// How often the credential hosts are looked up again.
const LOOKUP_EVERY: Duration = Duration::from_secs(60);
/// Hosts looked up at once.
const LOOKUPS_AT_ONCE: usize = 16;
/// Addresses remembered, the ones seen longest ago dropped first.
const MAX_ADDRESSES: usize = 4096;
/// How long a server's proof for a name counts.
const VOUCHED_FOR: Duration = Duration::from_secs(600);
const MAX_VOUCHED: usize = 1024;
const PROOF_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Beside {
    /// Addresses credential hosts are served from, and when each was last seen.
    addresses: Arc<Mutex<HashMap<IpAddr, Instant>>>,
    /// When the credential hosts were last looked up.
    looked_up: tokio::sync::Mutex<()>,
    looked_up_at: Mutex<Option<Instant>>,
    /// `(name, server)` pairs the server proved.
    vouched: Mutex<HashMap<(String, SocketAddr), Instant>>,
    /// Extra PEM roots trusted beside the public ones and the host's.
    extra_roots: Vec<Vec<u8>>,
    roots: OnceLock<Arc<rustls::RootCertStore>>,
    lookup: Lookup,
    /// What the lookups of a test find.
    #[cfg(test)]
    pub(crate) names: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
}

type Lookup = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

#[cfg(not(test))]
fn system_lookup(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (host, 443)
        .to_socket_addrs()
        .map(|found| found.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// The hosts among `patterns` that have an address: a wildcard names none.
fn exact(patterns: Vec<String>) -> Vec<String> {
    let mut hosts: Vec<String> = patterns.into_iter().filter(|p| !p.contains('*')).collect();
    hosts.sort_unstable();
    hosts.dedup();
    hosts
}

fn remember(addresses: &Mutex<HashMap<IpAddr, Instant>>, found: impl IntoIterator<Item = IpAddr>) {
    let mut addresses = addresses.lock().expect("credential host addresses");
    for address in found {
        addresses.insert(address.to_canonical(), Instant::now());
    }
    while addresses.len() > MAX_ADDRESSES {
        let Some(oldest) = addresses.iter().min_by_key(|(_, at)| **at).map(|(a, _)| *a) else {
            return;
        };
        addresses.remove(&oldest);
    }
}

impl Beside {
    pub(crate) fn new(extra_roots: &[Vec<u8>]) -> Self {
        #[cfg(not(test))]
        let lookup: Lookup = Arc::new(system_lookup);
        #[cfg(test)]
        let names = Arc::<Mutex<HashMap<String, Vec<IpAddr>>>>::default();
        #[cfg(test)]
        let lookup: Lookup = {
            let names = names.clone();
            Arc::new(move |host| names.lock().unwrap().get(host).cloned().unwrap_or_default())
        };
        Self {
            #[cfg(test)]
            names,
            addresses: Arc::default(),
            looked_up: tokio::sync::Mutex::new(()),
            looked_up_at: Mutex::new(None),
            vouched: Mutex::default(),
            extra_roots: extra_roots.to_vec(),
            roots: OnceLock::new(),
            lookup,
        }
    }

    /// Whether a credential host is served from `address`, as far as is known.
    pub(crate) fn serves(&self, address: IpAddr) -> bool {
        self.addresses
            .lock()
            .expect("credential host addresses")
            .contains_key(&address)
    }

    pub(crate) fn add(&self, found: impl IntoIterator<Item = IpAddr>) {
        remember(&self.addresses, found);
    }

    /// Have the next connection wait for a lookup, as the hosts changed.
    pub(crate) fn look_up_again(&self) {
        *self.looked_up_at.lock().expect("lookup time") = None;
    }

    /// Learn the addresses of `hosts`. Waited for, at most [`LOOKUP_WAIT`],
    /// the first time; after that they are refreshed behind the connection
    /// that finds them out of date. One found late still counts.
    pub(crate) async fn look_up(&self, hosts: impl Fn() -> Vec<String>) {
        {
            let mut at = self.looked_up_at.lock().expect("lookup time");
            match *at {
                Some(last) if last.elapsed() < LOOKUP_EVERY => return,
                Some(_) => {
                    *at = Some(Instant::now());
                    drop(at);
                    self.start_lookups(exact(hosts()));
                    return;
                }
                None => {}
            }
        }
        let _one = self.looked_up.lock().await;
        if self.looked_up_at.lock().expect("lookup time").is_some() {
            return;
        }
        // Set first: a change of hosts meanwhile clears it again.
        *self.looked_up_at.lock().expect("lookup time") = Some(Instant::now());
        let lookups = self.start_lookups(exact(hosts()));
        let _ = tokio::time::timeout(LOOKUP_WAIT, lookups).await;
    }

    fn start_lookups(&self, hosts: Vec<String>) -> tokio::task::JoinHandle<()> {
        use futures_util::StreamExt;
        let (lookup, addresses) = (self.lookup.clone(), self.addresses.clone());
        tokio::spawn(async move {
            futures_util::stream::iter(hosts)
                .for_each_concurrent(LOOKUPS_AT_ONCE, |host| {
                    let (lookup, addresses) = (lookup.clone(), addresses.clone());
                    async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            remember(&addresses, lookup(&host));
                        })
                        .await;
                    }
                })
                .await;
        })
    }

    /// The addresses of `hosts` now, from a thread that may block, waiting at
    /// most [`LOOKUP_WAIT`]. Nothing is recorded: the caller may yet not
    /// intercept them.
    pub(crate) fn look_up_blocking(&self, hosts: Vec<String>) -> Vec<IpAddr> {
        let hosts = exact(hosts);
        let workers = hosts.len().min(LOOKUPS_AT_ONCE);
        let queue = Arc::new(Mutex::new(hosts));
        let (send, receive) = std::sync::mpsc::channel();
        for _ in 0..workers {
            let (lookup, queue, send) = (self.lookup.clone(), queue.clone(), send.clone());
            std::thread::spawn(move || loop {
                let next = queue.lock().expect("hosts to look up").pop();
                let Some(host) = next else { return };
                if send.send(lookup(&host)).is_err() {
                    return;
                }
            });
        }
        drop(send);
        let deadline = Instant::now() + LOOKUP_WAIT;
        let mut found = Vec::new();
        while let Ok(addresses) =
            receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            found.extend(addresses.into_iter().map(|a| a.to_canonical()));
        }
        found
    }

    /// Whether the server at `destination` holds a certificate for `name`.
    pub(crate) async fn vouches(&self, name: &str, destination: SocketAddr) -> bool {
        // Only a DNS name is asked for in a ClientHello.
        let Ok(dns_name) = DnsName::try_from(name.to_string()) else {
            return false;
        };
        let key = (name.to_string(), destination);
        if self
            .vouched
            .lock()
            .expect("vouched names")
            .get(&key)
            .is_some_and(|at| at.elapsed() < VOUCHED_FOR)
        {
            return true;
        }
        let proof = self.prove(ServerName::DnsName(dns_name), destination);
        let proved = match tokio::time::timeout(PROOF_TIMEOUT, proof).await {
            Ok(Ok(proved)) => proved,
            Ok(Err(e)) => {
                tracing::debug!(%destination, name, error = %format!("{e:#}"), "asking a server whether it serves a name");
                false
            }
            Err(_) => false,
        };
        if proved {
            let mut vouched = self.vouched.lock().expect("vouched names");
            if vouched.len() >= MAX_VOUCHED {
                vouched.clear();
            }
            vouched.insert(key, Instant::now());
        }
        proved
    }

    async fn prove(&self, name: ServerName<'static>, to: SocketAddr) -> anyhow::Result<bool> {
        let roots = match self.roots.get() {
            Some(roots) => roots.clone(),
            None => {
                let extra = self.extra_roots.clone();
                let read = tokio::task::spawn_blocking(move || read_roots(&extra)).await?;
                self.roots.get_or_init(|| Arc::new(read)).clone()
            }
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let proof = Arc::new(Proof {
            check: WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build()?,
            proved: AtomicBool::new(false),
        });
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(proof.clone())
            .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(to).await?;
        let shaken = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await;
        // A server that then wants a client certificate has still proved it.
        let proved = proof.proved.load(Ordering::Acquire);
        if !proved {
            shaken?;
        }
        Ok(proved)
    }
}

/// The roots the interceptor's own upstream connections trust.
fn read_roots(extra: &[Vec<u8>]) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    for pem in extra {
        roots.add_parsable_certificates(rustls_pemfile::certs(&mut &pem[..]).flatten());
    }
    roots
}

/// The usual certificate check, remembering that it passed.
#[derive(Debug)]
struct Proof {
    check: Arc<WebPkiServerVerifier>,
    proved: AtomicBool,
}

impl ServerCertVerifier for Proof {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.check.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.proved.store(true, Ordering::Release);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.check.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.check.supported_verify_schemes()
    }
}

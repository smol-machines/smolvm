//! OCI Distribution Spec HTTP client.
//!
//! Implements the subset of the OCI Distribution Spec needed for
//! single-blob artifact push and pull:
//! - Blob existence check (HEAD)
//! - Monolithic blob upload (POST + PUT)
//! - Blob download (GET)
//! - Manifest put/get (PUT/GET)

use crate::address::{is_private_address, is_private_address_refusal, PublicAddresses};
use crate::{OciIndex, OciPlatform, RegistryError, Result, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE};
use reqwest::header::{
    ACCEPT, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LINK, LOCATION, RANGE, WWW_AUTHENTICATE,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::token_store;

/// Every manifest type an image pull understands, OCI and Docker. A registry
/// matches its answer to this list, and `distribution` (the stock self-hosted
/// registry) given only the OCI types downgrades a Docker-pushed image to the
/// legacy schema 1 manifest, which has no config and cannot be pulled.
const IMAGE_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// Maximum bytes buffered in memory for a manifest / image-index document.
/// A hostile or MITM'd registry could otherwise stream a multi-GB (or endless)
/// body that the client buffers entirely BEFORE the digest is checked, OOMing
/// the host. 32 MiB is far above any real OCI manifest (a few KB).
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;

/// Largest blob read into memory by [`RegistryClient::pull_blob`], which every
/// caller uses for an image's config: a few KiB in practice, and parsed into a
/// tree many times its size. Layers are streamed to disk instead.
const MAX_BLOB_BYTES: usize = 8 * 1024 * 1024;

/// How long to wait for a connection to the registry.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a response may go without delivering any bytes.
///
/// This is a gap-between-reads deadline, NOT a deadline on the whole transfer,
/// which is the distinction that matters for a multi-hundred-megabyte layer: a
/// slow-but-progressing download runs as long as it needs, while a registry that
/// accepts the connection and then goes silent fails in seconds. A whole-request
/// `timeout()` cannot be used here — it would abort large healthy pulls. Without
/// either one, a half-open connection parks the caller forever: the request task
/// never wakes, and enough of them turn a node into one that accepts creates and
/// completes none.
const READ_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 30 });

/// Floor for the whole-request deadline on upload steps, covering the server's
/// post-body work (committing a blob to backing storage can take a minute).
const UPLOAD_TIMEOUT_FLOOR: Duration = Duration::from_secs(300);

/// Minimum sustained upload rate assumed when sizing an upload deadline.
///
/// Anything slower than this on a multi-gigabyte blob is indistinguishable from
/// a stalled connection; the deadline exists as a runaway bound, not a pace car.
const UPLOAD_MIN_RATE: u64 = 256 * 1024;

/// Chunk size for the chunked-upload fallback (see
/// [`RegistryClient::push_blob_file`]).
///
/// Small enough that one chunk transmits well inside a registry's ~60 s
/// body-read deadline even at [`UPLOAD_MIN_RATE`] (8 MiB / 256 KiB/s = 32 s),
/// uniform per chunk with only the final one short — the shape S3-compatible
/// multipart backends require.
const FALLBACK_CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// How many times one chunk of a chunked upload is sent before the upload is
/// given up, and the pause before the second (doubled before each later one).
const CHUNK_ATTEMPTS: usize = 5;
#[cfg(not(test))]
const CHUNK_RETRY_PAUSE: Duration = Duration::from_secs(1);
#[cfg(test)]
const CHUNK_RETRY_PAUSE: Duration = Duration::from_millis(5);

/// The pauses before a request that never connected is sent again: it is sent
/// three times in all, the last about a second after the first.
#[cfg(not(test))]
const CONNECT_RETRY_PAUSES: [Duration; 2] =
    [Duration::from_millis(200), Duration::from_millis(800)];
#[cfg(test)]
const CONNECT_RETRY_PAUSES: [Duration; 2] =
    [Duration::from_millis(150), Duration::from_millis(300)];

/// The pauses before a request the registry was too busy for is sent again,
/// unless it names a longer one, up to [`BUSY_PAUSE_LIMIT`].
#[cfg(not(test))]
const BUSY_RETRY_PAUSES: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];
#[cfg(test)]
const BUSY_RETRY_PAUSES: [Duration; 2] = [Duration::from_millis(5), Duration::from_millis(5)];
/// A registry that asks for longer has a limit that a wait here will not clear.
const BUSY_PAUSE_LIMIT: Duration = Duration::from_secs(5);

/// [`send_until_connected`], and again when the registry answers that it has too
/// many requests (429), which it did not act on. One such answer failed the
/// start of a machine whose image the host fetches.
async fn send_connecting(req: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    let mut again = req.try_clone();
    let mut current = req;
    for pause in BUSY_RETRY_PAUSES {
        let response = send_until_connected(current).await?;
        let Some(next) = again
            .take()
            .filter(|_| response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS)
        else {
            return Ok(response);
        };
        let asked = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.trim().parse().ok())
            .map(Duration::from_secs)
            .unwrap_or_default();
        if asked > BUSY_PAUSE_LIMIT {
            return Ok(response);
        }
        tokio::time::sleep(pause.max(asked)).await;
        again = next.try_clone();
        current = next;
    }
    send_until_connected(current).await
}

/// Send `req`, and send it again when it never reached the server: its name did
/// not resolve, or no connection was made (`reqwest::Error::is_connect`).
///
/// Nothing of the request was sent in that case, so a second try is safe
/// whatever the method. A host whose resolver answered "temporary failure in
/// name resolution" for a moment failed every machine created in that moment,
/// 28 of them on two busy nodes in one night, each as a 500 on its first
/// request to the registry (2026-12-16). A request whose body cannot be sent
/// twice is sent once, and any other failure is returned as it came: a request
/// that timed out or was cut off may have been acted on.
async fn send_until_connected(req: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    let mut again = req.try_clone();
    let mut current = req;
    for pause in CONNECT_RETRY_PAUSES {
        match current.send().await {
            Err(error) if error.is_connect() && !is_private_address_refusal(&error) => {
                let Some(next) = again else {
                    return Err(error);
                };
                tracing::warn!(error = %crate::format_error_chain(&error), "registry request did not connect; sending it again");
                tokio::time::sleep(pause).await;
                again = next.try_clone();
                current = next;
            }
            other => return other,
        }
    }
    current.send().await
}

/// Use the host's installed roots alongside the bundled public roots. When a
/// caller explicitly supplies the same bundle used by `--trust-host-certs`,
/// add its certificates to both registry and auth-service requests as well.
fn registry_tls(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let path = std::env::var_os("SMOLVM_HOST_CA_BUNDLE");
    registry_tls_with_bundle(builder, path.as_deref().map(std::path::Path::new))
}

fn registry_tls_with_bundle(
    mut builder: reqwest::ClientBuilder,
    bundle: Option<&std::path::Path>,
) -> reqwest::ClientBuilder {
    let roots = native_roots();
    if !roots.is_empty() {
        builder = builder.tls_built_in_native_certs(false);
        for cert in roots {
            builder = builder.add_root_certificate(cert.clone());
        }
    }
    if let Some(path) = bundle {
        match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| e.to_string()))
        {
            Ok(certs) if !certs.is_empty() => {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            }
            result => tracing::warn!(
                path = %path.display(),
                error = ?result.err(),
                "cannot load explicit host CA bundle for registry requests"
            ),
        }
    }
    builder
}

/// The host's native root certificates, loaded once per process.
///
/// reqwest reloads the native store for every client it builds, and on macOS
/// that goes through the keychain and takes 120 to 150 ms. A `RegistryClient`
/// builds two clients, so every run that talks to a registry paid for two
/// loads. Certificates rustls cannot parse are dropped, as reqwest's own loader
/// does. An empty result leaves reqwest to load the store itself.
fn native_roots() -> &'static [reqwest::Certificate] {
    static ROOTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = rustls::RootCertStore::empty();
        rustls_native_certs::load_native_certs()
            .certs
            .into_iter()
            .filter(|cert| store.add(cert.clone()).is_ok())
            .filter_map(|cert| reqwest::Certificate::from_der(cert.as_ref()).ok())
            .collect()
    })
}

/// Whether `url` names this host itself.
fn is_loopback_url(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `url` names this host or a private network: `localhost`, or an
/// address [`is_private_address`] refuses. A name that merely resolves to one
/// is caught when it is looked up ([`RegistryClient::public_addresses_only`]).
fn is_internal_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => is_private_address(ip),
        Err(_) => {
            let name = host.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
    }
}

/// Most of a registry's error response kept. Enough to say why a request
/// failed; past it the body is dropped unread, so a registry that answers an
/// error with an endless body cannot grow the host's memory.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Longest the whole body of an error response, or of a token service's
/// answer, is waited for.
///
/// [`READ_TIMEOUT`] restarts at every read, so by itself it lets a sender
/// trickle such a body a byte at a time for weeks. A blob request reads these
/// while holding the blob's download lock, before any stall guard or retry
/// limit applies. Both are a few hundred bytes that arrive with the headers.
const SHORT_BODY_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 10 });

/// A registry's error response body: at most [`MAX_ERROR_BODY_BYTES`] of it,
/// and what arrived within [`SHORT_BODY_TIMEOUT`].
pub(crate) async fn error_body(resp: reqwest::Response) -> String {
    error_body_within(resp, SHORT_BODY_TIMEOUT).await
}

async fn error_body_within(mut resp: reqwest::Response, limit: Duration) -> String {
    let mut body = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    while body.len() < MAX_ERROR_BODY_BYTES {
        match tokio::time::timeout_at(deadline, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let room = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Follow at most ten redirects, never from a public host onto this host or a
/// private network, and never from HTTPS down to plain HTTP: a registry on a
/// public address must not turn a pull into a request to the node's own
/// services.
fn registry_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let Some(first) = attempt.previous().first().cloned() else {
            return attempt.follow();
        };
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        let next = attempt.url();
        if first.scheme() == "https" && next.scheme() != "https" {
            return attempt.error("refusing a redirect from https to a plain-http address");
        }
        if !is_internal_url(&first) && is_internal_url(next) {
            return attempt.error("refusing a redirect to a local or private address");
        }
        attempt.follow()
    })
}

/// Which addresses a client's connections may go to.
#[derive(Clone, Copy)]
enum Reach {
    /// Any address, a registry on this host or a private network included.
    Anywhere,
    /// Only addresses on the public internet.
    Public,
}

impl Reach {
    fn limit(self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        match self {
            Reach::Anywhere => builder,
            Reach::Public => builder.dns_resolver(std::sync::Arc::new(PublicAddresses::new())),
        }
    }
}

/// The shared HTTP client for every registry request, with the deadlines above.
fn http_client(reach: Reach) -> reqwest::Client {
    reach
        .limit(registry_tls(reqwest::Client::builder()))
        .redirect(registry_redirects())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
        // A builder failure here means no TLS backend; the default client at
        // least keeps the caller working (timeouts are the thing lost).
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// The client for requests that UPLOAD a body: no `read_timeout`.
///
/// `read_timeout` is a gap-between-reads deadline, and an upload produces no
/// readable bytes until the server has consumed the whole body AND finished
/// committing it — for a multi-gigabyte blob that silence easily exceeds any
/// sane read gap, so the shared client kills every large push mid-body ("error
/// sending request"). Uploads instead get a whole-request deadline scaled to
/// the body size (see [`RegistryClient::upload_request`]), which bounds a
/// stalled transfer without capping a slow-but-progressing one.
fn upload_http_client(reach: Reach) -> reqwest::Client {
    reach
        .limit(registry_tls(reqwest::Client::builder()))
        .redirect(registry_redirects())
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Buffer a response body into memory, refusing to read more than `cap` bytes.
///
/// Guards against an unbounded body: it rejects on a too-large `Content-Length`
/// up front (cheap), then streams chunk-by-chunk and errors the moment the
/// accumulated size would exceed `cap` — so a lying or absent `Content-Length`
/// can't get past the cap either. This runs BEFORE any digest computation, so
/// the host never buffers an unbounded body first.
///
/// The body is held to the stall floor a streamed blob is held to: the read
/// timeout alone lets one trickle in for as long as the sender likes.
async fn read_body_capped(resp: reqwest::Response, cap: usize, what: &str) -> Result<Vec<u8>> {
    read_body_capped_with(resp, cap, what, crate::pull::StallGuard::new()).await
}

async fn read_body_capped_with(
    mut resp: reqwest::Response,
    cap: usize,
    what: &str,
    mut stall: crate::pull::StallGuard,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > cap as u64 {
            return Err(RegistryError::ResponseTooLarge {
                what: what.to_string(),
                limit: cap,
            });
        }
    }
    let total = resp.content_length().unwrap_or(0);
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        stall.note(chunk.len(), what, total)?;
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(RegistryError::ResponseTooLarge {
                what: what.to_string(),
                limit: cap,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Validate that a digest string matches the expected `sha256:<64 hex chars>` format.
///
/// Public so callers that build a filesystem path (e.g. the serve-side P2P blob
/// handler) can reject a malformed, path-traversing digest at their boundary,
/// exactly as `pull` does before touching the cache.
pub fn validate_digest(digest: &str) -> Result<()> {
    if let Some(hex_part) = digest.strip_prefix("sha256:") {
        if hex_part.len() == 64 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(());
        }
    }
    Err(RegistryError::InvalidManifest(format!(
        "invalid digest format: {digest}"
    )))
}

/// Validate a manifest reference before it is formatted into a
/// `/v2/<repo>/manifests/<reference>` URL: an OCI tag
/// (`[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`) or a digest (`<algorithm>:<encoded>`).
/// Anything else (`..`, `\`, `/`, `?`, `#`, `%`) would let the URL parser steer
/// the request to another tag or repository, whatever the caller built the
/// reference from.
fn validate_manifest_reference(reference: &str) -> Result<()> {
    let word = |s: &str, punctuation: &[u8]| {
        s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
    };
    let valid = match reference.split_once(':') {
        Some((algorithm, encoded)) => word(algorithm, b"+._-") && word(encoded, b"=_-"),
        None => reference.len() <= 128 && word(reference, b"._-"),
    };
    if valid {
        return Ok(());
    }
    Err(RegistryError::InvalidManifest(format!(
        "invalid manifest reference: {reference:?}"
    )))
}

/// HTTP client for an OCI Distribution registry.
pub struct RegistryClient {
    http: reqwest::Client,
    /// Separate client for body-bearing upload steps (no read timeout — see
    /// [`upload_http_client`]).
    upload_http: reqwest::Client,
    /// Base URL including scheme (e.g., "http://localhost:5000" or "https://registry.smolmachines.com").
    base_url: String,
    /// Optional Bearer token sent directly to the registry for authenticated requests.
    auth_token: Option<String>,
    /// Optional identity token exchanged with a registry token service after
    /// a `WWW-Authenticate: Bearer ...` challenge.
    /// Used for smolmachines registries (Auth0 JWT → token service → OCI bearer).
    identity_token: Option<String>,
    /// Optional Basic credentials (username, password) exchanged with the registry's
    /// own auth service after a `WWW-Authenticate: Bearer ...` challenge.
    /// Used for Docker Hub, GHCR, ECR, GCR, and any standard OCI registry.
    basic_credentials: Option<(String, String)>,
    /// Whether this registry's answer that a repository holds a blob may stand
    /// in for downloading it (see [`Self::vouching_for_blobs`]).
    vouches_for_blobs: bool,
    token_cache: Mutex<HashMap<TokenCacheKey, CachedToken>>,
    /// The most recent Bearer challenge received from this registry.
    ///
    /// Stored after each successful challenge exchange so that subsequent
    /// requests can attach a preemptive bearer token (cache hit → no 401 round
    /// trip). This is especially important for non-replayable streaming uploads,
    /// where a 401 on the PUT body cannot be retried.
    last_challenge: Mutex<Option<BearerChallenge>>,
    /// Set once this registry has asked for the username and password
    /// themselves (`WWW-Authenticate: Basic`), so later requests carry them
    /// from the start instead of being refused first.
    wants_basic: AtomicBool,
}

impl RegistryClient {
    /// Create a new client for the given registry base URL.
    pub fn new(base_url: String) -> Self {
        Self {
            http: http_client(Reach::Anywhere),
            upload_http: upload_http_client(Reach::Anywhere),
            base_url,
            auth_token: None,
            identity_token: None,
            basic_credentials: None,
            vouches_for_blobs: false,
            token_cache: Mutex::new(HashMap::new()),
            last_challenge: Mutex::new(None),
            wants_basic: AtomicBool::new(false),
        }
    }

    /// Refuse every connection to a name that resolves to an address on this
    /// host or a private network: the registry itself, its token service, and
    /// anywhere either redirects to. For a pull someone else asked for, from a
    /// registry the operator did not choose.
    ///
    /// The check is made on the lookup the connection uses, so a name whose
    /// answer changes between two lookups gains nothing. An address written
    /// out in a URL needs no lookup: the caller judges the registry's own, and
    /// redirects and token services on one are refused already.
    pub fn public_addresses_only(mut self) -> Self {
        self.http = http_client(Reach::Public);
        self.upload_http = upload_http_client(Reach::Public);
        self
    }

    // Blob redirects can end at a CDN. Only the configured registry can
    // request a new token, including when an upload body is replayed.
    fn challenge_origin(&self, url: &reqwest::Url) -> bool {
        reqwest::Url::parse(&self.base_url).is_ok_and(|base| base.origin() == url.origin())
    }

    /// Return the base URL this client is configured for.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Return the identity token, if one was configured via [`Self::with_identity_token`].
    ///
    /// Useful for inspecting whether the client is in upstream token-exchange mode
    /// (identity token path) vs direct bearer mode.
    pub fn identity_token(&self) -> Option<&str> {
        self.identity_token.as_deref()
    }

    /// Set a Bearer token for authenticated requests.
    pub fn with_token(mut self, token: String) -> Self {
        self.auth_token = Some(token);
        self
    }

    /// Set an identity token used only to fetch OCI bearer tokens from a
    /// registry token service. This token is not sent directly to the registry.
    pub fn with_identity_token(mut self, token: String) -> Self {
        self.identity_token = Some(token);
        self
    }

    /// Trust this registry's answer that a repository holds a blob, so a copy
    /// already on this host or a peer can serve the pull. Only for a registry
    /// the operator configured: any other registry could claim a blob it has
    /// never seen (another tenant's, by digest) and be handed the cached copy.
    pub fn vouching_for_blobs(mut self) -> Self {
        self.vouches_for_blobs = true;
        self
    }

    /// Whether [`Self::vouching_for_blobs`] was set.
    pub fn vouches_for_blobs(&self) -> bool {
        self.vouches_for_blobs
    }

    /// A fingerprint of the credential this client pulls with, so an
    /// authorization one caller earned is never reused for another.
    pub fn credential_fingerprint(&self) -> String {
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        for part in [
            self.auth_token.as_deref(),
            self.identity_token.as_deref(),
            self.basic_credentials
                .as_ref()
                .map(|(user, _)| user.as_str()),
            self.basic_credentials
                .as_ref()
                .map(|(_, password)| password.as_str()),
        ] {
            hash.update([u8::from(part.is_some())]);
            hash.update(part.unwrap_or_default().as_bytes());
            hash.update([0]);
        }
        format!("{:x}", hash.finalize())
    }

    /// Set Basic credentials for standard Docker/OCI registry Bearer challenge auth.
    ///
    /// These credentials are sent to the registry's own token endpoint when the
    /// registry returns `WWW-Authenticate: Bearer ...`. The resulting short-lived
    /// OCI bearer token is then used for the actual registry request.
    ///
    /// This is the standard path for Docker Hub, GHCR, ECR, GCR/Artifact Registry,
    /// ACR, Harbor, Quay, and any OCI-compliant registry. One that asks for
    /// `WWW-Authenticate: Basic ...` instead has no token endpoint and gets the
    /// credentials with each request.
    pub fn with_basic_credentials(mut self, username: String, password: String) -> Self {
        self.basic_credentials = Some((username, password));
        self
    }

    /// Whether this client sends no credentials: what it reads, anyone who can
    /// reach the registry can read.
    pub fn is_anonymous(&self) -> bool {
        self.auth_token.is_none()
            && self.identity_token.is_none()
            && self.basic_credentials.is_none()
    }

    /// Return the Basic credentials, if configured via [`Self::with_basic_credentials`].
    pub fn basic_credentials(&self) -> Option<(&str, &str)> {
        self.basic_credentials
            .as_ref()
            .map(|(u, p)| (u.as_str(), p.as_str()))
    }

    /// Check connectivity: `GET /v2/` must return 200.
    pub async fn ping(&self) -> Result<()> {
        let url = format!("{}/v2/", self.base_url);
        let resp = self
            .send_replayable(self.request(reqwest::Method::GET, &url))
            .await?;
        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }
        Ok(())
    }

    /// Check if a blob exists. Returns true if HEAD returns 200.
    pub async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let resp = self
            .send_replayable(self.request(reqwest::Method::HEAD, &url))
            .await?;
        Ok(resp.status() == reqwest::StatusCode::OK)
    }

    /// The size of a blob this repository holds, or `None` when the registry
    /// says it does not hold it (404). Any other answer is an error: a refused
    /// credential or a busy registry is not "the blob is gone".
    pub async fn blob_size(&self, repo: &str, digest: &str) -> Result<Option<u64>> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let resp = self
            .send_replayable(self.request(reqwest::Method::HEAD, &url))
            .await?;
        match resp.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::NOT_FOUND => return Ok(None),
            status => {
                return Err(RegistryError::ApiError {
                    status: status.as_u16(),
                    body: format!("asking whether {repo} holds {digest}"),
                })
            }
        }
        resp.headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .map(Some)
            .ok_or_else(|| RegistryError::ApiError {
                status: 200,
                body: format!("the registry did not say how large {digest} is"),
            })
    }

    /// Upload a blob using monolithic upload (POST + PUT).
    ///
    /// Returns the sha256 digest of the uploaded blob.
    pub async fn push_blob(&self, repo: &str, data: &[u8]) -> Result<String> {
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(data)));

        // Check if already present (skip upload).
        if self.blob_exists(repo, &digest).await? {
            tracing::debug!(digest = %digest, "blob already exists, skipping upload");
            return Ok(digest);
        }

        // Step 1: POST to initiate upload.
        let post_url = format!("{}/v2/{}/blobs/uploads/", self.base_url, repo);
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::POST, &post_url)
                    .header(CONTENT_LENGTH, 0),
            )
            .await?;

        if resp.status() != reqwest::StatusCode::ACCEPTED {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        // Get the upload URL from Location header.
        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| RegistryError::ApiError {
                status: 202,
                body: "upload accepted but missing Location header".into(),
            })?
            .to_string();

        // Resolve Location — validates same-origin for absolute URLs.
        let put_url = self.resolve_location(&location)?;

        // Step 2: PUT the blob data with digest.
        let separator = if put_url.contains('?') { "&" } else { "?" };
        let put_url = format!("{}{}digest={}", put_url, separator, digest);

        let resp = self
            .send_replayable(
                self.upload_request(reqwest::Method::PUT, &put_url, data.len() as u64)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(CONTENT_LENGTH, data.len())
                    .body(data.to_vec()),
            )
            .await?;

        if resp.status() != reqwest::StatusCode::CREATED {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        Ok(digest)
    }

    /// Download a blob by digest. Returns the raw bytes.
    ///
    /// NOTE: buffers entire blob in memory. For large artifacts, switch to
    /// streaming to disk with digest verification via `AsyncRead`.
    pub async fn pull_blob(&self, repo: &str, digest: &str) -> Result<Vec<u8>> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let resp = self
            .send_replayable(self.request(reqwest::Method::GET, &url))
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(digest.to_string()));
        }

        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        // Cap the in-memory buffer BEFORE hashing so a hostile registry can't
        // OOM the host by streaming an unbounded body ahead of the digest check.
        let data = read_body_capped(resp, MAX_BLOB_BYTES, "blob").await?;

        // Verify digest.
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&data)));
        if actual != digest {
            return Err(RegistryError::DigestMismatch {
                expected: digest.to_string(),
                actual,
            });
        }

        Ok(data)
    }

    /// Upload a blob from a streamed body with a pre-computed digest.
    ///
    /// Unlike `push_blob`, this does not buffer the entire blob in memory.
    /// The caller pre-computes the digest and provides a **body factory** that
    /// can produce a fresh `reqwest::Body` on each call. The factory may be
    /// called up to 3 times (initial attempt + 2 auth retries), so it must be
    /// able to reopen or rewind the source (e.g., reopen the file).
    ///
    /// The PUT request is routed through [`send_nonreplayable`], which guarantees
    /// that a 401 challenge is always handled correctly: the factory produces a
    /// fresh body for each retry, so no data is lost regardless of whether the
    /// preemptive token cache held the right scope.
    pub async fn push_blob_stream<F>(
        &self,
        repo: &str,
        digest: &str,
        size: u64,
        make_body: F,
    ) -> Result<()>
    where
        F: Fn() -> Result<reqwest::Body>,
    {
        validate_digest(digest)?;

        // Skip if already present.
        if self.blob_exists(repo, digest).await? {
            tracing::debug!(digest = %digest, "blob already exists, skipping upload");
            return Ok(());
        }

        // Step 1: POST to initiate upload (empty body — always replayable).
        let post_url = format!("{}/v2/{}/blobs/uploads/", self.base_url, repo);
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::POST, &post_url)
                    .header(CONTENT_LENGTH, 0),
            )
            .await?;

        if resp.status() != reqwest::StatusCode::ACCEPTED {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| RegistryError::ApiError {
                status: 202,
                body: "upload accepted but missing Location header".into(),
            })?
            .to_string();

        // Resolve Location — validates same origin for absolute URLs.
        let put_url = self.resolve_location(&location)?;
        let separator = if put_url.contains('?') { "&" } else { "?" };
        let put_url = format!("{}{}digest={}", put_url, separator, digest);

        // Step 2: PUT with streaming body via factory.
        // Content-Length is set explicitly — reqwest defaults to chunked transfer
        // encoding for streamed bodies, which some registries reject.
        // The factory is called once per attempt (preemptive + up to 2 retries).
        let base_req = self
            .upload_request(reqwest::Method::PUT, &put_url, size)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, size);

        let resp = self.send_nonreplayable(base_req, make_body).await?;

        if resp.status() != reqwest::StatusCode::CREATED {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        Ok(())
    }

    /// Upload a blob from a file, monolithically first, falling back to OCI
    /// **chunked** mode when the single-request upload is rejected.
    ///
    /// The monolithic PUT is one request carrying the whole blob, which some
    /// registry stacks cannot accept for large blobs: a proxy may cap the body
    /// (413), and a registry may enforce a deadline on receiving the request
    /// body — zot cuts the connection ~60 s in, so any blob that takes longer
    /// than that to transmit can NEVER go through in one request, regardless of
    /// client patience. Chunked mode keeps every request small enough to finish
    /// well inside any such window.
    ///
    /// The fallback triggers on transport errors and 5xx/413 — responses that
    /// say "this request couldn't be carried", not "you may not do this"
    /// (auth and 4xx client errors fail fast; retrying those differently
    /// cannot help).
    pub async fn push_blob_file(
        &self,
        repo: &str,
        digest: &str,
        path: &std::path::Path,
    ) -> Result<()> {
        let size = tokio::fs::metadata(path).await?.len();
        let stream_path = path.to_path_buf();
        let attempt = self
            .push_blob_stream(repo, digest, size, move || {
                let file = std::fs::File::open(&stream_path).map_err(RegistryError::from)?;
                let async_file = tokio::fs::File::from_std(file);
                let stream = tokio_util::io::ReaderStream::with_capacity(async_file, 256 * 1024);
                Ok(reqwest::Body::wrap_stream(stream))
            })
            .await;

        match attempt {
            Ok(()) => Ok(()),
            Err(
                e @ (RegistryError::Http(_)
                | RegistryError::ApiError {
                    status: 500..=599 | 413,
                    ..
                }),
            ) => {
                tracing::warn!(
                    digest = %digest,
                    size,
                    error = %e,
                    "monolithic blob upload rejected; retrying as a chunked upload"
                );
                self.push_blob_chunked(repo, digest, path, FALLBACK_CHUNK_SIZE)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    /// Upload a blob in OCI **chunked** mode: POST to open a session, one PATCH
    /// per chunk (`Content-Range: <start>-<end>`), then a final PUT carrying the
    /// whole-blob digest.
    ///
    /// Why this exists: a monolithic PUT sends the entire blob as one request
    /// body, which a proxy in front of the registry can reject — Cloudflare 413s
    /// a multi-hundred-MB upload. Chunking keeps every request under that cap.
    ///
    /// Each chunk is read into a buffered `Vec<u8>` (≤ `chunk_size`) and sent via
    /// [`send_replayable`], so every PATCH goes through the full auth path. That
    /// matters for large blobs: the OCI access token is short-lived (~5 min), and
    /// a multi-chunk upload can outlive it — per-chunk auth lets each request
    /// refresh the token instead of failing partway through.
    ///
    /// Reads from `path` rather than a body factory because chunking requires
    /// positioned reads, and reopening the file per attempt would not compose
    /// with the per-chunk retry.
    pub async fn push_blob_chunked(
        &self,
        repo: &str,
        digest: &str,
        path: &std::path::Path,
        chunk_size: usize,
    ) -> Result<()> {
        use tokio::io::AsyncReadExt;
        validate_digest(digest)?;

        if self.blob_exists(repo, digest).await? {
            tracing::debug!(digest = %digest, "blob already exists, skipping upload");
            return Ok(());
        }

        // Step 1: POST to open an upload session (empty body — replayable).
        let post_url = format!("{}/v2/{}/blobs/uploads/", self.base_url, repo);
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::POST, &post_url)
                    .header(CONTENT_LENGTH, 0),
            )
            .await?;
        if resp.status() != reqwest::StatusCode::ACCEPTED {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }
        let mut location = self.upload_location(&resp)?;

        // Step 2: PATCH contiguous chunks. The registry hands back a fresh upload
        // URL after each chunk; the next PATCH must target it.
        let mut file = tokio::fs::File::open(path).await?;
        let mut buf = vec![0u8; chunk_size.max(1)];
        let mut offset: u64 = 0;
        loop {
            // read() may return short — fill the chunk so all but the last are full.
            let mut filled = 0;
            while filled < buf.len() {
                let n = file.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            location = self.patch_chunk(&location, &buf[..filled], offset).await?;
            offset += filled as u64;
        }

        // Step 3: PUT (empty body) to close the session, carrying the digest.
        // The body is empty but the server commits the WHOLE blob before
        // responding, so the deadline is sized to the full blob, not the body.
        let separator = if location.contains('?') { "&" } else { "?" };
        let put_url = format!("{location}{separator}digest={digest}");
        let closed = self
            .send_replayable(
                self.upload_request(reqwest::Method::PUT, &put_url, offset)
                    .header(CONTENT_LENGTH, 0),
            )
            .await;
        let failure = match closed {
            Ok(resp) if resp.status() == reqwest::StatusCode::CREATED => return Ok(()),
            Ok(resp) => RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            },
            Err(e) => e,
        };
        // The answer to the close is not the last word on the blob. A registry
        // can take minutes to commit a large one, and a front end that gives up
        // on that request and sends it again to another instance gets "upload
        // unknown" from it once the first has committed: the blob is there and
        // the caller is told it is not. The blob is addressed by its digest,
        // which the registry checked when it committed, so finding it is proof.
        if matches!(self.blob_exists(repo, digest).await, Ok(true)) {
            tracing::warn!(
                digest = %digest,
                error = %failure,
                "closing the chunked upload failed, but the registry holds the blob; treating it as pushed"
            );
            return Ok(());
        }
        Err(failure)
    }

    /// Send one chunk of a chunked upload and return the URL for the next.
    ///
    /// An upload of ten gigabytes is over a thousand requests through whatever
    /// stands in front of the registry, and one of them failing must not cost
    /// the whole blob. A dropped connection or a 5xx says nothing about the
    /// chunk itself, so the registry is asked how many bytes the upload holds:
    /// the chunk either arrived, and the upload moves on, or it did not, and it
    /// is sent again. Any other answer, or any 4xx, ends the upload.
    async fn patch_chunk(&self, location: &str, chunk: &[u8], start: u64) -> Result<String> {
        let end = start + chunk.len() as u64 - 1;
        let mut location = location.to_string();
        let mut pause = CHUNK_RETRY_PAUSE;
        for attempt in 1.. {
            let sent = self
                .send_replayable(
                    self.upload_request(reqwest::Method::PATCH, &location, chunk.len() as u64)
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .header(CONTENT_RANGE, format!("{start}-{end}"))
                        .header(CONTENT_LENGTH, chunk.len())
                        .body(chunk.to_vec()),
                )
                .await;
            let failure = match sent {
                Ok(resp) if resp.status() == reqwest::StatusCode::ACCEPTED => {
                    return self.upload_location(&resp);
                }
                Ok(resp) => {
                    let failure = RegistryError::ApiError {
                        status: resp.status().as_u16(),
                        body: error_body(resp).await,
                    };
                    if !matches!(
                        failure,
                        RegistryError::ApiError {
                            status: 500..=599,
                            ..
                        }
                    ) {
                        return Err(failure);
                    }
                    failure
                }
                Err(e @ RegistryError::Http(_)) => e,
                Err(e) => return Err(e),
            };
            if attempt == CHUNK_ATTEMPTS {
                return Err(failure);
            }
            tracing::warn!(start, end, attempt, error = %failure, "a chunk of the upload failed; asking the registry where the upload stands");
            tokio::time::sleep(pause).await;
            pause *= 2;
            match self.upload_progress(&location).await {
                // An upload reports its last byte, so an empty one and one of a
                // single byte read the same; a first chunk is longer than that.
                Ok((1, next)) if start == 0 && chunk.len() > 1 => location = next,
                Ok((held, next)) if held == end + 1 => return Ok(next),
                Ok((held, next)) if held == start => location = next,
                Ok((held, _)) => {
                    return Err(RegistryError::ApiError {
                        status: 416,
                        body: format!(
                            "the upload holds {held} bytes after chunk {start}-{end} failed ({failure}); it cannot be continued"
                        ),
                    });
                }
                // The registry could not say either: send the chunk again. It
                // refuses a chunk that is out of place, so nothing is doubled.
                Err(_) => {}
            }
        }
        unreachable!("the loop returns on its last attempt")
    }

    /// How many bytes a chunked upload holds, and the URL to continue it at.
    async fn upload_progress(&self, location: &str) -> Result<(u64, String)> {
        let resp = self
            .send_replayable(self.request(reqwest::Method::GET, location))
            .await?;
        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }
        let last = resp
            .headers()
            .get(RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("bytes=").unwrap_or(v).strip_prefix("0-"))
            .and_then(|last| last.trim().parse::<i64>().ok())
            .ok_or_else(|| RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: "upload status without a Range header".into(),
            })?;
        let next = match resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
            Some(next) => self.resolve_location(next)?,
            None => location.to_string(),
        };
        Ok(((last + 1).max(0) as u64, next))
    }

    /// Extract and resolve the `Location` (next upload URL) from an upload-step
    /// response, enforcing same-origin.
    fn upload_location(&self, resp: &reqwest::Response) -> Result<String> {
        let loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| RegistryError::ApiError {
                status: 202,
                body: "upload step accepted but missing Location header".into(),
            })?;
        self.resolve_location(loc)
    }

    /// Download a blob as a byte stream, optionally resuming at `offset`.
    ///
    /// Returns the stream and the byte offset the body actually begins at: the
    /// requested `offset` when the registry honored the range (206), or 0 when it
    /// ignored the header and restarted the whole blob (200). A caller resuming a
    /// partial file MUST truncate it when 0 comes back, or it would concatenate a
    /// second copy onto the first and fail the digest check.
    ///
    /// Resuming matters for large layers: without it, a transfer that breaks near
    /// the end restarts from byte zero, so a registry dropping connections at a
    /// consistent point means the download never converges no matter how many
    /// times it is retried.
    ///
    /// Returns the stream after verifying the response status. The caller is
    /// responsible for digest verification (hash while writing to disk).
    pub async fn pull_blob_stream_from(
        &self,
        repo: &str,
        digest: &str,
        offset: u64,
    ) -> Result<(
        impl futures_util::Stream<Item = reqwest::Result<bytes::Bytes>>,
        u64,
    )> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let mut req = self.request(reqwest::Method::GET, &url);
        if offset > 0 {
            req = req.header(RANGE, format!("bytes={offset}-"));
        }
        let resp = self.send_replayable(req).await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(digest.to_string()));
        }

        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        let resumed_at = if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            offset
        } else {
            0
        };
        Ok((resp.bytes_stream(), resumed_at))
    }

    /// Download bytes `start..=end` of a blob.
    ///
    /// Returns `None` when the registry ignored the range and answered with the
    /// whole blob (200), so the caller can fall back to one stream instead of
    /// reading gigabytes it did not ask for. A 206 whose `Content-Range` starts
    /// anywhere but `start`, or whose body is not exactly the requested length,
    /// is an error: writing it at `start` would corrupt the file.
    pub async fn pull_blob_range(
        &self,
        repo: &str,
        digest: &str,
        start: u64,
        end: u64,
    ) -> Result<Option<bytes::Bytes>> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let req = self
            .request(reqwest::Method::GET, &url)
            .header(RANGE, format!("bytes={start}-{end}"));
        let resp = self.send_replayable(req).await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(digest.to_string()));
        }
        if resp.status() == reqwest::StatusCode::OK {
            return Ok(None);
        }
        if resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        let served_start = resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("bytes "))
            .and_then(|v| v.split('-').next())
            .and_then(|v| v.parse::<u64>().ok());
        if served_start != Some(start) {
            return Err(RegistryError::ApiError {
                status: 206,
                body: format!("asked for bytes from {start}, registry served {served_start:?}"),
            });
        }
        // Read only the bytes asked for: a registry that keeps sending past the
        // range is refused at the first byte too many, never buffered.
        let wanted = end - start + 1;
        let mut resp = resp;
        let mut body = bytes::BytesMut::with_capacity(wanted.min(64 * 1024 * 1024) as usize);
        let mut stall = crate::pull::StallGuard::new();
        while let Some(chunk) = resp.chunk().await? {
            stall.note(chunk.len(), digest, wanted)?;
            if body.len() as u64 + chunk.len() as u64 > wanted {
                return Err(RegistryError::ApiError {
                    status: 206,
                    body: format!("registry sent more than the {wanted} bytes asked for"),
                });
            }
            body.extend_from_slice(&chunk);
        }
        if body.len() as u64 != wanted {
            return Err(RegistryError::DownloadStalled {
                digest: digest.to_string(),
                received: body.len() as u64,
                total: wanted,
            });
        }
        Ok(Some(body.freeze()))
    }

    /// Download a blob as a byte stream from the beginning.
    ///
    /// Returns the stream after verifying the response status. The caller is
    /// responsible for digest verification (hash while writing to disk).
    pub async fn pull_blob_stream(
        &self,
        repo: &str,
        digest: &str,
    ) -> Result<impl futures_util::Stream<Item = reqwest::Result<bytes::Bytes>>> {
        validate_digest(digest)?;
        let url = format!("{}/v2/{}/blobs/{}", self.base_url, repo, digest);
        let resp = self
            .send_replayable(self.request(reqwest::Method::GET, &url))
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(digest.to_string()));
        }

        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        Ok(resp.bytes_stream())
    }

    /// The URL of `reference`'s manifest in `repo`, refusing a reference that
    /// is neither a tag nor a digest (see [`validate_manifest_reference`]).
    fn manifest_url(&self, repo: &str, reference: &str) -> Result<String> {
        validate_manifest_reference(reference)?;
        Ok(format!(
            "{}/v2/{}/manifests/{}",
            self.base_url, repo, reference
        ))
    }

    /// Upload a manifest for the given reference (tag or digest).
    pub async fn put_manifest(&self, repo: &str, reference: &str, manifest: &[u8]) -> Result<()> {
        // Honor the document's own `mediaType` so this also PUTs an image index
        // (the registry validates the Content-Type against the body's mediaType).
        let media_type = serde_json::from_slice::<serde_json::Value>(manifest)
            .ok()
            .and_then(|v| {
                v.get("mediaType")
                    .and_then(|m| m.as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| MANIFEST_MEDIA_TYPE.to_string());
        let url = self.manifest_url(repo, reference)?;
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::PUT, &url)
                    .header(CONTENT_TYPE, media_type)
                    .body(manifest.to_vec()),
            )
            .await?;

        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }
        Ok(())
    }

    /// Fetch a manifest by reference (tag or digest).
    pub async fn get_manifest(&self, repo: &str, reference: &str) -> Result<Vec<u8>> {
        let url = self.manifest_url(repo, reference)?;
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::GET, &url)
                    .header(ACCEPT, MANIFEST_MEDIA_TYPE),
            )
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(format!(
                "{}:{}",
                repo, reference
            )));
        }

        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        // Detect OCI image indexes and Docker manifest lists — smolvm artifacts are
        // always single-manifest; an index means the caller referenced a multi-arch
        // Docker image rather than a .smolmachine artifact.
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if content_type.contains("application/vnd.oci.image.index.v1+json")
            || content_type.contains("application/vnd.docker.distribution.manifest.list.v2+json")
        {
            return Err(RegistryError::InvalidManifest(
                "OCI image indexes (multi-arch manifests) are not supported; \
                 this reference points to a Docker image, not a .smolmachine artifact"
                    .into(),
            ));
        }

        read_body_capped(resp, MAX_MANIFEST_BYTES, "manifest").await
    }

    /// The content digest the registry reports for `reference` (a tag or
    /// digest), from a HEAD request: one authorized round-trip, no body, and on
    /// Docker Hub not counted against the pull rate limit. The digest is of the
    /// document the tag points to, an image index for a multi-arch image.
    pub async fn head_manifest_digest(&self, repo: &str, reference: &str) -> Result<String> {
        let url = self.manifest_url(repo, reference)?;
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::HEAD, &url)
                    .header(ACCEPT, IMAGE_MANIFEST_ACCEPT),
            )
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(format!("{repo}:{reference}")));
        }
        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: String::new(),
            });
        }
        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| {
                RegistryError::InvalidManifest(format!(
                    "{repo}:{reference}: no Docker-Content-Digest in the manifest HEAD response"
                ))
            })?;
        validate_digest(&digest)?;
        // A digest reference must come back as itself.
        if reference.starts_with("sha256:") && digest != reference {
            return Err(RegistryError::DigestMismatch {
                expected: reference.to_string(),
                actual: digest,
            });
        }
        Ok(digest)
    }

    /// Fetch a manifest OR image index by reference, returning the raw bytes and
    /// the document's media type. Unlike [`get_manifest`], this accepts (and does
    /// not reject) an image index — the caller decides whether to resolve it to a
    /// platform manifest. Used by `pull` for multi-arch fan-out.
    pub async fn get_manifest_raw(&self, repo: &str, reference: &str) -> Result<(Vec<u8>, String)> {
        let url = self.manifest_url(repo, reference)?;
        let resp = self
            .send_replayable(
                self.request(reqwest::Method::GET, &url)
                    // Advertise the index types so the registry hands back an
                    // index as an index (not a server-side-selected manifest),
                    // and the Docker types so a Docker-pushed image is not
                    // downgraded to schema 1.
                    .header(ACCEPT, IMAGE_MANIFEST_ACCEPT),
            )
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(RegistryError::BlobNotFound(format!(
                "{}:{}",
                repo, reference
            )));
        }
        if !resp.status().is_success() {
            return Err(RegistryError::ApiError {
                status: resp.status().as_u16(),
                body: error_body(resp).await,
            });
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // Cap the buffered manifest/index BEFORE the digest check below.
        let data = read_body_capped(resp, MAX_MANIFEST_BYTES, "manifest").await?;

        // When the reference is a content digest (e.g. an image-index entry being
        // resolved to its platform manifest), the bytes MUST hash to it — else a
        // malicious or MITM'd registry could swap manifest content while keeping
        // the digest the caller trusted. Tags are mutable and carry no such
        // guarantee, so only digest references are verifiable here. Mirrors the
        // check `pull_blob` already performs for blobs.
        if reference.starts_with("sha256:") {
            let actual = format!("sha256:{}", hex::encode(Sha256::digest(&data)));
            if actual != reference {
                return Err(RegistryError::DigestMismatch {
                    expected: reference.to_string(),
                    actual,
                });
            }
        }

        Ok((data, content_type))
    }

    /// Fetch the manifest at `reference`, resolving an OCI image index to THIS
    /// machine's host-platform entry (Docker-style fan-out), and return the
    /// single-platform manifest bytes. Shared by `pull` and `inspect` so both
    /// resolve a multi-arch tag identically (a plain manifest passes through).
    pub async fn get_manifest_resolved(&self, repo: &str, reference: &str) -> Result<Vec<u8>> {
        // The guest is always Linux; only the architecture varies by host.
        let platform = OciPlatform {
            os: "linux".to_string(),
            architecture: OciPlatform::current().architecture,
            variant: None,
        };
        self.get_manifest_resolved_platform(repo, reference, &platform)
            .await
    }

    /// Like [`get_manifest_resolved`], but resolves an OCI image index to the
    /// CALLER's `platform` instead of this host's. Needed when the consumer is
    /// not the local machine — e.g. `pack create --oci-platform linux/amd64`
    /// sizing a build VM on an arm64 host.
    pub async fn get_manifest_resolved_platform(
        &self,
        repo: &str,
        reference: &str,
        platform: &OciPlatform,
    ) -> Result<Vec<u8>> {
        Ok(self
            .get_manifest_resolved_with_reference_digest(repo, reference, platform)
            .await?
            .0)
    }

    /// Resolve a platform manifest and retain the original registry document's
    /// digest (the index for a multi-platform reference), from the same fetch.
    pub async fn get_manifest_resolved_with_reference_digest(
        &self,
        repo: &str,
        reference: &str,
        platform: &OciPlatform,
    ) -> Result<(Vec<u8>, String)> {
        // The two fields that tell an index from a manifest, and nothing else.
        // The document is whatever the registry sent, and a `serde_json::Value`
        // of one made of tiny values is a hundred times its size (gigabytes at
        // `MAX_MANIFEST_BYTES`); fields not named here are skipped unbuilt.
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct IndexProbe {
            media_type: Option<String>,
            manifests: Option<serde::de::IgnoredAny>,
        }

        let (doc_bytes, content_type) = self.get_manifest_raw(repo, reference).await?;
        let reference_digest = format!("sha256:{}", hex::encode(Sha256::digest(&doc_bytes)));

        let is_index = content_type.contains(INDEX_MEDIA_TYPE)
            || serde_json::from_slice::<IndexProbe>(&doc_bytes).is_ok_and(|doc| {
                doc.manifests.is_some() || doc.media_type.as_deref() == Some(INDEX_MEDIA_TYPE)
            });
        if !is_index {
            return Ok((doc_bytes, reference_digest));
        }

        let index: OciIndex = serde_json::from_slice(&doc_bytes)?;
        // Match the requested platform strictly on os+architecture. A
        // wrong/missing `os` is bad index data and must fail loudly (the error
        // below lists what was published) rather than be silently tolerated.
        // Variants (e.g. arm/v7) are not distinguished, matching the guest's
        // own platform selection.
        let want = platform.label();
        let entry = index
            .manifests
            .iter()
            .find(|m| {
                m.platform
                    .as_ref()
                    .is_some_and(|p| p.os == platform.os && p.architecture == platform.architecture)
            })
            .ok_or_else(|| {
                let available: Vec<String> = index
                    .manifests
                    .iter()
                    .filter_map(|m| m.platform.as_ref().map(|p| p.label()))
                    .collect();
                RegistryError::InvalidManifest(format!(
                    "no {want} build available for this machine; the registry has: {}",
                    if available.is_empty() {
                        "(none)".into()
                    } else {
                        available.join(", ")
                    }
                ))
            })?;
        // The entry comes from the registry and is fetched as a manifest
        // reference. `get_manifest_raw` verifies content only for a digest
        // reference, so anything else here (a tag, another algorithm) would be
        // a name the registry can move under a digest-pinned index.
        validate_digest(&entry.digest)?;
        tracing::info!(platform = %want, digest = %entry.digest, "selected index entry");
        Ok((
            self.get_manifest_raw(repo, &entry.digest).await?.0,
            reference_digest,
        ))
    }

    /// List the repositories in this registry via the OCI catalog endpoint
    /// (`GET /v2/_catalog`), following `Link: rel="next"` pagination.
    ///
    /// Note: `_catalog` is OPTIONAL in the distribution spec and is commonly
    /// disabled or access-restricted (Docker Hub does not expose a registry-wide
    /// catalog at all). Such registries answer `404`/`401`, surfaced here as an
    /// [`RegistryError::ApiError`] the caller can translate into a hint that this
    /// registry doesn't support catalog listing.
    pub async fn list_repositories(&self) -> Result<Vec<String>> {
        #[derive(serde::Deserialize)]
        struct Catalog {
            #[serde(default, deserialize_with = "deserialize_null_default")]
            repositories: Vec<String>,
        }

        // First page is the plain endpoint; subsequent pages come from the
        // registry-supplied `Link` header (already query-encoded), so we resolve
        // each against the base and stop when no `rel="next"` is offered.
        let mut next = Some(format!("{}/v2/_catalog", self.base_url));
        let mut repos = Vec::new();
        // Bound the walk so a misbehaving registry can't loop us forever.
        for _ in 0..1000 {
            let Some(url) = next.take() else { break };
            let resp = self
                .send_replayable(self.request(reqwest::Method::GET, &url))
                .await?;
            if !resp.status().is_success() {
                return Err(RegistryError::ApiError {
                    status: resp.status().as_u16(),
                    body: error_body(resp).await,
                });
            }
            next = resp
                .headers()
                .get(LINK)
                .and_then(|v| v.to_str().ok())
                .and_then(Self::parse_next_link)
                .map(|rel| self.resolve_location(&rel))
                .transpose()?;
            let page: Catalog = serde_json::from_slice(&resp.bytes().await?)?;
            repos.extend(page.repositories);
        }
        Ok(repos)
    }

    /// List the tags for a repository (`GET /v2/<repo>/tags/list`), following
    /// `Link: rel="next"` pagination.
    ///
    /// Unlike the catalog endpoint this is near-universally supported, since it
    /// only requires `repository:<repo>:pull` scope.
    pub async fn list_tags(&self, repo: &str) -> Result<Vec<String>> {
        #[derive(serde::Deserialize)]
        struct TagList {
            #[serde(default, deserialize_with = "deserialize_null_default")]
            tags: Vec<String>,
        }

        let mut next = Some(format!("{}/v2/{}/tags/list", self.base_url, repo));
        let mut tags = Vec::new();
        for _ in 0..1000 {
            let Some(url) = next.take() else { break };
            let resp = self
                .send_replayable(self.request(reqwest::Method::GET, &url))
                .await?;

            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(RegistryError::BlobNotFound(repo.to_string()));
            }
            if !resp.status().is_success() {
                return Err(RegistryError::ApiError {
                    status: resp.status().as_u16(),
                    body: error_body(resp).await,
                });
            }

            next = resp
                .headers()
                .get(LINK)
                .and_then(|v| v.to_str().ok())
                .and_then(Self::parse_next_link)
                .map(|rel| self.resolve_location(&rel))
                .transpose()?;
            let page: TagList = serde_json::from_slice(&resp.bytes().await?)?;
            tags.extend(page.tags);
        }
        Ok(tags)
    }

    /// Extract the `rel="next"` URL reference from an RFC 5988 `Link` header.
    ///
    /// The distribution spec formats pagination as `<url>; rel="next"`; we return
    /// the bracketed URL (which may be relative and query-encoded) for the caller
    /// to resolve against the registry base.
    fn parse_next_link(header: &str) -> Option<String> {
        // A Link header may hold several comma-separated entries; pick the one
        // whose params mark it rel="next".
        for entry in header.split(',') {
            let mut parts = entry.split(';');
            let Some(url_part) = parts.next() else {
                continue;
            };
            let is_next = parts.any(|p| {
                let p = p.trim().to_ascii_lowercase();
                p == "rel=\"next\"" || p == "rel=next"
            });
            if !is_next {
                continue;
            }
            let url = url_part
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>');
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
        None
    }

    /// Resolve a Location header value against the registry base URL.
    ///
    /// Relative paths (with or without a leading `/`) are resolved via
    /// `Url::join`. Absolute `http(s)://` URLs are parsed and checked against
    /// the base origin (scheme + host + port).
    ///
    /// Cross-origin upload locations are rejected. Registries that return signed
    /// storage URLs (S3, GCS) would need an explicit policy allowance here.
    fn resolve_location(&self, location: &str) -> Result<String> {
        let base = reqwest::Url::parse(&self.base_url).map_err(|e| RegistryError::ApiError {
            status: 202,
            body: format!("client base URL is not valid: {e}"),
        })?;

        let resolved = if location.starts_with("http://") || location.starts_with("https://") {
            reqwest::Url::parse(location).map_err(|e| RegistryError::ApiError {
                status: 202,
                body: format!("Location is not a valid URL '{location}': {e}"),
            })?
        } else {
            // Relative path (with or without leading slash): join against base.
            base.join(location).map_err(|e| RegistryError::ApiError {
                status: 202,
                body: format!("Location is not a valid relative path '{location}': {e}"),
            })?
        };

        // Enforce same-origin (scheme + host + port).
        if resolved.origin() != base.origin() {
            return Err(RegistryError::ApiError {
                status: 202,
                body: format!(
                    "Location points to a different origin ('{}'), expected '{}'",
                    resolved.origin().unicode_serialization(),
                    base.origin().unicode_serialization(),
                ),
            });
        }

        Ok(resolved.to_string())
    }

    /// Extract the registry hostname from `base_url` (strips scheme).
    ///
    /// `"https://registry-1.docker.io"` → `"registry-1.docker.io"`
    fn registry_host(&self) -> &str {
        self.base_url.split("//").nth(1).unwrap_or(&self.base_url)
    }

    /// Build a request with optional auth header.
    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        let mut req = self.http.request(method, url);
        if let Some(ref token) = self.auth_token {
            req = req.bearer_auth(token);
        }
        req
    }

    /// Build an upload-step request: no read timeout (an upload's socket is
    /// silent until the server commits the body), bounded instead by a
    /// whole-request deadline sized to `body_len` so a stalled transfer still
    /// fails while a slow-but-progressing one runs to completion.
    fn upload_request(
        &self,
        method: reqwest::Method,
        url: &str,
        body_len: u64,
    ) -> reqwest::RequestBuilder {
        let deadline = UPLOAD_TIMEOUT_FLOOR + Duration::from_secs(body_len / UPLOAD_MIN_RATE);
        let mut req = self.upload_http.request(method, url).timeout(deadline);
        if let Some(ref token) = self.auth_token {
            req = req.bearer_auth(token);
        }
        req
    }

    /// Send a cloneable (replayable) request through the full OCI auth protocol.
    ///
    /// Use this for requests whose body can be replayed (GET, HEAD, POST with
    /// empty body, PUT with a buffered `Vec<u8>`). For streaming bodies that
    /// cannot be cloned, use [`send_nonreplayable`] with a body factory instead.
    ///
    /// Protocol steps:
    ///  1. Attach a preemptive bearer from the `last_challenge` cache if available
    ///     (optimization — skips the 401 round trip for warm-cache requests).
    ///  2. Send; if not 401, return immediately.
    ///  3. Parse `WWW-Authenticate`; exchange credentials for a token
    ///     (`get_token(false)` — returns cached token if still valid).
    ///  4. First retry with that token (uses the pre-cloned builder).
    ///  5. If still 401: force-evict the cache entry, fetch a genuinely fresh
    ///     token (`get_token(true)`), second retry.
    ///  6. No third attempt — a freshly-fetched token that is also rejected means
    ///     the credentials themselves are wrong.
    async fn send_replayable(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        // Clone BEFORE applying the preemptive bearer so that retry clones
        // start clean. If we cloned after bearer_auth, every subsequent
        // `.bearer_auth(new_token)` call would produce a doubled Authorization
        // header ("Bearer stale, Bearer fresh"), which breaks header matching.
        let first_retry = req.try_clone();
        let second_retry = req.try_clone();

        // Step 1: attach a preemptive bearer to the initial send only.
        // A valid cached token skips the 401 round trip — especially important
        // for non-replayable streaming PUT bodies that cannot be replayed.
        let (initial_req, sent_basic) = self.with_known_auth(req);

        // Step 2: send.
        let resp = send_connecting(initial_req).await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED || !self.challenge_origin(resp.url())
        {
            return Ok(resp);
        }

        // If we already have a static bearer, the registry is rejecting the token
        // itself — no challenge exchange will help.
        if self.auth_token.is_some() {
            return Ok(resp);
        }

        let Some(www_auth) = challenge_header(resp.headers()) else {
            return Ok(resp);
        };

        if is_basic_challenge(www_auth) {
            // Refused with the credentials themselves: nothing else to try.
            if sent_basic {
                return Ok(resp);
            }
            let (username, password) = self.basic_login()?;
            let retry = first_retry.ok_or_else(|| RegistryError::Authentication {
                message: "registry asked a non-replayable request for credentials".into(),
            })?;
            return Ok(send_connecting(retry.basic_auth(username, Some(password))).await?);
        }

        let challenge = BearerChallenge::parse(www_auth)?;

        // Steps 3–4: exchange credentials → first retry.
        let token = self.get_token(&challenge, false).await?;
        let first_retry = first_retry.ok_or_else(|| RegistryError::Authentication {
            message: "registry challenged a non-replayable request; \
                      ensure credentials are warm before streaming uploads"
                .into(),
        })?;
        let resp = send_connecting(first_retry.bearer_auth(token)).await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED || !self.challenge_origin(resp.url())
        {
            return Ok(resp);
        }

        // Step 5: force-evict and fetch a genuinely fresh token → second retry.
        let token = self.get_token(&challenge, true).await?;
        let second_retry = second_retry.ok_or_else(|| RegistryError::Authentication {
            message: "registry challenged a non-replayable request on second attempt".into(),
        })?;
        Ok(send_connecting(second_retry.bearer_auth(token)).await?)
    }

    /// Send a non-replayable request (e.g., a streaming PUT body) with full auth retry support.
    ///
    /// Unlike [`send_replayable`], this method does not rely on `try_clone()` of a
    /// pre-built body. Instead, the caller supplies a **factory** that produces a
    /// fresh `reqwest::Body` on each call. The factory may be invoked up to 3 times.
    ///
    /// Protocol steps:
    ///  1. Attach a preemptive bearer from `last_challenge` cache if available
    ///     (optimization for the common warm-cache case; may have wrong scope).
    ///  2. Call factory for a fresh body; send.
    ///  3. On 401: parse the challenge from *this specific request* (correct scope),
    ///     fetch/cache a token, call factory again, retry.
    ///  4. On second 401: force-evict the cache entry, fresh token, factory again, final retry.
    ///
    /// Correctness is guaranteed by the challenge from step 3, not by the preemptive
    /// hint from step 1. A wrong-scope preemptive token just costs one extra round trip.
    async fn send_nonreplayable<F>(
        &self,
        req: reqwest::RequestBuilder,
        make_body: F,
    ) -> Result<reqwest::Response>
    where
        F: Fn() -> Result<reqwest::Body>,
    {
        // Clone the body-less base builder for retries before attaching auth or body.
        // try_clone() returns None only for builders that already hold a non-replayable
        // streaming body — callers of send_nonreplayable must not pre-attach a body.
        let clone_err = || RegistryError::Authentication {
            message: "send_nonreplayable called with a non-cloneable request builder; \
                      attach the body via the factory, not before calling this method"
                .into(),
        };
        let retry1 = req.try_clone().ok_or_else(clone_err)?;
        let retry2 = req.try_clone().ok_or_else(clone_err)?;

        // Step 1: attach preemptive bearer (optimization — wrong scope → extra 401, not corruption).
        let (initial, sent_basic) = self.with_known_auth(req);

        // Step 2: send with a fresh body from the factory.
        let resp = initial.body(make_body()?).send().await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED || !self.challenge_origin(resp.url())
        {
            return Ok(resp);
        }

        // Static auth_token rejected — challenge exchange won't help.
        if self.auth_token.is_some() {
            return Ok(resp);
        }

        let Some(www_auth) = challenge_header(resp.headers()) else {
            return Ok(resp);
        };

        if is_basic_challenge(www_auth) {
            if sent_basic {
                return Ok(resp);
            }
            let (username, password) = self.basic_login()?;
            let retry = retry1.basic_auth(username, Some(password));
            return Ok(retry.body(make_body()?).send().await?);
        }

        let challenge = BearerChallenge::parse(www_auth)?;

        // Step 3: token for the scope this request actually needs, fresh body.
        let token = self.get_token(&challenge, false).await?;
        let resp = retry1.bearer_auth(token).body(make_body()?).send().await?;
        if resp.status() != reqwest::StatusCode::UNAUTHORIZED || !self.challenge_origin(resp.url())
        {
            return Ok(resp);
        }

        // Step 4: force-evict stale cache entry, genuinely fresh token, final body.
        let token = self.get_token(&challenge, true).await?;
        Ok(retry2.bearer_auth(token).body(make_body()?).send().await?)
    }

    /// Attach what this registry is already known to take: a cached bearer
    /// token, or the credentials themselves where it asked for those. Returns
    /// whether the credentials themselves were attached.
    fn with_known_auth(&self, req: reqwest::RequestBuilder) -> (reqwest::RequestBuilder, bool) {
        if let Some(token) = self.preemptive_token() {
            return (req.bearer_auth(token), false);
        }
        match &self.basic_credentials {
            Some((username, password))
                if self.auth_token.is_none() && self.wants_basic.load(Ordering::Relaxed) =>
            {
                (req.basic_auth(username, Some(password)), true)
            }
            _ => (req, false),
        }
    }

    /// The credentials to send to the registry itself, which has just asked for
    /// them with a `Basic` challenge. Only over HTTPS, or to a registry on this
    /// host: they are a password, not a short-lived token.
    fn basic_login(&self) -> Result<(&str, &str)> {
        let Some(credentials) = self.basic_credentials() else {
            return Err(RegistryError::Authentication {
                message: "the registry asks for a username and password, and none are configured"
                    .into(),
            });
        };
        let private = reqwest::Url::parse(&self.base_url)
            .is_ok_and(|base| base.scheme() == "https" || is_loopback_url(&base));
        if !private {
            return Err(RegistryError::Authentication {
                message: format!(
                    "refusing to send a password to a non-HTTPS registry: {}",
                    self.base_url
                ),
            });
        }
        self.wants_basic.store(true, Ordering::Relaxed);
        Ok(credentials)
    }

    /// Fetch (or return a cached) OCI bearer token for the given challenge.
    ///
    /// If `force_refresh` is true the cache entry for this challenge is evicted
    /// first, guaranteeing a fresh token from the token service. This is used
    /// on the second 401 retry, when a cached token has just proven invalid.
    /// Refuse a token realm a registry could use to reach what it may not: a
    /// plain-http realm for an https registry, or a local or private address
    /// for a registry that is not itself on one. Every credential branch, and
    /// the anonymous one, sends its request to the realm.
    fn validate_realm_destination(&self, realm: &reqwest::Url) -> Result<()> {
        let base = reqwest::Url::parse(&self.base_url).ok();
        if base.as_ref().is_some_and(|base| base.scheme() == "https") && realm.scheme() != "https" {
            return Err(RegistryError::Authentication {
                message: format!("refusing a non-HTTPS token realm: {}", realm.as_str()),
            });
        }
        if is_internal_url(realm) && !base.as_ref().is_some_and(is_internal_url) {
            return Err(RegistryError::Authentication {
                message: format!(
                    "refusing a token realm on a local or private address: {}",
                    realm.as_str()
                ),
            });
        }
        Ok(())
    }

    async fn get_token(&self, challenge: &BearerChallenge, force_refresh: bool) -> Result<String> {
        let key = TokenCacheKey {
            realm: challenge.realm.clone(),
            service: challenge.service.clone(),
            scope: challenge.scope.clone(),
        };

        {
            let mut cache = self
                .token_cache
                .lock()
                .map_err(|_| RegistryError::Authentication {
                    message: "registry token cache lock poisoned".into(),
                })?;
            if force_refresh {
                cache.remove(&key);
            } else if let Some(cached) = cache.get(&key) {
                if cached.is_valid() {
                    return Ok(cached.token.clone());
                }
                // Stale entry — fall through to fetch a fresh token.
            }
        }

        let mut url =
            reqwest::Url::parse(&challenge.realm).map_err(|e| RegistryError::Authentication {
                message: format!("invalid token service realm: {e}"),
            })?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(service) = &challenge.service {
                pairs.append_pair("service", service);
            }
            if let Some(scope) = &challenge.scope {
                pairs.append_pair("scope", scope);
            }
        }

        self.validate_realm_destination(&url)?;
        let req = self.http.get(url.clone());
        let resp = if let Some(identity_token) = &self.identity_token {
            // smolmachines path: upstream JWT exchanged with the token service.
            send_connecting(req.bearer_auth(identity_token)).await?
        } else if let Some((username, password)) = &self.basic_credentials {
            // Standard Docker/OCI path: Basic credentials sent to the registry's
            // own auth service.
            //
            // Security checks before sending the PAT:
            // 1. HTTPS-only: never send credentials to a plaintext endpoint.
            // 2. Realm host allowlist for known registries: a compromised registry
            //    could serve a valid HTTPS WWW-Authenticate challenge pointing to an
            //    attacker-controlled token service. For known registries we verify the
            //    realm host matches the expected auth service.
            if url.scheme() != "https" {
                return Err(RegistryError::Authentication {
                    message: format!(
                        "refusing Basic credentials for non-HTTPS realm: {}",
                        url.as_str()
                    ),
                });
            }
            validate_realm_host(self.registry_host(), &url)?;
            send_connecting(req.basic_auth(username, Some(password))).await?
        } else {
            // Anonymous token request — works for public repositories.
            send_connecting(req).await?
        };

        if !resp.status().is_success() {
            return Err(RegistryError::Authentication {
                message: format!(
                    "token service returned {}: {}",
                    resp.status(),
                    error_body(resp).await
                ),
            });
        }

        // A token is often fetched inside a blob request, under that blob's
        // download lock, so its body gets a deadline as a whole too.
        let token_response: TokenResponse = tokio::time::timeout(SHORT_BODY_TIMEOUT, resp.json())
            .await
            .map_err(|_| RegistryError::Authentication {
                message: "token service did not finish its response in time".into(),
            })??;
        let token = token_response
            .token
            .or(token_response.access_token)
            .ok_or_else(|| RegistryError::Authentication {
                message: "token service response did not include token".into(),
            })?;
        // Refused before it is cached or persisted: a cached token is attached
        // to every later request, and this one would fail each of them.
        if !token_store::sendable(&token) {
            return Err(RegistryError::Authentication {
                message: "token service returned a token that cannot be sent in a header".into(),
            });
        }

        // Store the raw server-reported expiry. The 30-second safety buffer
        // is applied only in `CachedToken::is_valid()`, not here, so that
        // short-lived tokens (< 30 s) are immediately stale rather than
        // producing expires_at = None (which means "valid forever").
        let expires_at = token_response
            .expires_in
            .map(|secs| Instant::now() + Duration::from_secs(secs));

        self.token_cache
            .lock()
            .map_err(|_| RegistryError::Authentication {
                message: "registry token cache lock poisoned".into(),
            })?
            .insert(
                key,
                CachedToken {
                    token: token.clone(),
                    expires_at,
                },
            );

        // Record the challenge so future requests can attach a preemptive bearer
        // token without waiting for a 401 round trip (especially important for
        // non-replayable streaming uploads).
        if let Ok(mut lc) = self.last_challenge.lock() {
            *lc = Some(challenge.clone());
        }

        // Persist pull tokens so the NEXT process can also attach a preemptive
        // bearer. The in-memory cache above only helps within one process, and
        // the CLI is a fresh process per command, so without this every
        // `machine run` pays the full challenge exchange again. Push scopes and
        // tokens without a server-reported expiry are deliberately not written.
        if self.base_url.starts_with("https://")
            && challenge
                .scope
                .as_deref()
                .is_some_and(token_store::scope_is_pull_only)
        {
            if let (Some(secs), Ok(now)) = (
                token_response.expires_in,
                SystemTime::now().duration_since(UNIX_EPOCH),
            ) {
                token_store::save(
                    &self.base_url,
                    &self.identity_fingerprint(),
                    &token_store::PersistedToken {
                        realm: challenge.realm.clone(),
                        service: challenge.service.clone(),
                        scope: challenge.scope.clone(),
                        token: token.clone(),
                        expires_at_unix: now.as_secs().saturating_add(secs),
                    },
                );
            }
        }

        Ok(token)
    }

    /// Return a valid cached bearer token from the most recent challenge exchange,
    /// or `None` if the cache is empty, the entry is stale, or `auth_token` is set
    /// (in which case `request()` already attaches the static bearer).
    ///
    /// Called at the top of `send_replayable()` to skip the 401 round trip for
    /// authenticated operations — particularly important for streaming PUT bodies
    /// that cannot be retried after a 401.
    fn preemptive_token(&self) -> Option<String> {
        // Static auth_token is always attached by request() — no preemptive needed.
        if self.auth_token.is_some() {
            return None;
        }
        // A fresh process has no challenge yet. If an earlier process
        // persisted a still-valid pull token for this registry and identity,
        // replay it into the in-memory cache first.
        if self.last_challenge.lock().ok()?.is_none() {
            self.restore_persisted_token();
        }
        let challenge = self.last_challenge.lock().ok()?.as_ref()?.clone();
        let cache = self.token_cache.lock().ok()?;
        let key = TokenCacheKey {
            realm: challenge.realm,
            service: challenge.service,
            scope: challenge.scope,
        };
        let cached = cache.get(&key)?;
        if cached.is_valid() {
            Some(cached.token.clone())
        } else {
            None
        }
    }

    /// Load the newest still-valid persisted pull token for this registry and
    /// identity into `token_cache` and `last_challenge`, as if this process had
    /// already done the challenge exchange. Best-effort: on any miss the normal
    /// 401 flow runs. A token persisted for a different repository scope is
    /// harmless, the registry answers 401 and the normal exchange follows,
    /// which is exactly what would have happened with no preemptive bearer.
    fn restore_persisted_token(&self) {
        let Some(entry) = token_store::load_any(&self.base_url, &self.identity_fingerprint())
        else {
            return;
        };
        let Some(expires_at) = entry.expires_at_instant() else {
            return;
        };
        if let Ok(mut cache) = self.token_cache.lock() {
            cache.insert(
                TokenCacheKey {
                    realm: entry.realm.clone(),
                    service: entry.service.clone(),
                    scope: entry.scope.clone(),
                },
                CachedToken {
                    token: entry.token,
                    expires_at: Some(expires_at),
                },
            );
        }
        if let Ok(mut lc) = self.last_challenge.lock() {
            if lc.is_none() {
                *lc = Some(BearerChallenge {
                    realm: entry.realm,
                    service: entry.service,
                    scope: entry.scope,
                });
            }
        }
    }

    /// Fingerprint of this client's credentials for the persisted token store,
    /// so entries are keyed per identity.
    fn identity_fingerprint(&self) -> String {
        token_store::identity_fingerprint(
            self.auth_token.as_deref(),
            self.identity_token.as_deref(),
            self.basic_credentials.as_ref(),
        )
    }
}

/// Validate the realm host against an allowlist of known registries.
///
/// For registries whose auth host is well-known, a compromised registry could
/// send a valid HTTPS `WWW-Authenticate` challenge pointing to an attacker's
/// token service. This check prevents PAT exfiltration in that scenario.
///
/// Unknown registries are not checked — we cannot enumerate every self-hosted
/// registry's auth topology. The HTTPS-only guard in the caller handles those.
fn validate_realm_host(registry_host: &str, realm_url: &reqwest::Url) -> Result<()> {
    let realm_host = realm_url.host_str().unwrap_or("");

    // Map known registry API hosts to their expected auth service host.
    let expected_auth_host: Option<&str> = match registry_host {
        "registry-1.docker.io" => Some("auth.docker.io"),
        "ghcr.io" => Some("ghcr.io"),
        "quay.io" => Some("quay.io"),
        // ECR: auth endpoint is on *.amazonaws.com — allow any amazonaws.com subdomain.
        h if h.ends_with(".amazonaws.com") => {
            if realm_host.ends_with(".amazonaws.com") {
                return Ok(());
            }
            return Err(RegistryError::Authentication {
                message: format!(
                    "ECR realm host '{realm_host}' is not on amazonaws.com (registry: {registry_host})"
                ),
            });
        }
        // GCR / Artifact Registry: auth is on oauth2.googleapis.com or the same host.
        h if h == "gcr.io" || h.ends_with(".gcr.io") || h.ends_with(".pkg.dev") => {
            if realm_host == "oauth2.googleapis.com"
                || realm_host.ends_with(".gcr.io")
                || realm_host.ends_with(".pkg.dev")
            {
                return Ok(());
            }
            return Err(RegistryError::Authentication {
                message: format!(
                    "GCR realm host '{realm_host}' is not on googleapis.com or gcr.io (registry: {registry_host})"
                ),
            });
        }
        _ => None,
    };

    if let Some(expected) = expected_auth_host {
        if realm_host != expected {
            return Err(RegistryError::Authentication {
                message: format!(
                    "realm host '{realm_host}' does not match expected auth host '{expected}' for registry '{registry_host}'"
                ),
            });
        }
    }

    Ok(())
}

/// A cached OCI bearer token with optional expiry.
///
/// `expires_at` is stored as the raw server-reported expiry (`now + expires_in`).
/// The 30-second safety buffer lives exclusively in `is_valid()`, so short-lived
/// tokens (< 30 s) are immediately considered stale rather than being cached
/// with `expires_at = None` (which would incorrectly mean "valid forever").
#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Option<Instant>,
}

impl CachedToken {
    /// Returns `true` if the token is still usable (at least 30 s remain).
    fn is_valid(&self) -> bool {
        match self.expires_at {
            None => true,
            Some(exp) => Instant::now() + Duration::from_secs(30) < exp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TokenCacheKey {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// The challenge to answer when a registry sends several: a `Bearer` one, whose
/// token expires, before one for the password itself.
fn challenge_header(headers: &reqwest::header::HeaderMap) -> Option<&str> {
    let offered = || {
        headers
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
    };
    offered()
        .find(|header| !is_basic_challenge(header))
        .or_else(|| offered().next())
}

/// Whether a `WWW-Authenticate` header asks for a username and password. The
/// scheme's case does not matter (RFC 7235 section 2.1).
fn is_basic_challenge(header: &str) -> bool {
    header
        .split_ascii_whitespace()
        .next()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
}

impl BearerChallenge {
    fn parse(header: &str) -> Result<Self> {
        let header = header.trim();
        let params = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or_else(|| RegistryError::Authentication {
                message: format!("unsupported authenticate challenge: {header}"),
            })?;

        let mut values = HashMap::new();
        for part in split_auth_params(params) {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            values.insert(key.trim().to_ascii_lowercase(), unquote(value.trim()));
        }

        let realm = values
            .remove("realm")
            .ok_or_else(|| RegistryError::Authentication {
                message: "bearer challenge missing realm".into(),
            })?;

        Ok(Self {
            realm,
            service: values.remove("service"),
            scope: values.remove("scope"),
        })
    }
}

fn split_auth_params(params: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quote = false;
    let mut escaped = false;

    for (idx, ch) in params.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quote => escaped = true,
            '"' => in_quote = !in_quote,
            ',' if !in_quote => {
                parts.push(params[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(params[start..].trim());
    parts
}

fn unquote(value: &str) -> String {
    let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
        return value.to_string();
    };

    let mut out = String::with_capacity(value.len());
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Deserialize a JSON array field, treating an explicit `null` (which Go
/// registries emit for an empty `tags` or `repositories` slice) as empty.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, serde::Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    /// Token lifetime in seconds, as returned by the token service.
    /// Used to populate `CachedToken::expires_at` with a 30-second safety buffer.
    expires_in: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_clients_verify_private_ca_for_registry_and_auth_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let bundle = temp.path().join("roots.pem");
        std::fs::write(&bundle, cert.pem()).unwrap();
        let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
            std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/v2/",
            listener.local_addr().unwrap().port()
        );
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                if let Ok(mut socket) = acceptor.accept(socket).await {
                    let mut request = [0; 1024];
                    assert!(socket.read(&mut request).await.unwrap() > 0);
                    socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                        )
                        .await
                        .unwrap();
                }
            }
        });
        let ordinary = registry_tls_with_bundle(reqwest::Client::builder(), None)
            .no_proxy()
            .build()
            .unwrap();
        assert!(ordinary.get(&url).send().await.is_err());
        for builder in [
            reqwest::Client::builder().read_timeout(READ_TIMEOUT),
            reqwest::Client::builder().connect_timeout(CONNECT_TIMEOUT),
        ] {
            let trusted = registry_tls_with_bundle(builder, Some(&bundle))
                .no_proxy()
                .build()
                .unwrap();
            assert_eq!(
                trusted.get(&url).send().await.unwrap().status(),
                reqwest::StatusCode::OK
            );
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn list_tags_follows_link_pagination() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let pages = [
                (
                    "Link: </v2/org/app/tags/list?last=v1>; rel=\"next\"\r\n",
                    r#"{"name":"org/app","tags":["v1"]}"#,
                ),
                ("", r#"{"name":"org/app","tags":["v2","v3"]}"#),
            ];
            for (extra, body) in pages {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let _ = socket.read(&mut req).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let c = client(&format!("http://{addr}"));
        assert_eq!(
            c.list_tags("org/app").await.unwrap(),
            vec!["v1", "v2", "v3"]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn list_endpoints_accept_null_arrays() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [
                r#"{"name":"org/empty","tags":null}"#,
                r#"{"repositories":null}"#,
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 2048];
                let _ = socket.read(&mut req).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let c = client(&format!("http://{addr}"));
        assert!(c.list_tags("org/empty").await.unwrap().is_empty());
        assert!(c.list_repositories().await.unwrap().is_empty());
        server.await.unwrap();
    }

    #[test]
    fn parse_next_link_extracts_rel_next() {
        let h = r#"</v2/_catalog?n=100&last=repo99>; rel="next""#;
        assert_eq!(
            RegistryClient::parse_next_link(h).as_deref(),
            Some("/v2/_catalog?n=100&last=repo99")
        );
    }

    #[test]
    fn parse_next_link_ignores_non_next_and_missing() {
        assert_eq!(
            RegistryClient::parse_next_link(r#"</v2/_catalog>; rel="prev""#),
            None
        );
        assert_eq!(RegistryClient::parse_next_link(""), None);
        // Multiple entries: only the rel="next" one is picked.
        let h = r#"</a>; rel="prev", </b?n=2>; rel="next""#;
        assert_eq!(
            RegistryClient::parse_next_link(h).as_deref(),
            Some("/b?n=2")
        );
    }

    #[test]
    fn validate_digest_accepts_valid_sha256() {
        let valid = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(validate_digest(valid).is_ok());
        // Uppercase hex is also accepted
        let upper = "sha256:ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        assert!(validate_digest(upper).is_ok());
    }

    #[test]
    fn validate_digest_rejects_invalid() {
        // Wrong/missing prefix
        assert!(validate_digest("").is_err());
        assert!(validate_digest("sha256:").is_err());
        assert!(validate_digest(
            "sha512:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        )
        .is_err());
        assert!(validate_digest(
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        )
        .is_err());
        // Wrong length
        assert!(validate_digest("sha256:abcdef").is_err());
        assert!(validate_digest(
            "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567890"
        )
        .is_err());
        // Non-hex chars
        assert!(validate_digest(
            "sha256:gggggg0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        )
        .is_err());
    }

    fn client(base: &str) -> RegistryClient {
        RegistryClient::new(base.to_string())
    }

    #[test]
    fn resolve_location_allows_relative_and_same_host() {
        let c = client("https://registry.example.com");
        // Relative path
        let r = c
            .resolve_location("/v2/repo/blobs/uploads/abc?state=xyz")
            .unwrap();
        assert_eq!(
            r,
            "https://registry.example.com/v2/repo/blobs/uploads/abc?state=xyz"
        );
        // Absolute same host
        let r = c
            .resolve_location("https://registry.example.com/v2/uploads/abc")
            .unwrap();
        assert_eq!(r, "https://registry.example.com/v2/uploads/abc");
        // Absolute same host with port
        let c2 = client("http://localhost:5050");
        let r = c2
            .resolve_location("http://localhost:5050/v2/uploads/xyz")
            .unwrap();
        assert_eq!(r, "http://localhost:5050/v2/uploads/xyz");
    }

    #[test]
    fn resolve_location_blocks_different_host() {
        let c = client("https://registry.example.com");
        // Different host
        assert!(c
            .resolve_location("https://evil.attacker.com/steal-data")
            .is_err());
        // Same host but different port (different origin)
        let c2 = client("http://localhost:5050");
        assert!(c2
            .resolve_location("http://localhost:9999/v2/uploads/xyz")
            .is_err());
    }

    #[test]
    fn client_auth_token() {
        let c = RegistryClient::new("https://r.example.com".to_string());
        assert!(c.auth_token.is_none());
        let c = c.with_token("secret".to_string());
        assert_eq!(c.auth_token.as_deref(), Some("secret"));
    }

    #[test]
    fn client_identity_token_accessor() {
        let c = RegistryClient::new("https://registry.smolmachines.com".to_string());
        assert!(c.identity_token().is_none());
        let c = c.with_identity_token("eyJhbG".to_string());
        assert_eq!(c.identity_token(), Some("eyJhbG"));
    }

    #[test]
    fn client_basic_credentials_accessor() {
        let c = RegistryClient::new("https://registry-1.docker.io".to_string());
        assert!(c.basic_credentials().is_none());
        let c = c.with_basic_credentials("alice".to_string(), "ghp_secret".to_string());
        assert_eq!(c.basic_credentials(), Some(("alice", "ghp_secret")));
    }

    #[test]
    fn client_credential_modes_are_independent() {
        // identity_token and basic_credentials are separate fields; setting one
        // does not affect the other.
        let c = RegistryClient::new("https://r.example.com".to_string())
            .with_identity_token("jwt".to_string());
        assert_eq!(c.identity_token(), Some("jwt"));
        assert!(c.basic_credentials().is_none());

        let c = RegistryClient::new("https://r.example.com".to_string())
            .with_basic_credentials("user".to_string(), "pass".to_string());
        assert!(c.identity_token().is_none());
        assert_eq!(c.basic_credentials(), Some(("user", "pass")));
    }

    #[test]
    fn authentication_is_bound_to_the_registry_origin() {
        let client = RegistryClient::new("https://registry.example".into());
        assert!(client.challenge_origin(&url("https://registry.example:443/v2/")));
        for other in [
            "https://cdn.example/",
            "http://registry.example/",
            "https://registry.example:9443/",
        ] {
            assert!(!client.challenge_origin(&url(other)));
        }
    }

    #[test]
    fn bearer_challenge_parses_registry_params() {
        let challenge = BearerChallenge::parse(
            r#"Bearer realm="https://token.smolmachines.com/v2/auth",service="registry.smolmachines.com",scope="repository:binsquare/app:pull,push""#,
        )
        .unwrap();

        assert_eq!(challenge.realm, "https://token.smolmachines.com/v2/auth");
        assert_eq!(
            challenge.service.as_deref(),
            Some("registry.smolmachines.com")
        );
        assert_eq!(
            challenge.scope.as_deref(),
            Some("repository:binsquare/app:pull,push")
        );
    }

    #[test]
    fn bearer_challenge_handles_quoted_commas() {
        let parts = split_auth_params(r#"realm="https://t.example/auth",scope="a:b:c,d""#);
        assert_eq!(
            parts,
            vec![r#"realm="https://t.example/auth""#, r#"scope="a:b:c,d""#]
        );
    }

    // ---------------------------------------------------------------------------
    // validate_realm_host
    // ---------------------------------------------------------------------------

    fn url(s: &str) -> reqwest::Url {
        reqwest::Url::parse(s).unwrap()
    }

    #[test]
    fn a_public_registry_cannot_point_its_realm_inside_the_host() {
        let public = RegistryClient::new("https://registry.example.com".into());
        for realm in [
            "http://127.0.0.1:8460/internal/credentials",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/token",
            "https://[::1]/token",
            "https://[::ffff:127.0.0.1]/token",
            "https://localhost/token",
            "http://auth.registry.example.com/token",
        ] {
            let url = reqwest::Url::parse(realm).unwrap();
            assert!(
                public.validate_realm_destination(&url).is_err(),
                "{realm} allowed"
            );
        }
        let url = reqwest::Url::parse("https://auth.registry.example.com/token").unwrap();
        public.validate_realm_destination(&url).unwrap();

        // A local registry keeps its local token service.
        let local = RegistryClient::new("http://127.0.0.1:5000".into());
        let url = reqwest::Url::parse("http://127.0.0.1:5001/token").unwrap();
        local.validate_realm_destination(&url).unwrap();
    }

    #[test]
    fn realm_host_docker_hub_allows_auth_endpoint() {
        assert!(
            validate_realm_host("registry-1.docker.io", &url("https://auth.docker.io/token"))
                .is_ok()
        );
    }

    #[test]
    fn realm_host_docker_hub_rejects_attacker_endpoint() {
        let err = validate_realm_host(
            "registry-1.docker.io",
            &url("https://evil.attacker.com/steal"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("auth.docker.io"), "{err}");
    }

    #[test]
    fn realm_host_ghcr_allows_self() {
        assert!(validate_realm_host("ghcr.io", &url("https://ghcr.io/token")).is_ok());
    }

    #[test]
    fn realm_host_ghcr_rejects_other() {
        assert!(validate_realm_host("ghcr.io", &url("https://malicious.io/token")).is_err());
    }

    #[test]
    fn realm_host_ecr_allows_amazonaws_subdomain() {
        assert!(validate_realm_host(
            "123456789.dkr.ecr.us-east-1.amazonaws.com",
            &url("https://123456789.dkr.ecr.us-east-1.amazonaws.com/token")
        )
        .is_ok());
    }

    #[test]
    fn realm_host_ecr_rejects_non_amazonaws() {
        let err = validate_realm_host(
            "123456789.dkr.ecr.us-east-1.amazonaws.com",
            &url("https://evil.notamazonaws.com/token"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("amazonaws.com"), "{err}");
    }

    #[test]
    fn realm_host_gcr_allows_oauth2_googleapis() {
        assert!(validate_realm_host("gcr.io", &url("https://oauth2.googleapis.com/token")).is_ok());
    }

    #[test]
    fn realm_host_gcr_allows_gcr_subdomain() {
        assert!(validate_realm_host("us.gcr.io", &url("https://us.gcr.io/v2/token")).is_ok());
    }

    #[test]
    fn realm_host_gcr_rejects_arbitrary() {
        assert!(validate_realm_host("gcr.io", &url("https://evil.com/token")).is_err());
    }

    #[test]
    fn realm_host_unknown_registry_allows_any_https_realm() {
        // Self-hosted registries are not enumerated; HTTPS alone is sufficient.
        assert!(validate_realm_host(
            "my-registry.internal",
            &url("https://auth.my-registry.internal/token")
        )
        .is_ok());
        assert!(validate_realm_host(
            "harbor.company.io",
            &url("https://harbor.company.io/service/token")
        )
        .is_ok());
    }

    // ---------------------------------------------------------------------------
    // CachedToken expiry
    // ---------------------------------------------------------------------------

    #[test]
    fn cached_token_valid_without_expiry() {
        let t = CachedToken {
            token: "tok".into(),
            expires_at: None,
        };
        assert!(t.is_valid());
    }

    #[test]
    fn cached_token_valid_with_future_expiry() {
        let t = CachedToken {
            token: "tok".into(),
            expires_at: Some(Instant::now() + Duration::from_secs(300)),
        };
        assert!(t.is_valid());
    }

    #[test]
    fn cached_token_invalid_when_within_buffer() {
        // expires_at is 10 s from now, but the buffer is 30 s → stale
        let t = CachedToken {
            token: "tok".into(),
            expires_at: Some(Instant::now() + Duration::from_secs(10)),
        };
        assert!(!t.is_valid());
    }

    #[test]
    fn cached_token_invalid_when_past() {
        let t = CachedToken {
            token: "tok".into(),
            // Already expired — Instant::now() - 1 s; use checked_sub to avoid panic
            expires_at: Instant::now().checked_sub(Duration::from_secs(1)),
        };
        assert!(!t.is_valid());
    }
}

// ---------------------------------------------------------------------------
// Mock HTTP tests — prove the protocol flow, not just helpers
// ---------------------------------------------------------------------------
//
// These tests start a real local HTTP server (wiremock) and drive the
// RegistryClient through the OCI auth protocol. They verify:
//
//   1. 401 → WWW-Authenticate → token exchange → retry → success
//   2. Cached token reused on the second request (token endpoint called once)
//   3. Preemptive token attached on second request (no 401 round trip)
//   4. Stale-cached token evicted and re-fetched on repeated 401
//
// Identity-token mode is used (no HTTPS restriction on the realm URL)
// so the tests work against a plain HTTP wiremock server.

#[cfg(test)]
mod http_tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// An address nothing listens on: bound, read, and let go.
    /// An address that refuses connections, which no other test can be given
    /// while the socket is held: it is bound, and nothing listens on it yet.
    fn refusing_address() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    }

    /// `localhost` stands for any name that resolves to this host when the
    /// connection is made, whatever it resolved to before.
    #[tokio::test]
    async fn a_name_that_resolves_to_this_host_is_refused_when_only_public_is_allowed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let base = format!("http://localhost:{}", server.address().port());

        let error = RegistryClient::new(base.clone())
            .public_addresses_only()
            .get_manifest_resolved("a/b", "v1")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("private or loopback address"),
            "{error}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());

        // A registry on this host still serves its own user.
        let _ = RegistryClient::new(base)
            .get_manifest_resolved("a/b", "v1")
            .await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_redirect_or_token_service_named_onto_this_host_is_refused() {
        let inside = MockServer::start().await;
        let inside_url = format!("http://localhost:{}/x", inside.address().port());
        // Reached by address, so the registry itself needs no lookup.
        let registry = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/redirect/manifests/v1"))
            .respond_with(ResponseTemplate::new(307).insert_header("Location", &*inside_url))
            .mount(&registry)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/realm/manifests/v1"))
            .respond_with(ResponseTemplate::new(401).insert_header(
                "WWW-Authenticate",
                format!(r#"Bearer realm="{inside_url}",service="s""#),
            ))
            .mount(&registry)
            .await;
        for repo in ["redirect", "realm"] {
            let error = RegistryClient::new(registry.uri())
                .public_addresses_only()
                .get_manifest_resolved(repo, "v1")
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("private or loopback address"),
                "{repo}: {error}"
            );
        }
        assert_eq!(registry.received_requests().await.unwrap().len(), 2);
        assert!(inside.received_requests().await.unwrap().is_empty());
    }

    /// A request that could not connect is sent again, and answered once
    /// something is there to answer it: the moment a name does not resolve or a
    /// connection is refused is over well within the pauses.
    #[tokio::test]
    async fn a_request_that_did_not_connect_is_sent_again() {
        let (socket, address) = refusing_address();
        let late = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let listener = socket.listen(16).unwrap().into_std().unwrap();
            let server = MockServer::builder().listener(listener).start().await;
            Mock::given(method("GET"))
                .and(path("/v2/"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            server
        });
        let response = send_connecting(reqwest::Client::new().get(format!("http://{address}/v2/")))
            .await
            .expect("the second or third try connects");
        assert_eq!(response.status(), 200);
        let server = late.await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// With nothing ever there, the request is tried three times and the
    /// failure to connect is what comes back.
    #[tokio::test]
    async fn a_request_that_never_connects_fails_as_one() {
        let (_socket, address) = refusing_address();
        let started = Instant::now();
        let error = send_connecting(reqwest::Client::new().get(format!("http://{address}/v2/")))
            .await
            .unwrap_err();
        assert!(error.is_connect(), "{error:?}");
        let waited: Duration = CONNECT_RETRY_PAUSES.iter().sum();
        assert!(started.elapsed() >= waited, "tried again after each pause");
    }

    #[tokio::test]
    async fn a_busy_registry_is_asked_again_unless_it_names_a_long_wait() {
        for (retry_after, status, asked) in [("0", 200, 2), ("3600", 429, 1)] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", retry_after))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            let response = send_connecting(reqwest::Client::new().get(server.uri()))
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(server.received_requests().await.unwrap().len(), asked);
        }
    }

    /// An answer is an answer: a request the server may have acted on is not
    /// sent twice.
    #[tokio::test]
    async fn a_request_that_was_answered_is_not_sent_again() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let response = send_connecting(reqwest::Client::new().get(format!("{}/v2/", server.uri())))
            .await
            .unwrap();
        assert_eq!(response.status(), 503);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn token_body(tok: &str, expires_in: u64) -> serde_json::Value {
        serde_json::json!({ "token": tok, "expires_in": expires_in })
    }

    /// Set up HEAD mocks using wiremock priority ordering.
    ///
    /// Wiremock tries mocks in FIFO order (first mounted = first tried).
    /// Mount the `times_401`-shot 401 first (highest priority), then the 404
    /// fallback. The first N HEAD requests get 401; once those shots are
    /// exhausted wiremock falls through to the 404 mock.
    async fn mount_head_sequence(server: &MockServer, times_401: u64) {
        let challenge = format!(
            "Bearer realm=\"{}/token\",service=\"test\",scope=\"repository:myrepo:pull\"",
            server.uri()
        );
        // High-priority N-shot 401 (mounted first = tried first).
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{DIGEST}")))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .up_to_n_times(times_401)
            .mount(server)
            .await;
        // Low-priority fallback: 404 once the 401 shots are exhausted.
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{DIGEST}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(server)
            .await;
    }

    // -----------------------------------------------------------------------
    // Test 1: 401 → token exchange → retry → success.
    // Token endpoint called exactly once.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_auth_challenge_and_retry() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("tok", 300)))
            .expect(1)
            .mount(&server)
            .await;
        // first HEAD → 401, second HEAD (retry with bearer) → 404.
        mount_head_sequence(&server, 1).await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        let exists = client.blob_exists("myrepo", DIGEST).await.unwrap();
        assert!(!exists);
        // MockServer drop asserts expect(1) was satisfied.
    }

    /// A registry that asks for the username and password themselves gets
    /// them, and from then on without being asked first.
    #[tokio::test]
    async fn a_basic_challenge_is_answered_with_the_credentials() {
        let server = MockServer::start().await;
        let blob = format!("/v2/myrepo/blobs/{DIGEST}");
        Mock::given(method("HEAD"))
            .and(path(blob.as_str()))
            .and(wiremock::matchers::basic_auth("me", "secret"))
            .respond_with(ResponseTemplate::new(200).insert_header("Content-Length", "1"))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(blob.as_str()))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", r#"Basic realm="registry.example""#),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client =
            RegistryClient::new(server.uri()).with_basic_credentials("me".into(), "secret".into());
        assert!(client.blob_exists("myrepo", DIGEST).await.unwrap());
        assert!(client.blob_exists("myrepo", DIGEST).await.unwrap());
    }

    /// Wrong credentials are sent once, and none at all is a clear error.
    #[tokio::test]
    async fn a_refused_basic_login_is_not_repeated() {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", r#"basic realm="registry.example""#),
            )
            .mount(&server)
            .await;

        let client =
            RegistryClient::new(server.uri()).with_basic_credentials("me".into(), "wrong".into());
        assert!(!client.blob_exists("myrepo", DIGEST).await.unwrap());
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        assert!(!client.blob_exists("myrepo", DIGEST).await.unwrap());
        assert_eq!(server.received_requests().await.unwrap().len(), 3);

        let anonymous = RegistryClient::new(server.uri());
        let error = anonymous.blob_exists("myrepo", DIGEST).await.unwrap_err();
        assert!(error.to_string().contains("none are configured"), "{error}");
    }

    /// A password never goes to a plain-http registry on another host.
    #[test]
    fn a_password_is_only_sent_over_https_or_to_this_host() {
        let login = |base: &str| {
            RegistryClient::new(base.to_string())
                .with_basic_credentials("me".into(), "secret".into())
                .basic_login()
                .is_ok()
        };
        assert!(login("https://registry.example"));
        assert!(login("http://127.0.0.1:5000"));
        assert!(login("http://localhost:5000"));
        assert!(login("http://[::1]:5000"));
        assert!(!login("http://registry.example"));
        assert!(!login("http://10.0.0.5:5000"));
        assert!(!login("http://localhost.example"));
    }

    /// With both offered, the expiring token is used, whatever the order.
    #[test]
    fn a_bearer_challenge_is_preferred_to_basic() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(WWW_AUTHENTICATE, "Basic realm=\"r\"".parse().unwrap());
        assert!(is_basic_challenge(challenge_header(&headers).unwrap()));
        headers.append(WWW_AUTHENTICATE, "Bearer realm=\"t\"".parse().unwrap());
        assert_eq!(challenge_header(&headers), Some("Bearer realm=\"t\""));
    }

    // -----------------------------------------------------------------------
    // Test 2: cached token reused across two calls.
    // Token endpoint called exactly once total.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_cached_token_not_refetched() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("tok", 300)))
            .expect(1)
            .mount(&server)
            .await;
        // Only the very first HEAD returns 401; all others return 404.
        mount_head_sequence(&server, 1).await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        // Call 1: auth dance → token cached, last_challenge recorded.
        client.blob_exists("myrepo", DIGEST).await.unwrap();
        // Call 2: preemptive_token() finds the cached token → initial send returns 404
        //         immediately, no auth dance, token endpoint NOT called again.
        client.blob_exists("myrepo", DIGEST).await.unwrap();
        // Drop asserts expect(1).
    }

    // -----------------------------------------------------------------------
    // A token that cannot be a header value is refused, not cached: the
    // request that drew it fails, and the next one runs a normal exchange
    // instead of failing unsent on the cached token.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_unsendable_token_is_not_cached() {
        let server = MockServer::start().await;

        // Priority: first mounted = first tried (wiremock FIFO).
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("bad\ntok", 300)))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("tok", 300)))
            .expect(1)
            .mount(&server)
            .await;
        mount_head_sequence(&server, 2).await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        let refused = client.blob_exists("myrepo", DIGEST).await.unwrap_err();
        assert!(
            matches!(refused, RegistryError::Authentication { .. }),
            "{refused}"
        );
        assert!(client.preemptive_token().is_none());
        assert!(!client.blob_exists("myrepo", DIGEST).await.unwrap());
    }

    // -----------------------------------------------------------------------
    // Test 3: stale cached token → 401 on retry → force-refresh → success.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_stale_token_force_refreshed() {
        let server = MockServer::start().await;

        // Priority: first mounted = first tried (wiremock FIFO).
        // stale-tok (first) → served on initial fetch; fresh-tok (second) → served on force-refresh.
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("stale-tok", 0)))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("fresh-tok", 300)))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        // First 2 HEADs → 401 (initial + first_retry with stale token).
        // Third HEAD (second_retry with fresh token) → 404.
        mount_head_sequence(&server, 2).await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        // initial → 401 → stale-tok (expires_in=0, immediately stale)
        // retry#1 → 401 → get_token(true) force-evict → fresh-tok
        // retry#2 → 404 → return Ok
        let exists = client.blob_exists("myrepo", DIGEST).await.unwrap();
        assert!(!exists);
    }

    // -----------------------------------------------------------------------
    // Test 4: streaming PUT 401 → body factory produces fresh body for retry.
    //
    // Covers the critical upload path: a non-replayable PUT body that triggers
    // a 401 challenge. The factory must be called twice (initial + one retry).
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_streaming_put_retries_with_fresh_body() {
        let server = MockServer::start().await;

        let challenge = format!(
            "Bearer realm=\"{}/token\",service=\"test\",scope=\"repository:myrepo:push,pull\"",
            server.uri()
        );

        // Token endpoint — must be called exactly once (first retry after 401).
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("push-tok", 300)))
            .expect(1)
            .mount(&server)
            .await;

        // blob_exists HEAD → 404 (blob absent; proceed to upload).
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{DIGEST}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        // POST to initiate upload → 202 with upload Location.
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .mount(&server)
            .await;

        // PUT: first attempt → 401 (unauthenticated); second attempt → 201 Created.
        // FIFO order: 401 mock first (higher priority, exhausts after 1 hit), 201 fallback second.
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        let body_data: &[u8] = b"fake blob content for upload";
        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = call_count.clone();

        client
            .push_blob_stream("myrepo", DIGEST, body_data.len() as u64, move || {
                call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(reqwest::Body::from(body_data))
            })
            .await
            .unwrap();

        // Factory called twice: once for the unauthenticated 401 attempt,
        // once for the authenticated retry that succeeds.
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 2);
        // MockServer drop asserts token endpoint expect(1) was satisfied.
    }

    // -----------------------------------------------------------------------
    // Test 5: POST warms the token; PUT uses preemptive bearer — no 401 on PUT.
    //
    // Verifies that after send_replayable does a challenge dance for the POST,
    // last_challenge is set, and send_nonreplayable attaches the token
    // preemptively so the PUT body is never sent unauthenticated.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_streaming_put_uses_preemptive_token_from_post() {
        let server = MockServer::start().await;

        let challenge = format!(
            "Bearer realm=\"{}/token\",service=\"test\",scope=\"repository:myrepo:push,pull\"",
            server.uri()
        );

        // Token endpoint — called once during the POST auth dance.
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("shared-tok", 300)))
            .expect(1)
            .mount(&server)
            .await;

        // blob_exists HEAD → 404.
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{DIGEST}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        // POST → 401 first (triggers auth dance), then 202 with Location.
        // FIFO order: 401 first (exhausts after 1 hit), 202 fallback second.
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-2"),
            )
            .mount(&server)
            .await;

        // PUT → 201 directly (preemptive token from POST dance).
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-2"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());

        let body_data: &[u8] = b"fake blob content";
        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let call_count_clone = call_count.clone();

        client
            .push_blob_stream("myrepo", DIGEST, body_data.len() as u64, move || {
                call_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(reqwest::Body::from(body_data))
            })
            .await
            .unwrap();

        // Factory called exactly once — PUT succeeded on first attempt with preemptive token.
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        // MockServer drop asserts token endpoint expect(1) was satisfied.
    }

    // -----------------------------------------------------------------------
    // Chunked upload: POST → one PATCH per chunk (Content-Range) → PUT finalize.
    // 10 bytes with a 3-byte chunk_size = 4 PATCHes ([0-2],[3-5],[6-8],[9-9]),
    // then a single PUT carrying the digest. Proves the engine never sends the
    // blob as one oversized body (the Cloudflare-413 fix).
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_chunked_upload_patches_then_finalizes() {
        let server = MockServer::start().await;
        let content: &[u8] = b"abcdefghij"; // 10 bytes
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(content)));

        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{digest}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .mount(&server)
            .await;
        // Each PATCH is accepted and hands back the next upload URL (same one here).
        Mock::given(method("PATCH"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .expect(4)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;

        let dir = std::env::temp_dir().join(format!("smolvm-chunk-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let blob_path = dir.join("blob.bin");
        std::fs::write(&blob_path, content).unwrap();

        let client =
            RegistryClient::new(server.uri().to_string()).with_identity_token("jwt".to_string());
        client
            .push_blob_chunked("myrepo", &digest, &blob_path, 3)
            .await
            .unwrap();

        std::fs::remove_dir_all(&dir).ok();
        // MockServer drop asserts PATCH expect(4) and PUT expect(1) were satisfied.
    }

    /// A registry that keeps a chunked upload's bytes, and fails chosen PATCH
    /// requests with a 502: before taking the chunk, or after taking it.
    struct FlakyUpload {
        held: std::sync::Mutex<Vec<u8>>,
        patches: std::sync::atomic::AtomicUsize,
        lose: Vec<usize>,
        take_then_fail: Vec<usize>,
    }
    struct Patch(std::sync::Arc<FlakyUpload>);
    impl wiremock::Respond for Patch {
        fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
            let nth = self
                .0
                .patches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if self.0.lose.contains(&nth) {
                return ResponseTemplate::new(502);
            }
            let range = req.headers.get("content-range").unwrap().to_str().unwrap();
            let start: usize = range.split('-').next().unwrap().parse().unwrap();
            let mut held = self.0.held.lock().unwrap();
            if start != held.len() {
                return ResponseTemplate::new(416);
            }
            held.extend_from_slice(&req.body);
            if self.0.take_then_fail.contains(&nth) {
                return ResponseTemplate::new(502);
            }
            ResponseTemplate::new(202).insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1")
        }
    }
    struct Progress(std::sync::Arc<FlakyUpload>);
    impl wiremock::Respond for Progress {
        fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
            let held = self.0.held.lock().unwrap().len() as i64;
            ResponseTemplate::new(204)
                .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1")
                .insert_header("Range", format!("0-{}", (held - 1).max(0)))
        }
    }

    /// Push `content` in chunks of 4 through a registry failing as told; returns
    /// the result, what the registry held at the end, and the PATCHes it saw.
    async fn chunked_push_through(
        content: &[u8],
        lose: &[usize],
        take_then_fail: &[usize],
    ) -> (Result<()>, Vec<u8>, usize) {
        let upload = std::sync::Arc::new(FlakyUpload {
            held: Default::default(),
            patches: Default::default(),
            lose: lose.to_vec(),
            take_then_fail: take_then_fail.to_vec(),
        });
        let server = MockServer::start().await;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(content)));
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{digest}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(Patch(upload.clone()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(Progress(upload.clone()))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let blob_path = dir.path().join("blob.bin");
        std::fs::write(&blob_path, content).unwrap();
        let pushed = RegistryClient::new(server.uri().to_string())
            .with_identity_token("jwt".to_string())
            .push_blob_chunked("myrepo", &digest, &blob_path, 4)
            .await;
        let held = upload.held.lock().unwrap().clone();
        let patches = upload.patches.load(std::sync::atomic::Ordering::SeqCst);
        (pushed, held, patches)
    }

    // One failed request in a thousand must not cost the blob (a recovery
    // export of 11 GB died on a single 502 five minutes in, 2026-12-09).
    #[tokio::test]
    async fn a_chunk_that_fails_is_sent_again_and_one_that_landed_is_not() {
        let content: &[u8] = b"abcdefghijklmn"; // chunks of 4: 4 PATCHes
                                                // The first chunk and the third are lost on the way, twice for the third.
        let (pushed, held, patches) = chunked_push_through(content, &[1, 4, 5], &[]).await;
        pushed.unwrap();
        assert_eq!(held, content);
        assert_eq!(patches, 4 + 3);

        // The second chunk and the last are taken, and their answers lost.
        let (pushed, held, patches) = chunked_push_through(content, &[], &[2, 4]).await;
        pushed.unwrap();
        assert_eq!(held, content, "a chunk the registry took is not sent twice");
        assert_eq!(patches, 4);
    }

    #[tokio::test]
    async fn a_chunk_that_keeps_failing_ends_the_upload() {
        let lose: Vec<usize> = (2..=40).collect();
        let (pushed, held, patches) = chunked_push_through(b"abcdefghijklmn", &lose, &[]).await;
        let err = pushed.unwrap_err();
        assert!(
            matches!(err, RegistryError::ApiError { status: 502, .. }),
            "{err}"
        );
        assert_eq!(held, b"abcd");
        assert_eq!(patches, 1 + CHUNK_ATTEMPTS);
    }

    /// A chunked upload of `content` against a registry whose close answers
    /// `close_status`, and whose blob check answers 404 before the close and
    /// `after_close` once it has been asked to close.
    async fn chunked_push_with_close(close_status: u16, after_close: u16) -> Result<()> {
        use wiremock::{Request, Respond};
        struct BlobCheck {
            closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
            after_close: u16,
        }
        impl Respond for BlobCheck {
            fn respond(&self, _: &Request) -> ResponseTemplate {
                if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    ResponseTemplate::new(self.after_close)
                } else {
                    ResponseTemplate::new(404)
                }
            }
        }
        struct Close {
            closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
            status: u16,
        }
        impl Respond for Close {
            fn respond(&self, _: &Request) -> ResponseTemplate {
                self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
                ResponseTemplate::new(self.status).set_body_string(
                    r#"{"errors":[{"code":"BLOB_UPLOAD_UNKNOWN","message":"blob upload unknown to registry"}]}"#,
                )
            }
        }

        let server = MockServer::start().await;
        let content: &[u8] = b"abcdefghij";
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(content)));
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{digest}")))
            .respond_with(BlobCheck {
                closed: closed.clone(),
                after_close,
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-1"),
            )
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v2/myrepo/blobs/uploads/sess-1"))
            .respond_with(Close {
                closed,
                status: close_status,
            })
            .expect(1)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let blob_path = dir.path().join("blob.bin");
        std::fs::write(&blob_path, content).unwrap();
        RegistryClient::new(server.uri().to_string())
            .with_identity_token("jwt".to_string())
            .push_blob_chunked("myrepo", &digest, &blob_path, 4)
            .await
    }

    // A registry behind a front end that sent the close a second time answers
    // "upload unknown" for a blob the first close committed (two recovery
    // exports of 10 GB failed this way, 2026-12-09).
    #[tokio::test]
    async fn a_close_refused_for_a_blob_the_registry_holds_is_a_push() {
        chunked_push_with_close(404, 200).await.unwrap();
        chunked_push_with_close(504, 200).await.unwrap();
    }

    #[tokio::test]
    async fn a_close_refused_for_a_blob_the_registry_lacks_stays_an_error() {
        let err = chunked_push_with_close(404, 404).await.unwrap_err();
        assert!(
            matches!(err, RegistryError::ApiError { status: 404, ref body } if body.contains("BLOB_UPLOAD_UNKNOWN")),
            "{err}"
        );
        // A blob check that cannot answer is not proof of the blob.
        let err = chunked_push_with_close(404, 503).await.unwrap_err();
        assert!(
            matches!(err, RegistryError::ApiError { status: 404, .. }),
            "{err}"
        );
    }

    // -----------------------------------------------------------------------
    // A digest-addressed manifest whose bytes don't hash to the requested
    // digest must be rejected (registry tamper / MITM on index→manifest
    // resolution), mirroring the blob-digest check `pull_blob` performs.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn a_docker_image_resolves_to_its_schema_2_manifest() {
        use wiremock::{Request, Respond};
        // Answers like `distribution`: schema 2 only to a client that accepts
        // it, the legacy schema 1 (no config) to one that does not.
        struct Distribution;
        impl Respond for Distribution {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let accept = req
                    .headers
                    .get("accept")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if accept.contains("application/vnd.docker.distribution.manifest.v2+json") {
                    ResponseTemplate::new(200)
                        .insert_header(
                            "content-type",
                            "application/vnd.docker.distribution.manifest.v2+json",
                        )
                        .set_body_string(
                            r#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":1},"layers":[]}"#,
                        )
                } else {
                    ResponseTemplate::new(200)
                        .insert_header(
                            "content-type",
                            "application/vnd.docker.distribution.manifest.v1+prettyjws",
                        )
                        .set_body_string(r#"{"schemaVersion":1,"fsLayers":[],"history":[]}"#)
                }
            }
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/acct/app/manifests/dock"))
            .respond_with(Distribution)
            .mount(&server)
            .await;
        let client = RegistryClient::new(server.uri());
        let bytes = client
            .get_manifest_resolved("acct/app", "dock")
            .await
            .unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(manifest["schemaVersion"], 2);
        assert!(manifest["config"]["digest"].is_string());
    }

    #[tokio::test]
    async fn resolution_retains_the_original_document_digest() {
        let manifest = br#"{"schemaVersion":2,"config":{},"layers":[]}"#.to_vec();
        let child_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest)));
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": MANIFEST_MEDIA_TYPE,
                "digest": child_digest,
                "size": manifest.len(),
                "platform": {"os": "linux", "architecture": "arm64"}
            }]
        }))
        .unwrap();
        let index_digest = format!("sha256:{}", hex::encode(Sha256::digest(&index)));
        for by_digest in [false, true] {
            for multi_platform in [false, true] {
                let server = MockServer::start().await;
                let (body, digest, media_type) = if multi_platform {
                    (&index, &index_digest, INDEX_MEDIA_TYPE)
                } else {
                    (&manifest, &child_digest, MANIFEST_MEDIA_TYPE)
                };
                let reference = if by_digest { digest.as_str() } else { "latest" };
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/manifests/{reference}")))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .insert_header("content-type", media_type)
                            .set_body_bytes(body.clone()),
                    )
                    .expect(1)
                    .mount(&server)
                    .await;
                if multi_platform {
                    Mock::given(method("GET"))
                        .and(path(format!("/v2/app/manifests/{child_digest}")))
                        .respond_with(
                            ResponseTemplate::new(200)
                                .insert_header("content-type", MANIFEST_MEDIA_TYPE)
                                .set_body_bytes(manifest.clone()),
                        )
                        .expect(1)
                        .mount(&server)
                        .await;
                }
                let (bytes, original_digest) = RegistryClient::new(server.uri())
                    .get_manifest_resolved_with_reference_digest(
                        "app",
                        reference,
                        &OciPlatform::parse("linux/arm64"),
                    )
                    .await
                    .unwrap();
                assert_eq!(bytes, manifest);
                assert_eq!(&original_digest, digest);
                // No second lookup of the mutable tag (or a HEAD request).
                assert_eq!(
                    server.received_requests().await.unwrap().len(),
                    if multi_platform { 2 } else { 1 }
                );
            }
        }
    }

    /// An index is told from a manifest by its `manifests` or its `mediaType`
    /// when the Content-Type does not say, and by those two fields alone:
    /// whatever else the registry put in the document is skipped, not built.
    #[tokio::test]
    async fn an_index_is_recognized_by_its_own_fields() {
        // Nested deeper than `serde_json` builds a value, so only a parse
        // that skips the field gets past it.
        let unread = (0..200).fold(serde_json::json!({"": 0}), |v, _| serde_json::json!([v]));
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2, "config": {}, "layers": [], "x": unread
        }))
        .unwrap();
        let child_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest)));
        let entries = serde_json::json!([{
            "mediaType": MANIFEST_MEDIA_TYPE,
            "digest": child_digest,
            "size": manifest.len(),
            "platform": {"os": "linux", "architecture": "arm64"}
        }]);
        let docker_list = "application/vnd.docker.distribution.manifest.list.v2+json";
        let server = MockServer::start().await;
        for (reference, body) in [
            // A Docker manifest list: `manifests`, and a media type of its own.
            (
                "list",
                serde_json::json!({
                    "schemaVersion": 2, "mediaType": docker_list, "manifests": entries
                }),
            ),
            // An OCI index behind a registry that labels everything JSON.
            (
                "index",
                serde_json::json!({
                    "schemaVersion": 2, "x": unread, "mediaType": INDEX_MEDIA_TYPE,
                    "manifests": entries
                }),
            ),
            // An index by its media type alone is still an index.
            ("bare", serde_json::json!({"mediaType": INDEX_MEDIA_TYPE})),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/manifests/{reference}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/json")
                        .set_body_bytes(serde_json::to_vec(&body).unwrap()),
                )
                .mount(&server)
                .await;
        }
        for reference in ["plain", child_digest.as_str()] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/manifests/{reference}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/json")
                        .set_body_bytes(manifest.clone()),
                )
                .mount(&server)
                .await;
        }
        let client = RegistryClient::new(server.uri());
        let platform = OciPlatform::parse("linux/arm64");
        for reference in ["list", "index", "plain"] {
            let bytes = client
                .get_manifest_resolved_platform("app", reference, &platform)
                .await
                .unwrap();
            assert_eq!(bytes, manifest, "{reference}");
        }
        client
            .get_manifest_resolved_platform("app", "bare", &platform)
            .await
            .expect_err("an index with no manifests is not passed off as a manifest");
    }

    // An index entry is followed only by content digest: a tag (or a digest of
    // an algorithm this client does not verify) in its place would let the
    // registry change the manifest behind a digest-pinned index.
    #[tokio::test]
    async fn an_index_entry_that_is_not_a_sha256_digest_is_rejected() {
        let manifest = br#"{"schemaVersion":2,"config":{},"layers":[]}"#.to_vec();
        for entry in [
            "current".to_string(),
            format!("sha512:{}", "a".repeat(128)),
            format!("SHA256:{}", hex::encode(Sha256::digest(&manifest))),
        ] {
            let index = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": INDEX_MEDIA_TYPE,
                "manifests": [{
                    "mediaType": MANIFEST_MEDIA_TYPE,
                    "digest": entry,
                    "size": manifest.len(),
                    "platform": {"os": "linux", "architecture": "arm64"}
                }]
            }))
            .unwrap();
            let index_digest = format!("sha256:{}", hex::encode(Sha256::digest(&index)));
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/manifests/{index_digest}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", INDEX_MEDIA_TYPE)
                        .set_body_bytes(index),
                )
                .expect(1)
                .mount(&server)
                .await;
            // The registry would serve the entry, but it is never asked.
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/manifests/{entry}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", MANIFEST_MEDIA_TYPE)
                        .set_body_bytes(manifest.clone()),
                )
                .expect(0)
                .mount(&server)
                .await;
            let err = RegistryClient::new(server.uri())
                .get_manifest_resolved_with_reference_digest(
                    "app",
                    &index_digest,
                    &OciPlatform::parse("linux/arm64"),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, RegistryError::InvalidManifest(_)),
                "index entry {entry:?} must be rejected, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_manifest_digest_mismatch_rejected() {
        let server = MockServer::start().await;

        let honest = br#"{"schemaVersion":2}"#.to_vec();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&honest)));

        // Registry serves DIFFERENT bytes under the digest-addressed URL.
        let tampered = br#"{"schemaVersion":2,"x":"evil"}"#.to_vec();
        Mock::given(method("GET"))
            .and(path(format!("/v2/myrepo/manifests/{digest}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", MANIFEST_MEDIA_TYPE)
                    .set_body_bytes(tampered),
            )
            .mount(&server)
            .await;

        let client = RegistryClient::new(server.uri().to_string());
        let err = client
            .get_manifest_raw("myrepo", &digest)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::DigestMismatch { .. }),
            "tampered digest-addressed manifest must be rejected, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // A manifest reference is a tag or a digest. `pack push` derives a second
    // tag from the platform string inside the pack, so one that the URL parser
    // would resolve to another tag or repository must never be requested.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn a_manifest_reference_that_could_reshape_the_url_is_refused() {
        let server = MockServer::start().await;
        let client = RegistryClient::new(server.uri().to_string());

        for reference in [
            r"evaluation-linux-amd64\..\prod",
            r"evaluation-linux-amd64\..\..\..\..\other\repo\manifests\prod",
            "evaluation-linux-amd64/../prod",
            "..",
            ".",
            "latest?x=1",
            "latest#",
            "%2e%2e",
            "-v1",
            "",
            r"sha256:..\..\prod",
            "sha256:",
            ":latest",
        ] {
            for err in [
                client
                    .put_manifest("team/app", reference, b"{}")
                    .await
                    .err(),
                client.get_manifest("team/app", reference).await.err(),
                client.get_manifest_raw("team/app", reference).await.err(),
                client
                    .head_manifest_digest("team/app", reference)
                    .await
                    .err(),
            ] {
                assert!(
                    matches!(err, Some(RegistryError::InvalidManifest(_))),
                    "{reference:?}: {err:?}"
                );
            }
        }
        assert!(validate_manifest_reference(&"a".repeat(129)).is_err());
        // Refused before anything is sent.
        assert!(server.received_requests().await.unwrap().is_empty());

        let digest = format!("sha256:{}", "ab".repeat(32));
        let sha512 = format!("sha512:{}", "ab".repeat(64));
        for reference in [
            "latest",
            "evaluation-linux-amd64",
            "3.12-slim_x",
            "_internal",
            digest.as_str(),
            sha512.as_str(),
        ] {
            assert!(
                validate_manifest_reference(reference).is_ok(),
                "{reference} refused"
            );
        }
        assert!(validate_manifest_reference(&"a".repeat(128)).is_ok());
    }

    // -----------------------------------------------------------------------
    // The honest case still passes through: bytes that hash to the requested
    // digest are returned unchanged.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_manifest_digest_match_accepted() {
        let server = MockServer::start().await;

        let body = br#"{"schemaVersion":2}"#.to_vec();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        Mock::given(method("GET"))
            .and(path(format!("/v2/myrepo/manifests/{digest}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", MANIFEST_MEDIA_TYPE)
                    .set_body_bytes(body.clone()),
            )
            .mount(&server)
            .await;

        let client = RegistryClient::new(server.uri().to_string());
        let (bytes, _ct) = client.get_manifest_raw("myrepo", &digest).await.unwrap();
        assert_eq!(bytes, body);
    }

    // -----------------------------------------------------------------------
    // Fix 2 (end-to-end): `get_manifest` must reject a body exceeding
    // MAX_MANIFEST_BYTES via the up-front Content-Length check, rather than
    // buffering the whole (here, > 32 MiB) body into host RAM before hashing.
    // The body is honest (matches Content-Length) so the transport accepts it;
    // our guard rejects it before reading past the header.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_manifest_oversized_rejected() {
        let server = MockServer::start().await;

        let oversized = vec![0u8; MAX_MANIFEST_BYTES + 1];
        Mock::given(method("GET"))
            .and(path("/v2/myrepo/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", MANIFEST_MEDIA_TYPE)
                    .set_body_bytes(oversized),
            )
            .mount(&server)
            .await;

        let client = RegistryClient::new(server.uri().to_string());
        let err = client.get_manifest("myrepo", "latest").await.unwrap_err();
        assert!(
            matches!(err, RegistryError::ResponseTooLarge { .. }),
            "oversized manifest must be rejected, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Fix 2: even with NO / understated Content-Length, the streamed body is
    // capped — the accumulating read errors once it crosses the limit rather
    // than buffering an unbounded body. Verified against `read_body_capped`
    // directly with a tiny cap.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_read_body_capped_streams_and_rejects_over_limit() {
        let server = MockServer::start().await;

        // 4 KiB body, no explicit Content-Length reliance — cap at 1 KiB.
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 4096]))
            .mount(&server)
            .await;

        let resp = reqwest::get(format!("{}/big", server.uri())).await.unwrap();
        let err = read_body_capped(resp, 1024, "test").await.unwrap_err();
        assert!(
            matches!(err, RegistryError::ResponseTooLarge { .. }),
            "over-cap streamed body must be rejected, got {err:?}"
        );

        // A body within the cap is returned intact.
        let resp2 = reqwest::get(format!("{}/big", server.uri())).await.unwrap();
        let ok = read_body_capped(resp2, 8192, "test").await.unwrap();
        assert_eq!(ok.len(), 4096);
    }

    /// Answers one request with `head`, then a byte of body every 20 ms: well
    /// inside any read timeout, and never the 60000 bytes `head` promises.
    async fn trickling_server(head: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let _ = conn.read(&mut [0u8; 1024]).await;
            conn.write_all(head.as_bytes()).await.unwrap();
            while conn.write_all(b" ").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        addr
    }

    /// An error body has one deadline for the whole of it: a sender trickling
    /// a byte inside every read timeout is cut off, and what arrived is kept.
    #[tokio::test]
    async fn a_trickled_error_body_is_cut_off_at_its_deadline() {
        let addr =
            trickling_server("HTTP/1.1 403 Forbidden\r\ncontent-length: 60000\r\n\r\n").await;

        let resp = reqwest::get(format!("http://{addr}/denied")).await.unwrap();
        assert_eq!(resp.status(), 403);
        let started = Instant::now();
        let body = error_body_within(resp, Duration::from_millis(300)).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "read for {:?}",
            started.elapsed()
        );
        assert!(
            !body.is_empty() && body.len() < 60000,
            "kept {} bytes",
            body.len()
        );
    }

    /// A manifest or small blob trickled the same way is a stalled transfer,
    /// not one read to its end however long the sender takes.
    #[tokio::test]
    async fn a_trickled_capped_body_is_stalled() {
        let addr = trickling_server("HTTP/1.1 200 OK\r\ncontent-length: 60000\r\n\r\n").await;

        let resp = reqwest::get(format!("http://{addr}/manifest"))
            .await
            .unwrap();
        let stall = crate::pull::StallGuard::with(Duration::from_millis(300), 1000);
        let err = read_body_capped_with(resp, 64 * 1024, "test", stall)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RegistryError::DownloadStalled { .. }),
            "{err:?}"
        );
    }

    /// A token service's answer is read inside a blob request too: one that
    /// never finishes fails the request at the deadline instead of holding it.
    #[tokio::test]
    async fn a_trickled_token_response_fails_at_its_deadline() {
        let token_service =
            trickling_server("HTTP/1.1 200 OK\r\ncontent-length: 60000\r\n\r\n").await;
        let server = MockServer::start().await;
        let challenge = format!("Bearer realm=\"http://{token_service}/token\",service=\"test\"");
        Mock::given(method("HEAD"))
            .and(path(format!("/v2/myrepo/blobs/{DIGEST}")))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .mount(&server)
            .await;

        let client = RegistryClient::new(server.uri().to_string());
        let started = Instant::now();
        let err = client.blob_exists("myrepo", DIGEST).await.unwrap_err();
        assert!(
            matches!(err, RegistryError::Authentication { .. }),
            "{err:?}"
        );
        assert!(
            started.elapsed() < SHORT_BODY_TIMEOUT + Duration::from_secs(10),
            "waited {:?}",
            started.elapsed()
        );
    }

    // -----------------------------------------------------------------------
    // Upload steps must survive a registry that answers only AFTER the shared
    // client's read-gap deadline: an upload's socket delivers no bytes until
    // the server has consumed the body and committed the blob, which for a
    // multi-gigabyte layer takes well over any sane read timeout. This is the
    // failure that made every large `pack push` die with "error sending
    // request" while the same PUT from curl returned 201.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_push_blob_stream_survives_slow_commit() {
        let server = MockServer::start().await;

        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/session1"),
            )
            .mount(&server)
            .await;
        // The 201 arrives only after the read-gap deadline has long passed.
        Mock::given(method("PUT"))
            .respond_with(
                ResponseTemplate::new(201).set_delay(READ_TIMEOUT + Duration::from_secs(3)),
            )
            .mount(&server)
            .await;

        let client = RegistryClient::new(server.uri().to_string());
        let body = b"large blob stand-in".to_vec();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
        client
            .push_blob_stream("myrepo", &digest, body.len() as u64, move || {
                Ok(reqwest::Body::from(body.clone()))
            })
            .await
            .expect("upload must outlive a slow server-side blob commit");
    }

    // -----------------------------------------------------------------------
    // When the monolithic PUT is rejected with a 5xx (a registry or proxy that
    // cannot carry the blob in one request — zot's ~60 s body deadline, a
    // proxy's 413), push_blob_file must retry the same blob as a chunked
    // upload rather than surfacing the failure.
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn test_push_blob_file_falls_back_to_chunked() {
        let server = MockServer::start().await;
        let content: &[u8] = b"blob that cannot travel whole";
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(content)));

        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v2/myrepo/blobs/uploads/"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-fb"),
            )
            .mount(&server)
            .await;
        // First PUT (the monolithic attempt) → 502; consumed once, so the
        // chunked finalize below reaches the 201 mock.
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(502))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/v2/myrepo/blobs/uploads/sess-fb"))
            .respond_with(
                ResponseTemplate::new(202)
                    .insert_header("Location", "/v2/myrepo/blobs/uploads/sess-fb"),
            )
            .expect(1..)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;

        let dir = std::env::temp_dir().join(format!("smolvm-fallback-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let blob_path = dir.join("blob.bin");
        std::fs::write(&blob_path, content).unwrap();

        let client = RegistryClient::new(server.uri().to_string());
        client
            .push_blob_file("myrepo", &digest, &blob_path)
            .await
            .expect("5xx on the monolithic PUT must fall back to chunked");

        std::fs::remove_dir_all(&dir).ok();
        // MockServer drop asserts the chunked PATCH + finalize PUT both ran.
    }
}

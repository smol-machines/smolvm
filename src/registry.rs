//! OCI registry credentials and reference parsing.
//!
//! This module provides:
//! - [`RegistryConfig`] — per-registry credential storage with env-var resolution
//! - [`Reference`] — OCI image reference parsing (registry/repo:tag@digest)
//! - Registry mirrors for pull-through caching
//!
//! Configuration is stored in `~/.config/smolvm/config.toml` under the
//! `[machines]` and `[images]` sections. See [`crate::settings::SmolSettings`].

use serde::{Deserialize, Serialize};
use smolvm_registry::RegistryClient;
use std::collections::HashMap;

/// How a caller authorizes a registry pull.
///
/// [`PullAuth::FromConfig`] (the default) resolves credentials from the local
/// registry config — `docker login` / `smolvm.toml` — which is what the CLI
/// uses. The explicit variants are for programmatic callers: the smol SDK passes
/// [`PullAuth::Basic`] or [`PullAuth::Bearer`] from its `registryAuth` option,
/// and the cloud passes the control-plane per-tenant token as
/// [`PullAuth::Identity`] or [`PullAuth::Bearer`]. Every surface authorizes
/// through the one [`registry_client`] path below, so behavior is identical.
#[derive(Clone, Debug, Default)]
pub enum PullAuth {
    /// Resolve credentials from `RegistryConfig` (the CLI default).
    #[default]
    FromConfig,
    /// No credentials — anonymous/public pulls.
    Anonymous,
    /// Username + password, sent as Basic to the registry's auth service.
    Basic {
        /// Registry account username.
        username: String,
        /// Registry account password or personal access token.
        password: String,
    },
    /// A pre-minted OCI bearer token, sent directly on every request.
    Bearer(String),
    /// An identity/refresh token exchanged at the auth service for a scoped token.
    Identity(String),
}

/// Build a [`RegistryClient`] for `registry`, resolving its API endpoint (Docker
/// Hub's `registry-1.docker.io`, configured mirrors, local plaintext) and
/// applying `auth`: an explicit credential, or the ones from `config` when
/// [`PullAuth::FromConfig`].
///
/// This is the single credential-resolution path shared by the pack tooling and
/// the OCI image cache, so a pull authorizes the same way whoever drives it.
pub fn registry_client(registry: &str, config: &RegistryConfig, auth: &PullAuth) -> RegistryClient {
    // Resolve the requested hostname to its Distribution API endpoint. When a
    // mirror is configured, credentials must follow the destination registry;
    // the upstream registry's secret must never be forwarded to a different host.
    // Without a mirror, only the HTTP endpoint changes:
    //   * Docker Hub is "docker.io" to users but serves the API at
    //     "registry-1.docker.io".
    //   * The smol registry's apex "smolmachines.com" (what the guest's
    //     `registry_pull_hosts` yields) serves the API at the "registry." subdomain;
    //     the already-canonical "registry.smolmachines.com" maps to itself.
    let mirror = config.get_mirror(registry).filter(|m| *m != registry);
    let effective = mirror.unwrap_or(registry);
    // A login the caller passed is for the registry the image names. A mirror
    // is another host, so it gets only what is saved for the mirror itself.
    let auth = match auth {
        PullAuth::Basic { .. } | PullAuth::Bearer(_) | PullAuth::Identity(_)
            if mirror.is_some() =>
        {
            &PullAuth::FromConfig
        }
        auth => auth,
    };
    let api_host = match effective {
        "docker.io" => "registry-1.docker.io",
        h if h == "smolmachines.com" || h.ends_with(".smolmachines.com") => SMOLMACHINES_REGISTRY,
        h => h,
    };
    let base_url = if smolvm_registry::is_local_registry(api_host) {
        format!("http://{}", api_host)
    } else {
        format!("https://{}", api_host)
    };

    // Credential lookup must follow the SAME normalization as the endpoint, or a
    // caller-supplied alias silently resolves to no credentials. The guest's
    // `registry_pull_hosts` yields the apex `smolmachines.com`, but credentials
    // are stored under the canonical `registry.smolmachines.com` — looking up the
    // raw name there degrades an authorized user to an anonymous client, and
    // their private image 401s at the gate.
    let cred_key = match effective {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io",
        h if h == "smolmachines.com" || h.ends_with(".smolmachines.com") => SMOLMACHINES_REGISTRY,
        h => h,
    };

    let client = reach_for_requests(RegistryClient::new(base_url), registry, config);
    match auth {
        PullAuth::Anonymous => client,
        PullAuth::Basic { username, password } => {
            client.with_basic_credentials(username.clone(), password.clone())
        }
        PullAuth::Bearer(token) => client.with_token(token.clone()),
        PullAuth::Identity(token) => client.with_identity_token(token.clone()),
        PullAuth::FromConfig => {
            let entry = config.registries.get(cred_key);
            if let Some(identity_token) = entry.and_then(|e| e.identity_token.as_ref()) {
                // A lapsed identity token makes the token service answer with a
                // bare 401 that reads like a permissions problem — so a returning
                // user whose short-lived credential expired hits a wall even on a
                // public, anonymous-pullable image. Surface the real cause and the
                // fix up front rather than letting the opaque 401 be the whole story.
                warn_if_credential_expired(cred_key, entry.and_then(|e| e.expires_at));
                client.with_identity_token(identity_token.clone())
            } else if let Some(cred) = config.get_credentials(cred_key) {
                // Legacy convention: username "token" means the password IS the
                // bearer token; otherwise it's standard Docker/OCI Basic auth.
                if cred.username == "token" {
                    client.with_token(cred.password)
                } else {
                    client.with_basic_credentials(cred.username, cred.password)
                }
            } else if let Some(cred) = crate::docker_config::credential_for(cred_key) {
                // Nothing in smolvm's own config: fall back to what `docker login`
                // stored, including credentials held by a credential helper.
                // An identity token needs the OAuth refresh exchange this client
                // does not speak, so only a username/secret pair is usable here.
                if cred.is_identity_token() {
                    tracing::debug!(registry = %cred_key, "docker identity token is not usable for the host-side registry client");
                    client
                } else {
                    client.with_basic_credentials(cred.username, cred.secret)
                }
            } else {
                client
            }
        }
    }
}

/// Warn to stderr when a stored identity token has already expired. Pure aside
/// from the `eprintln!`: the token is still attempted (the clock could be skewed,
/// or the registry may honor a grace window), but the user gets the real reason
/// and the two ways out before the opaque 401 lands. No-op when `expires_at` is
/// absent (long-lived / non-expiring credential) or still in the future.
fn warn_if_credential_expired(registry: &str, expires_at: Option<i64>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some(msg) = expired_credential_warning(registry, expires_at, now) {
        eprintln!("{msg}");
    }
}

/// The warning text for an expired credential, or `None` when there's nothing to
/// warn about (`expires_at` absent, or still in the future relative to `now`).
/// Split out from the `eprintln!` so the decision + wording are unit-testable.
fn expired_credential_warning(registry: &str, expires_at: Option<i64>, now: i64) -> Option<String> {
    let exp = expires_at?;
    if exp > now {
        return None;
    }
    let when = humantime::format_rfc3339_seconds(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp.max(0) as u64),
    );
    Some(format!(
        "warning: your saved credential for {registry} expired at {when} — the \
         registry will likely reject it with a 401. Run `smol login` to refresh \
         it, or remove the [machines.registries.\"{registry}\"] entry from your \
         config to pull public images anonymously."
    ))
}

/// Registry credentials and defaults for a set of OCI registries.
///
/// Used as the `[machines]` and `[images]` sections within [`SmolSettings`](crate::settings::SmolSettings).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryConfig {
    /// Per-registry configuration entries.
    #[serde(default)]
    pub registries: HashMap<String, RegistryEntry>,
    /// Default settings.
    #[serde(default)]
    pub defaults: RegistryDefaults,
}

/// Configuration for a single registry.
///
/// Two distinct auth paths — only one should be set per entry:
///
/// **Identity token path** (`identity_token`): an upstream credential (e.g. Auth0 JWT)
/// exchanged with a token service per-operation to obtain a short-lived OCI bearer token.
/// Used for smolmachines registries where a Cloudflare token service sits in front.
/// `RegistryClient::with_identity_token` implements the exchange.
///
/// **Direct bearer path** (`password` / `password_env`): an OCI bearer token sent
/// directly to the registry. Used for Docker Hub, GHCR, and other standard OCI
/// registries that accept static credentials.
///
/// `identity_token` takes precedence over `password`/`password_env` when both are set.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryEntry {
    /// Username for authentication (direct bearer path only).
    pub username: Option<String>,
    /// Direct OCI bearer token or password (not recommended for secrets; use password_env).
    pub password: Option<String>,
    /// Environment variable containing the direct OCI bearer token or password.
    pub password_env: Option<String>,
    /// Mirror URL to use instead of this registry.
    pub mirror: Option<String>,
    /// Upstream identity credential (e.g. Auth0 JWT) exchanged with a token service
    /// to obtain a short-lived OCI bearer token per-operation.
    /// When set, takes precedence over password/password_env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_token: Option<String>,
    /// OAuth refresh token used to silently renew identity_token when it expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix timestamp when identity_token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Default registry settings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryDefaults {
    /// Default registry when none specified (defaults to docker.io).
    pub registry: Option<String>,
}

// Re-export RegistryAuth from protocol to avoid duplication
pub use smolvm_protocol::RegistryAuth;

impl RegistryConfig {
    /// Get credentials for a registry, resolving environment variables.
    ///
    /// Returns `Some((username, password))` if credentials are configured and available.
    /// Returns `None` if:
    /// - No entry for this registry
    /// - No username configured
    /// - Password not available (env var not set, no direct password)
    pub fn get_credentials(&self, registry: &str) -> Option<RegistryAuth> {
        let entry = self.registries.get(registry)?;
        let username = entry.username.as_ref()?;

        // Try password_env first, then fall back to direct password
        let password = entry
            .password_env
            .as_ref()
            .and_then(|env| {
                std::env::var(env).ok().or_else(|| {
                    tracing::debug!(
                        registry = %registry,
                        env_var = %env,
                        "password environment variable not set"
                    );
                    None
                })
            })
            .or_else(|| {
                if entry.password.is_some() {
                    tracing::warn!(
                        registry = %registry,
                        "using plaintext password from config — use password_env instead"
                    );
                }
                entry.password.clone()
            })?;

        Some(RegistryAuth {
            username: username.clone(),
            password,
        })
    }

    /// Get mirror URL for a registry if configured.
    pub fn get_mirror(&self, registry: &str) -> Option<&str> {
        self.registries.get(registry)?.mirror.as_deref()
    }

    /// Get the default registry (defaults to "docker.io").
    pub fn default_registry(&self) -> &str {
        self.defaults
            .registry
            .as_deref()
            .unwrap_or(DEFAULT_REGISTRY)
    }

    /// Check if any registries are configured.
    pub fn has_registries(&self) -> bool {
        !self.registries.is_empty()
    }

    /// Set credentials for a registry, creating or updating the entry.
    ///
    /// Clears `password_env` when a direct password is provided. Preserves any
    /// existing `mirror` setting so callers do not need to re-supply it.
    pub fn set_credentials(&mut self, registry: &str, username: String, password: String) {
        let entry = self.registries.entry(registry.to_string()).or_default();
        entry.username = Some(username);
        entry.password = Some(password);
        entry.password_env = None;
        // Clear all upstream-credential fields. identity_token takes precedence
        // over password in build_registry_client(); leaving a stale identity_token
        // would silently ignore the new direct credentials.
        entry.identity_token = None;
        entry.refresh_token = None;
        entry.expires_at = None;
    }

    /// Set a token for a registry using the `username="token"` convention.
    ///
    /// Suitable for API keys and short-lived JWTs produced by `smol login`.
    /// Delegates to [`Self::set_credentials`] so mirror is preserved.
    pub fn set_token(&mut self, registry: &str, token: &str) {
        self.set_credentials(registry, "token".to_string(), token.to_string());
    }

    /// Store an upstream identity credential (e.g. an Auth0 JWT) for the
    /// registry. Unlike [`Self::set_token`], the credential is NOT sent to the
    /// registry directly — `build_registry_client` exchanges it at the
    /// registry's token service per operation (the OCI challenge flow), which
    /// is the only form the smolmachines registry accepts. Clears any
    /// direct-bearer fields so the exchange path always wins; preserves mirror.
    pub fn set_identity_token(&mut self, registry: &str, token: &str) {
        let entry = self.registries.entry(registry.to_string()).or_default();
        entry.identity_token = Some(token.to_string());
        entry.username = None;
        entry.password = None;
        entry.password_env = None;
    }
}

/// Default registry when none specified in image reference.
pub const DEFAULT_REGISTRY: &str = "docker.io";

/// Extract the registry hostname from an image reference.
///
/// # Examples
///
/// ```ignore
/// extract_registry("alpine") == "docker.io"
/// extract_registry("library/alpine") == "docker.io"
/// extract_registry("docker.io/library/alpine") == "docker.io"
/// extract_registry("ghcr.io/owner/repo") == "ghcr.io"
/// extract_registry("registry.example.com:5000/image") == "registry.example.com:5000"
/// ```
pub fn extract_registry(image: &str) -> String {
    split_image_registry(image).0.to_string()
}

/// Whether a leading `/`-separated component names an explicit registry host
/// (`host.tld/...`, `host:port/...`, or bare `localhost/...`), matching Docker
/// and `ImageRef::parse`.
fn is_explicit_registry_host(host: &str) -> bool {
    host.contains(['.', ':']) || host == "localhost"
}

/// Split off an explicit registry, keeping the tag or digest on the repository.
fn split_image_registry(image: &str) -> (&str, &str) {
    image
        .split_once('/')
        .filter(|(host, _)| is_explicit_registry_host(host))
        .unwrap_or((DEFAULT_REGISTRY, image))
}

/// The bare host of a registry (`host`, `host:port`, `[v6]`, `[v6]:port`, or a
/// bare IPv6 literal): no port, no brackets, no trailing dot, lowercase.
fn bare_registry_host(registry: &str) -> String {
    let bare = if let Some(rest) = registry.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if registry.matches(':').count() == 1 {
        registry.split(':').next().unwrap_or(registry)
    } else {
        registry
    };
    bare.trim_end_matches('.').to_ascii_lowercase()
}

/// An IPv4 address in any form `inet_aton(3)` accepts, as the resolver used
/// by a pull does: one to four parts, each decimal, `0x` hex or `0` octal, the
/// last filling the bytes the others leave (`127.1`, `0x7f.0.0.1`,
/// `2130706433`, `0177.0.0.1`).
fn parse_ipv4_any_form(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        let value = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() {
                0
            } else {
                u64::from_str_radix(hex, 16).ok()?
            }
        } else if part.len() > 1 && part.starts_with('0') {
            u64::from_str_radix(&part[1..], 8).ok()?
        } else {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()?
        };
        values.push(value);
    }
    let (last, head) = values.split_last()?;
    if head.iter().any(|&v| v > 0xff) {
        return None;
    }
    let last_bits = 8 * (4 - head.len() as u32);
    if last_bits < 32 && *last >= 1 << last_bits || *last > u64::from(u32::MAX) {
        return None;
    }
    let mut addr: u32 = 0;
    for (i, &v) in head.iter().enumerate() {
        addr |= (v as u32) << (24 - 8 * i as u32);
    }
    Some(std::net::Ipv4Addr::from(addr | *last as u32))
}

/// Whether a pull may not go to `ip`: loopback, this-network, private,
/// link-local (cloud metadata), carrier-grade NAT, broadcast, multicast or
/// reserved, and the IPv6 equivalents, with an IPv4 address carried in IPv6
/// (mapped, compatible, NAT64) judged as that IPv4 address.
pub fn private_registry_ip(ip: std::net::IpAddr) -> bool {
    smolvm_registry::is_private_address(ip)
}

/// Whether `registry` names a host a pull may not reach, judged from its
/// spelling alone: `localhost`, or an IP literal in any form a resolver
/// accepts that [`private_registry_ip`] refuses.
pub fn private_registry_literal(registry: &str) -> bool {
    let host = bare_registry_host(registry);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .ok()
        .or_else(|| parse_ipv4_any_form(&host).map(Into::into))
        .is_some_and(private_registry_ip)
}

/// Why a pull may not go to `registry`, or `None` when it may: refused by its
/// spelling ([`private_registry_literal`]) or because a name resolves to an
/// address [`private_registry_ip`] refuses. A name that does not resolve is
/// left to the pull, which fails on it like any other.
pub async fn private_registry_host(registry: &str) -> Option<String> {
    if private_registry_literal(registry) {
        return Some(format!(
            "registry host '{registry}' is a private or loopback address"
        ));
    }
    let host = bare_registry_host(registry);
    if host.parse::<std::net::IpAddr>().is_ok() || parse_ipv4_any_form(&host).is_some() {
        return None;
    }
    let lookup = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await;
    if let Ok(Ok(addrs)) = lookup {
        for addr in addrs {
            if private_registry_ip(addr.ip()) {
                // Not which address: that would let a request look up names
                // on the server's own network.
                return Some(format!(
                    "registry host '{registry}' resolves to a private or loopback address"
                ));
            }
        }
    }
    None
}

/// Whether `registry` is one this server pulls from by its operator's own
/// configuration: the smolmachines registry, the `[machines]` default, a
/// registry listed under `[machines.registries]`, or a mirror one names. Such a
/// registry may sit on a private network; a request may not name one that does.
pub fn registry_is_operator_configured(config: &RegistryConfig, registry: &str) -> bool {
    registry.eq_ignore_ascii_case(SMOLMACHINES_REGISTRY)
        || config
            .defaults
            .registry
            .as_deref()
            .is_some_and(|default| default.eq_ignore_ascii_case(registry))
        || config
            .registries
            .keys()
            .any(|listed| listed.eq_ignore_ascii_case(registry))
        || config
            .registries
            .values()
            .filter_map(|entry| entry.mirror.as_deref())
            .any(|mirror| mirror.eq_ignore_ascii_case(registry))
}

/// Refuse a pull a request (or a checkpoint file) asked for when it would go
/// to a private or loopback host, unless the operator configured that
/// registry. `image` is a full reference; its registry is what is judged.
pub async fn refuse_private_registry_pull(
    config: &RegistryConfig,
    image: &str,
) -> std::result::Result<(), String> {
    if crate::data::image_source::is_local_ref(image) {
        return Ok(());
    }
    let registry = extract_registry(image);
    if registry_is_operator_configured(config, &registry) {
        return Ok(());
    }
    match private_registry_host(&registry).await {
        Some(why) => Err(format!(
            "{why}; requests may only pull from public registries or one listed under [machines]"
        )),
        None => Ok(()),
    }
}

/// Set once this process pulls for the requests it serves.
static SERVES_REQUESTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Say that this process serves requests, so the images it pulls are named by
/// others. From then on [`reach_for_requests`] keeps those pulls off this host
/// and its network. A pull by the CLI or the SDK is its own user's and may go
/// to a registry on either.
pub fn serve_requests() {
    SERVES_REQUESTS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// `client`, limited to public addresses when this process serves requests and
/// the operator did not configure `registry`, in `config` or under
/// `[machines]`, the section a refusal points at.
///
/// [`refuse_private_registry_pull`] answers a bad reference early and clearly,
/// but it looks the name up on its own. This holds for the connections the pull
/// itself makes.
pub fn reach_for_requests(
    client: RegistryClient,
    registry: &str,
    config: &RegistryConfig,
) -> RegistryClient {
    let configured = || {
        registry_is_operator_configured(config, registry)
            || crate::SmolSettings::load()
                .is_ok_and(|settings| registry_is_operator_configured(&settings.machines, registry))
    };
    if !SERVES_REQUESTS.load(std::sync::atomic::Ordering::Relaxed) || configured() {
        client
    } else {
        client.public_addresses_only()
    }
}

/// Hosts to add to a hostname egress allow-list so a scoped machine can still
/// PULL this image in-guest on first boot.
///
/// The DNS filter matches exact-or-subdomain, so a single apex covers a
/// registry's sub-hosts. Docker Hub is the exception: its manifests live under
/// `docker.io` but blobs are served from a `docker.com` CDN, so both apexes are
/// needed. Every other registry needs only its own host.
///
/// Mirrors the control plane's `source_registry_hosts` so a machine's pull
/// behaves identically whether launched locally or via smolfleet.
pub fn registry_pull_hosts(image: &str) -> Vec<String> {
    match extract_registry(image).as_str() {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => {
            vec!["docker.io".to_string(), "docker.com".to_string()]
        }
        // GHCR answers manifests itself but redirects blob downloads to
        // pkg-containers.githubusercontent.com, so a list naming only ghcr.io
        // fails part-way through the first pull.
        "ghcr.io" => vec!["ghcr.io".to_string(), "githubusercontent.com".to_string()],
        host if host.ends_with("smolmachines.com") => vec!["smolmachines.com".to_string()],
        host => vec![host.to_string()],
    }
}

/// Whether a hostname allow list lets the guest pull `image` itself: it names
/// every apex the pull talks to ([`registry_pull_hosts`]), either the apex or
/// its subdomains, since registries answer from sub-hosts.
pub fn hosts_cover_pull(image: &str, hosts: &[String]) -> bool {
    use smolvm_protocol::host_pattern::matches;
    registry_pull_hosts(image).iter().all(|apex| {
        let apex = apex.split(':').next().unwrap_or(apex);
        let sub_host = format!("pull.{apex}");
        hosts
            .iter()
            .any(|entry| matches(apex, entry) || matches(&sub_host, entry))
    })
}

/// Rewrite an image reference to use a different registry.
///
/// # Examples
///
/// ```ignore
/// rewrite_image_registry("alpine", "mirror.example.com") == "mirror.example.com/library/alpine"
/// rewrite_image_registry("docker.io/library/alpine", "mirror.example.com") == "mirror.example.com/library/alpine"
/// rewrite_image_registry("ghcr.io/owner/repo", "mirror.example.com") == "mirror.example.com/owner/repo"
/// ```
pub fn rewrite_image_registry(image: &str, new_registry: &str) -> String {
    let (registry, path) = split_image_registry(image);
    let docker_hub = matches!(
        registry,
        DEFAULT_REGISTRY | "index.docker.io" | "registry-1.docker.io"
    );
    // A mirror cannot infer Docker Hub's implicit library/ namespace.
    if docker_hub && !path.contains('/') {
        format!("{new_registry}/library/{path}")
    } else {
        format!("{new_registry}/{path}")
    }
}

/// Default registry for smolmachines artifacts.
pub const SMOLMACHINES_REGISTRY: &str = "registry.smolmachines.com";

/// The control-plane API paired with [`SMOLMACHINES_REGISTRY`] — its OCI token
/// realm (`/v2/auth`) and identity endpoint (`/v1/me`) live here. Overridable
/// via the `SMOL_CLOUD_API` env var for self-hosted control planes.
pub const SMOLMACHINES_API: &str = "https://api.smolmachines.com";

/// Error parsing an artifact reference.
#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceError {
    /// The original input that failed to parse.
    pub input: String,
    /// What went wrong.
    pub reason: String,
}

impl std::fmt::Display for ReferenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid reference '{}': {}", self.input, self.reason)
    }
}

impl std::error::Error for ReferenceError {}

/// A parsed OCI-style reference for smolmachine artifacts.
///
/// Supports both tag and digest references:
/// ```text
/// smolmachines.com/python-dev:latest              # tag
/// smolmachines.com/python-dev@sha256:abc123...    # digest (immutable)
/// smolmachines.com/binsquare/custom:v1            # user namespace
/// python-dev:latest                                # shorthand (default registry)
/// python-dev                                       # bare (default registry + "latest")
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Reference {
    /// Registry hostname (e.g., "registry.smolmachines.com").
    pub registry: String,
    /// User namespace, if present (e.g., "binsquare"). None for official.
    pub namespace: Option<String>,
    /// Machine name (e.g., "python-dev").
    pub name: String,
    /// Tag (e.g., "latest", "v1.0"). None if digest is set.
    pub tag: Option<String>,
    /// Digest (e.g., "sha256:abc123..."). None if tag is set.
    pub digest: Option<String>,
}

/// An OCI distribution tag: `[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`.
fn is_valid_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A registry host as it may appear in a reference: a name or address, an
/// optional port, and the brackets of an IPv6 literal.
fn is_valid_registry_host(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
}

impl Reference {
    /// Parse a reference string.
    ///
    /// Returns a [`ReferenceError`] if the reference is empty or malformed.
    pub fn parse(input: &str) -> std::result::Result<Self, ReferenceError> {
        let raw_input = input;
        let input = input.trim();

        let err = |reason: &str| ReferenceError {
            input: raw_input.to_string(),
            reason: reason.to_string(),
        };

        if input.is_empty() {
            return Err(err("empty reference"));
        }

        // Split off digest (@sha256:...) or tag (:tag) from the end.
        // Digest takes precedence: `image@sha256:...` is a digest ref even if
        // there's a `:` in the name part.
        let (path, tag, digest) = if let Some(at_pos) = input.find('@') {
            let mut path = &input[..at_pos];
            let digest_str = &input[at_pos + 1..];
            validate_digest(raw_input, digest_str)?;
            // `name:tag@sha256:...` pins by digest and keeps the tag only as a
            // label; the digest decides the content, as for Docker. A `:`
            // before the last `/` is a registry port, not a tag.
            let last_segment = path.rfind('/').map(|p| p + 1).unwrap_or(0);
            if let Some(colon) = path[last_segment..].find(':') {
                path = &path[..last_segment + colon];
            }
            (path, None, Some(digest_str.to_string()))
        } else {
            // No digest — check for tag after the last colon.
            // But we must not split on `:` inside a registry hostname with port
            // (e.g., "localhost:5000/image:tag").
            // Strategy: find the last `/`, then look for `:` after it.
            let tag_split_from = input.rfind('/').map(|p| p + 1).unwrap_or(0);
            let after_last_slash = &input[tag_split_from..];

            if let Some(colon_pos) = after_last_slash.find(':') {
                let abs_colon = tag_split_from + colon_pos;
                let path = &input[..abs_colon];
                let tag = &input[abs_colon + 1..];
                if tag.is_empty() {
                    return Err(err("empty tag"));
                }
                // The tag is formatted into the manifest URL, where `..` and
                // `\` would steer the request to another repository.
                if !is_valid_tag(tag) {
                    return Err(err("invalid tag (disallowed characters)"));
                }
                (path, Some(tag.to_string()), None)
            } else {
                (input, None, None)
            }
        };

        // Now parse the path into registry / namespace / name.
        let parts: Vec<&str> = path.split('/').collect();

        let (registry, namespace, name) = match parts.len() {
            1 => {
                // "python-dev" — bare name, default registry
                (
                    SMOLMACHINES_REGISTRY.to_string(),
                    None,
                    parts[0].to_string(),
                )
            }
            2 => {
                let first = parts[0];
                if is_explicit_registry_host(first) {
                    // "smolmachines.com/python-dev" — registry + name (official)
                    (first.to_string(), None, parts[1].to_string())
                } else {
                    // "binsquare/custom" — namespace + name (default registry)
                    (
                        SMOLMACHINES_REGISTRY.to_string(),
                        Some(first.to_string()),
                        parts[1].to_string(),
                    )
                }
            }
            3 => {
                // "smolmachines.com/binsquare/custom" — registry + namespace + name
                let first = parts[0];
                if !is_explicit_registry_host(first) {
                    return Err(ReferenceError {
                        input: raw_input.to_string(),
                        reason: format!(
                            "first component '{}' doesn't look like a registry hostname",
                            first
                        ),
                    });
                }
                (
                    first.to_string(),
                    Some(parts[1].to_string()),
                    parts[2].to_string(),
                )
            }
            n => {
                // 4+ components — only valid when the first component is an explicit
                // registry hostname (contains '.', ':', or is "localhost"). All middle
                // components become the namespace, preserving arbitrary repository depth.
                // Examples:
                //   ghcr.io/org/team/machine:latest  → ns="org/team", name="machine"
                //   us-docker.pkg.dev/proj/repo/img  → ns="proj/repo", name="img"
                //   localhost:5000/a/b/c:dev         → ns="a/b",       name="c"
                let first = parts[0];
                if !is_explicit_registry_host(first) {
                    return Err(ReferenceError {
                        input: raw_input.to_string(),
                        reason: format!(
                            "first component '{}' doesn't look like a registry hostname",
                            first
                        ),
                    });
                }
                let name = parts[n - 1].to_string();
                let namespace = parts[1..n - 1].join("/");
                (first.to_string(), Some(namespace), name)
            }
        };

        if name.is_empty() {
            return Err(err("empty name"));
        }
        // The registry becomes the URL's authority; nothing in it may end the
        // authority and start a path or query of its own.
        if !is_valid_registry_host(&registry) {
            return Err(err("invalid registry host (disallowed characters)"));
        }

        // Reject empty path components (e.g. ghcr.io/org//machine from a double slash).
        if let Some(ns) = &namespace {
            for component in ns.split('/') {
                if component.is_empty() {
                    return Err(err("empty repository component (check for double slashes)"));
                }
            }
        }

        // Reject any repository component that could break out of the `/v2/<repo>/`
        // prefix when interpolated into a registry URL: a `.`/`..` traversal segment
        // or anything outside the OCI repository charset (notably `%`, which can
        // smuggle an encoded slash). Without this, `..` in a component turns
        // `/v2/<repo>/manifests/...` into a request to an unrelated path on the host.
        for component in namespace
            .iter()
            .flat_map(|ns| ns.split('/'))
            .chain(std::iter::once(name.as_str()))
        {
            if !is_valid_repo_component(component) {
                return Err(err(
                    "invalid repository component (path traversal or disallowed characters)",
                ));
            }
        }

        Ok(Reference {
            registry,
            namespace,
            name,
            tag,
            digest,
        })
    }

    /// The full repository path (namespace/name or just name).
    pub fn repository(&self) -> String {
        match &self.namespace {
            Some(ns) => format!("{}/{}", ns, self.name),
            None => self.name.clone(),
        }
    }
}

/// A single `/`-delimited repository path component is safe to interpolate into a
/// `/v2/<repo>/...` registry URL: non-empty, not a `.`/`..` traversal segment, and
/// limited to the OCI repository charset `[A-Za-z0-9._-]` (so no `%`, `/`, or other
/// URL metacharacters that could smuggle an encoded slash or escape the prefix).
fn is_valid_repo_component(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let repo = self.repository();
        let suffix = if let Some(ref d) = self.digest {
            format!("@{}", d)
        } else if let Some(ref t) = self.tag {
            format!(":{}", t)
        } else {
            ":latest".to_string()
        };
        write!(f, "{}/{}{}", self.registry, repo, suffix)
    }
}

/// Validate a digest string: must be `sha256:` followed by exactly 64 hex chars.
fn validate_digest(raw_input: &str, digest: &str) -> std::result::Result<(), ReferenceError> {
    let hex = match digest.strip_prefix("sha256:") {
        Some(h) => h,
        None => {
            return Err(ReferenceError {
                input: raw_input.to_string(),
                reason: format!(
                    "unsupported digest algorithm in '{}': only sha256 is supported",
                    digest
                ),
            });
        }
    };

    if hex.len() != 64 {
        return Err(ReferenceError {
            input: raw_input.to_string(),
            reason: format!("digest has {} hex chars, expected 64", hex.len()),
        });
    }

    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ReferenceError {
            input: raw_input.to_string(),
            reason: "digest contains non-hex characters".to_string(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn every_spelling_of_a_private_registry_host_is_refused() {
        for host in [
            "127.0.0.1:10081",
            "127.1:10081",
            "0x7f.0.0.1:10081",
            "2130706433:10081",
            "127.0.0.1.:10081",
            "0177.0.0.1",
            "localhost:5000",
            "LOCALHOST",
            "registry.localhost:5000",
            "0.0.0.0",
            "169.254.169.254",
            "10.0.0.5:5000",
            "172.17.0.2:8080",
            "192.168.1.10",
            "100.64.0.1",
            "255.255.255.255",
            "[::1]:5000",
            "::1",
            "[::ffff:127.0.0.1]:5000",
            "[::ffff:7f00:1]",
            "[64:ff9b::a9fe:a9fe]",
            "[fe80::1]",
            "[fc00::1]:443",
        ] {
            assert!(private_registry_literal(host), "{host} should be refused");
        }
        for host in [
            "registry-1.docker.io",
            "registry.smolmachines.com",
            "ghcr.io",
            "127.example.com",
            "0x7f.example.com",
            "8.8.8.8",
            "203.0.113.7:5000",
            "[2606:4700::1111]",
        ] {
            assert!(!private_registry_literal(host), "{host} should be allowed");
        }
    }

    #[test]
    fn ipv4_is_read_in_every_form_a_resolver_reads() {
        let lo = Some(std::net::Ipv4Addr::new(127, 0, 0, 1));
        for form in [
            "127.0.0.1",
            "127.1",
            "127.0.1",
            "2130706433",
            "0x7f.0.0.1",
            "0x7f000001",
            "0177.0.0.1",
        ] {
            assert_eq!(parse_ipv4_any_form(form), lo, "{form}");
        }
        for bad in [
            "",
            "1..2",
            "256.1.1.1",
            "1.2.3.4.5",
            "1.2.3.256",
            "4294967296",
            "08.1.1.1",
            "a.b.c.d",
        ] {
            assert_eq!(parse_ipv4_any_form(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_requested_pull_from_a_private_host_is_refused_unless_configured() {
        let mut config = RegistryConfig::default();
        for image in [
            "127.0.0.1:10081/a/b:latest",
            "127.1:10081/a/b:latest",
            "2130706433:10081/a/b:latest",
            "[::ffff:127.0.0.1]:5000/a:v1",
            "169.254.169.254/latest:v1",
            "100.64.0.1:5000/a:v1",
        ] {
            assert!(
                refuse_private_registry_pull(&config, image).await.is_err(),
                "{image}"
            );
        }
        for image in [
            "8.8.8.8/app:v1",
            "203.0.113.7:5000/app:v1",
            "local:0123456789abcdef",
        ] {
            refuse_private_registry_pull(&config, image).await.unwrap();
        }
        // An operator's own registry may be private.
        config
            .registries
            .insert("10.0.0.5:5000".into(), Default::default());
        refuse_private_registry_pull(&config, "10.0.0.5:5000/team/app:v1")
            .await
            .unwrap();
        assert!(
            refuse_private_registry_pull(&config, "10.0.0.6:5000/team/app:v1")
                .await
                .is_err()
        );
    }
    use super::*;

    #[test]
    fn a_hostname_list_covers_a_pull_only_when_it_names_every_registry_host() {
        let list = |hosts: &[&str]| hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>();
        assert!(!hosts_cover_pull(
            "ghcr.io/acme/app:1",
            &list(&["api.example.com"])
        ));
        assert!(!hosts_cover_pull("ghcr.io/acme/app:1", &list(&["ghcr.io"])));
        assert!(hosts_cover_pull(
            "ghcr.io/acme/app:1",
            &list(&["ghcr.io", "githubusercontent.com"])
        ));
        assert!(!hosts_cover_pull("alpine", &list(&["docker.io"])));
        assert!(hosts_cover_pull(
            "alpine",
            &list(&["docker.io", "docker.com"])
        ));
        assert!(hosts_cover_pull(
            "registry.vendor.example/tool:1",
            &list(&["registry.vendor.example"])
        ));
        assert!(!hosts_cover_pull("registry.vendor.example/tool:1", &[]));
    }

    #[test]
    fn expired_credential_warning_fires_only_when_past() {
        // No expiry recorded (long-lived credential) → never warns.
        assert!(expired_credential_warning("registry.smolmachines.com", None, 1000).is_none());
        // Still valid (expiry in the future) → no warning.
        assert!(
            expired_credential_warning("registry.smolmachines.com", Some(2000), 1000).is_none()
        );
        // Lapsed → an actionable warning naming the registry + both remedies.
        let msg = expired_credential_warning("registry.smolmachines.com", Some(500), 1000)
            .expect("an expired credential must warn");
        assert!(msg.contains("registry.smolmachines.com"));
        assert!(msg.contains("smol login"));
        assert!(msg.contains("anonymously"));
        // Exactly-at-expiry counts as expired (exp <= now).
        assert!(expired_credential_warning("r", Some(1000), 1000).is_some());
    }

    #[test]
    fn test_extract_registry_implicit_dockerhub() {
        assert_eq!(extract_registry("alpine"), "docker.io");
        assert_eq!(extract_registry("alpine:latest"), "docker.io");
        assert_eq!(extract_registry("library/alpine"), "docker.io");
        assert_eq!(extract_registry("myuser/myimage"), "docker.io");
    }

    #[test]
    fn test_extract_registry_explicit() {
        assert_eq!(extract_registry("docker.io/library/alpine"), "docker.io");
        assert_eq!(extract_registry("ghcr.io/owner/repo"), "ghcr.io");
        assert_eq!(extract_registry("gcr.io/project/image"), "gcr.io");
        assert_eq!(
            extract_registry("registry.example.com/image"),
            "registry.example.com"
        );
        assert_eq!(extract_registry("localhost:5000/image"), "localhost:5000");
    }

    #[test]
    fn localhost_without_port_is_an_explicit_registry() {
        assert_eq!(extract_registry("localhost/myimage:v1"), "localhost");
        assert_eq!(
            rewrite_image_registry("localhost/myimage:v1", "mirror.example.com"),
            "mirror.example.com/myimage:v1"
        );
        let r = Reference::parse("localhost/myimage:v1").unwrap();
        assert_eq!(r.registry, "localhost");
        assert_eq!(r.namespace, None);
        assert_eq!(r.name, "myimage");
        let nested = Reference::parse("localhost/org/myimage:v1").unwrap();
        assert_eq!(nested.registry, "localhost");
        assert_eq!(nested.namespace.as_deref(), Some("org"));
        assert_eq!(nested.name, "myimage");
    }

    #[test]
    fn test_registry_pull_hosts_dockerhub_two_apexes() {
        // Docker Hub serves blobs from a docker.com CDN, so both apexes are
        // needed; a bare/library ref defaults to Docker Hub.
        let expect = vec!["docker.io".to_string(), "docker.com".to_string()];
        assert_eq!(registry_pull_hosts("alpine"), expect);
        assert_eq!(registry_pull_hosts("library/alpine:3.19"), expect);
        assert_eq!(registry_pull_hosts("docker.io/library/nginx"), expect);
        assert_eq!(registry_pull_hosts("registry-1.docker.io/foo/bar"), expect);
    }

    #[test]
    fn test_registry_pull_hosts_ghcr_needs_its_blob_host() {
        assert_eq!(
            registry_pull_hosts("ghcr.io/acme/app:1"),
            vec!["ghcr.io", "githubusercontent.com"]
        );
    }

    #[test]
    fn test_registry_pull_hosts_explicit_registry() {
        // A single apex covers the registry's sub-hosts via subdomain matching.
        assert_eq!(registry_pull_hosts("quay.io/acme/app:1"), vec!["quay.io"]);
        assert_eq!(
            registry_pull_hosts("registry.example.com:5000/img"),
            vec!["registry.example.com:5000"]
        );
    }

    #[test]
    fn test_registry_pull_hosts_smolmachines_apex() {
        assert_eq!(
            registry_pull_hosts("registry.smolmachines.com/lib/alpine"),
            vec!["smolmachines.com"]
        );
    }

    #[test]
    fn test_rewrite_image_registry() {
        // Implicit docker.io
        assert_eq!(
            rewrite_image_registry("alpine", "mirror.example.com"),
            "mirror.example.com/library/alpine"
        );
        assert_eq!(
            rewrite_image_registry("myuser/myimage", "mirror.example.com"),
            "mirror.example.com/myuser/myimage"
        );

        // Explicit registry
        assert_eq!(
            rewrite_image_registry("docker.io/library/alpine", "mirror.example.com"),
            "mirror.example.com/library/alpine"
        );
        assert_eq!(
            rewrite_image_registry("ghcr.io/owner/repo", "mirror.example.com"),
            "mirror.example.com/owner/repo"
        );
    }

    #[test]
    fn rewrite_image_registry_keeps_docker_hub_library_paths() {
        for image in [
            "alpine:3.20",
            "docker.io/alpine:3.20",
            "index.docker.io/alpine:3.20",
            "registry-1.docker.io/alpine:3.20",
            "docker.io/library/alpine:3.20",
        ] {
            assert_eq!(
                rewrite_image_registry(image, "mirror.example.com"),
                "mirror.example.com/library/alpine:3.20",
                "{image}"
            );
        }
    }

    #[test]
    fn rewrite_image_registry_only_replaces_a_complete_registry_component() {
        assert_eq!(
            rewrite_image_registry("docker.io-tools:dev", "mirror.example.com"),
            "mirror.example.com/library/docker.io-tools:dev"
        );
        assert_eq!(
            rewrite_image_registry("example.org:5000/app:v1", "mirror.example.com"),
            "mirror.example.com/app:v1"
        );
    }

    #[test]
    fn test_registry_config_default() {
        let config = RegistryConfig::default();
        assert!(config.registries.is_empty());
        assert_eq!(config.default_registry(), "docker.io");
    }

    #[test]
    fn test_get_credentials_with_direct_password() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "docker.io".to_string(),
            RegistryEntry {
                username: Some("testuser".to_string()),
                password: Some("testpass".to_string()),
                password_env: None,
                mirror: None,
                ..Default::default()
            },
        );

        let creds = config.get_credentials("docker.io");
        assert!(creds.is_some());
        let creds = creds.unwrap();
        assert_eq!(creds.username, "testuser");
        assert_eq!(creds.password, "testpass");
    }

    #[test]
    fn test_get_credentials_missing_username() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "docker.io".to_string(),
            RegistryEntry {
                username: None,
                password: Some("testpass".to_string()),
                password_env: None,
                mirror: None,
                ..Default::default()
            },
        );

        assert!(config.get_credentials("docker.io").is_none());
    }

    #[test]
    fn test_get_credentials_missing_password() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "docker.io".to_string(),
            RegistryEntry {
                username: Some("testuser".to_string()),
                password: None,
                password_env: None,
                mirror: None,
                ..Default::default()
            },
        );

        assert!(config.get_credentials("docker.io").is_none());
    }

    #[test]
    fn test_get_mirror() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "docker.io".to_string(),
            RegistryEntry {
                username: None,
                password: None,
                password_env: None,
                mirror: Some("mirror.example.com".to_string()),
                ..Default::default()
            },
        );

        assert_eq!(config.get_mirror("docker.io"), Some("mirror.example.com"));
        assert_eq!(config.get_mirror("ghcr.io"), None);
    }

    #[test]
    fn test_parse_config() {
        let toml_content = r#"
[defaults]
registry = "docker.io"

[registries."docker.io"]
username = "myuser"
password_env = "DOCKER_TOKEN"

[registries."ghcr.io"]
username = "github_user"
password = "direct_password"
mirror = "ghcr-mirror.example.com"
"#;

        let config: RegistryConfig = toml::from_str(toml_content).unwrap();
        assert_eq!(config.registries.len(), 2);
        assert_eq!(config.default_registry(), "docker.io");

        let docker_entry = config.registries.get("docker.io").unwrap();
        assert_eq!(docker_entry.username.as_deref(), Some("myuser"));
        assert_eq!(docker_entry.password_env.as_deref(), Some("DOCKER_TOKEN"));

        let ghcr_entry = config.registries.get("ghcr.io").unwrap();
        assert_eq!(ghcr_entry.username.as_deref(), Some("github_user"));
        assert_eq!(ghcr_entry.password.as_deref(), Some("direct_password"));
        assert_eq!(
            ghcr_entry.mirror.as_deref(),
            Some("ghcr-mirror.example.com")
        );
    }

    #[test]
    fn test_get_credentials_with_env_password() {
        // Set environment variable for this test
        std::env::set_var("SMOLVM_TEST_TOKEN", "env_password_123");

        let mut config = RegistryConfig::default();
        config.registries.insert(
            "test.io".to_string(),
            RegistryEntry {
                username: Some("envuser".to_string()),
                password: None,
                password_env: Some("SMOLVM_TEST_TOKEN".to_string()),
                mirror: None,
                ..Default::default()
            },
        );

        let creds = config.get_credentials("test.io");
        assert!(creds.is_some());
        let creds = creds.unwrap();
        assert_eq!(creds.username, "envuser");
        assert_eq!(creds.password, "env_password_123");

        // Clean up
        std::env::remove_var("SMOLVM_TEST_TOKEN");
    }

    #[test]
    fn test_get_credentials_env_var_not_set() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "test.io".to_string(),
            RegistryEntry {
                username: Some("user".to_string()),
                password: None,
                password_env: Some("SMOLVM_NONEXISTENT_VAR".to_string()),
                mirror: None,
                ..Default::default()
            },
        );

        // Should return None when env var is not set
        assert!(config.get_credentials("test.io").is_none());
    }

    #[test]
    fn test_has_registries() {
        let mut config = RegistryConfig::default();
        assert!(!config.has_registries());

        config
            .registries
            .insert("docker.io".to_string(), RegistryEntry::default());
        assert!(config.has_registries());
    }

    #[test]
    fn test_extract_registry_edge_cases() {
        // Image with tag containing colon (version)
        assert_eq!(extract_registry("alpine:3.18.0"), "docker.io");

        // Image with digest
        assert_eq!(extract_registry("alpine@sha256:abc123"), "docker.io");

        // Registry with port and path
        assert_eq!(
            extract_registry("registry.example.com:5000/myorg/myimage:latest"),
            "registry.example.com:5000"
        );
    }

    #[test]
    fn test_rewrite_image_registry_with_tag() {
        assert_eq!(
            rewrite_image_registry("alpine:3.18", "mirror.example.com"),
            "mirror.example.com/library/alpine:3.18"
        );

        assert_eq!(
            rewrite_image_registry("nginx:latest", "mirror.example.com"),
            "mirror.example.com/library/nginx:latest"
        );
    }

    #[test]
    fn test_default_registry_custom() {
        let mut config = RegistryConfig::default();
        config.defaults.registry = Some("custom.registry.io".to_string());
        assert_eq!(config.default_registry(), "custom.registry.io");
    }

    // --- Reference parser tests ---

    #[test]
    fn test_reference_bare_name() {
        let r = Reference::parse("python-dev").unwrap();
        assert_eq!(r.registry, SMOLMACHINES_REGISTRY);
        assert_eq!(r.namespace, None);
        assert_eq!(r.name, "python-dev");
        assert_eq!(r.tag, None);
        assert_eq!(r.digest, None);
    }

    #[test]
    fn test_reference_name_with_tag() {
        let r = Reference::parse("python-dev:latest").unwrap();
        assert_eq!(r.registry, SMOLMACHINES_REGISTRY);
        assert_eq!(r.namespace, None);
        assert_eq!(r.name, "python-dev");
        assert_eq!(r.tag, Some("latest".to_string()));
        assert_eq!(r.digest, None);
    }

    #[test]
    fn test_reference_registry_and_name() {
        let r = Reference::parse("smolmachines.com/python-dev:latest").unwrap();
        assert_eq!(r.registry, "smolmachines.com");
        assert_eq!(r.namespace, None);
        assert_eq!(r.name, "python-dev");
        assert_eq!(r.tag, Some("latest".to_string()));
    }

    #[test]
    fn test_reference_registry_namespace_name() {
        let r = Reference::parse("smolmachines.com/binsquare/custom:v1").unwrap();
        assert_eq!(r.registry, "smolmachines.com");
        assert_eq!(r.namespace, Some("binsquare".to_string()));
        assert_eq!(r.name, "custom");
        assert_eq!(r.tag, Some("v1".to_string()));
    }

    #[test]
    fn test_reference_namespace_without_registry() {
        let r = Reference::parse("binsquare/custom:v1").unwrap();
        assert_eq!(r.registry, SMOLMACHINES_REGISTRY);
        assert_eq!(r.namespace, Some("binsquare".to_string()));
        assert_eq!(r.name, "custom");
        assert_eq!(r.tag, Some("v1".to_string()));
    }

    #[test]
    fn test_reference_digest() {
        let digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let input = format!("python-dev@{}", digest);
        let r = Reference::parse(&input).unwrap();
        assert_eq!(r.registry, SMOLMACHINES_REGISTRY);
        assert_eq!(r.name, "python-dev");
        assert_eq!(r.tag, None);
        assert_eq!(r.digest, Some(digest.to_string()));
    }

    #[test]
    fn a_tag_beside_a_digest_is_a_label_and_the_digest_wins() {
        let digest = "sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507";
        // The reference a tenant used for its own copy of an image.
        let input = format!(
            "registry.smolmachines.com/tenants/tenant-9d74f78801124de795246870fb57388c/alpine:3.21@{digest}"
        );
        let r = Reference::parse(&input).unwrap();
        assert_eq!(r.registry, "registry.smolmachines.com");
        assert_eq!(
            r.namespace.as_deref(),
            Some("tenants/tenant-9d74f78801124de795246870fb57388c")
        );
        assert_eq!(r.name, "alpine");
        assert_eq!(r.tag, None);
        assert_eq!(r.digest.as_deref(), Some(digest));

        let r = Reference::parse(&format!("alpine:3.21@{digest}")).unwrap();
        assert_eq!(
            (r.name.as_str(), r.digest.as_deref()),
            ("alpine", Some(digest))
        );

        // A registry port is not a tag.
        let r = Reference::parse(&format!("localhost:5000/img:v1@{digest}")).unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.name, "img");
        let r = Reference::parse(&format!("localhost:5000/img@{digest}")).unwrap();
        assert_eq!(r.name, "img");

        // Dropping the tag must not open the traversal guard.
        assert!(Reference::parse(&format!("ghcr.io/../img:v1@{digest}")).is_err());
    }

    #[test]
    fn test_reference_registry_with_port() {
        let r = Reference::parse("localhost:5000/myimage:latest").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.namespace, None);
        assert_eq!(r.name, "myimage");
        assert_eq!(r.tag, Some("latest".to_string()));
    }

    #[test]
    fn test_reference_display() {
        let r = Reference::parse("python-dev:latest").unwrap();
        assert_eq!(
            r.to_string(),
            format!("{}/python-dev:latest", SMOLMACHINES_REGISTRY)
        );

        let r = Reference::parse("python-dev").unwrap();
        // Bare name gets :latest in display
        assert_eq!(
            r.to_string(),
            format!("{}/python-dev:latest", SMOLMACHINES_REGISTRY)
        );
    }

    #[test]
    fn test_reference_display_digest() {
        let digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let input = format!("smolmachines.com/python-dev@{}", digest);
        let r = Reference::parse(&input).unwrap();
        assert_eq!(
            r.to_string(),
            format!("smolmachines.com/python-dev@{}", digest)
        );
    }

    #[test]
    fn test_reference_error_empty() {
        let err = Reference::parse("").unwrap_err();
        assert_eq!(err.reason, "empty reference");
        assert!(Reference::parse("  ").is_err());
    }

    #[test]
    fn test_reference_error_invalid_digest_algorithm() {
        let err = Reference::parse("python-dev@md5:abc123").unwrap_err();
        assert!(err.reason.contains("unsupported digest algorithm"));
    }

    #[test]
    fn test_reference_error_digest_too_short() {
        let err = Reference::parse("python-dev@sha256:tooshort").unwrap_err();
        assert!(err.reason.contains("hex chars, expected 64"));
    }

    #[test]
    fn test_reference_error_digest_non_hex() {
        // 64 chars but contains 'g' which is not hex
        let bad = format!(
            "python-dev@sha256:{}",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567g9"
        );
        let err = Reference::parse(&bad).unwrap_err();
        assert!(err.reason.contains("non-hex"));
    }

    #[test]
    fn test_reference_error_empty_tag() {
        let err = Reference::parse("python-dev:").unwrap_err();
        assert_eq!(err.reason, "empty tag");
    }

    #[test]
    fn test_reference_deep_path_ghcr() {
        // ghcr.io/org/team/machine:latest
        let r = Reference::parse("ghcr.io/org/team/machine:latest").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.namespace, Some("org/team".to_string()));
        assert_eq!(r.name, "machine");
        assert_eq!(r.tag, Some("latest".to_string()));
        assert_eq!(r.repository(), "org/team/machine");
    }

    #[test]
    fn test_reference_deep_path_gcr() {
        // us-docker.pkg.dev/project/repo/image:tag (GCR Artifact Registry style)
        let r = Reference::parse("us-docker.pkg.dev/project/repo/image:v2").unwrap();
        assert_eq!(r.registry, "us-docker.pkg.dev");
        assert_eq!(r.namespace, Some("project/repo".to_string()));
        assert_eq!(r.name, "image");
        assert_eq!(r.tag, Some("v2".to_string()));
        assert_eq!(r.repository(), "project/repo/image");
    }

    #[test]
    fn test_reference_deep_path_localhost() {
        // localhost:5000/a/b/c:dev
        let r = Reference::parse("localhost:5000/a/b/c:dev").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.namespace, Some("a/b".to_string()));
        assert_eq!(r.name, "c");
        assert_eq!(r.tag, Some("dev".to_string()));
    }

    #[test]
    fn test_reference_deep_path_explicit_registry_required() {
        // 4+ components without a registry hostname — must fail
        let err = Reference::parse("org/team/repo/image:latest").unwrap_err();
        assert!(
            err.reason.contains("doesn't look like a registry hostname"),
            "unexpected reason: {}",
            err.reason
        );
    }

    #[test]
    fn test_reference_rejects_empty_path_components() {
        // Double slashes produce empty components — must be caught
        let err = Reference::parse("ghcr.io/org//machine:latest").unwrap_err();
        assert!(
            err.reason.contains("empty repository component"),
            "unexpected reason: {}",
            err.reason
        );
    }

    #[test]
    fn a_tag_or_registry_that_could_reshape_the_url_is_refused() {
        for reference in [
            r"registry.example/victim/private:..\..\attacker\x",
            "registry.example/app:..",
            "registry.example/app:.",
            "registry.example/app:latest?x=1",
            "registry.example/app:latest#",
            "registry.example/app:%2e%2e",
            "registry.example/app:-v1",
            r"127.0.0.1:8080\admin\x?q=/repo:tag",
        ] {
            assert!(Reference::parse(reference).is_err(), "{reference} accepted");
        }
        let long = format!("registry.example/app:{}", "a".repeat(129));
        assert!(Reference::parse(&long).is_err());
        for reference in [
            "python:3.12-slim_x",
            "localhost:5000/app:dev",
            "[::1]:5000/app:v1",
            "my_registry.internal:8443/team/app:v1",
            "ghcr.io/org/team/machine:latest",
        ] {
            assert!(Reference::parse(reference).is_ok(), "{reference} refused");
        }
        let longest = format!("registry.example/app:{}", "a".repeat(128));
        assert!(Reference::parse(&longest).is_ok());
    }

    #[test]
    fn test_reference_rejects_repository_path_traversal() {
        // A `..` component would turn `/v2/<repo>/...` into a request to an
        // unrelated path on the registry host — reject it (and `.`, and any
        // component carrying URL metacharacters like `%`).
        for bad in [
            "127.0.0.1:8081/../api/v1/machines:latest",
            "registry.example.com/org/../secret:latest",
            "registry.example.com/org/%2e%2e:latest",
            "registry.example.com/org/a%2fb:latest",
            "registry.example.com/./machine:latest",
        ] {
            let err = Reference::parse(bad).unwrap_err();
            assert!(
                err.reason.contains("invalid repository component"),
                "expected rejection for {bad}, got: {}",
                err.reason
            );
        }
    }

    #[test]
    fn test_reference_accepts_normal_repositories() {
        // The guard must not reject legitimate OCI repository paths.
        for ok in [
            "python-dev:latest",
            "binsquare/custom:v1",
            "ghcr.io/org/team/machine:latest",
            "registry.example.com/a.b_c-d/img:latest",
        ] {
            assert!(Reference::parse(ok).is_ok(), "should accept {ok}");
        }
    }

    // ── set_credentials / set_token / save ──────────────────────────────────

    #[test]
    fn test_set_credentials_new_entry() {
        let mut config = RegistryConfig::default();
        config.set_credentials("registry.example.com", "user".into(), "pass".into());

        let creds = config.get_credentials("registry.example.com").unwrap();
        assert_eq!(creds.username, "user");
        assert_eq!(creds.password, "pass");
    }

    #[test]
    fn test_set_credentials_overwrites_password_env() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "registry.example.com".to_string(),
            RegistryEntry {
                username: Some("old".to_string()),
                password: None,
                password_env: Some("OLD_TOKEN_ENV".to_string()),
                mirror: Some("mirror.example.com".to_string()),
                ..Default::default()
            },
        );

        config.set_credentials("registry.example.com", "new".into(), "newpass".into());

        let entry = config.registries.get("registry.example.com").unwrap();
        assert_eq!(entry.username.as_deref(), Some("new"));
        assert_eq!(entry.password.as_deref(), Some("newpass"));
        assert_eq!(entry.password_env, None, "password_env must be cleared");
        assert_eq!(
            entry.mirror.as_deref(),
            Some("mirror.example.com"),
            "mirror must be preserved"
        );
    }

    #[test]
    fn test_set_credentials_clears_identity_token() {
        // If an entry previously had an identity_token, switching to direct credentials
        // via set_credentials must clear it. identity_token takes precedence in
        // build_registry_client(); a stale one would silently ignore the new password.
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "registry.smolmachines.com".to_string(),
            RegistryEntry {
                identity_token: Some("eyJ_old_jwt".to_string()),
                refresh_token: Some("old_refresh".to_string()),
                expires_at: Some(9999999999),
                ..Default::default()
            },
        );

        config.set_credentials(
            "registry.smolmachines.com",
            "user".into(),
            "direct_bearer".into(),
        );

        let entry = config.registries.get("registry.smolmachines.com").unwrap();
        assert_eq!(entry.password.as_deref(), Some("direct_bearer"));
        assert_eq!(
            entry.identity_token, None,
            "stale identity_token must be cleared"
        );
        assert_eq!(
            entry.refresh_token, None,
            "stale refresh_token must be cleared"
        );
        assert_eq!(entry.expires_at, None, "stale expires_at must be cleared");
    }

    #[test]
    fn test_set_token_uses_token_username() {
        let mut config = RegistryConfig::default();
        config.set_token("registry.smolmachines.com", "eyJhbGci.test");

        let creds = config.get_credentials("registry.smolmachines.com").unwrap();
        assert_eq!(creds.username, "token");
        assert_eq!(creds.password, "eyJhbGci.test");
    }

    /// The guest's `registry_pull_hosts` yields the smol registry's APEX
    /// (`smolmachines.com`), while credentials are stored under the canonical
    /// `registry.smolmachines.com`. Credential lookup must normalize the same way
    /// the API endpoint does — otherwise an authorized user silently gets an
    /// anonymous client and their private image 401s at the auth gate.
    #[test]
    fn registry_client_finds_credentials_via_the_smol_registry_apex() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "registry.smolmachines.com".to_string(),
            RegistryEntry {
                identity_token: Some("eyJ_upstream_jwt".to_string()),
                ..Default::default()
            },
        );

        // Canonical name resolves (the pre-existing behavior).
        let canonical =
            registry_client("registry.smolmachines.com", &config, &PullAuth::FromConfig);
        assert_eq!(canonical.identity_token(), Some("eyJ_upstream_jwt"));

        // The apex must resolve to the SAME credential, not silently to anonymous.
        let apex = registry_client("smolmachines.com", &config, &PullAuth::FromConfig);
        assert_eq!(
            apex.identity_token(),
            Some("eyJ_upstream_jwt"),
            "apex must resolve to the canonical registry's credentials"
        );

        // An unrelated host still gets no credentials.
        let other = registry_client("ghcr.io", &config, &PullAuth::FromConfig);
        assert_eq!(other.identity_token(), None);
    }

    #[test]
    fn registry_mirror_uses_only_its_own_credentials() {
        let mut config = RegistryConfig::default();
        config.registries.insert(
            "origin.example.invalid".to_string(),
            RegistryEntry {
                mirror: Some("mirror.example.invalid".to_string()),
                identity_token: Some("upstream-secret".to_string()),
                ..Default::default()
            },
        );
        config.registries.insert(
            "mirror.example.invalid".to_string(),
            RegistryEntry {
                identity_token: Some("mirror-secret".to_string()),
                ..Default::default()
            },
        );

        let mirrored = registry_client("origin.example.invalid", &config, &PullAuth::FromConfig);
        assert_eq!(mirrored.base_url(), "https://mirror.example.invalid");
        assert_eq!(mirrored.identity_token(), Some("mirror-secret"));

        // A login the caller passed is the image's registry's, not the mirror's.
        let explicit = PullAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        let mirrored = registry_client("origin.example.invalid", &config, &explicit);
        assert_eq!(mirrored.basic_credentials(), None);
        assert_eq!(mirrored.identity_token(), Some("mirror-secret"));
        let direct = registry_client("other.example.invalid", &config, &explicit);
        assert_eq!(direct.basic_credentials(), Some(("u", "p")));

        config.registries.remove("mirror.example.invalid");
        let anonymous = registry_client("origin.example.invalid", &config, &PullAuth::FromConfig);
        assert_eq!(anonymous.identity_token(), None);
    }

    #[test]
    fn test_save_roundtrip_preserves_all_fields() {
        let mut config = RegistryConfig::default();
        config.defaults.registry = Some("custom.io".to_string());
        config.registries.insert(
            "ghcr.io".to_string(),
            RegistryEntry {
                username: Some("gh_user".to_string()),
                password: Some("gh_pass".to_string()),
                password_env: None,
                mirror: Some("ghcr-mirror.example.com".to_string()),
                ..Default::default()
            },
        );

        let serialized = toml::to_string_pretty(&config).unwrap();
        let reloaded: RegistryConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(reloaded.default_registry(), "custom.io");
        let entry = reloaded.registries.get("ghcr.io").unwrap();
        assert_eq!(entry.username.as_deref(), Some("gh_user"));
        assert_eq!(entry.password.as_deref(), Some("gh_pass"));
        assert_eq!(entry.mirror.as_deref(), Some("ghcr-mirror.example.com"));
    }
}

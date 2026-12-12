//! Credential policy: which credential bindings a machine may use, and where.
//!
//! Shared between the Smolfile parser, the machine record, the API and the
//! interceptor in `smolvm-credentials`, so every surface speaks one shape.
//!
//! The shape mirrors the egress policy used by agent harnesses that target
//! several sandbox backends, so a caller can hand the same document to every
//! backend it supports:
//!
//! ```json
//! {
//!   "credentials": [{
//!     "name": "notion",
//!     "environment_variable": "NOTION_API_KEY",
//!     "allowed_hosts": ["api.notion.com"],
//!     "injection_location": { "header": true }
//!   }]
//! }
//! ```
//!
//! A binding names a credential; it never carries the value. Every binding
//! lists the exact hosts substitution is permitted for, independently of the
//! machine's network allow-list — widening the network never widens a
//! credential, and a credential with no hosts is a configuration error rather
//! than an implicit "anywhere".
//!
//! A binding can be for one MCP endpoint (`mcp`): the credential is then used
//! only there, and every request to the endpoint is held to the tools,
//! resources and prompts the binding lists.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Prefix every generated placeholder starts with. The interceptor refuses
/// requests that carry this prefix anywhere it does not substitute (path,
/// query, unsupported bodies or headers) so a placeholder can never leak
/// upstream unreplaced.
pub const PLACEHOLDER_PREFIX: &str = "SMOL_PLACEHOLDER_";

/// Guest directory the machine's public credential CA is mounted at.
pub const GUEST_CA_DIR: &str = "/run/smol/credentials";
/// File name of the public CA certificate inside [`GUEST_CA_DIR`].
pub const GUEST_CA_FILE: &str = "ca.pem";
/// Guest directory the machine's extra CA roots are mounted at, read-only.
pub const GUEST_EXTRA_ROOTS_DIR: &str = "/run/smol/trust";
/// File name of the extra roots inside [`GUEST_EXTRA_ROOTS_DIR`].
pub const GUEST_EXTRA_ROOTS_FILE: &str = "roots.pem";
/// Bundle the guest agent assembles from the image's own trust roots plus the
/// machine CA and the machine's extra CA roots, so clients whose CA variable
/// *replaces* the system store (OpenSSL, curl, Python `requests`, Git) keep
/// trusting public hosts.
pub const GUEST_CA_BUNDLE: &str = "/run/smolvm/ca-bundle.pem";

/// Environment the guest receives so common HTTP clients trust the machine CA
/// and the extra roots. Every variable names the whole bundle: Node and Deno
/// add it to their own roots, the others use it in place of the system store.
pub const GUEST_TRUST_ENV: &[(&str, &str)] = &[
    ("SSL_CERT_FILE", GUEST_CA_BUNDLE),
    ("CURL_CA_BUNDLE", GUEST_CA_BUNDLE),
    ("REQUESTS_CA_BUNDLE", GUEST_CA_BUNDLE),
    ("GIT_SSL_CAINFO", GUEST_CA_BUNDLE),
    ("NODE_EXTRA_CA_CERTS", GUEST_CA_BUNDLE),
    ("DENO_CERT", GUEST_CA_BUNDLE),
    ("AWS_CA_BUNDLE", GUEST_CA_BUNDLE),
    ("PIP_CERT", GUEST_CA_BUNDLE),
    ("CARGO_HTTP_CAINFO", GUEST_CA_BUNDLE),
];

/// Whether `name` is one of the [`GUEST_TRUST_ENV`] variables.
pub fn is_guest_trust_var(name: &str) -> bool {
    GUEST_TRUST_ENV.iter().any(|(var, _)| *var == name)
}

/// HTTP methods a binding may be used with unless it says otherwise.
pub const DEFAULT_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

const SUPPORTED_METHODS: &[&str] = DEFAULT_METHODS;

/// Where the interceptor substitutes a placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionLocation {
    /// Substitute inside request header values (`Authorization`, `x-api-key`,
    /// or any other ordinary header). Routing and framing headers are excluded.
    #[serde(default = "yes")]
    pub header: bool,
    /// Substitute inside an application/x-www-form-urlencoded request body.
    /// Opt in explicitly: OAuth refresh grants carry their token in the body.
    #[serde(default)]
    pub body: bool,
}

fn yes() -> bool {
    true
}

impl Default for InjectionLocation {
    fn default() -> Self {
        Self {
            header: true,
            body: false,
        }
    }
}

/// One named credential a workload may use against explicit hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBinding {
    /// Binding name handed to the resolver. Scoped by the caller, never a
    /// storage identifier.
    pub name: String,
    /// Guest environment variable that receives the placeholder. May be empty
    /// for a binding that only sets a header (see [`Self::set_header`]).
    #[serde(default)]
    pub environment_variable: String,
    /// Hosts the credential may be sent to: exact lowercase DNS names, or a
    /// whole-label wildcard (`*.example.com`) matching every subdomain but not
    /// `example.com` itself. No scheme, port or IP.
    pub allowed_hosts: Vec<String>,
    /// Where substitution happens.
    #[serde(default)]
    pub injection_location: InjectionLocation,
    /// HTTP methods the binding may be used with. Defaults to every supported
    /// method; narrow it for read-only tokens.
    #[serde(default = "default_methods")]
    pub methods: Vec<String>,
    /// Set this request header to the credential's value on every request to
    /// an allowed host with an allowed method (with [`Self::mcp`], only at
    /// that endpoint), replacing whatever the guest
    /// sent. The value is the whole header value (`Bearer …`, `Basic …`). The
    /// guest needs no placeholder and never learns the value — the shape of a
    /// firewall that brokers credentials by domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_header: Option<String>,
    /// The MCP endpoint this credential is for, and what may be asked of it.
    /// The credential is then used only at that endpoint, and every request
    /// to the endpoint on the binding's hosts is held to the scope, whether it
    /// carries the credential or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpScope>,
}

fn default_methods() -> Vec<String> {
    DEFAULT_METHODS.iter().map(|m| m.to_string()).collect()
}

impl CredentialBinding {
    /// Whether this binding permits substitution toward `host`.
    pub fn allows_host(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|allowed| host_matches(allowed, host))
    }

    /// Whether this binding permits `method`.
    pub fn allows_method(&self, method: &str) -> bool {
        self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }

    /// Whether this binding may be used for a request to `target` (path and
    /// query): anywhere, unless it is for an MCP endpoint.
    pub fn allows_target(&self, target: &str) -> bool {
        self.mcp.as_ref().is_none_or(|mcp| mcp.covers(target))
    }
}

/// An MCP endpoint a credential is for, and the tools, resources and prompts
/// a request to it may use. Each list holds patterns in which `*` matches any
/// run of characters, none included; nothing is allowed unless listed, and
/// `["*"]` allows everything of that kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpScope {
    /// Path of the endpoint on the binding's hosts, such as `/mcp`, without a
    /// query. A request's path is compared with it as a server may route it
    /// (see [`McpScope::covers`]); the request's query is ignored.
    pub path: String,
    /// Tools that may be called.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Resource URIs that may be read or subscribed to, and completed when a
    /// resource template matches.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Prompts that may be fetched or completed.
    #[serde(default)]
    pub prompts: Vec<String>,
}

/// Most patterns one MCP scope list may hold.
pub const MAX_MCP_PATTERNS: usize = 256;

/// Longest MCP endpoint path or pattern, in bytes.
pub const MAX_MCP_PATTERN_LEN: usize = 1024;

impl McpScope {
    /// Whether a request to `target` (path and query) may reach this
    /// endpoint. Paths are compared as a server may route them, so that no
    /// other spelling of the endpoint's path escapes its scope: with
    /// percent-escapes decoded, `.`, `..` and empty segments resolved (a
    /// trailing slash included), `;` parameters dropped, `\` read as `/`, and
    /// case ignored.
    pub fn covers(&self, target: &str) -> bool {
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        route(path) == route(&self.path)
    }

    /// Whether the tool `name` may be called.
    pub fn allows_tool(&self, name: &str) -> bool {
        allows(&self.tools, name)
    }

    /// Whether the resource `uri` may be used. A resource template is matched
    /// as written, so `file:///docs/*` covers `file:///docs/{name}`. A URI
    /// with a `.` or `..` segment, escaped or not, is never allowed: a server
    /// resolving it could reach past what a pattern names.
    pub fn allows_resource(&self, uri: &str) -> bool {
        let dotted = String::from_utf8_lossy(&percent_decode(uri))
            .split(['/', '\\'])
            .any(|segment| matches!(segment, "." | ".."));
        !dotted && allows(&self.resources, uri)
    }

    /// Whether the prompt `name` may be used.
    pub fn allows_prompt(&self, name: &str) -> bool {
        allows(&self.prompts, name)
    }

    fn validate(&self, binding: &str) -> Result<(), PolicyError> {
        let path = &self.path;
        if !path.starts_with('/')
            || path.len() > MAX_MCP_PATTERN_LEN
            || !path
                .bytes()
                .all(|c| c.is_ascii_graphic() && c != b'?' && c != b'#')
        {
            return refuse(format!(
                "credential {binding:?} mcp path {path:?} must be an absolute URL path, without a query"
            ));
        }
        for (kind, patterns) in [
            ("tools", &self.tools),
            ("resources", &self.resources),
            ("prompts", &self.prompts),
        ] {
            if patterns.len() > MAX_MCP_PATTERNS {
                return refuse(format!(
                    "credential {binding:?} mcp {kind} may list at most {MAX_MCP_PATTERNS} patterns, not {}",
                    patterns.len()
                ));
            }
            if let Some(pattern) = patterns.iter().find(|pattern| {
                pattern.is_empty()
                    || pattern.len() > MAX_MCP_PATTERN_LEN
                    || pattern.chars().any(char::is_control)
            }) {
                return refuse(format!(
                    "credential {binding:?} mcp {kind} pattern {pattern:?} must be non-empty, \
                     at most {MAX_MCP_PATTERN_LEN} bytes, and hold no control characters"
                ));
            }
        }
        Ok(())
    }
}

/// The segments of `path` a server may route it by (see [`McpScope::covers`]).
fn route(path: &str) -> Vec<String> {
    let decoded = percent_decode(path);
    let decoded = String::from_utf8_lossy(&decoded);
    let mut segments = Vec::new();
    for segment in decoded.split(['/', '\\']) {
        match segment.split(';').next().unwrap_or_default() {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment.to_lowercase()),
        }
    }
    segments
}

/// `text` with its `%XX` escapes decoded; a `%` not followed by two hex
/// digits is kept as written.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes.get(at..at + 3) {
            Some([b'%', high, low]) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                let hex = |c: u8| (c as char).to_digit(16).unwrap_or_default() as u8;
                decoded.push(hex(*high) << 4 | hex(*low));
                at += 3;
            }
            _ => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }
    decoded
}

fn allows(patterns: &[String], value: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern_matches(pattern, value))
}

/// Whether `value` matches `pattern`, in which `*` matches any run of
/// characters. Each run of literal characters is found leftmost after the
/// last, which is enough with no other wildcard, and keeps a match linear in
/// the length of a guest's value.
pub fn pattern_matches(pattern: &str, value: &str) -> bool {
    let mut literals = pattern.split('*');
    let first = literals.next().unwrap_or_default();
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };
    let mut literals: Vec<&str> = literals.collect();
    let Some(last) = literals.pop() else {
        // No `*`: the pattern is the value.
        return rest.is_empty();
    };
    for literal in literals {
        match rest.find(literal) {
            Some(at) => rest = &rest[at + literal.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Most bindings one policy may declare. A policy can come from a checkpoint
/// someone else wrote, and validation compares bindings pairwise.
pub const MAX_CREDENTIALS: usize = 128;

/// Most `allowed_hosts` patterns across all of a policy's bindings, which
/// bounds the pairwise `set_header` overlap check to well under a second.
pub const MAX_CREDENTIAL_HOSTS: usize = 1024;

/// The complete credential section of a machine's network policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CredentialPolicy {
    /// Bindings the machine may use, in declaration order.
    pub credentials: Vec<CredentialBinding>,
}

/// Why a policy was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

fn refuse(message: String) -> Result<(), PolicyError> {
    Err(PolicyError(message))
}

impl CredentialPolicy {
    /// No bindings.
    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    /// Validate structure and, when the machine also restricts egress by
    /// hostname, require every credential host to be reachable under that
    /// allow-list. `network_allowed_hosts = None` means the machine's network is
    /// not hostname-restricted; the credential's own list still applies.
    pub fn validate(&self, network_allowed_hosts: Option<&[String]>) -> Result<(), PolicyError> {
        if self.credentials.len() > MAX_CREDENTIALS {
            return refuse(format!(
                "a policy may declare at most {MAX_CREDENTIALS} credentials, not {}",
                self.credentials.len()
            ));
        }
        let hosts: usize = self
            .credentials
            .iter()
            .map(|binding| binding.allowed_hosts.len())
            .sum();
        if hosts > MAX_CREDENTIAL_HOSTS {
            return refuse(format!(
                "a policy may list at most {MAX_CREDENTIAL_HOSTS} allowed_hosts across its credentials, not {hosts}"
            ));
        }
        let mut names = BTreeSet::new();
        let mut env_vars = BTreeSet::new();
        for binding in &self.credentials {
            let name = &binding.name;
            let env_var = &binding.environment_variable;
            if !valid_binding_name(name) {
                return refuse(format!(
                    "credential name {name:?} is not a valid binding name"
                ));
            }
            // A header-setting binding needs no placeholder, so no variable.
            let env_optional = binding.set_header.is_some() && env_var.is_empty();
            if !env_optional && !valid_env_name(env_var) {
                return refuse(format!(
                    "credential environment variable {env_var:?} is not a valid name"
                ));
            }
            if !names.insert(name.as_str()) {
                return refuse(format!("credential {name:?} is declared twice"));
            }
            if !env_optional && !env_vars.insert(env_var.as_str()) {
                return refuse(format!(
                    "environment variable {env_var:?} is bound to more than one credential"
                ));
            }
            if let Some(header) = &binding.set_header {
                if !valid_header_name(header) {
                    return refuse(format!(
                        "credential {name:?} set_header {header:?} must be a lowercase HTTP header name"
                    ));
                }
                if PROTECTED_HEADERS.contains(&header.as_str()) {
                    return refuse(format!(
                        "credential {name:?} may not set {header:?}, a routing or framing header"
                    ));
                }
            }
            if binding.allowed_hosts.is_empty() {
                return refuse(format!(
                    "credential {name:?} lists no allowed_hosts; a credential is never sent anywhere by default"
                ));
            }
            for host in &binding.allowed_hosts {
                if !valid_host_pattern(host) {
                    return refuse(format!(
                        "credential {name:?} host {host:?} must be a lowercase DNS name, optionally \
                         `*.` plus a name with at least two labels (no scheme, port or IP)"
                    ));
                }
                if network_allowed_hosts
                    .is_some_and(|allowed| !covered_by_allow_list(host, allowed))
                {
                    return refuse(format!(
                        "credential {name:?} host {host:?} is not reachable under the machine's network allow_hosts"
                    ));
                }
            }
            if binding.methods.is_empty() {
                return refuse(format!("credential {name:?} allows no HTTP methods"));
            }
            if let Some(method) = binding.methods.iter().find(|method| {
                !SUPPORTED_METHODS
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(method))
            }) {
                return refuse(format!(
                    "credential {name:?} method {method:?} is not supported"
                ));
            }
            if !binding.injection_location.header && !binding.injection_location.body {
                return refuse(format!("credential {name:?} enables no injection location"));
            }
            if let Some(mcp) = &binding.mcp {
                // Every body sent to the endpoint must be JSON-RPC, so a form
                // body could never be substituted.
                if binding.injection_location.body {
                    return refuse(format!(
                        "credential {name:?} is for an MCP endpoint, whose requests carry no form body"
                    ));
                }
                mcp.validate(name)?;
            }
        }
        // Two bindings setting the same header for the same host would leave
        // which value is sent up to declaration order; refuse the ambiguity.
        for (i, a) in self.credentials.iter().enumerate() {
            for b in &self.credentials[i + 1..] {
                let (Some(ha), Some(hb)) = (&a.set_header, &b.set_header) else {
                    continue;
                };
                // Bindings for different MCP endpoints never meet on one request.
                if let (Some(ma), Some(mb)) = (&a.mcp, &b.mcp) {
                    if route(&ma.path) != route(&mb.path) {
                        continue;
                    }
                }
                let overlap = ha == hb
                    && a.allowed_hosts
                        .iter()
                        .any(|x| b.allowed_hosts.iter().any(|y| patterns_overlap(x, y)));
                if overlap {
                    return refuse(format!(
                        "credentials {:?} and {:?} both set {ha:?} for the same host",
                        a.name, b.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// Bindings that set a header on a `method` request to `target` (path and
    /// query) on `host`, in declaration order.
    pub fn header_bindings<'a>(
        &'a self,
        host: &'a str,
        method: &'a str,
        target: &'a str,
    ) -> impl Iterator<Item = &'a CredentialBinding> + 'a {
        self.credentials.iter().filter(move |b| {
            b.set_header.is_some()
                && b.allows_host(host)
                && b.allows_method(method)
                && b.allows_target(target)
        })
    }

    /// The MCP scopes a request to `target` (path and query) on `host` is held
    /// to: one for each binding whose endpoint it is, whatever the request's
    /// method and whether or not it carries the credential.
    pub fn mcp_scopes<'a>(
        &'a self,
        host: &'a str,
        target: &'a str,
    ) -> impl Iterator<Item = &'a McpScope> + 'a {
        self.credentials
            .iter()
            .filter(move |b| b.allows_host(host))
            .filter_map(|b| b.mcp.as_ref())
            .filter(move |mcp| mcp.covers(target))
    }

    /// Bindings permitted to substitute toward `host`, in declaration order.
    pub fn bindings_for_host<'a>(
        &'a self,
        host: &'a str,
    ) -> impl Iterator<Item = &'a CredentialBinding> + 'a {
        self.credentials.iter().filter(move |b| b.allows_host(host))
    }

    /// Look up a binding by name.
    pub fn binding(&self, name: &str) -> Option<&CredentialBinding> {
        self.credentials.iter().find(|b| b.name == name)
    }

    /// Guest environment assignments (`environment_variable`, placeholder).
    /// Bindings without a placeholder are skipped; callers persist placeholders
    /// alongside the policy so this can never silently regenerate them.
    pub fn guest_env<'a>(
        &'a self,
        placeholders: &'a BTreeMap<String, String>,
    ) -> impl Iterator<Item = (String, String)> + 'a {
        self.credentials
            .iter()
            .filter(|b| !b.environment_variable.is_empty())
            .filter_map(move |b| {
                placeholders
                    .get(&b.name)
                    .map(|p| (b.environment_variable.clone(), p.clone()))
            })
    }
}

/// Whether a credential host pattern (an exact name, or `*.` plus a name for
/// every subdomain of it) matches `host`.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(parent) => host.len() > parent.len() + 1 && host.ends_with(&format!(".{parent}")),
        None => pattern.eq_ignore_ascii_case(&host),
    }
}

/// The DNS subtree a credential host pattern lives in: the name itself, or a
/// wildcard's parent. Used to name-constrain the machine CA and to check the
/// pattern against the network allow-list.
pub fn host_subtree(pattern: &str) -> &str {
    pattern.strip_prefix("*.").unwrap_or(pattern)
}

/// Headers a credential may never be placed in: they steer routing or framing,
/// or (cookies) carry state the credential must not be mixed into.
pub const PROTECTED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
    "cookie",
];

/// Whether two host patterns can match the same host.
fn patterns_overlap(a: &str, b: &str) -> bool {
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (None, None) => a == b,
        (Some(_), None) => host_matches(a, b),
        (None, Some(_)) => host_matches(b, a),
        (Some(pa), Some(pb)) => {
            pa == pb || pa.ends_with(&format!(".{pb}")) || pb.ends_with(&format!(".{pa}"))
        }
    }
}

/// Whether `host` is admitted by a legacy or opt-in network allow-list entry.
pub fn covered_by_allow_list(host: &str, allowed: &[String]) -> bool {
    match host.strip_prefix("*.") {
        // A wildcard binding reaches every name under its parent, so only an
        // entry admitting that whole subtree covers it; an exact entry never does.
        Some(parent) => allowed.iter().any(|entry| {
            let subtree = entry
                .strip_prefix("*.")
                .or_else(|| (!entry.starts_with('=')).then_some(entry.as_str()));
            subtree.is_some_and(|subtree| crate::host_pattern::matches(parent, subtree))
        }),
        None => allowed
            .iter()
            .any(|pattern| crate::host_pattern::matches(host, pattern)),
    }
}

fn valid_binding_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn valid_host_pattern(host: &str) -> bool {
    match host.strip_prefix("*.") {
        // `*.com` would cover a whole public suffix.
        Some(parent) => valid_exact_host(parent) && parent.contains('.'),
        None => valid_exact_host(host),
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(
                    c,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Whether a URL parser would read `host` as an IPv4 address: its last label
/// is a number, decimal or `0x` hex (`127.1`, `127.0.0.0x1`, `2130706433`).
/// No DNS name in use ends that way.
fn ends_in_a_number(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    last.bytes().all(|c| c.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn valid_exact_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.parse::<std::net::IpAddr>().is_err()
        && !ends_in_a_number(host)
        && !host.contains(['/', ':', '*', '@', '?', '#'])
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notion() -> CredentialBinding {
        CredentialBinding {
            name: "notion".into(),
            environment_variable: "NOTION_API_KEY".into(),
            allowed_hosts: vec!["api.notion.com".into()],
            injection_location: InjectionLocation::default(),
            methods: default_methods(),
            set_header: None,
            mcp: None,
        }
    }

    #[test]
    fn parses_the_harness_shape() {
        let policy: CredentialPolicy = serde_json::from_str(
            r#"{"credentials":[{"name":"notion","environment_variable":"NOTION_API_KEY",
               "allowed_hosts":["api.notion.com"],"injection_location":{"header":true}}]}"#,
        )
        .unwrap();
        assert_eq!(policy.credentials, vec![notion()]);
        policy.validate(None).unwrap();
    }

    #[test]
    fn form_body_location_is_opt_in_and_can_be_used_without_header_injection() {
        let mut policy = CredentialPolicy {
            credentials: vec![notion()],
        };
        assert!(!policy.credentials[0].injection_location.body);
        policy.credentials[0].injection_location = InjectionLocation {
            header: false,
            body: true,
        };
        policy.validate(None).unwrap();
        let roundtrip: CredentialPolicy =
            serde_json::from_str(&serde_json::to_string(&policy).unwrap()).unwrap();
        assert_eq!(roundtrip, policy);
        policy.credentials[0].injection_location.body = false;
        assert!(policy.validate(None).is_err());
    }

    #[test]
    fn credential_hosts_must_sit_inside_the_network_allow_list() {
        let policy = CredentialPolicy {
            credentials: vec![notion()],
        };
        policy.validate(Some(&["notion.com".to_string()])).unwrap();
        policy
            .validate(Some(&["*.notion.com".to_string()]))
            .unwrap();
        policy
            .validate(Some(&["api.notion.com".to_string()]))
            .unwrap();
        assert!(policy.validate(Some(&["=notion.com".to_string()])).is_err());
        let err = policy
            .validate(Some(&["api.github.com".to_string()]))
            .unwrap_err();
        assert!(err.0.contains("network allow_hosts"), "{err}");
    }

    #[test]
    fn a_wildcard_credential_host_needs_its_whole_subtree_allowed() {
        let mut b = notion();
        b.allowed_hosts = vec!["*.notion.com".to_string()];
        let policy = CredentialPolicy {
            credentials: vec![b],
        };
        for allowed in ["notion.com", "*.notion.com", "*.com"] {
            policy.validate(Some(&[allowed.to_string()])).unwrap();
        }
        for allowed in ["=notion.com", "api.notion.com", "*.api.notion.com"] {
            assert!(
                policy.validate(Some(&[allowed.to_string()])).is_err(),
                "{allowed:?} accepted"
            );
        }
    }

    #[test]
    fn rejects_empty_wildcard_and_ip_hosts() {
        for host in [
            "",
            "*.com",
            "*",
            "api.*.com",
            "10.0.0.1",
            "API.notion.com",
            "notion.com:443",
            "127.0.0.0x1",
            "0x7f000001",
            "127.1",
            "2130706433",
            "169.254.169.0xfe",
            "*.0.0x1",
        ] {
            let mut b = notion();
            b.allowed_hosts = vec![host.to_string()];
            let policy = CredentialPolicy {
                credentials: vec![b],
            };
            assert!(policy.validate(None).is_err(), "{host:?} accepted");
        }
        for host in ["127.0.0.1.nip.io", "0x1.example.com", "*.0x1.example.com"] {
            let mut b = notion();
            b.allowed_hosts = vec![host.to_string()];
            let policy = CredentialPolicy {
                credentials: vec![b],
            };
            assert!(policy.validate(None).is_ok(), "{host:?} refused");
        }
        let mut b = notion();
        b.allowed_hosts.clear();
        let policy = CredentialPolicy {
            credentials: vec![b],
        };
        assert!(policy
            .validate(None)
            .unwrap_err()
            .0
            .contains("no allowed_hosts"));
    }

    #[test]
    fn rejects_duplicates_and_bad_names() {
        let policy = CredentialPolicy {
            credentials: vec![notion(), notion()],
        };
        assert!(policy
            .validate(None)
            .unwrap_err()
            .0
            .contains("declared twice"));
        let mut other = notion();
        other.name = "notion-2".into();
        let policy = CredentialPolicy {
            credentials: vec![notion(), other],
        };
        assert!(policy
            .validate(None)
            .unwrap_err()
            .0
            .contains("more than one credential"));
        let mut bad = notion();
        bad.environment_variable = "1BAD".into();
        let policy = CredentialPolicy {
            credentials: vec![bad],
        };
        assert!(policy
            .validate(None)
            .unwrap_err()
            .0
            .contains("not a valid name"));
    }

    #[test]
    fn guest_env_maps_placeholders_onto_bound_variables() {
        let mut github = notion();
        github.name = "github".into();
        github.environment_variable = "GITHUB_TOKEN".into();
        github.allowed_hosts = vec!["api.github.com".into()];
        let policy = CredentialPolicy {
            credentials: vec![notion(), github],
        };
        let placeholders: BTreeMap<String, String> = [
            (
                "notion".to_string(),
                "SMOL_PLACEHOLDER_NOTION_1".to_string(),
            ),
            (
                "github".to_string(),
                "SMOL_PLACEHOLDER_GITHUB_2".to_string(),
            ),
        ]
        .into_iter()
        .collect();
        let env: Vec<_> = policy.guest_env(&placeholders).collect();
        assert_eq!(
            env,
            vec![
                (
                    "NOTION_API_KEY".to_string(),
                    "SMOL_PLACEHOLDER_NOTION_1".to_string()
                ),
                (
                    "GITHUB_TOKEN".to_string(),
                    "SMOL_PLACEHOLDER_GITHUB_2".to_string()
                ),
            ]
        );
        assert!(policy
            .bindings_for_host("api.github.com")
            .all(|b| b.name == "github"));
    }

    fn header_setter(name: &str, header: &str, hosts: &[&str]) -> CredentialBinding {
        CredentialBinding {
            name: name.into(),
            environment_variable: String::new(),
            allowed_hosts: hosts.iter().map(|h| h.to_string()).collect(),
            injection_location: InjectionLocation::default(),
            methods: default_methods(),
            set_header: Some(header.into()),
            mcp: None,
        }
    }

    #[test]
    fn a_policy_past_the_binding_or_host_limit_is_refused_quickly() {
        let hosts: Vec<String> = (0..MAX_CREDENTIAL_HOSTS / 2)
            .map(|i| format!("*.h{i}.example.com"))
            .collect();
        let others: Vec<String> = hosts
            .iter()
            .map(|h| h.replace(".example.", ".other."))
            .collect();
        let refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let other_refs: Vec<&str> = others.iter().map(String::as_str).collect();
        // at the limit, two disjoint setters of one header validate fast
        let at_limit = CredentialPolicy {
            credentials: vec![
                header_setter("a", "x-token", &refs),
                header_setter("b", "x-token", &other_refs),
            ],
        };
        let started = std::time::Instant::now();
        at_limit.validate(None).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));

        let mut over = at_limit.clone();
        over.credentials[1]
            .allowed_hosts
            .push("*.one.more.com".into());
        let error = over.validate(None).unwrap_err().to_string();
        assert!(error.contains("allowed_hosts"), "{error}");

        let many = CredentialPolicy {
            credentials: (0..=MAX_CREDENTIALS)
                .map(|i| header_setter(&format!("c{i}"), "x-token", &["a.example.com"]))
                .collect(),
        };
        let error = many.validate(None).unwrap_err().to_string();
        assert!(error.contains("at most"), "{error}");
    }

    #[test]
    fn wildcards_match_subdomains_only() {
        assert!(host_matches("*.github.com", "codeload.github.com"));
        assert!(host_matches("*.github.com", "a.b.github.com"));
        assert!(host_matches("*.github.com", "API.GitHub.com."));
        assert!(!host_matches("*.github.com", "github.com"));
        assert!(!host_matches("*.github.com", "evilgithub.com"));
        assert!(host_matches("github.com", "GitHub.com"));
        assert!(!host_matches("github.com", "api.github.com"));
        let mut b = notion();
        b.allowed_hosts = vec!["*.notion.com".into()];
        let policy = CredentialPolicy {
            credentials: vec![b],
        };
        policy.validate(None).unwrap();
        policy.validate(Some(&["notion.com".to_string()])).unwrap();
        assert!(policy
            .validate(Some(&["api.notion.com".to_string()]))
            .is_err());
    }

    #[test]
    fn a_header_setter_needs_no_variable_and_gets_no_placeholder_env() {
        let policy = CredentialPolicy {
            credentials: vec![
                header_setter("git", "authorization", &["github.com", "*.github.com"]),
                notion(),
            ],
        };
        policy.validate(None).unwrap();
        let placeholders: BTreeMap<String, String> = [
            ("git".to_string(), "SMOL_PLACEHOLDER_GIT_1".to_string()),
            (
                "notion".to_string(),
                "SMOL_PLACEHOLDER_NOTION_2".to_string(),
            ),
        ]
        .into_iter()
        .collect();
        let env: Vec<_> = policy.guest_env(&placeholders).collect();
        assert_eq!(env.len(), 1, "{env:?}");
        assert_eq!(env[0].0, "NOTION_API_KEY");
        let setters: Vec<_> = policy
            .header_bindings("codeload.github.com", "GET", "/")
            .map(|b| b.name.as_str())
            .collect();
        assert_eq!(setters, ["git"]);
        assert_eq!(
            policy.header_bindings("api.notion.com", "GET", "/").count(),
            0
        );
    }

    #[test]
    fn header_setters_are_refused_for_protected_or_conflicting_headers() {
        for header in [
            "host",
            "cookie",
            "content-length",
            "Authorization",
            "x y",
            "",
        ] {
            let policy = CredentialPolicy {
                credentials: vec![header_setter("a", header, &["api.a.com"])],
            };
            assert!(policy.validate(None).is_err(), "{header:?} accepted");
        }
        let conflicting = CredentialPolicy {
            credentials: vec![
                header_setter("a", "authorization", &["*.github.com"]),
                header_setter("b", "authorization", &["api.github.com"]),
            ],
        };
        assert!(conflicting
            .validate(None)
            .unwrap_err()
            .0
            .contains("same host"));
        let distinct = CredentialPolicy {
            credentials: vec![
                header_setter("a", "authorization", &["api.github.com"]),
                header_setter("b", "authorization", &["api.notion.com"]),
                header_setter("c", "x-api-key", &["api.github.com"]),
            ],
        };
        distinct.validate(None).unwrap();
    }

    #[test]
    fn a_placeholder_binding_still_needs_its_variable() {
        let mut b = notion();
        b.environment_variable.clear();
        let policy = CredentialPolicy {
            credentials: vec![b],
        };
        assert!(policy.validate(None).is_err());
    }

    /// A header-setting binding for `/mcp` on Notion's host that may call the
    /// `search_*` tools.
    fn mcp_binding() -> CredentialBinding {
        CredentialBinding {
            name: "mcp".into(),
            environment_variable: String::new(),
            set_header: Some("authorization".into()),
            mcp: Some(McpScope {
                path: "/mcp".into(),
                tools: vec!["search_*".into()],
                ..McpScope::default()
            }),
            ..notion()
        }
    }

    #[test]
    fn parses_an_mcp_scope_and_refuses_a_key_it_does_not_know() {
        let binding: CredentialBinding = serde_json::from_str(
            r#"{"name":"lang","allowed_hosts":["mcp.example.com"],"set_header":"authorization",
               "mcp":{"path":"/mcp","tools":["lookup_*"],"prompts":["*"]}}"#,
        )
        .unwrap();
        assert_eq!(
            binding.mcp,
            Some(McpScope {
                path: "/mcp".into(),
                tools: vec!["lookup_*".into()],
                resources: Vec::new(),
                prompts: vec!["*".into()],
            })
        );
        CredentialPolicy {
            credentials: vec![binding],
        }
        .validate(None)
        .unwrap();
        assert!(serde_json::from_str::<CredentialBinding>(
            r#"{"name":"lang","allowed_hosts":["mcp.example.com"],"mcp":{"path":"/mcp","tool":["x"]}}"#
        )
        .is_err());
        // A binding without one is written as before.
        assert!(!serde_json::to_string(&notion()).unwrap().contains("mcp"));
    }

    #[test]
    fn an_mcp_scope_needs_a_plain_path_and_patterns() {
        let refused = |change: &dyn Fn(&mut CredentialBinding)| {
            let mut binding = mcp_binding();
            change(&mut binding);
            CredentialPolicy {
                credentials: vec![binding],
            }
            .validate(None)
            .unwrap_err()
            .0
        };
        for path in ["", "mcp", "/mcp?session=1", "/mcp#a", "/m cp", "/mcp\n"] {
            let err = refused(&|b| b.mcp.as_mut().unwrap().path = path.into());
            assert!(err.contains("absolute URL path"), "{path:?}: {err}");
        }
        for pattern in ["", "a\tb"] {
            let err = refused(&|b| b.mcp.as_mut().unwrap().prompts = vec![pattern.into()]);
            assert!(err.contains("non-empty"), "{pattern:?}: {err}");
        }
        let err = refused(&|b| {
            b.mcp.as_mut().unwrap().resources = vec!["x".into(); MAX_MCP_PATTERNS + 1];
        });
        assert!(err.contains("at most"), "{err}");
        let err = refused(&|b| b.injection_location.body = true);
        assert!(err.contains("no form body"), "{err}");
    }

    #[test]
    fn a_star_matches_any_run_of_characters_and_nothing_else_is_special() {
        for (pattern, value, matches) in [
            ("fetch", "fetch", true),
            ("fetch", "fetcher", false),
            ("fetch", "Fetch", false),
            ("search_*", "search_web", true),
            ("search_*", "search_", true),
            ("search_*", "research_web", false),
            ("*", "", true),
            ("*_admin_*", "db_admin_drop", true),
            ("a*b*c", "abc", true),
            ("a*b*c", "acb", false),
            ("a*a", "a", false),
            ("a*a", "aa", true),
            ("file:///docs/*", "file:///docs/{name}", true),
            ("file:///docs/*", "file:///etc/passwd", false),
            ("?", "a", false),
        ] {
            assert_eq!(
                pattern_matches(pattern, value),
                matches,
                "{pattern:?} against {value:?}"
            );
        }
    }

    #[test]
    fn a_resource_uri_with_a_dot_segment_is_never_allowed() {
        let scope = McpScope {
            resources: vec!["file:///docs/*".into()],
            ..McpScope::default()
        };
        assert!(scope.allows_resource("file:///docs/a.md"));
        assert!(scope.allows_resource("file:///docs/{name}"));
        for uri in [
            "file:///docs/../../etc/passwd",
            "file:///docs/%2e%2e/etc/passwd",
            "file:///docs/./a.md",
            "file:///docs/..",
        ] {
            assert!(!scope.allows_resource(uri), "{uri}");
        }
    }

    #[test]
    fn bindings_for_different_mcp_endpoints_may_set_the_same_header() {
        let mut other = mcp_binding();
        other.name = "other".into();
        other.mcp.as_mut().unwrap().path = "/readonly/mcp".into();
        CredentialPolicy {
            credentials: vec![mcp_binding(), other.clone()],
        }
        .validate(None)
        .unwrap();
        other.mcp.as_mut().unwrap().path = "/MCP/".into();
        assert!(CredentialPolicy {
            credentials: vec![mcp_binding(), other],
        }
        .validate(None)
        .is_err());
    }

    #[test]
    fn every_spelling_of_an_mcp_endpoint_a_server_may_route_is_the_endpoint() {
        let scope = mcp_binding().mcp.unwrap();
        for target in [
            "/mcp",
            "/mcp/",
            "//mcp",
            "/MCP",
            "/m%63p",
            "/M%43P?x=1",
            "/./mcp",
            "/v1/../mcp",
            "/mcp;jsessionid=1",
            "\\mcp",
            "/%2fmcp",
        ] {
            assert!(scope.covers(target), "{target:?}");
        }
        for target in [
            "/", "/mcp2", "/v1/mcp", "/mcp/x", "/m%6", "/m%zzp", "/m%+3p",
        ] {
            assert!(!scope.covers(target), "{target:?}");
        }
    }

    #[test]
    fn an_mcp_binding_is_used_and_scopes_requests_at_its_endpoint_alone() {
        let policy = CredentialPolicy {
            credentials: vec![mcp_binding(), notion()],
        };
        policy.validate(None).unwrap();
        let setters = |target: &str| {
            policy
                .header_bindings("api.notion.com", "POST", target)
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(setters("/mcp"), ["mcp"]);
        assert_eq!(setters("/mcp?session=1"), ["mcp"]);
        assert!(setters("/v1/users").is_empty());
        assert!(setters("/v1/mcp").is_empty());
        assert_eq!(policy.mcp_scopes("api.notion.com", "/mcp").count(), 1);
        assert_eq!(policy.mcp_scopes("api.notion.com", "/v1/users").count(), 0);
        assert_eq!(policy.mcp_scopes("api.github.com", "/mcp").count(), 0);
        // A binding with no scope is used anywhere on its hosts.
        assert!(notion().allows_target("/anything"));
    }
}

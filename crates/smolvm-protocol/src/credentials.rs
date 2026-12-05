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

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Prefix every generated placeholder starts with. The interceptor refuses
/// requests that carry this prefix in the path, query or a protected header.
/// A request body is only scanned when it could be substituted (a form body to
/// a host with a body binding); elsewhere the prefix is opaque text
/// (gpu-branch fork).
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
    /// an allowed host with an allowed method, replacing whatever the guest
    /// sent. The value is the whole header value (`Bearer …`, `Basic …`). The
    /// guest needs no placeholder and never learns the value — the shape of a
    /// firewall that brokers credentials by domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_header: Option<String>,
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
        }
        // Two bindings setting the same header for the same host would leave
        // which value is sent up to declaration order; refuse the ambiguity.
        for (i, a) in self.credentials.iter().enumerate() {
            for b in &self.credentials[i + 1..] {
                let (Some(ha), Some(hb)) = (&a.set_header, &b.set_header) else {
                    continue;
                };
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

    /// Bindings that set a header toward `host` for `method`, in declaration
    /// order.
    pub fn header_bindings<'a>(
        &'a self,
        host: &'a str,
        method: &'a str,
    ) -> impl Iterator<Item = &'a CredentialBinding> + 'a {
        self.credentials.iter().filter(move |b| {
            b.set_header.is_some() && b.allows_host(host) && b.allows_method(method)
        })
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
            .header_bindings("codeload.github.com", "GET")
            .map(|b| b.name.as_str())
            .collect();
        assert_eq!(setters, ["git"]);
        assert_eq!(policy.header_bindings("api.notion.com", "GET").count(), 0);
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
}

//! HTTP request handlers.

pub mod exec;
pub mod exec_sessions;
pub mod files;
pub mod health;
pub mod images;
pub mod machines;
pub mod mounts;
pub mod node;
pub mod p2p;
pub mod pools;
pub mod prewarm;
pub mod rollouts;
pub mod volumes;

use crate::api::error::ApiError;
use crate::api::state::MachineEntry;
use crate::secrets::ResolutionError;

/// Maximum number of ad-hoc secret refs in a single API request body.
/// Bounds the per-request resolution work and blocks trivial DOS
/// attempts that flood `secrets: {...}` with thousands of entries.
pub(crate) const MAX_REQ_SECRETS_PER_REQUEST: usize = 64;

/// Resolve a [`MachineEntry`]'s persisted `secret_refs` under
/// `RecordReplay` scope and add its credential placeholders. In-memory
/// access — no DB hit per request.
///
/// Returns the plaintext `(key, value)` tuples ready to extend into an
/// env vector. A variable bound to a credential yields its placeholder, never
/// its value. Failures map to structured [`ApiError`]s via
/// [`classify_resolution_error`] so HTTP status codes are consistent
/// across exec/run handlers.
pub(crate) fn record_secret_refs_env(
    entry: &std::sync::Arc<parking_lot::Mutex<MachineEntry>>,
    record: Option<&crate::config::VmRecord>,
) -> Result<Vec<(String, String)>, ApiError> {
    // The record is the machine's own: the cached entry outlives a CLI delete
    // and re-create under the same name, and its secrets would reach the
    // successor, which was granted none of them.
    let (refs, credential_env) = match record {
        Some(record) => crate::credentials::workload_env(
            record.credential_policy.as_ref(),
            &record.credential_placeholders,
            &record.secret_refs,
            &record.credential_withheld_variables,
            record.extra_ca_roots.is_some(),
            &record.env,
        ),
        None => {
            let guard = entry.lock();
            let credentials = guard.credentials.as_ref();
            crate::credentials::workload_env(
                credentials.map(|c| &c.policy),
                credentials
                    .map(|c| &c.placeholders)
                    .unwrap_or(&Default::default()),
                &guard.secret_refs,
                credentials
                    .map(|c| &c.withheld_variables)
                    .unwrap_or(&Default::default()),
                credentials.is_some_and(|c| c.upstream_roots_pem.is_some()),
                &[],
            )
        }
    };
    let mut env = if refs.is_empty() {
        Vec::new()
    } else {
        crate::secrets::expose_into_env(
            crate::secrets::resolve_refs_to_env_classified(
                &refs,
                crate::secrets::ResolutionScope::RecordReplay,
            )
            .map_err(classify_resolution_error)?,
        )
    };
    env.extend(credential_env);
    Ok(env)
}

/// Map a classified [`ResolutionError`] to an [`ApiError`] per the
/// status-code table in `docs/secrets-api-pack-plan.md` §4.3.
///
/// Client-fixable failures (`EnvUnset`, `FileReadFailed`,
/// `FileTooLarge`) → 400; server-state failures (`Internal`) → 500.
/// Body always includes the secret key and the
/// failure class, never the raw error message (which may include the
/// `from_file` path or `from_env` variable name).
pub(crate) fn classify_resolution_error(e: ResolutionError) -> ApiError {
    let ResolutionError { key, kind } = e;
    let body = format!("secret '{}': {}", key, kind.as_str());
    if kind.is_client_error() {
        ApiError::BadRequest(body)
    } else {
        ApiError::internal(body)
    }
}

/// Maximum length of a secret key (guest-side env var name).
///
/// Aligned with the agent's env-var validation so API and agent agree.
pub(crate) const MAX_SECRET_KEY_LEN: usize = 256;

/// Check that a request-supplied secret key is a valid POSIX-style env
/// var name. This is the same rule the agent applies to the final env
/// list; enforcing it at API ingress converts a deep-in-agent confused
/// error into a clear 400 at the boundary.
///
/// Rules:
/// - non-empty
/// - ≤ `MAX_SECRET_KEY_LEN` bytes
/// - first char is ASCII letter or `_`
/// - all chars are ASCII alphanumeric or `_`
fn check_env_key_shape(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("env key must not be empty".into());
    }
    if key.len() > MAX_SECRET_KEY_LEN {
        return Err(format!("env key exceeds {}-byte limit", MAX_SECRET_KEY_LEN));
    }
    let first = key.chars().next().expect("non-empty");
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err("env key must start with an ASCII letter or underscore".into());
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("env key must contain only ASCII alphanumeric and underscore".into());
    }
    Ok(())
}

/// A command's environment and working directory.
pub(crate) type CommandContext = (Vec<(String, String)>, Option<String>);

/// The environment and working directory of a command started in a machine,
/// whichever way it starts: exec, a streamed exec, a run, or a terminal.
///
/// Each path once assembled this itself and each missed a different part: a
/// terminal ran with none of it, and API execs never saw the machine's own
/// environment. Precedence, lowest first: the machine's env, the request's env,
/// the machine's secrets and credential placeholders, the request's secrets.
/// The request's workdir wins over the machine's.
pub(crate) fn machine_command_context(
    entry: &std::sync::Arc<parking_lot::Mutex<MachineEntry>>,
    record: Option<&crate::config::VmRecord>,
    request_env: &[crate::api::types::EnvVar],
    request_secrets: &std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
    request_workdir: Option<String>,
) -> Result<CommandContext, ApiError> {
    validate_request_secrets(request_secrets)?;
    validate_request_env(request_env)?;
    let mut env = record.map(|record| record.env.clone()).unwrap_or_default();
    use crate::util::layer_env;
    layer_env(&mut env, crate::api::types::EnvVar::to_tuples(request_env));
    layer_env(&mut env, record_secret_refs_env(entry, record)?);
    // A CA variable the request sets wins over the one naming the machine's trust bundle.
    layer_env(
        &mut env,
        crate::api::types::EnvVar::to_tuples(request_env)
            .into_iter()
            .filter(|(key, _)| smolvm_protocol::credentials::is_guest_trust_var(key))
            .collect(),
    );
    layer_env(
        &mut env,
        crate::secrets::expose_into_env(resolve_request_secrets(request_secrets)?),
    );
    let workdir = request_workdir.or_else(|| record.and_then(|record| record.workdir.clone()));
    Ok((env, workdir))
}

/// The user a command in the machine runs as: the one the request names, else
/// the one the machine was made with (or resolved from its image at first
/// start), as `smolvm machine exec` and the embedded runtime do. A `run`,
/// which names an image of its own, takes the request's user only.
pub(crate) fn machine_command_user(
    request_user: Option<String>,
    record: Option<&crate::config::VmRecord>,
) -> Option<String> {
    request_user.or_else(|| record.and_then(|record| record.user.clone()))
}

/// Validate an incoming `req.secrets` map against:
///
/// - the per-request size cap (`MAX_REQ_SECRETS_PER_REQUEST`),
/// - the POSIX env-var key rule for the map key, and
/// - the untrusted-source ref policy: an HTTP caller is `Untrusted`, and
///   no ref source kind (`from_env`/`from_file`) is resolvable in that
///   scope, so any non-empty `secrets` map is rejected. Secrets must be
///   configured locally via the CLI instead.
///
/// On failure, produces a `BadRequest` response body naming the
/// specific key and rule. Used by exec/run/create handlers before
/// resolution is attempted.
pub(crate) fn validate_request_secrets(
    refs: &std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
) -> Result<(), ApiError> {
    if refs.len() > MAX_REQ_SECRETS_PER_REQUEST {
        return Err(ApiError::BadRequest(format!(
            "request `secrets` map has {} entries; maximum is {}",
            refs.len(),
            MAX_REQ_SECRETS_PER_REQUEST
        )));
    }
    for (name, r) in refs {
        // Validate the *key* before the ref. A malformed key can't
        // safely be included in an error message back to the caller
        // (could contain control chars or huge strings), so we only
        // echo its byte length when it's malformed.
        check_env_key_shape(name).map_err(|rule| {
            ApiError::BadRequest(format!(
                "secrets entry with {}-byte key rejected: {}",
                name.len(),
                rule
            ))
        })?;
        crate::secrets::validate_ref(r, crate::secrets::ResolutionScope::Untrusted)
            .map_err(|e| ApiError::BadRequest(format!("secret '{}': {}", name, e)))?;
    }
    Ok(())
}

/// Validate per-fork `secrets` refs. Unlike [`validate_request_secrets`]
/// (`Untrusted`), fork secrets are operator-declared and become the clone's
/// *persisted* `secret_refs` — the same trust as a Smolfile's `[secrets]` — so
/// they resolve under `TrustedLocal` (host env / absolute file allowed). The
/// key-shape and count caps are identical. NOTE: the cloud control plane must
/// not forward tenant-controlled refs to a shared node's fork endpoint (that
/// would resolve against the node's env/files); cloud delivery is a later phase.
pub(crate) fn validate_fork_secrets(
    refs: &std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
) -> Result<(), ApiError> {
    if refs.len() > MAX_REQ_SECRETS_PER_REQUEST {
        return Err(ApiError::BadRequest(format!(
            "fork `secrets` map has {} entries; maximum is {}",
            refs.len(),
            MAX_REQ_SECRETS_PER_REQUEST
        )));
    }
    for (name, r) in refs {
        check_env_key_shape(name).map_err(|rule| {
            ApiError::BadRequest(format!(
                "fork secrets entry with {}-byte key rejected: {}",
                name.len(),
                rule
            ))
        })?;
        // An HTTP caller is untrusted, as on create, exec and run: a ref it
        // names would be resolved on this host at every exec in the child.
        crate::secrets::validate_ref(r, crate::secrets::ResolutionScope::Untrusted)
            .map_err(|e| ApiError::BadRequest(format!("fork secret '{}': {}", name, e)))?;
    }
    Ok(())
}

/// Validate caller-supplied env var *names* with the same shape rule as secret
/// keys ([`check_env_key_shape`]). Env *values* stay unrestricted, but a name is
/// materialized into the guest environment verbatim, so one carrying `=`, a
/// control character, or a newline could inject or corrupt a second variable in
/// anything that parses the environment line-by-line. As with secret keys, a
/// malformed name is not echoed back (only its byte length) since it may hold
/// control characters. Used by the exec/run/create handlers on `req.env`.
pub(crate) fn validate_request_env(env: &[crate::api::types::EnvVar]) -> Result<(), ApiError> {
    for var in env {
        check_env_key_shape(&var.name).map_err(|rule| {
            ApiError::BadRequest(format!(
                "env entry with {}-byte name rejected: {}",
                var.name.len(),
                rule
            ))
        })?;
    }
    Ok(())
}

/// Resolve request-body `req.secrets` under `Untrusted` scope. Caller
/// must have already called [`validate_request_secrets`].
pub(crate) fn resolve_request_secrets(
    refs: &std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
) -> Result<Vec<(String, crate::secrets::Secret)>, ApiError> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    // `Untrusted` here is defense-in-depth — validate_request_secrets
    // has already enforced allowed source kinds and size caps.
    // resolve_refs_to_env_classified maps failures to ResolutionError
    // which we then map to structured ApiError via the status-code
    // table above.
    //
    // Note: we deliberately pass the ref map through twice (validate
    // then resolve) instead of doing one combined pass, so validation
    // failures are distinguishable in the audit log from resolution
    // failures — the first emits a `SecretRefError` trail via the
    // handler's own logs, the second emits `secrets::audit` records
    // with classified `error_kind`.
    crate::secrets::resolve_refs_to_env_classified(refs, crate::secrets::ResolutionScope::Untrusted)
        .map_err(classify_resolution_error)
}

/// Parse `(cols, rows)` from a WebSocket `"resize"` control frame.
///
/// Defaults missing or non-unsigned fields to `80x24`, and clamps to
/// `1..=u16::MAX` so large values (e.g. `65536`) do not wrap to `0` on
/// `as u16`.
pub(crate) fn parse_pty_resize(v: &serde_json::Value) -> (u16, u16) {
    let dim = |key: &str, default: u64| {
        v[key]
            .as_u64()
            .unwrap_or(default)
            .clamp(1, u64::from(u16::MAX)) as u16
    };
    (dim("cols", 80), dim("rows", 24))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An API exec runs as the machine's user, as `machine exec` and the
    /// embedded runtime do, unless the request names one.
    #[test]
    fn an_exec_runs_as_the_machines_user_unless_the_request_names_one() {
        let mut record = crate::config::VmRecord::new("m".into(), 1, 128, vec![], vec![], false);
        record.user = Some("1000:1000".into());
        assert_eq!(
            machine_command_user(None, Some(&record)).as_deref(),
            Some("1000:1000")
        );
        assert_eq!(
            machine_command_user(Some("root".into()), Some(&record)).as_deref(),
            Some("root")
        );
        assert_eq!(machine_command_user(None, None), None);
    }

    /// A machine deleted and re-created under its name by the CLI leaves
    /// serve's cached entry behind; the successor's commands get the secrets
    /// its own record grants, not its predecessor's.
    #[test]
    fn api_commands_take_secrets_from_the_record_not_a_stale_entry() {
        let host_var = format!("SMOLVM_TEST_PREDECESSOR_SECRET_{}", std::process::id());
        std::env::set_var(&host_var, "hunter2");
        let name = format!("secret-successor-{:032x}", rand::random::<u128>());
        let mut predecessor =
            crate::config::VmRecord::new(name.clone(), 1, 128, vec![], vec![], false);
        predecessor.secret_refs.insert(
            "DB_PASSWORD".into(),
            serde_json::from_value(serde_json::json!({ "from_env": host_var })).unwrap(),
        );
        let entry = std::sync::Arc::new(parking_lot::Mutex::new(
            crate::api::handlers::machines::machine_entry_from_record(
                &predecessor,
                crate::agent::AgentManager::for_vm(&name).unwrap(),
            ),
        ));
        let successor = crate::config::VmRecord::new(name, 1, 128, vec![], vec![], false);

        let env = record_secret_refs_env(&entry, Some(&successor)).unwrap();
        assert!(env.iter().all(|(key, _)| key != "DB_PASSWORD"), "{env:?}");
        let env = record_secret_refs_env(&entry, Some(&predecessor)).unwrap();
        assert!(env
            .iter()
            .any(|(key, value)| key == "DB_PASSWORD" && value == "hunter2"));
        std::env::remove_var(&host_var);
    }

    /// An API command on a machine with extra CA roots gets the trust variables naming its bundle, except one
    /// the request or the machine sets itself.
    #[test]
    fn a_request_trust_variable_wins_over_the_bundle() {
        let name = format!("extra-roots-{:032x}", rand::random::<u128>());
        let mut record = crate::config::VmRecord::new(name.clone(), 1, 128, vec![], vec![], false);
        record.extra_ca_roots = Some("roots".into());
        record.env = vec![("GIT_SSL_CAINFO".into(), "/etc/machine.pem".into())];
        let entry = std::sync::Arc::new(parking_lot::Mutex::new(
            crate::api::handlers::machines::machine_entry_from_record(
                &record,
                crate::agent::AgentManager::for_vm(&name).unwrap(),
            ),
        ));
        let request = [crate::api::types::EnvVar {
            name: "SSL_CERT_FILE".into(),
            value: "/etc/request.pem".into(),
        }];
        let (env, _) =
            machine_command_context(&entry, Some(&record), &request, &BTreeMap::new(), None)
                .unwrap();
        let get = |key: &str| env.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        assert_eq!(get("SSL_CERT_FILE"), Some("/etc/request.pem"));
        assert_eq!(get("GIT_SSL_CAINFO"), Some("/etc/machine.pem"));
        assert_eq!(
            get("NODE_EXTRA_CA_CERTS"),
            Some(smolvm_protocol::credentials::GUEST_CA_BUNDLE)
        );
    }
    use smolvm_protocol::SecretRef;
    use std::collections::BTreeMap;

    fn env_ref(name: &str) -> SecretRef {
        SecretRef {
            from_env: Some(name.to_string()),
            from_file: None,
            from_keychain: None,
        }
    }

    #[test]
    fn validate_request_env_rejects_malformed_names() {
        use crate::api::types::EnvVar;
        let ev = |name: &str| EnvVar {
            name: name.to_string(),
            value: "v".to_string(),
        };
        // Well-formed names pass; values are never inspected.
        assert!(validate_request_env(&[ev("FOO"), ev("_BAR2")]).is_ok());
        assert!(validate_request_env(&[]).is_ok());
        // Injection/corruption-prone names are rejected.
        for bad in ["", "HAS=EQ", "HAS SPACE", "HAS\nNL", "1LEADINGDIGIT"] {
            assert!(
                validate_request_env(&[ev(bad)]).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_request_secrets_accepts_empty_map() {
        // The HTTP API can no longer carry resolvable secret refs (an
        // untrusted caller must not read this host's env/files), so the
        // only request that passes secret validation is one with none.
        let refs = BTreeMap::new();
        assert!(validate_request_secrets(&refs).is_ok());
    }

    #[test]
    fn validate_fork_secrets_refuses_host_refs_and_bad_shape() {
        // A branch or fork request comes from an HTTP caller, so like create,
        // exec and run it may name no host environment variable or file.
        let mut env = BTreeMap::new();
        env.insert("GUEST_TOKEN".to_string(), env_ref("HOST_TOKEN"));
        assert!(matches!(
            validate_fork_secrets(&env),
            Err(ApiError::BadRequest(_))
        ));
        let mut file = BTreeMap::new();
        file.insert(
            "GUEST_KEY".to_string(),
            SecretRef {
                from_env: None,
                from_file: Some("/etc/shadow".into()),
                from_keychain: None,
            },
        );
        assert!(matches!(
            validate_fork_secrets(&file),
            Err(ApiError::BadRequest(_))
        ));

        // Empty is fine (the common case).
        assert!(validate_fork_secrets(&BTreeMap::new()).is_ok());

        // A malformed key is still rejected at ingress.
        let mut bad = BTreeMap::new();
        bad.insert("HAS=EQ".to_string(), env_ref("HOST"));
        assert!(matches!(
            validate_fork_secrets(&bad),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn validate_request_secrets_rejects_from_env() {
        let mut refs = BTreeMap::new();
        refs.insert("X".to_string(), env_ref("HOST_VAR"));
        let err = validate_request_secrets(&refs).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => {
                assert!(msg.contains("X"), "body must name the bad key: {}", msg);
                assert!(
                    msg.contains("env") || msg.contains("trusted local host"),
                    "body must explain rule: {}",
                    msg
                );
            }
            other => panic!("expected BadRequest, got {:?}", other),
        }
    }

    #[test]
    fn validate_request_secrets_rejects_from_file() {
        let mut refs = BTreeMap::new();
        refs.insert(
            "X".to_string(),
            SecretRef {
                from_env: None,
                from_file: Some("/absolute/path".into()),
                from_keychain: None,
            },
        );
        let err = validate_request_secrets(&refs).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn validate_request_secrets_rejects_bad_keys() {
        // Every failing key shape should be rejected at ingress with a
        // BadRequest, never allowed through to the agent where it would
        // become an opaque error.
        let bad_keys = [
            "",         // empty
            "1FOO",     // leading digit
            "FOO BAR",  // space
            "FOO=BAR",  // equals sign
            "FOO-BAR",  // hyphen
            "FOO.BAR",  // dot
            "FOO\0BAR", // NUL
            "FOO\nBAR", // control char
            "ünicöde",  // non-ASCII
        ];
        for bad in bad_keys {
            let mut refs = BTreeMap::new();
            refs.insert(bad.to_string(), env_ref("K"));
            let err = validate_request_secrets(&refs)
                .expect_err(&format!("key '{}' must be rejected", bad.escape_default()));
            assert!(
                matches!(err, ApiError::BadRequest(_)),
                "key '{}' should be 400, got {:?}",
                bad.escape_default(),
                err
            );
        }
    }

    #[test]
    fn validate_request_secrets_rejects_oversized_keys() {
        let huge_key = "A".repeat(MAX_SECRET_KEY_LEN + 1);
        let mut refs = BTreeMap::new();
        refs.insert(huge_key, env_ref("K"));
        let err = validate_request_secrets(&refs).unwrap_err();
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn validate_request_secrets_enforces_size_cap() {
        let mut refs = BTreeMap::new();
        for i in 0..=MAX_REQ_SECRETS_PER_REQUEST {
            refs.insert(format!("K{}", i), env_ref(&format!("K{}", i)));
        }
        let err = validate_request_secrets(&refs).unwrap_err();
        match err {
            ApiError::BadRequest(msg) => {
                assert!(msg.contains(&MAX_REQ_SECRETS_PER_REQUEST.to_string()));
            }
            other => panic!("expected BadRequest, got {:?}", other),
        }
    }

    #[test]
    fn classify_resolution_error_maps_to_status() {
        use crate::secrets::{ResolutionError, ResolutionFailure};

        let e = ResolutionError {
            key: "MY_KEY".to_string(),
            kind: ResolutionFailure::EnvUnset,
        };
        match classify_resolution_error(e) {
            ApiError::BadRequest(body) => {
                assert!(body.contains("MY_KEY"));
                assert!(body.contains("env_unset"));
            }
            other => panic!("EnvUnset must be 4xx, got {:?}", other),
        }

        let e = ResolutionError {
            key: "MY_KEY".to_string(),
            kind: ResolutionFailure::Internal,
        };
        // Internal is a server-state issue → 5xx. We can't easily
        // pattern-match ApiError's internal variant name, but we can
        // verify it's not a client error.
        let mapped = classify_resolution_error(e);
        assert!(
            !matches!(mapped, ApiError::BadRequest(_)),
            "Internal must not map to 4xx: {:?}",
            mapped
        );
    }

    #[test]
    fn parse_pty_resize_clamps_and_defaults() {
        assert_eq!(parse_pty_resize(&serde_json::json!({})), (80, 24));
        assert_eq!(
            parse_pty_resize(&serde_json::json!({"cols": 120, "rows": 40})),
            (120, 40)
        );
        assert_eq!(
            parse_pty_resize(&serde_json::json!({"cols": 0, "rows": 0})),
            (1, 1)
        );
        assert_eq!(
            parse_pty_resize(&serde_json::json!({"cols": 65536, "rows": u64::MAX})),
            (u16::MAX, u16::MAX)
        );
        assert_eq!(
            parse_pty_resize(&serde_json::json!({"cols": -5, "rows": "bad"})),
            (80, 24)
        );
    }
}

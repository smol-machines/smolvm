//! Secret reference types shared across smolvm surfaces.
//!
//! A [`SecretRef`] is a *pointer* to a secret on the host: either a host
//! environment variable or a host file. Refs travel across trust
//! boundaries (HTTP request bodies, persisted VM records, `.smolmachine`
//! pack manifests); resolved plaintext values do not. smolvm itself does
//! not store secret material — it only references whatever secrets
//! manager already holds it (your shell env, Vault/1Password/etc. rendered
//! to an env var or file).
//!
//! This crate carries only the *shape* of a ref — the on-the-wire and
//! on-disk representation plus trivial introspection. The validation
//! policy (which source kinds are allowed at which trust boundary)
//! lives in the host crate alongside the code that enforces it. See
//! `smolvm::secrets` for `ResolutionScope` and `validate_ref`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Which source a [`SecretRef`] points at, independent of the data
/// inside. Used by audit logging so the logger never sees the path or
/// env-var name (which can themselves be revealing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSourceKind {
    /// The ref points at a host environment variable.
    Env,
    /// The ref points at a host file path.
    File,
    /// The ref points at an item in the host's keychain (macOS Keychain or a
    /// Linux Secret Service).
    Keychain,
    /// The ref names a host command whose output is the value.
    Command,
}

impl SecretSourceKind {
    /// Human-readable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
            Self::Keychain => "keychain",
            Self::Command => "command",
        }
    }
}

/// A reference to a secret. Exactly one of the sources must be
/// populated; validation is performed by the host crate's
/// `validate_ref` (policy lives where it's enforced).
///
/// Round-trips through `serde_json` for persistence in the VM record DB
/// and in `.smolmachine` pack manifests. Refs are not sensitive; the
/// resolved plaintext is produced only at the workload launch site and
/// never touches any of these stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Read the secret from a host environment variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_env: Option<String>,

    /// Read the secret from a host file path (must be absolute).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_file: Option<PathBuf>,

    /// Read the secret from the host keychain: `SERVICE` or
    /// `SERVICE/ACCOUNT` (a generic password item on macOS, a Secret Service
    /// item with those `service` and `account` attributes on Linux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_keychain: Option<String>,

    /// Run this host shell command and use what it prints. Only the person at
    /// this host may set it: an API request and a pack are refused, and so is a
    /// Smolfile that person has not allowed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_command: Option<String>,
}

impl SecretRef {
    /// Return the source kind for this ref, if exactly one source is set.
    ///
    /// Returns `None` for structurally invalid refs (0 or >1 sources).
    /// Callers are expected to have already validated with the host
    /// crate's `validate_ref` before calling this; this function is
    /// primarily for audit logging of a known-good ref.
    pub fn source_kind(&self) -> Option<SecretSourceKind> {
        match (
            self.from_env.is_some(),
            self.from_file.is_some(),
            self.from_keychain.is_some(),
            self.from_command.is_some(),
        ) {
            (true, false, false, false) => Some(SecretSourceKind::Env),
            (false, true, false, false) => Some(SecretSourceKind::File),
            (false, false, true, false) => Some(SecretSourceKind::Keychain),
            (false, false, false, true) => Some(SecretSourceKind::Command),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_kind_reports_variant() {
        assert_eq!(
            SecretRef {
                from_env: Some("Y".into()),
                from_file: None,
                from_keychain: None,
                from_command: None,
            }
            .source_kind(),
            Some(SecretSourceKind::Env)
        );
        assert_eq!(
            SecretRef {
                from_env: None,
                from_file: Some(PathBuf::from("/z")),
                from_keychain: None,
                from_command: None,
            }
            .source_kind(),
            Some(SecretSourceKind::File)
        );
        let empty = SecretRef {
            from_env: None,
            from_file: None,
            from_keychain: None,
            from_command: None,
        };
        assert_eq!(empty.source_kind(), None);
        let both = SecretRef {
            from_env: Some("Y".into()),
            from_file: Some(PathBuf::from("/z")),
            from_keychain: None,
            from_command: None,
        };
        assert_eq!(both.source_kind(), None);
    }

    #[test]
    fn deny_unknown_fields() {
        // `from_store` was removed; it must now be rejected like any typo.
        let bad = r#"{ "from_store": "gone" }"#;
        let res: Result<SecretRef, _> = serde_json::from_str(bad);
        assert!(res.is_err());
    }

    #[test]
    fn roundtrip_json() {
        let r = SecretRef {
            from_env: Some("API_KEY".into()),
            from_file: None,
            from_keychain: None,
            from_command: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: SecretRef = serde_json::from_str(&json).unwrap();
        assert_eq!(r, back);
    }

    #[test]
    fn serialization_omits_empty_fields() {
        let r = SecretRef {
            from_env: Some("X".into()),
            from_file: None,
            from_keychain: None,
            from_command: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("from_env"));
        assert!(!json.contains("from_file"));
    }
}

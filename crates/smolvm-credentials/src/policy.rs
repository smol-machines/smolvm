//! Credential policy types, re-exported from `smolvm-protocol`, plus
//! placeholder minting.

pub use smolvm_protocol::credentials::{
    covered_by_allow_list, CredentialBinding, CredentialPolicy, InjectionLocation, McpScope,
    PolicyError, DEFAULT_METHODS, PLACEHOLDER_PREFIX,
};
use std::collections::BTreeMap;

/// Longest credential value, in bytes. Bounds how much of a streamed response the interceptor keeps to scrub a value
/// that a response carries across a chunk boundary.
pub const MAX_CREDENTIAL_VALUE_BYTES: usize = 8 * 1024;

/// Refuse a value for `binding` longer than [`MAX_CREDENTIAL_VALUE_BYTES`], with a reason naming the binding (never
/// the value).
pub fn check_credential_value(binding: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_CREDENTIAL_VALUE_BYTES {
        return Err(format!(
            "credential '{binding}' value is {} bytes; values are limited to {MAX_CREDENTIAL_VALUE_BYTES} bytes",
            value.len()
        ));
    }
    Ok(())
}

/// Build a fresh placeholder for a binding.
///
/// Placeholders are opaque and unique per machine; the interceptor matches
/// them exactly, so a guest cannot guess a sibling machine's placeholder and a
/// stray token never collides with real header syntax.
pub fn generate_placeholder(binding: &str) -> String {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).expect("operating system randomness");
    let suffix: String = random.iter().map(|b| format!("{b:02X}")).collect();
    let tag: String = binding
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{PLACEHOLDER_PREFIX}{tag}_{suffix}")
}

/// Whether `token` has the shape [`generate_placeholder`] gives every
/// placeholder: the prefix, an uppercase tag, `_`, and 32 uppercase hex digits.
/// Text that only begins like one — a tool's masked or truncated print, such
/// as `SMOL_PLACEHOLDER_GITHUB_` before `gh auth status`'s asterisks — is not.
pub fn placeholder_shaped(token: &str) -> bool {
    let Some((tag, suffix)) = token
        .strip_prefix(PLACEHOLDER_PREFIX)
        .and_then(|rest| rest.rsplit_once('_'))
    else {
        return false;
    };
    !tag.is_empty()
        && tag
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        && suffix.len() == 32
        && suffix
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
}

/// Mint one placeholder per binding. Callers persist the result with the
/// machine: placeholders must stay stable for the machine's lifetime so
/// processes captured in a checkpoint or fork keep working after restore.
pub fn generate_placeholders(policy: &CredentialPolicy) -> BTreeMap<String, String> {
    policy
        .credentials
        .iter()
        .map(|b| (b.name.clone(), generate_placeholder(&b.name)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_past_the_limit_is_refused_naming_its_binding_only() {
        assert!(check_credential_value("svc", &"x".repeat(MAX_CREDENTIAL_VALUE_BYTES)).is_ok());
        let long = "y".repeat(MAX_CREDENTIAL_VALUE_BYTES + 1);
        let why = check_credential_value("svc", &long).unwrap_err();
        assert!(why.contains("'svc'") && why.contains("8192") && !why.contains("yyyy"));
    }

    #[test]
    fn only_the_minted_shape_is_a_placeholder() {
        for binding in ["github", "svc", "my-api.key", "x"] {
            assert!(
                placeholder_shaped(&generate_placeholder(binding)),
                "{binding}"
            );
        }
        let whole = generate_placeholder("github");
        for text in [
            "SMOL_PLACEHOLDER_GITHUB_",
            "SMOL_PLACEHOLDER_GITHUB",
            "SMOL_PLACEHOLDER_",
            &whole[..whole.len() - 1],
            &format!("{whole}0"),
            &whole.to_lowercase(),
            "SMOL_PLACEHOLDER__0123456789ABCDEF0123456789ABCDEF",
        ] {
            assert!(!placeholder_shaped(text), "{text}");
        }
    }

    #[test]
    fn placeholders_are_prefixed_tagged_and_unique() {
        let policy: CredentialPolicy = serde_json::from_str(
            r#"{"credentials":[
                {"name":"notion","environment_variable":"NOTION_API_KEY","allowed_hosts":["api.notion.com"]},
                {"name":"git-hub","environment_variable":"GITHUB_TOKEN","allowed_hosts":["api.github.com"]}
            ]}"#,
        )
        .unwrap();
        let placeholders = generate_placeholders(&policy);
        assert!(placeholders["notion"].starts_with("SMOL_PLACEHOLDER_NOTION_"));
        assert!(placeholders["git-hub"].starts_with("SMOL_PLACEHOLDER_GIT_HUB_"));
        assert_ne!(placeholders["notion"], generate_placeholder("notion"));
        assert!(placeholders
            .values()
            .all(|p| p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')));
    }
}

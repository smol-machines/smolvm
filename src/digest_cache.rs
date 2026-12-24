//! The opt-in memory of image digests a registry resolved (`--seed-digest-ttl`).
//!
//! Off by default: every first start resolves its image at the registry, which
//! doubles as the per-start authorization check. Within a TTL a moved tag or a
//! revoked credential is not observed, and a start whose image is already on
//! this host needs no registry at all.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::registry::PullAuth;

/// What a remembered digest identifies. The two never stand in for each other:
/// a multi-platform tag has one digest and each of its platforms another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// The digest the reference itself points to, which keys an image seed.
    #[cfg_attr(not(unix), allow(dead_code))] // no image seeds there
    Reference,
    /// The manifest of this host's platform, which keys a host-fetched archive.
    HostFetch,
}

/// One remembered resolution: the digest `image` pointed to for one credential
/// fingerprint, and when it was resolved.
#[derive(serde::Serialize, serde::Deserialize)]
struct CachedDigest {
    image: String,
    digest: String,
    resolved_at_unix: u64,
}

/// Cache file for `image` as resolved by `auth`. The credential fingerprint is
/// part of the name, so a caller only ever reuses a resolution its own
/// credentials performed. `FromConfig` is one fingerprint, so a `docker login`
/// change inside the window is not noticed, same as any other credential change
/// while the TTL runs.
fn path_for(root: &Path, kind: Resolved, image: &str, auth: &PullAuth) -> PathBuf {
    let mut hash = Sha256::new();
    if kind == Resolved::HostFetch {
        // No image reference contains a NUL, so this cannot name another entry.
        hash.update(b"host-fetch\0");
    }
    hash.update(image.as_bytes());
    hash.update([0]);
    match auth {
        PullAuth::FromConfig => hash.update(b"from-config"),
        PullAuth::Anonymous => hash.update(b"anonymous"),
        PullAuth::Basic { username, password } => {
            hash.update(b"basic:");
            hash.update(username.as_bytes());
            hash.update([0]);
            hash.update(password.as_bytes());
        }
        PullAuth::Bearer(token) => {
            hash.update(b"bearer:");
            hash.update(token.as_bytes());
        }
        PullAuth::Identity(token) => {
            hash.update(b"identity:");
            hash.update(token.as_bytes());
        }
    }
    root.join(format!("{}.json", hex::encode(hash.finalize())))
}

/// Where the resolutions are kept, beside the image seeds.
fn root() -> PathBuf {
    crate::agent::vm_cache_root()
        .parent()
        .map(|root| root.join("image-seeds"))
        .unwrap_or_else(|| std::env::temp_dir().join("smolvm-image-seeds"))
        .join("digests")
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The digest in `body` when it is for `image` and younger than the TTL.
fn fresh_in(body: &[u8], image: &str, ttl_secs: u64, now_unix: u64) -> Option<String> {
    let entry: CachedDigest = serde_json::from_slice(body).ok()?;
    // A timestamp in the future means a clock moved; that entry would
    // otherwise read as fresh until wall time caught up past it.
    if entry.image != image
        || entry.resolved_at_unix > now_unix
        || now_unix - entry.resolved_at_unix > ttl_secs
    {
        return None;
    }
    Some(entry.digest)
}

/// The digest `auth` resolved for `image` within the last `ttl` seconds, or
/// `None` when there is none or the TTL is off.
pub(crate) fn fresh(
    kind: Resolved,
    image: &str,
    auth: &PullAuth,
    ttl: Option<u64>,
) -> Option<String> {
    let ttl_secs = ttl.filter(|secs| *secs > 0)?;
    let body = std::fs::read(path_for(&root(), kind, image, auth)).ok()?;
    fresh_in(&body, image, ttl_secs, now_unix())
}

/// Remember `digest` for later starts. Does nothing while the TTL is off.
/// Best effort: a failed write only means the next start resolves again.
pub(crate) fn remember(
    kind: Resolved,
    image: &str,
    auth: &PullAuth,
    ttl: Option<u64>,
    digest: &str,
) {
    if ttl.is_none_or(|secs| secs == 0) {
        return;
    }
    let root = root();
    let _ = std::fs::create_dir_all(&root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
    }
    let Ok(body) = serde_json::to_vec(&CachedDigest {
        image: image.to_string(),
        digest: digest.to_string(),
        resolved_at_unix: now_unix(),
    }) else {
        return;
    };
    let path = path_for(&root, kind, image, auth);
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// Drop a resolution that turned out to have moved.
#[cfg(unix)]
pub(crate) fn forget(kind: Resolved, image: &str, auth: &PullAuth) {
    let _ = std::fs::remove_file(path_for(&root(), kind, image, auth));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_digest_honors_image_and_ttl() {
        let body = serde_json::json!({
            "image": "alpine",
            "digest": "sha256:aa",
            "resolved_at_unix": 1000
        })
        .to_string();
        let body = body.as_bytes();
        // Fresh: 60 s old inside a 300 s window.
        assert_eq!(
            fresh_in(body, "alpine", 300, 1060),
            Some("sha256:aa".into())
        );
        // Stale: 400 s old.
        assert_eq!(fresh_in(body, "alpine", 300, 1400), None);
        // A different image never reuses the entry.
        assert_eq!(fresh_in(body, "busybox", 300, 1060), None);
        // A future timestamp (clock moved) reads as a miss.
        assert_eq!(fresh_in(body, "alpine", 300, 900), None);
        // Garbage reads as a miss, not an error.
        assert_eq!(fresh_in(b"not json", "alpine", 300, 1060), None);
    }

    #[test]
    fn entries_are_separate_per_kind_and_credential() {
        let root = Path::new("/r");
        let basic = PullAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        let paths = [
            path_for(root, Resolved::Reference, "alpine", &PullAuth::FromConfig),
            path_for(root, Resolved::HostFetch, "alpine", &PullAuth::FromConfig),
            path_for(root, Resolved::HostFetch, "alpine", &basic),
            path_for(root, Resolved::HostFetch, "busybox", &basic),
        ];
        let distinct: std::collections::HashSet<_> = paths.iter().collect();
        assert_eq!(distinct.len(), paths.len());
    }
}

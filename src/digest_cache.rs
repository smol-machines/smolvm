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

/// How long after a machine's create its first start may use what the create
/// asked the registry.
#[cfg(unix)]
const FIRST_START_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// What the registry answered while a machine was being created.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub image: String,
    pub digest: String,
    /// The registry answered a request with no credentials.
    pub public: bool,
    pub at: std::time::Instant,
}

/// What the creates of machines that have not started yet asked, by machine.
/// Only in this process: `smolvm serve` creates a machine and starts it a
/// moment later, and each asked the registry the same question.
#[cfg(unix)]
static ASKED_AT_CREATE: std::sync::Mutex<std::collections::BTreeMap<String, Asked>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Remember, for the first start of `machine`, what its create asked with the
/// host's own registry settings.
#[cfg(unix)]
pub(crate) fn asked_at_create(machine: &str, asked: Asked) {
    let mut all = ASKED_AT_CREATE.lock().unwrap_or_else(|e| e.into_inner());
    // Machines that were never started would otherwise stay here.
    all.retain(|_, asked| asked.at.elapsed() < FIRST_START_WITHIN);
    all.insert(machine.to_string(), asked);
}

/// The digest `machine`'s create was given for `image`, once, if its first
/// start may use it: it is seconds old, and either the start would ask with the
/// same settings the create did, or the image is public. A start that brings
/// credentials for an image that is not has them checked by the registry.
#[cfg(unix)]
pub(crate) fn take_asked_at_create(machine: &str, image: &str, auth: &PullAuth) -> Option<String> {
    let asked = ASKED_AT_CREATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(machine)?;
    (asked.image == image
        && asked.at.elapsed() < FIRST_START_WITHIN
        && (asked.public || matches!(auth, PullAuth::FromConfig)))
    .then_some(asked.digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_first_start_uses_what_its_create_asked_only_where_nothing_is_left_to_check() {
        let basic = PullAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        let create = |machine: &str, public: bool, at: std::time::Instant| {
            asked_at_create(
                machine,
                Asked {
                    image: "alpine".into(),
                    digest: "sha256:aa".into(),
                    public,
                    at,
                },
            )
        };
        let now = std::time::Instant::now;
        let take = |machine: &str, image: &str, auth: &PullAuth| {
            take_asked_at_create(machine, image, auth)
        };

        // Public: whatever the start brings. Used once, so a second start asks.
        create("asked-public", true, now());
        assert_eq!(
            take("asked-public", "alpine", &basic),
            Some("sha256:aa".into())
        );
        assert_eq!(take("asked-public", "alpine", &basic), None);

        // Read with the host's login: that says nothing about the caller's.
        create("asked-login", false, now());
        assert_eq!(take("asked-login", "alpine", &basic), None);
        create("asked-login", false, now());
        assert_eq!(
            take("asked-login", "alpine", &PullAuth::FromConfig),
            Some("sha256:aa".into())
        );

        // Another image, or a create too long ago.
        create("asked-other", true, now());
        assert_eq!(take("asked-other", "busybox", &basic), None);
        if let Some(old) = now().checked_sub(FIRST_START_WITHIN) {
            create("asked-old", true, old);
            assert_eq!(take("asked-old", "alpine", &basic), None);
        }
    }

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

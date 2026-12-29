//! Remote volumes: mount S3-compatible object storage into a machine with the
//! same `-v SOURCE:GUEST[:ro]` flag as directory mounts.
//!
//! `s3://bucket[/prefix]` mounts a bucket. Credentials come from the machine's
//! `--env` (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, optional
//! `AWS_ENDPOINT_URL` for R2/MinIO and `AWS_REGION`); without them the bucket is
//! read anonymously, which covers public datasets. Anything else stays a host
//! directory mount handled by `HostMount`.
//!
//! The mount is performed by the agent itself, natively: it enters the workload
//! container's mount namespace and speaks FUSE and the S3 API directly. Nothing
//! is required of the image — no rclone, no fuse3, no `fusermount3` — so a
//! bucket can be mounted into a distroless or scratch image that could not
//! install a helper at all. Mounting happens between container create and start,
//! so the workload's first instruction already sees its data and its command is
//! never rewritten.
use serde::{Deserialize, Serialize};
use smolvm_pack::format::CheckpointRemoteVolume;
use std::time::Duration;

/// One remote volume attached to a machine, stored on its record verbatim so
/// `status` can echo what the user wrote and the mount command can evolve
/// without migrating persisted state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteVolume {
    /// The user-supplied source (`s3://bucket[/prefix]`).
    pub source: String,
    /// Absolute guest mount point.
    pub target: String,
    /// Mount read-only.
    pub read_only: bool,
    /// Set for a filesystem of the account (`smolfs://NAME`), which only the
    /// API attaches: how the machine reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<FilesystemAccess>,
}

/// The scheme an account filesystem's source is written with.
const FILESYSTEM_SCHEME: &str = "smolfs://";

/// Where the account's API is, and what lets this machine use the one
/// filesystem there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemAccess {
    /// Base URL of the account's API.
    pub endpoint: String,
    /// The machine's pass. It opens this filesystem and nothing else.
    pub pass: String,
    /// The host that keeps the filesystem's files, when the API names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
}

/// The hosts that serve the filesystems among `volumes`: each one's API and store.
/// Keeping a filesystem in step is the platform's traffic, not the workload's.
pub fn filesystem_hosts(volumes: &[RemoteVolume]) -> Vec<String> {
    let mut hosts: Vec<String> = volumes
        .iter()
        .filter_map(|volume| volume.access.as_ref())
        .flat_map(|access| [Some(access.endpoint.as_str()), access.store.as_deref()])
        .flatten()
        .map(|url| {
            let host = url.split_once("://").map_or(url, |(_, rest)| rest);
            host.split(['/', ':']).next().unwrap_or(host).to_owned()
        })
        .filter(|host| !host.is_empty())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// How long a pause waits for a filesystem's last edits to upload. What did not
/// make it stays with the machine and goes out once it resumes.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(60);

/// Publish what `name`'s filesystems have not sent yet, and have them hold new
/// edits until the machine is back. Right before its memory is saved: a paused
/// machine answers nobody, so an edit left behind would conflict with whoever
/// writes meanwhile. A hold ends by itself, in the resumed machine or here if
/// the save fails, and then asks for write access again. Best effort, like the
/// same step of a stop: unsent edits are part of what the pause saves.
pub(crate) fn hold_filesystems(name: &str, volumes: &[RemoteVolume]) {
    let mounts = writable_filesystem_mounts(volumes);
    if mounts.is_empty() {
        return;
    }
    let started = std::time::Instant::now();
    // Upload with the edits still coming in, then hold them for the little that
    // is left. All of them at once, so that no hold waits for another's upload.
    let script = format!(
        "for step in flush hold; do all=; for at in \"$@\"; do \
         {} managed-control $step \"$at\" & all=\"$all $!\"; done; \
         for one in $all; do wait $one || failed=1; done; done; exit ${{failed:-0}}",
        smolvm_protocol::FILESYSTEM_CLIENT
    );
    let mut argv = vec!["/bin/sh".into(), "-c".into(), script, "sh".into()];
    argv.extend(mounts);
    let socket = crate::agent::vm_data_dir(name).join("agent.sock");
    let ran = crate::agent::AgentClient::connect_with_retry(&socket).and_then(|mut client| {
        let home = smolvm_protocol::FILESYSTEM_CLIENT_HOME.to_owned();
        let env = vec![("HOME".into(), home)];
        client.vm_exec(argv, env, None, Some(PUBLISH_TIMEOUT), None)
    });
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match ran {
        Ok((0, _, _)) => tracing::info!(machine = name, elapsed_ms, "filesystems held"),
        Ok((code, _, stderr)) => tracing::warn!(
            machine = name,
            elapsed_ms,
            code,
            reason = String::from_utf8_lossy(&stderr).trim(),
            "a filesystem has unsent edits; the pause saves them"
        ),
        Err(error) => tracing::warn!(
            machine = name, elapsed_ms, %error,
            "a filesystem has unsent edits; the pause saves them"
        ),
    }
}

/// Where the guest mounts the filesystems among `volumes` it can write to, once
/// each however many places bind them.
fn writable_filesystem_mounts(volumes: &[RemoteVolume]) -> Vec<String> {
    let mut mounts: Vec<String> = volumes
        .iter()
        .filter(|volume| volume.access.is_some() && !volume.read_only)
        .map(|volume| {
            let name = volume.source.trim_start_matches(FILESYSTEM_SCHEME);
            let tag = smolvm_protocol::filesystem_mount_tag(name, false);
            format!("{}/{tag}", smolvm_protocol::GUEST_SHARE_ROOT)
        })
        .collect();
    mounts.sort();
    mounts.dedup();
    mounts
}

/// What a checkpoint records of a machine's remote volumes: which, never what
/// opens them.
pub(crate) fn describe(volumes: &[RemoteVolume]) -> Vec<CheckpointRemoteVolume> {
    volumes
        .iter()
        .map(|volume| CheckpointRemoteVolume {
            source: volume.source.clone(),
            guest_path: volume.target.clone(),
            read_only: volume.read_only,
        })
        .collect()
}

/// The remote volumes of a machine restored from a checkpoint that captured
/// `captured`, given those the restore named. The guest resumes with them
/// mounted, so a restore names exactly them or, for buckets, none: a bucket is
/// opened with the machine's own env. A filesystem is opened with a pass, which
/// only the restoring host can give.
pub(crate) fn restored(
    captured: &[CheckpointRemoteVolume],
    asked: Vec<RemoteVolume>,
) -> crate::Result<Vec<RemoteVolume>> {
    let refused = |reason: String| crate::Error::config("restore checkpoint", reason);
    if let Some(other) = asked
        .iter()
        .find(|volume| !captured.contains(&describe(std::slice::from_ref(volume))[0]))
    {
        return Err(refused(format!(
            "remote volumes cannot be changed on a restore: the guest resumes with the mounts \
             it was captured with, and '{}' at {} is not one of them",
            other.source, other.target
        )));
    }
    captured
        .iter()
        .map(|volume| {
            let given = asked
                .iter()
                .find(|given| given.source == volume.source && given.target == volume.guest_path);
            if let Some(given) = given {
                return Ok(given.clone());
            }
            if volume.source.starts_with(FILESYSTEM_SCHEME) {
                return Err(refused(format!(
                    "this checkpoint has filesystem '{}' mounted at {}, which only the account's \
                     API can open again; resume the machine there",
                    volume.source.trim_start_matches(FILESYSTEM_SCHEME),
                    volume.guest_path
                )));
            }
            from_parts(&volume.source, &volume.guest_path, volume.read_only)
        })
        .collect()
}

impl std::fmt::Debug for FilesystemAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemAccess")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// An account filesystem as a machine's remote volume.
pub fn filesystem(
    name: &str,
    target: &str,
    read_only: bool,
    access: FilesystemAccess,
) -> crate::Result<RemoteVolume> {
    let refuse = |reason: String| Err(crate::Error::config("mount filesystem", reason));
    let valid = (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid {
        return refuse(format!("'{name}' is not a filesystem name"));
    }
    let path = std::path::Path::new(target);
    let plain = path.components().all(|part| {
        matches!(
            part,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )
    });
    if !path.is_absolute() || path.parent().is_none() || !plain {
        return refuse(format!(
            "'{target}' is not a folder a filesystem can be mounted at"
        ));
    }
    if !(access.endpoint.starts_with("https://") || access.endpoint.starts_with("http://")) {
        return refuse("its endpoint is not a URL".into());
    }
    Ok(RemoteVolume {
        source: format!("{FILESYSTEM_SCHEME}{name}"),
        target: target.to_string(),
        read_only,
        access: Some(access),
    })
}

/// Split raw `-v` specs into host-directory specs (returned untouched for
/// `HostMount::parse`, preserving its validation and error messages) and
/// parsed remote volumes.
pub fn split_specs(specs: &[String]) -> crate::Result<(Vec<String>, Vec<RemoteVolume>)> {
    let mut host = Vec::new();
    let mut remote = Vec::new();
    for spec in specs {
        match parse_spec(spec)? {
            Some(volume) => remote.push(volume),
            None => host.push(spec.clone()),
        }
    }
    // Remote targets must not collide with each other; the caller checks
    // them against host mount targets once those are parsed.
    let mut seen = std::collections::HashSet::new();
    for volume in &remote {
        if !seen.insert(&volume.target) {
            return Err(crate::Error::config(
                "parse remote volume",
                format!(
                    "duplicate mount target: {} is specified more than once",
                    volume.target
                ),
            ));
        }
    }
    Ok((host, remote))
}

/// Parse one `-v` spec; `Ok(None)` means "not a remote source" and the spec
/// belongs to the host-directory path. Mirrors `HostMount`'s right-anchored
/// parse so sources may contain colons (an S3 URL's scheme does).
fn parse_spec(spec: &str) -> crate::Result<Option<RemoteVolume>> {
    let (rest, read_only) = match spec.rsplit_once(':') {
        Some((head, "ro")) => (head, true),
        Some((head, "rw")) => (head, false),
        _ => (spec, false),
    };
    let Some((source, target)) = rest.rsplit_once(':') else {
        return Ok(None);
    };
    let is_remote = source.starts_with("s3://") || source.starts_with(':');
    if !is_remote {
        return Ok(None);
    }
    if !target.starts_with('/') {
        return Err(crate::Error::config(
            "parse remote volume",
            format!("remote volume guest path must be absolute: '{spec}'"),
        ));
    }
    if target.contains(' ') {
        return Err(crate::Error::config(
            "parse remote volume",
            format!("remote volume guest path must not contain spaces: '{spec}'"),
        ));
    }
    // Both values end up inside a single-quoted shell word.
    if source.contains('\'') || target.contains('\'') {
        return Err(crate::Error::config(
            "parse remote volume",
            format!("remote volume spec must not contain single quotes: '{spec}'"),
        ));
    }
    let Some(bucket) = source.strip_prefix("s3://") else {
        // A leading colon is rclone's connection-string syntax. Mounting is now
        // native S3, so such a spec cannot be honoured — and silently treating
        // it as a bucket name would sign requests against a nonsense bucket.
        // Reject it here, where the spec is still visible to name in the error.
        return Err(crate::Error::config(
            "parse remote volume",
            format!(
                "'{spec}' is an rclone remote, which is no longer supported; \
                 use an S3 URL instead, e.g. 's3://bucket/prefix:/guest/path'"
            ),
        ));
    };
    if bucket.trim_matches('/').is_empty() {
        return Err(crate::Error::config(
            "parse remote volume",
            format!("s3 volume needs a bucket name: '{spec}'"),
        ));
    }
    Ok(Some(RemoteVolume {
        source: source.to_string(),
        target: target.to_string(),
        read_only,
        access: None,
    }))
}

/// Whether a structured mount source (the API's `MountSpec.source`) denotes a
/// remote volume rather than a host directory.
pub fn is_remote_source(source: &str) -> bool {
    source.starts_with("s3://") || source.starts_with(':')
}

/// Build a remote volume from already-split parts (the API's structured mount
/// spec), reusing the colon-spec parser so both entry points validate
/// identically.
pub fn from_parts(source: &str, target: &str, read_only: bool) -> crate::Result<RemoteVolume> {
    // The parser is right-anchored, so a colon in the target would mis-split
    // the reassembled spec; targets never legitimately contain one.
    if target.contains(':') {
        return Err(crate::Error::config(
            "parse remote volume",
            format!("remote volume guest path must not contain ':': '{target}'"),
        ));
    }
    let spec = format!("{source}:{target}{}", if read_only { ":ro" } else { "" });
    parse_spec(&spec)?.ok_or_else(|| {
        crate::Error::config(
            "parse remote volume",
            format!("not a remote volume source: '{source}'"),
        )
    })
}

impl RemoteVolume {
    /// Bucket name and key prefix parsed out of the `s3://bucket/prefix` source.
    fn bucket_and_prefix(&self) -> (String, String) {
        let rest = self.source.strip_prefix("s3://").unwrap_or(&self.source);
        match rest.trim_matches('/').split_once('/') {
            Some((bucket, prefix)) => (bucket.to_string(), prefix.trim_matches('/').to_string()),
            None => (rest.trim_matches('/').to_string(), String::new()),
        }
    }

    /// Build the structured mount request the agent performs natively.
    ///
    /// Credentials and endpoint are read from the machine's env, matching what
    /// every AWS SDK does, so an existing workload's configuration carries over
    /// unchanged. A bucket with no credentials is mounted anonymously rather
    /// than failing — that is exactly how public datasets are consumed.
    pub fn to_s3_volume(&self, env: &[(String, String)]) -> smolvm_protocol::S3Volume {
        if let Some(access) = &self.access {
            return smolvm_protocol::S3Volume {
                endpoint: access.endpoint.clone(),
                region: String::new(),
                bucket: self.source.trim_start_matches(FILESYSTEM_SCHEME).into(),
                prefix: String::new(),
                mountpoint: self.target.clone(),
                read_only: self.read_only,
                access_key_id: None,
                secret_access_key: None,
                session_token: Some(access.pass.clone()),
                filesystem: true,
            };
        }
        let get = |key: &str| {
            env.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
        };
        let (bucket, prefix) = self.bucket_and_prefix();
        let region = get("AWS_REGION")
            .or_else(|| get("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = get("AWS_ENDPOINT_URL")
            .or_else(|| get("AWS_ENDPOINT"))
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        smolvm_protocol::S3Volume {
            endpoint,
            region,
            bucket,
            prefix,
            mountpoint: self.target.clone(),
            read_only: self.read_only,
            access_key_id: get("AWS_ACCESS_KEY_ID"),
            secret_access_key: get("AWS_SECRET_ACCESS_KEY"),
            session_token: get("AWS_SESSION_TOKEN"),
            filesystem: false,
        }
    }
}

/// Build the mount requests for every remote volume on a machine.
pub fn to_s3_volumes(
    volumes: &[RemoteVolume],
    env: &[(String, String)],
) -> Vec<smolvm_protocol::S3Volume> {
    volumes.iter().map(|v| v.to_s3_volume(env)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(specs: &[&str]) -> (Vec<String>, Vec<RemoteVolume>) {
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        split_specs(&specs).unwrap()
    }

    #[test]
    fn s3_sugar_parses_with_mode() {
        let (host, remote) = split(&["s3://my-bucket/prefix:/mnt/data:ro"]);
        assert!(host.is_empty());
        assert_eq!(
            remote,
            vec![RemoteVolume {
                source: "s3://my-bucket/prefix".into(),
                target: "/mnt/data".into(),
                read_only: true,
                access: None,
            }]
        );
    }

    /// The mount the guest's agent makes, named from outside: once for each
    /// filesystem the machine can write to, and no bucket.
    #[test]
    fn a_pause_publishes_each_writable_filesystem_once() {
        let at = |name: &str, target: &str, read_only| {
            let access = FilesystemAccess {
                endpoint: "https://api.test".into(),
                pass: "p".into(),
                store: None,
            };
            filesystem(name, target, read_only, access).unwrap()
        };
        let volumes = [
            at("work", "/work", false),
            at("work", "/again", false),
            at("notes", "/notes", true),
            from_parts("s3://bucket", "/data", false).unwrap(),
        ];
        assert_eq!(
            writable_filesystem_mounts(&volumes),
            ["/run/smolvm/virtiofs/smolvm_fs_rw_work"]
        );
    }

    #[test]
    fn rejects_relative_guest_path_and_quotes_and_empty_bucket() {
        assert!(split_specs(&["s3://b:data".to_string()]).is_err());
        assert!(split_specs(&["s3://b:/it's:ro".to_string()]).is_err());
        assert!(split_specs(&["s3://:/d".to_string()]).is_err());
        assert!(split_specs(&["s3://b:/d".to_string(), "s3://c:/d".to_string()]).is_err());
    }

    // Mounting is native S3 now, so an rclone connection string cannot be
    // honoured. It must be named as unsupported rather than parsed as a bucket,
    // which would sign every request against a nonsense name.
    #[test]
    fn an_rclone_remote_is_rejected_by_name() {
        let err = split_specs(&[":s3,provider=Minio,endpoint=\"http://h\":b:/mnt/d".to_string()])
            .expect_err("an rclone remote must not parse as a bucket");
        let msg = err.to_string();
        assert!(msg.contains("rclone"), "{msg}");
        assert!(msg.contains("s3://"), "{msg}");
        // A remote with an empty path is still an rclone remote, not a host dir.
        assert!(split_specs(&[":http,url=\"https://h\"::/mnt/d".to_string()]).is_err());
        // Host directory mounts are untouched by the rejection.
        let (host, remote) = split_specs(&["/data:/mnt/d".to_string()]).unwrap();
        assert_eq!(host, vec!["/data:/mnt/d".to_string()]);
        assert!(remote.is_empty());
    }

    #[test]
    fn an_account_filesystem_needs_a_name_a_folder_and_its_pass() {
        let access = FilesystemAccess {
            endpoint: "https://api.example:8443/v1".into(),
            pass: "secret".into(),
            store: Some("store.example".into()),
        };
        let volume = filesystem("work", "/work", true, access.clone()).unwrap();
        assert!(!format!("{volume:?}").contains("secret"));
        let request = volume.to_s3_volume(&[("AWS_SESSION_TOKEN".into(), "other".into())]);
        assert!(request.filesystem && request.read_only);
        assert_eq!(request.bucket, "work");
        assert_eq!(request.mountpoint, "/work");
        assert_eq!(request.session_token.as_deref(), Some("secret"));
        // A record keeps it, and one written before it existed still loads.
        let json = serde_json::to_string(&volume).unwrap();
        assert_eq!(serde_json::from_str::<RemoteVolume>(&json).unwrap(), volume);
        assert_eq!(
            filesystem_hosts(&[volume.clone(), volume.clone()]),
            ["api.example", "store.example"]
        );
        let old = r#"{"source":"s3://b","target":"/m","read_only":false}"#;
        assert!(serde_json::from_str::<RemoteVolume>(old)
            .unwrap()
            .access
            .is_none());
        for (name, target) in [
            ("../x", "/work"),
            ("Work", "/work"),
            ("work", "/"),
            ("work", "work"),
            ("work", "/a/../b"),
        ] {
            assert!(filesystem(name, target, false, access.clone()).is_err());
        }
        // Without a pass there is nothing to mount: the command line has none.
        assert!(from_parts("smolfs://work", "/work", false).is_err());
    }

    #[test]
    fn from_parts_matches_colon_parser() {
        let structured = from_parts("s3://bucket/pfx", "/mnt/d", true).unwrap();
        let parsed = &split(&["s3://bucket/pfx:/mnt/d:ro"]).1[0];
        assert_eq!(&structured, parsed);
        // Same validation as the colon parser: relative target, non-S3
        // source, empty bucket.
        assert!(from_parts("s3://b", "relative", false).is_err());
        assert!(from_parts(":http,url=\"https://h\"", "/mnt/x", false).is_err());
        assert!(from_parts("s3://", "/mnt/x", false).is_err());
        // Colon in a structured target would mis-split the reassembled spec.
        assert!(from_parts("s3://b", "/mnt/a:ro", false).is_err());
        assert!(!is_remote_source("/host/dir"));
        assert!(is_remote_source("s3://b"));
        assert!(is_remote_source(":http,url=\"https://h\":"));
    }
}

#[cfg(test)]
mod s3_spec_tests {
    use super::*;

    fn vol(source: &str) -> RemoteVolume {
        RemoteVolume {
            source: source.to_string(),
            target: "/mnt/data".to_string(),
            read_only: false,
            access: None,
        }
    }

    #[test]
    fn a_bucket_without_a_prefix_mounts_the_whole_bucket() {
        let v = vol("s3://my-bucket").to_s3_volume(&[]);
        assert_eq!(v.bucket, "my-bucket");
        assert_eq!(v.prefix, "");
        assert_eq!(v.mountpoint, "/mnt/data");
    }

    #[test]
    fn a_prefix_selects_a_sub_tree_of_the_bucket() {
        let v = vol("s3://my-bucket/nested/prefix").to_s3_volume(&[]);
        assert_eq!(v.bucket, "my-bucket");
        assert_eq!(v.prefix, "nested/prefix");
    }

    // A public dataset has no credentials; mounting anonymously is correct
    // rather than an error.
    #[test]
    fn no_credentials_means_anonymous_access() {
        let v = vol("s3://noaa-goes16").to_s3_volume(&[]);
        assert!(v.access_key_id.is_none());
        assert!(v.secret_access_key.is_none());
        assert_eq!(v.endpoint, "https://s3.us-east-1.amazonaws.com");
    }

    // The env names match what every AWS SDK reads, so an existing workload's
    // configuration carries over untouched.
    #[test]
    fn credentials_and_endpoint_come_from_the_machine_env() {
        let env = vec![
            ("AWS_ACCESS_KEY_ID".to_string(), "AKIA".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "secret".to_string()),
            (
                "AWS_ENDPOINT_URL".to_string(),
                "http://minio:9000".to_string(),
            ),
            ("AWS_REGION".to_string(), "eu-west-1".to_string()),
        ];
        let v = vol("s3://b").to_s3_volume(&env);
        assert_eq!(v.access_key_id.as_deref(), Some("AKIA"));
        assert_eq!(v.secret_access_key.as_deref(), Some("secret"));
        assert_eq!(v.endpoint, "http://minio:9000");
        assert_eq!(v.region, "eu-west-1");
    }

    #[test]
    fn the_region_shapes_the_default_aws_endpoint() {
        let env = vec![("AWS_DEFAULT_REGION".to_string(), "ap-south-1".to_string())];
        let v = vol("s3://b").to_s3_volume(&env);
        assert_eq!(v.endpoint, "https://s3.ap-south-1.amazonaws.com");
    }

    #[test]
    fn empty_env_values_are_treated_as_unset() {
        let env = vec![("AWS_ACCESS_KEY_ID".to_string(), String::new())];
        let v = vol("s3://b").to_s3_volume(&env);
        assert!(
            v.access_key_id.is_none(),
            "an empty key must not sign requests"
        );
    }

    #[test]
    fn read_only_carries_through_to_the_mount() {
        let mut r = vol("s3://b");
        r.read_only = true;
        assert!(r.to_s3_volume(&[]).read_only);
    }
}

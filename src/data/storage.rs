use crate::data::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use smolvm_protocol::disk_volume::DiskVolume;
use std::path::{Path, PathBuf};

/// Default size for the rootfs overlay disk (10 GiB sparse).
///
/// This is a sparse file — only actually-written data consumes host disk space.
/// 10 GiB provides headroom for package installation (`apk add`, `pip install`, etc.)
/// without hitting "No space left on device" during typical development workflows.
pub const DEFAULT_OVERLAY_SIZE_GIB: u64 = 10;

/// Default size for the shared storage disk (20 GiB sparse).
pub const DEFAULT_STORAGE_SIZE_GIB: u64 = 20;

/// Largest storage disk kept in a file, and the largest given ext4. The
/// filesystem every such disk starts from counts its 4 KiB blocks in 32 bits
/// and so ends just short of 16,384 GiB: grown further, it stayed at the
/// template's size. A larger disk is a volume, with xfs.
pub const MAX_DISK_FILE_GIB: u64 = 16_000;

/// Overlay disk filename.
pub const OVERLAY_DISK_FILENAME: &str = "overlay.raw";

/// Storage disk filename.
pub const STORAGE_DISK_FILENAME: &str = "storage.raw";

/// Cache disk role filename. The machine's cache disk is always its own qcow2
/// layer, `cache.qcow2`, over a shared base; this `.raw` name only names the
/// role, the way the other disks' names do, for code that resolves a role to
/// whichever of `.raw`/`.qcow2` exists.
pub const CACHE_DISK_FILENAME: &str = "cache.raw";

/// Persisted live-mount tuple: host source, guest target, read-only flag.
pub type StoredHostMount = (String, String, bool);

/// Persisted staged-mount tuple: original position, host source, guest target.
pub type StoredStagedMount = (usize, String, String);

/// Split raw `-v` specs into the rest (returned untouched for the host and
/// remote parsers) and disk volumes: a lone guest path with no host side, as in
/// Docker's anonymous volume `-v /var/lib/docker`, optionally followed by its
/// owner and mode (`-v /data:uid=1000,gid=1000,mode=750`). Disk volume targets
/// come back normalized, and must not repeat.
pub fn split_disk_volume_specs(specs: &[String]) -> Result<(Vec<String>, Vec<DiskVolume>)> {
    let mut rest = Vec::new();
    let mut disk: Vec<DiskVolume> = Vec::new();
    for spec in specs {
        if !is_disk_volume_spec(spec) {
            rest.push(spec.clone());
            continue;
        }
        let volume = DiskVolume::parse(spec)
            .map_err(|reason| Error::mount("validate disk volume", reason))?;
        if disk.iter().any(|d| d.target == volume.target) {
            return Err(Error::mount(
                "validate mounts",
                format!(
                    "duplicate mount target: {} is specified more than once",
                    volume.target
                ),
            ));
        }
        disk.push(volume);
    }
    Ok((rest, disk))
}

/// A guest path alone, or one followed by `key=value` options rather than a
/// second path (`/host:/guest` is a host mount).
fn is_disk_volume_spec(spec: &str) -> bool {
    if !spec.starts_with('/') {
        return false;
    }
    match spec.split_once(':') {
        None => true,
        Some((_, options)) => !options.starts_with('/') && options.contains('='),
    }
}

/// Add each new volume of a `machine update`, replacing the one already at its
/// target so its owner and mode can be changed.
pub fn merge_disk_volumes(current: &[DiskVolume], added: &[DiskVolume]) -> Vec<DiskVolume> {
    let mut merged = current.to_vec();
    for volume in added {
        match merged.iter_mut().find(|v| v.target == volume.target) {
            Some(existing) => *existing = volume.clone(),
            None => merged.push(volume.clone()),
        }
    }
    merged
}

/// Reject a disk volume whose target is also a host or remote mount target.
pub fn ensure_disk_volumes_distinct<'a>(
    disk_volumes: &[DiskVolume],
    other_targets: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    for target in other_targets {
        let target = target.trim_end_matches('/');
        if disk_volumes.iter().any(|d| d.target == target) {
            return Err(Error::mount(
                "validate mounts",
                format!("duplicate mount target: {target} is specified more than once"),
            ));
        }
    }
    Ok(())
}

/// Take the volume a removal spec names out of a machine's host mounts and disk
/// volumes, and return what was removed as `HOST:GUEST`, or the guest path of a
/// disk volume. A guest path alone names whatever is mounted there; with a host
/// path, only that directory's mount is meant. A mode or owner may be repeated
/// from the `-v` spec. A disk volume's data stays on the machine's disk, so
/// adding the path back restores it.
pub fn remove_volume(
    spec: &str,
    mounts: &mut Vec<HostMount>,
    disk_volumes: &mut Vec<DiskVolume>,
) -> Vec<String> {
    let paths = match spec.split_once(':') {
        Some((target, _)) if is_disk_volume_spec(spec) => target,
        _ => HostMount::strip_mode(HostMount::strip_owner(spec).0).0,
    };
    let (source, target) = match HostMount::split_source(paths) {
        Some((source, target)) => (
            Some(Path::new(source).canonicalize().unwrap_or(source.into())),
            Path::new(&target[1..]),
        ),
        None => (None, Path::new(paths)),
    };
    let mut removed = Vec::new();
    mounts.retain(|mount| {
        let named = mount.target == target && source.as_ref().is_none_or(|s| *s == mount.source);
        if named {
            removed.push(format!(
                "{}:{}",
                mount.source.display(),
                mount.target.display()
            ));
        }
        !named
    });
    if source.is_none() {
        disk_volumes.retain(|volume| {
            let named = Path::new(&volume.target) == target;
            if named {
                removed.push(volume.target.clone());
            }
            !named
        });
    }
    removed
}

/// Host directory mount.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostMount {
    /// Path on the host.
    pub source: PathBuf,

    /// Path inside the guest.
    pub target: PathBuf,

    /// Read-only mount (default: true per DESIGN.md).
    pub read_only: bool,

    /// Keep the working copy on the guest storage disk and synchronize it in
    /// batches instead of forwarding every filesystem operation over
    /// virtiofs. Staged mounts are writable and deliberately trade live
    /// host/guest coherence for metadata-heavy workload performance.
    #[serde(default)]
    pub staged: bool,

    /// Keep the guest's view of file ownership and mode in an extended
    /// attribute on the host file instead of the host inode, so a guest's
    /// `chown` and `chmod` succeed on a host that cannot apply them (an
    /// unprivileged Linux host; macOS always does this). A container engine
    /// asks for it, as a container's root expects to own its volumes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recorded_ownership: bool,

    /// The guest owner (`uid`, `gid`) of every file in the mount that records
    /// none of its own (`host:guest:uid=1000,gid=1000`), so a host directory
    /// belongs to the guest user it is mounted for without a `chown`, and keeps
    /// that owner when the host replaces a file. A guest `chown` still records
    /// an owner per file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<(u32, u32)>,
}

impl HostMount {
    /// Protected host paths that must never be mounted into the guest.
    #[cfg(target_os = "macos")]
    const ILLEGAL_SOURCE_MOUNT_PATH: &[(&str, bool)] = &[
        ("/", false),
        ("/private/var", false),
        ("/private/var/run", true),
        ("/private/var/log", true),
        ("/private/etc", true),
        ("/usr", true),
        ("/bin", true),
        ("/sbin", true),
        ("/lib", true),
        ("/System", true),
        ("/Library", true),
    ];

    /// Protected host paths that must never be mounted into the guest.
    #[cfg(target_os = "linux")]
    const ILLEGAL_SOURCE_MOUNT_PATH: &[(&str, bool)] = &[
        ("/", false),
        ("/var", false),
        ("/var/run", true),
        ("/var/log", true),
        ("/etc", true),
        ("/boot", true),
        ("/usr", true),
        ("/bin", true),
        ("/sbin", true),
        ("/lib", true),
        ("/proc", true),
        ("/sys", true),
        ("/dev", true),
        ("/run", true),
    ];

    /// Protected host paths that must never be mounted into the guest (Windows).
    #[cfg(target_os = "windows")]
    const ILLEGAL_SOURCE_MOUNT_PATH: &[(&str, bool)] = &[
        ("C:\\", false),
        ("C:\\Windows", true),
        ("C:\\Program Files", true),
        ("C:\\Program Files (x86)", true),
        ("C:\\ProgramData", true),
    ];

    /// Create a host mount with an explicit read-only flag.
    pub fn new(
        source: impl Into<PathBuf>,
        target: impl Into<PathBuf>,
        read_only: bool,
    ) -> Result<Self> {
        Self::new_with_system_mounts(source, target, read_only, false)
    }

    /// Create a host mount, optionally permitting selected host system trees.
    ///
    /// The opt-in is deliberately narrow: only configuration and log trees may
    /// be exposed, they must be read-only, and they must appear below `/host`
    /// in the guest. Virtual kernel filesystems and executable system trees
    /// remain blocked even for trusted callers.
    pub fn new_with_system_mounts(
        source: impl Into<PathBuf>,
        target: impl Into<PathBuf>,
        read_only: bool,
        allow_system_mounts: bool,
    ) -> Result<Self> {
        let mut mount = Self {
            source: source.into(),
            target: Self::plain_target(target.into())?,
            read_only,
            staged: false,
            recorded_ownership: false,
            owner: None,
        };

        if !mount.source.exists() {
            return Err(Error::MountSourceNotFound {
                path: mount.source.clone(),
            });
        }

        if !mount.source.is_dir() {
            return Err(Error::mount(
                "validate host path",
                format!(
                    "source path on host must be a directory (virtiofs limitation): {}",
                    mount.source.display()
                ),
            ));
        }

        mount.source = mount.source.canonicalize().map_err(|e| {
            Error::mount(
                "canonicalize host path",
                format!("'{}': {}", mount.source.display(), e),
            )
        })?;
        if allow_system_mounts {
            Self::validate_with_system_mounts(&mount, true)?;
        } else {
            Self::validate(&mount)?;
        }
        Ok(mount)
    }

    /// Parse a mount specification (`host_path:guest_path[:ro|:rw][:uid=N[,gid=N]]`).
    ///
    /// If no mode is provided, the mount defaults to writable.
    /// The source path is validated, required to be a directory, and canonicalized.
    fn _parse(spec: &str, allow_system_mounts: bool) -> Result<Self> {
        let invalid = || {
            Error::invalid_mount_path(format!(
                "invalid format '{}' (expected host:guest[:ro|:rw|:staged][:uid=N[,gid=N]])",
                spec
            ))
        };
        let (spec_rest, options) = Self::strip_owner(spec);
        let owner = match options {
            Some(options) => Some(Self::parse_owner(options).ok_or_else(invalid)?),
            None => None,
        };
        let mut mount = Self::parse_mode(spec_rest, allow_system_mounts, invalid)?;
        if owner.is_some() && mount.staged {
            return Err(Error::invalid_mount_path(format!(
                "'{}': a staged mount is a copy on the guest disk; set its owner with chown instead",
                spec
            )));
        }
        mount.owner = owner;
        Ok(mount)
    }

    /// Split a mount specification into its host source and the rest
    /// (`:guest[:mode][:options]`), by the grammar [`Self::parse`] reads. `None`
    /// when it names no host source, as a guest path alone does.
    pub fn split_source(spec: &str) -> Option<(&str, &str)> {
        let (rest, _) = Self::strip_owner(spec);
        let (rest, _) = Self::strip_mode(rest);
        match rest.rsplit_once(':') {
            Some((source, target)) if !source.is_empty() && !target.is_empty() => {
                Some((source, &spec[source.len()..]))
            }
            _ => None,
        }
    }

    /// The owner options come last; a host path cannot contain '=' in a
    /// segment of its own after the guest path.
    fn strip_owner(spec: &str) -> (&str, Option<&str>) {
        match spec.rsplit_once(':') {
            Some((head, options)) if options.contains('=') => (head, Some(options)),
            _ => (spec, None),
        }
    }

    /// The optional mode before the owner: `ro`, `rw` or `staged`.
    fn strip_mode(spec: &str) -> (&str, Option<&str>) {
        match spec.rsplit_once(':') {
            Some((head, mode @ ("ro" | "rw" | "staged"))) => (head, Some(mode)),
            _ => (spec, None),
        }
    }

    /// `uid=N[,gid=N]`: the gid defaults to the uid, as for a user's own group.
    fn parse_owner(options: &str) -> Option<(u32, u32)> {
        let (mut uid, mut gid) = (None, None);
        for option in options.split(',') {
            match option.split_once('=')? {
                ("uid", v) if uid.is_none() => uid = Some(v.parse().ok()?),
                ("gid", v) if gid.is_none() => gid = Some(v.parse().ok()?),
                _ => return None,
            }
        }
        let uid = uid?;
        Some((uid, gid.unwrap_or(uid)))
    }

    fn parse_mode(
        spec: &str,
        allow_system_mounts: bool,
        invalid: impl Fn() -> Error,
    ) -> Result<Self> {
        // Parse from the right so a Windows host path keeps its drive-letter
        // colon (e.g. `C:\data:/data:ro`). The guest path is a Unix path with no
        // colon, and the optional trailing mode is `ro`/`rw`; everything before
        // the guest path is the host source.
        let (rest, mode) = Self::strip_mode(spec);
        let (read_only, staged) = (mode == Some("ro"), mode == Some("staged"));
        match rest.rsplit_once(':') {
            Some((source, target)) if !source.is_empty() && !target.is_empty() => {
                let mut mount =
                    Self::new_with_system_mounts(source, target, read_only, allow_system_mounts)?;
                mount.staged = staged;
                Ok(mount)
            }
            _ => Err(invalid()),
        }
    }

    /// Parse multiple mount specifications.
    pub fn parse(specs: &[String]) -> Result<Vec<Self>> {
        Self::parse_with_system_mounts(specs, false)
    }

    /// Parse mounts for a trusted local caller that explicitly opted into
    /// read-only host system configuration/log mounts.
    pub fn parse_with_system_mounts(
        specs: &[String],
        allow_system_mounts: bool,
    ) -> Result<Vec<Self>> {
        let mounts: Vec<Self> = specs
            .iter()
            .map(|spec| Self::_parse(spec, allow_system_mounts))
            .collect::<Result<_>>()?;
        Self::ensure_unique_targets(&mounts)?;
        Ok(mounts)
    }

    /// Reject duplicate guest targets. Silently letting a later mount shadow an
    /// earlier one at the same guest path (second-wins) hides a likely mistake
    /// and makes the effective mount ambiguous. Enforced on both the CLI (`-v`)
    /// and the HTTP create paths so they behave identically.
    pub fn ensure_unique_targets(mounts: &[Self]) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for m in mounts {
            if !seen.insert(&m.target) {
                return Err(Error::mount(
                    "validate mounts",
                    format!(
                        "duplicate mount target: {} is specified more than once",
                        m.target.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    fn validate(mount: &Self) -> Result<()> {
        Self::validate_with_system_mounts(mount, false)
    }

    /// Refuse a launch whose recorded source now resolves to a protected
    /// path. A source is checked when the mount is accepted, but launched by
    /// name: a guest that can write a parent directory of it could have
    /// replaced that directory with a link since. A source that still
    /// resolves to itself stands as it was accepted.
    pub fn ensure_source_still_allowed(&self) -> Result<()> {
        let Ok(resolved) = self.source.canonicalize() else {
            return Ok(());
        };
        if resolved == self.source {
            return Ok(());
        }
        let moved = Self {
            source: resolved.clone(),
            ..self.clone()
        };
        Self::validate(&moved).map_err(|_| {
            Error::mount(
                "validate host path",
                format!(
                    "mount source {} now resolves to {}, a protected path; recreate the machine to mount the directory it now names",
                    self.source.display(),
                    resolved.display()
                ),
            )
        })
    }

    fn validate_with_system_mounts(mount: &Self, allow_system_mounts: bool) -> Result<()> {
        for (illegal_path, block_subtree) in Self::ILLEGAL_SOURCE_MOUNT_PATH {
            let illegal_path = Path::new(illegal_path);
            if mount.source == illegal_path
                || (*block_subtree && mount.source.starts_with(illegal_path))
            {
                if allow_system_mounts && Self::trusted_system_source(&mount.source) {
                    if !mount.read_only {
                        return Err(Error::mount(
                            "validate host path",
                            format!(
                                "system mount must be read-only; add ':ro' to the volume: {}",
                                mount.source.display()
                            ),
                        ));
                    }
                    if !Self::target_is_below_host(&mount.target) {
                        return Err(Error::mount(
                            "validate guest path",
                            format!(
                                "system mount target must be /host or below it (for example /host/etc): {}",
                                mount.target.display()
                            ),
                        ));
                    }
                    continue;
                }
                return Err(Error::mount(
                    "validate host path",
                    format!(
                        "source path on host is a protected system path and cannot be mounted: {}",
                        mount.source.display()
                    ),
                ));
            }
        }

        // Guest paths are always Linux paths; check Linux-absolute (leading '/')
        // rather than `Path::is_absolute()`, which is host-platform-specific and
        // wrongly rejects "/data" on Windows (where absolute means `C:\...`).
        let target_is_absolute = mount.target.to_str().is_some_and(|t| t.starts_with('/'));
        if !target_is_absolute {
            return Err(Error::mount(
                "validate guest path",
                format!(
                    "target path on guest should be an absolute directory: {}",
                    mount.target.display()
                ),
            ));
        }

        Ok(())
    }

    /// The guest path in one spelling — `/home/me/.config/` and
    /// `/home/me//.config` become `/home/me/.config` — since the guest compares
    /// mount paths with the kernel's, which has exactly one. Guest paths are
    /// Linux paths whatever the host is, so this reads `/`-separated text. A
    /// path that is not absolute is left for validation to refuse.
    fn plain_target(target: PathBuf) -> Result<PathBuf> {
        let Some(text) = target.to_str().filter(|t| t.starts_with('/')) else {
            return Ok(target);
        };
        let mut segments = Vec::new();
        for segment in text.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    return Err(Error::mount(
                        "validate guest path",
                        format!("target path on guest may not contain '..': {text}"),
                    ))
                }
                segment => segments.push(segment),
            }
        }
        Ok(PathBuf::from(format!("/{}", segments.join("/"))))
    }

    fn target_is_below_host(target: &Path) -> bool {
        use std::path::Component;

        let mut components = target.components();
        if components.next() != Some(Component::RootDir)
            || components.next() != Some(Component::Normal("host".as_ref()))
        {
            return false;
        }

        components.all(|component| matches!(component, Component::Normal(_)))
    }

    #[cfg(target_os = "linux")]
    fn trusted_system_source(source: &Path) -> bool {
        source == Path::new("/etc")
            || source.starts_with("/etc")
            || source == Path::new("/var/log")
            || source.starts_with("/var/log")
    }

    #[cfg(target_os = "macos")]
    fn trusted_system_source(source: &Path) -> bool {
        // `/etc` and `/var/log` canonicalize below `/private` on macOS.
        source == Path::new("/private/etc")
            || source.starts_with("/private/etc")
            || source == Path::new("/private/var/log")
            || source.starts_with("/private/var/log")
    }

    #[cfg(target_os = "windows")]
    fn trusted_system_source(_source: &Path) -> bool {
        // The initial capability is intentionally scoped to Unix `/etc` and
        // `/var/log` semantics. Add Windows trees only with equivalent QA.
        false
    }

    /// Generate a virtiofs mount tag for a given index.
    ///
    /// Mount tags follow the format "smolvm0", "smolvm1", etc. and are used
    /// consistently across the host launcher, API handlers, and guest agent.
    pub fn mount_tag(index: usize) -> String {
        format!("smolvm{}", index)
    }

    /// Tag carried in agent/container mount metadata. Live mounts use their
    /// virtiofs device tag directly; staged mounts add a stable identity so a
    /// reordered or replaced mount can never reuse another source's guest-local
    /// working copy.
    pub fn runtime_mount_tag(&self, index: usize) -> String {
        let device_tag = Self::mount_tag(index);
        if !self.staged {
            return device_tag;
        }
        let mut hasher = Sha256::new();
        hasher.update(self.source.as_os_str().as_encoded_bytes());
        hasher.update([0]);
        hasher.update(self.target.as_os_str().as_encoded_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("staged+{}+{}", &digest[..16], device_tag)
    }

    /// Create without validation (for loading from database).
    ///
    /// Use this only when loading persisted mounts that were previously validated.
    pub fn from_storage_tuple(source: String, target: String, read_only: bool) -> Self {
        Self {
            source: PathBuf::from(source),
            target: PathBuf::from(target),
            read_only,
            staged: false,
            recorded_ownership: false,
            owner: None,
        }
    }

    /// Create a staged mount from its persisted representation.
    pub fn from_staged_storage_tuple(source: String, target: String) -> Self {
        Self {
            source: PathBuf::from(source),
            target: PathBuf::from(target),
            read_only: false,
            staged: true,
            recorded_ownership: false,
            owner: None,
        }
    }

    /// Convert this mount to tuple format for persistence.
    pub fn to_storage_tuple(&self) -> (String, String, bool) {
        (
            self.source.to_string_lossy().to_string(),
            self.target.to_string_lossy().to_string(),
            self.read_only,
        )
    }

    /// Convert this staged mount to its compact persistence representation.
    pub fn to_staged_storage_tuple(&self) -> (String, String) {
        (
            self.source.to_string_lossy().to_string(),
            self.target.to_string_lossy().to_string(),
        )
    }

    /// The owners of the live mounts among `mounts`, by their index among the
    /// live mounts (`split_storage_tuples`), as a record keeps them.
    pub fn stored_owners(mounts: &[Self]) -> Vec<(usize, u32, u32)> {
        mounts
            .iter()
            .filter(|m| !m.staged)
            .enumerate()
            .filter_map(|(i, m)| m.owner.map(|(uid, gid)| (i, uid, gid)))
            .collect()
    }

    /// Split validated mounts into their backward-compatible live-mount tuples
    /// and staged-mount tuples for [`crate::config::VmRecord`].
    pub fn split_storage_tuples(mounts: &[Self]) -> (Vec<StoredHostMount>, Vec<StoredStagedMount>) {
        let mut live = Vec::new();
        let mut staged = Vec::new();
        for (index, mount) in mounts.iter().enumerate() {
            if mount.staged {
                let (source, target) = mount.to_staged_storage_tuple();
                staged.push((index, source, target));
            } else {
                live.push(mount.to_storage_tuple());
            }
        }
        (live, staged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_removal_names_a_volume_by_either_path_and_reports_only_what_it_removed() {
        let mount = |source: &str, target: &str| HostMount {
            source: source.into(),
            target: target.into(),
            read_only: false,
            staged: false,
            recorded_ownership: false,
            owner: None,
        };
        for (spec, removed) in [
            ("/work", &["/gone/a:/work"][..]),
            ("/work/:ro", &["/gone/a:/work"]),
            ("/gone/a:/work", &["/gone/a:/work"]),
            ("/gone/a:/work:rw:uid=1000", &["/gone/a:/work"]),
            // a host mount may be where a disk volume may not
            ("/storage/x", &["/gone/b:/storage/x"]),
            ("/cache", &["/cache"]),
            ("/cache:uid=1000,mode=750", &["/cache"]),
            ("/gone/b:/work", &[]),
            ("/gone/a:/cache", &[]),
            ("/gone/a", &[]),
            ("/wor", &[]),
        ] {
            let mut mounts = vec![mount("/gone/a", "/work"), mount("/gone/b", "/storage/x")];
            let mut disk = vec![DiskVolume::new("/cache".into())];
            assert_eq!(
                remove_volume(spec, &mut mounts, &mut disk),
                removed,
                "{spec}"
            );
            assert_eq!(mounts.len() + disk.len(), 3 - removed.len(), "{spec}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_source_redirected_to_a_protected_path_is_refused_at_launch() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("project");
        std::fs::create_dir_all(parent.join("data")).unwrap();
        let mount = HostMount::new(parent.join("data"), "/data", false).unwrap();
        mount.ensure_source_still_allowed().unwrap();

        // the parent becomes a link: `data` now resolves under the protected tree
        std::fs::remove_dir_all(&parent).unwrap();
        #[cfg(target_os = "linux")]
        let protected = Path::new("/etc");
        #[cfg(target_os = "macos")]
        let protected = Path::new("/private/etc");
        std::os::unix::fs::symlink(protected.parent().unwrap(), &parent).unwrap();
        let redirected = HostMount {
            source: parent.join(protected.file_name().unwrap()),
            ..mount.clone()
        };
        assert!(redirected.ensure_source_still_allowed().is_err());

        // an unprotected redirect, or a source that is gone, is left alone
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        HostMount {
            source: link,
            ..mount.clone()
        }
        .ensure_source_still_allowed()
        .unwrap();
        HostMount {
            source: root.path().join("gone"),
            ..mount
        }
        .ensure_source_still_allowed()
        .unwrap();
    }
    use std::path::PathBuf;

    #[test]
    fn a_lone_guest_path_is_a_disk_volume() {
        let specs: Vec<String> = ["/var/lib/docker/", "/tmp:/data", "s3://b:/s", "rel"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (rest, disk) = split_disk_volume_specs(&specs).unwrap();
        assert_eq!(disk, vec![DiskVolume::new("/var/lib/docker".to_string())]);
        assert_eq!(rest, specs[1..].to_vec());

        let dup = [
            "/var/lib/docker".to_string(),
            "/var/lib/docker/".to_string(),
        ];
        assert!(split_disk_volume_specs(&dup).is_err());
        assert!(split_disk_volume_specs(&["/proc/x".to_string()]).is_err());
        assert!(ensure_disk_volumes_distinct(&disk, ["/var/lib/docker/"]).is_err());
        assert!(ensure_disk_volumes_distinct(&disk, ["/data"]).is_ok());
    }

    #[test]
    fn a_disk_volume_can_carry_its_owner_and_mode() {
        let specs: Vec<String> = [
            "/data:uid=1000,gid=1000,mode=750",
            "/host:/guest",
            "/host:/guest:ro",
            "/host:ro",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (rest, disk) = split_disk_volume_specs(&specs).unwrap();
        assert_eq!(rest, specs[1..].to_vec());
        assert_eq!(disk.len(), 1);
        assert_eq!(disk[0].target, "/data");
        assert_eq!(
            (disk[0].uid, disk[0].gid, disk[0].mode),
            (Some(1000), Some(1000), Some(0o750))
        );

        let err = split_disk_volume_specs(&["/data:user=1000".to_string()]).unwrap_err();
        assert!(err.to_string().contains("user=1000"), "{err}");
        let dup = ["/data".to_string(), "/data:uid=1".to_string()];
        assert!(split_disk_volume_specs(&dup).is_err());
    }

    /// `HOST:GUEST:uid=N` stays a host mount, with the owner the host parser
    /// reads; only a guest path alone takes `uid=`, `gid=` and `mode=`.
    #[test]
    fn owner_options_after_a_host_and_guest_path_stay_a_host_mount() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().display().to_string();
        let (rest, disk) =
            split_disk_volume_specs(&[format!("{host}:/data:ro:uid=1000,gid=1001")]).unwrap();
        assert!(disk.is_empty());
        let mount = HostMount::parse(&rest).unwrap().remove(0);
        assert_eq!((mount.owner, mount.read_only), (Some((1000, 1001)), true));

        // A mode is a disk volume's option; the host parser refuses it.
        let (rest, disk) = split_disk_volume_specs(&[format!("{host}:/data:mode=750")]).unwrap();
        assert!(disk.is_empty());
        assert!(HostMount::parse(&rest).is_err());
    }

    #[test]
    fn update_replaces_a_disk_volume_at_the_same_target() {
        let volume = |spec: &str| DiskVolume::parse(spec).unwrap();
        let merged = merge_disk_volumes(
            &[volume("/data:uid=1")],
            &[volume("/data:uid=2,mode=700"), volume("/cache")],
        );
        assert_eq!(
            merged,
            vec![volume("/data:uid=2,mode=700"), volume("/cache")]
        );

        // Adding the bare path back clears the owner it was given.
        let cleared = merge_disk_volumes(&merged, &[volume("/data")]);
        assert_eq!(cleared[0], volume("/data"));
    }

    #[test]
    fn parse_rejects_duplicate_target() {
        // Sources must exist (HostMount::_parse validates source presence),
        // so use real temp directories.
        let base = std::env::temp_dir();
        let a = base.join("smolvm_dup_a");
        let b = base.join("smolvm_dup_b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let (a, b) = (a.to_string_lossy(), b.to_string_lossy());

        let err = HostMount::parse(&[format!("{a}:/app"), format!("{b}:/app")]).unwrap_err();
        assert!(
            err.to_string().contains("duplicate mount target"),
            "expected duplicate-target error, got: {err}"
        );
        // Distinct targets are fine.
        assert!(HostMount::parse(&[format!("{a}:/app"), format!("{b}:/data")]).is_ok());
    }

    #[test]
    fn parse_staged_mount_is_writable_and_persists_separately() {
        let source = std::env::temp_dir().join("smolvm_staged_parse");
        std::fs::create_dir_all(&source).unwrap();
        let mounts =
            HostMount::parse(&[format!("{}:/workspace:staged", source.display())]).unwrap();
        assert_eq!(mounts.len(), 1);
        assert!(mounts[0].staged);
        assert!(!mounts[0].read_only);

        let (live, staged) = HostMount::split_storage_tuples(&mounts);
        assert!(live.is_empty());
        assert_eq!(
            staged,
            vec![(
                0,
                source.canonicalize().unwrap().display().to_string(),
                "/workspace".into()
            )]
        );
    }

    #[test]
    fn a_guest_path_is_kept_in_one_spelling() {
        let dir = std::env::temp_dir().join("smolvm_plain_target");
        std::fs::create_dir_all(&dir).unwrap();
        let target = |guest: &str| HostMount::new(&dir, guest, false).map(|m| m.target);
        for (guest, plain) in [
            ("/home/me/.config/", "/home/me/.config"),
            ("/home/me//.config", "/home/me/.config"),
            ("/home/me/./my files/", "/home/me/my files"),
            ("/data", "/data"),
        ] {
            assert_eq!(target(guest).unwrap(), PathBuf::from(plain), "{guest}");
        }
        assert!(target("/home/me/../etc")
            .unwrap_err()
            .to_string()
            .contains("may not contain '..'"));
        let d = dir.display();
        assert!(
            HostMount::parse(&[format!("{d}:/data/"), format!("{d}:/data")])
                .unwrap_err()
                .to_string()
                .contains("duplicate mount target")
        );
    }

    #[test]
    fn ensure_unique_targets_guards_the_http_path() {
        // The HTTP create handler builds HostMounts via TryFrom (which does not
        // dedup) and relies on this helper for the same duplicate-target guard
        // the CLI gets through parse(). Exercise it directly on that collection.
        let base = std::env::temp_dir();
        let a = base.join("smolvm_dup_http_a");
        let b = base.join("smolvm_dup_http_b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let dup = vec![
            HostMount::new(&a, "/data", true).unwrap(),
            HostMount::new(&b, "/data", true).unwrap(),
        ];
        assert!(HostMount::ensure_unique_targets(&dup)
            .unwrap_err()
            .to_string()
            .contains("duplicate mount target"));
        let ok = vec![
            HostMount::new(&a, "/data", true).unwrap(),
            HostMount::new(&b, "/logs", true).unwrap(),
        ];
        assert!(HostMount::ensure_unique_targets(&ok).is_ok());
    }

    #[test]
    fn split_source_finds_the_host_path_the_parser_reads() {
        for (spec, source) in [
            ("/srv:/data", Some("/srv")),
            ("C:\\data:/data:ro", Some("C:\\data")),
            ("/srv:/data:staged", Some("/srv")),
            ("/srv:/data:uid=1000", Some("/srv")),
            ("/srv:/data:rw:uid=1,gid=2", Some("/srv")),
            ("/var/lib/docker", None),
            (":/data", None),
        ] {
            assert_eq!(
                HostMount::split_source(spec).map(|(source, rest)| {
                    assert_eq!(format!("{source}{rest}"), spec);
                    source
                }),
                source,
                "{spec}"
            );
        }
    }

    fn parse_one(spec: &str) -> HostMount {
        HostMount::parse(&[spec.to_string()]).unwrap().remove(0)
    }

    #[test]
    fn a_mount_names_the_owner_its_unrecorded_files_are_served_as() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().display().to_string();
        let mount = parse_one(&format!("{host}:/home/ubuntu/.pi:uid=1000"));
        assert_eq!(
            mount.owner,
            Some((1000, 1000)),
            "the gid defaults to the uid"
        );
        assert!(!mount.read_only);
        let mount = parse_one(&format!("{host}:/data:ro:uid=1000,gid=1001"));
        assert_eq!((mount.owner, mount.read_only), (Some((1000, 1001)), true));
        assert_eq!(mount.target, PathBuf::from("/data"));
        assert_eq!(parse_one(&format!("{host}:/data")).owner, None);
        for bad in ["gid=1000", "uid=me", "uid=1,uid=2", "uid=1,size=2"] {
            assert!(
                HostMount::parse(&[format!("{host}:/data:{bad}")]).is_err(),
                "{bad} is refused"
            );
        }
        assert!(
            HostMount::parse(&[format!("{host}:/data:staged:uid=1000")]).is_err(),
            "a staged copy takes chown, not an owner"
        );
    }

    #[test]
    fn a_records_mount_owners_follow_the_live_mounts_through_their_index() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mounts = HostMount::parse(&[
            format!("{}:/staged:staged", a.path().display()),
            format!("{}:/plain", a.path().display()),
            format!("{}:/owned:uid=1000", b.path().display()),
        ])
        .unwrap();
        let owners = HostMount::stored_owners(&mounts);
        assert_eq!(
            owners,
            vec![(1, 1000, 1000)],
            "indexed among the live mounts"
        );
        let (live, staged) = HostMount::split_storage_tuples(&mounts);
        let mut record = crate::config::VmRecord::new("m".into(), 1, 512, live, vec![], false);
        record.staged_mounts = staged;
        record.mount_owners = owners;
        let back = record.host_mounts();
        let owned = back
            .iter()
            .find(|m| m.target == Path::new("/owned"))
            .unwrap();
        assert_eq!(owned.owner, Some((1000, 1000)));
        assert!(back
            .iter()
            .filter(|m| m.target != Path::new("/owned"))
            .all(|m| m.owner.is_none()));
        // Linux serves an owner only where owners are virtualized.
        assert_eq!(owned.recorded_ownership, cfg!(target_os = "linux"));
        let json = serde_json::to_string(&record).unwrap();
        let read: crate::config::VmRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(read.mount_owners, vec![(1, 1000, 1000)]);
    }

    #[test]
    fn test_new_mount_rejects_illegal_source_mount_path() {
        for path in ["/", "/etc", "/var", "/var/run", "/var/log"] {
            let result = HostMount::new(path, "/guest/path", true);
            assert!(result.is_err(), "{} should be rejected", path);
            let err_msg = result.unwrap_err().to_string();
            assert!(
                err_msg.contains("protected system path"),
                "Error should explain why {} is blocked, got: {}",
                path,
                err_msg
            );
            assert!(
                err_msg.contains("cannot be mounted"),
                "Error should explain that {} cannot be mounted, got: {}",
                path,
                err_msg
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trusted_system_mounts_require_all_three_guards() {
        let etc = vec!["/etc:/host/etc:ro".to_string()];

        let default_err = HostMount::parse(&etc).unwrap_err().to_string();
        assert!(default_err.contains("protected system path"));

        let mounts = HostMount::parse_with_system_mounts(&etc, true).unwrap();
        assert_eq!(mounts.len(), 1);
        assert!(mounts[0].read_only);
        assert_eq!(mounts[0].target, PathBuf::from("/host/etc"));

        let writable =
            HostMount::parse_with_system_mounts(&["/etc:/host/etc:rw".to_string()], true)
                .unwrap_err()
                .to_string();
        assert!(writable.contains("must be read-only"));

        let wrong_target = HostMount::parse_with_system_mounts(&["/etc:/etc:ro".to_string()], true)
            .unwrap_err()
            .to_string();
        assert!(wrong_target.contains("must be /host or below"));

        let traversal_target =
            HostMount::parse_with_system_mounts(&["/etc:/host/../etc:ro".to_string()], true)
                .unwrap_err()
                .to_string();
        assert!(
            traversal_target.contains("may not contain '..'"),
            "{traversal_target}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_system_mounts_accept_canonical_macos_etc() {
        let mounts =
            HostMount::parse_with_system_mounts(&["/etc:/host/etc:ro".to_string()], true).unwrap();
        assert_eq!(mounts[0].source, PathBuf::from("/private/etc"));
        assert_eq!(mounts[0].target, PathBuf::from("/host/etc"));
        assert!(mounts[0].read_only);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trusted_system_mounts_allow_logs_but_not_kernel_or_executable_trees() {
        assert!(HostMount::parse_with_system_mounts(
            &["/var/log:/host/var/log:ro".to_string()],
            true,
        )
        .is_ok());

        for source in ["/proc", "/sys", "/dev", "/usr"] {
            let spec = format!("{source}:/host{source}:ro");
            let err = HostMount::parse_with_system_mounts(&[spec], true)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("protected system path"),
                "{source} should remain protected, got: {err}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_validate_rejects_boot_subtree() {
        // `/boot` holds the kernel and bootloader config; mounting it read-write
        // into a guest that scribbles on it can leave the host unbootable, so it
        // belongs alongside the other protected system paths. Exercise `validate`
        // directly so the assertion holds where `/boot` is absent (e.g. CI
        // containers), which `HostMount::new` would otherwise reject earlier as
        // not-found.
        for path in ["/boot", "/boot/grub"] {
            let mount = HostMount {
                source: PathBuf::from(path),
                target: PathBuf::from("/guest/path"),
                read_only: true,
                staged: false,
                recorded_ownership: false,
                owner: None,
            };
            let err = HostMount::validate(&mount).unwrap_err().to_string();
            assert!(
                err.contains("protected system path"),
                "{path} should be blocked as a protected path, got: {err}"
            );
        }
    }

    #[test]
    fn test_new_mount_allows_safe_source_under_var() {
        let temp_dir = std::env::temp_dir().join("smolvm-safe-var-path");
        std::fs::create_dir_all(&temp_dir).unwrap();

        let result = HostMount::new(&temp_dir, "/guest/path", true);

        let _ = std::fs::remove_dir_all(&temp_dir);

        assert!(
            result.is_ok(),
            "safe paths under the OS temp directory should remain mountable"
        );
    }

    #[test]
    fn test_parse_mount_spec_basic() {
        let mount = parse_one("/tmp:/guest/path");
        assert_eq!(mount.source, PathBuf::from("/tmp").canonicalize().unwrap());
        assert_eq!(mount.target, PathBuf::from("/guest/path"));
        assert!(!mount.read_only);
    }

    #[test]
    fn staged_runtime_tag_is_stable_across_device_reordering_and_unique_by_source() {
        let first = HostMount::from_staged_storage_tuple("/tmp/a".into(), "/workspace".into());
        let second = HostMount::from_staged_storage_tuple("/tmp/b".into(), "/workspace".into());
        let first_at_zero = first.runtime_mount_tag(0);
        let first_at_three = first.runtime_mount_tag(3);
        assert!(first_at_zero.starts_with("staged+"));
        assert_eq!(
            first_at_zero.split('+').nth(1),
            first_at_three.split('+').nth(1)
        );
        assert_ne!(
            first_at_zero.split('+').nth(1),
            second.runtime_mount_tag(0).split('+').nth(1)
        );
        assert!(first_at_zero.ends_with("+smolvm0"));
        assert!(first_at_three.ends_with("+smolvm3"));
    }

    #[test]
    fn test_parse_mount_spec_read_only() {
        let mount = parse_one("/tmp:/guest/path:ro");
        assert!(mount.read_only);
    }

    #[test]
    fn test_parse_mount_spec_explicit_rw() {
        let mount = parse_one("/tmp:/guest/path:rw");
        assert!(!mount.read_only);
    }

    #[test]
    fn test_parse_mount_spec_invalid() {
        assert!(HostMount::parse(&["/only/one/path".to_string()]).is_err());
        assert!(HostMount::parse(&["".to_string()]).is_err());
        assert!(HostMount::parse(&["/a:/b:/c:/d".to_string()]).is_err());
    }

    #[test]
    fn test_parse_mount_spec_paths_with_spaces() {
        let temp_dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("smolvm mount with spaces");
        std::fs::create_dir_all(&temp_dir).unwrap();

        let spec = format!("{}:/guest/path", temp_dir.display());
        let mount = parse_one(&spec);

        assert_eq!(mount.source, temp_dir.canonicalize().unwrap());
        assert_eq!(mount.target, PathBuf::from("/guest/path"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_mount_spec_invalid_mode() {
        let result = HostMount::parse(&["/host:/guest:invalid".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_mount_spec_too_many_colons() {
        let result = HostMount::parse(&["/a:/b:ro:extra".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn test_new_mount_nonexistent_source() {
        let result = HostMount::new("/nonexistent/path/12345abcde", "/guest/path", true);
        assert!(matches!(result, Err(Error::MountSourceNotFound { .. })));
    }

    #[test]
    fn test_new_mount_disallows_relative_target() {
        let result = HostMount::new("/tmp", "relative/path", true);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("absolute"),
            "Error should explain that guest target paths must be absolute"
        );
    }

    #[test]
    fn test_new_mount_existing_source() {
        let result = HostMount::new("/tmp", "/guest/tmp", true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_new_mount_rejects_single_file() {
        let temp_file = std::env::temp_dir().join("smolvm_test_file.txt");
        std::fs::write(&temp_file, "test").unwrap();

        let result = HostMount::new(temp_file.to_str().unwrap(), "/guest/file.txt", true);

        let _ = std::fs::remove_file(&temp_file);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("directory"),
            "Error should suggest directory mount"
        );
        assert!(
            err_msg.contains("virtiofs limitation"),
            "Error should explain the virtiofs directory requirement"
        );
    }
}

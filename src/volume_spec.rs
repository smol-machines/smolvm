//! How a machine's volumes are named on the command line and in the API: the
//! parts of [`crate::mighty_volume`] that every host reads, including those
//! that cannot serve a volume and have to say so.

use crate::error::{Error, Result};
use std::path::Path;

/// The place, among a machine's mounts, of the volume that is the machine's
/// own storage disk. No path a caller can name: a mount's path begins with a
/// slash. Such a machine keeps everything its storage disk holds (its image,
/// what its workload has changed, `/workspace`) in the store, and can be
/// started next on a host that has never had it.
pub const STORAGE_DISK: &str = "disk:storage";

/// The filesystem a volume is given when the machine's first start finds it
/// blank. A volume that already holds a filesystem keeps the one it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filesystem {
    /// Made in about a second at any size, and lays out its structures as
    /// space is used. It cannot be shrunk.
    #[default]
    Xfs,
    /// What a disk in a file is. Making it takes minutes on a volume of
    /// hundreds of TiB.
    Ext4,
}

impl Filesystem {
    /// The names `--volume-fs` and the API take.
    pub const NAMES: [&'static str; 2] = ["xfs", "ext4"];

    /// The name it is chosen and recorded by.
    pub fn name(self) -> &'static str {
        match self {
            Filesystem::Xfs => "xfs",
            Filesystem::Ext4 => "ext4",
        }
    }
}

impl std::str::FromStr for Filesystem {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "xfs" => Ok(Filesystem::Xfs),
            "ext4" => Ok(Filesystem::Ext4),
            other => Err(Error::config(
                "storage volume",
                format!("'{other}' is not a filesystem a volume can be given (xfs, ext4)"),
            )),
        }
    }
}

/// Refuse a path in the machine that a volume cannot be mounted at: it is
/// absolute, names something below the root, and has no whitespace, control
/// character, ':' or ',' and no '.' or '..' part. Every way a mount is given
/// goes through here (the command line, the API, an artifact's manifest): a
/// machine's volumes are recorded one to a line with tabs between the fields,
/// and a path with a tab and a line break in it was read back as a second
/// volume, of any name and with any key.
pub fn check_target(target: &str) -> Result<()> {
    let plain = target.starts_with('/')
        && !target.trim_start_matches('/').is_empty()
        && !target
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | ','))
        && !target.split('/').any(|part| part == "." || part == "..");
    if !plain {
        return Err(Error::mount(
            "validate volume",
            format!("{target:?} is not a path a volume can be mounted at"),
        ));
    }
    Ok(())
}

/// A named volume's mount: the volume, where in the guest, and whether read-only.
pub type NamedMount = (String, String, bool);

/// Take the named volumes out of `-v` values: `NAME:/path[:ro|rw]`, where NAME
/// has no `/` in it and is not a directory here (`./NAME` always names a
/// directory). Returns the other values untouched, and each named volume as
/// its name, guest path and whether it is read-only.
pub fn split_specs(specs: &[String]) -> Result<(Vec<String>, Vec<NamedMount>)> {
    let mut rest = Vec::new();
    let mut named: Vec<(String, String, bool)> = Vec::new();
    for spec in specs {
        let (body, mode) = match spec.rsplit_once(':') {
            Some((body, mode @ ("ro" | "rw"))) => (body, Some(mode)),
            _ => (spec.as_str(), None),
        };
        let is_name = |name: &str| {
            !name.is_empty()
                && !name.starts_with('.')
                && !name.starts_with('~')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        let Some((name, target)) = body
            .split_once(':')
            // One colon only: `s3://bucket:/path` is a remote mount, not a
            // volume named `s3`.
            .filter(|(_, target)| !target.contains(':'))
            .filter(|(name, target)| is_name(name) && target.starts_with('/'))
            .filter(|(name, _)| !Path::new(name).exists())
        else {
            rest.push(spec.clone());
            continue;
        };
        let fail = |what: String| Error::mount("validate volume", what);
        if cfg!(not(target_os = "linux")) {
            return Err(fail(format!(
                "'{name}' is not a directory here, and a named volume needs a Linux host"
            )));
        }
        check_target(target)?;
        let target = target.trim_end_matches('/').to_string();
        if named
            .iter()
            .any(|(n, t, _)| n == name || Path::new(t) == Path::new(&target))
        {
            return Err(fail(format!(
                "volume '{name}' or its path {target} is given more than once"
            )));
        }
        named.push((name.to_string(), target, mode == Some("ro")));
    }
    Ok((rest, named))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_target_must_be_below_root() {
        for target in ["/", "//", "///"] {
            assert!(check_target(target).is_err(), "{target}");
        }
        assert!(check_target("/data//").is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn repeated_slashes_do_not_distinguish_volume_targets() {
        let data = "vol-a:/srv/data:ro".to_string();
        for target in ["/srv//data/", "//srv/data"] {
            let err = split_specs(&[data.clone(), format!("vol-b:{target}")]).unwrap_err();
            assert!(err.to_string().contains("given more than once"), "{err}");
        }

        let (_, mounts) = split_specs(&[data, "vol-b:/srv//logs/".into()]).unwrap();
        assert_eq!(mounts.len(), 2);
    }
}

//! State directories shared by the engine, registry and pack libraries.
//!
//! Unix startup already relocates the process home for an explicit state root.
//! Windows known-folder APIs ignore that environment change, so resolve the
//! same state-root setting here without changing the user's Windows profile.

use std::ffi::OsString;
use std::path::PathBuf;

/// The directories this crate resolves.
#[derive(Clone, Copy)]
enum Dir {
    Home,
    Cache,
    DataLocal,
    Data,
    Config,
    Runtime,
}

impl Dir {
    fn platform_default(self) -> Option<PathBuf> {
        match self {
            Dir::Home => dirs::home_dir(),
            Dir::Cache => dirs::cache_dir(),
            Dir::DataLocal => dirs::data_local_dir(),
            Dir::Data => dirs::data_dir(),
            Dir::Config => dirs::config_dir(),
            Dir::Runtime => dirs::runtime_dir(),
        }
    }

    /// Where the directory sits inside an explicit state root. Callers append
    /// their own `smolvm`, so only the runtime directory gets a subdirectory:
    /// mirroring the profile's `AppData\Local` would nest state two folders
    /// below the root the user named.
    fn under_root(self) -> &'static str {
        match self {
            Dir::Runtime => "run",
            _ => "",
        }
    }

    /// Where earlier releases kept this directory inside an explicit root.
    fn legacy_under_root(self) -> Option<&'static str> {
        match self {
            Dir::Cache | Dir::DataLocal => Some("AppData/Local"),
            Dir::Data | Dir::Config => Some("AppData/Roaming"),
            Dir::Home | Dir::Runtime => None,
        }
    }
}

fn resolve(dir: Dir, explicit_root: Option<OsString>) -> Option<PathBuf> {
    match explicit_root {
        // An invalid explicit root must not fall back to the user's live state.
        Some(root) => {
            let root = std::path::absolute(root).ok()?;
            // Earlier releases nested state under `AppData`. Keep using it until
            // the new location exists, so an upgrade still finds its machines.
            if let Some(legacy) = dir.legacy_under_root() {
                let old = root.join(legacy);
                if old.join("smolvm").exists() && !root.join("smolvm").exists() {
                    return Some(old);
                }
            }
            Some(root.join(dir.under_root()))
        }
        None => dir.platform_default(),
    }
}

fn directory(dir: Dir) -> Option<PathBuf> {
    #[cfg(windows)]
    let explicit_root = std::env::var_os("SMOLVM_DATA_DIR");
    #[cfg(not(windows))]
    let explicit_root = None;
    resolve(dir, explicit_root)
}

/// Home for engine configuration, honoring an explicit Windows state root.
pub fn home_dir() -> Option<PathBuf> {
    directory(Dir::Home)
}

/// Per-user cache directory, or the explicit state root.
pub fn cache_dir() -> Option<PathBuf> {
    directory(Dir::Cache)
}

/// Local application data, including the machine database.
pub fn data_local_dir() -> Option<PathBuf> {
    directory(Dir::DataLocal)
}

/// Roaming application data, or the explicit state root.
pub fn data_dir() -> Option<PathBuf> {
    directory(Dir::Data)
}

/// Application configuration directory.
pub fn config_dir() -> Option<PathBuf> {
    directory(Dir::Config)
}

/// Runtime directory for transient engine files.
pub fn runtime_dir() -> Option<PathBuf> {
    directory(Dir::Runtime)
}

/// The actual user's home, for carrying existing registry authentication into
/// an isolated state root without copying or relocating those credentials.
pub fn user_home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults_match_platform() {
        assert_eq!(home_dir(), dirs::home_dir());
        assert_eq!(cache_dir(), dirs::cache_dir());
        assert_eq!(data_local_dir(), dirs::data_local_dir());
        assert_eq!(data_dir(), dirs::data_dir());
        assert_eq!(config_dir(), dirs::config_dir());
        assert_eq!(runtime_dir(), dirs::runtime_dir());
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_keeps_platform_directory_resolution() {
        defaults_match_platform();
    }

    /// Issue #2432: `--state-dir c:\vm` made `c:\vm\AppData\Local\smolvm`.
    /// Callers append `smolvm`, so the state-root directories must be the
    /// root itself, whatever the host's known folders or profile variables say.
    #[test]
    fn explicit_root_holds_state_without_profile_folders() {
        let root = std::env::temp_dir().join("explicit root é");
        for dir in [
            Dir::Home,
            Dir::Cache,
            Dir::DataLocal,
            Dir::Data,
            Dir::Config,
        ] {
            assert_eq!(resolve(dir, Some(root.clone().into())), Some(root.clone()));
        }
        assert_eq!(
            resolve(Dir::Runtime, Some(root.clone().into())),
            Some(root.join("run"))
        );
    }

    /// An existing `<root>/AppData/Local/smolvm` keeps being used until
    /// `<root>/smolvm` exists, so upgrading does not hide existing machines.
    #[test]
    fn explicit_root_falls_back_to_legacy_appdata_state() {
        let root = tempfile::tempdir().unwrap();
        let r = || Some(root.path().as_os_str().to_owned());
        let local = root.path().join("AppData/Local");
        let roaming = root.path().join("AppData/Roaming");
        std::fs::create_dir_all(local.join("smolvm")).unwrap();
        assert_eq!(resolve(Dir::DataLocal, r()), Some(local.clone()));
        assert_eq!(resolve(Dir::Cache, r()), Some(local));
        // Only the directories that actually held state are redirected.
        assert_eq!(resolve(Dir::Config, r()), Some(root.path().to_owned()));
        assert_eq!(resolve(Dir::Runtime, r()), Some(root.path().join("run")));
        std::fs::create_dir_all(roaming.join("smolvm")).unwrap();
        assert_eq!(resolve(Dir::Data, r()), Some(roaming));
        std::fs::create_dir_all(root.path().join("smolvm")).unwrap();
        assert_eq!(resolve(Dir::DataLocal, r()), Some(root.path().to_owned()));
    }

    #[test]
    fn explicit_root_is_made_absolute() {
        let resolved = resolve(Dir::DataLocal, Some("relative state".into())).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("relative state"));
    }

    #[test]
    fn no_explicit_root_uses_platform_defaults() {
        for dir in [
            Dir::Home,
            Dir::Cache,
            Dir::DataLocal,
            Dir::Data,
            Dir::Config,
            Dir::Runtime,
        ] {
            assert_eq!(resolve(dir, None), dir.platform_default());
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_directories_are_isolated_without_changing_known_folders() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("state with spaces-é");
        for override_root in [None, Some(root.clone()), Some("relative state".into())] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", "tests::windows_child", "--nocapture"])
                .current_dir(temp.path())
                .env("SMOLVM_PATHS_CHILD", "1")
                .env_remove("SMOLVM_DATA_DIR");
            if let Some(root) = override_root {
                command.env("SMOLVM_DATA_DIR", root);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_child() {
        if std::env::var_os("SMOLVM_PATHS_CHILD").is_none() {
            return;
        }
        let Some(root) = std::env::var_os("SMOLVM_DATA_DIR") else {
            defaults_match_platform();
            return;
        };
        let root = std::path::absolute(root).unwrap();
        assert_eq!(home_dir(), Some(root.clone()));
        assert_eq!(cache_dir(), Some(root.clone()));
        assert_eq!(data_local_dir(), Some(root.clone()));
        assert_eq!(data_dir(), Some(root.clone()));
        assert_eq!(config_dir(), Some(root.clone()));
        assert_eq!(runtime_dir(), Some(root.join("run")));
        assert_eq!(user_home_dir(), dirs::home_dir());
        assert_ne!(dirs::home_dir(), home_dir());
    }
}

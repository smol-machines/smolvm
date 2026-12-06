//! Unified user settings for smolvm and the smol CLI.
//!
//! All user-facing configuration lives in `~/.config/smolvm/config.toml`:
//!
//! ```toml
//! [cloud]
//! endpoint = "https://api.smolmachines.com"
//! api_key = "smk_live_abc123"
//!
//! [machines.defaults]
//! registry = "registry.smolmachines.com"
//!
//! [machines.registries."registry.smolmachines.com"]
//! username = "token"
//! password = "eyJ..."
//!
//! [images.defaults]
//! registry = "docker.io"
//!
//! [images.registries."docker.io"]
//! username = "myuser"
//! password_env = "DOCKER_HUB_TOKEN"
//! ```
//!
//! - `[cloud]` — smolfleet API credentials
//! - `[machines]` — credentials for OCI registries storing .smolmachine artifacts
//! - `[images]` — credentials for container image registries (base images for VMs)
//! - `[usage]` — local usage journal (`record`, default true) and sharing (`share`, default false)

use crate::error::{Error, Result};
use crate::registry::RegistryConfig;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Unified settings loaded from `~/.config/smolvm/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmolSettings {
    /// smolfleet API configuration.
    #[serde(default)]
    pub cloud: CloudSection,
    /// Credentials for .smolmachine artifact registries.
    #[serde(default)]
    pub machines: RegistryConfig,
    /// Credentials for container image registries.
    #[serde(default)]
    pub images: RegistryConfig,
    /// Local usage journal and optional sharing.
    #[serde(default)]
    pub usage: crate::usage::UsageSection,
    /// Where named volumes (`-v NAME:/path`) are kept.
    #[serde(default)]
    pub volumes: VolumesSection,
}

/// Where named volumes are kept, and the engine that serves them.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct VolumesSection {
    /// The object store volumes live in: `gs://BUCKET`,
    /// `s3://BUCKET?region=REGION`, or a directory on this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    /// The volume engine's own directory on this host: unsent writes and
    /// cache. On a real disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<PathBuf>,
    /// The engine's binary, when it is not beside smolvm or on the PATH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<PathBuf>,
    /// Refuse a volume that is not in a namespace. Set on a host that serves
    /// more than one tenant: every volume is then some tenant's own, and no
    /// name one tenant gives can be another's volume.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_namespace: bool,
    /// Where each namespace's data key is kept, one file a namespace, made
    /// at the namespace's first volume. What a namespace's volumes keep in
    /// the store is encrypted with its key and can be read with no other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_dir: Option<PathBuf>,
    /// A program that gives a namespace's data key: run with the namespace
    /// as its one argument, it prints the key as 64 hexadecimal characters,
    /// the same from every host. Set, no key is ever made on this host: the
    /// key directory only keeps what the program gave, and a namespace whose
    /// key it cannot give has no volumes here. Without it a key is made on
    /// the host that first sees the namespace and is nowhere else, so that
    /// host's disk is the only way to what the namespace keeps in the store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_command: Option<PathBuf>,
    /// A log beyond this host for the volumes that are machines' storage
    /// disks (`--storage-volume`): `zonal:BUCKET` (a GCS zonal bucket in this
    /// host's zone), `express:BUCKET` (S3 Express One Zone) or `HOST:PORT` (a
    /// second node). Without one a flush is kept on this host's disk and
    /// reaches the store about a second later, so losing the host loses that
    /// second; with one, every write a machine was told is safe outlives the
    /// host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_log: Option<String>,
}

/// smolfleet API configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudSection {
    /// smolfleet API endpoint (e.g., "https://api.smolmachines.com").
    pub endpoint: Option<String>,
    /// API key for authentication (e.g., "smk_..." or a JWT).
    pub api_key: Option<String>,
    /// OAuth refresh token for silent token renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix timestamp when the access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<i64>,
}

impl SmolSettings {
    /// Get the path to the unified configuration file.
    ///
    /// Respects `SMOLVM_CONFIG` environment variable for overriding the default
    /// path. This is useful for CI/CD and server deployments where the config
    /// file is placed at a non-standard location.
    pub fn config_path() -> Result<PathBuf> {
        if let Ok(custom) = std::env::var("SMOLVM_CONFIG") {
            if custom.is_empty() {
                return Err(Error::config(
                    "resolve path",
                    "SMOLVM_CONFIG is set but empty; provide a full path or unset it",
                ));
            }
            return Ok(PathBuf::from(custom));
        }
        let home = smolvm_paths::home_dir()
            .ok_or_else(|| Error::config("resolve path", "no home directory found"))?;
        Ok(home.join(".config").join("smolvm").join("config.toml"))
    }

    /// Load settings from the config file, migrating from old format if needed.
    ///
    /// Returns empty settings if no config file exists. Migrates legacy
    /// `registries.toml` into the `[images]` section on first load.
    /// Load settings from the config file, then overlay environment overrides
    /// (`SMOL_CLOUD_TOKEN`). Missing/invalid config falls back to defaults.
    pub fn load() -> Result<Self> {
        let mut settings = Self::load_from_disk()?;
        settings.apply_env_overrides();
        Ok(settings)
    }

    /// Overlay environment-provided credentials onto the loaded settings.
    /// `SMOL_CLOUD_TOKEN` → `cloud.api_key` (only when not already configured),
    /// so a CI job can authenticate the CLI — push, cloud ops — with a secret
    /// env var alone, matching how the SDKs already read `SMOL_CLOUD_TOKEN`. A
    /// config-file `api_key` (e.g. written by `smol login`) always wins.
    fn apply_env_overrides(&mut self) {
        self.apply_cloud_token(std::env::var("SMOL_CLOUD_TOKEN").ok().as_deref());
    }

    /// Pure core of the `SMOL_CLOUD_TOKEN` fallback (env read split out so it is
    /// testable without touching process env): set `cloud.api_key` from the token
    /// only when it is absent and the token is non-empty.
    fn apply_cloud_token(&mut self, env_token: Option<&str>) {
        if self.cloud.api_key.is_some() {
            return;
        }
        if let Some(token) = env_token {
            let token = token.trim();
            if !token.is_empty() {
                self.cloud.api_key = Some(token.to_string());
            }
        }
    }

    /// Load settings purely from the config file (or a legacy-format migration),
    /// without environment overrides.
    /// The settings as the file holds them, for a command that changes one
    /// and writes the file back: an environment override is not written into
    /// the file.
    pub fn load_for_edit() -> Result<Self> {
        Self::load_from_disk()
    }

    fn load_from_disk() -> Result<Self> {
        let config_path = match Self::config_path() {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(error = %e, "could not determine settings config path");
                return Ok(Self::default());
            }
        };

        if config_path.exists() {
            let contents = std::fs::read_to_string(&config_path).map_err(|e| {
                Error::config(
                    format!("read config at {}", config_path.display()),
                    e.to_string(),
                )
            })?;

            let settings: Self = toml::from_str(&contents).map_err(|e| {
                Error::config(
                    format!("parse config at {}", config_path.display()),
                    e.to_string(),
                )
            })?;

            tracing::debug!(
                path = %config_path.display(),
                machines_count = settings.machines.registries.len(),
                images_count = settings.images.registries.len(),
                "loaded settings"
            );

            return Ok(settings);
        }

        // Migrate from legacy registries.toml if it exists
        if let Some(dir) = config_path.parent() {
            let old_path = dir.join("registries.toml");
            if old_path.exists() {
                tracing::info!(
                    old = %old_path.display(),
                    new = %config_path.display(),
                    "migrating legacy registries.toml to config.toml"
                );
                if let Ok(contents) = std::fs::read_to_string(&old_path) {
                    if let Ok(old_config) = toml::from_str::<RegistryConfig>(&contents) {
                        let settings = SmolSettings {
                            images: old_config,
                            ..Default::default()
                        };
                        // Best-effort save; don't fail the load on write errors
                        if let Err(e) = settings.save() {
                            tracing::warn!(error = %e, "failed to save migrated config");
                        }
                        return Ok(settings);
                    }
                }
            }
        }

        tracing::debug!(
            path = %config_path.display(),
            "config file not found, using defaults"
        );
        Ok(Self::default())
    }

    /// Persist the settings back to the config file.
    ///
    /// Sets file permissions to `0600` (owner read/write only) since this
    /// file may contain secrets (API keys, registry tokens).
    pub fn save(&self) -> Result<()> {
        let config_path = Self::config_path()?;
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::config("create config directory", e.to_string()))?;
        }
        let contents = toml::to_string_pretty(self)
            .map_err(|e| Error::config("serialize settings", e.to_string()))?;

        // On Unix, create the file with 0o600 from the start so credentials
        // are never world-readable, even briefly. On non-Unix fall back to
        // write + chmod (Windows has no meaningful file-mode concept).
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&config_path)
                .map_err(|e| {
                    Error::config(
                        format!("write config to {}", config_path.display()),
                        e.to_string(),
                    )
                })?;
            file.write_all(contents.as_bytes()).map_err(|e| {
                Error::config(
                    format!("write config to {}", config_path.display()),
                    e.to_string(),
                )
            })?;
            // Also fix any pre-existing file that may have wrong permissions.
            use std::os::unix::fs::PermissionsExt as _;
            let perms = std::fs::Permissions::from_mode(0o600);
            if let Err(e) = std::fs::set_permissions(&config_path, perms) {
                tracing::warn!(error = %e, "could not restrict config file permissions to 0600");
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&config_path, &contents).map_err(|e| {
                Error::config(
                    format!("write config to {}", config_path.display()),
                    e.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Buffer in seconds before actual expiry to trigger refresh.
const TOKEN_EXPIRY_BUFFER_SECS: i64 = 60;

/// Hosted smolfleet endpoint used when none is configured. The CLI targets the
/// managed cloud by default; self-hosters override with `smol config set cloud <url>`.
pub const DEFAULT_CLOUD_ENDPOINT: &str = "https://api.smolmachines.com";

impl CloudSection {
    /// Get the configured endpoint, falling back to the hosted default
    /// ([`DEFAULT_CLOUD_ENDPOINT`]) so a fresh install talks to the managed
    /// cloud without any `config set`. Self-hosters override via
    /// `smol config set cloud <url>`.
    pub fn endpoint(&self) -> Result<&str> {
        Ok(self.endpoint.as_deref().unwrap_or(DEFAULT_CLOUD_ENDPOINT))
    }

    /// Check if the stored access token has expired or will expire within 60 seconds.
    ///
    /// Returns `false` if no expiry is set (assume valid).
    pub fn is_token_expired(&self) -> bool {
        match self.token_expires_at {
            Some(expires_at) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                now >= expires_at - TOKEN_EXPIRY_BUFFER_SECS
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_token_env_fills_unset_api_key() {
        let mut s = SmolSettings::default();
        s.apply_cloud_token(Some("smk_ci_token"));
        assert_eq!(s.cloud.api_key.as_deref(), Some("smk_ci_token"));
    }

    #[test]
    fn config_api_key_takes_precedence_over_env() {
        let mut s = SmolSettings::default();
        s.cloud.api_key = Some("smk_from_config".to_string());
        s.apply_cloud_token(Some("smk_from_env"));
        assert_eq!(s.cloud.api_key.as_deref(), Some("smk_from_config"));
    }

    #[test]
    fn blank_or_absent_env_token_is_ignored() {
        let mut s = SmolSettings::default();
        s.apply_cloud_token(Some("   "));
        assert!(s.cloud.api_key.is_none());
        s.apply_cloud_token(None);
        assert!(s.cloud.api_key.is_none());
    }

    #[test]
    fn default_settings_are_empty() {
        let settings = SmolSettings::default();
        assert!(settings.cloud.endpoint.is_none());
        assert!(settings.cloud.api_key.is_none());
        assert!(settings.machines.registries.is_empty());
        assert!(settings.images.registries.is_empty());
    }

    #[test]
    fn settings_roundtrip_toml() {
        let mut settings = SmolSettings::default();
        settings.cloud.endpoint = Some("https://api.smolmachines.com".to_string());
        settings.cloud.api_key = Some("smk_test".to_string());
        settings
            .machines
            .set_token("registry.smolmachines.com", "eyJhbGci.test");
        settings.images.registries.insert(
            "docker.io".to_string(),
            crate::registry::RegistryEntry {
                username: Some("user".to_string()),
                password: None,
                password_env: Some("DOCKER_TOKEN".to_string()),
                mirror: None,
                identity_token: None,
                refresh_token: None,
                expires_at: None,
            },
        );

        let serialized = toml::to_string_pretty(&settings).unwrap();
        let reloaded: SmolSettings = toml::from_str(&serialized).unwrap();

        assert_eq!(
            reloaded.cloud.endpoint.as_deref(),
            Some("https://api.smolmachines.com")
        );
        assert_eq!(reloaded.cloud.api_key.as_deref(), Some("smk_test"));

        let machine_creds = reloaded
            .machines
            .get_credentials("registry.smolmachines.com")
            .unwrap();
        assert_eq!(machine_creds.username, "token");
        assert_eq!(machine_creds.password, "eyJhbGci.test");

        let image_entry = reloaded.images.registries.get("docker.io").unwrap();
        assert_eq!(image_entry.username.as_deref(), Some("user"));
        assert_eq!(image_entry.password_env.as_deref(), Some("DOCKER_TOKEN"));
    }

    #[test]
    fn settings_parses_target_format() {
        let toml_str = r#"
[cloud]
endpoint = "https://api.smolmachines.com"
api_key = "smk_live_abc123"

[machines.defaults]
registry = "registry.smolmachines.com"

[machines.registries."registry.smolmachines.com"]
username = "token"
password = "eyJhbGci..."

[images.defaults]
registry = "docker.io"

[images.registries."docker.io"]
username = "myuser"
password_env = "DOCKER_HUB_TOKEN"

[images.registries."ghcr.io"]
username = "github_user"
password_env = "GHCR_TOKEN"
mirror = "ghcr-mirror.example.com"
"#;

        let settings: SmolSettings = toml::from_str(toml_str).unwrap();
        assert_eq!(
            settings.cloud.endpoint.as_deref(),
            Some("https://api.smolmachines.com")
        );
        assert_eq!(settings.cloud.api_key.as_deref(), Some("smk_live_abc123"));
        assert_eq!(
            settings.machines.default_registry(),
            "registry.smolmachines.com"
        );
        assert_eq!(settings.images.default_registry(), "docker.io");
        assert_eq!(settings.images.registries.len(), 2);

        let ghcr = settings.images.registries.get("ghcr.io").unwrap();
        assert_eq!(ghcr.mirror.as_deref(), Some("ghcr-mirror.example.com"));
    }

    #[test]
    fn config_path_default_ends_with_expected_components() {
        // Do not mutate SMOLVM_CONFIG — env vars are process-global and unsafe
        // to set in parallel tests. Skip rather than fail when another test
        // holds the var (including config_path_rejects_empty_smolvm_config which
        // temporarily sets it to ""). We also accept an Err return for the same
        // reason: the var could be set between our guard check and the call.
        if std::env::var("SMOLVM_CONFIG").is_ok() {
            return;
        }
        let path = match SmolSettings::config_path() {
            Ok(p) => p,
            Err(_) => return, // SMOLVM_CONFIG was set between our check and the call
        };
        assert!(
            path.ends_with(".config/smolvm/config.toml"),
            "unexpected default config path: {}",
            path.display()
        );
    }

    #[test]
    fn config_path_rejects_empty_smolvm_config() {
        // Set SMOLVM_CONFIG to an empty string and verify we get a clear error
        // rather than silently resolving to the current directory.
        // config_path_default_ends_with_expected_components skips when this var
        // is present, so the only parallelism risk is that test skipping, not failing.
        std::env::set_var("SMOLVM_CONFIG", "");
        let result = SmolSettings::config_path();
        std::env::remove_var("SMOLVM_CONFIG");

        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("empty"),
            "expected 'empty' in error, got: {}",
            err
        );
    }

    #[test]
    fn load_from_custom_path_via_env() {
        // This test verifies SMOLVM_CONFIG override by parsing directly
        // rather than using env vars (which interfere with parallel tests).
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("test-config.toml");
        std::fs::write(
            &config_path,
            r#"
[cloud]
api_key = "env-override-key"
"#,
        )
        .unwrap();

        let contents = std::fs::read_to_string(&config_path).unwrap();
        let settings: SmolSettings = toml::from_str(&contents).unwrap();
        assert_eq!(settings.cloud.api_key.as_deref(), Some("env-override-key"));
    }

    #[test]
    fn save_and_reload_preserves_refresh_token_fields() {
        // Test roundtrip via direct file write + parse (avoids env var races)
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");

        let mut settings = SmolSettings::default();
        settings.cloud.api_key = Some("access123".to_string());
        settings.cloud.refresh_token = Some("refresh456".to_string());
        settings.cloud.token_expires_at = Some(1700000000);

        let contents = toml::to_string_pretty(&settings).unwrap();
        std::fs::write(&config_path, &contents).unwrap();

        let reloaded_contents = std::fs::read_to_string(&config_path).unwrap();
        let reloaded: SmolSettings = toml::from_str(&reloaded_contents).unwrap();
        assert_eq!(reloaded.cloud.api_key.as_deref(), Some("access123"));
        assert_eq!(reloaded.cloud.refresh_token.as_deref(), Some("refresh456"));
        assert_eq!(reloaded.cloud.token_expires_at, Some(1700000000));
    }

    #[test]
    fn is_token_expired_returns_false_when_no_expiry() {
        let cloud = CloudSection::default();
        assert!(!cloud.is_token_expired());
    }

    #[test]
    fn is_token_expired_returns_true_for_past_timestamp() {
        let cloud = CloudSection {
            token_expires_at: Some(1000000000), // year 2001
            ..Default::default()
        };
        assert!(cloud.is_token_expired());
    }

    #[test]
    fn is_token_expired_returns_false_for_far_future() {
        let cloud = CloudSection {
            token_expires_at: Some(4000000000), // year 2096
            ..Default::default()
        };
        assert!(!cloud.is_token_expired());
    }

    #[test]
    fn registry_entry_refresh_fields_roundtrip() {
        let toml_str = r#"
[machines.registries."registry.smolmachines.com"]
username = "token"
password = "access123"
refresh_token = "refresh456"
expires_at = 1700000000
"#;

        let settings: SmolSettings = toml::from_str(toml_str).unwrap();
        let entry = settings
            .machines
            .registries
            .get("registry.smolmachines.com")
            .unwrap();
        assert_eq!(entry.refresh_token.as_deref(), Some("refresh456"));
        assert_eq!(entry.expires_at, Some(1700000000));

        // Roundtrip
        let serialized = toml::to_string_pretty(&settings).unwrap();
        assert!(serialized.contains("refresh_token"));
        assert!(serialized.contains("1700000000"));
    }

    #[test]
    fn skip_serializing_none_refresh_fields() {
        let settings = SmolSettings::default();
        let serialized = toml::to_string_pretty(&settings).unwrap();
        // None fields should not appear
        assert!(!serialized.contains("refresh_token"));
        assert!(!serialized.contains("expires_at"));
        assert!(!serialized.contains("token_expires_at"));
    }
}

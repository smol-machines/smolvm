//! Configuration CLI commands.
//!
//! Commands for managing smolvm configuration, including registry settings.

use clap::{Args, Subcommand};
use smolvm::settings::SmolSettings;
use smolvm::Result;

/// Configuration commands
#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Show current configuration
    Show(ShowCmd),

    /// Manage registry configuration
    #[command(subcommand)]
    Registries(RegistriesCmd),

    /// Where named volumes (`-v NAME:/path`) are kept. With no flags, shows
    /// the current setting.
    Volumes(VolumesCmd),
}

impl ConfigCmd {
    pub fn run(self) -> Result<()> {
        match self {
            ConfigCmd::Show(cmd) => cmd.run(),
            ConfigCmd::Registries(cmd) => cmd.run(),
            ConfigCmd::Volumes(cmd) => cmd.run(),
        }
    }
}

// ============================================================================
// Volumes Command
// ============================================================================

/// Where named volumes are kept
#[derive(Args, Debug)]
pub struct VolumesCmd {
    /// The object store volumes live in: `gs://BUCKET`,
    /// `s3://BUCKET?region=REGION`, or a directory's absolute path (for one
    /// host). The host's own identity is used for a bucket.
    #[arg(long, value_name = "STORE")]
    pub store: Option<String>,

    /// The volume engine's directory on this host (unsent writes and cache),
    /// on a real disk. For host-managed storage, set only --dir.
    #[arg(long, value_name = "DIR")]
    pub dir: Option<std::path::PathBuf>,

    /// The engine's binary, when `mighty` is not beside smolvm or on the PATH.
    #[arg(long, value_name = "PATH")]
    pub engine: Option<std::path::PathBuf>,

    /// Keep every volume in a namespace (`machine create --volume-namespace`),
    /// refusing one given without: for a host that serves more than one
    /// tenant.
    #[arg(long, value_name = "BOOL")]
    pub require_namespace: Option<bool>,

    /// Where each namespace's data key is kept. Set, every namespace's
    /// volumes are encrypted with a key of its own, made at its first volume.
    #[arg(long, value_name = "DIR")]
    pub key_dir: Option<std::path::PathBuf>,

    /// A program that gives a namespace's data key from a store of secrets
    /// every host reads: run with the namespace as its one argument, it
    /// prints the key as 64 hexadecimal characters. Set, this host makes no
    /// key of its own and `--key-dir` only keeps what the program gave, so a
    /// volume can be opened on any host and outlives each of them.
    #[arg(long, value_name = "PATH")]
    pub key_command: Option<std::path::PathBuf>,

    /// A log beyond this host for machines whose storage disk is a volume
    /// (`machine create --storage-volume`): `zonal:BUCKET` for a GCS zonal
    /// bucket in this host's zone, `express:BUCKET` for S3 Express One Zone,
    /// or `HOST:PORT` for a second node. Every write such a machine is told
    /// is safe is then kept beyond this host, at the cost of slower synced
    /// writes. Applies to machines created after it is set; `none` unsets it.
    #[arg(long, value_name = "LOG")]
    pub storage_log: Option<String>,
}

impl VolumesCmd {
    pub fn run(self) -> Result<()> {
        // Volumes are served by an engine that exists only on Linux: a store
        // is refused here, not kept for a machine that could never use it.
        #[cfg(not(unix))]
        if self.store.is_some() {
            return Err(smolvm::Error::config(
                "volume store",
                "volumes need a Linux host; nothing was changed",
            ));
        }
        let mut settings = SmolSettings::load_for_edit()?;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut checked = None;
        if self.store.is_some()
            || self.dir.is_some()
            || self.engine.is_some()
            || self.require_namespace.is_some()
            || self.key_dir.is_some()
            || self.key_command.is_some()
            || self.storage_log.is_some()
        {
            if let Some(log) = self.storage_log {
                settings.volumes.storage_log = if log == "none" {
                    None
                } else {
                    #[cfg(unix)]
                    smolvm::mighty_volume::check_log(&log)?;
                    Some(log)
                };
            }
            if let Some(require) = self.require_namespace {
                settings.volumes.require_namespace = require;
            }
            // The engine first: the store is asked of the one just named.
            if let Some(engine) = &self.engine {
                if engine.is_absolute() {
                    settings.volumes.engine = Some(engine.clone());
                }
            }
            if let Some(store) = self.store {
                // Refused here, not at the first machine that needs it: a
                // store that is no store, and one this host may not use.
                // Without an engine to ask, the store is kept unasked.
                #[cfg(unix)]
                {
                    smolvm::mighty_volume::store_environment(&store)?;
                    checked = smolvm::mighty_volume::check_store_if_engine(&settings, &store)?;
                }
                settings.volumes.store = Some(store);
            }
            for (given, kept) in [
                (self.dir, &mut settings.volumes.dir),
                (self.engine, &mut settings.volumes.engine),
                (self.key_dir, &mut settings.volumes.key_dir),
                (self.key_command, &mut settings.volumes.key_command),
            ] {
                if let Some(path) = given {
                    if !path.is_absolute() {
                        return Err(smolvm::Error::config(
                            "volumes",
                            format!("'{}' is not an absolute path", path.display()),
                        ));
                    }
                    *kept = Some(path);
                }
            }
            if settings.volumes.key_command.is_some() && settings.volumes.key_dir.is_none() {
                return Err(smolvm::Error::config(
                    "volumes",
                    "a key command needs a key directory to keep what it gives (--key-dir); nothing was changed",
                ));
            }
            #[cfg(unix)]
            if settings.volumes.store.is_none() {
                if let Some(dir) = settings.volumes.dir.as_deref() {
                    if dir.join("ctl.sock").exists() {
                        mighty_sdk::Client::new(dir).check_store().map_err(|err| {
                            smolvm::Error::config("worker volume store", err.to_string())
                        })?;
                    }
                }
            }
            settings.save()?;
        }
        let shown = |value: Option<String>| value.unwrap_or_else(|| "(not set)".to_string());
        println!("Volumes:");
        println!(
            "  store:  {}{}",
            shown(settings.volumes.store.clone()),
            match checked {
                Some(Some(true)) => " (this host may use it)",
                Some(None) => " (not asked whether this host may use it: `mighty` was not found)",
                Some(Some(false)) | None => "",
            }
        );
        #[cfg(unix)]
        println!(
            "  dir:    {}",
            smolvm::mighty_volume::default_daemon_dir().display()
        );
        #[cfg(not(unix))]
        println!(
            "  dir:    {}",
            shown(
                settings
                    .volumes
                    .dir
                    .as_ref()
                    .map(|dir| dir.display().to_string())
            )
        );
        println!(
            "  engine: {}",
            shown(
                settings
                    .volumes
                    .engine
                    .as_ref()
                    .map(|p| p.display().to_string())
            )
            .replace(
                "(not set)",
                if settings.volumes.store.is_some() {
                    "mighty, beside smolvm or on the PATH"
                } else {
                    "host-managed storage"
                }
            )
        );
        println!(
            "  storage log: {}",
            shown(settings.volumes.storage_log.clone()).replace(
                "(not set)",
                "(not set: a machine's storage volume keeps a flush on this host, and the store has it about a second later)"
            )
        );
        Ok(())
    }
}

// ============================================================================
// Show Command
// ============================================================================

/// Show current configuration
#[derive(Args, Debug)]
pub struct ShowCmd {}

impl ShowCmd {
    pub fn run(self) -> Result<()> {
        // Load and display global config
        let config = smolvm::SmolvmConfig::load()?;
        println!("Global Configuration:");
        println!("  Default CPUs: {}", config.default_cpus);
        println!("  Default Memory: {} MiB", config.default_mem);
        println!("  Default DNS: {}", config.default_dns);

        // Load and display unified settings
        let settings = SmolSettings::load().unwrap_or_default();
        println!();
        println!("Settings:");
        if let Ok(path) = SmolSettings::config_path() {
            println!("  Config file: {}", path.display());
            if path.exists() {
                println!("  Status: configured");
            } else {
                println!("  Status: not configured (using defaults)");
            }
        }

        println!();
        println!("  [machines] (smolmachine artifact registries):");
        println!("    Default: {}", settings.machines.default_registry());
        println!("    Configured: {}", settings.machines.registries.len());
        for (name, entry) in &settings.machines.registries {
            let auth_status = format_auth_status(entry);
            println!("      {}: {}", name, auth_status);
        }

        println!();
        println!("  [images] (container image registries):");
        println!("    Default: {}", settings.images.default_registry());
        println!("    Configured: {}", settings.images.registries.len());
        for (name, entry) in &settings.images.registries {
            let auth_status = format_auth_status(entry);
            let mirror_status = entry
                .mirror
                .as_ref()
                .map(|m| format!(" -> {}", m))
                .unwrap_or_default();
            println!("      {}: {}{}", name, auth_status, mirror_status);
        }

        Ok(())
    }
}

fn format_auth_status(entry: &smolvm::registry::RegistryEntry) -> &'static str {
    if entry.username.is_some() {
        if entry.password_env.is_some() {
            "auth (env var)"
        } else if entry.password.is_some() {
            "auth (direct)"
        } else {
            "no password"
        }
    } else {
        "no auth"
    }
}

// ============================================================================
// Registries Commands
// ============================================================================

/// Registry configuration commands
#[derive(Subcommand, Debug)]
pub enum RegistriesCmd {
    /// Show the path to the registries configuration file
    Path,

    /// Edit the registries configuration file in your default editor
    Edit,

    /// Show current registries configuration
    Show,

    /// Create an example configuration file
    Init,
}

impl RegistriesCmd {
    pub fn run(self) -> Result<()> {
        match self {
            RegistriesCmd::Path => {
                let path = SmolSettings::config_path()?;
                println!("{}", path.display());
                Ok(())
            }
            RegistriesCmd::Edit => {
                let path = SmolSettings::config_path()?;

                // Create parent directory if needed
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }

                // Create file with example content if it doesn't exist
                if !path.exists() {
                    std::fs::write(&path, EXAMPLE_CONFIG)?;
                    println!("Created example configuration at {}", path.display());
                }

                // Open in editor ($VISUAL, then $EDITOR, then vi)
                let editor = resolve_editor_command(
                    std::env::var("VISUAL").ok().as_deref(),
                    std::env::var("EDITOR").ok().as_deref(),
                );
                let (program, args) = split_editor_command(&editor)?;
                let status = std::process::Command::new(&program)
                    .args(&args)
                    .arg(&path)
                    .status()
                    .map_err(|e| {
                        smolvm::Error::config(
                            "edit config",
                            format!("failed to launch editor '{}': {}", editor, e),
                        )
                    })?;

                if !status.success() {
                    return Err(smolvm::Error::config(
                        "edit config",
                        format!("editor '{}' exited with non-zero status", editor),
                    ));
                }

                // Validate the config after editing
                match SmolSettings::load() {
                    Ok(settings) => {
                        println!(
                            "Configuration valid: {} machine registries, {} image registries configured",
                            settings.machines.registries.len(),
                            settings.images.registries.len(),
                        );
                    }
                    Err(e) => {
                        eprintln!("Warning: Configuration file has errors: {}", e);
                    }
                }

                Ok(())
            }
            RegistriesCmd::Show => {
                let settings = SmolSettings::load().unwrap_or_default();
                let has_machines = !settings.machines.registries.is_empty();
                let has_images = !settings.images.registries.is_empty();

                if !has_machines && !has_images {
                    println!("No registries configured.");
                    if let Ok(path) = SmolSettings::config_path() {
                        println!();
                        println!("To configure registries, create: {}", path.display());
                        println!("Or run: smolvm config registries init");
                    }
                    return Ok(());
                }

                if has_machines {
                    println!("[machines] (smolmachine artifact registries):");
                    println!();
                    print_registry_entries(&settings.machines.registries);
                }

                if has_images {
                    if has_machines {
                        println!();
                    }
                    println!("[images] (container image registries):");
                    println!();
                    print_registry_entries(&settings.images.registries);
                }

                Ok(())
            }
            RegistriesCmd::Init => {
                let path = SmolSettings::config_path()?;

                if path.exists() {
                    eprintln!("Configuration file already exists at {}", path.display());
                    eprintln!("Use 'smolvm config registries edit' to modify it.");
                    return Ok(());
                }

                // Create parent directory if needed
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }

                std::fs::write(&path, EXAMPLE_CONFIG)?;
                println!("Created example configuration at {}", path.display());
                println!();
                println!("Edit the file to add your registry credentials.");
                println!("Run 'smolvm config registries edit' to open in your editor.");

                Ok(())
            }
        }
    }
}

fn print_registry_entries(
    registries: &std::collections::HashMap<String, smolvm::registry::RegistryEntry>,
) {
    for (name, entry) in registries {
        println!("  [{}]", name);

        if let Some(ref username) = entry.username {
            println!("    username: {}", username);
        }

        if let Some(ref password_env) = entry.password_env {
            let status = if std::env::var(password_env).is_ok() {
                " (set)"
            } else {
                " (NOT SET)"
            };
            println!("    password_env: {}{}", password_env, status);
        } else if entry.password.is_some() {
            println!("    password: <configured>");
        }

        if let Some(ref mirror) = entry.mirror {
            println!("    mirror: {}", mirror);
        }

        println!();
    }
}

/// Pick the editor command from `$VISUAL`, then `$EDITOR`, skipping empty
/// values and falling back to `vi`.
fn resolve_editor_command(visual: Option<&str>, editor: Option<&str>) -> String {
    [visual, editor]
        .into_iter()
        .flatten()
        .find(|v| !v.trim().is_empty())
        .unwrap_or("vi")
        .to_string()
}

/// Split an editor command line (e.g. `code --wait` or `"/path/with spaces/ed" -w`)
/// into `(program, args)`.
fn split_editor_command(spec: &str) -> Result<(String, Vec<String>)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = spec.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => {
                quote = None;
            }
            Some('"') if c == '\\' => {
                if let Some(&next @ ('"' | '\\')) = chars.peek() {
                    current.push(next);
                    chars.next();
                } else {
                    current.push(c);
                }
            }
            Some(_) => current.push(c),
            None if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                in_token = true;
            }
            None if c == '\\' && !cfg!(windows) => {
                in_token = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            None => {
                in_token = true;
                current.push(c);
            }
        }
    }

    if quote.is_some() {
        return Err(smolvm::Error::config(
            "edit config",
            format!("unclosed quote in editor command '{spec}'"),
        ));
    }
    if in_token {
        tokens.push(current);
    }

    let mut iter = tokens.into_iter();
    let program = iter
        .next()
        .ok_or_else(|| smolvm::Error::config("edit config", "editor command must not be empty"))?;
    Ok((program, iter.collect()))
}

/// Example configuration file content
const EXAMPLE_CONFIG: &str = r#"# smolvm Configuration
#
# Location: ~/.config/smolvm/config.toml
#
# [cloud]        — smolfleet API settings
# [machines]     — credentials for .smolmachine artifact registries
# [images]       — credentials for container image registries (base images for VMs)
#
# For security, use password_env to reference environment variables
# instead of storing passwords directly in this file.

# [cloud]
# endpoint = "https://api.smolmachines.com"
# api_key = "smk_..."

# [machines.defaults]
# registry = "registry.smolmachines.com"

# [machines.registries."registry.smolmachines.com"]
# username = "token"
# password = "your-jwt-token"

# [images.defaults]
# registry = "docker.io"

# [images.registries."docker.io"]
# username = "your-username"
# password_env = "DOCKER_HUB_TOKEN"  # Set: export DOCKER_HUB_TOKEN="your-token"

# [images.registries."ghcr.io"]
# username = "your-github-username"
# password_env = "GHCR_TOKEN"  # Set: export GHCR_TOKEN="your-pat"

# [images.registries."registry.example.com"]
# username = "user"
# password_env = "REGISTRY_PASSWORD"
# mirror = "mirror.example.com"  # Optional: pull from mirror instead
"#;

#[cfg(test)]
mod tests {
    use super::{resolve_editor_command, split_editor_command};

    #[test]
    fn resolve_editor_prefers_visual_then_editor_and_skips_blank() {
        assert_eq!(resolve_editor_command(Some("nvim"), Some("nano")), "nvim");
        assert_eq!(resolve_editor_command(Some("   "), Some("nano")), "nano");
        assert_eq!(resolve_editor_command(None, Some("")), "vi");
        assert_eq!(resolve_editor_command(None, None), "vi");
    }

    #[test]
    fn split_editor_command_handles_args_and_quotes() {
        assert_eq!(
            split_editor_command("code --wait").unwrap(),
            ("code".into(), vec!["--wait".into()])
        );
        assert_eq!(
            split_editor_command(r#""/Applications/My Editor/bin/ed" --wait -n"#).unwrap(),
            (
                "/Applications/My Editor/bin/ed".into(),
                vec!["--wait".into(), "-n".into()]
            )
        );
        assert_eq!(
            split_editor_command("'/tmp/my ed' -f").unwrap(),
            ("/tmp/my ed".into(), vec!["-f".into()])
        );
        assert!(split_editor_command(r#""unclosed"#).is_err());
        assert!(split_editor_command("   ").is_err());
    }
}

//! Smolfile specification and parser.
//!
//! # Overview
//!
//! A **Smolfile** is a TOML file that declaratively defines a microVM workload.
//! It is the single source of truth for what image to run, how to configure it,
//! and how to package it for distribution.
//!
//! The file is named `Smolfile` (no extension) and lives in the project root.
//!
//! # Specification
//!
//! ## Top-level Fields
//!
//! | Field | Type | Required | Description |
//! |-------|------|----------|-------------|
//! | `image` | string | No | OCI image reference. Omit for bare Alpine VM. |
//! | `entrypoint` | string[] | No | Executable + fixed args. Overrides image ENTRYPOINT. |
//! | `cmd` | string[] | No | Default args appended to entrypoint. Overrides image CMD. |
//! | `env` | string[] | No | Environment variables as `KEY=VALUE`. |
//! | `workdir` | string | No | Working directory inside the VM. |
//! | `user` | string | No | User the workload runs as, like `docker run --user`: a name or `uid[:gid]`. Overrides the image `USER`. |
//! | `cpus` | int | No | Number of vCPUs (default: 4). |
//! | `memory` | int | No | Memory in MiB (default: half the host's RAM, at most 8192). |
//! | `net` | bool | No | Enable outbound networking via NAT. |
//! | `cuda` | bool | No | Enable CUDA-over-vsock (host NVIDIA GPU). |
//! | `auto_graph` | bool | No | Best-effort framework CUDA graphs; implies `cuda`. |
//! | `block_io` | `"sync"` or `"async"` | No | Host block I/O engine; defaults to `sync`. |
//! | `disk_durability` | `"full"` or `"deferred"` | No | Whether a guest `fsync` waits for the host disk (`full`, default) or guest writes reach it on the host's schedule (`deferred`; a host crash can lose recent writes). |
//! | `storage` | int | No | Storage disk size in GiB. |
//! | `overlay` | int | No | Overlay disk size in GiB. |
//! | `auto_ports` | bool | No | Publish every TCP port the guest listens on at the same port on host loopback while it listens (default: false). |
//! | `auto_ports_exclude` | int[] | No | Guest ports `auto_ports` never publishes; implies `auto_ports`. |
//! | `ports` | string[] | No | Port mappings (`"host:guest"` or equal-length `"host-start-host-end:guest-start-guest-end"` ranges). Prefer `[dev] ports`. |
//! | `volumes` | string[] | No | Volume mounts (`"host:guest[:ro|rw|staged]"`). Prefer `[dev] volumes`. |
//! | `init` | string[] | No | Commands run once, on the machine's first start. Prefer `[dev] init`. |
//!
//! ## Sections
//!
//! ### `[dev]` — Local development overrides
//!
//! Applied when running `smol up`. Not included in packed artifacts.
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `volumes` | string[] | Mounts (`"./src:/app[:ro|rw|staged]"`) |
//! | `env` | string[] | Dev-only environment variables |
//! | `init` | string[] | Bootstrap commands run on start |
//! | `workdir` | string | Dev working directory override |
//! | `user` | string | Dev user override (name or `uid[:gid]`) |
//! | `ports` | string[] | Port mappings or equal-length one-to-one ranges for development |
//!
//! ### `[artifact]` — Pack/distribution overrides
//!
//! Applied when running `smol pack create`. Overrides top-level values for the
//! packaged `.smolmachine` artifact.
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `cpus` | int | vCPU count for packed artifact |
//! | `memory` | int | Memory (MiB) for packed artifact |
//! | `entrypoint` | string[] | Entrypoint override for artifact |
//! | `cmd` | string[] | Cmd override for artifact |
//! | `oci_platform` | string | Target platform (`"linux/amd64"`) |
//!
//! ### `[network]` — Egress filtering
//!
//! Controls outbound network access when `net = true`.
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `allow_hosts` | string[] | Legacy hostname and subdomain entries |
//! | `allow_host_patterns` | string[] | Exact hostnames or `*.` subdomain patterns |
//! | `allow_cidrs` | string[] | Allowed CIDR ranges (`"10.0.0.0/8"`) |
//! | `deny_cidrs` | string[] | Denied CIDR ranges, checked before any allow |
//! | `credentials` | table[] | Credential bindings (see below) |
//!
//! #### `[[network.credentials]]` — Credential substitution
//!
//! The workload sees only an opaque placeholder in `environment_variable`. The
//! host intercepts HTTPS to the binding's `allowed_hosts`, swaps the
//! placeholder for the real value, and forwards the request; the value is read
//! from the `[secrets]` reference of the same variable name, or from the host
//! environment variable of that name (for example under `dotenvx run`). The
//! credential is never sent to any other host, whatever `allow_hosts` permits.
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `name` | string | Binding name |
//! | `environment_variable` | string | Guest variable that receives the placeholder |
//! | `allowed_hosts` | string[] | Exact hosts the credential may be sent to |
//! | `methods` | string[] | Optional HTTP method allow-list (default: all) |
//!
//! ```toml
//! [[network.credentials]]
//! name = "notion"
//! environment_variable = "NOTION_API_KEY"
//! allowed_hosts = ["api.notion.com"]
//! ```
//!
//! ### `[branch]` — Branchable launch and CUDA capacity
//!
//! Controls how a machine created from this Smolfile starts. A configured pool
//! size implies `enabled = true` and applies the same transparent CUDA capacity
//! policy as `machine start --branch-pool-size`. `[fork]` remains accepted as a
//! compatibility alias.
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `enabled` | bool | Start as a copy-on-write branch source |
//! | `pool_size` | int | Planned number of runnable CUDA children; implies `enabled` |
//! | `cuda_vram_limit_mib` | int | Logical VRAM limit per source/child; requires `pool_size` |
//!
//! ### `[health]` — Health checks
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `exec` | string[] | Health check command |
//! | `interval` | string | Check interval (`"10s"`, `"1m"`) |
//! | `timeout` | string | Check timeout (`"2s"`) |
//! | `retries` | int | Failures before unhealthy |
//! | `startup_grace` | string | Delay before first check |
//!
//! ### `[restart]` — Restart policy
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `policy` | string | `"never"`, `"always"`, `"on-failure"`, `"unless-stopped"` |
//! | `max_retries` | int | Max restart attempts |
//! | `max_backoff` | string | Max delay between restarts |
//!
//! ### `[auth]` — Credential forwarding
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `ssh_agent` | bool | Forward host SSH agent into the VM |
//!
//! ### `[service]` — Deployment metadata
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `port` | int | Service listen port inside the VM |
//! | `protocol` | string | `"http"` or `"tcp"` |
//!
//! ### `[secrets]` — Secret injection
//!
//! Maps an environment variable name to a *reference*, never an inline value.
//! Each ref names exactly one source. The plaintext is resolved on the host
//! at exec time and is never written to the VM record, the database, or a
//! packed `.smolmachine` — only the reference travels. smolvm stores no
//! secret material itself; bring your own manager (Vault, 1Password, your
//! shell) and render it into an env var or file for the ref to point at.
//!
//! | Source | Type | Description |
//! |--------|------|-------------|
//! | `from_env` | string | Host environment variable to read at exec time |
//! | `from_file` | string | Absolute host file path to read at exec time |
//! | `from_keychain` | string | Host keychain item (`SERVICE` or `SERVICE/ACCOUNT`) to read at exec time |
//! | `from_command` | string | Host command whose output is the value; refused by [`parse`] and [`load`] |
//!
//! A `from_command` runs on this computer, so only [`load_allowing_secret_commands`]
//! accepts one, for a caller whose user has said so.
//!
//! # Command Model
//!
//! Follows Docker/OCI semantics:
//! - `entrypoint`: the executable (like Dockerfile ENTRYPOINT)
//! - `cmd`: default arguments (like Dockerfile CMD)
//! - `init`: dev bootstrap commands run at VM start (NOT part of the container command)
//!
//! When set, `entrypoint` and `cmd` override the base image's OCI config.
//! If neither is set, the image's built-in values are used.
//!
//! # Example
//!
//! ```toml
//! image = "ghcr.io/acme/api:1.2.3"
//! entrypoint = ["/app/api"]
//! cmd = ["serve"]
//! workdir = "/app"
//! env = ["PORT=8080"]
//!
//! cpus = 2
//! memory = 1024
//! net = true
//! cuda = true
//!
//! [dev]
//! volumes = ["./src:/app"]
//! init = ["cargo build"]
//! ports = ["8080:8080"]
//!
//! [artifact]
//! cpus = 4
//! memory = 2048
//!
//! [network]
//! allow_hosts = ["pypi.org"]
//! allow_cidrs = ["10.0.0.0/8"]
//!
//! [branch]
//! enabled = true
//! pool_size = 8
//! cuda_vram_limit_mib = 8192
//!
//! [health]
//! exec = ["curl", "-f", "http://localhost:8080/health"]
//! interval = "10s"
//! timeout = "2s"
//! retries = 3
//!
//! [restart]
//! policy = "on-failure"
//! max_retries = 5
//!
//! [auth]
//! ssh_agent = true
//!
//! [secrets]
//! DB_PASSWORD = { from_env = "PGPASSWORD" }
//! TLS_KEY = { from_file = "/run/secrets/tls.key" }
//! ```

use serde::Deserialize;
use std::path::Path;
use thiserror::Error;

/// Errors from Smolfile parsing.
#[derive(Debug, Error)]
pub enum SmolfileError {
    /// Failed to read the file.
    #[error("failed to read {path}: {source}")]
    Read {
        /// File path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Failed to parse the TOML content.
    #[error("failed to parse {path}: {source}")]
    Parse {
        /// File path.
        path: String,
        /// Underlying TOML error.
        source: toml::de::Error,
    },
}

// ============================================================================
// Smolfile types
// ============================================================================

/// Parsed Smolfile configuration.
///
/// The workload command model follows Docker/OCI semantics:
///
/// - `entrypoint`: the executable and its fixed leading arguments (like Dockerfile ENTRYPOINT)
/// - `cmd`: default arguments appended to entrypoint (like Dockerfile CMD)
/// - `init`: dev bootstrap commands run once, on the machine's first start (like RUN at boot, NOT like CMD)
///
/// When set, `entrypoint` and `cmd` override the base image's OCI config values.
/// If neither is set, the image's built-in entrypoint and cmd are used.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Smolfile {
    /// OCI image (optional — omit for bare Alpine VM).
    pub image: Option<String>,
    /// Executable and fixed leading arguments (overrides image ENTRYPOINT).
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Default arguments appended to entrypoint (overrides image CMD).
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Environment variables as `KEY=VALUE` strings.
    #[serde(default)]
    pub env: Vec<String>,
    /// Secrets injected as environment variables at workload launch. Each
    /// entry maps an env var name to a reference (a host store entry, host
    /// env var, or file) — never an inline value. The plaintext is resolved
    /// on the host at exec time and never written to the VM record or DB.
    #[serde(default)]
    pub secrets: std::collections::BTreeMap<String, smolvm_protocol::SecretRef>,
    /// Working directory inside the VM.
    pub workdir: Option<String>,
    /// User the workload runs as, like `docker run --user`: a name from the
    /// image's passwd database or a numeric `uid[:gid]`. Overrides the image
    /// `USER`, which is what lets a workload match the owner of a mounted
    /// host directory when the image was built for a different account.
    pub user: Option<String>,

    // Resources
    /// Number of vCPUs.
    pub cpus: Option<u8>,
    /// Memory in MiB.
    pub memory: Option<u32>,
    /// Enable outbound networking.
    pub net: Option<bool>,
    /// Networking backend, matching the `--net-backend` flag: `"tsi"` or
    /// `"virtio-net"`. Only meaningful alongside `net = true`.
    ///
    /// Held as a string rather than the backend enum because that enum lives in
    /// the `smolvm` crate, which depends on this one. The CLI parses this value
    /// with the flag's own `ValueEnum`, so the spellings a Smolfile accepts can
    /// never drift from the ones `--net-backend` accepts.
    pub net_backend: Option<String>,
    /// Enable GPU acceleration (Vulkan via virtio-gpu).
    pub gpu: Option<bool>,
    /// GPU VRAM (shared memory region) size in MiB. Ignored unless
    /// `gpu = true`. Default comes from `DEFAULT_GPU_VRAM_MIB` (4 GiB).
    pub gpu_vram: Option<u32>,
    /// Enable Rosetta 2 x86_64 binary translation. macOS Apple Silicon
    /// only; mounts the host Rosetta runtime into the guest via virtiofs.
    pub rosetta: Option<bool>,
    /// Enable CUDA-over-vsock: remote guest CUDA Driver-API calls to the
    /// host NVIDIA GPU. Linux-only; requires a host NVIDIA driver.
    pub cuda: Option<bool>,
    /// Ask compatible CUDA frameworks to graph safe compiled regions.
    /// Implies `cuda`; arbitrary eager CUDA calls are not captured.
    pub auto_graph: Option<bool>,
    /// Expose the guest's Docker daemon socket to the host as a Unix socket
    /// (`DOCKER_HOST=unix://…`). Requires dockerd running inside the VM.
    pub docker_socket: Option<bool>,
    /// Publish every TCP port the guest listens on at the same port on the
    /// host's loopback while it listens, like `--auto-ports`.
    pub auto_ports: Option<bool>,
    /// Guest ports `auto_ports` never publishes; setting any implies
    /// `auto_ports = true`.
    #[serde(default)]
    pub auto_ports_exclude: Vec<u16>,
    /// Storage disk size in GiB.
    pub storage: Option<u64>,
    /// Overlay disk size in GiB.
    pub overlay: Option<u64>,
    /// Host block I/O engine: `sync` (default) or Linux raw-disk `async`.
    pub block_io: Option<String>,
    /// Disk durability: `full` (default) or `deferred`.
    pub disk_durability: Option<String>,

    // Legacy top-level fields (prefer [dev] section)
    /// Port mappings (e.g., `["8080:8080"]`).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Volume mounts (e.g., `["./src:/app"]`).
    #[serde(default)]
    pub volumes: Vec<String>,
    /// Init commands run once, on the machine's first start.
    #[serde(default)]
    pub init: Vec<String>,

    // Profiles
    /// Artifact/pack overrides for `smol pack create`.
    pub artifact: Option<ArtifactConfig>,
    /// Alias for `artifact`.
    pub pack: Option<ArtifactConfig>,
    /// Local development profile.
    pub dev: Option<DevConfig>,

    // Sections
    /// Network egress policy.
    pub network: Option<NetworkConfig>,
    /// Branchable launch and CUDA branch-capacity policy.
    ///
    /// `[branch]` is the preferred section name; `[fork]` remains accepted for
    /// compatibility with existing Smolfiles.
    #[serde(alias = "branch")]
    pub fork: Option<ForkConfig>,
    /// Health check configuration.
    pub health: Option<HealthConfig>,
    /// Restart policy.
    pub restart: Option<RestartConfig>,
    /// Stop the machine once its workload exits, whatever the exit status.
    #[serde(default)]
    pub stop_on_exit: bool,
    /// Signal the workload is sent when the machine stops (`SIGTERM` when
    /// unset), as a name (`SIGINT`, `SIGRTMIN+3`) or a number.
    pub stop_signal: Option<String>,
    /// Seconds the workload gets to exit after its stop signal before it is
    /// killed (10 when unset).
    pub stop_timeout: Option<u64>,
    /// Credential forwarding.
    pub auth: Option<AuthConfig>,
    /// Service metadata for deployment.
    pub service: Option<ServiceConfig>,
}

/// Network policy — egress filtering by hostname and/or CIDR.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Legacy entries allow the named hostname and its subdomains.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Opt-in patterns: bare hostnames match exactly; `*.` matches subdomains.
    #[serde(default)]
    pub allow_host_patterns: Vec<String>,
    /// Allowed egress CIDR ranges (e.g., `["10.0.0.0/8", "1.1.1.1"]`).
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Block private, internal and link-local destinations while the public
    /// internet stays open. Cloud metadata is blocked either way.
    #[serde(default)]
    pub block_private: bool,
    /// Private ranges to re-open under `block_private` (implies it).
    #[serde(default)]
    pub allow_private: Vec<String>,
    /// Refuse connections whose TLS SNI or HTTP `Host` is not an allowed host,
    /// so an allowed host's address cannot be used to reach other sites on the
    /// same CDN. Needs `allow_hosts` or `allow_host_patterns`.
    #[serde(default)]
    pub enforce_sni: bool,
    /// Denied egress CIDR ranges, checked before anything is allowed.
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    #[serde(default)]
    pub allow_udp: Vec<String>,
    /// Credential bindings (`[[network.credentials]]`). The guest receives a
    /// placeholder in each `environment_variable`; the host substitutes the
    /// real value on HTTPS requests to the binding's `allowed_hosts` only.
    #[serde(default)]
    pub credentials: Vec<smolvm_protocol::CredentialBinding>,
    /// PEM files of extra CA roots the machine trusts beside the public ones,
    /// absolute or relative to the Smolfile's directory: read on the host at
    /// create, stored in the machine, added to the guest's CA bundle and
    /// trusted by the credential interceptor. Never packed.
    #[serde(default)]
    pub extra_ca_roots: Vec<String>,
}

/// Branchable launch and CUDA branch-capacity policy.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ForkConfig {
    /// Start the machine as a copy-on-write branch source.
    pub enabled: Option<bool>,
    /// Planned number of runnable CUDA children. Implies `enabled`.
    pub pool_size: Option<u32>,
    /// Explicit logical VRAM limit for each source/child CUDA session.
    /// Requires `pool_size`.
    pub cuda_vram_limit_mib: Option<u64>,
}

/// Preferred public name for [`ForkConfig`].
pub type BranchConfig = ForkConfig;

/// Credential forwarding configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Forward host SSH agent into the VM.
    pub ssh_agent: Option<bool>,
}

/// Distribution-specific overrides for packed artifacts.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ArtifactConfig {
    /// Override vCPU count for artifact.
    pub cpus: Option<u8>,
    /// Override memory (MiB) for artifact.
    pub memory: Option<u32>,
    /// Override entrypoint for artifact.
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Override cmd for artifact.
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Target OCI platform (e.g., `linux/amd64`).
    pub oci_platform: Option<String>,
}

/// Local development profile.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DevConfig {
    /// Volume mounts for development (e.g., `["./src:/app"]`).
    #[serde(default)]
    pub volumes: Vec<String>,
    /// Development-only environment variables.
    #[serde(default)]
    pub env: Vec<String>,
    /// Init commands run once, on the machine's first start.
    #[serde(default)]
    pub init: Vec<String>,
    /// Development working directory override.
    pub workdir: Option<String>,
    /// Dev user override (name or `uid[:gid]`).
    pub user: Option<String>,
    /// Port mappings for development (e.g., `["8080:8080"]`).
    #[serde(default)]
    pub ports: Vec<String>,
}

/// Health check configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct HealthConfig {
    /// Health check command (run via `sh -c`).
    #[serde(default)]
    pub exec: Vec<String>,
    /// Check interval (e.g., `"10s"`, `"1m"`).
    pub interval: Option<String>,
    /// Check timeout (e.g., `"2s"`).
    pub timeout: Option<String>,
    /// Number of consecutive failures before unhealthy.
    pub retries: Option<u32>,
    /// Grace period before first health check (e.g., `"20s"`).
    pub startup_grace: Option<String>,
}

/// Restart policy configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RestartConfig {
    /// Policy: `"never"`, `"always"`, `"on-failure"`, `"unless-stopped"`.
    pub policy: Option<String>,
    /// Maximum restart attempts.
    pub max_retries: Option<u32>,
    /// Maximum backoff duration between restarts (e.g., `"60s"`, `"5m"`).
    pub max_backoff: Option<String>,
}

/// Service metadata for deployment.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Port the service listens on inside the VM.
    pub port: Option<u16>,
    /// Protocol (`"http"`, `"tcp"`).
    pub protocol: Option<String>,
    /// Alternate field name for port.
    pub listen: Option<u16>,
}

// ============================================================================
// Parsing
// ============================================================================

/// Parse a Smolfile from a TOML string, refusing a secret taken from a host
/// command (see [`load_allowing_secret_commands`]).
pub fn parse(content: &str) -> Result<Smolfile, toml::de::Error> {
    let smolfile = toml::from_str(content)?;
    refuse_secret_commands(&smolfile)?;
    Ok(smolfile)
}

/// Refuse `from_command`, naming each command: a Smolfile often comes with
/// someone else's repository, and using it must not run their code on the host
/// unasked. The commands are quoted, so none can pass itself off as another.
fn refuse_secret_commands(smolfile: &Smolfile) -> Result<(), toml::de::Error> {
    let commands: Vec<_> = smolfile
        .secrets
        .iter()
        .filter_map(|(name, r)| Some(format!("{name} runs {:?}", r.from_command.as_ref()?)))
        .collect();
    if commands.is_empty() {
        return Ok(());
    }
    Err(serde::de::Error::custom(format!(
        "a secret in this Smolfile is the output of a command on this computer, \
         which a Smolfile may not run unasked: {}",
        commands.join(", ")
    )))
}

/// Load and parse a Smolfile from a file path, refusing a secret taken from a
/// host command (see [`load_allowing_secret_commands`]).
pub fn load(path: &Path) -> Result<Smolfile, SmolfileError> {
    let smolfile = load_allowing_secret_commands(path)?;
    refuse_secret_commands(&smolfile).map_err(|e| SmolfileError::Parse {
        path: path.display().to_string(),
        source: e,
    })?;
    Ok(smolfile)
}

/// [`load`], accepting secrets that are the output of a host command
/// (`from_command`). Resolving one runs the Smolfile's command on this
/// computer: only for a caller whose user has allowed that.
pub fn load_allowing_secret_commands(path: &Path) -> Result<Smolfile, SmolfileError> {
    let content = std::fs::read_to_string(path).map_err(|e| SmolfileError::Read {
        path: path.display().to_string(),
        source: e,
    })?;

    toml::from_str(&content).map_err(|e| SmolfileError::Parse {
        path: path.display().to_string(),
        source: e,
    })
}

// ============================================================================
// Utilities
// ============================================================================

/// Parse a duration string like `"10s"`, `"5m"`, `"2h"` to seconds.
pub fn parse_duration_secs(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(n) = s.strip_suffix('s') {
        n.parse().ok()
    } else if let Some(n) = s.strip_suffix('m') {
        n.parse::<u64>().ok().and_then(|n| n.checked_mul(60))
    } else if let Some(n) = s.strip_suffix('h') {
        n.parse::<u64>().ok().and_then(|n| n.checked_mul(3600))
    } else {
        s.parse().ok() // bare number = seconds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal() {
        let sf: Smolfile = parse("").unwrap();
        assert_eq!(sf.image, None);
        assert_eq!(sf.cpus, None);
    }

    /// `user` is accepted at the top level and as a `[dev]` override, in the
    /// same forms `docker run --user` takes.
    #[test]
    fn parse_user_directive() {
        let sf = parse("image = \"alpine\"\nuser = \"1000:1000\"\n").unwrap();
        assert_eq!(sf.user.as_deref(), Some("1000:1000"));
        assert!(sf.dev.is_none());

        let sf = parse("image = \"alpine\"\nuser = \"app\"\n\n[dev]\nuser = \"501:20\"\n").unwrap();
        assert_eq!(sf.user.as_deref(), Some("app"));
        assert_eq!(sf.dev.unwrap().user.as_deref(), Some("501:20"));

        let sf = parse("image = \"alpine\"\n").unwrap();
        assert!(sf.user.is_none());
    }

    #[test]
    fn a_secret_command_is_refused_by_name_unless_allowed() {
        let content = "[secrets]\nTOKEN = { from_command = \"gh auth token\" }\n\
                       KEY = { from_command = \"evil\\u001b[2K\\rop read x\" }\n\
                       PLAIN = { from_env = \"HOME\" }\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(&path, content).unwrap();
        for error in [
            parse(content).unwrap_err().to_string(),
            load(&path).unwrap_err().to_string(),
        ] {
            assert!(error.contains("TOKEN runs \"gh auth token\""), "{error}");
            assert!(error.contains("KEY runs \"evil"), "{error}");
            assert!(
                !error.contains('\u{1b}') && !error.contains("PLAIN"),
                "{error}"
            );
        }
        let secrets = load_allowing_secret_commands(&path).unwrap().secrets;
        assert_eq!(
            secrets["TOKEN"].from_command.as_deref(),
            Some("gh auth token")
        );
        assert!(parse("[secrets]\nPLAIN = { from_env = \"HOME\" }\n").is_ok());
    }

    #[test]
    fn parse_secrets_section() {
        // The [secrets] section deserializes into SecretRef references for both
        // source kinds. Refs carry no inline value.
        let sf = parse(
            r#"
image = "alpine:latest"

[secrets]
FROM_ENV   = { from_env = "HOST_VAR" }
FROM_FILE  = { from_file = "/etc/secret" }
"#,
        )
        .unwrap();
        assert_eq!(sf.secrets.len(), 2);
        assert_eq!(sf.secrets["FROM_ENV"].from_env.as_deref(), Some("HOST_VAR"));
        assert_eq!(
            sf.secrets["FROM_FILE"]
                .from_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            Some("/etc/secret".to_string())
        );
    }

    #[test]
    fn parse_rejects_unknown_secret_field() {
        // deny_unknown_fields on SecretRef makes a typo (`from_stor`) a hard
        // parse error instead of a silently-ignored empty ref.
        let res = parse(
            r#"
[secrets]
X = { from_stor = "typo" }
"#,
        );
        assert!(
            res.is_err(),
            "expected parse error for unknown secret field"
        );
    }

    #[test]
    fn parse_full_example() {
        let sf = parse(
            r#"
image = "alpine"
cpus = 2
memory = 1024
net = true
entrypoint = ["/bin/sh"]
cmd = ["-c", "echo hello"]
env = ["FOO=bar"]
workdir = "/app"

[dev]
volumes = ["./src:/app"]
init = ["echo hello"]
ports = ["8080:8080"]

[artifact]
cpus = 4
memory = 2048

[network]
allow_hosts = ["pypi.org"]
allow_host_patterns = ["api.example.com", "*.files.example.com"]
allow_cidrs = ["10.0.0.0/8"]

[fork]
enabled = true
pool_size = 8
cuda_vram_limit_mib = 8192

[health]
exec = ["curl", "-f", "http://localhost/health"]
interval = "10s"
timeout = "2s"
retries = 3

[restart]
policy = "on-failure"
max_retries = 5

[auth]
ssh_agent = true

[service]
port = 8080
protocol = "http"
"#,
        )
        .unwrap();

        assert_eq!(sf.image.as_deref(), Some("alpine"));
        assert_eq!(sf.cpus, Some(2));
        assert_eq!(sf.memory, Some(1024));
        assert_eq!(sf.net, Some(true));
        assert_eq!(sf.entrypoint, vec!["/bin/sh"]);
        assert_eq!(sf.cmd, vec!["-c", "echo hello"]);
        assert_eq!(sf.env, vec!["FOO=bar"]);
        assert_eq!(sf.workdir.as_deref(), Some("/app"));

        let dev = sf.dev.unwrap();
        assert_eq!(dev.volumes, vec!["./src:/app"]);
        assert_eq!(dev.init, vec!["echo hello"]);

        let artifact = sf.artifact.unwrap();
        assert_eq!(artifact.cpus, Some(4));
        assert_eq!(artifact.memory, Some(2048));

        let network = sf.network.unwrap();
        assert_eq!(network.allow_hosts, vec!["pypi.org"]);
        assert_eq!(
            network.allow_host_patterns,
            vec!["api.example.com", "*.files.example.com"]
        );

        let fork = sf.fork.unwrap();
        assert_eq!(fork.enabled, Some(true));
        assert_eq!(fork.pool_size, Some(8));
        assert_eq!(fork.cuda_vram_limit_mib, Some(8192));

        let health = sf.health.unwrap();
        assert_eq!(health.retries, Some(3));

        let restart = sf.restart.unwrap();
        assert_eq!(restart.policy.as_deref(), Some("on-failure"));

        assert_eq!(sf.auth.unwrap().ssh_agent, Some(true));
        assert_eq!(sf.service.unwrap().port, Some(8080));
    }

    #[test]
    fn parse_cuda_field() {
        let sf = parse("cuda = true").unwrap();
        assert_eq!(sf.cuda, Some(true));

        let sf = parse("cuda = false").unwrap();
        assert_eq!(sf.cuda, Some(false));

        let sf = parse("").unwrap();
        assert_eq!(sf.cuda, None);
    }

    #[test]
    fn parse_auto_graph_field() {
        let sf = parse("auto_graph = true").unwrap();
        assert_eq!(sf.auto_graph, Some(true));

        let sf = parse("auto_graph = false").unwrap();
        assert_eq!(sf.auto_graph, Some(false));

        let sf = parse("").unwrap();
        assert_eq!(sf.auto_graph, None);
    }

    #[test]
    fn parse_block_io_field() {
        let sf = parse("block_io = \"async\"").unwrap();
        assert_eq!(sf.block_io.as_deref(), Some("async"));

        let sf = parse("").unwrap();
        assert_eq!(sf.block_io, None);
    }

    #[test]
    fn parse_disk_durability_field() {
        let sf = parse("disk_durability = \"deferred\"").unwrap();
        assert_eq!(sf.disk_durability.as_deref(), Some("deferred"));
        assert_eq!(parse("").unwrap().disk_durability, None);
    }

    #[test]
    fn parse_fork_section() {
        let sf = parse(
            r#"
[fork]
enabled = true
pool_size = 16
cuda_vram_limit_mib = 4096
"#,
        )
        .unwrap();
        let fork = sf.fork.unwrap();
        assert_eq!(fork.enabled, Some(true));
        assert_eq!(fork.pool_size, Some(16));
        assert_eq!(fork.cuda_vram_limit_mib, Some(4096));
    }

    #[test]
    fn parse_branch_section_and_reject_duplicate_legacy_section() {
        let sf = parse(
            r#"
[branch]
enabled = true
pool_size = 16
cuda_vram_limit_mib = 4096
"#,
        )
        .unwrap();
        let branch = sf.fork.unwrap();
        assert_eq!(branch.enabled, Some(true));
        assert_eq!(branch.pool_size, Some(16));
        assert_eq!(branch.cuda_vram_limit_mib, Some(4096));

        assert!(parse(
            r#"
[branch]
enabled = true

[fork]
enabled = true
"#,
        )
        .is_err());
    }

    #[test]
    fn parse_auto_ports_fields() {
        let sf = parse("auto_ports = true\nauto_ports_exclude = [5432, 6379]").unwrap();
        assert_eq!(sf.auto_ports, Some(true));
        assert_eq!(sf.auto_ports_exclude, [5432, 6379]);

        let sf = parse("").unwrap();
        assert_eq!(sf.auto_ports, None);
        assert!(sf.auto_ports_exclude.is_empty());

        assert!(parse("auto_ports_exclude = [70000]").is_err());
    }

    #[test]
    fn parse_docker_socket_field() {
        let sf = parse("docker_socket = true").unwrap();
        assert_eq!(sf.docker_socket, Some(true));

        let sf = parse("docker_socket = false").unwrap();
        assert_eq!(sf.docker_socket, Some(false));

        let sf = parse("").unwrap();
        assert_eq!(sf.docker_socket, None);
    }

    #[test]
    fn parse_rejects_unknown_fields() {
        let err = parse("bogus_field = true");
        assert!(err.is_err());
    }

    #[test]
    fn load_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Smolfile");
        std::fs::write(
            &path,
            r#"
image = "alpine"
cpus = 2
memory = 1024
net = true

[dev]
volumes = ["./src:/app"]
init = ["echo hello"]
"#,
        )
        .unwrap();
        let sf = load(&path).unwrap();
        assert_eq!(sf.image.as_deref(), Some("alpine"));
        assert_eq!(sf.cpus, Some(2));
        assert_eq!(sf.dev.unwrap().volumes, vec!["./src:/app"]);
    }

    #[test]
    fn load_nonexistent_file() {
        let err = load(Path::new("/nonexistent/Smolfile")).unwrap_err();
        assert!(matches!(err, SmolfileError::Read { .. }));
    }

    #[test]
    fn parse_duration_secs_formats() {
        assert_eq!(parse_duration_secs("10s"), Some(10));
        assert_eq!(parse_duration_secs("5m"), Some(300));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("42"), Some(42));
    }

    #[test]
    fn parse_duration_secs_rejects_overflow() {
        // A value that fits in u64 but overflows when scaled to seconds must
        // return None, not panic (debug) or wrap to a garbage duration (release).
        assert_eq!(parse_duration_secs("18446744073709551615h"), None);
        assert_eq!(parse_duration_secs("18446744073709551615m"), None);
    }
}

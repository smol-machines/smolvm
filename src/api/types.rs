//! JSON request and response types for the API.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;

/// Map of guest-side env var names to secret refs.
///
/// Present on every exec-like endpoint and on `CreateMachineRequest`.
/// Every entry is validated under `ResolutionScope::Untrusted` before
/// it's acted on — the HTTP API treats every caller as untrusted
/// regardless of where the server is bound, so no ref source kind is
/// accepted — `from_env` and `from_file` are both rejected with 400.
/// Configure secrets locally via the CLI instead.
///
/// Capped at `MAX_REQ_SECRETS_PER_REQUEST` entries per request.
pub type RequestSecretRefs = BTreeMap<String, smolvm_protocol::SecretRef>;

// ============================================================================
// Machine Types
// ============================================================================

/// Restart policy specification for machine creation.
#[derive(Debug, Clone, Deserialize, Serialize, Default, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RestartSpec {
    /// Restart policy: "never", "always", "on-failure", "unless-stopped".
    #[serde(default)]
    pub policy: Option<String>,
    /// Maximum restart attempts (0 = unlimited).
    #[serde(default)]
    pub max_retries: Option<u32>,
}

/// Mount specification (for requests).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    /// Host path to mount.
    #[schema(example = "/Users/me/code")]
    pub source: String,
    /// Path inside the machine.
    #[schema(example = "/workspace")]
    pub target: String,
    /// Read-only mount.
    #[serde(default)]
    pub readonly: bool,
    /// Use a guest-local working copy and synchronize it in batches.
    #[serde(default)]
    pub staged: bool,
}

/// An account filesystem to mount in a machine. The machine opens it through
/// the account's API and needs outbound network access to reach it.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilesystemMountSpec {
    /// The filesystem's name.
    #[schema(example = "work")]
    pub name: String,
    /// Path inside the machine.
    #[schema(example = "/work")]
    pub target: String,
    /// Follow published changes without writing.
    #[serde(default)]
    pub readonly: bool,
    /// The API that serves the filesystem and the pass that opens it.
    #[schema(value_type = Object)]
    pub access: crate::remote_volume::FilesystemAccess,
}

/// Mount information (for responses, includes virtiofs tag).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MountInfo {
    /// Virtiofs tag (e.g., "smolvm0"). Use this in container mounts.
    #[schema(example = "smolvm0")]
    pub tag: String,
    /// Host path.
    #[schema(example = "/Users/me/code")]
    pub source: String,
    /// Path inside the machine.
    #[schema(example = "/workspace")]
    pub target: String,
    /// Read-only mount.
    pub readonly: bool,
    /// Whether this is a guest-local staged mount.
    pub staged: bool,
}

/// Port mapping specification.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PortSpec {
    /// Port on the host.
    #[schema(example = 8080)]
    pub host: u16,
    /// Port inside the machine.
    #[schema(example = 80)]
    pub guest: u16,
    /// Transport to forward: `tcp` (the default) or `udp`. A UDP port is
    /// forwarded per remote client, and the machine answers each client
    /// through the same host port.
    #[serde(
        default,
        skip_serializing_if = "crate::data::network::PortProtocol::is_tcp"
    )]
    pub protocol: crate::data::network::PortProtocol,
}

/// A shared cache disk: a read-only base image the machine reads through its
/// own copy-on-write layer, mounted at `mountPath`. Many machines start from
/// one base without writing to it, and every branch gets its own layer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CacheDiskSpec {
    /// File name of the base image in the server's cache disk directory
    /// (`smolvm serve --cache-disk-dir`). A name, never a path.
    #[schema(example = "deps-v3.qcow2")]
    pub base: String,
    /// Absolute guest path the cache filesystem is mounted at.
    #[schema(example = "/cache")]
    pub mount_path: String,
    /// Where to fetch the base when this server does not have it yet: a
    /// signed https URL on an allowed object store. Request only.
    #[serde(default, skip_serializing)]
    pub source_url: Option<String>,
    /// SHA-256 (hex) a fetched base must have. Required with `sourceUrl`.
    #[serde(default, skip_serializing)]
    pub sha256: Option<String>,
    /// Attach the cache disk as a slot: left unmounted, so a checkpoint of the
    /// machine can later be restored with a different cache mounted here.
    #[serde(default)]
    pub slot: bool,
    /// The volume that holds this base, in place of a file fetched from
    /// `sourceUrl`. Request only.
    #[serde(default, skip_serializing)]
    pub volume: Option<CacheVolumeSpec>,
}

/// A version of a cache disk kept on a volume.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CacheVolumeSpec {
    /// Namespace of the volume, where this server keeps volumes in them.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Name of the volume.
    #[schema(example = "deps-v4")]
    pub name: String,
}

/// Fetch a cache base ahead of the first machine that needs it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrefetchCacheBaseRequest {
    /// Where to fetch the base: a signed https URL on an allowed object store.
    #[serde(default)]
    pub source_url: Option<String>,
    /// SHA-256 (hex) the fetched base must have. Required with `sourceUrl`.
    #[serde(default)]
    pub sha256: Option<String>,
    /// The volume that holds the base, in place of `sourceUrl`.
    #[serde(default)]
    pub volume: Option<CacheVolumeSpec>,
}

/// Publish a stopped machine's cache disk as a new base.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublishCacheDiskRequest {
    /// File name for the new base in the server's cache disk directory. Bases
    /// are immutable: an existing name is refused, so publish each version
    /// under a new one.
    #[schema(example = "deps-v4.qcow2")]
    pub base: String,
    /// Also upload the new base to these pre-signed object-store URLs, one
    /// contiguous part per URL, before answering.
    #[serde(default)]
    pub upload_urls: Option<Vec<String>>,
    /// Keep the new base on this new volume, in place of a file here and an
    /// upload of it: only what the machine changed is written when its own base
    /// is on a volume too.
    #[serde(default)]
    pub volume: Option<CacheVolumeSpec>,
}

/// A published cache disk base.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublishCacheDiskResponse {
    /// File name of the new base in the server's cache disk directory.
    pub base: String,
    /// Bytes the new base occupies on disk.
    pub size_bytes: u64,
    /// SHA-256 (hex) of the new base, to verify a later fetch of it. For a
    /// base on a volume, which is not fetched, of the volume's name.
    pub sha256: String,
}

/// VM resource specification.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResourceSpec {
    /// Number of vCPUs.
    #[serde(default)]
    #[schema(example = 2)]
    pub cpus: Option<u8>,
    /// Memory in MiB.
    #[serde(default)]
    #[schema(example = 1024)]
    pub memory_mb: Option<u32>,
    /// Enable outbound network access (TSI).
    /// Note: Only TCP/UDP supported, not ICMP (ping).
    #[serde(default)]
    pub network: Option<bool>,
    /// Enable GPU acceleration (Vulkan via virtio-gpu).
    #[serde(default)]
    pub gpu: Option<bool>,
    /// Retired CUDA request flag. Virtual NVIDIA devices require a local launch.
    #[serde(default)]
    pub cuda: Option<bool>,
    /// Expose the host's virtualization extensions so the guest can run its own
    /// VMs (nested KVM). Refused unless the server runs with
    /// `--allow-nested-virt`; it hands the guest the host kernel's nested-KVM
    /// code, so enable it only for trusted workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_virt: Option<bool>,
    /// Storage disk size in GiB (default: 20).
    #[serde(default)]
    #[schema(example = 20)]
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB (default: 10).
    #[serde(default)]
    #[schema(example = 10)]
    pub overlay_gb: Option<u64>,
    /// Host block I/O engine. `sync` is the default; `async` submits queued raw-disk
    /// reads through a restricted io_uring on Linux hosts.
    #[serde(default)]
    pub block_io: Option<crate::data::resources::BlockIoEngine>,
    /// When guest disk writes must reach the host's disk. `full` (the default)
    /// makes a guest `fsync` wait for the host's physical disk. `deferred`
    /// writes everything out to the machine's disks on `fsync` but does not
    /// wait for the physical disk: much faster for fsync-heavy work such as
    /// database commits, but a host crash can lose recent writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_durability: Option<crate::data::resources::DiskDurability>,
    /// Shared cache disk (see [`CacheDiskSpec`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_disk: Option<CacheDiskSpec>,
    /// Allowed egress CIDR ranges. When set, only these IP ranges are reachable.
    /// Omit for unrestricted egress. Empty list denies all egress.
    #[serde(default)]
    pub allowed_cidrs: Option<Vec<String>>,
    /// Ordered transport, CIDR and port rules applied before legacy egress policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub egress_rules: Vec<smolvm_protocol::EgressRule>,
    /// Allowed egress hostnames. When set, DNS answers for these names (and their
    /// subdomains) are learned into the egress allow-list so the machine can reach
    /// them by name. Combine with `allowed_cidrs` to also permit fixed ranges.
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
    /// Also hold a connection to the names in `allowed_hosts`, not only to
    /// their addresses: the TLS SNI (or HTTP `Host`) of each connection must
    /// name an allowed host. Without it an allowed host's address admits every
    /// other site served from it, such as on a shared CDN. Fails closed: a
    /// connection that names no host is refused. Needs `allowed_hosts`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enforce_sni: bool,
    /// Credential bindings substituted by the host: the workload receives a
    /// placeholder in each `environment_variable` and the real value is
    /// injected only on HTTPS requests to that binding's `allowed_hosts`.
    /// Values are never part of the request; the host resolves each binding
    /// from its own secret store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub credentials: Option<smolvm_protocol::CredentialPolicy>,
    /// Network backend: `tsi` (outbound-only) or `virtio-net`.
    ///
    /// When omitted the backend is chosen from context: machines managed by
    /// `smolvm serve` (every API machine), machines with published `ports`,
    /// an egress policy (`allowedCidrs`/`allowedHosts`) or fleet mode default
    /// to `virtio-net`; only outbound-only machines launched outside `serve`
    /// (plain CLI) default to `tsi`. Set `tsi` explicitly to force the
    /// lighter outbound-only backend (rejected alongside published `ports`).
    #[serde(default)]
    pub network_backend: Option<crate::network::NetworkBackend>,
    /// IPv4 subnet the guest link is drawn from (virtio-net only), e.g.
    /// `10.200.0.0/30`. The gateway and the guest's resolver take the first host
    /// address and the guest the second. Omit for the default `100.96.0.0/30`,
    /// which collides with Tailscale or carrier NAT running inside the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "10.200.0.0/30")]
    pub guest_subnet: Option<String>,
    /// Guest paths kept on the machine's storage disk (see
    /// `CreateMachineRequest::disk_volumes`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_volumes: Vec<String>,
}

// ============================================================================
// Exec Types
// ============================================================================

/// Request to execute a command in a machine.
///
/// Field names and shapes follow the smol cloud API (`cwd`, `timeoutSeconds`,
/// `env` as an object, `command` as a list or one shell string); the older
/// `workdir`, `timeoutSecs` and `env` list are still accepted.
///
/// `deny_unknown_fields`: an unknown or mis-cased field is a hard 400, not a
/// silent no-op. This matters for the safety fields (`timeoutSeconds`, etc.) —
/// a caller who writes `timeout_seconds` must be told, not left running an
/// untrusted command with no timeout because the field was quietly dropped.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecRequest {
    /// Command and arguments, or one string run with `sh -lc`.
    #[serde(deserialize_with = "command_argv")]
    #[schema(value_type = CommandSpec, example = json!(["echo", "hello"]))]
    pub command: Vec<String>,
    /// Environment variables by name. A list of `{name, value}` is also
    /// accepted.
    #[serde(default, deserialize_with = "env_vars")]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub env: Vec<EnvVar>,
    /// Ad-hoc secret refs. Rejected unless empty: an untrusted HTTP
    /// caller cannot read this host's env/files. See `RequestSecretRefs`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub secrets: RequestSecretRefs,
    /// Working directory (`workdir` is accepted too).
    #[serde(default, rename = "cwd", alias = "workdir")]
    #[schema(example = "/workspace")]
    pub workdir: Option<String>,
    /// Run as this user: a name from the image or a numeric `uid[:gid]`.
    /// Without one, the command runs as the machine's user, else the image's
    /// USER. Only meaningful for image machines; a bare VM has no container
    /// user to become.
    #[serde(default)]
    #[schema(example = "1000:1000")]
    pub user: Option<String>,
    /// Timeout in seconds (`timeoutSecs` is accepted too).
    #[serde(default, rename = "timeoutSeconds", alias = "timeoutSecs")]
    #[schema(example = 30)]
    pub timeout_secs: Option<u64>,
    /// Data to pipe to the command's stdin.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Run the command detached: spawn it in the background and return its PID
    /// immediately instead of waiting. The process keeps running (a long-lived
    /// daemon — dev server, agent runner) until it exits or the machine stops.
    #[serde(default)]
    pub background: bool,
    /// Boot a stopped machine to run the command (the default). `false` answers
    /// 409 instead, for a caller that must reach only a machine already running,
    /// such as a readiness probe that would otherwise wake one stopped meanwhile.
    #[serde(default = "auto_start_default")]
    #[schema(default = true)]
    pub auto_start: bool,
    /// Stream stdout and stderr as Server-Sent Events, as
    /// `POST .../exec/stream` does, instead of one JSON body.
    #[serde(default)]
    pub stream: bool,
}

fn auto_start_default() -> bool {
    true
}

/// Body of `PUT /api/v1/machines/{name}/env`: the machine's whole environment,
/// replacing what it had.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetMachineEnvRequest {
    /// Every variable the machine's commands start with, by name, as the
    /// cloud API takes environment variables.
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub env: std::collections::BTreeMap<String, String>,
}

/// Body of `PUT /api/v1/machines/{name}/extra-ca-roots`: the machine's extra
/// CA roots, replacing what it had.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetExtraCaRootsRequest {
    /// PEM certificates (the content, never a path on the server; at most
    /// 2 MiB), or `null` to remove them. Anything but certificates, such as a
    /// private key, is refused.
    pub extra_ca_roots: Option<String>,
}

/// A command as the smol cloud API takes it: an argument list, or one string
/// run with `sh -lc`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum CommandSpec {
    /// Program and arguments.
    Argv(Vec<String>),
    /// A shell command line.
    Shell(String),
}

impl CommandSpec {
    /// The argument list the command runs as.
    pub fn into_argv(self) -> Vec<String> {
        match self {
            CommandSpec::Argv(argv) => argv,
            CommandSpec::Shell(line) => vec!["sh".into(), "-lc".into(), line],
        }
    }
}

fn command_argv<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<String>, D::Error> {
    match CommandSpec::deserialize(de) {
        Ok(CommandSpec::Shell(line)) if line.trim().is_empty() => {
            Err(serde::de::Error::custom("command cannot be empty"))
        }
        Ok(command) => Ok(command.into_argv()),
        Err(_) => Err(serde::de::Error::custom(
            "command must be a list of strings or one string",
        )),
    }
}

/// Environment variables as the smol cloud API takes them, an object by name,
/// or as the older list of `{name, value}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum EnvSpec {
    ByName(std::collections::BTreeMap<String, String>),
    List(Vec<EnvVar>),
}

fn env_vars<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<EnvVar>, D::Error> {
    match EnvSpec::deserialize(de) {
        Ok(EnvSpec::ByName(vars)) => Ok(vars
            .into_iter()
            .map(|(name, value)| EnvVar { name, value })
            .collect()),
        Ok(EnvSpec::List(vars)) => Ok(vars),
        Err(_) => Err(serde::de::Error::custom(
            "env must be an object of names to values, or a list of {name, value}",
        )),
    }
}

/// A machine's egress policy, as the cloud API takes it: the body of
/// `PUT /api/v1/machines/{name}/network`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum MachineNetwork {
    /// No outbound access for the guest.
    Blocked,
    /// Unrestricted outbound access.
    Open,
    /// Outbound access only to these CIDRs and hosts.
    AllowCidrs {
        /// CIDR ranges the guest may reach.
        #[serde(default)]
        cidrs: Vec<String>,
        /// Hostnames the guest may reach, each with its subdomains.
        #[serde(default)]
        hosts: Vec<String>,
    },
}

/// Body of `PATCH /api/v1/machines/{name}/labels`: labels to change, leaving
/// the others as they are, as the cloud API takes them.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateMachineLabelsRequest {
    /// Labels to change: a string value sets or replaces that key, `null`
    /// removes it (a key the machine does not carry is ignored). Keys left out
    /// are untouched. The resulting set: at most 32; keys 1-63 chars of
    /// `[a-z0-9]([a-z0-9._/-]*[a-z0-9])?`, values up to 255 chars.
    #[schema(value_type = std::collections::HashMap<String, Option<String>>)]
    pub labels: std::collections::BTreeMap<String, Option<String>>,
}

/// One reading of a machine's resource use (`GET /api/v1/machines/{name}/metrics`),
/// in the shape the cloud API answers it.
///
/// CPU is a counter: utilization over an interval is the change in
/// `cpuMillis` divided by the elapsed milliseconds times `vcpus`. The counter
/// starts again at 0 when the machine's VM restarts. Readings are present only
/// while the machine runs.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MachineMetricsResponse {
    /// The machine these readings are for.
    pub machine_id: String,
    /// When the readings were taken, RFC 3339 with milliseconds.
    pub at: String,
    /// The machine's state when read.
    pub state: String,
    /// The machine's vCPUs.
    pub vcpus: u32,
    /// The machine's memory size in MiB.
    pub memory_limit_mb: u32,
    /// CPU time the machine has used since its VM started, in milliseconds.
    pub cpu_millis: Option<u64>,
    /// A CPU limit in force right now, in thousandths of a CPU.
    pub cpu_limit_millicpus: Option<u32>,
    /// Memory in use in MiB, with pages shared with branches split among them.
    pub memory_mb: Option<u64>,
    /// Resident memory in MiB, counting shared pages in full.
    pub rss_mb: Option<u64>,
    /// Disk space in use in MiB.
    pub disk_used_mb: Option<u64>,
    /// Disk size in GiB.
    pub disk_gb: Option<u64>,
    /// Bytes the machine has sent out since its VM started.
    pub egress_bytes: Option<u64>,
    /// How much of recent time tasks in the guest waited for CPU, memory or IO.
    pub pressure: Option<MachinePressure>,
}

/// Pressure stall readings from inside the guest.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MachinePressure {
    /// Time tasks waited for a CPU.
    pub cpu: PressureReading,
    /// Time tasks waited for memory.
    pub memory: PressureReading,
    /// Time tasks waited for block IO.
    pub io: PressureReading,
}

/// Percent of recent time at least one task (`some`) or every task (`full`)
/// waited for a resource.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PressureReading {
    /// Over the last 10 seconds.
    pub some_avg10: f64,
    /// Over the last 60 seconds.
    pub some_avg60: f64,
    /// Over the last 10 seconds; always 0 for CPU.
    pub full_avg10: f64,
    /// Over the last 60 seconds; always 0 for CPU.
    pub full_avg60: f64,
}

/// Request to amend a machine's egress allow list: add or remove hosts,
/// patterns, and CIDRs without replacing the whole policy. The same merge and
/// guards as `machine update`, including on a running machine.
///
/// `deny_unknown_fields`: a mis-cased field on a security posture must be a
/// hard 400, never a silently dropped entry.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateEgressRequest {
    /// Hostnames to allow; each covers the name and its subdomains.
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Patterns to allow: an exact hostname, or `*.domain` for subdomains only.
    #[serde(default)]
    pub allow_host_patterns: Vec<String>,
    /// CIDR ranges to allow.
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    /// Allowed hostnames or patterns to remove, written as they were added.
    #[serde(default)]
    pub remove_allow_hosts: Vec<String>,
    /// Allowed CIDR ranges to remove.
    #[serde(default)]
    pub remove_allow_cidrs: Vec<String>,
    /// Restrict outbound to localhost: adds `127.0.0.0/8` and `::1/128` to
    /// the allowed CIDRs, as `--outbound-localhost-only` does.
    #[serde(default)]
    pub outbound_localhost_only: bool,
    /// Permit a removal that empties the list, which allows egress to every
    /// host. Mirrors `--net` on `machine update`.
    #[serde(default)]
    pub allow_all: bool,
    /// Start from an empty allow list before applying this request's
    /// additions, so the machine ends up with exactly what the request names.
    /// A reset that names nothing needs `allowAll` to open egress. Cannot be
    /// combined with removals. Mirrors `--reset-allow-list` on `machine update`.
    #[serde(default)]
    pub reset_allow_list: bool,
    #[allow(missing_docs)]
    #[serde(default)]
    pub allow_udp: Vec<String>,
    #[allow(missing_docs)]
    #[serde(default)]
    pub remove_allow_udp: Vec<String>,
    /// Stop requiring an egress interceptor on every start, and remove the
    /// redirect rules that sent traffic to one. The machine must be stopped.
    /// Mirrors `--no-egress-interceptor` on `machine update`.
    #[serde(default)]
    pub no_egress_interceptor: bool,
}

/// Environment variable.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct EnvVar {
    /// Variable name.
    #[schema(example = "MY_VAR")]
    pub name: String,
    /// Variable value.
    #[schema(example = "my_value")]
    pub value: String,
}

impl EnvVar {
    /// Convert a slice of EnvVar to (name, value) tuples for the agent protocol.
    pub fn to_tuples(env: &[EnvVar]) -> Vec<(String, String)> {
        env.iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect()
    }
}

/// Command execution result.
///
/// **Encoding note**: `stdout`/`stderr` are a lossy UTF-8 view (non-UTF-8 bytes
/// become U+FFFD) kept for older clients. `stdoutB64`/`stderrB64` carry the raw,
/// byte-exact output (base64) and should be preferred by callers that need
/// binary-safe results (image bytes, tarballs, etc.) — the agent preserves
/// bytes end-to-end and these fields do too.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecResponse {
    /// Exit code.
    #[schema(example = 0)]
    pub exit_code: i32,
    /// Standard output, lossy UTF-8 (non-UTF-8 bytes → U+FFFD). Prefer `stdoutB64`.
    #[schema(example = "hello\n")]
    pub stdout: String,
    /// Standard error, lossy UTF-8 (non-UTF-8 bytes → U+FFFD). Prefer `stderrB64`.
    #[schema(example = "")]
    pub stderr: String,
    /// Raw stdout bytes, base64-encoded — byte-exact, binary-safe.
    #[serde(with = "smolvm_protocol::base64_bytes")]
    #[schema(value_type = String)]
    pub stdout_b64: Vec<u8>,
    /// Raw stderr bytes, base64-encoded — byte-exact, binary-safe.
    #[serde(with = "smolvm_protocol::base64_bytes")]
    #[schema(value_type = String)]
    pub stderr_b64: Vec<u8>,
}

/// Start a command the node owns: it outlives the request that started it,
/// keeps its output for readers to fetch by offset, and keeps its exit code
/// until read. See `api::exec_sessions`.
///
/// Same command fields as [`ExecRequest`], plus the session's id and shape.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateExecSessionRequest {
    /// The session's id, 8 to 64 of `[A-Za-z0-9_-]`. A client chooses it so a
    /// retried start finds the session the first one made instead of running
    /// the command twice. Generated when absent.
    #[serde(default)]
    pub exec_id: Option<String>,
    /// Command and arguments, or one string run with `sh -lc`.
    #[serde(deserialize_with = "command_argv")]
    #[schema(value_type = CommandSpec, example = json!(["echo", "hello"]))]
    pub command: Vec<String>,
    /// Environment variables by name. A list of `{name, value}` is also
    /// accepted.
    #[serde(default, deserialize_with = "env_vars")]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub env: Vec<EnvVar>,
    /// Ad-hoc secret refs; rejected unless empty (see [`ExecRequest`]).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub secrets: RequestSecretRefs,
    /// Working directory (`workdir` is accepted too).
    #[serde(default, rename = "cwd", alias = "workdir")]
    pub workdir: Option<String>,
    /// Run as this user: a name from the image or a numeric `uid[:gid]`.
    /// Without one, the command runs as the machine's user, else the image's
    /// USER. Only meaningful for image machines.
    #[serde(default)]
    pub user: Option<String>,
    /// Kill the command after this many seconds (exit code 124;
    /// `timeoutSecs` is accepted too).
    #[serde(default, rename = "timeoutSeconds", alias = "timeoutSecs")]
    pub timeout_secs: Option<u64>,
    /// Data written to the command's stdin when it starts. Unless
    /// `interactive`, stdin is closed after it.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Stdin stays open for sequenced frames (`POST .../stdin` or the attach
    /// WebSocket). An interactive session left without a reader for the
    /// detach grace is killed.
    #[serde(default)]
    pub interactive: bool,
    /// Run the command on a PTY (implies `interactive`); stderr joins stdout.
    #[serde(default)]
    pub tty: bool,
    /// Initial terminal width (`tty` only).
    #[serde(default)]
    pub cols: Option<u16>,
    /// Initial terminal height (`tty` only).
    #[serde(default)]
    pub rows: Option<u16>,
    /// Boot a stopped machine to run the command (the default).
    #[serde(default = "auto_start_default")]
    #[schema(default = true)]
    pub auto_start: bool,
    /// Wait up to this many seconds (at most 60) for output or the exit before
    /// answering, and answer with the output from offset 0; a short command
    /// then needs this one request (`waitSecs` is accepted too).
    #[serde(default, rename = "waitSeconds", alias = "waitSecs")]
    pub wait_secs: Option<u64>,
    /// Most output bytes in the answer.
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

/// Query for reading an exec session's output.
#[derive(Debug, Default, Deserialize, ToSchema, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ExecSessionReadQuery {
    /// Return output from this offset. It also acknowledges every byte before
    /// it, which the node then drops. Default 0.
    #[serde(default)]
    pub after: u64,
    /// Wait up to this many seconds (at most 60) for output past `after` or
    /// the exit. Default 0.
    #[serde(default)]
    pub wait: Option<u64>,
    /// Most output bytes in the answer.
    #[serde(default)]
    pub max: Option<usize>,
}

/// One piece of an exec session's output.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecOutputChunk {
    /// `stdout` or `stderr`.
    pub stream: String,
    /// Offset of the first byte. Stdout and stderr share one offset space.
    pub offset: u64,
    /// The bytes, base64-encoded.
    #[serde(with = "smolvm_protocol::base64_bytes")]
    #[schema(value_type = String)]
    pub data: Vec<u8>,
}

/// Offsets a reader asked for that the node no longer holds: it fell more
/// than the output window behind after being away longer than the detach
/// grace.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ExecOutputGap {
    /// First offset no longer held.
    pub from: u64,
    /// The oldest offset still held.
    pub to: u64,
}

/// An exec session's state and the output a read returned.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecSessionResponse {
    /// The exec id.
    pub exec_id: String,
    /// `starting`, `running` or `exited`.
    pub state: String,
    /// The command ended and `output` reaches the end of its output: nothing
    /// more will come. Stop reading here.
    pub done: bool,
    /// The command's exit code, once it exited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Why the session ended without an exit code (killed, the machine
    /// stopped, it never started), or what went wrong around it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Output after the offset asked for, in offset order.
    pub output: Vec<ExecOutputChunk>,
    /// Pass as `after` on the next read.
    pub next: u64,
    /// The oldest offset the node still holds.
    pub start: u64,
    /// One past the newest byte produced.
    pub end: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Offsets asked for that are no longer held.
    pub lost: Option<ExecOutputGap>,
    /// The last stdin frame applied (0 = none).
    pub stdin_applied: u64,
    /// It runs on a PTY.
    pub tty: bool,
    /// Its stdin takes sequenced frames.
    pub interactive: bool,
    /// The most bytes one stdin frame may carry; a client sends frames up to
    /// this size. Absent from nodes that predate it, whose frames carry at
    /// most 64 KiB.
    #[serde(default)]
    pub max_stdin_frame: u64,
    /// Unix milliseconds.
    pub created_at: u64,
}

/// One stdin frame for an interactive exec session.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecStdinRequest {
    /// The frame's sequence number; the first is 1. A frame applies only after
    /// the one before it; a frame already applied is acknowledged and ignored.
    pub seq: u64,
    /// The bytes, base64-encoded, at most the session's `maxStdinFrame`
    /// (512 KiB).
    #[serde(default, with = "smolvm_protocol::base64_bytes")]
    #[schema(value_type = String)]
    pub data: Vec<u8>,
    /// Close stdin after this frame.
    #[serde(default)]
    pub eof: bool,
}

/// The last stdin frame applied.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecStdinResponse {
    /// The last frame applied (0 = none).
    pub stdin_applied: u64,
}

/// Resize an exec session's terminal.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecResizeRequest {
    /// Width in columns.
    pub cols: u16,
    /// Height in rows.
    pub rows: u16,
}

/// The exec sessions on a machine.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListExecSessionsResponse {
    /// The sessions, oldest first.
    pub execs: Vec<crate::api::exec_sessions::SessionSummary>,
}

/// Request to export a stopped machine to a `.smolmachine` and push it to a
/// registry. The control plane mints a pre-scoped OCI bearer (`push_token`)
/// that authorizes the write against `reference_host`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExportRequest {
    /// Repository to push into (e.g. `tenant/my-machine`).
    #[schema(example = "tenant/my-machine")]
    pub repo: String,
    /// Tag to push under (e.g. `latest`).
    #[schema(example = "latest")]
    pub tag: String,
    /// Pre-scoped OCI bearer token minted by the control plane.
    pub push_token: String,
    /// Registry host to push to (e.g. `registry.smolmachines.com`).
    #[schema(example = "registry.smolmachines.com")]
    pub reference_host: String,
    /// What the export does with the named volumes the machine mounts:
    /// `copy` (the default) gives it a copy of each, which stays in the
    /// volume store; `none` leaves them out, and a machine made from the
    /// export mounts the volumes its own request gives.
    #[serde(default)]
    pub volumes: crate::pack_export::PackVolumes,
}

/// Result of exporting a machine to a registry.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExportResponse {
    /// Digest of the pushed OCI manifest (reference as `repo@<digest>`).
    #[schema(example = "sha256:abc123")]
    pub digest: String,
    /// Size of the `.smolmachine` sidecar blob in bytes.
    #[schema(example = 104857600)]
    pub size_bytes: u64,
    /// Host platform the artifact targets (e.g. `linux/amd64`).
    #[schema(example = "linux/amd64")]
    pub platform: String,
    /// The `PackManifest` JSON carried in the sidecar footer.
    pub manifest: String,
}

/// Request to pull a `.smolmachine` artifact into this node's blob cache ahead
/// of any machine that needs it. See [`crate::api::handlers::prewarm`].
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WarmArtifactRequest {
    /// Full registry reference of the artifact to cache.
    #[schema(example = "registry.example.com/tenants/t/app:latest")]
    pub reference: String,
    /// Short-lived, scoped registry token authorizing the pull. Omitted for a
    /// reference this node already holds a persisted credential for.
    #[serde(default)]
    pub identity_token: Option<String>,
    /// Sibling nodes to try before the registry, same as the create path. Warming
    /// the second and later nodes from a peer keeps the fan-out off the registry
    /// link entirely.
    #[serde(default)]
    pub blob_peers: Vec<String>,
}

/// Result of pre-warming an artifact into the node's blob cache.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WarmArtifactResponse {
    /// Digest of the cached layer blob.
    #[schema(example = "sha256:abc123")]
    pub digest: String,
    /// Size of the cached layer blob in bytes.
    #[schema(example = 104857600)]
    pub size_bytes: u64,
    /// True when the blob was already cached and no transfer was needed — the
    /// signal that a repeat warm cost nothing.
    pub already_cached: bool,
}

/// Request to run a command in an image.
///
/// `deny_unknown_fields`: like `ExecRequest`, a mis-cased safety field
/// (`timeout_secs` for `timeoutSecs`) is a 400, never a silent drop.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunRequest {
    /// Image to run in.
    #[schema(example = "python:3.12-alpine")]
    pub image: String,
    /// Command and arguments.
    #[schema(example = json!(["python", "-c", "print('hello')"]))]
    pub command: Vec<String>,
    /// Environment variables.
    #[serde(default)]
    pub env: Vec<EnvVar>,
    /// Ad-hoc secret refs. Rejected unless empty (untrusted scope).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub secrets: RequestSecretRefs,
    /// Working directory.
    #[serde(default)]
    pub workdir: Option<String>,
    /// Run as this user: a name from the image or a numeric `uid[:gid]`,
    /// overriding the image's USER.
    #[serde(default)]
    #[schema(example = "1000:1000")]
    pub user: Option<String>,
    /// Timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

// ============================================================================
// Image Types
// ============================================================================

/// Image information.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImageInfo {
    /// Image reference.
    #[schema(example = "alpine:latest")]
    pub reference: String,
    /// Image digest.
    #[schema(example = "sha256:abc123...")]
    pub digest: String,
    /// Size in bytes.
    #[schema(example = 7500000)]
    pub size: u64,
    /// Architecture.
    #[schema(example = "arm64")]
    pub architecture: String,
    /// OS.
    #[schema(example = "linux")]
    pub os: String,
    /// Number of layers.
    #[schema(example = 3)]
    pub layer_count: usize,
}

/// List images response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListImagesResponse {
    /// List of images.
    pub images: Vec<ImageInfo>,
}

/// Request to pull an image.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PullImageRequest {
    /// Image reference.
    #[schema(example = "python:3.12-alpine")]
    pub image: String,
    /// OCI platform for multi-arch images (e.g., "linux/arm64").
    #[serde(default)]
    #[schema(example = "linux/arm64")]
    pub oci_platform: Option<String>,
    /// Proxy URL applied to the in-VM registry client
    /// (sets HTTP_PROXY and HTTPS_PROXY).
    #[serde(default)]
    #[schema(example = "http://192.168.127.254:3128")]
    pub proxy: Option<String>,
    /// Comma-separated NO_PROXY list of hosts/CIDRs that bypass the proxy.
    #[serde(default)]
    #[schema(example = "127.0.0.1,localhost,.internal")]
    pub no_proxy: Option<String>,
}

/// Pull image response.
#[derive(Debug, Serialize, ToSchema)]
pub struct PullImageResponse {
    /// Information about the pulled image.
    pub image: ImageInfo,
}

// ============================================================================
// Logs Types
// ============================================================================

/// Query parameters for the stop endpoint.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct StopQuery {
    /// Seconds the workload gets to exit after its stop signal before it is
    /// killed, instead of the machine's stop timeout; 0 kills it at once.
    #[serde(default)]
    #[schema(example = 30)]
    pub timeout: Option<u64>,
}

/// Query parameters for logs endpoint.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LogsQuery {
    /// If true, follow the logs (like tail -f). Default: false.
    #[serde(default)]
    pub follow: bool,
    /// Number of lines to show from the end (like tail -n). Default: all.
    #[serde(default)]
    #[schema(example = 100)]
    pub tail: Option<usize>,
    /// Output format: "raw" (default) or "json" (only emit valid JSON lines).
    #[serde(default)]
    pub format: Option<String>,
    /// Which log: "console" (default), the machine's agent and kernel
    /// console, or "workload", its workload's stdout and stderr, which is
    /// kept across restarts and readable while the machine is stopped.
    #[serde(default)]
    pub source: Option<String>,
    /// Resume from this file offset: the `id` of the last event received.
    /// The SSE `Last-Event-ID` header does the same. Every event of a resumed
    /// read carries the offset just past its line as its `id`.
    #[serde(default)]
    pub after: Option<u64>,
    /// Give every event the offset just past its line as its `id`, so the
    /// read can be resumed with `after`.
    #[serde(default)]
    pub ids: bool,
}

// ============================================================================
// Delete Types
// ============================================================================

/// Query parameters for delete machine endpoint.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct DeleteQuery {
    /// If true, a running guest cannot hold up the delete: its staged mounts
    /// get at most 30 s to synchronize (changes not synchronized by then are
    /// lost) and it is ended without the shutdown handshake. Default: false.
    #[serde(default)]
    pub force: bool,
    /// If true, also delete any clones forked from this machine before removing
    /// it. A fork base cannot be removed while its clones' overlays depend on
    /// its disks; cascade removes those clones first. Default: false.
    #[serde(default)]
    pub cascade: bool,
}

// ============================================================================
// Health Types
// ============================================================================

/// Health check response.
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    /// Health status (e.g., "ok").
    #[schema(example = "ok")]
    pub status: &'static str,
    /// Server version.
    #[schema(example = "0.5.2")]
    pub version: &'static str,
    /// Machine counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machines: Option<MachineCountsResponse>,
    /// Server uptime in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    /// Whether this server runs nested-virtualization machines (started with
    /// `--allow-nested-virt`), so a fleet scheduler can place them here.
    pub nested_virt: bool,
    /// Checkpoint device profiles this engine can read. Capacity, architecture,
    /// CPU features, and runtime compatibility are checked separately.
    pub checkpoint_device_profiles: Vec<&'static str>,
    /// Portable-checkpoint metadata formats understood by the reader.
    pub checkpoint_format_versions: Vec<u32>,
    /// The oldest smolvm release whose running machines this engine branches:
    /// a machine started by that release or a newer one keeps branching after
    /// the engine under it is upgraded to this one.
    #[schema(example = "1.35.0")]
    pub branch_source_floor: &'static str,
    /// Whether the slice the VMs run in has its CPU and memory limits; absent
    /// where this server keeps no such slice. A node whose slice has no
    /// memory cap can lose the whole host to its VMs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm_slice_limits: Option<crate::systemd_scope::VmSliceLimits>,
}

/// Machine counts for health response.
#[derive(Debug, Serialize, ToSchema)]
pub struct MachineCountsResponse {
    /// Total machines in the database.
    pub total: usize,
    /// Currently running machines.
    pub running: usize,
}

/// Live node capacity: current allocations and real utilization across all
/// running machines on this host. Read-only introspection — a fleet control
/// plane (or any operator) polls this to gauge node load. The reporter owns
/// totals/reserved; this endpoint reports only what the runtime itself knows.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapacityResponse {
    /// CPUs allocated to running machines (sum of per-machine cpu requests).
    pub allocated_cpus: u32,
    /// Memory (MB) allocated to running machines.
    pub allocated_memory_mb: u64,
    /// Real fractional CPU load across VM processes (e.g. 2.5 = 2.5 CPUs).
    pub used_cpus: f64,
    /// Real resident memory (MB) across VM processes.
    pub used_memory_mb: u64,
    /// Proportional resident memory (MB) across VM processes. Unlike summed
    /// RSS, this counts clean pages shared by branch siblings only once in the
    /// aggregate. Omitted: `/capacity` sums the kernel's cheap per-process
    /// counters, which carry no PSS, because summing `smaps_rollup` over every
    /// machine outlasts the node-agent's poll. A machine's own usage reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_memory_pss_mb: Option<u64>,
    /// Private resident memory (MB) across VM processes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_memory_private_mb: Option<u64>,
    /// Sum of shared bytes mapped by VM processes (MB). This is a mapping gauge,
    /// not a unique physical-memory total; use `used_memory_pss_mb` for that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_memory_shared_mapped_mb: Option<u64>,
    /// Effective memory ceiling (MB) available to this runtime, constrained by
    /// finite cgroup-v2 ancestors where applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_memory_total_mb: Option<u64>,
    /// Effective memory currently available (MB) to this runtime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_memory_available_mb: Option<u64>,
    /// Host memory (MB) a branch must leave free on this node. A branch of N
    /// children is refused unless `host_memory_available_mb`, less
    /// `branch_growth_owed_mb`, covers this plus
    /// `N * (branch_child_overhead_mb + branch_child_growth_fraction * the
    /// source's guest RAM)` plus any fresh RAM generation it copies.
    /// Omitted when branch memory admission is off or host memory is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_reserve_mb: Option<u64>,
    /// Boot overhead (MB) branch admission charges per child on this node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_child_overhead_mb: Option<u64>,
    /// Share of a child's guest RAM (0..=1) branch admission charges per child
    /// on top of `branch_child_overhead_mb`, for the pages it dirties later.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_child_growth_fraction: Option<f64>,
    /// Growth (MB) branch admission has promised running branch children and
    /// they have not yet taken: each child's charge less its private memory
    /// now. Branch admission holds it back from `host_memory_available_mb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_growth_owed_mb: Option<u64>,
    /// Real disk (GB) consumed by VM storage + overlay files.
    pub used_disk_gb: u64,
    /// Disk space (bytes) the node's incremental checkpoint store held at its
    /// last retention run. Omitted until one has run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_store_bytes: Option<u64>,
    /// Opaque id minted once per serve process. It changes iff the serve restarts
    /// — the signal the control uses to detect that this node's warm pool (and any
    /// in-memory VM state) was wiped, so it can prune the now-stale pool records.
    #[serde(default)]
    pub boot_id: String,
    /// CUDA devices currently visible to this runtime. Omitted when NVML is
    /// unavailable, no CUDA device is visible, or the latest sample failed.
    /// Device ordinals use the same CUDA-visible ordering as
    /// `SMOLVM_CUDA_DEVICE` and fork-pool admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_devices: Option<Vec<CudaDeviceCapacity>>,
}

/// Live capacity and identity for one host CUDA device.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CudaDeviceCapacity {
    /// CUDA-visible ordinal used to assign a machine or pool to this device.
    pub ordinal: u32,
    /// Stable NVIDIA GPU or MIG UUID.
    pub uuid: String,
    /// Device model reported by NVML.
    pub name: String,
    /// Current streaming-multiprocessor utilization percentage.
    pub utilization_percent: f64,
    /// Current device-memory usage in MiB.
    pub memory_used_mib: u64,
    /// Current free device memory in MiB.
    pub memory_free_mib: u64,
    /// Total device-memory capacity in MiB.
    pub memory_total_mib: u64,
}

// ============================================================================
// Error Types
// ============================================================================

/// API error response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiErrorResponse {
    /// Error message.
    #[schema(example = "machine 'test' not found")]
    pub error: String,
    /// Error code.
    #[schema(example = "NOT_FOUND")]
    pub code: String,
}

// ============================================================================
// Machine Types
// ============================================================================
/// A named volume for a machine to mount.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NamedVolumeSpec {
    /// The volume's name (letters, digits, `-`, `_`, `.`), within the
    /// request's namespace if it has one. Made at first start if there is none.
    #[schema(example = "pgdata")]
    pub name: String,
    /// Where the machine mounts it.
    #[schema(example = "/data")]
    pub target: String,
    /// Mount it read-only.
    #[serde(default)]
    pub read_only: bool,
    /// The size to make the volume if it does not exist, in GiB: what the
    /// machine sees and so the most it can fill. Only what is written is
    /// stored. Left out, the store's large default. A volume that exists
    /// keeps its size.
    #[serde(default)]
    pub size_gb: Option<u64>,
}

/// Request to create a new machine.
///
/// `deny_unknown_fields`: create carries the machine's security posture
/// (`allowedCidrs`, `allowedHosts`, `credentials`, `networkBackend`), and a
/// misspelled or mis-cased entry used to be dropped silently, yielding a
/// machine with wider network access than the caller asked for. Same rule as
/// `ExecRequest`, and it applies to the nested specs too, so a typo inside
/// `restart` or `mounts` is also a hard 400.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateMachineRequest {
    /// Machine name. Auto-generated if omitted.
    #[serde(default)]
    #[schema(example = "my-vm")]
    pub name: Option<String>,
    /// Number of vCPUs.
    #[serde(default)]
    #[schema(example = 4)]
    pub cpus: Option<u8>,
    /// Memory in MiB.
    #[serde(default, rename = "memoryMb")]
    #[schema(example = 8192)]
    pub mem: Option<u32>,
    /// Host mounts to attach.
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Account filesystems to mount before the workload starts.
    #[serde(default)]
    pub filesystems: Vec<FilesystemMountSpec>,
    /// Guest paths kept on the machine's storage disk instead of its overlay
    /// root, like Docker's anonymous volume `-v /var/lib/docker` (the CLI's
    /// `-v PATH` with no host side). Put a nested container engine's data root
    /// here so it can use overlayfs instead of falling back to vfs.
    #[serde(default)]
    #[schema(example = json!(["/var/lib/docker", "/var/lib/containerd"]))]
    pub disk_volumes: Vec<String>,
    /// Named volumes the machine mounts: disks kept in the host's volume
    /// store, which outlive the machine (the CLI's `-v NAME:/path`). Linux
    /// hosts with a volume store set. With `from` or `registryRef`, only for an
    /// artifact that names no volumes of its own, or a checkpoint that names
    /// one at the same path: the machine's volume there is then a new one of
    /// this name with what the checkpoint's holds, and is not deleted with it.
    #[serde(default)]
    pub volumes: Vec<NamedVolumeSpec>,
    /// The namespace the machine's volumes are in: the tenant it belongs to.
    /// A volume named NAME is kept as NAMESPACE.NAME, so no name one
    /// namespace gives is another's volume. A host that serves more than one
    /// tenant requires it. Lower-case letters and digits.
    #[serde(default)]
    pub volume_namespace: Option<String>,
    /// Keep the machine's storage disk on this volume, in the request's
    /// namespace, instead of in a file on the host (the CLI's
    /// `--storage-volume`): its image, what its workload changes and
    /// `/workspace` are then in the volume store, and a machine created with
    /// the same volume on another host has them. Made at the machine's
    /// storage size if there is none of this name. With `from`, only for an
    /// artifact that names no volumes of its own, or a checkpoint that keeps
    /// its disk in the volume store: the machine's disk is then a new volume of
    /// this name with what the checkpoint's holds, and is not deleted with it.
    #[serde(default)]
    pub storage_volume: Option<String>,
    /// Have the machine's first start take its volumes from a host that still
    /// has them (see `takeVolumes` on start). For a machine being made again
    /// because the host it ran on is gone. Refused for a machine with no
    /// volumes.
    #[serde(default)]
    pub take_volumes: bool,
    /// Port mappings (host:guest).
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// Outbound access: the cloud API's policy (`blocked`, `open`, or
    /// `allowCidrs` with the hosts and CIDRs it may reach), or the older
    /// `true`/`false`. Only TCP/UDP, not ICMP (ping).
    #[serde(default)]
    #[schema(value_type = Option<MachineNetwork>)]
    pub network: NetworkSetting,
    /// Enable GPU acceleration (Vulkan via virtio-gpu).
    #[serde(default)]
    pub gpu: bool,
    /// Legacy CUDA requests are rejected. The virtual device is local-only.
    #[serde(default)]
    pub cuda: bool,
    /// Expose the host's virtualization extensions so the guest can run its own
    /// VMs (nested KVM). Refused with 403 unless the server runs with
    /// `--allow-nested-virt`; it hands the guest the host kernel's nested-KVM
    /// code, so enable it only for trusted workloads.
    #[serde(default)]
    pub nested_virt: bool,
    /// Leave `/workspace` to the image: bind no storage-disk workspace there and
    /// make no `/workspace` link, for a tool that manages `/workspace` itself
    /// (syncs a folder into it or mounts its own disk there). The CLI's
    /// `--no-workspace`.
    #[serde(default)]
    pub no_workspace: bool,
    /// Legacy graph capture requests are rejected.
    #[serde(default)]
    pub auto_graph: bool,
    /// Workload entrypoint. With `cmd`, overrides the image's (or the
    /// `.smolmachine` artifact's) own entrypoint+cmd, matching the CLI's
    /// `machine create -- <command>` precedence. Empty = use the image's.
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Workload command run when the machine starts (see `entrypoint`).
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Expose the guest's Docker daemon socket to the host as a Unix socket in
    /// the VM data dir, so a host client can drive it with `DOCKER_HOST=unix://…`.
    /// Off by default.
    #[serde(default)]
    pub docker_socket: bool,
    /// Signal sent to the workload when the machine stops, so it can save its
    /// state and exit: a name such as `SIGINT` or `SIGRTMIN+3`, or a number.
    /// Default `SIGTERM`.
    #[serde(default)]
    #[schema(example = "SIGINT")]
    pub stop_signal: Option<String>,
    /// Seconds the workload gets to exit after its stop signal before it is
    /// killed. Default 10, at most 300.
    #[serde(default)]
    #[schema(example = 30)]
    pub stop_timeout_secs: Option<u64>,
    /// Storage disk size in GiB (default: 20).
    #[serde(default)]
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB (default: 10).
    #[serde(default)]
    pub overlay_gb: Option<u64>,
    /// Host block I/O engine. `sync` is the default; `async` is opt-in.
    #[serde(default)]
    pub block_io: Option<crate::data::resources::BlockIoEngine>,
    /// When guest disk writes must reach the host's disk: `full` (default)
    /// or `deferred`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_durability: Option<crate::data::resources::DiskDurability>,
    /// Shared cache disk: a base from the server's cache disk directory,
    /// mounted through the machine's own copy-on-write layer. Not allowed when
    /// restoring a checkpoint, which keeps the disks it was captured with.
    #[serde(default)]
    pub cache_disk: Option<CacheDiskSpec>,
    /// Allowed egress CIDR ranges.
    #[serde(default)]
    pub allowed_cidrs: Option<Vec<String>>,
    /// Ordered host-enforced L4 egress rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub egress_rules: Vec<smolvm_protocol::EgressRule>,
    /// Allowed egress hostnames (and their subdomains); DNS answers for these
    /// names are learned into the egress allow-list.
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
    /// Credential bindings substituted by the host on the way out (see
    /// `ResourceSpec::credentials`). Placeholders replace the values in the
    /// workload environment; the request never carries a credential value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub credentials: Option<smolvm_protocol::CredentialPolicy>,
    /// Extra CA roots the machine trusts beside the public ones, as PEM
    /// certificates (the content, never a path on the server; at most 2 MiB).
    /// They are appended to the guest's CA bundle (`/run/smolvm/ca-bundle.pem`,
    /// which `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and similar then name).
    /// They do not extend the credential interceptor's upstream trust.
    /// Anything but certificates, such as a private key, is
    /// refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_ca_roots: Option<String>,
    /// Network backend: `tsi` (outbound-only) or `virtio-net`.
    ///
    /// When omitted, machines created through the API default to `virtio-net`:
    /// the server configures a guest host-service (the rollout ingress), and
    /// published `ports`, egress policies and fleet mode need virtio-net too.
    /// (`tsi` is the default only for outbound-only machines launched outside
    /// `smolvm serve`.) Set `tsi` explicitly for the lighter outbound-only
    /// backend; published `ports` require `virtio-net` (TSI has no inbound
    /// path), so that combination is rejected.
    #[serde(default)]
    pub network_backend: Option<crate::network::NetworkBackend>,
    /// IPv4 subnet the guest link is drawn from (virtio-net only), e.g.
    /// `10.200.0.0/30`. The gateway and the guest's resolver take the first host
    /// address and the guest the second. Omit for the default `100.96.0.0/30`,
    /// which collides with Tailscale or carrier NAT running inside the guest.
    #[serde(default)]
    #[schema(example = "10.200.0.0/30")]
    pub guest_subnet: Option<String>,
    /// Restart policy configuration.
    #[serde(default)]
    pub restart: Option<RestartSpec>,
    /// OCI image reference (e.g., "alpine:latest"), or a `docker save` / OCI
    /// archive or rootfs directory under the server's `--local-image-dir`.
    /// Mutually exclusive with `from`.
    #[serde(default)]
    pub image: Option<String>,
    /// Path to a `.smolmachine` or `.checkpoint` artifact. Creates from
    /// pre-packed layers or restores the artifact's captured live state.
    /// Mutually exclusive with `image`.
    #[serde(default)]
    pub from: Option<String>,
    /// Registry reference to a .smolmachine artifact (e.g., "myapp:v1").
    /// Pulls from the registry before creating the VM.
    /// Mutually exclusive with `image` and `from`.
    #[serde(default)]
    pub registry_ref: Option<String>,
    /// Bearer credential (an OCI Distribution `identity_token`) to present when
    /// pulling `registry_ref`. The control plane supplies a short-lived,
    /// tenant-scoped token here so a node can fetch a tenant's private
    /// `.smolmachine`. Takes precedence over any persisted registry credential.
    #[serde(default)]
    pub registry_identity_token: Option<String>,
    /// Brokered P2P blob peers: node base URLs (`https://<addr>:<port>`) supplied
    /// by the control plane. On a cache miss the layer blob is fetched from a
    /// peer's `GET /p2p/blob/<digest>` (over node→node mTLS) before the registry.
    /// Empty (the default) ⇒ registry-only, byte-for-byte as before.
    #[serde(default)]
    pub blob_peers: Vec<String>,
    /// Secret refs attached to the machine. Resolved at every
    /// subsequent exec against the host's env/files. Rejected unless empty;
    /// accepted — `from_env`/`from_file` on the API surface would let
    /// an untrusted caller exfiltrate the server process's env or
    /// read arbitrary host files; use the CLI `machine create` path
    /// for those source kinds.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub secrets: RequestSecretRefs,
    /// Environment variables for the machine's workload (init commands and the
    /// entrypoint), by name. For `from`/`registry_ref` machines these layer on
    /// top of the artifact manifest's env; a request variable wins on name
    /// collision. A list of `{name, value}` is also accepted.
    #[serde(default, deserialize_with = "env_vars")]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub env: Vec<EnvVar>,
    /// Working directory for the machine's workload. Overrides the artifact
    /// manifest's workdir when set.
    #[serde(default)]
    pub workdir: Option<String>,
    /// What the machine runs, as the cloud API names it: an OCI image or a
    /// `.smolmachine` artifact by reference. Instead of `image` or
    /// `registryRef`.
    #[serde(default)]
    pub source: Option<MachineSource>,
    /// The machine's size, as the cloud API names it. Instead of `cpus`,
    /// `memoryMb`, `storageGb` and `diskDurability`.
    #[serde(default)]
    pub resources: Option<MachineResources>,
    /// The workload command, overriding the image's entrypoint: a list, or one
    /// string run with `sh -lc`. Instead of `entrypoint`.
    #[serde(default, deserialize_with = "optional_command_argv")]
    #[schema(value_type = Option<CommandSpec>)]
    pub command: Option<Vec<String>>,
    /// Labels to find and group machines by: at most 32; keys 1-63 chars of
    /// `[a-z0-9]([a-z0-9._/-]*[a-z0-9])?`, values up to 255 chars.
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// A create's outbound access: the cloud API's policy, or the older flag.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum NetworkSetting {
    /// The older `true`/`false`.
    Flag(bool),
    /// The cloud API's policy.
    Policy(MachineNetwork),
}

impl Default for NetworkSetting {
    fn default() -> Self {
        NetworkSetting::Flag(false)
    }
}

impl NetworkSetting {
    /// Whether the machine gets outbound access at all.
    pub fn enabled(&self) -> bool {
        match self {
            NetworkSetting::Flag(enabled) => *enabled,
            NetworkSetting::Policy(MachineNetwork::Blocked) => false,
            NetworkSetting::Policy(_) => true,
        }
    }
}

/// What a machine runs, as the cloud API names it.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum MachineSource {
    /// An OCI image.
    Image {
        /// The image reference.
        reference: String,
        /// CPU architecture; this node runs its own.
        #[serde(default)]
        arch: Option<String>,
    },
    /// A `.smolmachine` artifact in a registry.
    Smolmachine {
        /// The artifact reference.
        reference: String,
        /// CPU architecture; this node runs its own.
        #[serde(default)]
        arch: Option<String>,
    },
    /// A checkpoint: restored with `PUT .../checkpoint`, never created.
    Checkpoint {
        /// The checkpoint's id.
        reference: String,
        /// CPU architecture.
        #[serde(default)]
        arch: Option<String>,
    },
}

/// A machine's size, as the cloud API names it.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineResources {
    /// vCPUs.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Memory in MiB.
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Storage disk size in GiB.
    #[serde(default)]
    pub disk_gb: Option<u64>,
    /// When guest disk writes must reach the host's disk.
    #[serde(default)]
    pub disk_durability: Option<crate::data::resources::DiskDurability>,
}

fn optional_command_argv<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<Vec<String>>, D::Error> {
    command_argv(de).map(Some)
}

impl CreateMachineRequest {
    /// Fold the cloud API's fields (`source`, `resources`, `command`, a
    /// network policy) into the ones the create path reads, refusing a request
    /// that says the same thing both ways differently.
    pub fn fold_cloud_shape(&mut self) -> Result<(), String> {
        if let Some(source) = self.source.take() {
            if self.image.is_some() || self.from.is_some() || self.registry_ref.is_some() {
                return Err("give `source` or `image`/`from`/`registryRef`, not both".into());
            }
            match source {
                MachineSource::Image { reference, .. } => self.image = Some(reference),
                MachineSource::Smolmachine { reference, .. } => self.registry_ref = Some(reference),
                MachineSource::Checkpoint { .. } => {
                    return Err(
                        "a checkpoint is restored with PUT /api/v1/machines/{name}/checkpoint, \
                         not created"
                            .into(),
                    )
                }
            }
        }
        if let Some(resources) = self.resources.take() {
            fn fold<T: PartialEq + Copy + std::fmt::Debug>(
                slot: &mut Option<T>,
                value: Option<T>,
                names: &str,
            ) -> Result<(), String> {
                match (*slot, value) {
                    (Some(a), Some(b)) if a != b => {
                        Err(format!("{names} disagree ({a:?} and {b:?})"))
                    }
                    (None, Some(b)) => {
                        *slot = Some(b);
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
            let cpus = resources
                .cpus
                .map(|cpus| {
                    u8::try_from(cpus).map_err(|_| format!("resources.cpus {cpus} is too many"))
                })
                .transpose()?;
            fold(&mut self.cpus, cpus, "cpus and resources.cpus")?;
            fold(
                &mut self.mem,
                resources.memory_mb,
                "memoryMb and resources.memoryMb",
            )?;
            fold(
                &mut self.storage_gb,
                resources.disk_gb,
                "storageGb and resources.diskGb",
            )?;
            fold(
                &mut self.disk_durability,
                resources.disk_durability,
                "diskDurability and resources.diskDurability",
            )?;
        }
        if let Some(command) = self.command.take() {
            if !self.entrypoint.is_empty() {
                return Err("give `command` or `entrypoint`, not both".into());
            }
            self.entrypoint = command;
        }
        if let NetworkSetting::Policy(policy) = &self.network {
            match policy {
                MachineNetwork::Blocked | MachineNetwork::Open => {}
                MachineNetwork::AllowCidrs { cidrs, hosts } => {
                    if cidrs.is_empty() && hosts.is_empty() {
                        return Err(
                            "allowCidrs network mode requires at least one CIDR or host".into()
                        );
                    }
                    if self.allowed_cidrs.is_some() || self.allowed_hosts.is_some() {
                        return Err(
                            "give an allowCidrs `network` or `allowedCidrs`/`allowedHosts`, not both".into(),
                        );
                    }
                    self.allowed_cidrs = (!cidrs.is_empty()).then(|| cidrs.clone());
                    self.allowed_hosts = (!hosts.is_empty()).then(|| hosts.clone());
                }
            }
        }
        Ok(())
    }
}

/// Machine status information.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MachineInfo {
    /// Set on a start whose VM booted but whose image workload failed to
    /// launch: the machine is reachable by exec, but its server is not running.
    /// The start is not refused, so a caller that needs the workload must check
    /// this; a later start retries the launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_error: Option<String>,
    /// Maximum number of backing layers across storage, overlay and cache disks.
    /// Measured on machine detail requests; omitted when unavailable. A raw or
    /// standalone disk has depth zero. This is not the branch generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_chain_depth: Option<usize>,
    /// Process identity for conditional live mutations; absent when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<crate::agent::live_resize::RuntimeIdentity>,
    /// Machine name.
    #[schema(example = "my-vm")]
    pub name: String,
    /// Resolved workload image, used to bind registry credentials to its host.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "registry.example.com/team/app:latest")]
    pub image: Option<String>,
    /// Current state ("created", "running", "stopped").
    #[schema(example = "running")]
    pub state: String,
    /// Why the host put the machine in this state when it was not the user:
    /// a branch child the memory pressure guard paused says so here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    /// Number of vCPUs.
    #[schema(example = 2)]
    pub cpus: u8,
    /// Memory in MiB.
    #[serde(rename = "memoryMb")]
    #[schema(example = 1024)]
    pub mem: u32,
    /// Process ID (if running).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 12345)]
    pub pid: Option<i32>,
    /// Configured mounts (with virtiofs tags for container use).
    pub mounts: Vec<MountInfo>,
    /// Configured port mappings.
    pub ports: Vec<PortSpec>,
    /// Whether outbound network access is enabled.
    pub network: bool,
    /// Whether Vulkan/graphics GPU acceleration is enabled for this machine.
    pub gpu: bool,
    /// Whether the machine was created with the retired CUDA backend.
    pub cuda: bool,
    /// Network backend the machine runs (`tsi` or `virtio-net`). Echoes back
    /// what `create` accepted; omitted when `create` left it unset (the
    /// launch then picks the contextual default — `virtio-net` under
    /// `smolvm serve`, with ports, or with an egress policy; `tsi` otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_backend: Option<crate::network::NetworkBackend>,
    /// Allowed egress CIDRs. Omitted when unrestricted; an empty list denies all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_cidrs: Option<Vec<String>>,
    /// Ordered host-enforced L4 egress rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub egress_rules: Vec<smolvm_protocol::EgressRule>,
    /// Allowed egress hostnames. Omitted when unset. Echoes back what `create` accepted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    /// Storage disk size in GiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 20)]
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 2)]
    pub overlay_gb: Option<u64>,
    /// Guest paths kept on the machine's storage disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_volumes: Vec<String>,
    /// Host block I/O engine used by this machine.
    pub block_io: crate::data::resources::BlockIoEngine,
    /// When this machine's guest disk writes must reach the host's disk.
    pub disk_durability: crate::data::resources::DiskDurability,
    /// The machine's shared cache disk, its base named by file name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_disk: Option<CacheDiskSpec>,
    /// Whether this machine can be branched as it is: how it was launched while
    /// it runs (a plain-created machine started with `branchable` is one, a
    /// branchable-created one started plain is not), else whether an ordinary
    /// start launches it as a branch source.
    pub branchable: bool,
    /// Legacy alias for `branchable`.
    pub forkable: bool,
    /// Immediate parent machine when this machine was created by branching.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_machine: Option<String>,
    /// Planned runnable CUDA child count used for automatic capacity budgeting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cuda_branch_pool_size: Option<u32>,
    /// Legacy alias for `cuda_branch_pool_size`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cuda_fork_pool_size: Option<u32>,
    /// Explicit logical CUDA memory limit per source/child session, in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cuda_vram_limit_mib: Option<u64>,
    /// True while this child is an already-booted clean slot parked at the
    /// workload branchpoint and available for one assignment.
    pub branchpoint_held: bool,
    /// Legacy alias for `branchpoint_held`.
    pub forkpoint_held: bool,
    /// Cumulative guest-outbound (egress) bytes since boot, for billing. Present
    /// only for virtio-net machines that have reported a value; omitted for TSI
    /// or machines that haven't flushed yet. Surfaced the same way `storage_gb`
    /// is, so the control plane reads both from the machine list.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 1048576)]
    pub egress_bytes: Option<u64>,
    /// Matches against the operator's egress watchlist (`smolvm serve
    /// --egress-watchlist`), and stratum handshakes under the built-in label
    /// `stratum` (a miner logging in to its pool, whatever the pool), and
    /// `tls-unreadable` for a TLS opening whose server name cannot be read
    /// and `dns-unreadable` for a DNS query whose question cannot be read
    /// while a watchlist is attached, grouped by label and destination, latest
    /// first. Omitted when there are none. Recorded by the host-side network stack the
    /// guest cannot reach, for virtio-net machines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_signals: Option<Vec<crate::agent::EgressSignal>>,
    /// CPU limit in force on the running VMM, in milli-CPUs across all vCPUs,
    /// set with `PUT /machines/{name}/cpu-limit` and reapplied on every later
    /// launch until cleared. Omitted when none is set or the machine is stopped.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 200)]
    pub cpu_limit_millicpus: Option<u32>,
    /// Open TCP flows of a running virtio-net machine, from the host-side
    /// network stack's flow table, refreshed about every 15 s. Omitted for TSI
    /// machines, stopped machines, and a summary older than two minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_flows: Option<crate::agent::EgressFlowSummary>,
    /// Pressure stall information from inside the guest
    /// (`/proc/pressure/{cpu,memory,io}`), refreshed about every 15 s: how
    /// much of the time tasks waited for CPU, memory or IO, which the host's
    /// view of the VMM process cannot tell. Omitted for stopped machines,
    /// before the first sample, for a guest kernel without PSI, and for a
    /// sample older than two minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pressure: Option<crate::agent::GuestPressure>,
    /// Host-minted identity of this launch, as carried by mediated egress
    /// decisions (`machineId`), so a decider can map flows to the machine up
    /// front. Present only while a mediated-egress machine is running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mediation_machine_id: Option<String>,
    /// Every start must bind an egress interceptor
    /// (`egressInterceptor.address` and `.token`), and a resume without one is
    /// refused. Cleared by `noEgressInterceptor` on `POST .../egress`.
    pub egress_interceptor_required: bool,
    /// Every start must bind the interceptor over the versioned mediated
    /// protocol; a legacy binding is refused.
    pub mediated_egress_required: bool,
    /// Consumed CPU-seconds (user+system) of the machine's CURRENT VMM process,
    /// sampled live from the host. Resets to 0 on a VM restart — it's a stateless
    /// snapshot; the control plane accumulates a durable total from it. Omitted
    /// for stopped machines (no live process to sample).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 42)]
    pub cpu_seconds: Option<u64>,
    /// Same consumed CPU but in MILLISECONDS — sub-second precision so consumers
    /// integrating this don't quantize a barely-busy process up to a whole second.
    /// Derived from the same nanosecond sample as `cpu_seconds`. Omitted for
    /// stopped machines (no live process to sample).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 42830)]
    pub cpu_millis: Option<u64>,
    /// Current resident memory (RSS) of the machine's VMM process, in MiB, sampled
    /// live from the host. Unlike CPU this is an instantaneous gauge (not a
    /// counter); the control plane integrates it over time for active-memory
    /// billing. Omitted for stopped machines (no live process to sample).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 128)]
    pub rss_mb: Option<u64>,
    /// Proportional resident memory (PSS) in MiB. Summing this across branch
    /// siblings accounts shared clean pages once instead of once per sibling.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 72)]
    pub pss_mb: Option<u64>,
    /// Private resident memory in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 48)]
    pub private_memory_mb: Option<u64>,
    /// Shared memory mapped by this VMM in MiB. This is not a unique physical
    /// total when summed; use PSS for physical accounting.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 384)]
    pub shared_memory_mapped_mb: Option<u64>,
    /// Actual host disk consumed by this machine's data dir, in MiB (real blocks of
    /// the sparse disk images, not provisioned capacity). An instantaneous gauge the
    /// control integrates over time for active-disk billing, measured at most every
    /// 30 seconds. Omitted when the data dir can't be read or is still being
    /// measured for the first time.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 256)]
    pub disk_used_mb: Option<u64>,
    /// Creation timestamp (seconds since Unix epoch).
    pub created_at: u64,
    /// Labels: metadata to find and group machines by, as the cloud API
    /// answers them.
    pub labels: std::collections::BTreeMap<String, String>,
}

/// One egress denial: the machine's egress policy refused an outbound
/// connect or sendto. These are the machine's only record of blocked
/// traffic, read from the VMM's log.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EgressDenialInfo {
    /// Denial time (RFC 3339, microsecond precision), or empty when the
    /// log line carried no parseable timestamp.
    #[schema(example = "2026-08-13T02:31:05.123456Z")]
    pub timestamp: String,
    /// The refused operation: `connect` (TCP) or `sendto` (UDP).
    #[schema(example = "connect")]
    pub operation: String,
    /// The destination the guest tried to reach.
    #[schema(example = "93.184.215.14:443")]
    pub dest: String,
}

impl From<crate::agent::EgressDenial> for EgressDenialInfo {
    fn from(d: crate::agent::EgressDenial) -> Self {
        Self {
            timestamp: d.timestamp,
            operation: d.operation,
            dest: d.dest,
        }
    }
}

/// Egress denial events response.
#[derive(Debug, Serialize, ToSchema)]
pub struct EgressEventsResponse {
    /// Denials oldest-first, capped by the `limit` query parameter.
    pub events: Vec<EgressDenialInfo>,
}

/// One host-observed mediated egress decision.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MediationDecisionEvent {
    /// Unix epoch milliseconds when the decision was recorded.
    pub timestamp_ms: u64,
    /// Host-minted identity for this VM launch.
    pub machine_id: String,
    /// Host-minted identity of the branch source, or all zeros.
    pub parent_id: String,
    /// TCP, UDP, ICMP, or DNS.
    pub transport: String,
    /// Allow, deny, or redirect.
    pub action: String,
    /// Guest-requested destination or DNS hostname.
    pub destination: String,
    /// Local policy, broker decision, or broker unavailability.
    pub reason: String,
}

/// Bounded list of mediated egress decisions.
#[derive(Debug, Serialize, ToSchema)]
pub struct MediationEventsResponse {
    /// Events oldest-first, capped by the `limit` query parameter.
    pub events: Vec<MediationDecisionEvent>,
}

/// List machines response.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListMachinesResponse {
    /// List of machines.
    pub machines: Vec<MachineInfo>,
}

/// Generic delete response.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeleteResponse {
    /// Name of deleted resource.
    #[schema(example = "my-machine")]
    pub deleted: String,
}

/// Generic start response.
#[derive(Debug, Serialize, ToSchema)]
pub struct StartResponse {
    /// Identifier of started resource.
    #[schema(example = "abc123")]
    pub started: String,
}

/// Generic stop response.
#[derive(Debug, Serialize, ToSchema)]
pub struct StopResponse {
    /// Identifier of stopped resource.
    #[schema(example = "abc123")]
    pub stopped: String,
}

// ============================================================================
// Resize Types
// ============================================================================

/// Request to resize running CPU, RAM, or disk resources.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResizeMachineRequest {
    /// Stable operation identity for safe retries; requires expectedRuntime.
    #[serde(default)]
    pub operation_id: Option<String>,
    /// Refuse growth if this observed runtime has exited or been replaced.
    #[serde(default)]
    pub expected_runtime: Option<crate::agent::live_resize::RuntimeIdentity>,
    /// Total usable RAM allocation in MiB (live growth, optional).
    #[serde(default, rename = "memoryMb")]
    pub mem: Option<u32>,
    /// Target online CPU count; shrinking requires a compatible Linux runtime and agent.
    #[serde(default)]
    pub cpus: Option<u8>,
    /// Storage disk size in GiB (expand only, optional).
    #[serde(default, rename = "diskGb", alias = "storageGb")]
    #[schema(example = 50)]
    pub storage_gb: Option<u64>,
    /// Overlay disk size in GiB (expand only, optional).
    #[serde(default)]
    #[schema(example = 20)]
    pub overlay_gb: Option<u64>,
}

/// Request to replace a machine's published ports.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetPortsRequest {
    /// The machine's published ports, the whole set; an empty list removes
    /// them all. A running machine takes TCP changes now; its UDP ports stay
    /// as they are until it stops.
    pub ports: Vec<PortSpec>,
}

/// Request to set or clear a running machine's live CPU limit.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetCpuLimitRequest {
    /// Host CPU the machine's VMM may use, in milli-CPUs across all its vCPUs
    /// (200 = a fifth of one CPU), from 1 to vCPUs × 1000. `null` clears the
    /// limit back to one CPU per vCPU. Required: an empty body is refused.
    /// The guest still sees all its vCPUs, and the limit holds for every later
    /// launch of the machine until cleared.
    #[schema(example = 200, required = true, nullable = true)]
    #[serde(deserialize_with = "present_or_null")]
    pub millicpus: Option<u32>,
}

/// Deserialize a field that must be present but may be `null`. Unlike a plain
/// `Option`, a missing field is an error rather than `None`.
fn present_or_null<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Query string for `POST /machines/{name}/start`.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct StartMachineQuery {
    /// Start as a branch source: back the guest RAM with a memfd (copy-on-write
    /// cloneable) and expose a control socket so the machine can later be branched
    /// with `POST /machines/{name}/branches`. Linux/x86_64 keeps the source running;
    /// other hosts retain it as the frozen copy-on-write base.
    #[serde(default, rename = "branchable", alias = "forkable")]
    pub forkable: bool,
    /// Number of runnable CUDA children planned for this source. Supplying it
    /// enables branchable launch and transparent pre-initialization VRAM
    /// budgeting for cache-sizing frameworks.
    #[serde(default, rename = "branchPoolSize", alias = "forkPoolSize")]
    pub fork_pool_size: Option<u32>,
    /// Explicit logical VRAM limit per source/child session, in MiB.
    #[serde(default, rename = "cudaVramLimitMib")]
    pub cuda_vram_limit_mib: Option<u64>,
}

impl StartMachineQuery {
    /// Take the start options a caller put in the JSON body as well as the
    /// query string. Either may ask for a branchable start; a value set in
    /// the query string wins over the body's.
    pub fn with_body(self, body: &StartMachineRequest) -> Self {
        Self {
            forkable: self.forkable || body.branchable,
            fork_pool_size: self.fork_pool_size.or(body.branch_pool_size),
            cuda_vram_limit_mib: self.cuda_vram_limit_mib.or(body.cuda_vram_limit_mib),
        }
    }
}

/// Credentials for the registry a machine's image lives in.
///
/// Supplied per-start rather than stored on the machine record: a customer's
/// registry password must not be written to node disk, and the caller (the
/// control plane) already re-sends it on every dispatch. The username is
/// conventional for token-style credentials (`token`, `oauth2accesstoken`,
/// a GitHub PAT username); what matters is the password.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistryAuthSpec {
    /// Registry username.
    pub username: String,
    /// Registry password, token, or PAT.
    pub password: String,
}

// Hand-written so a credential can never reach a log line through `{:?}` on a
// request struct — the derived Debug would print the password verbatim.
impl std::fmt::Debug for RegistryAuthSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAuthSpec")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl From<RegistryAuthSpec> for crate::registry::RegistryAuth {
    fn from(s: RegistryAuthSpec) -> Self {
        Self {
            username: s.username,
            password: s.password,
        }
    }
}

/// Optional body for `POST /machines/{name}/start`.
///
/// Entirely optional so an older caller that sends no body keeps working
/// unchanged — the route accepted only a query string before this existed.
///
/// Deliberately NOT `deny_unknown_fields`: the test below pins the contract
/// that unrelated JSON deserializes to "no credentials", so an older control
/// plane sending a newer body keeps starting machines.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartMachineRequest {
    /// Credentials for the image's registry, used for THIS start only.
    ///
    /// Takes precedence over any registry credentials configured on the node,
    /// which are operator-level and therefore cannot be per-tenant. Without
    /// this, a private image on a third-party registry (a customer's own
    /// `ghcr.io/<org>/<img>`) has no way to authenticate and the in-guest pull
    /// fails with an opaque DENIED.
    #[serde(default)]
    pub registry_auth: Option<RegistryAuthSpec>,

    /// External host egress interceptor for this start. The token remains on
    /// the API server only and is never written to the machine record.
    #[serde(default)]
    pub egress_interceptor: Option<ExternalInterceptorSpec>,

    /// Start as a branch source; the same as the `branchable` query parameter,
    /// so a caller that puts its start options in the body is not ignored.
    #[serde(default, alias = "forkable")]
    pub branchable: bool,

    /// Take the machine's volumes for this start from a host that still has
    /// them (the CLI's `--take-volumes`). For a host that is gone: what it
    /// had not sent to the store is lost, except what a volume's log beyond
    /// that host holds, which is played first. Refused for a machine that
    /// mounts no volumes.
    #[serde(default)]
    pub take_volumes: bool,

    /// The `branchPoolSize` query parameter, accepted in the body too.
    #[serde(default, alias = "forkPoolSize")]
    pub branch_pool_size: Option<u32>,

    /// The `cudaVramLimitMib` query parameter, accepted in the body too.
    #[serde(default)]
    pub cuda_vram_limit_mib: Option<u64>,
}

/// Optional body for `POST /machines/{name}/resume`.
/// No body or `{}` preserves the existing behavior for unmediated machines.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResumeMachineRequest {
    /// Per-launch host interceptor, validated as on start. Credentials are
    /// never saved in the machine record or its checkpoint.
    #[serde(default)]
    pub egress_interceptor: Option<ExternalInterceptorSpec>,
}

/// Host interceptor binding supplied in a machine start or resume request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExternalInterceptorSpec {
    /// Loopback listener address, for example `127.0.0.1:43123`.
    #[schema(value_type = String)]
    pub address: std::net::SocketAddr,
    /// Authentication token shared with the interceptor, as 64 hex digits.
    #[serde(deserialize_with = "deserialize_interceptor_token")]
    #[schema(value_type = String)]
    pub token: crate::secrets::Secret,
    /// Use the versioned mediated protocol with host-minted launch identity.
    #[serde(default)]
    pub mediated: bool,
}

fn deserialize_interceptor_token<'de, D>(
    deserializer: D,
) -> Result<crate::secrets::Secret, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(crate::secrets::Secret::new)
}

impl ExternalInterceptorSpec {
    /// Decode the token supplied by the caller into the launch protocol type.
    pub fn endpoint(&self) -> Result<smolvm_protocol::InterceptEndpoint, &'static str> {
        let mut token = [0; smolvm_protocol::intercept::TOKEN_LEN];
        if hex::decode_to_slice(self.token.expose(), &mut token).is_err() || token == [0; 32] {
            return Err("egressInterceptor.token must contain 64 nonzero hex digits");
        }
        Ok(smolvm_protocol::InterceptEndpoint {
            addr: self.address,
            token,
        })
    }
}
/// Request to replace a machine's credential bindings (`PUT /api/v1/machines/{name}/credential-bindings`).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CredentialBindingsRequest {
    /// The machine's bindings after the change: kept ones keep their placeholders, added ones get new ones, and any
    /// left out are removed.
    #[schema(value_type = Vec<Object>)]
    pub credentials: Vec<smolvm_protocol::credentials::CredentialBinding>,
}

/// What a bindings change did.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CredentialBindingsResponse {
    /// The machine's binding names now.
    pub bindings: Vec<String>,
    /// The running machine uses them from its next request.
    pub live: bool,
    /// The machine runs but booted without bindings: they apply from its next start.
    pub at_next_start: bool,
    /// Bindings a `live` machine did not take because its guest agent could not trust the CA they need: they apply
    /// from its next start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred: Vec<String>,
}

/// Values for a machine's credential bindings, by binding name.
///
/// Held in the server's memory only — never written to the machine record,
/// a checkpoint or disk — and applied at the machine's next boot (start,
/// resume or restore). A server restart forgets them, so supply them again
/// before each start. A machine whose bindings came in over this API resolves
/// them from here and nowhere else.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CredentialValuesRequest {
    /// Binding name → value. Replaces whatever was supplied before; empty
    /// clears it.
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, String>,
}

/// Most children one batch branch makes, as the cloud API allows.
pub const MAX_BRANCH_BATCH: u32 = 64;

/// Request to branch a running source into many children in one call, as the
/// cloud API takes it. All or nothing: if any child fails, every child made is
/// deleted.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ForkBatchRequest {
    /// Explicit child names. When non-empty, its length is the batch size and
    /// `count` is ignored; otherwise children are named `{namePrefix}-{n}`,
    /// skipping names already taken.
    #[serde(default)]
    pub names: Vec<String>,
    /// Number of children to branch (1 to 64). Ignored when `names` is given.
    #[serde(default)]
    pub count: u32,
    /// Prefix for children named by `count`; the source's name by default.
    #[serde(default)]
    pub name_prefix: Option<String>,
    /// Let every child become another branch source.
    #[serde(default)]
    pub branchable: bool,
    /// Keep the source paused as a reusable branch base, as for one branch.
    #[serde(default)]
    pub freeze_source: bool,
    /// Keep the source's machine-id in every child, as for one branch.
    #[serde(default)]
    pub keep_machine_id: bool,
    /// Labels for every child; the source's labels when omitted.
    #[serde(default)]
    pub labels: Option<std::collections::BTreeMap<String, String>>,
    /// Inbound port forwards for every child; fresh host ports when empty, so
    /// siblings do not collide.
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// Taken for the cloud API's sake: a node places nothing, so it is unused.
    #[serde(default)]
    pub expected_busy_cpus: Option<f64>,
    /// Taken for the cloud API's sake: a node places nothing, so it is unused.
    #[serde(default)]
    pub wait_for_capacity_seconds: Option<u64>,
}

/// The children of a batch branch, in request order.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForkBatchResponse {
    /// The children made.
    pub clones: Vec<MachineInfo>,
}

/// Request to branch a running, branchable source machine into a new child.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ForkRequest {
    /// Name for the new child machine.
    #[schema(example = "clone-1")]
    pub name: String,
    /// Materialize the restored child as a new branch source so it can be
    /// branched again. This pays one eager guest-memory copy at child boot;
    /// descendants remain copy-on-write.
    #[serde(default, rename = "branchable", alias = "forkable")]
    pub forkable: bool,
    /// Pin the clone's inbound port forwards. Without this, the golden's
    /// forwards are remapped to freshly-allocated host ports so the clone does
    /// not collide with the still-running golden or sibling clones.
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    /// Share the golden's loaded CUDA weights with this clone instead of
    /// copying them (one base copy in VRAM across sibling clones). Correct when
    /// the base stays frozen (LoRA/QLoRA fine-tuning, inference).
    #[serde(default)]
    pub share_weights: bool,
    /// Wait for the workload's standard forkpoint before snapshotting, then
    /// release the clone only after identity and fork parameters are installed.
    #[serde(default)]
    pub wait_ready: bool,
    /// Keep the clone parked at the inherited forkpoint as an already-booted
    /// pool slot. Implies `waitReady`; release it exactly once through the
    /// fork-release endpoint after assigning job-specific parameters.
    #[serde(default)]
    pub hold: bool,
    /// Keep the source paused as a reusable branch base.
    #[serde(default)]
    pub freeze_source: bool,
    /// Keep the source's `/etc/machine-id` (and dbus id) in the clone instead
    /// of minting a fresh one. Hostname, SSH host keys and cloud-init state are
    /// still re-minted. For same-tenant fan-out whose tools key a per-machine
    /// cache by machine id (Nx names its cache database after it), so a warm
    /// source's cache stays visible in every clone.
    #[serde(default)]
    pub keep_machine_id: bool,
    /// Maximum seconds to wait for the golden workload's forkpoint. Defaults
    /// to 240 when `waitReady` or `hold` is enabled.
    #[serde(default)]
    pub ready_timeout_secs: Option<u64>,
    /// Per-fork parameters as KEY=VALUE strings. Delivered to the clone at
    /// `/etc/smolvm/fork-env` (dotenv format) for the already-running workload
    /// to read, and merged into the clone's env for later exec sessions.
    #[serde(default)]
    pub env: Vec<String>,
    /// Per-fork secrets as `SecretRef`s (host env var / absolute file). Merged
    /// into the clone's persisted `secret_refs`, overriding same-named refs
    /// inherited from the golden — so each clone gets its OWN secrets, resolved
    /// fresh on every `exec`, never written to the overlay/artifact or a guest
    /// file, and isolated from the golden and sibling clones. This is the
    /// fork-safe path: unlike `env`, the plaintext never lands at rest.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub secrets: RequestSecretRefs,
    /// Labels set on the child over the ones inherited from the source.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub labels: std::collections::BTreeMap<String, String>,
    /// How many branch requests for this source the caller is sending at
    /// once, this one included. Requests for one source that are queued
    /// together share one checkpoint of it; a caller that sends a batch as
    /// separate requests says so here, and the first to arrive waits a moment
    /// for the others instead of taking a checkpoint for itself alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = 8)]
    pub siblings: Option<u32>,
    /// Names for the clones the child gets of its source's volumes, by where
    /// the source mounts each (`/` for the machine's own disk), in the source
    /// volume's namespace. A volume named here is the caller's: deleting the
    /// child leaves it in the store, so the child can move to another host
    /// with it. A clone not named here is deleted with the child.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub volume_names: std::collections::BTreeMap<String, String>,
}

/// Preferred public name for [`ForkRequest`].
pub type BranchRequest = ForkRequest;

/// Assignment for one already-booted held fork slot.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ForkReleaseRequest {
    /// Job-specific KEY=VALUE parameters. A value replaces a same-named value
    /// installed while provisioning the slot.
    #[serde(default)]
    pub env: Vec<String>,
}

/// Preferred public name for [`ForkReleaseRequest`].
pub type BranchReleaseRequest = ForkReleaseRequest;

// ============================================================================
// Automatic fork-pool types
// ============================================================================

/// Request to create an automatically replenished pool of held fork workers.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateForkPoolRequest {
    /// Stable pool name.
    #[schema(example = "grpo-rollouts")]
    pub name: String,
    /// Existing running branchable machine whose workload is at the branch point.
    #[serde(rename = "source", alias = "golden")]
    #[schema(example = "policy-source")]
    pub golden: String,
    /// Number of clean workers kept booted and ready.
    #[schema(example = 8)]
    pub desired_ready: u32,
    /// Optional maximum number of simultaneously active leases.
    #[serde(default)]
    pub max_active: Option<u32>,
    /// Automatically calibrate resident CUDA leases. Defaults on for shared
    /// CUDA pools when omitted; set false for full residency.
    #[serde(default)]
    pub auto_admission: Option<bool>,
    /// Share immutable CUDA allocations with the golden and sibling workers.
    #[serde(default)]
    pub share_weights: bool,
    /// Keep the source paused while this pool is replenished from its checkpoint.
    #[serde(default)]
    pub freeze_source: bool,
    /// Maximum seconds to wait for the golden workload forkpoint.
    #[serde(default)]
    pub ready_timeout_secs: Option<u64>,
    /// Default seconds an acquired worker may run without a heartbeat.
    #[serde(default)]
    pub lease_ttl_secs: Option<u64>,
}

/// Preferred public name for [`CreateForkPoolRequest`].
pub type CreateBranchPoolRequest = CreateForkPoolRequest;

/// Query parameters for deleting a fork pool.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct DeleteForkPoolQuery {
    /// Cancel active leases and delete their workers as well.
    #[serde(default)]
    pub force: bool,
}

/// Preferred public name for [`DeleteForkPoolQuery`].
pub type DeleteBranchPoolQuery = DeleteForkPoolQuery;

/// Request to change a pool's clean-worker target.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ResizeForkPoolRequest {
    /// New number of clean workers to keep booted and ready.
    pub desired_ready: u32,
}

/// Preferred public name for [`ResizeForkPoolRequest`].
pub type ResizeBranchPoolRequest = ResizeForkPoolRequest;

/// Current size and lifecycle state of an automatic fork pool.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForkPoolInfo {
    /// Stable pool name.
    pub name: String,
    /// Branchable source machine.
    pub source: String,
    /// Legacy alias for `source`.
    pub golden: String,
    /// Configured clean-worker target.
    pub desired_ready: u32,
    /// Whether this pool keeps its source paused for repeated branches.
    pub freeze_source: bool,
    /// Optional simultaneous active-lease limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_active: Option<u32>,
    /// Whether lease residency is calibrated automatically.
    pub auto_admission: bool,
    /// Current dynamic resident limit when automatic admission is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_active_limit: Option<u32>,
    /// Aggregate dynamic resident limit shared by pools on this CUDA device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_device_limit: Option<u32>,
    /// Host CUDA device inherited from the pool golden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cuda_device_ordinal: Option<u32>,
    /// Human-readable reason for the current automatic limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission_reason: Option<String>,
    /// True while the controller is comparing resident levels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission_calibrating: Option<bool>,
    /// Latest utilization of this pool's CUDA device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_utilization_percent: Option<f64>,
    /// Latest memory use on this pool's CUDA device in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_memory_used_mib: Option<u64>,
    /// Memory capacity of this pool's CUDA device in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_memory_total_mib: Option<u64>,
    /// Latest host CPU busy percentage used by admission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_cpu_percent: Option<f64>,
    /// Whether immutable CUDA allocations are shared.
    pub share_weights: bool,
    /// Default lease heartbeat duration.
    pub lease_ttl_secs: u64,
    /// Workers still being forked and booted.
    pub provisioning: u32,
    /// Clean held workers immediately available for acquisition.
    pub ready: u32,
    /// Workers durably claimed while guest release is in progress.
    pub activating: u32,
    /// Workers currently owned by active leases.
    pub active: u32,
    /// Workers being destroyed before replacement or pool deletion.
    pub retiring: u32,
    /// True after asynchronous deletion has begun.
    pub deleting: bool,
    /// Unix timestamp when the pool was created.
    pub created_at: u64,
}

/// Preferred public name for [`ForkPoolInfo`].
pub type BranchPoolInfo = ForkPoolInfo;

/// List response for automatic fork pools.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ListForkPoolsResponse {
    /// All pools on this node.
    pub pools: Vec<ForkPoolInfo>,
}

/// Preferred public name for [`ListForkPoolsResponse`].
pub type ListBranchPoolsResponse = ListForkPoolsResponse;

/// Request to acquire one clean worker from a fork pool.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcquireForkLeaseRequest {
    /// Retry key unique within the pool. Repeating it returns the same lease.
    #[schema(example = "rollout-batch-42-worker-3")]
    pub idempotency_key: String,
    /// Job-specific KEY=VALUE parameters installed before the workload runs.
    #[serde(default)]
    pub env: Vec<String>,
    /// Small files written atomically under `/workspace` before the workload is
    /// released. The entire worker is discarded if any file cannot be staged.
    #[serde(default)]
    pub files: Vec<ForkLeasePayloadFile>,
    /// Optional lease duration override for this worker.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Keep the lease activating until the workload calls `smolvm-worker-ready`.
    #[serde(default)]
    pub await_worker_ready: bool,
    /// Optional readiness timeout in seconds; defaults to 240 when enabled. The
    /// acquisition request can remain open for this duration, so clients must use
    /// a longer request deadline.
    #[serde(default)]
    pub worker_ready_timeout_secs: Option<u64>,
    /// Optional fused-rollout access granted only to this lease's executor and policy.
    #[serde(default)]
    pub rollout_access: Option<RolloutLeaseAccess>,
    /// Wait up to this many seconds for a clean worker when none is ready,
    /// instead of failing with 503 right away. Defaults to 0 (no wait). The
    /// acquisition request can remain open for this duration, so clients must
    /// use a longer request deadline.
    #[serde(default)]
    pub wait_secs: Option<u64>,
}

/// Preferred public name for [`AcquireForkLeaseRequest`].
pub type AcquireBranchLeaseRequest = AcquireForkLeaseRequest;

/// A bounded group of ordinary fork-pool lease requests.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcquireForkLeaseBatchRequest {
    /// Independent lease requests. Each item retains its normal idempotency semantics;
    /// at most 32 items may wait for workload readiness in one call.
    pub leases: Vec<AcquireForkLeaseRequest>,
}

/// Preferred public name for [`AcquireForkLeaseBatchRequest`].
pub type AcquireBranchLeaseBatchRequest = AcquireForkLeaseBatchRequest;

/// One ordered result from a fork-pool lease batch.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForkLeaseBatchItemResponse {
    /// Retry key from the submitted lease request.
    pub idempotency_key: String,
    /// Activated worker lease when acquisition succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<ForkLeaseInfo>,
    /// Stable API error category when this item failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Human-readable failure for this item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Preferred public name for [`ForkLeaseBatchItemResponse`].
pub type BranchLeaseBatchItemResponse = ForkLeaseBatchItemResponse;

/// Ordered results from a bounded fork-pool lease batch.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcquireForkLeaseBatchResponse {
    /// One result per submitted lease request, in input order.
    pub leases: Vec<ForkLeaseBatchItemResponse>,
}

/// Preferred public name for [`AcquireForkLeaseBatchResponse`].
pub type AcquireBranchLeaseBatchResponse = AcquireForkLeaseBatchResponse;

/// Least-privilege fused-rollout scope injected into one pool worker.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RolloutLeaseAccess {
    /// Existing rollout executor this worker may call.
    pub executor: String,
    /// Logical policy this worker may publish, generate, and retire.
    pub policy: String,
}

/// One file staged into a held worker before lease activation.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForkLeasePayloadFile {
    /// Relative path below `/workspace`, such as `jobs/episode.json`.
    #[schema(example = "jobs/episode.json")]
    pub path: String,
    /// Standard base64-encoded file contents.
    #[schema(example = "eyJlcGlzb2RlIjo0Mn0K")]
    pub data_base64: String,
    /// Optional Unix permission bits in decimal; defaults to 420 (`0644`).
    #[serde(default)]
    #[schema(example = 420)]
    pub mode: Option<u32>,
}

/// Preferred public name for [`ForkLeasePayloadFile`].
pub type BranchLeasePayloadFile = ForkLeasePayloadFile;

impl std::fmt::Debug for ForkLeasePayloadFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForkLeasePayloadFile")
            .field("path", &self.path)
            .field("data_base64", &"<redacted>")
            .field("mode", &self.mode)
            .finish()
    }
}

/// Public state of one one-shot fork worker lease.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForkLeaseInfo {
    /// Opaque lease identifier used for heartbeat and completion.
    pub id: String,
    /// Pool that supplied the worker.
    pub pool: String,
    /// Machine name usable with existing exec, file, and log APIs.
    pub machine: String,
    /// Lease state: activating, active, completed, expired, failed, or cancelled.
    pub state: String,
    /// Unix timestamp when the lease was acquired.
    pub created_at: u64,
    /// Unix timestamp after which a missing heartbeat retires the worker.
    pub expires_at: u64,
    /// Activation failure, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Preferred public name for [`ForkLeaseInfo`].
pub type BranchLeaseInfo = ForkLeaseInfo;

#[cfg(test)]
mod deny_unknown_field_tests {
    #[test]
    fn cpu_limit_requires_millicpus_and_null_clears() {
        let set: SetCpuLimitRequest = serde_json::from_str(r#"{"millicpus":200}"#).unwrap();
        assert_eq!(set.millicpus, Some(200));
        let clear: SetCpuLimitRequest = serde_json::from_str(r#"{"millicpus":null}"#).unwrap();
        assert_eq!(clear.millicpus, None);
        assert!(serde_json::from_str::<SetCpuLimitRequest>("{}").is_err());
        assert!(serde_json::from_str::<SetCpuLimitRequest>(r#"{"millicpus":-1}"#).is_err());
        assert!(serde_json::from_str::<SetCpuLimitRequest>(r#"{"millicpus":1,"cpus":2}"#).is_err());
    }

    /// An exec boots a stopped machine unless the caller opts out; the opt-out
    /// is what lets a readiness probe reach a machine without waking it.
    #[test]
    fn exec_auto_start_defaults_on_and_can_be_turned_off() {
        let default: ExecRequest = serde_json::from_str(r#"{"command":["true"]}"#).unwrap();
        assert!(default.auto_start);
        let off: ExecRequest =
            serde_json::from_str(r#"{"command":["true"],"autoStart":false}"#).unwrap();
        assert!(!off.auto_start);
    }

    use super::*;

    /// The correct camelCase `timeoutSecs` deserializes and applies.
    /// `user` is accepted on both exec and ephemeral run, and is absent by
    /// default so every existing client keeps working. `deny_unknown_fields`
    /// on these types is what makes an older serve REJECT the field instead of
    /// silently running as the wrong account, so this is the contract both
    /// the control plane and the CLI rely on.
    #[test]
    fn exec_and_run_requests_carry_an_optional_user() {
        let exec: ExecRequest = serde_json::from_value(
            serde_json::json!({"command": ["id", "-u"], "user": "1000:1000"}),
        )
        .unwrap();
        assert_eq!(exec.user.as_deref(), Some("1000:1000"));
        let bare: ExecRequest =
            serde_json::from_value(serde_json::json!({"command": ["id", "-u"]})).unwrap();
        assert_eq!(bare.user, None);
        let run: RunRequest = serde_json::from_value(
            serde_json::json!({"image": "alpine", "command": ["id", "-u"], "user": "app"}),
        )
        .unwrap();
        assert_eq!(run.user.as_deref(), Some("app"));
    }

    #[test]
    fn exec_request_accepts_camelcase_timeout() {
        let req: ExecRequest = serde_json::from_value(
            serde_json::json!({"command": ["sleep", "30"], "timeoutSecs": 5}),
        )
        .expect("camelCase timeoutSecs should parse");
        assert_eq!(req.timeout_secs, Some(5));
    }

    /// A mis-cased safety field is REJECTED, not silently dropped — otherwise an
    /// untrusted command runs with no timeout because the caller wrote
    /// `timeout_secs`. This is the regression this test guards.
    #[test]
    fn exec_request_rejects_snake_case_timeout() {
        let err = serde_json::from_value::<ExecRequest>(
            serde_json::json!({"command": ["sleep", "30"], "timeout_secs": 5}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("timeout_secs"),
            "error should name the offending field: {err}"
        );
    }

    /// Any unknown field is a hard error, not ignored.
    #[test]
    fn run_request_rejects_unknown_field() {
        assert!(serde_json::from_value::<RunRequest>(
            serde_json::json!({"image": "alpine", "command": ["true"], "bogus": 1})
        )
        .is_err());
    }

    /// The #1503 repro: `allowed_cidrs` in snake_case on create used to be
    /// dropped silently, so the caller asked for a restricted machine and got
    /// one with open egress. Now it is a 400 naming the field.
    #[test]
    fn create_request_rejects_snake_case_security_fields() {
        let err = serde_json::from_value::<CreateMachineRequest>(serde_json::json!({
            "name": "sandbox", "image": "alpine", "network": true,
            "allowed_cidrs": ["10.0.0.0/8"]
        }))
        .unwrap_err();
        assert!(err.to_string().contains("allowed_cidrs"), "{err}");

        // Fields nested under a struct that is not part of the request are
        // rejected too, instead of the whole object being ignored.
        assert!(
            serde_json::from_value::<CreateMachineRequest>(serde_json::json!({
                "name": "sandbox", "image": "alpine",
                "resources": {"networkBackend": "tsi"}
            }))
            .is_err()
        );

        // Typos inside nested specs are also hard errors.
        assert!(
            serde_json::from_value::<CreateMachineRequest>(serde_json::json!({
                "name": "sandbox", "image": "alpine",
                "restart": {"policee": "always"}
            }))
            .is_err()
        );
    }

    /// Start stays lenient on purpose: its own contract test pins that an
    /// older control plane sending unrelated fields keeps starting machines.
    /// This records the asymmetry so a future sweep does not flip it blindly.
    #[test]
    fn start_request_still_ignores_unknown_fields() {
        let req: StartMachineRequest =
            serde_json::from_value(serde_json::json!({"somethingElse": 1})).unwrap();
        assert!(req.registry_auth.is_none());
    }
}

#[cfg(test)]
mod registry_auth_tests {
    use super::*;

    /// A registry password must never be printable via `Debug`.
    ///
    /// `StartMachineRequest` is exactly the kind of struct that ends up in a
    /// `tracing::debug!(?req)` during a future debugging session, and the
    /// derived Debug would put a customer's PAT straight into the node's
    /// journal — which is shipped to Cloud Logging and retained.
    #[test]
    fn debug_never_prints_the_password() {
        let spec = RegistryAuthSpec {
            username: "bhbryant".into(),
            password: "ghp_super_secret_value".into(),
        };
        let shown = format!("{spec:?}");
        assert!(
            !shown.contains("ghp_super_secret_value"),
            "password leaked into Debug output: {shown}"
        );
        assert!(shown.contains("<redacted>"), "got: {shown}");
        // The username is not a secret and stays visible for debugging.
        assert!(shown.contains("bhbryant"));

        // And it must stay redacted when nested in the request struct.
        let req = StartMachineRequest {
            registry_auth: Some(spec),
            ..Default::default()
        };
        assert!(!format!("{req:?}").contains("ghp_super_secret_value"));
    }

    /// The body is optional and additive: absent, empty, or unrelated JSON all
    /// deserialize to "no credentials", so an older control plane that sends
    /// nothing keeps starting machines exactly as before.
    #[test]
    fn body_is_optional_and_backwards_compatible() {
        let empty: StartMachineRequest = serde_json::from_str("{}").unwrap();
        assert!(empty.registry_auth.is_none());
        assert!(empty.egress_interceptor.is_none());

        let unrelated: StartMachineRequest =
            serde_json::from_str(r#"{"somethingElse":1}"#).unwrap();
        assert!(unrelated.registry_auth.is_none());

        let with_auth: StartMachineRequest =
            serde_json::from_str(r#"{"registryAuth":{"username":"token","password":"pat"}}"#)
                .unwrap();
        let auth = with_auth.registry_auth.expect("registryAuth parsed");
        assert_eq!(auth.username, "token");
        assert_eq!(auth.password, "pat");
    }

    #[test]
    fn api_interceptor_token_is_validated_and_redacted() {
        let token = "0123456789abcdef".repeat(4);
        let body =
            format!(r#"{{"egressInterceptor":{{"address":"127.0.0.1:43123","token":"{token}"}}}}"#);
        let request: StartMachineRequest = serde_json::from_str(&body).unwrap();
        assert!(!format!("{request:?}").contains(&token));
        let endpoint = request.egress_interceptor.unwrap().endpoint().unwrap();
        assert_eq!(endpoint.addr, "127.0.0.1:43123".parse().unwrap());
        assert_ne!(endpoint.token, [0; smolvm_protocol::intercept::TOKEN_LEN]);

        let invalid: StartMachineRequest = serde_json::from_str(
            r#"{"egressInterceptor":{"address":"127.0.0.1:43123","token":"short"}}"#,
        )
        .unwrap();
        assert!(invalid.egress_interceptor.unwrap().endpoint().is_err());
    }

    /// Converting into the protocol type preserves both fields verbatim — a
    /// silent truncation here would authenticate as the wrong principal.
    #[test]
    fn converts_to_the_protocol_credential_unchanged() {
        let a: crate::registry::RegistryAuth = RegistryAuthSpec {
            username: "oauth2accesstoken".into(),
            password: "p:with:colons".into(),
        }
        .into();
        assert_eq!(a.username, "oauth2accesstoken");
        assert_eq!(a.password, "p:with:colons");
    }

    #[test]
    fn legacy_fork_request_preserves_uncoordinated_behavior() {
        let request: ForkRequest = serde_json::from_value(serde_json::json!({
            "name": "clone-1"
        }))
        .unwrap();
        assert!(!request.wait_ready);
        assert!(!request.hold);
        assert!(!request.freeze_source);
        assert_eq!(request.ready_timeout_secs, None);
    }

    #[test]
    fn branch_and_pool_accept_freeze_source() {
        let branch: ForkRequest = serde_json::from_value(serde_json::json!({
            "name": "child-1", "freezeSource": true
        }))
        .unwrap();
        assert!(branch.freeze_source);
        assert_eq!(serde_json::to_value(branch).unwrap()["freezeSource"], true);

        let pool: CreateForkPoolRequest = serde_json::from_value(serde_json::json!({
            "name": "workers", "source": "base", "desiredReady": 2,
            "freezeSource": true
        }))
        .unwrap();
        assert!(pool.freeze_source);
    }

    #[test]
    fn branch_requests_accept_new_and_legacy_branchable_names() {
        let branch: ForkRequest = serde_json::from_value(serde_json::json!({
            "name": "child-1",
            "branchable": true
        }))
        .unwrap();
        assert!(branch.forkable);

        let legacy: ForkRequest = serde_json::from_value(serde_json::json!({
            "name": "child-2",
            "forkable": true
        }))
        .unwrap();
        assert!(legacy.forkable);

        let serialized = serde_json::to_value(branch).unwrap();
        assert_eq!(serialized["branchable"], true);
        assert!(serialized.get("forkable").is_none());
    }

    #[test]
    fn start_query_accepts_new_and_legacy_branchable_names() {
        let branch: StartMachineQuery =
            serde_json::from_value(serde_json::json!({"branchable": true})).unwrap();
        assert!(branch.forkable);

        let legacy: StartMachineQuery =
            serde_json::from_value(serde_json::json!({"forkable": true})).unwrap();
        assert!(legacy.forkable);

        let branch_pool: StartMachineQuery =
            serde_json::from_value(serde_json::json!({"branchPoolSize": 8})).unwrap();
        assert_eq!(branch_pool.fork_pool_size, Some(8));

        let legacy_pool: StartMachineQuery =
            serde_json::from_value(serde_json::json!({"forkPoolSize": 4})).unwrap();
        assert_eq!(legacy_pool.fork_pool_size, Some(4));
    }

    #[test]
    fn exec_takes_the_cloud_shape_and_the_older_one_alike() {
        let cloud: ExecRequest = serde_json::from_value(serde_json::json!({
            "command": "echo hi",
            "cwd": "/srv",
            "timeoutSeconds": 5,
            "env": {"B": "2", "A": "1"},
            "stream": true
        }))
        .unwrap();
        assert_eq!(cloud.command, ["sh", "-lc", "echo hi"]);
        assert_eq!(cloud.workdir.as_deref(), Some("/srv"));
        assert_eq!(cloud.timeout_secs, Some(5));
        assert_eq!(
            EnvVar::to_tuples(&cloud.env),
            [
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "2".to_string())
            ]
        );
        assert!(cloud.stream);

        let older: ExecRequest = serde_json::from_value(serde_json::json!({
            "command": ["echo", "hi"],
            "workdir": "/srv",
            "timeoutSecs": 5,
            "env": [{"name": "A", "value": "1"}]
        }))
        .unwrap();
        assert_eq!(older.command, ["echo", "hi"]);
        assert_eq!(older.workdir.as_deref(), Some("/srv"));
        assert_eq!(older.timeout_secs, Some(5));
        assert_eq!(
            EnvVar::to_tuples(&older.env),
            [("A".to_string(), "1".to_string())]
        );
        assert!(!older.stream);

        // Still strict: a misspelled safety field, an empty shell line and a
        // malformed env are refused, not dropped.
        for body in [
            serde_json::json!({"command": ["true"], "timeout_seconds": 5}),
            serde_json::json!({"command": "  "}),
            serde_json::json!({"command": ["true"], "env": "A=1"}),
            serde_json::json!({"command": 7}),
        ] {
            assert!(
                serde_json::from_value::<ExecRequest>(body.clone()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn exec_sessions_take_the_cloud_names_and_the_older_ones_alike() {
        let cloud: CreateExecSessionRequest = serde_json::from_value(serde_json::json!({
            "command": "make",
            "cwd": "/src",
            "timeoutSeconds": 60,
            "waitSeconds": 10,
            "env": {"CI": "1"}
        }))
        .unwrap();
        let older: CreateExecSessionRequest = serde_json::from_value(serde_json::json!({
            "command": ["sh", "-lc", "make"],
            "workdir": "/src",
            "timeoutSecs": 60,
            "waitSecs": 10,
            "env": [{"name": "CI", "value": "1"}]
        }))
        .unwrap();
        for req in [&cloud, &older] {
            assert_eq!(req.command, ["sh", "-lc", "make"]);
            assert_eq!(req.workdir.as_deref(), Some("/src"));
            assert_eq!((req.timeout_secs, req.wait_secs), (Some(60), Some(10)));
            assert_eq!(
                EnvVar::to_tuples(&req.env),
                [("CI".to_string(), "1".to_string())]
            );
        }
    }

    #[test]
    fn a_create_in_the_cloud_shape_folds_into_the_fields_the_create_path_reads() {
        let mut cloud: CreateMachineRequest = serde_json::from_value(serde_json::json!({
            "name": "web",
            "source": {"type": "image", "reference": "alpine:3.20", "arch": "arm64"},
            "resources": {"cpus": 2, "memoryMb": 1024, "diskGb": 30},
            "command": "python3 -m http.server",
            "network": {"mode": "allowCidrs", "cidrs": ["10.0.0.0/8"], "hosts": ["pypi.org"]},
            "env": {"MODE": "prod"},
            "labels": {"team": "web"}
        }))
        .unwrap();
        cloud.fold_cloud_shape().unwrap();
        assert_eq!(cloud.image.as_deref(), Some("alpine:3.20"));
        assert_eq!(
            (cloud.cpus, cloud.mem, cloud.storage_gb),
            (Some(2), Some(1024), Some(30))
        );
        assert_eq!(cloud.entrypoint, ["sh", "-lc", "python3 -m http.server"]);
        assert!(cloud.network.enabled());
        assert_eq!(cloud.allowed_cidrs, Some(vec!["10.0.0.0/8".to_string()]));
        assert_eq!(cloud.allowed_hosts, Some(vec!["pypi.org".to_string()]));
        assert_eq!(
            EnvVar::to_tuples(&cloud.env),
            [("MODE".to_string(), "prod".to_string())]
        );
        assert_eq!(cloud.labels.get("team").map(String::as_str), Some("web"));

        let mut older: CreateMachineRequest = serde_json::from_value(serde_json::json!({
            "name": "web", "image": "alpine:3.20", "cpus": 2, "memoryMb": 1024, "network": true,
            "registryRef": null, "env": [{"name": "MODE", "value": "prod"}]
        }))
        .unwrap();
        older.fold_cloud_shape().unwrap();
        assert!(older.network.enabled());
        assert_eq!((older.cpus, older.mem), (Some(2), Some(1024)));

        let smolmachine = |v: serde_json::Value| {
            let mut req: CreateMachineRequest = serde_json::from_value(v).unwrap();
            req.fold_cloud_shape().map(|()| req)
        };
        let req = smolmachine(serde_json::json!({"source": {"type": "smolmachine", "reference": "smolmachines.com/app:v1"}, "network": {"mode": "blocked"}})).unwrap();
        assert_eq!(req.registry_ref.as_deref(), Some("smolmachines.com/app:v1"));
        assert!(!req.network.enabled());

        for (body, why) in [
            (
                serde_json::json!({"source": {"type": "image", "reference": "a"}, "image": "b"}),
                "both sources",
            ),
            (
                serde_json::json!({"source": {"type": "checkpoint", "reference": "ck"}}),
                "a checkpoint",
            ),
            (
                serde_json::json!({"command": ["a"], "entrypoint": ["b"]}),
                "command and entrypoint",
            ),
            (
                serde_json::json!({"cpus": 2, "resources": {"cpus": 4}}),
                "disagreeing cpus",
            ),
            (
                serde_json::json!({"resources": {"cpus": 300}}),
                "too many cpus",
            ),
            (
                serde_json::json!({"network": {"mode": "allowCidrs"}}),
                "an empty allow list",
            ),
            (
                serde_json::json!({"network": {"mode": "allowCidrs", "cidrs": ["1.1.1.1/32"]}, "allowedCidrs": ["2.2.2.2/32"]}),
                "two allow lists",
            ),
        ] {
            assert!(smolmachine(body).is_err(), "{why} must be refused");
        }
        assert!(serde_json::from_value::<CreateMachineRequest>(
            serde_json::json!({"network": {"mode": "wide"}})
        )
        .is_err());
    }
}

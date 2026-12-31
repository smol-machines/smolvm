//! Protocol types for smolvm host-guest communication.
//!
//! This crate defines the wire protocol for vsock communication between
//! the smolvm host and the guest agent (smolvm-agent).
//!
//! # Protocol Overview
//!
//! Communication uses JSON-encoded messages over vsock. Each message is
//! prefixed with a 4-byte big-endian length header.
//!
//! ```text
//! +----------------+-------------------+
//! | Length (4 BE)  | JSON payload      |
//! +----------------+-------------------+
//! ```

#![deny(missing_docs)]

use serde::{Deserialize, Serialize};

/// One S3-compatible bucket to mount inside the workload container.
///
/// Structured rather than a shell command: the agent mounts it natively, so
/// nothing has to be installed in the image and no command is interpolated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct S3Volume {
    /// Service endpoint, e.g. `https://s3.us-east-1.amazonaws.com` or a
    /// self-hosted `http://minio:9000`.
    pub endpoint: String,
    /// Region used for request signing.
    pub region: String,
    /// Bucket to mount.
    pub bucket: String,
    /// Optional key prefix, so a mount can expose one sub-tree of a bucket.
    #[serde(default)]
    pub prefix: String,
    /// Absolute path inside the container where the bucket appears.
    pub mountpoint: String,
    /// Mount read-only; the kernel then rejects writes before they reach us.
    #[serde(default)]
    pub read_only: bool,
    /// Access key. Absent (with the secret) means anonymous access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    /// Secret key paired with `access_key_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    /// Session token, when temporary credentials are in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// Not a bucket but a filesystem of the account: `bucket` is its name,
    /// `endpoint` the account's API and `session_token` the machine's pass to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filesystem: bool,
}

/// Guest support for owned container TCP listener discovery and raw app connections.
pub const CONTAINER_APP_PORTS_CAPABILITY: &str = "container-app-ports-v1";

/// Key the containerd shim adds to a pod mount in the OCI spec it sends the
/// guest: the mounts the host had below the mount's source, outermost first,
/// each `{"path": <relative to the mount>, "readOnly": <bool>}`.
pub const POD_MOUNT_SUBMOUNTS_KEY: &str = "smolvmSubmounts";

pub mod auto_ports;
pub mod binary_stream;
pub mod container_session;
pub mod credentials;
pub mod disk_volume;
pub mod egress_rule;
pub mod forkpoint;
pub mod guest_env;
pub mod host_pattern;
pub mod image_ref;
pub mod interactive_control;
pub mod intercept;
pub mod mediated_egress;
pub mod publish_socket;
pub mod resolv;
pub mod retry;
pub mod secrets;
pub mod sni;
pub mod tcp_forward;
pub mod workload_target;

pub use credentials::{CredentialBinding, CredentialPolicy};
pub use egress_rule::{EgressRule, FlowTransport, PortRange, RuleAction};
pub use image_ref::{image_repo, normalize_image_ref};
pub use intercept::InterceptEndpoint;
pub use secrets::{SecretRef, SecretSourceKind};
pub use workload_target::{WorkloadTarget, WORKLOAD_TARGET_CAPABILITY};

/// Serde helper for encoding `Vec<u8>` as a base64 string in JSON.
///
/// Without this, serde_json serializes `Vec<u8>` as a JSON array of numbers
/// (e.g., `[104,101,108,108,111]`), which inflates binary data by ~4x.
/// Base64 encoding reduces this to ~1.33x.
pub mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialize `Vec<u8>` as a base64 string.
    pub fn serialize<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(data))
    }

    /// Deserialize a base64 string into `Vec<u8>`.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        STANDARD.decode(&s).map_err(serde::de::Error::custom)
    }
}

/// Protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// The agent can freeze internal filesystems before acknowledging shutdown.
pub const QUIESCED_SHUTDOWN_CAPABILITY: &str = "quiesced-shutdown-v1";
/// Guest supports preparing file access without executing a command from the image.
pub const PREPARE_FILE_ACCESS_CAPABILITY: &str = "prepare-file-access-v1";
/// The agent signals a machine's workload and waits for it to exit before it
/// quiesces storage on shutdown.
pub const GRACEFUL_WORKLOAD_STOP_CAPABILITY: &str = "graceful-workload-stop-v1";
/// The agent forwards a detached workload's stdout and stderr to the host over
/// [`ports::WORKLOAD_LOGS`].
pub const WORKLOAD_LOGS_CAPABILITY: &str = "workload-logs-v1";

/// Signal a machine's workload is sent when the machine stops, unless the
/// machine names another one.
pub const DEFAULT_STOP_SIGNAL: &str = "SIGTERM";
/// Seconds a stopping machine waits for its workload to exit after the stop
/// signal before killing it, unless the machine or the stop names another
/// value.
pub const DEFAULT_STOP_TIMEOUT_SECS: u64 = 10;
/// Longest stop timeout a machine or a stop request may ask for.
pub const MAX_STOP_TIMEOUT_SECS: u64 = 300;

/// Linux signal numbers by name. The guest is always Linux, while the host
/// that validates a stop signal may be macOS, where many numbers differ, so
/// neither side may take them from its own libc.
const LINUX_SIGNALS: &[(&str, i32)] = &[
    ("HUP", 1),
    ("INT", 2),
    ("QUIT", 3),
    ("ILL", 4),
    ("TRAP", 5),
    ("ABRT", 6),
    ("BUS", 7),
    ("FPE", 8),
    ("KILL", 9),
    ("USR1", 10),
    ("SEGV", 11),
    ("USR2", 12),
    ("PIPE", 13),
    ("ALRM", 14),
    ("TERM", 15),
    ("STKFLT", 16),
    ("CHLD", 17),
    ("CONT", 18),
    ("STOP", 19),
    ("TSTP", 20),
    ("TTIN", 21),
    ("TTOU", 22),
    ("URG", 23),
    ("XCPU", 24),
    ("XFSZ", 25),
    ("VTALRM", 26),
    ("PROF", 27),
    ("WINCH", 28),
    ("IO", 29),
    ("PWR", 30),
    ("SYS", 31),
];

/// First real-time signal as glibc numbers it, which is what images'
/// `STOPSIGNAL SIGRTMIN+3` (systemd) means.
const LINUX_SIGRTMIN: i32 = 34;
const LINUX_SIGRTMAX: i32 = 64;

/// The Linux number of a stop signal written as a name (`SIGTERM`, `TERM`,
/// any case), a real-time offset (`SIGRTMIN+3`), or a number (`15`).
pub fn parse_stop_signal(signal: &str) -> Option<i32> {
    let signal = signal.trim();
    if let Ok(number) = signal.parse::<i32>() {
        return (1..=LINUX_SIGRTMAX).contains(&number).then_some(number);
    }
    let upper = signal.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    if let Some(offset) = name.strip_prefix("RTMIN") {
        let offset = match offset.strip_prefix('+') {
            Some(n) => n.parse::<i32>().ok()?,
            None if offset.is_empty() => 0,
            None => return None,
        };
        let number = LINUX_SIGRTMIN.checked_add(offset)?;
        return (number <= LINUX_SIGRTMAX).then_some(number);
    }
    LINUX_SIGNALS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, number)| *number)
}

/// virtiofs tag under which the host exposes the Rosetta 2 Linux runtime to the
/// guest. Shared host↔guest so the launcher's `krun_add_virtiofs` tag and the
/// guest agent's `mount -t virtiofs` source can't drift apart.
pub const ROSETTA_TAG: &str = "rosetta";

/// Phrase in a remote-volume error when the storage service answered and
/// refused the volume (a bad key, a missing bucket). The host matches it to
/// return the failure to the caller instead of as a server error.
pub const REMOTE_VOLUME_REFUSED: &str = "refused the volume";

/// The guest program that serves account filesystems, and its home on the
/// storage disk.
pub const FILESYSTEM_CLIENT: &str = "/usr/local/bin/mighty-client";
/// Where [`FILESYSTEM_CLIENT`] keeps its cache and its unpublished edits.
pub const FILESYSTEM_CLIENT_HOME: &str = "/storage/filesystems";

/// Guest directory the agent mounts virtiofs shares and account filesystems
/// under, for containers to bind.
pub const GUEST_SHARE_ROOT: &str = "/run/smolvm/virtiofs";

/// Name of an account filesystem's mount under [`GUEST_SHARE_ROOT`].
pub fn filesystem_mount_tag(name: &str, read_only: bool) -> String {
    format!("smolvm_fs_{}_{name}", if read_only { "ro" } else { "rw" })
}

/// Guest mount point for the Rosetta 2 Linux runtime. The ptrace wrapper execs
/// `<ROSETTA_GUEST_PATH>/rosetta` (the translator), so this path is baked into
/// both the wrapper and the `binfmt_misc` registration.
pub const ROSETTA_GUEST_PATH: &str = "/mnt/rosetta";

/// virtiofs tag of the host `waypipe` binary shared into the guest.
pub const WAYPIPE_TAG: &str = "waypipe";

/// Guest mount point of the shared host `waypipe` binary.
pub const WAYPIPE_GUEST_PATH: &str = "/mnt/waypipe";

/// The compression both waypipe ends are started with. They must agree, and
/// the default (lz4) is missing from a waypipe built without it; vsock is
/// local, so none.
pub const WAYPIPE_COMPRESS: &str = "--compress=none";

/// Maximum frame size (32 MB - layer exports use chunked streaming).
pub const MAX_FRAME_SIZE: u32 = 32 * 1024 * 1024;

/// Chunk size for streaming layer data (~16 MB raw, ~21 MB as base64 JSON).
pub const LAYER_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Files at or below this size are written with a single `FileWrite`
/// message. Larger files must stream via
/// `FileWriteBegin` + `FileWriteChunk` so no single frame approaches
/// [`MAX_FRAME_SIZE`] (base64 + JSON inflation is ~1.4x).
///
/// Chosen to keep the single-shot frame comfortably under the frame
/// limit while preserving the fast-path latency for small config
/// files / scripts / keys.
pub const FILE_WRITE_SINGLE_SHOT_MAX: usize = 1024 * 1024;

/// Payload bytes per streaming upload chunk. Deliberately small —
/// equal to [`FILE_WRITE_SINGLE_SHOT_MAX`] — so each chunk's encoded
/// frame (~1.4 MB) fits inside typical kernel Unix-socket send
/// buffers (`SO_SNDBUF` defaults on the order of 200–256 KiB but
/// can grow). Larger chunks would force `write_all` to spin waiting
/// for the agent to drain, and any latency spike trips the 10 s
/// write timeout with `EAGAIN` — exactly the failure David
/// reproduced before this fix landed.
///
/// Note: [`LAYER_CHUNK_SIZE`] is 16 MiB for agent→host (download)
/// streaming, which works because the host side of the socket has
/// more headroom than the guest side. Upload streaming is the
/// asymmetric case and needs a smaller chunk.
pub const FILE_WRITE_CHUNK_SIZE: usize = FILE_WRITE_SINGLE_SHOT_MAX;

// The single-shot threshold must be <= the chunk size. They can be equal (a
// 1 MiB file is a single shot; a 1 MiB + 1 byte file streams as two chunks),
// but SINGLE_SHOT > CHUNK would be incoherent — a file slightly over the shot
// threshold would have to stream as a single oversized chunk. Enforced at
// compile time so a bad edit fails the build rather than a test.
const _: () = assert!(FILE_WRITE_SINGLE_SHOT_MAX <= FILE_WRITE_CHUNK_SIZE);

/// Hard ceiling on a single file transfer in either direction.
///
/// On the write path: enforced at `FileWriteBegin` by the agent —
/// `total_size > FILE_TRANSFER_MAX_TOTAL` is rejected before any
/// staging file is created.
///
/// On the read path: enforced by the host's `read_file` loop —
/// after the first chunk that pushes the accumulated total past the
/// cap, the call bails with an error and the partial buffer is
/// dropped. This protects the host process from OOM if the guest
/// (compromised or merely buggy) streams unbounded data.
///
/// 4 GiB matches the order-of-magnitude of the default overlay disk and the
/// `gpu_vram_mib` cap. It is the compiled-in default. The host-side transfer
/// paths (read/export, including `pack create --from-vm`) raise it at runtime
/// via `SMOLVM_FILE_TRANSFER_MAX_BYTES` (see
/// `agent::client::file_transfer_max_total`) so a VM snapshot whose overlay
/// carries a large dependency tree (e.g. a torch + CUDA-wheels environment is
/// ~5 GiB) can be packed without lowering the DoS bound for everyone else. The
/// guest agent's write-path check runs inside the VM and cannot see that host
/// env var, so it always enforces this const. Callers that need to move larger
/// blobs routinely should stage via a virtiofs mount instead of `cp`.
pub const FILE_TRANSFER_MAX_TOTAL: u64 = 4 * 1024 * 1024 * 1024;

/// Filename of the virtiofs-visible marker the agent creates when it is
/// ready to accept vsock connections.
///
/// The host polls for this file through its virtiofs mount of the guest
/// rootfs. The agent writes it (and optionally a symlink from `/oldroot/`)
/// during deferred init, just before opening the vsock listener.
///
/// Both sides must agree on this name; keeping it here prevents silent drift.
pub const AGENT_READY_MARKER: &str = ".smolvm-ready";

/// Well-known vsock ports.
pub mod ports {
    /// Control channel for workload VMs.
    pub const WORKLOAD_CONTROL: u32 = 5000;
    /// Log streaming from workload VMs.
    pub const WORKLOAD_LOGS: u32 = 5001;
    /// Agent control port (for OCI operations and management).
    pub const AGENT_CONTROL: u32 = 6000;
    /// SSH agent forwarding (host SSH_AUTH_SOCK bridged to guest).
    pub const SSH_AGENT: u32 = 6001;
    /// Retired guest DNS filtering proxy; reserved so no other service takes
    /// the port an older guest might still dial.
    pub const DNS_FILTER: u32 = 6002;
    /// Docker socket bridge: the guest listens on this vsock port and proxies
    /// each connection to the in-guest `/var/run/docker.sock`, so the host can
    /// reach the guest's Docker daemon over a host-side Unix socket
    /// (`DOCKER_HOST=unix://…`). Inbound (host connects in), like the agent
    /// control channel — unlike the outbound SSH/DNS/CUDA bridges.
    pub const DOCKER: u32 = 6003;
    /// Readiness doorbell: the guest connects OUT to this host port the instant it
    /// finishes init, and the host's `accept()` fires — an event-driven readiness
    /// signal that needs no writable filesystem, DAX window, or extra virtio
    /// device. Outbound (guest connects in), like the SSH/DNS/CUDA bridges. The
    /// primary readiness signal; the ready-marker file and the control-channel
    /// ping remain as fallbacks. A fork clone resumes past the ring, so it never
    /// dials this — clones detect readiness by pinging the restored agent.
    pub const AGENT_READY: u32 = 6004;
    /// Live port forwarding for machines without virtio-net: the guest listens
    /// on this port, reads the target guest port as one decimal line, then
    /// relays the connection to `127.0.0.1:<port>` inside the guest.
    pub const PORT_FORWARD: u32 = 6005;
    /// Automatic port publishing: the guest connects OUT to this port and
    /// sends the set of TCP ports it listens on whenever that set changes
    /// (see [`crate::auto_ports`]). Outbound, like the readiness doorbell.
    pub const AUTO_PORTS: u32 = 6006;
    /// CUDA-over-vsock (experimental): guest CUDA client forwards Driver-API
    /// calls to a host CUDA server that runs them on the host NVIDIA GPU.
    pub const CUDA: u32 = 7000;

    /// Base vsock port for user-published Unix-socket bridges
    /// (`--expose-socket` / `--mount-socket`). Each published socket is assigned
    /// `PUBLISH_SOCKET_BASE + index`. Kept clear of the fixed ports above (and of
    /// CUDA at 7000) so a reasonable number of sockets never collides.
    pub const PUBLISH_SOCKET_BASE: u32 = 6100;

    /// Maximum number of user-published sockets per VM. Bounds the vsock-port
    /// window (`6100..6100+MAX`) below CUDA's 7000.
    pub const PUBLISH_SOCKET_MAX: usize = 64;

    /// Waypipe Wayland forwarding: the guest daemon connects out to the host
    /// `waypipe client`.
    pub const WAYPIPE: u32 = 7001;
    /// X11 bridge: a guest X client connects out to the host X server socket.
    pub const X11: u32 = 7002;
}

/// vsock CID constants.
pub mod cid {
    /// Host CID (always 2).
    pub const HOST: u32 = 2;
    /// Guest CID (always 3 for the first/only guest).
    pub const GUEST: u32 = 3;
    /// Any CID (for listening).
    pub const ANY: u32 = u32::MAX;
}

/// fsnotify event masks, mirroring the kernel's `FS_*` bits in
/// `include/linux/fsnotify_backend.h`. Shared by the host watcher (which maps a
/// host filesystem event to one of these) and the guest agent (which forwards
/// the raw bits to `/proc/smolvm-fsnotify`). Only the subset relevant to
/// file-watching tools is defined.
pub mod fsnotify_mask {
    /// File was modified.
    pub const FS_MODIFY: u32 = 0x0000_0002;
    /// Metadata changed (chmod/chown/utimes).
    pub const FS_ATTRIB: u32 = 0x0000_0004;
    /// Writable file was closed.
    pub const FS_CLOSE_WRITE: u32 = 0x0000_0008;
    /// File was moved away from the watched dir.
    pub const FS_MOVED_FROM: u32 = 0x0000_0040;
    /// File was moved into the watched dir.
    pub const FS_MOVED_TO: u32 = 0x0000_0080;
    /// Subfile was created.
    pub const FS_CREATE: u32 = 0x0000_0100;
    /// Subfile was deleted.
    pub const FS_DELETE: u32 = 0x0000_0200;
    /// Event occurred against a directory.
    pub const FS_ISDIR: u32 = 0x4000_0000;
    /// Not a kernel bit: the directory's listing changed and the host may not
    /// be able to name what left it. The guest checks each name it holds under
    /// the directory and reports a delete for those that are gone. Kernels
    /// without support drop the bit.
    pub const SMOLVM_RECHECK: u32 = 0x8000_0000;
}

/// A single host-originated filesystem change to replay into the guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsNotifyEvent {
    /// Guest-side absolute path the event occurred on (virtiofs staging path).
    pub path: String,
    /// `fsnotify_mask::FS_*` bitmask for the event.
    pub mask: u32,
}

// ============================================================================
// Agent Protocol (OCI Operations)
// ============================================================================

fn shutdown_progress_disabled(progress: &bool) -> bool {
    !progress
}

#[cfg(test)]
mod shutdown_compat_tests {
    use super::*;

    #[test]
    fn stop_signals_parse_to_linux_numbers_whatever_the_spelling() {
        for (spelling, number) in [
            ("SIGTERM", 15),
            ("TERM", 15),
            ("sigterm", 15),
            ("15", 15),
            ("SIGINT", 2),
            ("SIGUSR1", 10),
            ("SIGQUIT", 3),
            ("SIGKILL", 9),
            ("SIGRTMIN", 34),
            ("SIGRTMIN+3", 37),
            (" SIGHUP ", 1),
        ] {
            assert_eq!(parse_stop_signal(spelling), Some(number), "{spelling}");
        }
        for bad in [
            "",
            "SIGNOPE",
            "0",
            "65",
            "-1",
            "SIGRTMIN+31",
            "SIGRTMIN3",
            "RTMIN+x",
        ] {
            assert_eq!(parse_stop_signal(bad), None, "{bad}");
        }
    }

    /// `stop_vm_on_exit` is additive: an older host never sends it (off), and
    /// when off it is omitted from the wire so an older agent sees the exact
    /// request it always did.
    #[test]
    fn run_stop_vm_on_exit_is_off_by_default_and_omitted_when_off() {
        let run = |stop_vm_on_exit| AgentRequest::Run {
            image: "alpine".into(),
            command: vec!["true".into()],
            env: vec![],
            workdir: None,
            user: None,
            workload_user: None,
            mounts: vec![],
            timeout_ms: None,
            interactive: false,
            tty: false,
            detached: true,
            unprivileged: false,
            persistent_overlay_id: Some("m".into()),
            stdin_data: None,
            background: false,
            s3_volumes: vec![],
            stop_vm_on_exit,
            stop_signal: None,
            stop_timeout_secs: None,
        };
        let off = serde_json::to_string(&run(false)).unwrap();
        assert!(!off.contains("stop_vm_on_exit"), "{off}");
        assert!(!off.contains("stop_signal"), "{off}");
        assert!(!off.contains("stop_timeout_secs"), "{off}");
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(&off).unwrap(),
            AgentRequest::Run {
                stop_vm_on_exit: false,
                ..
            }
        ));
        let on = serde_json::to_string(&run(true)).unwrap();
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(&on).unwrap(),
            AgentRequest::Run {
                stop_vm_on_exit: true,
                ..
            }
        ));
    }

    #[test]
    fn legacy_shutdown_wire_shape_is_unchanged() {
        let wire = r#"{"method":"shutdown"}"#;
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(wire).unwrap(),
            AgentRequest::Shutdown {
                progress: false,
                stop_timeout_secs: None
            }
        ));
        assert_eq!(
            serde_json::to_string(&AgentRequest::Shutdown {
                progress: false,
                stop_timeout_secs: None
            })
            .unwrap(),
            wire
        );
    }

    /// A stop timeout override is additive: omitted when unset, so the wire
    /// shape older agents know is unchanged, and ignored by agents that
    /// predate it.
    #[test]
    fn shutdown_stop_timeout_is_omitted_when_unset_and_ignored_by_older_agents() {
        #[derive(Deserialize)]
        #[serde(tag = "method", rename_all = "snake_case")]
        enum LegacyRequest {
            Shutdown {
                #[serde(default)]
                progress: bool,
            },
        }
        let wire = serde_json::to_string(&AgentRequest::Shutdown {
            progress: true,
            stop_timeout_secs: Some(0),
        })
        .unwrap();
        assert!(wire.contains("\"stop_timeout_secs\":0"), "{wire}");
        assert!(matches!(
            serde_json::from_str::<LegacyRequest>(&wire).unwrap(),
            LegacyRequest::Shutdown { progress: true }
        ));
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(&wire).unwrap(),
            AgentRequest::Shutdown {
                progress: true,
                stop_timeout_secs: Some(0)
            }
        ));
    }

    #[test]
    fn older_agent_can_accept_opt_in_request() {
        #[derive(Deserialize)]
        #[serde(tag = "method", rename_all = "snake_case")]
        enum LegacyRequest {
            Shutdown,
        }
        let wire = serde_json::to_string(&AgentRequest::Shutdown {
            progress: true,
            stop_timeout_secs: None,
        })
        .unwrap();
        assert!(matches!(
            serde_json::from_str::<LegacyRequest>(&wire).unwrap(),
            LegacyRequest::Shutdown
        ));
    }

    #[test]
    fn traced_shutdown_preserves_progress_opt_in() {
        let envelope = Envelope::with_trace_id(
            AgentRequest::Shutdown {
                progress: true,
                stop_timeout_secs: None,
            },
            Some("shutdown-test".into()),
        );
        let decoded: Envelope<AgentRequest> =
            decode_message(&encode_message(&envelope).unwrap()).unwrap();
        assert!(matches!(
            decoded.body,
            AgentRequest::Shutdown { progress: true, .. }
        ));
        assert_eq!(decoded.trace_id.as_deref(), Some("shutdown-test"));
    }
}

/// Agent supports guarded online growth of mounted managed ext4 filesystems.
pub const ONLINE_FILESYSTEM_GROWTH_CAPABILITY: &str = "online-filesystem-growth-v1";

/// Agent mounts host directories attached to the running machine
/// (`AttachMount`/`DetachMount`).
pub const ATTACH_MOUNT_CAPABILITY: &str = "attach-mount-v1";

/// Virtio-fs tag of the live device serving read-write attached mounts.
pub const ATTACH_TAG_RW: &str = "smolvm_attach_rw";
/// Virtio-fs tag of the live device serving read-only attached mounts.
pub const ATTACH_TAG_RO: &str = "smolvm_attach_ro";

/// A host directory attached to the running machine, as the agent reports it.
///
/// The agent is the record of what is attached: its state is part of every
/// checkpoint, so a branch or a restored machine reports exactly the mounts
/// its guest has, and a cold boot starts with none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachedMount {
    /// Name of the share on the live device.
    pub share: String,
    /// Host directory, as the host attached it (for display only).
    pub source: String,
    /// Guest path it is mounted at.
    pub target: String,
    /// Served by the read-only live device.
    pub read_only: bool,
}

/// Agent can online and verify CPUs after the VMM creates them.
pub const ONLINE_CPU_GROWTH_CAPABILITY: &str = "online-cpu-growth-v1";
/// Guest can offline non-boot CPUs and verify the resulting online set.
pub const OFFLINE_CPU_SHRINK_CAPABILITY: &str = "offline-cpu-shrink-v1";

/// Agent can online and verify a RAM range already added by the VMM.
pub const ONLINE_MEMORY_GROWTH_CAPABILITY: &str = "online-memory-growth-v1";
/// Agent rebuilds the workload's credential trust bundle on request ([`AgentRequest::RefreshCredentialTrust`]), so a
/// CA the host adds for a credential binding's new host is trusted without a restart.
pub const LIVE_CREDENTIAL_TRUST_CAPABILITY: &str = "live-credential-trust-v1";
/// Agent takes the machine's credential CA bundle in the request ([`AgentRequest::SetCredentialTrust`]) instead of
/// re-reading the file the host rewrote, which the guest's file cache can still serve stale.
pub const PUSHED_CREDENTIAL_TRUST_CAPABILITY: &str = "pushed-credential-trust-v1";
/// Agent can keep the terminals open now past their connections ([`AgentRequest::KeepTerminals`]).
pub const KEEP_TERMINALS_CAPABILITY: &str = "keep-terminals-v1";
/// The guest kernel keeps time when its machine resumes on a host whose arm64
/// system counter runs at another rate, so a checkpoint may move between
/// such hosts.
pub const COUNTER_RATE_FOLLOW_CAPABILITY: &str = "counter-rate-follow-v1";

/// Managed writable disk, never an arbitrary guest path.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedDisk {
    /// Persistent workspace and image storage disk.
    Storage,
    /// Writable guest root filesystem overlay disk.
    Overlay,
}

/// Agent request types (for image management and OCI operations).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AgentRequest {
    /// Execute a connection-owned command with independently addressable controls.
    VmExecControlled {
        /// Command and its caller-generated lifetime identifier.
        session: interactive_control::Session,
    },
    /// Signal or resize an active command over a separate connection.
    InteractiveControl {
        /// Lifetime identifier and operation; never a raw PID.
        request: interactive_control::Request,
    },
    /// Choose whether the interactive terminals open now outlive their
    /// connections, for a machine about to move to another host. The next plain
    /// shell opened as the same user is handed one of them. Answers `Ok` with
    /// `{"terminals": n}`, how many there are.
    KeepTerminals {
        /// `false` returns them to ending with their connection.
        keep: bool,
    },
    /// Control a container execution whose lifetime is independent of this connection.
    ContainerSession {
        /// Start, attach, or exchange sequenced container I/O.
        control: container_session::Control,
    },
    /// Watch guest TCP listener changes; after protocol confirmation, receive
    /// coalesced little-endian u64 generations until this connection closes.
    WatchListeners,
    /// Discover TCP listeners owned by one running Docker workload's cgroup.
    ContainerPorts {
        /// Persistent workload overlay identity.
        overlay_id: String,
    },
    /// Connect to an owned TCP listener; after a successful `Ok` with
    /// `protocol: smol-app-tcp-v1`, this connection carries raw TCP bytes.
    ContainerPortConnect {
        /// Persistent workload overlay identity.
        overlay_id: String,
        /// A currently listening TCP port belonging to that workload.
        port: u16,
    },
    /// Offline trailing CPUs after the host verifies runtime shrink support.
    OfflineCpus {
        /// Retained online CPU count, starting at CPU0; must be nonzero.
        target_count: u8,
    },
    /// Online existing guest memory blocks; never create or offline memory.
    OnlineMemory {
        /// Guest physical address of the first block.
        start_address: u64,
        /// Length of the existing, block-aligned range in bytes.
        length_bytes: u64,
    },
    /// Online CPUs already created by the VMM, without offlining existing CPUs.
    OnlineCpus {
        /// Total CPU count, using consecutive CPU IDs starting at zero.
        target_count: u8,
    },
    /// Grow a mounted filesystem after the VMM publishes its new capacity.
    /// Never formats, repairs, unmounts, or shrinks the filesystem.
    GrowFilesystem {
        /// Managed disk whose mounted filesystem should grow.
        disk: ManagedDisk,
        /// Exact capacity in bytes already published by the VMM.
        expected_bytes: u64,
    },
    /// Bind a host directory the VMM attached to the running machine onto
    /// `target`, in the machine root or in every running workload container.
    /// The host attaches the directory to the live virtio-fs device first; the
    /// agent only makes it visible at `target`.
    AttachMount {
        /// Name the host attached the directory under on the live device.
        share: String,
        /// Host directory it came from, kept for listing only.
        #[serde(default)]
        source: String,
        /// Whether it was attached to the read-only live device.
        read_only: bool,
        /// Absolute guest path to mount it at.
        target: String,
    },
    /// Unmount an attached mount from `target`, before the host detaches it.
    DetachMount {
        /// Absolute guest path it is mounted at.
        target: String,
    },
    /// List the attached mounts, as `Ok` data holding a JSON array of
    /// [`AttachedMount`].
    ListAttachedMounts,
    /// Rebuild the credential trust bundles from the machine's credential CA file, which the host has rewritten (it
    /// added a CA for a binding's new host). Running workloads see the new bundle from their next connection.
    RefreshCredentialTrust,
    /// [`Self::RefreshCredentialTrust`] from `ca_pem`, the machine's credential CA bundle as the host just wrote it.
    /// The agent uses it for every trust bundle it builds from then on, so a workload started before the guest sees
    /// the rewritten file still trusts the new CA.
    SetCredentialTrust {
        /// PEM certificates: the machine CA, then each CA added for a new host.
        ca_pem: String,
    },
    /// Ping to check if agent is alive.
    Ping,

    /// Inject host-originated fsnotify events into the guest.
    ///
    /// virtiofs does not deliver host-side file changes to the guest as
    /// fsnotify/inotify events, so inotify-based hot-reload (Vite, webpack,
    /// nodemon) never fires when a mounted file is edited on the host. The host
    /// watches the mount source and sends the resulting events here; the agent
    /// writes them to `/proc/smolvm-fsnotify`, which fires the matching event on
    /// the guest inode so watchers on the (bind-mounted) container path wake up.
    /// Each `path` is a guest-side absolute path (the virtiofs staging path),
    /// `mask` an `fsnotify_mask::FS_*` bitmask.
    FsNotify {
        /// Host-originated filesystem changes to replay as guest fsnotify events.
        #[serde(default)]
        events: Vec<FsNotifyEvent>,
    },

    /// Pull an OCI image and extract layers.
    Pull {
        /// Image reference (e.g., "alpine:latest", "docker.io/library/ubuntu:22.04").
        image: String,
        /// Cache key exposed to later query/run requests when `image` was
        /// rewritten to a registry mirror by the host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_as: Option<String>,
        /// OCI platform to pull (e.g., "linux/arm64", "linux/amd64").
        oci_platform: Option<String>,
        /// Optional registry authentication credentials.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<RegistryAuth>,
        /// Proxy URL applied to the registry client (sets HTTP_PROXY and HTTPS_PROXY).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
        /// Comma-separated NO_PROXY list of hosts/CIDRs that bypass the proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        no_proxy: Option<String>,
    },

    /// Query if an image exists locally.
    Query {
        /// Image reference.
        image: String,
    },

    /// List all cached images.
    ListImages,

    /// Run garbage collection on unused layers.
    GarbageCollect {
        /// If true, only report what would be deleted.
        dry_run: bool,
        /// If true, delete all image manifests and configs first,
        /// making all layers unreferenced so they get collected.
        #[serde(default)]
        purge_all: bool,
    },

    /// Prepare overlay rootfs for a workload.
    PrepareOverlay {
        /// Image reference.
        image: String,
        /// Unique workload ID for the overlay.
        workload_id: String,
    },

    /// Start the image-independent keepalive container for file I/O without
    /// executing any binary supplied by the image.
    PrepareFileAccess {
        /// Image whose persistent filesystem the file operation targets.
        image: String,
        /// Owner of the persistent overlay (which may differ for a fork).
        workload_id: String,
    },

    /// Clean up overlay rootfs for a workload.
    CleanupOverlay {
        /// Workload ID to clean up.
        workload_id: String,
    },

    /// Format the storage disk (first-time setup).
    FormatStorage,

    /// Get storage disk status.
    StorageStatus,

    /// Report the guest's own view of machine memory, read from
    /// `/proc/meminfo`.
    ///
    /// The host cannot answer this. macOS charges the VMM's `phys_footprint`
    /// as `internal + compressed`, and the compressed part is counted at the
    /// pages' *uncompressed* size, so an idle guest whose memory has been
    /// compressed reports a footprint several times the bytes it actually
    /// occupies. Only the guest's allocator knows what the machine is using.
    MemoryStatus,

    /// Report the guest's pressure stall information: the share of time
    /// tasks spent waiting for CPU, memory and IO, from
    /// `/proc/pressure/{cpu,memory,io}`. Only the guest knows this; the host
    /// sees a VMM process, not the scheduler inside it.
    PressureStatus,

    /// Test network connectivity directly from the agent (not via chroot).
    /// Used to debug TSI networking.
    NetworkTest {
        /// URL to test (e.g., "http://1.1.1.1")
        url: String,
    },

    /// Shutdown the agent.
    Shutdown {
        /// Opt into progress frames while storage is being synchronized.
        #[serde(default, skip_serializing_if = "shutdown_progress_disabled")]
        progress: bool,
        /// Seconds to wait for the workload to exit after its stop signal,
        /// overriding the timeout it was launched with; `0` kills it at once.
        /// Older agents ignore it and do not signal the workload at all.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_timeout_secs: Option<u64>,
    },

    /// Export a layer as a tar archive.
    ///
    /// Used by `smolvm pack` to extract OCI layers for packaging.
    /// The agent streams the layer tar data back via LayerData responses.
    ExportLayer {
        /// Image digest (sha256:...).
        image_digest: String,
        /// Layer index (0-based).
        layer_index: usize,
    },

    /// Merge a stack of directories into a single tar archive.
    ///
    /// `pack create --from-vm` ships the machine's image layers plus whatever the
    /// container has written since as ONE flattened layer. The merge has to apply
    /// whiteouts and opaque markers exactly as the runtime would, so it is done
    /// with a read-only overlay mount rather than a file copy.
    ///
    /// The agent owns this rather than the host driving `mount(8)` over `VmExec`,
    /// because `mount(8)` rejects a `lowerdir=` value beyond ~255 bytes — about
    /// three OCI layer paths — while the agent can append each layer separately
    /// through the same `fsconfig` path the runtime container mount uses.
    FlattenLayers {
        /// Directories to merge, bottom -> top. Entries that are missing or empty
        /// are dropped, so a caller may include a container overlay's upper dir
        /// without first checking whether the machine ever wrote to it.
        lowerdirs: Vec<String>,
        /// Guest path to write the tar archive to, or `None` to stream the
        /// archive straight back as `DataChunk` responses.
        ///
        /// Streaming is what a large export wants. The flattened tar is as large
        /// as the image it came from, so staging it in the guest means the disk
        /// has to hold both the expanded rootfs and a second full copy of it as
        /// an archive — the export sizes that disk by guessing, and a big enough
        /// image runs it out of space.
        #[serde(default)]
        output: Option<String>,
    },

    /// Wait until the workload has declared a branchpoint, returning the ready
    /// marker's contents (its profile lines) in `data.contents`.
    BranchpointWait {
        /// Give up after this many milliseconds.
        timeout_ms: u64,
    },
    /// Put a negotiated helper into its restore-safe loop before capture.
    BranchpointArm,
    /// Return a parked source to its ordinary wait after capture.
    BranchpointPark,
    /// Release a restored clone: write the release marker for the generation
    /// recorded in its ready marker, carrying the clone's identity, and wait
    /// for the helper to acknowledge.
    BranchpointRelease {
        /// The clone's parameters in dotenv form, appended to the marker.
        #[serde(default)]
        env_dotenv: Option<String>,
    },
    /// Assign and release a held clone in one idempotent step: claim it with
    /// `activation_token` (a retry with the same token completes a partial
    /// commit; a different token is refused), install the per-clone
    /// parameters, then write the release marker.
    BranchpointActivate {
        /// Per-clone parameters, dotenv form, written to `env_path`.
        env_dotenv: String,
        /// The same parameters in shell-sourceable form, written to `branch_env_path`.
        env_sourceable: String,
        /// Guest path of the dotenv file (under the clone's overlay for image machines).
        env_path: String,
        /// Guest path of the sourceable file.
        branch_env_path: String,
        /// Directory that must already exist, typically the clone's merged
        /// overlay root; activation refuses rather than fabricating it.
        require_dir: Option<String>,
        /// Directory to create before writing the env files.
        env_dir: String,
        /// Token identifying this activation attempt.
        activation_token: String,
    },
    /// Wait until a released clone's workload publishes its worker-ready token.
    BranchpointWaitWorkerReady {
        /// The token the workload must publish; any other is a mismatch.
        token: String,
        /// Give up after this many milliseconds.
        timeout_ms: u64,
    },

    /// Execute a command directly in the VM (not in a container).
    ///
    /// This runs the command in the agent's Alpine rootfs without any
    /// container isolation. Useful for VM-level operations and debugging.
    VmExec {
        /// Command and arguments.
        command: Vec<String>,
        /// Environment variables.
        #[serde(default)]
        env: Vec<(String, String)>,
        /// Working directory in the VM.
        workdir: Option<String>,
        /// Timeout in milliseconds.
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Interactive mode - stream I/O instead of buffering.
        #[serde(default)]
        interactive: bool,
        /// Allocate a pseudo-TTY for the command.
        #[serde(default)]
        tty: bool,
        /// Background mode - spawn and return PID immediately without waiting.
        #[serde(default)]
        background: bool,
        /// Data to pipe to the command's stdin.
        #[serde(default)]
        stdin_data: Option<String>,
    },

    /// Run a command in an image's rootfs.
    ///
    /// This prepares an overlay, chroots into it, and executes the command.
    /// Returns stdout, stderr, and exit code when the command completes.
    Run {
        /// Image reference (must be pulled first).
        image: String,
        /// Command and arguments.
        command: Vec<String>,
        /// Environment variables.
        #[serde(default)]
        env: Vec<(String, String)>,
        /// Working directory inside the rootfs.
        workdir: Option<String>,
        /// User inside the rootfs. If omitted, the OCI image default applies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// The user the machine's workload runs as (the machine's configured
        /// user), when it may differ from `user`: an init command runs as root,
        /// an exec may name another user. A keep-alive container this request
        /// establishes is shared with the workload, so its host-directory mounts
        /// are mapped to this user. If omitted, the image's `USER`. Older agents
        /// ignore it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workload_user: Option<String>,
        /// Volume mounts to bind into the container.
        /// Each tuple is (virtiofs_tag, container_path, read_only).
        #[serde(default)]
        mounts: Vec<(String, String, bool)>,
        /// Timeout in milliseconds. If the command exceeds this duration,
        /// it will be killed and return exit code 124.
        #[serde(default)]
        timeout_ms: Option<u64>,
        /// Interactive mode - stream I/O instead of buffering.
        /// When true, output is streamed via Stdout/Stderr responses,
        /// and stdin can be sent via the Stdin request.
        #[serde(default)]
        interactive: bool,
        /// Allocate a pseudo-TTY for the command.
        /// Enables terminal features like colors, line editing, and signal handling.
        #[serde(default)]
        tty: bool,
        /// Detached mode — start the container and return immediately with the
        /// container ID. Only meaningful when `persistent_overlay_id` is set.
        /// Returns a `Completed` response with `stdout` containing the container ID.
        #[serde(default)]
        detached: bool,
        /// Run the workload as an unprivileged container: restricted capabilities,
        /// read-only cgroup, and no extra tmpfs. The default (false) is "VM-grade"
        /// — since the microVM is the isolation boundary, the workload gets a full
        /// capability set and the mounts an init system needs (so any image, incl.
        /// systemd, boots). Opt in for defense-in-depth when running untrusted code.
        #[serde(default)]
        unprivileged: bool,
        /// If set, use a persistent overlay that survives across exec sessions.
        /// The overlay is identified by this ID (typically the machine name)
        /// and reused on subsequent runs. If not set, an ephemeral overlay is
        /// created and destroyed after the run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_overlay_id: Option<String>,
        /// Data to pipe to the command's stdin (non-interactive runs only).
        /// The pipe is closed after writing, so the command sees EOF.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdin_data: Option<String>,
        /// Spawn the container and return immediately with the crun PID.
        /// The container runs detached; stdout/stderr go to /dev/null.
        /// Incompatible with `interactive` and `tty`.
        #[serde(default)]
        background: bool,
        /// S3 volumes to mount into the workload container. The agent mounts
        /// them between `crun create` and `crun start`, so the workload's first
        /// instruction already sees them and its command is never rewritten.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        s3_volumes: Vec<S3Volume>,
        /// Power the machine off once this detached workload exits, whatever its
        /// exit status: the guest flushes storage exactly as for `machine stop`,
        /// then powers off. Only honored for detached runs. Older agents ignore it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stop_vm_on_exit: bool,
        /// Signal sent to this detached workload when the machine stops
        /// (`SIGTERM` when unset). Only honored for detached runs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_signal: Option<String>,
        /// Seconds to wait for this detached workload to exit after its stop
        /// signal before it is killed ([`DEFAULT_STOP_TIMEOUT_SECS`] when unset).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stop_timeout_secs: Option<u64>,
    },

    /// Send stdin data to a running interactive command.
    Stdin {
        /// Input data to send to the command's stdin.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },

    /// Resize the PTY window (for TTY mode).
    Resize {
        /// New width in columns.
        cols: u16,
        /// New height in rows.
        rows: u16,
    },

    // ========================================================================
    // File I/O
    // ========================================================================
    /// Write a file inside the VM in a single message.
    ///
    /// Use only for files up to [`FILE_WRITE_SINGLE_SHOT_MAX`]. Larger
    /// files must stream via [`Self::FileWriteBegin`] +
    /// [`Self::FileWriteChunk`] to avoid exceeding [`MAX_FRAME_SIZE`]
    /// after base64 + JSON inflation.
    FileWrite {
        /// Absolute path in the VM filesystem.
        path: String,
        /// File contents.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// File mode (e.g., 0o644). None = default (0644).
        #[serde(default)]
        mode: Option<u32>,
        /// Owner uid to apply after the write. None = leave as written (root).
        #[serde(default)]
        uid: Option<u32>,
        /// Owner gid to apply after the write. None = leave as written (root).
        #[serde(default)]
        gid: Option<u32>,
        /// Filesystem the path is in. Absent: the agent infers it (older hosts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Open a streaming file upload session on this connection.
    ///
    /// Must be followed by one or more [`Self::FileWriteChunk`]
    /// requests. The final chunk sets `done: true` to finalize.
    /// Dropping the connection (or sending any non-chunk request)
    /// before `done` aborts the session and leaves no partial file
    /// at `path`.
    ///
    /// Sessions are per-connection — one session at a time.
    FileWriteBegin {
        /// Absolute path in the VM filesystem.
        path: String,
        /// File mode (e.g., 0o644). None = default (0644).
        #[serde(default)]
        mode: Option<u32>,
        /// Owner uid to apply on finalize. None = leave as written (root).
        #[serde(default)]
        uid: Option<u32>,
        /// Owner gid to apply on finalize. None = leave as written (root).
        #[serde(default)]
        gid: Option<u32>,
        /// Expected total size in bytes. Rejected if it exceeds
        /// [`FILE_TRANSFER_MAX_TOTAL`]. The agent finalizes only after
        /// receiving exactly this many bytes.
        total_size: u64,
        /// Filesystem the path is in. Absent: the agent infers it (older hosts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Begin a streamed directory upload using tar data in [`Self::FileWriteChunk`].
    /// The archive is bounded by [`FILE_TRANSFER_MAX_TOTAL`] and staged until
    /// the final chunk, then merged into exactly `path`. Aborting before the
    /// final chunk leaves the destination untouched; interrupted extraction
    /// can leave a partial merge. Symbolic links are preserved, not followed.
    DirectoryWriteBegin {
        /// Absolute destination directory; its parent must already exist.
        path: String,
        /// Filesystem to modify; absent means the agent infers the workload.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Append a chunk to the currently open file or directory upload.
    /// If `done` is true, a file upload fsyncs and atomically renames its
    /// staging file; a directory upload validates and merges its archive.
    FileWriteChunk {
        /// Chunk bytes. Typically [`FILE_WRITE_CHUNK_SIZE`] except
        /// for the last chunk.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// True on the final chunk, committing the file or extracting the
        /// directory. False on intermediate chunks.
        done: bool,
    },

    /// Read a file from the VM.
    FileRead {
        /// Absolute path in the VM filesystem.
        path: String,
        /// Filesystem the path is in. Absent: the agent infers it (older hosts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// List the entries of a guest directory.
    ///
    /// Kept separate from [`AgentRequest::FileRead`], which streams bytes: a
    /// listing is small and structured, and a caller that has to discover what
    /// exists would otherwise guess names and read a 404 for each miss.
    ListDirectory {
        /// Absolute directory path in the VM filesystem.
        path: String,
        /// Filesystem the path is in. Absent: the agent infers it (older hosts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Read metadata without following the final symlink, in the selected
    /// filesystem. Returns a [`PathMetadata`] object as the response data.
    StatPath {
        /// Absolute guest path; trailing slash/dot retains directory semantics.
        path: String,
        /// Filesystem to inspect; absent means infer the active workload.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Stream a tar archive of a guest directory without creating a guest-side
    /// temporary file. Used by staged mounts to batch many small files across
    /// vsock instead of paying one virtiofs round trip per file.
    ArchiveDirectory {
        /// Absolute directory path in the VM filesystem.
        path: String,
        /// Filesystem the path is in. Absent: the agent infers it (older hosts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<WorkloadTarget>,
    },

    /// Create (without starting) a Kubernetes pod container whose rootfs is a
    /// virtiofs-shared host directory (containerd snapshotter output) and whose
    /// process definition comes from the host's OCI config. The agent builds
    /// its crun bundle around the shared rootfs; nothing runs until
    /// `PodStart`. Part of the containerd shim v2 datapath
    /// (docs/kubernetes-runtime.md).
    PodCreate {
        /// Container ID (containerd task id).
        id: String,
        /// Rootfs path relative to the sandbox's shared virtiofs mount. The
        /// shim boots the sandbox VM with ONE shared dir and bind-mounts each
        /// container's rootfs under it (virtiofs shares are fixed at boot, but
        /// pod containers are created afterwards), so the guest resolves this
        /// as `<sandbox-share-mount>/<rootfs_rel>`.
        rootfs_rel: String,
        /// The host OCI runtime spec (config.json bytes). The agent extracts
        /// process/env/cwd/user/mounts/resources and grafts them onto its own
        /// guest bundle template; host-specific namespaces/paths are ignored.
        spec_json: String,
        /// Allocate a PTY for the init process.
        #[serde(default)]
        tty: bool,
    },

    /// Start a pod container created by `PodCreate` (or an exec process
    /// registered by `PodExec`), streaming its I/O on THIS connection:
    /// `Started` → `Stdout`/`Stderr`... → `Exited`. Stdin arrives via `Stdin`
    /// requests; PTY resize via `Resize`.
    PodStart {
        /// Container ID.
        id: String,
        /// Exec process to start instead of the init process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
    },

    /// Register an exec process for a running pod container. Started later by
    /// `PodStart { exec_id }`.
    PodExec {
        /// Container ID.
        id: String,
        /// Exec process ID (unique within the container).
        exec_id: String,
        /// OCI Process JSON (containerd's ExecProcessRequest spec).
        process_json: String,
        /// Allocate a PTY for the exec process.
        #[serde(default)]
        tty: bool,
    },

    /// Signal a pod container's init process (or one exec process).
    PodSignal {
        /// Container ID.
        id: String,
        /// Exec process to signal instead of init.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
        /// Signal number (SIGKILL = 9, SIGTERM = 15, ...).
        signal: u32,
        /// Signal the whole container process group.
        #[serde(default)]
        all: bool,
    },

    /// List PIDs inside a pod container (guest view).
    PodPids {
        /// Container ID.
        id: String,
    },

    /// Sample a pod container's resource usage (guest view). The agent reads the
    /// container's process tree from /proc (there is no per-container cgroup); the
    /// shim maps the reply into containerd's cgroups metrics for CRI stats.
    PodStats {
        /// Container ID.
        id: String,
    },

    /// Connect to a TCP port on the pod's loopback (`kubectl port-forward`).
    /// The agent replies `Ok` once connected, or an error; after `Ok` the
    /// connection carries only [`tcp_forward`] `DATA` and `EOF` frames, both
    /// ways, until each side has sent `EOF`.
    PodPortForward {
        /// Port in the guest.
        port: u16,
    },

    /// Remove a pod container's (or exec process's) guest resources after
    /// exit: bundle, cgroup, PTY. Exit status was already streamed by
    /// `PodStart`'s `Exited`.
    PodDelete {
        /// Container ID.
        id: String,
        /// Exec process to remove instead of the whole container.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_id: Option<String>,
    },

    /// Start a container the way a Docker engine does: the command runs as the
    /// container's own init (PID 1) on the image overlay `overlay_id`, and its
    /// I/O streams on THIS connection: `Started`, then `Stdout`/`Stderr`, then
    /// `Exited` with the command's exit status. Stdin (when `open_stdin`) and
    /// PTY resizes arrive as `Stdin`/`Resize` requests. Commands run with
    /// `Run` on the same overlay join this container while it runs. The host
    /// closing the connection kills the container.
    ContainerStart(Box<ContainerStartSpec>),

    /// Prepare a Docker container's persistent filesystem for inspection
    /// before its first start, without running its command or clearing /tmp.
    ContainerPrepareFiles {
        /// Image the container filesystem is built from.
        image: String,
        /// Persistent overlay ID.
        overlay_id: String,
        /// Explicit layer source, as for ContainerStart.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_source: Option<ContainerImageSource>,
    },

    /// Create the configured mount namespace for file access without starting
    /// the container command. Replies with an inspection ID. The connection
    /// owns the namespace until its matching ContainerEndFiles or disconnect.
    /// Temporary mounts are read-only until the workload is started.
    ContainerBeginFiles(Box<ContainerStartSpec>),
    /// Release exactly the inspection namespace returned by ContainerBeginFiles.
    ContainerEndFiles {
        /// Persistent overlay ID.
        overlay_id: String,
        /// Inspection container ID returned by the guest.
        id: String,
    },

    /// Send a signal to the init process of the container `ContainerStart`
    /// started on `overlay_id`.
    ContainerSignal {
        /// Overlay the container runs on.
        overlay_id: String,
        /// Signal name (`SIGTERM`, `HUP`) or number.
        signal: String,
        /// Signal every process of the container, not only its init (how
        /// `SIGSTOP`/`SIGCONT` pause and resume it).
        #[serde(default)]
        all: bool,
    },

    /// Unpack the tar archive at guest path `archive` into `destination` of
    /// the container root filesystem on overlay `overlay_id` (built from
    /// `image`), then remove the archive. Works whether or not the container
    /// runs.
    ContainerArchive {
        /// Image the overlay is built from.
        image: String,
        /// Overlay the container's root filesystem lives on.
        overlay_id: String,
        /// Guest path of the archive.
        archive: String,
        /// Directory in the container to unpack into.
        destination: String,
        /// Where the image's layers come from, when not the machine's own
        /// image (see [`ContainerImageSource`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_source: Option<ContainerImageSource>,
    },

    /// List the processes of the container `ContainerStart` started on
    /// `overlay_id`. Replies `Ok` with `{"titles": [...], "processes": [[...]]}`.
    ContainerTop {
        /// Overlay the container runs on.
        overlay_id: String,
    },

    /// Sample the running container's cgroup and network namespace.
    /// Replies `Ok` with a [`ContainerResourceUsage`].
    ContainerStats {
        /// Overlay the container runs on.
        overlay_id: String,
    },

    /// Stream what the container on `overlay_id` changed against its image,
    /// as one image layer: a tar of the overlay's upper directory with
    /// overlayfs whiteouts turned into OCI `.wh.` markers, and the files the
    /// engine generates for every container left out (`docker commit`).
    /// Replies with `DataChunk`s, the last one `done`.
    ContainerDiff {
        /// Overlay the container runs on.
        overlay_id: String,
    },

    /// Replace the extra addresses on the guest's network interface (IPv4
    /// and IPv6): every listed `address/prefix` is present afterwards, and any address
    /// added by an earlier call and not listed is removed. The primary address
    /// the guest booted with is never touched. Lets a running machine join and
    /// leave networks.
    SetInterfaceAddresses {
        /// `a.b.c.d/len` or `ipv6/len` entries.
        addresses: Vec<String>,
    },

    /// Move the guest's primary IPv4 address, default route and resolver to
    /// another network. A machine branched from a base that booted on one
    /// network takes its own address this way before anything in it runs.
    SetPrimaryAddress {
        /// The new primary address, `a.b.c.d/len`.
        address: String,
        /// The default gateway on that network.
        gateway: String,
        /// The resolver the guest uses.
        dns: String,
        /// Resolver options (`ndots:2`, ...).
        #[serde(default)]
        dns_options: Vec<String>,
    },
}

/// What [`AgentRequest::ContainerStart`] runs, and how.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ContainerStartSpec {
    /// Caller's container id, used for logs and guest paths.
    pub id: String,
    /// Image reference (must be pulled first).
    pub image: String,
    /// Persistent overlay the container's root filesystem lives on.
    pub overlay_id: String,
    /// The command, resolved by the caller (entrypoint + cmd).
    pub command: Vec<String>,
    /// The complete environment, resolved by the caller.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Working directory; the image's when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// `user[:group]`, by name or number; the image's when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Allocate a PTY for the command.
    #[serde(default)]
    pub tty: bool,
    /// Keep the command's stdin open for `Stdin` requests. Without it the
    /// command reads end of file at once.
    #[serde(default)]
    pub open_stdin: bool,
    /// Container hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Extra `/etc/hosts` lines as `(address, names)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<(String, String)>,
    /// Mounts, in the order given (parents before children is the caller's job).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<ContainerMount>,
    /// Mount the root filesystem read-only.
    #[serde(default)]
    pub read_only_rootfs: bool,
    /// Size of `/dev/shm` in bytes; the runtime default when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size: Option<u64>,
    /// Where the image's layers come from, when not the machine's own image:
    /// a container started in a machine booted for another container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_source: Option<ContainerImageSource>,
}

/// Kernel accounting for one running container, including exited children.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerResourceUsage {
    /// Cumulative CPU time, including exited descendants, in nanoseconds.
    pub cpu_usage_ns: u64,
    /// Cumulative user CPU time in nanoseconds.
    pub cpu_user_ns: u64,
    /// Cumulative kernel CPU time in nanoseconds.
    pub cpu_system_ns: u64,
    /// CPU bandwidth enforcement periods.
    pub cpu_periods: u64,
    /// Periods during which the container was throttled.
    pub cpu_throttled_periods: u64,
    /// Cumulative CPU throttling duration in nanoseconds.
    pub cpu_throttled_ns: u64,
    /// Current cgroup memory charge, including file cache, in bytes.
    pub memory_bytes: u64,
    /// Effective memory ceiling, capped by guest RAM, in bytes.
    pub memory_limit_bytes: u64,
    /// Inactive file cache subtracted by Docker when displaying memory.
    pub inactive_file_bytes: u64,
    /// Anonymous memory charged to the cgroup, in bytes.
    pub anonymous_bytes: u64,
    /// File-backed memory charged to the cgroup, in bytes.
    pub file_bytes: u64,
    /// Kernel tasks (threads), as Docker's PIDs column reports them.
    pub pids: u64,
    /// Cumulative device I/O, including exited descendants.
    pub block_io: Vec<ContainerBlockIo>,
    /// Network-namespace counters; containers sharing a namespace share these.
    pub networks: std::collections::BTreeMap<String, ContainerNetworkUsage>,
}

/// Block-device accounting for one container cgroup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerBlockIo {
    /// Kernel block device major number.
    pub major: u32,
    /// Kernel block device minor number.
    pub minor: u32,
    /// Bytes read from this block device.
    pub read_bytes: u64,
    /// Bytes written to this block device.
    pub write_bytes: u64,
}

/// Counters for one interface in the container's network namespace.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerNetworkUsage {
    /// Received bytes.
    pub rx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Dropped received packets.
    pub rx_dropped: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Dropped transmitted packets.
    pub tx_dropped: u64,
}

/// Where a container's image layers come from when the machine it runs in
/// was booted for another image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContainerImageSource {
    /// The machine's image store, by the image reference (pulled there).
    Store,
    /// A local image archive's directory (the one holding `archive.tar`),
    /// added to the machine's read-only live device as `share`.
    Attached {
        /// Share name on the read-only live device.
        share: String,
    },
}

/// One mount of a [`ContainerStartSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContainerMount {
    /// The host directory shared at boot under virtiofs `tag`, or one file or
    /// directory below it (`subpath`), bound at `target`.
    Share {
        /// Virtiofs tag of the shared directory.
        tag: String,
        /// Path below the shared directory to bind instead of all of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<String>,
        /// Container path.
        target: String,
        /// Bind read-only.
        #[serde(default)]
        read_only: bool,
        /// When the shared directory is empty, first fill it with what the
        /// image has at `target`, as a container engine does for a new volume.
        #[serde(default)]
        copy_up: bool,
    },
    /// A directory the host added to the machine's live virtio-fs device
    /// (`share`, on the read-only device when `read_only`) while it runs, or
    /// one file or directory below it (`subpath`), bound at `target`. For a
    /// container started in a machine booted for another one.
    Attached {
        /// Share name on the live device.
        share: String,
        /// Path below the share to bind instead of all of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subpath: Option<String>,
        /// Container path.
        target: String,
        /// Bind read-only (from the read-only device).
        #[serde(default)]
        read_only: bool,
        /// When the share is empty, first fill it with what the image has at
        /// `target`.
        #[serde(default)]
        copy_up: bool,
    },
    /// A memory-backed filesystem at `target`.
    Tmpfs {
        /// Container path.
        target: String,
        /// Mount options (`size=64m`, `mode=1777`, `noexec`, ...).
        #[serde(default)]
        options: Vec<String>,
    },
}

impl AgentRequest {
    /// A log-safe one-line summary of the request.
    ///
    /// This string is written to the machine's console log, which is exposed
    /// over the logs API — so it must NEVER include credential- or data-bearing
    /// fields: registry `auth`, `env` (which can carry host-resolved secrets),
    /// `proxy` (may embed credentials), or `data` (file/stdin bytes). Only the
    /// variant name plus a non-secret identifier (image) is emitted.
    ///
    /// The match is exhaustive with no catch-all on purpose: adding a new
    /// variant forces a compile error here, so redaction is a deliberate
    /// decision rather than an accidental leak in some future request type.
    pub fn log_summary(&self) -> String {
        match self {
            AgentRequest::ContainerSession { .. } => "ContainerSession".into(),
            AgentRequest::OnlineMemory {
                start_address,
                length_bytes,
            } => {
                format!("OnlineMemory {{ start_address: {start_address}, length_bytes: {length_bytes} }}")
            }
            AgentRequest::OnlineCpus { target_count } => {
                format!("OnlineCpus {{ target_count: {target_count} }}")
            }
            AgentRequest::OfflineCpus { target_count } => {
                format!("OfflineCpus {{ target_count: {target_count} }}")
            }
            AgentRequest::GrowFilesystem {
                disk,
                expected_bytes,
            } => {
                format!("GrowFilesystem {{ disk: {disk:?}, expected_bytes: {expected_bytes} }}")
            }
            AgentRequest::AttachMount {
                share,
                read_only,
                target,
                ..
            } => format!(
                "AttachMount {{ share: {share}, read_only: {read_only}, target: {target} }}"
            ),
            AgentRequest::DetachMount { target } => format!("DetachMount {{ target: {target} }}"),
            AgentRequest::ListAttachedMounts => "ListAttachedMounts".into(),
            AgentRequest::RefreshCredentialTrust => "RefreshCredentialTrust".into(),
            AgentRequest::SetCredentialTrust { .. } => "SetCredentialTrust".into(),
            AgentRequest::KeepTerminals { keep } => format!("KeepTerminals {{ keep: {keep} }}"),
            AgentRequest::Ping => "Ping".into(),
            AgentRequest::FsNotify { events } => format!("FsNotify {{ count: {} }}", events.len()),
            AgentRequest::Pull { image, .. } => format!("Pull {{ image: {image} }}"),
            AgentRequest::Query { image, .. } => format!("Query {{ image: {image} }}"),
            AgentRequest::ListImages => "ListImages".into(),
            AgentRequest::GarbageCollect { .. } => "GarbageCollect".into(),
            AgentRequest::PrepareOverlay { .. } => "PrepareOverlay".into(),
            AgentRequest::PrepareFileAccess { .. } => "PrepareFileAccess".into(),
            AgentRequest::CleanupOverlay { .. } => "CleanupOverlay".into(),
            AgentRequest::FormatStorage => "FormatStorage".into(),
            AgentRequest::StorageStatus => "StorageStatus".into(),
            AgentRequest::MemoryStatus => "MemoryStatus".into(),
            AgentRequest::PressureStatus => "PressureStatus".into(),
            AgentRequest::NetworkTest { .. } => "NetworkTest".into(),
            AgentRequest::WatchListeners => "WatchListeners".into(),
            AgentRequest::ContainerPorts { .. } => "ContainerPorts".into(),
            AgentRequest::ContainerPortConnect { port, .. } => {
                format!("ContainerPortConnect {{ port: {port} }}")
            }
            AgentRequest::Shutdown { .. } => "Shutdown".into(),
            AgentRequest::ExportLayer { .. } => "ExportLayer".into(),
            AgentRequest::FlattenLayers { lowerdirs, .. } => {
                format!("FlattenLayers {{ count: {} }}", lowerdirs.len())
            }
            AgentRequest::VmExec { .. } => "VmExec".into(),
            AgentRequest::VmExecControlled { .. } => "VmExecControlled".into(),
            AgentRequest::InteractiveControl { .. } => "InteractiveControl".into(),
            AgentRequest::BranchpointWait { .. } => "BranchpointWait".into(),
            AgentRequest::BranchpointArm => "BranchpointArm".into(),
            AgentRequest::BranchpointPark => "BranchpointPark".into(),
            AgentRequest::BranchpointRelease { .. } => "BranchpointRelease".into(),
            AgentRequest::BranchpointActivate { .. } => "BranchpointActivate".into(),
            AgentRequest::BranchpointWaitWorkerReady { .. } => "BranchpointWaitWorkerReady".into(),
            AgentRequest::Run { image, .. } => format!("Run {{ image: {image} }}"),
            AgentRequest::Stdin { .. } => "Stdin".into(),
            AgentRequest::Resize { .. } => "Resize".into(),
            AgentRequest::FileWrite { .. } => "FileWrite".into(),
            AgentRequest::FileWriteBegin { .. } => "FileWriteBegin".into(),
            AgentRequest::DirectoryWriteBegin { .. } => "DirectoryWriteBegin".into(),
            AgentRequest::FileWriteChunk { .. } => "FileWriteChunk".into(),
            AgentRequest::FileRead { .. } => "FileRead".into(),
            AgentRequest::StatPath { .. } => "StatPath".into(),
            AgentRequest::ListDirectory { .. } => "ListDirectory".into(),
            AgentRequest::ArchiveDirectory { .. } => "ArchiveDirectory".into(),
            // Pod requests: spec/process JSON may carry env secrets — emit ids only.
            AgentRequest::PodCreate { id, .. } => format!("PodCreate {{ id: {id} }}"),
            AgentRequest::PodStart { id, exec_id } => match exec_id {
                Some(e) => format!("PodStart {{ id: {id}, exec: {e} }}"),
                None => format!("PodStart {{ id: {id} }}"),
            },
            AgentRequest::PodExec { id, exec_id, .. } => {
                format!("PodExec {{ id: {id}, exec: {exec_id} }}")
            }
            AgentRequest::PodSignal {
                id, signal, all, ..
            } => format!("PodSignal {{ id: {id}, signal: {signal}, all: {all} }}"),
            AgentRequest::PodPids { id } => format!("PodPids {{ id: {id} }}"),
            AgentRequest::PodStats { id } => format!("PodStats {{ id: {id} }}"),
            AgentRequest::PodPortForward { port } => format!("PodPortForward {{ port: {port} }}"),
            AgentRequest::PodDelete { id, exec_id } => match exec_id {
                Some(e) => format!("PodDelete {{ id: {id}, exec: {e} }}"),
                None => format!("PodDelete {{ id: {id} }}"),
            },
            AgentRequest::ContainerStart(spec) => format!(
                "ContainerStart {{ id: {}, image: {}, tty: {}, mounts: {} }}",
                spec.id,
                spec.image,
                spec.tty,
                spec.mounts.len()
            ),
            AgentRequest::ContainerPrepareFiles { overlay_id, .. } => {
                format!("ContainerPrepareFiles {{ overlay: {overlay_id} }}")
            }
            AgentRequest::ContainerBeginFiles(spec) => {
                format!("ContainerBeginFiles {{ overlay: {} }}", spec.overlay_id)
            }
            AgentRequest::ContainerEndFiles { overlay_id, .. } => {
                format!("ContainerEndFiles {{ overlay: {overlay_id} }}")
            }
            AgentRequest::ContainerSignal {
                overlay_id,
                signal,
                all,
            } => {
                format!("ContainerSignal {{ overlay: {overlay_id}, signal: {signal}, all: {all} }}")
            }
            AgentRequest::ContainerArchive {
                overlay_id,
                destination,
                ..
            } => {
                format!("ContainerArchive {{ overlay: {overlay_id}, destination: {destination} }}")
            }
            AgentRequest::ContainerTop { overlay_id } => {
                format!("ContainerTop {{ overlay: {overlay_id} }}")
            }
            AgentRequest::ContainerStats { overlay_id } => {
                format!("ContainerStats {{ overlay: {overlay_id} }}")
            }
            AgentRequest::ContainerDiff { overlay_id } => {
                format!("ContainerDiff {{ overlay: {overlay_id} }}")
            }
            AgentRequest::SetInterfaceAddresses { addresses } => {
                format!("SetInterfaceAddresses {{ addresses: {addresses:?} }}")
            }
            AgentRequest::SetPrimaryAddress {
                address, gateway, ..
            } => format!("SetPrimaryAddress {{ address: {address}, gateway: {gateway} }}"),
        }
    }
}

/// One entry of a [`AgentRequest::ListDirectory`] result.
///
/// Deliberately small: a name, what it is, and a size. A caller discovering a
/// tree wants to know where to recurse and what is worth downloading, and
/// anything richer invites the listing being used as a stat cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// Entry name, not a path: no separators, relative to the directory listed.
    pub name: String,
    /// `"file"`, `"dir"`, `"symlink"`, or `"other"` for sockets, devices and
    /// fifos, which a caller can see but should not try to download.
    pub kind: String,
    /// Size in bytes. Zero for anything that is not a regular file.
    #[serde(default)]
    pub size: u64,
}

/// Guest filesystem metadata; modes use POSIX permission bits, not host modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMetadata {
    /// `file`, `dir`, `symlink`, or `other` (devices, sockets and FIFOs).
    pub kind: String,
    /// Guest lstat size in bytes; a symlink's size describes its target text.
    pub size: u64,
    /// POSIX permission and special bits, masked to 07777.
    pub mode: u32,
    /// Owner's guest user ID.
    pub uid: u32,
    /// Owner's guest group ID.
    pub gid: u32,
    /// Modification time in whole seconds since the Unix epoch, rounded down.
    pub modified_secs: i64,
    /// Fractional nanoseconds within the modification second, below one billion.
    pub modified_nanos: u32,
    /// Literal symlink target; empty for other entry types.
    pub link_target: String,
    /// Absolute ultimate target for Docker-style follow-link requests.
    pub resolved_link_target: String,
}

/// Agent response types.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AgentResponse {
    /// Acknowledgement or sequenced I/O from a durable container execution.
    ContainerSession {
        /// Session event, scoped to the execution confirmed by attachment.
        event: container_session::Event,
    },
    /// Operation completed successfully.
    Ok {
        /// Response data (varies by request type).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<serde_json::Value>,
    },

    /// Pong response to ping.
    Pong {
        /// Protocol version.
        version: u32,
        /// Optional agent features that can evolve independently of the base protocol.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
    },

    /// Progress update (for long operations like pull).
    Progress {
        /// Human-readable message.
        message: String,
        /// Completion percentage (0-100).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        percent: Option<u8>,
        /// Current layer being processed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        layer: Option<String>,
    },

    /// Operation failed.
    Error {
        /// Error message.
        message: String,
        /// Error code (for programmatic handling).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },

    /// Command execution completed (non-interactive mode).
    Completed {
        /// Exit code from the command.
        exit_code: i32,
        /// Standard output (may be truncated). `Vec<u8>` preserves binary
        /// output (image bytes, tarballs, etc.) that would be truncated by
        /// `String` at the first non-UTF-8 byte. Serialized as base64 JSON
        /// string — the same format as the streaming `Stdout` variant.
        #[serde(with = "base64_bytes")]
        stdout: Vec<u8>,
        /// Standard error (may be truncated).
        #[serde(with = "base64_bytes")]
        stderr: Vec<u8>,
    },

    /// Command started (interactive mode).
    /// Indicates the command is running and ready to receive stdin.
    Started,

    /// Stdout data from a running command (interactive mode).
    Stdout {
        /// Output data.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },

    /// Stderr data from a running command (interactive mode).
    Stderr {
        /// Error output data.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },

    /// Command exited (interactive mode).
    Exited {
        /// Exit code from the command.
        exit_code: i32,
        /// The container was terminated by the cgroup OOM killer. The shim
        /// turns this into a TaskOOM event so the CRI reports
        /// `reason=OOMKilled`. Only ever set on a pod container's init exit.
        #[serde(default)]
        oom: bool,
    },

    /// PIDs inside a pod container (`PodPids` reply).
    Pids {
        /// Guest PIDs, container-init first when known.
        pids: Vec<u32>,
    },

    /// Resource usage sample for a pod container (`PodStats` reply). CPU time
    /// and resident memory are summed over the container's process tree read
    /// from /proc; the rest comes from the container's cgroup when it has one.
    Stats {
        /// Cumulative CPU time of the process tree, in nanoseconds.
        cpu_usage_ns: u64,
        /// Resident memory of the process tree, in bytes.
        memory_bytes: u64,
        /// Processes in the container.
        #[serde(default)]
        processes: u64,
        /// Most tasks the container may hold (its cgroup's `pids.max`); 0 when
        /// it has no limit.
        #[serde(default)]
        pids_limit: u64,
        /// Kernel memory charged to the container, in bytes.
        #[serde(default)]
        kernel_memory_bytes: u64,
        /// Times the kernel killed a process of the container for memory.
        #[serde(default)]
        oom_kills: u64,
    },

    /// Streaming binary-data chunk.
    ///
    /// Used by every streaming download direction: the agent sends
    /// one or more `DataChunk` responses in sequence, with `done: true`
    /// on the final chunk. Current producers: `ExportLayer` and
    /// `FileRead`.
    ///
    /// Payload size per chunk should stay under
    /// [`LAYER_CHUNK_SIZE`] so the encoded frame (~1.33× after
    /// base64) fits inside [`MAX_FRAME_SIZE`] with JSON overhead to
    /// spare.
    DataChunk {
        /// Chunk bytes. Empty allowed on the final frame (common for
        /// EOF-on-clean-boundary cases).
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// True on the final chunk of the stream.
        done: bool,
    },
}

// ============================================================================
// Error Code Constants
// ============================================================================
//
// Standard error codes for AgentResponse::Error. Using constants ensures
// consistency across the codebase and makes error handling more reliable.

/// Error codes for agent responses.
pub mod error_codes {
    /// Request payload was invalid or malformed.
    pub const INVALID_REQUEST: &str = "INVALID_REQUEST";
    /// Requested resource was not found.
    pub const NOT_FOUND: &str = "NOT_FOUND";
    /// Internal error during operation.
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
    /// Image pull operation failed.
    pub const PULL_FAILED: &str = "PULL_FAILED";
    /// Image query operation failed.
    pub const QUERY_FAILED: &str = "QUERY_FAILED";
    /// Command execution failed.
    pub const RUN_FAILED: &str = "RUN_FAILED";
    /// Command execution failed in container.
    pub const EXEC_FAILED: &str = "EXEC_FAILED";
    /// Process spawn failed.
    pub const SPAWN_FAILED: &str = "SPAWN_FAILED";
    /// Mount operation failed.
    pub const MOUNT_FAILED: &str = "MOUNT_FAILED";
    /// File I/O operation failed.
    pub const FILE_IO_FAILED: &str = "FILE_IO_FAILED";
    /// Overlay filesystem operation failed.
    pub const OVERLAY_FAILED: &str = "OVERLAY_FAILED";
    /// A persistent overlay was asked to run an image other than the one it
    /// was built from.
    pub const OVERLAY_IMAGE_CONFLICT: &str = "OVERLAY_IMAGE_CONFLICT";
    /// Cleanup operation failed.
    pub const CLEANUP_FAILED: &str = "CLEANUP_FAILED";
    /// Storage format operation failed.
    pub const FORMAT_FAILED: &str = "FORMAT_FAILED";
    /// Storage status query failed.
    pub const STATUS_FAILED: &str = "STATUS_FAILED";
    /// List operation failed.
    pub const LIST_FAILED: &str = "LIST_FAILED";
    /// Garbage collection failed.
    pub const GC_FAILED: &str = "GC_FAILED";
    /// Container creation failed.
    pub const CREATE_FAILED: &str = "CREATE_FAILED";
    /// Container start failed.
    pub const START_FAILED: &str = "START_FAILED";
    /// Container stop failed.
    pub const STOP_FAILED: &str = "STOP_FAILED";
    /// Container delete failed.
    pub const DELETE_FAILED: &str = "DELETE_FAILED";
    /// Export operation failed.
    pub const EXPORT_FAILED: &str = "EXPORT_FAILED";
    /// Serialization error.
    pub const SERIALIZATION_ERROR: &str = "SERIALIZATION_ERROR";
    /// Message size exceeds maximum.
    pub const MESSAGE_TOO_LARGE: &str = "MESSAGE_TOO_LARGE";
    /// Process wait operation failed.
    pub const WAIT_FAILED: &str = "WAIT_FAILED";
}

impl AgentResponse {
    /// The response's variant name and nothing else, for logs and error
    /// messages: the twin of [`AgentRequest::log_summary`].
    ///
    /// Use this, never `{:?}`, to report a response the caller did not
    /// expect. The guest chose its content, and `Debug` prints a payload byte
    /// by byte as decimal numbers, so one 32 MiB `Stdout` frame becomes a
    /// 160 MiB string. The match is exhaustive with no catch-all on purpose,
    /// as it is for requests.
    pub fn log_summary(&self) -> &'static str {
        match self {
            AgentResponse::ContainerSession { .. } => "ContainerSession",
            AgentResponse::Ok { .. } => "Ok",
            AgentResponse::Pong { .. } => "Pong",
            AgentResponse::Progress { .. } => "Progress",
            AgentResponse::Error { .. } => "Error",
            AgentResponse::Completed { .. } => "Completed",
            AgentResponse::Started => "Started",
            AgentResponse::Stdout { .. } => "Stdout",
            AgentResponse::Stderr { .. } => "Stderr",
            AgentResponse::Exited { .. } => "Exited",
            AgentResponse::Pids { .. } => "Pids",
            AgentResponse::Stats { .. } => "Stats",
            AgentResponse::DataChunk { .. } => "DataChunk",
        }
    }

    /// Create an error response with the given message and code.
    ///
    /// # Example
    ///
    /// ```
    /// use smolvm_protocol::{AgentResponse, error_codes};
    ///
    /// let response = AgentResponse::error("image not found", error_codes::NOT_FOUND);
    /// ```
    pub fn error(message: impl Into<String>, code: &str) -> Self {
        AgentResponse::Error {
            message: message.into(),
            code: Some(code.to_string()),
        }
    }

    /// Create an error response from a Result's error, with the given code.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let response = some_operation()
    ///     .map(|data| AgentResponse::ok_with_data(data))
    ///     .unwrap_or_else(|e| AgentResponse::from_err(e, error_codes::PULL_FAILED));
    /// ```
    pub fn from_err<E: std::fmt::Display>(err: E, code: &str) -> Self {
        AgentResponse::Error {
            message: err.to_string(),
            code: Some(code.to_string()),
        }
    }

    /// Create an Ok response with optional JSON data.
    pub fn ok(data: Option<serde_json::Value>) -> Self {
        AgentResponse::Ok { data }
    }

    /// Create an Ok response with JSON-serializable data.
    ///
    /// Returns an error response if serialization fails.
    pub fn ok_with_data<T: serde::Serialize>(data: T) -> Self {
        match serde_json::to_value(data) {
            Ok(value) => AgentResponse::Ok { data: Some(value) },
            Err(e) => AgentResponse::error(
                format!("failed to serialize response: {}", e),
                error_codes::SERIALIZATION_ERROR,
            ),
        }
    }

    /// Convert a Result into an AgentResponse.
    ///
    /// On success, serializes the value to JSON. On error, creates an error response.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let response = AgentResponse::from_result(
    ///     storage::pull_image(image),
    ///     error_codes::PULL_FAILED,
    /// );
    /// ```
    pub fn from_result<T, E>(result: Result<T, E>, error_code: &str) -> Self
    where
        T: serde::Serialize,
        E: std::fmt::Display,
    {
        match result {
            Ok(data) => Self::ok_with_data(data),
            Err(e) => Self::from_err(e, error_code),
        }
    }
}

/// Image information returned by Query/ListImages.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageInfo {
    /// Image reference.
    pub reference: String,
    /// Image digest (sha256:...).
    pub digest: String,
    /// Image size in bytes.
    pub size: u64,
    /// Creation timestamp (ISO 8601).
    pub created: Option<String>,
    /// Platform architecture.
    pub architecture: String,
    /// Platform OS.
    pub os: String,
    /// Number of layers.
    pub layer_count: usize,
    /// Layer digests in order.
    pub layers: Vec<String>,
    /// Image entrypoint (from OCI config).
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Image default command (from OCI config).
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Image environment variables (from OCI config).
    #[serde(default)]
    pub env: Vec<String>,
    /// Image working directory (from OCI config).
    #[serde(default)]
    pub workdir: Option<String>,
    /// Image default user (from OCI config).
    #[serde(default)]
    pub user: Option<String>,
}

/// Overlay preparation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayInfo {
    /// Path to the merged overlay rootfs.
    pub rootfs_path: String,
    /// Path to the upper (writable) directory.
    pub upper_path: String,
    /// Path to the work directory.
    pub work_path: String,
}

/// The guest's own account of machine memory, from `/proc/meminfo`.
///
/// This is what a machine is actually using. The host-side `phys_footprint`
/// answers a different question — it counts compressed pages at their
/// uncompressed size and keeps counting memory the guest has stopped needing —
/// so it runs well above these figures and should not be read as consumption.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryStatus {
    /// Total usable RAM the guest sees, in bytes. Slightly below the machine's
    /// configured size: the kernel reserves some before the allocator sees it.
    pub total_bytes: u64,
    /// Memory available for new allocations without swapping, in bytes. The
    /// figure to report, since `free_bytes` excludes reclaimable page cache.
    pub available_bytes: u64,
    /// Free memory in bytes: never allocated, or released and not reused.
    pub free_bytes: u64,
    /// Page cache in bytes. Counted inside `available_bytes`.
    pub cached_bytes: u64,
    /// Swap configured in the guest, in bytes. Zero when the guest has none.
    pub swap_total_bytes: u64,
    /// Swap in use, in bytes.
    pub swap_used_bytes: u64,
}

impl MemoryStatus {
    /// Memory the guest cannot hand back on demand.
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }
}

/// One resource's pressure stall information, as the guest kernel reports it
/// in `/proc/pressure/<resource>`.
///
/// `some` is the share of wall time during which at least one task was stalled
/// on the resource; `full` the share during which every runnable task was
/// (zero for CPU at the system level). The averages are percentages over the
/// last 10, 60 and 300 seconds; the totals are the stalled time since boot in
/// microseconds, so a reader sampling them can compute the share over any
/// window it likes.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PressureStall {
    /// `some avg10`, in percent.
    pub some_avg10: f64,
    /// `some avg60`, in percent.
    pub some_avg60: f64,
    /// `some avg300`, in percent.
    pub some_avg300: f64,
    /// `some total`: microseconds with at least one task stalled, since boot.
    pub some_total_us: u64,
    /// `full avg10`, in percent.
    pub full_avg10: f64,
    /// `full avg60`, in percent.
    pub full_avg60: f64,
    /// `full avg300`, in percent.
    pub full_avg300: f64,
    /// `full total`: microseconds with every task stalled, since boot.
    pub full_total_us: u64,
}

/// The guest's pressure stall information for CPU, memory and IO
/// (`PressureStatus` reply).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PressureStatus {
    /// Time tasks waited for a CPU.
    pub cpu: PressureStall,
    /// Time tasks waited for memory (reclaim, swap, refault).
    pub memory: PressureStall,
    /// Time tasks waited for block IO.
    pub io: PressureStall,
}

/// Storage status information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStatus {
    /// Whether the storage is formatted and ready.
    pub ready: bool,
    /// Total size in bytes.
    pub total_bytes: u64,
    /// Used size in bytes.
    pub used_bytes: u64,
    /// Number of cached layers.
    pub layer_count: usize,
    /// Number of cached images.
    pub image_count: usize,
}

/// Registry authentication credentials for pulling images.
///
/// `Debug` is hand-written to redact the password: this value is carried inside
/// `AgentRequest::Pull`, and any `{:?}` of that request (e.g. a tracing span)
/// would otherwise serialize the token verbatim into the machine's console log,
/// which is exposed over the logs API.
#[derive(Clone, Serialize, Deserialize)]
pub struct RegistryAuth {
    /// Username for authentication.
    pub username: String,
    /// Password or token for authentication.
    pub password: String,
}

impl std::fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryAuth")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

// ============================================================================
// Workload VM Protocol (Command Execution)
// ============================================================================

/// Messages from host to workload VM.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostMessage {
    /// Authentication request.
    Auth {
        /// Authentication token (base64).
        token: String,
        /// Protocol version.
        protocol_version: u32,
    },

    /// Run a command.
    Run {
        /// Request ID for correlating responses.
        request_id: u64,
        /// Command and arguments.
        command: Vec<String>,
        /// Environment variables.
        env: Vec<(String, String)>,
        /// Working directory.
        workdir: Option<String>,
    },

    /// Execute a command in running VM.
    Exec {
        /// Request ID.
        request_id: u64,
        /// Command and arguments.
        command: Vec<String>,
        /// Allocate a TTY.
        tty: bool,
    },

    /// Send a signal to a running command.
    Signal {
        /// Request ID of the command.
        request_id: u64,
        /// Signal number.
        signal: i32,
    },

    /// Request graceful shutdown.
    Stop {
        /// Timeout in milliseconds.
        timeout_ms: u64,
    },
}

/// Messages from workload VM to host.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestMessage {
    /// Authentication successful.
    AuthOk,

    /// Authentication failed.
    AuthFailed,

    /// VM is ready to receive commands.
    Ready,

    /// Command started.
    Started {
        /// Request ID.
        request_id: u64,
    },

    /// Stdout data from command.
    Stdout {
        /// Request ID.
        request_id: u64,
        /// Output data.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// Whether output was truncated.
        truncated: bool,
    },

    /// Stderr data from command.
    Stderr {
        /// Request ID.
        request_id: u64,
        /// Output data.
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
        /// Whether output was truncated.
        truncated: bool,
    },

    /// Command exited.
    Exit {
        /// Request ID.
        request_id: u64,
        /// Exit code.
        code: i32,
        /// Exit reason.
        reason: String,
    },

    /// Error occurred.
    Error {
        /// Request ID (if applicable).
        request_id: Option<u64>,
        /// Error message.
        message: String,
    },
}

// ============================================================================
// Wire Format Helpers
// ============================================================================

/// Envelope that wraps any message with an optional trace ID for correlation.
///
/// On the wire, the trace_id is flattened into the JSON alongside the message
/// fields: `{"trace_id":"abc123","method":"ping"}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope<T> {
    /// Trace ID for correlating host API requests to agent operations.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub trace_id: Option<String>,
    /// Binary streaming version understood by the sender. Old peers ignore it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub binary_stream: Option<u8>,
    /// The wrapped message.
    #[serde(flatten)]
    pub body: T,
}

impl<T> Envelope<T> {
    /// Create an envelope with no trace ID.
    pub fn new(body: T) -> Self {
        Self {
            trace_id: None,
            binary_stream: None,
            body,
        }
    }

    /// Create an envelope with an optional trace ID.
    pub fn with_trace_id(body: T, trace_id: Option<String>) -> Self {
        Self {
            trace_id,
            binary_stream: None,
            body,
        }
    }
}

/// Encode a message to wire format (length-prefixed JSON).
pub fn encode_message<T: Serialize>(msg: &T) -> Result<Vec<u8>, serde_json::Error> {
    let json = serde_json::to_vec(msg)?;
    let len = json.len() as u32;

    let mut buf = Vec::with_capacity(4 + json.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&json);

    Ok(buf)
}

/// Decode a message from wire format.
pub fn decode_message<T: for<'de> Deserialize<'de>>(data: &[u8]) -> Result<T, DecodeError> {
    if data.len() < 4 {
        return Err(DecodeError::TooShort);
    }

    let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;

    if len > MAX_FRAME_SIZE as usize {
        return Err(DecodeError::TooLarge(len));
    }

    if data.len() < 4 + len {
        return Err(DecodeError::Incomplete {
            expected: len,
            got: data.len() - 4,
        });
    }

    serde_json::from_slice(&data[4..4 + len]).map_err(DecodeError::Json)
}

/// Error decoding a wire message.
#[derive(Debug)]
pub enum DecodeError {
    /// Data too short to contain length header.
    TooShort,
    /// Frame size exceeds maximum.
    TooLarge(usize),
    /// Incomplete frame.
    Incomplete {
        /// Expected length.
        expected: usize,
        /// Actual length.
        got: usize,
    },
    /// JSON parse error.
    Json(serde_json::Error),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::TooShort => write!(f, "data too short for length header"),
            DecodeError::TooLarge(size) => write!(f, "frame too large: {} bytes", size),
            DecodeError::Incomplete { expected, got } => {
                write!(
                    f,
                    "incomplete frame: expected {} bytes, got {}",
                    expected, got
                )
            }
            DecodeError::Json(e) => write!(f, "JSON decode error: {}", e),
        }
    }
}

impl std::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    #[test]
    fn memory_growth_roundtrips_numeric_geometry_only() {
        let request = super::AgentRequest::OnlineMemory {
            start_address: 1 << 30,
            length_bytes: 128 << 20,
        };
        let wire = serde_json::to_string(&request).unwrap();
        assert!(matches!(
            serde_json::from_str::<super::AgentRequest>(&wire).unwrap(),
            super::AgentRequest::OnlineMemory {
                start_address: 1073741824,
                length_bytes: 134217728
            }
        ));
        for invalid in [
            r#"{"method":"online_memory","start_address":-1,"length_bytes":4096}"#,
            r#"{"method":"online_memory","start_address":"/dev/mem","length_bytes":4096}"#,
        ] {
            assert!(serde_json::from_str::<super::AgentRequest>(invalid).is_err());
        }
    }
    #[test]
    fn cpu_growth_roundtrips_a_numeric_count_only() {
        let req = super::AgentRequest::OnlineCpus { target_count: 4 };
        let wire = serde_json::to_string(&req).unwrap();
        assert!(matches!(
            serde_json::from_str::<super::AgentRequest>(&wire).unwrap(),
            super::AgentRequest::OnlineCpus { target_count: 4 }
        ));
        assert!(serde_json::from_str::<super::AgentRequest>(
            r#"{"method":"online_cpus","target_count":256}"#
        )
        .is_err());
    }
    #[test]
    fn filesystem_growth_uses_only_managed_disk_names() {
        use super::{AgentRequest, ManagedDisk};
        let request = AgentRequest::GrowFilesystem {
            disk: ManagedDisk::Storage,
            expected_bytes: 2147483648,
        };
        let wire = serde_json::to_value(&request).unwrap();
        assert_eq!(wire["method"], "grow_filesystem");
        assert_eq!(wire["disk"], "storage");
        assert!(matches!(
            serde_json::from_value::<AgentRequest>(wire).unwrap(),
            AgentRequest::GrowFilesystem {
                disk: ManagedDisk::Storage,
                expected_bytes: 2147483648
            }
        ));
        assert!(serde_json::from_str::<AgentRequest>(
            r#"{"method":"grow_filesystem","disk":"/dev/vdc","expected_bytes":2147483648}"#
        )
        .is_err());
    }

    use super::*;

    #[test]
    fn file_write_without_owner_fields_still_parses() {
        // Requests from clients predating uid/gid must keep deserializing.
        let old = r#"{"method":"file_write","path":"/x","data":"aGk=","mode":420}"#;
        let req: AgentRequest = serde_json::from_str(old).unwrap();
        match req {
            AgentRequest::FileWrite { mode, uid, gid, .. } => {
                assert_eq!(mode, Some(420));
                assert_eq!(uid, None);
                assert_eq!(gid, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn flatten_layers_output_is_optional() {
        // A client predating streaming always names a guest path to stage the
        // archive at, and must keep deserializing.
        let staged =
            r#"{"method":"flatten_layers","lowerdirs":["/a","/b"],"output":"/storage/x.tar"}"#;
        let req: AgentRequest = serde_json::from_str(staged).unwrap();
        match req {
            AgentRequest::FlattenLayers { lowerdirs, output } => {
                assert_eq!(lowerdirs, vec!["/a".to_string(), "/b".to_string()]);
                assert_eq!(output, Some("/storage/x.tar".to_string()));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Omitting it asks the agent to stream the archive back instead, which is
        // what keeps a large export from needing room for a second full copy.
        let streamed = r#"{"method":"flatten_layers","lowerdirs":["/a","/b"]}"#;
        let req: AgentRequest = serde_json::from_str(streamed).unwrap();
        match req {
            AgentRequest::FlattenLayers { output, .. } => assert_eq!(output, None),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let req = AgentRequest::Pull {
            image: "alpine:latest".to_string(),
            cache_as: Some("docker.io/library/alpine:latest".to_string()),
            oci_platform: Some("linux/arm64".to_string()),
            auth: None,
            proxy: None,
            no_proxy: None,
        };

        let encoded = encode_message(&req).unwrap();
        let decoded: AgentRequest = decode_message(&encoded).unwrap();

        let AgentRequest::Pull {
            image,
            cache_as,
            oci_platform,
            auth,
            proxy,
            no_proxy,
        } = decoded
        else {
            panic!("expected Pull variant, got {:?}", decoded);
        };
        assert_eq!(image, "alpine:latest");
        assert_eq!(
            cache_as,
            Some("docker.io/library/alpine:latest".to_string())
        );
        assert_eq!(oci_platform, Some("linux/arm64".to_string()));
        assert!(auth.is_none());
        assert!(proxy.is_none());
        assert!(no_proxy.is_none());
    }

    #[test]
    fn test_encode_decode_with_auth() {
        let req = AgentRequest::Pull {
            image: "ghcr.io/owner/repo:latest".to_string(),
            cache_as: None,
            oci_platform: None,
            auth: Some(RegistryAuth {
                username: "testuser".to_string(),
                password: "testpass".to_string(),
            }),
            proxy: None,
            no_proxy: None,
        };

        let encoded = encode_message(&req).unwrap();
        let decoded: AgentRequest = decode_message(&encoded).unwrap();

        let AgentRequest::Pull {
            image,
            cache_as,
            oci_platform,
            auth,
            proxy: _,
            no_proxy: _,
        } = decoded
        else {
            panic!("expected Pull variant, got {:?}", decoded);
        };
        assert_eq!(image, "ghcr.io/owner/repo:latest");
        assert!(cache_as.is_none());
        assert!(oci_platform.is_none());
        let auth = auth.expect("auth should be Some");
        assert_eq!(auth.username, "testuser");
        assert_eq!(auth.password, "testpass");
    }

    #[test]
    fn test_encode_decode_with_proxy() {
        let req = AgentRequest::Pull {
            image: "alpine:latest".to_string(),
            cache_as: None,
            oci_platform: None,
            auth: None,
            proxy: Some("http://192.168.127.254:3128".to_string()),
            no_proxy: Some("127.0.0.1,localhost,.internal".to_string()),
        };

        let encoded = encode_message(&req).unwrap();
        let decoded: AgentRequest = decode_message(&encoded).unwrap();

        let AgentRequest::Pull {
            proxy, no_proxy, ..
        } = decoded
        else {
            panic!("expected Pull variant, got {:?}", decoded);
        };
        assert_eq!(proxy.as_deref(), Some("http://192.168.127.254:3128"));
        assert_eq!(no_proxy.as_deref(), Some("127.0.0.1,localhost,.internal"));
    }

    #[test]
    fn test_decode_too_short() {
        let data = [0u8; 2];
        let result: Result<AgentRequest, _> = decode_message(&data);
        assert!(matches!(result, Err(DecodeError::TooShort)));
    }

    #[test]
    fn test_decode_incomplete() {
        let mut data = vec![0, 0, 0, 100]; // claims 100 bytes
        data.extend_from_slice(b"{}"); // only 2 bytes of payload
        let result: Result<AgentRequest, _> = decode_message(&data);
        assert!(matches!(result, Err(DecodeError::Incomplete { .. })));
    }

    #[test]
    fn test_agent_request_serialization() {
        let req = AgentRequest::Ping;
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("ping"));

        let req = AgentRequest::PrepareOverlay {
            image: "ubuntu:22.04".to_string(),
            workload_id: "wl-123".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("prepare_overlay"));
    }

    #[test]
    fn prepare_file_access_wire_only_identifies_the_image_and_overlay() {
        let request = AgentRequest::PrepareFileAccess {
            image: "alpine:3.20".into(),
            workload_id: "fork-overlay-owner".into(),
        };
        let wire = serde_json::to_string(&request).unwrap();
        assert_eq!(
            wire,
            r#"{"method":"prepare_file_access","image":"alpine:3.20","workload_id":"fork-overlay-owner"}"#
        );
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(&wire).unwrap(),
            AgentRequest::PrepareFileAccess { image, workload_id }
                if image == "alpine:3.20" && workload_id == "fork-overlay-owner"
        ));
    }

    /// `workload_user` is additive: omitted from the wire when unset, so an
    /// older agent sees the request it always did, and absent from an older
    /// host's request, which reads as unset.
    #[test]
    fn run_workload_user_is_omitted_when_unset_and_read_when_absent() {
        let old_wire = r#"{"method":"run","image":"alpine","command":["true"],"workdir":null}"#;
        let request: AgentRequest = serde_json::from_str(old_wire).unwrap();
        assert!(matches!(
            request,
            AgentRequest::Run {
                workload_user: None,
                ..
            }
        ));
        let wire = serde_json::to_string(&request).unwrap();
        assert!(!wire.contains("workload_user"), "{wire}");

        let mut request: AgentRequest = serde_json::from_str(old_wire).unwrap();
        if let AgentRequest::Run { workload_user, .. } = &mut request {
            *workload_user = Some("2000".into());
        }
        let wire = serde_json::to_string(&request).unwrap();
        assert!(wire.contains(r#""workload_user":"2000""#), "{wire}");
        assert!(matches!(
            serde_json::from_str::<AgentRequest>(&wire).unwrap(),
            AgentRequest::Run { workload_user: Some(u), .. } if u == "2000"
        ));
    }

    #[test]
    fn test_agent_response_serialization() {
        let resp = AgentResponse::Pong {
            version: PROTOCOL_VERSION,
            capabilities: vec![forkpoint::TYPED_BRANCHPOINT_CAPABILITY.to_string()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("pong"));
        assert!(json.contains(forkpoint::TYPED_BRANCHPOINT_CAPABILITY));

        let legacy: AgentResponse =
            serde_json::from_str(r#"{"status":"pong","version":1}"#).unwrap();
        assert!(matches!(
            legacy,
            AgentResponse::Pong {
                version: PROTOCOL_VERSION,
                capabilities
            } if capabilities.is_empty()
        ));

        let resp = AgentResponse::Progress {
            message: "Pulling layer 1/3".to_string(),
            percent: Some(33),
            layer: Some("sha256:abc123".to_string()),
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("progress"));
    }

    #[test]
    fn file_write_begin_roundtrips() {
        let req = AgentRequest::FileWriteBegin {
            path: "/tmp/target".into(),
            mode: Some(0o600),
            uid: Some(1000),
            gid: Some(1000),
            total_size: 123_456_789,
            target: Some(WorkloadTarget::Container {
                image: "alpine:3.20".into(),
                overlay_id: "web".into(),
            }),
        };
        let bytes = encode_message(&req).unwrap();
        let back: AgentRequest = decode_message(&bytes).unwrap();
        match back {
            AgentRequest::FileWriteBegin {
                path,
                mode,
                uid,
                gid,
                total_size,
                target,
            } => {
                assert_eq!(path, "/tmp/target");
                assert_eq!(mode, Some(0o600));
                assert_eq!(uid, Some(1000));
                assert_eq!(gid, Some(1000));
                assert_eq!(total_size, 123_456_789);
                assert_eq!(
                    target,
                    Some(WorkloadTarget::Container {
                        image: "alpine:3.20".into(),
                        overlay_id: "web".into(),
                    })
                );
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn file_requests_without_a_target_match_older_hosts_and_agents() {
        // An older host sends no target; the agent then infers it.
        let old: AgentRequest =
            serde_json::from_str(r#"{"method":"file_read","path":"/etc/hostname"}"#).unwrap();
        assert!(matches!(old, AgentRequest::FileRead { target: None, .. }));
        // A request without a target serializes exactly as before, so an
        // older agent sees no new field.
        let json = serde_json::to_string(&AgentRequest::ListDirectory {
            path: "/root".into(),
            target: None,
        })
        .unwrap();
        assert!(!json.contains("target"), "{json}");
        let json = serde_json::to_string(&AgentRequest::ListDirectory {
            path: "/root".into(),
            target: Some(WorkloadTarget::Vm),
        })
        .unwrap();
        assert!(json.contains(r#""target":{"kind":"vm"}"#), "{json}");
    }

    #[test]
    fn file_write_chunk_roundtrips_binary_data() {
        // Binary data (bytes outside UTF-8) must survive the base64
        // trip intact. If the encoding ever silently lossifies, this
        // fires.
        let payload: Vec<u8> = (0u8..=255).collect();
        let req = AgentRequest::FileWriteChunk {
            data: payload.clone(),
            done: true,
        };
        let bytes = encode_message(&req).unwrap();
        let back: AgentRequest = decode_message(&bytes).unwrap();
        match back {
            AgentRequest::FileWriteChunk { data, done } => {
                assert_eq!(data, payload);
                assert!(done);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn file_write_size_constants_are_frame_safe() {
        // Sanity: a single streaming chunk at FILE_WRITE_CHUNK_SIZE
        // must fit inside MAX_FRAME_SIZE after base64 (+ ~33%) and
        // JSON overhead. If anyone bumps CHUNK_SIZE past the limit,
        // this test fires before production does.
        let chunk_bytes = FILE_WRITE_CHUNK_SIZE as u64;
        let base64_bytes = chunk_bytes.div_ceil(3) * 4; // ceil(n/3)*4
        let json_overhead = 256u64; // method tag, done bool, quotes
        let total = base64_bytes + json_overhead;
        assert!(
            total < MAX_FRAME_SIZE as u64,
            "FILE_WRITE_CHUNK_SIZE of {} bytes would produce a frame \
             of ~{} bytes which exceeds MAX_FRAME_SIZE of {}",
            chunk_bytes,
            total,
            MAX_FRAME_SIZE
        );
    }

    #[test]
    fn test_ports_constants() {
        assert_eq!(ports::WORKLOAD_CONTROL, 5000);
        assert_eq!(ports::WORKLOAD_LOGS, 5001);
        assert_eq!(ports::AGENT_CONTROL, 6000);
        assert_eq!(ports::SSH_AGENT, 6001);
    }

    #[test]
    fn test_cid_constants() {
        assert_eq!(cid::HOST, 2);
        assert_eq!(cid::GUEST, 3);
    }

    #[test]
    fn test_envelope_serialization_with_trace_id() {
        let req = AgentRequest::Ping;
        let envelope = Envelope::with_trace_id(&req, Some("abc123".to_string()));
        let json = serde_json::to_string(&envelope).unwrap();

        // trace_id should be flattened alongside the method tag
        assert!(json.contains("\"trace_id\":\"abc123\""));
        assert!(json.contains("\"method\":\"ping\""));

        // Deserialize back — Envelope<AgentRequest> with flatten
        let parsed: Envelope<AgentRequest> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.trace_id.as_deref(), Some("abc123"));
        assert!(matches!(parsed.body, AgentRequest::Ping));
    }

    #[test]
    fn test_envelope_without_trace_id() {
        let req = AgentRequest::Ping;
        let envelope = Envelope::new(&req);
        let json = serde_json::to_string(&envelope).unwrap();

        // No trace_id field (skip_serializing_if = None)
        assert!(!json.contains("trace_id"));
        assert!(json.contains("\"method\":\"ping\""));
    }

    #[test]
    fn test_envelope_backward_compat_bare_request() {
        // A bare AgentRequest (no Envelope) should fail to parse as Envelope
        // but succeed as bare AgentRequest — this is the agent's fallback path
        let bare_json = r#"{"method":"ping"}"#;

        // Envelope parse should fail (no body field to flatten into)
        // Actually with flatten, this may work — let's verify
        let envelope_result = serde_json::from_str::<Envelope<AgentRequest>>(bare_json);
        let bare_result = serde_json::from_str::<AgentRequest>(bare_json);

        // At least one must succeed for backward compat
        assert!(
            envelope_result.is_ok() || bare_result.is_ok(),
            "Neither Envelope nor bare parse succeeded"
        );

        // Bare parse must always work
        assert!(bare_result.is_ok());
        assert!(matches!(bare_result.unwrap(), AgentRequest::Ping));

        // If Envelope works, trace_id should be None
        if let Ok(env) = envelope_result {
            assert!(env.trace_id.is_none());
        }
    }
}

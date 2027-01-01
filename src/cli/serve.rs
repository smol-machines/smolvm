//! HTTP API server command.

use axum::Router;
use clap::Parser;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use smolvm::api::state::ApiState;
use smolvm::Result;

use super::openapi::OpenapiCmd;

/// Start the HTTP API server for programmatic control.
#[derive(Parser, Debug)]
#[command(about = "Start the HTTP API server for programmatic machine management")]
pub enum ServeCmd {
    /// Start the HTTP API server
    #[command(after_long_help = "\
Machines persist independently of the server - they continue running even if the server stops.

API ENDPOINTS:
  GET    /health                      Health check
  POST   /api/v1/machines             Create machine
  GET    /api/v1/machines             List machines
  GET    /api/v1/machines/:id         Get machine status
  POST   /api/v1/machines/:id/start   Start machine
  POST   /api/v1/machines/:id/branches Create a copy-on-write child
  POST   /api/v1/machines/:id/checkpoint Capture a durable checkpoint
  POST   /api/v1/machines/:id/sync    Synchronize staged mounts
  POST   /api/v1/machines/:id/stop    Stop machine
  POST   /api/v1/machines/:id/exec    Execute command
  DELETE /api/v1/machines/:id         Delete machine

EXAMPLES:
  smolvm serve start                                Listen on the default address (shown under --listen)
  smolvm serve start -l 127.0.0.1:9000              Listen on loopback TCP, port 9000
  smolvm serve start -l unix:///tmp/smol.sock       Listen on a Unix domain socket
  smolvm serve start -v                             Enable verbose logging")]
    // Boxed: the server flags dwarf the other variant.
    Start(Box<ServeStartCmd>),

    /// Export OpenAPI specification for SDK generation
    Openapi(OpenapiCmd),
}

impl ServeCmd {
    pub fn run(self) -> Result<()> {
        match self {
            ServeCmd::Start(cmd) => (*cmd).run(),
            ServeCmd::Openapi(cmd) => cmd.run(),
        }
    }
}

#[derive(Parser, Debug)]
pub struct ServeStartCmd {
    /// Address and port or Unix socket path to listen on
    #[arg(
        short,
        long,
        default_value_t = default_listen_value(),
        value_name = "ADDR:PORT|PATH"
    )]
    listen: String,

    /// Enable debug logging (or set RUST_LOG=debug)
    #[arg(short, long)]
    verbose: bool,

    /// Serve the API on a non-loopback TCP address without authentication.
    /// Without it, such an address is refused unless mutual TLS is configured
    /// (SMOLVM_SERVE_TLS_CERT/_KEY/_CLIENT_CA): anyone who reaches the port can
    /// create machines and run commands in them.
    #[arg(long = "insecure-no-auth")]
    insecure_no_auth: bool,

    /// Origins whose web pages may call the API (repeatable). Defaults to
    /// localhost:8080 and localhost:3000. Requests from other pages are refused.
    /// A client that reaches a loopback --listen under a DNS name needs that
    /// name here too, e.g. --cors-origin http://host.docker.internal:8080.
    #[arg(long = "cors-origin", value_name = "ORIGIN")]
    cors_origins: Vec<String>,

    /// Output logs as structured JSON (for log aggregators)
    #[arg(long)]
    json_logs: bool,

    /// Seccomp syscall-allowlist mode for VM boot subprocesses (untrusted-guest
    /// hardening): `enforce` kills the VMM on a disallowed syscall, `audit` logs
    /// only, `off` disables. Linux (x86_64 and arm64) only; ignored elsewhere. A
    /// pre-set SMOLVM_SECCOMP env var takes precedence.
    #[arg(long, value_name = "MODE", default_value = "enforce")]
    seccomp: String,

    /// Landlock filesystem-confinement mode for VM boot subprocesses: `enforce`
    /// restricts each VMM to its own rootfs/disks/devices (denying the rest of
    /// the host fs), `off` disables. Linux-only; ignored elsewhere. A pre-set
    /// SMOLVM_LANDLOCK env var takes precedence.
    #[arg(long, value_name = "MODE", default_value = "enforce")]
    landlock: String,

    /// Let machines run with nested virtualization (`nestedVirt` on create).
    /// Off by default: it exposes the host kernel's nested-KVM code to the
    /// guest, so enable it only on a server that runs trusted workloads. Turning
    /// it off again also stops existing nested machines from starting.
    #[arg(long = "allow-nested-virt")]
    allow_nested_virt: bool,

    /// Loopback port for the guest rollout routes. Every server binds it,
    /// whatever --listen says, so give each its own to run several on one
    /// host. Running machines keep the port they started with.
    #[arg(
        long = "guest-rollout-port",
        value_name = "PORT",
        env = "SMOLVM_GUEST_ROLLOUT_HOST_PORT",
        default_value_t = smolvm::api::guest_rollout::GUEST_ROLLOUT_PORT,
        value_parser = clap::value_parser!(u16).range(1..)
    )]
    guest_rollout_port: u16,

    /// Directory of cache disk bases the API may attach (`cacheDisk` on
    /// create) and publish into. A request names a base by file name in this
    /// directory, never by path. Unset: the API refuses cache disks.
    #[arg(long = "cache-disk-dir", value_name = "DIR")]
    cache_disk_dir: Option<std::path::PathBuf>,

    /// Most GiB the cache disk bases may hold before the least recently used
    /// unattached ones are removed (they are fetched again when needed). A
    /// tenth of the filesystem is always kept free as well. Default: half the
    /// filesystem holding `--cache-disk-dir`.
    #[arg(long = "cache-disk-max-gb", value_name = "GIB", requires = "cache_disk_dir",
          value_parser = clap::value_parser!(u64).range(1..))]
    cache_disk_max_gb: Option<u64>,

    /// Directory of local images the API may create machines from: `docker
    /// save` / OCI archives and unpacked rootfs directories. A request's `image`
    /// path must resolve inside it. Unset: the API accepts registry images only.
    #[arg(long = "local-image-dir", value_name = "DIR")]
    local_image_dir: Option<std::path::PathBuf>,

    /// Flag, or block, guest traffic to destinations on this watchlist. Each line
    /// is `<label> dns-sha256:<hex>` or `<label> ip-sha256:<hex>`: SHA-256 of a
    /// lowercased DNS name (its subdomains match too) or of an IP address's text.
    /// Matches are recorded per machine and reported as `egressSignals` in the
    /// machine API. A line ending in `block` also answers a matching lookup as
    /// nonexistent and drops matching connections. The file is re-read when it
    /// changes. Applies to virtio-net machines. Off by default.
    #[arg(long = "egress-watchlist", value_name = "PATH")]
    egress_watchlist: Option<std::path::PathBuf>,

    /// Seconds to trust the digest an image tag resolved to when attaching an
    /// image seed to a new machine. Within the window, creates and starts of
    /// the same image with the same credentials skip the registry round trip;
    /// a moved tag or a revoked credential is noticed once it expires. A
    /// request that brings its own registry credentials is cached under those
    /// credentials only. 0 (the default) resolves on every create and start.
    #[arg(long = "seed-digest-ttl", value_name = "SECONDS", default_value_t = 0)]
    seed_digest_ttl: u64,

    /// Require the mTLS client certificate's subject CN to equal this value
    /// for API access. Only applies when serve TLS is configured
    /// (SMOLVM_SERVE_TLS_CERT/_KEY/_CLIENT_CA). Unset (the default), every
    /// client certificate signed by the client CA is accepted for every route.
    #[arg(
        long = "mtls-client-cn",
        value_name = "CN",
        env = "SMOLVM_SERVE_TLS_CLIENT_CN"
    )]
    mtls_client_cn: Option<String>,

    /// With --mtls-client-cn, also accept other client certificates signed by
    /// the client CA, but only for the peer blob routes (/p2p/). Use this when
    /// sibling hosts fetch cached layers from this one. Without it, such
    /// certificates are refused at the TLS handshake.
    #[arg(
        long = "mtls-allow-peer-blobs",
        env = "SMOLVM_SERVE_TLS_ALLOW_PEER_BLOBS",
        value_parser = clap::builder::BoolishValueParser::new(),
        action = clap::ArgAction::SetTrue
    )]
    mtls_allow_peer_blobs: bool,

    /// Also listen on this address for sibling hosts, and let a checkpoint taken
    /// to move a machine leave its RAM out for the host that takes the machine
    /// over to fetch from here directly. Only hosts with a certificate of the
    /// serve TLS client CA can connect, and only to fetch RAM they were given
    /// the key of. Needs serve TLS. Unset, every checkpoint carries its RAM.
    #[arg(long = "peer-listen", value_name = "ADDR:PORT")]
    peer_listen: Option<SocketAddr>,

    /// Seconds a stopping server gives in-flight requests to finish once it has
    /// stopped accepting connections. Whatever still runs after that is dropped
    /// and the process exits. Without the flag, SMOLVM_SERVE_SHUTDOWN_GRACE_SECS
    /// is read, then the default of 5. Capped at 3600. Connections are refused
    /// for as long as the grace lasts, so to restart without cutting off a long
    /// exec, wait for `GET /inflight` on the loopback door to report nothing in
    /// flight before stopping serve rather than raising this.
    #[arg(long = "shutdown-grace", value_name = "SECS")]
    shutdown_grace: Option<u64>,

    /// Restored checkpoints to keep extracted after their machines are gone,
    /// so restoring one again reuses it instead of fetching and unpacking it
    /// again (0 keeps none). A server restores far more than a CLI session,
    /// so this is larger than `machine create`'s default.
    #[arg(
        long = "restore-cache-entries",
        value_name = "N",
        default_value_t = 32,
        value_parser = clap::value_parser!(u16).range(0..=1024)
    )]
    restore_cache_entries: u16,

    /// Space those kept checkpoints may hold together, in GiB. Each holds a
    /// whole checkpoint's RAM and disks.
    #[arg(long = "restore-cache-gib", value_name = "GiB", default_value_t = 256)]
    restore_cache_gib: u64,

    /// Boot restored machines before their disks are copied: each disk is
    /// read from the checkpoint store as the guest touches it and filled in
    /// the background. Needs the libkrun bundled with this smolvm.
    #[arg(long = "lazy-disks")]
    lazy_disks: bool,

    /// With --lazy-disks, on a Linux node that drops each VM to its own uid,
    /// also rebuild restored RAM from the checkpoint store as the guest
    /// touches it. Each such machine holds its own copy of the checkpoint's
    /// RAM that the host cannot evict, where an ordinary restore shares one
    /// the page cache can drop: use it only with memory to spare.
    #[arg(long = "lazy-ram", requires = "lazy_disks")]
    lazy_ram: bool,

    /// Space for captured checkpoints kept beside the machine's host, in GiB, so
    /// restoring one here skips the download. SMOLVM_PREPARED_CHECKPOINT_CACHE_MAX_BYTES,
    /// when set, still takes precedence.
    #[arg(
        long = "prepared-checkpoint-cache-gib",
        value_name = "GiB",
        default_value_t = 64
    )]
    prepared_checkpoint_cache_gib: u64,
}

/// The restore cache a server keeps, from its flags.
fn server_restore_cache(entries: u16, gib: u64) -> smolvm::portable_checkpoint::RestoreCache {
    smolvm::portable_checkpoint::RestoreCache {
        entries: usize::from(entries),
        max_bytes: gib.saturating_mul(1024 * 1024 * 1024),
    }
}

/// A failed `serve start` must leave VMs loaded from the database running.
/// Their managers adopt the live child on reconnect, and would stop it on Drop
/// unless detached before the last API state reference goes away.
struct DetachMachinesOnExit(Arc<ApiState>);

impl Drop for DetachMachinesOnExit {
    fn drop(&mut self) {
        self.0.detach_all();
    }
}

impl ServeStartCmd {
    /// Run the serve command.
    pub fn run(self) -> Result<()> {
        // Set JSON log format for the logging initializer to pick up
        if self.json_logs {
            std::env::set_var("SMOLVM_LOG_FORMAT", "json");
        }

        // Data root. Per-VM uid isolation needs every smolvm path traversable by
        // the dropped uids; XDG-under-a-700-home isn't, a system data root is.
        // serve additionally auto-defaults to /var/lib/smolvm when privileged
        // (allow_auto = true). An explicit SMOLVM_DATA_DIR was already applied for
        // every command in main(); calling again is idempotent. Single-threaded
        // before the tokio runtime, so set_var is safe.
        smolvm::process::apply_system_data_root(/* allow_auto */ true);

        // Size the checkpoint caches for a server before any request can restore
        // or capture one.
        let restore_cache =
            server_restore_cache(self.restore_cache_entries, self.restore_cache_gib);
        smolvm::portable_checkpoint::RestoreCache::set_process(restore_cache);
        // Other smolvm processes on this node trim the same cache; they follow
        // this sizing rather than the CLI's.
        if let Err(error) = restore_cache.persist_for_node() {
            tracing::warn!(%error, "could not record the restore cache policy for this node");
        }
        smolvm::portable_checkpoint::set_prepared_checkpoint_budget(
            self.prepared_checkpoint_cache_gib
                .saturating_mul(1024 * 1024 * 1024),
        );

        // Lock the state dirs holding machine records / credentials / config down
        // to 0700 so a Landlock-exempt fork clone (which runs as its golden's uid)
        // can't read other tenants' data through the now world-traversable data
        // root. These sit OUTSIDE the traversable VM-data/rootfs chains, so this
        // doesn't affect VM boots.
        #[cfg(target_os = "linux")]
        if smolvm::process::vm_uid_drop_active() {
            use std::os::unix::fs::PermissionsExt;
            let mut sensitive: Vec<std::path::PathBuf> = Vec::new();
            if let Some(d) = smolvm_paths::data_local_dir().or_else(smolvm_paths::data_dir) {
                sensitive.push(d.join("smolvm").join("server"));
                sensitive.push(d.join("smolvm").join("node-credentials"));
            }
            if let Some(h) = smolvm_paths::home_dir() {
                sensitive.push(h.join(".config").join("smolvm"));
            }
            for dir in sensitive {
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
        }

        let listen_target = ListenTarget::parse(&self.listen)?;

        // Resolve the serve API's TLS posture before anything else starts. In
        // fleet mode this is fail-closed: a missing/partial mTLS config aborts
        // startup rather than silently serving plain HTTP. TLS here always
        // requires and verifies a client certificate (see serve_tls), so it is
        // what authenticates a network client.
        let tls = super::serve_tls::resolve_tls(super::serve_tls::ClientIdentityPolicy {
            client_cn: self.mtls_client_cn.clone(),
            allow_peer_blobs: self.mtls_allow_peer_blobs,
        })
        .map_err(|e| smolvm::error::Error::Config {
            operation: "serve tls".to_string(),
            reason: e.to_string(),
        })?;
        if let Some(addr) = self.peer_listen {
            serve_peers(addr)?;
        }
        // An unauthenticated API on a network address hands every client that
        // reaches it command execution in the VMs: refuse it before binding.
        let exposure = check_listen_auth(&listen_target, tls.is_some(), self.insecure_no_auth)?;

        // Set up verbose logging if requested
        if self.verbose {
            // Re-initialize logging at debug level
            // Note: This won't work if logging is already initialized,
            // but the RUST_LOG env var can be used instead
            tracing::info!("verbose logging enabled");
        }

        // The server holds descriptors for every machine it runs (agent and
        // control sockets, disk images, checkpoint files mid-capture), so a
        // branch or restore burst can pass the 1024 a service manager gives by
        // default: past it the server cannot open a machine's socket, finds the
        // machine unreachable, and reports it stopped while its VM still runs.
        // Raise the soft limit to the hard limit before anything is opened.
        match smolvm::process::raise_nofile_limit() {
            Some(limit) if limit < 65536 => tracing::warn!(
                open_files = limit,
                "open-file limit stays low; raise the service's hard limit (LimitNOFILE)"
            ),
            Some(limit) => tracing::info!(open_files = limit, "open-file limit"),
            None => {}
        }

        // A node admitting branches for a control plane: on a large host, keep
        // the host reserve and charge each child for its growth (local CLI use
        // and small hosts keep the old, looser defaults).
        smolvm::agent::fork::enable_serve_branch_admission();
        #[cfg(unix)]
        if self.lazy_disks {
            smolvm::lazy_disk::enable();
        }
        #[cfg(unix)]
        if self.lazy_ram {
            smolvm::lazy_disk::enable_memory();
            // One copy of each lazily restored RAM image per host, filled by
            // this process; VMMs restored before a restart reconnect to it.
            #[cfg(target_os = "linux")]
            if let Err(error) =
                smolvm::lazy_ram_broker::start(&smolvm::checkpoint_delta::node_store())
            {
                tracing::warn!(%error, "lazy RAM broker did not start; each restore keeps its own copy");
            }
        }
        // A store from before its directories were closed to other users.
        #[cfg(unix)]
        if let Err(error) = smolvm::checkpoint_delta::secure_node_store() {
            tracing::warn!(%error, "could not close the checkpoint store to other users");
        }
        #[cfg(unix)]
        smolvm::checkpoint_delta::resume_interrupted_imports();
        #[cfg(not(unix))]
        let _ = (self.lazy_disks, self.lazy_ram);

        // Per-VM resource isolation + lossless-restart placement. Two paths:
        //
        // - systemd host: adopt each VM into its OWN `smolvm-vm-<id>.scope` after
        //   fork (a sibling unit owned by PID1), so a `serve` restart doesn't kill
        //   or orphan it — the VM isn't in the service cgroup, so systemd won't hit
        //   `219/CGROUP` recreating the unit. Caps become scope properties. We do
        //   NOT set SMOLVM_CGROUP_ROOT here so the VM boot subprocess skips
        //   self-placement; the parent adopts it instead.
        // - non-systemd (dev/containers): fall back to a delegated cgroup root
        //   advertised via SMOLVM_CGROUP_ROOT so every VM boot subprocess places
        //   itself in a per-VM cgroup. No lossless restart there, which is fine.
        //
        // Done here — single-threaded, before the tokio runtime — so set_var is
        // safe. See docs/runtime-isolation-hardening.md.
        #[cfg(target_os = "linux")]
        if smolvm::systemd_scope::is_available() {
            std::env::set_var("SMOLVM_VM_USE_SCOPE", "1");
            tracing::info!("per-VM systemd transient scopes enabled (lossless serve restart)");
            // VMs run in their own slice so they can never starve this API; on
            // big hosts a few CPUs are kept free of VMs altogether.
            let cpus_limited = limit_vm_slice_cpus();
            // Host services keep a memory reserve no VM can take: an OOM then
            // kills a VM inside the slice instead of wedging the host.
            let memory_capped = cap_vm_slice_memory();
            let note = |cpus, memory, retrying| {
                smolvm::systemd_scope::note_vm_slice_limits(smolvm::systemd_scope::VmSliceLimits {
                    cpus,
                    memory,
                    retrying,
                })
            };
            note(
                cpus_limited,
                memory_capped,
                !(cpus_limited && memory_capped),
            );
            if !(cpus_limited && memory_capped) {
                // Asked while the host is still booting, systemd can take
                // longer to answer than the call waits, and the slice then
                // has no limit until the next serve start: what was not set
                // is asked for again here until it is.
                std::thread::spawn(move || {
                    let (mut cpus_limited, mut memory_capped) = (cpus_limited, memory_capped);
                    for attempt in 1..=SLICE_RETRIES {
                        std::thread::sleep(SLICE_RETRY_EVERY);
                        cpus_limited = cpus_limited || limit_vm_slice_cpus();
                        memory_capped = memory_capped || cap_vm_slice_memory();
                        note(
                            cpus_limited,
                            memory_capped,
                            !(cpus_limited && memory_capped),
                        );
                        if cpus_limited && memory_capped {
                            tracing::info!(attempt, "VM slice limits set after a retry");
                            return;
                        }
                    }
                    note(cpus_limited, memory_capped, false);
                    tracing::error!(
                        attempts = SLICE_RETRIES,
                        cpus_limited,
                        memory_capped,
                        "the VM slice is missing a limit; VMs may use every CPU or all host memory until serve is restarted"
                    );
                });
            }
        } else if let Some(root) = smolvm::process::setup_cgroup_delegation_root() {
            tracing::info!(cgroup_root = %root.display(), "per-VM cgroup resource caps enabled");
            std::env::set_var("SMOLVM_CGROUP_ROOT", &root);
        }

        // Default-on: enable the seccomp syscall allowlist on every VM boot
        // subprocess. `--seccomp` selects enforce|audit|off (default enforce); a
        // pre-set SMOLVM_SECCOMP env wins for ad-hoc overrides. Inherited by the
        // spawned `_boot-vm`. See docs/runtime-isolation-hardening.md.
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if std::env::var_os("SMOLVM_SECCOMP").is_none() {
            std::env::set_var("SMOLVM_SECCOMP", &self.seccomp);
            if self.seccomp != "off" {
                tracing::info!(mode = %self.seccomp, "VM seccomp syscall filtering enabled");
            }
        }

        // The tmpfs capture root exists before any VMM is confined, so each
        // can be granted it.
        let _ = smolvm::portable_checkpoint::capture_tmpfs_root();

        // Default-on: confine each VM boot subprocess's filesystem view via
        // Landlock. `--landlock` selects enforce|off (default enforce); a pre-set
        // SMOLVM_LANDLOCK env wins. Inherited by the spawned `_boot-vm`.
        #[cfg(target_os = "linux")]
        if std::env::var_os("SMOLVM_LANDLOCK").is_none() {
            std::env::set_var("SMOLVM_LANDLOCK", &self.landlock);
            if self.landlock != "off" {
                tracing::info!(mode = %self.landlock, "VM filesystem confinement (Landlock) enabled");
            }
        }

        // Images are named by requests from here on.
        smolvm::registry::serve_requests();

        // Default-on, fail-closed: a `serve` node hosts untrusted tenant guests,
        // so force the STRICT egress floor (blocks cloud metadata, host LAN, the
        // control plane, loopback, and co-resident tenants) rather than inferring
        // it from `SMOLVM_PUBLISH_ADDR`. A dropped publish-addr must NOT silently
        // downgrade the floor to metadata-only and expose the host loopback door
        // to a guest. Single-tenant/self-host operators can opt down with
        // `SMOLVM_EGRESS_FLOOR=metadata|off`. Inherited by the spawned `_boot-vm`.
        if std::env::var_os("SMOLVM_EGRESS_FLOOR").is_none() {
            std::env::set_var("SMOLVM_EGRESS_FLOOR", "strict");
            tracing::info!("egress floor set to strict (multi-tenant serve default)");
        }

        // VMM subprocesses may route exactly one gateway port to the
        // lease-authenticated rollout listener started below. This is internal
        // node configuration, never a guest-supplied egress exception.
        let guest_rollout_host_port = self.guest_rollout_port;
        smolvm::network::launch::configure_guest_host_service(
            smolvm::api::guest_rollout::GUEST_ROLLOUT_PORT,
            guest_rollout_host_port,
        )
        .map_err(|reason| {
            smolvm::error::Error::config("configure guest rollout ingress", reason)
        })?;

        // Per-VM uid isolation preflight. When serve is privileged each VMM drops
        // to its own unprivileged uid (process::vm_drop_ids), containing a
        // guest→VMM escape to one VM. Every VMM must then reach its data, the
        // libraries it loads and the agent rootfs as that uid; anything under a
        // 0700 home (an install as root into ~/.smolvm) is out of reach and every
        // boot failed with a message that never named the cause. Refuse to start
        // instead, naming what blocks and how to fix it.
        #[cfg(target_os = "linux")]
        if smolvm::process::vm_uid_drop_active() {
            let mut needed = vec![("data root", smolvm::agent::vm_cache_root())];
            if let Some(lib) = smolvm::agent::find_lib_dir() {
                needed.push(("libkrun", lib));
            }
            if let Ok(rootfs) = smolvm::agent::AgentManager::default_rootfs_path() {
                needed.push(("agent rootfs", rootfs));
            }
            let blocked: Vec<String> = needed
                .iter()
                .filter_map(|(what, path)| {
                    smolvm::process::first_nontraversable_ancestor(path)
                        .map(|b| format!("{what} {} (blocked at {})", path.display(), b.display()))
                })
                .collect();
            if !blocked.is_empty() {
                return Err(smolvm::error::Error::config(
                    "per-VM uid isolation",
                    format!(
                        "each VM runs as its own unprivileged uid, which cannot reach: {}. \
                         Reinstall as root so smolvm lives in /opt/smolvm \
                         (curl -sSL https://smolmachines.com/install.sh | sudo bash), \
                         or set SMOLVM_VM_UID_DROP=off to run VMs as root",
                        blocked.join("; ")
                    ),
                ));
            }
            tracing::info!(
                "per-VM uid isolation active (each VMM drops to its own unprivileged uid)"
            );
        }

        // Create the runtime with signal handling enabled
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(smolvm::error::Error::Io)?;

        let result =
            runtime.block_on(async move { self.run_server(listen_target, tls, exposure).await });
        // A request dropped at the end of the grace can leave its agent call
        // running on a blocking thread: a buffered exec waits there for its
        // command to finish. Dropping the runtime waits for every such thread
        // without limit, which kept a stopped server's process alive, and its
        // replacement from starting, until the abandoned command ended. Give
        // blocking work a brief moment, then exit regardless.
        runtime.shutdown_timeout(BLOCKING_WORK_EXIT_WAIT);
        result
    }

    async fn run_server(
        self,
        listen_target: ListenTarget,
        tls: Option<super::serve_tls::ServeTls>,
        exposure: ListenExposure,
    ) -> Result<()> {
        if let ListenExposure::NetworkWithoutAuth(addr) = exposure {
            eprintln!(
                "WARNING: --insecure-no-auth: the API on {addr} has NO authentication and is reachable from the network."
            );
            eprintln!(
                "         Any client that reaches it can create machines, run commands in them and read their files."
            );
            eprintln!(
                "         Configure mutual TLS (SMOLVM_SERVE_TLS_CERT/_KEY/_CLIENT_CA), or listen on the default Unix socket or 127.0.0.1."
            );
            tracing::warn!(address = %addr, "serving the API on a network address without authentication (--insecure-no-auth)");
        }

        // VM boot subprocesses are detached and would zombie on exit; they are
        // reaped SELECTIVELY (per registered PID) by the supervisor tick via
        // smolvm::process::reap_vm_children(). We deliberately do NOT install the
        // global waitpid(-1) SIGCHLD handler here: serve's concurrent boots run
        // busctl/mkfs `.output()` subprocesses that a global reaper would steal,
        // causing ECHILD ("No child processes") and failed scope adoption.

        // Install Prometheus metrics recorder and mark start time
        if let Some(handle) = smolvm::api::install_metrics_recorder() {
            let _ = smolvm::api::METRICS_HANDLE.set(handle);
        }
        smolvm::api::handlers::health::mark_server_start();

        // Create shared state and load persisted machines
        let state = Arc::new(ApiState::new().map_err(|e| {
            smolvm::error::Error::config("initialize api state", format!("{:?}", e))
        })?);
        // Startup can fail after reconnecting persisted VMs (a port collision,
        // invalid TLS config, etc.). Disarm adopted managers on every exit path,
        // including errors before the server reaches its normal shutdown path.
        let _detach_machines = DetachMachinesOnExit(state.clone());
        state.set_allow_nested_virt(self.allow_nested_virt);
        if let Some(dir) = &self.cache_disk_dir {
            std::fs::create_dir_all(dir).map_err(|e| {
                smolvm::error::Error::config(
                    "cache disk directory",
                    format!("{}: {e}", dir.display()),
                )
            })?;
            let dir = dir.canonicalize().map_err(|e| {
                smolvm::error::Error::config(
                    "cache disk directory",
                    format!("{}: {e}", dir.display()),
                )
            })?;
            println!("Cache disks enabled from {}", dir.display());
            smolvm::cache_volume::resume(&dir);
            state.set_cache_disk_dir(Some(dir));
            state.set_cache_disk_max_bytes(self.cache_disk_max_gb.map(|gb| gb << 30));
        }
        if let Some(dir) = &self.local_image_dir {
            let dir = dir.canonicalize().map_err(|e| {
                smolvm::error::Error::config(
                    "local image directory",
                    format!("{}: {e}", dir.display()),
                )
            })?;
            println!("Local images enabled from {}", dir.display());
            state.set_local_image_dir(Some(dir));
        }
        smolvm::image_seed::set_digest_ttl(self.seed_digest_ttl);
        smolvm::image_seed::prune_in_background();
        #[cfg(unix)]
        smolvm::mighty_volume::store_image_disks_in_background();
        if let Some(path) = &self.egress_watchlist {
            smolvm::agent::egress_watchlist::enable(path.clone())
                .map_err(|e| smolvm::error::Error::config("load egress watchlist", e))?;
            println!("Egress watchlist enabled from {}", path.display());
        }
        if self.allow_nested_virt {
            println!(
                "Nested virtualization is enabled: guests can reach this host's nested-KVM code"
            );
        }
        let loaded = state.load_persisted_machines();
        if !loaded.is_empty() {
            println!(
                "Reconnected to {} existing machine(es): {}",
                loaded.len(),
                loaded.join(", ")
            );
        }
        // GC VM data dirs no machine record references (legacy/orphan disk leaks).
        // Server-only: this owns the node's cache and runs before serving requests.
        let reclaimed = state.reclaim_dangling_vm_dirs();
        if reclaimed > 0 {
            println!("Reclaimed {reclaimed} dangling VM data dir(es)");
        }
        let swept = smolvm::portable_checkpoint::sweep_abandoned_checkpoint_scratch();
        if swept > 0 {
            println!("Removed {swept} abandoned checkpoint scratch dir(s)");
        }
        // A previous run may have stopped while restored checkpoint RAM was
        // still being written back; finish that in the background.
        smolvm::portable_checkpoint::resume_deferred_restore_syncs();
        if let Err(error) = std::thread::Builder::new()
            .name("disk-grants".into())
            .spawn(smolvm::disk_grants::reconcile)
        {
            tracing::warn!(%error, "could not start disk backing grant reconcile");
        }

        // Create shutdown channel for supervisor
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // A dedicated loopback listener carries only lease-authenticated rollout
        // operations. The virtio gateway maps its internal host-service port to
        // this socket while the normal strict egress floor remains unchanged.
        let guest_rollout_host_port = smolvm::network::launch::guest_host_service()
            .map_err(|reason| smolvm::error::Error::config("read guest rollout ingress", reason))?
            .ok_or_else(|| {
                smolvm::error::Error::config(
                    "read guest rollout ingress",
                    "guest host service is not configured",
                )
            })?
            .host_port;
        let guest_rollout_addr = SocketAddr::from(([127, 0, 0, 1], guest_rollout_host_port));
        let guest_rollout_listener = tokio::net::TcpListener::bind(guest_rollout_addr)
            .await
            .map_err(|error| {
                smolvm::error::Error::config(
                    "bind guest rollout ingress",
                    guest_rollout_bind_error(guest_rollout_addr, &error),
                )
            })?;
        let guest_rollout_app = smolvm::api::guest_rollout::create_router(state.clone());
        let guest_rollout_shutdown = shutdown_rx.clone();
        let guest_rollout_failure = shutdown_tx.clone();
        let guest_rollout_handle = tokio::spawn(async move {
            tracing::info!(address = %guest_rollout_addr, "starting lease-authenticated guest rollout ingress");
            let result = axum::serve(guest_rollout_listener, guest_rollout_app)
                .with_graceful_shutdown(wait_for_shutdown(guest_rollout_shutdown))
                .await;
            if result.is_err() {
                let _ = guest_rollout_failure.send(true);
            }
            result
        });

        // The service outlives its machines when the host is out of memory.
        #[cfg(target_os = "linux")]
        smolvm::process::protect_service_from_oom();

        // Spawn supervisor task
        let supervisor_state = state.clone();
        let supervisor_shutdown = shutdown_rx.clone();
        let supervisor_handle = tokio::spawn(async move {
            let supervisor =
                smolvm::api::supervisor::Supervisor::new(supervisor_state, supervisor_shutdown);
            supervisor.run().await;
        });

        // Automatic fork-pool reconciliation has its own task so slow worker
        // creation or deletion never delays the machine health supervisor.
        let pool_state = state.clone();
        let pool_shutdown = shutdown_rx.clone();
        let pool_controller_handle = tokio::spawn(async move {
            let controller =
                smolvm::api::pool_controller::ForkPoolController::new(pool_state, pool_shutdown);
            controller.run().await;
        });
        let resize_controller_handle = tokio::spawn(smolvm::api::resize_controller::run(
            state.clone(),
            shutdown_rx.clone(),
        ));
        // Branch children that outgrow the host are paused, newest first, and
        // resumed when memory comes back (see api::memory_pressure).
        let memory_pressure_handle = tokio::spawn(smolvm::api::memory_pressure::run(
            state.clone(),
            shutdown_rx.clone(),
        ));
        // Incremental captures publish into the node's checkpoint store; keep
        // it bounded now and after each capture (see checkpoint_retention).
        #[cfg(unix)]
        smolvm::checkpoint_retention::start_background(state.db().clone());

        // A new smolvm version makes every image seed stale, so the first
        // machine of each image would wait for a seed build. Rebuild the seeds
        // machines used recently, in the background, once startup has settled.
        #[cfg(unix)]
        {
            let spawned = std::thread::Builder::new()
                .name("image-seed-prewarm".into())
                .spawn(|| {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    match smolvm::image_seed::builder_exe() {
                        Ok(exe) => smolvm::image_seed::prewarm_recent_seeds(&exe),
                        Err(error) => {
                            tracing::warn!(%error, "no smolvm binary to prewarm image seeds with")
                        }
                    }
                });
            if let Err(error) = spawned {
                tracing::warn!(%error, "could not start image seed prewarm");
            }
        }

        // Create router
        let drain_state = state.clone();
        // The loopback plain-HTTP door (fleet mode) serves a RESTRICTED router —
        // liveness/capacity/metrics only — so the unauthenticated local surface
        // cannot reach the machine/file/exec API. The full API stays on the mTLS
        // network port (`app`). See `create_local_router`.
        let local_app = smolvm::api::create_local_router(state.clone(), self.cors_origins.clone());
        let app = smolvm::api::create_router(state, self.cors_origins.clone());

        // Listen server on TCP or Unix socket
        let grace = resolve_shutdown_grace(
            self.shutdown_grace,
            std::env::var("SMOLVM_SERVE_SHUTDOWN_GRACE_SECS")
                .ok()
                .as_deref(),
        );
        let server_result = match listen_target {
            ListenTarget::Tcp(addr) => {
                self.serve_tcp(addr, app, local_app, tls, shutdown_rx.clone(), grace)
                    .await
            }
            #[cfg(unix)]
            ListenTarget::Unix(path) => {
                self.serve_unix(path, app, shutdown_rx.clone(), grace).await
            }
        };

        // The HTTP server has stopped accepting (graceful shutdown on SIGTERM).
        // Stop reconcilers before detaching or draining machine managers. In
        // particular, a pool fill must not register a newly booted worker after
        // `detach_all` has already walked the registry.
        let _ = shutdown_tx.send(true);
        let mut server_result = server_result;
        match guest_rollout_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(%error, "guest rollout ingress stopped unexpectedly");
                if server_result.is_ok() {
                    server_result = Err(smolvm::error::Error::Io(error));
                }
            }
            Err(error) => {
                tracing::error!(%error, "guest rollout ingress task failed");
                if server_result.is_ok() {
                    server_result = Err(smolvm::error::Error::config(
                        "guest rollout ingress task",
                        error.to_string(),
                    ));
                }
            }
        }
        // A blocking resize retains lifecycle ownership until its bounded
        // runtime/agent calls finish. Do not drain/detach underneath that work.
        if let Err(error) = resize_controller_handle.await {
            tracing::error!(%error, "resize recovery controller failed during shutdown");
        }
        if let Err(error) = memory_pressure_handle.await {
            tracing::error!(%error, "memory pressure guard failed during shutdown");
        }
        let mut pool_controller_handle = pool_controller_handle;
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            &mut pool_controller_handle,
        )
        .await
        {
            Ok(_) => tracing::debug!("fork pool controller shut down cleanly"),
            Err(_) => {
                tracing::warn!("fork pool controller did not shut down within 5 seconds");
                pool_controller_handle.abort();
            }
        }
        let mut supervisor_handle = supervisor_handle;
        match tokio::time::timeout(std::time::Duration::from_secs(5), &mut supervisor_handle).await
        {
            Ok(_) => tracing::debug!("supervisor shut down cleanly"),
            Err(_) => {
                tracing::warn!("supervisor did not shut down within 5 seconds");
                supervisor_handle.abort();
            }
        }

        // VMs survive a normal `serve` restart (reconnect on next start), so this
        // is opt-in: on a host teardown (autoscaler scale-in) set
        // SMOLVM_DRAIN_ON_SHUTDOWN to stop running VMs cleanly — flushing disk
        // state — instead of letting the host hard-kill them.
        let drain = std::env::var("SMOLVM_DRAIN_ON_SHUTDOWN")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(false);
        if drain
            && server_result.is_ok()
            && !smolvm::api::handlers::machines::drain_machines(&drain_state).await
        {
            tracing::warn!("drain incomplete; preserving remaining VMs for retry");
        }
        // `_detach_machines` disarms every manager after the controllers have
        // stopped, whether shutdown was graceful or an HTTP listener failed.
        server_result
    }

    async fn serve_tcp(
        &self,
        addr: SocketAddr,
        app: Router,
        local_app: Router,
        tls: Option<super::serve_tls::ServeTls>,
        internal_shutdown: tokio::sync::watch::Receiver<bool>,
        grace: std::time::Duration,
    ) -> Result<()> {
        if let Some(tls) = tls {
            return Self::serve_tcp_tls(addr, app, local_app, tls, internal_shutdown, grace).await;
        }

        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|error| listen_bind_error(addr, &error, "--listen <ADDR:PORT|PATH>"))?;

        tracing::info!(address = %addr, "starting HTTP API server");
        println!("smolvm API server listening on http://{}", addr);

        // A browser page can reach a loopback listener; refuse names it could
        // have re-pointed at 127.0.0.1.
        let app = if is_loopback_ip(addr.ip()) {
            smolvm::api::guard_loopback_listener(app, &self.cors_origins)
        } else {
            app
        };

        let (signal, started) = signal_and_notice(shutdown_signal_or_internal(internal_shutdown));
        let serve = axum::serve(listener, app).with_graceful_shutdown(signal);
        finish_within_grace(async move { serve.await }, started, grace)
            .await
            .map_err(smolvm::error::Error::Io)
    }

    /// HTTPS variant with mutual TLS (fleet mode). `axum-server`'s rustls
    /// acceptor performs the handshake + client-cert verification configured in
    /// `tls_config`; graceful shutdown is driven through its `Handle` (the
    /// `axum::serve` graceful-shutdown future doesn't apply here).
    ///
    /// Because mTLS locks the whole network port to CA-signed clients, we ALSO
    /// bind a plain-HTTP listener on loopback (see `serve_tls::local_plain_addr`)
    /// so the node's own agent can keep polling `/capacity` locally — it is not
    /// an mTLS client and is unreachable from the network anyway.
    async fn serve_tcp_tls(
        addr: SocketAddr,
        app: Router,
        local_app: Router,
        tls: super::serve_tls::ServeTls,
        internal_shutdown: tokio::sync::watch::Receiver<bool>,
        grace: std::time::Duration,
    ) -> Result<()> {
        // Loopback plain-HTTP door for the local node-agent.
        if let Some(local_addr) = super::serve_tls::local_plain_addr(addr) {
            if !local_addr.ip().is_loopback() {
                return Err(smolvm::error::Error::config(
                    "serve local addr",
                    format!("SMOLVM_SERVE_LOCAL_ADDR {local_addr} must be loopback"),
                ));
            }
            // Bind synchronously, then hand the std listener to a DEDICATED
            // single-thread runtime on its own OS thread. The loopback door's
            // whole job is liveness (`/capacity`), and it must keep answering
            // even when the main multi-thread runtime's reactor stalls under
            // load — which is exactly when the node-agent most needs a truthful
            // answer. Sharing the main runtime lets a stall silently wedge the
            // accept loop (a TCP timeout the agent can't distinguish from a dead
            // node); an isolated reactor turns that into a fast `503` driven by
            // the runtime-liveness heartbeat (see `ApiState::runtime_stalled`).
            let std_listener = std::net::TcpListener::bind(local_addr).map_err(|error| {
                listen_bind_error(local_addr, &error, "--tls-local-listen <ADDR:PORT>")
            })?;
            std_listener
                .set_nonblocking(true)
                .map_err(smolvm::error::Error::Io)?;
            // `local_app` (restricted: liveness/capacity/metrics) is moved in here;
            // it deliberately does NOT carry the /api/v1 machine/file/exec routes.
            tracing::info!(address = %local_addr, "starting loopback HTTP door (local node-agent, isolated runtime)");
            println!(
                "smolvm local API (loopback, plain) on http://{}",
                local_addr
            );
            let local_shutdown = internal_shutdown.clone();
            std::thread::Builder::new()
                .name("smolvm-loopback-api".to_string())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(e) => {
                            tracing::error!(error = %e, "loopback door runtime failed to build");
                            return;
                        }
                    };
                    rt.block_on(async move {
                        // Register the listener with THIS runtime's reactor.
                        let listener = match tokio::net::TcpListener::from_std(std_listener) {
                            Ok(l) => l,
                            Err(e) => {
                                tracing::error!(error = %e, "loopback door listener registration failed");
                                return;
                            }
                        };
                        let _ = axum::serve(listener, local_app)
                            .with_graceful_shutdown(shutdown_signal_or_internal(local_shutdown))
                            .await;
                    });
                })
                .map_err(smolvm::error::Error::Io)?;
        }

        // The acceptor tags each connection with its client certificate's
        // identity; the middleware limits clients without full access to the
        // peer blob routes.
        let acceptor = super::serve_tls::IdentityAcceptor::new(&tls);
        let app = app.layer(axum::middleware::from_fn(
            super::serve_tls::enforce_client_identity,
        ));
        match &tls.policy.client_cn {
            Some(cn) => tracing::info!(
                client_cn = %cn,
                allow_peer_blobs = tls.policy.allow_peer_blobs,
                "mTLS client identity restricted by subject CN"
            ),
            None => tracing::warn!(
                "any client certificate signed by the client CA has full API access; \
                 set --mtls-client-cn to restrict it"
            ),
        }
        let handle = axum_server::Handle::new();

        // Trip graceful shutdown on the same signal the plain path observes.
        arm_graceful_shutdown(
            handle.clone(),
            shutdown_signal_or_internal(internal_shutdown),
            grace,
        );

        tracing::info!(address = %addr, "starting HTTPS API server (mTLS, client cert required)");
        println!("smolvm API server listening on https://{} (mTLS)", addr);

        let result = axum_server::bind(addr)
            .acceptor(acceptor)
            .handle(handle)
            .serve(app.into_make_service())
            .await;
        log_requests_cut_off();
        result.map_err(|error| listen_bind_error(addr, &error, "--listen <ADDR:PORT|PATH>"))
    }

    #[cfg(unix)]
    async fn serve_unix(
        &self,
        path: PathBuf,
        app: Router,
        internal_shutdown: tokio::sync::watch::Receiver<bool>,
        grace: std::time::Duration,
    ) -> Result<()> {
        let (socket_guard, listener) = bind_private_unix_socket(&path)?;

        if smolvm::process::vm_uid_drop_active() && socket_dir_is_world_writable(&socket_guard.path)
        {
            eprintln!(
                "WARNING: the API socket {} is in a directory every user can write, the VMMs of this server's machines included.",
                socket_guard.path.display()
            );
            eprintln!(
                "         Machines keep running while the server is restarted; a compromised VMM could take the socket's name then and receive what clients send."
            );
            eprintln!(
                "         Listen on the default Unix socket, or on one in a directory only root can write."
            );
            tracing::warn!(path = %socket_guard.path.display(), "serving the API on a Unix socket in a world-writable directory under the per-VM uid drop");
        }

        tracing::info!(path = %socket_guard.path.display(), "starting HTTP API server");
        println!(
            "smolvm API server listening on unix://{}",
            socket_guard.path.display()
        );

        let (signal, started) = signal_and_notice(shutdown_signal_or_internal(internal_shutdown));
        let serve = axum::serve(listener, app).with_graceful_shutdown(signal);
        finish_within_grace(async move { serve.await }, started, grace)
            .await
            .map_err(smolvm::error::Error::Io)
    }
}

#[derive(Debug, Clone)]
enum ListenTarget {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl ListenTarget {
    fn parse(value: &str) -> Result<Self> {
        if let Ok(addr) = value.parse::<SocketAddr>() {
            return Ok(Self::Tcp(addr));
        }

        #[cfg(unix)]
        {
            // If the value looks like an intended IP:PORT (contains ':'
            // but failed SocketAddr parsing), report the parse failure
            // rather than silently treating it as a Unix socket path.
            if !value.starts_with("unix://") && !value.starts_with('/') && value.contains(':') {
                return Err(smolvm::error::Error::config(
                    "parse listen address",
                    format!(
                        "invalid address '{}': expected a valid ADDR:PORT or a unix:// path",
                        value
                    ),
                ));
            }
            let path = value.strip_prefix("unix://").unwrap_or(value);
            Ok(Self::Unix(PathBuf::from(path)))
        }

        #[cfg(not(unix))]
        {
            Err(smolvm::error::Error::config(
                "parse listen address",
                format!("invalid address '{}': expected ADDR:PORT", value),
            ))
        }
    }
}

/// Every server binds the guest rollout port whatever `--listen` says, so a
/// port in use most likely means another server; say to stop it, and name the
/// flags a separate server needs instead.
fn guest_rollout_bind_error(addr: SocketAddr, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "{addr}: {error}; another `smolvm serve` (or another program) may hold this \
             port: stop it first, or give a separate server its own --listen and \
             --guest-rollout-port <PORT> (or SMOLVM_GUEST_ROLLOUT_HOST_PORT)"
        )
    } else {
        format!("{addr}: {error}")
    }
}

/// Format a bind failure for a server listener (`--listen` or
/// `--tls-local-listen`) so the error names the address and, on `AddrInUse`,
/// tells the operator to stop the holder or pass another address with that flag.
fn listen_bind_error(addr: SocketAddr, error: &std::io::Error, flag: &str) -> smolvm::error::Error {
    let detail = if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "{addr}: {error}; another `smolvm serve` (or another program) may hold this \
             port: stop it first, or pass a different address with {flag}"
        )
    } else {
        format!("{addr}: {error}")
    };
    smolvm::error::Error::config("bind API listener", detail)
}

/// True for an address only this host can reach: 127.0.0.0/8, `::1`, and
/// their IPv4-mapped IPv6 forms (`::ffff:127.0.0.1`).
fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Who can reach the API a server is about to serve, once
/// [`check_listen_auth`] has allowed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenExposure {
    /// A Unix socket or a loopback TCP address: reachable from this host only.
    Local,
    /// A network address whose clients must present a verified certificate.
    NetworkMtls,
    /// A network address with no authentication, allowed by `--insecure-no-auth`.
    NetworkWithoutAuth(SocketAddr),
}

/// Refuse to serve the API unauthenticated on an address other hosts can
/// reach. Any TCP address that is not loopback counts, the unspecified
/// `0.0.0.0` and `::` included. Mutual TLS (`mtls`) authenticates clients;
/// `insecure_no_auth` is the operator's explicit acceptance of the risk.
fn check_listen_auth(
    target: &ListenTarget,
    mtls: bool,
    insecure_no_auth: bool,
) -> Result<ListenExposure> {
    let addr = match target {
        ListenTarget::Tcp(addr) => *addr,
        #[cfg(unix)]
        ListenTarget::Unix(_) => return Ok(ListenExposure::Local),
    };
    if is_loopback_ip(addr.ip()) {
        Ok(ListenExposure::Local)
    } else if mtls {
        Ok(ListenExposure::NetworkMtls)
    } else if insecure_no_auth {
        Ok(ListenExposure::NetworkWithoutAuth(addr))
    } else {
        Err(smolvm::error::Error::config(
            "serve listen address",
            format!(
                "refusing to serve the API on {addr} without authentication: it is not a \
                 loopback address, and anyone who reaches it could create machines and run \
                 commands in them. Configure mutual TLS by setting SMOLVM_SERVE_TLS_CERT, \
                 SMOLVM_SERVE_TLS_KEY and SMOLVM_SERVE_TLS_CLIENT_CA, or pass \
                 --insecure-no-auth to serve it unauthenticated anyway. For local use, \
                 listen on the default Unix socket or 127.0.0.1"
            ),
        ))
    }
}

fn default_listen_value() -> String {
    #[cfg(unix)]
    {
        let path = default_socket_dir(
            smolvm_paths::runtime_dir(),
            smolvm::process::vm_uid_drop_active(),
        )
        .join("smolvm.sock")
        .display()
        .to_string();
        format!("unix://{path}")
    }

    #[cfg(not(unix))]
    {
        String::from("127.0.0.1:8080")
    }
}

/// Directory of the default API socket: the user's runtime directory, or
/// `/tmp` without one. Under the per-VM uid drop it is `/run/smolvm` instead.
/// Every confined VMM may write in `/tmp` (its Landlock rules grant it), and
/// machines outlive the server: between a stop, which removes the socket, and
/// the next start, a VMM a guest escaped into could bind the name itself, keep
/// the server from starting and receive what API clients send, other machines'
/// secrets included. `/run` is root's alone.
#[cfg(unix)]
fn default_socket_dir(runtime_dir: Option<PathBuf>, vm_uid_drop: bool) -> PathBuf {
    runtime_dir.unwrap_or_else(|| PathBuf::from(if vm_uid_drop { "/run/smolvm" } else { "/tmp" }))
}

/// Whether the directory of API socket `path` is one every user may create
/// names in, as `/tmp` is: what [`default_socket_dir`] avoids, chosen with
/// `--listen`.
#[cfg(unix)]
fn socket_dir_is_world_writable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    path.parent()
        .and_then(|parent| std::fs::metadata(parent).ok())
        .is_some_and(|metadata| metadata.mode() & 0o002 != 0)
}

// Bind under a private directory and publish only after tightening the socket
// mode. Binding at the final path before chmod leaves a window for other local
// users to connect and wait for the API to start accepting requests.
#[cfg(unix)]
fn bind_private_unix_socket(
    path: &std::path::Path,
) -> Result<(UnixSocketGuard, tokio::net::UnixListener)> {
    use std::os::unix::fs::PermissionsExt;

    let mut guard = UnixSocketGuard::bind(path)?;
    let parent = path.parent().ok_or_else(|| {
        smolvm::error::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unix socket needs a parent directory",
        ))
    })?;
    let staging = tempfile::Builder::new()
        .prefix(".smolvm-socket-")
        .tempdir_in(parent)
        .map_err(smolvm::error::Error::Io)?;
    let staged_path = staging.path().join("s");
    let listener =
        tokio::net::UnixListener::bind(&staged_path).map_err(smolvm::error::Error::Io)?;
    std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o600))
        .map_err(smolvm::error::Error::Io)?;
    std::fs::rename(&staged_path, path).map_err(smolvm::error::Error::Io)?;
    guard.published = true;
    Ok((guard, listener))
}

#[cfg(unix)]
#[derive(Debug)]
struct UnixSocketGuard {
    path: PathBuf,
    published: bool,
}

#[cfg(unix)]
impl UnixSocketGuard {
    fn bind(path: &std::path::Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            // Never writable by another user, whatever the umask: whoever can
            // write here can take the socket's name while the server is down.
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(smolvm::error::Error::Io)?;
        }

        use std::os::unix::fs::FileTypeExt;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(smolvm::error::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            "API socket already has a listener",
                        )));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(e) => return Err(smolvm::error::Error::Io(e)),
                }
                std::fs::remove_file(path).map_err(smolvm::error::Error::Io)?;
            }
            Ok(_) => {
                return Err(smolvm::error::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "refusing to replace a non-socket API path",
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(smolvm::error::Error::Io(e)),
        }

        Ok(Self {
            path: path.to_path_buf(),
            published: false,
        })
    }
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if !self.published {
            return;
        }
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %self.path.display(), error = %e, "failed to remove unix socket");
            }
        }
    }
}

/// Wait for shutdown signal.
/// Note: VMs run independently and survive a normal shutdown/restart; they are
/// only stopped when SMOLVM_DRAIN_ON_SHUTDOWN is set (see run_server).
/// Use DELETE /api/v1/machines/:id to stop specific VMs.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "failed to listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
    eprintln!("\nShutting down server (VMs continue running)...");
}

/// Default time a stopping server gives in-flight requests to finish.
const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 5;
/// Upper bound on a configured grace, so a typo cannot make a stop hang for days.
const MAX_SHUTDOWN_GRACE_SECS: u64 = 3600;
/// How long a stopped server waits for blocking work its dropped requests left
/// behind before the process exits anyway.
const BLOCKING_WORK_EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a stopping server lets in-flight requests finish before it drops
/// them: `--shutdown-grace`, else `SMOLVM_SERVE_SHUTDOWN_GRACE_SECS`, else 5 s.
/// The server stops accepting connections as soon as it is asked to stop, so a
/// longer grace finishes more of the work already started at the cost of
/// refusing new work for longer.
fn resolve_shutdown_grace(flag: Option<u64>, env: Option<&str>) -> std::time::Duration {
    match flag {
        Some(secs) => std::time::Duration::from_secs(secs.min(MAX_SHUTDOWN_GRACE_SECS)),
        None => parse_shutdown_grace(env),
    }
}

fn parse_shutdown_grace(value: Option<&str>) -> std::time::Duration {
    let secs = value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS)
        .min(MAX_SHUTDOWN_GRACE_SECS);
    std::time::Duration::from_secs(secs)
}

/// Log what the shutdown is about to cut off (or has cut off): the requests the
/// main API router still counts as in flight.
fn log_inflight(message: &'static str) {
    let s = smolvm::api::inflight::global().snapshot();
    if s.in_flight > 0 || s.open_streams > 0 {
        tracing::warn!(
            in_flight = s.in_flight,
            execs = s.execs,
            open_streams = s.open_streams,
            oldest_ms = s.oldest_ms,
            "{message}"
        );
    }
}

fn log_requests_cut_off() {
    log_inflight("requests still running at the end of the shutdown grace were cut off");
}

/// Serve held machine RAM to sibling hosts on `addr`, from a runtime of its
/// own: encrypting gigabytes must not hold up the API. It offers nothing else,
/// so it takes any certificate the client CA signed, whatever the API requires
/// of its own clients.
fn serve_peers(addr: SocketAddr) -> Result<()> {
    let failed = |reason: String| smolvm::error::Error::Config {
        operation: "serve --peer-listen".to_string(),
        reason,
    };
    let tls = super::serve_tls::resolve_tls(Default::default())
        .map_err(failed)?
        .ok_or_else(|| {
            failed("sibling hosts are told apart by certificate: configure serve TLS".into())
        })?;
    let listener = std::net::TcpListener::bind(addr).map_err(smolvm::error::Error::Io)?;
    listener
        .set_nonblocking(true)
        .map_err(smolvm::error::Error::Io)?;
    let port = listener
        .local_addr()
        .map_err(smolvm::error::Error::Io)?
        .port();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 16));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .thread_name("smolvm-peers")
        .enable_all()
        .build()
        .map_err(smolvm::error::Error::Io)?;
    std::thread::Builder::new()
        .name("smolvm-peers".into())
        .spawn(move || {
            let served = runtime.block_on(async move {
                axum_server::from_tcp(listener)
                    .acceptor(super::serve_tls::IdentityAcceptor::new(&tls))
                    .serve(smolvm::memory_handoff::router().into_make_service())
                    .await
            });
            smolvm::memory_handoff::serve_on(0);
            tracing::error!(result = ?served, "peer listener ended; checkpoints carry their RAM again");
        })
        .map_err(smolvm::error::Error::Io)?;
    smolvm::memory_handoff::serve_on(port);
    tracing::info!(address = %addr, "serving machine memory to sibling hosts");
    Ok(())
}

/// Start the HTTPS server's graceful shutdown when `signal` resolves: stop
/// accepting, then give in-flight requests `grace` before dropping them.
fn arm_graceful_shutdown<S>(handle: axum_server::Handle, signal: S, grace: std::time::Duration)
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        signal.await;
        tracing::info!(
            grace_secs = grace.as_secs(),
            "finishing in-flight requests before exit"
        );
        log_inflight("stopping with requests in flight");
        handle.graceful_shutdown(Some(grace));
    });
}

/// Wrap a shutdown signal so the caller also learns when it fired.
fn signal_and_notice<S>(
    signal: S,
) -> (
    impl std::future::Future<Output = ()> + Send + 'static,
    tokio::sync::oneshot::Receiver<()>,
)
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let (fired_tx, fired_rx) = tokio::sync::oneshot::channel();
    let signal = async move {
        signal.await;
        let _ = fired_tx.send(());
    };
    (signal, fired_rx)
}

/// Drive a gracefully-shutting-down plain server, but give up on it `grace`
/// after its shutdown signal fired. axum's own graceful shutdown waits for every
/// open connection without limit, so one long exec would hold the stop open.
async fn finish_within_grace<F>(
    serve: F,
    signal_fired: tokio::sync::oneshot::Receiver<()>,
    grace: std::time::Duration,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    let deadline = async move {
        match signal_fired.await {
            Ok(()) => {
                tracing::info!(
                    grace_secs = grace.as_secs(),
                    "finishing in-flight requests before exit"
                );
                log_inflight("stopping with requests in flight");
                tokio::time::sleep(grace).await
            }
            // The server ended without being asked to stop; let it report why.
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        result = serve => result,
        () = deadline => {
            log_requests_cut_off();
            Ok(())
        }
    }
}

async fn wait_for_shutdown(mut shutdown: tokio::sync::watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

async fn shutdown_signal_or_internal(shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::select! {
        () = shutdown_signal() => {},
        () = wait_for_shutdown(shutdown) => {},
    }
}

/// How often, and how many times, a limit on the VM slice that could not be
/// set at start is asked for again: half an hour in all.
#[cfg(target_os = "linux")]
const SLICE_RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(target_os = "linux")]
const SLICE_RETRIES: u32 = 60;

/// Keep the VM slice off the CPUs reserved for the host and say so in the
/// log; `false` when it could not be set.
#[cfg(target_os = "linux")]
fn limit_vm_slice_cpus() -> bool {
    match smolvm::systemd_scope::configure_vm_slice() {
        Ok(reserved) => {
            tracing::info!(
                slice = smolvm::systemd_scope::VM_SLICE,
                reserved_cpus = reserved,
                "VM slice ready"
            );
            true
        }
        Err(error) => {
            tracing::warn!(%error, "could not limit the VM slice's CPUs; VMs may use every CPU");
            false
        }
    }
}

/// Cap the VM slice's memory and say in the log what it was set to; `false`
/// when it could not be set.
#[cfg(target_os = "linux")]
fn cap_vm_slice_memory() -> bool {
    match smolvm::systemd_scope::configure_vm_slice_memory() {
        Ok(cap) if cap.limits.raised_to_current => tracing::warn!(
            slice = smolvm::systemd_scope::VM_SLICE,
            host_total_mib = cap.host_total_mib,
            reserved_mib = cap.reserved_mib,
            memory_high_bytes = cap.limits.high_bytes,
            memory_max_bytes = cap.limits.max_bytes,
            "VM slice memory cap raised to what running VMs already hold; the full reserve applies on a later serve start"
        ),
        Ok(cap) => tracing::info!(
            slice = smolvm::systemd_scope::VM_SLICE,
            host_total_mib = cap.host_total_mib,
            reserved_mib = cap.reserved_mib,
            memory_high_bytes = cap.limits.high_bytes,
            memory_max_bytes = cap.limits.max_bytes,
            "VM slice memory cap"
        ),
        Err(error) => {
            tracing::warn!(
                %error,
                "could not cap the VM slice's memory; VMs may use all host memory"
            );
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::ListenTarget;
    use std::time::{Duration, Instant};

    #[test]
    fn a_taken_guest_rollout_port_names_the_flag_that_moves_it() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 10081));
        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let message = super::guest_rollout_bind_error(addr, &in_use);
        assert!(message.starts_with("127.0.0.1:10081: "), "{message}");
        assert!(message.contains("stop it first"), "{message}");
        assert!(message.contains("--listen"), "{message}");
        assert!(message.contains("--guest-rollout-port"), "{message}");
        assert!(
            message.contains("SMOLVM_GUEST_ROLLOUT_HOST_PORT"),
            "{message}"
        );

        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let message = super::guest_rollout_bind_error(addr, &denied);
        assert_eq!(message, format!("127.0.0.1:10081: {denied}"));
    }

    #[test]
    fn a_taken_listen_port_names_the_address_and_flag() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8080));
        let in_use = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let message =
            super::listen_bind_error(addr, &in_use, "--listen <ADDR:PORT|PATH>").to_string();
        assert!(message.contains("127.0.0.1:8080: "), "{message}");
        assert!(message.contains("stop it first"), "{message}");
        assert!(message.contains("--listen <ADDR:PORT|PATH>"), "{message}");

        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let message =
            super::listen_bind_error(addr, &denied, "--tls-local-listen <ADDR:PORT>").to_string();
        assert!(message.contains("127.0.0.1:8080: "), "{message}");
        assert!(!message.contains("stop it first"), "{message}");
    }

    #[test]
    fn a_server_keeps_larger_checkpoint_caches_than_the_cli() {
        use clap::Parser;
        let gib = 1024 * 1024 * 1024;
        let defaults = super::ServeStartCmd::try_parse_from(["serve"]).unwrap();
        let cache =
            super::server_restore_cache(defaults.restore_cache_entries, defaults.restore_cache_gib);
        assert_eq!(cache.entries, 32);
        assert_eq!(cache.max_bytes, 256 * gib);
        assert_eq!(defaults.prepared_checkpoint_cache_gib, 64);
        let cli = smolvm::portable_checkpoint::RestoreCache::default();
        assert!(cache.entries > cli.entries && cache.max_bytes > cli.max_bytes);

        let sized = super::ServeStartCmd::try_parse_from([
            "serve",
            "--restore-cache-entries",
            "0",
            "--restore-cache-gib",
            "512",
            "--prepared-checkpoint-cache-gib",
            "1",
        ])
        .unwrap();
        let cache =
            super::server_restore_cache(sized.restore_cache_entries, sized.restore_cache_gib);
        assert_eq!(cache.entries, 0);
        assert_eq!(cache.max_bytes, 512 * gib);
        assert_eq!(sized.prepared_checkpoint_cache_gib, 1);
        assert!(
            super::ServeStartCmd::try_parse_from(["serve", "--restore-cache-entries", "2000"])
                .is_err()
        );
    }

    #[test]
    fn the_guest_rollout_port_defaults_to_the_guest_port_and_can_move() {
        use clap::Parser;
        let parse = |args: &[&str]| {
            super::ServeStartCmd::try_parse_from(
                std::iter::once("serve").chain(args.iter().copied()),
            )
        };
        if std::env::var_os("SMOLVM_GUEST_ROLLOUT_HOST_PORT").is_none() {
            assert_eq!(
                parse(&[]).unwrap().guest_rollout_port,
                smolvm::api::guest_rollout::GUEST_ROLLOUT_PORT
            );
        }
        assert_eq!(
            parse(&["--guest-rollout-port", "10091"])
                .unwrap()
                .guest_rollout_port,
            10091
        );
        assert!(parse(&["--guest-rollout-port", "0"]).is_err());
    }

    #[test]
    fn shutdown_grace_defaults_and_is_bounded() {
        use super::parse_shutdown_grace as grace;
        assert_eq!(grace(None).as_secs(), 5);
        assert_eq!(grace(Some("")).as_secs(), 5);
        assert_eq!(grace(Some("not a number")).as_secs(), 5);
        assert_eq!(grace(Some(" 300 ")).as_secs(), 300);
        assert_eq!(grace(Some("0")).as_secs(), 0);
        assert_eq!(grace(Some("999999")).as_secs(), 3600);
    }

    #[test]
    fn shutdown_grace_flag_wins_over_env() {
        use super::resolve_shutdown_grace as grace;
        assert_eq!(grace(Some(12), Some("300")).as_secs(), 12);
        assert_eq!(grace(Some(0), Some("300")).as_secs(), 0);
        assert_eq!(grace(None, Some("300")).as_secs(), 300);
        assert_eq!(grace(None, None).as_secs(), 5);
        assert_eq!(grace(Some(999_999), None).as_secs(), 3600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_api_socket_is_private_before_it_can_accept_connections() {
        use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let ordinary = dir.path().join("ordinary");
        std::fs::write(&ordinary, "keep").unwrap();
        assert!(super::bind_private_unix_socket(&ordinary).is_err());
        assert_eq!(std::fs::read_to_string(&ordinary).unwrap(), "keep");
        symlink(&ordinary, &path).unwrap();
        assert!(super::bind_private_unix_socket(&path).is_err());
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_file(&path).unwrap();

        let (guard, listener) = super::bind_private_unix_socket(&path).unwrap();
        assert!(std::fs::metadata(&path).unwrap().file_type().is_socket());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        drop(client);
        drop(listener);
        drop(guard);
        assert!(!path.exists());

        let active = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(super::bind_private_unix_socket(&path).is_err());
        assert!(std::fs::metadata(&path).unwrap().file_type().is_socket());
        drop(active);
        let (guard, _listener) = super::bind_private_unix_socket(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(guard);
    }

    /// `/slow` answers after `delay`, signalling `entered` as it starts, so a
    /// test can stop the server while the request is known to be running.
    fn slow_app(delay: Duration, entered: std::sync::Arc<tokio::sync::Notify>) -> axum::Router {
        axum::Router::new().route(
            "/slow",
            axum::routing::get(move || {
                let entered = entered.clone();
                async move {
                    entered.notify_one();
                    tokio::time::sleep(delay).await;
                    "done"
                }
            }),
        )
    }

    /// The mTLS server's shutdown path (`arm_graceful_shutdown` driving an
    /// axum-server `Handle`), served over plain TCP so no certificates are
    /// needed. Returns the server task, the address, and the trigger.
    async fn https_style_server(handler_delay: Duration, grace: Duration) -> TestServer {
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = axum_server::Handle::new();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        super::arm_graceful_shutdown(
            handle.clone(),
            async move {
                let _ = stop_rx.await;
            },
            grace,
        );
        let server = tokio::spawn(
            axum_server::from_tcp(listener)
                .handle(handle.clone())
                .serve(slow_app(handler_delay, entered.clone()).into_make_service()),
        );
        handle.listening().await.expect("server listening");
        (server, addr, stop_tx, entered)
    }

    /// The Unix-socket/plain-TCP shutdown path (`finish_within_grace` around
    /// axum's own graceful shutdown).
    async fn plain_server(handler_delay: Duration, grace: Duration) -> TestServer {
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (signal, fired) = super::signal_and_notice(async move {
            let _ = stop_rx.await;
        });
        let serve = axum::serve(listener, slow_app(handler_delay, entered.clone()))
            .with_graceful_shutdown(signal);
        let server = tokio::spawn(super::finish_within_grace(
            async move { serve.await },
            fired,
            grace,
        ));
        (server, addr, stop_tx, entered)
    }

    /// A test server: its task, address, stop trigger, and the signal that a
    /// `/slow` request has reached its handler.
    type TestServer = (
        tokio::task::JoinHandle<std::io::Result<()>>,
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        std::sync::Arc<tokio::sync::Notify>,
    );

    type Reply = tokio::task::JoinHandle<Result<String, String>>;

    /// Send `GET /slow`, ask the server to stop while it runs, and return the
    /// pending reply plus how long the server took to return after being asked
    /// to stop.
    async fn stop_during_request((server, addr, stop, entered): TestServer) -> (Reply, Duration) {
        let request = tokio::spawn(async move {
            let response = reqwest::Client::new()
                .get(format!("http://{addr}/slow"))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            response.text().await.map_err(|e| e.to_string())
        });
        // Stop only once the request is running. A fixed sleep raced the
        // client's first connection: building a reqwest client reads the
        // system network configuration, which on macOS can take longer than
        // the sleep, so the stop could land before the request was accepted.
        tokio::time::timeout(Duration::from_secs(10), entered.notified())
            .await
            .expect("request reached the handler");
        stop.send(()).unwrap();
        let asked = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(20), server)
            .await
            .expect("server returned")
            .expect("server task");
        let took = asked.elapsed();
        result.expect("server result");
        // A stopped server refuses new connections.
        assert!(
            reqwest::Client::new()
                .get(format!("http://{addr}/slow"))
                .timeout(Duration::from_secs(2))
                .send()
                .await
                .is_err(),
            "a stopped server must not accept new requests"
        );
        (request, took)
    }

    async fn reply(request: Reply) -> Result<String, String> {
        tokio::time::timeout(Duration::from_secs(20), request)
            .await
            .expect("request finished")
            .expect("request task")
    }

    // A request already running when the stop arrives finishes and its response
    // is delivered, and the server returns as soon as it has, not at the end of
    // the grace.
    #[tokio::test]
    async fn https_shutdown_delivers_an_inflight_response_then_returns() {
        let server = https_style_server(Duration::from_millis(800), Duration::from_secs(10)).await;
        let (request, took) = stop_during_request(server).await;
        assert_eq!(reply(request).await.as_deref(), Ok("done"));
        assert!(took < Duration::from_secs(3), "returned after {took:?}");
    }

    #[tokio::test]
    async fn plain_shutdown_delivers_an_inflight_response_then_returns() {
        let server = plain_server(Duration::from_millis(800), Duration::from_secs(10)).await;
        let (request, took) = stop_during_request(server).await;
        assert_eq!(reply(request).await.as_deref(), Ok("done"));
        assert!(took < Duration::from_secs(3), "returned after {took:?}");
    }

    // A request that outlives the grace is dropped and the server returns right
    // after the grace instead of waiting for it.
    #[tokio::test]
    async fn https_shutdown_drops_a_request_that_outlives_the_grace() {
        let server = https_style_server(Duration::from_secs(60), Duration::from_millis(300)).await;
        let (request, took) = stop_during_request(server).await;
        let response = reply(request).await;
        assert!(response.is_err(), "{response:?}");
        assert!(took < Duration::from_secs(3), "returned after {took:?}");
    }

    #[tokio::test]
    async fn plain_shutdown_drops_a_request_that_outlives_the_grace() {
        let server = plain_server(Duration::from_secs(60), Duration::from_millis(300)).await;
        let (request, took) = stop_during_request(server).await;
        assert!(took < Duration::from_secs(3), "returned after {took:?}");
        // axum's serve spawns each connection, so the abandoned one ends when the
        // runtime shuts down; the server itself must not have waited for it.
        request.abort();
    }

    // Blocking work left behind by a dropped request (an exec waiting for its
    // command) must not keep the process from exiting.
    #[test]
    fn runtime_exit_does_not_wait_for_abandoned_blocking_work() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_secs(60)));
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let started = Instant::now();
        runtime.shutdown_timeout(super::BLOCKING_WORK_EXIT_WAIT);
        assert!(
            started.elapsed() < super::BLOCKING_WORK_EXIT_WAIT + Duration::from_secs(1),
            "exit waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn parse_tcp_listen_target() {
        let target = ListenTarget::parse("127.0.0.1:8080").expect("tcp target should parse");
        match target {
            ListenTarget::Tcp(addr) => assert_eq!(addr.to_string(), "127.0.0.1:8080"),
            #[cfg(unix)]
            ListenTarget::Unix(path) => panic!("expected tcp, got unix path {}", path.display()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn parse_unix_listen_target() {
        let target = ListenTarget::parse("/tmp/smol.sock").expect("unix target should parse");
        match target {
            ListenTarget::Unix(path) => {
                assert_eq!(path, std::path::PathBuf::from("/tmp/smol.sock"))
            }
            ListenTarget::Tcp(addr) => panic!("expected unix, got tcp address {addr}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn parse_unix_listen_target_with_prefix() {
        let target =
            ListenTarget::parse("unix:///tmp/smol.sock").expect("unix target should parse");
        match target {
            ListenTarget::Unix(path) => {
                assert_eq!(path, std::path::PathBuf::from("/tmp/smol.sock"))
            }
            ListenTarget::Tcp(addr) => panic!("expected unix, got tcp address {addr}"),
        }
    }

    fn exposure(listen: &str, mtls: bool, insecure_no_auth: bool) -> super::ListenExposure {
        let target = ListenTarget::parse(listen).expect("listen target should parse");
        super::check_listen_auth(&target, mtls, insecure_no_auth)
            .unwrap_or_else(|e| panic!("{listen} (mtls={mtls}, insecure={insecure_no_auth}): {e}"))
    }

    fn refusal(listen: &str) -> String {
        let target = ListenTarget::parse(listen).expect("listen target should parse");
        super::check_listen_auth(&target, false, false)
            .expect_err(&format!("{listen} without auth should be refused"))
            .to_string()
    }

    /// Every address only this host can reach, unauthenticated or not.
    const LOOPBACK: &[&str] = &[
        "127.0.0.1:8080",
        "127.0.0.2:8080",
        "127.255.255.254:8080",
        "[::1]:8080",
        "[::ffff:127.0.0.1]:8080",
        "[::ffff:127.1.2.3]:8080",
    ];

    /// Addresses other hosts can reach, the unspecified ones included.
    const NETWORK: &[&str] = &[
        "0.0.0.0:9000",
        "[::]:9000",
        "[::ffff:0.0.0.0]:9000",
        "192.168.1.10:9000",
        "10.0.0.5:9000",
        "172.16.0.1:9000",
        "100.64.0.1:9000",
        "203.0.113.7:9000",
        "[fe80::1]:9000",
        "[fd00::1]:9000",
        "[2001:db8::1]:9000",
        "[::ffff:192.168.1.10]:9000",
        "[::2]:9000",
        "[::127.0.0.1]:9000",
    ];

    #[test]
    fn loopback_tcp_is_served_without_auth() {
        use super::ListenExposure::Local;
        for listen in LOOPBACK {
            assert_eq!(exposure(listen, false, false), Local, "{listen}");
            assert_eq!(exposure(listen, true, false), Local, "{listen}");
            assert_eq!(exposure(listen, false, true), Local, "{listen}");
        }
    }

    #[test]
    fn the_default_listen_address_is_served_without_auth() {
        let listen = super::default_listen_value();
        assert_eq!(
            exposure(&listen, false, false),
            super::ListenExposure::Local
        );
    }

    /// A VMM under its own uid may write in `/tmp`, and could take the
    /// socket's name there while the server is restarted.
    #[cfg(unix)]
    #[test]
    fn the_default_socket_is_outside_tmp_under_the_vm_uid_drop() {
        use std::path::PathBuf;

        assert_eq!(
            super::default_socket_dir(None, true),
            PathBuf::from("/run/smolvm")
        );
        assert_eq!(
            super::default_socket_dir(None, false),
            PathBuf::from("/tmp")
        );
        let runtime = PathBuf::from("/run/user/0");
        for vm_uid_drop in [false, true] {
            assert_eq!(
                super::default_socket_dir(Some(runtime.clone()), vm_uid_drop),
                runtime
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_in_a_world_writable_directory_is_told_apart() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        assert!(!super::socket_dir_is_world_writable(&socket));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(super::socket_dir_is_world_writable(&socket));
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_socket_is_served_without_auth() {
        for listen in ["unix:///tmp/smol.sock", "/tmp/smol.sock"] {
            assert_eq!(exposure(listen, false, false), super::ListenExposure::Local);
        }
    }

    #[test]
    fn a_network_address_without_auth_is_refused_naming_both_ways_forward() {
        for listen in NETWORK {
            let message = refusal(listen);
            assert!(message.contains("without authentication"), "{message}");
            assert!(message.contains("SMOLVM_SERVE_TLS_CERT"), "{message}");
            assert!(message.contains("SMOLVM_SERVE_TLS_KEY"), "{message}");
            assert!(message.contains("SMOLVM_SERVE_TLS_CLIENT_CA"), "{message}");
            assert!(message.contains("--insecure-no-auth"), "{message}");
        }
    }

    #[test]
    fn a_network_address_is_served_with_mtls() {
        for listen in NETWORK {
            assert_eq!(
                exposure(listen, true, false),
                super::ListenExposure::NetworkMtls,
                "{listen}"
            );
            assert_eq!(
                exposure(listen, true, true),
                super::ListenExposure::NetworkMtls,
                "{listen}"
            );
        }
    }

    #[test]
    fn a_network_address_is_served_unauthenticated_only_with_the_opt_in() {
        for listen in NETWORK {
            let addr = listen.parse().unwrap();
            assert_eq!(
                exposure(listen, false, true),
                super::ListenExposure::NetworkWithoutAuth(addr),
                "{listen}"
            );
        }
    }

    #[test]
    fn the_opt_in_is_off_by_default() {
        use clap::Parser;
        let defaults = super::ServeStartCmd::try_parse_from(["serve"]).unwrap();
        assert!(!defaults.insecure_no_auth);
        let opted = super::ServeStartCmd::try_parse_from([
            "serve",
            "--listen",
            "0.0.0.0:9000",
            "--insecure-no-auth",
        ])
        .unwrap();
        assert!(opted.insecure_no_auth);
    }
}

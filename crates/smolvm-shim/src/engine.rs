//! Engine-backed [`PodBackend`]: one smolvm microVM per pod sandbox.
//!
//! Uses the embeddable engine API (`smolvm::embedded`, the same surface the
//! Python/Node SDKs drive) to boot/tear down the sandbox VM, and the agent's
//! Pod* protocol (see `smolvm_protocol::AgentRequest`) over vsock to run
//! containers inside it:
//!
//! - `create_sandbox` → create + start a persistent machine named after the
//!   sandbox id, with ONE host mount: `<bundle>/podshare` shared into the
//!   guest. Container rootfs dirs are bind-mounted under that share afterwards
//!   (virtiofs shares are fixed at boot; pod containers are created later).
//! - `create_container`/`create_exec` → bind-mount the rootfs into the share,
//!   then `PodCreate`/`PodExec` on a short-lived agent connection.
//! - `start` → a DEDICATED agent connection per process: `PodStart` streams
//!   `Started` → `Stdout`/`Stderr`… → `Exited` on that connection, pumped to
//!   containerd's fifos by a per-process blocking thread (see [`run_pump`]).
//! - `kill`/`pids`/`delete` → `PodSignal`/`PodPids`/`PodDelete`; deleting the
//!   sandbox id stops + deletes the machine itself. SIGKILL is final whatever
//!   the guest answers: the host publishes the exit itself once
//!   [`KILL_EXIT_GRACE`] has passed without one.
//!
//! The engine API is synchronous, so every engine/agent call is wrapped in
//! `tokio::task::spawn_blocking`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use log::{debug, info, warn};
use tokio::sync::watch;

use smolvm::agent::{AgentClient, HostMount, VmResources};
use smolvm::embedded::MachineSpec;
use smolvm::network::NetworkBackend;
use smolvm_protocol::{AgentRequest, AgentResponse};

use crate::backend::{ExitInfo, ExitWatch, PodBackend, ProcessSpec, Stdio};
use smolvm::process::POD_SHARE_HOST_ROOT;

/// Make `<root>/<id>`, the directory a sandbox's share lives in, closed to
/// everyone but root; [`admit_vmm`] then lets the sandbox's own VMM through.
/// Image trees are copied below it with the modes they came with (0644 files,
/// a 1777 `/tmp`), so this directory is what keeps them from every other uid
/// on the node, another pod's VMM included. One that a crashed shim left, or
/// that an earlier shim made 0755, is closed the same way.
fn make_sandbox_dir(root: &Path, id: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let dir = root.join(id);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!("mkdir {}: {e}", dir.display()));
        }
        _ => {}
    }
    admit_vmm(&dir, None)?;
    Ok(dir)
}

/// Let group `gid`, the one the sandbox's VMM drops to, pass through the
/// sandbox directory `dir`, and nobody else: search only, so the VMM reaches
/// its share below but lists and renames nothing here. `None` when the VMM
/// keeps root, which needs no grant.
fn admit_vmm(dir: &Path, gid: Option<u32>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(dir, None, Some(gid))
            .map_err(|e| format!("chgrp {}: {e}", dir.display()))?;
    }
    let mode = if gid.is_some() { 0o710 } else { 0o700 };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", dir.display()))
}

/// Reap the sandbox's host share after its VM has been deleted. The sandbox id
/// must be one path component: containerd supplies it, but it must never be
/// allowed to escape the shim's state root during deletion.
fn remove_sandbox_share_at(root: &Path, id: &str) -> std::io::Result<()> {
    if id.is_empty()
        || id.len() > 200
        || matches!(id, "." | "..")
        || id.starts_with('-')
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid sandbox id for share cleanup",
        ));
    }
    let sandbox = root.join(id);
    let share = sandbox.join("podshare");
    // Keep nodev and nosuid in force until the last image entry is gone.
    // A failed sweep leaves the protective mount in place for a retry.
    if sandbox.symlink_metadata().is_ok_and(|m| m.is_dir())
        && share.symlink_metadata().is_ok_and(|m| m.is_dir())
    {
        clear_share(&share)?;
        match nix::mount::umount2(&share, nix::mount::MntFlags::MNT_DETACH) {
            Ok(()) | Err(nix::errno::Errno::EINVAL) => {}
            // Unprivileged unit tests and unmounted staging trees need no unmount.
            Err(nix::errno::Errno::EPERM) => std::fs::remove_dir(&share)?,
            Err(e) => return Err(e.into()),
        }
    }
    match std::fs::remove_dir_all(sandbox) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn clear_share(share: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(share)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Make the pod share a `nodev,nosuid` mount of itself. The root shim copies
/// image trees into it with `cp -a`, which recreates an image's device nodes
/// and set-uid bits as they are; on this mount the host refuses to open such a
/// node for any uid, the VMM's included, while the guest still sees the inode.
fn mount_share_nodev(share_dir: &Path) -> Result<(), String> {
    use nix::mount::{mount, umount2, MntFlags, MsFlags};
    // Reuse a surviving mount without ever exposing the underlying tree.
    let remount = || {
        mount(
            None::<&str>,
            share_dir,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_NODEV | MsFlags::MS_NOSUID,
            None::<&str>,
        )
    };
    match remount() {
        Ok(()) => return Ok(()),
        Err(nix::errno::Errno::EINVAL) => {}
        Err(e) => return Err(format!("secure {}: {e}", share_dir.display())),
    }
    mount(
        Some(share_dir),
        share_dir,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| format!("bind {}: {e}", share_dir.display()))?;
    remount().map_err(|e| {
        let _ = umount2(share_dir, MntFlags::MNT_DETACH);
        format!("remount {} nodev,nosuid: {e}", share_dir.display())
    })
}

pub(crate) fn remove_sandbox_share(id: &str) -> std::io::Result<()> {
    remove_sandbox_share_at(Path::new(POD_SHARE_HOST_ROOT), id)
}

/// Nominal guest target recorded on the sandbox's single [`HostMount`]
/// (host side: `<bundle>/podshare`). `HostMount` targets only take effect for
/// container `Run` mount tuples, which the pod datapath doesn't use — the
/// actual guest mount is performed by [`mount_pod_share_in_guest`] at
/// [`POD_SHARE_GUEST_MOUNT`].
const POD_SHARE_GUEST_PATH: &str = "/podshare";

/// Where the agent's pod handlers resolve `PodCreate.rootfs_rel` from:
/// `paths::VIRTIOFS_MOUNT_ROOT` + `pod::POD_SHARE_TAG` in smolvm-agent. Must
/// stay in lockstep with those constants.
const POD_SHARE_GUEST_MOUNT: &str = "/run/smolvm/virtiofs/podshare";

/// Sandbox VM size for a pod that sets no limits, and the floor for one that
/// does.
const SANDBOX_CPUS: u8 = 2;
const SANDBOX_MEMORY_MIB: u32 = 1024;

/// The most CPUs the hypervisor gives one VM (`MAX_EFFECTIVE_CPUS` in the
/// engine, which warns on stderr above it).
const SANDBOX_MAX_CPUS: u8 = 16;

/// Memory the guest kernel and the agent need on top of what the pod's
/// containers are limited to, so a pod can use its whole limit.
const SANDBOX_GUEST_OVERHEAD_MIB: u32 = 256;

/// The pod's memory limit in bytes, summed over its containers by the kubelet
/// and put on the sandbox spec by containerd. Absent or 0 when any container
/// has no limit.
const ANN_SANDBOX_MEMORY: &str = "io.kubernetes.cri.sandbox-memory";
/// The pod's CPU limit as a CFS quota and period, in microseconds.
const ANN_SANDBOX_CPU_QUOTA: &str = "io.kubernetes.cri.sandbox-cpu-quota";
const ANN_SANDBOX_CPU_PERIOD: &str = "io.kubernetes.cri.sandbox-cpu-period";

/// CPUs and memory (MiB) for the sandbox VM.
///
/// The VM is sized once, when the sandbox is created, and its containers run
/// inside it: a pod limited to 8 GiB in a 1 GiB guest could never use more
/// than the guest has. So the guest gets the pod's memory limit plus
/// [`SANDBOX_GUEST_OVERHEAD_MIB`], and as many CPUs as the CPU limit rounds up
/// to. The defaults are a floor, so a small pod is no smaller than before, and
/// they apply unchanged to a pod without limits. The guest's memory is taken
/// from the host only as it is touched, so a large limit costs nothing idle.
fn sandbox_size(spec: Option<&serde_json::Value>) -> (u8, u32) {
    let number = |key: &str| -> Option<i64> {
        spec?
            .get("annotations")?
            .get(key)?
            .as_str()?
            .trim()
            .parse()
            .ok()
    };
    let memory_mib = number(ANN_SANDBOX_MEMORY)
        .filter(|bytes| *bytes > 0)
        .map(|bytes| {
            let mib = (bytes as u64).div_ceil(1024 * 1024);
            u32::try_from(mib.saturating_add(u64::from(SANDBOX_GUEST_OVERHEAD_MIB)))
                .unwrap_or(u32::MAX)
        })
        .map_or(SANDBOX_MEMORY_MIB, |mib| mib.max(SANDBOX_MEMORY_MIB));
    let cpus = match (
        number(ANN_SANDBOX_CPU_QUOTA).filter(|quota| *quota > 0),
        number(ANN_SANDBOX_CPU_PERIOD).filter(|period| *period > 0),
    ) {
        (Some(quota), Some(period)) => {
            let host = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
            let wanted = (quota as u64)
                .div_ceil(period as u64)
                .min(host)
                .min(u64::from(SANDBOX_MAX_CPUS));
            (wanted as u8).max(SANDBOX_CPUS)
        }
        _ => SANDBOX_CPUS,
    };
    (cpus, memory_mib)
}

/// Pod annotation opting the sandbox VM into a virtio-gpu device (Venus/Vulkan).
///
/// A GPU has to be decided HERE, at sandbox creation: libkrun takes it via
/// `krun_set_gpu_options2` before the VM starts, and there is no hot-plug. That
/// rules out deriving it from a container's allocated devices, which kubelet
/// only reports after the sandbox is already running — so the request rides a
/// pod annotation, which containerd propagates onto the sandbox OCI spec.
const ANN_GPU: &str = "smolvm.io/gpu";
/// Pod annotation sizing the GPU's shared-memory region, in MiB. Absent → the
/// engine's default. Ignored unless [`ANN_GPU`] is set.
const ANN_GPU_VRAM_MIB: &str = "smolvm.io/gpu-vram-mib";

/// A sandbox's GPU request, read off the pod's annotations.
#[derive(Debug, Default, PartialEq, Eq)]
struct GpuRequest {
    enabled: bool,
    vram_mib: Option<u32>,
}

/// Read the GPU request from a sandbox OCI spec.
///
/// Unparseable or out-of-range sizes fall back to the engine default rather
/// than failing the pod: the workload asked for a GPU, and a bad size hint is
/// not a reason to deny it one.
fn sandbox_gpu_request(spec: Option<&serde_json::Value>) -> GpuRequest {
    let Some(annotations) = spec.and_then(|v| v.get("annotations")) else {
        return GpuRequest::default();
    };
    let flag = annotations.get(ANN_GPU).and_then(|v| v.as_str());
    // Only an explicit affirmative enables it; anything else (including a
    // typo'd value) leaves the pod on the CPU path it would have had anyway.
    if !matches!(
        flag.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("true") | Some("1")
    ) {
        return GpuRequest::default();
    }
    let vram_mib = annotations
        .get(ANN_GPU_VRAM_MIB)
        .and_then(|v| v.as_str())
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|mib| *mib > 0);
    if annotations.get(ANN_GPU_VRAM_MIB).is_some() && vram_mib.is_none() {
        warn!("{ANN_GPU_VRAM_MIB} is not a positive integer; using the default VRAM size");
    }
    GpuRequest {
        enabled: true,
        vram_mib,
    }
}

/// How long `start` waits for the agent's `Started` frame.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// Pump poll cadence: the streaming connection's read timeout, which bounds
/// how stale stdin/resize forwarding can get.
const PUMP_POLL: Duration = Duration::from_millis(50);

/// How long the guest has to report a process's exit after SIGKILL before the
/// host reports it killed. containerd stops a pod's containers with SIGKILL
/// and waits for each exit before it tears the sandbox VM down, so a guest
/// that never reports one must not be able to hold that up.
const KILL_EXIT_GRACE: Duration = Duration::from_secs(5);

/// How long a container or exec `Delete` waits for the guest to clean up. The
/// process has exited by then, so its answer changes nothing the host does,
/// and the caller's own deadline may be only a few seconds.
const DELETE_GRACE: Duration = Duration::from_secs(2);

/// Synthetic guest-process pids reported to containerd. The agent does not
/// report real guest pids on `Started`, and containerd only needs a stable,
/// non-zero identifier per process.
static NEXT_PID: AtomicU32 = AtomicU32::new(1000);

fn next_pid() -> u32 {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn key(id: &str, exec_id: Option<&str>) -> String {
    match exec_id {
        Some(e) if !e.is_empty() => format!("{id}/{e}"),
        _ => id.to_string(),
    }
}

/// Commands the async side sends into a process's pump thread. The pump owns
/// the process's streaming agent connection, so PTY resizes and stdin-close
/// must be relayed through it.
enum PumpCmd {
    Resize { cols: u16, rows: u16 },
    CloseStdin,
}

struct Sandbox {
    /// Sandbox task id == machine name.
    id: String,
    /// Host dir shared into the guest (`<bundle>/podshare`).
    share_dir: PathBuf,
    /// Host-side unix socket bridging to the guest agent's vsock port.
    socket: PathBuf,
    /// Pod network namespace path (recorded now, wired by the netns-tap
    /// backend later — see docs/kubernetes-runtime.md "Networking detail").
    #[allow(dead_code)]
    netns: Option<String>,
    /// Pod UTS hostname from the sandbox OCI spec. Injected into each container's
    /// spec (containerd puts the pod hostname on the sandbox, not the container).
    hostname: Option<String>,
    /// Pod sysctls (`linux.sysctl` on the sandbox OCI spec). Merged into every
    /// container's spec so crun applies them in the container's namespaces —
    /// the VM-per-pod equivalent of runc inheriting them from the shared pause.
    sysctls: Option<serde_json::Value>,
}

struct ProcEntry {
    stdio: Stdio,
    pid: u32,
    exit_tx: Arc<watch::Sender<Option<ExitInfo>>>,
    exit_rx: ExitWatch,
    /// Present once the process was started (the pump thread is running).
    cmd_tx: Option<std::sync::mpsc::Sender<PumpCmd>>,
}

impl ProcEntry {
    fn new(stdio: Stdio, pid: u32) -> Self {
        let (tx, rx) = watch::channel(None);
        Self {
            stdio,
            pid,
            exit_tx: Arc::new(tx),
            exit_rx: rx,
            cmd_tx: None,
        }
    }
}

/// Publish a process's exit unless one is already published. The first exit
/// stands, whether the guest reported it or the host declared it after
/// SIGKILL; returns whether this one was it.
fn publish_exit_once(exit_tx: &watch::Sender<Option<ExitInfo>>, info: ExitInfo) -> bool {
    exit_tx.send_if_modified(|exit| {
        if exit.is_some() {
            return false;
        }
        *exit = Some(info);
        true
    })
}

pub struct EnginePodBackend {
    sandbox: Mutex<Option<Arc<Sandbox>>>,
    procs: Mutex<HashMap<String, ProcEntry>>,
}

impl EnginePodBackend {
    pub fn new() -> Self {
        // Once per shim process, reclaim sandbox VMs left behind by a node reboot
        // or a shim crash (dead process, but the persistent record + disk images
        // survive). containerd can't drive this cleanup after a reboot — its task
        // state in /run is gone, so it never asks us to delete those sandboxes.
        static RECONCILED: std::sync::Once = std::sync::Once::new();
        RECONCILED.call_once(|| match smolvm::embedded::runtime() {
            Ok(rt) => match rt.reconcile_runtime_machines() {
                Ok(names) => {
                    // The share holds copies of the pod's volumes, Secrets
                    // among them, and containerd never asks for its removal.
                    for name in &names {
                        if let Err(e) = remove_sandbox_share(name) {
                            log::warn!("remove share of stale sandbox {name}: {e}");
                        }
                    }
                    if !names.is_empty() {
                        log::info!("reclaimed {} stale sandbox VM(s) at startup", names.len());
                    }
                }
                Err(e) => log::warn!("startup sandbox reconcile failed: {e}"),
            },
            Err(e) => log::warn!("startup sandbox reconcile: runtime unavailable: {e}"),
        });
        Self {
            sandbox: Mutex::new(None),
            procs: Mutex::new(HashMap::new()),
        }
    }

    fn sandbox(&self) -> Result<Arc<Sandbox>, String> {
        self.sandbox
            .lock()
            .map_err(|e| e.to_string())?
            .clone()
            .ok_or_else(|| "no sandbox created for this pod".to_string())
    }

    fn is_sandbox_task(&self, id: &str, exec_id: Option<&str>) -> bool {
        exec_id.is_none()
            && self
                .sandbox
                .lock()
                .ok()
                .and_then(|s| s.as_ref().map(|s| s.id == id))
                .unwrap_or(false)
    }

    fn insert_proc(&self, k: String, entry: ProcEntry) -> Result<(), String> {
        self.procs
            .lock()
            .map_err(|e| e.to_string())?
            .insert(k, entry);
        Ok(())
    }

    /// SIGKILL for a container or exec process. The guest is asked to deliver
    /// it and, like every other signal, answers as it pleases: it may
    /// acknowledge and do nothing, refuse, or not answer at all. Unlike every
    /// other signal, SIGKILL is not the guest's to decline, so once `grace`
    /// has passed without an exit on the process's stream the host publishes
    /// exit 137 itself and the request succeeds. Whatever still runs in the
    /// guest then ends with the VM, on the sandbox's delete.
    async fn kill_within(
        &self,
        sandbox: Arc<Sandbox>,
        k: String,
        req: AgentRequest,
        grace: Duration,
    ) -> Result<(), String> {
        let (exit_tx, mut exit_rx) = {
            let map = self.procs.lock().map_err(|e| e.to_string())?;
            let p = map.get(&k).ok_or_else(|| format!("no such process {k}"))?;
            (p.exit_tx.clone(), p.exit_rx.clone())
        };
        let forwarded = tokio::task::spawn_blocking(move || {
            let resp =
                pod_request_within(&sandbox.socket, &req, grace, MAX_POD_REQUESTS_IN_FLIGHT)?;
            expect_ok(resp, "PodSignal")
        });
        let reported = async {
            if let Err(e) = forwarded.await.map_err(|e| e.to_string()).and_then(|r| r) {
                warn!("SIGKILL for {k}: {e}");
            }
            let _ = exit_rx.wait_for(Option::is_some).await;
        };
        if tokio::time::timeout(grace, reported).await.is_err() {
            let killed = ExitInfo {
                status: 128 + 9,
                exited_at_ns: now_ns(),
                oom: false,
            };
            if publish_exit_once(&exit_tx, killed) {
                warn!(
                    "{k}: no exit from the guest within {grace:?} of SIGKILL; reporting it killed"
                );
            }
        }
        Ok(())
    }
}

// ========================== blocking agent helpers ==========================

fn connect(socket: &Path) -> Result<AgentClient, String> {
    AgentClient::connect_with_retry(socket).map_err(|e| format!("connect to sandbox agent: {e}"))
}

/// The longest one Pod* control exchange may take once connected. The guest
/// answers these, and the socket's own read timeout only bounds each wait for
/// a byte: a guest that keeps sending `Progress` frames, or a byte at a time,
/// would otherwise hold the request, and the blocking thread serving it,
/// forever.
const POD_REQUEST_DEADLINE: Duration = Duration::from_secs(120);

/// Pod* control exchanges in flight at once to one sandbox. Each holds a
/// blocking thread of the shim's runtime for up to [`POD_REQUEST_DEADLINE`];
/// past this, a request fails at once instead of queuing another thread
/// behind a guest that does not answer.
const MAX_POD_REQUESTS_IN_FLIGHT: usize = 32;

/// One-shot request/response on a fresh agent connection. All Pod* control
/// requests (create/exec/signal/pids/delete) are single-frame exchanges, so a
/// short-lived connection per request keeps them independent of the per-process
/// streaming connections.
fn pod_request(socket: &Path, req: &AgentRequest) -> Result<AgentResponse, String> {
    pod_request_within(
        socket,
        req,
        POD_REQUEST_DEADLINE,
        MAX_POD_REQUESTS_IN_FLIGHT,
    )
}

fn pod_request_within(
    socket: &Path,
    req: &AgentRequest,
    deadline: Duration,
    max_in_flight: usize,
) -> Result<AgentResponse, String> {
    let _in_flight = InFlight::enter(socket, max_in_flight).ok_or_else(|| {
        format!(
            "{}: the sandbox agent already has {max_in_flight} requests outstanding",
            req.log_summary()
        )
    })?;
    let mut client = connect(socket)?;
    let watch = deadlines().watch(
        client
            .clone_stream()
            .map_err(|e| format!("clone agent connection: {e}"))?,
        std::time::Instant::now() + deadline,
    );
    let late = |e: String| {
        if watch.fired() {
            format!(
                "{}: the sandbox agent did not answer within {deadline:?}",
                req.log_summary()
            )
        } else {
            e
        }
    };
    client
        .send_raw(req)
        .map_err(|e| late(format!("send {}: {e}", req.log_summary())))?;
    // Skip Progress-style frames; return the first terminal response.
    loop {
        match client.recv_raw().map_err(|e| {
            late(format!(
                "recv {}: {}",
                req.log_summary(),
                guest_text(&e.to_string())
            ))
        })? {
            AgentResponse::Progress { .. } => continue,
            resp => return Ok(resp),
        }
    }
}

/// Counts the requests in flight to each sandbox socket.
struct InFlight {
    socket: PathBuf,
}

fn in_flight() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static IN_FLIGHT: std::sync::OnceLock<Mutex<HashMap<PathBuf, usize>>> =
        std::sync::OnceLock::new();
    IN_FLIGHT.get_or_init(Default::default)
}

impl InFlight {
    fn enter(socket: &Path, max: usize) -> Option<Self> {
        let mut counts = in_flight().lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(socket.to_path_buf()).or_insert(0);
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(Self {
            socket: socket.to_path_buf(),
        })
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut counts = in_flight().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.socket) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.socket);
            }
        }
    }
}

/// One thread that shuts each watched connection once its deadline passes,
/// so a blocked read on it returns. One thread for every request, rather than
/// a timer thread per request.
struct Deadlines {
    watched: Mutex<Vec<Watched>>,
    changed: std::sync::Condvar,
    next_id: std::sync::atomic::AtomicU64,
}

struct Watched {
    id: u64,
    at: std::time::Instant,
    stream: smolvm::platform::uds::UdsStream,
    fired: Arc<std::sync::atomic::AtomicBool>,
}

/// A connection under watch; dropping it stops the watch.
struct Watch {
    id: u64,
    fired: Arc<std::sync::atomic::AtomicBool>,
}

impl Watch {
    /// Whether the deadline passed and the connection was shut.
    fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        deadlines()
            .watched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.id != self.id);
    }
}

fn deadlines() -> &'static Deadlines {
    static DEADLINES: std::sync::OnceLock<&'static Deadlines> = std::sync::OnceLock::new();
    DEADLINES.get_or_init(|| {
        let deadlines: &'static Deadlines = Box::leak(Box::new(Deadlines {
            watched: Mutex::new(Vec::new()),
            changed: std::sync::Condvar::new(),
            next_id: std::sync::atomic::AtomicU64::new(0),
        }));
        let spawned = std::thread::Builder::new()
            .name("pod-request-deadlines".into())
            .spawn(move || deadlines.run());
        if let Err(e) = spawned {
            // Requests still get the socket's per-read timeout.
            warn!("pod request deadlines unavailable: {e}");
        }
        deadlines
    })
}

impl Deadlines {
    fn watch(&self, stream: smolvm::platform::uds::UdsStream, at: std::time::Instant) -> Watch {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.watched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Watched {
                id,
                at,
                stream,
                fired: Arc::clone(&fired),
            });
        self.changed.notify_one();
        Watch { id, fired }
    }

    fn run(&self) {
        let mut watched = self.watched.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let now = std::time::Instant::now();
            watched.retain(|w| {
                if w.at > now {
                    return true;
                }
                w.fired.store(true, Ordering::SeqCst);
                let _ = w.stream.shutdown(std::net::Shutdown::Both);
                false
            });
            let wait = watched
                .iter()
                .map(|w| w.at.saturating_duration_since(now))
                .min()
                .unwrap_or(Duration::from_secs(3600));
            watched = self
                .changed
                .wait_timeout(watched, wait)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// The most of the guest's text an error message keeps. An agent reply is a
/// frame of up to 32 MiB, and these messages go whole into the shim's log,
/// which containerd copies into the node's own, and into Task API answers.
const MAX_GUEST_TEXT_BYTES: usize = 1024;

/// Text the guest chose, as an error message may repeat it: cut at
/// [`MAX_GUEST_TEXT_BYTES`], and with control characters escaped so that it
/// stays on the log line it is reported on.
fn guest_text(text: &str) -> String {
    let mut end = text.len().min(MAX_GUEST_TEXT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut shown = String::with_capacity(end);
    for c in text[..end].chars() {
        if c.is_control() {
            shown.extend(c.escape_default());
        } else {
            shown.push(c);
        }
    }
    if end < text.len() {
        shown.push_str(&format!("… ({} bytes not shown)", text.len() - end));
    }
    shown
}

/// An agent reply the request has no use for, named by its variant only: the
/// payload is the guest's, and `{:?}` would print every byte of it.
fn unexpected(op: &str, resp: &AgentResponse) -> String {
    format!("{op}: unexpected agent response {}", resp.log_summary())
}

fn expect_ok(resp: AgentResponse, op: &str) -> Result<(), String> {
    match resp {
        AgentResponse::Ok { .. } => Ok(()),
        AgentResponse::Error { message, .. } => Err(format!("{op}: {}", guest_text(&message))),
        other => Err(unexpected(op, &other)),
    }
}

/// Mount the sandbox's shared virtiofs directory where the agent's pod
/// handlers expect it: `/run/smolvm/virtiofs/podshare` (the agent's
/// `paths::VIRTIOFS_MOUNT_ROOT` + `pod::POD_SHARE_TAG`).
///
/// Two conventions are bridged here. The launcher tags virtiofs devices
/// `smolvm{index}` (`HostMount::mount_tag`) — the sandbox's single share is
/// therefore device tag `smolvm0` — and the agent only mounts tags lazily when
/// a `Run` request references them, which the pod datapath never does. So the
/// shim mounts the device itself, once, right after boot, via `VmExec` in the
/// agent rootfs. Idempotent (`mountpoint -q ||`) for shim-reconnect paths.
/// Apply the pod's `net.*` sysctls to the guest kernel. Pod containers declare
/// no network namespace of their own, so they share the guest's — writing these
/// under the guest's `/proc/sys/net` is what every container in the pod observes.
/// Best-effort: a sysctl the guest kernel doesn't expose is skipped, never fatal
/// to sandbox creation (matching the rest of the sandbox setup path).
fn apply_guest_net_sysctls(
    socket: &Path,
    sysctls: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    let mut cmds = Vec::new();
    for (k, v) in sysctls {
        if !k.starts_with("net.") {
            continue;
        }
        let Some(val) = v.as_str() else { continue };
        // Reject values containing a single quote so the shell-quoting below is
        // safe; sysctl values are numbers or space/tab-separated number ranges.
        if val.contains('\'') {
            continue;
        }
        let path = format!("/proc/sys/{}", k.replace('.', "/"));
        cmds.push(format!("printf '%s' '{val}' > {path} 2>/dev/null || true"));
    }
    if cmds.is_empty() {
        return Ok(());
    }
    let resp = pod_request(
        socket,
        &AgentRequest::VmExec {
            command: vec!["/bin/sh".into(), "-c".into(), cmds.join("; ")],
            env: Vec::new(),
            workdir: None,
            timeout_ms: Some(10_000),
            interactive: false,
            tty: false,
            background: false,
            stdin_data: None,
        },
    )?;
    match resp {
        AgentResponse::Completed { .. } => Ok(()),
        other => Err(unexpected("apply net sysctls", &other)),
    }
}

fn mount_pod_share_in_guest(socket: &Path) -> Result<(), String> {
    let share_tag = HostMount::mount_tag(0);
    let script = format!(
        "mkdir -p {POD_SHARE_GUEST_MOUNT} && \
         (mountpoint -q {POD_SHARE_GUEST_MOUNT} || \
          mount -t virtiofs {share_tag} {POD_SHARE_GUEST_MOUNT})"
    );
    let resp = pod_request(
        socket,
        &AgentRequest::VmExec {
            command: vec!["/bin/sh".into(), "-c".into(), script],
            env: Vec::new(),
            workdir: None,
            timeout_ms: Some(10_000),
            interactive: false,
            tty: false,
            background: false,
            stdin_data: None,
        },
    )?;
    match resp {
        AgentResponse::Completed { exit_code: 0, .. } => Ok(()),
        AgentResponse::Completed {
            exit_code, stderr, ..
        } => {
            // Decode no more of the guest's stderr than the message keeps.
            let stderr = &stderr[..stderr.len().min(MAX_GUEST_TEXT_BYTES)];
            Err(format!(
                "mount pod share in guest failed (exit {exit_code}): {}",
                guest_text(&String::from_utf8_lossy(stderr))
            ))
        }
        AgentResponse::Error { message, .. } => Err(format!(
            "mount pod share in guest: {}",
            guest_text(&message)
        )),
        other => Err(unexpected("mount pod share in guest", &other)),
    }
}

/// True when a client error is the pump's poll-cadence read timeout rather
/// than a real failure (`PUMP_POLL` read timeout on the streaming socket).
fn is_timeout(e: &smolvm::Error) -> bool {
    e.is_io()
        && matches!(
            e.source_io_error_kind(),
            Some(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        )
}

// ================================ stdio pump ================================

fn open_fifo_writer(path: &str) -> Option<std::fs::File> {
    if path.is_empty() {
        return None;
    }
    // Blocks until the read end is open; containerd wires its fifo readers up
    // before Start/Exec return, so this resolves promptly.
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => Some(f),
        Err(e) => {
            warn!("open fifo {path} for write: {e}");
            None
        }
    }
}

fn open_fifo_stdin(path: &str) -> Option<std::fs::File> {
    if path.is_empty() {
        return None;
    }
    // O_RDWR (not O_RDONLY) so the fifo always has a writer and reads never
    // return a spurious EOF before containerd attaches; real stdin close is
    // signalled explicitly via the CloseIO RPC → PumpCmd::CloseStdin.
    // O_NONBLOCK so the single pump thread can poll it between output frames.
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => Some(f),
        Err(e) => {
            warn!("open stdin fifo {path}: {e}");
            None
        }
    }
}

/// Per-process stdio pump. Runs on its own blocking thread and OWNS the
/// process's dedicated streaming agent connection:
///
/// ```text
///   async trait methods ──(mpsc PumpCmd: Resize/CloseStdin)──► pump thread
///   stdin fifo (nonblocking read) ──────────────────────────►    │
///   agent Stdout/Stderr frames ◄── vsock ── PodStart connection ─┘
///        │                                     │
///        ▼                                     ▼
///   stdout/stderr fifos                Exited → watch<ExitInfo>
/// ```
///
/// Sequence: connect → `PodStart` → wait `Started` → ack `started_tx` (this is
/// what unblocks the Task API `Start` call) → open fifos → poll loop. The loop
/// alternates: drain `PumpCmd`s, forward pending stdin bytes as `Stdin`
/// requests, then block up to [`PUMP_POLL`] for one agent frame. On `Exited`
/// the exit is published on the watch channel exactly once and the thread
/// (and its connection) winds down; any earlier failure publishes exit 255 so
/// waiters never hang. An exit the host published first (SIGKILL, see
/// [`EnginePodBackend::kill_within`]) stands and ends the pump the same way.
#[allow(clippy::too_many_arguments)]
fn run_pump(
    socket: PathBuf,
    id: String,
    exec_id: Option<String>,
    stdio: Stdio,
    exit_tx: Arc<watch::Sender<Option<ExitInfo>>>,
    cmd_rx: Receiver<PumpCmd>,
    started_tx: SyncSender<Result<(), String>>,
) {
    // Phase 1: dedicated connection + PodStart + Started.
    let setup = || -> Result<AgentClient, String> {
        let mut client = connect(&socket)?;
        client
            .send_raw(&AgentRequest::PodStart {
                id: id.clone(),
                exec_id: exec_id.clone(),
            })
            .map_err(|e| format!("send PodStart: {e}"))?;
        match client
            .recv_raw()
            .map_err(|e| format!("recv PodStart: {}", guest_text(&e.to_string())))?
        {
            AgentResponse::Started => Ok(client),
            AgentResponse::Error { message, .. } => {
                Err(format!("PodStart: {}", guest_text(&message)))
            }
            other => Err(unexpected("PodStart", &other)),
        }
    };
    let mut client = match setup() {
        Ok(c) => c,
        Err(e) => {
            let _ = started_tx.send(Err(e));
            return;
        }
    };
    let _ = started_tx.send(Ok(()));

    // Phase 2: pump until Exited (or the connection dies).
    if let Err(e) = pump_loop(&mut client, &stdio, &exit_tx, &cmd_rx) {
        warn!("stdio pump for {}: {e}", key(&id, exec_id.as_deref()));
    }
    // Never leave waiters hanging: if the loop ended without a real exit
    // (connection lost, agent error), publish exit 255.
    publish_exit_once(
        &exit_tx,
        ExitInfo {
            status: 255,
            exited_at_ns: now_ns(),
            oom: false,
        },
    );
}

fn pump_loop(
    client: &mut AgentClient,
    stdio: &Stdio,
    exit_tx: &watch::Sender<Option<ExitInfo>>,
    cmd_rx: &Receiver<PumpCmd>,
) -> Result<(), String> {
    let mut stdout = open_fifo_writer(&stdio.stdout);
    // A terminal process multiplexes all output on the PTY (stdout); the agent
    // only sends Stderr frames for non-tty processes.
    let mut stderr = if stdio.terminal {
        None
    } else {
        open_fifo_writer(&stdio.stderr)
    };
    let mut stdin = open_fifo_stdin(&stdio.stdin);
    // The agent pipes a non-tty process's stdin; with no fifo to forward from,
    // close it at once, as runc hands such a process /dev/null.
    if stdin.is_none() && !stdio.terminal {
        client
            .send_raw(&AgentRequest::Stdin { data: Vec::new() })
            .map_err(|e| format!("send stdin EOF: {e}"))?;
    }

    // Poll-cadence read timeout for the frame loop; the guard restores the
    // default on drop (moot — the connection is dropped with the pump).
    let _guard = client
        .set_extended_read_timeout(PUMP_POLL)
        .map_err(|e| format!("set pump read timeout: {e}"))?;

    let mut inbuf = [0u8; 8192];
    loop {
        // The host published the exit itself (SIGKILL the guest did not
        // report in time): the process is over, and so is its stream.
        if exit_tx.borrow().is_some() {
            return Ok(());
        }

        // 1) Relay commands from the async side.
        loop {
            match cmd_rx.try_recv() {
                Ok(PumpCmd::Resize { cols, rows }) => {
                    client
                        .send_raw(&AgentRequest::Resize { cols, rows })
                        .map_err(|e| format!("send Resize: {e}"))?;
                }
                Ok(PumpCmd::CloseStdin) => {
                    if let Some(mut f) = stdin.take() {
                        // containerd closes its end before CloseIO, so the fifo can
                        // still hold a pipe buffer of input: forward it first.
                        while let Ok(n @ 1..) = f.read(&mut inbuf) {
                            client
                                .send_raw(&AgentRequest::Stdin {
                                    data: inbuf[..n].to_vec(),
                                })
                                .map_err(|e| format!("send Stdin: {e}"))?;
                        }
                        // Empty Stdin frame = EOF (matches the interactive protocol).
                        client
                            .send_raw(&AgentRequest::Stdin { data: Vec::new() })
                            .map_err(|e| format!("send stdin EOF: {e}"))?;
                    }
                }
                // Empty: nothing pending. Disconnected: backend entry deleted;
                // keep pumping output until the process exits.
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }

        // 2) Forward pending stdin bytes.
        if let Some(f) = stdin.as_mut() {
            match f.read(&mut inbuf) {
                Ok(0) => {
                    // Can't happen while we hold the O_RDWR write end, but be
                    // safe: treat as EOF.
                    stdin = None;
                    client
                        .send_raw(&AgentRequest::Stdin { data: Vec::new() })
                        .map_err(|e| format!("send stdin EOF: {e}"))?;
                }
                Ok(n) => {
                    client
                        .send_raw(&AgentRequest::Stdin {
                            data: inbuf[..n].to_vec(),
                        })
                        .map_err(|e| format!("send Stdin: {e}"))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    warn!("read stdin fifo: {e}");
                    stdin = None;
                }
            }
        }

        // 3) One agent frame (blocks up to PUMP_POLL).
        match client.recv_raw() {
            Ok(AgentResponse::Stdout { data }) => {
                if let Some(f) = stdout.as_mut() {
                    if let Err(e) = f.write_all(&data) {
                        // Reader side gone (EPIPE): stop writing, keep pumping.
                        debug!("write stdout fifo: {e}");
                        stdout = None;
                    }
                }
            }
            Ok(AgentResponse::Stderr { data }) => {
                if let Some(f) = stderr.as_mut() {
                    if let Err(e) = f.write_all(&data) {
                        debug!("write stderr fifo: {e}");
                        stderr = None;
                    }
                }
            }
            Ok(AgentResponse::Exited { exit_code, oom }) => {
                publish_exit_once(
                    exit_tx,
                    ExitInfo {
                        status: exit_code as u32,
                        exited_at_ns: now_ns(),
                        oom,
                    },
                );
                return Ok(());
            }
            Ok(AgentResponse::Error { message, .. }) => {
                return Err(format!("agent error: {}", guest_text(&message)));
            }
            Ok(_) => {}
            Err(e) if is_timeout(&e) => {}
            Err(e) => {
                return Err(format!(
                    "streaming connection lost: {}",
                    guest_text(&e.to_string())
                ))
            }
        }
    }
}

// ============================== trait impl ==================================

#[async_trait]
impl PodBackend for EnginePodBackend {
    async fn create_sandbox(
        &self,
        id: &str,
        bundle: &str,
        netns: Option<&str>,
    ) -> Result<u32, String> {
        let id_owned = id.to_string();
        let bundle = bundle.to_string();
        let netns = netns.map(str::to_string);

        let (sandbox, pid) = tokio::task::spawn_blocking(move || {
            // The pod hostname and sysctls are on the SANDBOX OCI spec (containerd
            // doesn't put them on each container's spec); read them now to inject
            // into every container.
            let sandbox_spec = std::fs::read_to_string(Path::new(&bundle).join("config.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            let hostname = sandbox_spec.as_ref().and_then(|v| {
                v.get("hostname")
                    .and_then(|h| h.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            });
            let sysctls = sandbox_spec
                .as_ref()
                .and_then(|v| v.pointer("/linux/sysctl"))
                .filter(|v| v.as_object().map(|o| !o.is_empty()).unwrap_or(false))
                .cloned();
            let gpu = sandbox_gpu_request(sandbox_spec.as_ref());
            let (cpus, memory_mib) = sandbox_size(sandbox_spec.as_ref());
            info!("sandbox {id_owned}: {cpus} CPUs, {memory_mib} MiB");
            if gpu.enabled {
                info!(
                    "sandbox {id_owned}: GPU requested (vram_mib={})",
                    gpu.vram_mib
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "default".into())
                );
            }

            // The bundle lives under /run/containerd/... which the engine's mount
            // validation rejects as a protected system path. Host the pod share
            // in a dedicated, non-protected dir keyed by sandbox id instead.
            let sandbox_dir = make_sandbox_dir(Path::new(POD_SHARE_HOST_ROOT), &id_owned)?;
            let share_dir = sandbox_dir.join("podshare");
            std::fs::create_dir_all(&share_dir)
                .map_err(|e| format!("mkdir {}: {e}", share_dir.display()))?;
            mount_share_nodev(&share_dir)?;

            let rt = smolvm::embedded::runtime().map_err(|e| e.to_string())?;
            // Read-only: the agent only reads the share (each container runs on
            // an overlay whose writes land on the VM's own disk), and the root
            // shim keeps copying into this tree while the guest runs. A
            // writable share would let the guest race those copies, through
            // swapped symlinks, into host paths outside it.
            let mount = HostMount::new(&share_dir, POD_SHARE_GUEST_PATH, true)
                .map_err(|e| format!("pod share mount: {e}"))?;
            let spec = MachineSpec {
                name: id_owned.clone(),
                mounts: vec![mount],
                ports: Vec::new(),
                // A pod sandbox is a bare VM; the pod's containers bring their
                // own images through the CRI, not through the machine record.
                image: None,
                resources: VmResources {
                    cpus,
                    memory_mib,
                    network: true,
                    // virtio-net (not TSI) gives the sandbox a real L2 NIC — the
                    // prerequisite for bridging it to a CNI tap in the pod netns
                    // so the pod carries its CNI-assigned IP.
                    network_backend: Some(NetworkBackend::VirtioNet),
                    gpu: gpu.enabled,
                    gpu_vram_mib: gpu.vram_mib,
                    ..VmResources::default()
                },
                persistent: true,
                runtime_managed: true,
                // Spread the rest so a new spec field does not break the shim.
                // A pod sandbox mounts nothing remote of its own.
                ..Default::default()
            };
            match rt.create_machine(spec.clone()) {
                Ok(()) => {}
                // A stale record with this sandbox id (crashed shim, unclean
                // node shutdown) can't be reused: replace it.
                Err(smolvm::Error::Agent {
                    kind: smolvm::error::AgentErrorKind::Conflict,
                    ..
                }) => {
                    warn!("sandbox machine {id_owned} already exists; recreating");
                    let _ = rt.delete_machine(&id_owned);
                    rt.create_machine(spec).map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(e.to_string()),
            }
            // The VMM opens the share as the uid the engine drops it to, which
            // the start below allocates on the machine's data directory. Take
            // that allocation now (the start finds the same one), so the VMM
            // is let into the sandbox directory before it runs.
            let data_dir = smolvm::agent::ensure_vm_dir(&id_owned)
                .map_err(|e| format!("sandbox data dir: {e}"))?;
            let vmm_ids = smolvm::process::vm_drop_ids(
                &smolvm::agent::vm_uid_registry_dir(),
                &data_dir,
                None,
                None,
            )
            .transpose()
            .map_err(|e| format!("allocate sandbox uid: {e}"))?;
            admit_vmm(&sandbox_dir, vmm_ids.map(|(_, gid)| gid))?;
            // With a CNI netns, bridge the sandbox's virtio-net NIC into it so
            // the pod carries its CNI-assigned IP; otherwise a plain start (the
            // VM keeps smolvm's NAT gateway — outbound only, no pod IP).
            match netns.as_deref() {
                Some(ns) => rt
                    .start_machine_with_netns(&id_owned, std::path::PathBuf::from(ns))
                    .map_err(|e| format!("start sandbox VM (netns {ns}): {e}"))?,
                None => rt
                    .start_machine(&id_owned)
                    .map_err(|e| format!("start sandbox VM: {e}"))?,
            }

            let pid = rt
                .pid(&id_owned)
                .and_then(|p| u32::try_from(p).ok())
                .unwrap_or(1);
            let socket = smolvm::agent::vm_data_dir(&id_owned).join("agent.sock");
            mount_pod_share_in_guest(&socket)?;
            // `kubectl port-forward` reaches the pod through its namespace's
            // loopback. A node without nft and iptables runs the pod anyway.
            if let Some(ns) = netns.as_deref() {
                if let Err(e) = crate::portforward::start(ns, socket.clone()) {
                    warn!("port-forward is unavailable for sandbox {id_owned}: {e}");
                }
            }
            // Pod net.* sysctls apply guest-wide (shared net namespace); the
            // ipc/uts ones ride on each container's spec (see materialize_bind_mounts).
            if let Some(serde_json::Value::Object(map)) = sysctls.as_ref() {
                apply_guest_net_sysctls(&socket, map)?;
            }
            Ok::<_, String>((
                Sandbox {
                    id: id_owned,
                    share_dir,
                    socket,
                    netns,
                    hostname,
                    sysctls,
                },
                pid,
            ))
        })
        .await
        .map_err(|e| e.to_string())??;

        *self.sandbox.lock().map_err(|e| e.to_string())? = Some(Arc::new(sandbox));
        self.insert_proc(key(id, None), ProcEntry::new(Stdio::default(), pid))?;
        Ok(pid)
    }

    async fn create_container(&self, id: &str, spec: ProcessSpec) -> Result<u32, String> {
        let sandbox = self.sandbox()?;
        let id_owned = id.to_string();
        let stdio = spec.stdio.clone();
        let pid = next_pid();

        tokio::task::spawn_blocking(move || {
            // Materialize the container rootfs under the pod share as plain
            // files, so the guest sees it through the boot-time virtiofs mount.
            //
            // We deliberately COPY rather than bind-mount the containerd overlay:
            // an overlayfs re-exported through virtiofs can't service the guest's
            // copy-up writes (crun's `mkdir /proc` fails EACCES), the same reason
            // Kata doesn't stack overlay-on-virtiofs. A per-container copy is also
            // semantically correct for Kubernetes — the container filesystem is
            // ephemeral (writes vanish on container delete), which is exactly the
            // lifecycle of this copy. `cp -a` preserves modes/owners/symlinks;
            // reflink makes it near-free when the share and snapshot share a fs.
            let target = sandbox.share_dir.join(&id_owned).join("rootfs");
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("mkdir {}: {e}", target.display()))?;
            let src_glob = format!("{}/.", spec.rootfs);
            let status = std::process::Command::new("cp")
                .args(["-a", "--reflink=auto", &src_glob])
                .arg(&target)
                .status()
                .map_err(|e| format!("spawn cp for rootfs: {e}"))?;
            if !status.success() {
                return Err(format!(
                    "copy rootfs {} -> {}: cp exited {status}",
                    spec.rootfs,
                    target.display()
                ));
            }

            let config = Path::new(&spec.bundle).join("config.json");
            let spec_json = std::fs::read_to_string(&config)
                .map_err(|e| format!("read {}: {e}", config.display()))?;

            // Copy the CRI bind mounts (volumes + generated /etc/resolv.conf,
            // /etc/hosts, /etc/hostname, etc.) into the pod share and rewrite
            // their sources to the guest-visible path, so the agent can
            // materialize them into the container's writable overlay. Also inject
            // the pod hostname (which lives on the sandbox spec, not the container).
            // The VMM reads the share as the sandbox's own uid when it drops
            // privileges; its data dir (the socket's) is owned by that uid.
            let owner = sandbox
                .socket
                .parent()
                .and_then(|dir| std::fs::metadata(dir).ok())
                .map(|meta| {
                    use std::os::unix::fs::MetadataExt;
                    (meta.uid(), meta.gid())
                })
                .filter(|(uid, _)| *uid != 0);
            let spec_json = materialize_bind_mounts(
                &spec_json,
                &sandbox.share_dir,
                &id_owned,
                owner,
                sandbox.hostname.as_deref(),
                sandbox.sysctls.as_ref(),
            )?;

            let resp = pod_request(
                &sandbox.socket,
                &AgentRequest::PodCreate {
                    id: id_owned.clone(),
                    rootfs_rel: format!("{id_owned}/rootfs"),
                    spec_json,
                    tty: spec.stdio.terminal,
                },
            )?;
            expect_ok(resp, "PodCreate")
        })
        .await
        .map_err(|e| e.to_string())??;

        self.insert_proc(key(id, None), ProcEntry::new(stdio, pid))?;
        Ok(pid)
    }

    async fn create_exec(&self, id: &str, exec_id: &str, spec: ProcessSpec) -> Result<(), String> {
        let sandbox = self.sandbox()?;
        let id_owned = id.to_string();
        let exec_owned = exec_id.to_string();
        let stdio = spec.stdio.clone();

        // containerd's ExecProcessRequest.spec is an Any whose value is the
        // OCI Process serialized as JSON — pass it through verbatim.
        let process_json = String::from_utf8(spec.exec_spec.unwrap_or_default())
            .map_err(|e| format!("exec spec is not UTF-8 JSON: {e}"))?;

        tokio::task::spawn_blocking(move || {
            let resp = pod_request(
                &sandbox.socket,
                &AgentRequest::PodExec {
                    id: id_owned,
                    exec_id: exec_owned,
                    process_json,
                    tty: spec.stdio.terminal,
                },
            )?;
            expect_ok(resp, "PodExec")
        })
        .await
        .map_err(|e| e.to_string())??;

        self.insert_proc(key(id, Some(exec_id)), ProcEntry::new(stdio, next_pid()))?;
        Ok(())
    }

    async fn start(&self, id: &str, exec_id: Option<&str>) -> Result<u32, String> {
        let k = key(id, exec_id);
        let (stdio, pid, exit_tx) = {
            let map = self.procs.lock().map_err(|e| e.to_string())?;
            let p = map.get(&k).ok_or_else(|| format!("no such process {k}"))?;
            (p.stdio.clone(), p.pid, p.exit_tx.clone())
        };

        // The sandbox task is nominal — the VM already runs; there is no guest
        // process to start.
        if self.is_sandbox_task(id, exec_id) {
            return Ok(pid);
        }
        // Killed before it was started: the exit is published and final.
        if exit_tx.borrow().is_some() {
            return Err(format!("process {k} has already exited"));
        }

        let sandbox = self.sandbox()?;
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let socket = sandbox.socket.clone();
        let id_owned = id.to_string();
        let exec_owned = exec_id.map(str::to_string);

        // The pump owns the process's dedicated streaming connection for its
        // whole lifetime — a plain thread, not a tokio blocking task.
        std::thread::Builder::new()
            .name(format!("pod-io-{k}"))
            .spawn(move || {
                run_pump(
                    socket, id_owned, exec_owned, stdio, exit_tx, cmd_rx, started_tx,
                )
            })
            .map_err(|e| format!("spawn pump thread: {e}"))?;

        // Block (off the async runtime) until the agent confirms Started.
        tokio::task::spawn_blocking(move || match started_rx.recv_timeout(START_TIMEOUT) {
            Ok(res) => res,
            Err(e) => Err(format!("timed out waiting for Started: {e}")),
        })
        .await
        .map_err(|e| e.to_string())??;

        if let Some(p) = self.procs.lock().map_err(|e| e.to_string())?.get_mut(&k) {
            p.cmd_tx = Some(cmd_tx);
        }
        Ok(pid)
    }

    async fn kill(
        &self,
        id: &str,
        exec_id: Option<&str>,
        signal: u32,
        all: bool,
    ) -> Result<(), String> {
        // Killing the sandbox task ends the nominal pause process: publish its
        // exit so Wait resolves. The VM itself is torn down by delete().
        if self.is_sandbox_task(id, exec_id) {
            if signal == 9 || signal == 15 {
                let k = key(id, None);
                if let Some(p) = self.procs.lock().map_err(|e| e.to_string())?.get(&k) {
                    let _ = p.exit_tx.send(Some(ExitInfo {
                        status: 128 + signal,
                        exited_at_ns: now_ns(),
                        oom: false,
                    }));
                }
            }
            return Ok(());
        }

        let sandbox = self.sandbox()?;
        let req = AgentRequest::PodSignal {
            id: id.to_string(),
            exec_id: exec_id.map(str::to_string),
            signal,
            all,
        };
        if signal == 9 {
            return self
                .kill_within(sandbox, key(id, exec_id), req, KILL_EXIT_GRACE)
                .await;
        }
        tokio::task::spawn_blocking(move || {
            expect_ok(pod_request(&sandbox.socket, &req)?, "PodSignal")
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn wait_channel(&self, id: &str, exec_id: Option<&str>) -> Result<ExitWatch, String> {
        let map = self.procs.lock().map_err(|e| e.to_string())?;
        map.get(&key(id, exec_id))
            .map(|p| p.exit_rx.clone())
            .ok_or_else(|| format!("no such process {}", key(id, exec_id)))
    }

    async fn resize_pty(
        &self,
        id: &str,
        exec_id: Option<&str>,
        w: u32,
        h: u32,
    ) -> Result<(), String> {
        let cmd_tx = {
            let map = self.procs.lock().map_err(|e| e.to_string())?;
            map.get(&key(id, exec_id)).and_then(|p| p.cmd_tx.clone())
        };
        // Not started (or already exited): resize is a no-op.
        if let Some(tx) = cmd_tx {
            let _ = tx.send(PumpCmd::Resize {
                cols: w as u16,
                rows: h as u16,
            });
        }
        Ok(())
    }

    async fn close_io(&self, id: &str, exec_id: Option<&str>) -> Result<(), String> {
        let cmd_tx = {
            let map = self.procs.lock().map_err(|e| e.to_string())?;
            map.get(&key(id, exec_id)).and_then(|p| p.cmd_tx.clone())
        };
        if let Some(tx) = cmd_tx {
            let _ = tx.send(PumpCmd::CloseStdin);
        }
        Ok(())
    }

    async fn delete(&self, id: &str, exec_id: Option<&str>) -> Result<(), String> {
        let k = key(id, exec_id);

        if self.is_sandbox_task(id, exec_id) {
            // Sandbox delete = tear down the whole VM.
            let sandbox = self.sandbox()?;
            tokio::task::spawn_blocking(move || {
                let rt = smolvm::embedded::runtime().map_err(|e| e.to_string())?;
                if let Err(e) = rt.stop_machine(&sandbox.id) {
                    warn!("stop sandbox VM {}: {e}", sandbox.id);
                }
                rt.delete_machine(&sandbox.id)
                    .map_err(|e| format!("delete sandbox VM: {e}"))?;
                if let Err(e) = remove_sandbox_share(&sandbox.id) {
                    warn!("remove sandbox share {}: {e}", sandbox.id);
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
            *self.sandbox.lock().map_err(|e| e.to_string())? = None;
            self.procs.lock().map_err(|e| e.to_string())?.remove(&k);
            return Ok(());
        }

        let sandbox = self.sandbox()?;
        let id_owned = id.to_string();
        let exec_owned = exec_id.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            // Best-effort guest-side cleanup: the VM may already be gone when
            // containerd deletes exited tasks during pod teardown, and a
            // failing Delete would wedge containerd's teardown loop.
            match pod_request_within(
                &sandbox.socket,
                &AgentRequest::PodDelete {
                    id: id_owned.clone(),
                    exec_id: exec_owned.clone(),
                },
                DELETE_GRACE,
                MAX_POD_REQUESTS_IN_FLIGHT,
            )
            .and_then(|r| expect_ok(r, "PodDelete"))
            {
                Ok(()) => {}
                Err(e) => warn!("PodDelete {id_owned}: {e}"),
            }

            // Container (not exec) delete removes the materialized rootfs copy
            // under the pod share (the container filesystem is ephemeral).
            if exec_owned.is_none() {
                let cdir = sandbox.share_dir.join(&id_owned);
                if let Err(e) = std::fs::remove_dir_all(&cdir) {
                    debug!("rm {}: {e}", cdir.display());
                }
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())??;

        self.procs.lock().map_err(|e| e.to_string())?.remove(&k);
        Ok(())
    }

    async fn pids(&self, id: &str) -> Result<Vec<u32>, String> {
        if self.is_sandbox_task(id, None) {
            let map = self.procs.lock().map_err(|e| e.to_string())?;
            let pid = map.get(&key(id, None)).map(|p| p.pid).unwrap_or(1);
            return Ok(vec![pid]);
        }
        let sandbox = self.sandbox()?;
        let req = AgentRequest::PodPids { id: id.to_string() };
        tokio::task::spawn_blocking(move || match pod_request(&sandbox.socket, &req)? {
            AgentResponse::Pids { pids } => Ok(pids),
            AgentResponse::Error { message, .. } => {
                Err(format!("PodPids: {}", guest_text(&message)))
            }
            other => Err(unexpected("PodPids", &other)),
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn stats(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        // The pod sandbox "task" has no container process tree to sample.
        if self.is_sandbox_task(id, None) {
            return Ok(None);
        }
        let sandbox = self.sandbox()?;
        let req = AgentRequest::PodStats { id: id.to_string() };
        tokio::task::spawn_blocking(move || {
            let sample = match pod_request(&sandbox.socket, &req)? {
                AgentResponse::Stats {
                    cpu_usage_ns,
                    memory_bytes,
                    processes,
                    pids_limit,
                    kernel_memory_bytes,
                    oom_kills,
                } => UsageSample {
                    cpu_ns: cpu_usage_ns,
                    memory_bytes,
                    processes,
                    pids_limit,
                    kernel_memory_bytes,
                    oom_kills,
                },
                AgentResponse::Error { message, .. } => {
                    return Err(format!("PodStats: {}", guest_text(&message)))
                }
                other => return Err(unexpected("PodStats", &other)),
            };
            Ok(Some(encode_cgroup_metrics(&sample)?))
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Copy the CRI bind mounts referenced by `config.json` into the pod share so
/// the guest can materialize them into the container, and rewrite each such
/// mount's `source` to the guest-visible path under [`POD_SHARE_GUEST_MOUNT`].
///
/// Only real host-path bind mounts are copied — volumes and the generated
/// `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname`, termination-log, etc. The
/// virtual mounts in the spec (proc/sysfs/tmpfs/devpts/mqueue/cgroup) are left
/// untouched; the guest's default OCI spec provides those. Returns the rewritten
/// spec JSON. A source that doesn't exist on the host is skipped (left as-is).
fn materialize_bind_mounts(
    spec_json: &str,
    share_dir: &Path,
    id: &str,
    owner: Option<(u32, u32)>,
    sandbox_hostname: Option<&str>,
    sandbox_sysctls: Option<&serde_json::Value>,
) -> Result<String, String> {
    let mut spec: serde_json::Value =
        serde_json::from_str(spec_json).map_err(|e| format!("parse config.json: {e}"))?;

    // Inject the pod hostname if the container spec doesn't carry one.
    if let Some(h) = sandbox_hostname {
        let empty = spec
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(|s| s.is_empty())
            .unwrap_or(true);
        if empty {
            spec["hostname"] = serde_json::Value::String(h.to_string());
        }
    }

    // Merge the pod's IPC/UTS sysctls into the container spec (a container-specific
    // sysctl already present wins). crun sets them inside the container's own IPC
    // and UTS namespaces, which each pod container unshares. net.* sysctls are
    // deliberately excluded — the pod container declares no network namespace, so
    // crun would reject them; those are applied guest-wide at sandbox setup
    // instead (see `apply_guest_net_sysctls`), where the shared net namespace
    // makes them visible to every container.
    if let Some(serde_json::Value::Object(pod)) = sandbox_sysctls {
        let namespaced: Vec<(&String, &serde_json::Value)> =
            pod.iter().filter(|(k, _)| !k.starts_with("net.")).collect();
        if !namespaced.is_empty() {
            let target = spec
                .pointer_mut("/linux/sysctl")
                .and_then(|v| v.as_object_mut());
            match target {
                Some(existing) => {
                    for (k, v) in namespaced {
                        existing.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                None => {
                    let obj = namespaced
                        .into_iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    spec["linux"]["sysctl"] = serde_json::Value::Object(obj);
                }
            }
        }
    }

    let Some(mounts) = spec.get_mut("mounts").and_then(|m| m.as_array_mut()) else {
        return Ok(serde_json::to_string(&spec).unwrap_or_else(|_| spec_json.to_string()));
    };

    let mut mounts_dir: Option<MountsDir> = None;
    let mut n = 0usize;
    for m in mounts.iter_mut() {
        let mtype = m.get("type").and_then(|t| t.as_str()).unwrap_or_default();
        let source = m
            .get("source")
            .and_then(|s| s.as_str())
            .unwrap_or_default()
            .to_string();
        let dest = m
            .get("destination")
            .and_then(|d| d.as_str())
            .unwrap_or_default();
        // A CRI bind mount is a real host path. Treat any mount whose source is an
        // existing absolute host path as one to materialize — some specs omit the
        // "bind" type and rely on options, and virtual mounts (proc/sysfs/tmpfs/
        // cgroup/mqueue/devpts) have non-path sources that won't exist as files.
        let is_virtual = matches!(
            mtype,
            "proc" | "sysfs" | "tmpfs" | "cgroup" | "cgroup2" | "mqueue" | "devpts" | "devtmpfs"
        );
        let exists = source.starts_with('/') && Path::new(&source).exists();
        debug!(
            "materialize_bind_mounts: mount type={mtype} source={source} dest={dest} virtual={is_virtual} exists={exists}"
        );
        if is_virtual || source.is_empty() || !exists {
            continue;
        }

        if mounts_dir.is_none() {
            mounts_dir = Some(MountsDir::prepare(share_dir, id, owner)?);
        }
        let mounts = mounts_dir.as_ref().expect("prepared above");
        // The copy is made, and its owner and modes fixed, in a staging
        // directory only root can enter, then renamed into `mounts/` whole:
        // `mounts/` belongs to the sandbox's uid, whose VMM could otherwise
        // plant a link where `cp`, `chown` or `chmod` is about to write and
        // turn root's copy into a write anywhere on the host.
        let pinned = pin_volume_source(Path::new(&source))
            .map_err(|e| format!("open mount source {source}: {e}"))?;
        let staging = mounts.staging()?;
        let dst = staging.path.join("copy");
        copy_pinned_volume(&pinned, &dst).map_err(|e| format!("copy mount {source}: {e}"))?;

        // A VMM that dropped to the sandbox's uid reads the copy as that uid,
        // so hand the copy to it. Secrets and ConfigMaps are often root-only
        // (mode 0400 or 0700); widening them for everyone would let any local
        // user read them here, where kubelet's own directory keeps them out.
        if let Some((uid, gid)) = owner {
            // -h: a link in the volume is re-owned itself, never its target.
            let status = std::process::Command::new("chown")
                .args(["-hR", &format!("{uid}:{gid}")])
                .arg(&dst)
                .status()
                .map_err(|e| format!("spawn chown for mount {source}: {e}"))?;
            if !status.success() {
                return Err(format!("chown mount {source}: exited {status}"));
            }
            if !pinned.metadata().map_err(|e| e.to_string())?.is_symlink() {
                let status = std::process::Command::new("chmod")
                    .args(["-R", "u+rX"])
                    .arg(&dst)
                    .status()
                    .map_err(|e| format!("spawn chmod for mount {source}: {e}"))?;
                if !status.success() {
                    return Err(format!("chmod mount {source}: exited {status}"));
                }
            }
        }
        mounts.install(&staging, &n.to_string())?;

        // The copy flattens whatever the host had mounted below the source,
        // so tell the guest where those mounts were: a read-only volume that
        // is not recursive leaves a writable mount below it writable.
        let submounts = std::fs::read_link(proc_file(&pinned))
            .ok()
            .zip(std::fs::read_to_string("/proc/self/mountinfo").ok())
            .map(|(real, mountinfo)| submounts_below(&mountinfo, &real))
            .unwrap_or_default();
        if !submounts.is_empty() {
            m[smolvm_protocol::POD_MOUNT_SUBMOUNTS_KEY] = submounts
                .into_iter()
                .map(|(path, read_only)| serde_json::json!({"path": path, "readOnly": read_only}))
                .collect();
        }
        m["source"] = serde_json::Value::String(format!("{POD_SHARE_GUEST_MOUNT}/{id}/mounts/{n}"));
        n += 1;
    }

    serde_json::to_string(&spec).map_err(|e| format!("reserialize spec: {e}"))
}

/// The directory a container's volume copies live in (`<share>/<id>/mounts`):
/// readable only by the VMM that serves them (the sandbox's uid, or root when
/// it keeps root). It is held open, reached from the share without following
/// a link, and its owner and mode are set through that descriptor: the
/// sandbox's VMM can write `<id>/` and could swap a name there for a link.
struct MountsDir {
    share: std::os::fd::OwnedFd,
    fd: std::os::fd::OwnedFd,
}

/// A staging directory beside the copies, private to root, held open.
struct Staging {
    fd: std::os::fd::OwnedFd,
    name: std::ffi::CString,
    /// The held directory itself (`/proc/<pid>/fd/N`), for `cp`, `chown` and
    /// `chmod` to work in whatever is renamed around it meanwhile.
    path: std::path::PathBuf,
}

impl MountsDir {
    fn prepare(share_dir: &Path, id: &str, owner: Option<(u32, u32)>) -> Result<Self, String> {
        use std::os::fd::AsRawFd;
        std::fs::create_dir_all(share_dir)
            .map_err(|e| format!("mkdir {}: {e}", share_dir.display()))?;
        let share = std::fs::File::open(share_dir)
            .map_err(|e| format!("open {}: {e}", share_dir.display()))?;
        let share = std::os::fd::OwnedFd::from(share);
        let container = open_or_make_dir(&share, id, 0o755)
            .map_err(|e| format!("open {}/{id}: {e}", share_dir.display()))?;
        let fd = open_or_make_dir(&container, "mounts", 0o700)
            .map_err(|e| format!("open {}/{id}/mounts: {e}", share_dir.display()))?;
        if let Some((uid, gid)) = owner {
            // SAFETY: a live descriptor.
            if unsafe { nix::libc::fchown(fd.as_raw_fd(), uid, gid) } != 0 {
                return Err(format!("chown mounts: {}", std::io::Error::last_os_error()));
            }
        }
        // SAFETY: a live descriptor.
        if unsafe { nix::libc::fchmod(fd.as_raw_fd(), 0o700) } != 0 {
            return Err(format!("chmod mounts: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { fd, share })
    }

    /// A new staging directory in the host-owned share, root's and mode 0700, so nobody
    /// else can enter it while root fills it.
    fn staging(&self) -> Result<Staging, String> {
        use std::os::fd::AsRawFd;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            ".staging-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let c_name = std::ffi::CString::new(name.clone()).map_err(|e| e.to_string())?;
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        if unsafe { nix::libc::mkdirat(self.share.as_raw_fd(), c_name.as_ptr(), 0o700) } != 0 {
            return Err(format!("mkdir {name}: {}", std::io::Error::last_os_error()));
        }
        let fd = open_dir_at(&self.share, &c_name).map_err(|e| format!("open {name}: {e}"))?;
        // whatever is at the name now, only root may enter it
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::File::from(fd.try_clone().map_err(|e| e.to_string())?)
            .metadata()
            .map_err(|e| e.to_string())?;
        // SAFETY: geteuid has no preconditions.
        if meta.uid() != unsafe { nix::libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(format!("staging directory {name} is not private"));
        }
        // Named through this process's pid, not `self`: `cp`, `chown` and
        // `chmod` resolve it in their own processes.
        let path = std::path::PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            fd.as_raw_fd()
        ));
        Ok(Staging {
            fd,
            name: c_name,
            path,
        })
    }

    /// Move the finished copy out of `staging` to `name` in `mounts/`,
    /// replacing whatever an earlier attempt left there, and drop the staging
    /// directory.
    fn install(&self, staging: &Staging, name: &str) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        let target = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
        let mounts = std::path::PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()));
        match std::fs::symlink_metadata(mounts.join(name)) {
            Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(mounts.join(name)),
            Ok(_) => std::fs::remove_file(mounts.join(name)),
            Err(_) => Ok(()),
        }
        .map_err(|e| format!("remove old mount copy {name}: {e}"))?;
        // SAFETY: live directory descriptors and NUL-terminated names.
        let renamed = unsafe {
            nix::libc::renameat(
                staging.fd.as_raw_fd(),
                c"copy".as_ptr(),
                self.fd.as_raw_fd(),
                target.as_ptr(),
            )
        };
        let error = (renamed != 0).then(std::io::Error::last_os_error);
        let _ = std::fs::remove_dir_all(&staging.path);
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        unsafe {
            nix::libc::unlinkat(
                self.share.as_raw_fd(),
                staging.name.as_ptr(),
                nix::libc::AT_REMOVEDIR,
            )
        };
        match error {
            Some(e) => Err(format!("install mount copy {name}: {e}")),
            None => Ok(()),
        }
    }
}

/// Pin a CRI source before invoking a helper. Never reopen a mutable parent
/// by name. Keep symlinks inside a projected Secret or ConfigMap as links.
fn pin_volume_source(source: &Path) -> std::io::Result<std::fs::File> {
    use nix::fcntl::{openat, OFlag};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::path::Component;
    // Kubelet may name /run through the distribution's /var/run alias.
    // Normalize only that known system alias, never an arbitrary pod path.
    let alias = source
        .strip_prefix("/var/run")
        .ok()
        .filter(|rest| !rest.as_os_str().is_empty())
        .filter(|_| {
            std::fs::read_link("/var/run")
                .is_ok_and(|link| link == Path::new("/run") || link == Path::new("../run"))
        })
        .map(|rest| Path::new("/run").join(rest));
    let source = alias.as_deref().unwrap_or(source);
    let mut current = std::fs::File::open("/")?;
    let mut parts = source.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        let fd = openat(
            current.as_raw_fd(),
            Path::new(name),
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )?;
        // SAFETY: openat returned a fresh, owned descriptor.
        current = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(current)
}

fn proc_file(file: &std::fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    ))
}

fn copy_pinned_volume(source: &std::fs::File, dst: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if source.metadata()?.is_symlink() {
        let target = nix::fcntl::readlinkat(source.as_raw_fd(), "")?;
        return std::os::unix::fs::symlink(target, dst);
    }
    // -H follows only the command line descriptor, never links within the tree.
    let status = std::process::Command::new("cp")
        .args(["-aTH", "--reflink=auto", "--"])
        .arg(proc_file(source))
        .arg(dst)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("cp exited {status}")));
    }
    Ok(())
}

/// Open directory `name` in `dir` without following a link.
fn open_dir_at(
    dir: &std::os::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    let fd = unsafe {
        nix::libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            nix::libc::O_RDONLY
                | nix::libc::O_DIRECTORY
                | nix::libc::O_NOFOLLOW
                | nix::libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a descriptor just returned, owned from here.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Open directory `name` in `dir` without following a link, making it
/// (mode `mode`) when missing.
fn open_or_make_dir(
    dir: &std::os::fd::OwnedFd,
    name: &str,
    mode: u32,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    match open_dir_at(dir, &c_name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // SAFETY: a live directory descriptor and a NUL-terminated name.
            if unsafe { nix::libc::mkdirat(dir.as_raw_fd(), c_name.as_ptr(), mode) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            open_dir_at(dir, &c_name)
        }
        opened => opened,
    }
}

/// A guest usage sample of one pod container.
#[derive(Debug, Default)]
struct UsageSample {
    cpu_ns: u64,
    memory_bytes: u64,
    processes: u64,
    pids_limit: u64,
    kernel_memory_bytes: u64,
    oom_kills: u64,
}

/// Build a cgroups v1 `Metrics` message (the format containerd's CRI decodes for
/// `ContainerStats` and for pod metrics) from a guest usage sample and serialize
/// it. Every group containerd turns into a metric is present, because it leaves
/// out the metrics of a missing group and the kubelet expects them all. CPU
/// throttling and swap are zero: the guest gives a container no CPU quota (the
/// VM's vCPU count holds the pod's limit) and its kernel has no swap.
fn encode_cgroup_metrics(sample: &UsageSample) -> Result<Vec<u8>, String> {
    use containerd_shim_protos::cgroups::metrics::{
        CPUStat, CPUUsage, MemoryEntry, MemoryOomControl, MemoryStat, Metrics, PidsStat, Throttle,
    };
    use containerd_shim_protos::protobuf::{Message, MessageField};

    let metrics = Metrics {
        cpu: MessageField::some(CPUStat {
            usage: MessageField::some(CPUUsage {
                total: sample.cpu_ns,
                ..Default::default()
            }),
            throttling: MessageField::some(Throttle::default()),
            ..Default::default()
        }),
        memory: MessageField::some(MemoryStat {
            usage: MessageField::some(MemoryEntry {
                usage: sample.memory_bytes,
                ..Default::default()
            }),
            kernel: MessageField::some(MemoryEntry {
                usage: sample.kernel_memory_bytes,
                ..Default::default()
            }),
            swap: MessageField::some(MemoryEntry::default()),
            ..Default::default()
        }),
        pids: MessageField::some(PidsStat {
            current: sample.processes,
            limit: sample.pids_limit,
            ..Default::default()
        }),
        memory_oom_control: MessageField::some(MemoryOomControl {
            oom_kill: sample.oom_kills,
            ..Default::default()
        }),
        ..Default::default()
    };
    metrics
        .write_to_bytes()
        .map_err(|e| format!("encode cgroup metrics: {e}"))
}

/// The mounts below `source` in `mountinfo` (the text of
/// `/proc/self/mountinfo`), outermost first: each one's path relative to
/// `source` and whether it is read-only. A bind mount of `source` carries
/// these along, and a read-only one that is not recursive leaves each as it is.
fn submounts_below(mountinfo: &str, source: &Path) -> Vec<(String, bool)> {
    let mut found: Vec<(String, bool)> = mountinfo
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let point = unescape_mountinfo(fields.nth(4)?);
            let read_only = fields.next()?.split(',').any(|option| option == "ro");
            let below = Path::new(&point).strip_prefix(source).ok()?;
            let below = below.to_str().filter(|path| !path.is_empty())?;
            Some((below.to_string(), read_only))
        })
        .collect();
    // a later line for the same path is the mount on top, the one in effect
    found.reverse();
    let mut seen = std::collections::HashSet::new();
    found.retain(|(path, _)| seen.insert(path.clone()));
    found.sort_by_key(|(path, _)| Path::new(path).components().count());
    found
}

/// A mountinfo path with its octal escapes (`\040` for a space) undone.
fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'\\')
            .then(|| field.get(i + 1..i + 4))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ======================= mock/engine runtime switch =========================

/// The backend the shim actually runs with, chosen at task-service creation:
/// `SMOLVM_SHIM_MOCK=1` keeps the in-process [`MockBackend`] (tests/smoke on
/// hosts without KVM); anything else drives real microVMs. An enum instead of
/// `dyn PodBackend` so `TaskService<B>` keeps its static dispatch.
pub enum ShimBackend {
    Mock(crate::backend::MockBackend),
    Engine(EnginePodBackend),
}

#[async_trait]
impl PodBackend for ShimBackend {
    async fn create_sandbox(
        &self,
        id: &str,
        bundle: &str,
        netns: Option<&str>,
    ) -> Result<u32, String> {
        match self {
            Self::Mock(b) => b.create_sandbox(id, bundle, netns).await,
            Self::Engine(b) => b.create_sandbox(id, bundle, netns).await,
        }
    }

    async fn create_container(&self, id: &str, spec: ProcessSpec) -> Result<u32, String> {
        match self {
            Self::Mock(b) => b.create_container(id, spec).await,
            Self::Engine(b) => b.create_container(id, spec).await,
        }
    }

    async fn start(&self, id: &str, exec_id: Option<&str>) -> Result<u32, String> {
        match self {
            Self::Mock(b) => b.start(id, exec_id).await,
            Self::Engine(b) => b.start(id, exec_id).await,
        }
    }

    async fn create_exec(&self, id: &str, exec_id: &str, spec: ProcessSpec) -> Result<(), String> {
        match self {
            Self::Mock(b) => b.create_exec(id, exec_id, spec).await,
            Self::Engine(b) => b.create_exec(id, exec_id, spec).await,
        }
    }

    async fn kill(
        &self,
        id: &str,
        exec_id: Option<&str>,
        signal: u32,
        all: bool,
    ) -> Result<(), String> {
        match self {
            Self::Mock(b) => b.kill(id, exec_id, signal, all).await,
            Self::Engine(b) => b.kill(id, exec_id, signal, all).await,
        }
    }

    async fn wait_channel(&self, id: &str, exec_id: Option<&str>) -> Result<ExitWatch, String> {
        match self {
            Self::Mock(b) => b.wait_channel(id, exec_id).await,
            Self::Engine(b) => b.wait_channel(id, exec_id).await,
        }
    }

    async fn resize_pty(
        &self,
        id: &str,
        exec_id: Option<&str>,
        w: u32,
        h: u32,
    ) -> Result<(), String> {
        match self {
            Self::Mock(b) => b.resize_pty(id, exec_id, w, h).await,
            Self::Engine(b) => b.resize_pty(id, exec_id, w, h).await,
        }
    }

    async fn close_io(&self, id: &str, exec_id: Option<&str>) -> Result<(), String> {
        match self {
            Self::Mock(b) => b.close_io(id, exec_id).await,
            Self::Engine(b) => b.close_io(id, exec_id).await,
        }
    }

    async fn delete(&self, id: &str, exec_id: Option<&str>) -> Result<(), String> {
        match self {
            Self::Mock(b) => b.delete(id, exec_id).await,
            Self::Engine(b) => b.delete(id, exec_id).await,
        }
    }

    async fn pids(&self, id: &str) -> Result<Vec<u32>, String> {
        match self {
            Self::Mock(b) => b.pids(id).await,
            Self::Engine(b) => b.pids(id).await,
        }
    }

    async fn stats(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        match self {
            Self::Mock(b) => b.stats(id).await,
            Self::Engine(b) => b.stats(id).await,
        }
    }
}

#[cfg(test)]
mod pod_request_tests {
    //! A hostile guest agent answering the shim's Pod* requests, served on a
    //! real Unix socket and driven through the real `pod_request` path.
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Instant;

    #[derive(Clone, Copy)]
    enum Agent {
        /// Reads the request and never answers.
        Silent,
        /// Sends a `Progress` frame every 20 ms, forever.
        ProgressForever,
        /// Sends a frame header, then one body byte every 20 ms.
        Drip,
        /// Answers properly, after one `Progress` frame.
        Honest,
        /// Answers with a megabyte-long status no response has, holding a
        /// line break.
        UnknownStatus,
    }

    fn frame(response: &AgentResponse) -> Vec<u8> {
        smolvm_protocol::encode_message(response).unwrap()
    }

    fn serve(mut stream: UnixStream, agent: Agent) {
        let mut header = [0u8; 4];
        if stream.read_exact(&mut header).is_err() {
            return;
        }
        let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
        if stream.read_exact(&mut body).is_err() {
            return;
        }
        let progress = frame(&AgentResponse::Progress {
            message: "working".into(),
            percent: None,
            layer: None,
        });
        let tick = || std::thread::sleep(Duration::from_millis(20));
        match agent {
            Agent::Silent => {
                // Hold the connection until the shim shuts it.
                let _ = stream.read(&mut [0u8; 1]);
            }
            Agent::ProgressForever => {
                while stream.write_all(&progress).is_ok() {
                    tick();
                }
            }
            Agent::Drip => {
                let pids = frame(&AgentResponse::Pids { pids: vec![1] });
                let _ = stream.write_all(&(1_000_000u32).to_be_bytes());
                for byte in pids[4..].iter().cycle() {
                    if stream.write_all(&[*byte]).is_err() {
                        return;
                    }
                    tick();
                }
            }
            Agent::Honest => {
                let _ = stream.write_all(&progress);
                let _ = stream.write_all(&frame(&AgentResponse::Pids { pids: vec![7] }));
            }
            Agent::UnknownStatus => {
                let body = format!(
                    r#"{{"status":"gone\nW0101 forged{}"}}"#,
                    "A".repeat(1 << 20)
                );
                let _ = stream.write_all(&(body.len() as u32).to_be_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        }
    }

    fn agent(agent: Agent) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || serve(stream, agent));
            }
        });
        (dir, socket)
    }

    fn pids() -> AgentRequest {
        AgentRequest::PodPids { id: "c".into() }
    }

    #[test]
    fn a_guest_that_never_finishes_answering_is_cut_off_at_the_deadline() {
        for kind in [Agent::Silent, Agent::ProgressForever, Agent::Drip] {
            let (_dir, socket) = agent(kind);
            let started = Instant::now();
            let error = pod_request_within(&socket, &pids(), Duration::from_millis(300), 8)
                .expect_err("a stalled agent must not answer");
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(5),
                "returned after {elapsed:?}"
            );
            assert!(error.contains("did not answer within"), "{error}");
        }
    }

    #[test]
    fn an_honest_agent_is_still_answered() {
        let (_dir, socket) = agent(Agent::Honest);
        match pod_request_within(&socket, &pids(), Duration::from_secs(10), 8).unwrap() {
            AgentResponse::Pids { pids } => assert_eq!(pids, [7]),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn an_unexpected_reply_is_named_without_its_payload() {
        let reply = AgentResponse::Stdout {
            data: vec![0xff; 4 << 20],
        };
        assert_eq!(
            expect_ok(reply, "PodDelete").unwrap_err(),
            "PodDelete: unexpected agent response Stdout"
        );
    }

    #[test]
    fn guest_text_in_an_error_is_cut_and_cannot_start_a_line() {
        assert_eq!(
            guest_text("container 'c' not found"),
            "container 'c' not found"
        );

        let message = format!("gone\nW0101 forged{}", "A".repeat(4 << 20));
        let error = expect_ok(AgentResponse::error(message, "NOT_FOUND"), "PodDelete").unwrap_err();
        assert!(error.starts_with("PodDelete: gone\\nW0101 forgedAAAA"));
        assert!(error.ends_with(" bytes not shown)"), "{}", error.len());
        assert!(error.len() < 2 * MAX_GUEST_TEXT_BYTES, "{}", error.len());

        // A two-byte character straddling the cut is left out whole.
        let text = format!("{}\u{e9}tail", "A".repeat(MAX_GUEST_TEXT_BYTES - 1));
        assert_eq!(
            guest_text(&text),
            format!(
                "{}… (6 bytes not shown)",
                "A".repeat(MAX_GUEST_TEXT_BYTES - 1)
            )
        );
    }

    #[test]
    fn a_reply_that_does_not_decode_is_reported_cut_and_on_one_line() {
        let (_dir, socket) = agent(Agent::UnknownStatus);
        let error = pod_request_within(&socket, &pids(), Duration::from_secs(10), 8)
            .expect_err("no response has this status");
        let start: String = error.chars().take(256).collect();
        assert!(error.contains("gone\\nW0101 forgedAAAA"), "{start}");
        assert!(!error.contains('\n'));
        assert!(error.len() < 2 * MAX_GUEST_TEXT_BYTES, "{}", error.len());
    }

    #[test]
    fn requests_past_the_in_flight_limit_fail_at_once() {
        let (_dir, socket) = agent(Agent::Silent);
        let stalled: Vec<_> = (0..2)
            .map(|_| {
                let socket = socket.clone();
                std::thread::spawn(move || {
                    pod_request_within(&socket, &pids(), Duration::from_millis(800), 2)
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        let error = pod_request_within(&socket, &pids(), Duration::from_millis(800), 2)
            .expect_err("over the limit");
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(error.contains("requests outstanding"), "{error}");
        for request in stalled {
            assert!(request.join().unwrap().is_err());
        }
        // The slots come back once the stalled requests end.
        assert_eq!(
            in_flight()
                .lock()
                .unwrap()
                .get(&socket)
                .copied()
                .unwrap_or(0),
            0
        );
    }
}

#[cfg(test)]
mod stdin_pump_tests {
    //! The real pump against an agent that records the `Stdin` frames it gets,
    //! with input written into a real fifo in the order containerd writes it.
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Runs one process through `run_pump` and returns the input the agent
    /// received before the EOF frame, or `None` if no EOF came.
    fn input_seen_by_agent(input: Option<&[u8]>) -> Option<Vec<u8>> {
        let dir = tempfile::TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let agent = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut seen = Vec::new();
            loop {
                let mut header = [0u8; 4];
                stream.read_exact(&mut header).ok()?;
                let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
                stream.read_exact(&mut body).ok()?;
                let reply = match smolvm_protocol::binary_stream::decode_request(&body)
                    .unwrap()
                    .body
                {
                    AgentRequest::PodStart { .. } => AgentResponse::Started,
                    AgentRequest::Stdin { data } if data.is_empty() => AgentResponse::Exited {
                        exit_code: 0,
                        oom: false,
                    },
                    AgentRequest::Stdin { data } => {
                        seen.extend(data);
                        continue;
                    }
                    _ => continue,
                };
                stream
                    .write_all(&smolvm_protocol::encode_message(&reply).unwrap())
                    .unwrap();
                if matches!(reply, AgentResponse::Exited { .. }) {
                    return Some(seen);
                }
            }
        });

        let fifo = dir.path().join("stdin");
        if input.is_some() {
            nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        }
        let stdio = Stdio {
            stdin: match input {
                Some(_) => fifo.to_str().unwrap().to_string(),
                None => String::new(),
            },
            stdout: String::new(),
            stderr: String::new(),
            terminal: false,
        };
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let exit_tx = Arc::new(watch::channel(None).0);
        let pump = std::thread::spawn(move || {
            run_pump(socket, "c".into(), None, stdio, exit_tx, cmd_rx, started_tx)
        });
        started_rx.recv().unwrap().unwrap();
        if let Some(input) = input {
            // containerd's order: copy all of it, close its end, then CloseIO.
            let mut writer = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
            writer.write_all(input).unwrap();
            drop(writer);
            cmd_tx.send(PumpCmd::CloseStdin).unwrap();
        }
        let seen = agent.join().unwrap();
        pump.join().unwrap();
        seen
    }

    #[test]
    fn stdin_written_before_close_io_reaches_the_process_before_eof() {
        let mebibyte: Vec<u8> = (0..1 << 20).map(|i: u32| (i % 251) as u8).collect();
        for input in [&b"hello\n"[..], &mebibyte[..64 << 10], &mebibyte] {
            let seen = input_seen_by_agent(Some(input)).expect("EOF frame");
            assert!(
                seen == input,
                "the process read {} of {} bytes",
                seen.len(),
                input.len()
            );
        }
    }

    #[test]
    fn a_process_without_stdin_reads_eof_at_once() {
        assert_eq!(input_seen_by_agent(None), Some(Vec::new()));
    }
}

#[cfg(test)]
mod kill_tests {
    //! A guest agent that decides for itself what a signal does, served on a
    //! real Unix socket and driven through the real `start` and `kill` paths.
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;
    use std::time::Instant;

    #[derive(Clone, Copy)]
    enum Guest {
        /// Answers `PodSignal` with `Ok` and does nothing.
        Acknowledges,
        /// Answers `PodSignal` with an error.
        Refuses,
        /// Reads `PodSignal` and never answers.
        Silent,
        /// Ends the container as the shipped agent does: `Exited` on its
        /// `PodStart` stream, then `Ok`.
        Honest,
    }

    /// The status the honest guest reports, unlike the host's own 137.
    const GUEST_STATUS: i32 = 143;

    fn frame(response: &AgentResponse) -> Vec<u8> {
        smolvm_protocol::encode_message(response).unwrap()
    }

    fn read_request(stream: &mut UnixStream) -> Option<AgentRequest> {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).ok()?;
        let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
        stream.read_exact(&mut body).ok()?;
        serde_json::from_slice(&body).ok()
    }

    fn serve(
        mut stream: UnixStream,
        guest: Guest,
        container: Arc<Mutex<Option<UnixStream>>>,
        released: mpsc::Sender<()>,
    ) {
        match read_request(&mut stream) {
            Some(AgentRequest::PodStart { .. }) => {
                *container.lock().unwrap() = stream.try_clone().ok();
                let _ = stream.write_all(&frame(&AgentResponse::Started));
                // Hold the stream until the shim lets go of it.
                while read_request(&mut stream).is_some() {}
                let _ = released.send(());
            }
            Some(AgentRequest::PodSignal { .. }) => match guest {
                Guest::Acknowledges => {
                    let _ = stream.write_all(&frame(&AgentResponse::ok(None)));
                }
                Guest::Refuses => {
                    let _ = stream.write_all(&frame(&AgentResponse::error(
                        "unknown pod container: c",
                        smolvm_protocol::error_codes::NOT_FOUND,
                    )));
                }
                Guest::Silent => {
                    let _ = stream.read(&mut [0u8; 1]);
                }
                Guest::Honest => {
                    if let Some(mut container) = container.lock().unwrap().take() {
                        let _ = container.write_all(&frame(&AgentResponse::Exited {
                            exit_code: GUEST_STATUS,
                            oom: false,
                        }));
                    }
                    let _ = stream.write_all(&frame(&AgentResponse::ok(None)));
                }
            },
            Some(AgentRequest::PodDelete { .. }) if matches!(guest, Guest::Silent) => {
                let _ = stream.read(&mut [0u8; 1]);
            }
            _ => {}
        }
    }

    /// A guest that never answers `PodDelete` holds a container's `Delete` no
    /// longer than the grace, and its task and files go all the same.
    #[tokio::test]
    async fn a_silent_guest_cannot_keep_a_container_from_being_deleted() {
        let (dir, backend, _released) = pod(Guest::Silent);
        let files = dir.path().join("c");
        std::fs::create_dir(&files).unwrap();
        tokio::time::timeout(DELETE_GRACE * 3, backend.delete("c", None))
            .await
            .expect("delete waited on the guest")
            .unwrap();
        assert!(!files.exists());
        assert!(backend.procs.lock().unwrap().is_empty());
    }

    /// A pod whose sandbox agent is `guest`, with container `c` created.
    /// The receiver hears when the guest's `PodStart` stream is closed.
    fn pod(guest: Guest) -> (tempfile::TempDir, EnginePodBackend, mpsc::Receiver<()>) {
        let dir = tempfile::TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let container = Arc::new(Mutex::new(None));
        let (released_tx, released_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (container, released) = (container.clone(), released_tx.clone());
                std::thread::spawn(move || serve(stream, guest, container, released));
            }
        });
        let backend = EnginePodBackend {
            sandbox: Mutex::new(Some(Arc::new(Sandbox {
                id: "sandbox".into(),
                share_dir: dir.path().to_path_buf(),
                socket,
                netns: None,
                hostname: None,
                sysctls: None,
            }))),
            procs: Mutex::new(HashMap::new()),
        };
        backend
            .insert_proc(key("c", None), ProcEntry::new(Stdio::default(), 7))
            .unwrap();
        (dir, backend, released_rx)
    }

    fn sigkill() -> AgentRequest {
        AgentRequest::PodSignal {
            id: "c".into(),
            exec_id: None,
            signal: 9,
            all: true,
        }
    }

    async fn exit_of(backend: &EnginePodBackend) -> Option<ExitInfo> {
        *backend.wait_channel("c", None).await.unwrap().borrow()
    }

    #[tokio::test]
    async fn sigkill_ends_a_container_whatever_the_guest_answers() {
        for guest in [Guest::Acknowledges, Guest::Refuses, Guest::Silent] {
            let (_dir, backend, released) = pod(guest);
            backend.start("c", None).await.unwrap();
            let started = Instant::now();
            backend
                .kill_within(
                    backend.sandbox().unwrap(),
                    key("c", None),
                    sigkill(),
                    Duration::from_millis(300),
                )
                .await
                .expect("SIGKILL is not the guest's to refuse");
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(5),
                "returned after {elapsed:?}"
            );
            let exit = exit_of(&backend)
                .await
                .expect("the host publishes the exit");
            assert_eq!((exit.status, exit.oom), (137, false));
            // The pump ends with the process and closes its stream.
            released
                .recv_timeout(Duration::from_secs(5))
                .expect("the pump let go of the container's stream");
            // The container cannot be started again behind the published exit.
            assert!(backend.start("c", None).await.is_err());
        }
    }

    #[tokio::test]
    async fn an_exit_the_guest_reports_after_sigkill_stands() {
        let (_dir, backend, _released) = pod(Guest::Honest);
        backend.start("c", None).await.unwrap();
        let started = Instant::now();
        backend.kill("c", None, 9, true).await.unwrap();
        assert!(started.elapsed() < KILL_EXIT_GRACE);
        let exit = exit_of(&backend)
            .await
            .expect("the guest reported the exit");
        assert_eq!(exit.status, GUEST_STATUS as u32);
    }

    #[tokio::test]
    async fn other_signals_are_only_forwarded() {
        let (_dir, backend, _released) = pod(Guest::Acknowledges);
        backend.start("c", None).await.unwrap();
        backend.kill("c", None, 15, true).await.unwrap();
        assert_eq!(exit_of(&backend).await, None);

        let (_dir, backend, _released) = pod(Guest::Refuses);
        backend.start("c", None).await.unwrap();
        let error = backend.kill("c", None, 15, true).await.unwrap_err();
        assert!(error.contains("PodSignal"), "{error}");
        assert_eq!(exit_of(&backend).await, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs root to mount"]
    fn share_mount_refuses_device_nodes_and_is_reaped_with_the_share() {
        let root = tempfile::TempDir::new().unwrap();
        let share = root.path().join("sandbox").join("podshare");
        std::fs::create_dir_all(&share).unwrap();
        mount_share_nodev(&share).unwrap();
        let node = share.join("null");
        nix::sys::stat::mknod(
            &node,
            nix::sys::stat::SFlag::S_IFCHR,
            nix::sys::stat::Mode::from_bits_truncate(0o666),
            nix::sys::stat::makedev(1, 3),
        )
        .unwrap();
        mount_share_nodev(&share).unwrap();
        let error = std::fs::File::open(&node).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(nix::errno::Errno::EACCES as i32));
        std::fs::write(share.join("file"), b"served").unwrap();
        assert_eq!(std::fs::read(share.join("file")).unwrap(), b"served");
        clear_share(&share).unwrap();
        assert!(!node.exists());
        assert!(std::fs::read_dir(&share).unwrap().next().is_none());
        assert!(nix::sys::statvfs::statvfs(&share)
            .unwrap()
            .flags()
            .contains(
                nix::sys::statvfs::FsFlags::ST_NODEV | nix::sys::statvfs::FsFlags::ST_NOSUID
            ));
        std::fs::write(share.join("last"), b"pending").unwrap();
        remove_sandbox_share_at(root.path(), "sandbox").unwrap();
        assert!(!root.path().join("sandbox").exists());
    }

    fn spec_with(annotations: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "annotations": annotations })
    }

    // A Secret volume kubelet keeps root-only must not become readable to
    // every local user once copied into the pod share.
    /// Links the sandbox's VMM leaves in the share are never written,
    /// chowned or chmodded through: not at `mounts/`, not at a copy's name.
    #[test]
    fn volume_copies_never_go_through_a_link_in_the_share() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("volume");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("data"), b"volume").unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"host").unwrap();
        let spec = serde_json::json!({
            "mounts": [{
                "destination": "/data",
                "type": "bind",
                "source": source.to_str().unwrap(),
                "options": ["rbind"],
            }],
        })
        .to_string();
        let me = std::fs::metadata(root.path()).unwrap();
        let owner = (me.uid(), me.gid());

        // `mounts` itself a link: refused, nothing written where it points
        let share = root.path().join("share-a");
        std::fs::create_dir_all(share.join("ctr")).unwrap();
        std::os::unix::fs::symlink(&outside, share.join("ctr/mounts")).unwrap();
        assert!(materialize_bind_mounts(&spec, &share, "ctr", Some(owner), None, None).is_err());
        let mut names: Vec<_> = std::fs::read_dir(&outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["keep"]);

        // a copy's name planted as a link: replaced, never followed
        let share = root.path().join("share-b");
        std::fs::create_dir_all(share.join("ctr/mounts")).unwrap();
        std::os::unix::fs::symlink(&outside, share.join("ctr/mounts/0")).unwrap();
        materialize_bind_mounts(&spec, &share, "ctr", Some(owner), None, None).unwrap();
        assert_eq!(std::fs::read(outside.join("keep")).unwrap(), b"host");
        assert!(!outside.join("data").exists());
        let copy = share.join("ctr/mounts/0");
        assert!(std::fs::symlink_metadata(&copy).unwrap().is_dir());
        assert_eq!(std::fs::read(copy.join("data")).unwrap(), b"volume");
        let left: Vec<_> = std::fs::read_dir(share.join("ctr/mounts"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["0"], "no staging directory left behind");
    }

    #[test]
    fn volume_source_stays_pinned_and_projected_links_survive() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("value"), b"original").unwrap();
        std::os::unix::fs::symlink("value", source.join("key")).unwrap();
        let pinned = pin_volume_source(&source).unwrap();
        let file = pin_volume_source(&source.join("value")).unwrap();
        let link = pin_volume_source(&source.join("key")).unwrap();
        std::fs::rename(&source, root.path().join("old")).unwrap();
        std::os::unix::fs::symlink("old", &source).unwrap();
        assert!(pin_volume_source(&source.join("value")).is_err());
        let tree = root.path().join("tree");
        copy_pinned_volume(&pinned, &tree).unwrap();
        assert_eq!(
            std::fs::read_link(tree.join("key")).unwrap(),
            Path::new("value")
        );
        copy_pinned_volume(&file, &root.path().join("file")).unwrap();
        assert_eq!(
            std::fs::read(root.path().join("file")).unwrap(),
            b"original"
        );
        copy_pinned_volume(&link, &root.path().join("link")).unwrap();
        assert_eq!(
            std::fs::read_link(root.path().join("link")).unwrap(),
            Path::new("value")
        );
    }

    #[test]
    fn volume_copies_stay_private_to_the_vmm() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("secret");
        std::fs::create_dir(&secret).unwrap();
        std::fs::write(secret.join("token"), b"hunter2").unwrap();
        std::fs::set_permissions(secret.join("token"), std::fs::Permissions::from_mode(0o400))
            .unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spec = serde_json::json!({
            "mounts": [{
                "destination": "/var/run/secrets/app",
                "type": "bind",
                "source": secret.to_str().unwrap(),
                "options": ["rbind", "ro"],
            }],
        })
        .to_string();

        // The VMM keeps root: nothing is widened.
        let share = root.path().join("share-root");
        materialize_bind_mounts(&spec, &share, "ctr", None, None, None).unwrap();
        let mounts = share.join("ctr/mounts");
        assert_eq!(mode(&mounts), 0o700);
        assert_eq!(mode(&mounts.join("0")), 0o700);
        assert_eq!(mode(&mounts.join("0/token")), 0o400);

        // The VMM drops to the sandbox's uid: the copy is that uid's alone.
        let me = std::fs::metadata(root.path()).unwrap();
        let owner = (me.uid(), me.gid());
        let share = root.path().join("share-dropped");
        let rewritten =
            materialize_bind_mounts(&spec, &share, "ctr", Some(owner), None, None).unwrap();
        let mounts = share.join("ctr/mounts");
        for path in [mounts.clone(), mounts.join("0"), mounts.join("0/token")] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), owner, "{}", path.display());
            assert_eq!(mode(&path) & 0o077, 0, "{} is private", path.display());
        }
        assert!(
            rewritten.contains("\"ro\""),
            "mount options pass through: {rewritten}"
        );
    }

    /// Image copies keep their own modes, so the sandbox directory above
    /// them is what no other uid (another pod's VMM) may pass.
    #[test]
    fn sandbox_dir_admits_only_its_own_vmm() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let root = tempfile::tempdir().unwrap();

        let dir = make_sandbox_dir(root.path(), "pod").unwrap();
        assert_eq!(dir, root.path().join("pod"));
        assert_eq!(mode(&dir), 0o700);

        // The VMM drops to the sandbox's uid: its group may search, no more.
        let gid = std::fs::metadata(root.path()).unwrap().gid();
        admit_vmm(&dir, Some(gid)).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().gid(), gid);
        assert_eq!(mode(&dir), 0o710);

        // One left open, by a crashed shim or an earlier one, is closed again.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(make_sandbox_dir(root.path(), "pod").unwrap(), dir);
        assert_eq!(mode(&dir), 0o700);
    }

    #[test]
    fn deleting_sandbox_share_reclaims_container_copies_and_is_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let deleted = root.path().join("deleted-pod");
        let live = root.path().join("live-pod");
        std::fs::create_dir_all(deleted.join("podshare/ctr/rootfs")).unwrap();
        std::fs::write(deleted.join("podshare/ctr/rootfs/data"), b"reclaimed").unwrap();
        std::fs::create_dir(&live).unwrap();

        remove_sandbox_share_at(root.path(), "deleted-pod").unwrap();
        remove_sandbox_share_at(root.path(), "deleted-pod").unwrap();
        assert!(!deleted.exists());
        assert!(live.exists());
        assert!(remove_sandbox_share_at(root.path(), "../live-pod").is_err());
        assert!(live.exists());
    }

    #[test]
    fn a_pod_without_limits_gets_the_default_sandbox() {
        let default = (SANDBOX_CPUS, SANDBOX_MEMORY_MIB);
        assert_eq!(sandbox_size(None), default);
        assert_eq!(
            sandbox_size(Some(&spec_with(serde_json::json!({})))),
            default
        );
        // containerd writes 0 when a container in the pod has no limit.
        assert_eq!(
            sandbox_size(Some(&spec_with(serde_json::json!({
                ANN_SANDBOX_MEMORY: "0",
                ANN_SANDBOX_CPU_QUOTA: "0",
                ANN_SANDBOX_CPU_PERIOD: "100000",
            })))),
            default
        );
        assert_eq!(
            sandbox_size(Some(&spec_with(serde_json::json!({
                ANN_SANDBOX_MEMORY: "lots",
                ANN_SANDBOX_CPU_QUOTA: "-1",
                ANN_SANDBOX_CPU_PERIOD: "100000",
            })))),
            default
        );
    }

    #[test]
    fn the_sandbox_holds_the_pods_memory_and_cpu_limits() {
        // 4 GiB and 3.5 CPUs: the guest has the limit plus its own overhead,
        // and the CPU limit rounded up (when the host has that many).
        let (cpus, memory_mib) = sandbox_size(Some(&spec_with(serde_json::json!({
            ANN_SANDBOX_MEMORY: (4u64 << 30).to_string(),
            ANN_SANDBOX_CPU_QUOTA: "350000",
            ANN_SANDBOX_CPU_PERIOD: "100000",
        }))));
        assert_eq!(memory_mib, 4096 + SANDBOX_GUEST_OVERHEAD_MIB);
        let host = std::thread::available_parallelism().map_or(1, |n| n.get());
        assert_eq!(
            usize::from(cpus),
            4.min(host).max(usize::from(SANDBOX_CPUS))
        );
    }

    #[test]
    fn a_small_pod_is_no_smaller_than_the_default_and_a_huge_one_is_capped() {
        let (cpus, memory_mib) = sandbox_size(Some(&spec_with(serde_json::json!({
            ANN_SANDBOX_MEMORY: (64u64 << 20).to_string(),
            ANN_SANDBOX_CPU_QUOTA: "10000",
            ANN_SANDBOX_CPU_PERIOD: "100000",
        }))));
        assert_eq!((cpus, memory_mib), (SANDBOX_CPUS, SANDBOX_MEMORY_MIB));
        let (cpus, _) = sandbox_size(Some(&spec_with(serde_json::json!({
            ANN_SANDBOX_CPU_QUOTA: "100000000",
            ANN_SANDBOX_CPU_PERIOD: "100000",
        }))));
        assert!(cpus <= SANDBOX_MAX_CPUS);
    }

    #[test]
    fn no_annotations_means_no_gpu() {
        assert_eq!(sandbox_gpu_request(None), GpuRequest::default());
        assert_eq!(
            sandbox_gpu_request(Some(&serde_json::json!({}))),
            GpuRequest::default()
        );
        assert_eq!(
            sandbox_gpu_request(Some(&spec_with(serde_json::json!({})))),
            GpuRequest::default()
        );
    }

    #[test]
    fn affirmative_values_enable_the_gpu() {
        for v in ["true", "1", "TRUE", " true "] {
            assert_eq!(
                sandbox_gpu_request(Some(&spec_with(serde_json::json!({ ANN_GPU: v })))),
                GpuRequest {
                    enabled: true,
                    vram_mib: None
                },
                "expected {v:?} to enable the GPU"
            );
        }
    }

    /// A pod that did not clearly ask for a GPU keeps the CPU-only VM it would
    /// otherwise have had — a 4 GiB VRAM reservation is not a safe default.
    #[test]
    fn non_affirmative_values_leave_the_gpu_off() {
        for v in ["false", "0", "", "yes", "maybe"] {
            assert_eq!(
                sandbox_gpu_request(Some(&spec_with(serde_json::json!({ ANN_GPU: v })))),
                GpuRequest::default(),
                "expected {v:?} to leave the GPU off"
            );
        }
    }

    #[test]
    fn vram_size_is_read_when_the_gpu_is_on() {
        assert_eq!(
            sandbox_gpu_request(Some(&spec_with(
                serde_json::json!({ ANN_GPU: "true", ANN_GPU_VRAM_MIB: "2048" })
            ))),
            GpuRequest {
                enabled: true,
                vram_mib: Some(2048)
            }
        );
    }

    #[test]
    fn a_bad_vram_size_falls_back_to_the_default_without_denying_the_gpu() {
        for v in ["0", "-1", "lots", ""] {
            assert_eq!(
                sandbox_gpu_request(Some(&spec_with(
                    serde_json::json!({ ANN_GPU: "true", ANN_GPU_VRAM_MIB: v })
                ))),
                GpuRequest {
                    enabled: true,
                    vram_mib: None
                },
                "expected {v:?} to fall back to the default size"
            );
        }
    }

    #[test]
    fn vram_size_alone_does_not_enable_the_gpu() {
        assert_eq!(
            sandbox_gpu_request(Some(&spec_with(
                serde_json::json!({ ANN_GPU_VRAM_MIB: "2048" })
            ))),
            GpuRequest::default()
        );
    }
    #[test]
    fn the_mounts_below_a_volume_are_found_outermost_first_with_their_own_setting() {
        let mountinfo = "\
36 25 0:31 / / rw,relatime shared:1 - ext4 /dev/root rw
90 36 0:50 / /vol rw,relatime shared:40 - ext4 /dev/sdb rw
91 90 0:51 / /vol/a/deep ro,nosuid shared:41 - tmpfs tmpfs rw
92 90 0:52 / /vol/with\\040space rw,relatime - tmpfs tmpfs rw
93 90 0:53 / /vol/a rw - tmpfs tmpfs rw
94 36 0:54 / /volume2 rw - tmpfs tmpfs rw
95 90 0:55 / /vol/twice ro - tmpfs tmpfs rw
96 95 0:56 / /vol/twice rw - tmpfs tmpfs rw
";
        assert_eq!(
            submounts_below(mountinfo, Path::new("/vol")),
            [
                ("twice".to_string(), false),
                ("a".to_string(), false),
                ("with space".to_string(), false),
                ("a/deep".to_string(), true),
            ]
        );
        assert!(submounts_below(mountinfo, Path::new("/volume2")).is_empty());
    }

    #[test]
    fn a_containers_metrics_carry_every_group_the_runtime_reports() {
        use containerd_shim_protos::cgroups::metrics::Metrics;
        use containerd_shim_protos::protobuf::Message;
        let bytes = encode_cgroup_metrics(&UsageSample {
            cpu_ns: 5,
            memory_bytes: 4096,
            processes: 3,
            pids_limit: 64,
            kernel_memory_bytes: 8192,
            oom_kills: 1,
        })
        .unwrap();
        let metrics = Metrics::parse_from_bytes(&bytes).unwrap();
        assert_eq!(metrics.cpu.usage.total, 5);
        assert!(metrics.cpu.throttling.is_some());
        assert_eq!(metrics.memory.usage.usage, 4096);
        assert_eq!(metrics.memory.kernel.usage, 8192);
        assert!(metrics.memory.swap.is_some());
        assert_eq!((metrics.pids.current, metrics.pids.limit), (3, 64));
        assert_eq!(metrics.memory_oom_control.oom_kill, 1);
    }
}

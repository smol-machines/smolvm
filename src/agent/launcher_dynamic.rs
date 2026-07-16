//! Dynamic (dlopen-based) libkrun launcher for packed/sidecar mode.
//!
//! This module provides a `KrunFunctions` struct that loads libkrun via `dlopen`
//! at runtime, enabling the main smolvm binary to boot VMs using libraries
//! extracted from a `.smolmachine` sidecar file.
//!
//! The static FFI path in `launcher.rs` remains untouched for normal operations.

use crate::agent::vsock_service;
use crate::network::backend::COMPAT_NET_FEATURES;
use crate::network::backend::TSI_FEATURE_HIJACK_INET;
use crate::network::{plan_launch_network, EffectiveNetworkBackend};

use smolvm_network::PortMapping as VirtioPortMapping;
use smolvm_network::{
    start_virtio_network, BoundPublishedPorts, GuestNetworkConfig, VirtioNetworkRuntime,
};
use smolvm_protocol::{guest_env, ports};
#[cfg(unix)]
use socket2::Socket;
use std::ffi::CString;
#[cfg(unix)]
use std::os::fd::FromRawFd;
// `std::os::fd` does not exist on Windows. Keep the `RawFd` name working in
// signatures on both platforms via a portable alias.
#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(not(unix))]
#[allow(dead_code)]
type RawFd = std::os::raw::c_int;
use std::path::{Path, PathBuf};

pub use super::krun::KrunFunctions;
use super::VmResources;

/// Volume mount for packed binaries.
#[derive(Debug, Clone)]
pub struct PackedMount {
    /// Virtiofs tag (e.g., "smolvm0").
    pub tag: String,
    /// Agent/container tag, including staged working-copy identity when used.
    pub runtime_tag: String,
    /// Host source path (passed to `krun_add_virtiofs`).
    pub host_path: String,
    /// Guest mount path (passed to agent via `SMOLVM_MOUNT_*` env).
    pub guest_path: String,
    /// Whether the mount is read-only.
    pub read_only: bool,
    /// Whether the guest uses a local staged working copy.
    pub staged: bool,
}

/// Configuration for launching a packed VM.
pub struct PackedLaunchConfig<'a> {
    /// Path to agent rootfs directory.
    pub rootfs_path: &'a Path,
    /// Path to storage disk.
    pub storage_path: &'a Path,
    /// Path to vsock Unix socket.
    pub vsock_socket: &'a Path,
    /// Path to layers directory (for virtiofs).
    pub layers_dir: &'a Path,
    /// Volume mounts.
    pub mounts: &'a [PackedMount],
    /// Published port mappings.
    pub port_mappings: &'a [crate::data::network::PortMapping],
    /// VM resources.
    pub resources: VmResources,
    /// Debug logging.
    pub debug: bool,
    /// Path to overlay disk (VM mode only, mounted as /dev/vdb).
    pub overlay_path: Option<&'a Path>,
    /// Path to redirect VM console output (prevents libkrun from putting
    /// the inherited terminal into raw mode).
    pub console_log: PathBuf,
    /// Host CUDA-over-vsock server socket. When set, the guest's CUDA client
    /// (vsock port [`ports::CUDA`]) is bridged to this AF_UNIX path, where a
    /// `cuda_host` server loaded the real driver. Mirrors the non-packed
    /// launcher's `cuda_socket`.
    pub cuda_socket: Option<&'a Path>,
    /// Host SSH-agent socket bridged into the guest via the SSH-agent vsock
    /// service. The guest agent activates its side through `SMOLVM_SSH_AGENT`.
    pub ssh_agent_socket: Option<&'a Path>,

    /// Hostnames the egress policy permits resolving and connecting to
    /// (`--allow-host`), mirroring the main launcher's `egress_refresh_hosts`.
    /// Owned because the launch runs in a forked child that outlives the
    /// caller's borrows.
    pub dns_filter_hosts: Option<Vec<String>>,
}

/// The `krun_add_disk2` image-format code for every disk this launcher
/// attaches: raw. A packed run's disks are raw by construction (the packer
/// flattens qcow2 disks, and runtime disks are created as sparse raw files),
/// and their bytes are not the host's to trust: a pack's storage template is
/// its author's, and a daemon's disks are its guest's. Reading the format
/// from those bytes would let either one present a qcow2 header that names a
/// host file as its backing or data file, and libkrun follows both.
const PACKED_DISK_FORMAT: u32 = 0;

/// Launch VM using dynamically loaded libkrun (for packed/sidecar mode).
///
/// This mirrors the setup logic in `launcher.rs:launch_agent_vm()` but calls
/// through `KrunFunctions` instead of static `extern "C"` symbols.
///
/// # Safety
///
/// Must be called in a forked child process. Never returns on success.
pub fn launch_agent_vm_dynamic(
    krun: &KrunFunctions,
    config: &PackedLaunchConfig,
) -> Result<(), String> {
    config
        .resources
        .validate()
        .map_err(|error| error.to_string())?;
    crate::network::validate_requested_network_backend(
        &config.resources,
        config.dns_filter_hosts.as_deref(),
        config.port_mappings.len(),
    )
    .map_err(|e| e.to_string())?;

    // Raise file descriptor limits
    raise_fd_limits();

    // Set library path so libkrun can find libkrunfw. Only consumed by the
    // macos/linux env-var blocks below, so unused on other targets (Windows).
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "linux")),
        allow(unused_variables)
    )]
    let lib_dir = config
        .rootfs_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("lib");
    #[cfg(target_os = "macos")]
    {
        let lib_path = lib_dir.to_string_lossy();
        unsafe { std::env::set_var("DYLD_LIBRARY_PATH", lib_path.as_ref()) };
    }
    #[cfg(target_os = "linux")]
    {
        let lib_path = lib_dir.to_string_lossy();
        unsafe { std::env::set_var("LD_LIBRARY_PATH", lib_path.as_ref()) };
    }

    // SAFETY: Each FFI call below is individually wrapped in unsafe.
    // All CString/pointer construction is safe Rust outside the unsafe blocks.

    if config.resources.gpu {
        krun.ensure_gpu_runtime()?;
    }

    // Set log level (0 = off, 1 = error, 2 = warn, 3 = info, 4 = debug).
    // Honor SMOLVM_KRUN_LOG_LEVEL like the non-packed launcher so a packed VM's
    // boot can be traced; otherwise fall back to info under --debug.
    let log_level = std::env::var(crate::data::consts::ENV_SMOLVM_KRUN_LOG_LEVEL)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(if config.debug { 3 } else { 0 });
    // SAFETY: set_log_level is a valid function pointer loaded from libkrun
    unsafe { (krun.set_log_level)(log_level) };

    // Create VM context
    // SAFETY: create_ctx is a valid function pointer loaded from libkrun
    let ctx = unsafe { (krun.create_ctx)() };
    if ctx < 0 {
        return Err("krun_create_ctx failed".to_string());
    }
    let ctx = ctx as u32;

    // Helper: clean up context on error (string message)
    macro_rules! free_ctx_on_err {
        ($msg:expr) => {{
            // SAFETY: ctx is a valid context from krun_create_ctx
            unsafe { (krun.free_ctx)(ctx) };
            return Err($msg.to_string());
        }};
    }

    // Helper: evaluate a fallible expression, freeing ctx if it fails.
    // Replaces bare `?` which would leak the libkrun context.
    macro_rules! try_or_free_ctx {
        ($expr:expr, $msg:expr) => {
            match $expr {
                Ok(val) => val,
                Err(_) => free_ctx_on_err!($msg),
            }
        };
    }

    // Set VM config
    // SAFETY: ctx is valid, cpus and mem are primitive values
    if unsafe { (krun.set_vm_config)(ctx, config.resources.cpus, config.resources.memory_mib) } < 0
    {
        free_ctx_on_err!("krun_set_vm_config failed");
    }
    if unsafe { krun.configure_live_resize(ctx, config.resources.cpus) } < 0 {
        free_ctx_on_err!("libkrun live resize configuration failed");
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let cpu_profile_result = unsafe { (krun.set_cpu_template)(ctx, 1) };
        if cpu_profile_result < 0 && cpu_profile_result != -libc::ENOTSUP {
            free_ctx_on_err!("libkrun does not support the portable CPU profile");
        }
    }

    // Enable GPU (virtio-gpu / Venus Vulkan) when requested by the manifest.
    // Flag logic lives in super::gpu_virgl_flags() — see mod.rs for the full
    // explanation of each flag's purpose on Linux vs macOS.
    //
    // A display without `--gpu` also needs the virtio-gpu device, set up so
    // that nothing on the host GPU is touched (see `GpuDevice`).
    let display = super::requested_display();
    let mut gpu_device = super::gpu_device(config.resources.gpu, display);
    if gpu_device == super::GpuDevice::SoftwareDisplay
        && (krun.set_gpu_options2.is_none()
            || krun.add_display.is_none()
            || krun.set_display_backend.is_none())
    {
        tracing::warn!(
            "SMOLVM_DISPLAY is set but this libkrun has no display support; \
             starting without a display"
        );
        gpu_device = super::GpuDevice::None;
    }
    if gpu_device != super::GpuDevice::None {
        super::select_gpu_backend(gpu_device, display.is_some());
        let virgl_flags = super::virgl_flags_for(gpu_device);
        let vram_mib = config.resources.effective_gpu_vram_mib();
        let vram_bytes: u64 = (vram_mib as u64) * crate::data::consts::BYTES_PER_MIB;

        match krun.set_gpu_options2 {
            Some(set_gpu) => {
                let ret = unsafe { set_gpu(ctx, virgl_flags, vram_bytes) };
                if ret < 0 {
                    free_ctx_on_err!(format!(
                        "krun_set_gpu_options2 failed (ret={}). Check that virglrenderer is installed.",
                        ret
                    ));
                }
                if gpu_device == super::GpuDevice::Accelerated {
                    tracing::info!("GPU enabled (Venus/Vulkan via virtio-gpu)");
                }

                // Optional virtio-gpu scanout. Venus gives the guest GPU
                // *rendering*; a scanout gives it a *display*. Without one the
                // device reports num_scanouts = 0, so the guest sees no
                // connector and card0 is render-only — which is why DRM
                // compositors fail with "not a KMS device". Opt-in for now:
                // adding a connector changes guest topology, and existing GPU
                // workloads (CUDA, headless Vulkan) neither need nor want one.
                if let Some((w, h)) = display {
                    match krun.add_display {
                        Some(add_display) => {
                            let ret = unsafe { add_display(ctx, w, h) };
                            if ret < 0 {
                                free_ctx_on_err!(format!(
                                    "krun_add_display({w}x{h}) failed (ret={ret})"
                                ));
                            }
                            tracing::info!(
                                width = w,
                                height = h,
                                display_id = ret,
                                "virtio-gpu scanout added (guest gets a KMS connector)"
                            );

                            // A described display is not a usable one. With no
                            // backend to consume frames libkrun installs a
                            // no-op that fails every scanout call, so the
                            // guest's first page flip never completes and a
                            // compositor blocks on it forever.
                            let Some(set_backend) = krun.set_display_backend else {
                                free_ctx_on_err!(
                                    "SMOLVM_DISPLAY set but this libkrun has no \
                                     krun_set_display_backend; without it the guest \
                                     would hang on its first page flip"
                                );
                            };
                            let framebuffer = match crate::agent::display::install(set_backend, ctx)
                            {
                                Ok(fb) => fb,
                                Err(e) => free_ctx_on_err!(e.to_string()),
                            };

                            // Serving RFB from the host means the guest needs
                            // no capture tool and no compositor-specific
                            // screencopy protocol.
                            if let Some(bind) = std::env::var("SMOLVM_VNC")
                                .ok()
                                .as_deref()
                                .and_then(crate::agent::vnc::parse_bind_addr)
                            {
                                // Input is best-effort: a libkrun without the
                                // input feature degrades to view-only rather
                                // than blocking the display.
                                let input = match krun.add_input_device {
                                    Some(add_input) => {
                                        match crate::agent::input::install(add_input, ctx) {
                                            Ok(i) => {
                                                tracing::info!(
                                                    "vnc input devices attached \
                                                     (keyboard + pointer)"
                                                );
                                                Some(i)
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    error = %e,
                                                    "vnc input unavailable; view-only"
                                                );
                                                None
                                            }
                                        }
                                    }
                                    None => {
                                        tracing::info!(
                                            "libkrun has no krun_add_input_device; \
                                             vnc is view-only"
                                        );
                                        None
                                    }
                                };
                                match crate::agent::vnc::serve(&bind, framebuffer, input) {
                                    Ok(addr) => tracing::info!(
                                        %addr,
                                        url = %crate::agent::vnc::browser_url(addr),
                                        "vnc server listening"
                                    ),
                                    // A failed viewer must not take down the
                                    // VM; the display works without it.
                                    Err(e) => tracing::warn!(
                                        bind = %bind,
                                        error = %e,
                                        "vnc server failed to start"
                                    ),
                                }
                            }
                        }
                        None => {
                            free_ctx_on_err!(
                                "SMOLVM_DISPLAY set but this libkrun has no krun_add_display"
                            );
                        }
                    }
                }
            }
            None => {
                free_ctx_on_err!(
                    "libkrun was built without GPU support (krun_set_gpu_options2 not found). \
                     Rebuild libkrun with GPU=1 — see project README for details."
                );
            }
        }
    }

    let root = try_or_free_ctx!(
        path_to_cstring(config.rootfs_path),
        "rootfs path contains null byte"
    );
    if let Err(error) = super::virtiofs::configure_rootfs(krun, ctx, &root, true) {
        free_ctx_on_err!(error.to_string());
    }

    let network_plan = plan_launch_network(
        &config.resources,
        config.dns_filter_hosts.as_deref(),
        config.port_mappings.len(),
    );

    // `mut` is only needed on unix (the VirtioNet arm assigns it); on Windows
    // the runtime is owned by the accept thread, so the binding stays `None`.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut virtio_network_runtime: Option<VirtioNetworkRuntime> = None;
    let guest_network: Option<GuestNetworkConfig> = match network_plan.backend {
        EffectiveNetworkBackend::None => {
            // Upstream libkrun no longer creates an implicit vsock; add explicitly.
            if unsafe { (krun.add_vsock)(ctx, 0) } < 0 {
                free_ctx_on_err!("krun_add_vsock failed");
            }
            tracing::debug!("configured vsock without guest networking");
            None
        }
        EffectiveNetworkBackend::Tsi => {
            if unsafe { (krun.add_vsock)(ctx, TSI_FEATURE_HIJACK_INET) } < 0 {
                free_ctx_on_err!("krun_add_vsock with TSI failed");
            }

            let port_cstrings = match crate::agent::launcher::tsi_port_map(config.port_mappings) {
                Ok(ports) => ports,
                Err(error) => free_ctx_on_err!(error),
            };
            let mut port_ptrs: Vec<*const libc::c_char> =
                port_cstrings.iter().map(|s| s.as_ptr()).collect();
            port_ptrs.push(std::ptr::null());

            if unsafe { (krun.set_port_map)(ctx, port_ptrs.as_ptr()) } < 0 {
                free_ctx_on_err!("krun_set_port_map failed");
            }

            crate::agent::launcher::start_tsi_dns_forwarder(
                ctx,
                krun.set_dns_forwarder,
                config.resources.dns,
            );

            tracing::info!("network backend: tsi");
            None
        }
        EffectiveNetworkBackend::Host => {
            if let Err(reason) = krun.ensure_host_network() {
                free_ctx_on_err!(reason);
            }
            if unsafe {
                (krun.add_vsock)(
                    ctx,
                    TSI_FEATURE_HIJACK_INET | crate::network::backend::TSI_FEATURE_HOST_BIND,
                )
            } < 0
            {
                free_ctx_on_err!("krun_add_vsock rejected host networking");
            }
            crate::agent::launcher::start_tsi_dns_forwarder(
                ctx,
                krun.set_dns_forwarder,
                config.resources.dns,
            );
            tracing::info!("network backend: host");
            None
        }
        EffectiveNetworkBackend::VirtioNet => {
            let add_net_unixstream = krun.add_net_unixstream.ok_or_else(|| {
                "libkrun does not expose krun_add_net_unixstream; update libkrun or use --net-backend tsi"
                    .to_string()
            })?;

            // virtio-net carries guest networking, but the host-guest control
            // channel still rides vsock. Upstream libkrun no longer creates an
            // implicit vsock, so add it explicitly (no TSI hijacking — virtio-net
            // owns the network path); otherwise krun_add_vsock_port2 below fails
            // with ENODEV.
            if unsafe { (krun.add_vsock)(ctx, 0) } < 0 {
                free_ctx_on_err!("krun_add_vsock failed");
            }

            let mut guest_network = match crate::network::launch::apply_guest_subnet(
                GuestNetworkConfig::default(),
                &config.resources,
            ) {
                Ok(guest_network) => guest_network,
                Err(error) => free_ctx_on_err!(error),
            };
            guest_network.host_service = crate::network::launch::guest_host_service()?;
            // The effective resolver becomes the gateway's upstream, the same way
            // the static launcher sets it; this arm never applied `--dns` at all.
            guest_network.upstream_dns = crate::data::network::effective_dns(
                config.resources.dns,
                EffectiveNetworkBackend::VirtioNet,
            )
            .addr
            .unwrap_or(guest_network.upstream_dns);
            guest_network.upstream_resolvers =
                crate::data::network::dns_forwarder_upstreams(config.resources.dns);
            guest_network.upstream_lookup =
                crate::data::network::forwarder_lookup(config.resources.dns);
            let mut guest_mac = guest_network.guest_mac;
            let port_mappings: Vec<VirtioPortMapping> = config
                .port_mappings
                .iter()
                .map(crate::agent::launcher::virtio_port_mapping)
                .collect();
            // Denial sink beside the vsock socket, mirroring the static launcher.
            let mut egress = if network_plan.outbound {
                smolvm_network::EgressPolicy::new(
                    config.resources.allowed_cidrs.as_deref(),
                    config.dns_filter_hosts.as_deref(),
                )
                .with_rules(&config.resources.egress_rules)
                .and_then(|policy| match &config.resources.block_private {
                    Some(exceptions) => policy.with_private_floor(exceptions),
                    None => Ok(policy),
                })
                .map_err(|reason| format!("invalid egress rules: {reason}"))?
            } else {
                // Networked only to serve published ports: inbound only,
                // and no egress rule may reopen outbound.
                smolvm_network::EgressPolicy::deny_all()
            };
            if let Some(dir) = config.vsock_socket.parent() {
                egress = egress.with_denial_log(dir.join(smolvm_network::EGRESS_DENIALS_LOG));
                egress = egress.with_watchlist(
                    dir.join(smolvm_network::watchlist::EGRESS_WATCHLIST_FILE),
                    dir.join(smolvm_network::EGRESS_SIGNALS_LOG),
                );
                crate::network::launch::serve_egress_control(&egress, dir, network_plan.outbound);
            }

            // The host/guest ends of the virtio-net channel are an AF_UNIX
            // stream: a socketpair fd on Unix, a per-VM path listener libkrun
            // connects to on Windows. Mirrors the static launcher's VirtioNet arm.
            #[cfg(unix)]
            {
                let (host_fd, guest_fd) =
                    create_unix_stream_pair().map_err(|e| format!("socketpair failed: {e}"))?;
                // SAFETY: ownership of the host-side socketpair fd transfers here.
                let host_stream = unsafe { Socket::from_raw_fd(host_fd) };
                let runtime = match BoundPublishedPorts::bind(&port_mappings).and_then(|ports| {
                    start_virtio_network(host_stream, guest_network, ports, egress, None)
                }) {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        // SAFETY: guest_fd was created by socketpair above and not moved elsewhere.
                        unsafe { libc::close(guest_fd) };
                        return Err(format!("failed to start virtio network runtime: {err}"));
                    }
                };

                if unsafe {
                    (add_net_unixstream)(
                        ctx,
                        std::ptr::null(),
                        guest_fd,
                        guest_mac.as_mut_ptr(),
                        COMPAT_NET_FEATURES,
                        0,
                    )
                } < 0
                {
                    // SAFETY: guest_fd was created by socketpair above and not moved elsewhere.
                    unsafe { libc::close(guest_fd) };
                    free_ctx_on_err!("krun_add_net_unixstream failed");
                }

                if let Some(dir) = config.vsock_socket.parent() {
                    crate::network::launch::serve_ports_control(runtime.published_ports(), dir);
                }
                virtio_network_runtime = Some(runtime);
            }
            #[cfg(windows)]
            {
                // Bind before boot; see the static launcher.
                let published_ports = match BoundPublishedPorts::bind(&port_mappings) {
                    Ok(ports) => ports,
                    Err(e) => {
                        free_ctx_on_err!(format!("failed to start virtio network runtime: {e}"))
                    }
                };
                let net_sock_path = config.vsock_socket.with_extension("net");
                let listener = match super::launcher::bind_unix_listener(&net_sock_path) {
                    Ok(listener) => listener,
                    Err(e) => free_ctx_on_err!(format!("failed to bind virtio-net socket: {e}")),
                };
                let path_c = match path_to_cstring(&net_sock_path) {
                    Ok(path_c) => path_c,
                    Err(_) => free_ctx_on_err!("virtio-net socket path contains null byte"),
                };
                if unsafe {
                    (add_net_unixstream)(
                        ctx,
                        path_c.as_ptr(),
                        -1,
                        guest_mac.as_mut_ptr(),
                        COMPAT_NET_FEATURES,
                        0,
                    )
                } < 0
                {
                    free_ctx_on_err!("krun_add_net_unixstream failed");
                }

                // libkrun connects to the path while the VM boots inside the
                // blocking krun_start_enter, so accept on a background thread; the
                // runtime parks there until libkrun closes the stream (VM exit).
                let ports_control_dir = config.vsock_socket.parent().map(Path::to_path_buf);
                let spawn = std::thread::Builder::new()
                    .name("smolvm-net-accept".into())
                    .spawn(move || match listener.accept() {
                        Ok((sock, _)) => {
                            match start_virtio_network(sock, guest_network, published_ports, egress, None) {
                                Ok(runtime) => {
                                    if let Some(dir) = &ports_control_dir {
                                        crate::network::launch::serve_ports_control(
                                            runtime.published_ports(),
                                            dir,
                                        );
                                    }
                                    runtime.block_until_shutdown()
                                }
                                Err(err) => {
                                    tracing::error!(error = %err, "virtio-net runtime failed to start")
                                }
                            }
                        }
                        Err(err) => tracing::warn!(error = %err, "virtio-net accept failed"),
                    });
                if let Err(e) = spawn {
                    free_ctx_on_err!(format!("failed to spawn virtio-net accept thread: {e}"));
                }
            }

            tracing::info!("network backend: virtio-net");
            Some(guest_network)
        }
    };

    // Add storage disk. The format MUST match the on-disk image: a machine's
    // storage/overlay can be an instant qcow2 CoW overlay, and telling libkrun a
    // qcow2 file is raw makes it expose the tiny overlay file (~256 KiB) as the
    // whole device, so the guest formats a tiny ext4 and image writes fail with
    // "no space left on device". Detect the format from the file's magic so it
    // can't drift from what libkrun parses (mirrors `launcher.rs`, which passes
    // the disk object's `format()`).
    let block_id = cstr("storage");
    let disk_path = try_or_free_ctx!(
        path_to_cstring(config.storage_path),
        "storage path contains null byte"
    );
    let storage_format = PACKED_DISK_FORMAT;
    let storage_result = add_dynamic_block_disk(
        krun,
        ctx,
        block_id.as_ptr(),
        disk_path.as_ptr(),
        storage_format,
        config.resources.block_io,
        config.resources.disk_durability,
    );
    if storage_result < 0 {
        free_ctx_on_err!(dynamic_block_error(
            "storage",
            config.resources.block_io,
            storage_result
        ));
    }

    // Add overlay disk as 2nd disk (/dev/vdb) for VM mode
    if let Some(overlay) = config.overlay_path {
        let overlay_id = cstr("overlay");
        let overlay_disk =
            try_or_free_ctx!(path_to_cstring(overlay), "overlay path contains null byte");
        let overlay_format = PACKED_DISK_FORMAT;
        let overlay_result = add_dynamic_block_disk(
            krun,
            ctx,
            overlay_id.as_ptr(),
            overlay_disk.as_ptr(),
            overlay_format,
            config.resources.block_io,
            config.resources.disk_durability,
        );
        if overlay_result < 0 {
            free_ctx_on_err!(dynamic_block_error(
                "overlay",
                config.resources.block_io,
                overlay_result
            ));
        }
    }

    // Attached host disks (`--disk`), after storage and overlay, so they land on
    // /dev/vdc onward in the order the machine recorded. The static launcher has
    // carried these for the from-vm export helper; the dynamic path dropped them,
    // which silently gave a packed machine fewer disks than it asked for.
    for (i, disk) in config.resources.disks.iter().enumerate() {
        let attached_id = try_or_free_ctx!(
            CString::new(format!("attached{i}")),
            "attached disk id contains null byte"
        );
        let attached_path =
            try_or_free_ctx!(path_to_cstring(&disk.path), "disk path contains null byte");
        let format = try_or_free_ctx!(
            disk.boot_format(),
            "attached disk refused: re-read its format from a guest-writable disk"
        )
        .to_krun_u32();
        let result = if disk.read_only {
            unsafe {
                (krun.add_disk2)(
                    ctx,
                    attached_id.as_ptr(),
                    attached_path.as_ptr(),
                    format,
                    true,
                )
            }
        } else {
            add_dynamic_block_disk(
                krun,
                ctx,
                attached_id.as_ptr(),
                attached_path.as_ptr(),
                format,
                config.resources.block_io,
                config.resources.disk_durability,
            )
        };
        if result < 0 {
            free_ctx_on_err!(dynamic_block_error(
                &format!("attached disk {} ({})", i, disk.path.display()),
                config.resources.block_io,
                result
            ));
        }
    }

    // Add vsock port for control channel
    if let Err(e) = check_socket_path_len(config.vsock_socket) {
        free_ctx_on_err!(e);
    }
    let socket_path = try_or_free_ctx!(
        path_to_cstring(config.vsock_socket),
        "vsock socket path contains null byte"
    );
    // SAFETY: ctx is valid, socket_path is a valid C string
    if unsafe { (krun.add_vsock_port2)(ctx, ports::AGENT_CONTROL, socket_path.as_ptr(), true) } < 0
    {
        free_ctx_on_err!("krun_add_vsock_port2 failed");
    }

    // Readiness doorbell, as in `launcher.rs`: the guest dials it at the end of
    // init and the host accepts. Best-effort, but without it the guest's dial
    // goes unanswered until the vsock connect timeout, two seconds, before it
    // falls back to the marker.
    if let Ok(ready) = path_to_cstring(&config.vsock_socket.with_extension("ready")) {
        // SAFETY: ctx is valid, ready is a valid C string
        if unsafe { (krun.add_vsock_port2)(ctx, ports::AGENT_READY, ready.as_ptr(), false) } < 0 {
            tracing::warn!("readiness-doorbell vsock port failed to add; using ping");
        }
    }

    // Guest↔host vsock services. The registry owns both sides of each bridge:
    // the host port registration below and the guest activation env injected
    // while building the init environment.
    // The guest reaches the host agent only through the filter, which forwards
    // list and sign and refuses requests that change the agent.
    let ssh_agent_socket =
        super::ssh_agent_filter::guard(config.ssh_agent_socket, config.vsock_socket);
    let vsock_inputs = vsock_service::VsockServiceInputs {
        ssh_agent_socket: ssh_agent_socket.as_deref(),
        cuda_socket: config.cuda_socket,
        docker_socket: None,
        port_forward_socket: None,
        auto_ports_socket: None,
        workload_log_socket: None,
        waypipe_socket: None,
        x11_socket: None,
    };
    let active_vsock: Vec<_> = vsock_service::registry()
        .iter()
        .filter_map(|svc| svc.resolve(&vsock_inputs))
        .collect();
    for svc in &active_vsock {
        debug_assert_ne!(
            svc.port,
            ports::AGENT_CONTROL,
            "{} would shadow the agent control channel",
            svc.name
        );
        if svc.listen {
            if let Err(e) = check_socket_path_len(svc.socket) {
                free_ctx_on_err!(format!("{}: {e}", svc.name));
            }
        }
        let service_socket = try_or_free_ctx!(
            path_to_cstring(svc.socket),
            "vsock service socket path contains null byte"
        );
        if unsafe { (krun.add_vsock_port2)(ctx, svc.port, service_socket.as_ptr(), svc.listen) } < 0
        {
            free_ctx_on_err!(format!("krun_add_vsock_port2 ({}) failed", svc.name));
        }
        if config.debug {
            eprintln!("debug: {} bridged to {}", svc.name, svc.socket.display());
        }
    }

    // Truncate the console log so it reflects only THIS boot. libkrun's
    // virtio-console opens the file in append mode, so a per-machine dir that is
    // reused across boots (e.g. the deterministic ephemeral `run` dir) otherwise
    // accumulates every past boot's console. A boot that fails then shows a prior
    // run's *successful* console, making a real boot failure look like a healthy
    // boot that mysteriously shut down — actively misleading whoever debugs it.
    // Best-effort: if truncation fails we still boot (worst case, stale history).
    truncate_console_log(&config.console_log);

    // Redirect console output to a log file so libkrun doesn't put the
    // inherited terminal into raw mode (which would break terminal echo
    // if the child is killed before exit observers can restore it). Uses the
    // upstream virtio-console API (krun_set_console_output was removed).
    // SAFETY: ctx is a valid, not-yet-started libkrun context.
    if unsafe { krun.console_output_to_file(ctx, &config.console_log) } < 0 {
        tracing::warn!("failed to set console output");
    }

    // Set working directory
    let workdir = cstr("/");
    // SAFETY: ctx is valid, workdir is a valid C string
    unsafe { (krun.set_workdir)(ctx, workdir.as_ptr()) };

    // Build environment (all safe Rust)
    let mut env_strings = vec![
        cstr("HOME=/root"),
        cstr("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        cstr("TERM=xterm-256color"),
    ];

    // Tell agent about packed layers mount
    if config.layers_dir.exists() {
        env_strings.push(cstr("SMOLVM_PACKED_LAYERS=smolvm_layers:/packed_layers"));
    }

    // Pass mount info to the agent via environment
    for (i, mount) in config.mounts.iter().enumerate() {
        let mode = if mount.staged {
            "staged"
        } else if mount.read_only {
            "ro"
        } else {
            "rw"
        };
        let env_val = format!(
            "SMOLVM_MOUNT_{}={}:{}:{}",
            i, mount.runtime_tag, mount.guest_path, mode
        );
        if let Ok(cstr) = CString::new(env_val) {
            env_strings.push(cstr);
        }
    }

    if !config.mounts.is_empty() {
        if let Ok(cstr) = CString::new(format!("SMOLVM_MOUNT_COUNT={}", config.mounts.len())) {
            env_strings.push(cstr);
        }
    }

    if !config.resources.disk_volumes.is_empty() {
        if let Ok(cstr) = CString::new(format!(
            "{}={}",
            smolvm_protocol::guest_env::DISK_VOLUMES,
            smolvm_protocol::disk_volume::encode(&config.resources.disk_volumes)
        )) {
            env_strings.push(cstr);
        }
    }

    // Tell the agent GPU was requested so it creates /dev/dri nodes and starts
    // seatd after pivot_root. Keep this in sync with the normal launcher.
    if config.resources.gpu {
        let gpu_env = format!("{}={}", guest_env::GPU, guest_env::VALUE_ON);
        if let Ok(cstr) = CString::new(gpu_env) {
            env_strings.push(cstr);
        }
    }

    // A machine created without a workspace: the agent binds and links nothing
    // at /workspace. Keep in sync with the normal launcher.
    if config.resources.no_workspace {
        let env = format!("{}={}", guest_env::NO_WORKSPACE, guest_env::VALUE_ON);
        if let Ok(cstr) = CString::new(env) {
            env_strings.push(cstr);
        }
    }

    // Activate the guest side of each enabled vsock service. These env vars
    // come from the same registry that wired the host ports above.
    for svc in &active_vsock {
        for (key, value) in svc.guest_env {
            env_strings.push(cstr(&format!("{key}={value}")));
        }
    }

    if let Ok(pool_size) = std::env::var(guest_env::CUDA_FORK_POOL_SIZE) {
        env_strings.push(cstr(&format!(
            "{}={pool_size}",
            guest_env::CUDA_FORK_POOL_SIZE
        )));
    }

    if std::env::var(guest_env::FORKABLE).as_deref() == Ok(guest_env::VALUE_ON) {
        env_strings.push(cstr(&format!(
            "{}={}",
            guest_env::FORKABLE,
            guest_env::VALUE_ON
        )));
    }

    // Enable Rosetta only when requested AND actually available on this host, so
    // a stray `--rosetta` on a non-Rosetta host degrades to a no-op rather than a
    // dangling virtiofs tag the guest would fail to mount. The guest agent reads
    // guest_env::ROSETTA and mounts the runtime + registers binfmt_misc.
    let rosetta_enabled = config.resources.rosetta && crate::vm::rosetta::is_available();
    if rosetta_enabled {
        let rosetta_env = format!("{}={}", guest_env::ROSETTA, guest_env::VALUE_ON);
        if let Ok(cstr) = CString::new(rosetta_env) {
            env_strings.push(cstr);
        }
    }

    // Guest-network env vars — virtio-net interface config plus the TSI `--dns`
    // override — are built in one shared place so the static and dynamic
    // launchers can't diverge (see `agent::guest_network_env`). The dynamic
    // launcher having open-coded this is exactly how it once dropped `--dns` on
    // TSI (PR #466).
    env_strings.extend(crate::agent::guest_network_env(
        guest_network,
        config.resources.dns,
        &config.resources.dns_options,
        None,
    ));
    env_strings.extend(crate::agent::guest_idle_poll_env());
    env_strings.extend(crate::agent::guest_workload_env(
        config.resources.shm_size.as_deref(),
    ));

    let mut envp: Vec<*const libc::c_char> = env_strings.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    // Set exec command (MUST be before add_virtiofs)
    let exec_path = cstr("/sbin/init");
    let argv_strings = [cstr("/sbin/init")];
    let mut argv: Vec<*const libc::c_char> = argv_strings.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    // SAFETY: ctx is valid, all pointers are valid null-terminated C strings/arrays
    if unsafe { (krun.set_exec)(ctx, exec_path.as_ptr(), argv.as_ptr(), envp.as_ptr()) } < 0 {
        free_ctx_on_err!("krun_set_exec failed");
    }

    let Some(add_virtiofs3) = krun.add_virtiofs3 else {
        free_ctx_on_err!("mounts require libkrun with krun_add_virtiofs3");
    };

    // Packed image layers use DAX where the guest architecture supports it.
    // User mounts follow the same explicit policy as every other launch path.
    // Add virtiofs mount for packed layers (AFTER set_exec)
    if config.layers_dir.exists() {
        let layers_tag = cstr("smolvm_layers");
        let layers_path = try_or_free_ctx!(
            path_to_cstring(config.layers_dir),
            "layers dir path contains null byte"
        );
        // Layers the host extracted itself carry their ownership in the
        // override xattr; the Linux server presents it only when asked.
        let override_stat = cfg!(target_os = "linux")
            && smolvm_pack::extract::shares_override_stat_layers(config.layers_dir);
        // SAFETY: ctx is valid, tag and path are valid C strings
        let added = if override_stat {
            let Some(add_virtiofs4) = krun.add_virtiofs4 else {
                free_ctx_on_err!("host-extracted layers require libkrun with krun_add_virtiofs4");
            };
            unsafe {
                add_virtiofs4(
                    ctx,
                    layers_tag.as_ptr(),
                    layers_path.as_ptr(),
                    super::virtiofs::legacy_packed_layers_dax_window(),
                    true,
                    super::krun::KRUN_VIRTIOFS_FLAG_OVERRIDE_STAT,
                )
            }
        } else {
            unsafe {
                add_virtiofs3(
                    ctx,
                    layers_tag.as_ptr(),
                    layers_path.as_ptr(),
                    super::virtiofs::legacy_packed_layers_dax_window(),
                    true,
                )
            }
        };
        if added < 0 {
            free_ctx_on_err!("krun_add_virtiofs failed for packed layers");
        }
    }

    // Add user-specified virtiofs mounts
    for mount in config.mounts.iter() {
        let tag = try_or_free_ctx!(
            CString::new(mount.tag.as_str()),
            "mount tag contains null byte"
        );
        let host_path = try_or_free_ctx!(
            CString::new(mount.host_path.as_str()),
            "mount path contains null byte"
        );

        let dax_window = super::virtiofs::user_mount_dax_window(Path::new(&mount.guest_path));
        // A watched share keeps missing names for a second (see the mount
        // loop in `launcher.rs`); needs krun_add_virtiofs4.
        let negative_entries = !mount.staged && super::fsnotify_watch::watching_enabled();
        // A staged share is only read by the guest (see `launcher.rs`).
        let share_read_only = mount.read_only || mount.staged;
        // SAFETY: ctx is valid, tag and host_path are valid C strings
        let mut added = -libc::EINVAL;
        if let (true, Some(add_virtiofs4)) = (negative_entries, krun.add_virtiofs4) {
            added = unsafe {
                add_virtiofs4(
                    ctx,
                    tag.as_ptr(),
                    host_path.as_ptr(),
                    dax_window,
                    share_read_only,
                    super::krun::KRUN_VIRTIOFS_FLAG_NEGATIVE_ENTRIES,
                )
            };
        }
        // EINVAL also means a libkrun that does not know the flag: attach as before.
        if added == -libc::EINVAL {
            added = unsafe {
                add_virtiofs3(
                    ctx,
                    tag.as_ptr(),
                    host_path.as_ptr(),
                    dax_window,
                    share_read_only,
                )
            };
        }
        if added < 0 {
            free_ctx_on_err!(format!(
                "krun_add_virtiofs failed for '{}' - requested mount cannot be attached",
                mount.tag
            ));
        }
        if dax_window > 0 {
            tracing::info!(
                tag = %mount.tag,
                dax_window_mib = dax_window >> 20,
                "virtiofs DAX enabled"
            );
        }
    }

    // Attach the Rosetta 2 Linux runtime (read-write is unnecessary but the plain
    // add_virtiofs is what the guest expects for this tag; the runtime dir is
    // never written). runtime_path() is Some iff is_available() held above.
    if rosetta_enabled {
        if let Some(runtime) = crate::vm::rosetta::runtime_path() {
            let rosetta_tag = cstr(smolvm_protocol::ROSETTA_TAG);
            let rosetta_path = try_or_free_ctx!(
                CString::new(runtime),
                "rosetta runtime path contains null byte"
            );
            // SAFETY: ctx is valid, tag and path are valid C strings
            if unsafe { (krun.add_virtiofs)(ctx, rosetta_tag.as_ptr(), rosetta_path.as_ptr()) } < 0
            {
                free_ctx_on_err!("krun_add_virtiofs failed for Rosetta runtime");
            }
        }
    }

    if let Err(error) = crate::process::install_configured_seccomp_filter(
        config.resources.block_io == crate::data::resources::BlockIoEngine::Async,
    ) {
        free_ctx_on_err!(format!(
            "seccomp filter failed; refusing to boot unconfined: {error}"
        ));
    }

    // Start VM (never returns on success)
    // SAFETY: ctx is valid, all configuration has been set
    let ret = unsafe { (krun.start_enter)(ctx) };
    let start_error_detail = krun.last_error_message();

    // If we get here, something went wrong — free the context before returning
    // SAFETY: ctx is a valid context from krun_create_ctx
    unsafe { (krun.free_ctx)(ctx) };
    drop(virtio_network_runtime);
    Err(describe_krun_start_error_with_detail(
        ret,
        start_error_detail.as_deref(),
    ))
}

fn add_dynamic_block_disk(
    krun: &KrunFunctions,
    ctx: u32,
    block_id: *const libc::c_char,
    disk_path: *const libc::c_char,
    disk_format: u32,
    engine: crate::data::resources::BlockIoEngine,
    durability: crate::data::resources::DiskDurability,
) -> i32 {
    use crate::data::resources::{BlockIoEngine, DiskDurability};
    const KRUN_SYNC_RELAXED: u32 = 1;
    const KRUN_SYNC_FULL: u32 = 2;
    const KRUN_BLOCK_IO_SYNC: u32 = 0;
    const KRUN_BLOCK_IO_ASYNC: u32 = 1;
    const KRUN_ADD_DISK4_MISSING: i32 = i32::MIN + 4;

    if engine == BlockIoEngine::Async || durability == DiskDurability::Deferred {
        let Some(add_disk4) = krun.add_disk4 else {
            return KRUN_ADD_DISK4_MISSING;
        };
        // Buffered disk. Both modes honor guest flushes, so libkrun writes its
        // own caches back to the image; full also fsyncs it, deferred leaves
        // the data in the host page cache for the kernel to write back.
        let sync_mode = match durability {
            DiskDurability::Full => KRUN_SYNC_FULL,
            DiskDurability::Deferred => KRUN_SYNC_RELAXED,
        };
        let io_engine = match engine {
            BlockIoEngine::Sync => KRUN_BLOCK_IO_SYNC,
            BlockIoEngine::Async => KRUN_BLOCK_IO_ASYNC,
        };
        return unsafe {
            add_disk4(
                ctx,
                block_id,
                disk_path,
                disk_format,
                false,
                false,
                sync_mode,
                io_engine,
            )
        };
    }
    unsafe { (krun.add_disk2)(ctx, block_id, disk_path, disk_format, false) }
}

fn dynamic_block_error(
    disk: &str,
    engine: crate::data::resources::BlockIoEngine,
    result: i32,
) -> String {
    const KRUN_ADD_DISK4_MISSING: i32 = i32::MIN + 4;
    if result == KRUN_ADD_DISK4_MISSING {
        let feature = match engine {
            crate::data::resources::BlockIoEngine::Async => "async block I/O",
            crate::data::resources::BlockIoEngine::Sync => "deferred disk durability",
        };
        return format!(
            "{feature} for {disk} requires a newer bundled libkrun (krun_add_disk4 missing)"
        );
    }
    if engine == crate::data::resources::BlockIoEngine::Async
        && matches!(result, r if r == -libc::ENOSYS || r == -libc::EPERM || r == -libc::EACCES || r == -libc::ENOTSUP)
    {
        return format!(
            "async block I/O is unavailable for {disk} on this host (io_uring error {result}); use --block-io sync"
        );
    }
    format!("failed to add {disk} disk with {engine:?} block I/O (error {result})")
}

/// Create a CString from a static string that is known not to contain NUL bytes.
fn cstr(s: &str) -> CString {
    CString::new(s).expect("string literal must not contain NUL bytes")
}

/// Turn a `krun_start_enter` failure code into an actionable message.
///
/// libkrun returns a negative errno; the bare number ("krun_start_enter
/// returned: -22") is opaque and, when it bubbles up through the readiness
/// monitor as "boot process exited before the agent was ready", tells the user
/// nothing about what to fix. Decode the common codes and name the usual cause.
pub(crate) fn describe_krun_start_error(ret: i32) -> String {
    // For hypervisor-access errnos, re-probe /dev/kvm from THIS context. The
    // server's preflight (`check_kvm_available`) runs before the per-VM uid
    // drop, so it can pass while the dropped VMM process — landing on a uid
    // outside the kvm group — can't open /dev/kvm, and libkrun then fails here.
    // The probe runs post-drop, so its group/permission hint is the real cause,
    // not the generic "usually a disk/overlay" guess.
    #[cfg(target_os = "linux")]
    let kvm_error = if matches!(-ret, 1 | 13 | 19 | 22) {
        crate::platform::linux::check_kvm_available()
            .err()
            .map(|e| e.to_string())
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let kvm_error: Option<String> = None;

    // Same idea on macOS: `hv_vm_create` returns HV_UNSUPPORTED without the
    // com.apple.security.hypervisor entitlement, and libkrun reports that in
    // the same errno class as a disk that could not be opened — so the generic
    // hint sends the user after disks when the real fix is re-signing. A
    // re-signed (`codesign --force --sign -` with no `--entitlements`) or
    // freshly built binary silently loses the entitlement.
    #[cfg(target_os = "macos")]
    if matches!(-ret, 1 | 13 | 19 | 22) && !has_hypervisor_entitlement() {
        return format!(
            "krun_start_enter returned: {ret} (this binary is not signed with the \
             com.apple.security.hypervisor entitlement required by \
             Hypervisor.framework — re-sign it: codesign --force --sign - \
             --entitlements hv.entitlements <path-to-binary>)"
        );
    }

    // Confirm unsupported virtualization before replacing the generic EINVAL
    // hint: permission and resource errors do not establish host incapacity.
    #[cfg(target_os = "macos")]
    if -ret == 22 && hypervisor_vm_create_probe() == Some(false) {
        return format!(
            "krun_start_enter returned: {ret} (Hypervisor.framework reports \
             virtualization is unsupported on this host; if this is a virtual \
             machine, use a host with nested virtualization support)"
        );
    }

    describe_start_error_with_probe(ret, kvm_error.as_deref())
}

/// Whether Hypervisor.framework confirms virtualization support.
/// `Some(false)` means explicitly unsupported; missing APIs, permissions and
/// resource failures are inconclusive. A VM already in this process is retained.
#[cfg(target_os = "macos")]
fn hypervisor_vm_create_probe() -> Option<bool> {
    type VmCreate = unsafe extern "C" fn(*mut std::ffi::c_void) -> u32;
    type VmDestroy = unsafe extern "C" fn() -> u32;
    let lib = unsafe {
        libloading::Library::new(
            "/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor",
        )
    }
    .ok()?;
    let vm_create: libloading::Symbol<VmCreate> = unsafe { lib.get(b"hv_vm_create") }.ok()?;
    // Resolve cleanup before creating anything. A NULL configuration is the
    // documented default and needs no retained configuration object to release.
    let vm_destroy: libloading::Symbol<VmDestroy> = unsafe { lib.get(b"hv_vm_destroy") }.ok()?;
    probe_hypervisor_vm(
        || unsafe { vm_create(std::ptr::null_mut()) },
        || unsafe { vm_destroy() },
    )
}

#[cfg(any(target_os = "macos", test))]
fn probe_hypervisor_vm(
    create: impl FnOnce() -> u32,
    destroy: impl FnOnce() -> u32,
) -> Option<bool> {
    let result = create();
    // Only destroy the VM this probe created, never an existing caller's VM.
    if result == 0 && destroy() != 0 {
        return None;
    }
    hv_probe_verdict(result)
}

#[cfg(any(target_os = "macos", test))]
fn hv_probe_verdict(ret: u32) -> Option<bool> {
    const HV_SUCCESS: u32 = 0;
    const HV_BUSY: u32 = 0xfae9_4002;
    const HV_UNSUPPORTED: u32 = 0xfae9_400f;
    match ret {
        HV_SUCCESS | HV_BUSY => Some(true),
        HV_UNSUPPORTED => Some(false),
        _ => None,
    }
}

pub(crate) fn describe_krun_start_error_with_detail(ret: i32, detail: Option<&str>) -> String {
    let summary = describe_krun_start_error(ret);
    match detail.map(str::trim).filter(|detail| !detail.is_empty()) {
        Some(detail) => format!("{summary}; libkrun detail: {detail}"),
        None => summary,
    }
}

/// Whether the running binary carries the macOS hypervisor entitlement.
///
/// Probed with `codesign`, the same tool `smolvm_pack::signing` uses to add the
/// entitlement when packing. An unreadable signature counts as missing (an
/// unsigned binary is not entitled); a missing `codesign` counts as present, so
/// a tooling gap never rewrites an unrelated boot failure.
#[cfg(target_os = "macos")]
fn has_hypervisor_entitlement() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return true;
    };
    // The packed run/start paths install a global `waitpid(-1)` SIGCHLD reaper
    // before forking (`process::install_sigchld_handler`), which can reap
    // `codesign` before `output()` waits and yield ECHILD — the same race
    // `smolvm_pack::signing` documents. Probe under the default disposition.
    let previous = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    let probed = std::process::Command::new("codesign")
        .args(["-d", "--entitlements", "-"])
        .arg(&exe)
        .output();
    unsafe { libc::signal(libc::SIGCHLD, previous) };

    let Ok(out) = probed else {
        return true;
    };
    out.status.success() && entitlement_enabled(&String::from_utf8_lossy(&out.stdout))
}

/// Whether a `codesign -d --entitlements -` dump grants the hypervisor
/// entitlement.
///
/// codesign names the key even when a signature sets it to `false`, so the
/// value decides. It prints either `[Key] … [Value] [Bool] true` lines or an
/// XML plist, so require a `true` between the key and the next entitlement.
#[cfg(target_os = "macos")]
fn entitlement_enabled(entitlements: &str) -> bool {
    let Some((_, rest)) = entitlements.split_once("com.apple.security.hypervisor") else {
        return false;
    };
    let mut value = rest;
    if let Some(end) = value.find("[Key]") {
        value = &value[..end];
    }
    if let Some(end) = value.find("<key>") {
        value = &value[..end];
    }
    value.contains("true")
}

/// Pure core of [`describe_krun_start_error`], with the KVM probe result
/// injected so the decoding is testable without a live `/dev/kvm`.
fn describe_start_error_with_probe(ret: i32, kvm_error: Option<&str>) -> String {
    let errno = -ret;
    if matches!(errno, 1 | 13 | 19 | 22) {
        if let Some(kvm) = kvm_error {
            return format!(
                "krun_start_enter returned: {ret} (KVM inaccessible to the VM process \
                 after privilege drop — {kvm})"
            );
        }
    }
    let hint = match errno {
        22 => {
            "EINVAL — libkrun rejected the VM configuration; usually a disk/overlay \
               that could not be opened (still held by another VM that has not fully \
               exited, or a corrupt/foreign-owned image), a Unix socket path too long \
               for the host, or an unsupported device option"
        }
        5 => "EIO — a backing disk or overlay could not be read/created",
        13 => "EACCES — permission denied opening a VM resource (disk, socket, or rootfs)",
        16 => "EBUSY — a VM resource is already in use by another process",
        12 => {
            "ENOMEM — the host could not allocate the machine's RAM or its KVM state: the node \
               has no room for another VM of this size"
        }
        11 => {
            "EAGAIN — the host ran out of a resource (memory, threads) while starting the VM: \
               the node is full"
        }
        23 | 24 => "EMFILE/ENFILE — the VM process or the host hit its open-file limit",
        28 => "ENOSPC — no space left for the VM's disk or memory backing",
        1 => "EPERM — the hypervisor rejected the operation (KVM/HVF/WHP access)",
        19 => "ENODEV — the hypervisor device is unavailable (is KVM/HVF/WHP enabled?)",
        _ => "the VM failed to start at the hypervisor layer",
    };
    format!("krun_start_enter returned: {ret} ({hint})")
}

/// Truncate the guest console log to empty so it holds only the current boot.
///
/// libkrun's virtio-console appends, and per-machine dirs are reused across
/// boots, so without this the console grows unbounded and — worse — a failed
/// boot inherits the previous boot's output, so the log shows a successful boot
/// that does not correspond to the crashed run. Only truncates a file that
/// already exists (never creates a spurious log where console capture is a no-op,
/// e.g. Windows); a failure here is non-fatal.
pub(crate) fn truncate_console_log(path: &Path) {
    if path.exists() {
        // Keep the previous boot's console beside the new one: when a VM dies
        // and is booted again, its console is the only record of why.
        let previous = path.with_extension("prev.log");
        if std::fs::metadata(path).is_ok_and(|meta| meta.len() > 0) {
            let _ = std::fs::copy(path, &previous);
        }
        if let Err(e) = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
        {
            tracing::debug!(path = %path.display(), error = %e, "could not truncate console log");
        }
    }
}

/// Check addressability before libkrun starts; the shared socket library uses
/// a private alias for deep paths while keeping the socket in its original directory.
pub(crate) fn check_socket_path_len(path: &Path) -> Result<(), String> {
    krun_socket::SocketPath::new(path)
        .map(|_| ())
        .map_err(|error| format!("cannot address Unix socket {}: {error}", path.display()))
}

/// Convert a Path to a CString.
fn path_to_cstring(path: &Path) -> Result<CString, String> {
    CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| "path contains null byte".to_string())
}

// Unix-only: virtio-net is the sole caller and is itself unix-gated.
#[cfg(unix)]
fn create_unix_stream_pair() -> std::io::Result<(RawFd, RawFd)> {
    let mut fds = [0; 2];
    // SAFETY: `socketpair` initializes both descriptors on success.
    let result = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// Raise the open-file limit: the VMM holds one host socket per guest
/// connection, so this caps how many a guest can have open at once.
fn raise_fd_limits() {
    let _ = crate::process::raise_nofile_limit();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn async_block_errors_distinguish_old_library_from_host_support() {
        use crate::data::resources::BlockIoEngine;

        assert!(
            dynamic_block_error("storage", BlockIoEngine::Async, i32::MIN + 4)
                .contains("newer bundled libkrun")
        );
        assert!(
            dynamic_block_error("storage", BlockIoEngine::Async, -libc::EPERM)
                .contains("use --block-io sync")
        );
    }

    #[test]
    fn deep_socket_paths_are_addressable_and_missing_parents_are_named() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("long-state-root".repeat(10));
        std::fs::create_dir(&parent).unwrap();
        assert!(check_socket_path_len(&parent.join("agent.sock")).is_ok());
        let missing = parent.join("absent").join("agent.sock");
        let error = check_socket_path_len(&missing).unwrap_err();
        assert!(error.contains(&missing.display().to_string()));
    }

    #[test]
    fn describe_krun_start_error_decodes_common_codes() {
        // The exact string the readiness monitor greps for must survive so
        // boot_failure_reason still surfaces it as "the error". Use the pure
        // form with no KVM probe failure so decoding is deterministic on hosts
        // both with and without /dev/kvm.
        let einval = describe_start_error_with_probe(-22, None);
        assert!(einval.contains("krun_start_enter returned: -22"));
        assert!(einval.contains("EINVAL"));
        assert!(describe_start_error_with_probe(-13, None).contains("EACCES"));
        // Unknown codes still render the raw number with a generic explanation.
        let unknown = describe_start_error_with_probe(-999, None);
        assert!(unknown.contains("-999"));
        assert!(unknown.contains("hypervisor"));
        // The live wrapper still emits the grep contract regardless of host KVM.
        assert!(describe_krun_start_error(-22).contains("krun_start_enter returned: -22"));
    }

    #[test]
    fn describe_krun_start_error_surfaces_post_drop_kvm_cause() {
        // When a hypervisor-access errno coincides with a failed post-drop KVM
        // probe, the concrete group/permission cause replaces the generic guess.
        let msg = describe_start_error_with_probe(
            -22,
            Some("Cannot access /dev/kvm (permission denied). Add your user to the 'kvm' group"),
        );
        assert!(msg.contains("krun_start_enter returned: -22"));
        assert!(msg.contains("KVM inaccessible to the VM process after privilege drop"));
        assert!(msg.contains("kvm' group"));
        // A non-hypervisor errno ignores the probe result entirely.
        let eio = describe_start_error_with_probe(-5, Some("should be ignored"));
        assert!(eio.contains("EIO"));
        assert!(!eio.contains("privilege drop"));
    }

    #[test]
    fn describe_krun_start_error_appends_library_detail() {
        let message = describe_krun_start_error_with_detail(
            -22,
            Some("build microVM: vCPU rejected checkpoint state"),
        );
        assert!(message.contains("krun_start_enter returned: -22"));
        assert!(message.contains("vCPU rejected checkpoint state"));
        assert_eq!(
            describe_krun_start_error_with_detail(-5, Some("  ")),
            describe_krun_start_error(-5)
        );
    }

    // cargo's test binaries are ad-hoc signed without entitlements, so a
    // hypervisor-access errno must name the missing entitlement instead of the
    // generic disk/overlay guess — while keeping the grep contract intact.
    #[cfg(target_os = "macos")]
    #[test]
    fn describe_krun_start_error_names_missing_hypervisor_entitlement() {
        let msg = describe_krun_start_error(-22);
        assert!(msg.contains("krun_start_enter returned: -22"), "{msg}");
        assert!(msg.contains("com.apple.security.hypervisor"), "{msg}");
        assert!(msg.contains("codesign"), "{msg}");
    }

    // codesign names the entitlement key even when a signature sets it to
    // false, so the value — not the key's presence — decides.
    #[cfg(target_os = "macos")]
    #[test]
    fn entitlement_is_granted_only_when_value_is_true() {
        assert!(entitlement_enabled(
            "[Key] com.apple.security.hypervisor\n[Value]\n[Bool] true"
        ));
        assert!(!entitlement_enabled(
            "[Key] com.apple.security.hypervisor\n[Value]\n[Bool] false"
        ));
        assert!(entitlement_enabled(
            "<key>com.apple.security.hypervisor</key><true/>"
        ));
        assert!(!entitlement_enabled(
            "<key>com.apple.security.hypervisor</key><false/>"
        ));
        // A later entitlement's `true` must not leak into the decision.
        assert!(!entitlement_enabled(
            "<key>com.apple.security.hypervisor</key><false/>\
             <key>com.apple.security.cs.allow-jit</key><true/>"
        ));
        // A dump without the key at all is not granted.
        assert!(!entitlement_enabled(
            "<key>com.apple.security.cs.allow-jit</key><true/>"
        ));
    }

    #[test]
    fn hv_probe_does_not_misdiagnose_resource_or_permission_failures() {
        for code in [
            0xfae9_4001,
            0xfae9_4003,
            0xfae9_4005,
            0xfae9_4007,
            0xfae9_4008,
        ] {
            assert_eq!(hv_probe_verdict(code), None, "error {code:#x}");
        }
    }

    #[test]
    fn hv_probe_cleans_up_only_a_vm_it_created() {
        for (code, expected) in [
            (0, Some(true)),
            (0xfae9_4002, Some(true)),
            (0xfae9_400f, Some(false)),
            (0xfae9_4005, None),
        ] {
            let mut destroyed = false;
            assert_eq!(
                probe_hypervisor_vm(
                    || code,
                    || {
                        destroyed = true;
                        0
                    }
                ),
                expected
            );
            assert_eq!(destroyed, code == 0);
        }
        assert_eq!(probe_hypervisor_vm(|| 0, || 0xfae9_4001), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hypervisor_probe_verdict_is_stable() {
        let first = hypervisor_vm_create_probe();
        let second = hypervisor_vm_create_probe();
        eprintln!("HVF probe verdicts: {first:?}, {second:?}");
        assert_eq!(first, second);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hypervisor_probe_preserves_an_existing_vm() {
        type Create = unsafe extern "C" fn(*mut std::ffi::c_void) -> u32;
        type Destroy = unsafe extern "C" fn() -> u32;
        struct OwnedVm(Destroy);
        impl Drop for OwnedVm {
            fn drop(&mut self) {
                unsafe {
                    (self.0)();
                }
            }
        }
        let lib = unsafe {
            libloading::Library::new(
                "/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor",
            )
        }
        .unwrap();
        let create: libloading::Symbol<Create> = unsafe { lib.get(b"hv_vm_create") }.unwrap();
        let destroy: libloading::Symbol<Destroy> = unsafe { lib.get(b"hv_vm_destroy") }.unwrap();
        let result = unsafe { create(std::ptr::null_mut()) };
        if result != 0 {
            eprintln!("SKIP: test binary cannot create a VM: {result:#x}");
            return;
        }
        let owned = OwnedVm(*destroy);
        assert_eq!(hypervisor_vm_create_probe(), Some(true));
        assert_eq!(unsafe { create(std::ptr::null_mut()) }, 0xfae9_4002);
        drop(owned);
        assert_eq!(hypervisor_vm_create_probe(), Some(true));
    }

    #[test]
    fn truncate_console_log_clears_prior_boot_output() {
        let dir = std::env::temp_dir().join(format!("smolvm-console-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("agent-console.log");
        // A prior boot's console is present.
        std::fs::write(&log, b"PRIOR BOOT: agent init complete\n").unwrap();
        assert!(std::fs::metadata(&log).unwrap().len() > 0);

        truncate_console_log(&log);

        // The next boot starts from an empty file — no stale success lines.
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
        // A missing log is left untouched (no spurious file where capture is a no-op).
        let missing = dir.join("nope.log");
        truncate_console_log(&missing);
        assert!(!missing.exists());

        std::fs::remove_dir_all(&dir).ok();
    }
}

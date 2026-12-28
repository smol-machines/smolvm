//! Process management utilities.
//!
//! This module provides utilities for managing child processes,
//! including signal handling and graceful shutdown.

#[cfg(unix)]
use std::os::fd::IntoRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// Portable process-id type. On Unix this is `libc::pid_t`; on Windows there is
/// no POSIX `pid_t`, so we use `i32` (process IDs there are `u32` but `i32`
/// matches the existing signatures and the sentinel `-1` values used here).
#[cfg(unix)]
pub type Pid = libc::pid_t;
/// Portable process-id type (Windows): there is no POSIX `pid_t`, so `i32` is
/// used (matching the existing signatures and `-1` sentinels).
#[cfg(not(unix))]
pub type Pid = i32;

/// Windows process-control helpers backing the cross-platform liveness/kill/wait
/// API. Mirror the semantics of the Unix `kill`/`waitpid` paths using the Win32
/// process APIs.
#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    /// Open a process handle, returning `None` if it cannot be opened.
    fn open(pid: u32, access: u32) -> Option<HANDLE> {
        // SAFETY: OpenProcess is a simple FFI call; we validate the handle.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            None
        } else {
            Some(handle)
        }
    }

    fn exit_code(handle: HANDLE) -> Option<u32> {
        let mut code: u32 = 0;
        // SAFETY: handle is a live process handle for the duration of the call.
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        if ok == 0 {
            None
        } else {
            Some(code)
        }
    }

    pub fn process_is_alive(pid: u32) -> bool {
        let Some(handle) = open(pid, PROCESS_SYNCHRONIZE) else {
            return false;
        };
        // TerminateProcess is asynchronous. The process object becomes signaled
        // only after its threads have exited and outstanding I/O has completed.
        let running = unsafe { WaitForSingleObject(handle, 0) } == WAIT_TIMEOUT;
        unsafe { CloseHandle(handle) };
        running
    }

    pub fn process_try_wait(pid: u32) -> Option<i32> {
        let handle = open(pid, PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)?;
        let result = if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
            exit_code(handle).map(|code| code as i32)
        } else {
            None
        };
        unsafe { CloseHandle(handle) };
        result
    }

    pub fn process_wait(pid: u32) -> i32 {
        let Some(handle) = open(pid, PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)
        else {
            return -1;
        };
        // SAFETY: handle is valid; INFINITE blocks until the process exits.
        let waited = unsafe { WaitForSingleObject(handle, INFINITE) };
        let code = if waited == WAIT_OBJECT_0 {
            exit_code(handle).map(|c| c as i32).unwrap_or(-1)
        } else {
            -1
        };
        unsafe { CloseHandle(handle) };
        code
    }

    pub fn process_kill(pid: u32) -> bool {
        match open(pid, PROCESS_TERMINATE) {
            Some(handle) => {
                // SAFETY: handle has PROCESS_TERMINATE rights.
                let ok = unsafe { TerminateProcess(handle, 1) } != 0;
                unsafe { CloseHandle(handle) };
                ok
            }
            None => false,
        }
    }

    /// Process creation time as a u64 (Windows FILETIME: 100 ns ticks since
    /// 1601). Stable for the life of the process, so it pins PID identity
    /// against reuse — the same role the start-time-from-/proc plays on Linux.
    pub fn process_start_time(pid: u32) -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;
        let handle = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        // SAFETY: handle is a live process handle for the duration of the call;
        // all four FILETIME out-params are valid, writable locals.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            None
        } else {
            Some(filetime_to_u64(&creation))
        }
    }

    /// Combine a FILETIME's high/low halves into a single u64 (100 ns ticks).
    fn filetime_to_u64(ft: &windows_sys::Win32::Foundation::FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    /// Sample cumulative CPU time (ns) and resident set size (bytes) for a
    /// process. Mirrors the Linux `/proc/<pid>/{stat,statm}` and macOS
    /// `proc_pidinfo` sampling so `machine monitor` reports live CPU/RSS on
    /// Windows too. Returns `None` if the process is gone or stats are
    /// unavailable.
    pub fn process_stats(pid: u32) -> Option<(u64, u64)> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetProcessTimes;

        let handle = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;

        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: handle is live for the call; all four FILETIME out-params are
        // valid, writable locals.
        let times_ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };

        let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        let pmc_size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        pmc.cb = pmc_size;
        // SAFETY: handle is live; pmc is a valid, correctly-sized counters buffer.
        let mem_ok = unsafe { GetProcessMemoryInfo(handle, &mut pmc, pmc_size) };

        unsafe { CloseHandle(handle) };
        if times_ok == 0 || mem_ok == 0 {
            return None;
        }

        // GetProcessTimes' kernel/user are 100 ns ticks; sum and scale to ns.
        let cpu_time_ns = filetime_to_u64(&kernel)
            .saturating_add(filetime_to_u64(&user))
            .saturating_mul(100);
        Some((cpu_time_ns, pmc.WorkingSetSize as u64))
    }
}

/// Default timeout for graceful shutdown before SIGKILL.
pub const DEFAULT_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for SIGKILL to take effect.
pub const SIGKILL_WAIT: Duration = Duration::from_millis(50);

/// Aggressive poll interval for fast process shutdown and agent readiness.
pub const FAST_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Number of aggressive polls before backing off to slower intervals.
pub const FAST_POLL_COUNT: u32 = 10;

/// Exit code returned when the actual exit status cannot be determined.
/// This happens when a process is confirmed dead but waitpid() fails to
/// retrieve the exit status (e.g., process was reaped by another handler).
pub const UNKNOWN_EXIT_CODE: i32 = -1;

/// Close inherited file descriptors starting at `min_fd`.
///
/// This is used in freshly spawned/forked VM launcher children to avoid holding
/// parent database locks, sockets, and other resources. On Linux it uses
/// `close_range` when available. On other platforms it enumerates `/dev/fd` and
/// closes only descriptors that are actually open, avoiding an expensive loop to
/// very large `getdtablesize()` values on macOS.
#[cfg(unix)]
pub fn close_inherited_fds_from(min_fd: i32) {
    if min_fd < 0 {
        return;
    }

    #[cfg(target_os = "linux")]
    unsafe {
        let ret = libc::syscall(libc::SYS_close_range, min_fd as u32, u32::MAX, 0u32);
        if ret == 0 {
            return;
        }
    }

    if close_fds_from_dev_fd(min_fd) {
        return;
    }

    close_fds_by_range(min_fd);
}

/// Windows: file descriptors are not inherited across `CreateProcess` the way
/// POSIX fds are (handle inheritance is opt-in per-handle), so there is nothing
/// to bulk-close here.
#[cfg(not(unix))]
pub fn close_inherited_fds_from(_min_fd: i32) {}

/// Do not pass the launching command's original pipes to a detached Windows VM.
/// Rust duplicates any explicitly selected child stdio handles, but its spawn
/// also inherits other handles already marked inheritable by the caller (for
/// example .NET Process). Redirecting the child's stdio alone leaves those
/// original pipes open and prevents Studio/SDK readers from observing EOF.
#[cfg(windows)]
pub fn prevent_inherited_stdio_leaks() -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: each constant selects a standard handle owned by this process.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        // SAFETY: clear only inheritance, without closing or replacing the
        // handle; subsequent Rust spawns duplicate their requested stdio.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn close_fds_from_dev_fd(min_fd: i32) -> bool {
    let entries = match std::fs::read_dir("/dev/fd") {
        Ok(entries) => entries,
        Err(_) => return false,
    };

    let mut fds: Vec<i32> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<i32>().ok())
        .filter(|fd| *fd >= min_fd)
        .collect();

    // Drop the read_dir handle before closing; its fd may have appeared in the
    // collected list, and closing an already-closed fd is harmless.
    fds.sort_unstable();
    fds.dedup();

    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }

    true
}

#[cfg(unix)]
fn close_fds_by_range(min_fd: i32) {
    let max_fd = unsafe { libc::getdtablesize() };
    for fd in min_fd..max_fd {
        unsafe {
            libc::close(fd);
        }
    }
}

/// Apply best-effort, low-risk hardening to *this* process before it becomes the
/// VMM host for an untrusted guest — the info-leak / escalation baseline that the
/// heavier work (seccomp, cgroup caps, privilege drop) builds on top of.
///
/// Effects (Linux; a near-no-op on macOS dev, which is single-tenant):
/// - `PR_SET_NO_NEW_PRIVS`: a guest→VMM escape cannot regain privileges via a
///   setuid binary. Affects nothing the VMM legitimately does.
/// - `PR_SET_DUMPABLE = 0`: not ptrace-able, and `/proc/<pid>/{mem,maps,…}`
///   become root-owned, so a compromised VMM can't read a neighbor VM's guest
///   RAM. Self-access to `/proc/self` is unaffected, so libkrun boots normally
///   (verified on Linux/KVM across bare/network/GPU VMs).
/// - `RLIMIT_CORE = 0`: never write a core dump, which would contain guest RAM
///   (the main on-crash memory-disclosure vector). POSIX — both OSes.
///
/// All calls are best-effort: failures are ignored (hardening is additive and
/// must never block boot).
pub fn harden_self() {
    #[cfg(target_os = "linux")]
    unsafe {
        // Block setuid privilege escalation after a guest→VMM escape.
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // Non-dumpable: not ptrace-able, and /proc/<pid>/{mem,maps,…} become
        // root-owned so another same-uid VMM can't read this VM's guest RAM
        // (cross-tenant memory leak). Self-access to /proc/self stays permitted,
        // so libkrun still reads its own maps and boots normally (verified on
        // Linux/KVM across bare/network/GPU VMs).
        //
        // EXCEPTION: a forkable golden must stay dumpable. Its CoW clones map the
        // golden's guest RAM by opening /proc/<golden_pid>/fd/<memfd>, which
        // PR_SET_DUMPABLE=0 would deny (EACCES → clone can't boot). The
        // RLIMIT_CORE=0 below still prevents a core dump from leaking the
        // golden's RAM, so only same-uid /proc access + ptrace are relaxed —
        // acceptable for a fork pool whose clones legitimately share its memory.
        // A forkable golden OR a CUDA fork clone must stay dumpable so the
        // same-uid daemon/worker can reach its guest RAM (the golden's memfd via
        // /proc/<pid>/fd; a clone's LIVE pages via /proc/<pid>/mem). Everything
        // else hardens to dumpable=0 (root-owned /proc, no cross-VM RAM read).
        if std::env::var_os("SMOLVM_FORKABLE").is_none()
            && std::env::var_os("SMOLVM_CUDA_CLONE_PTRACEABLE").is_none()
        {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        } else {
            // Also allow the same-uid clone worker (a child of the daemon, NOT of
            // this VM) to pread /proc/<pid>/mem under yama ptrace_scope=1, so the
            // proc-mem live-RAM transport works. Single-tenant: same-uid exposure
            // is within the trust model.
            libc::prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        }
    }
    // RLIMIT_CORE=0: never write a core dump (which would contain guest RAM).
    // POSIX-only; Windows has no rlimit and no core-dump-to-file model here.
    #[cfg(unix)]
    unsafe {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}

/// Raise this process's open-file soft limit as far as the host allows and
/// return the limit now in force (`None` where there is no such limit).
///
/// A machine's VMM holds one host socket per guest connection (TSI and
/// virtio-net alike), so this limit caps how many connections a guest can
/// have open at once. The soft limit goes to the hard limit; macOS refuses
/// an unlimited soft limit on older releases, so there it is capped at
/// `kern.maxfilesperproc`, the per-process ceiling only root can raise.
#[cfg(unix)]
pub fn raise_nofile_limit() -> Option<libc::rlim_t> {
    // SAFETY: getrlimit/setrlimit on a local struct.
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        #[cfg(target_os = "macos")]
        let wanted = match macos_max_files_per_process() {
            Some(per_process) => limit.rlim_max.min(per_process),
            None => limit.rlim_max,
        };
        #[cfg(not(target_os = "macos"))]
        let wanted = limit.rlim_max;
        // A soft limit above `kern.maxfilesperproc` (a shell with `ulimit -n`
        // past it) is not the one in force: macOS holds the process to the
        // per-process cap anyway. Set it to the cap so what we report, and
        // what children inherit, is the limit that applies.
        if wanted != limit.rlim_cur {
            let raised = libc::rlimit {
                rlim_cur: wanted,
                rlim_max: limit.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit.rlim_cur = wanted;
            }
        }
        Some(limit.rlim_cur)
    }
}

/// No per-process open-file limit to raise on this platform.
#[cfg(not(unix))]
pub fn raise_nofile_limit() -> Option<u64> {
    None
}

/// `kern.maxfilesperproc`: the most files one macOS process may hold.
#[cfg(target_os = "macos")]
fn macos_max_files_per_process() -> Option<libc::rlim_t> {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and `value`/`size` describe a
    // writable c_int.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut value as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && value > 0).then_some(value as libc::rlim_t)
}

/// `PR_SET_PTRACER` / `PR_SET_PTRACER_ANY` (yama LSM; absent from the `libc`
/// crate). Opting in lets any same-uid process pread `/proc/<pid>/mem` under
/// `ptrace_scope=1` — used so a forkable VM's CUDA clone workers (children of
/// the daemon, not of the VM) can reach its live guest RAM.
#[cfg(target_os = "linux")]
const PR_SET_PTRACER: libc::c_int = 0x5961_6d61;
#[cfg(target_os = "linux")]
const PR_SET_PTRACER_ANY: libc::c_ulong = !0;

/// (Re)assert the process's `PR_SET_DUMPABLE` flag.
///
/// `setuid()` clears dumpable, after which `ptrace_may_access` denies even a
/// same-uid reader of `/proc/<pid>/{mem,fd}` without `CAP_SYS_PTRACE`. A forkable
/// golden's clones map its guest-RAM memfd via `/proc/<golden>/fd`, so the
/// forkable boot re-asserts dumpable *after* its per-VM uid drop — without this,
/// fork breaks under uid isolation. Only the golden's own uid (under per-VM uids,
/// exactly its clones) can reach it. Linux-only; no-op elsewhere.
#[cfg(target_os = "linux")]
pub fn set_dumpable(dumpable: bool) {
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, i32::from(dumpable), 0, 0, 0);
        // Re-assert the yama ptracer opt-in whenever we go dumpable (setuid can
        // reset process attributes): a forkable clone re-asserts this after its
        // per-VM uid drop so its CUDA clone worker keeps /proc/<pid>/mem access.
        if dumpable {
            libc::prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        }
    }
}

/// No-op where `prctl` isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn set_dumpable(_dumpable: bool) {}

// ============================================================================
// Per-VM cgroup v2 resource caps (noisy-neighbor / host-DoS containment)
//
// Each VMM subprocess is placed in its own cgroup v2 leaf with cpu/pids/memory
// limits so an untrusted guest cannot peg host CPU, fork-bomb the host, or
// balloon VMM memory to harm neighbors. See docs/runtime-isolation-hardening.md.
//
// Two pieces, because of the cgroup v2 "no internal processes" rule (a cgroup
// may hold processes OR delegate controllers to children, not both):
//   1. `setup_cgroup_delegation_root` (supervisor): vacate our own process into
//      a leaf so the parent can become a delegated root that distributes
//      cpu/memory/pids to per-VM children.
//   2. `place_in_cgroup` (VMM subprocess): create a capped `vm-<pid>` leaf under
//      that root and join it.
// Both are best-effort and Linux-only — a near-no-op on macOS dev (single
// tenant), and on Linux they degrade to "uncapped but still booting" whenever
// cgroup v2 isn't delegated to us, since hardening must never block boot.
// ============================================================================

/// CPU accounting period for `cpu.max` (cgroup v2 default, 100 ms).
const CGROUP_CPU_PERIOD_US: u64 = 100_000;

/// Cap on host tasks (threads/processes) a single VMM may spawn. Guest processes
/// run *inside* the VM and are not host tasks, so the VMM itself needs only a few
/// dozen (one per vCPU plus virtio/vsock/gpu workers). 1024 is generous headroom
/// that still severs a host-side fork bomb after a guest→VMM escape.
#[cfg(target_os = "linux")]
const CGROUP_PIDS_MAX: u32 = 1024;

/// Fixed MiB granted beyond guest RAM and any CUDA host mapping when sizing
/// `memory.max`. This is defense-in-depth atop the guest RAM bound already
/// enforced by `krun_set_vm_config`, not the primary memory control.
const VMM_MEM_OVERHEAD_MIB: u64 = 768;

/// The `oom_score_adj` a VMM runs with, so that when the HOST runs out of
/// memory the kernel's global OOM killer takes a branch child before anything
/// else and a branch source last: a source's death kills every child that
/// shares its RAM, while a child is one disposable unit of work. Plain
/// machines keep 0. `SMOLVM_OOM_VICTIM_ORDER=0` leaves every score at 0.
pub fn oom_score_adj_for(source: bool, clone: bool) -> i32 {
    if std::env::var("SMOLVM_OOM_VICTIM_ORDER").as_deref() == Ok("0") {
        return 0;
    }
    match (clone, source) {
        (true, _) => 500,
        (false, true) => -500,
        (false, false) => 0,
    }
}

/// Write this process's `oom_score_adj`. Lowering it below 0 needs
/// CAP_SYS_RESOURCE (the service runs privileged on a node; a user's local
/// service may not), so a refusal is for the caller to report, not fatal.
#[cfg(target_os = "linux")]
pub fn set_own_oom_score_adj(adj: i32) -> std::io::Result<()> {
    std::fs::write("/proc/self/oom_score_adj", adj.to_string())
}

/// The service itself is the last thing the kernel should kill on a full host:
/// with it gone no machine can be paused, stopped or reported. -900 keeps it
/// killable as a last resort.
#[cfg(target_os = "linux")]
pub fn protect_service_from_oom() {
    if std::env::var("SMOLVM_OOM_VICTIM_ORDER").as_deref() == Ok("0") {
        return;
    }
    if let Err(e) = set_own_oom_score_adj(-900) {
        tracing::debug!(error = %e, "could not lower the service's oom_score_adj (needs CAP_SYS_RESOURCE)");
    }
}

/// Resolve this process's cgroup v2 directory from `/proc/self/cgroup`.
///
/// Returns `None` on a cgroup v1 / hybrid host (no unified `0::` line) or if the
/// path can't be read — callers then skip cgroup caps.
#[cfg(target_os = "linux")]
fn cgroup_v2_self_dir() -> Option<std::path::PathBuf> {
    let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    // The unified-hierarchy entry is the line beginning with "0::".
    let rel = content.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    if rel.is_empty() {
        return None;
    }
    Some(std::path::Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

/// Write a single cgroup control file (no trailing newline needed by the kernel).
#[cfg(target_os = "linux")]
fn write_cgroup(dir: &std::path::Path, file: &str, val: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(file))?;
    f.write_all(val.as_bytes())
}

/// Supervisor-side: turn our current cgroup into a delegated root under which
/// per-VM subprocesses can be capped.
///
/// Because of the "no internal processes" rule, we first move *our own* process
/// into a `supervisor` leaf, then enable `cpu`/`memory`/`pids` distribution on
/// the now-empty parent. That parent is returned as the root to pass to
/// [`place_in_cgroup`]. Pass the returned path to each VMM subprocess (e.g. via
/// the `SMOLVM_CGROUP_ROOT` env var) so it can self-place.
///
/// Returns `None` (and changes nothing observable) when cgroup v2 isn't
/// delegated to us — e.g. the process isn't under a systemd unit with
/// `Delegate=yes`, or we lack write access. The caller proceeds without caps.
#[cfg(target_os = "linux")]
pub fn setup_cgroup_delegation_root() -> Option<std::path::PathBuf> {
    let root = cgroup_v2_self_dir()?;
    // Vacate our process into a leaf so `root` may distribute controllers.
    let supervisor = root.join("supervisor");
    let _ = std::fs::create_dir(&supervisor);
    let pid = unsafe { libc::getpid() };
    if write_cgroup(&supervisor, "cgroup.procs", &pid.to_string()).is_err() {
        // Not delegated / no permission — no per-VM caps available.
        return None;
    }
    // Now that `root` holds no processes, enable the controllers we cap on.
    if write_cgroup(&root, "cgroup.subtree_control", "+cpu +memory +pids").is_err() {
        return None;
    }
    Some(root)
}

/// VMM-subprocess-side: place THIS process into a capped `vm-<pid>` leaf under
/// `root`, deriving limits from the VM's resources.
///
/// Caps applied (best-effort, each independently):
/// - `cpu.max` grants `cpu_quota_usec_per_sec` of CPU per second: one CPU per
///   vCPU, or less under the machine's CPU limit.
/// - `pids.max` = [`CGROUP_PIDS_MAX`] → caps host tasks (fork-bomb containment).
/// - `memory.high`/`memory.max` = guest RAM, unreclaimable-mapping allowance,
///   and proportional overhead, with a reclaim stage below the ceiling.
///
/// `root` must be a delegated root with `cpu`/`memory`/`pids` enabled in its
/// `subtree_control` (see [`setup_cgroup_delegation_root`]); otherwise the limit
/// files won't exist and the caps silently degrade while the process still runs.
/// Never blocks boot. Returns whether the VMM joined the leaf.
#[cfg(target_os = "linux")]
pub fn place_in_cgroup(
    root: &std::path::Path,
    cpu_quota_usec_per_sec: u64,
    memory_mib: u32,
    cuda: bool,
    memfd_backed: bool,
) -> bool {
    let pid = unsafe { libc::getpid() };
    let vm = root.join(format!("vm-{pid}"));
    if let Err(e) = std::fs::create_dir(&vm) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            tracing::debug!(error = %e, dir = %vm.display(),
                "could not create per-VM cgroup; VMM running uncapped");
            return false;
        }
    }

    // Set limits on the leaf *before* joining it.
    let _ = write_cgroup(&vm, "cpu.max", &cpu_max_line(cpu_quota_usec_per_sec));
    let _ = write_cgroup(&vm, "pids.max", &CGROUP_PIDS_MAX.to_string());
    let budget = vmm_memory_budget(memory_mib, cuda, memfd_backed);
    let memory_limit_bytes = budget.max_bytes;
    // Establish the early throttle/reclaim threshold before the hard ceiling.
    let _ = write_cgroup(&vm, "memory.high", &budget.high_bytes.to_string());
    let _ = write_cgroup(&vm, "memory.max", &memory_limit_bytes.to_string());

    // Join the leaf last; from here the caps above govern this process tree.
    if let Err(e) = write_cgroup(&vm, "cgroup.procs", &pid.to_string()) {
        tracing::debug!(error = %e, "failed to join per-VM cgroup; VMM running uncapped");
        let _ = std::fs::remove_dir(&vm); // leave no empty cgroup behind
        return false;
    }
    tracing::info!(
        cpu_quota_usec_per_sec, memory_mib, cuda, memory_limit_bytes, cgroup = %vm.display(),
        "placed VMM subprocess in per-VM cgroup with cpu/pids/memory caps"
    );
    true
}

/// Host-memory budget for one VMM's cgroup: a reclaim threshold and a hard
/// ceiling.
///
/// cgroup v2 charges anon + page cache + shmem to one counter, so the page
/// cache the host faults in for a VM's own disks competes with the guest RAM
/// the customer bought. `memory.max` also attempts reclaim before invoking
/// OOM; `memory.high` starts throttling and reclaim earlier. Neither threshold
/// makes resident unswappable shmem reclaimable. A `memory.events` max event
/// records limit pressure, not an OOM kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmMemoryBudget {
    /// `memory.high` — throttle and reclaim here, before anything is killed.
    pub high_bytes: u64,
    /// `memory.max` — the hard backstop for a genuine runaway.
    pub max_bytes: u64,
}

/// Bound host memory for a VMM while leaving room beyond its configured guest
/// RAM, and leave a reclaim stage below the ceiling.
///
/// Overhead scales with the guest rather than being flat: page tables, virtio
/// rings, virtiofs/virtio-net buffers and the disk page cache all grow with it,
/// so a fixed allowance is generous at 2 GiB and negligible at 40 GiB.
///
/// Reserve a conservative extra guest-sized allowance for CUDA or forkable
/// workloads. A memfd mapping does not itself double physical memory: private
/// COW pages and retained generations can add charges. The branch lifecycle
/// accounts for additional retained generations separately.
pub fn vmm_memory_budget(guest_memory_mib: u32, cuda: bool, memfd_backed: bool) -> VmmMemoryBudget {
    let guest = u64::from(guest_memory_mib);
    let overhead = VMM_MEM_OVERHEAD_MIB.max(guest / 4);
    let unreclaimable = if cuda || memfd_backed { guest } else { 0 };
    let max_mib = guest.saturating_add(unreclaimable).saturating_add(overhead);
    // Start reclaiming once three quarters of the overhead is in use, keeping
    // the last quarter as the hard backstop.
    let high_mib = max_mib.saturating_sub(overhead / 4);
    VmmMemoryBudget {
        high_bytes: high_mib.saturating_mul(1024 * 1024),
        max_bytes: max_mib.saturating_mul(1024 * 1024),
    }
}

/// The hard ceiling alone, for callers doing their own arithmetic on it.
pub fn vmm_memory_limit_bytes(guest_memory_mib: u32, cuda: bool, memfd_backed: bool) -> u64 {
    vmm_memory_budget(guest_memory_mib, cuda, memfd_backed).max_bytes
}

#[cfg(target_os = "linux")]
fn cgroup_v2_process_dir(pid: Pid) -> Option<std::path::PathBuf> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = content
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    let rel = std::path::Path::new(rel.trim_start_matches('/'));
    if rel
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(std::path::Path::new("/sys/fs/cgroup").join(rel))
}

/// Update both memory thresholds only when `pid` is already inside a cgroup owned by
/// SmolVM. Returns `false` for ordinary CLI-launched/externally-capped
/// processes, whose enclosing cgroup must never be modified by a guest action.
///
/// Live branch generations retain page charges in the source VMM's cgroup even
/// after a guardian moves: cgroup v2 does not migrate existing charges with a
/// process. The branch lifecycle therefore uses this hook to size that owned
/// cgroup for the source plus its retained immutable generations.
#[cfg(target_os = "linux")]
pub fn set_managed_vmm_memory_limit(
    machine: &str,
    pid: Pid,
    memory_max_bytes: u64,
    memory_high_bytes: u64,
) -> Result<bool> {
    let Some(dir) = cgroup_v2_process_dir(pid) else {
        return Ok(false);
    };
    let Some(leaf) = dir.file_name().and_then(|name| name.to_str()) else {
        return Ok(false);
    };
    let scope = crate::systemd_scope::scope_name(machine);
    let owned = leaf == scope || leaf == format!("vm-{pid}");
    if !owned {
        return Ok(false);
    }
    // A generation's pages stay charged here until every child mapping them
    // has exited, which can be after its record is gone. A ceiling below what
    // is charged reclaims nothing (shmem) and kills the source on the spot.
    let read = |file: &str| -> Option<u64> {
        std::fs::read_to_string(dir.join(file))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    let requested = VmmMemoryBudget {
        max_bytes: memory_max_bytes,
        high_bytes: memory_high_bytes,
    };
    let budget = match read("memory.current") {
        Some(charged) => floored_memory_budget(requested, charged, read("memory.max")),
        None => requested,
    };
    if budget != requested {
        tracing::warn!(
            machine,
            requested_max_bytes = memory_max_bytes,
            kept_max_bytes = budget.max_bytes,
            "kept a VM's memory limit above what its cgroup still holds"
        );
    }
    let (memory_max_bytes, memory_high_bytes) = (budget.max_bytes, budget.high_bytes);
    if leaf == scope {
        crate::systemd_scope::set_scope_memory_max(machine, memory_max_bytes, memory_high_bytes)?;
        return Ok(true);
    }
    write_cgroup(&dir, "memory.high", &memory_high_bytes.to_string()).map_err(|error| {
        Error::agent(
            "VM cgroup",
            format!("update {} memory.high: {error}", dir.display()),
        )
    })?;
    write_cgroup(&dir, "memory.max", &memory_max_bytes.to_string()).map_err(|error| {
        Error::agent(
            "VM cgroup",
            format!(
                "update {} memory.max to {memory_max_bytes}: {error}",
                dir.display()
            ),
        )
    })?;
    Ok(true)
}

/// `requested`, unless it would put the ceiling under what the cgroup holds:
/// then the ceiling stays that charge plus the requested reclaim band, never
/// above the limit already in place when this was meant to lower it.
#[cfg(any(target_os = "linux", test))]
fn floored_memory_budget(
    requested: VmmMemoryBudget,
    charged: u64,
    existing_max: Option<u64>,
) -> VmmMemoryBudget {
    let band = requested.max_bytes.saturating_sub(requested.high_bytes);
    let floor = charged.saturating_add(band);
    if requested.max_bytes >= floor {
        return requested;
    }
    let max_bytes = match existing_max {
        Some(existing) if existing > requested.max_bytes => floor.min(existing),
        _ => floor,
    };
    VmmMemoryBudget {
        max_bytes,
        high_bytes: max_bytes.saturating_sub(band),
    }
}

#[cfg(not(target_os = "linux"))]
/// Leave the VMM memory limit unchanged on hosts without Linux cgroup v2.
pub fn set_managed_vmm_memory_limit(
    _machine: &str,
    _pid: Pid,
    _memory_max_bytes: u64,
    _memory_high_bytes: u64,
) -> Result<bool> {
    Ok(false)
}

#[cfg(any(target_os = "linux", test))]
fn raised_memory_budget(
    current: VmmMemoryBudget,
    requested: VmmMemoryBudget,
) -> Result<VmmMemoryBudget> {
    if current.max_bytes == 0
        || current.high_bytes > current.max_bytes
        || requested.max_bytes == 0
        || requested.high_bytes > requested.max_bytes
    {
        return Err(Error::config("RAM resize", "invalid memory budget"));
    }
    // A branch source can already carry retained-generation or capture
    // allowances. Raising live RAM must never remove those allowances.
    Ok(VmmMemoryBudget {
        max_bytes: current.max_bytes.max(requested.max_bytes),
        high_bytes: current.high_bytes.max(requested.high_bytes),
    })
}

/// Raise and verify a VMM's owned memory limits before publishing more guest
/// RAM. `requested` includes all retained-generation allowances, not just the
/// guest's new size. Idempotent retries cannot lower an existing allowance.
/// Returns false for an externally managed/shared cgroup, which the caller
/// must admit against separately rather than changing its limits.
#[cfg(target_os = "linux")]
pub fn raise_managed_vmm_memory_budget(
    machine: &str,
    pid: Pid,
    started: Option<u64>,
    requested: VmmMemoryBudget,
) -> Result<bool> {
    if !is_our_process_strict(pid, started) {
        return Err(Error::agent("RAM resize", "VMM process identity changed"));
    }
    let Some(dir) = cgroup_v2_process_dir(pid) else {
        return Ok(false);
    };
    let leaf = dir.file_name().and_then(|name| name.to_str()).unwrap_or("");
    let systemd_owned = leaf == crate::systemd_scope::scope_name(machine);
    if !systemd_owned && leaf != format!("vm-{pid}") {
        return Ok(false);
    }
    let read_budget = || -> Result<VmmMemoryBudget> {
        let read = |file: &str| -> Result<u64> {
            std::fs::read_to_string(dir.join(file))
                .map_err(|error| {
                    Error::agent("RAM resize", format!("cannot read {file}: {error}"))
                })?
                .trim()
                .parse()
                .map_err(|_| {
                    Error::agent(
                        "RAM resize",
                        format!("owned VM {file} must have a finite memory limit"),
                    )
                })
        };
        Ok(VmmMemoryBudget {
            max_bytes: read("memory.max")?,
            high_bytes: read("memory.high")?,
        })
    };
    let before = read_budget()?;
    let target = raised_memory_budget(before, requested)?;
    if !is_our_process_strict(pid, started) {
        return Err(Error::agent(
            "RAM resize",
            "VMM process identity changed before limit update",
        ));
    }
    if target != before {
        if systemd_owned {
            crate::systemd_scope::set_scope_memory_max(
                machine,
                target.max_bytes,
                target.high_bytes,
            )?;
        } else {
            // Raise the hard ceiling first; a failed second write leaves a
            // conservative reclaim threshold and is safe to retry.
            write_cgroup(&dir, "memory.max", &target.max_bytes.to_string())
                .and_then(|()| write_cgroup(&dir, "memory.high", &target.high_bytes.to_string()))
                .map_err(|error| {
                    Error::agent(
                        "RAM resize",
                        format!(
                            "memory limit update incomplete: {error}; guest RAM has not been added"
                        ),
                    )
                })?;
        }
    }
    let actual = read_budget()?;
    if actual != target
        || !is_our_process_strict(pid, started)
        || cgroup_v2_process_dir(pid).as_ref() != Some(&dir)
    {
        return Err(Error::agent(
            "RAM resize",
            "memory limits or VMM identity changed during resize; guest RAM has not been added",
        ));
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
/// Report that this host has no Linux managed-scope memory limit to update.
pub fn raise_managed_vmm_memory_budget(
    _machine: &str,
    _pid: Pid,
    _started: Option<u64>,
    _requested: VmmMemoryBudget,
) -> Result<bool> {
    Ok(false)
}

/// Update only a verified VMM's own CPU quota, never a shared enclosing cgroup.
pub fn set_managed_vmm_cpu_count(
    machine: &str,
    pid: Pid,
    started: Option<u64>,
    cpus: u8,
) -> Result<bool> {
    if cpus == 0 {
        return Err(Error::agent(
            "CPU resize",
            "invalid CPU count or VMM process identity changed",
        ));
    }
    set_managed_vmm_cpu_quota(machine, pid, started, u64::from(cpus) * 1_000_000)
}

/// The `cpu.max` quota, per `period_us`, that grants `usec_per_sec` of CPU
/// time per second. The kernel refuses a quota under 1 ms, so it never goes
/// below that; [`cpu_max_period_us`] picks a period long enough that the floor
/// does not raise the grant.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cpu_max_quota_us(usec_per_sec: u64, period_us: u64) -> u64 {
    (usec_per_sec.saturating_mul(period_us) / 1_000_000).max(1_000)
}

/// The `cpu.max` period for a grant of `usec_per_sec`: the 100 ms default, or
/// longer (up to the kernel's 1 s maximum) when 1 ms per 100 ms would grant
/// more than asked, as systemd stretches it for `CPUQuotaPerSecUSec`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cpu_max_period_us(usec_per_sec: u64) -> u64 {
    const DEFAULT: u64 = CGROUP_CPU_PERIOD_US;
    const MAX: u64 = 1_000_000;
    if usec_per_sec == 0 || usec_per_sec.saturating_mul(DEFAULT) / 1_000_000 >= 1_000 {
        return DEFAULT;
    }
    (1_000u64 * 1_000_000).div_ceil(usec_per_sec).min(MAX)
}

/// The `cpu.max` contents granting `usec_per_sec` of CPU per second.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cpu_max_line(usec_per_sec: u64) -> String {
    let period = cpu_max_period_us(usec_per_sec);
    format!("{} {period}", cpu_max_quota_us(usec_per_sec, period))
}

/// Set a verified VMM's own CPU quota to `usec_per_sec` of CPU time per
/// second across all its threads (1_000_000 = one CPU), never a shared
/// enclosing cgroup. The guest is not told: its vCPUs stay online and simply
/// get less host time. Returns `false` when the VMM is not in a cgroup SmolVM
/// owns, so no quota could be set.
#[cfg(target_os = "linux")]
pub fn set_managed_vmm_cpu_quota(
    machine: &str,
    pid: Pid,
    started: Option<u64>,
    usec_per_sec: u64,
) -> Result<bool> {
    if usec_per_sec == 0 || !is_our_process_strict(pid, started) {
        return Err(Error::agent(
            "CPU resize",
            "invalid CPU quota or VMM process identity changed",
        ));
    }
    let Some(dir) = cgroup_v2_process_dir(pid) else {
        return Ok(false);
    };
    let leaf = dir.file_name().and_then(|name| name.to_str()).unwrap_or("");
    if leaf == crate::systemd_scope::scope_name(machine) {
        crate::systemd_scope::set_scope_cpu_quota(machine, usec_per_sec)?;
    } else if leaf == format!("vm-{pid}") {
        write_cgroup(&dir, "cpu.max", &cpu_max_line(usec_per_sec)).map_err(|error| {
            Error::agent("CPU resize", format!("cannot update CPU quota: {error}"))
        })?;
    } else {
        return Ok(false);
    }
    let quota = std::fs::read_to_string(dir.join("cpu.max"))
        .map_err(|error| Error::agent("CPU resize", format!("cannot verify CPU quota: {error}")))?;
    if !cpu_max_matches(&quota, usec_per_sec) || !is_our_process_strict(pid, started) {
        return Err(Error::agent(
            "CPU resize",
            "CPU quota or VMM identity could not be verified after update",
        ));
    }
    Ok(true)
}

/// Whether a `cpu.max` line grants exactly `usec_per_sec` per second, at
/// whatever period it uses.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cpu_max_matches(cpu_max: &str, usec_per_sec: u64) -> bool {
    let values: Vec<_> = cpu_max.split_whitespace().collect();
    match values.as_slice() {
        [quota, period] => match (quota.parse::<u64>(), period.parse::<u64>()) {
            (Ok(quota), Ok(period)) if period > 0 => {
                cpu_max_quota_us(usec_per_sec, period) == quota
            }
            _ => false,
        },
        _ => false,
    }
}

#[cfg(not(target_os = "linux"))]
/// Report that this host has no Linux managed-scope CPU quota to update.
pub fn set_managed_vmm_cpu_quota(
    _machine: &str,
    _pid: Pid,
    _started: Option<u64>,
    _usec_per_sec: u64,
) -> Result<bool> {
    Ok(false)
}

/// Bound each CUDA fork-pool VM to its configured CPU count or an even share
/// of the host, whichever is smaller. Preserve two vCPUs when the configured
/// VM and host permit it because single-vCPU CUDA forkable guests do not reach
/// readiness reliably. The frozen golden does not compete with its running
/// clones, so the pool size—not pool size plus one—is the divisor.
pub fn cuda_fork_pool_vcpus(configured: u8, pool_size: u32, host_cpus: usize) -> u8 {
    let configured = configured.max(1);
    if pool_size == 0 {
        return configured;
    }
    let host_cpus = u32::try_from(host_cpus).unwrap_or(u32::MAX).max(1);
    let minimum = u32::from(configured.min(2)).min(host_cpus);
    let per_clone = (host_cpus / pool_size).max(minimum).min(u32::from(u8::MAX)) as u8;
    configured.min(per_clone)
}

// ============================================================================
// Seccomp-BPF syscall allowlist for the VM boot subprocess
//
// libkrun (unlike Firecracker) installs no seccomp filter, so a guest→VMM escape
// would inherit the host's full syscall surface. This installs a Firecracker-style
// allowlist (via the `seccompiler` crate) on the boot subprocess before it enters
// the guest run loop, confining a compromised VMM to the ~dozens of syscalls a
// running microVM legitimately needs — and denying the escape-amplifying ones
// (ptrace, kexec_load, *_module, mount, bpf, perf_event_open, process_vm_*,
// setns, unshare, …), none of which appear in a real VM's syscall trace.
//
// The allowlist was derived empirically by stracing a full VM lifecycle
// (boot + exec + stop) on a Linux/KVM host; see docs/runtime-isolation-hardening.md.
// x86_64 and arm64 Linux; a no-op stub elsewhere. Gated by
// SMOLVM_SECCOMP=audit|enforce, which `smolvm serve` sets to enforce by default.
// ============================================================================

/// Install the seccomp allowlist on every current thread with TSYNC.  Device
/// setup may create a permanently restricted io_uring first; this function is
/// still called before `krun_start_enter` creates the vCPU and device workers.
///
/// `enforce = true`  → a non-allowlisted syscall kills the process (KillProcess).
/// `enforce = false` → audit mode: non-allowlisted syscalls are logged but allowed
///   (SECCOMP Log), so a run surfaces any missing syscalls without breaking the VM.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn install_seccomp_filter(
    enforce: bool,
    allow_restricted_io_uring: bool,
) -> std::result::Result<(), String> {
    // Build the BPF program (allocates) and apply it (a single seccomp syscall,
    // allocation-free). Split out so tests can build in the parent and apply in a
    // forked child without allocating post-fork.
    let program = build_seccomp_program(enforce, allow_restricted_io_uring)?;
    seccompiler::apply_filter_all_threads(&program).map_err(|e| e.to_string())?;
    Ok(())
}

/// Apply the configured VMM filter after device setup and before entering the
/// guest.  Enforce mode fails closed; audit mode logs denied syscalls.
pub fn install_configured_seccomp_filter(
    allow_restricted_io_uring: bool,
) -> std::result::Result<(), String> {
    match std::env::var("SMOLVM_SECCOMP").as_deref() {
        Ok("enforce") => install_seccomp_filter(true, allow_restricted_io_uring),
        Ok("audit") => install_seccomp_filter(false, allow_restricted_io_uring),
        _ => Ok(()),
    }
}

/// Compile the syscall allowlist into a seccomp BPF program. See
/// [`install_seccomp_filter`] for the policy.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn build_seccomp_program(
    enforce: bool,
    allow_restricted_io_uring: bool,
) -> std::result::Result<seccompiler::BpfProgram, String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
    use std::collections::BTreeMap;

    // Syscalls observed across a full VM lifecycle (boot + exec + stop), plus a
    // small margin of common runtime syscalls that vDSO/timing can hide from a
    // single trace. An empty rule vec allows the syscall unconditionally.
    //
    // Kept as a hand-grouped table (rustfmt would explode it one-per-line):
    // a security allowlist is far easier to audit when related syscalls sit
    // together under a category comment.
    #[rustfmt::skip]
    let mut allowed: Vec<libc::c_long> = vec![
        // file & block I/O (storage/overlay disks, virtio-blk, layer files)
        libc::SYS_read, libc::SYS_write, libc::SYS_pread64, libc::SYS_pwrite64,
        libc::SYS_preadv, libc::SYS_pwritev, libc::SYS_openat, libc::SYS_close,
        libc::SYS_close_range, libc::SYS_lseek, libc::SYS_fsync, libc::SYS_fallocate,
        libc::SYS_ftruncate, libc::SYS_fstat, libc::SYS_newfstatat, libc::SYS_statx,
        libc::SYS_fstatfs, libc::SYS_statfs, libc::SYS_fcntl, libc::SYS_flock,
        libc::SYS_dup, libc::SYS_dup3, libc::SYS_getdents64,
        libc::SYS_readlinkat, libc::SYS_faccessat, libc::SYS_faccessat2, libc::SYS_umask,
        libc::SYS_fgetxattr, libc::SYS_flistxattr, libc::SYS_pipe2,
        // The VMM-owned host-mount watcher mirrors host changes into guest
        // fsnotify after this filter is installed. `notify` uses inotify on
        // Linux; without these, enabling a `-v` mount kills an enforced VMM.
        libc::SYS_inotify_init1, libc::SYS_inotify_add_watch, libc::SYS_inotify_rm_watch,
        // memory (guest RAM, dlopen of libkrun)
        libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mremap, libc::SYS_mprotect,
        libc::SYS_madvise, libc::SYS_brk,
        // memfd_create: a forkable machine (`machine start --forkable`) backs its
        // guest RAM with a memfd so clones can MAP_PRIVATE it copy-on-write. Used
        // only on the fork base, but harmless (anonymous in-memory file, no host
        // fs reach) to allow for every VM. Without it a forkable boot is SIGSYS-
        // killed under `seccomp=enforce`.
        libc::SYS_memfd_create,
        // KVM + device ioctls, eventfd plumbing
        libc::SYS_ioctl, libc::SYS_eventfd2,
        // epoll / poll event loops (virtio, vsock/TSI)
        libc::SYS_epoll_create1, libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait, libc::SYS_ppoll,
        // timerfd — the virtio-net host network stack's event loop arms timers
        // (TCP retransmit/poll) via timerfd; without these the VMM is SIGSYS-killed
        // at start as soon as a published port enables virtio-net.
        libc::SYS_timerfd_create, libc::SYS_timerfd_settime, libc::SYS_timerfd_gettime,
        // sockets (vsock/TSI data path, host networking)
        libc::SYS_socket, libc::SYS_socketpair, libc::SYS_connect, libc::SYS_bind,
        libc::SYS_listen, libc::SYS_accept, libc::SYS_sendto, libc::SYS_recvfrom,
        libc::SYS_sendmsg, libc::SYS_sendmmsg, libc::SYS_recvmsg, libc::SYS_setsockopt,
        libc::SYS_getsockopt, libc::SYS_shutdown,
        // The credential interceptor runs in this process beside the network
        // stack, and hyper writes HTTP responses to the guest with vectored
        // writes. Without writev every intercepted HTTPS flow SIGSYS-kills the
        // VMM under `enforce` (syscall 20 on x86_64).
        libc::SYS_writev,
        // A named volume served over a socket: the VMM's block worker reads
        // the daemon's answers into more than one buffer at once. Without it
        // a machine with such a volume was killed at its first read of the
        // disk, under `serve` alone (the command line starts no filter).
        libc::SYS_readv,
        // threads & synchronization (vCPU/worker threads, render-thread priority)
        libc::SYS_clone, libc::SYS_clone3, libc::SYS_futex, libc::SYS_set_robust_list,
        libc::SYS_set_tid_address, libc::SYS_rseq, libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity, libc::SYS_sched_setaffinity, libc::SYS_sched_getparam,
        libc::SYS_sched_setscheduler, libc::SYS_setpriority, libc::SYS_membarrier,
        libc::SYS_gettid, libc::SYS_getpid, libc::SYS_getppid,
        // signals
        libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack, libc::SYS_signalfd4, libc::SYS_kill, libc::SYS_tgkill,
        libc::SYS_tkill,
        // time
        libc::SYS_clock_nanosleep, libc::SYS_nanosleep, libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        // process lifecycle & misc identity/limits
        libc::SYS_wait4, libc::SYS_exit, libc::SYS_exit_group, libc::SYS_restart_syscall,
        libc::SYS_prctl, libc::SYS_prlimit64, libc::SYS_getrusage,
        libc::SYS_sysinfo, libc::SYS_uname, libc::SYS_getrandom,
        libc::SYS_getuid, libc::SYS_geteuid, libc::SYS_getgid, libc::SYS_getegid,
        // capget/capset: virtiofs drops CAP_FSETID around a passthrough write/
        // create (`drop_effective_cap`, via the `caps` crate) so the kernel
        // strips setuid/setgid bits on non-owner writes — same root-VMM /
        // non-root-guest passthrough path as setres{u,g}id below. A cap-dropped
        // VMM can't raise caps outside its bounding set, so this grants nothing.
        libc::SYS_capget, libc::SYS_capset, libc::SYS_setpgid,
        // accept4 + sock{name,peername}: the published-port listener threads
        // (smolvm-tcp-*) and virtio-net path. Rust's TcpListener uses accept4,
        // not accept — the audit run logged these (288/51/52 on x86_64) because
        // they post-date the original capture.
        libc::SYS_accept4, libc::SYS_getsockname, libc::SYS_getpeername,
        // virtiofs passthrough executes the guest's FS mutations on the HOST, so
        // the host VMM issues the full *at family + fd/symlink xattrs. Derived
        // from fs/linux/passthrough.rs (NOT just the audit trace, which only
        // exercised mkdirat/symlinkat) so a guest that mknod/link/setxattr/chmod
        // doesn't trip `enforce`. SYS_* exist on both arches; BTreeMap dedups any
        // overlap with the arch-gated lists below.
        libc::SYS_mkdirat, libc::SYS_mknodat, libc::SYS_symlinkat, libc::SYS_linkat,
        libc::SYS_unlinkat, libc::SYS_renameat2, libc::SYS_fchmodat, libc::SYS_fchownat,
        libc::SYS_fchmod, libc::SYS_fdatasync, libc::SYS_utimensat, libc::SYS_copy_file_range,
        libc::SYS_fsetxattr, libc::SYS_fremovexattr,
        libc::SYS_lgetxattr, libc::SYS_lsetxattr, libc::SYS_llistxattr, libc::SYS_lremovexattr,
        // The PATH-following pair, which the fd/symlink variants above cannot
        // stand in for. `user.containers.override_stat` is read and written
        // through an `O_PATH` fd — which `f*xattr` rejects with EBADF — so
        // passthrough.rs reaches it by its `/proc/self/fd/N` magic link
        // (`read_override` / `write_override`). That link must be FOLLOWED to
        // land on the real inode, so `l*xattr`, which would operate on the link
        // itself, is equally unusable. Omitting these killed any guest whose
        // PID 1 stats early and often — systemd never finished booting, dying on
        // SIGSYS with syscall 191 under `enforce`. `list`/`remove` have no bare
        // caller, so they stay out: this list is an allowlist, not a family.
        libc::SYS_getxattr, libc::SYS_setxattr,
        // virtiofs scopes each request to the guest process's uid/gid before
        // touching the host fs (so DAC checks run as the guest user, not as a
        // root VMM) via per-thread setres{u,g}id — passthrough.rs `scoped_cred!`
        // / `set_creds`. Reached only when the VMM keeps CAP_SETUID (root, no
        // per-VM uid drop) AND a NON-root guest process does fs I/O: a path a
        // single-uid (all-root) trace never exercises, which is why a diverse-
        // workload review caught it and the original audit didn't. Without these
        // an unprivileged guest writing through virtiofs SIGSYS-kills the VMM
        // under `enforce`. Safe to allow: a capability-dropped (uid-isolated)
        // VMM still can't escalate — the kernel enforces CAP_SETUID regardless,
        // so the syscall just EPERMs. Matches virtiofsd's own allowlist.
        libc::SYS_setresuid, libc::SYS_setresgid,
        // The RAM generation worker (a fork of the VMM taken while a live
        // snapshot is retained) reads device windows such as a virtio-fs DAX
        // window through its own address space with process_vm_readv, because a
        // DAX mapping can run past the end of its host file and a plain read of
        // that page raises SIGBUS. Reading its own pid only: with per-VM uid
        // isolation the only processes it could otherwise reach are its own VM's.
        libc::SYS_process_vm_readv,
    ];

    // A retained checkpoint streams file-backed RAM into its control socket.
    // libc omits the aarch64 number; Linux asm-generic defines it as 71.
    #[cfg(target_arch = "aarch64")]
    allowed.push(71);
    #[cfg(not(target_arch = "aarch64"))]
    allowed.push(libc::SYS_sendfile);

    // An async block ring is created with R_DISABLED, fixed-file-only and
    // readv/writev-only restrictions before this filter is installed.  The
    // running VMM may enter that ring, but cannot create or reconfigure one:
    // io_uring_setup and io_uring_register remain outside this allowlist.
    if allow_restricted_io_uring {
        allowed.push(libc::SYS_io_uring_enter);
    }

    // Legacy syscalls present only on x86_64; aarch64 exposes only the *at/p
    // variants (already in the common list above) plus a few of its own. These
    // libc::SYS_* constants don't exist on the other arch, so they must be
    // arch-gated.
    #[cfg(target_arch = "x86_64")]
    allowed.extend_from_slice(&[
        // A live fork generation creates a syscall-only RAM guardian after all
        // vCPUs and device workers are quiesced. `clone` was already allowed;
        // `fork` is the equivalent kernel entry used by this constrained path.
        libc::SYS_fork,
        libc::SYS_dup2,
        libc::SYS_readlink,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_mkdir,
        // The VMM creates guest symlinks through the legacy entry too (syscall
        // 88), not only `symlinkat` above; omitting it killed every machine
        // start under `enforce` on x86_64.
        libc::SYS_symlink,
        // The rest of the legacy twins of `*at` calls allowed above. glibc
        // issues the legacy call wherever x86_64 still has one, so a caller
        // using the plain libc function would be killed the same way. A legacy
        // call is its `*at` form relative to the working directory, so this
        // grants nothing new; Landlock still decides which paths are reachable.
        libc::SYS_link,
        libc::SYS_rmdir,
        libc::SYS_mknod,
        libc::SYS_chown,
        libc::SYS_lchown,
        // A fresh live-fork generation binds its private RAM-guardian socket,
        // then restricts that path to the owning VM uid before forking the
        // guardian. Rust's path-based set_permissions uses chmod(2) here.
        libc::SYS_chmod,
        libc::SYS_access,
        libc::SYS_epoll_wait,
        libc::SYS_poll,
        // notify-rs uses legacy inotify_init on x86_64; newer architectures
        // expose only inotify_init1.
        libc::SYS_inotify_init,
        // The mount watcher's recovery keeps its snapshot in SQLite, whose unix
        // VFS calls stat(3) and lstat(3). The release links against glibc 2.31,
        // where those resolve to __xstat/__lxstat, which issue the legacy stat
        // (4) and lstat (6) syscalls on x86_64 even under a newer runtime glibc.
        // Without them a write into a large mounted workspace killed the VM.
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_arch_prctl,
    ]);
    // arm64 has no legacy `rename`/`unlink`/`mkdir`, only the `*at` forms, so each
    // x86_64 legacy entry above needs its `*at` counterpart here. `renameat` was
    // the one missing: glibc turns every rename(2) into `renameat` (38) on arm64,
    // so a guest renaming a file through the virtiofs share had the VMM issue a
    // syscall this list did not allow — logged on every ARM worker, and a killed
    // VM under `enforce`, which is why the ARM fleet could not leave `audit`.
    // `renameat2` does not cover it: it is a different syscall number.
    #[cfg(target_arch = "aarch64")]
    allowed.extend_from_slice(&[
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_mkdirat,
    ]);

    let rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> =
        allowed.iter().map(|&nr| (nr, Vec::new())).collect();

    let mismatch_action = if enforce {
        SeccompAction::KillProcess
    } else {
        SeccompAction::Log
    };
    let target_arch = if cfg!(target_arch = "aarch64") {
        TargetArch::aarch64
    } else {
        TargetArch::x86_64
    };
    let filter = SeccompFilter::new(rules, mismatch_action, SeccompAction::Allow, target_arch)
        .map_err(|e| e.to_string())?;
    let program: BpfProgram = match filter.try_into() {
        Ok(prog) => prog,
        Err(e) => return Err(e.to_string()),
    };
    Ok(program)
}

/// No-op stub where seccomp isn't applicable (macOS dev, Linux arches other
/// than x86_64/aarch64).
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn install_seccomp_filter(
    _enforce: bool,
    _allow_restricted_io_uring: bool,
) -> std::result::Result<(), String> {
    Ok(())
}

// ============================================================================
// Landlock filesystem restriction for the VM boot subprocess
//
// Confines the VMM's filesystem view so a guest→VMM escape cannot read or write
// host files outside what this specific VM needs: read+exec on the rootfs / libs
// / system dirs, read-write on this VM's own data dir + the device nodes a VMM
// uses. Other tenants' VM data, host secrets, and the rest of the filesystem
// become inaccessible. Best-effort and Linux-only (Landlock LSM); a no-op stub
// elsewhere. Paths are derived per-VM from the boot config by the caller.
//
// MUST be installed AFTER cgroup placement (which writes /sys/fs/cgroup) and
// BEFORE the seccomp filter (whose allowlist omits the landlock_* syscalls).
// ============================================================================

/// Restrict this process and its descendants to the given filesystem paths via
/// Landlock: `read_exec` paths get read+execute, `read_write` paths get full
/// access; everything else on the host becomes inaccessible. Missing paths are
/// silently skipped. Returns `Err` only if the ruleset can't be created/applied
/// at all (e.g. kernel without Landlock) — the caller decides fail-open/closed.
#[cfg(target_os = "linux")]
pub fn restrict_filesystem(
    read_exec: &[std::path::PathBuf],
    read_write: &[std::path::PathBuf],
) -> std::result::Result<(), String> {
    use landlock::{
        Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI,
    };

    // ABI V2 adds `Refer`, the right to move or link a file into a different
    // directory. Under V1 every such rename is refused with EXDEV, so a guest's
    // `mv` between directories of a read-write mount failed. `Refer` is granted
    // with the read-write rights only: nothing moves into or out of a read-only
    // path, and Landlock refuses a move that would widen a file's access. On a
    // V1-only kernel the crate's best-effort mode drops `Refer`, as before.
    let abi = ABI::V2;
    let ro = AccessFs::from_read(abi);
    let rw = AccessFs::from_all(abi);

    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| e.to_string())?
        .create()
        .map_err(|e| e.to_string())?;

    for p in read_exec {
        if let Ok(fd) = PathFd::new(p) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro))
                .map_err(|e| e.to_string())?;
        }
    }
    for p in read_write {
        if let Ok(fd) = PathFd::new(p) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, rw))
                .map_err(|e| e.to_string())?;
        }
    }

    ruleset.restrict_self().map_err(|e| e.to_string())?;
    Ok(())
}

/// No-op stub where Landlock isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn restrict_filesystem(
    _read_exec: &[std::path::PathBuf],
    _read_write: &[std::path::PathBuf],
) -> std::result::Result<(), String> {
    Ok(())
}

// ============================================================================
// Drop the VMM to an unprivileged uid (bounds escape blast radius)
//
// Run each VMM as a powerless, ideally per-VM uid so a guest→VMM escape can't
// signal/ptrace the serve process or other tenants' VMs, nor touch root-owned
// host files. Requires the spawning supervisor to be privileged
// (CAP_SETUID/SETGID — i.e. serve as root) AND this VM's data dir + disks +
// socket dir to be owned by `uid` (the VMM opens them after the drop). The
// `kvm` group is kept (supplementary) so /dev/kvm stays openable.
//
// Order in the boot path: AFTER cgroup placement (which needs privilege to write
// cgroup.procs) and BEFORE Landlock/seccomp (which work unprivileged once
// no_new_privs is set). See docs/runtime-isolation-hardening.md.
// ============================================================================

/// Look up the `kvm` group's gid, so it can be kept as a supplementary group
/// across the privilege drop (the VMM needs `/dev/kvm`).
#[cfg(target_os = "linux")]
pub(crate) fn kvm_group_gid() -> Option<libc::gid_t> {
    let grp = unsafe { libc::getgrnam(c"kvm".as_ptr()) };
    if grp.is_null() {
        None
    } else {
        Some(unsafe { (*grp).gr_gid })
    }
}

/// The supplementary groups a VMM keeps after [`drop_privileges`]: only `kvm`.
#[cfg(target_os = "linux")]
pub(crate) fn vm_supplementary_groups() -> Vec<libc::gid_t> {
    kvm_group_gid().into_iter().collect()
}

/// Irreversibly drop this process to (`uid`, `gid`), keeping only the `kvm`
/// supplementary group. Returns `Err` if any step fails so the caller can fail
/// closed — the VMM must never run with more privilege than requested.
///
/// Uses `setgroups` → `setgid` → `setuid` (gid before uid, since `setgid` needs
/// privilege the `setuid` would shed), then verifies uid 0 cannot be regained.
#[cfg(target_os = "linux")]
pub fn drop_privileges(uid: u32, gid: u32) -> std::result::Result<(), String> {
    unsafe {
        // Keep only kvm as a supplementary group (drop all others).
        let groups = vm_supplementary_groups();
        if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
            return Err(format!("setgroups: {}", std::io::Error::last_os_error()));
        }
        if libc::setgid(gid as libc::gid_t) != 0 {
            return Err(format!(
                "setgid({gid}): {}",
                std::io::Error::last_os_error()
            ));
        }
        if libc::setuid(uid as libc::uid_t) != 0 {
            return Err(format!(
                "setuid({uid}): {}",
                std::io::Error::last_os_error()
            ));
        }
        // Defense-in-depth: a complete drop (real+effective+saved) means uid 0
        // can no longer be regained. If it can, the drop was partial — fail.
        if uid != 0 && libc::setuid(0) == 0 {
            return Err("privilege drop incomplete: regained uid 0".into());
        }
    }
    Ok(())
}

/// No-op stub where privilege dropping isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn drop_privileges(_uid: u32, _gid: u32) -> std::result::Result<(), String> {
    Ok(())
}

// ============================================================================
// Per-VM uid allocation (defense-in-depth for a guest→VMM escape)
//
// When the launcher runs privileged (root `serve`), each VMM is dropped to its
// own dedicated unprivileged uid so a guest→VMM escape is contained to that one
// VM: it can't ptrace/read other tenants' VMMs (different uid), reach their
// disks (different ownership), or touch root/host files. The uid is derived
// deterministically from the VM's data dir (stable across restarts, no
// allocation state), mapped into a high range well clear of system, regular,
// `nobody`, and systemd-DynamicUser uids. A fork clone uses its GOLDEN's uid so
// it can map the golden's guest-RAM memfd via /proc/<golden>/fd (same uid).
// ============================================================================

/// Base of the reserved per-VM uid range. Above normal system (<1000), user
/// (1000–60000), `nobody` (65534), and systemd DynamicUser (61184–65519) uids.
#[cfg(target_os = "linux")]
const VM_UID_BASE: u32 = 2_000_000;
/// Span of the per-VM uid range: the allocator hands out the lowest free uid in
/// `[BASE, BASE+SPAN)`. 100M is far more than any node hosts at once.
#[cfg(target_os = "linux")]
const VM_UID_SPAN: u32 = 100_000_000;

/// Whether `uid` is one the per-VM uid allocator hands out: one only VMMs (and
/// what they fork) run as.
#[cfg(target_os = "linux")]
pub(crate) fn is_vm_uid(uid: u32) -> bool {
    (VM_UID_BASE..VM_UID_BASE.saturating_add(VM_UID_SPAN)).contains(&uid)
}

/// SIGKILL every process running as per-VM uid `uid` (as its real or saved
/// uid): what a machine's VMM forked, which outlives the VMM and the machine's
/// stop otherwise, keeps the machine's scope loaded so the next start cannot
/// adopt it, and acts as the machine's user against its next boot.
///
/// The signal is sent by a child of this process that takes that uid and
/// nothing else and signals everything it may (`kill(-1)`): the kernel then
/// picks the targets itself, so a process that keeps forking cannot slip
/// between a scan and the signal, and only processes that uid could signal
/// anyway are reached, never another user's. Root only, and only a uid in the
/// per-VM range; the caller makes sure no machine's live VMM runs as it.
#[cfg(target_os = "linux")]
pub(crate) fn kill_all_as_vm_uid(uid: u32) -> std::io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if !is_vm_uid(uid) || unsafe { libc::geteuid() } != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("uid {uid} is not a per-VM uid this process may sweep"),
        ));
    }
    for _ in 0..8 {
        // An exited VMM this process has not reaped yet still counts as one.
        reap_vm_children();
        if !uid_has_processes(uid)? {
            return Ok(());
        }
        // SAFETY: the child calls only raw system calls (no allocation, no
        // locks) before it exits, so forking a multithreaded process is safe.
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if child == 0 {
            // SAFETY: raw system calls in the forked child, then _exit.
            unsafe {
                let gid = uid as libc::gid_t;
                let dropped =
                    libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()) == 0
                        && libc::syscall(libc::SYS_setresgid, gid, gid, gid) == 0
                        && libc::syscall(libc::SYS_setresuid, uid, uid, uid) == 0;
                if !dropped {
                    libc::_exit(1);
                }
                libc::syscall(libc::SYS_kill, -1, libc::SIGKILL);
                libc::_exit(0);
            }
        }
        let mut status = 0;
        loop {
            // SAFETY: waits for the child forked above.
            let waited = unsafe { libc::waitpid(child, &mut status, 0) };
            if waited == child {
                break;
            }
            if waited < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            return Err(std::io::Error::other(format!(
                "could not take uid {uid} to sweep its processes"
            )));
        }
        // the killed processes leave the task list once reaped
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if uid_has_processes(uid)? {
        return Err(std::io::Error::other(format!(
            "processes running as uid {uid} remain after the sweep"
        )));
    }
    Ok(())
}

/// The root-owned record of the VMMs launched as each per-VM uid, in the uid
/// registry: `vmms/<uid>.lock`, held shared by a launch from before it spawns
/// its VMM until that VMM is recorded, and exclusively by a sweep while it
/// decides and kills; and `vmms/<uid>/<pid>-<start time>`, one per VMM
/// spawned. A VMM is recorded the moment it is spawned, before it runs as the
/// uid and long before any database record names its pid, so a sweep for one
/// machine never takes a sibling that shares the uid (a branch of the same
/// source) for a leftover while that sibling boots.
#[cfg(target_os = "linux")]
fn vm_uid_launch_dir(registry_dir: &std::path::Path) -> std::path::PathBuf {
    registry_dir.join("vmms")
}

#[cfg(target_os = "linux")]
fn lock_vm_uid_launches(
    registry_dir: &std::path::Path,
    uid: u32,
    operation: libc::c_int,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = vm_uid_launch_dir(registry_dir);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(format!("{uid}.lock")))?;
    loop {
        // SAFETY: a live descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Hold off sweeps of per-VM uid `uid` while a VMM is spawned as it; record
/// the VMM with [`record_vm_uid_launch`] before dropping the guard.
#[cfg(target_os = "linux")]
pub(crate) fn begin_vm_uid_launch(
    registry_dir: &std::path::Path,
    uid: u32,
) -> std::io::Result<std::fs::File> {
    lock_vm_uid_launches(registry_dir, uid, libc::LOCK_SH)
}

/// Record VMM `pid`, just spawned to run as per-VM uid `uid`.
#[cfg(target_os = "linux")]
pub(crate) fn record_vm_uid_launch(registry_dir: &std::path::Path, uid: u32, pid: Pid) {
    let Some(start) = process_start_time(pid) else {
        return;
    };
    let dir = vm_uid_launch_dir(registry_dir).join(uid.to_string());
    let made = std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(dir.join(format!("{pid}-{start}")), b""));
    if let Err(error) = made {
        tracing::warn!(uid, pid, %error, "could not record a VMM launched as its machine's uid");
    }
}

/// Whether a VMM recorded as launched as `uid` ([`record_vm_uid_launch`]) is
/// still that process. Records of processes gone are dropped.
#[cfg(target_os = "linux")]
fn vm_uid_has_recorded_vmm(registry_dir: &std::path::Path, uid: u32) -> bool {
    let dir = vm_uid_launch_dir(registry_dir).join(uid.to_string());
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return false;
    };
    let mut live = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let identity = name.to_str().and_then(|name| {
            let (pid, start) = name.split_once('-')?;
            Some((pid.parse::<Pid>().ok()?, start.parse::<u64>().ok()?))
        });
        match identity {
            Some((pid, start)) if is_our_process(pid, Some(start)) => live = true,
            _ => {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    live
}

/// Kill every process running as per-VM uid `uid` ([`kill_all_as_vm_uid`])
/// unless a VMM launched as it still runs ([`record_vm_uid_launch`]) or
/// `shared` says another machine's does. Launches of the uid wait while this
/// decides and kills. Returns whether it swept.
#[cfg(target_os = "linux")]
pub(crate) fn sweep_vm_uid(
    registry_dir: &std::path::Path,
    uid: u32,
    shared: impl FnOnce() -> bool,
) -> std::io::Result<bool> {
    let _guard = lock_vm_uid_launches(registry_dir, uid, libc::LOCK_EX)?;
    if vm_uid_has_recorded_vmm(registry_dir, uid) || shared() {
        return Ok(false);
    }
    kill_all_as_vm_uid(uid)?;
    Ok(true)
}

/// Whether per-VM uid isolation applies here: the launcher is privileged (so it
/// can chown + setuid) and the operator hasn't opted out with
/// `SMOLVM_VM_UID_DROP=off`.
#[cfg(target_os = "linux")]
pub fn vm_uid_drop_active() -> bool {
    let is_root = unsafe { libc::geteuid() } == 0;
    let opted_out =
        std::env::var_os("SMOLVM_VM_UID_DROP").as_deref() == Some(std::ffi::OsStr::new("off"));
    is_root && !opted_out
}

/// No-op where the uid drop isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn vm_uid_drop_active() -> bool {
    false
}

#[cfg(unix)]
static EXPLICIT_DATA_ROOT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether the user named the data root (`--state-dir` or `SMOLVM_DATA_DIR`),
/// as opposed to smolvm using or choosing its default one. Such a run sits
/// beside the default install and must leave the user's own setup alone.
#[cfg(unix)]
pub fn data_root_is_explicit() -> bool {
    EXPLICIT_DATA_ROOT.get().copied().unwrap_or(false)
}

/// Relocate all smolvm state under `root`, without consulting the environment.
/// Embedded callers use this to select a data directory through their own API.
/// Must be called before the embedded runtime and other worker threads start.
#[cfg(unix)]
pub fn apply_data_root(root: &std::path::Path) {
    EXPLICIT_DATA_ROOT.get_or_init(|| true);
    // Boot helpers must inherit the HOME selected here, not an unrelated root.
    std::env::remove_var("SMOLVM_DATA_DIR");
    apply_data_root_inner(root);
}

#[cfg(unix)]
/// Relocate all smolvm state under a single system data root by pointing `HOME`
/// at it before any path is computed — every `smolvm_paths::`-derived path (VM dirs,
/// agent rootfs, templates, server DB) follows. This is what lets per-VM uid
/// isolation's dropped uids traverse to their data (an XDG-under-a-700-home
/// layout can't). `SMOLVM_DATA_DIR` is honored for **every** command (so the CLI
/// and serve agree); `allow_auto` additionally defaults to `/var/lib/smolvm` when
/// privileged with the uid drop active and no XDG override (serve only — a
/// one-off root CLI invocation shouldn't silently switch roots). Must be called
/// single-threaded, before the tokio runtime, so `set_var` is safe.
pub fn apply_system_data_root(allow_auto: bool) {
    // Only the first pass sees what the user asked for: a later one (serve
    // runs its own) finds the variable this function set itself.
    EXPLICIT_DATA_ROOT.get_or_init(|| std::env::var_os("SMOLVM_DATA_DIR").is_some());
    #[cfg(target_os = "linux")]
    let overlay_root = overlay_workspace_root();
    #[cfg(not(target_os = "linux"))]
    let overlay_root: Option<std::path::PathBuf> = None;
    let root = if let Some(explicit) = std::env::var_os("SMOLVM_DATA_DIR") {
        std::path::PathBuf::from(explicit)
    } else if let Some(workspace_root) = overlay_root {
        // Name the choice so a second pass (`serve` runs one of its own, after
        // HOME has already moved off overlayfs) and every child keep this root
        // instead of falling through to /var/lib/smolvm.
        std::env::set_var("SMOLVM_DATA_DIR", &workspace_root);
        workspace_root
    } else if allow_auto
        && vm_uid_drop_active()
        && std::env::var_os("XDG_CACHE_HOME").is_none()
        && std::env::var_os("XDG_DATA_HOME").is_none()
    {
        std::path::PathBuf::from("/var/lib/smolvm")
    } else {
        return;
    };
    apply_data_root_inner(&root);
}

#[cfg(unix)]
fn apply_data_root_inner(root: &std::path::Path) {
    // Relocating HOME also relocates the fallback agent rootfs path. Preserve
    // the installed rootfs for explicit SMOLVM_DATA_DIR and serve's /var/lib
    // default, just as we do for the overlayfs workspace default.
    let carry_rootfs_from = installed_agent_rootfs();
    match std::fs::create_dir_all(root) {
        Ok(()) => {
            use std::os::unix::fs::PermissionsExt;
            // 0755 so dropped VMM uids can traverse to their data.
            let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755));
        }
        Err(e) => {
            tracing::warn!(root = %root.display(), error = %e, "failed to create smolvm data root")
        }
    }
    // Registry auth (crane/docker) falls back to `$HOME/.docker`, which we're about
    // to move off the operator's real home — pin DOCKER_CONFIG to the ORIGINAL
    // `~/.docker` (if it exists and the operator hasn't set DOCKER_CONFIG) so
    // private image pulls keep finding their credentials after the relocation.
    if std::env::var_os("DOCKER_CONFIG").is_none() {
        if let Some(dir) = smolvm_paths::home_dir()
            .map(|h| h.join(".docker"))
            .filter(|d| d.is_dir())
        {
            std::env::set_var("DOCKER_CONFIG", dir);
        }
    }
    std::env::set_var("HOME", root);
    std::env::remove_var("XDG_CACHE_HOME");
    std::env::remove_var("XDG_DATA_HOME");
    std::env::remove_var("XDG_CONFIG_HOME");
    // Resolved after HOME moved, so it is the relocated data dir on every OS.
    let rootfs_dst = smolvm_paths::data_local_dir().map(|d| d.join("smolvm/agent-rootfs"));
    if let (Some(src), Some(dst)) = (carry_rootfs_from, rootfs_dst) {
        if src != dst {
            if let Err(e) = sync_agent_rootfs(&src, &dst) {
                eprintln!(
                    "warning: could not copy the agent rootfs from {} to {}: {e}",
                    src.display(),
                    dst.display()
                );
            }
        }
    }
    tracing::info!(data_root = %root.display(), "smolvm state rooted at a system data dir");
}

/// `statfs` magic numbers for the filesystems this decision distinguishes.
#[cfg(target_os = "linux")]
const OVERLAYFS_MAGIC: i64 = 0x794c_7630;

/// The filesystem type under `path`, as its `statfs` magic number.
#[cfg(target_os = "linux")]
fn fs_magic(path: &std::path::Path) -> Option<i64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0).then_some(st.f_type as i64)
}

/// Where smolvm keeps its state when the default would sit on overlayfs.
///
/// Per-VM uid isolation presents each VM's backing store through an idmapped
/// mount, which overlayfs cannot back, so with a home on overlayfs every boot
/// failed with `EINVAL`. That is the case inside a smol machine, whose root is
/// an overlay over the image; its `/workspace` disk is a real filesystem, so
/// state goes there. An explicit `XDG_*` choice is left alone.
#[cfg(target_os = "linux")]
fn overlay_workspace_root() -> Option<std::path::PathBuf> {
    if !vm_uid_drop_active()
        || std::env::var_os("XDG_CACHE_HOME").is_some()
        || std::env::var_os("XDG_DATA_HOME").is_some()
    {
        return None;
    }
    let home = smolvm_paths::home_dir()?;
    let workspace = std::path::Path::new("/workspace");
    choose_workspace_root(
        fs_magic(&home),
        workspace.is_dir().then(|| fs_magic(workspace)).flatten(),
    )
    .then(|| workspace.join(".smolvm"))
}

/// The rule behind [`overlay_workspace_root`], apart from the filesystem probes.
#[cfg(target_os = "linux")]
fn choose_workspace_root(home_fs: Option<i64>, workspace_fs: Option<i64>) -> bool {
    home_fs == Some(OVERLAYFS_MAGIC) && workspace_fs.is_some_and(|fs| fs != OVERLAYFS_MAGIC)
}

/// The agent rootfs the installer put in the data dir, when nothing else names one.
#[cfg(unix)]
fn installed_agent_rootfs() -> Option<std::path::PathBuf> {
    if std::env::var_os("SMOLVM_AGENT_ROOTFS").is_some()
        || crate::embedded::bundle::agent_rootfs_tar().is_some()
    {
        return None;
    }
    smolvm_paths::data_local_dir()
        .map(|d| d.join("smolvm/agent-rootfs"))
        .filter(|d| d.is_dir())
}

/// Copy the agent rootfs to `dst` unless the copy there is already current.
/// The agent binary's size and mtime stand for its version: `cp -a` keeps both,
/// and an upgrade replaces the binary, so a stale copy is replaced too.
#[cfg(unix)]
fn sync_agent_rootfs(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let parent = dst
        .parent()
        .ok_or_else(|| std::io::Error::other("rootfs has no parent"))?;
    std::fs::create_dir_all(parent)?;
    // Multiple CLI invocations may relocate the same rootfs concurrently.
    // Keep the version check and replacement under a cross-process lock.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(parent.join(".agent-rootfs.lock"))?;
    loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    let stamp = |root: &std::path::Path| {
        std::fs::metadata(root.join("usr/local/bin/smolvm-agent"))
            .ok()
            .map(|m| (m.len(), m.modified().ok()))
    };
    if stamp(dst).is_some() && stamp(dst) == stamp(src) {
        return Ok(());
    }
    let staging = parent.join(".agent-rootfs.new");
    let _ = std::fs::remove_dir_all(&staging);
    let status = std::process::Command::new("cp")
        .arg("-a")
        .arg(src)
        .arg(&staging)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("cp -a exited with {status}")));
    }
    let _ = std::fs::remove_dir_all(dst);
    std::fs::rename(&staging, dst)
}

/// Select an explicit data root for an embedded caller without reading its
/// environment. Windows shares the choice with children through the paths library.
#[cfg(not(unix))]
pub fn apply_data_root(root: &std::path::Path) {
    std::env::set_var("SMOLVM_DATA_DIR", root);
    apply_system_data_root(false);
}

/// Windows state directories are resolved by the shared paths library; make
/// the inherited root absolute before a child can start in another directory.
#[cfg(not(unix))]
pub fn apply_system_data_root(_allow_auto: bool) {
    let Some(root) = std::env::var_os("SMOLVM_DATA_DIR") else {
        return;
    };
    if let Ok(root) = std::path::absolute(root) {
        std::env::set_var("SMOLVM_DATA_DIR", root);
    }
    if std::env::var_os("DOCKER_CONFIG").is_none() {
        if let Some(dir) = smolvm_paths::user_home_dir()
            .map(|h| h.join(".docker"))
            .filter(|d| d.is_dir())
        {
            std::env::set_var("DOCKER_CONFIG", dir);
        }
    }
}

/// Per-VM uid isolation needs every ancestor of the data root to be traversable
/// (others-execute) by the drop uid, or the dropped VMM can't reach its own
/// files (it fails with a cryptic readiness timeout). Returns the first ancestor
/// of `path` (walking up) that a non-owner can't traverse, or `None` if the whole
/// chain is fine. `serve` uses it to warn the operator up front.
#[cfg(target_os = "linux")]
pub fn first_nontraversable_ancestor(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let mut cur = Some(path);
    while let Some(dir) = cur {
        if let Ok(meta) = std::fs::metadata(dir) {
            if meta.is_dir() && meta.permissions().mode() & 0o001 == 0 {
                return Some(dir.to_path_buf());
            }
        }
        cur = dir.parent();
    }
    None
}

/// No-op where the uid drop isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn first_nontraversable_ancestor(_path: &std::path::Path) -> Option<std::path::PathBuf> {
    None
}

/// The VM key recorded in registry marker `registry_dir/<uid>`, if present.
#[cfg(target_os = "linux")]
fn uid_marker_key(registry_dir: &std::path::Path, uid: u32) -> Option<String> {
    std::fs::read_to_string(registry_dir.join(uid.to_string()))
        .ok()
        .map(|s| s.trim().to_string())
}

/// The uid already registered to `vm_key` (scan), or `None` if unallocated.
#[cfg(target_os = "linux")]
fn registered_uid(registry_dir: &std::path::Path, vm_key: &str) -> Option<u32> {
    for e in std::fs::read_dir(registry_dir).ok()?.flatten() {
        let uid = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok());
        if let Some(uid) = uid {
            if uid_marker_key(registry_dir, uid).as_deref() == Some(vm_key) {
                return Some(uid);
            }
        }
    }
    None
}

/// Allocate a stable, **collision-free** unprivileged uid for the VM identified
/// by `vm_key` (its data-dir hash), recording the assignment in `registry_dir`
/// so no two live VMs ever share a uid. Idempotent — the same key returns the
/// same uid until [`free_vm_uid`] releases it; the result is cached in
/// `key_dir/.vm-uid` to skip the scan on restart. Claims the lowest free uid in
/// the reserved range atomically (`O_EXCL`) so concurrent boots can't collide.
#[cfg(target_os = "linux")]
pub fn allocate_vm_uid(
    registry_dir: &std::path::Path,
    key_dir: &std::path::Path,
    vm_key: &str,
) -> std::io::Result<u32> {
    let volumes = crate::api::handlers::volumes::volumes_base();
    let pods = std::path::Path::new(POD_SHARE_HOST_ROOT);
    allocate_vm_uid_unless(registry_dir, key_dir, vm_key, vm_uid_in_use(&volumes, pods))
}

/// Where the containerd shim keeps what it shares with each pod's machine, as
/// `<sandbox>/podshare/<container>`: a location of its own, as the engine
/// refuses to mount the OCI bundle's, under `/run/containerd`.
pub const POD_SHARE_HOST_ROOT: &str = "/var/lib/containerd-shim-smolvm";

/// The probe [`allocate_vm_uid`] puts to a free uid: whether a process still
/// runs as it ([`uid_has_processes`]), or a node volume under `volumes` or a
/// pod's files under `pods` still belong to it ([`node_volume_owners`] and
/// [`pod_share_owners`], read once, when first needed).
#[cfg(target_os = "linux")]
fn vm_uid_in_use<'a>(
    volumes: &'a std::path::Path,
    pods: &'a std::path::Path,
) -> impl FnMut(u32) -> std::io::Result<bool> + 'a {
    let mut file_owners = None;
    move |uid| {
        if uid_has_processes(uid)? {
            return Ok(true);
        }
        if file_owners.is_none() {
            let mut owners = node_volume_owners(volumes)?;
            owners.extend(pod_share_owners(pods)?);
            file_owners = Some(owners);
        }
        Ok(file_owners
            .as_ref()
            .is_some_and(|owners| owners.contains(&uid)))
    }
}

/// The uids that own the copies of a pod's volumes, Secrets among them, that
/// the containerd shim made under `pods`: `<sandbox>/podshare/<container>/mounts`,
/// every directory above which is root's. A share goes with its sandbox, but
/// only after the machine, and one whose shim or node died first stays: the
/// next pod given that uid could read it.
#[cfg(target_os = "linux")]
fn pod_share_owners(pods: &std::path::Path) -> std::io::Result<std::collections::HashSet<u32>> {
    use std::os::unix::fs::MetadataExt;
    // Gone, or never made: a sandbox deleted meanwhile, a node without pods.
    let missing = |error: &std::io::Error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
    };
    let list = |dir: &std::path::Path| -> std::io::Result<Vec<std::path::PathBuf>> {
        match std::fs::read_dir(dir) {
            Ok(entries) => entries.map(|entry| Ok(entry?.path())).collect(),
            Err(error) if missing(&error) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    };
    let mut owners = std::collections::HashSet::new();
    for sandbox in list(pods)? {
        for container in list(&sandbox.join("podshare"))? {
            match std::fs::symlink_metadata(container.join("mounts")) {
                Ok(metadata) => {
                    owners.insert(metadata.uid());
                }
                Err(error) if missing(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(owners)
}

/// The uids that own a node volume, a directory directly under `volumes`. A
/// volume is handed to the uid of the machine that boots with it and outlives
/// that machine, so a uid freed with its machine is free only once no volume
/// is still its own (each was deleted, or handed to the next machine that
/// mounts it): the next machine given that uid would own the volume, and a
/// fork clone of it, which runs without Landlock, could read and write it.
#[cfg(target_os = "linux")]
fn node_volume_owners(
    volumes: &std::path::Path,
) -> std::io::Result<std::collections::HashSet<u32>> {
    use std::os::unix::fs::MetadataExt;
    let mut owners = std::collections::HashSet::new();
    let entries = match std::fs::read_dir(volumes) {
        Ok(entries) => entries,
        // no volume was ever provisioned on this node
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(owners),
        Err(e) => return Err(e),
    };
    for entry in entries {
        // the entry itself, never what a link there names
        match entry?.metadata() {
            Ok(metadata) => {
                owners.insert(metadata.uid());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // deleted meanwhile
            Err(e) => return Err(e),
        }
    }
    Ok(owners)
}

/// Whether any process runs as `uid`. A uid freed with its machine is free
/// only once nothing runs as it: a process a compromised VMM forked can
/// outlive the machine, and would own the next machine given that uid. Asks
/// the kernel (`getpriority(PRIO_USER)`, which answers `ESRCH` when no process
/// has the uid) rather than scanning `/proc`, which a process that keeps
/// re-forking can slip through.
#[cfg(target_os = "linux")]
fn uid_has_processes(uid: u32) -> std::io::Result<bool> {
    // SAFETY: errno is thread-local; getpriority only reads the task list.
    unsafe {
        *libc::__errno_location() = 0;
        let result = libc::getpriority(libc::PRIO_USER, uid);
        let errno = *libc::__errno_location();
        match (result, errno) {
            (-1, libc::ESRCH) => Ok(false),
            (-1, 0) | (_, 0) => Ok(true),
            (_, errno) => Err(std::io::Error::from_raw_os_error(errno)),
        }
    }
}

/// [`allocate_vm_uid`] with the probe that says whether a uid is still in use
/// by a process or a node volume.
#[cfg(target_os = "linux")]
fn allocate_vm_uid_unless(
    registry_dir: &std::path::Path,
    key_dir: &std::path::Path,
    vm_key: &str,
    mut in_use: impl FnMut(u32) -> std::io::Result<bool>,
) -> std::io::Result<u32> {
    std::fs::create_dir_all(registry_dir)?;
    let _registry_lock = lock_uid_registry(registry_dir)?;
    let cache = key_dir.join(".vm-uid");
    // Fast path: a cached uid whose marker still belongs to us. The cache is
    // in the machine's directory, which its VMM's user owns: it is read and
    // written never through a link ([`read_uid_cache`]), and only a uid the
    // root-owned registry assigns to this machine is taken from it.
    if let Some(uid) = read_uid_cache(&cache) {
        if uid_marker_key(registry_dir, uid).as_deref() == Some(vm_key) {
            return Ok(uid);
        }
    }
    // Registered under our key already (cache lost)?
    if let Some(uid) = registered_uid(registry_dir, vm_key) {
        let _ = crate::nofollow::replace_file(&cache, uid.to_string().as_bytes(), 0o644);
        return Ok(uid);
    }
    // Claim the lowest free uid atomically. A uid whose marker points at a VM
    // whose data dir is gone is STALE — a delete path that didn't free it, or a
    // crash — so reclaim it. This makes the registry self-healing across every
    // delete path (no leak even if some path forgets to call `free_vm_uid`). The
    // VM data dirs are the registry's sibling (`<…>/smolvm/uids` ⇄ `…/vms`); a
    // marker only exists after its VM's data dir was created, so "marker present
    // but data dir absent" reliably means deleted, never mid-boot.
    let vms_dir = registry_dir.parent().map(|p| p.join("vms"));
    for uid in VM_UID_BASE..VM_UID_BASE.saturating_add(VM_UID_SPAN) {
        let marker = registry_dir.join(uid.to_string());
        if let Some(key) = uid_marker_key(registry_dir, uid) {
            let live = vms_dir
                .as_ref()
                .map(|v| v.join(&key).exists())
                .unwrap_or(true);
            if live {
                continue; // held by a live VM
            }
            let _ = std::fs::remove_file(&marker); // stale → reclaim below
        }
        // a process left running as the uid would own the machine given it,
        // and that machine would own a node volume left belonging to the uid
        if in_use(uid)? {
            continue;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(vm_key.as_bytes())?;
                let _ = crate::nofollow::replace_file(&cache, uid.to_string().as_bytes(), 0o644);
                return Ok(uid);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue, // raced
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("per-VM uid range exhausted"))
}

/// Release the uid registered to the VM at `key_dir` (on VM delete) so it can be
/// reused. No-op if the VM had no uid (drop inactive, or a fork clone — which
/// shares its golden's uid and never claims its own). Linux-only.
#[cfg(target_os = "linux")]
pub fn free_vm_uid(registry_dir: &std::path::Path, key_dir: &std::path::Path) {
    // Most unprivileged VMs never had an assigned uid or a registry directory.
    // Avoid a misleading lock warning when there is no allocation to release.
    // Callers release only after the VM has stopped.
    if !key_dir.join(".vm-uid").exists() {
        return;
    }
    let Ok(_registry_lock) = lock_uid_registry(registry_dir) else {
        tracing::warn!("unable to lock UID registry; retaining assignment");
        return;
    };
    if let Some(uid) = read_uid_cache(&key_dir.join(".vm-uid")) {
        if uid_marker_key(registry_dir, uid).as_deref()
            == key_dir.file_name().and_then(|name| name.to_str())
        {
            let _ = std::fs::remove_file(registry_dir.join(uid.to_string()));
        }
    }
}

/// The uid cached in a machine's `.vm-uid`, read as [`crate::nofollow`] reads
/// a file in a directory another user controls: no link, no FIFO, a few bytes.
#[cfg(target_os = "linux")]
fn read_uid_cache(cache: &std::path::Path) -> Option<u32> {
    let bytes = crate::nofollow::read_file(cache, 32).ok()?;
    std::str::from_utf8(&bytes).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn lock_uid_registry(registry_dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(registry_dir.join(".allocation.lock"))?;
    loop {
        // Hold one transaction across lookup, claim, cache update and release.
        // O_EXCL alone only makes UIDs unique, not assignments per machine.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// No-op where the uid drop isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn free_vm_uid(_registry_dir: &std::path::Path, _key_dir: &std::path::Path) {}

/// Find the registered owner of a directory's existing VM identity.
#[cfg(target_os = "linux")]
fn shared_uid_owner_dir(
    registry_dir: &std::path::Path,
    directory: &std::path::Path,
    uid: u32,
) -> std::io::Result<std::path::PathBuf> {
    if !(VM_UID_BASE..VM_UID_BASE.saturating_add(VM_UID_SPAN)).contains(&uid) {
        // A directory not yet assigned a VM uid follows normal allocation.
        return Ok(directory.to_path_buf());
    }
    let key = uid_marker_key(registry_dir, uid).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "shared VM directory {} has UID {uid} without a registered owner",
                directory.display()
            ),
        )
    })?;
    let mut components = std::path::Path::new(&key).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "shared VM UID registry contains an invalid owner key",
        ));
    }
    let owner = registry_dir
        .parent()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UID registry has no parent",
            )
        })?
        .join("vms")
        .join(key);
    if !owner.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("registered owner of shared VM UID {uid} no longer exists"),
        ));
    }
    Ok(owner)
}

/// The directory whose name keys a VM's uid allocation. A live-fork snapshot
/// sits two levels inside its golden's data dir, so a clone keys on the golden.
/// A restore's one-shot checkpoint sits inside the VM's own data dir, so its
/// grandparent is the shared `vms` directory, never an owner.
#[cfg(target_os = "linux")]
fn vm_uid_key_dir<'a>(
    data_dir: &'a std::path::Path,
    snapshot_dir: Option<&'a std::path::Path>,
    shared_owner: Option<&'a std::path::Path>,
) -> &'a std::path::Path {
    match (shared_owner, snapshot_dir) {
        (Some(owner), _) => owner,
        (None, Some(snap)) if !snap.starts_with(data_dir) => {
            snap.parent().and_then(|p| p.parent()).unwrap_or(data_dir)
        }
        _ => data_dir,
    }
}

/// Allocate a VM identity, or borrow its snapshot/source directory's identity.
/// Returns `None` when UID isolation is inactive; allocation errors must fail
/// closed. Borrowers resolve to the registered owner, including when their
/// source is itself a clone, and never claim or free an identity of their own.
#[cfg(target_os = "linux")]
pub fn vm_drop_ids(
    registry_dir: &std::path::Path,
    data_dir: &std::path::Path,
    snapshot_dir: Option<&std::path::Path>,
    share_uid_with: Option<&std::path::Path>,
) -> Option<std::io::Result<(u32, u32)>> {
    if !vm_uid_drop_active() {
        return None;
    }
    // A clone borrows its parent's uid and has no allocation of its own.
    // Allocating against that clone's key would create a different identity
    // for a helper that needs to read the clone's existing 0700 directory.
    let shared_owner = match share_uid_with {
        Some(directory) => {
            use std::os::unix::fs::MetadataExt;
            match std::fs::metadata(directory)
                .and_then(|metadata| shared_uid_owner_dir(registry_dir, directory, metadata.uid()))
            {
                Ok(owner) => Some(owner),
                Err(error) => return Some(Err(error)),
            }
        }
        None => None,
    };
    let key_dir = vm_uid_key_dir(data_dir, snapshot_dir, shared_owner.as_deref());
    let Some(vm_key) = key_dir.file_name().and_then(|n| n.to_str()) else {
        return Some(Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "VM data dir name is not valid UTF-8",
        )));
    };
    Some(allocate_vm_uid(registry_dir, key_dir, vm_key).map(|uid| (uid, uid)))
}

/// No-op where the uid drop isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn vm_drop_ids(
    _registry_dir: &std::path::Path,
    _data_dir: &std::path::Path,
    _snapshot_dir: Option<&std::path::Path>,
    _share_uid_with: Option<&std::path::Path>,
) -> Option<std::io::Result<(u32, u32)>> {
    None
}

/// Add others-execute to `dir` and every ancestor that lacks it, so a dropped
/// VMM uid can traverse to it. Execute-only (no read): traversal works but the
/// dirs can't be listed and file contents stay governed by their own perms.
/// Used under uid isolation for the data/rootfs/template path chains. Idempotent,
/// best-effort. Linux-only.
#[cfg(target_os = "linux")]
pub fn ensure_traversable(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::metadata(d) {
            let mode = meta.permissions().mode();
            if meta.is_dir() && mode & 0o001 == 0 {
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode | 0o001));
            }
        }
        cur = d.parent();
    }
}

/// No-op where the uid drop isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn ensure_traversable(_dir: &std::path::Path) {}

/// Recursively `lchown` `path` to `(uid, gid)` (symlinks not followed), preserving
/// root-owned mode-0444 data as immutable shared input. Used by
/// the privileged launcher to hand a VM's data dir + disks + sockets to the uid
/// its VMM will drop to. Linux-only; the caller is root.
#[cfg(target_os = "linux")]
pub fn chown_tree(path: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
    chown_tree_except(path, uid, gid, &[])
}

#[cfg(target_os = "linux")]
const CHECKPOINT_BACKING_XATTR: &[u8] = b"user.smolvm.immutable-checkpoint-backing\0";

/// Only a backing the privileged launcher keeps outside VMM ownership may
/// be reused by a pause. A read-only mode alone does not establish that.
#[cfg(target_os = "linux")]
pub(crate) fn is_checkpoint_backing(file: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !vm_uid_drop_active() || !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o444
    {
        return false;
    }
    let mut marker = [0u8; 1];
    // SAFETY: the descriptor, terminated name and output buffer live through the call.
    let length = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            CHECKPOINT_BACKING_XATTR.as_ptr().cast(),
            marker.as_mut_ptr().cast(),
            marker.len(),
        )
    };
    length == 1 && marker == *b"1"
}

/// Tag only verified, service-owned backing files. Unsupported filesystems
/// retain the private-copy path rather than relying on a permission convention.
#[cfg(target_os = "linux")]
pub(crate) fn mark_checkpoint_backing(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    // The descriptor and both byte slices remain live for this syscall.
    let result = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            CHECKPOINT_BACKING_XATTR.as_ptr().cast(),
            b"1".as_ptr().cast(),
            1,
            0,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EPERM | libc::ENOSYS)
    ) {
        return Ok(false);
    }
    Err(error)
}

/// Hand `path` and everything under it to `(uid, gid)`, except what is in
/// `excluded` (and everything below it).
///
/// The tree may already belong to the VM's uid (every launch after the
/// first), whose VMM could be swapping entries for links while root walks it.
/// So each directory is opened without following links, and every child
/// is inspected and chowned relative to that open directory, never by a path
/// a link could redirect; a directory replaced by a link is not entered.
///
/// A directory changes hands after everything in it, and `path` itself last:
/// a walk that failed leaves `path` with its old owner, so a caller that
/// skips a tree its uid already owns repeats the walk instead.
#[cfg(target_os = "linux")]
pub(crate) fn chown_tree_except(
    path: &std::path::Path,
    uid: u32,
    gid: u32,
    excluded: &[&std::path::Path],
) -> std::io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    if excluded.contains(&path) {
        return Ok(());
    }
    let parent = path.parent().unwrap_or(std::path::Path::new("/"));
    let name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    let c = std::ffi::CString::new(parent.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: c is a valid C string; the descriptor is owned below.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd was just opened and is owned here.
    let parent_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if name.is_empty() {
        return chown_children(parent_fd, parent, uid, gid, excluded).map(drop);
    }
    if !chown_entry(parent_fd.as_raw_fd(), &name, uid, gid)? {
        return Ok(());
    }
    let Some(root) = open_dir_at(parent_fd.as_raw_fd(), &name)? else {
        return Ok(());
    };
    let root = chown_children(root, path, uid, gid, excluded)?;
    std::os::unix::fs::fchown(&root, Some(uid), Some(gid))
}

/// Chown one entry of the open directory `dir` (named `name`), unless it is a
/// directory: that is reported (`true`) for the caller to enter, and changes
/// hands once everything in it has.
#[cfg(target_os = "linux")]
fn chown_entry(
    dir: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
    uid: u32,
    gid: u32,
) -> std::io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(name.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open, c a valid C string, st a valid out-pointer.
    if unsafe { libc::fstatat(dir, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFDIR {
        return Ok(true);
    }
    // Service-owned immutable data may be shared by several restored VMs.
    // Transferring its ownership would let one VM chmod a sibling's backing.
    // Do not key this on link count: cache eviction/publication can change it.
    if kind == libc::S_IFREG && st.st_uid == 0 && st.st_mode & 0o7777 == 0o444 {
        let mut marker = [0_u8; 1];
        // Read through the open directory, without following a link at the
        // name. Only explicitly tagged, root-owned immutable files keep
        // shared ownership; other read-only files get the machine's owner.
        let anchored = std::ffi::CString::new(
            [format!("/proc/self/fd/{dir}/").as_bytes(), name.as_bytes()].concat(),
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // SAFETY: valid C strings and buffer.
        let length = unsafe {
            libc::lgetxattr(
                anchored.as_ptr(),
                CHECKPOINT_BACKING_XATTR.as_ptr().cast(),
                marker.as_mut_ptr().cast(),
                marker.len(),
            )
        };
        if length == 1 && marker == *b"1" {
            return Ok(false);
        }
        if length < 0 {
            let error = std::io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
                return Err(error);
            }
        }
    }
    // SAFETY: dir is open and c a valid C string.
    if unsafe { libc::fchownat(dir, c.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(false)
}

/// Open the directory `name` of the open directory `dir` without following a
/// link; `None` when the name is not, or no longer, a directory.
#[cfg(target_os = "linux")]
fn open_dir_at(
    dir: std::os::fd::RawFd,
    name: &std::ffi::OsStr,
) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(name.as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: dir is open and c a valid C string.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        // replaced by a link (or a file) since it was inspected: not entered
        if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: fd was just opened and is owned here.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// A directory [`chown_children`] has listed and not yet finished.
#[cfg(target_os = "linux")]
struct ChownLevel {
    /// Its device and inode, to know it again when coming back up to it.
    id: (libc::dev_t, libc::ino_t),
    /// Where it is, kept only while something in `excluded` may be below it.
    path: Option<std::path::PathBuf>,
    /// Its subdirectories that are still to be entered.
    pending: Vec<std::ffi::OsString>,
}

/// Chown every entry of the open directory `dir` (at `path`, when something
/// in `excluded` may be below it) that is not a directory, and list the ones
/// that are.
#[cfg(target_os = "linux")]
fn chown_level(
    dir: &std::os::fd::OwnedFd,
    path: Option<std::path::PathBuf>,
    uid: u32,
    gid: u32,
    excluded: &[&std::path::Path],
) -> std::io::Result<ChownLevel> {
    use std::os::fd::AsRawFd;
    let id = dir_id(dir)?;
    let path = path.filter(|path| excluded.iter().any(|e| e.starts_with(path)));
    let mut pending = Vec::new();
    // Listed through the open directory itself, not its name.
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let name = entry?.file_name();
        if let Some(path) = &path {
            if excluded.contains(&path.join(&name).as_path()) {
                continue;
            }
        }
        if chown_entry(dir.as_raw_fd(), &name, uid, gid)? {
            pending.push(name);
        }
    }
    Ok(ChownLevel { id, path, pending })
}

/// The device and inode of an open directory.
#[cfg(target_os = "linux")]
fn dir_id(dir: &std::os::fd::OwnedFd) -> std::io::Result<(libc::dev_t, libc::ino_t)> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir is open and st a valid out-pointer.
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((st.st_dev, st.st_ino))
}

/// Chown everything under the open directory `dir`, which is at `path`, but
/// not `dir` itself, which is returned for the caller to finish with.
///
/// Whoever wrote the tree chose how deep it is: a guest nests a node volume
/// as far as it likes with `mkdir d && cd d` in a loop. So the walk does not
/// recurse and holds one directory open at a time; what it keeps per level
/// (the subdirectories still to enter) is on the heap. It returns to a parent
/// through `..`, which the tree's owner can point elsewhere by moving the
/// directory: the parent is only walked on when it is the directory that was
/// left, by device and inode.
#[cfg(target_os = "linux")]
fn chown_children(
    mut dir: std::os::fd::OwnedFd,
    path: &std::path::Path,
    uid: u32,
    gid: u32,
    excluded: &[&std::path::Path],
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd;
    let mut levels = vec![chown_level(
        &dir,
        Some(path.to_path_buf()),
        uid,
        gid,
        excluded,
    )?];
    while let Some(level) = levels.last_mut() {
        if let Some(name) = level.pending.pop() {
            let Some(child) = open_dir_at(dir.as_raw_fd(), &name)? else {
                continue;
            };
            let below = level.path.as_ref().map(|path| path.join(&name));
            levels.push(chown_level(&child, below, uid, gid, excluded)?);
            dir = child;
            continue;
        }
        // Everything in `dir` is done: it changes hands through its own
        // descriptor, and the walk goes back up.
        levels.pop();
        let Some(parent) = levels.last() else {
            break;
        };
        std::os::unix::fs::fchown(&dir, Some(uid), Some(gid))?;
        match open_dir_at(dir.as_raw_fd(), std::ffi::OsStr::new(".."))? {
            Some(above) if dir_id(&above)? == parent.id => dir = above,
            _ => {
                return Err(std::io::Error::other(
                    "a directory was moved while its ownership was being changed",
                ));
            }
        }
    }
    Ok(dir)
}

/// No-op where chown isn't applicable (macOS dev).
#[cfg(not(target_os = "linux"))]
pub fn chown_tree(_path: &std::path::Path, _uid: u32, _gid: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn chown_tree_except(
    _: &std::path::Path,
    _: u32,
    _: u32,
    _: &[&std::path::Path],
) -> std::io::Result<()> {
    Ok(())
}

/// Build a user namespace whose single-entry uid/gid maps make on-disk id 0
/// appear as `(uid, gid)` *through an idmapped mount*, and return an fd to its
/// `/proc/<pid>/ns/user` (the open fd keeps the namespace alive after the helper
/// process exits).
///
/// Mechanics (validated against kernels 6.17/6.18): fork a helper that
/// `unshare(CLONE_NEWUSER)`s and blocks; the parent (still privileged) writes the
/// child's `uid_map`/`gid_map`. A map line is `<nsid> <hostid> <count>`, and an
/// idmapped mount treats the ON-DISK id as an nsid and maps it DOWN to a host
/// kuid — so to surface on-disk 0 as host `uid` we write `0 <uid> 1` (NOT
/// `<uid> 0 1`, which surfaces the overflow uid and denies every read). The
/// parent MUST wait until the child is inside the new userns before writing the
/// maps (a two-pipe handshake), or the write races the `unshare` and fails EPERM.
/// `setgroups` is denied before `gid_map` (required to write a gid map).
#[cfg(target_os = "linux")]
fn make_idmap_userns(uid: u32, gid: u32) -> std::io::Result<libc::c_int> {
    let errno = || std::io::Error::last_os_error();
    // ready: child -> parent (userns created); go: parent -> child (maps written).
    let mut ready = [-1i32; 2];
    let mut go = [-1i32; 2];
    if unsafe { libc::pipe(ready.as_mut_ptr()) } != 0 {
        return Err(errno());
    }
    if unsafe { libc::pipe(go.as_mut_ptr()) } != 0 {
        let e = errno();
        unsafe {
            libc::close(ready[0]);
            libc::close(ready[1]);
        }
        return Err(e);
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = errno();
        unsafe {
            libc::close(ready[0]);
            libc::close(ready[1]);
            libc::close(go[0]);
            libc::close(go[1]);
        }
        return Err(e);
    }
    if pid == 0 {
        // CHILD: async-signal-safe calls only (post-fork in a possibly threaded
        // process). Become a fresh userns, signal the parent, block until the maps
        // are written, then exit — the parent's open ns fd keeps the userns alive.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            unsafe { libc::_exit(1) };
        }
        let sig: [u8; 1] = *b"r";
        unsafe {
            libc::write(ready[1], sig.as_ptr() as *const libc::c_void, 1);
        }
        let mut got = 0u8;
        unsafe {
            libc::read(go[0], &mut got as *mut u8 as *mut libc::c_void, 1);
            libc::_exit(0);
        }
    }

    // PARENT. Close the ends we don't use, then wait for the child's "ready".
    unsafe {
        libc::close(ready[1]);
        libc::close(go[0]);
    }
    let mut got = 0u8;
    let _ = unsafe { libc::read(ready[0], &mut got as *mut u8 as *mut libc::c_void, 1) };

    // Write the maps from the privileged parent. A single entry mapping host id
    // `uid`/`gid` is permitted via the ns-creator's CAP_SETUID/CAP_SETGID path.
    let finish = |result: std::io::Result<libc::c_int>| -> std::io::Result<libc::c_int> {
        let go_w: [u8; 1] = *b"x";
        unsafe {
            libc::write(go[1], go_w.as_ptr() as *const libc::c_void, 1);
            libc::close(go[1]);
            libc::close(ready[0]);
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
        }
        result
    };
    if let Err(e) = std::fs::write(format!("/proc/{pid}/uid_map"), format!("0 {uid} 1\n")) {
        return finish(Err(e));
    }
    // Must deny setgroups(2) before a gid_map may be written in a userns.
    let _ = std::fs::write(format!("/proc/{pid}/setgroups"), "deny");
    if let Err(e) = std::fs::write(format!("/proc/{pid}/gid_map"), format!("0 {gid} 1\n")) {
        return finish(Err(e));
    }
    let ns_path = std::ffi::CString::new(format!("/proc/{pid}/ns/user")).unwrap();
    let nsfd = unsafe { libc::open(ns_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if nsfd < 0 {
        return finish(Err(errno()));
    }
    finish(Ok(nsfd))
}

/// Present root-owned backing stores to one VMM with idmapped bind mounts.
/// The pack gets its writable per-VM mountpoint; a seed directory is mounted
/// over itself read-only. On-disk uid/gid 0 maps to the VMM's `(uid, gid)`,
/// while other host users and sibling VMMs cannot traverse the seed directory.
///
/// The mount is made in a fresh **private** mount namespace, so it is visible only
/// to this VMM process (and the libkrun threads it later spawns) and is torn down
/// automatically when the process exits — no teardown plumbing, no propagation to
/// the host or sibling VMs. MUST run while still privileged (CAP_SYS_ADMIN) and
/// BEFORE Landlock/seccomp/`drop_privileges`. Linux ≥ 5.12.
#[cfg(target_os = "linux")]
pub fn setup_private_idmap_mounts(
    pack: Option<(&std::path::Path, &std::path::Path)>,
    seed_dirs: &[std::path::PathBuf],
    kept_bases: &[std::path::PathBuf],
    uid: u32,
    gid: u32,
) -> std::io::Result<()> {
    let errno = || std::io::Error::last_os_error();

    // Our own mount namespace: the idmap mount lives and dies with this process.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(errno());
    }
    // Don't propagate mounts back into the host's mount namespace.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(errno());
    }

    crate::cache_volume::drop_others(kept_bases);

    let userns_fd = make_idmap_userns(uid, gid)?;
    let close_userns = || unsafe {
        libc::close(userns_fd);
    };

    let result = (|| {
        // Read-only like the seed: the shared pack serves every machine on the
        // node built on it, so one guest must never be able to change it for
        // the others. virtio-fs exports it read-only too; this holds even if
        // that ever regresses.
        if let Some((shared, target)) = pack {
            mount_idmapped(shared, target, userns_fd, true)?;
        }
        for seed_dir in seed_dirs {
            mount_idmapped(seed_dir, seed_dir, userns_fd, true)?;
        }
        Ok(())
    })();
    close_userns();
    result
}

/// Mount only the shared pack for a VMM that does not use an image seed.
/// Kept as the public pack-only entry point for existing callers.
#[cfg(target_os = "linux")]
pub fn setup_pack_idmap_mount(
    shared: &std::path::Path,
    target: &std::path::Path,
    uid: u32,
    gid: u32,
) -> std::io::Result<()> {
    setup_private_idmap_mounts(Some((shared, target)), &[], &[], uid, gid)
}

#[cfg(target_os = "linux")]
fn mount_idmapped(
    shared: &std::path::Path,
    target: &std::path::Path,
    userns_fd: libc::c_int,
    read_only: bool,
) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let errno = || std::io::Error::last_os_error();
    let shared_c = std::ffi::CString::new(shared.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let target_c = std::ffi::CString::new(target.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    // Clone the shared subtree into a detached mount object. mount_setattr's idmap
    // requires a freshly-cloned mount with no other users, which OPEN_TREE_CLONE
    // provides; AT_RECURSIVE covers any submounts.
    let open_flags: libc::c_uint = libc::OPEN_TREE_CLONE
        | libc::AT_RECURSIVE as libc::c_uint
        | libc::O_CLOEXEC as libc::c_uint;
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            shared_c.as_ptr(),
            open_flags,
        )
    } as libc::c_int;
    if tree < 0 {
        return Err(errno());
    }
    let close_tree = || unsafe {
        libc::close(tree);
    };

    // Attach the idmap (recursively) to the cloned tree.
    let mut attr: libc::mount_attr = unsafe { std::mem::zeroed() };
    attr.attr_set = libc::MOUNT_ATTR_IDMAP
        | if read_only {
            libc::MOUNT_ATTR_RDONLY
        } else {
            0
        };
    attr.userns_fd = userns_fd as u64;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree,
            c"".as_ptr(),
            (libc::AT_EMPTY_PATH | libc::AT_RECURSIVE) as libc::c_uint,
            &attr as *const libc::mount_attr,
            std::mem::size_of::<libc::mount_attr>() as libc::size_t,
        )
    };
    if rc != 0 {
        let e = errno();
        close_tree();
        return Err(e);
    }

    // Move the now-idmapped tree onto the per-VM mountpoint.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree,
            c"".as_ptr(),
            libc::AT_FDCWD,
            target_c.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    let result = if rc != 0 { Err(errno()) } else { Ok(()) };
    // The kernel holds its own references now; our fds are no longer needed.
    close_tree();
    result
}

/// A tmpfs of this process's own that holds at most a fixed amount, until it
/// is dropped. See [`private_tmpfs`].
#[cfg(target_os = "linux")]
pub struct PrivateTmpfs {
    /// The tmpfs's root directory, for this process and for any other that
    /// runs as the same user or as root.
    pub path: std::path::PathBuf,
    holder: libc::pid_t,
    /// The holder's stdin is the other end: it lets go of the tmpfs when this
    /// one is closed, by a drop or by the death of this process.
    owner: std::os::unix::net::UnixStream,
}

#[cfg(target_os = "linux")]
impl Drop for PrivateTmpfs {
    fn drop(&mut self) {
        let _ = self.owner.shutdown(std::net::Shutdown::Both);
        let mut status = 0;
        // SAFETY: reaps the holder this value started; a stale pid only errors.
        unsafe { libc::waitpid(self.holder, &mut status, 0) };
    }
}

/// Mount a tmpfs that holds at most `bytes` in at most `inodes` files.
///
/// A limit needs a filesystem of its own, and mounting one needs
/// CAP_SYS_ADMIN, which a VMM does not have. So a helper mounts it: directly
/// when it is privileged, otherwise in a user namespace of its own, where this
/// process's uid and gid are mapped to themselves, so the files belong to this
/// user either way. The mount is attached to no mount namespace. The host's
/// mount table never shows it; it is reached through the helper's descriptor,
/// `/proc/<helper>/fd/<n>`, and lives as long as that.
///
/// The helper then becomes `smolvm _tmpfs-holder`, which only waits for its
/// stdin to end. A fresh image holds nothing of this process's memory or
/// environment and is readable through `/proc` by its own user, which a VMM is
/// not ([`harden_self`]): the CUDA daemon of the same user has to open files
/// there.
///
/// Fails where the host allows neither mount (unprivileged user namespaces
/// turned off, or a sandbox already around this process); the caller then does
/// without rather than take a directory with no limit. Linux ≥ 5.2.
#[cfg(target_os = "linux")]
pub fn private_tmpfs(bytes: u64, inodes: u64) -> std::io::Result<PrivateTmpfs> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    // Everything the helper uses is made before the fork.
    let cstring = |bytes: Vec<u8>| {
        std::ffi::CString::new(bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
    };
    let size = cstring(bytes.to_string().into_bytes())?;
    let nr_inodes = cstring(inodes.to_string().into_bytes())?;
    let options = [
        (c"size", size.as_c_str()),
        (c"nr_inodes", nr_inodes.as_c_str()),
        (c"mode", c"0700"),
    ];
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");
    let (holder_exe, holder_argv) = tmpfs_holder_command()?;
    let (owner, holder_stdin) = UnixStream::pair()?;
    // Close-on-exec: the end of what the helper reports is the holder running.
    let (mut reports, report) = UnixStream::pair()?;

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if pid == 0 {
        // CHILD: async-signal-safe calls only (post-fork in a possibly threaded
        // process).
        let mounted = mount_detached_tmpfs(&options).or_else(|e| {
            if e.raw_os_error() != Some(libc::EPERM) {
                return Err(e);
            }
            // In a user namespace of its own this process may mount, once its
            // mount namespace belongs to that namespace too.
            unsafe {
                // After a uid drop the process is not dumpable and its
                // /proc/self files, the maps among them, are root's.
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            write_proc_self(c"/proc/self/uid_map", uid_map.as_bytes())?;
            // Must deny setgroups(2) before a gid_map may be written in a userns.
            let _ = write_proc_self(c"/proc/self/setgroups", b"deny");
            write_proc_self(c"/proc/self/gid_map", gid_map.as_bytes())?;
            mount_detached_tmpfs(&options)
        });
        let send = |error: i32, tmpfs: libc::c_int| unsafe {
            let message = [error, tmpfs];
            libc::write(report.as_raw_fd(), message.as_ptr().cast(), 8);
        };
        match mounted {
            Ok(tmpfs) => unsafe {
                send(0, tmpfs);
                // The holder gets the mount and the owner's socket as its
                // stdin, and nothing else this process had open.
                libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC);
                libc::dup2(holder_stdin.as_raw_fd(), 0);
                libc::fcntl(0, libc::F_SETFD, 0);
                libc::fcntl(tmpfs, libc::F_SETFD, 0);
                // No environment either: the holder's is readable by its
                // user, and this one may name secrets.
                let envp = [std::ptr::null::<libc::c_char>()];
                libc::execve(holder_exe.as_ptr(), holder_argv.as_ptr(), envp.as_ptr());
                let e = std::io::Error::last_os_error();
                send(e.raw_os_error().unwrap_or(libc::EIO), -1);
            },
            Err(e) => send(e.raw_os_error().unwrap_or(libc::EIO), -1),
        }
        unsafe { libc::_exit(1) };
    }

    // PARENT. Only the helper has the other ends now, so its death reads as EOF.
    drop(holder_stdin);
    drop(report);
    // Dropped on an error below, this reaps the helper.
    let mut tmpfs = PrivateTmpfs {
        path: std::path::PathBuf::new(),
        holder: pid,
        owner,
    };
    let mut message = [0u8; 8];
    let decode = |message: &[u8; 8]| {
        (
            i32::from_ne_bytes([message[0], message[1], message[2], message[3]]),
            i32::from_ne_bytes([message[4], message[5], message[6], message[7]]),
        )
    };
    reports.read_exact(&mut message)?;
    let (error, mount) = decode(&message);
    if error != 0 {
        return Err(std::io::Error::from_raw_os_error(error));
    }
    // A second report is the exec that failed; none is the holder running.
    if reports.read_exact(&mut message).is_ok() {
        return Err(std::io::Error::from_raw_os_error(decode(&message).0));
    }
    tmpfs.path = std::path::PathBuf::from(format!("/proc/{pid}/fd/{mount}"));
    Ok(tmpfs)
}

/// The program a helper of [`private_tmpfs`] turns into, and its arguments.
#[cfg(all(target_os = "linux", not(test)))]
fn tmpfs_holder_command() -> std::io::Result<(std::ffi::CString, [*const libc::c_char; 4])> {
    use std::os::unix::ffi::OsStrExt;

    let exe = std::ffi::CString::new(self_exe_for_spawn()?.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let argv = [
        c"smolvm".as_ptr(),
        c"_tmpfs-holder".as_ptr(),
        std::ptr::null(),
        std::ptr::null(),
    ];
    Ok((exe, argv))
}

/// Under test this executable is the harness, which has no `_tmpfs-holder`;
/// a shell's `read` waits for the end of its stdin just the same.
#[cfg(all(target_os = "linux", test))]
fn tmpfs_holder_command() -> std::io::Result<(std::ffi::CString, [*const libc::c_char; 4])> {
    let argv = [
        c"sh".as_ptr(),
        c"-c".as_ptr(),
        c"read _".as_ptr(),
        std::ptr::null(),
    ];
    Ok((c"/bin/sh".to_owned(), argv))
}

/// Body of `smolvm _tmpfs-holder`, what the helper of [`private_tmpfs`]
/// becomes: keep the mount it was started with for as long as the owner keeps
/// the other end of stdin open. Nothing is ever sent; the read ends when the
/// owner is gone.
pub fn hold_until_stdin_closes() {
    use std::io::Read;

    let mut rest = [0u8; 64];
    loop {
        match std::io::stdin().read(&mut rest) {
            Ok(0) => return,
            Err(e) if e.kind() != std::io::ErrorKind::Interrupted => return,
            _ => {}
        }
    }
}

/// Create a tmpfs with `options` (`fsconfig` keys and values) as a detached
/// mount: `fsopen`, configure, `fsmount`, and never `move_mount`. Only system
/// calls, so the forked helper of [`private_tmpfs`] may run it.
#[cfg(target_os = "linux")]
fn mount_detached_tmpfs(
    options: &[(&std::ffi::CStr, &std::ffi::CStr)],
) -> std::io::Result<libc::c_int> {
    let errno = || std::io::Error::last_os_error();

    let context = unsafe { libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC) }
        as libc::c_int;
    if context < 0 {
        return Err(errno());
    }
    let mounted = (|| {
        for (key, value) in options {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    context,
                    FSCONFIG_SET_STRING,
                    key.as_ptr(),
                    value.as_ptr(),
                    0,
                )
            };
            if rc != 0 {
                return Err(errno());
            }
        }
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context,
                FSCONFIG_CMD_CREATE,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                0,
            )
        };
        if rc != 0 {
            return Err(errno());
        }
        let mount = unsafe {
            libc::syscall(
                libc::SYS_fsmount,
                context,
                FSMOUNT_CLOEXEC,
                (libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOEXEC)
                    as libc::c_uint,
            )
        } as libc::c_int;
        if mount < 0 {
            return Err(errno());
        }
        Ok(mount)
    })();
    unsafe {
        libc::close(context);
    }
    mounted
}

/// Write one of the forked helper's own `/proc/self` files. Only system calls.
#[cfg(target_os = "linux")]
fn write_proc_self(path: &std::ffi::CStr, content: &[u8]) -> std::io::Result<()> {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let written = libc::write(fd, content.as_ptr().cast(), content.len());
        let result = if written == content.len() as isize {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        libc::close(fd);
        result
    }
}

/// Path to spawn another copy of the currently running executable.
///
/// On Linux this returns `/proc/self/exe`, which the kernel resolves at exec
/// time to the running binary's inode — even after the file at the binary's
/// on-disk path has been replaced or unlinked. A long-lived `serve` whose
/// binary is swapped by an install/upgrade would otherwise see
/// `current_exe()` = "…/smolvm-bin (deleted)" and fail every subsequent VM
/// boot with ENOENT; spawning through `/proc/self/exe` also guarantees the
/// boot subprocess runs the same code version as the process that spawned it,
/// never a half-written replacement. Elsewhere the textual path is the only
/// option.
pub fn self_exe_for_spawn() -> std::io::Result<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let proc_self = std::path::Path::new("/proc/self/exe");
        if proc_self.exists() {
            return Ok(proc_self.to_path_buf());
        }
    }
    std::env::current_exe()
}

/// PIDs of detached VM boot subprocesses to reap. Registered by
/// [`register_vm_child`] right after spawn (the boot subprocess is intentionally
/// detached — own process group, never `wait()`ed — so it becomes a zombie on
/// exit). Swept by [`reap_vm_children`] from the supervisor tick.
///
/// This is the SELECTIVE reaper used by `serve`, replacing a global
/// `waitpid(-1)` SIGCHLD handler. An unscoped `waitpid(-1)` steals the exit
/// status from ANY exited child — including the `busctl` / `mkfs` / `resize2fs`
/// subprocesses that `.output()`/`.wait()` callers (e.g. systemd-scope adoption)
/// are actively waiting on — producing `ECHILD` ("No child processes") races
/// under concurrent VM boots. Reaping only registered VM PIDs leaves those
/// transient subprocesses to their own waits. Mirrors the guest agent's
/// `BG_CHILDREN` pattern (`crates/smolvm-agent/src/main.rs`).
#[cfg(unix)]
static VM_CHILDREN: OnceLock<Mutex<Vec<VmChild>>> = OnceLock::new();

/// A detached VM boot subprocess, and the machine directory its exit record
/// goes to (see [`crate::vm_exit`]).
#[cfg(unix)]
struct VmChild {
    pid: i32,
    machine_dir: Option<std::path::PathBuf>,
}

#[cfg(unix)]
fn vm_children() -> &'static Mutex<Vec<VmChild>> {
    VM_CHILDREN.get_or_init(|| Mutex::new(Vec::new()))
}

/// Wait statuses the sweep collected, kept for a later [`try_wait`] or
/// [`wait`] on the same PID (a boot that failed reports its signal from it).
/// Bounded: a status nobody asks for is only kept for so many exits.
#[cfg(unix)]
static REAPED: Mutex<std::collections::VecDeque<(i32, libc::c_int)>> =
    Mutex::new(std::collections::VecDeque::new());
#[cfg(unix)]
const REAPED_KEPT: usize = 256;

/// Track a detached VM boot subprocess PID so a later [`reap_vm_children`] sweep
/// reaps it and records why it ended in `machine_dir`. The Rust `Child`
/// handle's `Drop` does not `wait()`, so the caller can let it drop after
/// recording the PID.
#[cfg(unix)]
pub fn register_vm_child(pid: i32, machine_dir: Option<std::path::PathBuf>) {
    vm_children()
        .lock()
        .unwrap()
        .push(VmChild { pid, machine_dir });
}

/// No-op on Windows, where process handles carry exit status.
#[cfg(not(unix))]
pub fn register_vm_child(_pid: i32, _machine_dir: Option<std::path::PathBuf>) {}

/// Reap any exited registered VM children (non-blocking, per-PID), recording
/// why each ended. Called from the serve supervisor tick and before an
/// in-process liveness check. Scoped to registered PIDs so it never steals an
/// exit status from a sibling `.output()`/`.wait()` (the `ECHILD` fix).
#[cfg(unix)]
pub fn reap_vm_children() {
    let mut guard = vm_children().lock().unwrap();
    guard.retain(|child| matches!(reap_vm_child(child, false), Reap::Running));
}

/// No-op on Windows: a process handle carries its exit code, and nothing
/// registers VM children there.
#[cfg(not(unix))]
pub fn reap_vm_children() {}

#[cfg(unix)]
enum Reap {
    Running,
    Reaped,
    Gone,
}

/// Reap one registered VM child, `block`ing until it exits or not. On Linux
/// the exit is first observed without reaping, so the zombie's cgroup can
/// still be read for an OOM kill.
#[cfg(unix)]
fn reap_vm_child(child: &VmChild, block: bool) -> Reap {
    let nohang = if block { 0 } else { libc::WNOHANG };
    #[cfg(target_os = "linux")]
    let oom_kills = {
        // SAFETY: `info` is a valid out-pointer; WNOWAIT leaves the child
        // waitable, so the waitpid below still collects it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let peeked = unsafe {
            libc::waitid(
                libc::P_PID,
                child.pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | nohang,
            )
        };
        if peeked < 0 {
            return Reap::Gone;
        }
        // SAFETY: waitid filled `info`; si_pid is 0 when nothing has exited.
        if unsafe { info.si_pid() } == 0 {
            return Reap::Running;
        }
        crate::vm_exit::own_cgroup_oom_kills(child.pid)
    };
    #[cfg(not(target_os = "linux"))]
    let oom_kills = None;
    loop {
        let mut status: libc::c_int = 0;
        let ret = unsafe { libc::waitpid(child.pid, &mut status, nohang) };
        if ret > 0 {
            if let Some(dir) = &child.machine_dir {
                crate::vm_exit::record(
                    dir,
                    &crate::vm_exit::from_wait_status(child.pid, status, oom_kills),
                );
            }
            let mut reaped = REAPED.lock().unwrap_or_else(|p| p.into_inner());
            if reaped.len() == REAPED_KEPT {
                reaped.pop_front();
            }
            reaped.push_back((child.pid, status));
            return Reap::Reaped;
        }
        if ret == 0 {
            return Reap::Running;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Reap::Gone;
        }
    }
}

/// The status of `pid` if it is a registered VM child: one the sweep already
/// collected, or one reaped (and recorded) now. `None` means `pid` is not a
/// VM child, or it is still running when `block` is false.
#[cfg(unix)]
fn take_vm_child_status(pid: i32, block: bool) -> Option<Option<libc::c_int>> {
    {
        let mut reaped = REAPED.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(at) = reaped.iter().position(|(p, _)| *p == pid) {
            return Some(reaped.remove(at).map(|(_, status)| status));
        }
    }
    let child = {
        let mut children = vm_children().lock().unwrap();
        let at = children.iter().position(|c| c.pid == pid)?;
        if !block {
            return Some(match reap_vm_child(&children[at], false) {
                Reap::Running => None,
                Reap::Reaped | Reap::Gone => {
                    children.remove(at);
                    take_reaped(pid)
                }
            });
        }
        children.remove(at)
    };
    // Blocking: wait outside the lock so the sweep keeps running.
    match reap_vm_child(&child, true) {
        Reap::Reaped => Some(take_reaped(pid)),
        Reap::Running | Reap::Gone => Some(None),
    }
}

#[cfg(unix)]
fn take_reaped(pid: i32) -> Option<libc::c_int> {
    let mut reaped = REAPED.lock().unwrap_or_else(|p| p.into_inner());
    let at = reaped.iter().position(|(p, _)| *p == pid)?;
    reaped.remove(at).map(|(_, status)| status)
}

#[cfg(unix)]
fn exit_code_of(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}

/// Collect this process's VM child as soon as it exits, so it does not linger
/// as a zombie. For the packed launches, which start one VM and never wait for
/// it; `serve` uses [`register_vm_child`] and [`reap_vm_children`].
///
/// A thread waits for that one child. A SIGCHLD handler collecting any child
/// would take the exit status of other programs this process runs, such as the
/// command a secret comes from, before whoever started them could read it.
#[cfg(unix)]
pub fn reap_vm_on_exit(pid: Pid) {
    let waiter = std::thread::Builder::new()
        .name("reap-vm".to_string())
        .spawn(move || {
            while unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) } < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
            }
        });
    if let Err(error) = waiter {
        tracing::warn!(%error, "no thread to collect the VM process when it exits");
    }
}

/// Windows has no zombies: the OS cleans up when the last handle closes.
#[cfg(not(unix))]
pub fn reap_vm_on_exit(_pid: Pid) {}

/// Check if a process is alive.
///
/// Returns true if the process exists and is running.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn is_alive(pid: Pid) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Check whether a Linux process may still be running.
///
/// An exited, unreaped child is not alive; inaccessible process state is
/// treated conservatively as alive without reaping another owner's child.
#[cfg(target_os = "linux")]
pub fn is_alive(pid: Pid) -> bool {
    if pid <= 0 {
        return false;
    }
    #[cfg(test)]
    if fake_held::is_held(pid) {
        return true;
    }
    if unsafe { libc::kill(pid, 0) } != 0 {
        // Permission to signal a process is independent of its liveness.
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    // A CLI cannot waitpid() a VM owned by serve. An exited child still has
    // a PID until that parent reaps it. A zombie leader can still have live
    // worker threads holding sockets, so check the thread count as well.
    // Do not make cleanup depend on the parent's next supervisor tick.
    // Unreadable or malformed procfs data is not evidence of exit.
    read_proc_text(format!("/proc/{pid}/stat"))
        .map(|stat| !linux_stat_has_exited(&stat))
        .unwrap_or(true)
}

/// Read a procfs file that carries a thread name (`stat`, `status`) as text.
///
/// The name is the process's own choice (`PR_SET_NAME`) and need not be
/// UTF-8, while every field parsed from these files is ASCII the kernel
/// wrote. Bytes that are not UTF-8 are replaced instead of failing the read,
/// so a process cannot make itself unidentifiable by renaming a thread.
#[cfg(target_os = "linux")]
pub(crate) fn read_proc_text(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    std::fs::read(path).map(|raw| String::from_utf8_lossy(&raw).into_owned())
}

#[cfg(target_os = "linux")]
fn linux_stat_has_exited(stat: &str) -> bool {
    let Some((_, fields)) = stat.rsplit_once(") ") else {
        return false;
    };
    let mut fields = fields.split_ascii_whitespace();
    if !matches!(fields.next(), Some("Z" | "X" | "x")) {
        return false;
    }
    // num_threads is field 20, sixteen fields after ppid (field 4).
    // Missing or malformed metadata is not proof that the group has exited.
    fields.nth(16).and_then(|count| count.parse::<u64>().ok()) == Some(1)
}

/// Check if a process is alive (Windows).
///
/// Polls the process object with SYNCHRONIZE access. Falls back to `false` if the
/// handle cannot be opened (process gone or access denied).
#[cfg(windows)]
pub fn is_alive(pid: Pid) -> bool {
    win::process_is_alive(pid as u32)
}

/// Wait for a process to exit (non-blocking check).
///
/// Returns `Some(exit_code)` if the process has exited, `None` if still running.
/// Handles EINTR by retrying the waitpid call.
#[cfg(unix)]
pub fn try_wait(pid: Pid) -> Option<i32> {
    if let Some(status) = take_vm_child_status(pid, false) {
        return status.map(exit_code_of);
    }
    loop {
        let mut status: libc::c_int = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };

        if result == pid {
            // Process exited
            let exit_code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                -1
            };
            return Some(exit_code);
        } else if result < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                // EINTR - interrupted by signal, retry
                continue;
            }
            // ECHILD: not our child (e.g., session-leader reparented to init).
            // Return None so callers fall back to is_alive() (kill -0) polling.
            return None;
        } else {
            // Still running
            return None;
        }
    }
}

/// Wait for a process to exit (non-blocking check) — Windows.
#[cfg(windows)]
pub fn try_wait(pid: Pid) -> Option<i32> {
    win::process_try_wait(pid as u32)
}

/// Wait for a process to exit (blocking).
///
/// Returns the exit code. Handles EINTR by retrying the waitpid call.
#[cfg(unix)]
pub fn wait(pid: Pid) -> i32 {
    if let Some(status) = take_vm_child_status(pid, true) {
        return status.map_or(-1, exit_code_of);
    }
    loop {
        let mut status: libc::c_int = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, 0) };

        if result < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                // EINTR - interrupted by signal, retry
                continue;
            }
            return -1;
        }

        return if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            -1
        };
    }
}

/// Wait for a process to exit (blocking) — Windows.
#[cfg(windows)]
pub fn wait(pid: Pid) -> i32 {
    win::process_wait(pid as u32)
}

/// Send SIGTERM to a process.
///
/// Returns true if the signal was sent successfully.
#[cfg(unix)]
pub fn terminate(pid: Pid) -> bool {
    unsafe { libc::kill(pid, libc::SIGTERM) == 0 }
}

/// Request termination of a process (Windows).
///
/// There is no graceful SIGTERM equivalent; this calls `TerminateProcess`.
#[cfg(windows)]
pub fn terminate(pid: Pid) -> bool {
    win::process_kill(pid as u32)
}

/// Send SIGKILL to a process.
///
/// Returns true if the signal was sent successfully.
#[cfg(unix)]
pub fn kill(pid: Pid) -> bool {
    unsafe { libc::kill(pid, libc::SIGKILL) == 0 }
}

/// Forcibly terminate a process (Windows) via `TerminateProcess`.
#[cfg(windows)]
pub fn kill(pid: Pid) -> bool {
    win::process_kill(pid as u32)
}

/// Get the start time of a process (seconds since epoch).
///
/// Used alongside PID to create a stable process identity that survives
/// PID reuse. If the process at a given PID has a different start time
/// than expected, it's a different process (PID was recycled).
#[cfg(target_os = "macos")]
pub fn process_start_time(pid: Pid) -> Option<u64> {
    // Use proc_pidinfo(PROC_PIDTBSDINFO) — the modern macOS API for
    // process information, which has stable struct layouts.
    extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    const PROC_PIDTBSDINFO: libc::c_int = 3;

    /// Subset of `struct proc_bsdinfo` from <libproc.h>.
    #[repr(C)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        pbi_uid: u32,
        pbi_gid: u32,
        pbi_ruid: u32,
        pbi_rgid: u32,
        pbi_svuid: u32,
        pbi_svgid: u32,
        _rfu_1: u32,
        pbi_comm: [u8; 16], // MAXCOMLEN
        pbi_name: [u8; 32], // 2 * MAXCOMLEN
        pbi_nfiles: u32,
        pbi_pgid: u32,
        pbi_pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        pbi_nice: i32,
        pbi_start_tvsec: u64,
        pbi_start_tvusec: u64,
    }

    let mut info: ProcBsdInfo = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            std::mem::size_of::<ProcBsdInfo>() as libc::c_int,
        )
    };
    if ret > 0 {
        let usec = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec;
        // proc_pidinfo can return a zeroed struct for session-leader children
        // (e.g., VM processes that called setsid()). Treat 0 as unavailable.
        if usec > 0 {
            Some(usec)
        } else {
            None
        }
    } else {
        None
    }
}

/// Get the start time of a process (clock ticks since boot from /proc/pid/stat field 22).
#[cfg(target_os = "linux")]
pub fn process_start_time(pid: Pid) -> Option<u64> {
    #[cfg(test)]
    if fake_held::is_held(pid) {
        return Some(fake_held::START_TIME);
    }
    let stat = read_proc_text(format!("/proc/{}/stat", pid)).ok()?;
    // Format: pid (comm) state ppid ... starttime ...
    // comm can contain spaces and parentheses, so find the last ')' first.
    let after_comm = stat.rfind(')')? + 2;
    let fields: Vec<&str> = stat.get(after_comm..)?.split_whitespace().collect();
    // After ") ", fields are: state(0) ppid(1) ... starttime(19)
    fields.get(19)?.parse::<u64>().ok()
}

/// Open a kernel-fault-capable userfaultfd without requiring the global
/// `vm.unprivileged_userfaultfd=1` switch when Linux exposes its
/// permission-governed `/dev/userfaultfd` device.
///
/// The syscall remains the first choice for privileged services and hosts that
/// intentionally enable it. An unprivileged service then falls back to the
/// device, whose ownership and mode can grant this capability only to SmolVM.
#[cfg(target_os = "linux")]
pub fn open_kernel_userfaultfd() -> std::io::Result<OwnedFd> {
    const FLAGS: libc::c_int = libc::O_CLOEXEC | libc::O_NONBLOCK;
    // `_IO(USERFAULTFD_IOC, 0x00)` from linux/userfaultfd.h. `_IO` carries no
    // size or direction bits, so its stable value is type << 8 | number.
    const USERFAULTFD_IOC_NEW: libc::c_ulong = 0xaa00;

    let syscall_fd = unsafe { libc::syscall(libc::SYS_userfaultfd, FLAGS) as libc::c_int };
    if syscall_fd >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(syscall_fd) });
    }
    let syscall_error = std::io::Error::last_os_error();

    let control = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/userfaultfd")
    {
        Ok(control) => control,
        Err(device_error) => {
            return Err(std::io::Error::new(
                device_error.kind(),
                format!(
                    "userfaultfd syscall failed ({syscall_error}) and /dev/userfaultfd could not be opened ({device_error}); grant the SmolVM service read/write access to /dev/userfaultfd"
                ),
            ));
        }
    };
    let device_fd = unsafe { libc::ioctl(control.as_raw_fd(), USERFAULTFD_IOC_NEW as _, FLAGS) };
    if device_fd < 0 {
        let device_error = std::io::Error::last_os_error();
        return Err(std::io::Error::new(
            device_error.kind(),
            format!(
                "userfaultfd syscall failed ({syscall_error}) and USERFAULTFD_IOC_NEW failed ({device_error})"
            ),
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(device_fd as libc::c_int) })
}

/// Get the start time of a process (Windows process creation FILETIME).
#[cfg(windows)]
pub fn process_start_time(pid: Pid) -> Option<u64> {
    win::process_start_time(pid as u32)
}

/// Get the start time of a process (stub for unsupported platforms).
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn process_start_time(_pid: Pid) -> Option<u64> {
    None
}

/// Sampled stats for one process.
#[derive(Debug, Clone, Copy)]
pub struct ProcessStats {
    /// Cumulative CPU time (user + system) in nanoseconds since process start.
    pub cpu_time_ns: u64,
    /// Resident set size in bytes (physical memory currently held by the process).
    pub rss_bytes: u64,
}

/// Host-visible memory attributed to one VMM process.
///
/// RSS counts a shared page once in every process mapping it. PSS divides that
/// page across its mappings, so summing PSS is the meaningful physical-memory
/// gauge for a branch lineage. The remaining fields make the sharing visible
/// without pretending that the mapped-shared sum is unique physical memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessMemoryStats {
    /// Resident bytes mapped by this process.
    pub rss_bytes: u64,
    /// Proportional resident bytes, when the host exposes `smaps_rollup`.
    pub pss_bytes: Option<u64>,
    /// Private clean + dirty resident bytes.
    pub private_bytes: Option<u64>,
    /// Shared clean + dirty bytes mapped by this process.
    pub shared_mapped_bytes: Option<u64>,
    /// Proportional swapped bytes.
    pub swap_pss_bytes: Option<u64>,
    /// Anonymous resident bytes: the process's private copy-on-write pages,
    /// which is all a branch source's next RAM capture has to copy.
    pub anon_bytes: Option<u64>,
}

/// Physical-memory capacity currently available to this SmolVM process.
/// On Linux this is the tighter of host `MemAvailable` and any finite cgroup-v2
/// ancestor headroom, preventing a service-scoped deployment from admitting
/// against RAM it cannot actually consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemoryStats {
    /// Effective host or cgroup memory ceiling.
    pub total_bytes: u64,
    /// Effective currently available host or cgroup memory.
    pub available_bytes: u64,
}

#[cfg(target_os = "linux")]
fn parse_kib_field(contents: &str, field: &str) -> Option<u64> {
    let value = contents.lines().find_map(|line| {
        let (name, rest) = line.split_once(':')?;
        (name == field).then_some(rest)
    })?;
    let kib = value.split_whitespace().next()?.parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

#[cfg(target_os = "linux")]
fn parse_smaps_rollup(contents: &str) -> Option<ProcessMemoryStats> {
    let rss_bytes = parse_kib_field(contents, "Rss")?;
    let private_bytes = parse_kib_field(contents, "Private_Clean")?
        .checked_add(parse_kib_field(contents, "Private_Dirty")?)?;
    let shared_mapped_bytes = parse_kib_field(contents, "Shared_Clean")?
        .checked_add(parse_kib_field(contents, "Shared_Dirty")?)?;
    Some(ProcessMemoryStats {
        rss_bytes,
        pss_bytes: parse_kib_field(contents, "Pss"),
        private_bytes: Some(private_bytes),
        shared_mapped_bytes: Some(shared_mapped_bytes),
        swap_pss_bytes: parse_kib_field(contents, "SwapPss"),
        anon_bytes: parse_kib_field(contents, "Anonymous"),
    })
}

#[cfg(target_os = "linux")]
fn parse_statm_memory(contents: &str, page_size: u64) -> Option<(u64, u64)> {
    let mut fields = contents.split_whitespace();
    let _virtual_pages = fields.next()?;
    let resident_pages = fields.next()?.parse::<u64>().ok()?;
    let shared_pages = fields.next()?.parse::<u64>().ok()?;
    Some((
        resident_pages.checked_mul(page_size)?,
        shared_pages.checked_mul(page_size)?,
    ))
}

/// Read PSS/private/shared memory for a VMM. Linux uses the kernel's rollup
/// view and falls back to `statm`'s cheaper resident/shared split when smaps is
/// restricted; other hosts retain an RSS-only result.
pub fn process_memory_stats(pid: Pid) -> Option<ProcessMemoryStats> {
    #[cfg(target_os = "linux")]
    if let Ok(contents) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
        if let Some(stats) = parse_smaps_rollup(&contents) {
            return Some(stats);
        }
    }
    process_memory_counters(pid)
}

/// Read a VMM's memory from the kernel's per-process counters (`statm`,
/// `status`): resident, its private/shared split and anonymous memory, without
/// PSS. Unlike `smaps_rollup`, which walks every mapping of a guest's RAM and
/// takes tens of milliseconds per VMM, this costs microseconds, so it suits a
/// sum over every machine on the node.
pub fn process_memory_counters(pid: Pid) -> Option<ProcessMemoryStats> {
    let stats = process_stats(pid)?;
    #[cfg(target_os = "linux")]
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm"))
        .ok()
        .and_then(|contents| {
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            (page_size > 0)
                .then_some(page_size as u64)
                .and_then(|page_size| parse_statm_memory(&contents, page_size))
        });
    #[cfg(not(target_os = "linux"))]
    let statm: Option<(u64, u64)> = None;
    let shared_mapped_bytes = statm.map(|(_, shared)| shared);
    #[cfg(target_os = "linux")]
    let anon_bytes = read_proc_text(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|contents| parse_kib_field(&contents, "RssAnon"));
    #[cfg(not(target_os = "linux"))]
    let anon_bytes = None;
    Some(ProcessMemoryStats {
        rss_bytes: stats.rss_bytes,
        pss_bytes: None,
        private_bytes: shared_mapped_bytes.map(|shared| stats.rss_bytes.saturating_sub(shared)),
        shared_mapped_bytes,
        swap_pss_bytes: None,
        anon_bytes,
    })
}

/// How long a VMM's `smaps_rollup` sample is served before it is read again.
/// The control plane integrates memory over minutes-long intervals, so a
/// sample up to this old is an accurate enough gauge.
#[cfg(any(target_os = "linux", test))]
const MEMORY_SAMPLE_TTL: Duration = Duration::from_secs(30);
/// Wall time the process may spend reading `smaps_rollup` per
/// [`MEMORY_SAMPLE_WINDOW`]. The read walks the VMM's page tables (measured on
/// a 7.1 x86_64 host: ~5 ms per resident GiB, ~9 ms per GiB when the pages are
/// copy-on-write shared with a branch source), so 100 large VMMs read at once
/// would take seconds; the budget keeps any machine list near-instant.
#[cfg(any(target_os = "linux", test))]
const MEMORY_SAMPLE_BUDGET: Duration = Duration::from_millis(100);
/// The window [`MEMORY_SAMPLE_BUDGET`] is accounted over.
#[cfg(any(target_os = "linux", test))]
const MEMORY_SAMPLE_WINDOW: Duration = Duration::from_secs(1);
/// A cached sample not refreshed for this long belongs to a VMM that is gone.
#[cfg(any(target_os = "linux", test))]
const MEMORY_SAMPLE_EVICT_AFTER: Duration = Duration::from_secs(600);

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy)]
struct CachedMemorySample {
    start_time: Option<u64>,
    sampled_at: Instant,
    stats: ProcessMemoryStats,
}

/// Bounded-cost cache of per-VMM `smaps_rollup` samples: each VMM is read at
/// most once per [`MEMORY_SAMPLE_TTL`], and all reads together spend at most
/// [`MEMORY_SAMPLE_BUDGET`] per [`MEMORY_SAMPLE_WINDOW`]. Past the budget a
/// stale sample is served, and a VMM never sampled reports no PSS.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default)]
struct MemorySampleCache {
    samples: std::collections::HashMap<Pid, CachedMemorySample>,
    window_start: Option<Instant>,
    spent: Duration,
}

#[cfg(any(target_os = "linux", test))]
impl MemorySampleCache {
    /// Return the sample for `pid`, calling `read` only when the cached one is
    /// missing or older than the TTL and the read budget allows. `read` returns
    /// the sample and how long it took. `start_time` tells a reused pid from the
    /// process that held it; `current_rss` caps a cached PSS so a sample can
    /// never report more than the process holds now.
    fn sample(
        &mut self,
        pid: Pid,
        start_time: Option<u64>,
        current_rss: Option<u64>,
        now: Instant,
        read: impl FnOnce() -> (Option<ProcessMemoryStats>, Duration),
    ) -> Option<ProcessMemoryStats> {
        let window_start = *self.window_start.get_or_insert(now);
        if now.saturating_duration_since(window_start) >= MEMORY_SAMPLE_WINDOW {
            self.window_start = Some(now);
            self.spent = Duration::ZERO;
            self.samples.retain(|_, cached| {
                now.saturating_duration_since(cached.sampled_at) < MEMORY_SAMPLE_EVICT_AFTER
            });
        }
        let cached = self
            .samples
            .get(&pid)
            .filter(|cached| cached.start_time == start_time)
            .copied();
        let capped = |cached: CachedMemorySample| {
            let mut stats = cached.stats;
            if let Some(rss) = current_rss {
                stats.pss_bytes = stats.pss_bytes.map(|pss| pss.min(rss));
            }
            stats
        };
        if let Some(cached) = cached {
            if now.saturating_duration_since(cached.sampled_at) < MEMORY_SAMPLE_TTL {
                return Some(capped(cached));
            }
        }
        if self.spent < MEMORY_SAMPLE_BUDGET {
            let (stats, took) = read();
            self.spent = self.spent.saturating_add(took);
            if let Some(stats) = stats {
                self.samples.insert(
                    pid,
                    CachedMemorySample {
                        start_time,
                        sampled_at: now,
                        stats,
                    },
                );
                return Some(stats);
            }
            self.samples.remove(&pid);
            return None;
        }
        cached.map(capped)
    }
}

/// PSS/private/shared memory for a VMM, for paths that report every machine
/// (the machine list and status). Linux serves a cached `smaps_rollup` sample
/// under [`MemorySampleCache`]'s TTL and read budget, falling back to the cheap
/// counters (no PSS) when none is available; `current_rss` is the caller's
/// fresh RSS reading. Other hosts read the counters directly.
pub fn process_memory_stats_cached(
    pid: Pid,
    current_rss: Option<u64>,
) -> Option<ProcessMemoryStats> {
    #[cfg(target_os = "linux")]
    {
        static CACHE: OnceLock<Mutex<MemorySampleCache>> = OnceLock::new();
        let start_time = process_start_time(pid);
        let sampled = CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sample(pid, start_time, current_rss, Instant::now(), || {
                let began = Instant::now();
                let stats = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
                    .ok()
                    .and_then(|contents| parse_smaps_rollup(&contents));
                (stats, began.elapsed())
            });
        if sampled.is_some() {
            return sampled;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = current_rss;
    process_memory_counters(pid)
}

#[cfg(target_os = "linux")]
fn parse_host_meminfo(contents: &str) -> Option<HostMemoryStats> {
    Some(HostMemoryStats {
        total_bytes: parse_kib_field(contents, "MemTotal")?,
        available_bytes: parse_kib_field(contents, "MemAvailable")?,
    })
}

#[cfg(target_os = "linux")]
fn finite_cgroup_memory_headroom(mut dir: std::path::PathBuf) -> Option<(u64, u64)> {
    let cgroup_root = std::path::Path::new("/sys/fs/cgroup");
    let mut tightest_limit: Option<u64> = None;
    let mut tightest_headroom: Option<u64> = None;
    loop {
        let max = std::fs::read_to_string(dir.join("memory.max")).ok();
        let current = std::fs::read_to_string(dir.join("memory.current")).ok();
        if let (Some(max), Some(current)) = (max, current) {
            if let (Ok(max), Ok(current)) =
                (max.trim().parse::<u64>(), current.trim().parse::<u64>())
            {
                tightest_limit = Some(tightest_limit.map_or(max, |limit| limit.min(max)));
                let headroom = max.saturating_sub(current);
                tightest_headroom =
                    Some(tightest_headroom.map_or(headroom, |available| available.min(headroom)));
            }
        }
        if dir == cgroup_root || !dir.pop() || !dir.starts_with(cgroup_root) {
            break;
        }
    }
    tightest_limit.zip(tightest_headroom)
}

/// Unlike telemetry, admission must not silently ignore an unreadable limit.
/// The cgroup-v2 root has no memory controller files; every non-root ancestor
/// of a memory-controlled VM must provide both counters.
#[cfg(target_os = "linux")]
fn constrain_memory_to_ancestors(
    mut stats: HostMemoryStats,
    mut dir: &std::path::Path,
    root: &std::path::Path,
) -> std::io::Result<HostMemoryStats> {
    use std::io::{Error as IoError, ErrorKind};
    if !dir.starts_with(root) {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "cgroup outside hierarchy",
        ));
    }
    while dir != root {
        let max = std::fs::read_to_string(dir.join("memory.max"))?;
        let current = std::fs::read_to_string(dir.join("memory.current"))?;
        let current: u64 = current
            .trim()
            .parse()
            .map_err(|_| IoError::new(ErrorKind::InvalidData, "invalid memory.current"))?;
        if max.trim() != "max" {
            let max: u64 = max
                .trim()
                .parse()
                .map_err(|_| IoError::new(ErrorKind::InvalidData, "invalid memory.max"))?;
            stats.total_bytes = stats.total_bytes.min(max);
            stats.available_bytes = stats.available_bytes.min(max.saturating_sub(current));
        }
        dir = dir
            .parent()
            .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "missing cgroup parent"))?;
    }
    Ok(stats)
}

/// Capacity outside the VM's owned leaf, whose limit is raised separately.
/// Sampling the API process instead is incorrect when it lives in a different
/// slice. This is a preflight, not a reservation against concurrent consumers.
#[cfg(target_os = "linux")]
pub fn vmm_growth_memory_stats(pid: Pid, started: Option<u64>) -> Result<HostMemoryStats> {
    growth_memory_stats(pid, started, false)
}

/// Capacity for growth when the VMM runs in a cgroup SmolVM does not own (a
/// machine started from the CLI runs in the user's session scope): that cgroup's
/// own limit counts too, since it is never raised. With no limit anywhere up the
/// chain (`memory.max` = max, as in a desktop session) only the host bounds it.
#[cfg(target_os = "linux")]
pub fn vmm_enclosing_growth_memory_stats(
    pid: Pid,
    started: Option<u64>,
) -> Result<HostMemoryStats> {
    growth_memory_stats(pid, started, true)
}

#[cfg(target_os = "linux")]
fn growth_memory_stats(
    pid: Pid,
    started: Option<u64>,
    own_cgroup: bool,
) -> Result<HostMemoryStats> {
    let verify = || is_our_process_strict(pid, started);
    if !verify() {
        return Err(Error::agent("RAM resize", "VMM process identity changed"));
    }
    require_resize_memory_controller(std::path::Path::new("/sys/fs/cgroup"))?;
    let dir = cgroup_v2_process_dir(pid)
        .ok_or_else(|| Error::agent("RAM resize", "cannot resolve VMM memory hierarchy"))?;
    let stats = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|contents| parse_host_meminfo(&contents))
        .ok_or_else(|| Error::agent("RAM resize", "cannot verify host memory headroom"))?;
    let root = std::path::Path::new("/sys/fs/cgroup");
    let parent = if dir == root || own_cgroup {
        dir.as_path()
    } else {
        dir.parent()
            .ok_or_else(|| Error::agent("RAM resize", "missing VMM cgroup parent"))?
    };
    let stats = constrain_memory_to_ancestors(stats, parent, root).map_err(|error| {
        Error::agent(
            "RAM resize",
            format!("cannot verify VMM parent memory headroom: {error}"),
        )
    })?;
    if !verify() || cgroup_v2_process_dir(pid).as_ref() != Some(&dir) {
        return Err(Error::agent(
            "RAM resize",
            "VMM identity or memory hierarchy changed",
        ));
    }
    Ok(stats)
}

/// Conservative admission for Mac VM growth; macOS has no managed cgroup cap.
#[cfg(target_os = "macos")]
pub fn vmm_growth_memory_stats(pid: Pid, started: Option<u64>) -> Result<HostMemoryStats> {
    if !is_our_process_strict(pid, started) {
        return Err(Error::agent("RAM resize", "VMM process identity changed"));
    }
    // macOS has no cgroup-equivalent VM budget. Admit against pages the kernel
    // can hand out without swapping or compressing: free, purgeable, and
    // file-backed cache. macOS keeps little memory strictly free, so free pages
    // alone refuse growth on almost any Mac in use. This is a conservative
    // preflight, not a reservation against other apps.
    unsafe extern "C" {
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    let unavailable = || Error::agent("RAM resize", "cannot verify Mac memory headroom");
    let mut total = 0u64;
    let mut total_len = std::mem::size_of_val(&total);
    let mut stats = std::mem::MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: each output is correctly sized for its native ABI; the acquired
    // host send right is released even if reading statistics fails.
    #[allow(deprecated)] // libc retains the native Mach ABI; no mach2 dependency needed.
    let (sysctl_result, vm_result, page_size) = unsafe {
        let sysctl_result = libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut total as *mut u64).cast(),
            &mut total_len,
            std::ptr::null_mut(),
            0,
        );
        let host = libc::mach_host_self();
        let vm_result = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            stats.as_mut_ptr().cast(),
            &mut count,
        );
        mach_port_deallocate(libc::mach_task_self(), host);
        (sysctl_result, vm_result, libc::sysconf(libc::_SC_PAGESIZE))
    };
    if sysctl_result != 0
        || total_len != 8
        || total == 0
        || vm_result != libc::KERN_SUCCESS
        || count != libc::HOST_VM_INFO64_COUNT
        || page_size <= 0
    {
        return Err(unavailable());
    }
    // SAFETY: host_statistics64 succeeded and returned the complete structure.
    let stats = unsafe { stats.assume_init() };
    let available = (u64::from(stats.free_count)
        + u64::from(stats.purgeable_count)
        + u64::from(stats.external_page_count))
    .checked_mul(page_size as u64)
    .ok_or_else(unavailable)?;
    if !is_our_process_strict(pid, started) {
        return Err(Error::agent("RAM resize", "VMM process identity changed"));
    }
    Ok(HostMemoryStats {
        total_bytes: total,
        available_bytes: available.min(total),
    })
}

/// Missing controllers are not unlimited budgets. Ancestor counter read
/// failures remain separate errors and must still fail closed.
#[cfg(target_os = "linux")]
fn require_resize_memory_controller(root: &std::path::Path) -> Result<()> {
    let controllers =
        std::fs::read_to_string(root.join("cgroup.controllers")).map_err(|error| {
            Error::agent(
                "RAM resize",
                format!(
                    "cannot verify host cgroup controllers: {error}; guest RAM has not changed"
                ),
            )
        })?;
    if !controllers.split_whitespace().any(|name| name == "memory") {
        return Err(Error::config(
            "RAM resize",
            "live RAM growth requires an enabled and delegated cgroup-v2 memory controller to enforce VM limits; it is unavailable in this host hierarchy; check the host boot configuration and cgroup delegation; guest RAM has not changed",
        ));
    }
    Ok(())
}

/// What the VM slice holds and may hold, read from its cgroup files.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VmSliceMemory {
    /// `memory.high` (`None` = no limit).
    high_bytes: Option<u64>,
    /// `memory.max` (`None` = no limit).
    max_bytes: Option<u64>,
    /// `memory.current`, page cache included.
    current_bytes: u64,
    /// Page cache the kernel can drop: `file` minus `shmem` from `memory.stat`
    /// (guest RAM is shmem and counts under `file`).
    reclaimable_cache_bytes: u64,
}

/// Host memory still available to VMs once the VM slice's own limit is
/// counted, in the units `available_bytes` uses (host memory, the reserve the
/// slice keeps out of reach included), or `None` when the slice has no limit.
///
/// The slice is used up to `limit = min(high, max)`; past that the kernel
/// throttles or reclaims inside VM threads that may hold filesystem locks, and
/// the node's own API stalls behind them. Page cache counts as free only above
/// [`crate::systemd_scope::VM_SLICE_RECLAIM_TARGET_PERCENT`] of the limit,
/// where proactive reclaim keeps it; below that line the kernel still charges it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn vm_slice_available_bytes(total_bytes: u64, slice: &VmSliceMemory) -> Option<u64> {
    let limit = match (slice.high_bytes, slice.max_bytes) {
        (Some(high), Some(max)) => high.min(max),
        (Some(limit), None) | (None, Some(limit)) => limit,
        (None, None) => return None,
    };
    let reclaim_line = (u128::from(limit)
        * u128::from(crate::systemd_scope::VM_SLICE_RECLAIM_TARGET_PERCENT)
        / 100) as u64;
    let without_cache = slice
        .current_bytes
        .saturating_sub(slice.reclaimable_cache_bytes);
    let used = without_cache.max(slice.current_bytes.min(reclaim_line));
    // Memory outside the slice's hard cap is what the host keeps for itself;
    // callers subtract their own reserve from the result, so add it back here.
    let outside_slice = total_bytes.saturating_sub(slice.max_bytes.unwrap_or(limit));
    Some(limit.saturating_sub(used).saturating_add(outside_slice))
}

#[cfg(target_os = "linux")]
fn parse_cgroup_limit(contents: &str) -> Option<Option<u64>> {
    match contents.trim() {
        "max" => Some(None),
        value => value.parse::<u64>().ok().map(Some),
    }
}

#[cfg(target_os = "linux")]
fn parse_memory_stat_field(contents: &str, field: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == field).then(|| value.trim().parse::<u64>().ok())?
    })
}

#[cfg(target_os = "linux")]
fn read_vm_slice_memory() -> Option<VmSliceMemory> {
    let dir = std::path::Path::new("/sys/fs/cgroup").join(crate::systemd_scope::VM_SLICE);
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    let stat = read("memory.stat")?;
    let file = parse_memory_stat_field(&stat, "file")?;
    let shmem = parse_memory_stat_field(&stat, "shmem").unwrap_or(0);
    Some(VmSliceMemory {
        high_bytes: parse_cgroup_limit(&read("memory.high")?)?,
        max_bytes: parse_cgroup_limit(&read("memory.max")?)?,
        current_bytes: read("memory.current")?.trim().parse().ok()?,
        reclaimable_cache_bytes: file.saturating_sub(shmem),
    })
}

/// Report effective host memory available to SmolVM.
///
/// On a node that runs VMs in [`crate::systemd_scope::VM_SLICE`], this is also
/// bounded by that slice's limit: VMs (branch children included) are charged
/// there, not to this process's cgroup, and host `MemAvailable` counts the
/// node's own page cache as free while the slice is already at its limit.
pub fn host_memory_stats() -> Option<HostMemoryStats> {
    #[cfg(target_os = "linux")]
    {
        let mut stats = parse_host_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)?;
        if let Some(dir) = cgroup_v2_self_dir() {
            if let Some((limit, headroom)) = finite_cgroup_memory_headroom(dir) {
                stats.total_bytes = stats.total_bytes.min(limit);
                stats.available_bytes = stats.available_bytes.min(headroom);
            }
        }
        if let Some(available) = read_vm_slice_memory()
            .and_then(|slice| vm_slice_available_bytes(stats.total_bytes, &slice))
        {
            stats.available_bytes = stats.available_bytes.min(available);
        }
        Some(stats)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Sample CPU time and RSS for a single process. Returns None if the PID is
/// dead or stats cannot be read. Both values are cumulative — caller must
/// compute deltas across samples to derive a rate (e.g., fractional CPUs).
#[cfg(target_os = "macos")]
pub fn process_stats(pid: Pid) -> Option<ProcessStats> {
    extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    const PROC_PIDTASKINFO: libc::c_int = 4;

    /// Subset of `struct proc_taskinfo` from <libproc.h>. CPU times are in
    /// mach_absolute_time units, which are not nanoseconds on Apple Silicon:
    /// its 24 MHz timebase makes one tick 125/3 ns.
    #[repr(C)]
    struct ProcTaskInfo {
        pti_virtual_size: u64,
        pti_resident_size: u64,
        pti_total_user: u64,
        pti_total_system: u64,
        pti_threads_user: u64,
        pti_threads_system: u64,
        pti_policy: i32,
        pti_faults: i32,
        pti_pageins: i32,
        pti_cow_faults: i32,
        pti_messages_sent: i32,
        pti_messages_received: i32,
        pti_syscalls_mach: i32,
        pti_syscalls_unix: i32,
        pti_csw: i32,
        pti_threadnum: i32,
        pti_numrunning: i32,
        pti_priority: i32,
    }

    let mut info: ProcTaskInfo = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTASKINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            std::mem::size_of::<ProcTaskInfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    let mut timebase = MachTimebaseInfo { numer: 0, denom: 0 };
    if unsafe { mach_timebase_info(&mut timebase) } != 0 || timebase.denom == 0 {
        return None;
    }
    let ticks = info.pti_total_user.saturating_add(info.pti_total_system);
    Some(ProcessStats {
        cpu_time_ns: mach_ticks_to_ns(ticks, timebase.numer, timebase.denom),
        rss_bytes: info.pti_resident_size,
    })
}

/// Convert mach_absolute_time ticks to nanoseconds with the host's timebase.
#[cfg(target_os = "macos")]
fn mach_ticks_to_ns(ticks: u64, numer: u32, denom: u32) -> u64 {
    let ns = u128::from(ticks) * u128::from(numer) / u128::from(denom);
    u64::try_from(ns).unwrap_or(u64::MAX)
}

/// Sample CPU time and RSS for a single process on Linux via /proc/<pid>/{stat,statm}.
#[cfg(target_os = "linux")]
pub fn process_stats(pid: Pid) -> Option<ProcessStats> {
    let stat = read_proc_text(format!("/proc/{}/stat", pid)).ok()?;
    // Field 14 (utime) and 15 (stime) — both in clock ticks since process start.
    let after_comm = stat.rfind(')')? + 2;
    let fields: Vec<&str> = stat[after_comm..].split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let clock_ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    if clock_ticks_per_sec == 0 {
        return None;
    }
    let cpu_time_ns = (utime + stime).saturating_mul(1_000_000_000) / clock_ticks_per_sec;

    let statm = std::fs::read_to_string(format!("/proc/{}/statm", pid)).ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    Some(ProcessStats {
        cpu_time_ns,
        rss_bytes: rss_pages.saturating_mul(page_size),
    })
}

/// Sample CPU time and RSS for a process on Windows via the Win32 process APIs
/// (`GetProcessTimes` + `GetProcessMemoryInfo`).
#[cfg(windows)]
pub fn process_stats(pid: Pid) -> Option<ProcessStats> {
    let (cpu_time_ns, rss_bytes) = win::process_stats(pid as u32)?;
    Some(ProcessStats {
        cpu_time_ns,
        rss_bytes,
    })
}

/// Sample CPU time and RSS for a process (stub on platforms without a
/// supported implementation). Always returns `None`.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub fn process_stats(_pid: Pid) -> Option<ProcessStats> {
    None
}

/// Backward-compatible start time comparison.
///
/// Handles the transition from seconds to microseconds on macOS: old records
/// stored seconds (~10^9), new code returns microseconds (~10^15). Values below
/// 10^12 are treated as seconds and compared at second granularity.
fn start_time_matches(actual: u64, expected: u64) -> bool {
    if actual == expected {
        return true;
    }
    // Backward compat: old macOS records stored seconds, new code uses microseconds.
    // Seconds-epoch values are < 10^12; microsecond values are > 10^15.
    if expected < 1_000_000_000_000 && actual >= 1_000_000_000_000 {
        return actual / 1_000_000 == expected;
    }
    false
}

/// Check if a PID belongs to our process by verifying start time.
///
/// If `expected_start_time` is None (legacy records), falls back to PID-only check.
/// Use [`is_our_process_strict`] for signal/kill paths where false positives are dangerous.
pub fn is_our_process(pid: Pid, expected_start_time: Option<u64>) -> bool {
    if !is_alive(pid) {
        return false;
    }
    if let Some(expected) = expected_start_time {
        match process_start_time(pid) {
            Some(actual) => start_time_matches(actual, expected),
            None => false,
        }
    } else {
        // Legacy record without start time — assume ours for status checks
        true
    }
}

/// Whether `pid` now belongs to a process other than the one saved with
/// `saved_start_time`. True only when both start times are known and differ:
/// an unknown one is no proof of reuse, and neither is a saved 0, which macOS
/// builds before 0.1.8 recorded for a VM whose start time they could not read.
pub(crate) fn is_reused_pid(pid: Pid, saved_start_time: Option<u64>) -> bool {
    match (saved_start_time, process_start_time(pid)) {
        (None | Some(0), _) | (_, None) => false,
        (Some(saved), Some(actual)) => !start_time_matches(actual, saved),
    }
}

/// Strict version of [`is_our_process`] for signal/kill paths.
///
/// Returns `false` when start time is missing (legacy records) rather than
/// assuming the PID is ours. Prevents accidentally signaling an unrelated
/// process that reused the same PID.
pub fn is_our_process_strict(pid: Pid, expected_start_time: Option<u64>) -> bool {
    if !is_alive(pid) {
        return false;
    }
    match expected_start_time {
        Some(expected) => match process_start_time(pid) {
            Some(actual) => start_time_matches(actual, expected),
            None => false,
        },
        None => {
            tracing::warn!(
                pid,
                "refusing to verify process without start time (legacy record)"
            );
            false
        }
    }
}

/// Send SIGTERM only if the PID still belongs to our process.
///
/// Uses strict verification — refuses to signal without start time.
pub fn terminate_verified(pid: Pid, start_time: Option<u64>) -> bool {
    if is_our_process_strict(pid, start_time) {
        terminate(pid)
    } else {
        false
    }
}

/// Send SIGKILL only if the PID still belongs to our process.
///
/// Uses strict verification — refuses to signal without start time.
pub fn kill_verified(pid: Pid, start_time: Option<u64>) -> bool {
    if is_our_process_strict(pid, start_time) {
        kill(pid)
    } else {
        false
    }
}

/// The user a process named by a file in machine directory `dir` must run as
/// before this host trusts or signals it, or `None` when there is no such
/// boundary.
///
/// Under per-VM uid isolation a machine's directory belongs to the uid its
/// VMM drops to, and that VMM can write any pid into the files there (its
/// `agent.pid`, a RAM guardian's manifest). Root must not signal a process
/// the machine's own user could not signal itself, so a pid read from such a
/// file counts only when the process runs entirely as the directory's owner
/// ([`runs_only_as`]). The directory itself is trusted: its parent is the
/// host's own `vms` directory, which the machine cannot write, and only root
/// can change who owns it. A directory this process owns has no boundary.
pub(crate) fn machine_dir_untrusted_owner(dir: &std::path::Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(dir).ok()?.uid();
        // SAFETY: geteuid has no preconditions.
        (owner != unsafe { libc::geteuid() }).then_some(owner)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// Whether `pid` runs as `uid` and nothing else: its real, effective, saved
/// and filesystem uids all `uid`, as the kernel reports them. A process that
/// is gone, or whose status cannot be read, does not.
#[cfg(target_os = "linux")]
pub(crate) fn runs_only_as(pid: Pid, uid: u32) -> bool {
    if pid <= 0 {
        return false;
    }
    let Ok(status) = read_proc_text(format!("/proc/{pid}/status")) else {
        return false;
    };
    status_uids_are(&status, uid)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn runs_only_as(pid: Pid, uid: u32) -> bool {
    // No per-VM uid isolation here: the only boundary left is whether the
    // process is alive.
    let _ = uid;
    pid > 0 && is_alive(pid)
}

/// Whether a `/proc/<pid>/status` names `uid` as all four of its uids.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn status_uids_are(status: &str, uid: u32) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .map(|uids| {
            let uids: Vec<_> = uids.split_whitespace().collect();
            uids.len() == 4 && uids.iter().all(|u| u.parse::<u32>().ok() == Some(uid))
        })
        .unwrap_or(false)
}

/// Whether `pid`, read from a file in machine directory `dir`, may be taken
/// as that machine's own process: when the directory belongs to another user
/// ([`machine_dir_untrusted_owner`]), only a process running entirely as that
/// user.
pub(crate) fn machine_named_pid_trusted(dir: &std::path::Path, pid: Pid) -> bool {
    match machine_dir_untrusted_owner(dir) {
        Some(owner) => runs_only_as(pid, owner),
        None => true,
    }
}

/// The pid and start time a machine's pid file (`agent.pid`: a pid line, then
/// optionally its start time) names, when it may be taken as the machine's
/// own process. The file is in the machine's directory, which the machine's
/// user may rewrite under per-VM uid isolation: it is read without following
/// a link, and a live pid in it counts only when that process runs as the
/// machine's own user ([`machine_named_pid_trusted`]), so whatever else it
/// names is never taken for the VM, and never signalled.
pub fn read_machine_pid_file(path: &std::path::Path) -> Option<(Pid, Option<u64>)> {
    let content = crate::nofollow::read_file(path, 256).ok()?;
    let content = String::from_utf8_lossy(&content);
    let mut lines = content.lines();
    let pid = lines.next()?.trim().parse::<Pid>().ok()?;
    let start_time = lines.next().and_then(|s| s.trim().parse::<u64>().ok());
    if let Some(dir) = path.parent() {
        if is_alive(pid) && !machine_named_pid_trusted(dir, pid) {
            tracing::warn!(
                pid,
                path = %path.display(),
                "ignoring a pid file naming a process that does not run as the machine's own user"
            );
            return None;
        }
    }
    Some((pid, start_time))
}

/// SIGKILL `pid`, named by a file in machine directory `dir`, only if it is
/// still the process started at `start_time` and the machine's own
/// ([`machine_named_pid_trusted`]). On Linux the process is pinned by a pidfd
/// across the checks and the signal, so a pid reused in between is never
/// signalled. Returns whether the signal was sent.
#[cfg(target_os = "linux")]
pub(crate) fn kill_machine_named_pid(dir: &std::path::Path, pid: Pid, start_time: u64) -> bool {
    let owner = machine_dir_untrusted_owner(dir);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if pid <= 0 {
            return false;
        }
        // SAFETY: pidfd_open takes a pid and a flags word and returns a new fd.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if fd < 0 {
            return false;
        }
        // SAFETY: a non-negative return is a fresh fd this function owns.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let send = |signal: libc::c_int| {
            // SAFETY: a live pidfd, a signal number, no siginfo and no flags.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            rc == 0
        };
        let identified = process_start_time(pid)
            .is_some_and(|actual| start_time_matches(actual, start_time))
            && owner.is_none_or(|owner| runs_only_as(pid, owner));
        // Still alive after the checks: the pid named the pinned process
        // throughout, since a pid is not reused while its process exists.
        identified && send(0) && send(libc::SIGKILL)
    }
    #[cfg(not(target_os = "linux"))]
    {
        owner.is_none_or(|owner| runs_only_as(pid, owner)) && kill_verified(pid, Some(start_time))
    }
}

/// Identity fallback for our own VM subprocess when start-time can't be verified.
///
/// A live VM is `smolvm-bin _boot-vm <this-vm>/boot-config.json`; that config
/// path is unique per VM, so an alive PID whose argv contains it is unambiguously
/// our VM — a recycled PID belonging to an unrelated process could not carry that
/// exact argument. Lets a teardown confidently kill a VM whose agent vsock is
/// wedged (so no shutdown ack) and whose start-time record is missing, instead of
/// leaking it as an untracked orphan. Returns false if the PID is dead or its
/// argv can't be read / doesn't match.
pub fn cmdline_contains(pid: Pid, needle: &str) -> bool {
    if needle.is_empty() || !is_alive(pid) {
        return false;
    }
    match read_cmdline(pid) {
        Some(cmd) => cmd.contains(needle),
        None => false,
    }
}

/// Read a process's argv as a single space-joined string (best-effort).
#[cfg(target_os = "linux")]
fn read_cmdline(pid: Pid) -> Option<String> {
    // /proc/<pid>/cmdline is NUL-separated argv; join with spaces so a
    // `contains` on a path substring works regardless of arg boundaries.
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    Some(
        raw.split(|b| *b == 0)
            .map(|s| String::from_utf8_lossy(s))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Read a process's argv (macOS: via `ps -o command=`). Best-effort; the orphan
/// leak this guards is Linux-prod, so macOS just needs to not misfire.
#[cfg(not(target_os = "linux"))]
fn read_cmdline(pid: Pid) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Gracefully stop a process.
///
/// 1. Sends SIGTERM
/// 2. Waits up to `timeout` for graceful exit
/// 3. If still running and `force` is true, sends SIGKILL
///
/// Returns `Ok(exit_code)` on success, `Err` if timeout without force.
pub fn stop_process(pid: Pid, timeout: Duration, force: bool) -> Result<i32> {
    // Check if already dead
    if !is_alive(pid) {
        // Try to reap zombie
        if let Some(code) = try_wait(pid) {
            return Ok(code);
        }
        return Ok(0);
    }

    // Send SIGTERM
    if !terminate(pid) {
        // Process already dead - signal couldn't be sent.
        // Try to get exit code; if unavailable (e.g., already reaped), use unknown.
        return Ok(try_wait(pid).unwrap_or(UNKNOWN_EXIT_CODE));
    }

    // Wait for graceful exit
    let start = Instant::now();
    let poll_interval = Duration::from_millis(100);

    while start.elapsed() < timeout {
        if let Some(code) = try_wait(pid) {
            return Ok(code);
        }

        if !is_alive(pid) {
            // Process died during wait - get exit code or return unknown.
            return Ok(try_wait(pid).unwrap_or(UNKNOWN_EXIT_CODE));
        }

        std::thread::sleep(poll_interval);
    }

    // Timeout reached
    if force {
        tracing::debug!(pid = pid, "SIGTERM timeout, sending SIGKILL");
        kill(pid);

        // Wait for SIGKILL to take effect
        std::thread::sleep(SIGKILL_WAIT);

        // Reap the process
        Ok(wait(pid))
    } else {
        Err(Error::agent(
            "stop process",
            format!("timeout waiting for process {} to stop", pid),
        ))
    }
}

/// Optimized process stop with aggressive polling for fast response.
///
/// This version uses a two-phase polling strategy:
/// 1. Aggressive polling (10ms intervals) for the first 100ms
/// 2. Backs off to 100ms intervals for the remainder
///
/// This minimizes latency for processes that exit quickly while
/// still being efficient for slower shutdowns.
pub fn stop_process_fast(pid: Pid, timeout: Duration, force: bool) -> Result<i32> {
    // Check if already dead
    if !is_alive(pid) {
        if let Some(code) = try_wait(pid) {
            return Ok(code);
        }
        return Ok(0);
    }

    // Send SIGTERM
    if !terminate(pid) {
        return Ok(try_wait(pid).unwrap_or(UNKNOWN_EXIT_CODE));
    }

    if let Some(code) = poll_for_exit(pid, timeout) {
        return Ok(code);
    }

    // Timeout reached
    if force {
        tracing::debug!(pid = pid, "SIGTERM timeout, sending SIGKILL");
        kill(pid);

        // Brief wait then poll for exit
        std::thread::sleep(SIGKILL_WAIT);
        Ok(try_wait(pid).unwrap_or_else(|| wait(pid)))
    } else {
        Err(Error::agent(
            "stop process",
            format!("timeout waiting for process {} to stop", pid),
        ))
    }
}

/// Default SIGTERM timeout for VM processes (3 seconds).
///
/// Generous to accommodate guest shutdown + Hypervisor.framework teardown.
pub const VM_SIGTERM_TIMEOUT: Duration = Duration::from_secs(3);

/// Default SIGKILL timeout for VM processes (3 seconds).
///
/// On macOS, Hypervisor.framework VMs can be in uninterruptible kernel state
/// (`hv_vcpu_run`). Even SIGKILL may take 1-3 seconds while the kernel tears
/// down VM resources. This timeout must be long enough for that cleanup.
pub const VM_SIGKILL_TIMEOUT: Duration = Duration::from_secs(3);

/// A process that is still present after SIGKILL was delivered to it.
///
/// SIGKILL cannot be blocked or handled, so the only way to outlive it is a
/// thread that is inside a kernel call the kernel will not interrupt (for
/// example an `open()` of a device whose driver is not responding). Such a
/// thread keeps the process entry, its open files and its listening ports
/// until the call returns or the host reboots; no signal changes that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldProcess {
    /// The process (thread group) id.
    pub pid: Pid,
    /// The threads that have not exited, with their scheduler state letter
    /// from `/proc` (`D` is uninterruptible sleep).
    pub blocked_threads: Vec<(Pid, char)>,
}

impl HeldProcess {
    /// One sentence for the user: which PID was left behind and why.
    pub fn explain(&self) -> String {
        let threads = match self.blocked_threads.as_slice() {
            [] => "a thread of it is".to_string(),
            [(tid, state)] => format!("its thread {tid} (state {state}) is"),
            many => format!(
                "its threads {} are",
                many.iter()
                    .map(|(tid, state)| format!("{tid} (state {state})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        format!(
            "process {} is still present after SIGKILL: {threads} blocked inside the \
             kernel and cannot be killed. The kernel is holding it; it goes away when \
             that kernel call returns or when the host is rebooted",
            self.pid
        )
    }
}

impl HeldProcess {
    /// Why a machine whose previous process is held cannot be started. Every
    /// start path (CLI, API server, embedded runtime) refuses with this text.
    pub fn start_refusal(&self) -> String {
        format!(
            "the previous run of this machine was stopped, but {}; refusing a second \
             launch on its disks until then (delete the machine with --force to remove it)",
            self.explain()
        )
    }
}

/// How [`stop_vm_process_bounded`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmStop {
    /// The process exited with this code.
    Exited(i32),
    /// SIGKILL was delivered and the kernel has not let the process go.
    Held(HeldProcess),
}

/// The process operations a VM stop needs. A trait so a test can stand in a
/// process that survives SIGKILL, which cannot be produced on demand.
pub(crate) trait ProcessControl {
    fn is_alive(&self, pid: Pid) -> bool;
    fn try_wait(&self, pid: Pid) -> Option<i32>;
    fn terminate(&self, pid: Pid) -> bool;
    fn kill(&self, pid: Pid) -> bool;
    fn poll_for_exit(&self, pid: Pid, timeout: Duration) -> Option<i32>;
    fn held_after_kill(&self, pid: Pid) -> Option<HeldProcess>;
}

/// The host's real processes.
pub(crate) struct HostProcesses;

impl ProcessControl for HostProcesses {
    fn is_alive(&self, pid: Pid) -> bool {
        is_alive(pid)
    }
    fn try_wait(&self, pid: Pid) -> Option<i32> {
        try_wait(pid)
    }
    fn terminate(&self, pid: Pid) -> bool {
        terminate(pid)
    }
    fn kill(&self, pid: Pid) -> bool {
        kill(pid)
    }
    fn poll_for_exit(&self, pid: Pid, timeout: Duration) -> Option<i32> {
        poll_for_exit(pid, timeout)
    }
    fn held_after_kill(&self, pid: Pid) -> Option<HeldProcess> {
        held_after_kill(pid)
    }
}

/// Whether `pid` has been killed and is still present: SIGKILL is pending on
/// one of its threads, or its main thread has exited while others remain.
///
/// Right after a kill this is briefly true for any process, so callers ask
/// only once the wait for SIGKILL to take effect has run out, or to explain
/// a process they already found alive.
#[cfg(target_os = "linux")]
pub fn held_after_kill(pid: Pid) -> Option<HeldProcess> {
    if pid <= 0 || !is_alive(pid) {
        return None;
    }
    #[cfg(test)]
    if fake_held::is_held(pid) {
        return Some(fake_held::held(pid));
    }
    let leader_stat = read_proc_text(format!("/proc/{pid}/stat")).ok()?;
    let leader_exited = matches!(linux_stat_state(&leader_stat), Some('Z' | 'X' | 'x'));
    let mut kill_pending = false;
    let mut blocked_threads = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
    {
        let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<Pid>().ok())
        else {
            continue;
        };
        let Some(state) = read_proc_text(entry.path().join("stat"))
            .ok()
            .as_deref()
            .and_then(linux_stat_state)
        else {
            continue;
        };
        if matches!(state, 'Z' | 'X' | 'x') {
            continue;
        }
        blocked_threads.push((tid, state));
        if read_proc_text(entry.path().join("status"))
            .is_ok_and(|status| linux_status_sigkill_pending(&status))
        {
            kill_pending = true;
        }
    }
    blocked_threads.sort_unstable();
    ((leader_exited && !blocked_threads.is_empty()) || kill_pending).then_some(HeldProcess {
        pid,
        blocked_threads,
    })
}

/// Only Linux exposes what is needed to tell a held process from a slow exit.
#[cfg(not(target_os = "linux"))]
pub fn held_after_kill(_pid: Pid) -> Option<HeldProcess> {
    None
}

/// The scheduler state letter from a `/proc/<pid>/stat` line.
#[cfg(target_os = "linux")]
fn linux_stat_state(stat: &str) -> Option<char> {
    let (_, fields) = stat.rsplit_once(") ")?;
    fields.split_ascii_whitespace().next()?.chars().next()
}

/// Whether a `/proc/<pid>/task/<tid>/status` text shows SIGKILL pending on
/// the thread (`SigPnd`) or on its process (`ShdPnd`).
#[cfg(target_os = "linux")]
fn linux_status_sigkill_pending(status: &str) -> bool {
    const SIGKILL_BIT: u64 = 1 << (libc::SIGKILL - 1);
    status.lines().any(|line| {
        line.strip_prefix("SigPnd:")
            .or_else(|| line.strip_prefix("ShdPnd:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .is_some_and(|mask| mask & SIGKILL_BIT != 0)
    })
}

/// Whether `pid` can still run guest or VMM code: it is alive and has not
/// been left behind by a SIGKILL the kernel has yet to finish.
///
/// Use after a stop instead of [`is_alive`] where the question is "may its
/// files be removed and its record marked stopped". A held process executes
/// nothing more: every thread that could still run has exited, and a blocked
/// thread dies as soon as its kernel call returns.
pub fn can_still_run(pid: Pid) -> bool {
    is_alive(pid) && held_after_kill(pid).is_none()
}

/// Stop a VM process with Hypervisor-aware timeouts.
///
/// Two-phase shutdown:
/// 1. SIGTERM → poll up to `sigterm_timeout` with early exit
/// 2. If still alive: SIGKILL → poll up to `sigkill_timeout` with early exit
///
/// Callers must verify process identity BEFORE calling this function.
///
/// Returns `Ok(exit_code)` if the process exited, `Err` if still alive. A
/// process the kernel is holding after SIGKILL is an `Err` whose text says
/// so; callers that can finish their work without the exit use
/// [`stop_vm_process_bounded`].
pub fn stop_vm_process(
    pid: Pid,
    sigterm_timeout: Duration,
    sigkill_timeout: Duration,
) -> Result<i32> {
    match stop_vm_process_bounded(pid, sigterm_timeout, sigkill_timeout)? {
        VmStop::Exited(code) => Ok(code),
        VmStop::Held(held) => Err(Error::agent("stop vm process", held.explain())),
    }
}

/// [`stop_vm_process`], reporting a process the kernel is holding after
/// SIGKILL as [`VmStop::Held`] instead of an error.
///
/// Either way the call returns within the two timeouts. A held process runs
/// no more code, so a stop or delete can complete around it: the caller
/// marks the machine stopped, tells the user which PID was left behind, and
/// does not wait for an exit that may only come with a reboot.
pub fn stop_vm_process_bounded(
    pid: Pid,
    sigterm_timeout: Duration,
    sigkill_timeout: Duration,
) -> Result<VmStop> {
    #[cfg(all(test, target_os = "linux"))]
    if fake_held::is_held(pid) {
        return Ok(VmStop::Held(fake_held::held(pid)));
    }
    stop_vm_process_with(&HostProcesses, pid, sigterm_timeout, sigkill_timeout)
}

/// A stand-in for a process the kernel is holding after SIGKILL, for tests of
/// the code that stops, deletes and restarts machines. Such a process cannot
/// be produced on demand, so a test registers a PID here and the liveness,
/// start-time, held-state and stop functions above answer for it as they
/// would for the real thing. The PIDs are above the kernel's largest
/// possible PID, so no real process is ever looked at or signalled.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod fake_held {
    use super::{HeldProcess, Pid};
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Mutex;

    /// The start time every fake process reports.
    pub(crate) const START_TIME: u64 = 424_242;

    /// Linux caps PIDs at 4194304.
    static NEXT_PID: AtomicI32 = AtomicI32::new(5_000_000);
    static HELD: Mutex<BTreeSet<Pid>> = Mutex::new(BTreeSet::new());

    /// A fake held process. Dropping it, or calling [`FakeHeld::disappear`],
    /// is the host reboot: the process is gone.
    pub(crate) struct FakeHeld {
        pub(crate) pid: Pid,
    }

    impl FakeHeld {
        /// The process goes away, as it does when the host reboots.
        pub(crate) fn disappear(&self) {
            HELD.lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.pid);
        }
    }

    impl Drop for FakeHeld {
        fn drop(&mut self) {
            self.disappear();
        }
    }

    /// Register a new fake held process with a PID of its own.
    pub(crate) fn hold() -> FakeHeld {
        let pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
        HELD.lock().unwrap_or_else(|e| e.into_inner()).insert(pid);
        FakeHeld { pid }
    }

    pub(crate) fn is_held(pid: Pid) -> bool {
        HELD.lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&pid)
    }

    pub(crate) fn held(pid: Pid) -> HeldProcess {
        HeldProcess {
            pid,
            blocked_threads: vec![(pid + 1_000_000, 'D')],
        }
    }
}

pub(crate) fn stop_vm_process_with(
    processes: &dyn ProcessControl,
    pid: Pid,
    sigterm_timeout: Duration,
    sigkill_timeout: Duration,
) -> Result<VmStop> {
    if !processes.is_alive(pid) {
        return Ok(VmStop::Exited(
            processes.try_wait(pid).unwrap_or(UNKNOWN_EXIT_CODE),
        ));
    }
    // Already killed, by an earlier stop or by its own exit: another signal
    // changes nothing. Give the exit the SIGKILL wait to finish, since a
    // process that is exiting normally looks the same for a moment.
    if processes.held_after_kill(pid).is_some() {
        if let Some(code) = processes.poll_for_exit(pid, sigkill_timeout) {
            return Ok(VmStop::Exited(code));
        }
        if let Some(held) = processes.held_after_kill(pid) {
            return Ok(VmStop::Held(held));
        }
    }

    // Phase 1: SIGTERM + poll
    if !processes.terminate(pid) {
        // A failed signal is not evidence of exit: EPERM leaves the VMM alive.
        // Only return success when the child has exited or the PID is gone.
        if let Some(code) = processes.try_wait(pid) {
            return Ok(VmStop::Exited(code));
        }
        if !processes.is_alive(pid) {
            return Ok(VmStop::Exited(UNKNOWN_EXIT_CODE));
        }
        return Err(Error::agent(
            "stop vm process",
            format!("process {pid} is still alive after SIGTERM failed"),
        ));
    }

    if let Some(code) = processes.poll_for_exit(pid, sigterm_timeout) {
        return Ok(VmStop::Exited(code));
    }

    // Phase 2: SIGKILL + poll
    tracing::debug!(pid, "SIGTERM timeout, sending SIGKILL");
    processes.kill(pid);

    if let Some(code) = processes.poll_for_exit(pid, sigkill_timeout) {
        return Ok(VmStop::Exited(code));
    }

    // SIGKILL was delivered and the wait for it ran out. What is left is
    // inside the kernel; more waiting or more signals do not help.
    if let Some(held) = processes.held_after_kill(pid) {
        return Ok(VmStop::Held(held));
    }

    Err(Error::agent(
        "stop vm process",
        format!("process {} still alive after SIGTERM+SIGKILL", pid),
    ))
}

/// How waiting on a process's exit event ended.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
enum ExitEvent {
    Exited,
    TimedOut,
    /// No exit event for this process here: fall back to polling.
    Unavailable,
}

/// Block until `pid` exits or `timeout` passes, woken by the kernel at the
/// moment of exit rather than by a polling tick. Works for processes that are
/// not our children, which a VM started by an earlier CLI invocation is not.
#[cfg(target_os = "linux")]
fn wait_for_exit_event(pid: Pid, timeout: Duration) -> ExitEvent {
    // SAFETY: pidfd_open takes a pid and a flags word and returns a new fd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if fd < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => ExitEvent::Exited,
            _ => ExitEvent::Unavailable,
        };
    }
    // SAFETY: a non-negative return is a fresh fd this function owns.
    let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd as i32) };
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let mut pollfd = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&fd),
            events: libc::POLLIN,
            revents: 0,
        };
        // Round up: poll counts whole milliseconds, and truncating would
        // return before the deadline.
        let ms = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as i32;
        // SAFETY: one valid pollfd for the pidfd owned above.
        let rc = unsafe { libc::poll(&mut pollfd, 1, ms) };
        if rc > 0 {
            return ExitEvent::Exited;
        }
        if rc == 0 {
            if Instant::now() < deadline {
                continue;
            }
            return ExitEvent::TimedOut;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return ExitEvent::Unavailable;
        }
    }
}

/// kqueue can report EV_ERROR as an event; only NOTE_EXIT confirms death.
#[cfg(target_os = "macos")]
fn mac_process_exit_event(event: &libc::kevent) -> bool {
    event.filter == libc::EVFILT_PROC
        && event.flags & libc::EV_ERROR == 0
        && event.fflags & libc::NOTE_EXIT != 0
}

/// [`wait_for_exit_event`] through kqueue's `NOTE_EXIT`.
#[cfg(target_os = "macos")]
fn wait_for_exit_event(pid: Pid, timeout: Duration) -> ExitEvent {
    // SAFETY: kqueue takes no arguments and returns a new fd or -1.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return ExitEvent::Unavailable;
    }
    // SAFETY: a non-negative return is a fresh fd this function owns.
    let kq = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(kq) };
    let kq_fd = std::os::fd::AsRawFd::as_raw_fd(&kq);
    let change = libc::kevent {
        ident: pid as libc::uintptr_t,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: registers one kevent from a valid struct; no events are read.
    if unsafe { libc::kevent(kq_fd, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => ExitEvent::Exited,
            _ => ExitEvent::Unavailable,
        };
    }
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = libc::timespec {
            tv_sec: remaining.as_secs() as libc::time_t,
            tv_nsec: remaining.subsec_nanos() as libc::c_long,
        };
        // SAFETY: an all-zero kevent is a valid output buffer for one event.
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        // SAFETY: waits for at most one event into `event`, with a valid timeout.
        let rc = unsafe { libc::kevent(kq_fd, std::ptr::null(), 0, &mut event, 1, &wait) };
        if rc > 0 {
            return if mac_process_exit_event(&event) {
                ExitEvent::Exited
            } else {
                ExitEvent::Unavailable
            };
        }
        if rc == 0 {
            if Instant::now() < deadline {
                continue;
            }
            return ExitEvent::TimedOut;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return ExitEvent::Unavailable;
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn wait_for_exit_event(_pid: Pid, _timeout: Duration) -> ExitEvent {
    ExitEvent::Unavailable
}

/// Wait for process exit, returning `Some(exit_code)` if it exits within the
/// timeout. Uses the kernel's exit event where there is one, so the exit is
/// seen when it happens. Elsewhere it polls, aggressively at first and then
/// backing off.
pub(crate) fn poll_for_exit(pid: Pid, timeout: Duration) -> Option<i32> {
    #[cfg(all(test, target_os = "linux"))]
    if fake_held::is_held(pid) {
        let _ = timeout;
        return None;
    }
    if let Some(code) = try_wait(pid) {
        return Some(code);
    }
    match wait_for_exit_event(pid, timeout) {
        // Reaps our own child and reads its code. Anyone else's exit code is
        // not ours to read.
        ExitEvent::Exited => return Some(reap_after_exit_event(pid)),
        ExitEvent::TimedOut => {
            return try_wait(pid).or_else(|| (!is_alive(pid)).then_some(UNKNOWN_EXIT_CODE));
        }
        ExitEvent::Unavailable => {}
    }
    let start = Instant::now();
    let mut poll_count: u32 = 0;

    while start.elapsed() < timeout {
        if let Some(code) = try_wait(pid) {
            return Some(code);
        }
        if !is_alive(pid) {
            return Some(try_wait(pid).unwrap_or(UNKNOWN_EXIT_CODE));
        }

        let interval = if poll_count < FAST_POLL_COUNT {
            FAST_POLL_INTERVAL
        } else {
            Duration::from_millis(100)
        };
        poll_count += 1;
        std::thread::sleep(interval);
    }
    None
}

/// How long to keep trying to reap a child after its exit event. The event can
/// arrive a moment before the child is reapable; until it is reaped it stays a
/// zombie that [`is_alive`] counts as running.
const REAP_AFTER_EXIT_EVENT: Duration = Duration::from_millis(100);

/// Reap `pid` after its exit event and read its exit code: our own child
/// within [`REAP_AFTER_EXIT_EVENT`], anyone else's as soon as it is gone.
fn reap_after_exit_event(pid: Pid) -> i32 {
    let deadline = Instant::now() + REAP_AFTER_EXIT_EVENT;
    loop {
        if let Some(code) = try_wait(pid) {
            return code;
        }
        if !is_alive(pid) || Instant::now() >= deadline {
            return UNKNOWN_EXIT_CODE;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Result of a fork operation.
#[derive(Debug)]
pub enum ForkResult {
    /// This is the parent process. Contains the child's PID.
    Parent(Pid),
    /// This is the child process.
    Child,
}

/// Fork a child process that becomes a session leader.
///
/// This function provides a safe interface to fork a child process and
/// have it call `setsid()` to become a session leader. This is commonly
/// used to detach VM processes from the parent's session so they survive
/// if the parent is killed.
///
/// # Arguments
///
/// * `child_fn` - A closure to run in the child process. The closure must
///   never return - it should either call `std::process::exit()` or exec
///   another program.
///
/// # Returns
///
/// * `Ok(pid)` - The child's PID if this is the parent process
/// * `Err` - If the fork failed
///
/// # Example
///
/// ```ignore
/// let child_pid = fork_session_leader(|| {
///     // This runs in the child process as a session leader
///     launch_vm(...);
///     std::process::exit(0);
/// })?;
/// ```
#[cfg(unix)]
pub fn fork_session_leader<F>(child_fn: F) -> Result<Pid>
where
    F: FnOnce(),
{
    // SAFETY: fork() creates a new process. The child inherits the parent's
    // memory space as copy-on-write. We must be careful not to:
    // - Hold any locks across fork (we don't)
    // - Use async-signal-unsafe functions in the child before exec
    //
    // The child immediately calls setsid() and then the user-provided closure,
    // which is expected to exec or exit.
    let pid = unsafe { libc::fork() };

    match pid {
        -1 => {
            // Fork failed
            let err = std::io::Error::last_os_error();
            Err(Error::vm_creation(format!("fork failed: {}", err)))
        }
        0 => {
            // Child process
            //
            // SAFETY: setsid() is safe to call immediately after fork.
            // It creates a new session and makes this process the session leader,
            // detaching it from the parent's controlling terminal.
            unsafe {
                libc::setsid();
            }

            // Close inherited file descriptors to prevent holding parent's
            // database locks, sockets, and other resources. Keep stdin(0),
            // stdout(1), stderr(2) for error output during child setup.
            // The child opens fresh fds for everything it needs.
            close_inherited_fds_from(3);

            // Run the user-provided closure
            child_fn();

            // If the closure returns (it shouldn't), exit with error
            //
            // SAFETY: _exit() is safe in the child after fork. We use _exit()
            // instead of exit() to avoid running atexit handlers and flushing
            // stdio buffers that were inherited from the parent.
            unsafe {
                libc::_exit(1);
            }
        }
        child_pid => {
            // Parent process
            Ok(child_pid)
        }
    }
}

/// `fork()`-based session-leader launch is a Unix-only mechanism. The Windows
/// host never uses the in-process fork launch path; it always launches the VM
/// boot as a `smolvm _boot-vm` subprocess via `Command::new`.
#[cfg(not(unix))]
pub fn fork_session_leader<F>(_child_fn: F) -> Result<Pid>
where
    F: FnOnce(),
{
    Err(Error::vm_creation(
        "fork-based launch is not supported on Windows; use the subprocess launch path",
    ))
}

/// Redirect stdin, stdout, and stderr to `/dev/null`.
///
/// Call this in a forked child process before launching a long-running
/// background task (e.g. a VM via `krun_start_enter`). Without this,
/// the child inherits the parent's terminal file descriptors and libkrun's
/// internal threads may read from stdin or set terminal attributes,
/// stealing keystrokes from the user's shell.
///
/// Must be called **after** any `eprintln!()` diagnostics that need the
/// real stderr, but **before** the point of no return (`krun_start_enter`).
#[cfg(unix)]
pub fn detach_stdio() {
    unsafe {
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if devnull >= 0 {
            libc::dup2(devnull, 0); // stdin
            libc::dup2(devnull, 1); // stdout
            libc::dup2(devnull, 2); // stderr
            if devnull > 2 {
                libc::close(devnull);
            }
        }
    }
}

/// No-op on Windows: there is no `/dev/null` fd-redirection model; the
/// subprocess launch path configures the child's stdio via `Command` instead.
#[cfg(not(unix))]
pub fn detach_stdio() {}

/// Open the log at `path` to append to, creating it when missing. A machine's
/// log sits in its directory, which its VMM owns once it has run, and this
/// process may be root: never append through a link at the name, nor to a
/// file with another name, nor block on a FIFO.
#[cfg(unix)]
pub(crate) fn open_append_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular log file", path.display()),
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_append_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Give the log at `path` ([`open_append_log`]) to (`uid`, `gid`), the
/// identity its machine's VMM is about to drop to.
///
/// A log this process or its launcher opened as root is root's, mode 0644, in
/// a directory that is already the VM's. Once the VMM has dropped it still
/// writes the log through the descriptor it holds, but can no longer open it
/// to rotate it ([`crate::log_rotation::spawn_size_cap`]), so the log would
/// grow for as long as the guest makes the VMM write. The change goes through
/// the descriptor, so it lands on the file that was checked.
#[cfg(target_os = "linux")]
pub(crate) fn give_log(path: &std::path::Path, uid: u32, gid: u32) -> std::io::Result<()> {
    std::os::unix::fs::fchown(open_append_log(path)?, Some(uid), Some(gid))
}

/// Redirect stdin/stdout to `/dev/null` and stderr to a log file
/// ([`open_append_log`]).
///
/// This keeps background children detached from the user's terminal while
/// preserving boot-time diagnostics for later inspection.
#[cfg(unix)]
pub fn detach_stdio_to_stderr_file(path: &std::path::Path) -> std::io::Result<()> {
    let stderr_fd = open_append_log(path)?.into_raw_fd();

    unsafe {
        let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if devnull < 0 {
            libc::close(stderr_fd);
            return Err(std::io::Error::last_os_error());
        }

        libc::dup2(devnull, 0); // stdin
        libc::dup2(devnull, 1); // stdout
        libc::dup2(stderr_fd, 2); // stderr

        if devnull > 2 {
            libc::close(devnull);
        }
        if stderr_fd > 2 {
            libc::close(stderr_fd);
        }
    }

    Ok(())
}

/// Windows: redirect this process's stderr to a log file via `SetStdHandle`.
///
/// The fd-level `dup2` of stdin/stdout to `/dev/null` has no portable analog
/// and is unnecessary here (the boot subprocess is launched with inherited or
/// null handles by the parent `Command`); only the stderr log redirection is
/// reproduced so boot diagnostics are captured.
#[cfg(not(unix))]
pub fn detach_stdio_to_stderr_file(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};

    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    // Keep the file handle alive for the process lifetime by leaking it; the
    // OS handle now backs stderr.
    let handle = stderr_file.as_raw_handle();
    std::mem::forget(stderr_file);
    // SAFETY: `handle` is a valid file handle that we have intentionally leaked
    // so it outlives this call and remains valid as the process's stderr.
    let ok = unsafe { SetStdHandle(STD_ERROR_HANDLE, handle as _) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Exit this process once `parent` is no longer its parent.
///
/// When the parent dies, the kernel reparents this process (to init, launchd
/// or a subreaper), so `getppid()` stops matching. A thread polls for that and
/// exits, taking a VM this process runs down with it. Pass the parent's pid as
/// the parent saw it before forking: a parent that dies before the first poll
/// is still caught. Uses only `getppid` and `nanosleep`.
#[cfg(unix)]
pub fn exit_when_parent_is_not(parent: Pid) {
    exit_when_parent_is_not_with(parent, || {});
}

/// [`exit_when_parent_is_not`], running `before_exit` once the parent is gone
/// and before this process exits, such as shutting a guest down cleanly so its
/// writes reach disk. `before_exit` must bound its own time.
#[cfg(unix)]
pub fn exit_when_parent_is_not_with(parent: Pid, before_exit: impl FnOnce() + Send + 'static) {
    let watch = std::thread::Builder::new()
        .name("parent-death-watch".into())
        .spawn(move || {
            while unsafe { libc::getppid() } == parent {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            before_exit();
            exit_child(0);
        });
    if let Err(e) = watch {
        // without the watch this process outlives its parent: say so
        eprintln!("smolvm: could not watch for the parent process to exit: {e}");
    }
}

/// Exit the current process immediately without cleanup.
///
/// On Unix this is a safe wrapper around `libc::_exit()` for use in forked
/// child processes — it avoids running atexit handlers and flushing stdio
/// buffers inherited from the parent. On Windows (no fork) it is a plain
/// process exit.
///
/// # Safety
///
/// This function never returns.
#[cfg(unix)]
pub fn exit_child(code: i32) -> ! {
    // SAFETY: _exit() is safe in a forked child process. Using _exit() instead
    // of exit() ensures we don't run atexit handlers or flush stdio buffers
    // that were inherited from the parent process.
    unsafe {
        libc::_exit(code);
    }
}

/// Exit the current process immediately (Windows). No fork is involved, so a
/// normal `process::exit` is correct.
#[cfg(not(unix))]
pub fn exit_child(code: i32) -> ! {
    std::process::exit(code)
}

/// A handle to a running child process.
///
/// Provides methods to check status, stop, and kill the process.
#[derive(Debug)]
pub struct ChildProcess {
    pid: Pid,
    /// Start time captured at creation for PID reuse detection.
    start_time: Option<u64>,
    exit_code: Option<i32>,
}

impl ChildProcess {
    /// Create a new child process handle, capturing start time immediately.
    pub fn new(pid: Pid) -> Self {
        Self::from_identity(pid, process_start_time(pid))
    }

    /// Reattach using the identity already verified by the caller; resampling
    /// here could silently bind this handle to a recycled PID.
    pub(crate) fn from_identity(pid: Pid, start_time: Option<u64>) -> Self {
        Self {
            pid,
            start_time,
            exit_code: None,
        }
    }

    /// Get the process ID.
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Get the start time captured when this handle was created.
    pub fn start_time(&self) -> Option<u64> {
        self.start_time
    }

    /// Check if the process is still running.
    pub fn is_running(&mut self) -> bool {
        if self.exit_code.is_some() {
            return false;
        }

        if let Some(code) = try_wait(self.pid) {
            self.exit_code = Some(code);
            false
        } else {
            is_alive(self.pid)
        }
    }

    /// Get the exit code if the process has exited.
    pub fn exit_code(&mut self) -> Option<i32> {
        if self.exit_code.is_none() {
            self.exit_code = try_wait(self.pid);
        }
        self.exit_code
    }

    /// Wait for the process to exit (blocking).
    pub fn wait(&mut self) -> i32 {
        if let Some(code) = self.exit_code {
            return code;
        }

        let code = wait(self.pid);
        self.exit_code = Some(code);
        code
    }

    /// Send SIGTERM to the process.
    pub fn terminate(&self) -> bool {
        terminate(self.pid)
    }

    /// Send SIGKILL to the process.
    pub fn kill(&self) -> bool {
        kill(self.pid)
    }

    /// Gracefully stop the process.
    ///
    /// Sends SIGTERM, waits for `timeout`, then SIGKILL if `force` is true.
    pub fn stop(&mut self, timeout: Duration, force: bool) -> Result<i32> {
        if let Some(code) = self.exit_code {
            return Ok(code);
        }

        let code = stop_process(self.pid, timeout, force)?;
        self.exit_code = Some(code);
        Ok(code)
    }
}

// ============================================================================
// SIGINT guard — kill a VM child process on Ctrl+C
// ============================================================================

/// PID for the SIGINT handler to kill on Ctrl+C.
/// Set by [`SigintGuard::new`], cleared on drop/disarm.
static SIGINT_CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// RAII guard that ensures a VM child process is killed on Ctrl+C.
///
/// Without this, SIGINT terminates the parent immediately (default handler)
/// without running Rust destructors, so [`AgentManager::drop`] never fires
/// and the separate-process-group VM child is orphaned.
///
/// The signal handler only calls `kill()` and `_exit()` (async-signal-safe).
pub struct SigintGuard(());

impl SigintGuard {
    /// Install a SIGINT handler that will SIGTERM+SIGKILL the given PID.
    #[cfg(unix)]
    pub fn new(pid: Pid) -> Self {
        // The SSH proxy owns the boot process from spawn through the durable
        // Running commit. Killing it here could undo a committed resume.
        if crate::ssh::ownership::managed() {
            return Self(());
        }
        SIGINT_CHILD_PID.store(pid, Ordering::SeqCst);
        unsafe {
            libc::signal(
                libc::SIGINT,
                sigint_kill_handler as *const () as libc::sighandler_t,
            );
        }
        Self(())
    }

    /// Windows: POSIX signal-handler installation has no direct equivalent and
    /// the orphaned-process-group concern does not apply. The guard is inert.
    #[cfg(not(unix))]
    pub fn new(_pid: Pid) -> Self {
        Self(())
    }

    /// Disarm the guard: clear the PID, restore default handler, skip Drop.
    ///
    /// Use when transitioning to a phase with its own SIGINT handling
    /// (e.g., interactive exec).
    pub fn disarm(self) {
        SIGINT_CHILD_PID.store(0, Ordering::SeqCst);
        #[cfg(unix)]
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
        std::mem::forget(self);
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        SIGINT_CHILD_PID.store(0, Ordering::SeqCst);
        #[cfg(unix)]
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
    }
}

/// SIGINT handler: SIGTERM the child, brief busy-wait, escalate to SIGKILL, then _exit.
///
/// SAFETY: Only calls `kill()` and `_exit()`, both async-signal-safe.
#[cfg(unix)]
extern "C" fn sigint_kill_handler(_sig: libc::c_int) {
    let pid = SIGINT_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
            for _ in 0..10 {
                if libc::kill(pid, 0) != 0 {
                    break;
                }
            }
            if libc::kill(pid, 0) == 0 {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
    unsafe {
        libc::_exit(128 + libc::SIGINT);
    }
}

/// `MOVE_MOUNT_F_EMPTY_PATH` from <linux/mount.h>; the libc crate defines it
/// for glibc only.
#[cfg(target_os = "linux")]
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;

/// `FSOPEN_CLOEXEC`, `FSCONFIG_SET_STRING`, `FSCONFIG_CMD_CREATE` and
/// `FSMOUNT_CLOEXEC` from <linux/mount.h>, and `CLOSE_RANGE_CLOEXEC` from
/// <linux/close_range.h>; the libc crate defines none of the first four and
/// the last for glibc only.
#[cfg(target_os = "linux")]
const FSOPEN_CLOEXEC: libc::c_uint = 0x0000_0001;
#[cfg(target_os = "linux")]
const FSCONFIG_SET_STRING: libc::c_uint = 1;
#[cfg(target_os = "linux")]
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
#[cfg(target_os = "linux")]
const FSMOUNT_CLOEXEC: libc::c_uint = 0x0000_0001;
#[cfg(target_os = "linux")]
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

#[cfg(test)]
mod tests {
    /// A private tmpfs refuses what exceeds its limits by itself, whoever
    /// writes and whatever the host's shared memory still has room for, and is
    /// gone with its owner.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_private_tmpfs_holds_no_more_than_its_limits() {
        use std::io::Write;

        const LIMIT: u64 = 1 << 20;
        let tmpfs = match super::private_tmpfs(LIMIT, 4) {
            Ok(tmpfs) => tmpfs,
            // A host that lets this user mount nothing.
            Err(e) => {
                eprintln!("skipping a_private_tmpfs_holds_no_more_than_its_limits: {e}");
                return;
            }
        };
        let root = tmpfs.path.clone();
        let mut file = std::fs::File::create(root.join("blob")).unwrap();
        let error = file.write_all(&vec![0u8; 2 * LIMIT as usize]).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert!(file.metadata().unwrap().len() <= LIMIT);
        drop(file);
        std::fs::remove_file(root.join("blob")).unwrap();
        // The root directory is one of the four inodes. The removed file keeps
        // its own while a child another test is starting has a copy of it open.
        let deadline = Instant::now() + Duration::from_secs(5);
        for name in ["a", "b", "c"] {
            while let Err(error) = std::fs::File::create(root.join(name)) {
                assert!(Instant::now() < deadline, "{name}: {error}");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let error = std::fs::File::create(root.join("d")).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));

        drop(tmpfs);
        assert!(!root.exists());
    }

    /// A process counts as a machine's only when all four of its uids are
    /// the machine's.
    #[test]
    fn a_status_names_one_uid_only_when_all_four_are_it() {
        let status = |uids: &str| format!("Name:\tsleep\nUid:\t{uids}\nGid:\t0\t0\t0\t0\n");
        assert!(super::status_uids_are(
            &status("2000000\t2000000\t2000000\t2000000"),
            2_000_000
        ));
        assert!(!super::status_uids_are(&status("0\t0\t0\t0"), 2_000_000));
        assert!(!super::status_uids_are(
            &status("2000000\t0\t2000000\t2000000"),
            2_000_000
        ));
        assert!(!super::status_uids_are(
            &status("2000000\t2000000\t0\t2000000"),
            2_000_000
        ));
        assert!(!super::status_uids_are("Name:\tx\n", 2_000_000));
    }

    /// A pid file is never read through a link, and a pid named in a
    /// directory another user owns must run as that user to count; this
    /// test's own directory has no such boundary.
    #[cfg(unix)]
    #[test]
    fn pid_files_are_read_without_links_and_named_pids_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id() as super::Pid;
        let start = super::process_start_time(me).unwrap();
        std::fs::write(dir.path().join("agent.pid"), format!("{me}\n{start}\n")).unwrap();
        assert_eq!(
            super::read_machine_pid_file(&dir.path().join("agent.pid")),
            Some((me, Some(start)))
        );
        std::fs::write(dir.path().join("elsewhere"), format!("{me}\n{start}\n")).unwrap();
        std::fs::remove_file(dir.path().join("agent.pid")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("agent.pid"))
            .unwrap();
        assert_eq!(
            super::read_machine_pid_file(&dir.path().join("agent.pid")),
            None
        );

        assert_eq!(super::machine_dir_untrusted_owner(dir.path()), None);
        assert!(super::machine_named_pid_trusted(dir.path(), me));
        #[cfg(target_os = "linux")]
        {
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            assert!(super::runs_only_as(me, uid));
            assert!(!super::runs_only_as(me, uid + 1));
            assert!(!super::runs_only_as(i32::MAX, uid));
        }
    }

    /// A pid named by a machine's file is signalled only when it is still the
    /// process started then: another start time leaves it alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_machine_named_pid_with_another_start_time_is_not_signalled() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as super::Pid;
        let start = super::process_start_time(pid).unwrap();
        assert!(!super::kill_machine_named_pid(dir.path(), pid, start + 1));
        assert!(super::is_alive(pid));
        assert!(super::kill_machine_named_pid(dir.path(), pid, start));
        let status = child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    /// A VMM recorded at its launch holds its uid against sweeps while it
    /// runs; a record of a process gone is dropped, and a sweep that finds a
    /// live record or a shared machine sweeps nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_recorded_launch_holds_its_uid_against_sweeps() {
        let registry = tempfile::tempdir().unwrap();
        let uid = 2_000_123;
        assert!(!super::vm_uid_has_recorded_vmm(registry.path(), uid));
        let guard = super::begin_vm_uid_launch(registry.path(), uid).unwrap();
        super::record_vm_uid_launch(registry.path(), uid, std::process::id() as super::Pid);
        drop(guard);
        assert!(super::vm_uid_has_recorded_vmm(registry.path(), uid));
        assert!(!super::sweep_vm_uid(registry.path(), uid, || false).unwrap());
        let dir = registry.path().join("vmms").join(uid.to_string());
        for entry in std::fs::read_dir(&dir).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
        std::fs::write(dir.join(format!("{}-1", i32::MAX)), b"").unwrap();
        assert!(!super::vm_uid_has_recorded_vmm(registry.path(), uid));
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "a dead record is dropped"
        );
        assert!(
            !super::sweep_vm_uid(registry.path(), uid, || true).unwrap(),
            "shared"
        );
    }

    /// Only uids in the per-VM range are ever swept, and only by root.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_per_vm_uids_are_swept() {
        assert!(super::is_vm_uid(2_000_000));
        assert!(!super::is_vm_uid(0));
        assert!(!super::is_vm_uid(1000));
        assert!(super::kill_all_as_vm_uid(0).is_err());
        assert!(super::kill_all_as_vm_uid(1000).is_err());
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(super::kill_all_as_vm_uid(2_000_000).is_err(), "root only");
        }
    }

    #[test]
    fn cpu_max_quota_scales_to_the_period_with_the_kernel_floor() {
        // 200 millicpus = 0.2 CPU = 20 ms per 100 ms period.
        assert_eq!(super::cpu_max_quota_us(200_000, 100_000), 20_000);
        assert_eq!(super::cpu_max_quota_us(4_000_000, 100_000), 400_000);
        // Under 1 ms per period the kernel refuses; systemd raises it to 1 ms.
        assert_eq!(super::cpu_max_quota_us(1_000, 100_000), 1_000);
        assert_eq!(super::cpu_max_quota_us(200_000, 50_000), 10_000);
    }

    #[test]
    fn a_grant_under_one_percent_stretches_the_period_instead_of_rounding_up() {
        assert_eq!(super::cpu_max_line(4_000_000), "400000 100000");
        assert_eq!(super::cpu_max_line(200_000), "20000 100000");
        assert_eq!(super::cpu_max_line(10_000), "1000 100000");
        // 5 millicpus: 1 ms per 200 ms, not 1 ms per 100 ms.
        assert_eq!(super::cpu_max_line(5_000), "1000 200000");
        // 1 millicpu reaches the kernel's 1 s maximum period exactly.
        assert_eq!(super::cpu_max_line(1_000), "1000 1000000");
        for usec in [1_000, 3_000, 5_000, 9_999, 10_000, 200_000] {
            assert!(
                super::cpu_max_matches(&super::cpu_max_line(usec), usec),
                "{usec}"
            );
        }
    }

    #[test]
    fn cpu_max_read_back_must_grant_the_requested_quota() {
        assert!(super::cpu_max_matches("20000 100000\n", 200_000));
        assert!(super::cpu_max_matches("400000 100000", 4_000_000));
        assert!(super::cpu_max_matches("10000 50000", 200_000));
        assert!(!super::cpu_max_matches("400000 100000", 200_000));
        assert!(!super::cpu_max_matches("max 100000", 200_000));
        assert!(!super::cpu_max_matches("20000 0", 200_000));
        assert!(!super::cpu_max_matches("", 200_000));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn kqueue_errors_are_not_process_exit_events() {
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        event.filter = libc::EVFILT_PROC;
        event.fflags = libc::NOTE_EXIT;
        assert!(super::mac_process_exit_event(&event));
        event.flags = libc::EV_ERROR;
        assert!(!super::mac_process_exit_event(&event));
        event.flags = 0;
        event.fflags = 0;
        assert!(!super::mac_process_exit_event(&event));
    }

    #[cfg(windows)]
    #[test]
    fn an_exited_process_can_return_still_active_as_its_exit_code() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 259"])
            .spawn()
            .unwrap();
        let pid = child.id() as Pid;
        // Retain Child's handle so Windows keeps the process object available.
        assert_eq!(child.wait().unwrap().code(), Some(259));
        assert!(!is_alive(pid));
        assert_eq!(try_wait(pid), Some(259));
        assert_eq!(wait(pid), 259);
    }

    #[cfg(unix)]
    #[test]
    fn poll_for_exit_reads_a_child_exit_code() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 0.2; exit 3"])
            .spawn()
            .unwrap();
        assert_eq!(
            poll_for_exit(child.id() as Pid, Duration::from_secs(5)),
            Some(3)
        );
        // poll_for_exit already reaped it, so this only errs; it is here
        // because the zombie lint cannot see that.
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn poll_for_exit_gives_up_at_the_timeout() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let started = Instant::now();
        assert_eq!(
            poll_for_exit(child.id() as Pid, Duration::from_millis(150)),
            None
        );
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(150), "{waited:?}");
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Inside a smol machine the home is overlayfs and `/workspace` is ext4, so
    /// state moves; anywhere the home can back idmapped mounts it stays put.
    #[cfg(target_os = "linux")]
    #[test]
    fn state_moves_to_workspace_only_off_an_overlay_home() {
        const EXT4: i64 = 0xEF53;
        assert!(super::choose_workspace_root(
            Some(super::OVERLAYFS_MAGIC),
            Some(EXT4)
        ));
        assert!(!super::choose_workspace_root(Some(EXT4), Some(EXT4)));
        assert!(!super::choose_workspace_root(
            Some(super::OVERLAYFS_MAGIC),
            None
        ));
        assert!(!super::choose_workspace_root(
            Some(super::OVERLAYFS_MAGIC),
            Some(super::OVERLAYFS_MAGIC)
        ));
    }

    /// The process [`a_child_exits_when_its_parent_is_gone`] starts: it watches
    /// the pid in `SMOLVM_TEST_WATCH_PARENT`, then runs to its own end. Only
    /// meaningful as that test's child.
    #[cfg(unix)]
    #[test]
    #[ignore = "a child process of a_child_exits_when_its_parent_is_gone"]
    fn parent_watch_child() {
        let Some(watched) = std::env::var("SMOLVM_TEST_WATCH_PARENT")
            .ok()
            .and_then(|pid| pid.parse::<Pid>().ok())
        else {
            return;
        };
        exit_when_parent_is_not(watched);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        exit_child(3);
    }

    /// A child that watches for a parent it doesn't have exits at once (its
    /// parent is gone, as far as it can tell); one watching its real parent
    /// keeps running (#1193). The child is a fresh process, as `_boot-vm` is:
    /// forked from the test harness, which runs many threads, its watch thread
    /// can fail to start, and production never forks such a process on macOS.
    #[cfg(unix)]
    #[test]
    fn a_child_exits_when_its_parent_is_gone() {
        let run_child = |watched: Pid| -> (i32, std::time::Duration) {
            let started = std::time::Instant::now();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process::tests::parent_watch_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("SMOLVM_TEST_WATCH_PARENT", watched.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            (status.code().expect("the child exits"), started.elapsed())
        };
        let me = std::process::id() as Pid;
        let (code, elapsed) = run_child(me.wrapping_add(1_000_000));
        assert_eq!(code, 0, "watchdog exit");
        assert!(
            elapsed < std::time::Duration::from_millis(1000),
            "{elapsed:?}"
        );
        let (code, _) = run_child(me);
        assert_eq!(code, 3, "a child whose parent lives runs to its own end");
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_uid_a_process_still_runs_as_is_not_handed_out() {
        let root = tempfile::tempdir().unwrap();
        let registry = root.path().join("smolvm").join("uids");
        let key_dir = root.path().join("smolvm").join("vms").join("aaaa");
        std::fs::create_dir_all(&key_dir).unwrap();
        let busy = |uid: u32| Ok(uid == VM_UID_BASE);
        let uid = allocate_vm_uid_unless(&registry, &key_dir, "aaaa", busy).unwrap();
        assert_eq!(uid, VM_UID_BASE + 1);
        // a probe that cannot answer refuses the allocation
        let other = root.path().join("smolvm").join("vms").join("bbbb");
        std::fs::create_dir_all(&other).unwrap();
        let unanswered = |_: u32| Err(std::io::Error::other("probe failed"));
        assert!(allocate_vm_uid_unless(&registry, &other, "bbbb", unanswered).is_err());
        // the kernel probe sees this process's own uid and not an unused one
        assert!(uid_has_processes(unsafe { libc::getuid() }).unwrap());
        assert!(!uid_has_processes(VM_UID_BASE + VM_UID_SPAN - 1).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_owners_of_node_volumes_are_found() {
        let root = tempfile::tempdir().unwrap();
        let volumes = root.path().join("smolvm").join("volumes");
        // a node that never provisioned a volume has none to keep a uid for
        assert!(node_volume_owners(&volumes).unwrap().is_empty());
        std::fs::create_dir_all(volumes.join("vol-1").join("sub")).unwrap();
        std::fs::create_dir_all(volumes.join("vol-2")).unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert_eq!(
            node_volume_owners(&volumes).unwrap(),
            std::collections::HashSet::from([me])
        );
        // the allocator's probe asks them about a uid no process runs as, and
        // cannot answer when the base cannot be listed
        let unused = VM_UID_BASE + VM_UID_SPAN - 1;
        let no_pods = root.path().join("pods");
        assert!(!vm_uid_in_use(&volumes, &no_pods)(unused).unwrap());
        let unlistable = root.path().join("file");
        std::fs::write(&unlistable, b"").unwrap();
        assert!(node_volume_owners(&unlistable).is_err());
        assert!(vm_uid_in_use(&unlistable, &no_pods)(unused).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to change ownership"]
    fn a_uid_that_still_owns_a_node_volume_is_not_handed_out() {
        let root = tempfile::tempdir().unwrap();
        let registry = root.path().join("smolvm").join("uids");
        let vms = root.path().join("smolvm").join("vms");
        let volumes = root.path().join("smolvm").join("volumes");
        let volume = volumes.join("vol-1");
        std::fs::create_dir_all(&volume).unwrap();
        std::fs::write(volume.join("records"), b"r").unwrap();
        let allocate = |key: &str| {
            std::fs::create_dir_all(vms.join(key)).unwrap();
            allocate_vm_uid_unless(
                &registry,
                &vms.join(key),
                key,
                vm_uid_in_use(&volumes, &volumes.join("none")),
            )
            .unwrap()
        };

        // a machine boots with the volume, which becomes its uid's, and is
        // deleted: the volume outlives it
        let first = allocate("aaaa");
        chown_tree_except(&volume, first, first, &[]).unwrap();
        free_vm_uid(&registry, &vms.join("aaaa"));
        std::fs::remove_dir_all(vms.join("aaaa")).unwrap();
        let second = allocate("bbbb");
        assert_ne!(second, first, "the volume's owner is not free");

        // handed to the machine that mounts it next, the volume no longer
        // holds the first uid but the second, whose marker a delete that did
        // not free it leaves stale
        chown_tree_except(&volume, second, second, &[]).unwrap();
        std::fs::remove_dir_all(vms.join("bbbb")).unwrap();
        assert_eq!(allocate("cccc"), first);
        assert_ne!(allocate("dddd"), second);

        // deleted, it holds none
        std::fs::remove_dir_all(&volume).unwrap();
        assert_eq!(allocate("eeee"), second);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_owners_of_pod_shares_are_found() {
        let root = tempfile::tempdir().unwrap();
        let pods = root.path().join("pods");
        assert!(pod_share_owners(&pods).unwrap().is_empty());
        // a file beside the sandboxes, one without a share, and a container
        // that copied nothing in own nothing of a pod's
        std::fs::create_dir_all(pods.join("no-share")).unwrap();
        std::fs::create_dir_all(pods.join("pod/podshare/idle/rootfs")).unwrap();
        std::fs::write(pods.join("file"), b"").unwrap();
        std::fs::write(pods.join("pod/podshare/file"), b"").unwrap();
        assert!(pod_share_owners(&pods).unwrap().is_empty());
        std::fs::create_dir_all(pods.join("pod/podshare/app/mounts")).unwrap();
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        assert_eq!(
            pod_share_owners(&pods).unwrap(),
            std::collections::HashSet::from([me])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to change ownership"]
    fn a_uid_that_still_owns_a_pods_files_is_not_handed_out() {
        let root = tempfile::tempdir().unwrap();
        let registry = root.path().join("smolvm").join("uids");
        let vms = root.path().join("smolvm").join("vms");
        let volumes = root.path().join("smolvm").join("volumes");
        let pods = root.path().join("pods");
        let allocate = |key: &str| {
            std::fs::create_dir_all(vms.join(key)).unwrap();
            allocate_vm_uid_unless(
                &registry,
                &vms.join(key),
                key,
                vm_uid_in_use(&volumes, &pods),
            )
            .unwrap()
        };
        let first = allocate("aaaa");
        let copies = pods.join("pod/podshare/app/mounts");
        std::fs::create_dir_all(&copies).unwrap();
        std::fs::write(copies.join("0"), b"secret").unwrap();
        chown_tree_except(&copies, first, first, &[]).unwrap();
        free_vm_uid(&registry, &vms.join("aaaa"));
        std::fs::remove_dir_all(vms.join("aaaa")).unwrap();
        assert_ne!(allocate("bbbb"), first, "the dead pod's copies are its own");
        std::fs::remove_dir_all(pods.join("pod")).unwrap();
        assert_eq!(allocate("cccc"), first);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root to change ownership"]
    fn the_chown_walk_never_reaches_through_a_link() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let tree = root.path().join("vm");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        std::fs::write(tree.join("sub/disk"), b"d").unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("escape")).unwrap();
        std::fs::write(tree.join("kept"), b"k").unwrap();

        chown_tree_except(&tree, 2_000_000, 2_000_000, &[&tree.join("kept")]).unwrap();
        assert_eq!(
            std::fs::metadata(tree.join("sub/disk")).unwrap().uid(),
            2_000_000
        );
        assert_eq!(
            std::fs::symlink_metadata(tree.join("escape"))
                .unwrap()
                .uid(),
            2_000_000
        );
        assert_eq!(std::fs::metadata(&outside).unwrap().uid(), 0);
        assert_eq!(std::fs::metadata(outside.join("secret")).unwrap().uid(), 0);
        assert_eq!(std::fs::metadata(tree.join("kept")).unwrap().uid(), 0);
    }

    /// A file the chown walk shows it reached without root: a chown, even to
    /// the ids the file already has, takes its set-uid bit away.
    #[cfg(target_os = "linux")]
    fn chown_witness(path: impl AsRef<std::path::Path>) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&path, b"w").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755)).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn chown_reached(path: impl AsRef<std::path::Path>) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode();
        mode & 0o4000 == 0
    }

    /// The ids a test can chown to: another user's as root, else its own.
    #[cfg(target_os = "linux")]
    fn chown_test_ids() -> (u32, u32) {
        // SAFETY: geteuid and getegid have no preconditions.
        match unsafe { (libc::geteuid(), libc::getegid()) } {
            (0, _) => (2_000_000, 2_000_000),
            ids => ids,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_tree_deeper_than_any_stack_changes_hands_on_a_small_one() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        // What a guest makes in a node volume with `mkdir d && cd d` in a
        // loop, one level at a time through descriptors (no path is ever
        // longer than one name). Two such chains, so that whichever is walked
        // first, the walk has to come all the way back up for the other.
        const DEPTH: usize = 20_000;
        let (uid, gid) = chown_test_ids();
        let root = tempfile::tempdir().unwrap();
        let tree = root.path().join("vol");
        let mut bottoms = Vec::new();
        for chain in ["one", "two"] {
            std::fs::create_dir_all(tree.join(chain)).unwrap();
            let mut dir = std::fs::File::open(tree.join(chain)).unwrap();
            for _ in 0..DEPTH {
                let below = format!("/proc/self/fd/{}/d", dir.as_raw_fd());
                std::fs::create_dir(&below).unwrap();
                dir = std::fs::File::open(&below).unwrap();
            }
            chown_witness(format!("/proc/self/fd/{}/leaf", dir.as_raw_fd()));
            bottoms.push(dir);
        }

        // The recursive walk needed two stack frames and two descriptors per
        // level; 128 KiB shows this one needs neither.
        let target = tree.clone();
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || chown_tree_except(&target, uid, gid, &[]))
            .unwrap()
            .join()
            .expect("the walk must not overflow its stack")
            .unwrap();
        for bottom in &bottoms {
            let leaf = format!("/proc/self/fd/{}/leaf", bottom.as_raw_fd());
            assert!(chown_reached(&leaf));
            assert_eq!(std::fs::metadata(&leaf).unwrap().uid(), uid);
            assert_eq!(bottom.metadata().unwrap().uid(), uid);
        }
        assert_eq!(std::fs::metadata(&tree).unwrap().uid(), uid);
        // tempfile's own removal recurses
        drop(bottoms);
        crate::util::remove_dir_all_flat(&tree).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_chown_walk_skips_what_is_excluded_and_enters_no_link() {
        let (uid, gid) = chown_test_ids();
        let root = tempfile::tempdir().unwrap();
        let tree = root.path().join("vm");
        std::fs::create_dir_all(tree.join("a/b/kept/below")).unwrap();
        std::fs::create_dir_all(tree.join("a/kept")).unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("a/escape")).unwrap();
        let reached = ["top", "a/file", "a/b/file", "a/kept/file"];
        let left = ["kept", "a/b/kept/file", "a/b/kept/below/file"];
        for name in reached.iter().chain(&left) {
            chown_witness(tree.join(name));
        }
        chown_witness(outside.join("secret"));

        let excluded = [tree.join("kept"), tree.join("a/b/kept")];
        let excluded: Vec<&std::path::Path> = excluded.iter().map(|p| p.as_path()).collect();
        chown_tree_except(&tree, uid, gid, &excluded).unwrap();
        for name in reached {
            assert!(chown_reached(tree.join(name)), "{name}");
        }
        for name in left {
            assert!(!chown_reached(tree.join(name)), "{name}");
        }
        assert!(!chown_reached(outside.join("secret")));
        // the tree itself, when it is what is excluded
        chown_witness(tree.join("top"));
        chown_tree_except(&tree, uid, gid, &[&tree]).unwrap();
        assert!(!chown_reached(tree.join("top")));
    }

    #[test]
    fn cuda_fork_pool_vcpus_preserve_reliable_guest_topology() {
        assert_eq!(cuda_fork_pool_vcpus(4, 24, 26), 2);
        assert_eq!(cuda_fork_pool_vcpus(4, 8, 26), 3);
        assert_eq!(cuda_fork_pool_vcpus(2, 8, 26), 2);
    }

    #[test]
    fn cuda_fork_pool_vcpus_handles_small_or_unplanned_hosts() {
        assert_eq!(cuda_fork_pool_vcpus(4, 32, 8), 2);
        assert_eq!(cuda_fork_pool_vcpus(4, 32, 1), 1);
        assert_eq!(cuda_fork_pool_vcpus(1, 32, 8), 1);
        assert_eq!(cuda_fork_pool_vcpus(0, 1, 0), 1);
        assert_eq!(cuda_fork_pool_vcpus(4, 0, 26), 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_uses_guest_cpu_and_cuda_memory_limits() {
        let root = tempfile::tempdir().expect("temp cgroup root");
        let pid = unsafe { libc::getpid() };
        let vm = root.path().join(format!("vm-{pid}"));
        std::fs::create_dir(&vm).expect("create fake VM cgroup");
        for file in [
            "cpu.max",
            "pids.max",
            "memory.high",
            "memory.max",
            "cgroup.procs",
        ] {
            std::fs::write(vm.join(file), []).expect("create fake cgroup control");
        }

        assert!(place_in_cgroup(root.path(), 2_000_000, 1024, true, false));

        assert_eq!(
            std::fs::read_to_string(vm.join("cpu.max")).expect("read boot CPU quota"),
            "200000 100000"
        );
        assert_eq!(
            std::fs::read_to_string(vm.join("cgroup.procs")).expect("read fake membership"),
            pid.to_string()
        );
        assert_eq!(
            std::fs::read_to_string(vm.join("memory.max")).expect("read memory limit"),
            vmm_memory_budget(1024, true, false).max_bytes.to_string()
        );
        // The early reclaim threshold must be installed alongside the hard cap.
        assert_eq!(
            std::fs::read_to_string(vm.join("memory.high")).expect("read reclaim threshold"),
            vmm_memory_budget(1024, true, false).high_bytes.to_string()
        );
    }

    #[test]
    fn a_reclaim_threshold_always_sits_below_the_ceiling_and_above_the_guest() {
        // The early threshold must sit above guest RAM, so the configured
        // guest allocation alone cannot hold the cgroup in permanent reclaim.
        for &mib in &[512_u32, 1024, 2048, 8192, 40960] {
            for &(cuda, memfd) in &[(false, false), (false, true), (true, false)] {
                let b = vmm_memory_budget(mib, cuda, memfd);
                let guest = u64::from(mib) * 1024 * 1024;
                assert!(
                    b.high_bytes < b.max_bytes,
                    "{mib} {cuda} {memfd}: high >= max"
                );
                assert!(
                    b.high_bytes > guest,
                    "{mib} {cuda} {memfd}: reclaim starts inside guest RAM"
                );
            }
        }
    }

    #[test]
    fn raising_memory_limits_preserves_lineage_allowances_and_is_idempotent() {
        let existing = VmmMemoryBudget {
            high_bytes: 700,
            max_bytes: 800,
        };
        let small = VmmMemoryBudget {
            high_bytes: 300,
            max_bytes: 400,
        };
        assert_eq!(raised_memory_budget(existing, small).unwrap(), existing);
        let larger = VmmMemoryBudget {
            high_bytes: 900,
            max_bytes: 1000,
        };
        let raised = raised_memory_budget(existing, larger).unwrap();
        assert_eq!(raised, larger);
        assert_eq!(raised_memory_budget(raised, larger).unwrap(), raised);
        let mixed = raised_memory_budget(
            existing,
            VmmMemoryBudget {
                high_bytes: 600,
                max_bytes: 900,
            },
        )
        .unwrap();
        assert_eq!(
            mixed,
            VmmMemoryBudget {
                high_bytes: 700,
                max_bytes: 900
            }
        );
        for invalid in [
            VmmMemoryBudget {
                high_bytes: 1,
                max_bytes: 0,
            },
            VmmMemoryBudget {
                high_bytes: 901,
                max_bytes: 900,
            },
        ] {
            assert!(raised_memory_budget(existing, invalid).is_err());
            assert!(raised_memory_budget(invalid, existing).is_err());
        }
    }

    /// The 10-20 kill: deleting children dropped the lineage count while their
    /// generations were still charged, and the lowered ceiling killed the source.
    #[test]
    fn a_lowered_memory_limit_never_drops_under_what_the_cgroup_holds() {
        let existing = Some(1000);
        let lowered = VmmMemoryBudget {
            high_bytes: 300,
            max_bytes: 400,
        };
        // Freed already: lower all the way.
        assert_eq!(floored_memory_budget(lowered, 200, existing), lowered);
        // Still charged: keep the charge plus the reclaim band.
        assert_eq!(
            floored_memory_budget(lowered, 700, existing),
            VmmMemoryBudget {
                high_bytes: 700,
                max_bytes: 800
            }
        );
        // Never above the limit it was meant to lower.
        assert_eq!(
            floored_memory_budget(lowered, 990, existing),
            VmmMemoryBudget {
                high_bytes: 900,
                max_bytes: 1000
            }
        );
        // A raise that already covers the charge is untouched.
        let raised = VmmMemoryBudget {
            high_bytes: 1900,
            max_bytes: 2000,
        };
        assert_eq!(floored_memory_budget(raised, 990, existing), raised);
    }

    #[test]
    fn a_forkable_vm_gets_room_for_its_unreclaimable_memfd() {
        // Preserve the conservative allowance for private COW pages in
        // addition to the original shared backing.
        let plain = vmm_memory_budget(2048, false, false);
        let forkable = vmm_memory_budget(2048, false, true);
        assert!(
            forkable.max_bytes > plain.max_bytes + 1024 * 1024 * 1024,
            "a forkable VM needs a guest-sized allowance beyond the plain cap"
        );
        // Keep reclaim headroom above the two-backing allowance.
        let floor = 2048_u64 * 1024 * 1024 * 2;
        assert!(
            forkable.high_bytes > floor,
            "no headroom above the shmem floor"
        );
    }

    #[test]
    fn overhead_scales_with_the_guest_instead_of_staying_flat() {
        // A flat 768 MiB is 37% headroom at 2 GiB and 1.9% at 40 GiB; page
        // tables, virtio rings and disk page cache all grow with the guest.
        let small = vmm_memory_budget(2048, false, false).max_bytes - 2048 * 1024 * 1024;
        let large = vmm_memory_budget(40960, false, false).max_bytes - 40960 * 1024 * 1024;
        assert!(large > small * 4, "overhead did not scale with guest size");
    }

    #[test]
    fn cuda_vmm_memory_limit_allows_device_and_memfd_mappings() {
        // CUDA device mappings are charged to this cgroup, so a CUDA VM needs
        // room for a second guest-sized mapping. Asserted as a property rather
        // than a literal: the overhead term is proportional now, so pinning the
        // exact byte count would just re-encode the formula.
        let guest = 8192_u64 * 1024 * 1024;
        let with_cuda = vmm_memory_limit_bytes(8192, true, false);
        let plain = vmm_memory_limit_bytes(8192, false, false);
        assert!(with_cuda >= plain + guest, "no room for the device mapping");
        assert!(plain > guest, "no overhead above the guest allocation");
    }

    #[test]
    fn test_is_alive_self() {
        // Current process should be alive
        let pid = unsafe { libc::getpid() };
        assert!(is_alive(pid));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreaped_child_fixture() {
        let Some(path) = std::env::var_os("SMOLVM_TEST_UNREAPED_CHILD_PID") else {
            return;
        };
        // Isolated test process: the child calls only async-signal-safe _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        std::fs::write(path, pid.to_string()).unwrap();
        let mut release = [0];
        let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut release);
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_exited_child_owned_by_another_process_is_not_alive() {
        struct Fixture(std::process::Child);
        impl Drop for Fixture {
            fn drop(&mut self) {
                // EOF releases the fixture to reap its own child, even if an
                // assertion below fails. Never reap another caller's child.
                drop(self.0.stdin.take());
                let _ = self.0.wait();
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("child.pid");
        let mut fixture = Fixture(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process::tests::unreaped_child_fixture",
                    "--nocapture",
                ])
                .env("SMOLVM_TEST_UNREAPED_CHILD_PID", &pid_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let pid = loop {
            assert!(
                fixture.0.try_wait().unwrap().is_none(),
                "fixture exited early"
            );
            if let Some(pid) = std::fs::read_to_string(&pid_path)
                .ok()
                .and_then(|text| text.parse::<Pid>().ok())
            {
                if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                    if stat.rsplit_once(") ").unwrap().1.starts_with("Z ") {
                        break pid;
                    }
                }
            }
            assert!(std::time::Instant::now() < deadline, "fixture never exited");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "PID must still exist");
        assert!(
            try_wait(pid).is_none(),
            "this process must not own the child"
        );
        assert!(!is_alive(pid), "an unreaped exit is not a running VM");
        assert!(stop_vm_process(pid, Duration::ZERO, Duration::ZERO).is_ok());
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            0,
            "owner must still reap its child"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zombie_leader_with_remaining_threads_has_not_exited() {
        // Captured immediately after the 1060 MiB workload's stop returned.
        // The leader is Z, but field 20 (num_threads) is still two and the
        // kernel reports its cgroup populated. Reusing the scope is premature.
        let stat = "376791 (libkrun VM) Z 1 376791 376782 0 -1 4228364 69130 0 0 0 1002 143 0 0 20 0 2 0 153760195 0 0";
        assert!(!linux_stat_has_exited(stat));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resize_admission_checks_every_vm_parent_and_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let outer = root.path().join("fleet");
        let inner = outer.join("tenant");
        std::fs::create_dir_all(&inner).unwrap();
        let write = |dir: &std::path::Path, max: &str, current: &str| {
            std::fs::write(dir.join("memory.max"), max).unwrap();
            std::fs::write(dir.join("memory.current"), current).unwrap();
        };
        let host = HostMemoryStats {
            total_bytes: 10000,
            available_bytes: 8000,
        };
        write(&outer, "4000", "3500");
        write(&inner, "max", "1000");
        assert_eq!(
            constrain_memory_to_ancestors(host, &inner, root.path()).unwrap(),
            HostMemoryStats {
                total_bytes: 4000,
                available_bytes: 500
            }
        );
        // A tighter child matters even though the host and outer slice fit.
        write(&inner, "2000", "1800");
        assert_eq!(
            constrain_memory_to_ancestors(host, &inner, root.path()).unwrap(),
            HostMemoryStats {
                total_bytes: 2000,
                available_bytes: 200
            }
        );
        write(&inner, "2000", "2100");
        assert_eq!(
            constrain_memory_to_ancestors(host, &inner, root.path())
                .unwrap()
                .available_bytes,
            0
        );
        for (max, current) in [("garbage", "1"), ("max", "garbage"), ("-1", "0")] {
            write(&inner, max, current);
            assert!(constrain_memory_to_ancestors(host, &inner, root.path()).is_err());
        }
        write(&inner, "max", "0");
        std::fs::remove_file(outer.join("memory.max")).unwrap();
        assert!(constrain_memory_to_ancestors(host, &inner, root.path()).is_err());
        assert_eq!(
            constrain_memory_to_ancestors(host, root.path(), root.path()).unwrap(),
            host
        );
        assert!(
            constrain_memory_to_ancestors(host, std::path::Path::new("/outside"), root.path())
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resize_admission_requires_available_memory_controller() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cgroup.controllers");
        assert!(require_resize_memory_controller(root.path()).is_err());
        for controllers in ["", "cpuset cpu io pids\n", "memory_extra\n"] {
            std::fs::write(&path, controllers).unwrap();
            let error = require_resize_memory_controller(root.path()).unwrap_err();
            assert!(error.to_string().contains("memory controller"));
            assert!(error.to_string().contains("guest RAM has not changed"));
        }
        std::fs::write(&path, "cpuset cpu io memory pids\n").unwrap();
        require_resize_memory_controller(root.path()).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(require_resize_memory_controller(root.path()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exited_state_requires_a_complete_procfs_state_field() {
        for state in ["Z", "X", "x"] {
            assert!(linux_stat_has_exited(&format!(
                "123 (worker) {state} 1 2 3 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0"
            )));
        }
        for stat in [
            "123 (worker) R 1 2 3",
            "123 (worker) D 1 2 3",
            "123 (worker) T 1 2 3",
            "123 (name with ) Z inside) S 1 2 3",
            "123 (worker) Zombie 1 2 3",
            "123 (worker) Z 1 2 3",
            "123 (worker) ",
            "unreadable",
        ] {
            assert!(!linux_stat_has_exited(stat), "{stat}");
        }
        assert!(!is_alive(0));
        assert!(!is_alive(-1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exited_leader_fixture() {
        let Some(path) = std::env::var_os("SMOLVM_TEST_EXITED_LEADER") else {
            return;
        };
        extern "C" fn exit_thread(_: libc::c_int) {
            unsafe { libc::syscall(libc::SYS_exit, 0) };
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pid = unsafe { libc::getpid() };
        // Exit only the subprocess's harness main thread. This test thread
        // keeps the listener alive until the parent closes stdin.
        unsafe {
            libc::signal(
                libc::SIGUSR1,
                exit_thread as *const () as libc::sighandler_t,
            );
            libc::syscall(libc::SYS_tgkill, pid, pid, libc::SIGUSR1);
        }
        std::fs::write(path, listener.local_addr().unwrap().to_string()).unwrap();
        let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut [0]);
        unsafe { libc::_exit(0) };
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_worker_keeps_process_alive_after_leader_exit() {
        struct Fixture(std::process::Child);
        impl Drop for Fixture {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                let _ = self.0.wait();
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("ready");
        let mut fixture = Fixture(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process::tests::exited_leader_fixture",
                    "--nocapture",
                ])
                .env("SMOLVM_TEST_EXITED_LEADER", &ready)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let pid = fixture.0.id() as Pid;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            if ready.exists() && stat.rsplit_once(") ").unwrap().1.starts_with("Z ") {
                break;
            }
            assert!(Instant::now() < deadline, "leader did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
        let address = std::fs::read_to_string(ready).unwrap();
        assert!(
            std::net::TcpListener::bind(&address).is_err(),
            "worker owns port"
        );
        assert!(
            is_alive(pid),
            "stop must wait for workers, not just the leader"
        );
        assert!(try_wait(pid).is_none());
        // Closing stdin lets the worker exit. Rebinding the freed port here
        // would race other tests that bind ephemeral ports in parallel.
        drop(fixture.0.stdin.take());
        assert!(fixture.0.wait().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_name_fixture() {
        let Some(path) = std::env::var_os("SMOLVM_TEST_NON_UTF8_NAME") else {
            return;
        };
        extern "C" fn rename_thread(_: libc::c_int) {
            unsafe { libc::prctl(libc::PR_SET_NAME, c"\xff\xfe".as_ptr()) };
        }
        let pid = unsafe { libc::getpid() };
        // /proc/PID/stat and status show the name of the subprocess's
        // harness main thread, so that thread is the one to rename.
        unsafe {
            libc::signal(
                libc::SIGUSR1,
                rename_thread as *const () as libc::sighandler_t,
            );
            libc::syscall(libc::SYS_tgkill, pid, pid, libc::SIGUSR1);
        }
        std::fs::write(path, "").unwrap();
        let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut [0]);
        unsafe { libc::_exit(0) };
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_with_a_non_utf8_name_is_still_identified() {
        struct Fixture(std::process::Child);
        impl Drop for Fixture {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                let _ = self.0.wait();
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let ready = directory.path().join("ready");
        let mut fixture = Fixture(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process::tests::non_utf8_name_fixture",
                    "--nocapture",
                ])
                .env("SMOLVM_TEST_NON_UTF8_NAME", &ready)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let pid = fixture.0.id() as Pid;
        let deadline = Instant::now() + Duration::from_secs(10);
        // The VMM's seccomp filter allows prctl(PR_SET_NAME), so this is a
        // name a compromised VMM can give itself.
        while !(ready.exists() && std::fs::read_to_string(format!("/proc/{pid}/stat")).is_err()) {
            assert!(
                fixture.0.try_wait().unwrap().is_none(),
                "fixture exited early"
            );
            assert!(Instant::now() < deadline, "fixture never renamed itself");
            std::thread::sleep(Duration::from_millis(5));
        }
        for file in ["stat", "status"] {
            assert!(std::fs::read_to_string(format!("/proc/{pid}/{file}")).is_err());
        }
        assert!(is_alive(pid));
        let started = process_start_time(pid);
        assert!(started.is_some(), "the name must not hide the start time");
        assert!(is_our_process(pid, started));
        assert!(is_our_process_strict(pid, started));
        assert!(runs_only_as(pid, unsafe { libc::geteuid() }));
        assert!(process_stats(pid).is_some());
        assert_eq!(held_after_kill(pid), None);
        drop(fixture.0.stdin.take());
        assert!(fixture.0.wait().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exited_leader_with_live_threads_is_not_an_exited_process() {
        // /proc/PID/stat fields 3 (state) and 20 (num_threads). A group
        // leader can exit before workers release the shared socket table.
        for state in ["Z", "X", "x"] {
            for threads in ["2", "64"] {
                let stat =
                    format!("123 (worker) {state} 1 2 3 0 0 0 0 0 0 0 0 0 0 0 20 0 {threads} 0");
                assert!(!linux_stat_has_exited(&stat), "{stat}");
            }
        }
    }

    #[test]
    fn test_is_alive_nonexistent() {
        // PID 99999999 is unlikely to exist
        assert!(!is_alive(99999999));
    }

    #[test]
    fn test_process_start_time_self() {
        let pid = unsafe { libc::getpid() };
        let start_time = process_start_time(pid);
        // On macOS and Linux this should return Some; on other platforms None
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(
            start_time.is_some(),
            "should get start time on this platform"
        );
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        assert!(start_time.is_none());
    }

    #[test]
    fn test_process_start_time_nonexistent() {
        assert!(process_start_time(99999999).is_none());
    }

    #[test]
    fn test_is_our_process_self() {
        let pid = unsafe { libc::getpid() };
        let start_time = process_start_time(pid);
        assert!(is_our_process(pid, start_time));
    }

    #[test]
    fn test_is_our_process_wrong_start_time() {
        let pid = unsafe { libc::getpid() };
        // A start time far in the future should not match
        assert!(!is_our_process(pid, Some(u64::MAX)));
    }

    #[test]
    fn test_is_our_process_nonexistent() {
        assert!(!is_our_process(99999999, None));
        assert!(!is_our_process(99999999, Some(12345)));
    }

    #[test]
    fn test_is_our_process_strict_requires_start_time() {
        let pid = unsafe { libc::getpid() };
        // Strict refuses to verify without start time
        assert!(!is_our_process_strict(pid, None));
        // But works with valid start time
        let start_time = process_start_time(pid);
        if start_time.is_some() {
            assert!(is_our_process_strict(pid, start_time));
        }
    }

    #[test]
    fn test_start_time_matches_exact() {
        assert!(start_time_matches(12345, 12345));
        assert!(!start_time_matches(12345, 12346));
    }

    #[test]
    fn test_start_time_matches_backward_compat() {
        // Old record stored seconds (1_700_000_000), new code returns microseconds
        let old_seconds = 1_700_000_000u64;
        let new_micros = old_seconds * 1_000_000 + 500_000; // same second, different usec
        assert!(start_time_matches(new_micros, old_seconds));

        // Different second should not match
        assert!(!start_time_matches(new_micros, old_seconds + 1));
    }

    /// The seccomp allowlist must actually *deny* — a syscall outside it
    /// (`kexec_load`, an escape-amplifying one we never allow) must kill the
    /// process with SIGSYS. The allowed-path is covered by the live boot+exec
    /// test on a Linux/KVM host.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_denies_forbidden_syscall() {
        // Build the filter in the parent (allocating), then fork a child that
        // applies it (allocation-free) and attempts the forbidden syscall.
        let program = build_seccomp_program(true, false).expect("build seccomp program");
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                libc::syscall(libc::SYS_kexec_load, 0, 0, 0, 0);
                // Reached only if the filter did NOT kill us.
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
                "forbidden syscall (kexec_load) should trigger SIGSYS, status={status:#x}"
            );
        }
    }

    /// Incremental captures send immutable RAM files to a Unix control socket
    /// after the seccomp filter is installed on the running VMM.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_allows_checkpoint_sendfile() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;

        let program = build_seccomp_program(true, false).expect("build seccomp program");
        let file = tempfile::tempfile().expect("source RAM file");
        file.write_all_at(b"snapshot", 0).expect("write source RAM");
        let mut sockets = [0; 2];
        unsafe {
            assert_eq!(
                libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sockets.as_mut_ptr()),
                0
            );
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let mut offset: libc::off_t = 0;
                let sent = libc::sendfile(sockets[0], file.as_raw_fd(), &mut offset, 8);
                libc::_exit(if sent == 8 { 0 } else { 3 });
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            let mut received = [0; 8];
            let count = libc::read(sockets[1], received.as_mut_ptr().cast(), received.len());
            libc::close(sockets[0]);
            libc::close(sockets[1]);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "sendfile should survive seccomp, status={status:#x}"
            );
            assert_eq!(count, 8);
            assert_eq!(&received, b"snapshot");
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn async_block_seccomp_allows_enter_but_denies_new_rings() {
        let program = build_seccomp_program(true, true).expect("build seccomp program");
        unsafe {
            let enter_pid = libc::fork();
            assert!(enter_pid >= 0, "fork failed");
            if enter_pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let result = libc::syscall(libc::SYS_io_uring_enter, -1, 0, 0, 0, 0, 0);
                libc::_exit(if result == -1 { 0 } else { 3 });
            }
            let mut status = 0;
            libc::waitpid(enter_pid, &mut status, 0);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "io_uring_enter should remain available to the prepared ring, status={status:#x}"
            );

            let setup_pid = libc::fork();
            assert!(setup_pid >= 0, "fork failed");
            if setup_pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                libc::syscall(
                    libc::SYS_io_uring_setup,
                    1,
                    std::ptr::null_mut::<libc::c_void>(),
                );
                libc::_exit(0);
            }
            libc::waitpid(setup_pid, &mut status, 0);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
                "io_uring_setup must remain blocked, status={status:#x}"
            );
        }
    }

    /// A second live fork must be able to protect the previous generation's
    /// RAM-guardian socket while the VMM is confined. This is deliberately a
    /// direct syscall check so a future stdlib implementation change cannot
    /// hide the exact x86_64 allowlist requirement.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn seccomp_allows_guardian_socket_chmod() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("guardian.sock");
        std::fs::write(&path, b"").expect("create guardian stand-in");
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("cstring");
        let program = build_seccomp_program(true, false).expect("build seccomp program");

        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                if libc::syscall(libc::SYS_chmod, path.as_ptr(), 0o600) != 0 {
                    libc::_exit(3);
                }
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "guardian chmod should survive seccomp, status={status:#x}"
            );
        }
    }

    /// The mount watcher's recovery runs SQLite inside the confined VMM, and a
    /// release built against glibc 2.31 reaches the legacy x86_64 stat and lstat
    /// syscalls through it. Direct syscalls, so the check holds whatever libc
    /// the test itself was linked against.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn seccomp_allows_legacy_stat_and_lstat() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().expect("tempdir");
        let path = std::ffi::CString::new(temp.path().as_os_str().as_bytes()).expect("cstring");
        let program = build_seccomp_program(true, false).expect("build seccomp program");

        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let mut stat: libc::stat = std::mem::zeroed();
                if libc::syscall(libc::SYS_stat, path.as_ptr(), &mut stat) != 0 {
                    libc::_exit(3);
                }
                if libc::syscall(libc::SYS_lstat, path.as_ptr(), &mut stat) != 0 {
                    libc::_exit(4);
                }
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "legacy stat and lstat should survive seccomp, status={status:#x}"
            );
        }
    }

    /// The VMM creates a symlink for a guest through the legacy x86_64
    /// `symlink` syscall (88) on a release built against an older glibc, not
    /// only through `symlinkat`. Missing from the filter, it killed every
    /// machine start under `enforce`. Performs a REAL symlink through the
    /// filter: the child must survive AND the link must exist afterwards.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn seccomp_allows_legacy_symlink() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("link");
        let target_c = std::ffi::CString::new("target").expect("cstring");
        let link_c = std::ffi::CString::new(link.as_os_str().as_bytes()).expect("cstring");
        let program = build_seccomp_program(true, false).expect("build seccomp program");

        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let rc = libc::syscall(libc::SYS_symlink, target_c.as_ptr(), link_c.as_ptr());
                libc::_exit(if rc == 0 { 0 } else { 3 });
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                !(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS),
                "legacy symlink must not be killed by the filter"
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "legacy symlink should succeed under the filter, status={status:#x}"
            );
        }
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the symlink should actually have been created"
        );
    }

    /// arm64's rename path. glibc implements rename(2) as `renameat` there, and
    /// the VMM renames files whenever a guest does through virtiofs, so a missing
    /// entry killed ARM VMs under `enforce`. Performs a REAL rename through the
    /// filter: the child must survive AND the file must actually have moved,
    /// which also proves the allowed call is the one that did the work.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn seccomp_allows_renameat_on_aarch64() {
        let dir = tempfile::tempdir().expect("tempdir");
        let from = dir.path().join("before");
        let to = dir.path().join("after");
        std::fs::write(&from, b"x").expect("seed file");
        let from_c = std::ffi::CString::new(from.as_os_str().as_encoded_bytes()).unwrap();
        let to_c = std::ffi::CString::new(to.as_os_str().as_encoded_bytes()).unwrap();
        let program = build_seccomp_program(true, false).expect("build seccomp program");
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let rc = libc::syscall(
                    libc::SYS_renameat,
                    libc::AT_FDCWD,
                    from_c.as_ptr(),
                    libc::AT_FDCWD,
                    to_c.as_ptr(),
                );
                libc::_exit(if rc == 0 { 0 } else { 3 });
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                !(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS),
                "renameat must not be killed by the filter on aarch64"
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "renameat should succeed under the filter, status={status:#x}"
            );
        }
        assert!(
            to.exists() && !from.exists(),
            "the rename should actually have happened"
        );
    }

    /// Every legacy x86_64 path call whose `*at` form the filter allows must be
    /// allowed too: glibc's plain functions issue the legacy call there, and a
    /// missing one killed every boot of 1.38.3 under `enforce` (`symlink`,
    /// smolvm#2550). Performs each call for REAL through the filter: the child
    /// must survive and every call must succeed.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn seccomp_allows_legacy_twins_of_allowed_at_calls_on_x86_64() {
        let dir = tempfile::tempdir().expect("tempdir");
        let c = |name: &str| {
            std::ffi::CString::new(dir.path().join(name).as_os_str().as_encoded_bytes()).unwrap()
        };
        std::fs::write(dir.path().join("file"), b"x").expect("seed file");
        let (file, sym, hard, sub, node) = (c("file"), c("sym"), c("hard"), c("sub"), c("node"));
        let program = build_seccomp_program(true, false).expect("build seccomp program");
        unsafe {
            let (uid, gid) = (libc::getuid(), libc::getgid());
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let calls: [libc::c_long; 6] = [
                    libc::syscall(libc::SYS_symlink, file.as_ptr(), sym.as_ptr()),
                    libc::syscall(libc::SYS_link, file.as_ptr(), hard.as_ptr()),
                    libc::syscall(libc::SYS_mkdir, sub.as_ptr(), 0o700),
                    libc::syscall(libc::SYS_rmdir, sub.as_ptr()),
                    libc::syscall(libc::SYS_mknod, node.as_ptr(), libc::S_IFREG | 0o600, 0),
                    libc::syscall(libc::SYS_chown, file.as_ptr(), uid, gid)
                        | libc::syscall(libc::SYS_lchown, sym.as_ptr(), uid, gid),
                ];
                for (i, rc) in calls.iter().enumerate() {
                    if *rc != 0 {
                        libc::_exit(10 + i as i32);
                    }
                }
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                !(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS),
                "a legacy path call was killed by the filter, status={status:#x}"
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "every legacy path call should succeed under the filter, status={status:#x}"
            );
        }
        assert!(dir.path().join("sym").is_symlink());
        assert!(dir.path().join("hard").exists());
        assert!(!dir.path().join("sub").exists());
        assert!(dir.path().join("node").exists());
    }

    /// The converse of the test above: a syscall the VMM legitimately issues must
    /// SURVIVE `enforce`. `getxattr` is the regression that motivated this —
    /// virtiofs reads `user.containers.override_stat` through an `O_PATH` fd's
    /// `/proc/self/fd` link, so it must use the path-following variant, and its
    /// absence killed every systemd guest with SIGSYS mid-boot. The child exits 0
    /// only if it ran the syscall and lived; the filter killing it yields SIGSYS
    /// instead, which is the failure this pins.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_allows_path_following_xattr_syscalls() {
        let program = build_seccomp_program(true, false).expect("build seccomp program");
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                // Both are expected to FAIL (no such xattr) — what matters is
                // that the kernel returns an error instead of raising SIGSYS.
                let path = c"/proc/self/exe";
                let name = c"user.containers.override_stat";
                let mut buf = [0u8; 64];
                libc::syscall(
                    libc::SYS_getxattr,
                    path.as_ptr(),
                    name.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len(),
                );
                libc::syscall(
                    libc::SYS_setxattr,
                    path.as_ptr(),
                    name.as_ptr(),
                    buf.as_ptr(),
                    0usize,
                    0,
                );
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(
                !(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS),
                "path-following xattr syscalls must not be killed by the filter"
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "child should run both syscalls and exit cleanly, status={status:#x}"
            );
        }
    }

    /// The credential interceptor's HTTP server writes to the guest with writev;
    /// a filter without it kills the VMM on the first intercepted request.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_allows_vectored_writes() {
        let program = build_seccomp_program(true, false).expect("build seccomp program");
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe failed");
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                if seccompiler::apply_filter(&program).is_err() {
                    libc::_exit(2);
                }
                let data = *b"ok";
                let iov = libc::iovec {
                    iov_base: data.as_ptr() as *mut libc::c_void,
                    iov_len: data.len(),
                };
                let written = libc::syscall(libc::SYS_writev, fds[1], &iov, 1);
                libc::_exit(if written == 2 { 0 } else { 3 });
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            libc::close(fds[0]);
            libc::close(fds[1]);
            assert!(
                !(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS),
                "writev must not be killed by the filter"
            );
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "child should write through writev and exit cleanly, status={status:#x}"
            );
        }
    }

    /// Landlock must actually *deny* — after restricting to `/usr` only, opening
    /// an ungranted path (`/etc/hostname`) must fail with EACCES. Runs in a forked
    /// child so the restriction doesn't affect the test runner.
    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_denies_ungranted_path() {
        use std::path::PathBuf;
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                // Landlock requires no_new_privs (set in production by harden_self).
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let ro = [PathBuf::from("/usr")];
                if restrict_filesystem(&ro, &[]).is_err() {
                    libc::_exit(3); // Landlock unavailable on this kernel — tolerate.
                }
                // /etc is NOT granted -> opening it must be denied.
                let path = c"/etc/hostname";
                let fd = libc::open(path.as_ptr(), libc::O_RDONLY);
                if fd < 0 {
                    let err = *libc::__errno_location();
                    libc::_exit(if err == libc::EACCES { 0 } else { 4 });
                }
                libc::_exit(5); // opened -> NOT restricted -> failure
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            let code = libc::WEXITSTATUS(status);
            assert!(
                code == 0 || code == 3,
                "expected EACCES denial (0) or no-landlock (3), got exit {code}"
            );
        }
    }

    /// A read-write path allows moving a file between its directories (a guest
    /// `mv` over virtiofs), which Landlock ABI V1 refused with EXDEV, while a
    /// file under a read-only path still cannot be moved out of it. Runs in a
    /// forked child so the restriction doesn't affect the test runner.
    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_allows_moves_within_read_write_paths_only() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let rw = dir.path().join("rw");
        let ro = dir.path().join("ro");
        std::fs::create_dir_all(rw.join("a")).unwrap();
        std::fs::create_dir_all(rw.join("b")).unwrap();
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(rw.join("a/file"), b"x").unwrap();
        std::fs::write(ro.join("file"), b"x").unwrap();
        let path =
            |p: std::path::PathBuf| std::ffi::CString::new(p.into_os_string().into_vec()).unwrap();
        let (moved_from, moved_to) = (path(rw.join("a/file")), path(rw.join("b/file")));
        let (ro_from, ro_to) = (path(ro.join("file")), path(rw.join("b/escaped")));
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                // `Refer` needs Landlock ABI 2 (Linux 5.19).
                let abi = libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                    1u32, // LANDLOCK_CREATE_RULESET_VERSION
                );
                if abi < 2
                    || restrict_filesystem(std::slice::from_ref(&ro), std::slice::from_ref(&rw))
                        .is_err()
                {
                    libc::_exit(3);
                }
                if libc::rename(moved_from.as_ptr(), moved_to.as_ptr()) != 0 {
                    let err = *libc::__errno_location();
                    libc::_exit(if err == libc::EXDEV { 6 } else { 7 });
                }
                if libc::rename(ro_from.as_ptr(), ro_to.as_ptr()) == 0 {
                    libc::_exit(8); // moved out of a read-only path
                }
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            let code = libc::WEXITSTATUS(status);
            assert!(
                code == 0 || code == 3,
                "expected moves within read-write paths only (0) or no Landlock ABI 2 (3), got exit {code}"
            );
        }
    }

    /// The VMM rotates its startup log after the uid drop, so the log must be
    /// the dropped uid's by then, and the handover must not reach through a
    /// link the machine's directory holds at the name.
    #[cfg(target_os = "linux")]
    #[test]
    fn give_log_hands_the_log_itself_to_the_vm_uid() {
        use std::os::unix::fs::MetadataExt;
        let (me, my_group) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Only root may give a file away; anyone may "give" their own to themselves.
        let (uid, gid) = if me == 0 {
            (54321, 54321)
        } else {
            (me, my_group)
        };
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("agent-startup-error.log");
        drop(open_append_log(&log).unwrap());

        give_log(&log, uid, gid).unwrap();
        let owned = std::fs::metadata(&log).unwrap();
        assert_eq!((owned.uid(), owned.gid()), (uid, gid));

        let target = dir.path().join("target");
        std::fs::write(&target, b"not a log").unwrap();
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        assert!(give_log(&log, uid, gid).is_err());
        std::fs::remove_file(&log).unwrap();
        std::fs::hard_link(&target, &log).unwrap();
        assert!(give_log(&log, uid, gid).is_err());
        let untouched = std::fs::metadata(&target).unwrap();
        assert_eq!((untouched.uid(), untouched.gid()), (me, my_group));
    }

    /// `drop_privileges` must fail closed: an unprivileged caller cannot drop to
    /// another identity, so it returns Err (the boot path then refuses to run
    /// over-privileged). `setgroups` fails first, so the test process's own
    /// identity is left unchanged. Skipped when running as root (where it could
    /// actually drop and disrupt the test runner).
    #[cfg(target_os = "linux")]
    #[test]
    fn drop_privileges_fails_closed_without_capability() {
        if unsafe { libc::geteuid() } == 0 {
            return; // privileged runner — skip to avoid dropping the test process
        }
        assert!(
            drop_privileges(1, 1).is_err(),
            "unprivileged drop_privileges must fail (fail-closed contract)"
        );
        // Sanity: our identity is unchanged (setgroups failed before any setuid).
        assert_ne!(
            unsafe { libc::getuid() },
            1,
            "drop must not have taken effect"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restored_vm_keys_its_uid_on_its_own_data_dir() {
        let vms = std::path::Path::new("/data/smolvm/vms");
        let clone = vms.join("clone");
        let golden = vms.join("golden");
        let fork_snapshot = golden.join("s").join("0a1b2c3d");
        assert_eq!(
            vm_uid_key_dir(&clone, Some(&fork_snapshot), None),
            golden.as_path()
        );
        let restored = vms.join("restored");
        let pending = restored.join("portable-checkpoint");
        assert_eq!(
            vm_uid_key_dir(&restored, Some(&pending), None),
            restored.as_path()
        );
        assert_eq!(vm_uid_key_dir(&restored, None, None), restored.as_path());
        assert_eq!(
            vm_uid_key_dir(&clone, Some(&fork_snapshot), Some(&restored)),
            restored.as_path()
        );
    }

    /// `(base, registry, vms)` laid out as production: `<base>/smolvm/{uids,vms}`,
    /// so the allocator's `registry.parent()/vms` resolves to `vms`. A VM's data
    /// dir is `vms/<vm_key>`.
    #[cfg(target_os = "linux")]
    fn tmp_uid_dirs(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let base =
            std::env::temp_dir().join(format!("smolvm-uidtest-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let reg = base.join("smolvm").join("uids");
        let vms = base.join("smolvm").join("vms");
        std::fs::create_dir_all(&reg).unwrap();
        std::fs::create_dir_all(&vms).unwrap();
        (base, reg, vms)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_clone_uid_resolves_to_owner_without_claiming_a_new_uid() {
        let (base, reg, vms) = tmp_uid_dirs("shared-clone");
        let owner = vms.join("owner");
        let clone = vms.join("clone");
        std::fs::create_dir_all(&owner).unwrap();
        std::fs::create_dir_all(&clone).unwrap();
        let uid = allocate_vm_uid(&reg, &owner, "owner").unwrap();
        let resolved = shared_uid_owner_dir(&reg, &clone, uid).unwrap();
        assert_eq!(resolved, owner);
        assert_eq!(allocate_vm_uid(&reg, &resolved, "owner").unwrap(), uid);
        assert!(!clone.join(".vm-uid").exists());
        assert_eq!(registered_uid(&reg, "clone"), None);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_uid_requires_a_live_registered_owner() {
        let (base, reg, vms) = tmp_uid_dirs("shared-invalid");
        let clone = vms.join("clone");
        std::fs::create_dir_all(&clone).unwrap();
        assert!(shared_uid_owner_dir(&reg, &clone, VM_UID_BASE).is_err());
        std::fs::write(reg.join(VM_UID_BASE.to_string()), "missing").unwrap();
        assert!(shared_uid_owner_dir(&reg, &clone, VM_UID_BASE).is_err());
        std::fs::write(reg.join(VM_UID_BASE.to_string()), "../clone").unwrap();
        assert!(shared_uid_owner_dir(&reg, &clone, VM_UID_BASE).is_err());
        assert_eq!(shared_uid_owner_dir(&reg, &clone, 0).unwrap(), clone);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unassigned_vm_release_does_not_open_missing_uid_registry() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("uids");
        let vm = dir.path().join("vms").join("ordinary");
        std::fs::create_dir_all(&vm).unwrap();
        free_vm_uid(&registry, &vm);
        assert!(!registry.exists(), "unassigned VM has no uid registry");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn allocate_vm_uid_is_stable_collision_free_and_freeable() {
        let (base, reg, vms) = tmp_uid_dirs("alloc");
        let a = vms.join("aaaa");
        let b = vms.join("bbbb");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();

        let ua = allocate_vm_uid(&reg, &a, "aaaa").unwrap();
        let ub = allocate_vm_uid(&reg, &b, "bbbb").unwrap();
        // In range, distinct (collision-free), and stable on re-allocation.
        assert!((VM_UID_BASE..VM_UID_BASE + VM_UID_SPAN).contains(&ua));
        assert_ne!(ua, ub, "distinct VMs must get distinct uids");
        assert_eq!(
            ua,
            allocate_vm_uid(&reg, &a, "aaaa").unwrap(),
            "must be stable"
        );

        // Free A, then a new VM reuses A's released uid (lowest-free).
        free_vm_uid(&reg, &a);
        let c = vms.join("cccc");
        std::fs::create_dir_all(&c).unwrap();
        assert_eq!(
            allocate_vm_uid(&reg, &c, "cccc").unwrap(),
            ua,
            "freed uid is reused"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn registered_uid_recovers_assignment_when_cache_lost() {
        let (base, reg, vms) = tmp_uid_dirs("recover");
        let a = vms.join("key-a");
        std::fs::create_dir_all(&a).unwrap();
        let ua = allocate_vm_uid(&reg, &a, "key-a").unwrap();
        // Drop the per-VM cache; the registry still maps key -> uid.
        let _ = std::fs::remove_file(a.join(".vm-uid"));
        assert_eq!(allocate_vm_uid(&reg, &a, "key-a").unwrap(), ua);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn allocator_self_heals_leaked_uid_when_vm_dir_gone() {
        let (base, reg, vms) = tmp_uid_dirs("selfheal");
        let a = vms.join("aaaa");
        std::fs::create_dir_all(&a).unwrap();
        let ua = allocate_vm_uid(&reg, &a, "aaaa").unwrap();

        // Simulate a delete path that removed the VM's data dir WITHOUT calling
        // free_vm_uid: the registry marker is now leaked.
        std::fs::remove_dir_all(&a).unwrap();
        assert!(reg.join(ua.to_string()).exists(), "marker is leaked");

        // A new VM reclaims that stale uid (its VM dir is gone) — no permanent
        // leak even though the delete path forgot to free it.
        let b = vms.join("bbbb");
        std::fs::create_dir_all(&b).unwrap();
        assert_eq!(
            allocate_vm_uid(&reg, &b, "bbbb").unwrap(),
            ua,
            "stale (data-dir-gone) uid must be reclaimed"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The selective reaper drains registered VM PIDs once they exit, and a
    /// non-child PID (would-be ECHILD) is dropped without affecting others.
    /// Tests that sweep the process-wide registry run one at a time.
    #[cfg(unix)]
    static VM_CHILD_TESTS: Mutex<()> = Mutex::new(());

    // A VM child killed by a signal leaves a record of it in its machine
    // directory, and a later try_wait still reports the signal.
    #[cfg(unix)]
    #[test]
    fn a_reaped_vm_child_records_why_it_ended() {
        let _serial = VM_CHILD_TESTS.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let child = std::process::Command::new("sh")
            .args(["-c", "kill -KILL $$"])
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        std::mem::forget(child);
        register_vm_child(pid, Some(dir.path().to_path_buf()));
        let mut exit = None;
        for _ in 0..100 {
            reap_vm_children();
            exit = crate::vm_exit::read(dir.path());
            if exit.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let exit = exit.expect("the sweep records the exit");
        assert_eq!(exit.pid, pid);
        assert_eq!(exit.cause, crate::vm_exit::Cause::Killed);
        assert_eq!(exit.signal_name.as_deref(), Some("SIGKILL"));
        assert_eq!(
            try_wait(pid),
            Some(128 + libc::SIGKILL),
            "the boot path still sees the signal"
        );
        assert_eq!(try_wait(pid), None, "the status is handed out once");
    }

    /// A program run while a packed VM is up, such as a secret's command, keeps
    /// its exit status for whoever started it.
    #[cfg(unix)]
    #[test]
    fn reaping_the_vm_leaves_other_children_to_their_waiters() {
        let vm = std::process::Command::new("sleep")
            .arg("0.1")
            .spawn()
            .unwrap();
        let pid = vm.id() as Pid;
        drop(vm);
        reap_vm_on_exit(pid);
        for _ in 0..8 {
            let mut other = std::process::Command::new("sh")
                .args(["-c", "exit 7"])
                .spawn()
                .unwrap();
            // Long enough for a reaper of any child to have taken it.
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(other.wait().unwrap().code(), Some(7));
        }
        assert_eq!(
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
            -1,
            "the VM was collected"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reap_vm_children_is_scoped_and_drains() {
        let _serial = VM_CHILD_TESTS.lock().unwrap_or_else(|p| p.into_inner());
        // A real short-lived child: register its PID and forget the handle so the
        // reaper (not Child::drop) reaps it.
        let child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let real_pid = child.id() as i32;
        std::mem::forget(child);
        register_vm_child(real_pid, None);
        // A PID we never parented → waitpid returns ECHILD → must be dropped.
        register_vm_child(i32::MAX, None);

        // Sweep until the registry drains (the real child exits ~immediately).
        let mut drained = false;
        for _ in 0..50 {
            reap_vm_children();
            if vm_children().lock().unwrap().is_empty() {
                drained = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            drained,
            "registry should drain: real child reaped, bogus PID dropped on ECHILD"
        );
    }

    /// `process_stats` must report live CPU/RSS for our own (alive) process on
    /// every supported host — macOS, Linux, and Windows (where it previously
    /// returned None). RSS is always > 0 for a running process; CPU time is
    /// cumulative and may legitimately read 0 very early, so we only assert RSS.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn process_stats_samples_self() {
        let me = std::process::id() as Pid;
        let stats = process_stats(me).expect("process_stats must sample the current process");
        assert!(
            stats.rss_bytes > 0,
            "a live process must have non-zero RSS, got {}",
            stats.rss_bytes
        );
    }

    /// CPU time is reported in nanoseconds on every host. On Apple Silicon
    /// `proc_pidinfo` counts in mach ticks of about 41.7 ns, so an unconverted
    /// value reads some forty times too low.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn process_stats_cpu_time_is_in_nanoseconds() {
        let me = std::process::id() as Pid;
        let before = process_stats(me).expect("sample before").cpu_time_ns;
        let spin = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        let mut sink = 0u64;
        while started.elapsed() < spin {
            sink = std::hint::black_box(sink.wrapping_add(1));
        }
        let after = process_stats(me).expect("sample after").cpu_time_ns;
        let spent = after.saturating_sub(before);
        assert!(
            spent >= 150_000_000,
            "300 ms of busy wall time must count at least 150 ms of CPU, got {spent} ns"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mach_ticks_scale_by_the_timebase() {
        assert_eq!(mach_ticks_to_ns(24_000_000, 125, 3), 1_000_000_000);
        assert_eq!(mach_ticks_to_ns(1_000, 1, 1), 1_000);
        assert_eq!(mach_ticks_to_ns(u64::MAX, 125, 3), u64::MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn smaps_rollup_distinguishes_proportional_private_and_shared_memory() {
        let sample = "00400000-00452000 r--p 00000000 00:00 0 [rollup]\n\
                      Rss:                1024 kB\n\
                      Pss:                 640 kB\n\
                      Shared_Clean:        256 kB\n\
                      Shared_Dirty:         64 kB\n\
                      Private_Clean:       128 kB\n\
                      Private_Dirty:       576 kB\n\
                      SwapPss:              16 kB\n";
        let stats = parse_smaps_rollup(sample).expect("parse rollup");
        assert_eq!(stats.rss_bytes, 1024 * 1024);
        assert_eq!(stats.pss_bytes, Some(640 * 1024));
        assert_eq!(stats.private_bytes, Some(704 * 1024));
        assert_eq!(stats.shared_mapped_bytes, Some(320 * 1024));
        assert_eq!(stats.swap_pss_bytes, Some(16 * 1024));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn smaps_rollup_without_pss_reports_no_pss() {
        let sample = "Rss:                1024 kB\n\
                      Shared_Clean:          0 kB\n\
                      Shared_Dirty:          0 kB\n\
                      Private_Clean:         0 kB\n\
                      Private_Dirty:      1024 kB\n";
        let stats = parse_smaps_rollup(sample).expect("parse rollup");
        assert_eq!(stats.rss_bytes, 1024 * 1024);
        assert_eq!(stats.pss_bytes, None);
    }

    fn memory_sample(pss_mib: u64) -> ProcessMemoryStats {
        ProcessMemoryStats {
            rss_bytes: (2 * pss_mib) << 20,
            pss_bytes: Some(pss_mib << 20),
            private_bytes: None,
            shared_mapped_bytes: None,
            swap_pss_bytes: None,
            anon_bytes: None,
        }
    }

    fn pss_mib(stats: Option<ProcessMemoryStats>) -> Option<u64> {
        stats.and_then(|s| s.pss_bytes).map(|b| b >> 20)
    }

    #[test]
    fn memory_sample_cache_reads_each_vmm_at_most_once_per_ttl() {
        let mut cache = MemorySampleCache::default();
        let t0 = Instant::now();
        let reads = std::cell::Cell::new(0);
        let read = |mib| {
            reads.set(reads.get() + 1);
            (Some(memory_sample(mib)), Duration::from_millis(1))
        };
        assert_eq!(
            pss_mib(cache.sample(7, Some(1), None, t0, || read(100))),
            Some(100)
        );
        let within = t0 + MEMORY_SAMPLE_TTL - Duration::from_millis(1);
        assert_eq!(
            pss_mib(cache.sample(7, Some(1), None, within, || read(200))),
            Some(100)
        );
        assert_eq!(reads.get(), 1, "a fresh sample is served without a read");
        let after = t0 + MEMORY_SAMPLE_TTL;
        assert_eq!(
            pss_mib(cache.sample(7, Some(1), None, after, || read(300))),
            Some(300)
        );
        assert_eq!(reads.get(), 2, "an expired sample is read again");
    }

    #[test]
    fn memory_sample_cache_spends_at_most_its_budget_per_window() {
        let mut cache = MemorySampleCache::default();
        let t0 = Instant::now();
        // Warm pid 2, then let it expire.
        cache.sample(2, Some(1), None, t0, || {
            (Some(memory_sample(512)), Duration::from_millis(1))
        });
        let t1 = t0 + MEMORY_SAMPLE_TTL + MEMORY_SAMPLE_WINDOW;
        // One slow read uses up the whole window's budget.
        let first = cache.sample(1, Some(1), None, t1, || {
            (Some(memory_sample(64)), MEMORY_SAMPLE_BUDGET)
        });
        assert_eq!(pss_mib(first), Some(64));
        // Past the budget, a stale sample is served (capped at the fresh RSS)
        // and a never-sampled VMM reports none; neither reads.
        let stale = cache.sample(2, Some(1), Some(256 << 20), t1, || {
            panic!("over budget: must not read")
        });
        assert_eq!(
            pss_mib(stale),
            Some(256),
            "stale PSS never exceeds current RSS"
        );
        let unseen = cache.sample(3, Some(1), None, t1, || {
            panic!("over budget: must not read")
        });
        assert!(unseen.is_none());
        // The next window has budget again.
        let t2 = t1 + MEMORY_SAMPLE_WINDOW;
        let refreshed = cache.sample(3, Some(1), None, t2, || {
            (Some(memory_sample(32)), Duration::from_millis(1))
        });
        assert_eq!(pss_mib(refreshed), Some(32));
    }

    #[test]
    fn memory_sample_cache_never_serves_a_reused_pid_the_old_sample() {
        let mut cache = MemorySampleCache::default();
        let t0 = Instant::now();
        cache.sample(9, Some(1), None, t0, || {
            (Some(memory_sample(900)), Duration::from_millis(1))
        });
        // Same pid, new process, budget spent: no sample rather than the old one.
        cache.spent = MEMORY_SAMPLE_BUDGET;
        assert!(cache
            .sample(9, Some(2), None, t0, || panic!(
                "over budget: must not read"
            ))
            .is_none());
        cache.spent = Duration::ZERO;
        let fresh = cache.sample(9, Some(2), None, t0, || {
            (Some(memory_sample(10)), Duration::from_millis(1))
        });
        assert_eq!(pss_mib(fresh), Some(10));
    }

    #[test]
    fn memory_sample_cache_drops_failed_reads_and_gone_vmms() {
        let mut cache = MemorySampleCache::default();
        let t0 = Instant::now();
        cache.sample(4, Some(1), None, t0, || {
            (Some(memory_sample(40)), Duration::from_millis(1))
        });
        cache.sample(5, Some(1), None, t0, || {
            (Some(memory_sample(50)), Duration::from_millis(1))
        });
        // A failed read (process gone or smaps restricted) forgets the sample.
        let t1 = t0 + MEMORY_SAMPLE_TTL;
        assert!(cache
            .sample(4, Some(1), None, t1, || (None, Duration::ZERO))
            .is_none());
        assert!(!cache.samples.contains_key(&4));
        // A VMM nobody asks about is evicted once its sample is long dead.
        let t2 = t0 + MEMORY_SAMPLE_EVICT_AFTER + MEMORY_SAMPLE_WINDOW;
        cache.sample(6, Some(1), None, t2, || {
            (Some(memory_sample(60)), Duration::from_millis(1))
        });
        assert!(!cache.samples.contains_key(&5));
        assert!(cache.samples.contains_key(&6));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn statm_fallback_distinguishes_resident_private_and_shared_pages() {
        let (resident, shared) = parse_statm_memory("1000 300 220 8 0 400 0\n", 4096).unwrap();
        assert_eq!(resident, 300 * 4096);
        assert_eq!(shared, 220 * 4096);
        assert_eq!(resident - shared, 80 * 4096);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_meminfo_uses_available_not_free_memory() {
        let sample = "MemTotal:       16384000 kB\n\
                      MemFree:          100000 kB\n\
                      MemAvailable:    4096000 kB\n";
        let stats = parse_host_meminfo(sample).expect("parse meminfo");
        assert_eq!(stats.total_bytes, 16_384_000 * 1024);
        assert_eq!(stats.available_bytes, 4_096_000 * 1024);
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    fn slice(high: Option<u64>, max: Option<u64>, current: u64, cache: u64) -> VmSliceMemory {
        VmSliceMemory {
            high_bytes: high.map(|g| g * GIB),
            max_bytes: max.map(|g| g * GIB),
            current_bytes: current * GIB,
            reclaimable_cache_bytes: cache * GIB,
        }
    }

    #[test]
    fn vm_slice_without_a_limit_does_not_bound_available_memory() {
        assert_eq!(
            vm_slice_available_bytes(755 * GIB, &slice(None, None, 700, 0)),
            None
        );
    }

    #[test]
    fn vm_slice_at_its_throttle_has_no_headroom_however_much_the_host_caches() {
        // x86-xfs-worker-0 on 2026-11-12: high 702 GiB, max 710 GiB on a 755 GiB
        // host, the slice at its throttle while MemAvailable still looked large.
        let available = vm_slice_available_bytes(755 * GIB, &slice(Some(702), Some(710), 702, 0));
        assert_eq!(
            available,
            Some(45 * GIB),
            "only the host's own reserve is left"
        );
    }

    #[test]
    fn vm_slice_page_cache_counts_as_free_only_above_the_reclaim_line() {
        let limit = 700;
        let line = limit * crate::systemd_scope::VM_SLICE_RECLAIM_TARGET_PERCENT / 100;
        // 680 GiB used, 300 GiB of it cache: the cache above the line is free,
        // the cache below it is not.
        let available =
            vm_slice_available_bytes(limit * GIB, &slice(None, Some(limit), 680, 300)).unwrap();
        assert_eq!(available, (limit - line) * GIB);
        // Mostly guest RAM: what is not cache counts in full.
        let available =
            vm_slice_available_bytes(limit * GIB, &slice(None, Some(limit), 680, 10)).unwrap();
        assert_eq!(available, (limit - 670) * GIB);
        // Below the line nothing changes: memory.current is what counts.
        let available =
            vm_slice_available_bytes(limit * GIB, &slice(None, Some(limit), 200, 150)).unwrap();
        assert_eq!(available, (limit - 200) * GIB);
    }

    #[test]
    fn vm_slice_uses_memory_max_when_memory_high_is_unlimited() {
        let available = vm_slice_available_bytes(755 * GIB, &slice(None, Some(710), 600, 0));
        assert_eq!(available, Some((710 - 600 + 45) * GIB));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_memory_files_parse() {
        assert_eq!(parse_cgroup_limit("max\n"), Some(None));
        assert_eq!(
            parse_cgroup_limit("753583259648\n"),
            Some(Some(753_583_259_648))
        );
        assert_eq!(parse_cgroup_limit("bogus"), None);
        let stat = "anon 10737418240\nfile 109521666048\nshmem 78383153152\nfile_mapped 1\n";
        assert_eq!(parse_memory_stat_field(stat, "file"), Some(109_521_666_048));
        assert_eq!(parse_memory_stat_field(stat, "shmem"), Some(78_383_153_152));
        assert_eq!(parse_memory_stat_field(stat, "file_dirty"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_memory_stats_samples_self() {
        let stats = process_memory_stats(std::process::id() as Pid)
            .expect("memory stats must sample the current process");
        assert!(stats.rss_bytes > 0);
        if let Some(pss) = stats.pss_bytes {
            assert!(pss <= stats.rss_bytes);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_memory_counters_sample_self_without_pss() {
        let stats = process_memory_counters(std::process::id() as Pid)
            .expect("memory counters must sample the current process");
        assert!(stats.rss_bytes > 0);
        assert!(stats.pss_bytes.is_none(), "counters never walk smaps");
        let (private, shared) = (
            stats.private_bytes.unwrap(),
            stats.shared_mapped_bytes.unwrap(),
        );
        assert!(private <= stats.rss_bytes && shared <= stats.rss_bytes);
    }

    /// A PID that does not exist must yield None, not a bogus sample.
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn process_stats_dead_pid_is_none() {
        assert!(
            process_stats(i32::MAX as Pid).is_none(),
            "stats for a non-existent PID must be None"
        );
    }

    /// A live process's argv is matchable by a unique substring, and a
    /// non-matching needle / dead PID / empty needle all return false — the
    /// identity fallback must be specific enough not to misfire.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn cmdline_contains_matches_only_its_own_argv() {
        let token = format!("smolvm-cmdline-probe-{}", std::process::id());
        // A long-lived process whose argv carries our unique token. The token is
        // embedded in the `-c` script itself, and the trailing `; :` makes it a
        // COMPOUND command so the shell can't exec-optimize into `sleep` (which
        // would drop the shell's argv, and with it our token, on macOS).
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("sleep 30; : {token}"))
            .spawn()
            .expect("spawn sh");
        let pid = child.id() as Pid;
        // Give the OS a beat to expose argv.
        std::thread::sleep(std::time::Duration::from_millis(50));

        assert!(
            cmdline_contains(pid, &token),
            "argv containing the unique token must match"
        );
        assert!(
            !cmdline_contains(pid, "a-token-that-is-not-in-argv"),
            "a non-matching needle must not match"
        );
        assert!(
            !cmdline_contains(pid, ""),
            "an empty needle must never match"
        );

        let _ = child.kill();
        let _ = child.wait();
        assert!(!cmdline_contains(pid, &token), "a dead PID must not match");
    }
}

#[cfg(test)]
mod oom_victim_order_tests {
    use super::oom_score_adj_for;

    #[test]
    fn children_go_first_sources_last_others_untouched() {
        assert_eq!(
            oom_score_adj_for(false, true),
            500,
            "a restored branch child"
        );
        assert_eq!(
            oom_score_adj_for(true, true),
            500,
            "a child that is itself branchable is still a child"
        );
        assert_eq!(oom_score_adj_for(true, false), -500, "a branch source");
        assert_eq!(oom_score_adj_for(false, false), 0, "a plain machine");
    }
}

#[cfg(all(test, unix))]
mod nofile_limit_tests {
    use super::*;

    /// The tests below change this process's open-file limit; one must not
    /// move it between another's raise and its check.
    static RLIMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn the_open_file_limit_rises_to_the_hard_limit_or_the_macos_cap() {
        let _guard = RLIMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let raised = raise_nofile_limit().expect("getrlimit works");
        // SAFETY: getrlimit on a local struct.
        let hard = unsafe {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            assert_eq!(
                limit.rlim_cur, raised,
                "the returned limit is the one in force"
            );
            limit.rlim_max
        };
        #[cfg(target_os = "macos")]
        let wanted = macos_max_files_per_process().map_or(hard, |cap| hard.min(cap));
        #[cfg(not(target_os = "macos"))]
        let wanted = hard;
        assert_eq!(raised, wanted);
    }

    /// A shell can hand a process a soft limit above `kern.maxfilesperproc`
    /// (`ulimit -n` past it). macOS holds the process to the cap regardless,
    /// so the raise must bring the soft limit down to the cap instead of
    /// reporting a limit that is not in force.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_soft_limit_above_the_macos_cap_comes_down_to_it() {
        let _guard = RLIMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cap = macos_max_files_per_process().expect("kern.maxfilesperproc");
        // SAFETY: getrlimit/setrlimit on local structs.
        unsafe {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            if limit.rlim_max <= cap {
                // No soft limit above the cap is possible on this host.
                return;
            }
            let above = libc::rlimit {
                rlim_cur: limit.rlim_max.min(cap * 2),
                rlim_max: limit.rlim_max,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &above), 0);
        }
        assert_eq!(raise_nofile_limit(), Some(cap));
    }
}

#[cfg(test)]
mod held_process_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A process that ignores SIGTERM and, when `survives_kill` is set, is
    /// still present after SIGKILL the way a thread blocked in the kernel
    /// keeps it.
    struct FakeProcess {
        survives_kill: bool,
        killed: Cell<bool>,
        signals: RefCell<Vec<&'static str>>,
        waited: RefCell<Vec<Duration>>,
    }

    impl FakeProcess {
        fn new(survives_kill: bool) -> Self {
            Self {
                survives_kill,
                killed: Cell::new(false),
                signals: RefCell::new(Vec::new()),
                waited: RefCell::new(Vec::new()),
            }
        }
        fn gone(&self) -> bool {
            self.killed.get() && !self.survives_kill
        }
    }

    impl ProcessControl for FakeProcess {
        fn is_alive(&self, _pid: Pid) -> bool {
            !self.gone()
        }
        fn try_wait(&self, _pid: Pid) -> Option<i32> {
            self.gone().then_some(137)
        }
        fn terminate(&self, _pid: Pid) -> bool {
            self.signals.borrow_mut().push("TERM");
            true
        }
        fn kill(&self, _pid: Pid) -> bool {
            self.signals.borrow_mut().push("KILL");
            self.killed.set(true);
            true
        }
        fn poll_for_exit(&self, _pid: Pid, timeout: Duration) -> Option<i32> {
            self.waited.borrow_mut().push(timeout);
            self.gone().then_some(137)
        }
        fn held_after_kill(&self, pid: Pid) -> Option<HeldProcess> {
            (self.killed.get() && self.survives_kill).then(|| HeldProcess {
                pid,
                blocked_threads: vec![(pid + 7, 'D')],
            })
        }
    }

    const TERM_WAIT: Duration = Duration::from_millis(20);
    const KILL_WAIT: Duration = Duration::from_millis(30);

    #[test]
    fn process_that_survives_sigkill_is_reported_held_within_the_two_waits() {
        let process = FakeProcess::new(true);
        let outcome = stop_vm_process_with(&process, 4242, TERM_WAIT, KILL_WAIT).unwrap();
        assert_eq!(
            outcome,
            VmStop::Held(HeldProcess {
                pid: 4242,
                blocked_threads: vec![(4249, 'D')],
            })
        );
        // One SIGTERM, one SIGKILL, and no wait beyond the two given.
        assert_eq!(*process.signals.borrow(), ["TERM", "KILL"]);
        assert_eq!(*process.waited.borrow(), [TERM_WAIT, KILL_WAIT]);
    }

    #[test]
    fn process_that_dies_on_sigkill_is_reported_exited() {
        let process = FakeProcess::new(false);
        let outcome = stop_vm_process_with(&process, 4242, TERM_WAIT, KILL_WAIT).unwrap();
        assert_eq!(outcome, VmStop::Exited(137));
    }

    #[test]
    fn stopping_an_already_held_process_sends_no_further_signal() {
        let process = FakeProcess::new(true);
        process.killed.set(true);
        let outcome = stop_vm_process_with(&process, 4242, TERM_WAIT, KILL_WAIT).unwrap();
        assert!(matches!(outcome, VmStop::Held(_)));
        assert!(process.signals.borrow().is_empty());
        assert_eq!(*process.waited.borrow(), [KILL_WAIT]);
    }

    #[test]
    fn explanation_names_the_pid_the_thread_and_the_reboot() {
        let text = HeldProcess {
            pid: 2768452,
            blocked_threads: vec![(2768460, 'D')],
        }
        .explain();
        assert_eq!(
            text,
            "process 2768452 is still present after SIGKILL: its thread 2768460 (state D) \
             is blocked inside the kernel and cannot be killed. The kernel is holding it; \
             it goes away when that kernel call returns or when the host is rebooted"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sigkill_pending_is_read_from_the_thread_and_process_masks() {
        let thread = "Name:\tgpu worker\nSigPnd:\t0000000000000100\nShdPnd:\t0000000000000000\n";
        let process = "SigPnd:\t0000000000000000\nShdPnd:\t0000000000000100\n";
        let term_only = "SigPnd:\t0000000000004000\nShdPnd:\t0000000000004000\n";
        assert!(linux_status_sigkill_pending(thread));
        assert!(linux_status_sigkill_pending(process));
        assert!(!linux_status_sigkill_pending(term_only));
        assert!(!linux_status_sigkill_pending(""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_letter_is_read_past_a_name_with_spaces_and_parentheses() {
        assert_eq!(linux_stat_state("2768460 (gpu worker) D 1 2 3"), Some('D'));
        assert_eq!(linux_stat_state("7 (a) b) Z 1"), Some('Z'));
        assert_eq!(linux_stat_state("garbage"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_process_is_not_held() {
        let me = std::process::id() as Pid;
        assert_eq!(held_after_kill(me), None);
        assert!(can_still_run(me));
    }
}

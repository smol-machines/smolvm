use std::io::{Error, Read, Result};
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::{FileTypeExt, PermissionsExt},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn invalid(reason: &'static str) -> Error {
    Error::other(reason)
}

#[cfg(test)]
fn selected_gpu(output: &str, bundled: &str, selected: Option<&str>) -> Result<String> {
    gpu_info(output, bundled, selected).map(|(uuid, _)| uuid)
}

fn gpu_info<'a>(
    output: &'a str,
    bundled: &str,
    selected: Option<&str>,
) -> Result<(String, &'a str)> {
    let mut rows = output.lines().filter(|row| {
        selected.is_none_or(|wanted| {
            row.split_once(',')
                .is_some_and(|(id, _)| id.trim().eq_ignore_ascii_case(wanted.trim()))
        })
    });
    let row = rows
        .next()
        .ok_or_else(|| invalid("assigned NVIDIA GPU not found on this host"))?;
    if rows.next().is_some() {
        return Err(invalid("expected exactly one NVIDIA GPU, select its full GPU UUID when running build-device.sh"));
    }
    let (id, details) = row.trim().split_once(',').ok_or_else(|| {
        invalid("expected a GPU UUID, driver version and PCI device ID from nvidia-smi")
    })?;
    let id = id.trim().strip_prefix("GPU-").unwrap_or("");
    let (host, pci) = details
        .split_once(',')
        .ok_or_else(|| invalid("missing GPU PCI device ID from nvidia-smi"))?;
    let host = host.trim();
    let pci = pci.trim();
    let bundled = bundled.trim();
    if pci.len() != 10
        || !pci.starts_with("0x")
        || !pci[2..].bytes().all(|b| b.is_ascii_hexdigit())
        || !pci[6..].eq_ignore_ascii_case("10de")
    {
        return Err(invalid("invalid NVIDIA PCI device ID from nvidia-smi"));
    }
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return Err(invalid("expected exactly one NVIDIA GPU UUID"));
    }
    for version in [host, bundled] {
        if !version.contains('.')
            || !version
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(invalid(
                "invalid NVIDIA driver version, check nvidia-smi and rebuild the device bundle",
            ));
        }
    }
    if host != bundled {
        return Err(Error::other(format!(
            "NVIDIA driver mismatch (host {host}, bundle {bundled}), rebuild the device bundle with build-device.sh"
        )));
    }
    match host.split('.').next() {
        Some("570") if !pci.eq_ignore_ascii_case("0x233010de") => {
            return Err(invalid(
                "R570 support requires an H100 SXM GPU (PCI device 2330)",
            ));
        }
        Some("570" | "620") => {}
        _ => {
            return Err(Error::other(format!(
                "unsupported NVIDIA driver {host}, use R570 on H100 SXM or R620"
            )))
        }
    }
    Ok((id.replace('-', ""), pci))
}

fn assignment(
    output: &str,
    version: &str,
    pin: Option<&str>,
    requested: Option<&str>,
    source: Option<&str>,
) -> Result<String> {
    if let (Some(pin), Some(target)) = (pin, requested) {
        if !pin.trim().eq_ignore_ascii_case(target) {
            return Err(invalid(
                "GPU selection conflicts with the pinned device bundle",
            ));
        }
    }
    let (target, pci) = gpu_info(output, version, requested.or(pin))?;
    if let Some(source) = source {
        let (old, old_pci) = gpu_info(output, version, Some(source))?;
        if old != target
            && (!version.trim().starts_with("620.") || !pci.eq_ignore_ascii_case(old_pci))
        {
            return Err(invalid(
                "GPU reassignment requires R620 and matching PCI device IDs",
            ));
        }
    }
    Ok(target)
}

/// One supervised process per trusted VM. Keep alive on the launching thread until VM exit.
pub struct Broker {
    child: Child,
    _dir: tempfile::TempDir,
    guest: PathBuf,
    socket: PathBuf,
    bridge: PathBuf,
}

impl Drop for Broker {
    fn drop(&mut self) {
        // Child::kill is a no-op after try_wait has reaped the child.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Broker {
    /// Stop after VM exit and check for driver cleanup errors. Drop forces cleanup on failure.
    pub fn finish(mut self) -> Result<()> {
        if self.child.try_wait()?.is_some() {
            return Err(invalid("virtual GPU broker stopped unexpectedly"));
        }
        // SAFETY: we own the unreaped child, so its PID cannot be reused.
        unsafe {
            if libc::kill(self.child.id() as i32, libc::SIGTERM) != 0 {
                return Err(Error::last_os_error());
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(invalid("virtual GPU broker failed"))
                };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(invalid("virtual GPU broker did not stop"))
    }
}

impl Broker {
    /// Maximum configurable budget. The physical GPU can report less.
    pub const MAX_DEVICE_GIB: u32 = 256;

    /// Process identity for a detached VM supervisor to observe during shutdown.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Host-only socket for [crate::install]. Never forward this socket into the guest.
    pub fn bridge(&self) -> &Path {
        &self.bridge
    }
    /// Forward this socket to the guest on vsock port 7001.
    pub fn discovery(&self) -> &Path {
        &self.socket
    }
    /// Mount read-only in the guest at /opt/smolvm-nvidia.
    pub fn guest_dir(&self) -> &Path {
        &self.guest
    }

    /// Start the trusted local bundle on its assigned GPU. A bundle without
    /// a GPU UUID requires exactly one GPU in the host inventory.
    /// Run unprivileged. Linux terminates the broker when the spawning thread exits.
    pub fn start(bundle: &Path) -> Result<Self> {
        Self::start_with_device_limit(bundle, 6)
    }

    /// Set the aggregate local GPU allocation budget for this trusted VM.
    /// The host must provision enough free VRAM for the budget and driver
    /// overhead. The current broker caps CUDA and NVML memory reports at
    /// this budget, including individual allocations.
    pub fn start_with_device_limit(bundle: &Path, gib: u32) -> Result<Self> {
        Self::start_in(bundle, gib, Path::new("/tmp"))
    }

    /// Put sockets under the VM's private runtime directory so normal VM
    /// removal also reclaims them if the owning VMM is killed.
    pub fn start_in(bundle: &Path, gib: u32, runtime: &Path) -> Result<Self> {
        Self::start_on(bundle, gib, runtime, None)
    }

    /// Start on one operator-selected GPU, respecting an existing bundle pin.
    pub fn start_on(
        bundle: &Path,
        gib: u32,
        runtime: &Path,
        requested: Option<&str>,
    ) -> Result<Self> {
        if !(1..=Self::MAX_DEVICE_GIB).contains(&gib) {
            return Err(invalid("GPU allocation budget must be 1 to 256 GiB"));
        }
        let bundle = bundle.canonicalize()?;
        let guest = bundle.join("guest");
        if !guest.join("init").is_file() {
            return Err(invalid("invalid virtual GPU test bundle"));
        }
        let uuid = Self::resolve_gpu(&bundle, requested, None)?;
        Self::spawn(bundle, guest, uuid, gib, runtime)
    }

    /// Preflight both cards against the same local inventory before consuming a pause.
    pub fn resolve_gpu(
        bundle: &Path,
        requested: Option<&str>,
        source: Option<&str>,
    ) -> Result<String> {
        let bundled = std::fs::read_to_string(bundle.join("driver-version")).map_err(|_| {
            invalid("cannot read driver-version, rebuild the device bundle with build-device.sh")
        })?;
        let output = Command::new("nvidia-smi")
            .args([
                "--query-gpu=uuid,driver_version,pci.device_id",
                "--format=csv,noheader",
            ])
            .output()?;
        if !output.status.success() {
            return Err(invalid("nvidia-smi failed"));
        }
        let selected = match std::fs::read_to_string(bundle.join("gpu-uuid")) {
            Ok(id) => Some(id),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        assignment(
            &String::from_utf8_lossy(&output.stdout),
            &bundled,
            selected.as_deref(),
            requested,
            source,
        )
    }

    fn spawn(
        bundle: PathBuf,
        guest: PathBuf,
        uuid: String,
        gib: u32,
        runtime: &Path,
    ) -> Result<Self> {
        let mut dir = tempfile::Builder::new()
            .prefix("smolnv-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(runtime)?;
        // Linux sockaddr_un has 108 bytes including the NUL. Deep XDG paths
        // need the same private, short socket directory as foreground VMs.
        if dir.path().join("private").as_os_str().len() >= 108 {
            dir = tempfile::Builder::new()
                .prefix("smolnv-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")?;
        }
        let socket = dir.path().join("socket");
        let private = dir.path().join("private");
        if private.as_os_str().len() >= 108 {
            return Err(invalid("virtual GPU socket path too long"));
        }
        let parent = std::process::id();
        let mut broker = Command::new(bundle.join("broker"));
        broker
            .arg(&socket)
            .arg(uuid)
            .env_clear()
            .env("SMOLNV_TEST_BRIDGE", &private)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if gib != 6 {
            broker.arg(gib.to_string());
        }
        // SAFETY: only direct syscalls and stack operations between fork and
        // exec. CLOEXEC preserves Command's error pipe until exec succeeds.
        unsafe {
            broker.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let mut device = Broker {
            child: broker.spawn()?,
            _dir: dir,
            bridge: private,
            guest,
            socket,
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        // Both listeners must be bound before the broker can restrict itself.
        // A socket path by itself does not establish readiness.
        let mut ready = device.child.stdout.take().unwrap();
        loop {
            if device.child.try_wait()?.is_some() || Instant::now() >= deadline {
                return Err(invalid("virtual GPU broker failed to start (requires non-root user, matching driver bundle, Landlock ABI 3 and seccomp)"));
            }
            let mut fd = libc::pollfd {
                fd: ready.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live descriptor and one writable pollfd.
            match unsafe { libc::poll(&mut fd, 1, 50) } {
                -1 => {
                    let e = Error::last_os_error();
                    if e.kind() != std::io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                0 => continue,
                _ => {
                    let mut marker = [0];
                    if ready.read(&mut marker)? != 1 {
                        return Err(invalid("virtual GPU broker did not confirm isolation setup (rebuild the bundle and check Landlock ABI 3 and seccomp)"));
                    }
                    if marker[0] != crate::protocol_version() {
                        return Err(invalid("NVIDIA broker protocol mismatch. Rebuild the bundle with build-device.sh and set SMOLVM_CUDA_DEVICE_DIR to the new directory"));
                    }
                    break;
                }
            }
        }
        if ![&device.socket, &device.bridge].iter().all(|p| {
            p.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
        }) || device.child.try_wait()?.is_some()
        {
            return Err(invalid("virtual GPU broker listeners unavailable"));
        }
        Ok(device)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    // Independent wire vector so simultaneous host/guest edits cannot
    // accidentally change the published protocol.
    const HELLO: [u8; 8] = [0xff, b'S', b'N', b'V', 31, 3, 0, 0];

    // Serialize fixture writes and forks. A parallel fork can inherit an
    // executable still open for writing until exec, causing ETXTBSY.
    static PROCESS_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    #[ignore = "requires SMOLVM_CUDA_DEVICE_DIR and a dedicated GPU"]
    fn broker_descriptor_pressure() -> Result<()> {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let _guard = PROCESS_TEST.lock().unwrap();
        let bundle = PathBuf::from(std::env::var_os("SMOLVM_CUDA_DEVICE_DIR").unwrap());
        let runtime = tempfile::tempdir()?;
        // Alternate which half of the socket/driver pair exhausts the limit.
        for limit in [32, 33] {
            let broker = Broker::start_in(&bundle, 2, runtime.path())?;
            let cap = libc::rlimit {
                rlim_cur: limit,
                rlim_max: limit,
            };
            // SAFETY: only lower the limit of this disposable child.
            if unsafe {
                libc::prlimit(
                    broker.child.id() as _,
                    libc::RLIMIT_NOFILE,
                    &cap,
                    std::ptr::null_mut(),
                )
            } != 0
            {
                return Err(Error::last_os_error());
            }
            let connect = || -> Result<UnixStream> {
                let stream = UnixStream::connect(broker.discovery())?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                Ok(stream)
            };
            let mut held = Vec::new();
            for _ in 0..limit {
                let mut stream = connect()?;
                let mut reply = [0; 8];
                match stream
                    .write_all(&HELLO)
                    .and_then(|_| stream.read_exact(&mut reply))
                {
                    Ok(()) => assert_eq!(reply, HELLO),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        break
                    }
                    Err(e) => return Err(e),
                }
                held.push(stream);
            }
            assert!(!held.is_empty() && held.len() < limit as usize);
            for _ in 0..3 {
                assert_eq!(connect()?.read(&mut [0])?, 0);
            }
            let close = |mut stream: UnixStream| -> Result<()> {
                stream.write_all(&[0])?;
                let mut ack = [1];
                stream.read_exact(&mut ack)?;
                assert_eq!(ack, [0]);
                Ok(())
            };
            for stream in held {
                close(stream)?;
            }
            let mut fresh = connect()?;
            fresh.write_all(&HELLO)?;
            let mut reply = [0; 8];
            fresh.read_exact(&mut reply)?;
            assert_eq!(reply, HELLO);
            close(fresh)?;
            broker.finish()?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires SMOLVM_CUDA_DEVICE_DIR and a dedicated GPU"]
    fn broker_wire_contract() -> Result<()> {
        let _guard = PROCESS_TEST.lock().unwrap();
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let bundle = PathBuf::from(std::env::var_os("SMOLVM_CUDA_DEVICE_DIR").unwrap());
        let runtime = tempfile::tempdir()?;
        let deep = runtime.path().join("x".repeat(110));
        std::fs::create_dir(&deep)?;
        let broker = Broker::start_in(&bundle, 2, &deep)?;
        {
            let connect = || -> Result<UnixStream> {
                let stream = UnixStream::connect(broker.discovery())?;
                stream.set_read_timeout(Some(Duration::from_millis(800)))?;
                Ok(stream)
            };
            let mut partial = connect()?;
            partial.write_all(&HELLO[..3])?;
            const SESSIONS: usize = 48 * 24;
            // Hold all slots, including the partial handshake. Only
            // the excess connection should be refused. Check every live
            // session can still close cleanly before reusing the slots.
            let mut held = Vec::new();
            for _ in 1..SESSIONS {
                let mut stream = connect()?;
                stream.write_all(&HELLO)?;
                let mut reply = [0; 8];
                stream.read_exact(&mut reply)?;
                assert_eq!(reply, HELLO);
                held.push(stream);
            }
            assert_eq!(connect()?.read(&mut [0])?, 0);
            for mut stream in held {
                stream.write_all(&[0])?;
                let mut ack = [1];
                stream.read_exact(&mut ack)?;
                assert_eq!(ack, [0]);
            }
            // Keep a partial handshake open across more connections than
            // there are session slots. Queue close behind the handshake
            // in the same write and verify both replies in reverse order.
            for _ in 0..=SESSIONS / 128 {
                let mut streams = Vec::new();
                for _ in 0..128 {
                    let mut stream = connect()?;
                    stream.write_all(&[HELLO.as_slice(), &[0]].concat())?;
                    streams.push(stream);
                }
                for mut stream in streams.into_iter().rev() {
                    let mut response = [0; 9];
                    stream.read_exact(&mut response)?;
                    assert_eq!(response[..8], HELLO);
                    assert_eq!(response[8], 0);
                    assert_eq!(stream.read(&mut [0])?, 0);
                }
            }
            for index in 0..HELLO.len() {
                let mut bad = HELLO;
                if index == 4 {
                    // An older kernel would reject valid large allocations.
                    bad[index] -= 1;
                } else {
                    bad[index] ^= 1;
                }
                let mut stream = connect()?;
                stream.write_all(&bad)?;
                assert_eq!(stream.read(&mut [0])?, 0);
            }
            let mut complete = connect()?;
            complete.write_all(&HELLO)?;
            let mut reply = [0; 8];
            complete.read_exact(&mut reply)?;
            assert_eq!(reply, HELLO);
            partial.write_all(&HELLO[3..])?;
            partial.read_exact(&mut reply)?;
            assert_eq!(reply, HELLO);
            for mut stream in [partial, complete] {
                stream.write_all(&[0])?;
                stream.read_exact(&mut reply[..1])?;
                assert_eq!(reply[0], 0);
            }
        }
        broker.finish()
    }

    #[test]
    fn broker_exec_drops_unrelated_descriptors_and_privilege_gains() {
        let _guard = PROCESS_TEST.lock().unwrap();
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("broker");
        let file = tempfile::tempfile().unwrap();
        // SAFETY: F_DUPFD returns a new inheritable descriptor owned here.
        let inherited = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 64) };
        assert!(inherited >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(inherited) };
        std::fs::write(&exe, format!(
            "#!/bin/sh\n[ ! -e /proc/self/fd/{inherited} ] && grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status && echo ok > \"$0.log\"\nexit 1\n"
        )).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Broker::spawn(
            bundle.path().to_owned(),
            bundle.path().join("guest"),
            "0".repeat(32),
            6,
            bundle.path(),
        )
        .is_err());
        assert_eq!(
            std::fs::read_to_string(exe.with_extension("log")).unwrap(),
            "ok\n"
        );
        // The parent's copy is unaffected.
        assert_eq!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) }, 0);
    }

    #[test]
    fn require_single_gpu() {
        let gpu_id = |output: &str, bundled: &str| selected_gpu(output, bundled, None);
        let id = "GPU-12345678-1234-5678-90ab-123456789ABC";
        assert_eq!(
            gpu_id(&format!("{id}, 620.85.02, 0x2C0510DE\n"), "620.85.02\n").unwrap(),
            "123456781234567890ab123456789ABC"
        );
        for bad in [
            "",
            "GPU-1, 620.85",
            &format!("{id}, 620.85, 0x2C0510DE\n{id}, 620.85, 0x2C0510DE"),
            &format!("{}, 620.85, 0x2C0510DE", id.replace('8', "z")),
        ] {
            assert!(gpu_id(bad, "620.85").is_err());
        }
        for bad in ["", "N/A", "620", "620..85", "6.2\n3.4"] {
            assert!(gpu_id(&format!("{id}, {bad}, 0x2C0510DE"), bad).is_err());
        }
        let err = gpu_id(&format!("{id}, 620.85.02, 0x2C0510DE"), "620.85.01").unwrap_err();
        assert!(err.to_string().contains("host 620.85.02, bundle 620.85.01"));
    }

    #[test]
    fn reject_unimplemented_driver_layouts_before_launch() {
        let check = |driver: &str, pci: &str| {
            selected_gpu(
                &format!("GPU-12345678-1234-5678-90ab-123456789ABC, {driver}, {pci}"),
                driver,
                None,
            )
        };
        assert!(check("570.148.08", "0x233010DE").is_ok());
        assert!(check("570.148.08", "0x2C0510DE")
            .unwrap_err()
            .to_string()
            .contains("H100 SXM"));
        assert!(check("580.1", "0x233010DE")
            .unwrap_err()
            .to_string()
            .contains("unsupported NVIDIA driver"));
        for invalid in ["", "N/A", "0x233010de, x", "0x23300000", "0xzzzz10de"] {
            assert!(check("620.85.02", invalid).is_err());
        }
    }

    #[test]
    fn remapping_checks_both_cards_and_preserves_bundle_pins() {
        let a = "GPU-00000000-0000-0000-0000-000000000001";
        let b = "GPU-00000000-0000-0000-0000-000000000002";
        let rows = format!("{a}, 620.85, 0x2C0510DE\n{b}, 620.85, 0x2C0510DE");
        let select = |rows: &str, pin| assignment(rows, "620.85", pin, Some(b), Some(a));
        assert_eq!(select(&rows, None).unwrap(), format!("{:032x}", 2));
        assert!(select(&rows, Some(a)).is_err());
        assert!(select(&rows.replacen("2C05", "2330", 1), None).is_err());
        assert!(select(&rows.replace(a, b), None).is_err());
        assert!(select(&rows.replace(b, a), None).is_err());
        assert!(assignment(
            &rows.replace("620.85", "570.1").replace("2C05", "2330"),
            "570.1",
            None,
            Some(b),
            Some(a)
        )
        .is_err());
    }

    #[test]
    fn require_exact_gpu_assignment() {
        let first = "GPU-00000000-0000-0000-0000-000000000001";
        let second = "GPU-00000000-0000-0000-0000-00000000000a";
        let pick = |rows: &str, id| selected_gpu(rows, "620.85", Some(id));
        for rows in [
            format!("{first}, 620.85, 0x2C0510DE\n{second}, 620.85, 0x2C0510DE\n"),
            format!("{second}, 620.85, 0x2C0510DE\n{first}, 620.85, 0x2C0510DE\n"),
        ] {
            assert!(selected_gpu(&rows, "620.85", None).is_err());
            assert_eq!(pick(&rows, second).unwrap(), format!("{:032x}", 10));
            assert!(pick(&rows, "GPU-00000000").is_err());
            assert!(pick(&rows, "0").is_err());
            assert!(pick(&rows, "").is_err());
        }
        assert!(pick(&format!("{first}, 620.85, 0x2C0510DE"), second).is_err());
        assert!(pick(
            &format!("{second}, 620.85, 0x2C0510DE\n{second}, 620.85, 0x2C0510DE"),
            second
        )
        .is_err());
    }

    #[test]
    fn rejects_invalid_budget_before_launch() {
        for gib in [0, Broker::MAX_DEVICE_GIB + 1, u32::MAX] {
            let Err(error) = Broker::start_with_device_limit(Path::new(""), gib) else {
                panic!("invalid budget accepted");
            };
            assert!(error.to_string().contains("GPU allocation budget"));
        }
    }

    #[test]
    fn rejects_wrong_broker_handshake_and_cleans_up() {
        let _guard = PROCESS_TEST.lock().unwrap();
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("broker");
        std::fs::write(
            &exe,
            "#!/bin/sh\necho \"$1\" > \"$0.log\"\nprintf '\\001'\nexec /bin/sleep 10\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Err(error) = Broker::spawn(
            bundle.path().to_owned(),
            bundle.path().join("guest"),
            "0".repeat(32),
            6,
            bundle.path(),
        ) else {
            panic!("invalid readiness marker accepted");
        };
        assert!(error.to_string().contains("broker protocol mismatch"));
        let socket = std::fs::read_to_string(exe.with_extension("log")).unwrap();
        assert!(!Path::new(socket.trim()).parent().unwrap().exists());
    }

    #[test]
    fn failed_start_removes_private_directory() {
        let _guard = PROCESS_TEST.lock().unwrap();
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("broker");
        std::fs::write(
            &exe,
            "#!/bin/sh\necho \"$1\" > \"$0.log\"\necho \"$#:$3\" > \"$0.args\"\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (gib, expected) in [(6, "2:"), (10, "3:10"), (256, "3:256")] {
            let Err(error) = Broker::spawn(
                bundle.path().to_owned(),
                bundle.path().join("guest"),
                "0".repeat(32),
                gib,
                bundle.path(),
            ) else {
                panic!("broker exiting with failure passed startup");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
            let args = std::fs::read_to_string(bundle.path().join("broker.args")).unwrap();
            assert_eq!(args.trim(), expected);
            let socket = std::fs::read_to_string(bundle.path().join("broker.log")).unwrap();
            assert!(!Path::new(socket.trim()).parent().unwrap().exists());
        }
    }

    #[test]
    fn early_exit_fails_finish_and_reaps() {
        let _guard = PROCESS_TEST.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let mut broker = Broker {
            child: Command::new("/bin/true").spawn().unwrap(),
            _dir: dir,
            guest: path.join("guest"),
            socket: path.join("socket"),
            bridge: path.join("private"),
        };
        broker.child.wait().unwrap();
        assert!(broker.finish().is_err());
        assert!(!path.exists());
    }
}

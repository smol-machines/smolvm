//! Host side of `--waypipe`: the binary shared into the guest and the host
//! `waypipe client`.

use std::path::{Path, PathBuf};

/// Which waypipe the guest daemon runs (`--waypipe=MODE`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum WaypipeMode {
    /// A read-only copy of the host's waypipe, so both ends are one build; the
    /// image needs glibc to run it.
    Host,
    /// The image's own waypipe, which starts on the first command after it is
    /// installed.
    Container,
}

/// Locate the host `waypipe` binary on `PATH`.
pub fn host_binary() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("waypipe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Refuse `--waypipe=host` before boot when the host has no waypipe the guest can run.
pub fn check_host_mode(mode: Option<WaypipeMode>) -> crate::Result<()> {
    if mode != Some(WaypipeMode::Host) {
        return Ok(());
    }
    match host_mode_refusal(cfg!(target_os = "linux"), host_binary().is_some()) {
        Some(reason) => Err(crate::Error::config("--waypipe=host", reason)),
        None => Ok(()),
    }
}

/// The guest runs the shared copy, so only a Linux host's waypipe can serve.
fn host_mode_refusal(linux_host: bool, host_waypipe: bool) -> Option<&'static str> {
    if !linux_host {
        Some(
            "a macOS or Windows host's waypipe cannot run in the Linux guest; \
             --waypipe=container runs the image's own waypipe, with `waypipe client` \
             run by hand next to a Wayland compositor",
        )
    } else if !host_waypipe {
        Some(
            "no waypipe on the host PATH; --waypipe=container runs the image's own waypipe instead",
        )
    } else {
        None
    }
}

/// Copy `src` to `<vmdir>/waypipe-bin/waypipe`, never through a link there,
/// and return the directory the launcher shares read-only.
pub fn stage_host_binary(vmdir: &Path, src: &Path) -> std::io::Result<PathBuf> {
    let bytes = std::fs::read(src)?;
    crate::nofollow::write_replacing(vmdir, &["waypipe-bin", "waypipe"], &bytes, 0o755)?;
    Ok(vmdir.join("waypipe-bin"))
}

/// The host `waypipe` that [`spawn_client`] runs, or why it runs none.
pub fn host_client(wayland_display: bool) -> Result<PathBuf, String> {
    if !cfg!(target_os = "linux") {
        return Err("smolvm starts it only on a Linux host".into());
    }
    if !wayland_display {
        return Err("$WAYLAND_DISPLAY is unset".into());
    }
    host_binary().ok_or_else(|| "no waypipe on the host PATH".into())
}

/// Start a host `waypipe client` on `socket`, where libkrun bridges the guest's
/// vsock port, with its output in `waypipe-client.log` beside it. The kernel
/// kills it with the boot process (`PR_SET_PDEATHSIG`); an earlier exit is logged.
#[cfg(target_os = "linux")]
pub fn spawn_client(socket: &Path) {
    use std::os::unix::process::CommandExt;
    let bin = match host_client(std::env::var_os("WAYLAND_DISPLAY").is_some()) {
        Ok(bin) => bin,
        Err(reason) => {
            tracing::warn!("waypipe host client not started: {reason}");
            return;
        }
    };
    let log = socket.with_file_name("waypipe-client.log");
    let started = crate::nofollow::create_file(&log).and_then(|output| {
        let mut command = std::process::Command::new(&bin);
        command
            .arg(smolvm_protocol::WAYPIPE_COMPRESS)
            .arg("-s")
            .arg(socket)
            .arg("client")
            .stdin(std::process::Stdio::null())
            .stderr(output.try_clone()?)
            .stdout(output);
        // SAFETY: prctl is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn()
    });
    match started {
        Ok(mut child) => {
            tracing::info!(binary = %bin.display(), "waypipe host client started");
            std::thread::spawn(move || {
                let status = child.wait();
                let output = crate::nofollow::read_file_tail(&log, 1024).map_or_else(
                    |e| e.to_string(),
                    |tail| String::from_utf8_lossy(&tail).trim().to_string(),
                );
                tracing::warn!(?status, %output, "waypipe host client exited");
            });
        }
        Err(e) => tracing::warn!(error = %e, "failed to start the waypipe host client"),
    }
}

/// No host client off Linux.
#[cfg(not(target_os = "linux"))]
pub fn spawn_client(_socket: &Path) {}

#[cfg(all(test, unix))]
mod tests {
    /// `--waypipe=host` boots only on a Linux host with waypipe on its PATH;
    /// elsewhere it is refused before boot, never staged into a guest that
    /// cannot run it.
    #[test]
    fn host_mode_needs_a_linux_host_with_waypipe() {
        let off_linux = "cannot run in the Linux guest";
        for (linux_host, host_waypipe, refusal) in [
            (true, true, None),
            (true, false, Some("no waypipe on the host PATH")),
            (false, true, Some(off_linux)),
            (false, false, Some(off_linux)),
        ] {
            let reason = super::host_mode_refusal(linux_host, host_waypipe);
            match (reason, refusal) {
                (None, None) => {}
                (Some(reason), Some(want)) => assert!(reason.contains(want), "{reason}"),
                _ => panic!("linux {linux_host}, waypipe {host_waypipe}: {reason:?}"),
            }
        }
    }

    /// A link the guest left in the staging directory, or as it, is never
    /// written through to the host file it names.
    #[test]
    fn staging_never_writes_through_a_link_in_the_shared_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (src, victim) = (dir.path().join("src"), dir.path().join("victim"));
        std::fs::write(&src, b"waypipe").unwrap();
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("waypipe"), b"host file").unwrap();

        let vmdir = dir.path().join("vm");
        std::fs::create_dir_all(vmdir.join("waypipe-bin")).unwrap();
        std::os::unix::fs::symlink(victim.join("waypipe"), vmdir.join("waypipe-bin/waypipe"))
            .unwrap();
        let staged = super::stage_host_binary(&vmdir, &src).unwrap();
        assert_eq!(std::fs::read(staged.join("waypipe")).unwrap(), b"waypipe");
        assert_eq!(std::fs::read(victim.join("waypipe")).unwrap(), b"host file");

        std::fs::remove_dir_all(vmdir.join("waypipe-bin")).unwrap();
        std::os::unix::fs::symlink(&victim, vmdir.join("waypipe-bin")).unwrap();
        assert!(super::stage_host_binary(&vmdir, &src).is_err());
        assert_eq!(std::fs::read(victim.join("waypipe")).unwrap(), b"host file");
    }
}

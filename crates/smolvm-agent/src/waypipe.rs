//! Guest side of `--waypipe`. Wayland passes buffers as `SCM_RIGHTS` fds, which
//! a byte relay drops, so one `waypipe server` daemon in the workload container
//! serves a display socket and connects out over [`ports::WAYPIPE`] to the host
//! `waypipe client`. It runs in the container because the agent rootfs is musl
//! and cannot exec a glibc waypipe.

use smolvm_protocol::{guest_env, ports, WAYPIPE_GUEST_PATH};

/// The daemon's directory, mode 1777 so a workload of any user reaches it.
const GUEST_WAYLAND_DIR: &str = "/tmp/waypipe";

/// The display socket, named by absolute path in `WAYLAND_DISPLAY` so a
/// workload's own `XDG_RUNTIME_DIR` does not hide it.
const GUEST_WAYLAND_SOCKET: &str = "/tmp/waypipe/wayland-waypipe";

/// Whether waypipe Wayland forwarding is enabled for this launch.
pub fn is_enabled() -> bool {
    std::env::var(guest_env::WAYPIPE).as_deref() == Ok(guest_env::VALUE_ON)
}

/// The shared host binary's guest path, when the launcher shared one.
fn shared_binary() -> Option<String> {
    std::env::var(guest_env::WAYPIPE_BIN)
        .ok()
        .filter(|path| !path.is_empty())
}

/// Mount the host binary the launcher shared, for [`inject_into_container`].
#[cfg(target_os = "linux")]
pub fn mount_shared_binary_at_boot() {
    if shared_binary().is_none() {
        return;
    }
    let dir = std::path::Path::new(WAYPIPE_GUEST_PATH);
    if let Err(e) = std::fs::create_dir_all(dir)
        .and_then(|()| crate::storage::mount_virtiofs(smolvm_protocol::WAYPIPE_TAG, dir))
    {
        tracing::warn!(error = %e, "failed to mount the shared waypipe binary");
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mount_shared_binary_at_boot() {}

/// One `/bin/sh -c` in the container: exit 0 when the daemon is up, already or
/// now, else print why and exit 1, with `hint` after the daemon's own output.
/// The container's PID 1 reaps the daemon, so its pid stops answering when it
/// exits; its own output goes to `<dir>/log`.
#[cfg(target_os = "linux")]
fn daemon_script(dir: &str, bin: &str, missing: &str, hint: &str) -> String {
    format!(
        "s={dir}/wayland-waypipe p={dir}/pid
[ -S $s ] && kill -0 \"$(cat $p 2>/dev/null)\" 2>/dev/null && exit 0
command -v {bin} >/dev/null || {{ echo '{missing}'; exit 1; }}
mkdir -p {dir} && chmod 1777 {dir} && rm -f $s $p || exit 1
( (umask 0; XDG_RUNTIME_DIR={dir} exec setsid {bin} {compress} --vsock -s 2:{port} --display wayland-waypipe server -- sleep infinity) </dev/null >{dir}/log 2>&1 & echo $! >$p )
i=0
while [ $i -lt 20 ]; do
  [ -S $s ] && exit 0
  kill -0 \"$(cat $p)\" 2>/dev/null || break
  sleep 0.1; i=$((i+1))
done
echo \"the waypipe daemon did not start: $(tail -n 3 {dir}/log){hint}\"; exit 1",
        compress = smolvm_protocol::WAYPIPE_COMPRESS,
        port = ports::WAYPIPE,
    )
}

/// Start the daemon in a running container unless it is up, and return why
/// forwarding is not active when it is not. Serialised, so two first execs
/// start one daemon; once it is up, each call is one `crun exec`.
#[cfg(target_os = "linux")]
pub fn start_daemon_in_container(container_id: &str) -> Option<String> {
    static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if !is_enabled() {
        return None;
    }
    // `crun start` can return before the container takes an exec.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !crate::is_container_running(container_id) {
        if std::time::Instant::now() >= deadline {
            return Some(
                "smolvm: waypipe forwarding is not active: the container is not running".into(),
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let script = match shared_binary() {
        Some(bin) => daemon_script(
            GUEST_WAYLAND_DIR,
            &bin,
            &format!("the shared host waypipe is not mounted at {bin}"),
            ". The host's waypipe needs a glibc as new as the host's, which an image \
             such as Alpine lacks; --waypipe=container runs the image's own waypipe \
             instead",
        ),
        None => daemon_script(
            GUEST_WAYLAND_DIR,
            "waypipe",
            "waypipe is not installed in the container; install waypipe 0.9 or later \
             and it starts on the next command",
            "",
        ),
    };
    let command = ["/bin/sh".to_string(), "-c".to_string(), script];
    let _starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
    let reason = match crate::crun::CrunCommand::exec(container_id, &[], &command, None, false)
        .stdin_null()
        .capture_output()
        .output()
    {
        Ok(output) if output.status.success() => return None,
        Ok(output) => {
            let text = String::from_utf8_lossy(&[output.stdout, output.stderr].concat())
                .trim()
                .to_string();
            if text.is_empty() {
                output.status.to_string()
            } else {
                text
            }
        }
        Err(e) => format!("could not exec into the container: {e}"),
    };
    tracing::warn!(%reason, "waypipe daemon is not running");
    Some(format!(
        "smolvm: waypipe forwarding is not active: {reason}"
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn start_daemon_in_container(_container_id: &str) -> Option<String> {
    None
}

/// Point a container spec at the daemon's socket and bind in a shared host
/// binary. No-op when forwarding is disabled.
pub fn inject_into_container(spec: &mut crate::oci::OciSpec) {
    inject_into_container_if(spec, is_enabled(), shared_binary().is_some());
}

/// Testable core of [`inject_into_container`].
fn inject_into_container_if(spec: &mut crate::oci::OciSpec, enabled: bool, shared: bool) {
    if !enabled {
        return;
    }
    if shared {
        spec.add_bind_mount(WAYPIPE_GUEST_PATH, WAYPIPE_GUEST_PATH, true);
    }
    spec.add_env("WAYLAND_DISPLAY", GUEST_WAYLAND_SOCKET);
    if !spec
        .process
        .env
        .iter()
        .any(|entry| entry.starts_with("XDG_RUNTIME_DIR="))
    {
        spec.add_env("XDG_RUNTIME_DIR", GUEST_WAYLAND_DIR);
    }
}

/// Add the Wayland env to an exec's env, which `crun exec` does not take from
/// the container. Never overrides a value already set.
pub fn inject_into_env(env: &mut Vec<(String, String)>) {
    inject_into_env_if(env, is_enabled());
}

/// Testable core of [`inject_into_env`].
fn inject_into_env_if(env: &mut Vec<(String, String)>, enabled: bool) {
    if !enabled {
        return;
    }
    for (key, value) in [
        ("WAYLAND_DISPLAY", GUEST_WAYLAND_SOCKET),
        ("XDG_RUNTIME_DIR", GUEST_WAYLAND_DIR),
    ] {
        if !env.iter().any(|(k, _)| k == key) {
            env.push((key.to_string(), value.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{OciSpec, ProcessIdentity};

    fn pairs(env: &[(&str, &str)]) -> Vec<(String, String)> {
        env.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn inject_into_env_adds_the_display_and_keeps_what_is_set() {
        let set = [
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ];
        let cases = [
            (
                vec![],
                vec![
                    ("WAYLAND_DISPLAY", GUEST_WAYLAND_SOCKET),
                    ("XDG_RUNTIME_DIR", GUEST_WAYLAND_DIR),
                ],
            ),
            (set.to_vec(), set.to_vec()),
        ];
        for (before, after) in cases {
            let mut env = pairs(&before);
            inject_into_env_if(&mut env, true);
            assert_eq!(env, pairs(&after));
        }
    }

    /// A workload's own `XDG_RUNTIME_DIR` stays; the shared binary is bound
    /// read-only only when the launcher shared one.
    #[test]
    fn inject_into_container_binds_the_shared_binary_and_keeps_the_runtime_dir() {
        let cases = [
            (false, None, GUEST_WAYLAND_DIR),
            (true, Some("/run/user/1000"), "/run/user/1000"),
        ];
        for (shared, image_runtime_dir, runtime_dir) in cases {
            let mut spec = OciSpec::new(
                &["true".to_string()],
                &[],
                "/",
                false,
                &ProcessIdentity::root(),
                false,
            );
            if let Some(dir) = image_runtime_dir {
                spec.add_env("XDG_RUNTIME_DIR", dir);
            }
            let mounts = spec.mounts.len();
            inject_into_container_if(&mut spec, true, shared);
            let env = &spec.process.env;
            assert!(env.contains(&format!("WAYLAND_DISPLAY={GUEST_WAYLAND_SOCKET}")));
            assert!(env.contains(&format!("XDG_RUNTIME_DIR={runtime_dir}")));
            assert_eq!(
                env.iter()
                    .filter(|e| e.starts_with("XDG_RUNTIME_DIR="))
                    .count(),
                1
            );
            let bound: Vec<_> = spec.mounts[mounts..]
                .iter()
                .map(|m| (m.destination.as_str(), m.options.contains(&"ro".into())))
                .collect();
            let expected = if shared {
                vec![(WAYPIPE_GUEST_PATH, true)]
            } else {
                vec![]
            };
            assert_eq!(bound, expected);
        }
    }

    /// A waypipe that cannot start is reported at once, with its own output,
    /// which shows the arguments it was started with.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_that_cannot_start_is_reported_with_its_output_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let fake = dir.path().join("waypipe");
        let (state, fake) = (state.to_str().unwrap(), fake.to_str().unwrap());
        // Written by a child, so no descriptor of this process keeps it busy.
        let wrote = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "printf '#!/bin/sh\\necho \"error: $*\" >&2\\nexit 2\\n' >{fake} && chmod 755 {fake}"
            ))
            .status()
            .unwrap();
        assert!(wrote.success());
        let cases = [
            ("/nonexistent/waypipe", "not installed"),
            (
                fake,
                "the waypipe daemon did not start: error: --compress=none --vsock -s 2:7001 \
                 --display wayland-waypipe server -- sleep infinity. hint",
            ),
        ];
        for (bin, expected) in cases {
            let started = std::time::Instant::now();
            let output = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(daemon_script(state, bin, "not installed", ". hint"))
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
            assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }
    }
}

//! A detached broker receives SIGKILL on VMM exit, but closing its driver
//! descriptors can finish later. Observe that exit under the VM lifecycle
//! lock before reporting a stop or reusing the GPU. Never signal a PID
//! from the runtime directory or reap a child owned by another supervisor.

use crate::{nofollow, process, Error, Result};
use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::{Duration, Instant};

const MARKER: &[&str] = &["nvidia-broker.pid"];

pub(crate) fn record(runtime: &Path, pid: u32) -> Result<()> {
    let start = process::process_start_time(pid as i32)
        .ok_or_else(|| Error::agent("start virtual GPU", "broker identity unavailable"))?;
    nofollow::write_replacing(runtime, MARKER, format!("{pid} {start}").as_bytes(), 0o600)
        .map_err(|e| Error::agent("record virtual GPU broker", e.to_string()))
}

pub(crate) fn wait(runtime: &Path) -> Result<()> {
    wait_for_exit(runtime, Duration::from_secs(3))
        .map_err(|e| Error::agent("release virtual GPU", e.to_string()))
}

fn wait_for_exit(runtime: &Path, timeout: Duration) -> io::Result<()> {
    let bytes = match nofollow::read(runtime, MARKER, 64) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let (pid, start) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|line| line.split_once(' '))
        .and_then(|(pid, start)| Some((pid.parse::<i32>().ok()?, start.parse::<u64>().ok()?)))
        .filter(|(pid, _)| *pid > 1)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid GPU broker identity"))?;

    let deadline = Instant::now() + timeout;
    while process::is_alive(pid) {
        if process::process_start_time(pid).is_some_and(|actual| actual != start) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "GPU broker is still exiting. Retry after the device is released",
            ));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    nofollow::remove(runtime, MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn timeout_preserves_identity_and_reused_pid_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path();
        let pid = std::process::id();
        let marker = runtime.join(MARKER[0]);
        record(runtime, pid).unwrap();
        assert_eq!(
            wait_for_exit(runtime, Duration::ZERO).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert!(marker.exists());
        let other = process::process_start_time(pid as i32).unwrap() + 1;
        fs::write(&marker, format!("{pid} {other}")).unwrap();
        wait_for_exit(runtime, Duration::ZERO).unwrap();
        assert!(!marker.exists());
        wait(runtime).unwrap();
    }

    #[test]
    fn wait_observes_exit_without_reaping_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        record(dir.path(), child.id()).unwrap();
        drop(child.stdin.take());
        let result = wait(dir.path());
        assert!(child.wait().unwrap().success());
        result.unwrap();
        assert!(!dir.path().join(MARKER[0]).exists());
    }

    #[test]
    fn marker_cannot_redirect_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("other");
        fs::write(&outside, b"1234 0").unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join(MARKER[0])).unwrap();
        assert!(wait(dir.path()).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"1234 0");
    }
}

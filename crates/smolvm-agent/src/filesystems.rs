//! Mount account filesystems for a workload.
//!
//! A filesystem is mounted once per machine, before the container that asks for
//! it exists, beside the host shares the container binds. `mighty-client`, a
//! file of its own in the agent rootfs, serves the mount. It gets short-lived
//! storage grants over a pipe: the agent holds the machine's pass and makes the
//! requests, so the client never sees it.
//!
//! The client keeps edits it has not published on the storage disk. A machine
//! that stopped before publishing them continues from there when it starts.

use crate::{paths, storage};
use smolvm_protocol::S3Volume;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const CLIENT: &str = "/usr/local/bin/mighty-client";
/// The client's cache and its journal of unpublished edits.
const STATE: &str = "/storage/filesystems";
/// How long a mount may take. Taking over from a computer that disappeared
/// means waiting out its 45-second lease.
const OPEN_TIMEOUT: Duration = Duration::from_secs(90);
/// How long a stopping machine waits for its last edits to upload. What did not
/// make it stays on the machine's disk for the next start.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

struct Mounted {
    name: String,
    staging: PathBuf,
    /// Closed when the client exits.
    exited: mpsc::Receiver<()>,
}
static MOUNTED: Mutex<Vec<Mounted>> = Mutex::new(Vec::new());

/// Mount the filesystems among `volumes`, leaving the buckets, and add each to
/// the folders the container binds.
pub fn prepare(
    volumes: &mut Vec<S3Volume>,
    mounts: &mut Vec<(String, String, bool)>,
) -> Result<(), String> {
    let (filesystems, buckets) = std::mem::take(volumes)
        .into_iter()
        .partition::<Vec<_>, _>(|volume| volume.filesystem);
    *volumes = buckets;
    for filesystem in filesystems {
        let tag = open(&filesystem).map_err(|reason| format!("{}: {reason}", filesystem.bucket))?;
        // A command that joins the running machine names the same mounts again.
        if !mounts
            .iter()
            .any(|(_, target, _)| *target == filesystem.mountpoint)
        {
            mounts.push((tag, filesystem.mountpoint, filesystem.read_only));
        }
    }
    Ok(())
}

/// The name reaches a path and a command line.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Mount one filesystem unless it already is, and return its staging tag.
fn open(volume: &S3Volume) -> Result<String, String> {
    let name = &volume.bucket;
    if !valid_name(name) {
        return Err(format!("'{name}' is not a filesystem name"));
    }
    let mut mounted = MOUNTED.lock().unwrap_or_else(|e| e.into_inner());
    // Its own mount, so a read-only one never asks for the right to write.
    let mode = if volume.read_only { "ro" } else { "rw" };
    let tag = format!("smolvm_fs_{mode}_{name}");
    let staging = Path::new(paths::VIRTIOFS_MOUNT_ROOT).join(&tag);
    if let Some(at) = mounted.iter().position(|m| m.staging == staging) {
        if matches!(
            mounted[at].exited.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ) {
            return Ok(tag);
        }
        mounted.remove(at);
        release_binds(&staging, true);
    }
    if !Path::new(CLIENT).exists() {
        return Err("this server has no filesystem client".into());
    }
    if !crate::ensure_storage_mounted() {
        return Err("it needs the machine's storage disk".into());
    }
    for dir in [Path::new(STATE), &staging] {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    let started = Instant::now();
    let exited = serve(volume, &staging)?;
    info!(
        filesystem = %name,
        target = %volume.mountpoint,
        read_only = volume.read_only,
        elapsed_ms = started.elapsed().as_millis(),
        "filesystem mounted"
    );
    mounted.push(Mounted {
        name: name.clone(),
        staging,
        exited,
    });
    Ok(tag)
}

fn client() -> Command {
    let mut command = Command::new(CLIENT);
    command
        .env_clear()
        .env("HOME", STATE)
        .env("PATH", "/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Start the client, answer its requests until the mount is ready, and leave a
/// thread answering them after that.
fn serve(volume: &S3Volume, staging: &Path) -> Result<mpsc::Receiver<()>, String> {
    let mut command = client();
    command
        .args(["managed-mount", &volume.bucket])
        .arg(staging)
        .arg("auto");
    if volume.read_only {
        command.arg("--reader");
    }
    let mut child = command
        .arg("--machine")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start the filesystem client: {e}"))?;
    let stderr = child.stderr.take().expect("piped");
    let last_line = std::sync::Arc::new(Mutex::new(String::new()));
    let (last, name) = (last_line.clone(), volume.bucket.clone());
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if !line.trim().is_empty() {
                info!(filesystem = %name, "{}", line.trim());
                *last.lock().unwrap_or_else(|e| e.into_inner()) = line.trim().to_owned();
            }
        }
    });
    let (ready, opened) = mpsc::channel();
    let (closing, exited) = mpsc::channel::<()>();
    let pid = child.id();
    let volume = volume.clone();
    std::thread::spawn(move || {
        let refusal = answer(&volume, &mut child, || {
            let _ = ready.send(Ok(()));
        });
        let status = child.wait();
        // Let the last line through before it is read as the reason.
        std::thread::sleep(Duration::from_millis(50));
        let said = last_line.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let reason = refusal.unwrap_or(said);
        info!(filesystem = %volume.bucket, ?status, %reason, "filesystem client exited");
        let _ = ready.send(Err(reason));
        drop(closing);
    });
    match opened.recv_timeout(OPEN_TIMEOUT) {
        Ok(Ok(())) => Ok(exited),
        Ok(Err(reason)) => Err(reason.trim_start_matches("Error: ").to_owned()),
        Err(_) => {
            // SAFETY: the child is reaped only by the thread above, which is
            // still waiting for it.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            Err(format!("not mounted within {}s", OPEN_TIMEOUT.as_secs()))
        }
    }
}

/// Relay the client's requests until it exits. Returns why the service refused
/// the last one, when it did.
fn answer(volume: &S3Volume, child: &mut Child, ready: impl Fn()) -> Option<String> {
    let mut input = child.stdin.take()?;
    let output = child.stdout.take()?;
    let mut refusal = None;
    for line in BufReader::new(output).lines().map_while(Result::ok) {
        let reply = if line == "ready" {
            ready();
            continue;
        } else if line == "grant" {
            request(volume, None)
        } else if let Some(body) = line.strip_prefix("session ") {
            request(volume, Some(body))
        } else {
            warn!(filesystem = %volume.bucket, "unexpected message from the filesystem client");
            continue;
        };
        let reply = match reply {
            Ok(reply) => {
                refusal = None;
                reply
            }
            Err(reason) => {
                warn!(filesystem = %volume.bucket, %reason, "filesystem request failed");
                refusal = Some(reason);
                "null".into()
            }
        };
        if writeln!(input, "{reply}").is_err() {
            break;
        }
    }
    refusal
}

/// Ask the account's API for a storage grant (no body) or about who may write.
fn request(volume: &S3Volume, body: Option<&str>) -> Result<String, String> {
    let base = format!(
        "{}/v1/filesystems/{}",
        volume.endpoint.trim_end_matches('/'),
        volume.bucket
    );
    let url = match body {
        None => format!("{base}/access?protocol=2&reader={}", volume.read_only),
        Some(_) => format!("{base}/session"),
    };
    let pass = volume.session_token.as_deref().unwrap_or_default();
    // The client waits 20 seconds for an answer, so there is room to retry.
    let mut attempt = 0;
    loop {
        attempt += 1;
        let call = ureq::post(&url)
            .timeout(Duration::from_secs(5))
            .set("authorization", &format!("Bearer {pass}"));
        let result = match body {
            None => call.call(),
            Some(body) => call
                .set("content-type", "application/json")
                .send_string(body),
        };
        let retryable = match &result {
            Ok(_) => false,
            Err(ureq::Error::Status(code, _)) => *code == 429 || *code >= 500,
            Err(ureq::Error::Transport(_)) => true,
        };
        if retryable && attempt < 3 {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        return match result {
            // One line, as the client reads it.
            Ok(response) => json(response).map(|value| value.to_string()),
            Err(ureq::Error::Status(code, response)) => {
                let message = json(response)
                    .ok()
                    .and_then(|v| {
                        v["error"]
                            .as_str()
                            .or(v["message"].as_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| format!("HTTP {code}"));
                Err(if retryable {
                    message
                } else {
                    format!(
                        "the service {}: {message}",
                        smolvm_protocol::REMOTE_VOLUME_REFUSED
                    )
                })
            }
            Err(error) => Err(format!("cannot reach {}: {error}", volume.endpoint)),
        };
    }
}

fn json(response: ureq::Response) -> Result<serde_json::Value, String> {
    let body = response
        .into_string()
        .map_err(|e| format!("unreadable answer: {e}"))?;
    serde_json::from_str(&body).map_err(|e| format!("unreadable answer: {e}"))
}

/// Publish and unmount everything before the disks are frozen, so another
/// computer finds this machine's files and can write to them straight away.
/// Called after the workloads stopped.
pub fn close_all() {
    let mounted = std::mem::take(&mut *MOUNTED.lock().unwrap_or_else(|e| e.into_inner()));
    std::thread::scope(|scope| {
        for filesystem in mounted {
            scope.spawn(move || close(filesystem));
        }
    });
}

fn close(filesystem: Mounted) {
    let started = Instant::now();
    // The client cannot leave while a container still has the filesystem.
    release_binds(&filesystem.staging, false);
    let left = || CLOSE_TIMEOUT.saturating_sub(started.elapsed());
    let done = run(client().args(["managed-control", "unmount"]).arg(&filesystem.staging), left())
        // The client exits once the lease is released.
        && filesystem.exited.recv_timeout(left().min(Duration::from_secs(10)))
            == Err(mpsc::RecvTimeoutError::Disconnected);
    let elapsed_ms = started.elapsed().as_millis();
    if done {
        info!(filesystem = %filesystem.name, elapsed_ms, "filesystem published and unmounted");
    } else {
        warn!(
            filesystem = %filesystem.name,
            elapsed_ms,
            "filesystem not fully published; the rest is kept for the next start"
        );
    }
}

/// Run a command to its end, or kill it at the limit.
fn run(command: &mut Command, limit: Duration) -> bool {
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Let go of every place the filesystem at `staging` is bound: processes in
/// containers that still have it are killed, and the agent's own binds are
/// detached. `staging` itself is left for the client unless `all`.
fn release_binds(staging: &Path, all: bool) {
    let read = |pid: &str| std::fs::read_to_string(format!("/proc/{pid}/mountinfo"));
    let Ok(own) = read("self") else { return };
    let Some(device) = device_at(&own, staging) else {
        return;
    };
    if !all {
        let namespace = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/mnt")).ok();
        let ours = namespace("self");
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = entry.file_name().to_string_lossy().into_owned();
            let Ok(number) = pid.parse::<libc::pid_t>() else {
                continue;
            };
            if namespace(&pid).is_some_and(|ns| Some(&ns) != ours.as_ref())
                && read(&pid).is_ok_and(|info| !mounts_of(&info, &device).is_empty())
            {
                // SAFETY: kill takes no pointers.
                unsafe { libc::kill(number, libc::SIGKILL) };
            }
        }
    }
    crate::mount_owner::forget(staging);
    for target in mounts_of(&own, &device).into_iter().rev() {
        if all || Path::new(&target) != staging {
            storage::detach_mount(Path::new(&target));
        }
    }
}

/// The device number of the mount at `path`, as mountinfo writes it.
fn device_at(mountinfo: &str, path: &Path) -> Option<String> {
    mountinfo
        .lines()
        .filter_map(fields)
        .filter(|(_, target)| Path::new(target) == path)
        .map(|(device, _)| device.to_owned())
        .next_back()
}

/// Where a device is mounted, in the order it was.
fn mounts_of(mountinfo: &str, device: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(fields)
        .filter(|(found, _)| *found == device)
        .map(|(_, target)| target)
        .collect()
}

/// `id parent MAJOR:MINOR root TARGET ...`
fn fields(line: &str) -> Option<(&str, String)> {
    let mut fields = line.split(' ');
    let device = fields.nth(2)?;
    Some((device, crate::mount_owner::unescape(fields.nth(1)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_reach_a_path_or_an_option() {
        for good in ["work", "a", "team_2-notes"] {
            assert!(valid_name(good));
        }
        for bad in ["", "-x", "../a", "a/b", "A", "a b", &"x".repeat(65)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn binds_are_found_by_device_and_spelled_out() {
        let info = "30 1 0:40 / /mnt/virtiofs/smolvm_fs_rw_work rw - fuse mighty rw\n\
                    31 1 0:41 / /other rw - fuse mighty rw\n\
                    32 1 0:40 /sub /root\\040dir/work rw - fuse mighty rw\n";
        let device = device_at(info, Path::new("/mnt/virtiofs/smolvm_fs_rw_work")).unwrap();
        assert_eq!(
            mounts_of(info, &device),
            ["/mnt/virtiofs/smolvm_fs_rw_work", "/root dir/work"]
        );
        assert_eq!(device_at(info, Path::new("/none")), None);
    }

    #[test]
    fn buckets_are_left_for_the_bucket_mount() {
        let bucket: S3Volume = serde_json::from_str(
            r#"{"endpoint":"http://e","region":"r","bucket":"b","mountpoint":"/m"}"#,
        )
        .unwrap();
        let (mut volumes, mut mounts) = (vec![bucket.clone()], Vec::new());
        prepare(&mut volumes, &mut mounts).unwrap();
        assert_eq!((volumes, mounts), (vec![bucket], vec![]));
    }
}

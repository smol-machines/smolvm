//! Log rotation utilities for machine console logs.
//!
//! Provides automatic log rotation when log files exceed a size threshold.
//! Rotated logs follow the pattern: `filename.1`, `filename.2`, etc.

use crate::data::consts::BYTES_PER_MIB;
use std::fs;
use std::io::{self, Read, Seek};
use std::path::Path;

/// Maximum log file size before rotation (10 MB).
pub(crate) const MAX_LOG_SIZE: u64 = 10 * BYTES_PER_MIB;

/// Most that one rotation copies out of a live log: its tail. A log is
/// checked at intervals, so it passes [`MAX_LOG_SIZE`] by what its writer
/// managed in between. Beyond that its length is whatever its owner set (the
/// VM's uid under a root server, and a hole costs it nothing), and neither
/// the space nor the time a rotation takes may be the owner's choice.
const MAX_ROTATED_SIZE: u64 = 2 * MAX_LOG_SIZE;

/// Maximum number of rotated log files to keep.
pub(crate) const MAX_LOG_FILES: usize = 3;

/// Rotate a log file if it exceeds the size limit.
///
/// If the log file is larger than `MAX_LOG_SIZE`, it will be rotated:
/// - Current log -> `log.1`
/// - `log.1` -> `log.2`
/// - `log.2` -> `log.3`
/// - `log.3` -> deleted
///
/// Returns `Ok(true)` if rotation occurred, `Ok(false)` if no rotation needed.
pub fn rotate_if_needed(log_path: &Path) -> io::Result<bool> {
    rotate_if_larger_than(log_path, MAX_LOG_SIZE)
}

/// How often a running machine's process checks its own logs against the
/// size limit. Between two checks a log grows by at most what its writer
/// manages in this time.
pub const SIZE_CAP_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Keep each of `logs` within the rotation limit for as long as this process
/// lives, rotating it (copy-truncate, so its writers keep their descriptors)
/// once it passes [`MAX_LOG_SIZE`].
///
/// A machine's process writes logs whose content the guest drives: its own
/// stderr (the startup log, where the network runtime and libkrun write) and
/// the guest console. Nothing else rotates them unless `smolvm serve`
/// supervises the machine, so without this a guest could fill the host disk
/// through either one.
pub fn spawn_size_cap(logs: Vec<std::path::PathBuf>) -> io::Result<()> {
    spawn_size_cap_at(logs, SIZE_CAP_INTERVAL, MAX_LOG_SIZE)
}

fn spawn_size_cap_at(
    logs: Vec<std::path::PathBuf>,
    interval: std::time::Duration,
    limit: u64,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("log-size-cap".into())
        .spawn(move || loop {
            for log in &logs {
                // Best effort: a log that is gone, or not a plain file, is
                // left alone and checked again next time.
                let _ = rotate_if_larger_than(log, limit);
            }
            std::thread::sleep(interval);
        })
        .map(|_| ())
}

fn rotate_if_larger_than(log_path: &Path, limit: u64) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(log_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };

    // Only a regular file is a log: the directory may belong to the VM's uid,
    // which can put a link or a FIFO in its place.
    if !metadata.is_file() || metadata.len() < limit {
        return Ok(false);
    }

    rotate(log_path)?;
    Ok(true)
}

/// Force rotate a log file regardless of size.
///
/// Rotates the log file following the same pattern as `rotate_if_needed`.
///
/// The active (live) log is rotated with **copy-truncate** semantics rather
/// than a rename. The live console log is written by libkrun through an
/// intentionally-leaked append fd bound to the file's inode for the VM's whole
/// lifetime (see `KrunFunctions::console_output_to_file`). A `rename` would
/// leave that leaked fd pointing at the renamed inode (`.1`), so libkrun would
/// keep appending to `.1` — which then rotates onward and gets deleted, losing
/// all live output, while `tail agent-console.log` sees a frozen file.
///
/// Instead we copy the live file's contents to `.1` and then truncate the
/// original in place. Because the leaked fd is `O_APPEND`, its next write lands
/// at offset 0 of the now-empty inode, so the writer stays valid and continues
/// into the same file. Already-rotated `.1`/`.2`/`.3` files are nobody's live
/// fd, so they are still shifted with plain renames.
///
/// Tradeoff: like `logrotate`'s own `copytruncate`, any bytes written between
/// the copy and the truncate are lost. We minimise that window by truncating
/// immediately after the copy; under active writing a tiny loss is the accepted
/// copy-truncate semantics.
///
/// The copy is the live log's last [`MAX_ROTATED_SIZE`] bytes at most; what
/// a longer log held before them is dropped with the truncate.
pub fn rotate(log_path: &Path) -> io::Result<()> {
    // The log's directory may belong to a less privileged uid than the
    // caller (the VM's, under a root server), so no name in it is followed:
    // the live log is opened once without following a link and used through
    // its descriptor, rotated names are only removed or renamed (which act on
    // a link itself), and `.1` is created fresh, never written through.
    let mut live = open_live_log(log_path)?;
    let log_str = log_path.display().to_string();

    // Delete the oldest rotated file if it exists
    let oldest = format!("{}.{}", log_str, MAX_LOG_FILES);
    ignore_missing(fs::remove_file(&oldest))?;

    // Rotate existing files: .2 -> .3, .1 -> .2 (plain renames — nothing holds
    // an open fd to these already-rotated files).
    for i in (1..MAX_LOG_FILES).rev() {
        let from = format!("{}.{}", log_str, i);
        let to = format!("{}.{}", log_str, i + 1);
        ignore_missing(fs::rename(&from, &to))?;
    }

    // Copy-truncate the live log to .1, preserving the leaked writer fd's inode.
    let first_rotated = format!("{}.1", log_str);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut rotated = options.open(&first_rotated)?;
    // The length is the file owner's to set, so it only says where the tail
    // starts: the copy itself is capped, whatever the file holds by then.
    let skipped = live.metadata()?.len().saturating_sub(MAX_ROTATED_SIZE);
    live.seek(io::SeekFrom::Start(skipped))?;
    io::copy(&mut (&live).take(MAX_ROTATED_SIZE), &mut rotated)?;
    live.set_len(0)?;

    Ok(())
}

/// Open the live log for copy-truncate without following a link to it, and
/// only a regular file with one name, so the caller's privileges never reach a
/// file the directory's owner chose.
fn open_live_log(log_path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(log_path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    let single_name = {
        use std::os::unix::fs::MetadataExt;
        metadata.nlink() == 1
    };
    #[cfg(not(unix))]
    let single_name = true;
    if !metadata.is_file() || !single_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular log file", log_path.display()),
        ));
    }
    Ok(file)
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Get the total size of all log files (current + rotated).
pub fn total_log_size(log_path: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let log_str = log_path.display().to_string();

    // Current log
    if let Ok(metadata) = fs::symlink_metadata(log_path) {
        total += metadata.len();
    }

    // Rotated logs
    for i in 1..=MAX_LOG_FILES {
        let rotated = format!("{}.{}", log_str, i);
        if let Ok(metadata) = fs::symlink_metadata(&rotated) {
            total += metadata.len();
        }
    }

    Ok(total)
}

/// Clean up all log files (current + rotated).
pub fn cleanup_logs(log_path: &Path) -> io::Result<()> {
    let log_str = log_path.display().to_string();

    // Remove current log (a link is removed, never its target)
    ignore_missing(fs::remove_file(log_path))?;

    // Remove rotated logs
    for i in 1..=MAX_LOG_FILES {
        let rotated = format!("{}.{}", log_str, i);
        ignore_missing(fs::remove_file(&rotated))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_size_cap_bounds_a_log_whose_writer_never_stops() {
        use std::io::Write;
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("agent-startup-error.log");
        // The writer holds one append descriptor for its whole life, as the
        // boot process's stderr does.
        let mut writer = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let limit = 64 * 1024;
        spawn_size_cap_at(
            vec![log.clone()],
            std::time::Duration::from_millis(5),
            limit,
        )
        .unwrap();
        let line = [b'x'; 1023];
        let started = std::time::Instant::now();
        let mut written = 0u64;
        while written < 64 * limit {
            writer.write_all(&line).unwrap();
            writer.write_all(b"\n").unwrap();
            written += 1024;
            if written.is_multiple_of(16 * 1024) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let total = total_log_size(&log).unwrap();
        assert!(
            total <= (MAX_LOG_FILES as u64 + 1) * limit * 3,
            "wrote {written} bytes in {:?}, {total} remain",
            started.elapsed()
        );
        assert!(dir.path().join("agent-startup-error.log.1").exists());
        // The writer's descriptor still lands in the live file.
        writer.write_all(b"still here\n").unwrap();
        assert!(std::fs::read_to_string(&log)
            .unwrap()
            .ends_with("still here\n"));
    }

    #[cfg(unix)]
    #[test]
    fn test_rotation_does_not_follow_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("agent-console.log");
        let outside = dir.path().join("outside");
        std::fs::write(&log, b"vmm line\n").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o4755)).unwrap();
        // A dangling `.1` pointing where the directory's owner may not write.
        std::os::unix::fs::symlink(&outside, dir.path().join("agent-console.log.1")).unwrap();

        rotate(&log).unwrap();
        assert!(!outside.exists(), "rotation wrote through a planted link");
        let rotated = dir.path().join("agent-console.log.1");
        assert_eq!(std::fs::read(&rotated).unwrap(), b"vmm line\n");
        let mode = std::fs::metadata(&rotated).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);

        // A live log that is a link, or has a second name, is not rotated.
        let target = dir.path().join("target");
        std::fs::write(&target, b"other file").unwrap();
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        assert!(rotate(&log).is_err());
        assert!(!rotate_if_needed(&log).unwrap());
        std::fs::remove_file(&log).unwrap();
        std::fs::hard_link(&target, &log).unwrap();
        assert!(rotate(&log).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"other file");

        // Cleanup removes a link, not what it names.
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        cleanup_logs(&log).unwrap();
        assert!(target.exists());
    }

    #[test]
    fn test_rotation_copies_a_bounded_tail_of_an_oversized_log() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("agent-console.log");
        // A length its owner chose and never wrote: one `ftruncate` by the
        // VM's uid, with a real line at either end.
        let mut file = fs::File::create(&log).unwrap();
        file.write_all(b"first line\n").unwrap();
        file.set_len(4 * MAX_ROTATED_SIZE).unwrap();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(b"last line\n").unwrap();
        drop(file);

        assert!(rotate_if_needed(&log).unwrap());
        let rotated = fs::read(dir.path().join("agent-console.log.1")).unwrap();
        assert_eq!(rotated.len() as u64, MAX_ROTATED_SIZE);
        assert!(rotated.ends_with(b"last line\n"));
        assert_eq!(fs::metadata(&log).unwrap().len(), 0);

        // A log within the cap is still copied whole.
        fs::write(&log, b"whole log\n").unwrap();
        rotate(&log).unwrap();
        assert_eq!(
            fs::read(dir.path().join("agent-console.log.1")).unwrap(),
            b"whole log\n"
        );
        assert_eq!(
            fs::metadata(dir.path().join("agent-console.log.2"))
                .unwrap()
                .len(),
            MAX_ROTATED_SIZE
        );
    }
    use std::io::Write;
    use tempfile::TempDir;

    fn create_test_log(dir: &TempDir, content_size: usize) -> std::path::PathBuf {
        let log_path = dir.path().join("test.log");
        let mut file = fs::File::create(&log_path).unwrap();
        let content = vec![b'x'; content_size];
        file.write_all(&content).unwrap();
        log_path
    }

    #[test]
    fn test_no_rotation_needed() {
        let dir = TempDir::new().unwrap();
        let log_path = create_test_log(&dir, 1000); // 1KB, below threshold

        assert!(!rotate_if_needed(&log_path).unwrap());
        assert!(log_path.exists());
    }

    #[test]
    fn test_rotation_when_size_exceeded() {
        let dir = TempDir::new().unwrap();
        // Create a log that's over the threshold
        // Use smaller size for test to avoid memory issues
        let log_path = dir.path().join("test.log");
        {
            let mut file = fs::File::create(&log_path).unwrap();
            // Write enough to trigger rotation (we'll temporarily reduce threshold)
            file.write_all(&vec![b'x'; 1000]).unwrap();
        }

        // Force rotate to test the rotation logic
        rotate(&log_path).unwrap();

        // Copy-truncate keeps the live file (now empty) and copies data to .1.
        assert!(log_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
        let rotated = dir.path().join("test.log.1");
        assert!(rotated.exists());
    }

    #[test]
    fn test_rotation_chain() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("test.log");

        // Create .1 and .2 files
        fs::write(dir.path().join("test.log.1"), b"old1").unwrap();
        fs::write(dir.path().join("test.log.2"), b"old2").unwrap();
        fs::write(&log_path, b"current").unwrap();

        rotate(&log_path).unwrap();

        // Check rotation happened correctly. Copy-truncate leaves the live file
        // present but empty; its data is copied into .1.
        assert!(log_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
        assert_eq!(
            fs::read_to_string(dir.path().join("test.log.1")).unwrap(),
            "current"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("test.log.2")).unwrap(),
            "old1"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("test.log.3")).unwrap(),
            "old2"
        );
    }

    #[test]
    fn test_oldest_file_deleted() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("test.log");

        // Create all rotated files
        fs::write(&log_path, b"current").unwrap();
        fs::write(dir.path().join("test.log.1"), b"old1").unwrap();
        fs::write(dir.path().join("test.log.2"), b"old2").unwrap();
        fs::write(dir.path().join("test.log.3"), b"old3").unwrap();

        rotate(&log_path).unwrap();

        // .3 should have been deleted, then recreated from .2
        assert_eq!(
            fs::read_to_string(dir.path().join("test.log.3")).unwrap(),
            "old2"
        );
    }

    #[test]
    fn test_total_log_size() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("test.log");

        fs::write(&log_path, b"12345").unwrap(); // 5 bytes
        fs::write(dir.path().join("test.log.1"), b"123").unwrap(); // 3 bytes
        fs::write(dir.path().join("test.log.2"), b"12").unwrap(); // 2 bytes

        assert_eq!(total_log_size(&log_path).unwrap(), 10);
    }

    #[test]
    fn test_cleanup_logs() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("test.log");

        fs::write(&log_path, b"current").unwrap();
        fs::write(dir.path().join("test.log.1"), b"old1").unwrap();
        fs::write(dir.path().join("test.log.2"), b"old2").unwrap();

        cleanup_logs(&log_path).unwrap();

        assert!(!log_path.exists());
        assert!(!dir.path().join("test.log.1").exists());
        assert!(!dir.path().join("test.log.2").exists());
    }

    // Regression test for C2: rotation must not rename the live file out from
    // under a writer that holds a leaked append fd (as libkrun does for the VM
    // console). Copy-truncate must keep that fd valid and pointing at the same
    // inode, so pre-rotation data lands in .1 and post-rotation writes via the
    // held fd land in the (now truncated) live file — no data lost.
    #[test]
    fn test_copytruncate_preserves_open_append_fd() {
        use std::fs::OpenOptions;

        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("agent-console.log");

        // Open an append fd and keep it open across the rotation, mirroring the
        // leaked libkrun console fd.
        let mut writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();

        writer.write_all(b"before-rotation\n").unwrap();
        writer.flush().unwrap();

        rotate(&log_path).unwrap();

        // The pre-rotation data was copied into .1.
        assert_eq!(
            fs::read_to_string(dir.path().join("agent-console.log.1")).unwrap(),
            "before-rotation\n"
        );
        // The live file still exists (same inode) and was truncated to empty.
        assert!(log_path.exists());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);

        // The still-open append fd keeps writing to the same inode; O_APPEND
        // means the next write lands at offset 0 of the truncated file.
        writer.write_all(b"after-rotation\n").unwrap();
        writer.flush().unwrap();

        // Post-rotation data is in the live file, not leaked into .1.
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "after-rotation\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("agent-console.log.1")).unwrap(),
            "before-rotation\n"
        );
    }

    #[test]
    fn test_rotate_nonexistent_file() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("nonexistent.log");

        // Should not error, just return false
        assert!(!rotate_if_needed(&log_path).unwrap());
    }
}

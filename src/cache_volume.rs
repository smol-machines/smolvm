//! Cache disk bases kept on volumes.
//!
//! A version of a cache disk is a snapshot of a volume that holds one file:
//! the cache filesystem as a raw image. A host clones the snapshot once,
//! mounts the clone read-only in its cache disk directory and puts every
//! machine's own layer over the file there, as over any other base. Nothing is
//! downloaded first: blocks come from the store as they are read, the daemon
//! keeps what was read on the local disk, and versions share what did not
//! change between them. A publish clones the version the machine ran on,
//! writes the machine's changes into the file and takes a snapshot.
//!
//! The base stays a regular file at a path of its own, never the volume's
//! device: a layer's header holds the path of its backing, and a device's
//! number is another one after the host restarts.
//!
//! `<cache disk dir>/.volumes/<base>/` holds `volume` (the record) and `mnt`
//! (the mount), which holds the file, named as the base is.

use crate::error::{Error, Result};
use crate::mighty_volume::{ensure_daemon, host_tool, in_namespace, Filesystem, StorageVolume};
use mighty_sdk::Client;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where volume bases are, in the cache disk directory. A name no base can have.
const VOLUMES_DIR: &str = ".volumes";
const RECORD: &str = "volume";
const MOUNT: &str = "mnt";

/// What the directory of a publish under way starts with, in [`VOLUMES_DIR`]:
/// its volume's name follows. Laid out as a base's is.
const PUBLISHING: &str = ".publish-";

/// The snapshot of a version's volume that is the version.
const SNAPSHOT: &str = "base";

/// How long a base no machine is attached to stays mounted after its last use.
const IDLE: Duration = Duration::from_secs(24 * 60 * 60);

/// Request queues of a base's device. A volume has two, which is best for one
/// machine; every machine here on a cache disk reads through this one.
const QUEUES: u32 = 8;

/// The bases this process mounted that nothing has used yet.
static UNREAD: parking_lot::Mutex<Vec<PathBuf>> = parking_lot::const_mutex(Vec::new());

/// One mount or unmount at a time on this host.
static MOUNTING: parking_lot::Mutex<()> = parking_lot::const_mutex(());

fn fail(what: impl std::fmt::Display) -> Error {
    Error::agent("cache disk volume", what.to_string())
}

/// What a mounted base was made from, kept beside its mount so it can be
/// mounted again after the host restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// The version's volume, as the store names it.
    source: String,
    /// This host's own clone of it.
    clone: String,
    daemon_dir: PathBuf,
    key_file: Option<PathBuf>,
}

impl Record {
    fn new(namespace: Option<&str>, name: &str) -> Result<Self> {
        use sha2::Digest;
        let (source, key_file) = in_namespace(namespace, name)?;
        let mut host = [0_u8; 256];
        // SAFETY: the buffer is as large as the call is told.
        if unsafe { libc::gethostname(host.as_mut_ptr().cast(), host.len()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let host = hex::encode(&sha2::Sha256::digest(host)[..4]);
        Ok(Self {
            clone: format!("{source}.{host}"),
            source,
            daemon_dir: crate::mighty_volume::default_daemon_dir(),
            key_file,
        })
    }

    fn read(home: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(home.join(RECORD)).ok()?).ok()
    }

    fn write(&self, home: &Path) -> Result<()> {
        let staged = home.join(format!("{RECORD}.new"));
        std::fs::write(&staged, serde_json::to_vec(self).map_err(fail)?)?;
        std::fs::File::open(&staged)?.sync_all()?;
        std::fs::rename(&staged, home.join(RECORD))?;
        Ok(())
    }

    fn volume(&self, name: &str, size_gib: Option<u64>) -> Result<StorageVolume> {
        StorageVolume::new(name, Some(&self.daemon_dir), size_gib)?
            .with_filesystem(Filesystem::Xfs)
            .with_attach_flags(self.key_file.as_deref(), None, None)
    }

    fn client(&self) -> Client {
        Client::new(&self.daemon_dir)
    }

    /// A snapshot never changes, so its name says what it holds.
    fn digest(&self) -> String {
        use sha2::Digest;
        let named = format!("volume {}@{SNAPSHOT}", self.source);
        hex::encode(sha2::Sha256::digest(named.as_bytes()))
    }
}

fn home(dir: &Path, base: &str) -> PathBuf {
    dir.join(VOLUMES_DIR).join(base)
}

/// The directory of the volume base at `path`, if that is what it is.
fn home_of(path: &Path) -> Option<&Path> {
    let mount = path.parent()?;
    let home = mount.parent()?;
    (mount.file_name()? == MOUNT
        && home.parent()?.file_name()? == VOLUMES_DIR
        && home.file_name() == path.file_name())
    .then_some(home)
}

/// Whether `path` is a base on a volume. Its bytes are a raw image whatever
/// they say: a machine wrote them, and what looks like a qcow2 header there
/// must not be followed.
pub fn is_base(path: &Path) -> bool {
    home_of(path).is_some()
}

/// The path of `base` if this host has it on a volume.
pub fn find(dir: &Path, base: &str) -> Option<PathBuf> {
    let home = home(dir, base);
    home.join(RECORD)
        .is_file()
        .then(|| home.join(MOUNT).join(base))
}

/// What a checkpoint records a volume base by, in place of a digest of its
/// bytes.
pub fn digest(path: &Path) -> Option<String> {
    Record::read(home_of(path)?).map(|record| record.digest())
}

/// Note that the base at `path` was used now.
pub fn mark_used(path: &Path) {
    let Some(home) = home_of(path) else { return };
    let marked = std::fs::File::options()
        .write(true)
        .open(home.join(RECORD))
        .and_then(|file| file.set_modified(std::time::SystemTime::now()));
    if let Err(error) = marked {
        tracing::debug!(base = %path.display(), %error, "could not mark a cache base used");
    }
}

fn run(tool: &str, args: &[&std::ffi::OsStr]) -> Result<()> {
    let output = std::process::Command::new(host_tool(tool))
        .args(args)
        .output()
        .map_err(|e| fail(format!("{tool} could not run on this host: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    Err(fail(format!(
        "{tool}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Mount `device` at `at`. Every version of a cache disk is a clone of the
/// first, so their filesystems have one id, which xfs refuses twice on a host
/// unless told.
fn mount(device: &Path, at: &Path, read_only: bool) -> Result<()> {
    let access = if read_only { "ro" } else { "rw" };
    let options = format!("{access},nouuid,nosuid,nodev,noexec");
    run(
        "mount",
        &[
            "-t".as_ref(),
            "xfs".as_ref(),
            "-o".as_ref(),
            options.as_ref(),
            device.as_ref(),
            at.as_ref(),
        ],
    )
}

fn unmount(at: &Path) -> Result<()> {
    run("umount", &[at.as_ref()])
}

/// Whether nothing on the host has `device` mounted or open for itself any
/// more: a machine's process may hold a copy of a mount this one has undone.
/// A volume detached under one is left half gone, which only a restart of the
/// host clears.
#[cfg(target_os = "linux")]
fn free(device: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_EXCL | libc::O_CLOEXEC)
        .open(device)
        .is_ok()
}

#[cfg(not(target_os = "linux"))]
fn free(_device: &Path) -> bool {
    false
}

/// Mount the clone `record` names, if it is not mounted already.
fn mount_base(home: &Path, record: &Record) -> Result<PathBuf> {
    let base = home
        .file_name()
        .ok_or_else(|| fail("a base without a name"))?;
    let at = home.join(MOUNT);
    let path = at.join(base);
    let _one = MOUNTING.lock();
    // Nothing is in the directory itself: a file there is the volume's.
    if path.is_file() {
        return Ok(path);
    }
    ensure_daemon(&record.daemon_dir)?;
    let volume = record.volume(&record.clone, None)?;
    let mut shared = volume.clone();
    shared
        .attach_flags
        .extend(["--ublk-queues".to_string(), QUEUES.to_string()]);
    let device = match shared.attach() {
        // A daemon from before it could be asked for more queues.
        Err(error) if error.to_string().contains("--ublk-queues") => volume.attach()?,
        device => device?,
    };
    std::fs::create_dir_all(&at)?;
    mount(&device, &at, true)?;
    if !path.is_file() {
        let _ = unmount(&at);
        return Err(fail(format!(
            "volume '{}' does not hold {}",
            record.source,
            base.to_string_lossy()
        )));
    }
    // The mount may have another device number than before the host restarted.
    crate::disk_grants::follow_remount(&path);
    UNREAD.lock().push(path.clone());
    Ok(path)
}

/// The first use of a base since it was mounted: read the rest of it in the
/// background, so that only its first readers wait on the store. What the
/// daemon held of it does not outlive the host's restart, and a machine reading
/// fifty thousand small files one after another then waited on the store for
/// each.
fn read_ahead(path: &Path) {
    {
        let mut unread = UNREAD.lock();
        let Some(at) = unread.iter().position(|mounted| mounted == path) else {
            return;
        };
        unread.swap_remove(at);
    }
    let path = path.to_path_buf();
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        match warm(&path) {
            Ok(()) => {
                tracing::info!(base = %path.display(), elapsed_ms = started.elapsed().as_millis() as u64, "cache base read to the local disk")
            }
            Err(error) => {
                tracing::warn!(base = %path.display(), %error, "could not read a cache base ahead")
            }
        }
    });
}

/// Have `base`, the version kept on the volume `name` of `namespace`, mounted
/// on this host, and the rest of it on its way here.
pub fn attach(dir: &Path, base: &str, namespace: Option<&str>, name: &str) -> Result<PathBuf> {
    let path = have_mounted(dir, base, namespace, name)?;
    read_ahead(&path);
    Ok(path)
}

fn have_mounted(dir: &Path, base: &str, namespace: Option<&str>, name: &str) -> Result<PathBuf> {
    crate::data::disk::validate_base_name(base).map_err(fail)?;
    let record = Record::new(namespace, name)?;
    let home = home(dir, base);
    if let Some(held) = Record::read(&home) {
        if held.source != record.source {
            return Err(fail(format!("{base} is on another volume on this host")));
        }
        return mount_base(&home, &held);
    }
    ensure_daemon(&record.daemon_dir)?;
    match record
        .client()
        .clone_volume(&record.source, Some(SNAPSHOT), &record.clone)
    {
        // Left by an attach that did not get to its record.
        Err(error) if !error.to_string().contains("exists") => return Err(error.into()),
        _ => {}
    }
    std::fs::create_dir_all(home.join(MOUNT))?;
    record.write(&home)?;
    mount_base(&home, &record)
}

/// Before a machine over the base at `path` starts: mount it again if the host
/// restarted since. Does nothing for a base that is a plain file.
pub fn ensure_mounted(path: &Path) -> Result<()> {
    let Some(home) = home_of(path) else {
        return Ok(());
    };
    let record = Record::read(home)
        .ok_or_else(|| fail(format!("{} has no record of its volume", path.display())))?;
    read_ahead(&mount_base(home, &record)?);
    Ok(())
}

/// As the server starts: mount the bases whose mounts went with a restart of
/// the host, and clear what publishes cut off by the server's end left. In the
/// background; what there is to clear is settled before this returns, so that
/// no publish begun since is taken for one.
pub fn resume(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir.join(VOLUMES_DIR)) else {
        return;
    };
    let found: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    std::thread::spawn(move || {
        for home in found {
            let Some(record) = Record::read(&home) else {
                continue;
            };
            let done = if is_publish(&home) {
                clear_publish(&home, &record)
            } else {
                mount_base(&home, &record).map(drop)
            };
            if let Err(error) = done {
                tracing::warn!(at = %home.display(), %error, "could not take up a cache base's volume");
            }
        }
    });
}

fn is_publish(home: &Path) -> bool {
    home.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(PUBLISHING))
}

/// Whether something is mounted at `at`, which is not on its parent's
/// filesystem then.
fn mounted(at: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let of = |path: &Path| std::fs::metadata(path).map(|meta| meta.dev());
    match (of(at), at.parent().map(of)) {
        (Ok(here), Some(Ok(above))) => here != above,
        _ => false,
    }
}

/// Undo a publish that did not finish: nobody was told of its volume.
fn clear_publish(home: &Path, record: &Record) -> Result<()> {
    let at = home.join(MOUNT);
    if mounted(&at) {
        unmount(&at)?;
    }
    ensure_daemon(&record.daemon_dir)?;
    let client = record.client();
    if client.exists(&record.source)? {
        client.detach(&record.source)?;
        client.delete(&record.source)?;
    }
    if home.exists() {
        std::fs::remove_dir_all(home)?;
    }
    Ok(())
}

/// Let the volume base `base` go from this host. The version itself stays in
/// the store. `false` where something still holds it: it stays attached, and
/// is let go another time.
pub fn release(dir: &Path, base: &str) -> Result<bool> {
    let home = home(dir, base);
    let Some(record) = Record::read(&home) else {
        return Ok(true);
    };
    let _one = MOUNTING.lock();
    let at = home.join(MOUNT);
    UNREAD.lock().retain(|mounted| *mounted != at.join(base));
    if at.join(base).exists() {
        unmount(&at)?;
    }
    ensure_daemon(&record.daemon_dir)?;
    let client = record.client();
    if let Ok(mighty_sdk::Served::Device(device)) = client.endpoint(&record.clone) {
        if device.exists() && !free(&device) {
            tracing::warn!(base, device = %device.display(), "a cache base's volume is still held; leaving it attached");
            return Ok(false);
        }
        client.detach(&record.clone)?;
    }
    client.delete(&record.clone)?;
    std::fs::remove_dir_all(&home)?;
    Ok(true)
}

/// Let go of the volume bases nothing is attached to and nothing has used for
/// [`IDLE`]. `attached` says whether a machine here is on a base.
pub fn release_idle(dir: &Path, attached: impl Fn(&str) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir.join(VOLUMES_DIR)) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(base) = entry.file_name().into_string() else {
            continue;
        };
        if is_publish(&entry.path()) {
            continue;
        }
        let idle = std::fs::metadata(entry.path().join(RECORD))
            .and_then(|record| record.modified())
            .ok()
            .and_then(|used| used.elapsed().ok())
            .is_some_and(|since| since >= IDLE);
        if !idle || attached(&base) {
            continue;
        }
        match release(dir, &base) {
            Ok(true) => tracing::info!(base, "released an unused cache base's volume"),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(base, %error, "could not release an unused cache base's volume")
            }
        }
    }
}

/// What a publish left in the store.
#[derive(Debug)]
pub struct Published {
    /// Bytes the image holds.
    pub size_bytes: u64,
    /// What [`digest`] says of the base once it is mounted.
    pub sha256: String,
}

/// Keep what a machine sees in its cache disk as the version on the new volume
/// `name` of `namespace`, named `base`. `layer` is the machine's own layer, if
/// it has one, over `current`. Only what the machine changed is written when
/// `current` is on a volume too; the first version on one is written whole.
pub fn publish(
    dir: &Path,
    current: &Path,
    layer: Option<&Path>,
    base: &str,
    namespace: Option<&str>,
    name: &str,
) -> Result<Published> {
    crate::data::disk::validate_base_name(base).map_err(fail)?;
    let record = Record::new(namespace, name)?;
    ensure_daemon(&record.daemon_dir)?;
    let client = record.client();
    let staging = dir
        .join(VOLUMES_DIR)
        .join(format!("{PUBLISHING}{}", record.source));
    let at = staging.join(MOUNT);
    let before = home_of(current)
        .map(|home| {
            Record::read(home)
                .ok_or_else(|| fail(format!("{} has no record of its volume", current.display())))
        })
        .transpose()?;
    // A publish that was cut short leaves a volume no version names.
    if staging.exists() || client.exists(&record.source)? {
        clear_publish(&staging, &record)?;
    }
    std::fs::create_dir_all(&at)?;
    record.write(&staging)?;
    let size = crate::agent::fork::disk_size(layer.unwrap_or(current), is_base(current))?;
    let volume = match &before {
        Some(before) => {
            client.clone_volume(&before.source, Some(SNAPSHOT), &record.source)?;
            record.volume(&record.source, None)?
        }
        None => {
            // Room for the filesystem itself above a full image.
            let volume = record.volume(&record.source, Some((size >> 30) * 21 / 20 + 2))?;
            client.ensure(&volume.name, volume.size_gib)?;
            volume
        }
    };
    // The daemon keeps none of what it uploads unless told to, and this host's
    // own machines read the new version next.
    let mut volume = volume;
    volume
        .attach_flags
        .extend(["--keep-mb".to_string(), (size >> 20).max(1).to_string()]);
    let written = (|| -> Result<u64> {
        let device = volume.attach()?;
        if before.is_none() {
            crate::mighty_volume::format_if_blank(&device, Filesystem::Xfs)?;
        }
        mount(&device, &at, false)?;
        let image = at.join(base);
        let wrote = (|| -> Result<u64> {
            match &before {
                Some(_) => {
                    let was = current
                        .file_name()
                        .ok_or_else(|| fail("a base without a name"))?;
                    std::fs::rename(at.join(was), &image)?;
                    if let Some(layer) = layer {
                        crate::agent::fork::write_changes_onto(layer, current, &image)?;
                    }
                }
                None => {
                    std::fs::File::create_new(&image)?.set_len(size)?;
                    crate::agent::fork::copy_onto(layer.unwrap_or(current), &image)?;
                }
            }
            // Every machine's own user reads it; none writes it.
            std::fs::set_permissions(&image, std::os::unix::fs::PermissionsExt::from_mode(0o444))?;
            let file = std::fs::File::open(&image)?;
            file.sync_all()?;
            Ok(std::os::unix::fs::MetadataExt::blocks(&file.metadata()?) * 512)
        })();
        unmount(&at)?;
        wrote
    })();
    let finished = written.and_then(|size_bytes| {
        client.snapshot(&record.source, SNAPSHOT)?;
        Ok(size_bytes)
    });
    let detached = client.detach(&record.source);
    match finished {
        Ok(size_bytes) => {
            detached?;
            std::fs::remove_dir_all(&staging)?;
            Ok(Published {
                size_bytes,
                sha256: record.digest(),
            })
        }
        Err(error) => {
            if let Err(left) = clear_publish(&staging, &record) {
                tracing::warn!(volume = %record.source, error = %left, "a failed cache disk publish left its volume");
            }
            Err(error)
        }
    }
}

/// Read the whole base once, so the daemon has it on the local disk: what its
/// first readers are not waiting for is fetched beside them. Past the page
/// cache, which the machines need. Blocks; one base at a time.
#[cfg(target_os = "linux")]
fn warm(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    const CHUNK: usize = 4 << 20;
    const READERS: usize = 16;
    static ONE: parking_lot::Mutex<()> = parking_lot::const_mutex(());
    let _one = ONE.lock();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECT | libc::O_CLOEXEC)
        .open(path)?;
    let size = file.metadata()?.len();
    let next = AtomicU64::new(0);
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                scope.spawn(|| -> std::io::Result<()> {
                    // Direct reads go to an aligned address.
                    let mut buffer = vec![0_u8; CHUNK + 4096];
                    let skip = buffer.as_ptr().align_offset(4096);
                    let chunk = &mut buffer[skip..skip + CHUNK];
                    loop {
                        let offset = next.fetch_add(CHUNK as u64, Ordering::Relaxed);
                        if offset >= size {
                            return Ok(());
                        }
                        file.read_at(chunk, offset)?;
                    }
                })
            })
            .collect();
        readers.into_iter().try_for_each(|reader| {
            reader
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("a reader panicked")))
        })
    })?;
    Ok(())
}

/// Only where the daemon's local disk is the host's.
#[cfg(not(target_os = "linux"))]
fn warm(_path: &Path) -> Result<()> {
    Ok(())
}

/// In a machine's own mount namespace: undo every volume base's mount but those
/// its disks read (`kept`). A copy of a mount keeps its volume in use for as
/// long as the machine runs, whoever undoes the host's.
#[cfg(target_os = "linux")]
pub fn drop_others(kept: &[PathBuf]) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    for at in others(&mounts, kept) {
        let Ok(path) = std::ffi::CString::new(at.as_os_str().as_bytes()) else {
            continue;
        };
        // SAFETY: a NUL-terminated path; the call keeps no pointer.
        unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
    }
}

/// The mounts of volume bases in `mounts` (a `mountinfo`) that hold none of
/// `kept`.
#[cfg(target_os = "linux")]
fn others(mounts: &str, kept: &[PathBuf]) -> Vec<PathBuf> {
    mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(4).map(PathBuf::from))
        .filter(|at| {
            at.parent().and_then(Path::file_name).is_some_and(|base| {
                is_base(&at.join(base)) && !kept.iter().any(|path| path.starts_with(at))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_base_is_known_by_where_it_is() {
        let at = Path::new("/c/.volumes/cd-v3.qcow2/mnt/cd-v3.qcow2");
        assert!(is_base(at));
        assert!(!is_base(Path::new("/c/cd-v3.qcow2")));
        assert!(!is_base(Path::new("/c/.volumes/cd-v3.qcow2/mnt/other")));
        assert!(!is_base(Path::new(
            "/c/volumes/cd-v3.qcow2/mnt/cd-v3.qcow2"
        )));
    }

    #[test]
    fn a_base_is_found_and_named_by_its_record() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(find(dir.path(), "cd-v1.qcow2"), None);
        let home = home(dir.path(), "cd-v1.qcow2");
        std::fs::create_dir_all(&home).unwrap();
        let mut record = Record {
            source: "t1.cd-v1".into(),
            clone: "t1.cd-v1.abcd".into(),
            daemon_dir: "/var/lib/mighty".into(),
            key_file: None,
        };
        record.write(&home).unwrap();
        let path = find(dir.path(), "cd-v1.qcow2").unwrap();
        assert!(is_base(&path));
        let first = digest(&path).unwrap();
        assert_eq!(first.len(), 64);
        // Another host's clone of the same version is the same base.
        record.clone = "t1.cd-v1.ef01".into();
        record.write(&home).unwrap();
        assert_eq!(digest(&path).unwrap(), first);
        record.source = "t1.cd-v2".into();
        record.write(&home).unwrap();
        assert_ne!(digest(&path).unwrap(), first);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_machine_keeps_only_the_mount_its_disks_read() {
        let mounts = "\
30 1 8:1 / / rw - xfs /dev/a rw
31 30 259:1 / /c/.volumes/a-v1.qcow2/mnt ro - xfs /dev/ublkb0 ro
32 30 259:2 / /c/.volumes/a-v2.qcow2/mnt ro - xfs /dev/ublkb1 ro
33 30 259:3 / /srv/mnt ro - xfs /dev/b ro
";
        let kept = [PathBuf::from("/c/.volumes/a-v2.qcow2/mnt/a-v2.qcow2")];
        assert_eq!(
            others(mounts, &kept),
            [PathBuf::from("/c/.volumes/a-v1.qcow2/mnt")]
        );
    }
}

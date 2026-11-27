//! A machine's disks on smol volumes.
//!
//! A smol volume is a block device served by the node's volume daemon
//! (`smolvold`), with its data in an object store and only a cache on the
//! node. A machine created with `--storage-volume NAME` keeps its storage
//! disk there instead of in a file in its data directory, and one created
//! with `--overlay-volume NAME` its root overlay disk: a disk can be far
//! larger than the node, and a machine with both on volumes can start on a
//! node that has never held it.
//!
//! The choice is recorded as a file in the machine's data directory, next to
//! where the disk would be, in keeping with the rule that what is on disk says
//! what a machine's disks are. At every launch each volume is attached and
//! the disk's `.raw` path is made a link to its device, so everything
//! downstream opens the disk as it opens any raw disk.

use crate::error::{Error, Result};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// One of the machine's two managed disks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disk {
    /// `/dev/vda`: image layers, `/workspace`, disk volumes.
    Storage,
    /// `/dev/vdb`: the root filesystem's writable layer.
    Overlay,
}

impl Disk {
    const ALL: [Disk; 2] = [Disk::Storage, Disk::Overlay];

    /// The file in a machine's data directory that names this disk's volume.
    fn config_file(self) -> &'static str {
        match self {
            Disk::Storage => "storage.volume",
            Disk::Overlay => "overlay.volume",
        }
    }

    fn raw_filename(self) -> &'static str {
        match self {
            Disk::Storage => crate::storage::STORAGE_DISK_FILENAME,
            Disk::Overlay => crate::storage::OVERLAY_DISK_FILENAME,
        }
    }

    /// The size a volume is made with when the machine's first start finds
    /// none of that name. It is the size the guest sees, not space taken:
    /// only what is written is stored.
    fn new_volume_size(self) -> &'static str {
        match self {
            Disk::Storage => "8T",
            Disk::Overlay => "64G",
        }
    }

    /// Present when the machine's first start made the volume.
    fn made_marker(self) -> &'static str {
        match self {
            Disk::Storage => "storage.volume.made",
            Disk::Overlay => "overlay.volume.made",
        }
    }

    fn marker(self) -> &'static str {
        match self {
            Disk::Storage => "storage.formatted",
            Disk::Overlay => "overlay.formatted",
        }
    }
}
/// The volume daemon's directory by default: its control socket, each
/// volume's device record, and the volumes' local data (unsent writes and
/// cache). It must be on a real disk, which is why it is not under /run.
pub const DEFAULT_DAEMON_DIR: &str = "/var/lib/smolvol";

/// Which volume holds a machine's storage disk, and the daemon that serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageVolume {
    /// The volume's name in the store.
    pub name: String,
    /// The volume daemon's directory (holds `ctl.sock`).
    pub daemon_dir: PathBuf,
    /// The size to make the volume with if it does not exist, in GiB. This is
    /// the size the guest sees and so the most it can fill: a machine on a
    /// small plan gets a small disk and an ordinary "no space left" when it
    /// is full. Unset, the disk's large default is used.
    pub size_gib: Option<u64>,
}

impl StorageVolume {
    /// Validate a volume name from the command line.
    pub fn new(name: &str, daemon_dir: Option<&Path>, size_gib: Option<u64>) -> Result<Self> {
        let ok = !name.is_empty()
            && name.len() <= 128
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
        if !ok || name.starts_with('.') {
            return Err(Error::config(
                "storage volume",
                format!("'{name}' is not a volume name (letters, digits, '-', '_', '.')"),
            ));
        }
        Ok(Self {
            name: name.to_string(),
            daemon_dir: daemon_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_DIR)),
            size_gib: size_gib.filter(|gib| *gib > 0),
        })
    }

    /// Record this choice for `disk` in the machine's data directory.
    pub fn record(&self, vm_dir: &Path, disk: Disk) -> Result<()> {
        std::fs::write(
            vm_dir.join(disk.config_file()),
            format!(
                "{}\n{}\n{}\n",
                self.name,
                self.daemon_dir.display(),
                self.size_gib.map(|gib| gib.to_string()).unwrap_or_default()
            ),
        )?;
        Ok(())
    }

    /// The volume recorded for `disk` of the machine in `vm_dir`, if any.
    pub fn recorded(vm_dir: &Path, disk: Disk) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(vm_dir.join(disk.config_file())) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut lines = text.lines();
        let name = lines.next().unwrap_or_default();
        let dir = lines.next().filter(|d| !d.is_empty()).map(PathBuf::from);
        let size_gib = lines.next().and_then(|gib| gib.trim().parse().ok());
        Self::new(name, dir.as_deref(), size_gib).map(Some)
    }

    fn command(&self, line: &str) -> Result<String> {
        let sock = self.daemon_dir.join("ctl.sock");
        let fail = |what: String| Error::agent("storage volume", what);
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).map_err(|e| {
            fail(format!(
                "the volume daemon is not reachable at {}: {e}",
                sock.display()
            ))
        })?;
        writeln!(stream, "{line}").map_err(|e| fail(e.to_string()))?;
        let mut reply = String::new();
        BufReader::new(stream)
            .read_line(&mut reply)
            .map_err(|e| fail(e.to_string()))?;
        Ok(reply.trim().to_string())
    }

    /// Have the daemon make the volume, at `size`, if there is none of this
    /// name yet. A daemon that predates the request is left to answer the
    /// attach that follows.
    /// Returns whether this call made it.
    fn ensure(&self, size: &str) -> Result<bool> {
        let reply = self.command(&format!("ensure {} {size}", self.name))?;
        if reply.starts_with("ok") || reply.starts_with("error expected") {
            return Ok(reply.starts_with("ok created"));
        }
        Err(Error::agent(
            "storage volume",
            format!("making volume '{}': {reply}", self.name),
        ))
    }

    /// Have the daemon serve the volume and return its block device. A volume
    /// that is already attached (the machine exited without a stop) is used
    /// as it is.
    pub fn attach(&self) -> Result<PathBuf> {
        let reply = self.command(&format!("attach {}", self.name))?;
        if !reply.starts_with("ok") && !reply.contains("is already attached") {
            return Err(Error::agent(
                "storage volume",
                format!("attaching volume '{}': {reply}", self.name),
            ));
        }
        let record = self.daemon_dir.join(&self.name).join("dev");
        let device = std::fs::read_to_string(&record).map_err(|e| {
            Error::agent(
                "storage volume",
                format!(
                    "volume '{}' has no device at {}: {e}",
                    self.name,
                    record.display()
                ),
            )
        })?;
        Ok(PathBuf::from(device.trim()))
    }

    /// Commit what the volume holds and release its device. Failure is
    /// reported, not fatal: the next attach picks the volume up either way.
    pub fn detach(&self) {
        match self.command(&format!("detach {}", self.name)) {
            Ok(reply) if reply.contains("is not attached") => {}
            Ok(reply) if reply.starts_with("error") => {
                tracing::warn!(volume = %self.name, %reply, "storage volume was not detached")
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(volume = %self.name, %error, "storage volume was not detached")
            }
        }
    }
}

/// Whether the machine in `vm_dir` keeps its storage disk on a volume. Such a
/// machine never takes an image seed: a seed is a local copy-on-write layer
/// over a shared local image, which is what the volume replaces. Its image is
/// pulled inside the guest, onto the volume.
pub fn storage_on_volume(vm_dir: &Path) -> bool {
    matches!(StorageVolume::recorded(vm_dir, Disk::Storage), Ok(Some(_)))
}

/// Whether either of the machine's disks is on a volume.
pub fn on_volumes(vm_dir: &Path) -> bool {
    Disk::ALL
        .iter()
        .any(|disk| matches!(StorageVolume::recorded(vm_dir, *disk), Ok(Some(_))))
}

/// Refuse an operation that reads a machine's disks as files on this host.
/// Branching, checkpointing and exporting a machine all copy or layer over its
/// disk files; for a machine on volumes the disk is a device over a store, and
/// those operations have to be done there (a clone or a snapshot of the
/// volume). Until they are, they are refused by name and nothing is touched.
pub fn refuse_file_operation(vm_dir: &Path, machine: &str, operation: &str) -> Result<()> {
    if on_volumes(vm_dir) {
        return Err(Error::agent_conflict(
            operation.to_string(),
            format!(
                "machine '{machine}' keeps its disks on smol volumes, and {operation} is not available for such machines yet"
            ),
        ));
    }
    Ok(())
}

/// Before a launch opens the machine's disks: attach each disk that is a
/// volume and point its `.raw` path at the device, making its filesystem the
/// first time. Does nothing for a machine with ordinary disks.
pub fn prepare_for_launch(vm_dir: &Path) -> Result<()> {
    for disk in Disk::ALL {
        if let Some(volume) = StorageVolume::recorded(vm_dir, disk)? {
            prepare_disk(vm_dir, disk, &volume)?;
        }
    }
    Ok(())
}

fn prepare_disk(vm_dir: &Path, disk: Disk, volume: &StorageVolume) -> Result<()> {
    let size = match volume.size_gib {
        Some(gib) => format!("{gib}G"),
        None => disk.new_volume_size().to_string(),
    };
    if volume.ensure(&size)? {
        // This machine made the volume, so deleting the machine deletes it. A
        // volume that was already there belongs to whoever made it.
        std::fs::write(vm_dir.join(disk.made_marker()), "1")?;
    }
    let device = volume.attach()?;
    let link = vm_dir.join(disk.raw_filename());
    match std::fs::symlink_metadata(&link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if std::fs::read_link(&link)? != device {
                std::fs::remove_file(&link)?;
                std::os::unix::fs::symlink(&device, &link)?;
            }
        }
        Ok(_) => {
            return Err(Error::agent(
                "storage volume",
                format!(
                    "{} is a disk file, but this machine keeps that disk on volume '{}'",
                    link.display(),
                    volume.name
                ),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::os::unix::fs::symlink(&device, &link)?
        }
        Err(e) => return Err(e.into()),
    }
    let marker = vm_dir.join(disk.marker());
    if !marker.exists() {
        // A volume that already holds a filesystem (the machine moved here from
        // another node) is used as it is; only a blank one is formatted.
        let blank = std::process::Command::new("blkid")
            .arg(&device)
            .output()
            .map(|out| !out.status.success())
            .unwrap_or(true);
        if blank {
            let made = std::process::Command::new("mkfs.ext4")
                .args([
                    "-q",
                    "-F",
                    "-E",
                    "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
                ])
                .arg(&device)
                .output()
                .map_err(|e| Error::agent("storage volume", format!("mkfs.ext4: {e}")))?;
            if !made.status.success() {
                return Err(Error::agent(
                    "storage volume",
                    format!(
                        "formatting {}: {}",
                        device.display(),
                        String::from_utf8_lossy(&made.stderr).trim()
                    ),
                ));
            }
        }
        std::fs::write(&marker, "1")?;
    }
    Ok(())
}

/// Give each volume's device to the uid the machine runs as. The data
/// directory's own ownership change reaches the links, not the devices
/// behind them.
pub fn hand_device_to(vm_dir: &Path, uid: u32, gid: u32) -> Result<()> {
    for disk in Disk::ALL {
        if StorageVolume::recorded(vm_dir, disk)?.is_none() {
            continue;
        }
        let device = std::fs::canonicalize(vm_dir.join(disk.raw_filename()))?;
        std::os::unix::fs::chown(&device, Some(uid), Some(gid)).map_err(|e| {
            Error::agent(
                "storage volume",
                format!("giving {} to the machine's uid: {e}", device.display()),
            )
        })?;
    }
    Ok(())
}

/// After a machine has stopped: release its volumes, if it has any.
pub fn release_after_stop(vm_dir: &Path) {
    for disk in Disk::ALL {
        if let Ok(Some(volume)) = StorageVolume::recorded(vm_dir, disk) {
            volume.detach();
        }
    }
}

/// The machine is being deleted: delete the volumes its first start made.
/// Failure is reported and does not stop the delete; what is left is a volume
/// with no machine, which costs storage and can be deleted by name.
pub fn delete_made_volumes(vm_dir: &Path) {
    for disk in Disk::ALL {
        let Ok(Some(volume)) = StorageVolume::recorded(vm_dir, disk) else {
            continue;
        };
        if !vm_dir.join(disk.made_marker()).exists() {
            continue;
        }
        volume.detach();
        match volume.command(&format!("delete {}", volume.name)) {
            Ok(reply) if reply.starts_with("ok") => {}
            Ok(reply) => {
                tracing::warn!(volume = %volume.name, %reply, "a deleted machine's volume was not deleted")
            }
            Err(error) => {
                tracing::warn!(volume = %volume.name, %error, "a deleted machine's volume was not deleted")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_volume_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            StorageVolume::recorded(dir.path(), Disk::Storage).unwrap(),
            None
        );
        let volume =
            StorageVolume::new("team-a.db_1", Some(Path::new("/srv/vol")), Some(20)).unwrap();
        volume.record(dir.path(), Disk::Storage).unwrap();
        assert_eq!(
            StorageVolume::recorded(dir.path(), Disk::Storage).unwrap(),
            Some(volume)
        );
        // Each disk has its own record.
        assert_eq!(
            StorageVolume::recorded(dir.path(), Disk::Overlay).unwrap(),
            None
        );
        let default = StorageVolume::new("x", None, Some(0)).unwrap();
        assert_eq!(default.daemon_dir, PathBuf::from(DEFAULT_DAEMON_DIR));
        assert_eq!(default.size_gib, None, "no size means the disk's default");
    }

    #[test]
    fn names_that_could_leave_the_daemon_directory_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b"] {
            assert!(StorageVolume::new(bad, None, None).is_err(), "{bad:?}");
        }
    }
}

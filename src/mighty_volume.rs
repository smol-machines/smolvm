//! A machine's disks on mighty volumes.
//!
//! A mighty volume is a block device served by the node's volume daemon
//! (`mighty node`), with its data in an object store and only a cache on the
//! node. A machine created with `--storage-volume NAME` keeps its storage
//! disk there instead of in a file in its data directory, and one created
//! with `--overlay-volume NAME` its root overlay disk: a disk can be far
//! larger than the node, and a machine with both on volumes can start on a
//! node that has never held it.
//!
//! The choice is recorded per machine in a directory beside the machines' data
//! directories that only the engine's own user can reach. It is not kept in
//! the machine's data directory, which the machine's confined VMM can write:
//! a VMM that could change the record could name another machine's volume and
//! be handed its device at the next start. At every launch each volume is
//! attached and the disk's `.raw` path is made a link to its device, so
//! everything downstream opens the disk as it opens any raw disk. The link is
//! rewritten from the record at every launch, and the device is handed over
//! by the path the daemon reports, never by following the link.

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

    /// The file, among the machine's records, that names this disk's volume.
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
/// Where a machine's volume records are kept: `disk-volumes/<machine
/// directory's name>/` beside the directory that holds the machines' data
/// directories. Made reachable by its owner alone.
fn records_dir(vm_dir: &Path) -> PathBuf {
    let name = vm_dir.file_name().unwrap_or_default();
    match vm_dir.parent().and_then(Path::parent) {
        Some(root) => root.join("disk-volumes").join(name),
        None => PathBuf::from("/var/lib/smolvm-disk-volumes").join(name),
    }
}

fn ensure_records_dir(vm_dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let dir = records_dir(vm_dir);
    std::fs::create_dir_all(&dir)?;
    for private in [dir.parent(), Some(dir.as_path())].into_iter().flatten() {
        std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// The volume daemon's directory by default: its control socket, each
/// volume's device record, and the volumes' local data (unsent writes and
/// cache). It must be on a real disk, which is why it is not under /run.
pub const DEFAULT_DAEMON_DIR: &str = "/var/lib/mighty";

/// The filesystem a volume is given when the machine's first start finds it
/// blank. A volume that already holds a filesystem keeps the one it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filesystem {
    /// Made in about a second at any size, and lays out its structures as
    /// space is used. It cannot be shrunk.
    #[default]
    Xfs,
    /// What a disk in a file is. Making it takes minutes on a volume of
    /// hundreds of TiB.
    Ext4,
}

impl Filesystem {
    /// The names `--volume-fs` and the API take.
    pub const NAMES: [&'static str; 2] = ["xfs", "ext4"];

    /// The name it is chosen and recorded by.
    pub fn name(self) -> &'static str {
        match self {
            Filesystem::Xfs => "xfs",
            Filesystem::Ext4 => "ext4",
        }
    }
}

impl std::str::FromStr for Filesystem {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        match name {
            "xfs" => Ok(Filesystem::Xfs),
            "ext4" => Ok(Filesystem::Ext4),
            other => Err(Error::config(
                "storage volume",
                format!("'{other}' is not a filesystem a volume can be given (xfs, ext4)"),
            )),
        }
    }
}

/// How the daemon serves an attached volume.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Served {
    /// A block device of the host's kernel (a daemon run with `--ublk`, which
    /// needs root).
    Device(PathBuf),
    /// The daemon's socket for the volume. The machine's VMM is its client;
    /// nothing of the host's kernel is involved, and nothing needs root.
    Socket(PathBuf),
}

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
    /// Flags for the daemon's attach of this volume: its data key and rate
    /// caps. Set from this host's command line only, never by an API caller
    /// (a key file is a path on this host).
    pub attach_flags: Vec<String>,
    /// The filesystem to give the volume if it is blank.
    pub filesystem: Filesystem,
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
            attach_flags: Vec::new(),
            filesystem: Filesystem::default(),
        })
    }

    /// Give the volume this filesystem if the machine's first start finds it
    /// blank.
    pub fn with_filesystem(mut self, filesystem: Filesystem) -> Self {
        self.filesystem = filesystem;
        self
    }

    /// Have the daemon encrypt what the volume stores with the key in
    /// `data_key_file`, and hold the volume to `iops` requests and `mbps`
    /// MiB a second (0 or unset for no cap).
    pub fn with_attach_flags(
        mut self,
        data_key_file: Option<&Path>,
        iops: Option<u64>,
        mbps: Option<u64>,
    ) -> Result<Self> {
        if let Some(key) = data_key_file {
            let text = key.to_string_lossy();
            if !key.is_absolute() || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(Error::config(
                    "storage volume",
                    format!(
                        "the data key file must be an absolute path without spaces, not '{text}'"
                    ),
                ));
            }
            self.attach_flags
                .extend(["--data-key-file".to_string(), text.into_owned()]);
        }
        for (flag, value) in [("--iops-cap", iops), ("--mbps-cap", mbps)] {
            if let Some(value) = value.filter(|v| *v > 0) {
                self.attach_flags
                    .extend([flag.to_string(), value.to_string()]);
            }
        }
        Ok(self)
    }

    /// Record this choice for `disk` of the machine whose data directory is `vm_dir`.
    pub fn record(&self, vm_dir: &Path, disk: Disk) -> Result<()> {
        std::fs::write(
            ensure_records_dir(vm_dir)?.join(disk.config_file()),
            format!(
                "{}\n{}\n{}\n{}\n{}\n",
                self.name,
                self.daemon_dir.display(),
                self.size_gib.map(|gib| gib.to_string()).unwrap_or_default(),
                self.attach_flags.join(" "),
                self.filesystem.name()
            ),
        )?;
        Ok(())
    }

    /// The volume recorded for `disk` of the machine in `vm_dir`, if any.
    pub fn recorded(vm_dir: &Path, disk: Disk) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(records_dir(vm_dir).join(disk.config_file())) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut lines = text.lines();
        let name = lines.next().unwrap_or_default();
        let dir = lines.next().filter(|d| !d.is_empty()).map(PathBuf::from);
        let size_gib = lines.next().and_then(|gib| gib.trim().parse().ok());
        let mut volume = Self::new(name, dir.as_deref(), size_gib)?;
        // The record is written by this module, in a directory only root can write.
        volume.attach_flags = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if let Some(filesystem) = lines.next().filter(|name| !name.is_empty()) {
            volume.filesystem = filesystem.parse()?;
        }
        Ok(Some(volume))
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
        match self.attach_served(false)? {
            Served::Device(device) => Ok(device),
            Served::Socket(_) => Err(Error::agent(
                "storage volume",
                format!(
                    "volume '{}' is served over a socket, and a machine's own disks need a daemon that serves block devices (`mighty node --ublk`)",
                    self.name
                ),
            )),
        }
    }

    /// How the daemon is serving the volume now, from the daemon's own record.
    fn served(&self) -> Result<Served> {
        let dir = self.daemon_dir.join(&self.name);
        let socket = dir.join("nbd.sock");
        if socket.exists() {
            return Ok(Served::Socket(socket));
        }
        let record = dir.join("dev");
        let device = std::fs::read_to_string(&record).map_err(|e| {
            Error::agent(
                "storage volume",
                format!(
                    "volume '{}' is not being served: no socket, and no device at {}: {e}",
                    self.name,
                    record.display()
                ),
            )
        })?;
        Ok(Served::Device(PathBuf::from(device.trim())))
    }

    /// Have the daemon serve the volume, as a block device or over a socket,
    /// whichever the daemon does.
    fn attach_served(&self, only_if_detached: bool) -> Result<Served> {
        // The daemon is root's and so is a device it makes. An engine that is
        // not root asks for the device to be its own, to open it and to give
        // it a filesystem.
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let owner = if uid == 0 {
            String::new()
        } else {
            format!(" --owner {uid}")
        };
        // Not out from under another host: taking a volume from a host that
        // still has it loses what that host had not sent, and the machine
        // there finds its disk refusing writes.
        let guard = if only_if_detached {
            " --if-detached"
        } else {
            ""
        };
        let reply = self.command(
            format!(
                "attach {} {}{owner}{guard}",
                self.name,
                self.attach_flags.join(" ")
            )
            .trim_end(),
        )?;
        if !reply.starts_with("ok") && !reply.contains("is already attached") {
            let hint = if only_if_detached && !reply.contains("no such") {
                "; if another host has this volume, stop the machine there, or if that host is gone start this machine with --take-volumes (what the other host had not sent is then lost)"
            } else {
                ""
            };
            return Err(Error::agent(
                "storage volume",
                format!("attaching volume '{}': {reply}{hint}", self.name),
            ));
        }
        self.served()
    }

    /// The device the daemon is serving the volume as, from the daemon's own
    /// record of it.
    fn device(&self) -> Result<PathBuf> {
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
        || recorded_mounts(vm_dir).is_ok_and(|mounts| !mounts.is_empty())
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
                "machine '{machine}' has disks on mighty volumes, and {operation} is not available for such machines yet"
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
    prepare_mounts(vm_dir)
}

fn prepare_disk(vm_dir: &Path, disk: Disk, volume: &StorageVolume) -> Result<()> {
    let size = match volume.size_gib {
        Some(gib) => format!("{gib}G"),
        None => disk.new_volume_size().to_string(),
    };
    if volume.ensure(&size)? {
        // This machine made the volume, so deleting the machine deletes it. A
        // volume that was already there belongs to whoever made it.
        std::fs::write(ensure_records_dir(vm_dir)?.join(disk.made_marker()), "1")?;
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
        format_if_blank(&device, volume.filesystem)?;
        std::fs::write(&marker, "1")?;
    }
    Ok(())
}

/// Give a volume a filesystem if it holds none. A volume that holds one (the
/// machine moved here from another node, or the volume was used before) is
/// left as it is. Only a probe that ran and found nothing counts as blank: a
/// probe that could not run or could not read the device formats nothing.
fn format_if_blank(device: &Path, filesystem: Filesystem) -> Result<()> {
    let fail = |what: String| Error::agent("storage volume", what);
    let probe = std::process::Command::new("blkid")
        .args(["-p", "-o", "value", "-s", "TYPE"])
        .arg(device)
        .output()
        .map_err(|e| fail(format!("blkid could not run on this host: {e}")))?;
    match probe.status.code() {
        Some(0) => return Ok(()),
        // blkid's own code for "nothing recognised on the device".
        Some(2) => {}
        _ => {
            return Err(fail(format!(
                "could not tell whether {} holds a filesystem, so it was not formatted: {}",
                device.display(),
                String::from_utf8_lossy(&probe.stderr).trim()
            )))
        }
    }
    // The guest mounts a disk as whichever filesystem it holds.
    let (mkfs, args): (&str, &[&str]) = match filesystem {
        Filesystem::Xfs => ("mkfs.xfs", &["-q", "-f", "-K"]),
        Filesystem::Ext4 => (
            "mkfs.ext4",
            &[
                "-q",
                "-F",
                "-E",
                "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
            ],
        ),
    };
    let made = std::process::Command::new(mkfs)
        .args(args)
        .arg(device)
        .output()
        .map_err(|e| fail(format!("{mkfs} could not run on this host: {e}")))?;
    if !made.status.success() {
        return Err(fail(format!(
            "formatting {}: {}",
            device.display(),
            String::from_utf8_lossy(&made.stderr).trim()
        )));
    }
    Ok(())
}

/// A volume mounted in the machine at a path: `-v NAME:/path[:ro]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// The volume and the daemon that serves it.
    pub volume: StorageVolume,
    /// Where the machine sees it.
    pub target: String,
    /// Mounted read-only.
    pub read_only: bool,
}

/// Present, among a machine's records, when its next start may take its
/// volumes from another host.
const TAKE_FILE: &str = "take-volumes";

/// Let the machine's next start take its volumes from a host that still has
/// them. For a host that is gone: what it had not sent to the store is lost.
pub fn take_volumes_at_next_start(vm_dir: &Path) -> Result<()> {
    if recorded_mounts(vm_dir)?.is_empty() {
        return Err(Error::config(
            "take volumes",
            "this machine mounts no volumes",
        ));
    }
    std::fs::write(ensure_records_dir(vm_dir)?.join(TAKE_FILE), "1")?;
    Ok(())
}

/// The file, among a machine's records, that lists its mounted volumes.
const MOUNTS_FILE: &str = "mounts";

/// A named volume's mount: the volume, where in the guest, and whether read-only.
pub type NamedMount = (String, String, bool);

/// Take the named volumes out of `-v` values: `NAME:/path[:ro|rw]`, where NAME
/// has no `/` in it and is not a directory here (`./NAME` always names a
/// directory). Returns the other values untouched, and each named volume as
/// its name, guest path and whether it is read-only.
pub fn split_specs(specs: &[String]) -> Result<(Vec<String>, Vec<NamedMount>)> {
    let mut rest = Vec::new();
    let mut named: Vec<(String, String, bool)> = Vec::new();
    for spec in specs {
        let (body, mode) = match spec.rsplit_once(':') {
            Some((body, mode @ ("ro" | "rw"))) => (body, Some(mode)),
            _ => (spec.as_str(), None),
        };
        let is_name = |name: &str| {
            !name.is_empty()
                && !name.starts_with('.')
                && !name.starts_with('~')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        let Some((name, target)) = body
            .split_once(':')
            // One colon only: `s3://bucket:/path` is a remote mount, not a
            // volume named `s3`.
            .filter(|(_, target)| !target.contains(':'))
            .filter(|(name, target)| is_name(name) && target.starts_with('/'))
            .filter(|(name, _)| !Path::new(name).exists())
        else {
            rest.push(spec.clone());
            continue;
        };
        let fail = |what: String| Error::mount("validate volume", what);
        if cfg!(not(target_os = "linux")) {
            return Err(fail(format!(
                "'{name}' is not a directory here, and a named volume needs a Linux host"
            )));
        }
        let plain = target.len() > 1
            && !target
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | ','))
            && !target.split('/').any(|part| part == "." || part == "..");
        if !plain {
            return Err(fail(format!(
                "'{target}' is not a path a volume can be mounted at"
            )));
        }
        let target = target.trim_end_matches('/').to_string();
        if named.iter().any(|(n, t, _)| n == name || *t == target) {
            return Err(fail(format!(
                "volume '{name}' or its path {target} is given more than once"
            )));
        }
        named.push((name.to_string(), target, mode == Some("ro")));
    }
    Ok((rest, named))
}

/// Record the volumes the machine in `vm_dir` mounts.
pub fn record_mounts(vm_dir: &Path, mounts: &[Mount]) -> Result<()> {
    let text: String = mounts
        .iter()
        .map(|m| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                m.volume.name,
                m.volume.daemon_dir.display(),
                m.volume
                    .size_gib
                    .map(|gib| gib.to_string())
                    .unwrap_or_default(),
                m.volume.attach_flags.join(" "),
                m.volume.filesystem.name(),
                m.target,
                if m.read_only { "ro" } else { "rw" }
            )
        })
        .collect();
    std::fs::write(ensure_records_dir(vm_dir)?.join(MOUNTS_FILE), text)?;
    Ok(())
}

/// The volumes the machine in `vm_dir` mounts, in the order given.
pub fn recorded_mounts(vm_dir: &Path) -> Result<Vec<Mount>> {
    let text = match std::fs::read_to_string(records_dir(vm_dir).join(MOUNTS_FILE)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    text.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, dir, size, flags, filesystem, target, mode] = fields[..] else {
                return Err(Error::agent(
                    "storage volume",
                    "a machine's record of its volumes is damaged".to_string(),
                ));
            };
            let mut volume = StorageVolume::new(name, Some(Path::new(dir)), size.parse().ok())?
                .with_filesystem(filesystem.parse()?);
            volume.attach_flags = flags.split_whitespace().map(str::to_string).collect();
            Ok(Mount {
                volume,
                target: target.to_string(),
                read_only: mode == "ro",
            })
        })
        .collect()
}

/// Where it is written which machine has a volume attached: one file a
/// volume, beside the machines' records.
fn holder_file(vm_dir: &Path, volume: &str) -> PathBuf {
    let records = records_dir(vm_dir);
    records
        .parent()
        .unwrap_or(&records)
        .join(".holders")
        .join(volume)
}

/// Take `volume` for the machine in `vm_dir`, or refuse when another machine
/// on this host has it: a volume has one writer, and two machines given the
/// same device would each write it as if alone.
fn hold(vm_dir: &Path, volume: &str) -> Result<()> {
    let me = vm_dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let file = holder_file(vm_dir, volume);
    if let Ok(holder) = std::fs::read_to_string(&file) {
        let holder = holder.trim();
        let theirs = records_dir(vm_dir).with_file_name(holder);
        if !holder.is_empty() && holder != me && theirs.exists() {
            return Err(Error::agent_conflict(
                "attach volume".to_string(),
                format!(
                    "volume '{volume}' is mounted by another machine on this host (its data directory is '{holder}'); stop that machine first"
                ),
            ));
        }
    }
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&file, me)?;
    Ok(())
}

/// Whether the machine in `vm_dir` is the one that has `volume`.
fn holds(vm_dir: &Path, volume: &str) -> bool {
    let me = vm_dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    std::fs::read_to_string(holder_file(vm_dir, volume)).is_ok_and(|holder| holder.trim() == me)
}

fn release_hold(vm_dir: &Path, volume: &str) {
    if holds(vm_dir, volume) {
        let _ = std::fs::remove_file(holder_file(vm_dir, volume));
    }
}

/// Attach each volume the machine mounts, giving a blank one its filesystem.
fn prepare_mounts(vm_dir: &Path) -> Result<()> {
    // Asked for once, for the start that follows (`machine start
    // --take-volumes`), and not kept: the next start is careful again.
    let take = std::fs::remove_file(records_dir(vm_dir).join(TAKE_FILE)).is_ok();
    for mount in recorded_mounts(vm_dir)? {
        // Before the volume is taken: a machine that cannot reach a daemon
        // has taken nothing, and has nothing to give back when it is deleted.
        ensure_daemon(&mount.volume.daemon_dir)?;
        hold(vm_dir, &mount.volume.name)?;
        if let Err(error) = prepare_mount(vm_dir, &mount, take) {
            // It has not been attached for this machine, so the machine does
            // not have it.
            release_hold(vm_dir, &mount.volume.name);
            return Err(error);
        }
    }
    Ok(())
}

fn prepare_mount(vm_dir: &Path, mount: &Mount, take: bool) -> Result<()> {
    {
        // No size: the daemon's own default, which is a limit and not space taken.
        let size = mount
            .volume
            .size_gib
            .map(|gib| format!("{gib}G"))
            .unwrap_or_default();
        mount.volume.ensure(&size)?;
        match mount.volume.attach_served(!take)? {
            Served::Device(device) => {
                if !mount.read_only {
                    format_if_blank(&device, mount.volume.filesystem)?;
                }
            }
            // The VMM finds the volume by a descriptor beside the disk's
            // path. Written at every launch from the machine's records: the
            // machine's directory is the machine's to write.
            Served::Socket(socket) => {
                let disk = socket_disk_path(vm_dir, &mount.volume.name);
                std::fs::write(&disk, b"")?;
                let descriptor = serde_json::json!({
                    "version": 1,
                    "socket": socket,
                    "export": mount.volume.name,
                });
                std::fs::write(format!("{}.nbd", disk.display()), descriptor.to_string())?;
            }
        }
    }
    Ok(())
}

/// The path, in the machine's directory, a volume served over a socket is
/// attached by.
fn socket_disk_path(vm_dir: &Path, volume: &str) -> PathBuf {
    vm_dir.join(format!("volume-{volume}.raw"))
}

/// The volume engine's directory when none is given: the one in the
/// settings, else `/var/lib/mighty` for root and a directory of the user's
/// own otherwise.
pub fn default_daemon_dir() -> PathBuf {
    if let Some(dir) = crate::settings::SmolSettings::load()
        .ok()
        .and_then(|settings| settings.volumes.dir)
    {
        return dir;
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(DEFAULT_DAEMON_DIR);
    }
    smolvm_paths::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("/var/tmp"))
        .join("smolvm")
        .join("volumes")
}

/// What the engine is told of the store, from the setting: `gs://BUCKET`,
/// `s3://BUCKET?region=REGION`, or a directory.
pub fn store_environment(store: &str) -> Result<Vec<(&'static str, String)>> {
    let fail = |what: &str| {
        Error::config(
            "volume store",
            format!("'{store}' {what} (gs://BUCKET, s3://BUCKET?region=REGION, or a directory's absolute path)"),
        )
    };
    let named = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if let Some(bucket) = store.strip_prefix("gs://") {
        let bucket = bucket.trim_end_matches('/');
        if !named(bucket) {
            return Err(fail("does not name a bucket"));
        }
        return Ok(vec![("MIGHTY_GCS_BUCKET", bucket.to_string())]);
    }
    if let Some(rest) = store.strip_prefix("s3://") {
        let (bucket, region) = rest
            .split_once("?region=")
            .ok_or_else(|| fail("needs its region"))?;
        let bucket = bucket.trim_end_matches('/');
        if !named(bucket) || !named(region) {
            return Err(fail("does not name a bucket and a region"));
        }
        return Ok(vec![
            ("MIGHTY_S3_BUCKET", bucket.to_string()),
            ("MIGHTY_S3_REGION", region.to_string()),
        ]);
    }
    if store.starts_with('/') {
        return Ok(vec![("MIGHTY_STORE_DIR", store.to_string())]);
    }
    Err(fail("is not a store"))
}

/// The engine's binary: the one in the settings, else `mighty` beside this
/// program, else the first on the PATH.
fn engine_binary(settings: &crate::settings::SmolSettings) -> Result<PathBuf> {
    if let Some(engine) = &settings.volumes.engine {
        return Ok(engine.clone());
    }
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("mighty")));
    let on_path = std::env::var_os("PATH").into_iter().flat_map(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join("mighty"))
            .collect::<Vec<_>>()
    });
    beside
        .into_iter()
        .chain(on_path)
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            Error::config(
                "volume engine",
                "named volumes are served by `mighty`, which was not found beside smolvm or on the PATH; install it, or name it with `smolvm config volumes --engine PATH`",
            )
        })
}

/// Have a volume daemon running in `dir`, starting one if none answers there.
/// A daemon started here serves volumes over sockets and runs as this user:
/// it asks nothing of the host's kernel. It is left running, for the next
/// machine and for what it has yet to send to the store.
pub fn ensure_daemon(dir: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let answers = || std::os::unix::net::UnixStream::connect(dir.join("ctl.sock")).is_ok();
    if answers() {
        return Ok(());
    }
    let fail = |what: String| Error::agent("volume daemon", what);
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let store = settings.volumes.store.clone().ok_or_else(|| {
        Error::config(
            "volume store",
            "named volumes need to be told where they are kept, once: `smolvm config volumes --store gs://BUCKET` (or s3://BUCKET?region=REGION, or a directory's absolute path)",
        )
    })?;
    let environment = store_environment(&store)?;
    let engine = engine_binary(&settings)?;
    std::fs::create_dir_all(dir).map_err(|e| fail(format!("making {}: {e}", dir.display())))?;
    // One starter at a time: two machines started together must not start two
    // daemons over one directory.
    let lock = std::fs::File::create(dir.join(".start.lock"))?;
    // SAFETY: a valid descriptor, held until this function returns.
    if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if answers() {
        return Ok(());
    }
    let log_path = dir.join("daemon.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    std::process::Command::new(&engine)
        .arg("node")
        .arg("--dir")
        .arg(dir)
        .envs(environment)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // Its own process group: it outlives this command and is not
        // reached by a Ctrl-C meant for it.
        .process_group(0)
        .spawn()
        .map_err(|e| fail(format!("starting {}: {e}", engine.display())))?;
    for _ in 0..150 {
        if answers() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let said = std::fs::read_to_string(&log_path).unwrap_or_default();
    let last: Vec<&str> = said.lines().rev().take(3).collect();
    Err(fail(format!(
        "the volume daemon did not come up in {}; its log ({}) ends: {}",
        dir.display(),
        log_path.display(),
        last.into_iter().rev().collect::<Vec<_>>().join(" | ")
    )))
}

/// The devices of the volumes the machine mounts, each with its guest path and
/// whether it is read-only, in the order they are attached to the machine.
pub fn mount_devices(vm_dir: &Path) -> Result<Vec<MountDisk>> {
    recorded_mounts(vm_dir)?
        .into_iter()
        .map(|mount| {
            let (path, format) = match mount.volume.served()? {
                // The host gave a blank device its filesystem before the launch.
                Served::Device(device) => (device, None),
                // Nothing on the host can reach a volume served over a
                // socket, so the guest gives a blank one its filesystem.
                Served::Socket(_) => (
                    socket_disk_path(vm_dir, &mount.volume.name),
                    (!mount.read_only).then(|| mount.volume.filesystem.name()),
                ),
            };
            Ok(MountDisk {
                path,
                target: mount.target,
                read_only: mount.read_only,
                format,
            })
        })
        .collect()
}

/// One of the machine's mounted volumes, as the launch attaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountDisk {
    /// What the VMM opens: a block device, or the path a socket's descriptor
    /// lies beside.
    pub path: PathBuf,
    /// Where the machine sees it.
    pub target: String,
    /// Mounted read-only.
    pub read_only: bool,
    /// The filesystem the guest gives it if it is blank; `None` when that
    /// was done on the host or the mount is read-only.
    pub format: Option<&'static str>,
}

/// Give each volume's device to the uid the machine runs as. The device is
/// the one the daemon reports for the recorded volume: the link in the
/// machine's directory is the machine's to rewrite and is not followed here.
pub fn hand_device_to(vm_dir: &Path, uid: u32, gid: u32) -> Result<()> {
    for disk in Disk::ALL {
        let Some(volume) = StorageVolume::recorded(vm_dir, disk)? else {
            continue;
        };
        let device = volume.device()?;
        std::os::unix::fs::chown(&device, Some(uid), Some(gid)).map_err(|e| {
            Error::agent(
                "storage volume",
                format!("giving {} to the machine's uid: {e}", device.display()),
            )
        })?;
    }
    for mount in recorded_mounts(vm_dir)? {
        match mount.volume.served()? {
            Served::Device(device) => {
                std::os::unix::fs::chown(&device, Some(uid), Some(gid)).map_err(|e| {
                    Error::agent(
                        "storage volume",
                        format!("giving {} to the machine's uid: {e}", device.display()),
                    )
                })?;
            }
            // The daemon's directory is its own alone; a machine under a uid
            // of its own has no way to a socket inside it.
            Served::Socket(_) => {
                return Err(Error::agent(
                    "storage volume",
                    format!(
                        "volume '{}' is served over a socket, which a machine run under its own uid cannot reach; serve volumes as block devices on this host (`mighty node --ublk`)",
                        mount.volume.name
                    ),
                ))
            }
        }
    }
    Ok(())
}

/// The machine is gone: forget which volumes its disks were on.
pub fn forget(vm_dir: &Path) {
    let dir = records_dir(vm_dir);
    if let Err(error) = std::fs::remove_dir_all(&dir) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %dir.display(), %error, "could not remove a deleted machine's volume records");
        }
    }
}

/// After a machine has stopped: release its volumes, if it has any.
pub fn release_after_stop(vm_dir: &Path) {
    for disk in Disk::ALL {
        if let Ok(Some(volume)) = StorageVolume::recorded(vm_dir, disk) {
            volume.detach();
        }
    }
    for mount in recorded_mounts(vm_dir).unwrap_or_default() {
        // Only the machine that has the volume lets it go. One that asked
        // for it and was refused, or never started, has nothing to release:
        // detaching here would take the disk from under the machine using it.
        if holds(vm_dir, &mount.volume.name) {
            mount.volume.detach();
            release_hold(vm_dir, &mount.volume.name);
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
        if !records_dir(vm_dir).join(disk.made_marker()).exists() {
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
    fn a_store_setting_becomes_what_the_engine_is_told() {
        assert_eq!(
            store_environment("gs://my-volumes").unwrap(),
            vec![("MIGHTY_GCS_BUCKET", "my-volumes".to_string())]
        );
        assert_eq!(
            store_environment("s3://vols?region=us-east-1").unwrap(),
            vec![
                ("MIGHTY_S3_BUCKET", "vols".to_string()),
                ("MIGHTY_S3_REGION", "us-east-1".to_string()),
            ]
        );
        assert_eq!(
            store_environment("/var/tmp/store").unwrap(),
            vec![("MIGHTY_STORE_DIR", "/var/tmp/store".to_string())]
        );
        for bad in [
            "",
            "bucket",
            "gs://",
            "gs://a b",
            "s3://vols",
            "s3://vols?region=",
            "relative/dir",
        ] {
            assert!(store_environment(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_volume_is_served_as_a_socket_when_the_daemon_has_one() {
        let root = tempfile::tempdir().unwrap();
        let volume = StorageVolume::new("db", Some(root.path()), None).unwrap();
        assert!(volume.served().is_err(), "not served at all");
        let dir = root.path().join("db");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dev"), "/dev/ublkb7\n").unwrap();
        assert_eq!(
            volume.served().unwrap(),
            Served::Device(PathBuf::from("/dev/ublkb7"))
        );
        std::fs::write(dir.join("nbd.sock"), "").unwrap();
        assert_eq!(
            volume.served().unwrap(),
            Served::Socket(dir.join("nbd.sock"))
        );
    }

    #[test]
    fn named_volumes_are_told_from_directories_and_other_mounts() {
        let specs: Vec<String> = [
            "/tmp:/data",
            "./db:/data",
            "s3://bucket/p:/s3",
            "/var/lib/docker",
            "no-such-dir-here:/x/y/",
            "second.vol:/ro:ro",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if cfg!(target_os = "linux") {
            let (rest, named) = split_specs(&specs).unwrap();
            assert_eq!(rest, specs[..4]);
            assert_eq!(
                named,
                vec![
                    ("no-such-dir-here".to_string(), "/x/y".to_string(), false),
                    ("second.vol".to_string(), "/ro".to_string(), true),
                ]
            );
            for bad in ["a:/", "a:/x/../y", "a:/p,q"] {
                assert!(split_specs(&[bad.to_string()]).is_err(), "{bad}");
            }
            let twice = ["a:/x".to_string(), "a:/y".to_string()];
            assert!(split_specs(&twice).is_err());
        } else {
            assert!(split_specs(&specs).is_err(), "a named volume needs Linux");
            assert_eq!(split_specs(&specs[..4]).unwrap().0, specs[..4]);
        }
    }

    #[test]
    fn a_name_that_is_a_directory_here_stays_a_directory() {
        // The crate's own `src` directory: `-v src:/app` meant it before
        // volumes had names, and still does.
        let spec = vec!["src:/app".to_string()];
        let (rest, named) = split_specs(&spec).unwrap();
        assert_eq!(rest, spec);
        assert!(named.is_empty());
    }

    #[test]
    fn mounts_read_back_and_a_volume_has_one_machine_at_a_time() {
        let root = tempfile::tempdir().unwrap();
        let (a, b) = (
            root.path().join("machines").join("a"),
            root.path().join("machines").join("b"),
        );
        let mount = |name: &str, target: &str, read_only| Mount {
            volume: StorageVolume::new(name, None, Some(50))
                .unwrap()
                .with_filesystem(Filesystem::Ext4),
            target: target.to_string(),
            read_only,
        };
        let mounts = vec![mount("db", "/data", false), mount("ref", "/ref", true)];
        for dir in [&a, &b] {
            std::fs::create_dir_all(dir).unwrap();
            record_mounts(dir, &mounts).unwrap();
        }
        assert_eq!(recorded_mounts(&a).unwrap(), mounts);
        assert!(on_volumes(&a));
        assert!(recorded_mounts(&root.path().join("machines").join("c"))
            .unwrap()
            .is_empty());

        hold(&a, "db").unwrap();
        hold(&a, "db").unwrap();
        let refused = hold(&b, "db").unwrap_err().to_string();
        assert!(refused.contains("stop that machine first"), "{refused}");
        release_hold(&b, "db");
        assert!(hold(&b, "db").is_err(), "only the holder lets go");
        assert!(holds(&a, "db") && !holds(&b, "db"));
        // A machine that was refused releases nothing when it is stopped or
        // deleted: the volume stays with the machine using it. (There is no
        // daemon here, so a detach that was sent would only be logged; what
        // is checked is that the hold is untouched.)
        release_after_stop(&b);
        assert!(holds(&a, "db"));
        release_hold(&a, "db");
        hold(&b, "db").unwrap();
        // A machine that is gone holds nothing.
        forget(&b);
        hold(&a, "db").unwrap();
    }

    #[test]
    fn a_volume_is_xfs_unless_told_and_its_filesystem_is_recorded() {
        let root = tempfile::tempdir().unwrap();
        let vm_dir = root.path().join("machines").join("m1");
        std::fs::create_dir_all(&vm_dir).unwrap();
        let chosen = StorageVolume::new("data", None, None).unwrap();
        assert_eq!(chosen.filesystem, Filesystem::Xfs);
        chosen.record(&vm_dir, Disk::Storage).unwrap();
        let read = StorageVolume::recorded(&vm_dir, Disk::Storage)
            .unwrap()
            .unwrap();
        assert_eq!(read.filesystem, Filesystem::Xfs);

        let ext4 = chosen.with_filesystem("ext4".parse().unwrap());
        ext4.record(&vm_dir, Disk::Overlay).unwrap();
        let read = StorageVolume::recorded(&vm_dir, Disk::Overlay)
            .unwrap()
            .unwrap();
        assert_eq!(read.filesystem, Filesystem::Ext4);

        assert!("btrfs".parse::<Filesystem>().is_err());
    }

    #[test]
    fn a_recorded_volume_reads_back() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("0123abcd");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(StorageVolume::recorded(&dir, Disk::Storage).unwrap(), None);
        let volume =
            StorageVolume::new("team-a.db_1", Some(Path::new("/srv/vol")), Some(20)).unwrap();
        volume.record(&dir, Disk::Storage).unwrap();
        assert_eq!(
            StorageVolume::recorded(&dir, Disk::Storage).unwrap(),
            Some(volume)
        );
        // Each disk has its own record.
        assert_eq!(StorageVolume::recorded(&dir, Disk::Overlay).unwrap(), None);
        let default = StorageVolume::new("x", None, Some(0)).unwrap();
        assert_eq!(default.daemon_dir, PathBuf::from(DEFAULT_DAEMON_DIR));
        assert_eq!(default.size_gib, None, "no size means the disk's default");
    }

    #[test]
    fn attach_flags_are_checked_recorded_and_sent() {
        let dir = std::env::temp_dir().join(format!("smolvm-volflags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let volume = StorageVolume::new("keyed", None, Some(10))
            .unwrap()
            .with_attach_flags(
                Some(Path::new("/etc/mighty/tenant.key")),
                Some(5000),
                Some(0),
            )
            .unwrap();
        assert_eq!(
            volume.attach_flags,
            [
                "--data-key-file",
                "/etc/mighty/tenant.key",
                "--iops-cap",
                "5000"
            ]
        );
        for bad in ["relative.key", "/has space/key", "/new\nline"] {
            assert!(
                StorageVolume::new("keyed", None, None)
                    .unwrap()
                    .with_attach_flags(Some(Path::new(bad)), None, None)
                    .is_err(),
                "{bad:?}"
            );
        }
        // The record is kept under the cache directory, not the machine's own.
        if volume.record(&dir, Disk::Storage).is_ok() {
            assert_eq!(
                StorageVolume::recorded(&dir, Disk::Storage).unwrap(),
                Some(volume)
            );
            forget(&dir);
        }
    }

    #[test]
    fn records_are_kept_where_the_machine_cannot_write() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("0123abcd");
        std::fs::create_dir_all(&dir).unwrap();
        let volume = StorageVolume::new("mine", None, None).unwrap();
        volume.record(&dir, Disk::Storage).unwrap();
        // Nothing lands in the machine's directory, which its VMM can write.
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        let records = root.path().join("disk-volumes");
        let mode = std::fs::metadata(&records).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(records.join("0123abcd").join("storage.volume").is_file());
        // A record written into the machine's directory is not believed: a VMM
        // cannot name another machine's volume as its own disk.
        std::fs::write(
            dir.join("overlay.volume"),
            "someone-elses\n/var/lib/mighty\n\n",
        )
        .unwrap();
        assert_eq!(StorageVolume::recorded(&dir, Disk::Overlay).unwrap(), None);
        assert!(!on_volumes(&root.path().join("vms").join("other")));
        forget(&dir);
        assert_eq!(StorageVolume::recorded(&dir, Disk::Storage).unwrap(), None);
    }

    #[test]
    fn names_that_could_leave_the_daemon_directory_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b"] {
            assert!(StorageVolume::new(bad, None, None).is_err(), "{bad:?}");
        }
    }
}

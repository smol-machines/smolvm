//! Mighty volumes mounted in a machine.
//!
//! A mighty volume is a block device served by the node's volume daemon
//! (`mighty node`), with its data in an object store and only a cache on the
//! node. A machine created with `-v NAME:/path` gets the volume as one more
//! disk and mounts it there: it can be far larger than the node, and it can
//! be mounted next on a node that has never held it.
//!
//! What a machine mounts is recorded in a directory beside the machines' data
//! directories that only the engine's own user can reach. It is not kept in
//! the machine's data directory, which the machine's confined VMM can write:
//! a VMM that could change the record could name another machine's volume and
//! be handed its device at the next start. At every launch each volume is
//! attached, and its device or socket is handed to the VMM by the path the
//! daemon reports.

use crate::error::{Error, Result};
pub use crate::volume_spec::{check_target, split_specs, Filesystem, NamedMount};
pub use mighty_sdk::Left;
use mighty_sdk::{Client, Served};
use std::io::Write;
#[cfg(test)]
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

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

/// The most bytes a volume's name may have.
const VOLUME_NAME_MAX: usize = 128;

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
    handoff: Option<(u64, u64)>,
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
            && name.len() <= VOLUME_NAME_MAX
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
            handoff: None,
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
                .extend([DATA_KEY_FLAG.to_string(), text.into_owned()]);
        }
        for (flag, value) in [("--iops-cap", iops), ("--mbps-cap", mbps)] {
            if let Some(value) = value.filter(|v| *v > 0) {
                self.attach_flags
                    .extend([flag.to_string(), value.to_string()]);
            }
        }
        Ok(self)
    }

    /// Verify the source daemon supports fenced handoff before pausing.
    pub fn check_handoff(&self) -> Result<()> {
        self.client().attached_identity(&self.name)?;
        Ok(())
    }

    fn client(&self) -> Client {
        Client::new(&self.daemon_dir)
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
                    "this host cannot use volume '{}' as the machine disk. Choose a host that supports block devices.",
                    self.name
                ),
            )),
        }
    }

    /// How the daemon is serving the volume now, from the daemon's own record.
    fn served(&self) -> Result<Served> {
        Ok(self.client().endpoint(&self.name)?)
    }

    /// Have the daemon serve the volume, as a block device or over a socket,
    /// whichever the daemon does.
    fn attach_served(&self, only_if_detached: bool) -> Result<Served> {
        // The daemon is root's and so is a device it makes. An engine that is
        // not root asks for the device to be its own, to open it and to give
        // it a filesystem.
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        self.client()
            .attach(&self.name, &self.attach_flags, uid, only_if_detached)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    return Error::agent("storage volume",format!("Volume '{}' is still held by another machine. Stop that machine first. Only use --take-volumes if it is gone and you accept losing unpublished changes.", self.name));
                }
                Error::agent(
                    "storage volume",
                    format!("attaching volume '{}': {err}", self.name),
                )
            })
    }

    /// Commit what the volume holds and release its device. Failure is
    /// reported, not fatal: the next attach picks the volume up either way.
    /// Returns where the volume was left, when the daemon says.
    pub fn detach(&self) -> Option<Left> {
        match self.client().detach(&self.name) {
            Ok(left) => left,
            Err(error) => {
                tracing::warn!(volume = %self.name, %error, "storage volume was not detached");
                None
            }
        }
    }

    /// Where the attached volume stands now.
    fn standing(&self) -> Result<Left> {
        Ok(self.client().standing(&self.name)?)
    }
}

/// Where the machine's record of how it left `volume` is kept.
fn left_file(vm_dir: &Path, volume: &str) -> PathBuf {
    records_dir(vm_dir).join(format!("{volume}.left"))
}

/// The mark that a paused machine's volumes are no longer as its saved memory
/// knows them: its pause cannot be resumed, only given up.
fn pause_lost_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("pause-lost")
}

/// Whether [`attach_as_left`] has found this paused machine's volumes changed.
pub fn pause_lost(vm_dir: &Path) -> bool {
    pause_lost_file(vm_dir).exists()
}

/// The mark that a resume of the machine's pause was begun. While it is there
/// the records of how the volumes were left are still that pause's: what a
/// resume that failed did with a volume does not replace them, since the saved
/// memory it is tried again with has not changed either.
fn resuming_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("resuming")
}

/// The machine's last pause is over, given up or followed by another: nothing
/// is held to how that one left the volumes.
pub fn forget_pause(vm_dir: &Path) -> Result<()> {
    for file in [pause_lost_file(vm_dir), resuming_file(vm_dir)] {
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

fn record_left(vm_dir: &Path, volume: &str, left: Left) -> Result<()> {
    let text = format!("{} {}", left.epoch, left.generation);
    crate::nofollow::replace_file(&left_file(vm_dir, volume), text.as_bytes(), 0o600)?;
    Ok(())
}

/// Take `volume` and let it go, and say where it stands now, or `None` if it
/// was written to since the pause.
///
/// It may have been attached any number of times (a daemon that went away
/// mid-request, a VMM that did not start, a store's own upkeep on another
/// host), so which attachment this is says nothing. The commit does: a detach
/// commits every write there is before it answers, and a commit is made only
/// of writes, so a volume let go at the commit the pause left it at holds what
/// it held then.
fn left_unwritten(volume: &StorageVolume, left: Left) -> Result<Option<Left>> {
    volume.attach_served(true)?;
    let now = volume.detach().ok_or_else(|| {
        Error::agent(
            "resume machine",
            format!(
                "volume '{}' could not be released to check that nothing has written to it; try again",
                volume.name
            ),
        )
    })?;
    Ok((now.epoch == left.epoch && now.generation > left.generation).then_some(now))
}

// A durable RAM image alone is insufficient. An unsuccessful detach leaves
// no epoch and generation to compare at the next attach. Check every disk
// before touching the first one, including on an idempotent pause retry.
fn paused_mounts(vm_dir: &Path, operation: &str) -> Result<Vec<(Mount, Left)>> {
    let mut result = Vec::new();
    for mount in recorded_mounts(vm_dir)? {
        let name = &mount.volume.name;
        let left = match std::fs::read_to_string(left_file(vm_dir, name)) {
            Ok(text) => Left::from_record(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let Some(left) = left else {
            std::fs::write(pause_lost_file(vm_dir), name.as_bytes())?;
            return Err(Error::agent_conflict(
                operation.to_string(),
                format!(
                    "machine stopped without a valid detach record for volume '{name}'. Saved memory cannot be resumed safely. Check the volume and close any remaining users before using `machine stop` to discard the pause and starting again"
                ),
            ));
        };
        result.push((mount, left));
    }
    Ok(result)
}

pub(crate) fn verify_pause(vm_dir: &Path) -> Result<()> {
    paused_mounts(vm_dir, "pause machine").map(|_| ())
}

/// Attach the volumes of a machine that is about to be resumed, and refuse
/// unless each is exactly as the machine left it at its pause: the machine's
/// saved memory holds its filesystems' own account of those disks, and over
/// a disk that anything has written since, it would write that stale account
/// back. A volume that something else attached in the meantime, or an earlier
/// resume that did not finish, is let go once more to see that nothing was
/// written to it ([`left_unwritten`]).
pub fn attach_as_left(vm_dir: &Path) -> Result<()> {
    let mounts = paused_mounts(vm_dir, "resume machine")?;
    if mounts.is_empty() {
        return Ok(());
    }
    let again = resuming_file(vm_dir).exists();
    std::fs::write(resuming_file(vm_dir), b"")?;
    for (mount, left) in mounts {
        let name = &mount.volume.name;
        ensure_daemon(&mount.volume.daemon_dir)?;
        hold(vm_dir, name)?;
        let attached = || -> Result<bool> {
            let as_left = |left: Left| -> Result<bool> {
                mount.volume.attach_served(true)?;
                if left.is_next(mount.volume.standing()?) {
                    return Ok(true);
                }
                mount.volume.detach();
                Ok(false)
            };
            if !again && as_left(left)? {
                return Ok(true);
            }
            let Some(now) = left_unwritten(&mount.volume, left)? else {
                return Ok(false);
            };
            record_left(vm_dir, name, now)?;
            as_left(now)
        };
        let as_left = attached().inspect_err(|_| release_hold(vm_dir, name))?;
        if !as_left {
            release_hold(vm_dir, name);
            let _ = std::fs::write(pause_lost_file(vm_dir), name.as_bytes());
            return Err(Error::agent_conflict(
                "resume machine".to_string(),
                format!(
                    "volume '{name}' has been written to since this machine was paused, so its saved memory no longer matches the disk and it cannot be resumed; `machine stop` gives the pause up and leaves the machine stopped, to start from the volume as it is now"
                ),
            ));
        }
    }
    Ok(())
}

/// The name a volume is kept under in the store, and the key file its data is
/// encrypted with, for the name a caller gave and the namespace it was given
/// in. A namespace is a tenant: its volumes are `<namespace>.<name>` in the
/// store, so no name one namespace gives is another's volume, and with a key
/// directory set each namespace has a key of its own, made here at its first
/// volume. A host set to require namespaces refuses a volume given without
/// one. The namespace is lower-case letters and digits only: it cannot hold
/// the separator, and so cannot be made to reach into another.
pub fn in_namespace(namespace: Option<&str>, name: &str) -> Result<(String, Option<PathBuf>)> {
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let fail = |what: String| Error::config("volume namespace", what);
    let stored = stored_name(settings.volumes.require_namespace, namespace, name)?;
    let Some(namespace) = namespace else {
        return Ok((stored, None));
    };
    let key = settings
        .volumes
        .key_dir
        .as_deref()
        .map(|dir| namespace_key(dir, namespace, settings.volumes.key_command.as_deref()))
        .transpose()?;
    if key.is_none() && settings.volumes.key_command.is_some() {
        return Err(fail(
            "this host is given a key command and no key directory to keep what it gives (`smolvm config volumes --key-dir`)".to_string(),
        ));
    }
    Ok((stored, key))
}

/// The name the store has `name` under in `namespace`, and nothing else: no
/// key is looked for or made. For what only names a volume, as a delete does:
/// asked to delete a volume in a namespace this host had never seen, it made
/// that namespace a key, in the store of secrets where there is one.
fn stored_name(require: bool, namespace: Option<&str>, name: &str) -> Result<String> {
    let fail = |what: String| Error::config("volume namespace", what);
    let Some(namespace) = namespace else {
        if require {
            return Err(fail(format!(
                "this host keeps every volume in a namespace, and '{name}' was given without one (--volume-namespace)"
            )));
        }
        return Ok(name.to_string());
    };
    if namespace == IMAGE_NAMESPACE {
        return Err(fail(format!(
            "'{namespace}' is where the engine keeps the disks of images"
        )));
    }
    if !is_namespace(namespace) {
        return Err(fail(format!(
            "'{namespace}' is not a namespace (1 to 40 lower-case letters and digits)"
        )));
    }
    Ok(format!("{namespace}.{name}"))
}

/// Whether `namespace` may be one: 1 to 40 lower-case letters and digits, and
/// not the engine's own.
fn is_namespace(namespace: &str) -> bool {
    !namespace.is_empty()
        && namespace != IMAGE_NAMESPACE
        && namespace.len() <= 40
        && namespace
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Refuse an artifact whose volumes are not in the namespace of the request
/// that makes a machine from it. An artifact names its volumes as the store
/// has them, and whoever made the artifact wrote those names: without this an
/// uploaded one could name another namespace's volume and be given it, with
/// that namespace's key. A host set to require namespaces refuses an artifact
/// with volumes when the request gives none.
pub fn artifact_volumes_in_namespace(
    namespace: Option<&str>,
    volumes: &[smolvm_pack::format::CheckpointVolume],
) -> Result<()> {
    if volumes.is_empty() {
        return Ok(());
    }
    let require = crate::settings::SmolSettings::load()
        .unwrap_or_default()
        .volumes
        .require_namespace;
    names_in_namespace(require, namespace, volumes.iter().map(|v| v.name.as_str()))
}

fn names_in_namespace<'a>(
    require: bool,
    namespace: Option<&str>,
    names: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let fail = |what: String| Error::config("volume namespace", what);
    let Some(namespace) = namespace else {
        if require {
            return Err(fail(
                "this host keeps every volume in a namespace, and the artifact names volumes while the request gives no namespace".to_string(),
            ));
        }
        return Ok(());
    };
    if !is_namespace(namespace) {
        return Err(fail(format!(
            "'{namespace}' is not a namespace (1 to 40 lower-case letters and digits)"
        )));
    }
    let prefix = format!("{namespace}.");
    for name in names {
        if !name.starts_with(&prefix) {
            return Err(fail(
                "the artifact names a volume that is not in the request's namespace".to_string(),
            ));
        }
    }
    Ok(())
}

/// The key file of `namespace` in `dir`. Where there is none yet: with a key
/// command, the key the command gives (and no key at all if it gives none:
/// one made here would open nothing another host wrote, and nothing this
/// host wrote could be opened anywhere else); without one, 32 random bytes.
/// Made whole under a name of its own and put in place only if there is still
/// none, so first volumes started together agree on one key and nothing reads
/// half of one.
fn namespace_key(dir: &Path, namespace: &str, command: Option<&Path>) -> Result<PathBuf> {
    use std::io::Read;
    use std::os::unix::fs::DirBuilderExt;
    let fail = |what: String| Error::config("volume namespace", what);
    let path = dir.join(format!("{namespace}.key"));
    if path.is_file() {
        return Ok(path);
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| fail(format!("making {}: {e}", dir.display())))?;
    let secret = match command {
        Some(command) => key_from_command(command, namespace)?,
        None => {
            let mut secret = [0_u8; 32];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut random| random.read_exact(&mut secret))
                .map_err(|e| fail(format!("reading random bytes: {e}")))?;
            secret
        }
    };
    // Readable by its owner alone from the start: that is how a temporary file is made.
    let made = tempfile::NamedTempFile::new_in(dir).and_then(|mut staged| {
        staged.write_all(&secret)?;
        staged.as_file().sync_all()?;
        match staged.persist_noclobber(&path) {
            Err(e) if e.error.kind() != std::io::ErrorKind::AlreadyExists => Err(e.error),
            _ => Ok(()),
        }
    });
    made.map_err(|e| fail(format!("making {}: {e}", path.display())))?;
    Ok(path)
}

/// Ask the host's key command for `namespace`'s key: the program is run with
/// the namespace as its one argument and prints the key as 64 hexadecimal
/// characters. Anything else is no key. What it prints is never repeated in
/// an error or a log; what it says on its error stream is.
fn key_from_command(command: &Path, namespace: &str) -> Result<[u8; 32]> {
    let fail = |what: String| Error::config("volume namespace", what);
    let output = std::process::Command::new(command)
        .arg(namespace)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| {
            fail(format!(
                "running the key command {}: {e}",
                command.display()
            ))
        })?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(fail(format!(
            "the key command {} gave no key for '{namespace}' ({}): {}",
            command.display(),
            output.status,
            said.trim().chars().take(300).collect::<String>()
        )));
    }
    let printed = String::from_utf8_lossy(&output.stdout);
    let hex = printed.trim();
    let mut secret = [0_u8; 32];
    let whole = hex.len() == 64
        && hex.is_ascii()
        && secret.iter_mut().enumerate().all(|(i, byte)| {
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map(|value| *byte = value)
                .is_ok()
        });
    if !whole {
        return Err(fail(format!(
            "the key command {} did not print a key for '{namespace}': 64 hexadecimal characters are expected, and it printed {} characters",
            command.display(),
            hex.len()
        )));
    }
    Ok(secret)
}

/// Delete the volume `name` of `namespace` from the store. Its name goes at
/// once and the collector removes what nothing else needs; a volume that is
/// attached on this host is refused, and one that does not exist is no error.
pub fn delete_named(namespace: Option<&str>, name: &str) -> Result<()> {
    let require = crate::settings::SmolSettings::load()
        .unwrap_or_default()
        .volumes
        .require_namespace;
    let stored = stored_name(require, namespace, name)?;
    // A paused machine has let its volume go, so the engine has nothing of it
    // attached and would delete it; and the machine's saved memory is of a
    // filesystem on that volume, which it could then never be resumed onto
    // (the node deleted one this way and the resume failed). The machine has
    // it still, in every way that matters.
    let paused: Vec<(String, PathBuf)> = crate::db::SmolvmDb::open()?
        .list_vms()?
        .into_iter()
        .filter(|(_, record)| {
            matches!(
                record.state,
                crate::config::RecordState::Paused | crate::config::RecordState::Pausing
            )
        })
        .map(|(machine, _)| {
            let dir = crate::agent::vm_data_dir(&machine);
            (machine, dir)
        })
        .collect();
    if let Some(machine) = paused_holder(&stored, &paused) {
        return Err(Error::agent(
            "storage volume",
            format!(
                "deleting volume '{stored}': it is attached to the paused machine '{machine}', whose saved memory is of it; resume or delete the machine first"
            ),
        ));
    }
    let volume = StorageVolume::new(&stored, Some(&default_daemon_dir()), None)?;
    ensure_daemon(&volume.daemon_dir)?;
    Ok(volume.client().delete(&stored)?)
}

/// The first of these paused machines (each with its data directory) that
/// mounts the volume stored as `stored`.
fn paused_holder(stored: &str, paused: &[(String, PathBuf)]) -> Option<String> {
    paused
        .iter()
        .find(|(_, dir)| {
            recorded_mounts(dir)
                .unwrap_or_default()
                .iter()
                .any(|mount| mount.volume.name == stored)
        })
        .map(|(machine, _)| machine.clone())
}

/// The namespace a stored volume name is in. A volume in no namespace may have
/// a dot in its name: what stands before it is then no namespace, and the key
/// command is not asked for its key.
fn namespace_of_stored(name: &str) -> Option<&str> {
    let (namespace, _) = name.split_once('.')?;
    is_namespace(namespace).then_some(namespace)
}

/// The key file a stored volume name's namespace has on this host, if the
/// name is in a namespace that has one: for a volume named by a checkpoint or
/// a pack, which says the stored name and not how it was given.
fn key_of_stored(name: &str) -> Option<PathBuf> {
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let namespace = namespace_of_stored(name)?;
    let dir = settings.volumes.key_dir?;
    // With a key command the key is the same wherever it is asked for, and a
    // host that has not had this namespace before can have it now. Without
    // one, only a key already here is the namespace's: one made now would
    // not be.
    if let Some(command) = settings.volumes.key_command.as_deref() {
        return namespace_key(&dir, namespace, Some(command)).ok();
    }
    let path = dir.join(format!("{namespace}.key"));
    path.is_file().then_some(path)
}

/// Whether the machine mounts any volume.
pub fn on_volumes(vm_dir: &Path) -> bool {
    recorded_mounts(vm_dir).is_ok_and(|mounts| !mounts.is_empty())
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
                "machine '{machine}' mounts mighty volumes, and {operation} is not available for such machines yet"
            ),
        ));
    }
    Ok(())
}

/// Before a launch opens the machine's disks: attach each volume it mounts.
/// Does nothing for a machine with none.
pub fn prepare_for_launch(vm_dir: &Path) -> Result<()> {
    prepare_mounts(vm_dir)
}

/// A filesystem tool of the host, by the place it is at: these live in the
/// system directories, which a service's or an ordinary user's PATH often
/// leaves out, and a volume served as a block device was refused for it
/// ("blkid could not run on this host") where the tool was installed.
pub(crate) fn host_tool(name: &str) -> PathBuf {
    ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Give a volume a filesystem if it holds none. A volume that holds one (the
/// machine moved here from another node, or the volume was used before) is
/// left as it is. Only a probe that ran and found nothing counts as blank: a
/// probe that could not run or could not read the device formats nothing.
pub(crate) fn format_if_blank(device: &Path, filesystem: Filesystem) -> Result<()> {
    let fail = |what: String| Error::agent("storage volume", what);
    if !is_blank(device)? {
        return Ok(());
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
    let made = std::process::Command::new(host_tool(mkfs))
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

/// Whether a volume's device holds no filesystem. Only a probe that ran and
/// found nothing says so: one that could not run or could not read the device
/// is an error, and nothing is written on the strength of it.
fn is_blank(device: &Path) -> Result<bool> {
    let fail = |what: String| Error::agent("storage volume", what);
    let probe = std::process::Command::new(host_tool("blkid"))
        .args(["-p", "-o", "value", "-s", "TYPE"])
        .arg(device)
        .output()
        .map_err(|e| fail(format!("blkid could not run on this host: {e}")))?;
    match probe.status.code() {
        Some(0) => Ok(false),
        // blkid's own code for "nothing recognised on the device".
        Some(2) => Ok(true),
        _ => Err(fail(format!(
            "could not tell whether {} holds a filesystem, so it was not written: {}",
            device.display(),
            String::from_utf8_lossy(&probe.stderr).trim()
        ))),
    }
}

/// Give a blank volume that is to be a machine's storage disk what the
/// machine's storage disk file holds: the filesystem every storage disk
/// starts from and, when the host had the machine's image ready, the image.
/// The machine then starts as one on a file does, without fetching its image
/// again. A volume that holds a filesystem is left as it is. Where there is
/// no such file, or it cannot be copied, the volume is given an empty
/// filesystem and the guest fetches the image as for any new disk; so is one
/// that is to be xfs, which the file is not.
fn fill_storage_disk_if_blank(vm_dir: &Path, device: &Path, filesystem: Filesystem) -> Result<()> {
    if !is_blank(device)? {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if filesystem == Filesystem::Ext4 {
        let (file, _) =
            crate::agent::resolve_disk_image(vm_dir, crate::data::storage::STORAGE_DISK_FILENAME);
        if file.is_file() {
            match crate::agent::fork::copy_onto(&file, device) {
                Ok(()) if !is_blank(device)? => return Ok(()),
                Ok(()) => {}
                Err(error) => {
                    tracing::warn!(%error, device = %device.display(), "the storage disk's file was not copied onto its volume; formatting it empty");
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = vm_dir;
    format_if_blank(device, filesystem)
}

/// The namespace of the volumes that hold images' disks, ready to start from:
/// the engine's own, which no caller can name a volume in. The disk of an image
/// the host itself can pull is not encrypted with any account's key, so a
/// volume of any account can be a clone of it. The disk of an image pulled
/// with an account's own credentials is that account's: named for its
/// namespace, encrypted with its key, and cloned for its volumes only
/// ([`crate::image_seed::SharedDisk`]).
pub(crate) const IMAGE_NAMESPACE: &str = "imagedisk";

/// The most images whose disks wait to be stored at once. One past it is
/// stored when a later machine starts from it.
const MOST_STORING: usize = 16;

/// Whether this process stores images' disks: only one that lives on
/// (`smolvm serve`), since it is done beside the starts and takes seconds.
static STORES_IMAGE_DISKS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Held while an image's disk is stored: one at a time on a host.
static STORING_ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The image disks being stored or waiting to be.
static STORING: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Store the disks of images that machines on volumes start from, beside the
/// starts (`smolvm serve`).
pub fn store_image_disks_in_background() {
    STORES_IMAGE_DISKS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Make the storage volume of a machine that has never started a clone of its
/// image's disk, where the store has that disk and does not have the volume.
/// The machine then starts on its image with nothing copied, and the store
/// keeps the image once for all of them. Best-effort: a volume this did not
/// make is made and filled as before.
fn clone_image_disk(
    vm_dir: &Path,
    volume: &StorageVolume,
    image: impl FnOnce() -> Option<crate::image_seed::SharedDisk>,
) -> ImageDisk {
    // Once for a machine, and kept where the machine's own process cannot
    // write: after its first start its disk file is not to be believed.
    let tried = records_dir(vm_dir).join(IMAGE_DISK_TRIED);
    if tried.exists() {
        return ImageDisk::NotUsed;
    }
    let image = image();
    if let Err(error) = std::fs::write(&tried, b"") {
        tracing::debug!(%error, "could not note the first start");
        return ImageDisk::NotUsed;
    }
    let Some(image) = image else {
        return ImageDisk::NotUsed;
    };
    match clone_onto(volume, &image.volume, image.size_gib) {
        Ok(true) => ImageDisk::Cloned,
        Ok(false) => ImageDisk::NotUsed,
        Err(error) if lacks(&error, &image.volume) => ImageDisk::Lacking(image),
        Err(error) => {
            tracing::debug!(volume = %volume.name, %error, "storage volume not cloned from its image's disk");
            ImageDisk::NotUsed
        }
    }
}

/// Make `volume` a clone of the image's disk `image`, which is `size_gib`
/// large. Whether the clone is as large as the volume is to be.
fn clone_onto(volume: &StorageVolume, image: &str, size_gib: u64) -> std::io::Result<bool> {
    let started = std::time::Instant::now();
    let client = volume.client();
    let whole = match volume.size_gib.filter(|gib| *gib > size_gib) {
        Some(gib) => {
            let made = client.clone_volume_at_size(image, &volume.name, gib)?;
            if !made {
                client.clone_volume(image, None, &volume.name)?;
            }
            made
        }
        None => {
            client.clone_volume(image, None, &volume.name)?;
            true
        }
    };
    tracing::info!(
        volume = %volume.name,
        image,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "storage volume cloned from its image's disk"
    );
    Ok(whole)
}

/// Start the machine in `vm_dir`, which has never started, on its image's disk
/// in the store, so that this host need not have the image. `image` names that
/// disk and its size for the account the machine's volume belongs to; the
/// caller has made sure the machine may have the image. `false` when the
/// machine's storage disk is no volume or the store does not have the image:
/// the machine is then as it was.
pub(crate) fn start_on_stored_image(
    vm_dir: &Path,
    image: impl FnOnce(Option<crate::image_seed::Account>) -> Option<(String, u64)>,
) -> bool {
    let Ok(mounts) = recorded_mounts(vm_dir) else {
        return false;
    };
    let Some(volume) = mounts
        .iter()
        .find(|mount| mount.is_storage_disk())
        .map(|mount| &mount.volume)
        .filter(|volume| volume.filesystem == Filesystem::Ext4 && volume.handoff.is_none())
    else {
        return false;
    };
    let Some((image, size_gib)) = image(account_of(volume)) else {
        return false;
    };
    let cloned = ensure_daemon(&volume.daemon_dir)
        .and_then(|()| hold(vm_dir, &volume.name))
        .and_then(|()| Ok(clone_onto(volume, &image, size_gib)?));
    match cloned {
        Ok(_) => {
            // What `clone_image_disk` would do at this start is done.
            if let Err(error) = std::fs::write(records_dir(vm_dir).join(IMAGE_DISK_TRIED), b"") {
                tracing::debug!(%error, "could not note the first start");
            }
            true
        }
        Err(error) => {
            tracing::debug!(volume = %volume.name, %image, %error, "the image's disk was not cloned from the store");
            release_hold(vm_dir, &volume.name);
            false
        }
    }
}

/// Beside a machine's records: its first start has looked for its image's disk.
const IMAGE_DISK_TRIED: &str = "image-disk";

/// What [`clone_image_disk`] did for a machine's storage volume.
#[derive(Debug, PartialEq, Eq)]
enum ImageDisk {
    /// Made the volume, at its full size: there is nothing left to ensure.
    Cloned,
    /// The store does not have this image's disk yet.
    Lacking(crate::image_seed::SharedDisk),
    /// The volume may be missing, or smaller than it is to be.
    NotUsed,
}

/// Whether the store answered that it has no volume `name`.
fn lacks(error: &std::io::Error, name: &str) -> bool {
    error
        .to_string()
        .contains(&format!("no volume named {name}"))
}

/// The account whose own image disks `volume` may be a clone of: the one whose
/// namespace it is in. None where the key it is read with cannot be read here.
fn account_of(volume: &StorageVolume) -> Option<crate::image_seed::Account> {
    let namespace = namespace_of_stored(&volume.name)?.to_string();
    let key = volume
        .data_key_file()
        .map(std::fs::read)
        .transpose()
        .inspect_err(|error| tracing::debug!(%error, "could not read the account's key"))
        .ok()?;
    Some(crate::image_seed::Account { namespace, key })
}

/// Store an image's disk on a thread of its own, one image at a time.
/// `machine` is the volume that would have been a clone of it.
fn store_image_disk_later(image: crate::image_seed::SharedDisk, machine: &StorageVolume) {
    let storing = || STORING.lock().unwrap_or_else(|e| e.into_inner());
    if !STORES_IMAGE_DISKS.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    {
        let mut waiting = storing();
        if waiting.len() >= MOST_STORING || !waiting.insert(image.volume.clone()) {
            return;
        }
    }
    let name = image.volume.clone();
    let daemon_dir = machine.daemon_dir.clone();
    let key = machine.data_key_file().map(Path::to_path_buf);
    let spawned = std::thread::Builder::new()
        .name("store-image-disk".into())
        .spawn(move || {
            let _one = STORING_ONE.lock().unwrap_or_else(|e| e.into_inner());
            let started = std::time::Instant::now();
            match store_image_disk(&image, &daemon_dir, key.as_deref()) {
                Ok(()) => tracing::info!(
                    image = %image.volume,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "stored an image's disk"
                ),
                Err(error) => {
                    tracing::warn!(image = %image.volume, %error, "an image's disk was not stored; machines on volumes copy it");
                }
            }
            storing().remove(&image.volume);
        });
    if spawned.is_err() {
        storing().remove(&name);
    }
}

/// Whether this process keeps images' disks in a volume store that answers.
pub(crate) fn stores_image_disks() -> bool {
    STORES_IMAGE_DISKS.load(std::sync::atomic::Ordering::Relaxed)
        && Client::new(default_daemon_dir()).reachable()
}

/// Whether the store has the image's disk `name`.
pub(crate) fn image_disk_is_stored(name: &str) -> Result<bool> {
    Ok(Client::new(default_daemon_dir()).exists(name)?)
}

/// Store an image's disk now, if the store lacks it. For the disks every
/// account shares, which no account's key is for.
pub(crate) fn store_image_disk_now(image: &crate::image_seed::SharedDisk) -> Result<()> {
    let _one = STORING_ONE.lock().unwrap_or_else(|e| e.into_inner());
    if image_disk_is_stored(&image.volume)? {
        return Ok(());
    }
    store_image_disk(image, &default_daemon_dir(), None)
}

/// Fill a volume of this host's own from the seed and only then give the disk
/// its name, by a clone: a volume of that name is always whole, whatever ends
/// this halfway and however many hosts store the same image at once. An
/// account's own disk is encrypted with `key`, the one its volumes have.
fn store_image_disk(
    image: &crate::image_seed::SharedDisk,
    daemon_dir: &Path,
    key: Option<&Path>,
) -> Result<()> {
    use sha2::Digest;
    let mut host = [0_u8; 256];
    // SAFETY: the buffer is as large as the call is told.
    if unsafe { libc::gethostname(host.as_mut_ptr().cast(), host.len()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let host = hex::encode(&sha2::Sha256::digest(host)[..4]);
    let mut part = StorageVolume::new(
        &format!("{}.{host}", image.volume),
        Some(daemon_dir),
        Some(image.size_gib),
    )?
    .with_attach_flags(key.filter(|_| image.own), None, None)?;
    // Every start from the image reads these packs, the next one on this host
    // within seconds. The daemon keeps none of what it uploads unless told to,
    // and that start would fetch them from the store while it boots.
    part.attach_flags
        .extend(["--keep-mb".to_string(), (image.size_gib * 1024).to_string()]);
    let client = part.client();
    // What an earlier attempt left.
    client.delete(&part.name)?;
    let stored = (|| -> Result<()> {
        client.ensure(&part.name, part.size_gib)?;
        let filled = part
            .attach()
            .and_then(|device| crate::agent::fork::copy_onto(&image.seed, &device));
        let left = client.detach(&part.name);
        filled?;
        left?;
        match client.clone_volume(&part.name, None, &image.volume) {
            // Another host was first.
            Err(error) if !error.to_string().contains("exists") => Err(error.into()),
            _ => Ok(()),
        }
    })();
    let removed = client.delete(&part.name);
    stored?;
    removed?;
    // Evicted meanwhile: nothing here would delete the disk later.
    if !image.seed.exists() {
        client.delete(&image.volume)?;
    }
    Ok(())
}

/// Delete images' disks whose seeds this host evicted. The volumes cloned from
/// one keep what they share with it.
pub(crate) fn delete_image_disks(names: &[String]) {
    if names.is_empty() || !STORES_IMAGE_DISKS.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let dir = default_daemon_dir();
    if !dir.join("ctl.sock").exists() {
        return;
    }
    let client = Client::new(dir);
    for name in names {
        if let Err(error) = client.delete(name) {
            tracing::warn!(image = %name, %error, "an evicted image's disk was not deleted from the store");
        }
    }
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

pub use crate::volume_spec::STORAGE_DISK;

/// The name a machine on a storage volume keeps its workload's filesystem
/// under on that volume (`VmRecord::disk_overlay_owner`): the same for every
/// machine, since each has a volume of its own.
pub const DISK_OVERLAY_OWNER: &str = "disk";

impl Mount {
    /// Whether this is the machine's own storage disk and not a volume
    /// mounted at a path.
    pub fn is_storage_disk(&self) -> bool {
        self.target == STORAGE_DISK
    }
}

/// The volume to record as the machine's storage disk: `gib` large, which is
/// the size the machine sees. It is ext4, which is what a machine's storage
/// disk is, up to [`crate::storage::MAX_DISK_FILE_GIB`], and xfs beyond it.
///
/// With a log beyond this host set (`smolvm config volumes --storage-log`),
/// the volume is attached with it: a machine's storage disk holds what the
/// machine was told is safe, and a flush that has only reached this host's
/// disk is lost with the host.
pub fn as_storage_disk(volume: StorageVolume, gib: u64) -> Result<Mount> {
    let filesystem = if gib > crate::storage::MAX_DISK_FILE_GIB {
        Filesystem::Xfs
    } else {
        Filesystem::Ext4
    };
    let mut volume = StorageVolume {
        size_gib: Some(gib).filter(|gib| *gib > 0),
        ..volume
    }
    .with_filesystem(filesystem);
    let log = crate::settings::SmolSettings::load()
        .unwrap_or_default()
        .volumes
        .storage_log;
    if let Some(log) = log {
        check_log(&log)?;
        volume.attach_flags.extend(
            ["--sync", "peer", LOG_FLAG, log.as_str()]
                .into_iter()
                .map(str::to_string),
        );
    }
    Ok(Mount {
        volume,
        target: STORAGE_DISK.to_string(),
        read_only: false,
    })
}

/// The attach flag that names a volume's log beyond this host.
const LOG_FLAG: &str = "--peer";

/// The attach flag that names the file with the key of what a volume stores.
const DATA_KEY_FLAG: &str = "--data-key-file";

/// Refuse a log that is not one the engine takes: `zonal:BUCKET`,
/// `express:BUCKET` or `HOST:PORT`, one word.
pub fn check_log(log: &str) -> Result<()> {
    let plain = !log.is_empty()
        && log
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.'));
    let shaped = log
        .split_once(':')
        .is_some_and(|(kind, rest)| !kind.is_empty() && !rest.is_empty());
    if plain && shaped {
        return Ok(());
    }
    Err(Error::config(
        "storage log",
        format!("'{log}' is not a log: zonal:BUCKET, express:BUCKET or HOST:PORT"),
    ))
}

impl StorageVolume {
    /// The log beyond this host the volume is attached with, if it has one.
    fn log(&self) -> Option<&str> {
        self.flag(LOG_FLAG)
    }

    /// The file with the key the volume's data is encrypted with, if it is.
    fn data_key_file(&self) -> Option<&Path> {
        self.flag(DATA_KEY_FLAG).map(Path::new)
    }

    /// The value the volume is attached with for `name`.
    fn flag(&self, name: &str) -> Option<&str> {
        self.attach_flags
            .iter()
            .position(|flag| flag == name)
            .and_then(|at| self.attach_flags.get(at + 1))
            .map(String::as_str)
    }
}

/// The device of the volume that is the machine's storage disk, attached when
/// the launch began; `None` for a machine whose storage disk is a file.
pub fn storage_disk_device(vm_dir: &Path) -> Result<Option<PathBuf>> {
    let Some(mount) = recorded_mounts(vm_dir)?
        .into_iter()
        .find(Mount::is_storage_disk)
    else {
        return Ok(None);
    };
    match mount.volume.served()? {
        Served::Device(device) => Ok(Some(device)),
        Served::Socket(_) => Err(Error::agent(
            "storage volume",
            format!(
                "this host cannot use volume '{}' as the machine disk. Choose a host that supports block devices.",
                mount.volume.name
            ),
        )),
    }
}

/// Whether the machine's storage disk is a volume.
pub fn storage_disk_on_volume(vm_dir: &Path) -> bool {
    recorded_mounts(vm_dir).is_ok_and(|mounts| mounts.iter().any(Mount::is_storage_disk))
}

/// A new machine's storage volume, made and attached while the machine's create
/// was still fetching what it runs, so that its first start finds it ready.
/// Given to the machine with [`Self::keep`], or taken back with
/// [`Self::discard`] when the create ends without a machine to have it.
#[must_use]
pub struct EarlyDisk {
    volume: StorageVolume,
}

impl EarlyDisk {
    /// Make and attach the volume of `mount`, empty. `None` when the store has
    /// the volume already (it is then a machine's that moves here, and its start
    /// takes it), when this host's daemon is not answering, or when any of it
    /// fails: the start does then what is left to do, and says what is wrong.
    pub fn make(mount: &Mount) -> Option<Self> {
        let volume = &mount.volume;
        let client = volume.client();
        let started = std::time::Instant::now();
        // A daemon that is being restarted is waited for by the create itself.
        if !client.reachable() || client.exists(&volume.name).unwrap_or(true) {
            return None;
        }
        if let Err(error) = client.ensure(&volume.name, volume.size_gib) {
            tracing::debug!(volume = %volume.name, %error, "storage volume not made ahead of its start");
            return None;
        }
        // Refused when another host has attached it since: it is theirs.
        if let Err(error) = volume.attach_served(true) {
            tracing::debug!(volume = %volume.name, %error, "storage volume not attached ahead of its start");
            return None;
        }
        tracing::info!(
            volume = %volume.name,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "storage volume made ahead of its start"
        );
        Some(Self {
            volume: volume.clone(),
        })
    }

    /// The machine in `vm_dir`, whose mounts are recorded, has the volume: it
    /// is released when the machine stops or is deleted.
    pub fn keep(self, vm_dir: &Path) -> Result<()> {
        hold(vm_dir, &self.volume.name)
    }

    /// Nothing will use the volume: release it and delete it.
    pub fn discard(self) {
        self.volume.detach();
        if let Err(error) = self.volume.client().delete(&self.volume.name) {
            tracing::warn!(volume = %self.volume.name, %error, "a storage volume made for a machine that was not created was not deleted");
        }
    }
}

/// Whether the storage disk among `mounts` is a volume the store has already,
/// as a machine's is when it moves to this host. Its image is on it, so the
/// host need not fetch one for it. `false` when the store cannot say.
pub fn storage_disk_is_stored(mounts: &[Mount]) -> bool {
    mounts
        .iter()
        .find(|mount| mount.is_storage_disk())
        .is_some_and(|mount| {
            mount
                .volume
                .client()
                .exists(&mount.volume.name)
                .unwrap_or(false)
        })
}

/// Make the storage disk of the stopped machine in `vm_dir` `gib` large, when
/// it is a volume: its next start grows the volume, and the guest its
/// filesystem. `false` for a machine whose storage disk is a file.
pub fn grow_storage_disk(vm_dir: &Path, gib: u64) -> Result<bool> {
    let mut mounts = recorded_mounts(vm_dir)?;
    let Some(disk) = mounts.iter_mut().find(|mount| mount.is_storage_disk()) else {
        crate::storage::check_disk_file_size(gib)?;
        return Ok(false);
    };
    if gib > crate::storage::MAX_DISK_FILE_GIB && disk.volume.filesystem == Filesystem::Ext4 {
        return Err(Error::config(
            "resize storage disk",
            format!(
                "this machine's disk was made as ext4, which holds at most {} GiB; create a machine with a larger disk instead",
                crate::storage::MAX_DISK_FILE_GIB
            ),
        ));
    }
    disk.volume.size_gib = Some(gib);
    record_mounts(vm_dir, &mounts)?;
    Ok(true)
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

/// Record the volumes the machine in `vm_dir` mounts.
pub fn record_mounts(vm_dir: &Path, mounts: &[Mount]) -> Result<()> {
    // The record is a line a volume with tabs between its fields, so nothing
    // that goes into one may hold either: a field that did would be read
    // back as another field, or as another volume. Each caller checks what
    // it was given; this is for the caller that did not.
    for mount in mounts {
        if !mount.is_storage_disk() {
            check_target(&mount.target)?;
        }
        let dir = mount.volume.daemon_dir.to_string_lossy();
        let whole = |field: &str| !field.chars().any(|c| c == '\t' || c == '\n' || c == '\r');
        if !whole(&dir) || !mount.volume.attach_flags.iter().all(|flag| whole(flag)) {
            return Err(Error::config(
                "storage volume",
                format!(
                    "volume '{}' cannot be recorded: its engine directory or one of its attach flags holds a tab or a line break",
                    mount.volume.name
                ),
            ));
        }
    }
    let text: String = mounts
        .iter()
        .map(|m| {
            format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}{}\n",
                m.volume.name,
                m.volume.daemon_dir.display(),
                m.volume
                    .size_gib
                    .map(|gib| gib.to_string())
                    .unwrap_or_default(),
                m.volume.attach_flags.join(" "),
                m.volume.filesystem.name(),
                m.target,
                if m.read_only { "ro" } else { "rw" },
                m.volume
                    .handoff
                    .map(|(id, g)| format!("\t{id}\t{g}"))
                    .unwrap_or_default()
            )
        })
        .collect();
    // Consuming a handoff rewrites an existing record. Never expose a torn
    // record as a machine with fewer disks.
    let dir = ensure_records_dir(vm_dir)?;
    let mut pending = tempfile::NamedTempFile::new_in(&dir)?;
    pending.write_all(text.as_bytes())?;
    pending.as_file().sync_all()?;
    pending
        .persist(dir.join(MOUNTS_FILE))
        .map_err(|e| e.error)?;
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
            let (fields, handoff) = match fields.as_slice() {
                [base @ .., id, g] if base.len() == 7 => {
                    let bad =
                        || Error::agent("storage volume", "invalid disk identity".to_string());
                    (
                        base,
                        Some((
                            id.parse().map_err(|_| bad())?,
                            g.parse().map_err(|_| bad())?,
                        )),
                    )
                }
                base => (base, None),
            };
            let [name, dir, size, flags, filesystem, target, mode] = fields[..] else {
                return Err(Error::agent(
                    "storage volume",
                    "a machine's record of its volumes is damaged".to_string(),
                ));
            };
            let mut volume = StorageVolume::new(name, Some(Path::new(dir)), size.parse().ok())?
                .with_filesystem(filesystem.parse()?);
            volume.handoff = handoff;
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
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // One taker at a time. Two machines started together each found no
    // holder and each wrote itself; the engine refused the second attach as
    // already attached, which is also what a machine that exited without a
    // stop is told, and so both were given the one device. No volume's name
    // begins with a dot, so the lock is no volume's holder.
    let lock = std::fs::File::create(file.with_file_name(".lock"))?;
    // SAFETY: a valid descriptor, held until this function returns.
    if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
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
    let mut mounts = recorded_mounts(vm_dir)?;
    for mount in &mounts {
        // Before the volume is taken: a machine that cannot reach a daemon
        // has taken nothing, and has nothing to give back when it is deleted.
        ensure_daemon(&mount.volume.daemon_dir)?;
        hold(vm_dir, &mount.volume.name)?;
        if let Err(error) = prepare_mount(vm_dir, mount, take) {
            // It has not been attached for this machine, so the machine does
            // not have it.
            release_hold(vm_dir, &mount.volume.name);
            return Err(error);
        }
    }
    if mounts.iter().any(|m| m.volume.handoff.is_some()) {
        for mount in &mut mounts {
            mount.volume.handoff = None;
        }
        record_mounts(vm_dir, &mounts)?;
    }
    Ok(())
}

fn prepare_mount(vm_dir: &Path, mount: &Mount, take: bool) -> Result<()> {
    let mut unstored = None;
    {
        let attached = if let Some(expected) = mount.volume.handoff {
            // SAFETY: geteuid has no preconditions.
            let uid = unsafe { libc::geteuid() };
            mount.volume.client().attach_moved(
                &mount.volume.name,
                &mount.volume.attach_flags,
                uid,
                expected,
            )?
        } else {
            // Also when the volume may be taken from another host: the control
            // plane says so of every start, a machine's first among them, and
            // a volume that is there already is not cloned over.
            // An image's disk is ext4, so a disk too large for that starts empty.
            let mut there = false;
            if mount.is_storage_disk() && mount.volume.filesystem == Filesystem::Ext4 {
                match clone_image_disk(vm_dir, &mount.volume, || {
                    crate::image_seed::shared_disk_of(vm_dir, account_of(&mount.volume))
                }) {
                    ImageDisk::Cloned => there = true,
                    ImageDisk::Lacking(image) => unstored = Some(image),
                    ImageDisk::NotUsed => {}
                }
            }
            if !there {
                mount
                    .volume
                    .client()
                    .ensure(&mount.volume.name, mount.volume.size_gib)?;
            }
            // Taken from a host that is gone: what that host left in the
            // volume's log is played first, which is what the log is for. The
            // flag is for this one attach and is not kept.
            match mount.volume.log().filter(|_| take) {
                Some(log) => {
                    let mut taking = mount.volume.clone();
                    taking
                        .attach_flags
                        .extend(["--recover-from".to_string(), log.to_string()]);
                    taking.attach_served(false)?
                }
                None => mount.volume.attach_served(!take)?,
            }
        };
        match attached {
            // A moved disk already contains the guest's live filesystem.
            Served::Device(_) if mount.volume.handoff.is_some() => {}
            Served::Device(device) => {
                // Reading and writing the device waits on the daemon as a
                // request to it does, so it is counted as one.
                let _in_flight = mighty_sdk::in_flight()?;
                if mount.is_storage_disk() {
                    fill_storage_disk_if_blank(vm_dir, &device, mount.volume.filesystem)?;
                } else if !mount.read_only {
                    format_if_blank(&device, mount.volume.filesystem)?;
                }
            }
            // The VMM finds the volume by a descriptor beside the disk's
            // path. Written at every launch from the machine's records: the
            // machine's directory is the machine's to write.
            Served::Socket(socket) => {
                let disk = socket_disk_path(vm_dir, &mount.volume.name);
                // Never through a link: the machine's VMM can leave one at
                // either name, and this is written by the engine's own user,
                // which on a worker is root.
                crate::nofollow::replace_file(&disk, b"", 0o644)?;
                let descriptor = serde_json::json!({
                    "version": 1,
                    "socket": socket,
                    "export": mount.volume.name,
                });
                crate::nofollow::replace_file(
                    Path::new(&format!("{}.nbd", disk.display())),
                    descriptor.to_string().as_bytes(),
                    0o644,
                )?;
            }
        }
    }
    if let Some(image) = unstored {
        store_image_disk_later(image, &mount.volume);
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

/// Whether this host may keep volumes in `store`, asked of the engine
/// (`mighty check`), which creates, reads and lists one small object there.
/// `Ok(true)` when it may; `Ok(false)` when it could not be asked (an engine
/// that predates the question); an error carrying the engine's own words when
/// it may not, which name what to grant and to whom. A bucket made a minute
/// ago gives a host nothing until it is granted, and this is where that is
/// found: not at a machine's first start, as a store's refusal of one object.
pub fn check_store(settings: &crate::settings::SmolSettings, store: &str) -> Result<bool> {
    let engine = engine_binary(settings)?;
    let output = std::process::Command::new(&engine)
        .arg("check")
        .envs(store_environment(store)?)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::config("volume store", format!("running {}: {e}", engine.display())))?;
    if output.status.success() {
        return Ok(true);
    }
    let said = String::from_utf8_lossy(&output.stderr);
    let said = said.trim().trim_start_matches("Error: ");
    if said.starts_with("usage: mighty") {
        return Ok(false);
    }
    Err(Error::config("volume store", said.to_string()))
}

pub use mighty_sdk::NamespaceUsage;

/// What each namespace keeps in this host's volume store, asked of the engine
/// (`mighty usage --by-namespace`). A clone adds only what it changed, and what
/// a deleted volume left to its clones is counted while they need it. The
/// store is one for every host that names it, so this is the same answer on
/// each of them: ask one host, not all.
pub fn usage_by_namespace() -> Result<Vec<NamespaceUsage>> {
    let dir = default_daemon_dir();
    ensure_daemon(&dir)?;
    Client::new(dir)
        .usage_by_namespace()
        .map_err(|e| Error::agent("volume store", e.to_string()))
}

/// What this host's volume engine says of itself when asked for its metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineReport {
    /// Whether the engine answered at all. One that does not serves no volume
    /// here, though the store may be reachable and its usage readable.
    pub answered: bool,
    /// Seconds since the store's collector last finished a run. `None` when
    /// the engine does not say: the store has never been collected, or the
    /// engine predates the metric (or did not answer).
    pub collector_age_seconds: Option<u64>,
}

/// Ask this host's volume engine for its metrics and read from them when the
/// store was last collected. A store nobody collects only grows (what deleted
/// volumes and overwritten data leave stays, and is paid for), and nothing
/// fails when the collector is missing: production ran without one from the
/// first volume to 2026-12-07. This is what lets whoever asks a host what the
/// store holds also see that the store is being kept, and that the engine
/// that serves it here is up.
pub fn engine_report() -> EngineReport {
    let age = Client::new(default_daemon_dir()).collector_age();
    EngineReport {
        answered: age.is_ok(),
        collector_age_seconds: age.ok().flatten(),
    }
}

/// [`check_store`] where an engine is installed; `None` where none is, and
/// the store is then kept unasked: a host may be told its store before its
/// engine arrives.
pub fn check_store_if_engine(
    settings: &crate::settings::SmolSettings,
    store: &str,
) -> Result<Option<Option<bool>>> {
    if engine_binary(settings).is_err() {
        return Ok(Some(None));
    }
    check_store(settings, store).map(|asked| Some(Some(asked)))
}

/// Have a volume daemon running in `dir`, starting one if none answers there
/// and this user's settings name a store for it. A host that runs the daemon
/// itself names none, and its daemon is waited for while it is restarted: this
/// can block for [`mighty_sdk::RESTART_WAIT`].
/// A daemon started here serves volumes over sockets and runs as this user:
/// it asks nothing of the host's kernel. It is left running, for the next
/// machine and for what it has yet to send to the store.
pub fn ensure_daemon(dir: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let client = Client::new(dir);
    let answers = || client.reachable();
    if answers() {
        return Ok(());
    }
    let fail = |what: String| Error::agent("volume daemon", what);
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let Some(store) = settings.volumes.store.clone() else {
        // The host runs the daemon itself (a service). One that had its
        // directory made is being restarted: waited for, and not mistaken for
        // a host without volumes.
        if dir.is_dir() {
            if client.reachable_after_restart()? {
                return Ok(());
            }
            return Err(fail(format!(
                "this host's volume daemon in {} does not answer; try again",
                dir.display()
            )));
        }
        return Err(Error::config(
            "volume store",
            "Persistent storage is unavailable on this host. Use a Linux host with named volumes enabled, or mount a local directory with `-v ./data:/work`.",
        ));
    };
    let environment = store_environment(&store)?;
    let engine = engine_binary(&settings)?;
    // Before a daemon is started for it: a store this host was never given
    // is refused here, with what to grant, and not when a volume is made.
    check_store(&settings, &store)?;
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
        // The storage disk is attached in the storage disk's place.
        .filter(|mount| !mount.is_storage_disk())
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
                        "the isolated machine cannot access volume '{}' on this host. Choose a host that supports block devices.",
                        mount.volume.name
                    ),
                ))
            }
        }
    }
    Ok(())
}

/// Where a frozen source's record of the snapshot its branches clone is kept.
fn branch_snapshot_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("branch-snapshot")
}

/// Where a machine's record of the volumes cloned for it is kept.
fn owned_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("owned")
}

/// Where the record is kept of the volumes cloned for a machine under names its
/// caller gave: the caller's to delete once the machine runs, and only a
/// branch that never came up takes them with it ([`discard_branch`]).
fn callers_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("callers")
}

/// The most machines with volumes this host stops or deletes at once. Each
/// holds one of the host's shared blocking threads until the volume daemon has
/// released its volumes, and a daemon that has stalled releases none: 600
/// deletes at once with the daemon stopped took every thread, and the host
/// answered nothing for a machine that had no volume until the daemon came
/// back. The ones past the bound wait here, holding no thread.
pub const MAX_RELEASING: usize = 64;

static RELEASING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_RELEASING);

/// Whether the machine in `vm_dir` has a volume to release.
fn has_volumes(vm_dir: &Path) -> bool {
    records_dir(vm_dir).join(MOUNTS_FILE).exists() || owned_file(vm_dir).exists()
}

/// A turn to stop or delete the machine in `vm_dir`, held until dropped. A
/// machine with no volume has nothing to wait for and gets `None`.
pub async fn releasing(vm_dir: &Path) -> Option<tokio::sync::SemaphorePermit<'static>> {
    if !has_volumes(vm_dir) {
        return None;
    }
    RELEASING.acquire().await.ok()
}

/// Where a machine's record of what its clones were first cloned from is kept.
fn origins_file(vm_dir: &Path) -> PathBuf {
    records_dir(vm_dir).join("origins")
}

/// For each volume cloned for the machine in `vm_dir`, the volume the line of
/// clones began with: `clone<TAB>origin` to a line.
fn recorded_origins(vm_dir: &Path) -> std::collections::HashMap<String, String> {
    std::fs::read_to_string(origins_file(vm_dir))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(clone, origin)| (clone.to_string(), origin.to_string()))
        .collect()
}

/// The name of the clone of `volume` made for `machine`: `<origin>.<machine>`,
/// where the origin is the volume the line of clones began with. A clone of a
/// clone is named after that first volume and not after the clone: a branch of
/// a branch (and every branch through a copy of its source on another node)
/// otherwise carried each machine's name before it, and the third name passed
/// the 128 bytes a volume's name may have, so the branch was refused
/// (2026-12-07, the first branch of a source with a volume through a copy).
fn clone_name(
    volume: &str,
    machine: &str,
    origins: &std::collections::HashMap<String, String>,
) -> (String, String) {
    let origin = origins.get(volume).map_or(volume, String::as_str);
    let name = format!("{origin}.{machine}");
    if name.len() <= VOLUME_NAME_MAX {
        return (name, origin.to_string());
    }
    // Still too long: a machine restored on another host from a checkpoint of
    // a branch has no record to read, only the clone's name. Its namespace
    // stays as it is (a volume is held to its namespace by that prefix) and
    // the rest is told apart by a digest of the whole name.
    use sha2::Digest;
    let digest = hex::encode(&sha2::Sha256::digest(origin.as_bytes())[..8]);
    let short = match origin.split_once('.') {
        Some((namespace, _)) => format!("{namespace}.c{digest}.{machine}"),
        None => format!("c{digest}.{machine}"),
    };
    (short, origin.to_string())
}

/// Snapshot each volume of a source just frozen for its branches. The source
/// writes nothing from here on, so the snapshot is its volumes as the capture
/// of its memory knows them; a snapshot waits for what the volume has not
/// yet sent to the store.
pub fn snapshot_for_branches(source_dir: &Path) -> Result<()> {
    let mounts = recorded_mounts(source_dir)?;
    if mounts.is_empty() {
        return Ok(());
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let snapshot = format!("branch-{nanos:x}");
    for mount in &mounts {
        Client::new(&mount.volume.daemon_dir)
            .snapshot(&mount.volume.name, &snapshot)
            .map_err(|e| {
                Error::agent(
                    "branching",
                    format!("snapshotting volume '{}': {e}", mount.volume.name),
                )
            })?;
    }
    std::fs::write(branch_snapshot_file(source_dir), &snapshot)?;
    Ok(())
}

/// A machine to give clones of another's volumes to.
pub(crate) struct CloneTarget<'a> {
    /// Its data directory.
    pub vm_dir: PathBuf,
    /// Its name, which the clones made for it are named after.
    pub machine: &'a str,
    /// The names its caller keeps some of the clones under instead
    /// ([`branch_volume_names`]). Those are the caller's: deleting the machine
    /// leaves them in the store.
    pub names: BranchVolumeNames,
}

/// Where a branch has a volume to the name its caller gives that volume.
pub type BranchVolumeNames = std::collections::BTreeMap<String, String>;

/// What a branch request says of its volumes (guest path to name, `/` for the
/// machine's own disk) as the engine keeps it: each name in the namespace of
/// the source's volume there, so a request reaches no other namespace. A path
/// where the source has no volume is refused.
pub fn branch_volume_names(
    source_dir: &Path,
    asked: &BranchVolumeNames,
) -> Result<BranchVolumeNames> {
    if asked.is_empty() {
        return Ok(BranchVolumeNames::new());
    }
    let mounts = recorded_mounts(source_dir)?;
    asked
        .iter()
        .map(|(path, name)| {
            let target = if path == "/" { STORAGE_DISK } else { path };
            let mount = mounts
                .iter()
                .find(|mount| mount.target == target)
                .ok_or_else(|| {
                    Error::config(
                        "branch volume names",
                        format!("the source has no volume at '{path}'"),
                    )
                })?;
            let stored = match mount.volume.name.split_once('.') {
                Some((namespace, _)) if is_namespace(namespace) => format!("{namespace}.{name}"),
                _ => name.clone(),
            };
            StorageVolume::new(&stored, None, None)?;
            Ok((target.to_string(), stored))
        })
        .collect()
}

/// Clone one branch from its source's frozen volume snapshot.
pub fn clone_for_branch(source_dir: &Path, clone_dir: &Path, clone: &str) -> Result<()> {
    let target = CloneTarget {
        vm_dir: clone_dir.to_path_buf(),
        machine: clone,
        names: BranchVolumeNames::new(),
    };
    clone_for_branches(source_dir, &[target]).map(|_| ())
}

/// Clone the frozen source once per target. All target startup locks must
/// be held. Records live outside the VM directories, so prepare these before
/// publishing any machine to the database.
pub(crate) fn clone_for_branches(source_dir: &Path, targets: &[CloneTarget]) -> Result<bool> {
    let mounts = recorded_mounts(source_dir)?;
    if mounts.is_empty() {
        return Ok(false);
    }
    let fail = |what: String| Error::agent("branching", what);
    let snapshot = std::fs::read_to_string(branch_snapshot_file(source_dir)).map_err(|_| {
        fail("the source's volumes were not snapshotted when it was frozen".to_string())
    })?;
    let snapshot = snapshot.trim().to_string();
    clone_mounts(
        mounts
            .into_iter()
            .map(|mount| (mount, snapshot.clone()))
            .collect(),
        targets,
        "branching",
        &recorded_origins(source_dir),
    )?;
    Ok(true)
}

/// Run a clone, and once more when the daemon answers that it took too long and
/// was undone. One request the store leaves unanswered is enough for that, and
/// the next clone takes its usual fraction of a second. Only that answer says
/// nothing was created: any other failure may have left something, so it stands.
fn again_if_undone<T>(mut clone: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    match clone() {
        Err(error) if error.to_string().contains("nothing was created, try again") => {
            tracing::warn!(%error, "cloning again");
            clone()
        }
        done => done,
    }
}

fn clone_mounts(
    sources: Vec<(Mount, String)>,
    targets: &[CloneTarget],
    operation: &str,
    origins: &std::collections::HashMap<String, String>,
) -> Result<()> {
    let started = std::time::Instant::now();
    let mut mounted = vec![Vec::new(); targets.len()];
    let mut created = Vec::new();
    let mut recorded = 0;
    let made = (|| -> Result<()> {
        for (mount, snapshot) in &sources {
            let dir = &mount.volume.daemon_dir;
            let source = &mount.volume.name;
            let client = Client::new(dir);
            ensure_daemon(dir)?;
            let fail = |error: std::io::Error| {
                Error::agent(
                    operation.to_string(),
                    format!("cloning volume '{source}' at '{snapshot}': {error}"),
                )
            };
            let mut batch = !snapshot.is_empty();
            for (group, rows) in targets.chunks(32).zip(mounted.chunks_mut(32)) {
                let mut names = Vec::with_capacity(group.len());
                for (target, row) in group.iter().zip(rows) {
                    let named = target.names.get(&mount.target);
                    let (name, origin) = match named {
                        // A line of clones of its own: what is cloned from it
                        // is named after it.
                        Some(name) => (name.clone(), name.clone()),
                        None => clone_name(source, target.machine, origins),
                    };
                    let mut child = mount.clone();
                    child.volume = StorageVolume::new(&name, Some(dir), mount.volume.size_gib)?
                        .with_filesystem(mount.volume.filesystem);
                    child
                        .volume
                        .attach_flags
                        .clone_from(&mount.volume.attach_flags);
                    row.push((child, origin, named.is_some()));
                    names.push(name);
                }
                if batch && names.len() > 1 {
                    batch = again_if_undone(|| client.clone_batch(source, snapshot, &names))
                        .map_err(fail)?;
                    if batch {
                        created.extend(names.into_iter().map(|name| (dir, name)));
                        continue;
                    }
                }
                for name in names {
                    let at = (!snapshot.is_empty()).then_some(snapshot.as_str());
                    again_if_undone(|| client.clone_volume(source, at, &name)).map_err(fail)?;
                    created.push((dir, name));
                }
            }
        }
        for (target, row) in targets.iter().zip(mounted) {
            let vm_dir = &target.vm_dir;
            let mut owned = Vec::new();
            let mut callers = Vec::new();
            let mut began = Vec::new();
            let mut mounts = Vec::new();
            for (mount, origin, named) in row {
                let name = &mount.volume.name;
                if named {
                    callers.push(name.clone());
                } else {
                    owned.push(name.clone());
                }
                began.push(format!("{name}\t{origin}"));
                mounts.push(mount);
            }
            recorded += 1;
            ensure_records_dir(vm_dir)?;
            std::fs::write(owned_file(vm_dir), owned.join("\n"))?;
            if !callers.is_empty() {
                std::fs::write(callers_file(vm_dir), callers.join("\n"))?;
            }
            std::fs::write(origins_file(vm_dir), began.join("\n"))?;
            record_mounts(vm_dir, &mounts)?;
        }
        Ok(())
    })();
    if made.is_err() {
        // Only acknowledged groups belong to us. A rejected group may
        // include an unrelated existing volume with a colliding name.
        for (dir, name) in created {
            if let Err(error) = Client::new(dir).delete(&name) {
                tracing::warn!(%name, %error, "could not roll back cloned volume");
            }
        }
        for target in &targets[..recorded] {
            forget(&target.vm_dir);
        }
    }
    tracing::debug!(
        targets = targets.len(),
        volumes = sources.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "volume clone preparation"
    );
    made
}

/// Snapshot each volume the machine mounts, for a checkpoint of it. Call
/// while the machine is held paused with its devices drained: the snapshot
/// is then its volumes as the checkpoint's memory knows them.
pub fn snapshot_for_checkpoint(
    vm_dir: &Path,
) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    let mounts = recorded_mounts(vm_dir)?;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let snapshot = format!("checkpoint-{nanos:x}");
    let mut volumes = Vec::new();
    for mount in mounts {
        Client::new(&mount.volume.daemon_dir)
            .snapshot(&mount.volume.name, &snapshot)
            .map_err(|e| {
                Error::agent(
                    "checkpoint machine",
                    format!("snapshotting volume '{}': {e}", mount.volume.name),
                )
            })?;
        volumes.push(smolvm_pack::format::CheckpointVolume {
            name: mount.volume.name.clone(),
            snapshot: snapshot.clone(),
            target: mount.target,
            read_only: mount.read_only,
            filesystem: mount.volume.filesystem.name().to_string(),
            moves: false,
            handoff: None,
        });
    }
    Ok(volumes)
}

/// Keep the volume the machine in `vm_dir` has at `path` (`/` for its storage
/// disk), as the checkpoint being taken of it found it, in a volume of its own
/// called `name` in the machine's namespace, and have the checkpoint's
/// `volumes` say that one. It holds what the snapshot did without a copy, and
/// stays when the machine and its volume go. `false` for a machine with no
/// volume there, as one whose storage disk is a file.
pub fn keep_volume(
    vm_dir: &Path,
    volumes: &mut [smolvm_pack::format::CheckpointVolume],
    path: &str,
    name: &str,
) -> Result<bool> {
    let target = if path == "/" { STORAGE_DISK } else { path };
    let Some(disk) = volumes.iter_mut().find(|v| v.target == target) else {
        return Ok(false);
    };
    let asked = [(path.to_string(), name.to_string())].into();
    let kept = branch_volume_names(vm_dir, &asked)?
        .remove(target)
        .ok_or_else(|| Error::agent("checkpoint machine", "the machine's volume has no name"))?;
    let client = recorded_mounts(vm_dir)?
        .iter()
        .find(|mount| mount.volume.name == disk.name)
        .map(|mount| Client::new(&mount.volume.daemon_dir))
        .ok_or_else(|| {
            Error::agent(
                "checkpoint machine",
                "the machine's volumes changed as it was captured",
            )
        })?;
    client
        .clone_volume(&disk.name, Some(&disk.snapshot), &kept)
        .map_err(|error| {
            Error::agent(
                "checkpoint machine",
                format!("keeping volume '{}' as '{kept}': {error}", disk.name),
            )
        })?;
    // The kept volume holds what the snapshot did, and nothing else reads it.
    if let Err(error) = client.delete_snapshot(&disk.name, &disk.snapshot) {
        tracing::warn!(volume = %disk.name, snapshot = %disk.snapshot, %error, "a checkpoint's snapshot was not deleted; it goes with its volume");
    }
    disk.name = kept;
    disk.snapshot = String::new();
    Ok(true)
}

/// The volumes of a machine being paused, for its pause artifact: each by
/// name, to be taken by whoever resumes the machine. Nothing is copied. On
/// this host the resume holds each to how the pause left it
/// ([`attach_as_left`]); on another host the artifact is all there is, and
/// the volume is taken there as a stopped machine's would be: refused while
/// anything still has it.
pub fn of_paused(vm_dir: &Path) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    recorded_mounts(vm_dir)?
        .into_iter()
        .map(|mount| {
            Ok(smolvm_pack::format::CheckpointVolume {
                name: mount.volume.name.clone(),
                snapshot: String::new(),
                target: mount.target,
                read_only: mount.read_only,
                filesystem: mount.volume.filesystem.name().to_string(),
                moves: true,
                // Local resume uses its own detach record, including on
                // daemons that predate inspect. Off-host restore requires this.
                handoff: mount
                    .volume
                    .client()
                    .attached_identity(&mount.volume.name)
                    .ok(),
            })
        })
        .collect()
}

/// Give the machine restored into `vm_dir` a clone of each volume its
/// checkpoint was taken with, at the checkpoint's snapshot. The data is in
/// the volume store this host is set to use; a host set to another store, or
/// to none, cannot restore such a checkpoint and is told so. A clone `names`
/// has a name for, by where it is mounted, is the caller's: it is not deleted
/// with the machine.
pub fn clone_for_restore(
    vm_dir: &Path,
    machine: &str,
    volumes: &[smolvm_pack::format::CheckpointVolume],
    names: BranchVolumeNames,
) -> Result<()> {
    if volumes.is_empty() {
        return Ok(());
    }
    // Whoever made the artifact wrote where each volume is mounted, as they
    // wrote its name. Before anything is cloned for it.
    for volume in volumes {
        if volume.target != STORAGE_DISK {
            check_target(&volume.target)?;
        }
        // The snapshot's name too: it is said to the engine as part of the
        // volume to clone from.
        let named = volume
            .snapshot
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !volume.snapshot.starts_with('.')
            && volume.snapshot.len() <= 128;
        if !named {
            return Err(Error::config(
                "storage volume",
                format!("{:?} is not a snapshot's name", volume.snapshot),
            ));
        }
    }
    let daemon_dir = default_daemon_dir();
    // A pause's volumes are the machine's own, taken as they are.
    let moved = volumes
        .iter()
        .filter(|volume| volume.moves)
        .map(|volume| named_by_artifact(volume, &daemon_dir))
        .collect::<Result<Vec<_>>>()?;
    if !moved.is_empty() {
        if moved.len() != volumes.len() {
            return Err(Error::agent(
                "restore checkpoint",
                "an artifact names both volumes to take and volumes to clone".to_string(),
            ));
        }
        if moved.iter().any(|m| m.volume.handoff.is_none()) {
            return Err(Error::agent(
                "restore checkpoint",
                "the paused checkpoint is missing its disk identity; export a new checkpoint"
                    .to_string(),
            ));
        }
        return record_mounts(vm_dir, &moved);
    }
    let sources = volumes
        .iter()
        .map(|volume| {
            Ok((
                named_by_artifact(volume, &daemon_dir)?,
                volume.snapshot.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    clone_mounts(
        sources,
        &[CloneTarget {
            vm_dir: vm_dir.to_path_buf(),
            machine,
            names,
        }],
        "restore checkpoint",
        &std::collections::HashMap::new(),
    )
}

/// The mount an artifact's volume is on this host: served by this host's
/// daemon, with its namespace's key. The one that is the machine's storage
/// disk is attached as any machine's storage disk is here
/// ([`as_storage_disk`]), with this host's log beyond itself when it has one:
/// left out, a paused machine carried to this host, or one restored from a
/// checkpoint, kept its disk's flushes on this host alone and lost them with
/// it, where the machine it was made from did not.
fn named_by_artifact(
    volume: &smolvm_pack::format::CheckpointVolume,
    daemon_dir: &Path,
) -> Result<Mount> {
    let mut named = StorageVolume::new(&volume.name, Some(daemon_dir), None)?.with_attach_flags(
        key_of_stored(&volume.name).as_deref(),
        None,
        None,
    )?;
    named.handoff = volume.handoff;
    if volume.target == STORAGE_DISK {
        // No size: the volume exists, and keeps the size it has.
        let mut disk = as_storage_disk(named, 0)?;
        disk.volume.filesystem = volume.filesystem.parse()?;
        return Ok(disk);
    }
    Ok(Mount {
        volume: named.with_filesystem(volume.filesystem.parse()?),
        target: volume.target.clone(),
        read_only: volume.read_only,
    })
}

/// The volumes a pack of the stopped machine in `vm_dir` names, as `how` says.
pub fn for_pack(
    vm_dir: &Path,
    how: crate::pack_export::PackVolumes,
) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    use crate::pack_export::PackVolumes;
    match how {
        PackVolumes::Copy => copy_for_pack(vm_dir),
        PackVolumes::None => Ok(Vec::new()),
    }
}

/// Copy each volume a stopped machine mounts, for a pack of that machine: a
/// clone under a name of the pack's own, which nothing writes again. The
/// machine is stopped, so each volume is whole in the store. The copies stay
/// until someone deletes them: a pack that names them needs them. The
/// machine's own storage disk is not among them: the pack itself carries what
/// that holds ([`StorageDiskCopy`]).
fn copy_for_pack(vm_dir: &Path) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    let mut mounts = recorded_mounts(vm_dir)?;
    mounts.retain(|mount| !mount.is_storage_disk());
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let fail = |what: String| Error::agent("pack machine", what);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let mut volumes = Vec::new();
    for mount in mounts {
        let copy = format!("{}.pack-{nanos:x}", mount.volume.name);
        StorageVolume::new(&copy, None, None)?;
        ensure_daemon(&mount.volume.daemon_dir)?;
        Client::new(&mount.volume.daemon_dir)
            .clone_volume(&mount.volume.name, None, &copy)
            .map_err(|e| fail(format!("copying volume '{}': {e}", mount.volume.name)))?;
        volumes.push(smolvm_pack::format::CheckpointVolume {
            name: copy,
            snapshot: String::new(),
            target: mount.target,
            read_only: mount.read_only,
            filesystem: mount.volume.filesystem.name().to_string(),
            moves: false,
            handoff: None,
        });
    }
    Ok(volumes)
}

/// A copy of a machine's storage disk, attached for a pack or a checkpoint of
/// the machine to read and deleted when dropped. A clone and not the volume: the
/// volume itself, attached and let go, would no longer be as a paused machine
/// left it, and that machine could not be resumed.
pub struct StorageDiskCopy {
    /// What the copy's records are kept under, as a machine's are under its
    /// directory. Nothing is made there.
    dir: PathBuf,
    device: PathBuf,
}

/// Begins the name a copy's records are kept under; the pid of the process
/// that made it follows.
const COPY_PREFIX: &str = "pack-copy-";

impl StorageDiskCopy {
    /// Copy the storage disk of the stopped machine in `vm_dir`; `None` for a
    /// machine whose storage disk is a file.
    pub fn of(vm_dir: &Path) -> Result<Option<Self>> {
        let Some(mount) = recorded_mounts(vm_dir)?
            .into_iter()
            .find(Mount::is_storage_disk)
        else {
            return Ok(None);
        };
        discard_abandoned_copies(vm_dir);
        // A machine that exited without a stop still has its volume, with
        // writes that may not be in the store, which is what a clone reads.
        release_after_stop(vm_dir);
        if mount.volume.served().is_ok() {
            return Err(Error::agent_conflict(
                "pack machine",
                format!(
                    "volume '{}', the machine's disk, is still attached on this host, so its last writes may not be in the store yet; stop the machine and try again",
                    mount.volume.name
                ),
            ));
        }
        Self::made_from(vm_dir, mount, String::new(), "pack machine").map(Some)
    }

    /// Copy the storage disk of the machine in `vm_dir` as the checkpoint
    /// being taken of it found it, and take the disk out of the `volumes` the
    /// checkpoint names: it carries what the disk holds instead, and so
    /// restores whatever becomes of the machine and its volume.
    pub fn at_checkpoint(
        vm_dir: &Path,
        volumes: &mut Vec<smolvm_pack::format::CheckpointVolume>,
    ) -> Result<Self> {
        let missing = || {
            Error::agent(
                "checkpoint machine",
                "the machine's disk was not snapshotted",
            )
        };
        let at = volumes
            .iter()
            .position(|volume| volume.target == STORAGE_DISK)
            .ok_or_else(missing)?;
        let taken = volumes.remove(at);
        let mount = recorded_mounts(vm_dir)?
            .into_iter()
            .find(|mount| mount.is_storage_disk() && mount.volume.name == taken.name)
            .ok_or_else(missing)?;
        discard_abandoned_copies(vm_dir);
        let client = mount.volume.client();
        let copy = Self::made_from(vm_dir, mount, taken.snapshot.clone(), "checkpoint machine");
        // The copy holds what the snapshot did, and nothing else reads it.
        if let Err(error) = client.delete_snapshot(&taken.name, &taken.snapshot) {
            tracing::warn!(volume = %taken.name, snapshot = %taken.snapshot, %error, "a checkpoint's snapshot was not deleted; it goes with its volume");
        }
        copy
    }

    /// A clone of `mount`'s volume, at `snapshot` or as the store has it,
    /// attached to be read.
    fn made_from(vm_dir: &Path, mount: Mount, snapshot: String, operation: &str) -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or_default();
        let name = format!("{COPY_PREFIX}{}-{nanos:x}", std::process::id());
        let dir = vm_dir.with_file_name(&name);
        clone_mounts(
            vec![(mount, snapshot)],
            &[CloneTarget {
                vm_dir: dir.clone(),
                machine: &name,
                names: BranchVolumeNames::new(),
            }],
            operation,
            &recorded_origins(vm_dir),
        )?;
        // From here the clone is deleted however this ends.
        let mut copy = Self {
            dir,
            device: PathBuf::new(),
        };
        for mount in recorded_mounts(&copy.dir)? {
            hold(&copy.dir, &mount.volume.name)?;
            copy.device = mount.volume.attach()?;
        }
        Ok(copy)
    }

    /// The size of the disk in bytes.
    pub fn size(&self) -> Result<u64> {
        use std::io::Seek;
        std::fs::File::open(&self.device)
            .and_then(|mut device| device.seek(std::io::SeekFrom::End(0)))
            .map_err(|error| {
                Error::agent("read volume", format!("{}: {error}", self.device.display()))
            })
    }

    /// Write what the disk holds to `out`, a file of the disk's size, and
    /// delete the copy.
    pub fn write_to(self, out: &Path) -> Result<()> {
        // Most of a machine's disk was never written, and reading that takes far
        // longer than what was. A daemon that cannot say has all of it read.
        let written = recorded_mounts(&self.dir)?.first().and_then(|mount| {
            let asked = mount.volume.client().written(&mount.volume.name);
            asked
                .inspect_err(|error| tracing::debug!(%error, "reading the whole of a volume"))
                .ok()
        });
        out.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| {
                crate::pack_export::copy_device_to_sparse_file(
                    &self.device,
                    written.as_deref(),
                    out,
                )
            })
            .map_err(|error| Error::agent("copy volume", format!("{}: {error}", out.display())))
    }

    /// The copy's block device.
    pub fn device(&self) -> &Path {
        &self.device
    }
}

impl Drop for StorageDiskCopy {
    fn drop(&mut self) {
        discard_copy(&self.dir);
    }
}

/// Release and delete a copy. Its records are kept when it could not be
/// deleted, for the next pack on this host to try again.
fn discard_copy(dir: &Path) {
    release_after_stop(dir);
    for mount in recorded_mounts(dir).unwrap_or_default() {
        if let Err(error) = mount.volume.client().delete(&mount.volume.name) {
            tracing::warn!(volume = %mount.volume.name, %error, "a copy of a machine's disk was not deleted; the next pack or checkpoint here tries again");
            return;
        }
    }
    forget(dir);
}

/// Delete the copies whose process ended before it could.
fn discard_abandoned_copies(vm_dir: &Path) {
    let records = records_dir(vm_dir);
    let Some(Ok(entries)) = records.parent().map(std::fs::read_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let maker = name
            .to_str()
            .and_then(|name| name.strip_prefix(COPY_PREFIX))
            .and_then(|rest| rest.split('-').next())
            .and_then(|pid| pid.parse::<libc::pid_t>().ok())
            .filter(|pid| *pid > 0);
        let gone = maker.is_some_and(|pid| {
            // SAFETY: signal 0 sends nothing; it only asks whether the pid is.
            let asked = unsafe { libc::kill(pid, 0) };
            asked != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        });
        if gone {
            let dir = vm_dir.with_file_name(&name);
            // Held by the process that is gone; still served if it was cut
            // short between the two.
            for mount in recorded_mounts(&dir).unwrap_or_default() {
                if !holds(&dir, &mount.volume.name) && mount.volume.served().is_ok() {
                    mount.volume.detach();
                }
            }
            discard_copy(&dir);
        }
    }
}

/// How often a branch volume left attached is tried again, and for how long.
const FINISH_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
const FINISH_WITHIN: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// Branch volumes whose machine is deleted but whose device could not be
/// released then, and whether a thread is finishing them.
struct LeftAttached {
    volumes: Vec<(String, PathBuf, std::time::Instant)>,
    finishing: bool,
}

static LEFT_ATTACHED: std::sync::Mutex<LeftAttached> = std::sync::Mutex::new(LeftAttached {
    volumes: Vec::new(),
    finishing: false,
});

/// Whether the daemon refused to delete a volume because its device is still
/// attached.
fn still_attached(error: &std::io::Error) -> bool {
    error.to_string().ends_with("is attached")
}

/// Release and delete a deleted branch's volume once its device is let go.
/// The daemon refuses to release a device that is open, and a machine's
/// process that was blocked on its disk when it was killed keeps the device
/// open until the kernel lets the process go: 63 of 600 branches deleted while
/// the daemon was stalled left their device attached, with nothing to release
/// it later. Nothing else can attach a branch's own volume, so trying again
/// takes it from no one.
fn finish_later(name: String, daemon_dir: PathBuf) {
    let mut left = LEFT_ATTACHED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    left.volumes
        .push((name, daemon_dir, std::time::Instant::now()));
    if !left.finishing {
        left.finishing = std::thread::Builder::new()
            .name("volume-finish".into())
            .spawn(finish_left_attached)
            .is_ok();
    }
}

/// Try each volume left attached until none is left, then end.
fn finish_left_attached() {
    loop {
        std::thread::sleep(FINISH_EVERY);
        let waiting = {
            let mut left = LEFT_ATTACHED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if left.volumes.is_empty() {
                left.finishing = false;
                return;
            }
            std::mem::take(&mut left.volumes)
        };
        let mut again = Vec::new();
        for (name, daemon_dir, since) in waiting {
            let Ok(volume) = StorageVolume::new(&name, Some(&daemon_dir), None) else {
                continue;
            };
            let _ = volume.client().detach(&name);
            match volume.client().delete(&name) {
                Ok(()) => {
                    tracing::info!(volume = %name, "a deleted branch's volume was released and deleted")
                }
                Err(error) if since.elapsed() > FINISH_WITHIN => {
                    tracing::error!(volume = %name, %error, "a deleted branch's volume is still attached and is given up on");
                }
                Err(_) => again.push((name, daemon_dir, since)),
            }
        }
        LEFT_ATTACHED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .volumes
            .extend(again);
    }
}

/// The machine is being deleted: delete the volumes that were cloned for it.
/// They are released by now. Best-effort: a volume left behind costs what it
/// alone holds, and the collector removes what nothing names.
pub fn delete_owned(vm_dir: &Path) {
    delete_listed(vm_dir, &owned_file(vm_dir));
}

/// Delete the machine's volumes that `list` names, one to a line.
fn delete_listed(vm_dir: &Path, list: &Path) {
    let Ok(names) = std::fs::read_to_string(list) else {
        return;
    };
    // Resolve each clone against its own daemon, including when rolling
    // back a partially prepared fork batch.
    let mounts = recorded_mounts(vm_dir).unwrap_or_default();
    for name in names.lines().filter(|name| !name.is_empty()) {
        let daemon_dir = mounts
            .iter()
            .find(|m| m.volume.name == name)
            .map(|m| m.volume.daemon_dir.clone())
            .unwrap_or_else(default_daemon_dir);
        if let Err(error) = ensure_daemon(&daemon_dir) {
            tracing::warn!(%error, "no volume daemon to delete a machine's cloned volumes with");
            continue;
        }
        let Ok(volume) = StorageVolume::new(name, Some(&daemon_dir), None) else {
            continue;
        };
        match volume.client().delete(name) {
            Ok(()) => {}
            Err(error) if still_attached(&error) => {
                tracing::warn!(volume = name, %error, "a branch's volume is still attached; it is released and deleted when its device is let go");
                finish_later(name.to_string(), daemon_dir);
            }
            Err(error) => {
                tracing::warn!(volume = name, %error, "a branch's volume was not deleted")
            }
        }
    }
}

/// Let go of everything a stopped machine that is going away has of its
/// volumes: the devices it still holds, the volumes cloned for it, and the
/// record of both. A volume it was only given stays in the store.
pub fn discard(vm_dir: &Path) {
    release_after_stop(vm_dir);
    delete_owned(vm_dir);
    forget(vm_dir);
}

/// [`discard`] of a branch that never came up: also the volumes cloned for it
/// under names its caller gave, which nothing has used.
pub fn discard_branch(vm_dir: &Path) {
    release_after_stop(vm_dir);
    delete_cloned(vm_dir);
    forget(vm_dir);
}

/// Delete every volume cloned for a machine that never ran, whoever named it.
pub fn delete_cloned(vm_dir: &Path) {
    delete_owned(vm_dir);
    delete_listed(vm_dir, &callers_file(vm_dir));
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
    let resuming = resuming_file(vm_dir).exists();
    for mount in recorded_mounts(vm_dir).unwrap_or_default() {
        // Only the machine that has the volume lets it go. One that asked
        // for it and was refused, or never started, has nothing to release:
        // detaching here would take the disk from under the machine using it.
        if holds(vm_dir, &mount.volume.name) {
            let left = mount.volume.detach();
            // How it was left, for a paused machine's resume to hold the
            // volume to ([`attach_as_left`]). Not after a resume that did not
            // finish: the guest may have run and written before it failed, and
            // the saved memory is still that of the pause before.
            if !resuming {
                let recorded = match left {
                    Some(left) => record_left(vm_dir, &mount.volume.name, left).is_ok(),
                    None => false,
                };
                if !recorded {
                    let _ = std::fs::remove_file(left_file(vm_dir, &mount.volume.name));
                }
            }
            release_hold(vm_dir, &mount.volume.name);
        }
    }
}

#[cfg(test)]
mod artifact_namespace_tests {
    use super::names_in_namespace;

    #[test]
    fn an_artifact_may_name_only_volumes_of_the_requests_namespace() {
        let own = ["t1.vol-a", "t1.vol-a.pack-1f"];
        assert!(names_in_namespace(true, Some("t1"), own.into_iter()).is_ok());
        // Another namespace's volume, one whose namespace merely starts the
        // same, and one in no namespace at all.
        for other in ["t2.vol-a", "t10.vol-a", "vol-a"] {
            assert!(
                names_in_namespace(true, Some("t1"), [other].into_iter()).is_err(),
                "{other}"
            );
            assert!(names_in_namespace(false, Some("t1"), [other].into_iter()).is_err());
        }
        assert!(names_in_namespace(true, Some("T1"), own.into_iter()).is_err());
    }

    #[test]
    fn a_volume_is_named_in_its_namespace_without_a_key() {
        use super::stored_name;
        assert_eq!(stored_name(true, Some("t1"), "data").unwrap(), "t1.data");
        assert_eq!(stored_name(false, None, "data").unwrap(), "data");
        assert!(stored_name(true, None, "data").is_err());
        assert!(stored_name(false, Some("T.1"), "data").is_err());
    }

    #[test]
    fn a_host_that_requires_namespaces_refuses_an_artifacts_volumes_given_without_one() {
        assert!(names_in_namespace(true, None, ["t1.vol-a"].into_iter()).is_err());
        // A host that keeps none takes them as before.
        assert!(names_in_namespace(false, None, ["data"].into_iter()).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clone_that_was_undone_is_made_again() {
        let run = |answers: Vec<std::io::Result<bool>>| {
            let mut left = answers.into_iter();
            let mut asked = 0;
            let got = again_if_undone(|| {
                asked += 1;
                left.next().unwrap()
            });
            (got.is_ok(), asked)
        };
        let slow = || {
            Err(std::io::Error::other(
                "error the clone took 6260 ms, too long to be safe against collection: \
                 nothing was created, try again",
            ))
        };
        assert_eq!(run(vec![Ok(true)]), (true, 1));
        assert_eq!(run(vec![slow(), Ok(true)]), (true, 2));
        assert_eq!(run(vec![slow(), slow()]), (false, 2));
        let left = Err(std::io::Error::other(
            "error the clone failed or was too slow, and these could not be taken back",
        ));
        assert_eq!(run(vec![left]), (false, 1));
    }

    #[test]
    fn pause_requires_every_detach_record_before_any_attach() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("demo");
        std::fs::create_dir_all(&dir).unwrap();
        verify_pause(&dir).unwrap();
        let mut mounts = mounted(&StorageVolume::new("one", Some(root.path()), None).unwrap());
        let mut second = mounts[0].clone();
        second.volume.name = "two".to_owned();
        second.target = "/other".to_owned();
        mounts.push(second);
        record_mounts(&dir, &mounts).unwrap();
        std::fs::write(left_file(&dir, "one"), "10 4").unwrap();
        for invalid in [None, Some("broken")] {
            if let Some(text) = invalid {
                std::fs::write(left_file(&dir, "two"), text).unwrap();
            }
            assert!(verify_pause(&dir).is_err());
            assert!(pause_lost(&dir));
            let error = attach_as_left(&dir).unwrap_err().to_string();
            assert!(error.contains("volume 'two'"), "{error}");
            assert!(!holds(&dir, "one"));
            forget_pause(&dir).unwrap();
        }
        std::fs::write(left_file(&dir, "two"), "20 7").unwrap();
        verify_pause(&dir).unwrap();
        assert!(!pause_lost(&dir));
    }

    /// Among a [`naming_daemon`]'s volumes: it does not know a clone's size.
    const NO_CLONE_SIZE: &str = "before-1.7.12";

    /// A volume daemon in `root` that keeps names and no data: what it was
    /// asked, and the volumes it has. Every volume's device is `root/device`.
    fn naming_daemon(
        root: &Path,
        has: &[&str],
    ) -> std::sync::Arc<std::sync::Mutex<(Vec<String>, std::collections::BTreeSet<String>)>> {
        let listener = std::os::unix::net::UnixListener::bind(root.join("ctl.sock")).unwrap();
        let has: std::collections::BTreeSet<String> =
            has.iter().map(|name| name.to_string()).collect();
        let state = std::sync::Arc::new(std::sync::Mutex::new((Vec::new(), has)));
        let (shared, root) = (state.clone(), root.to_path_buf());
        std::thread::spawn(move || {
            for peer in listener.incoming() {
                let mut peer = peer.unwrap();
                let mut line = String::new();
                if BufReader::new(&peer).read_line(&mut line).unwrap_or(0) == 0 {
                    continue; // reachability check
                }
                let words: Vec<_> = line.split_whitespace().collect();
                let mut state = shared.lock().unwrap();
                state.0.push(words[..words.len().min(3)].join(" "));
                let answer = match (words[0], words[1]) {
                    ("clone", _) if words.len() > 3 && state.1.contains(NO_CLONE_SIZE) => {
                        "error expected clone SOURCE[@SNAPSHOT] TARGET".to_string()
                    }
                    ("clone", from) if !state.1.contains(from) => {
                        format!("error no volume named {from}")
                    }
                    ("clone", _) if !state.1.insert(words[2].to_string()) => {
                        format!("error volume {} exists", words[2])
                    }
                    ("ensure", name) => {
                        state.1.insert(name.to_string());
                        "ok".to_string()
                    }
                    ("attach", name) => {
                        std::fs::create_dir_all(root.join(name)).unwrap();
                        let device = root.join("device");
                        std::fs::write(root.join(name).join("dev"), device.to_str().unwrap())
                            .unwrap();
                        "ok".to_string()
                    }
                    ("exists", name) if state.1.contains(name) => "ok yes".to_string(),
                    ("exists", _) => "ok no".to_string(),
                    ("detach", _) => "{\"epoch\":1,\"generation\":1}".to_string(),
                    ("delete", name) => {
                        state.1.remove(name);
                        "ok".to_string()
                    }
                    _ => "ok".to_string(),
                };
                let _ = writeln!(peer, "{answer}");
            }
        });
        state
    }

    fn an_image(root: &Path) -> crate::image_seed::SharedDisk {
        let seed = root.join("seed.raw");
        std::fs::write(&seed, vec![7_u8; 3 << 20]).unwrap();
        crate::image_seed::SharedDisk {
            volume: format!("{IMAGE_NAMESPACE}.a1"),
            size_gib: 20,
            seed,
            own: false,
        }
    }

    #[test]
    fn an_images_disk_gets_its_name_only_once_it_is_whole() {
        let root = tempfile::tempdir().unwrap();
        let image = an_image(root.path());
        let daemon = naming_daemon(root.path(), &[]);
        // Smaller than the disk: the copy fails.
        std::fs::write(root.path().join("device"), vec![0_u8; 1 << 20]).unwrap();
        assert!(store_image_disk(&image, root.path(), None).is_err());
        assert!(daemon.lock().unwrap().1.is_empty(), "and nothing is left");
        std::fs::write(root.path().join("device"), vec![0_u8; 4 << 20]).unwrap();
        store_image_disk(&image, root.path(), None).unwrap();
        let state = daemon.lock().unwrap();
        assert!(state.1.iter().eq([&image.volume]), "{:?}", state.1);
        let asked: Vec<_> = state.0.iter().rev().take(6).rev().collect();
        let verbs: Vec<_> = asked.iter().map(|l| l.split(' ').next().unwrap()).collect();
        assert_eq!(
            verbs,
            ["delete", "ensure", "attach", "detach", "clone", "delete"]
        );
        assert!(
            asked[2].contains("--keep-mb"),
            "the next start here reads it from this host: {}",
            asked[2]
        );
        let device = std::fs::read(root.path().join("device")).unwrap();
        assert!(device[..3 << 20].iter().all(|byte| *byte == 7));
        drop(state);
        // Another host was first: no error, and its disk stays.
        store_image_disk(&image, root.path(), None).unwrap();
        assert!(daemon.lock().unwrap().1.iter().eq([&image.volume]));
    }

    #[test]
    fn an_accounts_own_image_disk_is_written_with_its_key() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("t1.key");
        std::fs::write(&key, [7_u8; 32]).unwrap();
        let volume = |name: &str| {
            StorageVolume::new(name, Some(root.path()), Some(20))
                .and_then(|volume| volume.with_attach_flags(Some(&key), Some(100), None))
                .unwrap()
        };
        let account = account_of(&volume("t1.new")).unwrap();
        assert_eq!(account.namespace, "t1");
        assert_eq!(account.key.as_deref(), Some(&[7_u8; 32][..]));
        assert!(account_of(&volume("new")).is_none(), "in no namespace");
        assert!(account_of(&volume(&format!("{IMAGE_NAMESPACE}.a1"))).is_none());

        let daemon = naming_daemon(root.path(), &[]);
        std::fs::write(root.path().join("device"), vec![0_u8; 4 << 20]).unwrap();
        // One all accounts share is written with nobody's key.
        for own in [true, false] {
            let image = crate::image_seed::SharedDisk {
                own,
                ..an_image(root.path())
            };
            store_image_disk(&image, root.path(), Some(&key)).unwrap();
            let state = daemon.lock().unwrap();
            let attach = state.0.iter().rfind(|line| line.starts_with("attach "));
            assert_eq!(attach.unwrap().contains("--data-key-file"), own);
        }
        std::fs::remove_file(&key).unwrap();
        assert!(account_of(&volume("t1.new")).is_none(), "its key is gone");
    }

    #[test]
    fn a_new_machines_volume_is_made_ahead_of_its_start_or_taken_back() {
        let root = tempfile::tempdir().unwrap();
        let daemon = naming_daemon(root.path(), &["t1.old"]);
        let verbs = || -> Vec<String> {
            std::mem::take(&mut daemon.lock().unwrap().0)
                .iter()
                .map(|line| line.split(' ').next().unwrap().to_string())
                .collect()
        };
        let mount = |name: &str| {
            let volume = StorageVolume::new(name, Some(root.path()), Some(20)).unwrap();
            mounted(&volume).remove(0)
        };
        let dir = root.path().join("vms").join("one");
        std::fs::create_dir_all(&dir).unwrap();
        record_mounts(&dir, &[mount("t1.new")]).unwrap();

        let disk = EarlyDisk::make(&mount("t1.new")).unwrap();
        assert_eq!(verbs(), ["exists", "ensure", "attach"]);
        disk.keep(&dir).unwrap();
        // The machine's own now: what ends the machine lets it go.
        assert!(holds(&dir, "t1.new"));
        release_after_stop(&dir);
        assert_eq!(verbs(), ["detach"]);

        // No machine came of the create: nothing is left of it.
        EarlyDisk::make(&mount("t1.gone")).unwrap().discard();
        assert_eq!(verbs(), ["exists", "ensure", "attach", "detach", "delete"]);
        assert!(!daemon.lock().unwrap().1.contains("t1.gone"));

        // A volume that is there is some machine's: left to the start, which
        // knows whether it may be taken, and never deleted.
        assert!(EarlyDisk::make(&mount("t1.old")).is_none());
        assert_eq!(verbs(), ["exists"]);
    }

    #[test]
    fn a_new_machines_volume_is_cloned_from_its_image_once() {
        let root = tempfile::tempdir().unwrap();
        let image = an_image(root.path());
        let daemon = naming_daemon(root.path(), &[&image.volume, "t1.old"]);
        let volume = |name: &str| StorageVolume::new(name, Some(root.path()), Some(20)).unwrap();
        let machine = |name: &str| {
            let dir = root.path().join("vms").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            record_mounts(&dir, &mounted(&volume("t1.new"))).unwrap();
            dir
        };
        let clone = |dir: &Path, name: &str, image: &crate::image_seed::SharedDisk| {
            clone_image_disk(dir, &volume(name), || Some(image.clone()))
        };
        let has = |name: &str| daemon.lock().unwrap().1.contains(name);
        let one = machine("one");
        assert_eq!(clone(&one, "t1.new", &image), ImageDisk::Cloned);
        assert!(has("t1.new"));
        // Not again: from its first start on, the machine's own process has
        // had its directory, and what the disk there says it is on is not read.
        assert_eq!(
            clone_image_disk(&one, &volume("t1.other"), || unreachable!()),
            ImageDisk::NotUsed
        );
        assert!(!has("t1.other"));
        // A volume that is there already is left as it is, and asks for nothing.
        assert_eq!(clone(&machine("two"), "t1.old", &image), ImageDisk::NotUsed);
        // An image the store lacks is one to store.
        let lacking = crate::image_seed::SharedDisk {
            volume: format!("{IMAGE_NAMESPACE}.b2"),
            ..image.clone()
        };
        let three = machine("three");
        assert_eq!(
            clone(&three, "t1.three", &lacking),
            ImageDisk::Lacking(lacking)
        );
        assert!(!has("t1.three"));
        // A machine whose disk is on no image is left alone.
        let four = machine("four");
        assert_eq!(
            clone_image_disk(&four, &volume("t1.four"), || None),
            ImageDisk::NotUsed
        );
        // Larger than its image: made at its size, or, by a daemon that does
        // not know the size, made as large as the image and still to be grown.
        let large = |name: &str| StorageVolume::new(name, Some(root.path()), Some(200)).unwrap();
        let clone_large = |machine_name: &str, name: &str| {
            clone_image_disk(&machine(machine_name), &large(name), || Some(image.clone()))
        };
        assert_eq!(clone_large("five", "t1.five"), ImageDisk::Cloned);
        assert!(has("t1.five"));
        daemon.lock().unwrap().1.insert(NO_CLONE_SIZE.to_string());
        assert_eq!(clone_large("six", "t1.six"), ImageDisk::NotUsed);
        assert!(has("t1.six"));
    }

    /// A host that has neither the image nor a copy of it starts a machine on
    /// the disk another host stored, and leaves the machine as it was when the
    /// store has none.
    #[test]
    fn a_first_start_needs_no_image_on_this_host() {
        let root = tempfile::tempdir().unwrap();
        let image = format!("{IMAGE_NAMESPACE}.a1");
        let daemon = naming_daemon(root.path(), &[&image]);
        let has = |name: &str| daemon.lock().unwrap().1.contains(name);
        let machine = |name: &str, gib: u64| {
            let dir = root.path().join("vms").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let volume =
                StorageVolume::new(&format!("t1.{name}"), Some(root.path()), None).unwrap();
            record_mounts(&dir, &[as_storage_disk(volume, gib).unwrap()]).unwrap();
            dir
        };
        let start =
            |dir: &Path, image: &str| start_on_stored_image(dir, |_| Some((image.to_string(), 20)));

        let one = machine("one", 40);
        assert!(start(&one, &image));
        assert!(has("t1.one") && holds(&one, "t1.one"));
        let volume = recorded_mounts(&one).unwrap().remove(0).volume;
        assert_eq!(
            clone_image_disk(&one, &volume, || unreachable!()),
            ImageDisk::NotUsed,
            "the launch does not look for the image again"
        );

        let two = machine("two", 40);
        assert!(!start(&two, &format!("{IMAGE_NAMESPACE}.b2")));
        assert!(!has("t1.two") && !holds(&two, "t1.two"));
        assert!(!records_dir(&two).join(IMAGE_DISK_TRIED).exists());
        assert!(!start_on_stored_image(&two, |_| None));
        // An image's disk is ext4, and a disk this large is not.
        let large = machine("large", crate::storage::MAX_DISK_FILE_GIB + 1);
        assert!(!start_on_stored_image(&large, |_| unreachable!()));
        // A machine whose disk is a file here.
        let file = root.path().join("vms").join("file");
        assert!(!start_on_stored_image(&file, |_| unreachable!()));
    }

    #[test]
    fn a_disk_the_store_has_is_told_from_one_it_lacks() {
        let root = tempfile::tempdir().unwrap();
        let stored = |name: &str| {
            let volume = StorageVolume::new(name, Some(root.path()), Some(20)).unwrap();
            storage_disk_is_stored(&[as_storage_disk(volume, 20).unwrap()])
        };
        assert!(!stored("t1.moved"), "no daemon to ask");
        let _daemon = naming_daemon(root.path(), &["t1.moved"]);
        assert!(stored("t1.moved"));
        assert!(!stored("t1.new"));
        // A volume mounted at a path says nothing about the machine's image.
        let mounted = mounted(&StorageVolume::new("t1.moved", Some(root.path()), None).unwrap());
        assert!(!storage_disk_is_stored(&mounted));
    }

    #[test]
    fn no_caller_reaches_the_images_disks() {
        for require in [true, false] {
            assert!(stored_name(require, Some(IMAGE_NAMESPACE), "a1").is_err());
        }
        let name = format!("{IMAGE_NAMESPACE}.a1");
        let named = |namespace| names_in_namespace(true, namespace, [name.as_str()].into_iter());
        assert!(named(Some(IMAGE_NAMESPACE)).is_err() && named(Some("t1")).is_err());
        assert!(key_of_stored(&name).is_none(), "and no key is made for it");
    }

    /// A volume daemon in `root` with one volume, "db", at commit 10 and let
    /// go by its fourth attachment, as `10 4` records. It counts as the engine
    /// does: every attach is the next attachment, and a detach commits only
    /// what was written.
    struct CountingDaemon {
        state: std::sync::Arc<std::sync::Mutex<Counted>>,
    }

    struct Counted {
        epoch: u64,
        generation: u64,
        attached: bool,
        written: bool,
        /// Fail the next request that is not an attach.
        fail: bool,
    }

    impl CountingDaemon {
        fn start(root: &Path) -> Self {
            let listener = std::os::unix::net::UnixListener::bind(root.join("ctl.sock")).unwrap();
            let state = std::sync::Arc::new(std::sync::Mutex::new(Counted {
                epoch: 10,
                generation: 4,
                attached: false,
                written: false,
                fail: false,
            }));
            let (shared, volume) = (state.clone(), root.join("db"));
            std::thread::spawn(move || {
                for peer in listener.incoming() {
                    let mut peer = peer.unwrap();
                    let mut line = String::new();
                    if BufReader::new(&peer).read_line(&mut line).unwrap_or(0) == 0 {
                        continue; // reachability check
                    }
                    let mut v = shared.lock().unwrap();
                    let answer = match line.split_whitespace().next().unwrap() {
                        "attach" if v.attached => "error db is already attached".to_string(),
                        "attach" => {
                            v.attached = true;
                            v.generation += 1;
                            std::fs::create_dir_all(&volume).unwrap();
                            std::fs::write(volume.join("dev"), "/dev/ublkb0").unwrap();
                            "ok".to_string()
                        }
                        _ if std::mem::take(&mut v.fail) => "error unavailable".to_string(),
                        command => {
                            if command == "detach" {
                                v.attached = false;
                                v.epoch += u64::from(std::mem::take(&mut v.written));
                            }
                            format!("{{\"epoch\":{},\"generation\":{}}}", v.epoch, v.generation)
                        }
                    };
                    let _ = writeln!(peer, "{answer}");
                }
            });
            Self { state }
        }

        fn with<T>(&self, f: impl FnOnce(&mut Counted) -> T) -> T {
            f(&mut self.state.lock().unwrap())
        }
    }

    /// A paused machine on [`CountingDaemon`]'s volume.
    fn paused_on(root: &Path) -> (CountingDaemon, PathBuf) {
        let dir = root.join("vms").join("demo");
        std::fs::create_dir_all(&dir).unwrap();
        record_mounts(
            &dir,
            &mounted(&StorageVolume::new("db", Some(root), None).unwrap()),
        )
        .unwrap();
        std::fs::write(left_file(&dir, "db"), "10 4").unwrap();
        (CountingDaemon::start(root), dir)
    }

    #[test]
    fn a_resume_cut_short_by_the_daemon_can_be_tried_again() {
        let root = tempfile::tempdir().unwrap();
        let (daemon, dir) = paused_on(root.path());
        // The daemon went away once it had attached it.
        daemon.with(|v| v.fail = true);
        assert!(attach_as_left(&dir).is_err());
        assert!(!holds(&dir, "db"));
        // The next daemon served what it found attached, once more counted.
        daemon.with(|v| v.generation += 1);
        attach_as_left(&dir).unwrap();
        // The launch failed after that, and its volume was let go; and again
        // with nothing let go, for a server that died.
        release_after_stop(&dir);
        attach_as_left(&dir).unwrap();
        attach_as_left(&dir).unwrap();
        assert!(!pause_lost(&dir));
        assert!(holds(&dir, "db") && daemon.with(|v| v.attached && v.epoch == 10));
    }

    #[test]
    fn a_volume_written_by_a_resume_that_failed_is_not_given_the_old_memory() {
        for let_go in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let (daemon, dir) = paused_on(root.path());
            attach_as_left(&dir).unwrap();
            daemon.with(|v| v.written = true); // the guest ran
            if let_go {
                release_after_stop(&dir);
            }
            let refused = attach_as_left(&dir).unwrap_err().to_string();
            assert!(refused.contains("no longer matches"), "{refused}");
            assert!(pause_lost(&dir) && !holds(&dir, "db"));
            assert!(daemon.with(|v| !v.attached));
        }
    }

    #[test]
    fn a_volume_opened_but_not_written_since_the_pause_is_still_the_machines() {
        let root = tempfile::tempdir().unwrap();
        let (daemon, dir) = paused_on(root.path());
        daemon.with(|v| v.generation += 14);
        attach_as_left(&dir).unwrap();
        assert!(!pause_lost(&dir));
        assert!(holds(&dir, "db") && daemon.with(|v| v.attached && v.epoch == 10));
    }

    #[test]
    fn a_volume_written_since_the_pause_is_refused() {
        // By another host that let it go, and by one whose last writes are
        // committed only when it is next let go.
        for committed in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let (daemon, dir) = paused_on(root.path());
            daemon.with(|v| {
                v.generation += 1;
                v.epoch += u64::from(committed);
                v.written = !committed;
            });
            assert!(attach_as_left(&dir).is_err());
            assert!(pause_lost(&dir) && !holds(&dir, "db"));
            assert!(daemon.with(|v| !v.attached));
        }
        // Between a resume that was cut short and the next, once written to.
        let root = tempfile::tempdir().unwrap();
        let (daemon, dir) = paused_on(root.path());
        attach_as_left(&dir).unwrap();
        release_after_stop(&dir);
        daemon.with(|v| (v.generation, v.epoch) = (v.generation + 1, v.epoch + 1));
        assert!(attach_as_left(&dir).is_err());
        assert!(pause_lost(&dir));
    }

    #[test]
    fn the_next_pause_is_held_to_its_own_record() {
        let root = tempfile::tempdir().unwrap();
        let (daemon, dir) = paused_on(root.path());
        attach_as_left(&dir).unwrap();
        daemon.with(|v| v.written = true); // the machine runs
        forget_pause(&dir).unwrap(); // and is paused again
        release_after_stop(&dir);
        assert_eq!(
            std::fs::read_to_string(left_file(&dir, "db")).unwrap(),
            "11 5"
        );
        attach_as_left(&dir).unwrap();
        assert!(!pause_lost(&dir));
    }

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
    fn a_mount_path_cannot_add_a_volume_to_the_record() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("machines").join("a");
        std::fs::create_dir_all(&dir).unwrap();
        let mount = |target: &str| Mount {
            volume: StorageVolume::new("t1.db", Some(Path::new("/var/lib/mighty")), None).unwrap(),
            target: target.to_string(),
            read_only: false,
        };
        // A path that ends its own line and writes another: a volume of
        // another namespace, with that namespace's key.
        let forged = "/x\trw\nt2.db\t/var/lib/mighty\t\t--data-key-file /keys/t2.key\txfs\t/y";
        for bad in [forged, "/a\tb", "/a\nb", "/a b", "relative", "/", "/a/../b"] {
            assert!(record_mounts(&dir, &[mount(bad)]).is_err(), "{bad:?}");
            assert!(recorded_mounts(&dir).unwrap().is_empty(), "{bad:?}");
        }
        let mut flagged = mount("/data");
        flagged.volume.attach_flags = vec!["--iops-cap\t1\n".to_string()];
        assert!(record_mounts(&dir, &[flagged]).is_err());

        // And an artifact's, before anything is cloned for it.
        let named = |target: &str| smolvm_pack::format::CheckpointVolume {
            name: "t1.db".to_string(),
            snapshot: String::new(),
            target: target.to_string(),
            read_only: false,
            filesystem: "xfs".to_string(),
            moves: true,
            handoff: None,
        };
        assert!(clone_for_restore(&dir, "a", &[named(forged)], Default::default()).is_err());
        assert!(clone_for_restore(&dir, "a", &[named("/work")], Default::default()).is_err());
        assert!(recorded_mounts(&dir).unwrap().is_empty());
        for bad in ["../x", "a/b", "a b", ".hidden"] {
            let mut volume = named("/data");
            volume.snapshot = bad.to_string();
            assert!(
                clone_for_restore(&dir, "a", &[volume], Default::default()).is_err(),
                "{bad}"
            );
        }
        assert!(recorded_mounts(&dir).unwrap().is_empty());

        // The storage disk's place is no path and is recorded as it is.
        let storage = Mount {
            target: STORAGE_DISK.to_string(),
            ..mount("/unused")
        };
        record_mounts(&dir, &[mount("/data"), storage.clone()]).unwrap();
        assert_eq!(
            recorded_mounts(&dir).unwrap(),
            vec![mount("/data"), storage]
        );
    }

    #[test]
    fn a_socket_volumes_files_are_not_written_through_a_link() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("machines").join("a");
        std::fs::create_dir_all(&dir).unwrap();
        let kept = root.path().join("kept");
        std::fs::write(&kept, b"the host's own").unwrap();
        let disk = socket_disk_path(&dir, "db");
        let descriptor = PathBuf::from(format!("{}.nbd", disk.display()));
        for name in [&disk, &descriptor] {
            std::os::unix::fs::symlink(&kept, name).unwrap();
        }
        // A daemon that serves the volume over a socket, and answers the
        // launch's two requests.
        let daemon = root.path().join("daemon");
        std::fs::create_dir_all(daemon.join("db")).unwrap();
        std::fs::write(daemon.join("db").join("nbd.sock"), b"").unwrap();
        let listener = std::os::unix::net::UnixListener::bind(daemon.join("ctl.sock")).unwrap();
        let answering = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                writeln!(stream, "ok").unwrap();
            }
        });
        let mount = Mount {
            volume: StorageVolume::new("db", Some(&daemon), None).unwrap(),
            target: "/data".to_string(),
            read_only: false,
        };
        prepare_mount(&dir, &mount, false).unwrap();
        answering.join().unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), b"the host's own");
        assert!(std::fs::symlink_metadata(&disk).unwrap().is_file());
        assert!(std::fs::read_to_string(&descriptor)
            .unwrap()
            .contains("\"export\":\"db\""));
    }

    #[test]
    fn machines_started_together_do_not_both_take_a_volume() {
        let root = tempfile::tempdir().unwrap();
        let dirs: Vec<PathBuf> = (0..8)
            .map(|i| root.path().join("machines").join(format!("m{i}")))
            .collect();
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
            ensure_records_dir(dir).unwrap();
        }
        for _ in 0..50 {
            let start = std::sync::Barrier::new(dirs.len());
            let took = std::thread::scope(|scope| {
                let handles: Vec<_> = dirs
                    .iter()
                    .map(|dir| {
                        let start = &start;
                        scope.spawn(move || {
                            start.wait();
                            hold(dir, "db").is_ok()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .filter(|took| *took)
                    .count()
            });
            assert_eq!(took, 1);
            for dir in &dirs {
                release_hold(dir, "db");
            }
        }
    }

    #[test]
    fn an_artifacts_storage_disk_is_attached_as_a_storage_disk() {
        let named = |target: &str| smolvm_pack::format::CheckpointVolume {
            name: "root".to_string(),
            snapshot: String::new(),
            target: target.to_string(),
            read_only: false,
            filesystem: "xfs".to_string(),
            moves: true,
            handoff: None,
        };
        let daemon = Path::new("/var/lib/mighty");
        let storage = named_by_artifact(&named(STORAGE_DISK), daemon).unwrap();
        let mut fresh =
            as_storage_disk(StorageVolume::new("root", Some(daemon), None).unwrap(), 0).unwrap();
        // It keeps the filesystem it was made with, which says how far it grows.
        fresh.volume.filesystem = Filesystem::Xfs;
        // Whatever this host attaches a new machine's storage disk with (its
        // log beyond itself, when one is set), a carried one gets too.
        assert_eq!(storage, fresh);
        assert!(storage.is_storage_disk());
        let mounted = named_by_artifact(&named("/data"), daemon).unwrap();
        assert_eq!(mounted.volume.filesystem, Filesystem::Xfs);
        assert!(mounted.volume.log().is_none());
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
        // A name too long for a socket's path: the engine leaves a link to
        // the short path it bound, and that is the one a machine is given.
        std::fs::remove_file(dir.join("nbd.sock")).unwrap();
        let short = root.path().join("s.sock");
        std::fs::write(&short, "").unwrap();
        std::os::unix::fs::symlink(&short, dir.join("nbd.sock")).unwrap();
        assert_eq!(volume.served().unwrap(), Served::Socket(short));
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
    fn a_storage_disk_on_a_volume_is_recorded_with_the_mounts_and_is_no_mount() {
        let root = tempfile::tempdir().unwrap();
        let (daemon, dir) = (
            root.path().join("node"),
            root.path().join("machines").join("a"),
        );
        std::fs::create_dir_all(&dir).unwrap();
        let volume = |name: &str| StorageVolume::new(name, Some(&daemon), None).unwrap();
        let mut mounts = mounted(&volume("data"));
        mounts.push(as_storage_disk(volume("root"), 20).unwrap());
        record_mounts(&dir, &mounts).unwrap();

        // Read back as it was recorded: ext4, at the machine's storage size.
        let read = recorded_mounts(&dir).unwrap();
        assert_eq!(read, mounts);
        let storage = read.iter().find(|mount| mount.is_storage_disk()).unwrap();
        assert_eq!(storage.volume.size_gib, Some(20));
        assert_eq!(storage.volume.filesystem, Filesystem::Ext4);
        assert!(storage_disk_on_volume(&dir));

        // Its device goes in the storage disk's place, and only the mounted
        // volume is given to the machine as a mount.
        for name in ["data", "root"] {
            std::fs::create_dir_all(daemon.join(name)).unwrap();
            std::fs::write(daemon.join(name).join("dev"), format!("/dev/{name}\n")).unwrap();
        }
        assert_eq!(
            storage_disk_device(&dir).unwrap(),
            Some(PathBuf::from("/dev/root"))
        );
        let devices = mount_devices(&dir).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].path, PathBuf::from("/dev/data"));
        assert_eq!(devices[0].target, "/data");

        // A machine with mounts alone keeps its storage disk in a file.
        let plain = root.path().join("machines").join("b");
        std::fs::create_dir_all(&plain).unwrap();
        record_mounts(&plain, &mounted(&volume("data"))).unwrap();
        assert!(!storage_disk_on_volume(&plain));
        assert_eq!(storage_disk_device(&plain).unwrap(), None);
    }

    #[test]
    fn a_log_is_one_word_of_a_kind_the_engine_takes() {
        for log in ["zonal:my-bucket", "express:b.1", "10.0.0.2:7000"] {
            check_log(log).unwrap();
        }
        for log in ["", "bucket", "zonal:", ":b", "zonal:b --take", "zonal:b\tx"] {
            assert!(check_log(log).is_err(), "{log:?}");
        }
        let mut volume = StorageVolume::new("v", None, None).unwrap();
        assert_eq!(volume.log(), None);
        volume.attach_flags = ["--sync", "peer", "--peer", "zonal:b"]
            .map(str::to_string)
            .to_vec();
        assert_eq!(volume.log(), Some("zonal:b"));
    }

    /// The one mount of `volume` at `/data`, as a machine would record it.
    fn mounted(volume: &StorageVolume) -> Vec<Mount> {
        vec![Mount {
            volume: volume.clone(),
            target: "/data".to_string(),
            read_only: false,
        }]
    }

    /// The volume the machine in `vm_dir` has recorded, if it has one.
    fn recorded(vm_dir: &Path) -> Option<StorageVolume> {
        recorded_mounts(vm_dir)
            .unwrap()
            .into_iter()
            .next()
            .map(|mount| mount.volume)
    }

    #[test]
    fn a_volume_is_xfs_unless_told_and_its_filesystem_is_recorded() {
        let root = tempfile::tempdir().unwrap();
        let vm_dir = root.path().join("machines").join("m1");
        std::fs::create_dir_all(&vm_dir).unwrap();
        let chosen = StorageVolume::new("data", Some(Path::new("/srv/vol")), None).unwrap();
        assert_eq!(chosen.filesystem, Filesystem::Xfs);
        record_mounts(&vm_dir, &mounted(&chosen)).unwrap();
        assert_eq!(recorded(&vm_dir).unwrap().filesystem, Filesystem::Xfs);

        let ext4 = chosen.with_filesystem("ext4".parse().unwrap());
        record_mounts(&vm_dir, &mounted(&ext4)).unwrap();
        assert_eq!(recorded(&vm_dir).unwrap().filesystem, Filesystem::Ext4);

        assert!("btrfs".parse::<Filesystem>().is_err());
    }

    #[test]
    fn a_recorded_volume_reads_back() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("0123abcd");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(recorded(&dir), None);
        let volume =
            StorageVolume::new("team-a.db_1", Some(Path::new("/srv/vol")), Some(20)).unwrap();
        record_mounts(&dir, &mounted(&volume)).unwrap();
        assert_eq!(recorded(&dir), Some(volume));
        let default = StorageVolume::new("x", None, Some(0)).unwrap();
        assert_eq!(default.daemon_dir, PathBuf::from(DEFAULT_DAEMON_DIR));
        assert_eq!(default.size_gib, None, "no size means the volume's default");
    }

    #[test]
    fn attach_flags_are_checked_recorded_and_sent() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("flags");
        std::fs::create_dir_all(&dir).unwrap();
        let volume = StorageVolume::new("keyed", Some(Path::new("/srv/vol")), Some(10))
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
        record_mounts(&dir, &mounted(&volume)).unwrap();
        assert_eq!(recorded(&dir), Some(volume));
        forget(&dir);
    }

    #[test]
    fn first_volumes_started_together_agree_on_one_key() {
        use std::os::unix::fs::PermissionsExt;
        for round in 0..20 {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("keys");
            let together = std::sync::Barrier::new(16);
            let keys: Vec<_> = std::thread::scope(|scope| {
                let started: Vec<_> = (0..16)
                    .map(|_| {
                        scope.spawn(|| {
                            together.wait();
                            namespace_key(&dir, "ta", None).map(|path| std::fs::read(path).unwrap())
                        })
                    })
                    .collect();
                started.into_iter().map(|t| t.join().unwrap()).collect()
            });
            let kept = std::fs::read(dir.join("ta.key")).unwrap();
            assert_eq!(kept.len(), 32);
            for key in keys {
                assert_eq!(key.unwrap(), kept, "round {round}");
            }
            let mode = std::fs::metadata(dir.join("ta.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(
                std::fs::read_dir(&dir).unwrap().count(),
                1,
                "nothing is left behind"
            );
        }
    }

    #[test]
    fn a_key_command_gives_every_host_the_same_key_and_no_host_makes_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            let path = root.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        // The same for a namespace wherever it is asked, and another for another.
        let store = script(
            "store",
            &format!("[ \"$1\" = ta ] && {{ echo {hex}; exit 0; }}; echo \"no secret for $1\" >&2; exit 3"),
        );
        let (host_a, host_b) = (root.path().join("a"), root.path().join("b"));
        let key_a = namespace_key(&host_a, "ta", Some(&store)).unwrap();
        let key_b = namespace_key(&host_b, "ta", Some(&store)).unwrap();
        let bytes = std::fs::read(&key_a).unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[..4], [0x00, 0x11, 0x22, 0x33]);
        assert_eq!(bytes, std::fs::read(&key_b).unwrap(), "two hosts, one key");
        assert_eq!(
            std::fs::metadata(&key_a).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A namespace the store has no key for gets none: nothing is made here.
        let refused = namespace_key(&host_a, "tb", Some(&store))
            .unwrap_err()
            .to_string();
        assert!(refused.contains("no secret for tb"), "{refused}");
        assert!(!host_a.join("tb.key").exists());
        // What is not a key is not kept, and is not repeated.
        let short = script("short", "echo deadbeef");
        let refused = namespace_key(&host_a, "tc", Some(&short))
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("printed 8 characters") && !refused.contains("deadbeef"),
            "{refused}"
        );
        assert!(!host_a.join("tc.key").exists());
        let wrong = script("wrong", &format!("echo {}", "z".repeat(64)));
        assert!(namespace_key(&host_a, "td", Some(&wrong)).is_err());
        assert!(namespace_key(&host_a, "te", Some(&root.path().join("missing"))).is_err());
        // A key already kept is used without asking again.
        let never = script("never", "exit 9");
        assert_eq!(namespace_key(&host_a, "ta", Some(&never)).unwrap(), key_a);
        // Without a command a host makes its own, as before, and two hosts' differ.
        let own_a = std::fs::read(namespace_key(&host_a, "tz", None).unwrap()).unwrap();
        let own_b = std::fs::read(namespace_key(&host_b, "tz", None).unwrap()).unwrap();
        assert_ne!(own_a, own_b);
    }

    #[test]
    fn a_paused_machine_still_holds_the_volume_it_let_go() {
        let root = tempfile::tempdir().unwrap();
        let paused_dir = root.path().join("vms").join("paused");
        let other_dir = root.path().join("vms").join("other");
        std::fs::create_dir_all(&paused_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        let mine = StorageVolume::new("ta.data", Some(Path::new("/srv/vol")), None).unwrap();
        record_mounts(&paused_dir, &mounted(&mine)).unwrap();
        let paused = vec![
            ("other".to_string(), other_dir),
            ("p1".to_string(), paused_dir),
        ];
        assert_eq!(paused_holder("ta.data", &paused), Some("p1".to_string()));
        // Another volume, or the same name in another namespace, is nobody's.
        assert_eq!(paused_holder("tb.data", &paused), None);
        assert_eq!(paused_holder("ta.data", &[]), None, "no machine is paused");
    }

    #[test]
    fn records_are_kept_where_the_machine_cannot_write() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("vms").join("0123abcd");
        std::fs::create_dir_all(&dir).unwrap();
        let volume = StorageVolume::new("mine", Some(Path::new("/srv/vol")), None).unwrap();
        record_mounts(&dir, &mounted(&volume)).unwrap();
        // Nothing lands in the machine's directory, which its VMM can write.
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        let records = root.path().join("disk-volumes");
        let mode = std::fs::metadata(&records).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(records.join("0123abcd").join(MOUNTS_FILE).is_file());
        // A record written into the machine's directory is not believed: a VMM
        // cannot name another machine's volume as its own.
        let other = root.path().join("vms").join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(
            other.join(MOUNTS_FILE),
            "someone-elses\t/var/lib/mighty\t\t\txfs\t/data\t0\n",
        )
        .unwrap();
        assert_eq!(recorded(&other), None);
        assert!(!on_volumes(&other));
        assert!(on_volumes(&dir));
        forget(&dir);
        assert_eq!(recorded(&dir), None);
    }

    /// A clone of a clone is named after the first volume, so the name does not
    /// grow with each branch: three machine names of the cloud's length passed
    /// the limit of a volume's name.
    #[test]
    fn branch_batch_records_each_targets_own_mount() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.db", Some(root.path()), None).unwrap();
        let mut mounts = mounted(&volume);
        mounts[0].read_only = true;
        record_mounts(&source, &mounts).unwrap();
        std::fs::write(branch_snapshot_file(&source), "base").unwrap();
        let listener = UnixListener::bind(root.path().join("ctl.sock")).unwrap();
        let server = std::thread::spawn(move || {
            drop(listener.accept().unwrap()); // reachability check
            let (mut peer, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&peer).read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "clone-batch org.db@base org.db.a org.db.b");
            writeln!(peer, "ok").unwrap();
        });
        let targets = ["a", "b"].map(|name| target(root.path(), name));
        assert!(clone_for_branches(&source, &targets).unwrap());
        server.join().unwrap();
        for CloneTarget {
            vm_dir: dir,
            machine,
            ..
        } in targets
        {
            let name = format!("org.db.{machine}");
            mounts[0].volume.name = name.clone();
            assert_eq!(recorded_mounts(&dir).unwrap(), mounts);
            assert_eq!(recorded_origins(&dir)[&name], "org.db");
            assert_eq!(std::fs::read_to_string(owned_file(&dir)).unwrap(), name);
        }
    }

    /// A volume daemon in `dir` that answers every request, and what it was
    /// asked, until `done` is sent.
    fn answering_daemon(dir: &Path) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::os::unix::net::UnixListener::bind(dir.join("ctl.sock")).unwrap();
        let dir = dir.to_path_buf();
        std::thread::spawn(move || {
            let mut asked = Vec::new();
            for peer in listener.incoming() {
                let mut peer = peer.unwrap();
                let mut line = String::new();
                if BufReader::new(&peer).read_line(&mut line).unwrap() == 0 {
                    continue; // reachability check
                }
                let words: Vec<_> = line.split_whitespace().collect();
                if words == ["done"] {
                    break;
                }
                let volume = dir.join(words[1]);
                match words[0] {
                    "attach" => {
                        std::fs::create_dir_all(&volume).unwrap();
                        std::fs::write(volume.join("dev"), "/dev/copy").unwrap();
                        writeln!(peer, "ok").unwrap();
                    }
                    "detach" => {
                        let _ = std::fs::remove_file(volume.join("dev"));
                        writeln!(peer, "ok epoch 1 generation 1").unwrap();
                    }
                    _ => writeln!(peer, "ok").unwrap(),
                }
                asked.push(format!("{} {}", words[0], words[1]));
            }
            asked
        })
    }

    fn asked_of(daemon: std::thread::JoinHandle<Vec<String>>, dir: &Path) -> Vec<String> {
        use std::io::Write;
        let mut end = std::os::unix::net::UnixStream::connect(dir.join("ctl.sock")).unwrap();
        writeln!(end, "done").unwrap();
        daemon.join().unwrap()
    }

    fn target<'a>(root: &Path, machine: &'a str) -> CloneTarget<'a> {
        CloneTarget {
            vm_dir: root.join("vms").join(machine),
            machine,
            names: BranchVolumeNames::new(),
        }
    }

    /// A volume the caller named is the caller's: the machine may by then run
    /// on another host, on that volume, so deleting it here must not take the
    /// volume from under it. A branch that never came up takes it along.
    #[test]
    fn a_volume_the_caller_named_outlives_the_branch_it_was_cloned_for() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let disk = StorageVolume::new("org.root", Some(root.path()), None).unwrap();
        let data = StorageVolume::new("org.db", Some(root.path()), None).unwrap();
        let mut mounts = mounted(&data);
        mounts.push(as_storage_disk(disk, 20).unwrap());
        record_mounts(&source, &mounts).unwrap();
        std::fs::write(branch_snapshot_file(&source), "base").unwrap();
        let ask = |path: &str, name: &str| {
            branch_volume_names(&source, &[(path.into(), name.into())].into())
        };
        assert!(ask("/elsewhere", "new").is_err());
        assert!(ask("/", "bad/name").is_err());
        let mut targets = ["ran", "failed"].map(|name| target(root.path(), name));
        for target in &mut targets {
            target.names = ask("/", &format!("new-{}", target.machine)).unwrap();
        }
        clone_for_branches(&source, &targets).unwrap();
        let [ran, failed] = targets.map(|target| target.vm_dir);
        let recorded = recorded_mounts(&ran).unwrap();
        let names: Vec<_> = recorded.iter().map(|m| m.volume.name.as_str()).collect();
        assert_eq!(names, ["org.db.ran", "org.new-ran"]);
        // A branch of that branch is named after the new volume.
        assert_eq!(recorded_origins(&ran)["org.new-ran"], "org.new-ran");

        discard(&ran);
        discard_branch(&failed);

        assert!(!records_dir(&ran).exists() && !records_dir(&failed).exists());
        let deleted: Vec<_> = asked_of(daemon, root.path())
            .into_iter()
            .filter(|asked| asked.starts_with("delete"))
            .collect();
        assert_eq!(
            deleted,
            [
                "delete org.db.ran",
                "delete org.db.failed",
                "delete org.new-failed"
            ]
        );
    }

    /// A create or restore that never finished took its clones' records with
    /// it only when they were inside its directory, and they are not: the
    /// clones stayed in the store and the record attached them to the next
    /// machine of that name. A caller that removed the directory first counts.
    #[test]
    fn a_creation_that_never_finished_leaves_no_volume_behind() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.db", Some(root.path()), None).unwrap();
        record_mounts(&source, &mounted(&volume)).unwrap();
        std::fs::write(branch_snapshot_file(&source), "base").unwrap();
        let db = crate::db::SmolvmDb::open_at(&root.path().join("test.db")).unwrap();
        // One left as it was, one whose caller rolled back by removing its
        // directory first, as a server restore does.
        for (machine, remove_dir) in [("kept-dir", false), ("removed-dir", true)] {
            let lease = crate::db::VmCreationLease::reserve(db.clone(), machine).unwrap();
            let dir = crate::agent::vm_data_dir(machine);
            clone_for_branch(&source, &dir, machine).unwrap();
            assert!(records_dir(&dir).exists());
            if remove_dir {
                std::fs::remove_dir_all(&dir).unwrap();
            }
            drop(lease);
            assert!(!records_dir(&dir).exists(), "{machine}");
        }
        let deleted: Vec<_> = asked_of(daemon, root.path())
            .into_iter()
            .filter(|asked| asked.starts_with("delete"))
            .collect();
        assert_eq!(
            deleted,
            ["delete org.db.kept-dir", "delete org.db.removed-dir"]
        );
    }

    /// A branch whose boot failed left its clone attached, and the next branch
    /// of that name was refused because the clone already existed.
    #[test]
    fn a_discarded_branch_leaves_no_volume_behind() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.db", Some(root.path()), None).unwrap();
        record_mounts(&source, &mounted(&volume)).unwrap();
        hold(&source, "org.db").unwrap();
        std::fs::write(branch_snapshot_file(&source), "base").unwrap();
        let branch = root.path().join("vms/kid");
        clone_for_branch(&source, &branch, "kid").unwrap();
        hold(&branch, "org.db.kid").unwrap();
        let clone = recorded_mounts(&branch).unwrap()[0].volume.clone();
        clone.attach().unwrap();

        discard(&branch);
        discard(&branch); // a rollback may run after a deletion already did

        assert!(!records_dir(&branch).exists());
        assert!(!holds(&branch, "org.db.kid"));
        assert!(holds(&source, "org.db"));
        assert_eq!(
            asked_of(daemon, root.path()),
            [
                "clone org.db@base",
                "attach org.db.kid",
                "detach org.db.kid",
                "delete org.db.kid",
            ],
            "the source's own volume is only cloned"
        );
    }

    #[test]
    fn a_pack_reads_a_copy_of_the_storage_disk_and_deletes_it() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.root", Some(root.path()), None).unwrap();
        record_mounts(&source, &[as_storage_disk(volume, 20).unwrap()]).unwrap();
        let left = left_file(&source, "org.root");
        std::fs::write(&left, "1 1").unwrap();
        // Left by a pack whose process is gone (no pid is this large).
        let abandoned = root.path().join("vms").join("pack-copy-2147483647-1");
        let volume = StorageVolume::new("org.root.old", Some(root.path()), None).unwrap();
        record_mounts(&abandoned, &[as_storage_disk(volume, 20).unwrap()]).unwrap();

        let copy = StorageDiskCopy::of(&source).unwrap().unwrap();
        assert_eq!(copy.device(), Path::new("/dev/copy"));
        assert!(!records_dir(&abandoned).exists());
        let records = records_dir(&copy.dir);
        let name = recorded_mounts(&copy.dir).unwrap()[0].volume.name.clone();
        assert!(name.starts_with("org.root.pack-copy-"), "{name}");
        drop(copy);
        assert!(!records.exists());
        assert_eq!(
            asked_of(daemon, root.path()),
            [
                "delete org.root.old".to_string(),
                "clone org.root".to_string(),
                format!("attach {name}"),
                format!("detach {name}"),
                format!("delete {name}"),
            ],
            "the machine's own volume is only cloned"
        );
        assert_eq!(std::fs::read_to_string(&left).unwrap(), "1 1");
    }

    #[test]
    fn a_checkpoint_carries_the_storage_disk_and_names_only_the_other_volumes() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let named = |name: &str| StorageVolume::new(name, Some(root.path()), None).unwrap();
        let data = Mount {
            volume: named("org.data"),
            target: "/data".to_string(),
            read_only: false,
        };
        let mounts = [as_storage_disk(named("org.root"), 20).unwrap(), data];
        record_mounts(&source, &mounts).unwrap();

        let mut volumes = snapshot_for_checkpoint(&source).unwrap();
        let snapshot = volumes[0].snapshot.clone();
        let copy = StorageDiskCopy::at_checkpoint(&source, &mut volumes).unwrap();
        let name = recorded_mounts(&copy.dir).unwrap()[0].volume.name.clone();
        drop(copy);
        let left: Vec<_> = volumes.iter().map(|volume| volume.name.as_str()).collect();
        assert_eq!(left, ["org.data"], "the checkpoint does not need org.root");
        assert_eq!(
            asked_of(daemon, root.path()),
            [
                "snapshot org.root".to_string(),
                "snapshot org.data".to_string(),
                format!("clone org.root@{snapshot}"),
                format!("attach {name}"),
                "snapshot-delete org.root".to_string(),
                format!("detach {name}"),
                format!("delete {name}"),
            ]
        );
    }

    #[test]
    fn a_checkpoint_keeps_its_volumes_under_names_of_its_callers() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let named = |name: &str| StorageVolume::new(name, Some(root.path()), None).unwrap();
        let data = Mount {
            volume: named("org.data"),
            target: "/data".to_string(),
            read_only: false,
        };
        let mounts = [as_storage_disk(named("org.root"), 20).unwrap(), data];
        record_mounts(&source, &mounts).unwrap();

        let mut volumes = snapshot_for_checkpoint(&source).unwrap();
        let snapshot = volumes[0].snapshot.clone();
        let mut keep = |path: &str, name: &str| keep_volume(&source, &mut volumes, path, name);
        assert!(keep("/", "bad/name").is_err());
        assert!(keep("/", "kept").unwrap());
        assert!(keep("/data", "kept-data").unwrap());
        assert!(!keep("/elsewhere", "kept").unwrap());
        let left: Vec<_> = volumes
            .iter()
            .map(|volume| (volume.name.as_str(), volume.snapshot.as_str()))
            .collect();
        assert_eq!(left, [("org.kept", ""), ("org.kept-data", "")]);
        // A machine whose disk is a file has none to keep.
        assert!(!keep_volume(&source, &mut volumes[1..], "/", "kept").unwrap());
        assert_eq!(
            asked_of(daemon, root.path()),
            [
                "snapshot org.root".to_string(),
                "snapshot org.data".to_string(),
                format!("clone org.root@{snapshot}"),
                "snapshot-delete org.root".to_string(),
                format!("clone org.data@{snapshot}"),
                "snapshot-delete org.data".to_string(),
            ]
        );
    }

    #[test]
    fn a_pack_never_reads_behind_writes_that_have_not_reached_the_store() {
        let root = tempfile::tempdir().unwrap();
        let daemon = answering_daemon(root.path());
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.root", Some(root.path()), None).unwrap();
        record_mounts(&source, &[as_storage_disk(volume, 20).unwrap()]).unwrap();
        let served = root.path().join("org.root");
        std::fs::create_dir_all(&served).unwrap();
        std::fs::write(served.join("dev"), "/dev/source").unwrap();
        // Attached, and not this machine's to let go.
        assert!(StorageDiskCopy::of(&source).is_err());
        // This machine exited without a stop: let go first, then copied.
        hold(&source, "org.root").unwrap();
        drop(StorageDiskCopy::of(&source).unwrap().unwrap());
        let asked = asked_of(daemon, root.path());
        assert_eq!(asked[..2], ["detach org.root", "clone org.root"]);
    }

    #[test]
    fn a_storage_disk_on_a_volume_grows_at_the_next_start() {
        let root = tempfile::tempdir().unwrap();
        let machine = root.path().join("vms/m");
        assert!(!grow_storage_disk(&machine, 50).unwrap());
        assert!(grow_storage_disk(&machine, 16_001).is_err());
        let named = |name: &str| StorageVolume::new(name, Some(root.path()), Some(5)).unwrap();
        let data = Mount {
            volume: named("org.data"),
            target: "/data".to_string(),
            read_only: false,
        };
        record_mounts(
            &machine,
            &[data, as_storage_disk(named("org.root"), 20).unwrap()],
        )
        .unwrap();
        assert!(grow_storage_disk(&machine, 50).unwrap());
        let sizes: Vec<_> = recorded_mounts(&machine)
            .unwrap()
            .iter()
            .map(|mount| mount.volume.size_gib)
            .collect();
        assert_eq!(sizes, [Some(5), Some(50)]);
    }

    #[test]
    fn a_storage_disk_too_large_for_ext4_is_xfs() {
        let root = tempfile::tempdir().unwrap();
        let machine = root.path().join("vms/m");
        let disk = |gib| {
            let volume = StorageVolume::new("org.root", Some(root.path()), None).unwrap();
            as_storage_disk(volume, gib).unwrap()
        };
        assert_eq!(disk(16_000).volume.filesystem, Filesystem::Ext4);
        assert_eq!(disk(16_001).volume.filesystem, Filesystem::Xfs);

        // One made as ext4 cannot follow, and keeps the size it has.
        record_mounts(&machine, &[disk(200)]).unwrap();
        assert!(grow_storage_disk(&machine, 16_001).is_err());
        assert_eq!(
            recorded_mounts(&machine).unwrap()[0].volume.size_gib,
            Some(200)
        );
        record_mounts(&machine, &[disk(20_000)]).unwrap();
        assert!(grow_storage_disk(&machine, 1 << 20).unwrap());
    }

    #[test]
    fn a_pack_names_no_copy_of_the_storage_disk_it_carries() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.root", Some(root.path()), None).unwrap();
        record_mounts(&source, &[as_storage_disk(volume, 20).unwrap()]).unwrap();
        // No daemon is there to clone with, and none is needed.
        assert!(copy_for_pack(&source).unwrap().is_empty());
    }

    #[test]
    fn branch_failure_rolls_back_only_acknowledged_groups() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("vms/source");
        let volume = StorageVolume::new("org.db", Some(root.path()), None).unwrap();
        record_mounts(&source, &mounted(&volume)).unwrap();
        std::fs::write(branch_snapshot_file(&source), "base").unwrap();
        let listener = UnixListener::bind(root.path().join("ctl.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for peer in listener.incoming() {
                let mut peer = peer.unwrap();
                let mut line = String::new();
                if BufReader::new(&peer).read_line(&mut line).unwrap() == 0 {
                    continue; // reachability check
                }
                if line.trim() == "done" {
                    break;
                }
                requests.push(line.trim().to_owned());
                if requests.len() == 2 {
                    writeln!(peer, "error volume org.db.vm33 already exists").unwrap();
                } else {
                    writeln!(peer, "ok").unwrap();
                }
            }
            requests
        });
        let names: Vec<_> = (0..34).map(|i| format!("vm{i}")).collect();
        let targets: Vec<_> = names.iter().map(|name| target(root.path(), name)).collect();
        let error = clone_for_branches(&source, &targets).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        let mut end =
            std::os::unix::net::UnixStream::connect(root.path().join("ctl.sock")).unwrap();
        writeln!(end, "done").unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 34);
        assert_eq!(requests[0].split_whitespace().count(), 34);
        assert_eq!(
            requests[1],
            "clone-batch org.db@base org.db.vm32 org.db.vm33"
        );
        for (i, request) in requests[2..].iter().enumerate() {
            assert_eq!(request, &format!("delete org.db.vm{i}"));
        }
        assert!(targets.iter().all(|t| !records_dir(&t.vm_dir).exists()));
    }

    #[test]
    fn a_clone_of_a_clone_is_named_after_the_first_volume() {
        let volume = "t77c96774dcd99b8df974dd417fb4ad17.vol-7f0bd5d586204322b3ee79e93bdbfd3c";
        let replica = "machine-d02e05d8048541408f56e6866ef77f9e";
        let child = "machine-cbcdb15d49ee4d2b9a5671a15de797ed";
        let none = std::collections::HashMap::new();
        let (first, origin) = clone_name(volume, replica, &none);
        assert_eq!(first, format!("{volume}.{replica}"));
        assert_eq!(origin, volume);
        // What the replica recorded of its clone, as its branch reads it.
        let origins = std::collections::HashMap::from([(first.clone(), origin)]);
        let (second, origin) = clone_name(&first, child, &origins);
        assert_eq!(second, format!("{volume}.{child}"));
        assert_eq!(origin, volume);
        assert!(StorageVolume::new(&second, None, None).is_ok());
        // Without the record (a restore on another host has only the clone's
        // name) the nested name would pass the limit: it is shortened, keeps
        // its namespace, and is the same each time it is asked for.
        assert!(format!("{first}.{child}").len() > VOLUME_NAME_MAX);
        let (short, origin) = clone_name(&first, child, &none);
        assert!(StorageVolume::new(&short, None, None).is_ok(), "{short}");
        assert!(short.starts_with("t77c96774dcd99b8df974dd417fb4ad17.c"));
        assert!(short.ends_with(&format!(".{child}")));
        assert_eq!(origin, first);
        assert_eq!(clone_name(&first, child, &none).0, short);
        assert_ne!(clone_name(volume, child, &none).0, short);
    }

    #[test]
    fn the_engines_account_of_what_is_stored_is_read_whole_or_not_at_all() {
        let parse = |s: &str| serde_json::from_str::<Vec<NamespaceUsage>>(s);
        let said = r#"[{"namespace":"ta","volumes":2,"stored_bytes":262533989},{"namespace":"","volumes":1,"stored_bytes":7}]"#;
        assert_eq!(
            parse(said).unwrap(),
            vec![
                NamespaceUsage {
                    namespace: "ta".into(),
                    volumes: 2,
                    stored_bytes: 262533989
                },
                NamespaceUsage {
                    namespace: String::new(),
                    volumes: 1,
                    stored_bytes: 7
                }
            ]
        );
        assert!(parse("[]").unwrap().is_empty());
        assert!(parse("").is_err());
        assert!(parse(&said[..said.len() - 1]).is_err());
        assert!(parse(r#"[{"volume":"ta.a","live_bytes":1}]"#).is_err());
        assert_eq!(
            serde_json::to_string(&NamespaceUsage {
                namespace: "ta".into(),
                volumes: 2,
                stored_bytes: 5
            })
            .unwrap(),
            r#"{"namespace":"ta","volumes":2,"storedBytes":5}"#
        );
    }

    #[test]
    fn names_that_could_leave_the_daemon_directory_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b"] {
            assert!(StorageVolume::new(bad, None, None).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn only_a_machine_with_volumes_waits_for_a_turn_to_be_released() {
        let root = tempfile::tempdir().unwrap();
        let vm_dir = root.path().join("vms").join("machine");
        assert!(releasing(&vm_dir).await.is_none());
        let owned = owned_file(&vm_dir);
        assert!(owned.starts_with(root.path()));
        std::fs::create_dir_all(owned.parent().unwrap()).unwrap();
        std::fs::write(&owned, "ns.vol\n").unwrap();
        assert!(releasing(&vm_dir).await.is_some());
    }

    #[test]
    fn only_a_delete_refused_for_an_attached_device_is_tried_again_later() {
        assert!(still_attached(&std::io::Error::other(
            "error t1.vol.f3 is attached"
        )));
        assert!(!still_attached(&std::io::Error::other(
            "error t1.vol.f3 has snapshots"
        )));
    }
}

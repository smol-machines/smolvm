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
use std::io::{BufRead, BufReader, Write};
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

    fn command(&self, line: &str) -> Result<String> {
        self.command_within(line, answer_limit(line))
    }

    /// Say `line` to the daemon and wait at most `limit` for its answer. The
    /// daemon answers a request when it is done, and several of them wait for
    /// the store: with no limit a store that could not be reached held a
    /// `machine stop` for ever, and a machine paused for a snapshot stayed
    /// paused. Past the limit the request is an error like any other the
    /// daemon gives; the daemon is not told, and may yet finish it.
    fn command_within(&self, line: &str, limit: std::time::Duration) -> Result<String> {
        let sock = self.daemon_dir.join("ctl.sock");
        let fail = |what: String| Error::agent("storage volume", what);
        let mut stream = std::os::unix::net::UnixStream::connect(&sock).map_err(|e| {
            fail(format!(
                "the volume daemon is not reachable at {}: {e}",
                sock.display()
            ))
        })?;
        stream
            .set_write_timeout(Some(limit))
            .and_then(|()| stream.set_read_timeout(Some(limit)))
            .map_err(|e| fail(e.to_string()))?;
        let unanswered = |e: std::io::Error| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                fail(format!(
                    "the volume daemon did not answer `{}` for volume '{}' within {} s",
                    line.split_whitespace().next().unwrap_or_default(),
                    self.name,
                    limit.as_secs()
                ))
            } else {
                fail(e.to_string())
            }
        };
        writeln!(stream, "{line}").map_err(unanswered)?;
        let mut reply = String::new();
        BufReader::new(stream)
            .read_line(&mut reply)
            .map_err(unanswered)?;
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
            // A socket's path is at most about a hundred bytes, so for a long
            // volume name the engine binds a short one and leaves a link to
            // it here: the link's target is the path a client can connect to.
            return Ok(Served::Socket(
                std::fs::read_link(&socket).unwrap_or(socket),
            ));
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

    /// Commit what the volume holds and release its device. Failure is
    /// reported, not fatal: the next attach picks the volume up either way.
    /// Returns where the volume was left, when the daemon says.
    pub fn detach(&self) -> Option<Left> {
        match self.command(&format!("detach {}", self.name)) {
            Ok(reply) if reply.contains("is not attached") => None,
            Ok(reply) if reply.starts_with("error") => {
                tracing::warn!(volume = %self.name, %reply, "storage volume was not detached");
                None
            }
            Ok(reply) => Left::parse(&reply),
            Err(error) => {
                tracing::warn!(volume = %self.name, %error, "storage volume was not detached");
                None
            }
        }
    }

    /// Where the attached volume stands now.
    fn standing(&self) -> Result<Left> {
        let reply = self.command(&format!("stats {}", self.name))?;
        Left::parse(&reply).ok_or_else(|| {
            Error::agent(
                "storage volume",
                format!(
                    "the volume engine does not say who has had volume '{}' (it predates paused machines with volumes); update `mighty`",
                    self.name
                ),
            )
        })
    }
}

/// How long the daemon is given to answer a request, by what the request has
/// to do. A snapshot is taken with the machine held paused, so it is given
/// less than an attach (which may play what a lost host left in a log) or a
/// detach (which sends everything the volume has not yet sent); the rest are
/// one or two round trips to the store.
fn answer_limit(line: &str) -> std::time::Duration {
    let seconds = match line.split_whitespace().next() {
        Some("detach") => 30 * 60,
        Some("attach") => 10 * 60,
        Some("snapshot") => 5 * 60,
        _ => 60,
    };
    std::time::Duration::from_secs(seconds)
}

/// Where a volume stood when it was last seen: the commit it was at, and
/// which attachment of it that was. Every attach, by any host, is the next
/// attachment; a commit is made only of writes. A volume found at the same
/// commit and at exactly the next attachment has been had by nobody since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Left {
    epoch: u64,
    generation: u64,
}

impl Left {
    fn parse(stats: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(stats).ok()?;
        Some(Self {
            epoch: value.get("epoch")?.as_u64()?,
            generation: value.get("generation")?.as_u64()?,
        })
    }

    fn from_record(text: &str) -> Option<Self> {
        let (epoch, generation) = text.trim().split_once(' ')?;
        Some(Self {
            epoch: epoch.parse().ok()?,
            generation: generation.parse().ok()?,
        })
    }

    /// Whether `now`, just attached, is this volume untouched since.
    fn is_next(self, now: Self) -> bool {
        now.epoch == self.epoch && now.generation == self.generation + 1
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

/// The pause is given up: the machine starts from its disks, whatever they
/// hold now.
pub fn forget_pause_lost(vm_dir: &Path) {
    let _ = std::fs::remove_file(pause_lost_file(vm_dir));
}

/// Attach the volumes of a machine that is about to be resumed, and refuse
/// unless each is exactly as the machine left it at its pause: the machine's
/// saved memory holds its filesystems' own account of those disks, and over
/// a disk that anything has written since, it would write that stale account
/// back. A volume another host has attached in the meantime, even to read, is
/// taken to have changed.
pub fn attach_as_left(vm_dir: &Path) -> Result<()> {
    for mount in recorded_mounts(vm_dir)? {
        let name = &mount.volume.name;
        ensure_daemon(&mount.volume.daemon_dir)?;
        let left = std::fs::read_to_string(left_file(vm_dir, name))
            .ok()
            .and_then(|text| Left::from_record(&text));
        hold(vm_dir, name)?;
        let attached = mount
            .volume
            .attach_served(true)
            .and_then(|_| mount.volume.standing());
        let now = match attached {
            Ok(now) => now,
            Err(error) => {
                release_hold(vm_dir, name);
                return Err(error);
            }
        };
        if !left.is_some_and(|left| left.is_next(now)) {
            mount.volume.detach();
            release_hold(vm_dir, name);
            let _ = std::fs::write(pause_lost_file(vm_dir), name.as_bytes());
            return Err(Error::agent_conflict(
                "resume machine".to_string(),
                format!(
                    "volume '{name}' has been attached since this machine was paused, so its saved memory no longer matches the disk and it cannot be resumed; `machine stop` gives the pause up and leaves the machine stopped, to start from the volume as it is now"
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
    if !is_namespace(namespace) {
        return Err(fail(format!(
            "'{namespace}' is not a namespace (1 to 40 lower-case letters and digits)"
        )));
    }
    Ok(format!("{namespace}.{name}"))
}

/// Whether `namespace` may be one: 1 to 40 lower-case letters and digits.
fn is_namespace(namespace: &str) -> bool {
    !namespace.is_empty()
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
/// Made whole under another name and linked into place, so two first volumes
/// at once agree on one key and nothing reads half of one.
fn namespace_key(dir: &Path, namespace: &str, command: Option<&Path>) -> Result<PathBuf> {
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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
    let staged = dir.join(format!(".{namespace}.key.{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .and_then(|mut file| file.write_all(&secret).and_then(|()| file.sync_all()));
    let linked = written.and_then(|()| match std::fs::hard_link(&staged, &path) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    });
    let _ = std::fs::remove_file(&staged);
    linked.map_err(|e| fail(format!("making {}: {e}", path.display())))?;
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
    let reply = volume.command(&format!("delete {stored}"))?;
    if reply.starts_with("ok") {
        return Ok(());
    }
    Err(Error::agent(
        "storage volume",
        format!("deleting volume '{stored}': {reply}"),
    ))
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

/// The key file a stored volume name's namespace has on this host, if the
/// name is in a namespace that has one: for a volume named by a checkpoint or
/// a pack, which says the stored name and not how it was given.
fn key_of_stored(name: &str) -> Option<PathBuf> {
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let (namespace, _) = name.split_once('.')?;
    // A volume in no namespace may have a dot in its name: what stands before
    // it is then no namespace, and the key command is not asked for its key.
    if !is_namespace(namespace) {
        return None;
    }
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
fn host_tool(name: &str) -> PathBuf {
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
fn format_if_blank(device: &Path, filesystem: Filesystem) -> Result<()> {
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
/// filesystem and the guest fetches the image as for any new disk.
fn fill_storage_disk_if_blank(vm_dir: &Path, device: &Path, filesystem: Filesystem) -> Result<()> {
    if !is_blank(device)? {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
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

/// The place, among a machine's mounts, of the volume that is the machine's
/// own storage disk. No path a caller can name: a mount's path begins with a
/// slash. Such a machine keeps everything its storage disk holds (its image,
/// what its workload has changed, `/workspace`) in the store, and can be
/// started next on a host that has never had it.
pub const STORAGE_DISK: &str = "disk:storage";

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
/// the size the machine sees, and ext4, which is what a machine's storage
/// disk is.
///
/// With a log beyond this host set (`smolvm config volumes --storage-log`),
/// the volume is attached with it: a machine's storage disk holds what the
/// machine was told is safe, and a flush that has only reached this host's
/// disk is lost with the host.
pub fn as_storage_disk(volume: StorageVolume, gib: u64) -> Result<Mount> {
    let mut volume = StorageVolume {
        size_gib: Some(gib).filter(|gib| *gib > 0),
        ..volume
    }
    .with_filesystem(Filesystem::Ext4);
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
        self.attach_flags
            .iter()
            .position(|flag| flag == LOG_FLAG)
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
                "volume '{}' is served over a socket, and a machine's own disk needs a daemon that serves block devices (`mighty node --ublk`)",
                mount.volume.name
            ),
        )),
    }
}

/// Whether the machine's storage disk is a volume.
pub fn storage_disk_on_volume(vm_dir: &Path) -> bool {
    recorded_mounts(vm_dir).is_ok_and(|mounts| mounts.iter().any(Mount::is_storage_disk))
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
        // Taken from a host that is gone: what that host left in the
        // volume's log is played first, which is what the log is for. The
        // flag is for this one attach and is not kept.
        let attached = match mount.volume.log().filter(|_| take) {
            Some(log) => {
                let mut taking = mount.volume.clone();
                taking
                    .attach_flags
                    .extend(["--recover-from".to_string(), log.to_string()]);
                taking.attach_served(false)?
            }
            None => mount.volume.attach_served(!take)?,
        };
        match attached {
            Served::Device(device) => {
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

/// What one namespace keeps in the volume store.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceUsage {
    /// The namespace: the part of a stored volume name before its first '.'
    /// (empty for volumes in none).
    pub namespace: String,
    /// How many volumes it has.
    pub volumes: u64,
    /// The bytes of everything its volumes and their snapshots still need in
    /// the store, as stored, with what several of them share counted once.
    #[serde(alias = "stored_bytes")]
    pub stored_bytes: u64,
}

/// What each namespace keeps in this host's volume store, asked of the engine
/// (`mighty usage --by-namespace`). A clone adds only what it changed, and what
/// a deleted volume left to its clones is counted while they need it. The
/// store is one for every host that names it, so this is the same answer on
/// each of them: ask one host, not all.
pub fn usage_by_namespace() -> Result<Vec<NamespaceUsage>> {
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let store = settings.volumes.store.clone().ok_or_else(|| {
        Error::config(
            "volume store",
            "this host has no volume store (`smolvm config volumes --store ...`)",
        )
    })?;
    let engine = engine_binary(&settings)?;
    let output = std::process::Command::new(&engine)
        .args(["usage", "--by-namespace"])
        .envs(store_environment(&store)?)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::config("volume store", format!("running {}: {e}", engine.display())))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(Error::agent(
            "volume store",
            format!("asking what is stored: {}", said.trim()),
        ));
    }
    parse_usage(&String::from_utf8_lossy(&output.stdout))
}

/// The name of the engine's metric for when its store was last collected.
const COLLECTOR_AGE_METRIC: &str = "mighty_collector_last_run_age_seconds";

/// How long a host's volume engine is given to answer for its metrics.
const COLLECTOR_AGE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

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
    let metrics = (|| {
        let sock = default_daemon_dir().join("ctl.sock");
        let mut stream = std::os::unix::net::UnixStream::connect(sock).ok()?;
        stream.set_write_timeout(Some(COLLECTOR_AGE_WAIT)).ok()?;
        stream.set_read_timeout(Some(COLLECTOR_AGE_WAIT)).ok()?;
        writeln!(stream, "metrics").ok()?;
        let mut said = String::new();
        std::io::Read::read_to_string(&mut stream, &mut said).ok()?;
        Some(said)
    })();
    EngineReport {
        answered: metrics.is_some(),
        collector_age_seconds: metrics.as_deref().and_then(parse_collector_age),
    }
}

/// The collector's age from the engine's metrics, one `name value` to a line.
fn parse_collector_age(metrics: &str) -> Option<u64> {
    metrics.lines().find_map(|line| {
        let (name, value) = line.trim().split_once(' ')?;
        (name == COLLECTOR_AGE_METRIC).then(|| value.trim().parse().ok())?
    })
}

/// The engine's answer, a line of JSON for each namespace. A line that is not
/// one fails the whole answer: an engine that predates the question prints
/// its volumes one by one, and a figure made from part of an answer would be
/// billed.
fn parse_usage(said: &str) -> Result<Vec<NamespaceUsage>> {
    said.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<NamespaceUsage>(line).map_err(|e| {
                Error::agent(
                    "volume store",
                    format!(
                        "the engine's account of what is stored was not understood ({e}): {line}"
                    ),
                )
            })
        })
        .collect()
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
                        "volume '{}' is served over a socket, which a machine run under its own uid cannot reach; serve volumes as block devices on this host (`mighty node --ublk`)",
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
        let reply = mount
            .volume
            .command(&format!("snapshot {} {snapshot}", mount.volume.name))?;
        if !reply.starts_with("ok") {
            return Err(Error::agent(
                "branching",
                format!("snapshotting volume '{}': {reply}", mount.volume.name),
            ));
        }
    }
    std::fs::write(branch_snapshot_file(source_dir), &snapshot)?;
    Ok(())
}

/// Give the branch in `clone_dir` a clone of each volume its source mounts,
/// at the snapshot taken when the source was frozen, mounted where the source
/// has it. A clone copies nothing: it shares what the snapshot holds and
/// keeps what the branch writes. The clones are the branch's own and are
/// deleted with it.
pub fn clone_for_branch(source_dir: &Path, clone_dir: &Path, clone: &str) -> Result<()> {
    let mounts = recorded_mounts(source_dir)?;
    if mounts.is_empty() {
        return Ok(());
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
        clone_dir,
        clone,
        "branching",
        &recorded_origins(source_dir),
    )
}

/// Clone each `(mount, snapshot)` for the machine `machine` in `vm_dir`, named
/// by [`clone_name`], and record the clones as that machine's mounts and as
/// its own to delete. `origins` is what the machine the mounts are cloned
/// from recorded of its own clones.
fn clone_mounts(
    sources: Vec<(Mount, String)>,
    vm_dir: &Path,
    machine: &str,
    operation: &str,
    origins: &std::collections::HashMap<String, String>,
) -> Result<()> {
    let fail = |what: String| Error::agent(operation.to_string(), what);
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let store = settings.volumes.store.clone().ok_or_else(|| {
        fail("this machine's volumes are kept in a volume store, and none is set on this host (`smolvm config volumes --store ...`)".to_string())
    })?;
    let environment = store_environment(&store)?;
    let engine = engine_binary(&settings)?;
    let mut cloned = Vec::new();
    let mut owned: Vec<String> = Vec::new();
    let mut began: Vec<String> = Vec::new();
    // Whatever stops this halfway, the clones made so far are deleted here:
    // nothing else will. A branch that failed was removed with its directory
    // and no more, and its clones stayed in the store, counted against their
    // namespace, under the names the next try would ask for.
    let made = (|| -> Result<()> {
        for (mount, snapshot) in sources {
            let (name, origin) = clone_name(&mount.volume.name, machine, origins);
            let mut volume =
                StorageVolume::new(&name, Some(&mount.volume.daemon_dir), mount.volume.size_gib)?
                    .with_filesystem(mount.volume.filesystem);
            volume.attach_flags = mount.volume.attach_flags.clone();
            let output = std::process::Command::new(&engine)
                .arg("clone")
                .arg("--from")
                // No snapshot named: the volume as it was last committed.
                .arg(if snapshot.is_empty() {
                    mount.volume.name.clone()
                } else {
                    format!("{}@{snapshot}", mount.volume.name)
                })
                .arg("--to")
                .arg(&name)
                .envs(
                    environment
                        .iter()
                        .map(|(key, value)| (*key, value.as_str())),
                )
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|e| fail(format!("running {}: {e}", engine.display())))?;
            if !output.status.success() {
                return Err(fail(format!(
                    "cloning volume '{}' at '{snapshot}' for '{machine}': {}",
                    mount.volume.name,
                    String::from_utf8_lossy(&output.stderr).trim()
                )));
            }
            began.push(format!("{name}\t{origin}"));
            owned.push(name);
            cloned.push(Mount {
                volume,
                target: mount.target,
                read_only: mount.read_only,
            });
            // Recorded as each is made: a machine that fails halfway is deleted
            // with the clones it got.
            std::fs::write(owned_file_made(vm_dir)?, owned.join("\n"))?;
            std::fs::write(origins_file(vm_dir), began.join("\n"))?;
        }
        record_mounts(vm_dir, &cloned)
    })();
    if made.is_err() {
        delete_owned(vm_dir);
        let _ = std::fs::remove_file(owned_file(vm_dir));
    }
    made
}

fn owned_file_made(vm_dir: &Path) -> Result<PathBuf> {
    ensure_records_dir(vm_dir)?;
    Ok(owned_file(vm_dir))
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
        let reply = mount
            .volume
            .command(&format!("snapshot {} {snapshot}", mount.volume.name))?;
        if !reply.starts_with("ok") {
            return Err(Error::agent(
                "checkpoint machine",
                format!("snapshotting volume '{}': {reply}", mount.volume.name),
            ));
        }
        volumes.push(smolvm_pack::format::CheckpointVolume {
            name: mount.volume.name.clone(),
            snapshot: snapshot.clone(),
            target: mount.target,
            read_only: mount.read_only,
            filesystem: mount.volume.filesystem.name().to_string(),
            moves: false,
        });
    }
    Ok(volumes)
}

/// The volumes of a machine being paused, for its pause artifact: each by
/// name, to be taken by whoever resumes the machine. Nothing is copied. On
/// this host the resume holds each to how the pause left it
/// ([`attach_as_left`]); on another host the artifact is all there is, and
/// the volume is taken there as a stopped machine's would be: refused while
/// anything still has it.
pub fn of_paused(vm_dir: &Path) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    Ok(recorded_mounts(vm_dir)?
        .into_iter()
        .map(|mount| smolvm_pack::format::CheckpointVolume {
            name: mount.volume.name.clone(),
            snapshot: String::new(),
            target: mount.target,
            read_only: mount.read_only,
            filesystem: mount.volume.filesystem.name().to_string(),
            moves: true,
        })
        .collect())
}

/// Give the machine restored into `vm_dir` a clone of each volume its
/// checkpoint was taken with, at the checkpoint's snapshot. The data is in
/// the volume store this host is set to use; a host set to another store, or
/// to none, cannot restore such a checkpoint and is told so.
pub fn clone_for_restore(
    vm_dir: &Path,
    machine: &str,
    volumes: &[smolvm_pack::format::CheckpointVolume],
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
        vm_dir,
        machine,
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
    let named = StorageVolume::new(&volume.name, Some(daemon_dir), None)?.with_attach_flags(
        key_of_stored(&volume.name).as_deref(),
        None,
        None,
    )?;
    if volume.target == STORAGE_DISK {
        // No size: the volume exists, and keeps the size it has.
        return as_storage_disk(named, 0);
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
/// until someone deletes them: a pack that names them needs them.
fn copy_for_pack(vm_dir: &Path) -> Result<Vec<smolvm_pack::format::CheckpointVolume>> {
    let mounts = recorded_mounts(vm_dir)?;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let fail = |what: String| Error::agent("pack machine", what);
    let settings = crate::settings::SmolSettings::load().unwrap_or_default();
    let store = settings
        .volumes
        .store
        .clone()
        .ok_or_else(|| fail("no volume store is set on this host".to_string()))?;
    let environment = store_environment(&store)?;
    let engine = engine_binary(&settings)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or_default();
    let mut volumes = Vec::new();
    for mount in mounts {
        let copy = format!("{}.pack-{nanos:x}", mount.volume.name);
        StorageVolume::new(&copy, None, None)?;
        let output = std::process::Command::new(&engine)
            .arg("clone")
            .arg("--from")
            .arg(&mount.volume.name)
            .arg("--to")
            .arg(&copy)
            .envs(
                environment
                    .iter()
                    .map(|(key, value)| (*key, value.as_str())),
            )
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| fail(format!("running {}: {e}", engine.display())))?;
        if !output.status.success() {
            return Err(fail(format!(
                "copying volume '{}': {}",
                mount.volume.name,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        volumes.push(smolvm_pack::format::CheckpointVolume {
            name: copy,
            snapshot: String::new(),
            target: mount.target,
            read_only: mount.read_only,
            filesystem: mount.volume.filesystem.name().to_string(),
            moves: false,
        });
    }
    Ok(volumes)
}

/// The machine is being deleted: delete the volumes that were cloned for it.
/// They are released by now. Best-effort: a volume left behind costs what it
/// alone holds, and the collector removes what nothing names.
pub fn delete_owned(vm_dir: &Path) {
    let Ok(names) = std::fs::read_to_string(owned_file(vm_dir)) else {
        return;
    };
    // By the daemon the machine's volumes are served by, or this host's own
    // where the machine has no volume recorded: a machine whose clones were
    // not all made has none, and its clones were passed over here for it.
    let daemon_dir = recorded_mounts(vm_dir)
        .unwrap_or_default()
        .first()
        .map(|mount| mount.volume.daemon_dir.clone())
        .unwrap_or_else(default_daemon_dir);
    if let Err(error) = ensure_daemon(&daemon_dir) {
        tracing::warn!(%error, "no volume daemon to delete a machine's cloned volumes with");
        return;
    }
    for name in names.lines().filter(|name| !name.is_empty()) {
        let Ok(volume) = StorageVolume::new(name, Some(&daemon_dir), None) else {
            continue;
        };
        match volume.command(&format!("delete {name}")) {
            Ok(reply) if reply.starts_with("ok") => {}
            Ok(reply) => tracing::warn!(volume = name, %reply, "a branch's volume was not deleted"),
            Err(error) => {
                tracing::warn!(volume = name, %error, "a branch's volume was not deleted")
            }
        }
    }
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
    for mount in recorded_mounts(vm_dir).unwrap_or_default() {
        // Only the machine that has the volume lets it go. One that asked
        // for it and was refused, or never started, has nothing to release:
        // detaching here would take the disk from under the machine using it.
        if holds(vm_dir, &mount.volume.name) {
            // How it was left, for a paused machine's resume to hold the
            // volume to ([`attach_as_left`]).
            let record = left_file(vm_dir, &mount.volume.name);
            match mount.volume.detach() {
                Some(left) => {
                    let _ = std::fs::write(&record, format!("{} {}", left.epoch, left.generation));
                }
                None => {
                    let _ = std::fs::remove_file(&record);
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
        };
        assert!(clone_for_restore(&dir, "a", &[named(forged)]).is_err());
        assert!(recorded_mounts(&dir).unwrap().is_empty());
        for bad in ["../x", "a/b", "a b", ".hidden"] {
            let mut volume = named("/data");
            volume.snapshot = bad.to_string();
            assert!(clone_for_restore(&dir, "a", &[volume]).is_err(), "{bad}");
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
    fn a_daemon_that_does_not_answer_is_an_error_and_not_a_wait() {
        let root = tempfile::tempdir().unwrap();
        let listener =
            std::os::unix::net::UnixListener::bind(root.path().join("ctl.sock")).unwrap();
        let volume = StorageVolume::new("db", Some(root.path()), None).unwrap();
        let began = std::time::Instant::now();
        let refused = volume
            .command_within("snapshot db s1", std::time::Duration::from_millis(200))
            .unwrap_err()
            .to_string();
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        assert!(
            refused.contains("did not answer `snapshot` for volume 'db'"),
            "{refused}"
        );
        drop(listener);
        // A machine is held paused for a snapshot, so that waits least.
        let limit = |line: &str| answer_limit(line).as_secs();
        assert!(limit("snapshot db s") < limit("attach db"));
        assert!(limit("attach db") < limit("detach db"));
        assert_eq!(limit("stats db"), 60);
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
        };
        let daemon = Path::new("/var/lib/mighty");
        let storage = named_by_artifact(&named(STORAGE_DISK), daemon).unwrap();
        let fresh =
            as_storage_disk(StorageVolume::new("root", Some(daemon), None).unwrap(), 0).unwrap();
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
    fn the_collectors_age_is_read_from_the_engines_metrics() {
        let metrics = "mighty_volumes_attached 2\nmighty_collector_last_run_age_seconds 1260\nmighty_dirty_mb{volume=\"t1.db\"} 0";
        assert_eq!(parse_collector_age(metrics), Some(1260));
        // A store never collected, or an engine that predates the metric: no line.
        assert_eq!(parse_collector_age("mighty_volumes_attached 0"), None);
        assert_eq!(parse_collector_age(""), None);
        // Not a number, or another metric that only starts with the name.
        assert_eq!(
            parse_collector_age("mighty_collector_last_run_age_seconds soon"),
            None
        );
        assert_eq!(
            parse_collector_age("mighty_collector_last_run_age_seconds_total 5"),
            None
        );
    }

    #[test]
    fn the_engines_account_of_what_is_stored_is_read_whole_or_not_at_all() {
        let said = "{\"namespace\":\"ta\",\"volumes\":2,\"stored_bytes\":262533989}\n{\"namespace\":\"\",\"volumes\":1,\"stored_bytes\":7}\n";
        assert_eq!(
            parse_usage(said).unwrap(),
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
                },
            ]
        );
        assert!(parse_usage("").unwrap().is_empty(), "an empty store");
        // An engine that predates the question answers volume by volume.
        let old = "{\"volume\":\"ta.a\",\"size_bytes\":1,\"live_bytes\":1,\"referenced_bytes\":1,\"own_stored_bytes\":1,\"packs\":1}\n";
        assert!(parse_usage(old).is_err());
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
}

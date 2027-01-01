//! Root's record of the disk backings it attached itself.
//!
//! Under the per-VM uid drop a machine's top disk layers belong to its VMM,
//! which can rewrite their qcow2 headers to name any file as a backing. Root
//! follows those chains at boot, capture, pause, compaction and branching, so
//! a name in a VMM-writable header is no evidence that the machine was given
//! that file. Whenever root creates a layer over a backing it records the pair
//! here, keyed by the layer's identity, in a root-only directory beside the
//! machine directories. A walk admits a backing the chain's own uid owns (its
//! VMM can open it anyway), one named by a layer root wrote and nobody else
//! can, or the one recorded for the layer that names it.
//!
//! A chain naming anything else is refused. A walk hands back the identity of
//! every file it admitted, and root reads a layer only through a descriptor
//! whose identity is one of them, so a header rewritten after the walk cannot
//! steer root to another file.

use std::path::{Path, PathBuf};

/// Record the backing root just attached under `layer`. Best effort: a missing
/// record shows up as a refusal from the next walk, never as a failure here.
///
/// `backing` is a name, often in a directory its machine's VMM owns, and is
/// looked up again here: it is recorded only while it still leads to a file
/// `admitted`, the walk that checked the backing, holds. A link swapped in
/// since then earns no grant.
pub fn record(layer: &Path, backing: &Path, admitted: &Admitted) {
    #[cfg(target_os = "linux")]
    if let Some(root) = enforced_grants() {
        if let Err(error) = imp::record_in(&root, layer, backing, admitted) {
            tracing::warn!(
                layer = %layer.display(),
                backing = %backing.display(),
                %error,
                "could not record disk backing grant"
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (layer, backing, admitted);
}

/// Record the backing that `layer`'s own header names, for a layer root has
/// just written or rebased.
pub fn record_named(layer: &Path) {
    #[cfg(target_os = "linux")]
    if let Some(root) = enforced_grants() {
        // One descriptor for the name it reads and the identity it records,
        // never through a link left at the layer's name: a grant is minted
        // for exactly the file whose header was read.
        if let Err(error) = imp::record_named_in(&root, layer) {
            tracing::warn!(layer = %layer.display(), %error, "could not record disk backing grant");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = layer;
}

/// Have the grants naming a layer admit `staged` too, a file root wrote and is
/// about to rename over it (a flatten in place). Called before the rename, so
/// no walk between the rename and [`rebind_backing`] finds a backing no grant
/// names: on 2026-12-08 seven branches of one source were refused in the
/// tenth of a second its flattened layer took to get its grants.
/// `previous` is the metadata of the layer at `target`, taken before the rename.
pub fn expect_replacement(previous: &std::fs::Metadata, target: &Path, staged: &std::fs::File) {
    #[cfg(target_os = "linux")]
    if let Some(root) = enforced_grants() {
        if let Err(error) = imp::expect_replacement_in(&root, previous, target, staged) {
            tracing::warn!(%error, "could not have disk backing grants admit a layer's replacement");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (previous, target, staged);
}

/// Carry the grants naming a layer over to `replacement`, a file root wrote and
/// has just renamed over it (a flatten in place: the same guest bytes in a new
/// file). Grants are keyed by identity, so without this every layer above it,
/// the live top and every branch on it, would be refused at its next walk.
/// `previous` is the replaced layer's metadata, taken before the rename.
pub fn rebind_backing(previous: &std::fs::Metadata, replacement: &Path) {
    #[cfg(target_os = "linux")]
    if let Some(root) = enforced_grants() {
        match imp::rebind_in(&root, previous, replacement) {
            Ok(0) => {}
            Ok(rebound) => tracing::debug!(
                layer = %replacement.display(),
                rebound,
                "disk backing grants moved to a replaced layer"
            ),
            Err(error) => tracing::warn!(
                layer = %replacement.display(),
                %error,
                "could not move disk backing grants to a replaced layer"
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (previous, replacement);
}

/// The files a walk of one chain admitted, its top included.
///
/// Root reads a layer of that chain only through [`Admitted::open`], a
/// descriptor [`Admitted::check`] accepts, or [`Admitted::gate`], so what it
/// reads is a file the walk admitted, whatever a header names by then. It
/// admits everything where nothing is enforced: off Linux, without the uid
/// drop, or for a chain root owns.
#[derive(Clone, Debug, Default)]
pub struct Admitted {
    files: Option<std::sync::Arc<Vec<(u64, u64)>>>,
    backings: Vec<PathBuf>,
}

impl Admitted {
    /// Admits every file: for a chain nothing is enforced on.
    pub fn unchecked() -> Self {
        Self::default()
    }

    /// Whether the walk enforced anything: `false` where it admits every file.
    pub fn is_checked(&self) -> bool {
        self.files.is_some()
    }

    /// The real paths of the backings the walk admitted, nearest first.
    pub fn backings(&self) -> &[PathBuf] {
        &self.backings
    }

    /// Refuse `file`, opened from `path`, unless the walk admitted it.
    pub fn check(&self, file: &std::fs::File, path: &Path) -> crate::Result<()> {
        self.check_io(file, path)
            .map_err(|error| crate::Error::storage("check disk chain", error.to_string()))
    }

    fn check_io(&self, file: &std::fs::File, path: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        if let Some(files) = &self.files {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            if !files.contains(&(metadata.dev(), metadata.ino())) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is not a file of the disk chain smolvm checked",
                        path.display()
                    ),
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = (file, path);
        Ok(())
    }

    /// Open `path` for reading, refused unless the walk admitted it.
    pub fn open(&self, path: &Path) -> crate::Result<std::fs::File> {
        let file = open_options().open(path).map_err(|error| {
            crate::Error::storage("open disk layer", format!("{}: {error}", path.display()))
        })?;
        self.check(&file, path)?;
        Ok(file)
    }

    /// Refuse the file now at `path` unless the walk admitted it, as for a
    /// hard link root has just made to a layer.
    pub fn check_path(&self, path: &Path) -> crate::Result<()> {
        #[cfg(unix)]
        if let Some(files) = &self.files {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(path).map_err(|error| {
                crate::Error::storage("check disk chain", format!("{}: {error}", path.display()))
            })?;
            if !metadata.is_file() || !files.contains(&(metadata.dev(), metadata.ino())) {
                return Err(crate::Error::storage(
                    "check disk chain",
                    format!(
                        "{} is not a file of the disk chain smolvm checked",
                        path.display()
                    ),
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    /// An imago gate that opens only the files this walk admitted.
    pub fn gate(&self) -> AdmittedGate {
        AdmittedGate(self.clone())
    }
}

/// Read-only, never blocking in `open` on a FIFO a VMM put at a name, and
/// never taking a terminal a header names as this process's controlling one.
fn open_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options
}

/// An [`imago`] open gate that refuses every file a walk did not admit, the
/// top it is given included: imago opens a qcow2's backing by the name its
/// header holds when imago reads it, which may not be the one walked.
#[derive(Clone, Debug)]
pub struct AdmittedGate(Admitted);

impl imago::format::gate::ImplicitOpenGate<imago::file::File> for AdmittedGate {
    async fn open_format<F: imago::FormatDriverBuilder<imago::file::File>>(
        &mut self,
        builder: F,
    ) -> std::io::Result<imago::FormatAccess<imago::file::File>> {
        let driver = Box::pin(builder.open(self.clone())).await?;
        Ok(imago::FormatAccess::new(driver))
    }

    async fn open_storage(
        &mut self,
        builder: imago::StorageOpenOptions,
    ) -> std::io::Result<imago::file::File> {
        let path = builder
            .get_filename()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "Filename required")
            })?
            .to_path_buf();
        let mut options = open_options();
        options.write(builder.get_writable());
        #[cfg(target_os = "linux")]
        if builder.get_direct() {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_DIRECT);
        }
        let file = options.open(&path)?;
        self.0.check_io(&file, &path)?;
        imago::file::File::from_open_file(file, builder)
    }
}

/// An [`imago`] open gate for reading a disk in a directory a VMM may own
/// when no walk has admitted it: every file it opens is opened without
/// blocking on a FIFO put at the name, and must be a regular file.
#[derive(Clone, Debug, Default)]
pub struct RegularFileGate;

impl imago::format::gate::ImplicitOpenGate<imago::file::File> for RegularFileGate {
    async fn open_format<F: imago::FormatDriverBuilder<imago::file::File>>(
        &mut self,
        builder: F,
    ) -> std::io::Result<imago::FormatAccess<imago::file::File>> {
        let driver = Box::pin(builder.open(self.clone())).await?;
        Ok(imago::FormatAccess::new(driver))
    }

    async fn open_storage(
        &mut self,
        builder: imago::StorageOpenOptions,
    ) -> std::io::Result<imago::file::File> {
        let path = builder
            .get_filename()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "Filename required")
            })?
            .to_path_buf();
        let mut options = open_options();
        options.write(builder.get_writable());
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut file = options.open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        // imago opens a qcow2's external data file read-write by the name its
        // header holds; smolvm never attaches one, so a header naming one is
        // refused before imago reads it.
        #[cfg(target_os = "linux")]
        if imp::external_data_file(&mut file)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} names an external data file", path.display()),
            ));
        }
        imago::file::File::from_open_file(file, builder)
    }
}

/// Walk the chain under `top` and refuse it when a layer names a backing
/// root did not attach for it, or `top` is a symbolic link. `owner` is the
/// uid the chain belongs to, by default the owner of `top`; `site` names the
/// operation in the refusal.
pub fn admit_chain(top: &Path, owner: Option<u32>, site: &str) -> crate::Result<Admitted> {
    admit(top, owner, site, true)
}

/// [`admit_chain`] for a disk attached raw, whose bytes are the guest's and
/// name nothing: only `top` itself is admitted.
pub fn admit_raw(top: &Path, owner: Option<u32>, site: &str) -> crate::Result<Admitted> {
    admit(top, owner, site, false)
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_GRANTS: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Enforce walks on this thread against the grants in `root`, as under the
/// uid drop, so a test that cannot be root still exercises a refusal.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn enforce_on_this_thread(root: Option<PathBuf>) {
    TEST_GRANTS.with(|grants| *grants.borrow_mut() = root);
}

/// The grants a walk enforces, or `None` where nothing is enforced.
#[cfg(target_os = "linux")]
fn enforced_grants() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(root) = TEST_GRANTS.with(|grants| grants.borrow().clone()) {
        return Some(root);
    }
    crate::process::vm_uid_drop_active().then(grants_root)
}

fn admit(top: &Path, owner: Option<u32>, site: &str, chain: bool) -> crate::Result<Admitted> {
    #[cfg(target_os = "linux")]
    if let Some(root) = enforced_grants() {
        if chain && !imp::backfilled(&root) && root == grants_root() {
            reconcile();
        }
        return match imp::admit_in(&root, top, owner, chain) {
            Ok(None) => Ok(Admitted::unchecked()),
            Ok(Some(walk)) => Ok(Admitted {
                files: Some(std::sync::Arc::new(walk.files)),
                backings: walk.backings,
            }),
            Err(refusal) => {
                tracing::warn!(
                    site,
                    layer = %refusal.layer.display(),
                    backing = %refusal.backing.display(),
                    owner = refusal.owner,
                    reason = refusal.reason,
                    "refused a disk chain"
                );
                Err(crate::Error::storage(site, refusal.to_string()))
            }
        };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (top, owner, site, chain);
    Ok(Admitted::unchecked())
}

/// The uid a machine directory belongs to, the one its VMM runs as under the
/// uid drop. The directory sits in the root-owned machines directory, so its
/// VMM cannot swap it for a link. `None` off Unix or when it cannot be read.
pub fn machine_owner(dir: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(dir).ok().map(|m| m.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// Bring the record up to date with the machines on this node, once per
/// serve start and on the first walk of a node it never ran on: chains
/// created before grants existed are recorded as they stand (once per node),
/// and records whose layer is gone are dropped.
pub fn reconcile() {
    #[cfg(target_os = "linux")]
    if crate::process::vm_uid_drop_active() {
        match imp::reconcile_in(&grants_root(), &crate::agent::vm_cache_root()) {
            Ok((recorded, dropped)) => {
                tracing::info!(recorded, dropped, "disk backing grants reconciled")
            }
            Err(error) => tracing::warn!(%error, "could not reconcile disk backing grants"),
        }
    }
}

/// A volume base at `path` was mounted again, maybe under another device number
/// than the one the grants for it name: have them name this one. The same file
/// by inode and birth, at a path only root writes.
pub fn follow_remount(path: &Path) {
    #[cfg(target_os = "linux")]
    if crate::process::vm_uid_drop_active() {
        match imp::follow_remount_in(&grants_root(), path) {
            Ok(0) => {}
            Ok(moved) => {
                tracing::info!(base = %path.display(), moved, "grants follow a remounted base")
            }
            Err(error) => {
                tracing::warn!(base = %path.display(), %error, "could not move the grants of a remounted base")
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// `<cache_dir>/smolvm/disk-grants/`, a root-only sibling of the VM data
/// dirs that no VMM can reach.
pub fn grants_root() -> PathBuf {
    crate::agent::vm_cache_root()
        .parent()
        .map(|smolvm| smolvm.join("disk-grants"))
        .unwrap_or_else(|| PathBuf::from("/tmp/smolvm-disk-grants"))
}

#[cfg(target_os = "linux")]
mod imp {
    use serde::{Deserialize, Serialize};
    use std::collections::HashSet;
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    /// Marks a node whose pre-existing chains have been recorded.
    const BACKFILLED: &str = ".backfilled-v1";
    /// Deepest chain a walk follows; branching keeps real chains far shallower.
    const MAX_DEPTH: usize = 256;

    /// A file by device, inode and, where the filesystem keeps one, birth
    /// time, so an inode number reused by a later file is not the same file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(super) struct Identity {
        dev: u64,
        ino: u64,
        born: Option<(i64, u32)>,
    }

    impl Identity {
        fn of(metadata: &std::fs::Metadata) -> Self {
            let born = metadata
                .created()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|since| (since.as_secs() as i64, since.subsec_nanos()));
            Self {
                dev: metadata.dev(),
                ino: metadata.ino(),
                born,
            }
        }

        fn file_name(&self) -> String {
            format!("{}-{}", self.dev, self.ino)
        }
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct Grant {
        layer: Identity,
        backing: Identity,
        backing_path: PathBuf,
        /// A file root is about to rename over the backing (a flatten in
        /// place): the layer is admitted on it as on the backing, from before
        /// the rename until the grant is moved to it ([`rebind_in`]). Without
        /// it every walk between the rename and that move found a backing the
        /// grant did not name and refused the chain.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replacement: Option<Identity>,
    }

    /// Why a walk refused a chain: `layer` names `backing`, or for a refused
    /// top, both are the top.
    #[derive(Debug)]
    pub(super) struct Refusal {
        pub layer: PathBuf,
        pub backing: PathBuf,
        pub owner: u32,
        pub reason: &'static str,
    }

    impl std::fmt::Display for Refusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if self.layer == self.backing {
                write!(f, "disk {} {}", self.layer.display(), self.reason)
            } else {
                write!(
                    f,
                    "disk layer {} names backing {}, {}",
                    self.layer.display(),
                    self.backing.display(),
                    self.reason
                )
            }
        }
    }

    /// What a walk admitted: every file by device and inode, top first, and
    /// the real path of each backing.
    #[derive(Debug, Default)]
    pub(super) struct Walk {
        pub files: Vec<(u64, u64)>,
        pub backings: Vec<PathBuf>,
    }

    const NOT_ATTACHED: &str = "which smolvm did not attach for it";
    const EXTERNAL_DATA: &str =
        "names an external data file, which smolvm never attaches to a disk";

    /// Whether a qcow2 header declares an external data file (incompatible
    /// feature bit 2, version 3 on): a second file imago opens, read-write, by
    /// the name the header's data-file extension holds, through no backing
    /// link a walk sees. smolvm never makes such a disk, so a layer that has
    /// one was rewritten by its machine.
    pub(super) fn external_data_file(file: &mut File) -> std::io::Result<bool> {
        const EXTERNAL_DATA_FILE: u64 = 1 << 2;
        file.seek(SeekFrom::Start(0))?;
        let mut header = Vec::with_capacity(80);
        file.by_ref().take(80).read_to_end(&mut header)?;
        if header.len() < 80 || header[..4] != *b"QFI\xfb" {
            return Ok(false);
        }
        let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let incompatible = u64::from_be_bytes(header[72..80].try_into().unwrap());
        Ok(version >= 3 && incompatible & EXTERNAL_DATA_FILE != 0)
    }

    /// A file a header may name: a FIFO there never blocks the open, and a
    /// terminal there never becomes this process's controlling one.
    fn open(path: &Path) -> std::io::Result<File> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
    }

    /// A layer a grant is recorded for: opened without following a link at
    /// its name, and only a regular file.
    fn open_layer(path: &Path) -> std::io::Result<File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Ok(file)
    }

    /// The backing name in a qcow2 header, and whether the header declares
    /// that backing raw. `None` for anything that is not a qcow2 with one.
    fn backing_of(file: &mut File) -> std::io::Result<Option<(String, bool)>> {
        const BACKING_FORMAT: u32 = 0xE279_2ACA;
        file.seek(SeekFrom::Start(0))?;
        let mut header = Vec::with_capacity(104);
        file.by_ref().take(104).read_to_end(&mut header)?;
        if header.len() < 72 || header[..4] != *b"QFI\xfb" {
            return Ok(None);
        }
        let offset = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let length = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
        if offset == 0 || length == 0 || length > 4096 {
            return Ok(None);
        }
        let mut name = vec![0_u8; length];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut name)?;
        let Ok(name) = String::from_utf8(name) else {
            return Ok(None);
        };
        // Header extensions follow a v3 header; the backing format is one.
        let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let mut raw = false;
        if version >= 3 && header.len() == 104 {
            let mut at = u64::from(u32::from_be_bytes(header[100..104].try_into().unwrap()));
            for _ in 0..64 {
                let mut head = [0_u8; 8];
                file.seek(SeekFrom::Start(at))?;
                if file.read_exact(&mut head).is_err() {
                    break;
                }
                let kind = u32::from_be_bytes(head[..4].try_into().unwrap());
                let len = u32::from_be_bytes(head[4..].try_into().unwrap());
                if kind == 0 || len > 4096 {
                    break;
                }
                if kind == BACKING_FORMAT {
                    let mut value = vec![0_u8; len as usize];
                    file.read_exact(&mut value)?;
                    raw = value == b"raw";
                    break;
                }
                at += 8 + u64::from(len.div_ceil(8) * 8);
            }
        }
        Ok(Some((name, raw)))
    }

    fn resolve(layer: &Path, name: &str) -> PathBuf {
        let name = Path::new(name);
        if name.is_absolute() {
            name.to_path_buf()
        } else {
            layer.parent().unwrap_or_else(|| Path::new(".")).join(name)
        }
    }

    /// Record the backing `layer`'s header names, read from the same
    /// descriptor whose identity the grant records.
    pub(super) fn record_named_in(root: &Path, layer: &Path) -> std::io::Result<()> {
        let mut file = open_layer(layer)?;
        let Some((name, _)) = backing_of(&mut file)? else {
            return Ok(());
        };
        let unchecked = super::Admitted::unchecked();
        record_file(root, &file, layer, &resolve(layer, &name), &unchecked)
    }

    pub(super) fn record_in(
        root: &Path,
        layer: &Path,
        backing: &Path,
        admitted: &super::Admitted,
    ) -> std::io::Result<()> {
        record_file(root, &open_layer(layer)?, layer, backing, admitted)
    }

    /// Have every grant whose backing is the file `previous` describes admit
    /// `staged` as well: the file root is about to rename over that backing.
    /// A rename keeps a file's identity, so the grants hold for whichever of
    /// the two a walk finds at the path, at every moment of the rename and of
    /// the move that follows it ([`rebind_in`]). Returns how many grants did.
    pub(super) fn expect_replacement_in(
        root: &Path,
        previous: &std::fs::Metadata,
        target: &Path,
        staged: &File,
    ) -> std::io::Result<usize> {
        let previous = Identity::of(previous);
        let replacement = Identity::of(&staged.metadata()?);
        if replacement == previous {
            return Ok(0);
        }
        let target = target.canonicalize()?;
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut expecting = 0;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_none_or(|name| name.starts_with('.'))
            {
                continue;
            }
            let Ok(body) = std::fs::read(entry.path()) else {
                continue;
            };
            let Ok(mut grant) = serde_json::from_slice::<Grant>(&body) else {
                continue;
            };
            if grant.backing != previous || reads_another_name(&grant, &previous, &target) {
                continue;
            }
            grant.replacement = Some(replacement);
            write_grant(root, &grant)?;
            expecting += 1;
        }
        Ok(expecting)
    }

    /// Whether a grant's layer reads the file `previous` describes by a name
    /// other than `target`, where that file still is.
    ///
    /// Machines restored from one checkpoint share its immutable layers as
    /// hard links: one file, a name in each machine's directory, and a grant
    /// per machine for it. A flatten replaces the file at one of those names.
    /// The grants of the other machines must stay on the file their layers
    /// still read: moved, they name a file their headers never will, and every
    /// walk of those machines' chains is refused from then on. On 2026-12-15 a
    /// branch source was refused 8,000 times in an hour that way, after
    /// another restore of the checkpoint it came from flattened its own copy.
    /// A grant whose name no longer holds the file moves as before.
    fn reads_another_name(grant: &Grant, previous: &Identity, target: &Path) -> bool {
        grant.backing_path != target
            && std::fs::metadata(&grant.backing_path)
                .is_ok_and(|there| Identity::of(&there) == *previous)
    }

    /// Point every grant whose backing is the file `previous` described at
    /// `replacement`, the file now at its path. Matched by identity and by the
    /// name the layer reads it by ([`reads_another_name`]), so only layers root
    /// granted the replaced file at that path move, and returns how many did.
    pub(super) fn rebind_in(
        root: &Path,
        previous: &std::fs::Metadata,
        replacement: &Path,
    ) -> std::io::Result<usize> {
        let previous = Identity::of(previous);
        let file = open_layer(replacement)?;
        let backing = Identity::of(&file.metadata()?);
        if backing == previous {
            return Ok(0);
        }
        let backing_path = replacement.canonicalize()?;
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut rebound = 0;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_none_or(|name| name.starts_with('.'))
            {
                continue;
            }
            let Ok(body) = std::fs::read(entry.path()) else {
                continue;
            };
            let Ok(mut grant) = serde_json::from_slice::<Grant>(&body) else {
                continue;
            };
            if grant.backing != previous || reads_another_name(&grant, &previous, &backing_path) {
                continue;
            }
            grant.backing = backing;
            grant.backing_path = backing_path.clone();
            grant.replacement = None;
            write_grant(root, &grant)?;
            rebound += 1;
        }
        Ok(rebound)
    }

    /// Point every grant for the file at `path` at the device it is on now.
    /// Returns how many moved.
    pub(super) fn follow_remount_in(root: &Path, path: &Path) -> std::io::Result<usize> {
        let path = path.canonicalize()?;
        let now = Identity::of(&open_layer(&path)?.metadata()?);
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut moved = 0;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_none_or(|name| name.starts_with('.'))
            {
                continue;
            }
            let Ok(body) = std::fs::read(entry.path()) else {
                continue;
            };
            let Ok(mut grant) = serde_json::from_slice::<Grant>(&body) else {
                continue;
            };
            if grant.backing_path != path
                || grant.backing.dev == now.dev
                || (grant.backing.ino, grant.backing.born) != (now.ino, now.born)
            {
                continue;
            }
            grant.backing = now;
            write_grant(root, &grant)?;
            moved += 1;
        }
        Ok(moved)
    }

    /// Grant `layer_file` the file `backing` leads to now, which must be one
    /// `admitted` holds: checked on the descriptor whose identity is recorded.
    fn record_file(
        root: &Path,
        layer_file: &File,
        layer: &Path,
        backing: &Path,
        admitted: &super::Admitted,
    ) -> std::io::Result<()> {
        let backing_path = resolve(layer, &backing.to_string_lossy()).canonicalize()?;
        let layer = Identity::of(&layer_file.metadata()?);
        let backing_file = open(&backing_path)?;
        admitted.check_io(&backing_file, &backing_path)?;
        let backing = Identity::of(&backing_file.metadata()?);
        write_grant(
            root,
            &Grant {
                layer,
                backing,
                backing_path,
                replacement: None,
            },
        )
    }

    fn write_grant(root: &Path, grant: &Grant) -> std::io::Result<()> {
        ensure_root(root)?;
        let body = serde_json::to_vec(grant)?;
        let mut staged = tempfile::NamedTempFile::new_in(root)?;
        std::io::Write::write_all(&mut staged, &body)?;
        // On the disk before it has its name, and the name on the disk after:
        // a host that lost power within half a minute of a machine being made
        // came back with this record there and empty, and root then refused
        // the machine's own disks as a chain it had never attached. The
        // machine was listed and could not be started again.
        staged.as_file().sync_all()?;
        staged
            .persist(root.join(grant.layer.file_name()))
            .map_err(|error| error.error)?;
        File::open(root)?.sync_all()?;
        Ok(())
    }

    fn ensure_root(root: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(root)?;
        let metadata = std::fs::symlink_metadata(root)?;
        if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(std::io::Error::other(format!(
                "{} is not a directory this process owns",
                root.display()
            )));
        }
        if metadata.mode() & 0o777 != 0o700 {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// The grant recorded for `layer`: the backing it names, and the file
    /// about to replace that backing when a flatten is publishing one.
    fn granted(root: &Path, layer: &Identity) -> Option<(Identity, Option<Identity>)> {
        let body = std::fs::read(root.join(layer.file_name())).ok()?;
        let grant: Grant = serde_json::from_slice(&body).ok()?;
        (grant.layer == *layer).then_some((grant.backing, grant.replacement))
    }

    /// Whether this node's chains from before grants have been recorded.
    pub(super) fn backfilled(root: &Path) -> bool {
        root.join(BACKFILLED).exists()
    }

    /// Walk the chain under `top`. `None` when nothing is enforced on it (a
    /// chain root owns); otherwise every file it admitted, or the first
    /// backing it could not. A file it cannot open or parse ends the walk:
    /// whatever a consumer then opens there is not among the admitted files.
    pub(super) fn admit_in(
        root: &Path,
        top: &Path,
        owner: Option<u32>,
        chain: bool,
    ) -> Result<Option<Walk>, Refusal> {
        use std::os::fd::AsRawFd;
        let refuse_top = |owner, reason| Refusal {
            layer: top.to_path_buf(),
            backing: top.to_path_buf(),
            owner,
            reason,
        };
        // The top's name is root's, but a VMM owns the directory a machine's
        // disks are in and could leave a link to any file there. A link the
        // chain's own uid made is refused; one someone else made (a `--disk`
        // the user named through a link) is followed.
        let open_top = |flags| {
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | flags)
                .open(top)
        };
        let mut file = match open_top(libc::O_NOFOLLOW) {
            Ok(file) => file,
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                let link_owner = std::fs::symlink_metadata(top).map_or(u32::MAX, |m| m.uid());
                let made_by_machine = match owner {
                    Some(0) => false,
                    Some(owner) => owner == link_owner,
                    None => link_owner != 0,
                };
                if made_by_machine {
                    return Err(refuse_top(
                        owner.unwrap_or(link_owner),
                        "is a symbolic link its machine made",
                    ));
                }
                match open_top(0) {
                    Ok(file) => file,
                    Err(_) => return Ok(Some(Walk::default())),
                }
            }
            Err(_) => return Ok(Some(Walk::default())),
        };
        let Ok(mut metadata) = file.metadata() else {
            return Ok(Some(Walk::default()));
        };
        let owner = owner.unwrap_or(metadata.uid());
        if owner == 0 {
            return Ok(None);
        }
        if !metadata.is_file() {
            return Err(refuse_top(owner, "is not a regular file"));
        }
        let mut walk = Walk {
            files: vec![(metadata.dev(), metadata.ino())],
            backings: Vec::new(),
        };
        let mut current = top.to_path_buf();
        let depth = if chain { MAX_DEPTH } else { 0 };
        let refuse_data_file = |file: &mut File, layer: &Path| match external_data_file(file) {
            Ok(false) => Ok(()),
            // unreadable: no header to name one, or the consumer's own error
            Err(_) => Ok(()),
            Ok(true) => Err(Refusal {
                layer: layer.to_path_buf(),
                backing: layer.to_path_buf(),
                owner,
                reason: EXTERNAL_DATA,
            }),
        };
        refuse_data_file(&mut file, &current)?;
        for _ in 0..depth {
            let Ok(Some((name, raw))) = backing_of(&mut file) else {
                break;
            };
            let backing = resolve(&current, &name);
            // A missing backing is the consumer's own error to report.
            let Ok(next) = open(&backing) else {
                break;
            };
            let Ok(next_metadata) = next.metadata() else {
                break;
            };
            let root_wrote_layer = metadata.uid() == 0 && metadata.mode() & 0o022 == 0;
            let admitted = next_metadata.is_file()
                && (next_metadata.uid() == owner
                    || root_wrote_layer
                    || granted(root, &Identity::of(&metadata)).is_some_and(
                        |(backing, replacement)| {
                            let next = Identity::of(&next_metadata);
                            backing == next || replacement == Some(next)
                        },
                    ));
            if !admitted {
                return Err(Refusal {
                    layer: current,
                    backing,
                    owner,
                    reason: NOT_ATTACHED,
                });
            }
            walk.files.push((next_metadata.dev(), next_metadata.ino()));
            walk.backings.push(
                std::fs::read_link(format!("/proc/self/fd/{}", next.as_raw_fd()))
                    .unwrap_or_else(|_| backing.clone()),
            );
            if raw {
                break;
            }
            current = backing;
            file = next;
            refuse_data_file(&mut file, &current)?;
            metadata = next_metadata;
        }
        Ok(Some(walk))
    }

    /// Every qcow2 layer in a machine directory: its own disks, and those of
    /// its branch generations and checkpoint state a few levels down. The
    /// directory is its VMM's user's, so it is walked without following a
    /// link and each layer is opened (never through a link, never blocking)
    /// as it is found: the file read later is the file found.
    fn machine_layers(
        dir: &crate::nofollow::PinnedDir,
        at: &Path,
        depth: usize,
        into: &mut Vec<(PathBuf, File)>,
    ) {
        let Ok(names) = dir.list() else {
            return;
        };
        for name in names {
            let path = at.join(&name);
            if dir.is_dir(&name) {
                if depth > 0 {
                    if let Ok(child) = dir.pin(&name, false) {
                        machine_layers(&child, &path, depth - 1, into);
                    }
                }
            } else if dir.is_file(&name) && path.extension().is_some_and(|ext| ext == "qcow2") {
                if let Ok(file) = dir.open_file(&name, false) {
                    into.push((path, file));
                }
            }
        }
    }

    /// Whether a backing a layer owned by `layer_owner` names may be granted
    /// as found, for a chain from before grants: one of another user's
    /// (the layer's own needs no grant), and never a root-owned file its
    /// machine's user could not read itself: a VMM running while this pass
    /// runs could have named one.
    fn backfillable(backing: &Path, layer_owner: u32) -> bool {
        std::fs::metadata(backing).is_ok_and(|backing| {
            backing.is_file()
                && backing.uid() != layer_owner
                && (backing.uid() != 0 || backing.mode() & 0o004 != 0)
        })
    }

    pub(super) fn reconcile_in(root: &Path, vms: &Path) -> std::io::Result<(usize, usize)> {
        ensure_root(root)?;
        let started = std::time::SystemTime::now();
        let backfill = !root.join(BACKFILLED).exists();
        let mut layers = Vec::new();
        for entry in std::fs::read_dir(vms)?.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if let Ok(dir) = crate::nofollow::pin_dir(vms, &[name], false) {
                    machine_layers(&dir, &entry.path(), 3, &mut layers);
                }
            }
        }
        let mut live = HashSet::new();
        let mut recorded = 0;
        for (layer, mut file) in layers {
            let Ok(metadata) = file.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let identity = Identity::of(&metadata);
            live.insert(identity.file_name());
            if !backfill || metadata.uid() == 0 {
                continue;
            }
            // Recorded as found: these chains predate grants on this node.
            // Read from the descriptor opened above, whose identity is recorded.
            let Ok(Some((name, _))) = backing_of(&mut file) else {
                continue;
            };
            let backing = resolve(&layer, &name);
            if !backfillable(&backing, metadata.uid()) || granted(root, &identity).is_some() {
                continue;
            }
            let unchecked = super::Admitted::unchecked();
            if record_file(root, &file, &layer, &backing, &unchecked).is_ok() {
                recorded += 1;
            }
        }
        if backfill {
            std::fs::write(root.join(BACKFILLED), b"")?;
        }
        let mut dropped = 0;
        for entry in std::fs::read_dir(root)?.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with('.') || live.contains(name) {
                continue;
            }
            // A layer created while this pass ran was not in its scan.
            let fresh = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified >= started);
            if !fresh && std::fs::remove_file(entry.path()).is_ok() {
                dropped += 1;
            }
        }
        Ok((recorded, dropped))
    }

    #[cfg(test)]
    mod tests {
        use super::super::Admitted;
        use super::*;

        fn qcow2(path: &Path, backing: Option<&str>, raw_backing: bool) {
            let mut bytes = vec![0_u8; 512];
            bytes[..4].copy_from_slice(b"QFI\xfb");
            bytes[4..8].copy_from_slice(&3_u32.to_be_bytes());
            bytes[100..104].copy_from_slice(&104_u32.to_be_bytes());
            if raw_backing {
                bytes[104..108].copy_from_slice(&0xE279_2ACA_u32.to_be_bytes());
                bytes[108..112].copy_from_slice(&3_u32.to_be_bytes());
                bytes[112..115].copy_from_slice(b"raw");
            }
            if let Some(name) = backing {
                bytes[8..16].copy_from_slice(&256_u64.to_be_bytes());
                bytes[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
                bytes[256..256 + name.len()].copy_from_slice(name.as_bytes());
            }
            std::fs::write(path, bytes).unwrap();
        }

        /// As root every file here is one root wrote, which a walk trusts.
        fn running_as_root() -> bool {
            (unsafe { libc::geteuid() }) == 0
        }

        #[test]
        fn the_header_names_its_backing_and_declared_format() {
            let dir = tempfile::tempdir().unwrap();
            let layer = dir.path().join("top.qcow2");
            qcow2(&layer, Some("base.raw"), true);
            let mut file = open(&layer).unwrap();
            assert_eq!(
                backing_of(&mut file).unwrap(),
                Some(("base.raw".to_string(), true))
            );
            qcow2(&layer, Some("/abs/base.qcow2"), false);
            let mut file = open(&layer).unwrap();
            assert_eq!(
                backing_of(&mut file).unwrap(),
                Some(("/abs/base.qcow2".to_string(), false))
            );
            std::fs::write(&layer, b"not a disk").unwrap();
            let mut file = open(&layer).unwrap();
            assert_eq!(backing_of(&mut file).unwrap(), None);
        }

        #[test]
        fn a_chain_the_owner_holds_needs_no_grant() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let base = dir.path().join("base.qcow2");
            let top = dir.path().join("top.qcow2");
            qcow2(&base, None, false);
            qcow2(&top, Some("base.qcow2"), false);
            if running_as_root() {
                return;
            }
            let me = unsafe { libc::geteuid() };
            assert!(admit_in(&grants, &top, None, true).is_ok());
            // Seen as another uid's chain, the same backing is foreign and
            // stays so until root records it for this layer.
            let other = me + 1;
            let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert_eq!(refusal.backing, base);
            record_in(&grants, &top, &base, &Admitted::unchecked()).unwrap();
            assert!(admit_in(&grants, &top, Some(other), true).is_ok());
        }

        #[test]
        fn a_rewritten_header_loses_its_grant() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let given = dir.path().join("given.qcow2");
            let secret = dir.path().join("secret.raw");
            let top = dir.path().join("top.qcow2");
            qcow2(&given, None, false);
            std::fs::write(&secret, b"secret").unwrap();
            qcow2(&top, Some("given.qcow2"), false);
            record_in(&grants, &top, &given, &Admitted::unchecked()).unwrap();
            let other = unsafe { libc::geteuid() } + 1;
            assert!(admit_in(&grants, &top, Some(other), true).is_ok());

            // The VMM points its own top layer, same inode, somewhere else.
            let mut bytes = std::fs::read(&top).unwrap();
            let name = secret.to_str().unwrap();
            bytes[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
            bytes[256..256 + name.len()].copy_from_slice(name.as_bytes());
            std::fs::OpenOptions::new()
                .write(true)
                .open(&top)
                .and_then(|mut file| std::io::Write::write_all(&mut file, &bytes))
                .unwrap();
            let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert_eq!(refusal.backing, secret);

            // A new file under the old name carries no grant either.
            std::fs::remove_file(&top).unwrap();
            qcow2(&top, Some("given.qcow2"), false);
            assert!(admit_in(&grants, &top, Some(other), true).is_err());
        }

        #[test]
        fn a_raw_backing_ends_the_walk() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            // Raw bytes that look like a qcow2 naming something else.
            let base = dir.path().join("base.raw");
            qcow2(&base, Some("/etc/hostname"), false);
            let top = dir.path().join("top.qcow2");
            qcow2(&top, Some("base.raw"), true);
            record_in(&grants, &top, &base, &Admitted::unchecked()).unwrap();
            let other = unsafe { libc::geteuid() } + 1;
            assert!(admit_in(&grants, &top, Some(other), true).is_ok());
        }

        #[test]
        fn reconcile_backfills_once_and_drops_records_of_removed_layers() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let vms = dir.path().join("vms");
            let vm = vms.join("0123456789abcdef");
            let generation = vm.join("d").join("g1");
            std::fs::create_dir_all(&generation).unwrap();
            let shared = dir.path().join("shared.qcow2");
            qcow2(&shared, None, false);
            let top = generation.join("storage.base.qcow2");
            qcow2(&top, Some(shared.to_str().unwrap()), false);

            // Same owner here, so nothing is foreign and nothing recorded,
            // but the pass marks the node backfilled.
            assert_eq!(reconcile_in(&grants, &vms).unwrap(), (0, 0));
            assert!(grants.join(BACKFILLED).exists());

            record_in(&grants, &top, &shared, &Admitted::unchecked()).unwrap();
            let record = grants.join(Identity::of(&std::fs::metadata(&top).unwrap()).file_name());
            assert!(record.exists());
            assert_eq!(reconcile_in(&grants, &vms).unwrap(), (0, 0));
            assert!(record.exists(), "a live layer keeps its record");

            std::fs::remove_file(&top).unwrap();
            // Age the record past the start of the next pass.
            let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
            File::options()
                .write(true)
                .open(&record)
                .unwrap()
                .set_modified(old)
                .unwrap();
            assert_eq!(reconcile_in(&grants, &vms).unwrap(), (0, 1));
            assert!(!record.exists());
        }

        /// A backing is recorded by its name, after the walk that checked it:
        /// a link its machine swapped in since then earns no grant.
        #[test]
        fn a_backing_swapped_after_its_walk_is_not_recorded() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let base = dir.path().join("base.raw");
            let host_file = dir.path().join("host-file");
            let top = dir.path().join("top.qcow2");
            std::fs::write(&base, b"disk").unwrap();
            std::fs::write(&host_file, b"host").unwrap();
            qcow2(&top, Some("base.raw"), true);
            let layer = Identity::of(&std::fs::metadata(&top).unwrap());
            let checked = Identity::of(&std::fs::metadata(&base).unwrap());
            // The base is another uid's, as a machine's is to the service.
            let other = unsafe { libc::geteuid() } + 1;
            let walk = admit_in(&grants, &base, Some(other), false).unwrap();
            let walk = admitted(walk.unwrap());

            std::fs::rename(&base, dir.path().join("base.kept")).unwrap();
            std::os::unix::fs::symlink(&host_file, &base).unwrap();
            assert!(record_in(&grants, &top, &base, &walk).is_err());
            assert_eq!(granted(&grants, &layer), None);

            // The file the walk admitted is recorded, back at its name.
            std::fs::remove_file(&base).unwrap();
            std::fs::rename(dir.path().join("base.kept"), &base).unwrap();
            record_in(&grants, &top, &base, &walk).unwrap();
            assert_eq!(
                granted(&grants, &layer).map(|(backing, _)| backing),
                Some(checked)
            );
        }

        /// A grant is never recorded through a link left at a layer's name:
        /// it would admit whatever the linked file's header names.
        #[test]
        fn a_grant_is_never_recorded_through_a_link() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let real = dir.path().join("real.qcow2");
            let base = dir.path().join("base.qcow2");
            qcow2(&base, None, false);
            qcow2(&real, Some("base.qcow2"), false);
            let link = dir.path().join("storage.qcow2");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(record_named_in(&grants, &link).is_err());
            assert!(record_in(&grants, &link, &base, &Admitted::unchecked()).is_err());
            assert!(!grants.exists() || std::fs::read_dir(&grants).unwrap().next().is_none());
            // the layer itself records, from the same descriptor it read
            record_named_in(&grants, &real).unwrap();
            let identity = Identity::of(&std::fs::metadata(&real).unwrap());
            assert!(grants.join(identity.file_name()).exists());
        }

        /// A VMM can name a terminal it holds as a layer's backing, and a
        /// top may be a link to one. The walk refuses either chain, and no
        /// open on the way takes the terminal as this process's controlling
        /// one, which the VMM could then hang up to kill a server.
        #[test]
        fn a_terminal_a_chain_names_never_becomes_the_controlling_one() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let top = dir.path().join("top.qcow2");
            let link = dir.path().join("link.qcow2");
            let other = unsafe { libc::geteuid() } + 1;
            assert!(!crate::nofollow::takes_controlling_terminal(|terminal| {
                qcow2(&top, Some(terminal.to_str().unwrap()), false);
                let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
                assert_eq!(refusal.backing, terminal);
                std::os::unix::fs::symlink(terminal, &link).unwrap();
                assert!(admit_in(&grants, &link, Some(other), true).is_err());
                assert!(open_layer(terminal).is_err());
                let _ = super::super::Admitted::unchecked().open(terminal);
            }));
        }

        /// The one-time backfill skips a FIFO or link among a machine's
        /// layers without blocking, and never grants a root-owned file the
        /// machine's own user could not read.
        #[test]
        fn backfill_never_blocks_follows_links_or_grants_an_unreadable_root_file() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let vms = dir.path().join("vms");
            let vm = vms.join("0123456789abcdef");
            std::fs::create_dir_all(&vm).unwrap();
            let fifo = std::ffi::CString::new(vm.join("fifo.qcow2").to_str().unwrap()).unwrap();
            // SAFETY: a NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let outside = dir.path().join("outside.qcow2");
            qcow2(&outside, Some("/etc/hostname"), false);
            std::os::unix::fs::symlink(&outside, vm.join("linked.qcow2")).unwrap();
            assert_eq!(reconcile_in(&grants, &vms).unwrap(), (0, 0));
            // root-owned and readable by others is grantable; owner-only is not
            assert!(!backfillable(&dir.path().join("missing"), 1));
            let readable = dir.path().join("readable.raw");
            std::fs::write(&readable, b"x").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o644)).unwrap();
            let me = unsafe { libc::geteuid() };
            assert!(backfillable(&readable, me + 1));
            assert!(
                !backfillable(&readable, me),
                "the layer's own file needs no grant"
            );
            if me == 0 {
                std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
                assert!(!backfillable(&readable, 5001));
            }
        }

        /// Point `top`, the same inode, at `name`, as a VMM rewriting its
        /// own header would.
        fn rename_backing(top: &Path, name: &str) {
            let mut bytes = std::fs::read(top).unwrap();
            bytes[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
            bytes[256..256 + name.len()].copy_from_slice(name.as_bytes());
            bytes[256 + name.len()..].iter_mut().for_each(|b| *b = 0);
            std::fs::OpenOptions::new()
                .write(true)
                .open(top)
                .and_then(|mut file| std::io::Write::write_all(&mut file, &bytes))
                .unwrap();
        }

        fn admitted(walk: Walk) -> super::super::Admitted {
            super::super::Admitted {
                files: Some(std::sync::Arc::new(walk.files)),
                backings: walk.backings,
            }
        }

        #[test]
        fn another_machines_seed_is_refused_without_its_grant() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let seeds = dir.path().join("image-seeds");
            let mine = seeds.join("a".repeat(64)).join("storage.qcow2");
            let theirs = seeds.join("b".repeat(64)).join("storage.qcow2");
            for seed in [&mine, &theirs] {
                std::fs::create_dir_all(seed.parent().unwrap()).unwrap();
                qcow2(seed, None, false);
            }
            let top = dir.path().join("storage.qcow2");
            qcow2(&top, Some(mine.to_str().unwrap()), false);
            record_in(&grants, &top, &mine, &Admitted::unchecked()).unwrap();
            // The chain is another uid's, as a machine's is to the service.
            let other = unsafe { libc::geteuid() } + 1;
            let walk = admit_in(&grants, &top, Some(other), true).unwrap().unwrap();
            assert_eq!(walk.backings, vec![mine.canonicalize().unwrap()]);

            // Its VMM names a seed root never attached for it.
            rename_backing(&top, theirs.to_str().unwrap());
            let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert_eq!(refusal.backing, theirs);
            assert!(refusal.to_string().contains("did not attach"), "{refusal}");
        }

        /// A base mounted again after the host restarted has another device
        /// number; its grants follow it, and no other file's do.
        #[test]
        fn grants_follow_a_base_mounted_again_under_another_device() {
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let base = dir.path().join("base.raw");
            std::fs::write(&base, [0_u8; 512]).unwrap();
            let layer = dir.path().join("cache.qcow2");
            qcow2(&layer, Some(base.to_str().unwrap()), true);
            record_in(&grants, &layer, &base, &Admitted::unchecked()).unwrap();
            let of = |path: &Path| Identity::of(&std::fs::metadata(path).unwrap());
            let now = of(&base);
            let mut grant = Grant {
                layer: of(&layer),
                backing: of(&base),
                backing_path: base.canonicalize().unwrap(),
                replacement: None,
            };
            assert_eq!(follow_remount_in(&grants, &base).unwrap(), 0);
            grant.backing.dev += 1;
            write_grant(&grants, &grant).unwrap();
            assert_eq!(follow_remount_in(&grants, &base).unwrap(), 1);
            assert_eq!(granted(&grants, &grant.layer).unwrap().0, now);
            // Another file at the path is not the one granted.
            grant.backing.ino += 1;
            grant.backing.dev += 1;
            write_grant(&grants, &grant).unwrap();
            assert_eq!(follow_remount_in(&grants, &base).unwrap(), 0);
        }

        /// A flatten in place writes a layer's bytes into a new file and
        /// renames it over the layer. The layers above are admitted on it at
        /// every moment: before the rename, between the rename and the move
        /// of their grants, and after. Moving the grants only after the
        /// rename refused every walk in between.
        #[test]
        fn a_backing_replaced_in_place_is_admitted_at_every_moment() {
            if running_as_root() {
                return;
            }
            let other = unsafe { libc::geteuid() } + 1;
            // A layer, the overlay on it with its grant, and the flattened
            // file staged beside the layer.
            let chain = |dir: &Path| {
                let grants = dir.join("grants");
                let layer = dir.join("layer.qcow2");
                qcow2(&layer, None, false);
                let top = dir.join("overlay.qcow2");
                qcow2(&top, Some(layer.to_str().unwrap()), false);
                record_in(&grants, &top, &layer, &Admitted::unchecked()).unwrap();
                let staged = dir.join("layer.qcow2.flatten.partial");
                qcow2(&staged, None, false);
                (grants, layer, top, staged)
            };

            // The rename alone leaves a backing no grant names.
            let dir = tempfile::tempdir().unwrap();
            let (grants, layer, top, staged) = chain(dir.path());
            let previous = std::fs::metadata(&layer).unwrap();
            std::fs::rename(&staged, &layer).unwrap();
            let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert!(refusal.to_string().contains("did not attach"), "{refusal}");
            assert_eq!(rebind_in(&grants, &previous, &layer).unwrap(), 1);
            admit_in(&grants, &top, Some(other), true).unwrap().unwrap();

            // Announced first, the chain is admitted throughout.
            let dir = tempfile::tempdir().unwrap();
            let (grants, layer, top, staged) = chain(dir.path());
            let previous = std::fs::metadata(&layer).unwrap();
            let announced =
                expect_replacement_in(&grants, &previous, &layer, &File::open(&staged).unwrap())
                    .unwrap();
            assert_eq!(announced, 1);
            admit_in(&grants, &top, Some(other), true).unwrap().unwrap();
            std::fs::rename(&staged, &layer).unwrap();
            admit_in(&grants, &top, Some(other), true).unwrap().unwrap();
            assert_eq!(rebind_in(&grants, &previous, &layer).unwrap(), 1);
            let walk = admit_in(&grants, &top, Some(other), true).unwrap().unwrap();
            assert_eq!(walk.backings, vec![layer.canonicalize().unwrap()]);
            // The grant names the flattened file alone again.
            let record = std::fs::read_dir(&grants)
                .unwrap()
                .flatten()
                .find(|e| !e.file_name().to_string_lossy().starts_with('.'))
                .unwrap();
            let grant: Grant =
                serde_json::from_slice(&std::fs::read(record.path()).unwrap()).unwrap();
            assert_eq!(grant.replacement, None);
            assert_eq!(
                grant.backing,
                Identity::of(&std::fs::metadata(&layer).unwrap())
            );

            // Only the staged file is admitted beside the layer: any other
            // file the header names meanwhile is still refused.
            let dir = tempfile::tempdir().unwrap();
            let (grants, layer, top, staged) = chain(dir.path());
            let previous = std::fs::metadata(&layer).unwrap();
            expect_replacement_in(&grants, &previous, &layer, &File::open(&staged).unwrap())
                .unwrap();
            let theirs = dir.path().join("theirs.qcow2");
            qcow2(&theirs, None, false);
            rename_backing(&top, theirs.to_str().unwrap());
            let refusal = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert_eq!(refusal.backing, theirs);
        }

        /// Two machines restored from one checkpoint read one of its layers
        /// through a hard link each. Flattening one machine's copy leaves the
        /// other's chain admitted, before the rename and after the move.
        #[test]
        fn a_flatten_leaves_the_grants_of_another_machine_on_the_same_file() {
            if running_as_root() {
                return;
            }
            let other = unsafe { libc::geteuid() } + 1;
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let machine = |name: &str| {
                let vm = dir.path().join(name);
                std::fs::create_dir(&vm).unwrap();
                (vm.join("layer.qcow2"), vm.join("overlay.qcow2"))
            };
            let (layer_a, top_a) = machine("a");
            let (layer_b, top_b) = machine("b");
            qcow2(&layer_a, None, false);
            std::fs::hard_link(&layer_a, &layer_b).unwrap();
            for (layer, top) in [(&layer_a, &top_a), (&layer_b, &top_b)] {
                qcow2(top, Some("layer.qcow2"), false);
                record_in(&grants, top, layer, &Admitted::unchecked()).unwrap();
            }
            let admitted = |top: &Path| admit_in(&grants, top, Some(other), true).map(|_| ());

            let staged = dir.path().join("a/layer.qcow2.flatten.partial");
            qcow2(&staged, None, false);
            let previous = std::fs::metadata(&layer_a).unwrap();
            let announced =
                expect_replacement_in(&grants, &previous, &layer_a, &File::open(&staged).unwrap())
                    .unwrap();
            assert_eq!(announced, 1, "only the machine being flattened");
            std::fs::rename(&staged, &layer_a).unwrap();
            admitted(&top_a).unwrap();
            admitted(&top_b).unwrap();
            assert_eq!(rebind_in(&grants, &previous, &layer_a).unwrap(), 1);
            admitted(&top_a).unwrap();
            admitted(&top_b).unwrap();

            // The other machine's copy is then flattened in its turn.
            let staged = dir.path().join("b/layer.qcow2.flatten.partial");
            qcow2(&staged, None, false);
            let previous = std::fs::metadata(&layer_b).unwrap();
            expect_replacement_in(&grants, &previous, &layer_b, &File::open(&staged).unwrap())
                .unwrap();
            std::fs::rename(&staged, &layer_b).unwrap();
            assert_eq!(rebind_in(&grants, &previous, &layer_b).unwrap(), 1);
            admitted(&top_a).unwrap();
            admitted(&top_b).unwrap();
        }

        #[test]
        fn a_root_owned_file_is_refused_as_a_backing() {
            let passwd = Path::new("/etc/passwd");
            if running_as_root() || !passwd.is_file() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let top = dir.path().join("storage.qcow2");
            // Declared raw, the walk would stop after admitting it.
            qcow2(&top, Some("/etc/passwd"), true);
            let me = unsafe { libc::geteuid() };
            let refusal = admit_in(&grants, &top, Some(me), true).unwrap_err();
            assert_eq!(refusal.backing, passwd);
        }

        #[test]
        fn a_link_its_machine_made_is_refused_and_one_from_elsewhere_followed() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let disk = dir.path().join("disk.qcow2");
            qcow2(&disk, None, false);
            let link = dir.path().join("storage.qcow2");
            std::os::unix::fs::symlink(&disk, &link).unwrap();
            let me = unsafe { libc::geteuid() };
            let refusal = admit_in(&grants, &link, Some(me), true).unwrap_err();
            assert!(refusal.to_string().contains("symbolic link"), "{refusal}");
            assert!(admit_in(&grants, &link, Some(me + 1), true).is_ok());
            // A raw disk is refused the same way.
            assert!(admit_in(&grants, &link, Some(me), false).is_err());
        }

        #[test]
        fn only_admitted_files_are_opened_or_kept_linked() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let given = dir.path().join("given.qcow2");
            let secret = dir.path().join("secret.raw");
            let top = dir.path().join("top.qcow2");
            qcow2(&given, None, false);
            std::fs::write(&secret, b"secret").unwrap();
            qcow2(&top, Some("given.qcow2"), false);
            record_in(&grants, &top, &given, &Admitted::unchecked()).unwrap();
            let other = unsafe { libc::geteuid() } + 1;
            let admitted = admitted(admit_in(&grants, &top, Some(other), true).unwrap().unwrap());

            assert!(admitted.open(&top).is_ok());
            assert!(admitted.open(&given).is_ok());
            // What the header names after the walk is never read.
            rename_backing(&top, secret.to_str().unwrap());
            assert!(admitted.open(&secret).is_err());
            let link = dir.path().join("pinned");
            std::fs::hard_link(&secret, &link).unwrap();
            assert!(admitted.check_path(&link).is_err());
            std::fs::remove_file(&link).unwrap();
            std::fs::hard_link(&given, &link).unwrap();
            assert!(admitted.check_path(&link).is_ok());
        }

        /// A real qcow2 at `path`, over `backing` in `format`, for imago.
        fn imago_qcow2(path: &Path, backing: Option<(&str, &str)>) {
            use imago::{FormatCreateBuilder, Storage};
            let builder = || async {
                let storage = imago::file::File::create_open(
                    imago::StorageCreateOptions::new().filename(path).size(0),
                )
                .await?;
                let builder =
                    imago::qcow2::Qcow2::<imago::file::File>::create_builder(storage).size(1 << 20);
                match backing {
                    Some((name, format)) => {
                        builder
                            .backing(name.to_string(), format.to_string())
                            .create()
                            .await
                    }
                    None => builder.create().await,
                }
            };
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(builder())
                .unwrap();
        }

        fn open_through(
            gate: super::super::AdmittedGate,
            top: &Path,
        ) -> std::io::Result<imago::qcow2::Qcow2<imago::file::File>> {
            use imago::FormatDriverBuilder;
            imago::qcow2::Qcow2::<imago::file::File>::builder_path(top)
                .data_file(None)
                .open_sync(gate)
        }

        #[test]
        fn the_gate_refuses_a_backing_named_after_the_walk() {
            if running_as_root() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let given = dir.path().join("given.raw");
            let secret = dir.path().join("secret.raw");
            for raw in [&given, &secret] {
                std::fs::write(raw, vec![7_u8; 1 << 20]).unwrap();
            }
            let top = dir.path().join("top.qcow2");
            imago_qcow2(&top, Some(("given.raw", "raw")));
            record_in(&grants, &top, &given, &Admitted::unchecked()).unwrap();
            let other = unsafe { libc::geteuid() } + 1;
            let admitted = admitted(admit_in(&grants, &top, Some(other), true).unwrap().unwrap());
            assert!(open_through(admitted.gate(), &top).is_ok());

            // Rewritten between the walk and imago's open: imago follows the
            // new name, and the gate refuses what it opens.
            crate::portable_checkpoint::rewrite_qcow2_backing(&top, "secret.raw").unwrap();
            let error = open_through(admitted.gate(), &top).unwrap_err();
            assert!(
                error.to_string().contains("not a file of the disk chain"),
                "{error}"
            );
            // And a fresh walk refuses the chain outright.
            assert!(admit_in(&grants, &top, Some(other), true).is_err());
        }

        /// A layer whose header declares an external data file (a second file
        /// imago opens read-write by a name the header holds) is refused by
        /// the walk and by the gate that opens unwalked disks.
        #[test]
        fn a_layer_naming_an_external_data_file_is_refused() {
            if running_as_root() {
                return;
            }
            use std::io::{Seek, SeekFrom, Write};
            let dir = tempfile::tempdir().unwrap();
            let grants = dir.path().join("grants");
            let top = dir.path().join("top.qcow2");
            imago_qcow2(&top, None);
            let other = unsafe { libc::geteuid() } + 1;
            assert!(admit_in(&grants, &top, Some(other), true).is_ok());
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&top)
                .unwrap();
            assert!(!external_data_file(&mut file).unwrap());
            file.seek(SeekFrom::Start(72)).unwrap();
            file.write_all(&4_u64.to_be_bytes()).unwrap();
            assert!(external_data_file(&mut file).unwrap());
            drop(file);
            let error = admit_in(&grants, &top, Some(other), true).unwrap_err();
            assert!(error.to_string().contains("external data file"), "{error}");
            use imago::FormatDriverBuilder;
            let gated = imago::qcow2::Qcow2::<imago::file::File>::builder_path(&top)
                .open_sync(super::super::RegularFileGate);
            assert!(gated.is_err());
        }
    }
}

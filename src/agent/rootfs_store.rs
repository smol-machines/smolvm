//! Agent rootfs trees a machine is pinned to, kept by content digest.
//!
//! A checkpoint (and a pause) freezes processes that keep the agent rootfs they
//! booted with mapped: busybox, musl, the agent's own files. The host serves
//! that rootfs over virtio-fs, so a restore under a rootfs with other bytes at
//! the same paths gives those processes pages from the wrong userland, and the
//! first program the guest runs dies with a signal. Every machine therefore
//! records the digest of the rootfs it booted with ([`VmRecord::agent_rootfs_digest`]),
//! every checkpoint carries that digest and a copy of the tree, and a live
//! restore boots the tree with that digest: the host's installed rootfs when it
//! still matches, else a copy kept here, installed from the checkpoint by the
//! first restore that needs it. A cold start always takes the installed rootfs,
//! which is how a machine moves onto an upgraded one.
//!
//! Layout: `<cache_dir>/smolvm/agent-rootfs-store/<hex>/`, one tree per
//! digest, written under a staging name and renamed into place once its digest
//! has been checked.
//!
//! [`VmRecord::agent_rootfs_digest`]: crate::config::VmRecord::agent_rootfs_digest

use crate::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The store at one root directory.
pub struct Store {
    root: PathBuf,
}

/// The host's store, `<cache_dir>/smolvm/agent-rootfs-store`.
pub fn host() -> Store {
    Store::at(
        smolvm_paths::cache_dir()
            .or_else(smolvm_paths::data_local_dir)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("smolvm")
            .join("agent-rootfs-store"),
    )
}

/// How long a tree installed or used in the store is kept even when no
/// machine record names it yet.
const PRUNE_GRACE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Remove the trees in the host store that no machine needs: none of the
/// machines' records or pending restores names their digest and they are not
/// the installed rootfs. A restored checkpoint carries its rootfs, so a tree
/// removed here comes back if one is restored again. Best effort; nothing is
/// removed when the machines cannot be listed.
pub fn prune_unreferenced(db: &crate::db::SmolvmDb) {
    // The host store serves the machines of the host's own database; one
    // opened elsewhere (an embedder's or a test's) does not list them all.
    if crate::db::SmolvmDb::default_path().ok().as_deref() != Some(db.path()) {
        return;
    }
    let Ok(records) = db.list_vms() else {
        return;
    };
    let mut referenced = HashSet::new();
    for (name, record) in &records {
        referenced.extend(record.agent_rootfs_digest.clone());
        referenced.extend(crate::portable_checkpoint::pinned_rootfs_digest(
            &super::vm_data_dir(name),
        ));
    }
    host().prune(&referenced, installed_default_digest().as_deref());
}

/// The digest of the host's installed rootfs, `None` when it cannot be read.
pub fn installed_default_digest() -> Option<String> {
    let dir = super::AgentManager::default_rootfs_path().ok()?;
    smolvm_pack::assets::cached_agent_rootfs_digest(&dir).ok()
}

/// The rootfs a machine pinned to `digest` boots: the host's installed one when
/// its digest matches, else the host store's copy.
pub fn resolve(digest: &str) -> Result<PathBuf> {
    host().resolve_with(digest, &super::AgentManager::default_rootfs_path()?)
}

/// The rootfs a branch of a golden boots when the golden runs on `digest` and
/// the installed rootfs differs: `booted`, the directory the golden's record
/// says it booted from, checked against the digest (a fleet roll installs a
/// new rootfs beside the old one and leaves running machines on theirs), else
/// the store's copy. `None` when the host has neither.
pub fn golden_rootfs(booted: Option<&Path>, digest: &str, store: &Store) -> Option<PathBuf> {
    booted
        .filter(|path| tree_has_digest(path, digest))
        .map(Path::to_path_buf)
        .or_else(|| store.installed(digest))
}

/// Whether the rootfs at `path` has `digest`. On macOS a machine started by
/// smolvm 1.34.3 or older recorded the legacy digest, which counts symlink
/// modes, so that one matches too; on Linux the two are always equal.
fn tree_has_digest(path: &Path, digest: &str) -> bool {
    if smolvm_pack::assets::cached_agent_rootfs_digest(path)
        .ok()
        .as_deref()
        == Some(digest)
    {
        return true;
    }
    cfg!(target_os = "macos")
        && smolvm_pack::assets::legacy_agent_rootfs_digest(path)
            .ok()
            .as_deref()
            == Some(digest)
}

/// The hex part of a `sha256:<hex>` digest, refusing anything that could name
/// a path outside the store.
fn hex_of(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hex)
    } else {
        Err(Error::agent(
            "agent rootfs store",
            format!("'{digest}' is not a sha256 rootfs digest"),
        ))
    }
}

/// Whether [`smolvm_pack::assets::agent_rootfs_digest`] leaves the top-level
/// entry `name` out: a readiness marker a host wrote into a rootfs it booted.
/// A tree's digest says nothing about such an entry, so the store keeps none
/// of a tree it installs under that digest.
fn outside_the_digest(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy()
        .starts_with(smolvm_protocol::AGENT_READY_MARKER)
}

/// Remove the top-level entries of the staged tree at `dir` that its digest
/// leaves out, whatever they are, so the tree published is the tree hashed.
fn remove_entries_outside_the_digest(dir: &Path) -> Result<()> {
    let names: Vec<std::ffi::OsString> = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()?;
    for name in names.into_iter().filter(|name| outside_the_digest(name)) {
        let path = dir.join(name);
        if std::fs::symlink_metadata(&path)?.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}

impl Store {
    /// The store rooted at `root`.
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The directory the trees live under.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the tree with `digest` lives, installed or not.
    pub fn path_for(&self, digest: &str) -> Result<PathBuf> {
        Ok(self.root.join(hex_of(digest)?))
    }

    /// The installed tree with `digest`, if the store has one.
    pub fn installed(&self, digest: &str) -> Option<PathBuf> {
        let dir = self.path_for(digest).ok()?;
        let present = std::fs::symlink_metadata(dir.join("sbin/init")).is_ok();
        if present {
            // In use now: [`Store::prune`] leaves a recently used tree alone,
            // so one a restore just picked is not removed before its machine
            // records it.
            let _ = std::fs::File::open(&dir)
                .and_then(|tree| tree.set_modified(std::time::SystemTime::now()));
        }
        present.then_some(dir)
    }

    /// The rootfs a machine pinned to `digest` boots: `default` when its digest
    /// matches, else this store's copy.
    pub fn resolve_with(&self, digest: &str, default: &Path) -> Result<PathBuf> {
        if tree_has_digest(default, digest) {
            return Ok(default.to_path_buf());
        }
        self.installed(digest).ok_or_else(|| {
            Error::agent(
                "agent rootfs",
                format!(
                    "this machine's live state was captured with agent rootfs {digest}, which this \
                     host no longer has (its installed rootfs differs and the store at {} holds no \
                     copy); stop and start the machine to boot it cold on the installed rootfs, or \
                     restore the checkpoint again, which installs the copy it carries",
                    self.root.display()
                ),
            )
        })
    }

    /// Keep a copy of the tree at `source` as the store's copy for `digest`,
    /// if the store does not have one. The tree's digest is checked first, so
    /// a checkpoint that carries one rootfs and names another installs nothing.
    /// The top-level entries the digest leaves out are not copied. `source` is
    /// left as it is: it may be a shared extraction other restores read.
    pub fn install_from_dir(&self, digest: &str, source: &Path) -> Result<PathBuf> {
        if let Some(installed) = self.installed(digest) {
            return Ok(installed);
        }
        let actual = smolvm_pack::assets::agent_rootfs_digest(source)
            .map_err(|e| Error::agent("read agent rootfs", e.to_string()))?;
        if actual != digest {
            return Err(Error::agent(
                "agent rootfs store",
                format!(
                    "the rootfs at {} has digest {actual}, not {digest}",
                    source.display()
                ),
            ));
        }
        let staging = self.staging_dir(digest, "copy")?;
        let result = copy_tree(source, &staging).and_then(|()| self.publish(digest, &staging));
        if result.is_err() {
            remove_tree(&staging);
        }
        result
    }

    /// [`Self::install_from_dir`] from the `agent-rootfs.tar` a checkpoint
    /// carries, which must unpack to a tree with `digest`.
    pub fn install_from_tar(&self, digest: &str, tar: &Path) -> Result<PathBuf> {
        if let Some(installed) = self.installed(digest) {
            return Ok(installed);
        }
        // Compared while the tree is still this call's own staging copy: a
        // published path may be a tree the store already held, which a
        // mismatch must not remove.
        let (actual, staged) = self.unpack_tar(tar)?;
        if actual != digest {
            remove_tree(&staged);
            return Err(Error::agent(
                "agent rootfs store",
                format!(
                    "the rootfs in {} has digest {actual}, not {digest}",
                    tar.display()
                ),
            ));
        }
        self.publish_staged(&actual, staged)
    }

    /// Keep the tree the `agent-rootfs.tar` at `tar` unpacks to, under the
    /// digest it turns out to have (a checkpoint from before the digest was
    /// recorded). Returns that digest and the installed tree.
    pub fn install_tar(&self, tar: &Path) -> Result<(String, PathBuf)> {
        let (digest, staged) = self.unpack_tar(tar)?;
        let path = self.publish_staged(&digest, staged)?;
        Ok((digest, path))
    }

    /// The digest of the tree the `agent-rootfs.tar` at `tar` unpacks to,
    /// installed in the store unless it is `skip` (the host's own rootfs, which
    /// needs no copy). Nothing already in the store is ever removed.
    pub fn install_tar_unless(&self, tar: &Path, skip: Option<&str>) -> Result<String> {
        let (digest, staged) = self.unpack_tar(tar)?;
        if skip == Some(digest.as_str()) {
            remove_tree(&staged);
        } else {
            self.publish_staged(&digest, staged)?;
        }
        Ok(digest)
    }

    /// Unpack `tar` into a staging tree of this call's own and hash it. The
    /// tree holds what the digest covers and nothing else.
    fn unpack_tar(&self, tar: &Path) -> Result<(String, PathBuf)> {
        let unpacked = self.staging_dir("unknown", "unpack")?;
        let result = (|| -> Result<String> {
            std::fs::create_dir(&unpacked)?;
            // Guarded: the `tar` crate reads a long-name or PAX member whole
            // before `unpack_within` sees an entry to check.
            let mut archive = smolvm_pack::guarded_archive(std::fs::File::open(tar)?);
            archive.set_preserve_permissions(true);
            archive.set_overwrite(true);
            unpack_within(
                &mut archive,
                &unpacked,
                smolvm_pack::extract::max_extract_entries(),
                smolvm_pack::extract::max_extract_bytes(),
            )
            .map_err(|e| Error::agent("unpack agent rootfs", e.to_string()))?;
            // The digest skips readiness markers at the top of a tree, and a
            // carried tar can hold anything under such a name.
            remove_entries_outside_the_digest(&unpacked)?;
            smolvm_pack::assets::agent_rootfs_digest(&unpacked)
                .map_err(|e| Error::agent("read agent rootfs", e.to_string()))
        })();
        match result {
            Ok(digest) => Ok((digest, unpacked)),
            Err(error) => {
                remove_tree(&unpacked);
                Err(error)
            }
        }
    }

    /// Publish a staging tree, removing it if publishing fails.
    fn publish_staged(&self, digest: &str, staged: PathBuf) -> Result<PathBuf> {
        let result = self.publish(digest, &staged);
        if result.is_err() {
            remove_tree(&staged);
        }
        result
    }

    /// A free staging path under the store for a tree being installed. Each
    /// call gets its own: installs run concurrently in one server, and one
    /// clearing a path another is still unpacking into would let the second
    /// tree's files land in the first after it was hashed.
    fn staging_dir(&self, label: &str, what: &str) -> Result<PathBuf> {
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::fs::create_dir_all(&self.root)?;
        let label = hex_of(label).map(|hex| &hex[..16]).unwrap_or(label);
        let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let staging = self
            .root
            .join(format!(".{label}-{}-{sequence}.{what}", std::process::id()));
        remove_tree(&staging);
        Ok(staging)
    }

    /// Move the staged tree into place as the store's copy for `digest`.
    fn publish(&self, digest: &str, staging: &Path) -> Result<PathBuf> {
        let destination = self.path_for(digest)?;
        match std::fs::rename(staging, &destination) {
            Ok(()) => Ok(destination),
            // another process installed the same digest meanwhile: theirs is as good
            Err(_) if self.installed(digest).is_some() => {
                remove_tree(staging);
                Ok(destination)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Remove every installed tree whose digest is not in `referenced` (the
    /// digests machines are pinned to) and is not `keep` (the installed
    /// rootfs's own). Best effort.
    pub fn prune(&self, referenced: &HashSet<String>, keep: Option<&str>) {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                // a staging tree from a process that died: gone after a day
                let stale = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(24 * 3600));
                if stale {
                    remove_tree(&entry.path());
                }
                continue;
            }
            let digest = format!("sha256:{name}");
            if referenced.contains(&digest) || keep == Some(digest.as_str()) {
                continue;
            }
            // installed or used within the hour: a restore may hold it before
            // its machine's record names it
            let recent = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_none_or(|age| age < PRUNE_GRACE);
            if recent {
                continue;
            }
            remove_tree(&entry.path());
        }
    }
}

/// Remove a tree of the store, staged or published. A rootfs keeps the
/// directory modes its checkpoint archived (they are part of its digest), also
/// those that keep its owner out. Missing is fine; any other failure is logged,
/// since nothing else reclaims the tree.
fn remove_tree(path: &Path) {
    match crate::util::remove_dir_all_flat(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => tracing::warn!(
            path = %path.display(),
            %error,
            "could not remove an agent rootfs tree from the store"
        ),
        _ => {}
    }
}

/// Unpack `archive` into `dest` as [`tar::Archive::unpack`] does, under the
/// ceilings every other artifact is unpacked under. The tar comes from a
/// checkpoint someone else may have written, and its own size bounds neither
/// what it unpacks to nor what hashing the tree then reads: a sparse entry
/// stores nothing and names any length, and an empty one costs an inode for
/// 512 bytes that compress to almost none. An entry is charged the length it
/// is written at, holes included, as the pack extractor charges a guest tree.
///
/// Not the pack extractor itself, which keeps only the permission bits of a
/// mode: the digest counts the sticky, setuid and setgid bits too (the
/// installed rootfs has a sticky `/tmp`), and the tree must come out with the
/// modes it was packed with.
fn unpack_within<R: std::io::Read>(
    archive: &mut tar::Archive<R>,
    dest: &Path,
    max_entries: u64,
    max_bytes: u64,
) -> std::io::Result<()> {
    let invalid = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let dest = &dest.canonicalize().unwrap_or_else(|_| dest.to_path_buf());
    // Directories last, deepest first, so that one the owner cannot write
    // does not keep its children out.
    let mut directories = Vec::new();
    let mut entries = 0_u64;
    let mut bytes = 0_u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        entries += 1;
        if entries > max_entries {
            return Err(invalid(format!(
                "agent rootfs tar exceeds max entry count ({max_entries}, SMOLVM_PACK_MAX_ENTRIES)"
            )));
        }
        // `size()` is the length written (a sparse entry's logical length, or
        // a PAX `size` record's); the header field is what the tar stores.
        let stored = entry.header().entry_size().unwrap_or(0);
        bytes = bytes.saturating_add(entry.size().max(stored));
        if bytes > max_bytes {
            return Err(invalid(format!(
                "agent rootfs tar exceeds max total size ({max_bytes} bytes, \
                 SMOLVM_PACK_MAX_EXTRACT_BYTES)"
            )));
        }
        if entry.header().entry_type() == tar::EntryType::Directory {
            directories.push(entry);
        } else {
            entry.unpack_in(dest)?;
        }
    }
    directories.sort_by(|a, b| b.path_bytes().cmp(&a.path_bytes()));
    for mut directory in directories {
        directory.unpack_in(dest)?;
    }
    Ok(())
}

/// Copy a tree with its symlinks and permission bits.
fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    copy_tree_in(source, destination, 0, &mut HashMap::new())
}

/// [`copy_tree`] at `depth`, with the first copy made of every multiply
/// linked file by (device, inode): a later name for the same file becomes a
/// hard link to that copy, so a tree with many names for one large file is
/// stored once, as the extraction that produced it charged it.
fn copy_tree_in(
    source: &Path,
    destination: &Path,
    depth: usize,
    copied: &mut HashMap<(u64, u64), PathBuf>,
) -> Result<()> {
    if depth > smolvm_pack::assets::MAX_ROOTFS_DEPTH {
        return Err(Error::agent(
            "agent rootfs store",
            format!(
                "the rootfs nests deeper than {} directories",
                smolvm_pack::assets::MAX_ROOTFS_DEPTH
            ),
        ));
    }
    std::fs::create_dir_all(destination)?;
    std::fs::set_permissions(destination, std::fs::metadata(source)?.permissions())?;
    // Names only, so the directory is closed before descending: holding its
    // entries across the recursion held one descriptor per level.
    let names: Vec<std::ffi::OsString> = std::fs::read_dir(source)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()?;
    for name in names {
        // Not part of the digest the caller checked `source` against: a
        // marker of a machine booted from it, or whatever a carried tree
        // holds under such a name.
        if depth == 0 && outside_the_digest(&name) {
            continue;
        }
        let from = source.join(&name);
        let target = destination.join(&name);
        let metadata = std::fs::symlink_metadata(&from)?;
        let kind = metadata.file_type();
        if kind.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::fs::read_link(&from)?, &target)?;
            #[cfg(not(unix))]
            std::fs::copy(&from, &target)?;
        } else if kind.is_dir() {
            copy_tree_in(&from, &target, depth + 1, copied)?;
        } else {
            #[cfg(unix)]
            let key = {
                use std::os::unix::fs::MetadataExt;
                (metadata.nlink() > 1).then(|| (metadata.dev(), metadata.ino()))
            };
            #[cfg(not(unix))]
            let key: Option<(u64, u64)> = None;
            match key.and_then(|key| copied.get(&key)) {
                Some(first) => std::fs::hard_link(first, &target)?,
                None => {
                    std::fs::copy(&from, &target)?;
                    if let Some(key) = key {
                        copied.insert(key, target);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn rootfs(dir: &Path, agent: &[u8]) {
        std::fs::create_dir_all(dir.join("sbin")).unwrap();
        std::fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        std::fs::write(dir.join("usr/local/bin/smolvm-agent"), agent).unwrap();
        std::os::unix::fs::symlink("/usr/local/bin/smolvm-agent", dir.join("sbin/init")).unwrap();
    }

    #[test]
    fn a_carried_rootfs_never_removes_a_tree_the_store_holds() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        let held = store.install_from_dir(&digest, &source).unwrap();
        let tar_path = temp.path().join("agent-rootfs.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();

        // the tar holds the tree the store has, and names another digest
        let wrong = format!("sha256:{}", "0".repeat(64));
        assert!(store.install_from_tar(&wrong, &tar_path).is_err());
        assert_eq!(store.installed(&digest), Some(held.clone()));

        // the host's own rootfs is the same tree: no copy, and the held one stays
        assert_eq!(
            store.install_tar_unless(&tar_path, Some(&digest)).unwrap(),
            digest
        );
        assert_eq!(store.installed(&digest), Some(held));
    }

    #[test]
    fn entries_the_digest_skips_are_not_installed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();

        // the same tree with entries under the readiness marker's name, which
        // the digest leaves out: a setuid program, a symlink and a directory
        let marker = smolvm_protocol::AGENT_READY_MARKER;
        let helper = source.join(format!("{marker}-helper"));
        std::fs::write(&helper, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::os::unix::fs::symlink("/sbin/init", source.join(format!("{marker}.cafef00d")))
            .unwrap();
        std::fs::create_dir_all(source.join(marker).join("sbin")).unwrap();
        std::fs::write(source.join(marker).join("sbin/init"), b"other").unwrap();
        // one below the top is part of the digest and stays
        std::fs::write(source.join("usr").join(marker), b"kept").unwrap();
        let with_marker_below = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        assert_ne!(with_marker_below, digest);
        let tar_path = temp.path().join("agent-rootfs.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();

        let top = |tree: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(tree)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let from_dir = Store::at(temp.path().join("from-dir"))
            .install_from_dir(&with_marker_below, &source)
            .unwrap();
        assert_eq!(top(&from_dir), ["sbin", "usr"]);
        assert!(from_dir.join("usr").join(marker).is_file());
        assert!(helper.exists(), "the source is left as it is");

        let from_tar = Store::at(temp.path().join("from-tar"))
            .install_from_tar(&with_marker_below, &tar_path)
            .unwrap();
        assert_eq!(top(&from_tar), ["sbin", "usr"]);
        assert!(from_tar.join("usr").join(marker).is_file());

        let (unrecorded, legacy) = Store::at(temp.path().join("legacy"))
            .install_tar(&tar_path)
            .unwrap();
        assert_eq!(unrecorded, with_marker_below);
        assert_eq!(top(&legacy), ["sbin", "usr"]);
    }

    #[test]
    fn hard_links_stay_links_in_the_store() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        std::fs::write(source.join("big"), vec![7u8; 4096]).unwrap();
        for i in 0..8 {
            std::fs::hard_link(source.join("big"), source.join(format!("0link{i}"))).unwrap();
        }
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        let held = store.install_from_dir(&digest, &source).unwrap();
        let inode = std::fs::metadata(held.join("big")).unwrap().ino();
        for i in 0..8 {
            assert_eq!(
                std::fs::metadata(held.join(format!("0link{i}")))
                    .unwrap()
                    .ino(),
                inode
            );
        }
        assert_eq!(std::fs::metadata(held.join("big")).unwrap().nlink(), 9);
        assert_eq!(
            smolvm_pack::assets::agent_rootfs_digest(&held).unwrap(),
            digest
        );
    }

    #[test]
    fn a_rootfs_nested_past_the_limit_is_refused_and_cleaned_up() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        let mut deep = source.clone();
        for _ in 0..=smolvm_pack::assets::MAX_ROOTFS_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let tar_path = temp.path().join("agent-rootfs.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();
        let error = store.install_tar(&tar_path).unwrap_err().to_string();
        assert!(error.contains("nests deeper"), "{error}");
        // nothing staged is left behind to block the next install
        let left: Vec<_> = std::fs::read_dir(temp.path().join("store"))
            .unwrap()
            .flatten()
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(source.join("d")).unwrap();
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        assert!(store.install_from_dir(&digest, &source).unwrap().is_dir());
    }

    /// A tar holding `zeros`, a sparse entry that stores nothing and is `hole`
    /// bytes long, and `dirs` empty directories.
    fn tar_with_a_hole(dirs: usize, hole: u64) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_path("zeros").unwrap();
        header.set_mode(0o644);
        header.set_size(0);
        header.set_entry_type(tar::EntryType::GNUSparse);
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(hole);
        gnu.sparse[0].set_offset(hole);
        gnu.sparse[0].set_length(0);
        header.set_cksum();
        let mut builder = tar::Builder::new(header.as_bytes().to_vec());
        for i in 0..dirs {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            builder
                .append_data(&mut header, format!("d{i}"), std::io::empty())
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn a_carried_rootfs_is_unpacked_within_the_extraction_limits() {
        let temp = tempfile::tempdir().unwrap();
        let unpack = |name: &str, tar: &[u8], max_entries, max_bytes| {
            let dest = temp.path().join(name);
            std::fs::create_dir(&dest).unwrap();
            unpack_within(&mut tar::Archive::new(tar), &dest, max_entries, max_bytes)
                .map(|()| dest)
                .map_err(|error| error.to_string())
        };

        // a hole is charged its length, though the tar stores none of it
        let tar = tar_with_a_hole(2, 1 << 20);
        let error = unpack("long", &tar, 100, (1 << 20) - 1).unwrap_err();
        assert!(error.contains("max total size"), "{error}");
        let error = unpack("many", &tar, 2, 1 << 20).unwrap_err();
        assert!(error.contains("max entry count"), "{error}");
        let dest = unpack("fits", &tar, 3, 1 << 20).unwrap();
        assert_eq!(
            std::fs::metadata(dest.join("zeros")).unwrap().len(),
            1 << 20
        );
        assert!(dest.join("d1").is_dir());

        // and the store refuses one over the host's limit, leaving nothing staged
        let store = Store::at(temp.path().join("store"));
        let tar_path = temp.path().join("agent-rootfs.tar");
        let limit = smolvm_pack::extract::max_extract_bytes();
        std::fs::write(&tar_path, tar_with_a_hole(0, limit.saturating_add(1))).unwrap();
        let error = store.install_tar(&tar_path).unwrap_err().to_string();
        assert!(error.contains("max total size"), "{error}");
        assert_eq!(std::fs::read_dir(store.root()).unwrap().count(), 0);
    }

    #[test]
    fn a_carried_rootfs_keeps_the_modes_its_digest_counts() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        // as the installed rootfs has them: a sticky /tmp, and a directory
        // its owner cannot write with a file in it
        let set_mode = |path: &str, mode| {
            std::fs::set_permissions(source.join(path), PermissionsExt::from_mode(mode)).unwrap()
        };
        std::fs::create_dir_all(source.join("tmp")).unwrap();
        set_mode("tmp", 0o1777);
        std::fs::create_dir_all(source.join("ro")).unwrap();
        std::fs::write(source.join("ro/file"), b"x").unwrap();
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        let tar_path = temp.path().join("agent-rootfs.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();
        set_mode("ro", 0o555);
        let digest_read_only = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        let tar_read_only = temp.path().join("read-only.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_read_only).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();
        set_mode("ro", 0o755);

        let held = store.install_from_tar(&digest, &tar_path).unwrap();
        let mode = std::fs::metadata(held.join("tmp")).unwrap().permissions();
        assert_eq!(mode.mode() & 0o7777, 0o1777);
        let held = store
            .install_from_tar(&digest_read_only, &tar_read_only)
            .unwrap();
        assert_eq!(std::fs::read(held.join("ro/file")).unwrap(), b"x");
        std::fs::set_permissions(held.join("ro"), PermissionsExt::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_tree_with_a_directory_its_owner_may_not_write_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        // archived read-only with a file in it: as it is, only root can empty it
        std::fs::create_dir(source.join("ro")).unwrap();
        std::fs::write(source.join("ro/file"), b"agent data").unwrap();
        let mut deep = source.clone();
        for _ in 0..=smolvm_pack::assets::MAX_ROOTFS_DEPTH {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let set_mode = |dir: &Path, mode: u32| {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        let archive = |name: &str| {
            let tar_path = temp.path().join(name);
            let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
            builder.follow_symlinks(false);
            set_mode(&source.join("ro"), 0o555);
            let appended = builder.append_dir_all(".", &source);
            set_mode(&source.join("ro"), 0o755);
            appended.unwrap();
            builder.finish().unwrap();
            tar_path
        };
        let too_deep = archive("too-deep.tar");
        std::fs::remove_dir_all(source.join("d")).unwrap();
        let tar_path = archive("agent-rootfs.tar");
        let left = || -> Vec<_> {
            std::fs::read_dir(store.root())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect()
        };

        // a tree that cannot be hashed, and one refused for its digest
        let error = store.install_tar(&too_deep).unwrap_err().to_string();
        assert!(error.contains("nests deeper"), "{error}");
        assert!(left().is_empty(), "{:?}", left());
        let wrong = format!("sha256:{}", "0".repeat(64));
        let error = store
            .install_from_tar(&wrong, &tar_path)
            .unwrap_err()
            .to_string();
        assert!(error.contains("has digest"), "{error}");
        assert!(left().is_empty(), "{:?}", left());

        // installed with the mode it carries, which its digest counts
        let (digest, held) = store.install_tar(&tar_path).unwrap();
        let mode = std::fs::metadata(held.join("ro")).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o555);
        // the host's own rootfs is the same tree: the unpacked copy is dropped
        assert_eq!(
            store.install_tar_unless(&tar_path, Some(&digest)).unwrap(),
            digest
        );
        assert_eq!(left().len(), 1, "{:?}", left());

        // pruned once nothing needs it, as is a staging tree a dead process
        // left, here with a directory its owner may not even list
        let stale = store.staging_dir("unknown", "unpack").unwrap();
        std::fs::create_dir_all(stale.join("hidden")).unwrap();
        std::fs::write(stale.join("hidden/file"), b"agent data").unwrap();
        set_mode(&stale.join("hidden"), 0o000);
        let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3600);
        for tree in [&held, &stale] {
            std::fs::File::open(tree)
                .unwrap()
                .set_modified(aged)
                .unwrap();
        }
        store.prune(&HashSet::new(), None);
        assert!(left().is_empty(), "{:?}", left());
    }

    #[test]
    fn concurrent_installs_never_share_a_staging_tree() {
        let temp = tempfile::TempDir::new().unwrap();
        let store = Store::at(temp.path().join("store"));
        let first = store.staging_dir("unknown", "unpack").unwrap();
        std::fs::create_dir(&first).unwrap();
        std::fs::write(first.join("busybox"), b"first").unwrap();
        let second = store.staging_dir("unknown", "unpack").unwrap();
        assert_ne!(first, second);
        // The second install leaves the first one's tree alone.
        assert_eq!(std::fs::read(first.join("busybox")).unwrap(), b"first");
    }

    #[test]
    fn a_tree_is_installed_once_under_its_digest_and_a_wrong_digest_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        let source = temp.path().join("rootfs");
        rootfs(&source, b"agent v1");
        let digest = smolvm_pack::assets::agent_rootfs_digest(&source).unwrap();
        assert!(store.installed(&digest).is_none());

        let wrong = format!("sha256:{}", "0".repeat(64));
        let err = store
            .install_from_dir(&wrong, &source)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has digest"), "{err}");

        // a default rootfs with the same content is preferred over the store
        let default = temp.path().join("default");
        rootfs(&default, b"agent v1");
        assert_eq!(store.resolve_with(&digest, &default).unwrap(), default);
        // one with other content leaves the pin unresolved until the store has a copy
        std::fs::write(default.join("usr/local/bin/smolvm-agent"), b"agent v3").unwrap();
        let err = store
            .resolve_with(&digest, &default)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no longer has"), "{err}");

        let installed_at = store.install_from_dir(&digest, &source).unwrap();
        assert!(
            std::fs::symlink_metadata(source.join("sbin/init")).is_ok(),
            "the source is copied, not moved"
        );
        assert_eq!(store.installed(&digest), Some(installed_at.clone()));
        assert_eq!(
            smolvm_pack::assets::agent_rootfs_digest(&installed_at).unwrap(),
            digest
        );
        assert_eq!(store.resolve_with(&digest, &default).unwrap(), installed_at);

        // from the tar a checkpoint carries, for a second digest; and by the
        // digest it turns out to have, for a checkpoint that recorded none
        let other = temp.path().join("other");
        rootfs(&other, b"agent v2");
        let other_digest = smolvm_pack::assets::agent_rootfs_digest(&other).unwrap();
        let tar_path = temp.path().join("agent-rootfs.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar_path).unwrap());
        builder.follow_symlinks(false);
        builder.append_dir_all("sbin", other.join("sbin")).unwrap();
        builder.append_dir_all("usr", other.join("usr")).unwrap();
        builder.finish().unwrap();
        let err = store
            .install_from_tar(&wrong, &tar_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has digest"), "{err}");
        assert!(store.installed(&other_digest).is_none());
        let from_tar = store.install_from_tar(&other_digest, &tar_path).unwrap();
        assert_eq!(store.installed(&other_digest), Some(from_tar.clone()));
        assert_eq!(
            store.install_tar(&tar_path).unwrap(),
            (other_digest.clone(), from_tar)
        );
        assert!(
            std::fs::read_dir(store.root()).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')),
            "no staging directories remain"
        );

        // a tree installed or used within the grace stays even unreferenced
        store.prune(&HashSet::from([digest.clone()]), None);
        assert!(store.installed(&other_digest).is_some());
        // pruning keeps the referenced tree and drops the other once it aged
        let aged = std::time::SystemTime::now() - 2 * PRUNE_GRACE;
        std::fs::File::open(store.path_for(&other_digest).unwrap())
            .unwrap()
            .set_modified(aged)
            .unwrap();
        store.prune(&HashSet::from([digest.clone()]), None);
        assert!(store.installed(&digest).is_some());
        assert!(store.installed(&other_digest).is_none());
    }

    #[test]
    fn a_branch_boots_the_directory_its_golden_booted_or_the_stores_copy() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::at(temp.path().join("store"));
        // the old rootfs a roll left beside the new one, which the golden booted
        let old = temp.path().join("agent-rootfs-old");
        rootfs(&old, b"agent v1");
        let digest = smolvm_pack::assets::agent_rootfs_digest(&old).unwrap();
        assert_eq!(
            golden_rootfs(Some(&old), &digest, &store),
            Some(old.clone())
        );

        // the directory it booted was replaced in place: its digest no longer
        // matches, and nothing else has the digest
        std::fs::write(old.join("usr/local/bin/smolvm-agent"), b"agent v2").unwrap();
        assert_eq!(golden_rootfs(Some(&old), &digest, &store), None);

        // a copy in the store serves instead, with or without a recorded path
        let source = temp.path().join("source");
        rootfs(&source, b"agent v1");
        let kept = store.install_from_dir(&digest, &source).unwrap();
        assert_eq!(
            golden_rootfs(Some(&old), &digest, &store),
            Some(kept.clone())
        );
        assert_eq!(golden_rootfs(None, &digest, &store), Some(kept));
        assert_eq!(
            golden_rootfs(None, &format!("sha256:{}", "9".repeat(64)), &store),
            None
        );
    }

    #[test]
    fn a_digest_that_is_not_hex_names_no_path() {
        let store = Store::at(PathBuf::from("/nonexistent"));
        assert!(store.path_for("sha256:../../etc").is_err());
        assert!(store.path_for("latest").is_err());
        assert!(store
            .path_for(&format!("sha256:{}", "a".repeat(64)))
            .is_ok());
    }
}

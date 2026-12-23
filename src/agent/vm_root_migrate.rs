//! One-time move of machine state out of the user cache.
//!
//! Machines used to live under `<cache_dir>/smolvm/vms`. The cache is
//! expendable to the OS and to cleanup tools, so a purge deleted every
//! machine's disks while the database still listed them (#373). The machine
//! root now lives in the data directory, and this module carries the old
//! layout over on first use.
//!
//! Two things make this more than a rename. A clone's disk names the fork
//! base's disk by absolute path in its qcow2 header, so moved machines need
//! those paths rewritten or every clone family dangles. And a seeded
//! machine's storage overlay names a seed file that stays in the cache, so
//! the move is also the moment to hard link that seed next to the overlay
//! and point the header at the link, after which evicting the cache cannot
//! break the machine. A disk in another directory is named by its absolute
//! path in the new root, as a new clone's is, so branching treats a moved
//! chain like any other; the longer name grows into the header cluster's
//! padding and no other header structure moves.
//!
//! The work is two phases so a crash at any point heals on the next run.
//! The move phase renames directories (staging name plus rename when a copy
//! is needed, so a partial copy never claims a machine's name). The fixup
//! phase then runs over EVERY directory in the new root, not only the ones
//! moved this run: fixups are cheap and idempotent, and that is what
//! recovers a kill between the two phases.

use std::fs;
use std::path::{Path, PathBuf};

use crate::disk_utils::{
    qcow2_backing_entry, recover_qcow2_backing_rewrite, rewrite_qcow2_backing,
};

/// Subdirectories of the legacy root that are re-creatable scratch, not
/// machines. They are left behind and die with the legacy root. `_cow-bases`
/// is not among them: VM-mode machines back onto the bases in it, so it moves
/// with them.
const SCRATCH_DIRS: &[&str] = &["_restore-base", "checkpoint-unpack"];

/// Stores that machines share, holding entries named by content. `_cow-bases`
/// has a second level under each digest, one directory per disk and size.
const SHARED_STORES: &[&str] = &["_cow-bases", "_shared"];

/// Written in the new root once a full pass ran with the legacy root gone.
/// Later processes then skip the pass, its lock and its walk.
const MIGRATED_MARKER: &str = ".legacy-migrated";

/// What the file left in place of the legacy root says.
const MOVED_NOTICE: &str = "\
smolvm keeps its machines in the data directory now, not in this cache.
This file stops an older smolvm, which would start those machines on blank
disks and delete them without their data. Upgrade smolvm to use them.
";

/// Move every stopped machine from `legacy` to `root` and make its disk
/// chain follow it. Best effort throughout: a machine that cannot
/// be moved (running, or a copy failed) is left in place for
/// [`ensure_machine_migrated`] to pick up when it is next touched, and a
/// backing path that cannot be rewritten is left pointing at its old
/// absolute target, which stops resolving once that target has moved.
pub(crate) fn migrate_legacy_vm_root(legacy: &Path, root: &Path, seed_root: &Path) {
    // On Windows the cache and local data dirs are the same place, so there
    // is nothing to move and nothing below runs.
    if legacy == root {
        return;
    }
    // A legacy root that exists again (a purge took the notice and an older
    // smolvm ran since) gets the full pass whatever the marker says.
    if root.join(MIGRATED_MARKER).exists() && !legacy.is_dir() {
        leave_moved_notice(legacy);
        return;
    }
    if fs::create_dir_all(root).is_err() {
        return;
    }
    let Some(_lock) = MigrateLock::acquire(root) else {
        return;
    };

    // A staging dir can only be left behind by a crash; nothing owns one.
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".migrating-")
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    carry_disk_grants(legacy, root);
    // Root's uid registry moves once. An older smolvm run after this starts a
    // registry of its own in the cache, and the allocator never hands out a
    // uid a machine directory owns, so neither can give one machine's uid away.
    if let (Some(from), Some(to)) = (legacy.parent(), root.parent()) {
        let _ = fs::rename(from.join("uids"), to.join("uids"));
        carry_host_trust(&from.join("host-trust"), &to.join("host-trust"));
    }

    if legacy.is_dir() {
        let mut moved = 0usize;
        if let Ok(entries) = fs::read_dir(legacy) {
            for entry in entries.flatten() {
                if move_one(&entry.path(), root) {
                    moved += 1;
                }
            }
        }
        if moved > 0 {
            tracing::info!(
                count = moved,
                from = %legacy.display(),
                to = %root.display(),
                "migrated machines out of the cache directory"
            );
        }
        // Stale per-machine lock dotfiles keep the legacy dir from going
        // away; anything nobody holds is dead weight.
        sweep_free_lock_files(legacy);
        for scratch in SCRATCH_DIRS {
            let _ = fs::remove_dir_all(legacy.join(scratch));
        }
        let _ = fs::remove_dir(legacy);
    }

    // Fixups for everything in the new root, whenever it got here.
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            fix_backing_paths(&dir, legacy, root, seed_root);
            fix_shared_pack_pointer(&dir, legacy, root);
        }
    }
    // Only after every fixup: a kill before this line leaves no marker, so the
    // next process runs the fixups again. A machine left in legacy keeps it unset.
    if !legacy.is_dir() {
        let _ = fs::write(root.join(MIGRATED_MARKER), b"");
        leave_moved_notice(legacy);
    }
}

/// Put a file where the legacy root was. An older smolvm shares the database
/// but computes every machine's directory under that path, and with a file
/// there its start and delete fail before they touch anything. A cache purge
/// removes the file, and the next process puts it back.
fn leave_moved_notice(legacy: &Path) {
    use std::io::Write;
    if let Some(cache) = legacy.parent() {
        let _ = fs::create_dir_all(cache);
    }
    if let Ok(mut file) = fs::File::create_new(legacy) {
        let _ = file.write_all(MOVED_NOTICE.as_bytes());
    }
}

/// Migrate a single machine directory if it is still sitting in the legacy
/// root. Called whenever a machine's directory is about to be used, so a
/// machine the bulk migration skipped (it was running) moves over the first
/// time it is touched while stopped. While it is still running it is left in
/// place; `vm_data_dir` keeps resolving to the legacy copy until then.
/// Best effort, like the bulk pass.
pub(crate) fn ensure_machine_migrated(
    legacy: &Path,
    root: &Path,
    seed_root: &Path,
    dir_name: &str,
) {
    if legacy == root || root.join(dir_name).exists() {
        return;
    }
    let old_dir = legacy.join(dir_name);
    if !old_dir.is_dir() || machine_is_running(&old_dir) {
        return;
    }
    if fs::create_dir_all(root).is_err() {
        return;
    }
    let Some(_lock) = MigrateLock::acquire(root) else {
        return;
    };
    if root.join(dir_name).exists() {
        return;
    }
    if move_one(&old_dir, root) {
        for store in SHARED_STORES {
            move_one(&legacy.join(store), root);
        }
        let new_dir = root.join(dir_name);
        fix_backing_paths(&new_dir, legacy, root, seed_root);
        fix_shared_pack_pointer(&new_dir, legacy, root);
        if fs::remove_dir(legacy).is_ok() {
            leave_moved_notice(legacy);
        }
    }
}

/// Exclusive advisory lock serializing migration across processes.
struct MigrateLock(#[allow(dead_code)] fs::File);

impl MigrateLock {
    fn acquire(root: &Path) -> Option<Self> {
        let file = fs::File::create(root.join(".migrate.lock")).ok()?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: a blocking flock on an fd this struct owns.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return None;
            }
        }
        Some(Self(file))
    }
}

/// Move root's record of the disk backings it attached to the grants root
/// beside `root`, where every walk now reads it: under the uid drop a chain
/// without its record is refused. A grant names files by identity, which a
/// renamed machine directory keeps. Records an older process still writes
/// beside `legacy` are carried on a later run; where both roots hold one for
/// the same layer, the later-written one is kept.
fn carry_disk_grants(legacy: &Path, root: &Path) {
    let from = crate::disk_grants::grants_root_beside(legacy);
    let to = crate::disk_grants::grants_root_beside(root);
    if !from.is_dir() || fs::rename(&from, &to).is_ok() {
        return;
    }
    let written = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).ok();
    if let Ok(entries) = fs::read_dir(&from) {
        for entry in entries.flatten() {
            let target = to.join(entry.file_name());
            if written(&target) >= written(&entry.path()) {
                let _ = fs::remove_file(entry.path());
            } else if let Err(error) = fs::rename(entry.path(), &target) {
                tracing::warn!(grant = %entry.path().display(), %error, "could not carry disk grant");
            }
        }
    }
    let _ = fs::remove_dir(&from);
}

/// Move the host trust bundles machines mount out of the cache, where a
/// purge would leave the mount's source missing. A machine's record still
/// names the old path, which `current_mount_source` resolves. Bundles are
/// named by their content, so one already in `to` is the same bytes.
fn carry_host_trust(from: &Path, to: &Path) {
    let Ok(entries) = fs::read_dir(from) else {
        return;
    };
    let _ = fs::create_dir_all(to);
    for entry in entries.flatten() {
        let target = to.join(entry.file_name());
        if !target.exists() {
            if let Err(error) = fs::rename(entry.path(), &target) {
                tracing::warn!(bundle = %entry.path().display(), %error, "could not carry host trust bundle");
            }
        }
    }
    let _ = fs::remove_dir(from);
}

/// Move one legacy entry into `root`. Returns true when a directory moved.
fn move_one(old_dir: &Path, root: &Path) -> bool {
    if !old_dir.is_dir() {
        return false;
    }
    let Some(name) = old_dir.file_name() else {
        return false;
    };
    let name_str = name.to_string_lossy().into_owned();
    if SCRATCH_DIRS.iter().any(|s| name_str == *s) {
        return false;
    }
    let new_dir = root.join(name);
    if new_dir.exists() {
        if SHARED_STORES.contains(&name_str.as_str()) {
            merge_store(old_dir, &new_dir);
        }
        return false;
    }
    if machine_is_running(old_dir) {
        tracing::info!(machine_dir = %old_dir.display(), "machine is running; migrating it when it is next touched");
        return false;
    }
    if fs::rename(old_dir, &new_dir).is_err() {
        // Different filesystems (a tmpfs cache, say): copy to a staging name
        // and rename, so a crash mid-copy can never leave a partial machine
        // dir claiming the final name while the complete original sits
        // stranded in the cache.
        let staging = root.join(format!(".migrating-{name_str}"));
        let _ = fs::remove_dir_all(&staging);
        if let Err(error) = copy_dir_recursive(old_dir, &staging) {
            tracing::warn!(machine_dir = %old_dir.display(), %error, "could not migrate machine out of the cache");
            let _ = fs::remove_dir_all(&staging);
            return false;
        }
        if fs::rename(&staging, &new_dir).is_err() {
            let _ = fs::remove_dir_all(&staging);
            return false;
        }
        let _ = fs::remove_dir_all(old_dir);
    }
    true
}

/// Bring over the entries `new` lacks from a store that exists in both roots:
/// an older smolvm used after the move makes the store again, and the machines
/// it creates back onto it. An entry in both is the same bytes and stays.
fn merge_store(old: &Path, new: &Path) {
    sweep_free_lock_files(old);
    if let Ok(entries) = fs::read_dir(old) {
        for entry in entries.flatten() {
            if !move_one(&entry.path(), new) {
                merge_store(&entry.path(), &new.join(entry.file_name()));
            }
        }
    }
    let _ = fs::remove_dir(old);
}

/// Whether a machine's VM may still be running, so its directory must not move.
///
/// A launcher that keeps running holds an exclusive flock on `vm.lock`, but a
/// machine started with `machine start` outlives its CLI and nothing holds the
/// lock then. Its VMM's pid and start time are in `agent.pid`, so a live
/// process recorded there counts as running too. Any doubt keeps the machine
/// in place: it only moves later, the first time it is touched while stopped.
fn machine_is_running(dir: &Path) -> bool {
    if let Some((pid, start_time)) = crate::process::read_machine_pid_file(&dir.join("agent.pid")) {
        if crate::process::is_our_process(pid, start_time) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let Ok(file) = fs::File::open(dir.join("vm.lock")) else {
            return false;
        };
        // SAFETY: probing an advisory lock on an open fd.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return true;
        }
        // SAFETY: releasing the probe lock taken above.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    // Windows never reaches a migration: its cache and local data dirs are
    // the same folder, so both entry points return before any probe.
    #[cfg(not(unix))]
    let _ = dir;
    false
}

/// Remove `*.lock` dotfiles nobody holds, so an otherwise-empty legacy root
/// can actually be deleted.
fn sweep_free_lock_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() || path.extension().is_none_or(|e| e != "lock") {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            // SAFETY: probing then releasing an advisory lock.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                continue;
            }
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        }
        let _ = fs::remove_file(&path);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> crate::Result<()> {
    fs::create_dir_all(dst).map_err(|e| crate::Error::storage("migrate machine", e.to_string()))?;
    for entry in
        fs::read_dir(src).map_err(|e| crate::Error::storage("migrate machine", e.to_string()))?
    {
        let entry = entry.map_err(|e| crate::Error::storage("migrate machine", e.to_string()))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let kind = entry
            .file_type()
            .map_err(|e| crate::Error::storage("migrate machine", e.to_string()))?;
        if kind.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if kind.is_file() {
            crate::disk_utils::clone_or_copy_file(&from, &to)?;
        }
        // Sockets and other runtime specials are per-boot state; skip them.
    }
    Ok(())
}

/// Point every qcow2 backing inside `machine_dir` that names the legacy root at
/// the new one, and pin cache seeds beside their overlays. Idempotent: any
/// other name is left alone, so running this over an already-fixed directory
/// reads one header per disk and writes nothing.
fn fix_backing_paths(machine_dir: &Path, legacy: &Path, root: &Path, seed_root: &Path) {
    let legacy_resolved = resolved(legacy);
    let seed_root_resolved = resolved(seed_root);
    let mut stack = vec![machine_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "qcow2") {
                continue;
            }
            // A stopped rewrite can leave the new name's prefix with the tail
            // of the old one. Replay the intent before deciding that a
            // backing is already fixed (or trusting its length).
            if let Err(error) = recover_qcow2_backing_rewrite(&path) {
                tracing::warn!(disk = %path.display(), %error, "could not recover backing path rewrite");
                continue;
            }
            let Some((backing, _, _)) = qcow2_backing_entry(&path) else {
                continue;
            };
            if backing.is_relative() {
                continue;
            }
            let overlay_dir = path.parent().unwrap_or(machine_dir);
            if let Some(rest) = strip_either(&backing, legacy, &legacy_resolved) {
                // A machine disk, this one's own or a fork base's. The
                // target dir moved with this migration: name its new home.
                let target = root.join(rest);
                let Some(target) = target.to_str() else {
                    continue;
                };
                if let Err(error) = rewrite_qcow2_backing(&path, target) {
                    tracing::warn!(disk = %path.display(), %error, "could not rewrite backing path");
                }
            } else if strip_either(&backing, seed_root, &seed_root_resolved).is_some() {
                // A cache seed. Link it beside the overlay and use the link,
                // so evicting the seed cache can no longer break this machine.
                let link_name = match (path.file_stem(), backing.extension()) {
                    (Some(stem), Some(ext)) => {
                        format!("{}.base.{}", stem.to_string_lossy(), ext.to_string_lossy())
                    }
                    _ => continue,
                };
                let link = overlay_dir.join(&link_name);
                if !link.exists() && !backing.exists() {
                    tracing::warn!(disk = %path.display(), backing = %backing.display(), "backing seed is already gone");
                    continue;
                }
                match crate::image_seed::link_seed(&backing, &link) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        tracing::warn!(disk = %path.display(), %error, "could not pin backing seed");
                        continue;
                    }
                }
                if let Err(error) = rewrite_qcow2_backing(&path, &link_name) {
                    tracing::warn!(disk = %path.display(), %error, "could not rewrite backing path");
                }
            }
            // Any other absolute backing (a storage template in the install
            // dir, a user-supplied path) is not ours to move.
        }
    }
}

/// A shared-pack machine's `.pack-shared` pointer holds the shared copy's
/// absolute path. The shared tree (`_shared`) moves with the root, so a
/// pointer into the legacy root is rewritten to the new one; otherwise the
/// pointer reads as stale and the machine boots with empty packed layers.
fn fix_shared_pack_pointer(machine_dir: &Path, legacy: &Path, root: &Path) {
    let pointer = machine_dir.join(super::SHARED_PACK_POINTER);
    let Ok(raw) = fs::read_to_string(&pointer) else {
        return;
    };
    let old = PathBuf::from(raw.trim());
    let Some(rest) = strip_either(&old, legacy, &resolved(legacy)) else {
        return;
    };
    let new = root.join(rest);
    if let Err(error) = fs::write(&pointer, new.to_string_lossy().as_bytes()) {
        tracing::warn!(pointer = %pointer.display(), %error, "could not rewrite shared pack pointer");
    }
}

/// The path with symlinks resolved, even once it no longer exists: the
/// deepest existing ancestor is canonicalized and the rest appended. Disk
/// headers written by older versions hold canonicalized paths, so a HOME
/// behind a symlink makes them differ from the roots as `dirs` reports them.
fn resolved(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = existing.canonicalize() {
            let mut out = real;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// `rest` of `path` below whichever spelling of `base` it starts with.
fn strip_either<'a>(path: &'a Path, base: &Path, base_resolved: &Path) -> Option<&'a Path> {
    path.strip_prefix(base)
        .or_else(|_| path.strip_prefix(base_resolved))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version 3 header with 64 KiB clusters and no extensions, the backing
    /// name followed by the cluster's zero padding.
    fn qcow2_with_backing(path: &Path, backing: &str) {
        let backing = backing.as_bytes();
        let mut image = vec![0u8; 512];
        image[..4].copy_from_slice(b"QFI\xfb");
        image[4..8].copy_from_slice(&3u32.to_be_bytes());
        image[8..16].copy_from_slice(&256u64.to_be_bytes());
        image[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        image[20..24].copy_from_slice(&16u32.to_be_bytes());
        image[100..104].copy_from_slice(&104u32.to_be_bytes());
        image[256..256 + backing.len()].copy_from_slice(backing);
        fs::write(path, &image).unwrap();
    }

    fn backing_of(path: &Path) -> PathBuf {
        qcow2_backing_entry(path).unwrap().0
    }

    #[test]
    fn an_interrupted_rewrite_is_recovered_before_fixup_skips_it() {
        let tmp = tempfile::tempdir().unwrap();
        // The Linux layout, so the name grows into the header's padding.
        let legacy = tmp.path().join(".cache/smolvm/vms");
        let root = tmp.path().join(".local/share/smolvm/vms");
        let seeds = tmp.path().join(".cache/smolvm/image-seeds");
        let base = root.join("base");
        let clone = root.join("clone");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&clone).unwrap();
        fs::write(base.join("storage.qcow2"), b"base").unwrap();
        let disk = clone.join("storage.qcow2");
        qcow2_with_backing(&disk, legacy.join("base/storage.qcow2").to_str().unwrap());
        let desired = base.join("storage.qcow2");
        crate::disk_utils::interrupt_backing_rewrite_for_test(&disk, desired.to_str().unwrap());
        // The new name plus the old name's tail is outside the legacy root.
        // A fixup that read it first skipped it forever, the chain broken.
        let partial = backing_of(&disk);
        assert!(!partial.starts_with(&legacy));
        assert_ne!(partial, desired);

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        assert_eq!(backing_of(&disk), desired);
        assert!(backing_of(&disk).is_file());
        migrate_legacy_vm_root(&legacy, &root, &seeds);
        assert_eq!(backing_of(&disk), desired);
    }

    /// Branching a running machine moves its disk a directory down, which no
    /// name that climbs out of the disk's own directory survives.
    #[cfg(target_os = "linux")]
    #[test]
    fn migrated_chains_relocate_for_a_branch() {
        let tmp = tempfile::tempdir().unwrap();
        // The Linux layout, where every rewritten name grows.
        let legacy = tmp.path().join(".cache/smolvm/vms");
        let root = tmp.path().join(".local/share/smolvm/vms");
        let seeds = tmp.path().join(".cache/smolvm/image-seeds");
        // A branch source over its own disk, its clone, and a packed machine.
        let chains = [
            ("src", "src/storage.raw"),
            ("c1", "src/storage.raw"),
            ("v1", "_cow-bases/abc/storage-4096/base.raw"),
        ];
        for (machine, base) in chains {
            fs::create_dir_all(legacy.join(base).parent().unwrap()).unwrap();
            fs::write(legacy.join(base), b"base").unwrap();
            fs::create_dir_all(legacy.join(machine)).unwrap();
            let top = legacy.join(machine).join("storage.qcow2");
            qcow2_with_backing(&top, legacy.join(base).to_str().unwrap());
        }

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        for (machine, _) in chains {
            let top = root.join(machine).join("storage.qcow2");
            let generation = root.join(machine).join("d/1");
            fs::create_dir_all(&generation).unwrap();
            let relocated = generation.join("storage.base.qcow2");
            super::super::fork::stage_relocated_qcow2_backings(&top, &relocated, None).unwrap();
            fs::rename(&top, &relocated).unwrap();
            let backing = generation.join(backing_of(&relocated));
            assert_eq!(fs::read(backing).unwrap(), b"base", "{machine}");
        }
    }

    /// Under the uid drop root admits a backing another uid owns only on its
    /// record, so a machine whose records stayed behind could not boot.
    #[cfg(target_os = "linux")]
    #[test]
    fn disk_grants_follow_the_machines_to_the_new_root() {
        use crate::disk_grants::{admit_chain, enforce_on_this_thread, grants_root_beside};
        use std::os::fd::AsRawFd;
        // As root every file is one root wrote, which a walk trusts.
        let me = unsafe { libc::geteuid() };
        if me == 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        let base = tmp.path().join("base.raw");
        fs::write(&base, b"base").unwrap();
        let record = |machine: &str| {
            fs::create_dir_all(legacy.join(machine)).unwrap();
            let top = legacy.join(machine).join("storage.qcow2");
            qcow2_with_backing(&top, base.to_str().unwrap());
            enforce_on_this_thread(Some(grants_root_beside(&legacy)));
            crate::disk_grants::record(&top, &base);
        };
        let admitted = |machine: &str| {
            enforce_on_this_thread(Some(grants_root_beside(&root)));
            let top = root.join(machine).join("storage.qcow2");
            admit_chain(&top, Some(me + 1), "boot").map(drop)
        };

        record("aaaa");
        // A machine still running keeps the legacy root a directory, so an
        // older process can still write a machine and its record there.
        fs::create_dir_all(legacy.join("cccc")).unwrap();
        let lock = fs::File::create(legacy.join("cccc/vm.lock")).unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        migrate_legacy_vm_root(&legacy, &root, &seeds);
        record("bbbb");
        migrate_legacy_vm_root(&legacy, &root, &seeds);

        let results = [admitted("aaaa"), admitted("bbbb")];
        enforce_on_this_thread(None);
        for result in results {
            result.unwrap();
        }
    }

    #[test]
    fn moves_machines_and_rewrites_clone_backing() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        let golden = legacy.join("aaaa");
        let clone = legacy.join("bbbb");
        // A generation disk below a subdirectory keeps its depth.
        fs::create_dir_all(golden.join("d/3")).unwrap();
        fs::create_dir_all(&clone).unwrap();
        fs::write(golden.join("d/3/storage.base.qcow2"), b"base").unwrap();
        qcow2_with_backing(
            &clone.join("storage.qcow2"),
            golden.join("d/3/storage.base.qcow2").to_str().unwrap(),
        );

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        assert!(root.join("aaaa/d/3/storage.base.qcow2").exists());
        assert_eq!(
            backing_of(&root.join("bbbb/storage.qcow2")),
            root.join("aaaa/d/3/storage.base.qcow2")
        );
        assert!(!legacy.is_dir());
    }

    #[test]
    fn rewrites_backing_written_through_a_resolved_symlink() {
        // tempdir lives under /var on macOS, a symlink to /private/var, so a
        // canonicalized backing path differs from the legacy root as given.
        // The old fork code wrote clone backings with canonicalize().
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        let golden = legacy.join("aaaa");
        let clone = legacy.join("bbbb");
        fs::create_dir_all(&golden).unwrap();
        fs::create_dir_all(&clone).unwrap();
        fs::write(golden.join("storage.raw"), b"base").unwrap();
        let resolved = golden.join("storage.raw").canonicalize().unwrap();
        qcow2_with_backing(&clone.join("storage.qcow2"), resolved.to_str().unwrap());

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        assert_eq!(
            backing_of(&root.join("bbbb/storage.qcow2")),
            root.join("aaaa/storage.raw")
        );
    }

    #[test]
    fn pins_seed_backing_with_a_local_link() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        let key_dir = seeds.join("k1");
        fs::create_dir_all(&key_dir).unwrap();
        fs::write(key_dir.join("storage.qcow2"), b"seed-bytes").unwrap();
        let machine = legacy.join("cccc");
        fs::create_dir_all(&machine).unwrap();
        qcow2_with_backing(
            &machine.join("storage.qcow2"),
            key_dir.join("storage.qcow2").to_str().unwrap(),
        );

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        let moved = root.join("cccc/storage.qcow2");
        assert_eq!(backing_of(&moved), PathBuf::from("storage.base.qcow2"));
        // The link carries the seed bytes even after the cache is purged.
        fs::remove_dir_all(&seeds).unwrap();
        assert_eq!(
            fs::read(root.join("cccc/storage.base.qcow2")).unwrap(),
            b"seed-bytes"
        );
    }

    #[test]
    fn fixups_also_heal_dirs_moved_by_an_interrupted_run() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        // Simulate a kill between the move and fixup phases: the machine is
        // already in the new root, its backing still absolute into the
        // legacy root, and the legacy root is already gone.
        fs::create_dir_all(root.join("aaaa")).unwrap();
        fs::create_dir_all(root.join("bbbb")).unwrap();
        fs::write(root.join("aaaa/storage.raw"), b"base").unwrap();
        qcow2_with_backing(
            &root.join("bbbb/storage.qcow2"),
            legacy.join("aaaa/storage.raw").to_str().unwrap(),
        );

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        assert_eq!(
            backing_of(&root.join("bbbb/storage.qcow2")),
            root.join("aaaa/storage.raw")
        );
    }

    #[test]
    fn a_finished_migration_skips_the_pass_until_its_marker_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("cache/image-seeds");
        fs::create_dir_all(root.join("aaaa")).unwrap();
        fs::create_dir_all(root.join("bbbb")).unwrap();
        fs::write(root.join("aaaa/storage.raw"), b"base").unwrap();
        let disk = root.join("bbbb/storage.qcow2");
        let stale = legacy.join("aaaa/storage.raw");
        qcow2_with_backing(&disk, stale.to_str().unwrap());
        fs::write(root.join(MIGRATED_MARKER), b"").unwrap();

        migrate_legacy_vm_root(&legacy, &root, &seeds);
        assert_eq!(backing_of(&disk), stale, "the marker skips the walk");

        fs::remove_file(root.join(MIGRATED_MARKER)).unwrap();
        migrate_legacy_vm_root(&legacy, &root, &seeds);
        assert_eq!(backing_of(&disk), root.join("aaaa/storage.raw"));
        assert!(root.join(MIGRATED_MARKER).exists());
    }

    #[test]
    fn shared_pack_pointer_is_rewritten() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        fs::create_dir_all(legacy.join("_shared/pack1")).unwrap();
        let machine = legacy.join("dddd");
        fs::create_dir_all(&machine).unwrap();
        fs::write(
            machine.join(crate::agent::SHARED_PACK_POINTER),
            legacy.join("_shared/pack1").to_string_lossy().as_bytes(),
        )
        .unwrap();

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        let raw =
            fs::read_to_string(root.join("dddd").join(crate::agent::SHARED_PACK_POINTER)).unwrap();
        assert_eq!(
            PathBuf::from(raw.trim()),
            root.join("_shared/pack1"),
            "pointer follows the shared tree into the new root"
        );
        assert!(root.join("_shared/pack1").is_dir());
    }

    #[test]
    fn single_machine_catchup_migrates_and_fixes() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        fs::create_dir_all(legacy.join("eeee")).unwrap();
        fs::write(legacy.join("eeee/overlay.raw"), b"x").unwrap();

        ensure_machine_migrated(&legacy, &root, &seeds, "eeee");

        assert!(root.join("eeee/overlay.raw").exists());
        assert!(!legacy.is_dir());
        // Idempotent for a machine already in place.
        ensure_machine_migrated(&legacy, &root, &seeds, "eeee");
        assert!(root.join("eeee/overlay.raw").exists());
    }

    /// A machine started with `machine start` keeps running after its CLI
    /// exits, and nothing holds vm.lock then. Its VMM's pid file still marks
    /// it as running, so it must not move until that process is gone.
    #[cfg(unix)]
    #[test]
    fn machine_whose_recorded_vmm_is_alive_stays_put_without_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        fs::create_dir_all(legacy.join("cccc")).unwrap();
        fs::write(legacy.join("cccc/storage.raw"), b"live").unwrap();
        let mut vmm = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = vmm.id() as crate::process::Pid;
        let start = crate::process::process_start_time(pid).unwrap();
        fs::write(legacy.join("cccc/agent.pid"), format!("{pid}\n{start}\n")).unwrap();

        migrate_legacy_vm_root(&legacy, &root, &seeds);
        ensure_machine_migrated(&legacy, &root, &seeds, "cccc");
        assert!(legacy.join("cccc/storage.raw").exists());
        assert!(!root.join("cccc").exists());

        vmm.kill().unwrap();
        vmm.wait().unwrap();
        ensure_machine_migrated(&legacy, &root, &seeds, "cccc");
        assert_eq!(fs::read(root.join("cccc/storage.raw")).unwrap(), b"live");
    }

    #[cfg(unix)]
    #[test]
    fn running_machine_stays_put_until_it_stops() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        fs::create_dir_all(legacy.join("hhhh")).unwrap();
        fs::write(legacy.join("hhhh/storage.raw"), b"live").unwrap();
        // The VM process holds vm.lock for as long as it runs.
        let lock = fs::File::create(legacy.join("hhhh/vm.lock")).unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);

        migrate_legacy_vm_root(&legacy, &root, &seeds);
        ensure_machine_migrated(&legacy, &root, &seeds, "hhhh");
        assert!(legacy.join("hhhh/storage.raw").exists());
        assert!(
            !root.join("hhhh").exists(),
            "no empty dir may shadow a machine that is still running"
        );

        drop(lock);
        ensure_machine_migrated(&legacy, &root, &seeds, "hhhh");
        assert_eq!(fs::read(root.join("hhhh/storage.raw")).unwrap(), b"live");
        assert!(!legacy.join("hhhh").exists());
    }

    #[test]
    fn second_run_is_a_noop_and_scratch_dirs_die() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        fs::create_dir_all(legacy.join("_restore-base")).unwrap();
        fs::create_dir_all(legacy.join("ffff")).unwrap();
        fs::write(legacy.join("ffff/overlay.raw"), b"x").unwrap();
        fs::write(legacy.join(".ffff.fork-operation.lock"), b"").unwrap();

        migrate_legacy_vm_root(&legacy, &root, &seeds);
        migrate_legacy_vm_root(&legacy, &root, &seeds);

        assert!(root.join("ffff/overlay.raw").exists());
        assert!(!root.join("_restore-base").exists());
        assert!(!legacy.is_dir(), "free lock dotfiles are swept too");
    }

    #[test]
    fn cow_bases_move_with_the_machines_that_back_onto_them() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("cache/vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        let base = legacy.join("_cow-bases/abc/overlay-4096");
        fs::create_dir_all(base.parent().unwrap()).unwrap();
        fs::write(&base, b"base").unwrap();
        fs::create_dir_all(legacy.join("cccc")).unwrap();
        qcow2_with_backing(&legacy.join("cccc/overlay.qcow2"), base.to_str().unwrap());

        migrate_legacy_vm_root(&legacy, &root, &seeds);

        let backing = backing_of(&root.join("cccc/overlay.qcow2"));
        assert_eq!(backing, root.join("_cow-bases/abc/overlay-4096"));
        assert_eq!(fs::read(backing).unwrap(), b"base");
    }

    /// The second base shares its pack with one already moved, and sits in a
    /// read-only directory as real bases do.
    #[cfg(unix)]
    #[test]
    fn bases_an_older_version_makes_after_the_move_follow_their_machine() {
        use std::os::unix::fs::PermissionsExt;
        for bulk in [true, false] {
            for base in ["def/overlay-4096", "abc/overlay-8192"] {
                let tmp = tempfile::tempdir().unwrap();
                let legacy = tmp.path().join("cache/vms");
                let root = tmp.path().join("data/vms");
                let seeds = tmp.path().join("seeds");
                fs::create_dir_all(root.join("_cow-bases/abc/overlay-4096")).unwrap();
                let made = legacy.join("_cow-bases").join(base);
                fs::create_dir_all(&made).unwrap();
                fs::write(made.join("base.raw"), b"late").unwrap();
                fs::set_permissions(made.join("base.raw"), fs::Permissions::from_mode(0o444))
                    .unwrap();
                fs::set_permissions(&made, fs::Permissions::from_mode(0o555)).unwrap();
                fs::create_dir_all(legacy.join("eeee")).unwrap();
                qcow2_with_backing(
                    &legacy.join("eeee/overlay.qcow2"),
                    made.join("base.raw").to_str().unwrap(),
                );

                if bulk {
                    migrate_legacy_vm_root(&legacy, &root, &seeds);
                } else {
                    ensure_machine_migrated(&legacy, &root, &seeds, "eeee");
                }

                let backing = backing_of(&root.join("eeee/overlay.qcow2"));
                assert_eq!(backing, root.join("_cow-bases").join(base).join("base.raw"));
                assert_eq!(fs::read(&backing).unwrap(), b"late", "bulk {bulk}, {base}");
                // A writable base is refused by the next machine from the pack.
                let mode = fs::metadata(&backing).unwrap().permissions().mode();
                assert_eq!(mode & 0o222, 0, "bulk {bulk}, {base}");
                for dir in [made, backing.parent().unwrap().to_path_buf()] {
                    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
                }
            }
        }
    }

    /// An older smolvm looks for a moved machine under the legacy root: it must
    /// fail there, not make a blank directory or take the machine for gone.
    #[cfg(unix)]
    #[test]
    fn an_older_version_cannot_use_the_legacy_root_after_the_move() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let legacy = cache.join("vms");
        let root = tmp.path().join("data/vms");
        let seeds = tmp.path().join("seeds");
        let machine = legacy.join("aaaa");
        let refused = |when: &str| {
            assert!(fs::create_dir_all(&machine).is_err(), "start, {when}");
            let delete = fs::symlink_metadata(&machine).unwrap_err();
            assert_ne!(delete.kind(), std::io::ErrorKind::NotFound, "{when}");
        };

        fs::create_dir_all(&machine).unwrap();
        fs::write(machine.join("storage.raw"), b"disk").unwrap();
        ensure_machine_migrated(&legacy, &root, &seeds, "aaaa");
        refused("after its own move");

        migrate_legacy_vm_root(&legacy, &root, &seeds);
        refused("after the bulk pass");

        fs::remove_dir_all(&cache).unwrap();
        migrate_legacy_vm_root(&legacy, &root, &seeds);
        refused("after a cache purge");
        assert_eq!(fs::read(root.join("aaaa/storage.raw")).unwrap(), b"disk");
    }

    #[test]
    fn same_old_and_new_root_is_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("vms");
        fs::create_dir_all(root.join("gggg")).unwrap();
        migrate_legacy_vm_root(&root, &root, &tmp.path().join("seeds"));
        assert!(root.join("gggg").exists());
    }
}

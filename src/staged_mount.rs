//! Batched synchronization for guest-local staged mounts.
//!
//! A staged mount runs from a guest-local working copy. Synchronization streams
//! one tar archive over vsock, then applies it on the host in a filesystem
//! batch. This avoids one virtiofs round trip per small file while keeping the
//! mode explicit.

use crate::agent::AgentClient;
use crate::config::VmRecord;
use crate::HostMount;
use crate::{Error, Result};
use std::collections::HashSet;
use std::path::Component;
use std::path::{Path, PathBuf};

/// Synchronize an existing registered guest without starting or stopping it.
/// The reviewed record and runtime stay owned until host writeback finishes.
/// Callers that require an explicit branch-sync error use `refuse_detached_sync`.
pub fn sync_running_machine(record: &VmRecord) -> Result<()> {
    if record.staged_mounts.is_empty() || !record.staged_mounts_sync_to_host() {
        return Ok(());
    }
    let manager = crate::agent::AgentManager::for_existing_vm_record(record)?;
    // This temporary manager only observes the persistent guest. In particular,
    // errors must leave its running state and recoverable working copy intact.
    manager.detach();
    sync_with_manager(record, &manager)
}

pub(crate) fn sync_with_manager(
    record: &VmRecord,
    manager: &crate::agent::AgentManager,
) -> Result<()> {
    let operation = manager.reserve_control_operation()?;
    sync_with_operation(record, manager, &operation)
}

pub(crate) fn sync_with_operation(
    record: &VmRecord,
    manager: &crate::agent::AgentManager,
    operation: &crate::agent::ControlOperation,
) -> Result<()> {
    operation.validate_manager(manager)?;
    operation.validate_staged_record(record)?;
    if record.staged_mounts.is_empty() || !record.staged_mounts_sync_to_host() {
        return Ok(());
    }
    let verify_process = || {
        if !record
            .pid
            .is_some_and(|pid| crate::process::is_our_process_strict(pid, record.pid_start_time))
        {
            return Err(Error::agent_conflict(
                "sync staged mounts",
                "the reviewed machine must be running before synchronization",
            ));
        }
        Ok(())
    };
    verify_process()?;
    let mut client = manager.connect()?;
    verify_process()?;
    sync_staged_mounts(record, &mut client)
}

/// [`sync_with_operation`] that gives up after `limit`, for a caller that must
/// not wait on the guest longer, such as a forced delete. A guest that stalls
/// the archive has its connection closed at the limit, which fails the sync.
/// The host tree is only touched once a whole archive has arrived, so giving
/// up mid-transfer leaves it as it was.
pub(crate) fn sync_with_operation_within(
    record: &VmRecord,
    manager: &crate::agent::AgentManager,
    operation: &crate::agent::ControlOperation,
    limit: std::time::Duration,
) -> Result<()> {
    operation.validate_manager(manager)?;
    operation.validate_staged_record(record)?;
    if record.staged_mounts.is_empty() || !record.staged_mounts_sync_to_host() {
        return Ok(());
    }
    if !record
        .pid
        .is_some_and(|pid| crate::process::is_our_process_strict(pid, record.pid_start_time))
    {
        return Err(Error::agent_conflict(
            "sync staged mounts",
            "the reviewed machine must be running before synchronization",
        ));
    }
    let mut client = manager.connect()?;
    within(&mut client, limit, |client| {
        sync_staged_mounts(record, client)
    })
}

/// Run `operation` on `client`, closing the client's connection if it is
/// still running after `limit`, which makes any read or write on it fail.
fn within<T>(
    client: &mut AgentClient,
    limit: std::time::Duration,
    operation: impl FnOnce(&mut AgentClient) -> Result<T>,
) -> Result<T> {
    let stream = client
        .clone_stream()
        .map_err(|error| Error::agent("sync staged mounts", error.to_string()))?;
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::Builder::new()
        .name("smolvm-sync-limit".into())
        .spawn(move || {
            if finished.recv_timeout(limit) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        })
        .map_err(|error| Error::agent("sync staged mounts", error.to_string()))?;
    let result = operation(client);
    drop(done);
    let _ = watchdog.join();
    result
}

/// Synchronize every staged mount in `record` back to its host source.
///
/// Live `rw` and `ro` mounts are ignored. The caller must hold the machine's
/// lifecycle lock (or otherwise serialize agent operations) while this runs.
pub fn sync_staged_mounts(record: &VmRecord, client: &mut AgentClient) -> Result<()> {
    if !record.staged_mounts_sync_to_host() {
        // A branch's working copies are its own; the host directories belong
        // to the machine it was branched from. Not an error here: stop and
        // delete call this for every machine with staged mounts, and must not
        // be blocked by a branch that has nothing to write back.
        return Ok(());
    }
    sync_mounts(&record.host_mounts(), client)
}

/// Why an explicit synchronization request for `record` cannot be honored, or
/// `None` when it can. `machine sync` and the API's sync endpoint ask before
/// touching the agent, so a branch gets this explanation instead of a silent
/// no-op.
pub fn refuse_detached_sync(record: &VmRecord, name: &str) -> Option<Error> {
    let source = record.staged_mounts_detached_from.as_deref()?;
    Some(Error::config(
        "sync",
        format!(
            "machine '{name}' is a branch: its staged working copies were seeded from \
             '{source}' and do not synchronize back to the host, because two branches \
             would write the same directory. Copy files out with `smolvm machine cp`, or \
             synchronize '{source}'."
        ),
    ))
}

/// Synchronize staged mounts from a launch configuration that has not yet been
/// persisted as a named machine (the foreground `machine run` path).
pub fn sync_mounts(mounts: &[HostMount], client: &mut AgentClient) -> Result<()> {
    if !mounts.iter().any(|mount| mount.staged) {
        return Ok(());
    }
    // A staged working copy is mounted at its target in the VM's own
    // namespace, also when an image workload is running, so it is read there.
    client.use_target(crate::agent::WorkloadTarget::Vm)?;
    for mount in mounts {
        if !mount.staged {
            continue;
        }
        sync_one(&mount.source, &mount.target, client)?;
    }
    Ok(())
}

fn sync_one(host_source: &Path, guest_target: &Path, client: &mut AgentClient) -> Result<()> {
    // The archive is the guest's copy of a host directory, and the temp directory
    // is shared with every VMM on the host: keep it to this user.
    let mut temporary = tempfile::Builder::new();
    temporary.prefix("smolvm-staged-sync-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let temporary = temporary
        .tempdir()
        .map_err(|error| Error::agent("sync staged mount", error.to_string()))?;
    let archive_path = temporary.path().join("contents.tar");
    client.archive_directory_to_path(&guest_target.to_string_lossy(), &archive_path, |_| {})?;
    apply_archive(&archive_path, host_source)
}

/// Deepest path a staged tree synced back from a guest may have. Checking and
/// placing an entry costs in proportion to its depth.
const MAX_STAGED_DEPTH: usize = 256;

fn apply_archive(archive_path: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)
        .map_err(|error| Error::agent("create sync destination", error.to_string()))?;

    // Validate the complete archive before touching the host tree. Besides
    // blocking special files, this first pass records the desired entry types
    // so the extraction pass can safely replace file <-> directory changes.
    let file = std::fs::File::open(archive_path)
        .map_err(|error| Error::agent("open staged archive", error.to_string()))?;
    let mut archive = tar::Archive::new(file);
    let mut wanted = HashSet::<PathBuf>::new();
    let mut desired_types = Vec::new();
    for entry in archive
        .entries()
        .map_err(|error| Error::agent("read staged archive", error.to_string()))?
    {
        let entry =
            entry.map_err(|error| Error::agent("read staged archive", error.to_string()))?;
        let raw_path = entry
            .path()
            .map_err(|error| Error::agent("read staged archive path", error.to_string()))?
            .into_owned();
        let relative = normalize_archive_path(&raw_path)?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() && !entry_type.is_dir() && !entry_type.is_symlink() {
            return Err(Error::agent(
                "sync staged mount",
                format!(
                    "unsupported special file in staged tree: {}",
                    raw_path.display()
                ),
            ));
        }
        if entry_type.is_symlink() {
            let target = entry
                .link_name()
                .map_err(|error| Error::agent("read staged archive link", error.to_string()))?
                .ok_or_else(|| {
                    Error::agent(
                        "sync staged mount",
                        format!("symlink without a target: {}", raw_path.display()),
                    )
                })?;
            refuse_link_leaving_mount(&relative, &target)?;
        }
        if relative.components().count() > MAX_STAGED_DEPTH {
            return Err(Error::agent(
                "sync staged mount",
                format!(
                    "staged tree nests deeper than {MAX_STAGED_DEPTH} directories: {}",
                    raw_path.display()
                ),
            ));
        }
        desired_types.push((relative.clone(), entry_type));
        // An ancestor already recorded had its own ancestors recorded with
        // it, so stop there: recording all of them for every entry cost the
        // square of a path's depth per entry.
        let mut ancestor = Some(relative.as_path());
        while let Some(path) = ancestor {
            if path.as_os_str().is_empty() || !wanted.insert(path.to_path_buf()) {
                break;
            }
            ancestor = path.parent();
        }
    }

    drop(archive);
    let file = std::fs::File::open(archive_path)
        .map_err(|error| Error::agent("reopen staged archive", error.to_string()))?;
    let mut archive = tar::Archive::new(file);
    let mut desired_types = desired_types.into_iter();
    for entry in archive
        .entries()
        .map_err(|error| Error::agent("read staged archive", error.to_string()))?
    {
        let mut entry =
            entry.map_err(|error| Error::agent("read staged archive", error.to_string()))?;
        let raw_path = entry
            .path()
            .map_err(|error| Error::agent("read staged archive path", error.to_string()))?
            .into_owned();
        let relative = normalize_archive_path(&raw_path)?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        let (validated_path, entry_type) = desired_types.next().ok_or_else(|| {
            Error::agent(
                "sync staged mount",
                "archive changed between validation and extraction",
            )
        })?;
        if relative != validated_path {
            return Err(Error::agent(
                "sync staged mount",
                "archive changed between validation and extraction",
            ));
        }
        let parent = refuse_parent_outside(destination, &relative)?;
        if entry_type.is_symlink() {
            // The first pass measured this link from the directory the archive
            // names. A symlink among its parents puts it in another one, and
            // from a shallower one the same `..` climbs out of the mount.
            let changed = || {
                Error::agent(
                    "sync staged mount",
                    "archive changed between validation and extraction",
                )
            };
            let target = entry.link_name().ok().flatten().ok_or_else(changed)?;
            let name = relative.file_name().ok_or_else(changed)?;
            refuse_link_leaving_mount(&parent.join(name), &target)?;
        }
        prepare_entry_destination(destination, &relative, entry_type)?;
        if !entry
            .unpack_in(destination)
            .map_err(|error| Error::agent("extract staged archive", error.to_string()))?
        {
            return Err(Error::agent(
                "extract staged archive",
                format!(
                    "archive path '{}' escaped the destination",
                    relative.display()
                ),
            ));
        }
    }
    if desired_types.next().is_some() {
        return Err(Error::agent(
            "sync staged mount",
            "archive changed between validation and extraction",
        ));
    }

    drop(archive);
    std::fs::remove_file(archive_path)
        .map_err(|error| Error::agent("remove staged archive", error.to_string()))?;
    prune_stale_paths(destination, Path::new(""), &wanted)
}

/// Refuse a symlink the guest made whose target is absolute, climbs out of the
/// mount, or climbs at all after naming something. Copying it back would leave
/// the host folder holding a pointer to any host file (an expected output
/// replaced by a link to the user's keys), which whatever reads the output next
/// would follow. A relative link that stays inside the mount (a repository's
/// own links, `node_modules/.bin`) is kept; dropping it instead would delete it
/// from the host on every sync.
///
/// Only the `..` a target starts with can be counted: they climb from the
/// directory holding the link, and `relative` says how deep that is. A `..`
/// after a name climbs from wherever the name leads, and the guest decides
/// that with a second link: beside `here -> .`, `here/here/../../x` is two
/// levels above the link, not beside it. What a name is on the host also
/// depends on the rest of the archive and on the volume (one that ignores case
/// finds `Here` for `here`), so such a target is refused, not resolved. With
/// every link held to this, following one stays inside the mount through any
/// number of others.
fn refuse_link_leaving_mount(relative: &Path, target: &Path) -> Result<()> {
    let refused = |why: &str| {
        Err(Error::agent(
            "sync staged mount",
            format!(
                "symlink '{}' {why} ({}); staged sync copies back only links that stay inside it",
                relative.display(),
                target.display()
            ),
        ))
    };
    if target.is_absolute() || target.has_root() {
        return refused("points outside the mount");
    }
    // Where the link lives, then the `..` its target starts with: one that
    // would pop past the mount root leaves the mount.
    let mut depth: usize = relative
        .parent()
        .map_or(0, |parent| parent.components().count());
    let mut named = false;
    for component in target.components() {
        match component {
            std::path::Component::Normal(_) => named = true,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if named {
                    return refused(
                        "may point outside the mount, as `..` follows a name that can be a link",
                    );
                }
                if depth == 0 {
                    return refused("points outside the mount");
                }
                depth -= 1;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return refused("points outside the mount")
            }
        }
    }
    Ok(())
}

/// Refuse an entry whose parent, as it exists on the host now, resolves outside
/// `root`. A guest can make an earlier entry (or leave a file) a symlink to any
/// host directory; the checks below then look at, and may delete, the path
/// under that link, which is outside the mount even though the entry's own path
/// is not. A symlink that stays inside `root` is fine, as it is for the
/// extraction that follows.
///
/// Returns where below `root` the parent really is, which is not the entry's
/// own parent when such a symlink leads to it.
fn refuse_parent_outside(root: &Path, relative: &Path) -> Result<PathBuf> {
    let Some(parent) = relative.parent() else {
        return Ok(PathBuf::new());
    };
    // The deepest part of the parent that exists decides where the rest lands.
    let full = root.join(parent);
    let mut existing = full.clone();
    while std::fs::symlink_metadata(&existing).is_err() {
        if !existing.pop() || !existing.starts_with(root) {
            return Ok(parent.to_path_buf());
        }
    }
    let canonical_root = std::fs::canonicalize(root)
        .map_err(|error| Error::agent("resolve sync destination", error.to_string()))?;
    let resolved = std::fs::canonicalize(&existing).map_err(|error| {
        Error::agent(
            "sync staged mount",
            format!("cannot resolve '{}': {error}", existing.display()),
        )
    })?;
    let Ok(inside) = resolved.strip_prefix(&canonical_root) else {
        return Err(Error::agent(
            "sync staged mount",
            format!(
                "archive path '{}' would reach outside the mount through a symlink",
                relative.display()
            ),
        ));
    };
    // What is missing of the parent is created below that, as directories.
    let missing = full.strip_prefix(&existing).unwrap_or(Path::new(""));
    Ok(inside.join(missing))
}

fn prepare_entry_destination(root: &Path, relative: &Path, desired: tar::EntryType) -> Result<()> {
    let path = root.join(relative);
    let Ok(existing) = std::fs::symlink_metadata(&path) else {
        return Ok(());
    };
    let existing_is_dir = existing.is_dir() && !existing.file_type().is_symlink();
    let desired_is_dir = desired.is_dir();
    if existing_is_dir != desired_is_dir
        || existing.file_type().is_symlink()
        || desired.is_symlink()
    {
        remove_path(&path)?;
    }
    Ok(())
}

fn normalize_archive_path(path: &Path) -> Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => normalized.push(value),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::agent(
                    "sync staged mount",
                    format!("archive contains unsafe path '{}'", path.display()),
                ));
            }
        }
    }
    Ok(normalized)
}

fn prune_stale_paths(root: &Path, relative: &Path, wanted: &HashSet<PathBuf>) -> Result<()> {
    let directory = root.join(relative);
    for entry in std::fs::read_dir(&directory)
        .map_err(|error| Error::agent("read sync destination", error.to_string()))?
    {
        let entry =
            entry.map_err(|error| Error::agent("read sync destination", error.to_string()))?;
        let name = entry.file_name();
        let child_relative = relative.join(name);
        if !wanted.contains(&child_relative) {
            remove_path(&entry.path())?;
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|error| Error::agent("inspect staged path", error.to_string()))?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            prune_stale_paths(root, &child_relative, wanted)?;
        }
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect stale staged path", error.to_string()))?;
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        std::fs::remove_dir_all(path)
            .map_err(|error| Error::agent("remove stale staged directory", error.to_string()))
    } else {
        std::fs::remove_file(path)
            .map_err(|error| Error::agent("remove stale staged file", error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_staged_tree_nested_past_the_limit_is_refused_before_anything_changes() {
        let dir = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        std::fs::write(host.path().join("kept"), b"host").unwrap();
        let archive_path = dir.path().join("staged.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        let deep = vec!["d"; MAX_STAGED_DEPTH + 1].join("/");
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, format!("{deep}/f"), &b"x"[..])
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        let error = apply_archive(&archive_path, host.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("nests deeper"), "{error}");
        assert_eq!(std::fs::read(host.path().join("kept")).unwrap(), b"host");
        assert!(!host.path().join("d").exists());
    }

    #[test]
    fn every_ancestor_of_every_entry_is_wanted() {
        let dir = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        // stale paths beside the synced ones are pruned, ancestors are not
        std::fs::create_dir_all(host.path().join("a/b/stale")).unwrap();
        let archive_path = dir.path().join("staged.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        for name in ["a/b/c/one", "a/b/two", "a/x/three"] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(1);
            header.set_mode(0o644);
            builder.append_data(&mut header, name, &b"x"[..]).unwrap();
        }
        builder.finish().unwrap();
        drop(builder);
        apply_archive(&archive_path, host.path()).unwrap();
        for name in ["a/b/c/one", "a/b/two", "a/x/three"] {
            assert!(host.path().join(name).is_file(), "{name}");
        }
        assert!(!host.path().join("a/b/stale").exists());
    }

    /// The reported case: the guest replaced `result.json` with a link to a
    /// host file and deleted `important/`. The sync refuses before touching
    /// the host, so the real file and the deleted directory are both still
    /// there; a link that stays inside the mount still syncs.
    #[test]
    fn a_guest_link_to_a_host_file_fails_the_sync_and_changes_nothing() {
        let host = tempfile::tempdir().unwrap();
        std::fs::write(host.path().join("result.json"), b"{}").unwrap();
        std::fs::create_dir(host.path().join("important")).unwrap();
        std::fs::write(host.path().join("important/data"), b"keep").unwrap();
        let archive_path = host.path().join(".sync.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        builder
            .append_link(&mut link, "result.json", "/etc/passwd")
            .unwrap();
        builder.finish().unwrap();
        drop(builder);

        let error = apply_archive(&archive_path, host.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("points outside the mount"), "{error}");
        assert!(!host.path().join("result.json").is_symlink());
        assert_eq!(
            std::fs::read(host.path().join("result.json")).unwrap(),
            b"{}"
        );
        assert!(
            host.path().join("important/data").exists(),
            "nothing was pruned"
        );

        // An in-tree relative link is copied back as before.
        let inside = tempfile::tempdir().unwrap();
        let archive_path = inside.path().join(".sync.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        let mut file = tar::Header::new_gnu();
        file.set_entry_type(tar::EntryType::Regular);
        file.set_size(2);
        file.set_mode(0o644);
        builder.append_data(&mut file, "real", &b"ok"[..]).unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        builder.append_link(&mut link, "alias", "real").unwrap();
        builder.finish().unwrap();
        drop(builder);
        apply_archive(&archive_path, inside.path()).unwrap();
        assert_eq!(
            std::fs::read_link(inside.path().join("alias")).unwrap(),
            Path::new("real")
        );
    }

    /// A guest link out of the mount is refused before the host tree changes;
    /// links that stay inside it are copied back as before.
    #[test]
    fn only_links_that_stay_inside_the_mount_are_copied_back() {
        let ok = |rel: &str, target: &str| {
            refuse_link_leaving_mount(Path::new(rel), Path::new(target)).is_ok()
        };
        assert!(!ok("result.json", "/etc/passwd"));
        assert!(!ok("result.json", "../outside"));
        assert!(!ok("a/b/link", "../../../x"));
        assert!(!ok("link", "./../x"));
        assert!(ok("a/link", "../sibling"));
        assert!(ok("node_modules/.bin/tsc", "../typescript/bin/tsc"));
        assert!(ok("link", "file"));
        assert!(ok("a/b/link", "../../top"));
        // A name may be a link, so a `..` after one is not counted but refused.
        assert!(!ok("result.json", "here/here/../../outside"));
        assert!(!ok("a/b/link", "../c/../../../x"));
        assert!(!ok("a/link", "b/../sibling"));
        assert!(ok("tool", "current/bin/tool"));
        assert!(ok("a/link", "./../sibling/file"));
    }

    /// The refused link again, sent through a second one: beside `here -> .`
    /// every `here` is the mount itself, so the `..` after them climb out of it
    /// although as many names come first. Refused the same way, before the
    /// host tree changes.
    #[test]
    fn a_guest_link_that_climbs_out_through_another_link_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        std::fs::write(host.path().join("result.json"), b"{}").unwrap();
        std::fs::write(host.path().join("stale"), b"keep").unwrap();
        let archive_path = dir.path().join("staged.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        for (name, target) in [("here", "."), ("result.json", "here/here/../../etc/passwd")] {
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            builder.append_link(&mut link, name, target).unwrap();
        }
        builder.finish().unwrap();
        drop(builder);

        let error = apply_archive(&archive_path, host.path())
            .unwrap_err()
            .to_string();
        assert!(error.contains("may point outside the mount"), "{error}");
        assert!(error.contains("'result.json'"), "{error}");
        assert!(host.path().join("here").symlink_metadata().is_err());
        assert_eq!(
            std::fs::read(host.path().join("result.json")).unwrap(),
            b"{}"
        );
        assert!(host.path().join("stale").exists(), "nothing was pruned");
    }

    /// A link is measured from the directory it is written to, not the one the
    /// archive names: under a symlink to the mount root, `here/up -> ..` is
    /// `up -> ..`, which climbs out. No agent archives an entry below a link,
    /// but the archive is the guest's to write.
    #[cfg(unix)]
    #[test]
    fn a_link_written_through_another_link_is_measured_where_it_lands() {
        for on_host_already in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let host = tempfile::tempdir().unwrap();
            let archive_path = dir.path().join("staged.tar");
            let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
            let mut file = tar::Header::new_gnu();
            file.set_entry_type(tar::EntryType::Regular);
            file.set_size(2);
            file.set_mode(0o644);
            builder.append_data(&mut file, "up", &b"{}"[..]).unwrap();
            let mut links = vec![("here/up", "..")];
            if on_host_already {
                // only a parent in the archive, so the host's link stays
                std::os::unix::fs::symlink(".", host.path().join("here")).unwrap();
            } else {
                links.insert(0, ("here", "."));
            }
            for (name, target) in links {
                let mut link = tar::Header::new_gnu();
                link.set_entry_type(tar::EntryType::Symlink);
                link.set_size(0);
                link.set_mode(0o777);
                builder.append_link(&mut link, name, target).unwrap();
            }
            builder.finish().unwrap();
            drop(builder);

            let error = apply_archive(&archive_path, host.path())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("symlink 'up' points outside the mount"),
                "{error}"
            );
            assert_eq!(std::fs::read(host.path().join("up")).unwrap(), b"{}");
            assert!(!host.path().join("up").is_symlink());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_guest_that_stalls_a_bounded_sync_is_cut_off_at_the_limit() {
        // A guest that answers the archive request one byte at a time keeps a
        // sync waiting as long as it likes; a bounded one must end at its limit.
        use std::io::{Read, Write};
        let (client_stream, mut guest) = crate::platform::uds::UdsStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut request = [0u8; 4096];
            let _ = guest.read(&mut request);
            let _ = guest.write_all(&4096u32.to_be_bytes());
            // Until the host closes its end, and never past 10 s: on macOS a
            // shutdown alone does not fail the peer's writes.
            for _ in 0..100 {
                if guest.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        let mut client = AgentClient::from_stream(client_stream);
        let archive = tempfile::tempdir().unwrap();
        let started = std::time::Instant::now();
        let result = within(
            &mut client,
            std::time::Duration::from_millis(300),
            |client| {
                client.archive_directory_to_path("/data", &archive.path().join("a.tar"), |_| {})
            },
        );
        assert!(result.is_err());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "bounded sync took {:?}",
            started.elapsed()
        );
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn a_branch_is_refused_an_explicit_sync_and_told_who_owns_the_host_tree() {
        let mut record = VmRecord::new("b1".into(), 1, 512, vec![], vec![], false);
        record.staged_mounts = vec![(0, "/home/me/project".into(), "/workspace".into())];
        assert!(refuse_detached_sync(&record, "b1").is_none());
        record.staged_mounts_detached_from = Some("src".into());
        let message = refuse_detached_sync(&record, "b1").unwrap().to_string();
        assert!(message.contains("'b1' is a branch"), "{message}");
        assert!(message.contains("'src'"), "{message}");
    }

    /// An archive entry under a symlink to a host directory must neither write
    /// nor delete there: an entry of another type used to make the sync remove
    /// the host file under the link before the extraction refused it.
    #[cfg(unix)]
    #[test]
    fn an_entry_under_a_symlink_out_of_the_mount_touches_nothing_outside() {
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Directory,
            tar::EntryType::Regular,
        ] {
            let outside = tempfile::tempdir().unwrap();
            let destination = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("victim"), b"keep me").unwrap();
            let archive_path = destination.path().join(".escape.tar");
            let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_size(0);
            link.set_mode(0o777);
            builder.append_link(&mut link, "a", outside.path()).unwrap();
            let mut entry = tar::Header::new_gnu();
            entry.set_entry_type(kind);
            entry.set_mode(0o755);
            match kind {
                tar::EntryType::Symlink => {
                    entry.set_size(0);
                    builder
                        .append_link(&mut entry, "a/victim", "anything")
                        .unwrap();
                }
                tar::EntryType::Directory => {
                    entry.set_size(0);
                    builder
                        .append_data(&mut entry, "a/victim", &b""[..])
                        .unwrap();
                }
                _ => {
                    entry.set_size(5);
                    builder
                        .append_data(&mut entry, "a/victim", &b"pwned"[..])
                        .unwrap();
                }
            }
            builder.finish().unwrap();
            drop(builder);

            let error = apply_archive(&archive_path, destination.path())
                .unwrap_err()
                .to_string();
            assert!(error.contains("outside"), "{kind:?}: {error}");
            assert_eq!(
                std::fs::read(outside.path().join("victim")).unwrap(),
                b"keep me",
                "{kind:?}: a host file outside the mount changed"
            );
        }
    }

    /// A symlink that stays inside the mount still works as a parent, as the
    /// extraction itself allows it (`current -> releases/v2`).
    #[cfg(unix)]
    #[test]
    fn a_symlink_inside_the_mount_still_works_as_a_parent() {
        let destination = tempfile::tempdir().unwrap();
        let archive_path = destination.path().join(".inside.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&archive_path).unwrap());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        builder
            .append_data(&mut dir, "releases/v2", &b""[..])
            .unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        builder
            .append_link(&mut link, "current", "releases/v2")
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_entry_type(tar::EntryType::Regular);
        file.set_size(2);
        file.set_mode(0o644);
        builder
            .append_data(&mut file, "current/app", &b"ok"[..])
            .unwrap();
        builder.finish().unwrap();
        drop(builder);

        // Accepted: the link resolves inside the mount. (The sync then prunes
        // what the archive does not name at its own path, as a mirror does.)
        apply_archive(&archive_path, destination.path()).unwrap();
        assert_eq!(
            std::fs::read_link(destination.path().join("current")).unwrap(),
            PathBuf::from("releases/v2")
        );
    }

    #[test]
    fn mirror_updates_creates_and_deletes_without_following_symlinks() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("changed"), b"new").unwrap();
        std::fs::create_dir(source.path().join("dir")).unwrap();
        std::fs::write(source.path().join("dir/added"), b"added").unwrap();
        std::fs::write(destination.path().join("changed"), b"old").unwrap();
        std::fs::write(destination.path().join("deleted"), b"delete me").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("changed", source.path().join("link")).unwrap();

        let archive_path = destination.path().join(".smolvm-staged-sync-test.tar");
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let mut builder = tar::Builder::new(archive_file);
        builder.follow_symlinks(false);
        builder.append_dir_all(".", source.path()).unwrap();
        builder.finish().unwrap();
        drop(builder);

        apply_archive(&archive_path, destination.path()).unwrap();

        assert_eq!(
            std::fs::read(destination.path().join("changed")).unwrap(),
            b"new"
        );
        assert_eq!(
            std::fs::read(destination.path().join("dir/added")).unwrap(),
            b"added"
        );
        assert!(!destination.path().join("deleted").exists());
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(destination.path().join("link")).unwrap(),
            PathBuf::from("changed")
        );
    }

    #[test]
    fn mirror_replaces_files_and_directories_in_both_directions() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::create_dir(source.path().join("was-file")).unwrap();
        std::fs::write(source.path().join("was-file/child"), b"child").unwrap();
        std::fs::write(source.path().join("was-dir"), b"file now").unwrap();
        std::fs::write(destination.path().join("was-file"), b"old file").unwrap();
        std::fs::create_dir(destination.path().join("was-dir")).unwrap();
        std::fs::write(destination.path().join("was-dir/old"), b"old child").unwrap();

        let archive_path = destination.path().join(".smolvm-staged-types.tar");
        let archive_file = std::fs::File::create(&archive_path).unwrap();
        let mut builder = tar::Builder::new(archive_file);
        builder.append_dir_all(".", source.path()).unwrap();
        builder.finish().unwrap();
        drop(builder);

        apply_archive(&archive_path, destination.path()).unwrap();

        assert_eq!(
            std::fs::read(destination.path().join("was-file/child")).unwrap(),
            b"child"
        );
        assert_eq!(
            std::fs::read(destination.path().join("was-dir")).unwrap(),
            b"file now"
        );
    }
}

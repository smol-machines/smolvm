//! Asset extraction for packed binaries.
//!
//! Provides shared extraction logic used by both the main `smolvm` binary
//! (sidecar mode via `runpack`) and the standalone stub executable.

use crate::format::{PackFooter, SIDECAR_EXTENSION};
use ring::digest::{Context, SHA256};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

/// Mark an open file as sparse (Windows/NTFS) so a later `set_len` to a large
/// size — or writing chunks at high offsets after such a `set_len` — doesn't
/// allocate every intermediate block, ballooning a sparse disk image (overlay,
/// storage) to its full logical size on disk. Unix filesystems are sparse by
/// default and never call this.
///
/// `smolvm-pack` cannot depend on the main crate, so this mirrors the FSCTL
/// approach in the main crate's `src/disk_utils.rs::mark_file_sparse`.
#[cfg(windows)]
pub(crate) fn mark_file_sparse(file: &fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    // FSCTL_SET_SPARSE control code (winioctl.h).
    const FSCTL_SET_SPARSE: u32 = 0x000900C4;
    let mut returned: u32 = 0;
    // SAFETY: `file` is a valid open handle; FSCTL_SET_SPARSE uses no in/out buffers.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Acquire a blocking, exclusive advisory lock on an open lock file.
///
/// Unix uses `flock(LOCK_EX)`; Windows uses `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK)`
/// on the file handle. Without the Windows path, concurrent first-run
/// extractions of the same checksum race. The lock is released when the OS
/// closes the handle (i.e. when the `File` is dropped).
#[cfg(unix)]
pub(crate) fn lock_file_exclusive(lock_file: &fs::File) -> std::io::Result<()> {
    let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn lock_file_exclusive(lock_file: &fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = lock_file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // Lock the whole (empty) file: offset 0, maximum byte range.
    let ret = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ret == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Set a Unix file mode on `path`, ignoring errors. Windows has no POSIX mode
/// bits, so there only the owner-write bit applies, as the read-only attribute
/// tar sets on an entry archived without it.
#[inline]
fn set_mode(path: &Path, mode: u32) {
    // Never the mode of what a link at `path` names: an extraction directory
    // may belong to a machine's own user, which could swap an entry for one.
    #[cfg(target_os = "linux")]
    {
        let _ = crate::beneath::set_mode(path, mode);
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_readonly(mode & 0o200 == 0);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

/// Restore a tar entry's numeric owner on `path`, ignoring errors. No-op on
/// non-Unix targets and whenever the process cannot change ownership.
///
/// Container images address their service accounts by numeric id — postgres is
/// uid 999, nginx 101, mysql 999 — and the guest sees the unpacked tree through
/// virtiofs with those host ids intact. Dropping them makes every file root's,
/// so the service cannot read the data directory it owns: PostgreSQL refuses to
/// start on a root-owned PGDATA, which is how this surfaced. The tar headers
/// carry the right ids; only the extraction discarded them.
///
/// `lchown`, not `chown`, so a symlink entry is not dereferenced and its target
/// re-owned instead.
///
/// Only attempted as root. An unprivileged extraction — the normal case on
/// macOS, where the VM's uid mapping makes the host owner irrelevant anyway —
/// can only ever chown to itself, so EPERM there is expected rather than a
/// failure worth reporting. Callers still mask setuid/setgid out of the mode,
/// so a hostile header cannot pair a chosen owner with an escalating bit.
///
/// This only runs while HOST-unpacking a layer's contents, which
/// [`host_unpack_preserves_ownership`] restricts to the cases where those owners
/// reach the guest faithfully. Under the per-VM uid drop that function stages the
/// layers for in-guest unpack instead, so `set_owner` is never reached for their
/// contents — the idmapped mount would otherwise corrupt any non-`root` owner.
/// See smol-machines/smolvm#1095.
#[inline]
fn set_owner(path: &Path, uid: u64, gid: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        if let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                libc::lchown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid, gid);
    }
}

/// Whether this run drops each VMM to a distinct per-VM uid and presents the
/// shared pack store through an idmapped bind mount — the launcher's default
/// when privileged. Mirrors `crate::process::vm_uid_drop_active` (which this
/// crate cannot call): root on Linux, unless `SMOLVM_VM_UID_DROP=off`.
///
/// Under it, host-side ownership does not reach the guest faithfully — the
/// idmapped mount maps only on-disk id 0 — so extraction must not preserve
/// owners on disk and must prefer staging layers for in-guest unpack. See
/// smol-machines/smolvm#1095.
///
/// Gated to `unix` to match its only caller. Windows has no uid to drop to and
/// no idmapped mounts, so on that target the caller is compiled out and an
/// ungated definition is dead code — which the cross build rejects under
/// `-D warnings`. The non-Linux arm below still earns its place: macOS is unix.
#[cfg(unix)]
pub(crate) fn per_vm_uid_drop_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        let is_root = unsafe { libc::geteuid() == 0 };
        let opted_out =
            std::env::var_os("SMOLVM_VM_UID_DROP").as_deref() == Some(std::ffi::OsStr::new("off"));
        is_root && !opted_out
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Whether unpacking a pack's layers on this host reproduces the uid/gid the
/// archive recorded.
///
/// Only root on a Unix host can: `chown` to another id requires the privilege,
/// and Windows has no POSIX owner to restore at all. Unpacking anywhere else
/// silently re-owns every file to whoever ran the command — a container image's
/// postgres files (uid 999) land owned by the host user, and the service then
/// cannot read the data directory it owns.
///
/// When this is false the layers are staged as tars instead and unpacked inside
/// the guest, where the agent is always root. Host-side unpacking stays the
/// default where it is faithful, because one extracted copy is shared by every
/// VM built on the pack; the in-guest copy lives on a single machine's disk.
///
/// Root alone is not enough: when the per-VM uid drop is active the host-extracted
/// copy reaches the guest through a count-1 idmapped mount that only maps on-disk
/// id 0, so preserved owners are surfaced as the overflow uid (non-zero) or the
/// raw VM uid (zero) — not faithfully. There we stage the layers for in-guest
/// unpack instead, which reproduces every owner exactly. See
/// smol-machines/smolvm#1095. (The build-constant agent rootfs is still shared
/// root-owned; only the image layers move to the per-machine in-guest copy.)
fn host_unpack_preserves_ownership() -> bool {
    #[cfg(unix)]
    {
        let is_root = unsafe { libc::geteuid() == 0 };
        host_unpack_preserves_ownership_for(is_root, per_vm_uid_drop_active())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The decision above, separated from the ambient state it reads.
///
/// Reading `geteuid` inside the predicate meant a test could only ever observe
/// the one (privilege, uid-drop) combination its own process happened to run
/// under. Under CI's unprivileged uid both operands are false, so an assertion
/// written against the live functions held whether or not the #1095 guard was
/// present -- it could not fail on the bug it was meant to pin. Taking both
/// inputs as arguments lets the whole table be checked at any privilege level.
/// See [`host_unpack_is_faithful_only_as_root_without_the_uid_drop`].
#[cfg(unix)]
fn host_unpack_preserves_ownership_for(is_root: bool, uid_drop_active: bool) -> bool {
    is_root && !uid_drop_active
}

/// How host extraction loses the archive's ownership, phrased for the operator
/// reading the warning.
///
/// Which failure actually happens depends on privilege, and naming the wrong one
/// sends the reader hunting the wrong symptom. Unprivileged, `set_owner`'s chown
/// fails with EPERM and every entry lands owned by the current user. As root the
/// chown succeeds -- `set_owner` is deliberately not gated by
/// [`host_unpack_preserves_ownership`] -- so the archived owners do reach disk,
/// and then meet the count-1 idmapped mount, which maps only on-disk uid 0:
/// every other owner surfaces inside the machine as the overflow uid instead.
fn ownership_loss_wording(uid_drop_active: bool) -> &'static str {
    if uid_drop_active {
        "archived owners will surface inside the machine as the overflow uid \
         (65534/nobody), because this run presents the store through a count-1 \
         idmapped mount that maps only on-disk uid 0"
    } else {
        "file ownership inside the machine will follow the current user rather \
         than the image"
    }
}

/// [`ownership_loss_wording`] for the run in progress.
fn how_host_unpack_loses_ownership() -> &'static str {
    #[cfg(unix)]
    {
        ownership_loss_wording(per_vm_uid_drop_active())
    }
    #[cfg(not(unix))]
    {
        ownership_loss_wording(false)
    }
}

/// First release whose in-guest agent unpacks host-staged layer tars.
///
/// Staging was introduced together with that agent. A pack built before it
/// carries an agent that only recognises layer *directories*, so handing one
/// staged tars leaves `/packed_layers` with nothing it can use and the machine
/// dies with "no layer directories found in /packed_layers" — an error that
/// describes the host's staging area and says nothing about the real mismatch.
///
/// Falling back to host extraction is therefore forced, and it carries a known,
/// unfixable-in-place limitation: such a pack cannot reproduce the image's
/// ownership. Unprivileged the owners follow the current user; as root they reach
/// disk and are then mapped to the overflow uid by the count-1 idmapped mount.
/// #1095 is fixed for packs at or above this version by staging, and only by
/// re-packing below it — the extraction path warns and points at
/// `docs/pack-layer-ownership.md`.
const MIN_STAGED_LAYERS_VERSION: (u64, u64, u64) = (1, 8, 1);

/// Whether the agent baked into a pack built by `version` can unpack staged
/// layer tars itself.
///
/// An absent or unreadable version answers "no". `smolvm_version` is a
/// defaulted field, so a pack without one necessarily predates it, and the
/// conservative answer merely costs host-side extraction — while guessing "yes"
/// costs a machine that will not boot.
/// Packs built by this smolvm or later ship an agent that mounts the overlay
/// with `userxattr` when the host declares it, which is what lets layers
/// extracted on the host carry their opaque markers in a namespace an
/// unprivileged VMM can serve. Older packs keep the in-guest unpack path.
const MIN_HOST_LAYERS_VERSION: (u64, u64, u64) = (1, 16, 2);

fn packed_agent_mounts_userxattr(version: &str) -> bool {
    parse_pack_version(version).is_some_and(|parsed| parsed >= (MIN_HOST_LAYERS_VERSION, true))
}

/// Declares, beside host-extracted layers, that their opaque-directory markers
/// live in the `user.overlay.*` namespace; the guest then mounts the overlay
/// with `userxattr`. Read by the agent.
pub const OPAQUE_XATTR_MARKER: &str = "opaque-xattr";

/// Whether the layers shared from `dir` carry their ownership in the override
/// xattr, so the virtiofs server must present it. A machine shares the
/// extraction's `layers/` dir, where the marker sits; the export helper shares
/// the pack root above it, which only checked its own top level and so read
/// every host-extracted layer with raw host owners: root as the VMM's uid and
/// `_apt` as 65534, baked into the exported `.smolmachine`.
pub fn shares_override_stat_layers(dir: &Path) -> bool {
    [OPAQUE_XATTR_MARKER, OWNER_XATTR_MARKER]
        .iter()
        .any(|marker| dir.join(marker).is_file() || dir.join("layers").join(marker).is_file())
}

/// Declares, beside layers the host unpacked in the layout that predates
/// [`HOST_LAYERS_MARKER`], that their owners and modes are recorded in the
/// override xattr and every host copy belongs to root. It turns on the
/// server's override and nothing else: unlike [`OPAQUE_XATTR_MARKER`] it does
/// not change how the guest mounts the overlay, so a checkpoint taken over the
/// older layout still resumes over the same whiteouts and opaque directories.
///
/// Under the per-VM uid drop the VMM reaches the layers through an idmapped
/// mount that maps only on-disk id 0. A host copy left with its archived owner
/// (a 0600 file of uid 1000) could not be opened, so the guest got EACCES even
/// as root, and a runtime that reads every file under a directory (crun's
/// `tmpcopyup` of /run) failed to start the workload.
const OWNER_XATTR_MARKER: &str = ".smolvm-owner-xattr";
/// Written once [`repair_legacy_layer_owners`] has recorded every owner and
/// mode of an older-layout extraction in the override xattr, before it hands
/// the host copies to root. A repair interrupted after that resumes with the
/// hand-over; one interrupted before it records again from unchanged owners.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LEGACY_OWNERS_RECORDED_MARKER: &str = ".smolvm-legacy-owners-recorded";

/// Whether this host's virtiofs server presents the override xattr.
fn server_honors_override_stat() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
        || HOST_LAYERS_PROBE.get().is_some_and(|probe| probe())
}

/// Whether host-unpacked layers in `cache_dir` must leave their host copies
/// to root and carry their owners in the override xattr, whatever layout the
/// pack's agent asks for: on a root host that drops each VMM to its own uid,
/// archived owners on disk are unreadable to the VMM.
fn host_copies_need_owner_record(cache_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        per_vm_uid_drop_active()
            && server_honors_override_stat()
            && user_xattrs_supported(cache_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = cache_dir;
        false
    }
}
/// Written beside the extraction marker once every staged layer tar has been
/// unpacked on the host with its ownership recorded in the override xattr.
/// A cache hit reads this instead of listing (and on macOS mounting) the
/// layers to learn that nothing is left to upgrade.
///
/// The marker speaks for the extraction as a whole and carries no vintage: an
/// entry unpacked before symlink owners were recorded keeps it. On Linux,
/// [`HOST_LAYER_SYMLINKS_MARKER`] tracks that vintage instead. On macOS such
/// a cache is refreshed by removing the extraction and making it again: it is
/// the machine's own directory, so `machine delete` and a fresh create.
const HOST_LAYERS_MARKER: &str = ".smolvm-host-layers";
/// Written beside [`HOST_LAYERS_MARKER`] once every host-extracted layer file
/// belongs to root on the host. Extractions before it chowned each file to its
/// archived owner, which the per-VM idmapped mount cannot map; a cache hit
/// without it repairs the entry once (see [`repair_host_layer_owners`]).
const HOST_LAYER_OWNERS_MARKER: &str = ".smolvm-host-layer-owners";
/// Written beside [`HOST_LAYERS_MARKER`] once the layers' symlink owners are
/// recorded on their directories ([`SYMLINK_OWNERS_XATTR`]). A Linux cache hit
/// without it records them once (see [`repair_host_layer_symlink_owners`]).
const HOST_LAYER_SYMLINKS_MARKER: &str = ".smolvm-host-layer-symlinks";
/// The xattr libkrun's virtiofs server reads ownership and mode from (the
/// rootless-containers convention, `uid:gid:0mode`). Writing it lets an
/// unprivileged host hand the guest an image's exact owners, setuid bits and
/// device nodes without being able to create any of them itself.
const OVERRIDE_STAT_XATTR: &str = "user.containers.override_stat";
/// Overlayfs opaque-directory marker. `y` makes the directory opaque. `x`
/// declares that it may contain xwhiteout entries, which makes a merged
/// readdir verify its regular entries by lookup: a whiteout the host faked
/// through [`OVERRIDE_STAT_XATTR`] is a regular file on disk, so virtiofs
/// reports it as DT_REG and overlayfs would otherwise trust that type.
const OVERLAY_OPAQUE_XATTR: &str = "user.overlay.opaque";
/// Overlayfs whiteout: a character device with device number 0:0. A host that
/// cannot `mknod` fakes it with [`OVERRIDE_STAT_XATTR`], which is why the
/// directory also needs the `x` marker above.
const WHITEOUT_MODE: u32 = 0o020000;

/// Whether this host should extract a pack's layers itself and describe their
/// ownership to the guest through [`OVERRIDE_STAT_XATTR`], instead of staging
/// the tars for the guest to unpack on every fresh machine. That needs a
/// virtiofs server that honors the xattr (libkrun's macOS and Windows
/// servers do; Linux once its passthrough gains the same), a pack whose agent
/// mounts with `userxattr`, and a cache filesystem that stores user xattrs.
/// `SMOLVM_HOST_LAYERS=on` waives the pack-version check (for packs built before
/// the threshold); `off` disables the path; neither bypasses the server check.
fn host_layers_via_override_stat(pack_version: Option<&str>, cache_dir: &Path) -> bool {
    // The override can only relax the pack-version check: a server that
    // cannot present the xattr would show every file as the host's user.
    match std::env::var("SMOLVM_HOST_LAYERS").ok().as_deref() {
        Some("off") => return false,
        Some("on") => {}
        _ => {
            if !pack_version.is_some_and(packed_agent_mounts_userxattr) {
                return false;
            }
        }
    }
    if !server_honors_override_stat() {
        return false;
    }
    // A root Linux host without the uid drop already reproduces owners on
    // disk; nothing to fake there.
    if host_unpack_preserves_ownership() {
        return false;
    }
    user_xattrs_supported(cache_dir) && host_can_hold_layer_names(cache_dir)
}

/// Why Windows cannot store a file under the tar name `name` exactly as
/// written, or `None` when it can. `name` is one path component.
///
/// A Linux file name may hold any byte but `/` and NUL. Win32 refuses some of
/// them and silently rewrites others: `a:b` writes a stream named `b` on a
/// file `a`, `a\b` is a file `b` in a directory `a`, a trailing dot or space
/// is dropped, and `nul` is a device. `device_stems` also counts a device name
/// with an extension (`aux.h`), which only some Windows versions treat as the
/// device; pass it where a wrong "cannot" merely costs time.
fn windows_cannot_hold_name(name: &[u8], device_stems: bool) -> Option<&'static str> {
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    let Ok(text) = std::str::from_utf8(name) else {
        return Some("it is not valid UTF-8");
    };
    if text
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\') || (c as u32) < 0x20)
    {
        return Some("it holds a character Windows reserves");
    }
    if text.ends_with('.') || text.ends_with(' ') {
        return Some("it ends in a dot or a space");
    }
    let stem = if device_stems {
        text.split('.').next().unwrap_or(text).trim_end_matches(' ')
    } else {
        text
    };
    let upper = stem.to_ascii_uppercase();
    let numbered = |prefix: &str| {
        upper.strip_prefix(prefix).is_some_and(|rest| {
            matches!(
                rest,
                "0" | "1"
                    | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{b9}"
                    | "\u{b2}"
                    | "\u{b3}"
            )
        })
    };
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT")
    {
        return Some("it is a Windows device name");
    }
    None
}

/// [`windows_cannot_hold_name`] for every component of a tar entry path.
fn windows_cannot_hold_path(path: &[u8], device_stems: bool) -> Option<&'static str> {
    path.split(|b| *b == b'/')
        .find_map(|name| windows_cannot_hold_name(name, device_stems))
}

/// The first entry of the layer tar at `tar` that a Windows directory cannot
/// hold as written, with the reason: a name Win32 refuses or rewrites (see
/// [`windows_cannot_hold_name`]), or two names in one directory that differ
/// only in case, where the second would replace the first. `None` when every
/// entry fits, and also when the tar cannot be read: the extraction that
/// follows reports that.
fn layer_entry_windows_cannot_hold(tar: &Path) -> Option<String> {
    let mut archive = crate::meta_guard::guarded_archive(File::open(tar).ok()?);
    // Every directory and file path seen, by its case-folded form.
    let mut seen: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
    // Seeking past each file's data keeps this to the headers.
    for entry in archive.entries_with_seek().ok()? {
        let entry = entry.ok()?;
        let path = entry.path_bytes();
        if let Some(reason) = windows_cannot_hold_path(&path, true) {
            return Some(format!("'{}': {reason}", String::from_utf8_lossy(&path)));
        }
        let mut prefix: Vec<u8> = Vec::new();
        for name in path
            .split(|b| *b == b'/')
            .filter(|name| !name.is_empty() && *name != b"." && *name != b"..")
        {
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(name);
            let folded = String::from_utf8_lossy(&prefix).to_uppercase();
            match seen.get(&folded) {
                Some(first) if *first != prefix => {
                    return Some(format!(
                        "'{}': '{}' differs from it only in case",
                        String::from_utf8_lossy(&prefix),
                        String::from_utf8_lossy(first)
                    ));
                }
                Some(_) => {}
                None => {
                    seen.insert(folded, prefix.clone());
                }
            }
        }
    }
    None
}

/// Records, per cache entry, the verdict of [`layers_windows_cannot_hold`]:
/// empty when every layer fits, else the first entry that does not.
const LAYER_NAMES_MARKER: &str = ".smolvm-layer-names";

/// The first entry in any of the entry's layer tars that a Windows directory
/// cannot hold as written (see [`layer_entry_windows_cannot_hold`]), or `None`.
/// The tars of a cache entry never change, so the answer is computed once and
/// kept beside them.
fn layers_windows_cannot_hold(cache_dir: &Path) -> Option<String> {
    if let Ok(recorded) = crate::beneath::read_to_string(cache_dir, &[LAYER_NAMES_MARKER]) {
        return (!recorded.is_empty()).then_some(recorded);
    }
    let mut tars: Vec<PathBuf> = fs::read_dir(cache_dir.join("layers"))
        .ok()?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "tar"))
        .collect();
    tars.sort();
    let found = tars
        .iter()
        .find_map(|tar| layer_entry_windows_cannot_hold(tar));
    let _ = crate::beneath::write(
        cache_dir,
        &[LAYER_NAMES_MARKER],
        found.as_deref().unwrap_or("").as_bytes(),
    );
    if let Some(entry) = &found {
        eprintln!(
            "note: this image has a file Windows cannot store under its own name ({entry});              its layers are unpacked inside the machine instead of on this host."
        );
    }
    found
}

/// Whether this host's filesystem can hold every file of the entry's layers
/// under the name the image gives it. Windows cannot for names Win32 reserves
/// (every Debian or Ubuntu image has `/var/lib/dpkg/info/<package>:amd64.list`)
/// or that differ only in case; unpacking such a layer there fails or, worse,
/// stores the file under another name. Those layers stay staged for the guest,
/// whose own filesystem holds any name. macOS unpacks into a case-sensitive
/// volume and Linux filesystems hold every name.
fn host_can_hold_layer_names(cache_dir: &Path) -> bool {
    !cfg!(windows) || layers_windows_cannot_hold(cache_dir).is_none()
}

/// How the host learns whether its virtiofs server honors the override xattr
/// on Linux: the embedding binary registers a probe (whether the libkrun it
/// loads exports `krun_add_virtiofs4`). Never consulted on macOS or Windows,
/// whose servers always honor it.
static HOST_LAYERS_PROBE: std::sync::OnceLock<fn() -> bool> = std::sync::OnceLock::new();

/// Register the probe described on [`HOST_LAYERS_PROBE`]. Later registrations
/// are ignored.
pub fn set_host_layers_probe(probe: fn() -> bool) {
    let _ = HOST_LAYERS_PROBE.set(probe);
}

fn user_xattrs_supported(dir: &Path) -> bool {
    let Ok(probe) = tempfile::NamedTempFile::new_in(dir) else {
        return false;
    };
    set_user_xattr(probe.path(), OVERRIDE_STAT_XATTR, b"0:0:0644").is_ok()
}

/// Set a user xattr on `path` itself. On Unix that is `lsetxattr` (Linux) /
/// `setxattr` with `XATTR_NOFOLLOW` (macOS), so a symlink is never followed;
/// the Windows arm writes an alternate data stream instead, which a reparse
/// point *would* redirect to its target, so callers must not hand it a link.
pub(crate) fn set_user_xattr(path: &Path, name: &str, value: &[u8]) -> std::io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path"))?;
        let c_name = std::ffi::CString::new(name)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "xattr name"))?;
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            libc::lsetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        // NTFS keeps xattrs as alternate data streams, which is where
        // libkrun's Windows server reads the override from.
        //
        // A stream is addressed as `<file>:<name>`, and `<file>` may not end
        // in a separator. A tar directory entry is spelled `etc/`, so its
        // joined path arrives here as `...\etc/`, and `...\etc/:name` is not
        // a name Windows accepts (os error 123). Rebuilding the path from its
        // components drops the trailing separator and nothing else.
        let mut stream = path.components().collect::<PathBuf>().into_os_string();
        stream.push(":");
        stream.push(name);
        fs::write(stream, value)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (path, name, value);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "user xattrs are not supported on this host",
        ))
    }
}

fn record_override_stat(path: &Path, uid: u64, gid: u64, mode: u32) -> std::io::Result<()> {
    set_user_xattr(
        path,
        OVERRIDE_STAT_XATTR,
        format!("{uid}:{gid}:0{mode:o}").as_bytes(),
    )
}

/// Record a symlink entry's archived owner in the override xattr, on the link
/// itself, best effort.
///
/// `set_user_xattr` is `lsetxattr` (Linux) / `setxattr` with `XATTR_NOFOLLOW`
/// (macOS), so this never dereferences the link — a dangling link keeps its
/// own record rather than creating, or re-owning, its target.
///
/// The mode is the 0777 that `symlink(2)` always gives a link, not the archived
/// one: a mode is not settable on a symlink, so this matches what unpacking the
/// same layer inside the guest produces, and what the guest sees when the
/// layers are read through virtiofs or through the packed image's own unpack.
///
/// Returns whether the link now carries its record. Linux's `user.*` namespace
/// does not cover symlinks at all (`EPERM`); there the owner goes in the parent
/// directory's [`SYMLINK_OWNERS_XATTR`] instead. Where the filesystem does
/// store user xattrs on links (APFS does) the record sits on the link.
///
/// Unix only: `set_user_xattr`'s Windows arm writes an alternate data stream,
/// and on a reparse point that write lands on the *target*, which would give
/// the target its link's owner whenever the link is extracted after it.
fn record_symlink_override_stat(path: &Path, uid: u64, gid: u64) -> bool {
    #[cfg(unix)]
    {
        record_override_stat(path, uid, gid, 0o777).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid, gid);
        false
    }
}

/// Where Linux keeps the owners of a directory's symlinks, which cannot carry
/// user xattrs themselves: `name\0uid:gid\0` pairs on the directory. libkrun's
/// Linux virtiofs server reads it, and presents an unrecorded link as root's,
/// so only links owned by someone else need an entry.
const SYMLINK_OWNERS_XATTR: &str = "user.krun.symlink_owners";

/// Symlink owners that could not be recorded on the links, by directory.
#[derive(Default)]
struct PendingSymlinkOwners(
    std::collections::BTreeMap<PathBuf, std::collections::BTreeMap<std::ffi::OsString, (u64, u64)>>,
);

impl PendingSymlinkOwners {
    /// Set (or, for root's, clear) the owner of the link at `path`. A later
    /// entry at the same path replaces an earlier one, as on disk.
    fn set(&mut self, path: &Path, owner: (u64, u64)) {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        let dir = normalize_path(dir);
        if owner == (0, 0) {
            if let Some(names) = self.0.get_mut(&dir) {
                names.remove(name);
            }
        } else {
            self.0
                .entry(dir)
                .or_default()
                .insert(name.to_os_string(), owner);
        }
    }

    /// Write each directory's record. Best effort, like the per-link record:
    /// a directory whose record outgrows the filesystem's xattr space (a few
    /// hundred non-root links in one ext4 directory) keeps its links root's.
    fn write(self) {
        for (dir, names) in self.0 {
            if names.is_empty() {
                continue;
            }
            let _ = set_user_xattr(&dir, SYMLINK_OWNERS_XATTR, &symlink_owners_record(&names));
        }
    }
}

fn symlink_owners_record(
    names: &std::collections::BTreeMap<std::ffi::OsString, (u64, u64)>,
) -> Vec<u8> {
    let mut record = Vec::new();
    for (name, (uid, gid)) in names {
        record.extend_from_slice(name.as_encoded_bytes());
        record.push(0);
        record.extend_from_slice(format!("{uid}:{gid}").as_bytes());
        record.push(0);
    }
    record
}

fn packed_agent_unpacks_staged_layers(version: &str) -> bool {
    let Some(parsed) = parse_pack_version(version) else {
        return false;
    };
    parsed >= (MIN_STAGED_LAYERS_VERSION, true)
}

/// `((major, minor, patch), is_release)` from a pack's recorded version.
///
/// The bool carries prerelease ordering: `1.8.1-rc.1` predates the `1.8.1` that
/// introduced staging, so comparing the numbers alone would credit it with a
/// capability it does not have. Ordering `false < true` at equal numbers is
/// exactly the semver rule, without taking on a dependency for one comparison.
fn parse_pack_version(version: &str) -> Option<((u64, u64, u64), bool)> {
    let version = version.trim().trim_start_matches('v');
    if version.is_empty() {
        return None;
    }
    // Build metadata never affects precedence; a prerelease suffix does.
    let version = version.split('+').next()?;
    let (core, is_release) = match version.split_once('-') {
        Some((core, _prerelease)) => (core, false),
        None => (version, true),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    // A two-component "1.8" is not valid semver but is worth reading as 1.8.0
    // rather than refusing a version the pack plainly states.
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), is_release))
}

/// Files larger than this threshold are extracted with a sparse write
/// (ftruncate skeleton + pwrite only non-zero 64 KiB chunks) rather than a
/// dense sequential write.  Chosen to match typical overlay disk sizes while
/// staying well above any regular asset file.
const SPARSE_WRITE_THRESHOLD: u64 = 256 * 1024 * 1024; // 256 MiB

/// Extract a single tar entry as a sparse file.
///
/// Creates the destination with `ftruncate(entry_size)` so the OS allocates
/// no disk blocks for the zero regions, then streams `entry` in 64 KiB
/// chunks and `pwrite`s only the non-zero ones at their correct offsets.
///
/// This keeps a 10 GiB overlay disk (with ~50 MB of real data) from
/// materialising as a dense file during sidecar extraction.
fn unpack_sparse<R: Read>(
    entry: &mut tar::Entry<R>,
    path: &Path,
    entry_size: u64,
    mode: u32,
    real_dest: &Path,
) -> std::io::Result<()> {
    // Before creating any directory or opening the file, verify that the real
    // (symlink-resolved) parent of `path` stays within `real_dest`. A prior
    // tar entry may have placed a symlink parent component (e.g. `foo -> /`)
    // that `create_dir_all`/`open` would traverse OUT of the extraction root,
    // writing an attacker-controlled host file as root. `O_NOFOLLOW` below only
    // guards the FINAL path component, not an escaping parent — this closes
    // that gap. (The dense write path gets the same guarantee from the tar
    // crate's `validate_inside_dst`, which the sparse path bypasses.)
    verify_parent_within_dest(path, real_dest)?;

    // Ensure the parent directory exists (mirrors what entry.unpack_in does).
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    // Reject symlinks and unexpected directories at the destination.
    // A prior tar entry may have placed an intra-dest relative symlink at this
    // path; File::create would follow it, redirecting writes to the symlink
    // target instead of the intended path.
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unpack_sparse: symlink at destination: {}", path.display()),
            ));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "unpack_sparse: directory at destination: {}",
                    path.display()
                ),
            ));
        }
        Ok(_) => {
            // Regular file: remove it so create_new (O_CREAT|O_EXCL) succeeds.
            // This handles idempotent re-extraction without silently overwriting.
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    // Open with O_CREAT|O_EXCL|O_NOFOLLOW: rejects any symlink placed in the
    // TOCTOU window between the check above and the open (defense in depth).
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    // On Windows/NTFS the file is dense by default: set_len to the (large)
    // logical size and pwriting non-zero chunks at high offsets would allocate
    // every hole, materialising a 10 GiB overlay even though only ~50 MB is
    // real data. Mark it sparse first.
    #[cfg(windows)]
    mark_file_sparse(&file)?;

    // ftruncate: on APFS and ext4 this allocates zero disk blocks for the
    // hole regions — only written bytes consume real space.
    file.set_len(entry_size)?;

    let mut offset: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        let n = entry.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if !crate::is_zero_filled(chunk) {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(chunk)?;
        }
        offset += n as u64;
    }

    // Only file mode is restored, not timestamps, uid/gid, or xattrs.
    // unpack_sparse applies to large cache assets (overlay disks, storage
    // images) extracted to a host-local cache directory; the extra metadata
    // does not affect functionality for those assets.
    //
    // Mask to the low permission bits (`& 0o777`) so a hostile header can't
    // preserve setuid/setgid/sticky bits on a host-extracted file — mirroring
    // the dense path, which never carries those bits through.
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))?;
    #[cfg(not(unix))]
    let _ = mode;

    Ok(())
}

/// Verify that the real (symlink-resolved) parent directory of `path` stays
/// within `real_dest`.
///
/// `canonicalize` resolves every symlink component, so if a prior tar entry
/// planted a symlink parent (e.g. `foo -> /`) that would let a later write
/// escape the extraction root, the deepest existing ancestor resolves to a
/// path outside `real_dest` and we reject before any directory is created or
/// file opened. `real_dest` must itself be a canonicalized path (so the
/// `starts_with` comparison is apples-to-apples, e.g. macOS `/tmp` →
/// `/private/tmp`).
fn verify_parent_within_dest(path: &Path, real_dest: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    // Walk up until we hit a component that already exists on disk; canonicalize
    // it (following all symlinks) and require it to be inside real_dest.
    for ancestor in parent.ancestors() {
        match ancestor.canonicalize() {
            Ok(real) => {
                if real.starts_with(real_dest) {
                    return Ok(());
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "resolved parent '{}' of '{}' escapes destination '{}'",
                        real.display(),
                        path.display(),
                        real_dest.display()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Safely unpack a tar archive: symlinks and hardlinks are allowed only when
/// their targets stay within `dest`, and any entry that resolves outside `dest`
/// is rejected.
///
/// The standard `tar::Archive::unpack()` strips `..` components but does
/// **not** validate symlink targets. A crafted archive could create
/// `lib/libkrun.dylib → /tmp/evil.so`, and subsequent `dlopen()` would
/// load the attacker's library. This function validates every symlink and
/// hardlink target against `dest` (rejecting escaping links and absolute
/// links that alias the destination root) and opens regular files with
/// `O_NOFOLLOW` plus a canonicalized-parent check, so a write can never
/// follow a planted symlink out of `dest`.
fn safe_unpack<R: Read>(
    archive: &mut tar::Archive<R>,
    dest: &Path,
) -> std::io::Result<UnpackReport> {
    safe_unpack_with_limits(archive, dest, &SafeUnpackLimits::from_env())
}

/// `e` followed by the error at the bottom of its chain. The tar crate reports a
/// failed entry as "failed to unpack `<path>`" and keeps the OS error (ENOSPC,
/// EACCES, EIO) only as a source, so printing `e` alone turned a full disk into
/// an unexplained "failed to unpack" with nothing to act on.
fn with_causes(e: &std::io::Error) -> String {
    let mut root = std::error::Error::source(e);
    while let Some(next) = root.and_then(|inner| inner.source()) {
        root = Some(next);
    }
    match root {
        Some(root) => format!("{e}: {root}"),
        None => e.to_string(),
    }
}

/// Tunable resource ceilings and sparse-write threshold for [`safe_unpack`].
/// Extracted into a struct so tests can inject small values (exercising the
/// sparse-write path and the cap-rejection paths) without mutating process-wide
/// env vars, which would race with other concurrently-running tests.
#[derive(Clone, Copy)]
struct SafeUnpackLimits {
    /// Max number of tar entries before erroring (inode-flood guard).
    max_entries: u64,
    /// Max total apparent (header-declared) bytes before erroring
    /// (disk-exhaustion / decompression-bomb guard).
    max_total_bytes: u64,
    /// Regular files with a header size >= this use the sparse-write path.
    sparse_threshold: u64,
}

impl SafeUnpackLimits {
    fn from_env() -> Self {
        Self {
            max_entries: max_extract_entries(),
            max_total_bytes: max_extract_total_bytes(),
            sparse_threshold: SPARSE_WRITE_THRESHOLD,
        }
    }
}

/// What an unpack actually did, so a caller can judge completeness instead of
/// inferring it from the absence of an error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UnpackReport {
    /// Entries written to the destination.
    pub entries: u64,
    /// Non-regular entries deliberately left out because the platform could
    /// not represent them (see [`is_platform_unpack_quirk`]).
    pub skipped: u64,
}

/// The errors the macOS leniency in [`safe_unpack_with_limits`] is allowed to
/// skip for a non-regular entry: name and permission problems that come from
/// the host filesystem being unable to represent the entry (case collisions,
/// unsupported link or attribute forms, invalid names, ownership it cannot
/// restore). Anything outside this list -- a full or read-only filesystem, an
/// I/O error, exhausted memory -- means the destination stopped accepting
/// writes, and skipping it would turn a failed extraction into a silently
/// incomplete one. Unknown errors therefore fail loudly; that is the safe
/// direction, and a newly met benign errno can be added here once understood.
///
/// The classification looks at the errno when the error still carries one and
/// falls back to the [`std::io::ErrorKind`], because the tar crate wraps some
/// failures in a way that keeps the kind but drops the raw OS error.
fn is_platform_unpack_quirk(e: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        const QUIRKS: &[i32] = &[
            libc::EPERM,
            libc::EACCES,
            libc::EEXIST,
            libc::ENOENT,
            libc::ENOTDIR,
            libc::EINVAL,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::EILSEQ,
            libc::ENAMETOOLONG,
            libc::ELOOP,
        ];
        return QUIRKS.contains(&code);
    }
    // Windows error codes are not errnos; the std mapping onto kinds is the
    // reliable classification there, and it also covers wrapped errors on
    // every platform.
    matches!(
        e.kind(),
        K::PermissionDenied
            | K::AlreadyExists
            | K::NotFound
            | K::NotADirectory
            | K::InvalidInput
            | K::InvalidFilename
            | K::Unsupported
    )
}

fn safe_unpack_with_limits<R: Read>(
    archive: &mut tar::Archive<R>,
    dest: &Path,
    limits: &SafeUnpackLimits,
) -> std::io::Result<UnpackReport> {
    safe_unpack_with_policy(archive, dest, limits, false, false)
}

fn safe_unpack_with_policy<R: Read>(
    archive: &mut tar::Archive<R>,
    dest: &Path,
    limits: &SafeUnpackLimits,
    checkpoint: bool,
    owner_xattr: bool,
) -> std::io::Result<UnpackReport> {
    safe_unpack_skipping(
        archive,
        dest,
        limits,
        checkpoint,
        owner_xattr,
        true,
        false,
        false,
        &[],
        &[],
    )
}

/// Largest logical length a checkpoint's RAM or disk image may declare. These
/// are written sparse and charged only the bytes they store, so this is what
/// keeps a few-KiB entry from claiming a hole the host then hashes for hours.
const MAX_RUNTIME_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

/// The directory a checkpoint keeps its own state in (`checkpoint/memory.bin`
/// and the files beside it), as an archive may spell it.
const CHECKPOINT_STATE_DIR: &str = "checkpoint";

/// Whether `entry_path` is [`CHECKPOINT_STATE_DIR`] at the archive's root or
/// something inside it: what a restore reads on the host, as against the
/// guest's own tree. A worker restores as root, and an entry extracted there
/// takes the owner its archive gives it; the directory of a checkpoint uploaded
/// from a customer's computer so arrived owned by that computer's user (501 on
/// a Mac, 1000 on most Linux systems), and the restore refused the RAM image in
/// it as "a shared file in a directory others may write", which it also says
/// of a directory owned by neither root nor the restoring user. Every restore
/// of a checkpoint uploaded from another computer failed that way
/// (2026-12-10). The RAM image and the disks in that directory were already
/// the host's; the directory itself, and the files beside them, were not.
fn in_checkpoint_state_dir(entry_path: &Path) -> bool {
    in_root_dir(entry_path, CHECKPOINT_STATE_DIR)
}

/// The agent rootfs a checkpoint carries, as a directory at the archive's root.
const CARRIED_AGENT_ROOTFS_DIR: &str = "agent-rootfs";

/// Whether `entry_path` is the directory `name` at the archive's root or
/// something inside it.
fn in_root_dir(entry_path: &Path, name: &str) -> bool {
    entry_path
        .components()
        .find(|part| !matches!(part, std::path::Component::CurDir))
        .is_some_and(|part| matches!(part, std::path::Component::Normal(first) if first == name))
}

/// Whether `entry_path` is [`CHECKPOINT_STATE_DIR`] at the archive's root.
fn is_checkpoint_state_dir(entry_path: &Path) -> bool {
    let mut names = entry_path
        .components()
        .filter(|part| !matches!(part, std::path::Component::CurDir));
    matches!(
        (names.next(), names.next()),
        (Some(std::path::Component::Normal(name)), None) if name == CHECKPOINT_STATE_DIR
    )
}

/// [`safe_unpack_with_policy`], leaving out the archive paths in `skip` and
/// everything under them. `agent_rootfs` says the whole archive is an agent
/// rootfs, whose directories keep their sticky bit.
#[allow(clippy::too_many_arguments)]
fn safe_unpack_skipping<R: Read>(
    archive: &mut tar::Archive<R>,
    dest: &Path,
    limits: &SafeUnpackLimits,
    checkpoint: bool,
    owner_xattr: bool,
    translate_whiteouts: bool,
    guest_tree: bool,
    agent_rootfs: bool,
    skip: &[PathBuf],
    required: &[PathBuf],
) -> std::io::Result<UnpackReport> {
    let mut report = UnpackReport::default();
    let mut remaining: std::collections::HashSet<PathBuf> =
        required.iter().map(|path| normalize_path(path)).collect();
    // Use `normalize_path` (not `canonicalize`) for the containment base so it
    // matches the per-entry `normalized` paths, which are built from this same
    // plain `dest`. On Windows `canonicalize` returns a `\\?\`-verbatim path
    // while the entry paths stay plain, so `starts_with` would reject every
    // entry; `normalize_path` (which still resolves `..`, preserving the
    // traversal defense) keeps both sides in the same form on all platforms.
    let canonical_dest = normalize_path(dest);

    // Real (symlink-resolved) destination, used only for the sparse-write
    // parent-escape check. `dest` exists by the time we get here (callers
    // `create_dir_all` it first), so canonicalize succeeds; fall back to the
    // normalized form if not. Kept separate from `canonical_dest` because the
    // per-entry containment check compares against plain-joined paths.
    let real_dest = dest
        .canonicalize()
        .unwrap_or_else(|_| canonical_dest.clone());

    // Bound total work so a hostile layer can't exhaust host disk/inodes across
    // co-tenants (decompression bomb / entry flood). Counts apparent (header)
    // sizes and entries; both have generous finite ceilings, overridable via
    // env for constrained hosts / tests.
    let max_entries = limits.max_entries;
    let max_total_bytes = limits.max_total_bytes;
    let mut entry_count: u64 = 0;
    let mut total_bytes: u64 = 0;

    // Track directories with restrictive permissions. We extract all entries
    // with directories temporarily set to 0o755, then apply final permissions
    // after all children are written. This matches GNU tar / bsdtar behavior
    // and prevents extraction failures when a read-only directory appears
    // before its children in the tar stream (e.g., Fedora's mode-555
    // /usr/lib64/pm-utils/*.d directories).
    //
    // Keyed by the directory, and filled only with directories that are on
    // disk, so the archive cannot make this grow past the tree it writes: a
    // name repeated, or one too long to create, adds nothing.
    let mut deferred_dir_modes: std::collections::BTreeMap<PathBuf, u32> =
        std::collections::BTreeMap::new();
    let mut symlink_owners = PendingSymlinkOwners::default();
    // Directories this layer marked opaque. Their lower content is hidden
    // wholesale, so a whiteout inside one has nothing left to hide and the
    // directory must keep `user.overlay.opaque=y` rather than being downgraded
    // to the xwhiteouts marker below.
    let mut opaque_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    for entry_result in archive.entries()? {
        let mut entry = entry_result?;
        let entry_type = entry.header().entry_type();
        let entry_path = entry.path()?.to_path_buf();
        validate_archive_member(&entry_path)?;
        if skip
            .iter()
            .any(|skip| normalize_path(&entry_path).starts_with(skip))
        {
            continue;
        }
        // The directory a pack's or checkpoint's own files unpack into is also
        // where smolvm records that the extraction finished, and which artifact
        // it holds. An archive that carried those records itself could leave a
        // refused or half-unpacked tree that reads as a finished extraction of
        // whatever artifact it names; smolvm never packs either. A guest tree
        // is not read for them and may hold any name.
        if !guest_tree && names_extraction_record(&entry_path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "tar entry '{}' is not allowed among a pack's or checkpoint's own files: \
                     the name is reserved for smolvm's own extraction records",
                    entry_path.display()
                ),
            ));
        }
        // A file or directory whose name Windows would refuse, or store under
        // another name, is an error here rather than a wrong tree later. Links
        // and special files keep the leniency below.
        if cfg!(windows)
            && matches!(
                entry_type,
                tar::EntryType::Regular
                    | tar::EntryType::Continuous
                    | tar::EntryType::GNUSparse
                    | tar::EntryType::Directory
            )
        {
            if let Some(reason) = windows_cannot_hold_path(&entry.path_bytes(), false) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidFilename,
                    format!(
                        "tar entry '{}' cannot be stored on Windows under its own name: {reason}",
                        entry_path.display()
                    ),
                ));
            }
        }
        let normalized_entry = normalize_path(&entry_path);
        let required_here = remaining.contains(&normalized_entry);
        if required_here
            && entry_type != tar::EntryType::Regular
            && entry_type != tar::EntryType::GNUSparse
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "required checkpoint asset is not a regular file",
            ));
        }
        // RAM is a host runtime input, not a guest filesystem entry. Never
        // restore the exporting VMM's UID onto this shared cache object.
        let host_memory =
            checkpoint && normalize_path(&entry_path) == Path::new("checkpoint/memory.bin");
        // Disk images are host runtime inputs too. Their archived UID belongs
        // to the exporting VMM, not to any file inside the guest filesystem.
        let host_disk =
            checkpoint && normalize_path(&entry_path).starts_with(Path::new("checkpoint/disks"));
        let host_runtime = host_memory || host_disk;
        if host_disk
            && entry_type != tar::EntryType::Directory
            && entry_type != tar::EntryType::Regular
            && entry_type != tar::EntryType::GNUSparse
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "checkpoint disks must be regular files or directories",
            ));
        }
        if host_memory
            && entry_type != tar::EntryType::Regular
            && entry_type != tar::EntryType::GNUSparse
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "checkpoint RAM must be a regular file",
            ));
        }

        // Enforce the entry-count and total-bytes ceilings (Fix 3): reject an
        // archive that would flood inodes or exhaust disk before we write it.
        entry_count += 1;
        if entry_count > max_entries {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("tar archive exceeds max entry count ({max_entries})"),
            ));
        }
        // Charge what extraction writes. `entry.size()` is the length the tar
        // crate will write, which honors a PAX `size` record; the header field
        // alone can say 0 under one, and the entry was then written uncharged.
        // A GNU sparse entry's `size()` is its logical length, holes included:
        // checkpoint RAM and disk images are written sparse and hashed as such,
        // so they are charged the bytes they store (a 64 GiB disk holding 2 GiB
        // costs 2 GiB), with their logical length capped on its own. Any other
        // entry is charged its full length, so a hole in an agent rootfs or a
        // pack layer is not free.
        let stored = entry.header().entry_size().unwrap_or(0);
        let logical = entry.size();
        // By path, not by the caller's `checkpoint` flag: checkpoint history and
        // deltas are unpacked without it and carry the same sparse images.
        let sparse_image = normalized_entry == Path::new("checkpoint/memory.bin")
            || normalized_entry.starts_with(Path::new("checkpoint/disks"));
        let charged = if sparse_image && entry_type == tar::EntryType::GNUSparse {
            if logical > MAX_RUNTIME_IMAGE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "'{}' is {logical} bytes, over the {MAX_RUNTIME_IMAGE_BYTES}-byte limit for a checkpoint image",
                        entry_path.display()
                    ),
                ));
            }
            stored
        } else {
            logical.max(stored)
        };
        total_bytes = total_bytes.saturating_add(charged);
        if total_bytes > max_total_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("tar archive exceeds max total size ({max_total_bytes} bytes)"),
            ));
        }

        // OCI whiteouts, translated here when the host describes ownership to
        // the guest: overlayfs wants a 0:0 character device (faked through the
        // override xattr on an empty file, since the host cannot mknod) and an
        // opaque directory wants the `user.overlay.opaque` marker. A pack's only
        // layer has nothing under it to hide: smolvm writes it as a merged view
        // (a from-VM export tars the overlay-mounted tree, an image pack is
        // pre-merged), so a `.wh.` name in it is a file the machine holds, such
        // as a container runtime's own overlay data, and is kept as one.
        //
        // A faked whiteout stays a *regular* file on the host, so virtiofs
        // reports it to the guest as DT_REG. overlayfs looks for a whiteout in
        // a merged readdir only on DT_CHR entries, and otherwise trusts the
        // type: the deleted name would be listed while lookup (which does see
        // the 0:0 device through the override xattr) hides it. Marking the
        // parent as an xwhiteouts directory (`user.overlay.opaque=x`, not `y`:
        // the directory is not opaque) makes overlayfs verify regular entries
        // with a lookup, which drops the names that resolve to a whiteout.
        if owner_xattr && translate_whiteouts {
            if let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) {
                let parent_rel = entry_path.parent().unwrap_or(Path::new(""));
                if name == ".wh..wh..opq" {
                    let dir = resolve_in_root(dest, parent_rel, true)?;
                    if !normalize_path(&dir).starts_with(&canonical_dest) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "tar entry '{}' escapes destination directory",
                                entry_path.display()
                            ),
                        ));
                    }
                    fs::create_dir_all(&dir)?;
                    opaque_dirs.insert(normalize_path(&dir));
                    set_user_xattr(&dir, OVERLAY_OPAQUE_XATTR, b"y")?;
                    report.entries += 1;
                    continue;
                }
                if let Some(victim) = name.strip_prefix(".wh.") {
                    // The victim itself is never followed: a link is replaced,
                    // not the file it names.
                    let target = resolve_in_root(dest, &parent_rel.join(victim), false)?;
                    if victim.is_empty()
                        || victim == ".."
                        || victim == "."
                        || !normalize_path(&target).starts_with(&canonical_dest)
                        || normalize_path(&target) == canonical_dest
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "tar entry '{}' escapes destination directory",
                                entry_path.display()
                            ),
                        ));
                    }
                    let parent_dir = target
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| dest.join(parent_rel));
                    fs::create_dir_all(&parent_dir)?;
                    set_mode(&parent_dir, 0o755);
                    let _ = fs::remove_file(&target);
                    let _ = fs::remove_dir_all(&target);
                    // create_new: never opens whatever might be in its place
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&target)?;
                    record_override_stat(&target, 0, 0, WHITEOUT_MODE)?;
                    // An opaque directory already hides every lower entry, so
                    // its whiteouts are redundant and `y` must win over `x`
                    // regardless of the order the tar lists them in.
                    if !opaque_dirs.contains(&normalize_path(&parent_dir)) {
                        set_user_xattr(&parent_dir, OVERLAY_OPAQUE_XATTR, b"x")?;
                    }
                    report.entries += 1;
                    continue;
                }
            }
        }
        let mut linked_symlink = None;
        match entry_type {
            tar::EntryType::Regular
            | tar::EntryType::GNUSparse
            | tar::EntryType::Directory
            | tar::EntryType::Continuous => {}
            // GNU/PAX extension headers are metadata for the next entry.
            // The tar crate normally consumes them internally, but some
            // archives surface them as explicit entries. Skip them.
            tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink
            | tar::EntryType::XGlobalHeader
            | tar::EntryType::XHeader => {
                continue;
            }
            tar::EntryType::Symlink => {
                // A guest tree (image layers, the agent rootfs) holds links the
                // guest resolves, so a target is checked as the guest reads it.
                // A pack's or checkpoint's own files are opened by the host,
                // which would follow a link out of `dest` to any path the
                // archive names; smolvm never writes one there.
                if !guest_tree {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "tar symlink '{}' is not allowed among a pack's or checkpoint's own files",
                            entry_path.display()
                        ),
                    ));
                }
                // Any target is kept as written. The guest reads it against its
                // own root, where `/` (Wine's `z:`) and more `..` than there are
                // directories are ordinary links, and refusing one leaves a
                // machine's saved disk unable to start. On the host such a link
                // is no worse than one to `/etc`: every write beneath a link
                // below goes through `resolve_in_root`,
                // `verify_parent_within_dest` or the tar crate's own check of
                // the real parent, none of which leaves `dest`.
            }
            tar::EntryType::Link => {
                // Allow hardlinks but validate the target stays within dest.
                if let Some(link_target) = entry.link_name()? {
                    // Same Unix-absolute handling as symlinks above.
                    let target_str = link_target.to_string_lossy();
                    let full_target = if target_str.starts_with('/') {
                        dest.join(target_str.trim_start_matches('/'))
                    } else {
                        dest.join(link_target.as_ref())
                    };
                    let normalized = normalize_path(&full_target);
                    if !normalized.starts_with(&canonical_dest) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "tar hardlink '{}' escapes destination directory",
                                entry_path.display()
                            ),
                        ));
                    }
                    // Another name for a symlink: the link itself is shared, as
                    // tar archives it, not what it points to on this host. The
                    // tar crate follows it and refuses, or drops, the entry.
                    let target = resolve_in_root(dest, &link_target, false)?;
                    if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                        linked_symlink = Some(target);
                    // Skip hardlinks whose target was skipped (e.g., overlayfs
                    // whiteout char devices). The target doesn't exist on disk
                    // so creating the hardlink would fail.
                    } else if !normalized.exists() {
                        continue;
                    }
                }
            }
            tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                // Device nodes and FIFOs appear in overlayfs upper-layer
                // exports (e.g., whiteout char devices from package upgrades,
                // named pipes from certain RPM scriptlets). These cannot be
                // created without root on macOS and aren't needed on the
                // host — skip them.
                continue;
            }
            _other => {
                // Unknown or unsupported entry types (sockets, vendor
                // extensions, future tar formats). Skip rather than fail —
                // the packed image runs inside a Linux VM where the agent
                // rootfs provides these files; missing non-regular entries
                // on the host extraction side don't affect functionality.
                continue;
            }
        }

        // Validate that the unpacked path stays within dest.
        let full_path = dest.join(&entry_path);
        let normalized = normalize_path(&full_path);
        if !normalized.starts_with(&canonical_dest) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "tar entry '{}' escapes destination directory",
                    entry_path.display()
                ),
            ));
        }

        // Ensure parent directories are writable before extracting any entry.
        // OCI layer tars may set restrictive directory modes (e.g., dr-xr-xr-x)
        // before child entries, which prevents creating files or subdirectories.
        if let Some(parent_rel) = entry_path.parent() {
            let parent = resolve_in_root(dest, parent_rel, true)?;
            if fs::symlink_metadata(&parent).is_ok_and(|m| m.is_dir()) {
                set_mode(&parent, 0o755);
            }
        }

        // Save the tar's intended directory mode for deferred application.
        //
        // Every directory has to be recorded, not just ones the owner cannot
        // write: each is forced to 0755 below so its children can be created, so
        // any mode that is not 0755 is lost unless it is restored afterwards.
        // Only checking for a missing owner-write bit caught `dr-xr-xr-x` while
        // silently widening the far more common restrictive-but-writable modes —
        // a 0700 data directory arrived as 0755, which PostgreSQL refuses to
        // start on, and a 0700 `.ssh` arrived world-readable.
        //
        // Masked to the permission bits so a hostile header cannot carry setuid
        // or setgid through, nor sticky outside a carried agent rootfs, matching
        // the sparse path.
        //
        // Only the mode is worked out here. It is queued further down, once the
        // directory is on disk: an entry that ends up skipped has nothing to
        // restore, and its name can be as long as a tar long-name member.
        let deferred_dir_mode = if entry_type == tar::EntryType::Directory {
            let archived = entry.header().mode().unwrap_or(0o755);
            let mode = if host_disk {
                0o700
            } else if agent_rootfs
                || (checkpoint && in_root_dir(&entry_path, CARRIED_AGENT_ROOTFS_DIR))
            {
                // A restore boots the carried rootfs only if it has the digest
                // the checkpoint recorded, which counts the sticky bit of `/tmp`.
                // A sticky directory grants nothing, so that bit is kept here.
                archived & 0o1777
            } else {
                archived & 0o777
            };
            // The directory of a checkpoint's own state is the host's, not the
            // guest's: the restore opens the RAM image in it and refuses one
            // whose directory group or others may write. Its mode came from
            // the computer the checkpoint was made on, so one made under umask
            // 002 could not be restored here. Never taken from the archive.
            let mode = if checkpoint && is_checkpoint_state_dir(&entry_path) {
                mode & !0o022
            } else {
                mode
            };
            (mode != 0o755).then_some(if owner_xattr { mode | 0o700 } else { mode })
        } else {
            None
        };

        let is_regular =
            entry_type == tar::EntryType::Regular || entry_type == tar::EntryType::GNUSparse;

        // Where the entry lands, resolved without leaving `dest`: a link in
        // its path is followed inside `dest`, as the guest will see it. The
        // tar crate replaces a link with a file or a new link, but takes a link
        // to a directory as that directory, so a directory entry standing on a
        // link would be chmodded and chowned through it, onto a host path.
        let landed = resolve_in_root(dest, &entry_path, false)?;
        if entry_type == tar::EntryType::Directory
            && fs::symlink_metadata(&landed).is_ok_and(|m| m.file_type().is_symlink())
        {
            // The directory the link leads to inside `dest` still takes the
            // entry's mode.
            if let Some(mode) = deferred_dir_mode {
                let target = resolve_in_root(dest, &entry_path, true)?;
                if fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
                    deferred_dir_modes.insert(target, mode);
                }
            }
            report.skipped += 1;
            continue;
        }
        let streamed_sparse = entry_type == tar::EntryType::GNUSparse
            || (is_regular && entry.header().size().unwrap_or(0) >= limits.sparse_threshold);
        // The sparse paths write `full_path` themselves, after checking that
        // its parents stay inside `dest`; every other entry is written by the
        // tar crate, and smolvm then acts only on where it landed.
        let full_path = if streamed_sparse { full_path } else { landed };

        // Read the owner off the header before the entry is consumed: the
        // sparse path streams `entry` to exhaustion, after which the header is
        // still available but reading it here keeps both branches symmetric.
        // A checkpoint's own state (its directory and everything in it) is
        // the host's, and never takes the owner it had on the computer that
        // made it.
        let host_owned = host_runtime || (checkpoint && in_checkpoint_state_dir(&entry_path));
        let uid = if host_owned {
            0
        } else {
            entry.header().uid().unwrap_or(0)
        };
        let gid = if host_owned {
            0
        } else {
            entry.header().gid().unwrap_or(0)
        };

        // The owner the host copy gets. When the archived owner travels in the
        // override xattr, the host copy belongs to root: under the per-VM uid
        // drop the layers reach the VMM through an idmapped mount that maps
        // only on-disk id 0, so a file left with its archived owner (42, mode
        // 0600) could not be opened, nor its xattr read, and the guest saw
        // 65534 and EACCES even as root.
        let (host_uid, host_gid) = if owner_xattr { (0, 0) } else { (uid, gid) };

        // GNU sparse entries already carry an exact extent map. Let the tar
        // reader seek over those holes directly instead of expanding them and
        // rediscovering zero chunks in `unpack_sparse`. This is especially
        // important for portable RAM images: scanning a mostly-empty 1 GiB
        // guest address space made checkpoint import take seconds even though
        // only tens of MiB were present in the archive.
        if entry_type == tar::EntryType::GNUSparse {
            verify_parent_within_dest(&full_path, &real_dest)?;
            if let Err(e) = entry.unpack_in(dest) {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to unpack '{}': {}",
                        entry_path.display(),
                        with_causes(&e)
                    ),
                ));
            }
            // `Entry::unpack_in` handles the sparse extent stream, while these
            // final assignments retain safe_unpack's permission policy.
            set_mode(&full_path, entry.header().mode().unwrap_or(0o644) & 0o777);
            set_owner(&full_path, host_uid, host_gid);
        // For large ordinary files use a sparse write: ftruncate creates the
        // hole skeleton, then we only pwrite non-zero 64 KiB chunks.  This
        // prevents 10 GiB overlay disks from materialising as dense files on
        // disk and causing ENOSPC or slow extraction.
        } else if is_regular && entry.header().size().unwrap_or(0) >= limits.sparse_threshold {
            let entry_size = entry.header().size()?;
            let mode = entry.header().mode().unwrap_or(0o644);
            if let Err(e) = unpack_sparse(&mut entry, &full_path, entry_size, mode, &real_dest) {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "failed to unpack '{}': {}",
                        entry_path.display(),
                        with_causes(&e)
                    ),
                ));
            }
            set_owner(&full_path, host_uid, host_gid);
        } else if let Some(target) = &linked_symlink {
            if *target == full_path {
                continue;
            }
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::symlink_metadata(&full_path).is_ok_and(|m| !m.is_dir()) {
                fs::remove_file(&full_path)?;
            }
            fs::hard_link(target, &full_path)?;
        } else {
            match entry.unpack_in(dest) {
                Ok(true) => {}
                // The tar crate declined the entry (a `..` component): it wrote
                // nothing, so there is nothing to give a mode or owner.
                Ok(false) => {
                    report.skipped += 1;
                    continue;
                }
                Err(e) => {
                    // On macOS, certain entries fail to unpack due to platform
                    // limitations (xattr encoding, uid/gid mapping, resource forks).
                    // For non-Regular entries (symlinks, hardlinks, dirs), skip and
                    // continue rather than aborting the entire extraction.
                    //
                    // Only for the errors that leniency is meant for, though: a
                    // destination that has stopped accepting writes must abort,
                    // or the extraction reports success on a half-written tree.
                    if !is_regular && is_platform_unpack_quirk(&e) {
                        report.skipped += 1;
                        continue;
                    }
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "failed to unpack '{}': {}",
                            entry_path.display(),
                            with_causes(&e)
                        ),
                    ));
                }
            }

            // Whatever the tar crate left at the path is what gets a mode and an
            // owner below; never a link, which they would follow.
            if entry_type != tar::EntryType::Symlink
                && fs::symlink_metadata(&full_path).is_ok_and(|m| m.file_type().is_symlink())
            {
                report.skipped += 1;
                continue;
            }

            // After extracting a directory, force it writable so subsequent
            // entries (children) can be created inside it. Final permissions
            // are applied after the loop.
            if entry_type == tar::EntryType::Directory && full_path.is_dir() {
                if let Some(mode) = deferred_dir_mode {
                    deferred_dir_modes.insert(full_path.clone(), mode);
                }
                set_mode(&full_path, 0o755);
            }

            // Ownership after the mode is in place: chown clears setuid/setgid,
            // and the deferred directory pass below only restores modes, never
            // owners, so doing it here is the single point that applies.
            set_owner(&full_path, host_uid, host_gid);
        }
        if host_runtime && is_regular {
            set_mode(&full_path, 0o600);
        }
        // Hard links share their target's inode and xattr, so the target's own
        // record covers them. A symlink is the case the host must describe
        // itself: it cannot chown a link it does not own (no root), and the
        // server presents the host's stat when no record exists — so every
        // symlink in a packed image reached the guest owned by the host user,
        // `/bin/sh` included, while the regular files beside it were right.
        if owner_xattr && (entry_type != tar::EntryType::Link || linked_symlink.is_some()) {
            if entry_type == tar::EntryType::Symlink || linked_symlink.is_some() {
                let on_link = record_symlink_override_stat(&full_path, uid, gid);
                // Only Linux's server reads the directory record.
                let in_dir = !on_link && cfg!(target_os = "linux");
                symlink_owners.set(&full_path, if in_dir { (uid, gid) } else { (0, 0) });
            } else {
                symlink_owners.set(&full_path, (0, 0));
                // The archived owner and mode (setuid bits included) go in the
                // xattr the guest sees; the host copy stays readable so the VMM
                // serving the files can open them.
                let is_dir = entry_type == tar::EntryType::Directory;
                let archived = entry
                    .header()
                    .mode()
                    .unwrap_or(if is_dir { 0o755 } else { 0o644 })
                    & 0o7777;
                // Setting a user xattr needs write permission on the file, and
                // the host copy must stay readable for the VMM, so the host mode
                // always keeps owner read/write (the guest sees the archived one).
                set_mode(
                    &full_path,
                    (archived & 0o777) | if is_dir { 0o700 } else { 0o600 },
                );
                record_override_stat(&full_path, uid, gid, archived)?;
            }
        }
        report.entries += 1;
        if required_here {
            remaining.remove(&normalized_entry);
            if remaining.is_empty() {
                break;
            }
        }
    }

    if !remaining.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint archive is missing required assets",
        ));
    }

    // Before the directory modes below: setting a directory's xattr needs
    // write permission on it, which the extraction still guarantees here.
    symlink_owners.write();

    // Apply deferred directory permissions now that all children are written.
    //
    // Deepest first: a tar lists a parent before its children, and restoring a
    // parent that drops the owner's execute bit (0o444, say) would make every
    // path beneath it untraversable, so the children's own restores would fail.
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = deferred_dir_modes.into_iter().collect();
    deferred_dir_modes.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, mode) in deferred_dir_modes {
        // A later entry may have put a link in its place: chmod follows links.
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            set_mode(&path, mode);
        }
    }

    Ok(report)
}

/// Normalize a path by resolving `.` and `..` components without requiring
/// the path to exist on disk (unlike `canonicalize()`).
fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                components.pop();
            }
            std::path::Component::CurDir => {}
            c => components.push(c),
        }
    }
    components.iter().collect()
}

/// Where `rel` lies inside `root` as the guest will see it: every component of
/// `rel` that exists as a symlink is followed, its target taken relative to
/// `root` (an absolute target names a path under `root`, as it does in the
/// guest), so the walk can never leave `root`; `..` stops at `root`. The last
/// component is followed only with `follow_last`, so a caller can remove or
/// replace a link itself. Anything not yet on disk is taken as written.
///
/// A layer may hold a link to any absolute path (`etc -> /etc`): only what the
/// guest sees is checked at its creation, so every filesystem call smolvm makes
/// itself beneath such a link must go through here, or a later entry under the
/// link (`etc/.wh.passwd`) acts on the host's file instead of the image's.
fn resolve_in_root(root: &Path, rel: &Path, follow_last: bool) -> std::io::Result<PathBuf> {
    fn split(path: &str) -> impl DoubleEndedIterator<Item = String> + '_ {
        // tar paths and link targets use Unix separators on every host
        path.split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(str::to_string)
    }
    let mut pending: std::collections::VecDeque<String> = split(&rel.to_string_lossy()).collect();
    let mut resolved = PathBuf::new();
    let mut hops = 0u32;
    while let Some(component) = pending.pop_front() {
        if component == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&component);
        let is_last = pending.is_empty();
        let on_disk = root.join(&candidate);
        let is_link = std::fs::symlink_metadata(&on_disk)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_link && (follow_last || !is_last) {
            hops += 1;
            if hops > 40 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("too many symbolic links under '{}'", rel.display()),
                ));
            }
            let target = std::fs::read_link(&on_disk)?;
            let target = target.to_string_lossy();
            if target.starts_with('/') {
                resolved = PathBuf::new();
            }
            for part in split(&target).rev() {
                pending.push_front(part);
            }
            continue;
        }
        resolved.push(component);
    }
    Ok(root.join(resolved))
}

/// Resolve a manifest asset path against an extraction cache without allowing
/// absolute paths, parent components, or symlink traversal outside the cache.
pub fn resolve_cache_asset_path(
    cache_dir: &Path,
    asset_rel_path: &str,
    context: &str,
) -> std::io::Result<PathBuf> {
    if asset_rel_path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} path is empty", context),
        ));
    }

    let rel = Path::new(asset_rel_path);
    if rel.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} path must be relative", context),
        ));
    }

    for component in rel.components() {
        match component {
            std::path::Component::Normal(_) => {}
            std::path::Component::ParentDir
            | std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} path contains disallowed components", context),
                ));
            }
        }
    }

    let cache_root = cache_dir
        .canonicalize()
        .unwrap_or_else(|_| normalize_path(cache_dir));
    let candidate = cache_dir.join(rel);

    let resolved = if candidate.exists() {
        candidate.canonicalize()?
    } else {
        // Candidate doesn't exist yet. Canonicalize its parent (which must
        // exist — it's the cache dir) and join the filename. This avoids
        // the macOS /tmp → /private/tmp symlink mismatch that would cause
        // the starts_with check below to fail when cache_root is canonical
        // but normalize_path is not.
        let parent = candidate.parent().unwrap_or(&candidate);
        let canonical_parent = parent
            .canonicalize()
            .unwrap_or_else(|_| normalize_path(parent));
        canonical_parent.join(candidate.file_name().unwrap_or_default())
    };

    if !resolved.starts_with(&cache_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} path escapes cache directory", context),
        ));
    }

    Ok(resolved)
}

/// Marker file indicating extraction is complete.
const EXTRACTION_MARKER: &str = ".smolvm-extracted";

/// Get the cache directory for a given checksum.
///
/// Returns `~/.cache/smolvm-pack/<checksum>/` (hex-formatted).
///
/// FOLLOW-UP (Finding D): `checksum` is a 32-bit CRC content fingerprint, which
/// is not collision-resistant — two distinct packs can share a cache dir. This
/// is a content-addressing weakness (not a write-escape) and warrants migrating
/// the cache key to a SHA-256 digest; tracked separately as it changes the
/// on-disk cache layout and footer format.
pub fn get_cache_dir(checksum: u32) -> std::io::Result<PathBuf> {
    let base = smolvm_paths::cache_dir()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no cache directory"))?;

    Ok(base.join("smolvm-pack").join(format!("{:08x}", checksum)))
}

/// Mark a directory the caller filled with an artifact's complete payload as
/// extracted, so later restores of the same artifact reuse it as is.
pub fn mark_extracted(cache_dir: &Path) -> std::io::Result<()> {
    crate::beneath::write(cache_dir, &[EXTRACTION_MARKER], b"")?;
    // A directory entry is made durable through the directory on Unix; Windows
    // cannot open a directory as a file (nor needs to).
    #[cfg(unix)]
    File::open(cache_dir)?.sync_all()?;
    Ok(())
}

/// Mark an extraction incomplete before removing it, so a removal interrupted
/// part-way (a crash, a restart) leaves a tree that is extracted again on its
/// next use instead of one that still claims to be whole. The marker lives
/// inside the tree, and `remove_dir_all` may reach it after the files a
/// restore needs.
pub fn invalidate_extraction(cache_dir: &Path) -> std::io::Result<()> {
    if !crate::beneath::is_file(cache_dir, &[EXTRACTION_MARKER]) {
        return Ok(());
    }
    match crate::beneath::remove(cache_dir, &[EXTRACTION_MARKER]) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    // Persist the unlink before the tree goes. Directories are synced through
    // a handle only on Unix; Windows cannot open one this way.
    #[cfg(unix)]
    fs::File::open(cache_dir)?.sync_all()?;
    Ok(())
}

/// Check if assets have already been extracted.
///
/// An extraction whose checkpoint RAM was still only in the page cache when
/// the host last restarted is not: the restart may have lost it.
///
/// A machine's own extraction is in its data directory, which its user may
/// control: the marker counts only as a regular file reached without
/// following a link ([`crate::beneath`]).
pub fn is_extracted(cache_dir: &Path) -> bool {
    crate::beneath::is_file(cache_dir, &[EXTRACTION_MARKER])
        && !unsynced_before_this_boot(&unsynced_marker_path(cache_dir))
}

/// What a private cache was extracted from, inside it: the artifact's SHA-256,
/// and the identity of the file it was read from.
const EXTRACTED_FROM: &str = ".extracted-from-sha256";

/// Whether a tar entry would land on, or under, one of the records smolvm
/// keeps at the top of an extraction: its completion marker, and the artifact
/// it was extracted from. Names are compared as the default macOS and Windows
/// filesystems take two for the same one: with case folded, and without the
/// trailing dots and spaces Win32 drops.
fn names_extraction_record(entry_path: &Path) -> bool {
    normalize_path(entry_path)
        .components()
        .find_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().to_uppercase()),
            _ => None,
        })
        .is_some_and(|top| {
            let top = top.trim_end_matches(['.', ' ']);
            [EXTRACTION_MARKER, EXTRACTED_FROM]
                .iter()
                .any(|record| top == record.to_uppercase())
        })
}

/// The identity of a file as the filesystem reports it: a file replaced,
/// copied, rewritten or touched gets a new one (`ctime` cannot be set back).
pub fn file_identity(path: &Path) -> std::io::Result<String> {
    let meta = fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(format!(
            "{}:{}:{}:{}.{}:{}.{}",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec()
        ))
    }
    // No inode or ctime here, and a copy keeps its mtime, which a caller can
    // set anyway: the file's own path stands in for the inode. A file at
    // another path is hashed, and whoever can replace this one controls it.
    #[cfg(not(unix))]
    {
        let nanos = |t: std::io::Result<std::time::SystemTime>| {
            t.ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos())
        };
        Ok(format!(
            "{}|{}:{}:{}",
            fs::canonicalize(path)?.display(),
            meta.len(),
            nanos(meta.modified()),
            nanos(meta.created())
        ))
    }
}

/// Whether `cache_dir` is a complete extraction of exactly the artifact
/// `source` holds, with that artifact's SHA-256. Private caches are named by
/// the artifact's CRC-32, which anyone can forge: a pack crafted to share a
/// trusted pack's CRC would otherwise leave its own agent, rootfs and init for
/// the trusted one to boot. The same unchanged file is known by its identity
/// without reading it again; any other file is hashed with `digest`.
pub fn extracted_from(
    cache_dir: &Path,
    source: &Path,
    digest: impl FnOnce() -> std::io::Result<String>,
) -> std::io::Result<(bool, String)> {
    extracted_from_at(cache_dir, source, digest, std::time::SystemTime::now())
}

fn extracted_from_at(
    cache_dir: &Path,
    source: &Path,
    digest: impl FnOnce() -> std::io::Result<String>,
    now: std::time::SystemTime,
) -> std::io::Result<(bool, String)> {
    if let Some(recorded) = extracted_unchanged(cache_dir, source)? {
        return Ok((true, recorded));
    }
    let recorded = crate::beneath::read_to_string(cache_dir, &[EXTRACTED_FROM]).unwrap_or_default();
    // Taken before the file is read: a change while it is hashed then shows.
    let identity = settled_identity(source, now)?;
    let actual = digest()?;
    let mut lines = recorded.lines();
    let reusable = is_extracted(cache_dir) && lines.next() == Some(actual.as_str());
    // The same bytes under an identity this cache does not know: the file was
    // too new to be known by its identity when the cache was recorded, or only
    // its metadata changed since (a chmod, a touch, a copy of the same pack).
    // Settled now, it is known by this identity from now on, rather than read
    // in full on every later launch.
    if reusable && lines.next() != identity.as_deref() {
        if let Some(identity) = identity {
            let _ = crate::beneath::write(
                cache_dir,
                &[EXTRACTED_FROM],
                format!("{actual}\n{identity}\n").as_bytes(),
            );
        }
    }
    Ok((reusable, actual))
}

/// How long a file must have been left alone before its identity stands for
/// its contents. A timestamp moves in ticks (milliseconds on most filesystems,
/// two seconds on FAT), and a file rewritten within the tick of its last
/// write, at the same size, has the identity it had before.
const SETTLED_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// [`file_identity`] of `path`, or `None` while the file was written or
/// changed too recently (as of `now`) for that identity to tell a later
/// rewrite from this one.
fn settled_identity(path: &Path, now: std::time::SystemTime) -> std::io::Result<Option<String>> {
    let meta = fs::metadata(path)?;
    let mut latest = meta.modified()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let changed = u64::try_from(meta.ctime()).ok().and_then(|secs| {
            std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::new(secs, meta.ctime_nsec() as u32))
        });
        latest = latest.max(changed.unwrap_or(now));
    }
    #[cfg(not(unix))]
    if let Ok(created) = meta.created() {
        latest = latest.max(created);
    }
    let settled = now
        .duration_since(latest)
        .is_ok_and(|age| age >= SETTLED_AFTER);
    if settled {
        file_identity(path).map(Some)
    } else {
        Ok(None)
    }
}

/// The SHA-256 recorded for `cache_dir` when it is a complete extraction of
/// `source` and `source` is the very file it was read from, unchanged since.
/// Known from the file's identity alone, without reading it.
pub fn extracted_unchanged(cache_dir: &Path, source: &Path) -> std::io::Result<Option<String>> {
    let identity = file_identity(source)?;
    let recorded = crate::beneath::read_to_string(cache_dir, &[EXTRACTED_FROM]).unwrap_or_default();
    let mut lines = recorded.lines();
    let (recorded_digest, recorded_identity) = (lines.next(), lines.next());
    if let (true, Some(d), Some(i)) = (is_extracted(cache_dir), recorded_digest, recorded_identity)
    {
        if i == identity && !d.is_empty() {
            return Ok(Some(d.to_string()));
        }
    }
    Ok(None)
}

/// Record that `cache_dir` holds the extraction of the artifact `sha256` names,
/// read from `source`. A file written too recently is recorded by its digest
/// alone and hashed at its next use ([`extracted_from`] records its identity
/// once it has been left alone).
pub fn record_extracted_from(cache_dir: &Path, sha256: &str, source: &Path) -> std::io::Result<()> {
    record_extracted_from_at(cache_dir, sha256, source, std::time::SystemTime::now())
}

fn record_extracted_from_at(
    cache_dir: &Path,
    sha256: &str,
    source: &Path,
    now: std::time::SystemTime,
) -> std::io::Result<()> {
    let identity = settled_identity(source, now)?.unwrap_or_default();
    crate::beneath::write(
        cache_dir,
        &[EXTRACTED_FROM],
        format!("{sha256}\n{identity}\n").as_bytes(),
    )
}

/// Empty `cache_dir` before extracting a different artifact into it, so nothing
/// another artifact left there survives the extraction.
pub fn clear_for_extraction(cache_dir: &Path) -> std::io::Result<()> {
    if cache_dir.try_exists()? {
        // Stopping the daemon deliberately keeps its writable disks. A
        // cache miss (even a forced one) must never act as a data reset.
        if let Some(path) = persistent_daemon_disk(cache_dir)? {
            return Err(std::io::Error::other(format!(
                "cannot replace this extraction while it holds a persistent disk at {}. Back up and move the daemon directory first.",
                path.display()
            )));
        }
        force_detach_layers_volume(cache_dir);
        remove_extraction(cache_dir)?;
    }
    Ok(())
}

/// A packed app's writable disk kept in its cache entry, if there is one.
fn persistent_daemon_disk(cache_dir: &Path) -> std::io::Result<Option<PathBuf>> {
    for disk in ["storage.ext4", "overlay.raw"] {
        let path = cache_dir.join("daemon").join(disk);
        if path.try_exists()? {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// Remove the tree an extraction left at `cache_dir`. The archive chose the
/// modes of its directories, and one its owner may not write or search cannot
/// be emptied: those get their owner's access back before a second try.
fn remove_extraction(cache_dir: &Path) -> std::io::Result<()> {
    let removed = match fs::remove_dir_all(cache_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    // Modes do not stop root, whose removal failed for another reason, and a
    // machine's own process may be renaming what a mode change names.
    #[cfg(unix)]
    if removed.is_err() && unsafe { libc::geteuid() } != 0 {
        restore_owner_access(cache_dir);
        return fs::remove_dir_all(cache_dir);
    }
    removed
}

/// Give the owner access to every directory of the tree at `root`.
#[cfg(unix)]
fn restore_owner_access(root: &Path) {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        // The directory itself, never what a link in its place names.
        if !fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        set_mode(&dir, 0o700);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        pending.extend(
            entries
                .flatten()
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path()),
        );
    }
}

/// SHA-256 of a whole file, lowercase hex.
pub fn file_sha256(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    Ok(format!("{:x}", sha.finalize()))
}

/// SHA-256 of bytes in memory, lowercase hex.
pub fn bytes_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

/// Marker beside a shared extraction whose checkpoint RAM is not yet known to
/// be on disk. It sits beside the tree, like the SHA-256 marker, so the tree
/// itself stays identical to a private extraction.
pub fn unsynced_marker_path(cache_dir: &Path) -> PathBuf {
    cache_dir.with_extension("unsynced")
}

/// This boot of the host, as the kernel names it; `None` where unknown.
fn host_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Record at `marker` that data written in this boot is not yet durable.
/// The marker itself is durable before this returns, so a crash can never
/// leave the data without it.
pub fn mark_unsynced(marker: &Path) -> std::io::Result<()> {
    let boot = host_boot_id().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::Unsupported, "host boot id unavailable")
    })?;
    write_atomic_marker(marker, format!("{boot}\n").as_bytes())?;
    if let Some(parent) = marker.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Whether `marker` says its data was left unsynced by an earlier boot, so a
/// host restart may have lost it. A marker that cannot be read counts as that.
pub fn unsynced_before_this_boot(marker: &Path) -> bool {
    // never read through a link left at the marker's name, nor from a FIFO
    match crate::beneath::read_path(marker, crate::beneath::MAX_MARKER_BYTES) {
        Ok(recorded) => {
            host_boot_id().is_none_or(|boot| String::from_utf8_lossy(&recorded).trim() != boot)
        }
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Clear `marker` once its data is durable, and make the removal durable.
pub fn clear_unsynced(marker: &Path) -> std::io::Result<()> {
    match fs::remove_file(marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    if let Some(parent) = marker.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Write a file's dirty pages back a bounded window at a time.
///
/// One fsync of gigabytes queues all of it at once, and every journal commit
/// on the filesystem (the fsyncs of restores installing meanwhile) then waits
/// behind it. Window by window, those commits wait for one window at most;
/// the final fsync only flushes what is left.
pub fn write_back_paced(file: &File) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const WINDOW: u64 = 64 << 20;
        let len = file.metadata()?.len();
        let mut offset = 0;
        while offset < len {
            let count = WINDOW.min(len - offset);
            // SAFETY: a valid open descriptor and an in-bounds byte range.
            let result = unsafe {
                libc::sync_file_range(
                    file.as_raw_fd(),
                    offset as libc::off64_t,
                    count as libc::off64_t,
                    libc::SYNC_FILE_RANGE_WAIT_BEFORE
                        | libc::SYNC_FILE_RANGE_WRITE
                        | libc::SYNC_FILE_RANGE_WAIT_AFTER,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error());
            }
            offset += count;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    Ok(())
}

/// Whether a shared extraction's checkpoint RAM is still being made durable.
pub fn memory_sync_pending(cache_dir: &Path) -> bool {
    fs::symlink_metadata(unsynced_marker_path(cache_dir)).is_ok()
}

/// Make a shared extraction's checkpoint RAM durable, then clear its marker.
/// If the write-back fails the extraction is withdrawn instead, so the next
/// restore extracts it again rather than trusting what is on disk.
pub fn sync_extracted_memory(cache_dir: &Path) -> std::io::Result<()> {
    let synced = File::open(cache_dir.join("checkpoint/memory.bin")).and_then(|file| {
        write_back_paced(&file)?;
        file.sync_all()
    });
    let lock_file = crate::beneath::open_lock(&cache_dir.with_extension("lock"))?;
    lock_file_exclusive(&lock_file)?;
    match synced {
        Ok(()) => clear_unsynced(&unsynced_marker_path(cache_dir)),
        Err(error) => {
            let _ = crate::beneath::remove(cache_dir, &[EXTRACTION_MARKER]);
            Err(error)
        }
    }
}

/// Whether an extraction's `layers/` cache is structurally usable: every id in
/// its `layer-order` index resolves to a layer dir or staged tar, or (with no
/// index) at least one layer entry exists. The extraction MARKER only proves an
/// extraction once finished — a cache cleaner that deletes the large layer
/// files but leaves the tiny marker produces a cache that passes `is_extracted`
/// yet can neither boot nor export, and the marker then blocks the re-extract
/// that would repair it. Callers that need the layers should require BOTH.
///
/// A machine's own extraction is in its data directory, which its user may
/// control: `layers` counts only as a directory of the extraction itself. A
/// link left at the name is no cache, whatever it names, so the re-extract
/// replaces it instead of the machine booting over the directory it points at.
pub fn cached_layers_usable(cache_dir: &Path) -> bool {
    let layers_dir = cache_dir.join("layers");
    if !fs::symlink_metadata(&layers_dir).is_ok_and(|meta| meta.is_dir()) {
        return false;
    }
    let has_form =
        |id: &str| layers_dir.join(id).is_dir() || layers_dir.join(format!("{id}.tar")).is_file();
    if let Ok(contents) = crate::beneath::read_to_string(cache_dir, &["layers", LAYER_ORDER_FILE]) {
        let ids: Vec<&str> = contents
            .lines()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .collect();
        return !ids.is_empty() && ids.iter().all(|id| has_form(id));
    }
    fs::read_dir(&layers_dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                let path = e.path();
                let staging = e.file_name().to_str().is_some_and(is_partial_dir_name);
                (path.is_dir() && !staging) || path.extension().is_some_and(|x| x == "tar")
            })
        })
        .unwrap_or(false)
}

/// Whether the pack at `sidecar_path` carries image layers that its extracted
/// entry at `cache_dir` no longer holds. A VM-mode pack carries none, so its
/// empty `layers/` is never evicted. An unreadable manifest counts as not
/// evicted: the marker then stands, as before.
fn layers_evicted(sidecar_path: &Path, cache_dir: &Path) -> bool {
    crate::packer::read_manifest_from_sidecar(sidecar_path)
        .is_ok_and(|manifest| !manifest.assets.layers.is_empty())
        && !cached_layers_usable(cache_dir)
}

/// Smallest cache the default sizing will ever choose, and the fallback when the
/// filesystem's capacity can't be read. This was the whole cap before it scaled.
const PACK_CACHE_MIN_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Share of the filesystem the extraction cache may use by default.
const PACK_CACHE_DISK_FRACTION: u64 = 10;

/// Maximum total size of the pack extraction cache before LRU eviction kicks in.
///
/// Defaults to a tenth of the capacity of the filesystem holding `cache_root`,
/// with [`PACK_CACHE_MIN_BYTES`] as a floor. A fixed cap cannot suit both ends of
/// the range this runs on: 5 GiB is most of a laptop's spare room but a rounding
/// error on a multi-terabyte host, where a pack over a gigabyte was evicted
/// between one start and the next and re-extracted every time — turning a boot
/// of about a second into tens of seconds. Scaling with the disk suits both.
///
/// `SMOLVM_PACK_CACHE_MAX_BYTES` (in bytes) still overrides, and is the escape
/// hatch for a host that shares its disk with something else.
pub fn pack_cache_max_bytes(cache_root: &Path) -> u64 {
    if let Some(n) = std::env::var("SMOLVM_PACK_CACHE_MAX_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
    {
        return n;
    }
    // A share of the disk, never less than the old fixed default, and never more
    // than the filesystem itself: on a small root (a 10 GiB CI machine) the floor
    // would otherwise promise a cache larger than the disk that holds it.
    filesystem_capacity_bytes(cache_root)
        .map(|total| {
            (total / PACK_CACHE_DISK_FRACTION)
                .max(PACK_CACHE_MIN_BYTES)
                .min(total)
        })
        .unwrap_or(PACK_CACHE_MIN_BYTES)
}

/// Total capacity (not free space) of the filesystem holding `path`, or `None`
/// when it can't be determined — an unwritten path, an unsupported platform, or
/// a failing syscall. Capacity rather than free space on purpose: a cap derived
/// from free space shrinks as the disk fills, which would tighten the cache
/// exactly when eviction is already churning and make the thrash worse.
fn filesystem_capacity_bytes(path: &Path) -> Option<u64> {
    // The cache root may not exist yet on a first extraction; the nearest
    // existing ancestor sits on the same filesystem, which is what we're after.
    let mut probe = path;
    loop {
        if probe.exists() {
            break;
        }
        probe = probe.parent()?;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::mem::MaybeUninit;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_path` is a valid NUL-terminated string for the duration of
        // the call, and `stat` is only read after statvfs reports success.
        unsafe {
            let mut stat: MaybeUninit<libc::statvfs> = MaybeUninit::uninit();
            if libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) != 0 {
                return None;
            }
            let stat = stat.assume_init();
            // `f_blocks`/`f_frsize` are `c_ulong` on some targets and already
            // `u64` on others, so the widening is a no-op on exactly the
            // platforms where clippy notices it.
            #[allow(clippy::unnecessary_cast)]
            let total = (stat.f_blocks as u64).checked_mul(stat.f_frsize as u64)?;
            (total > 0).then_some(total)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = probe;
        None
    }
}

/// Maximum number of entries `safe_unpack` will extract from a single archive
/// before erroring (inode-flood / entry-bomb guard). Override with
/// `SMOLVM_PACK_MAX_ENTRIES`; default 2,000,000 — far above any real image tar.
/// Public, like [`max_extract_bytes`], for unpackers outside this crate.
pub fn max_extract_entries() -> u64 {
    const DEFAULT: u64 = 2_000_000;
    std::env::var("SMOLVM_PACK_MAX_ENTRIES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT)
}

/// The extraction byte limit ([`max_extract_total_bytes`]), for unpackers
/// outside this crate that write what an artifact describes.
pub fn max_extract_bytes() -> u64 {
    max_extract_total_bytes()
}

/// Maximum total apparent (header-declared) size `safe_unpack` will extract from
/// a single archive before erroring (disk-exhaustion / decompression-bomb
/// guard). Override with `SMOLVM_PACK_MAX_EXTRACT_BYTES`; default 128 GiB —
/// generous enough for several large (sparse) overlay disks yet finite.
fn max_extract_total_bytes() -> u64 {
    const DEFAULT: u64 = 128 * 1024 * 1024 * 1024;
    std::env::var("SMOLVM_PACK_MAX_EXTRACT_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT)
}

/// Real (sparse-aware) disk usage of a single file. Extraction dirs contain
/// large *sparse* overlay disks (e.g. a 10 GiB disk holding ~50 MB), so we must
/// count allocated blocks, not the apparent length — otherwise the cap would
/// over-count by orders of magnitude and evict far too aggressively.
#[cfg(unix)]
fn file_disk_usage(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}
#[cfg(not(unix))]
fn file_disk_usage(meta: &fs::Metadata) -> u64 {
    meta.len()
}

/// Recursive real disk usage of a directory tree (best-effort; unreadable
/// entries count as zero). Does not follow symlinks.
fn dir_disk_usage(path: &Path) -> u64 {
    let mut total = 0u64;
    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    for entry in entries.flatten() {
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            total = total.saturating_add(dir_disk_usage(&entry.path()));
        } else if meta.is_file() {
            total = total.saturating_add(file_disk_usage(&meta));
        }
    }
    total
}

/// Evict least-recently-modified extraction directories under `cache_root` until
/// the cache's total real disk usage is at or below `max_bytes`. Skips
/// directories in use (see [`remove_unused_cache_entry`]) and those holding a
/// `pack start` machine's disk — they are never evicted, even if that leaves the
/// cache over the cap. Best-effort: per-entry errors are skipped. Returns the
/// number of bytes freed.
///
/// This is what bounds the otherwise-unbounded extraction cache; it runs
/// automatically after a new (cache-miss) extraction, and keeps the newest
/// entries (including the one just written) by evicting oldest-first.
pub fn evict_cache_to_size(cache_root: &Path, max_bytes: u64) -> u64 {
    evict_cache_to_size_protecting(cache_root, max_bytes, None)
}

/// Like [`evict_cache_to_size`], but never evicts `protect` (canonicalized),
/// even if that leaves the cache over the cap.
///
/// The eviction after a fresh extraction runs *before* the caller acquires a
/// layers lease, so the just-written directory has no lease yet. When a single
/// extraction is larger than the cap (a torch/CUDA pack is ~13 GiB vs the 5 GiB
/// default), oldest-first eviction would otherwise delete the very directory
/// about to be booted — the VM then mounts nonexistent virtio-fs shares and the
/// vcpu panics with `BadActivate`. Passing the current `cache_dir` as `protect`
/// prevents that; the cache is simply allowed over-cap until the run releases it
/// (same policy already applied to leased dirs).
pub fn evict_cache_to_size_protecting(
    cache_root: &Path,
    max_bytes: u64,
    protect: Option<&Path>,
) -> u64 {
    let protect_canon = protect.and_then(|p| fs::canonicalize(p).ok());
    let mut entries: Vec<(PathBuf, std::time::SystemTime, u64)> = Vec::new();
    let read_dir = match fs::read_dir(cache_root) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_dir() {
            continue; // skip *.lock files and other non-extraction entries
        }
        let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        entries.push((path, modified, dir_disk_usage(&entry.path())));
    }

    let total: u64 = entries.iter().map(|(_, _, s)| *s).sum();
    if total <= max_bytes {
        return 0;
    }

    // Oldest first — evict least-recently-used.
    entries.sort_by_key(|(_, modified, _)| *modified);

    let mut over = total - max_bytes;
    let mut freed = 0u64;
    for (path, _, size) in entries {
        if over == 0 {
            break;
        }
        if protect_canon
            .as_deref()
            .is_some_and(|pc| fs::canonicalize(&path).ok().as_deref() == Some(pc))
        {
            continue; // never evict the extraction we just wrote / are about to boot
        }
        // A `pack start` machine keeps its disk in the entry, running or not;
        // only an explicit `pack prune` removes it.
        if path.join("daemon").exists() {
            continue;
        }
        if matches!(remove_unused_cache_entry(&path), Ok(true)) {
            freed = freed.saturating_add(size);
            over = over.saturating_sub(size);
        }
    }
    freed
}

/// Check if footer indicates sidecar mode.
fn is_sidecar_mode(footer: &PackFooter) -> bool {
    footer.assets_offset == 0
}

/// Get sidecar file path for the given executable.
pub fn sidecar_path_for(exe_path: &Path) -> PathBuf {
    let filename = exe_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    exe_path.with_file_name(format!("{}{}", filename, SIDECAR_EXTENSION))
}

/// Extract assets from a sidecar `.smolmachine` file to the cache directory.
///
/// This is the primary extraction function for `smolvm pack run`.
/// The sidecar file format is: compressed_assets + manifest + footer.
///
/// Uses file-based locking (`flock`) to prevent races when multiple processes
/// attempt first-run extraction of the same sidecar concurrently. If `force`
/// is false and extraction has already completed (marker file present), this
/// is a no-op (after acquiring the lock to ensure visibility of a concurrent
/// extraction that just finished).
pub fn extract_sidecar(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    force: bool,
    debug: bool,
) -> std::io::Result<()> {
    extract_sidecar_capped(
        sidecar_path,
        cache_dir,
        footer,
        force,
        debug,
        false,
        ExtractContext {
            agent_version: None,
            digest_out: None,
            defer_memory_sync: None,
            shared: false,
        },
    )
}

/// [`extract_sidecar`] into an entry of a size-capped cache of interchangeable
/// extractions (the pack run cache, the macOS pack templates), evicting the
/// unused oldest entries beside it past the cap.
///
/// Only such a cache may be capped: the eviction deletes every other directory
/// in `cache_dir`'s parent, which for a machine's own extraction is the
/// machine's data directory. A caller that boots from the entry holds
/// [`mark_in_use`] from before this call until the VM is gone.
pub fn extract_sidecar_into_pack_cache(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    force: bool,
    debug: bool,
) -> std::io::Result<()> {
    extract_sidecar_for_agent(sidecar_path, cache_dir, footer, force, debug, None)
}

/// Directory, beside the machine data directories, holding one unpacked
/// template per pack. A leading `_` keeps it out of the sweep that reaps data
/// directories no machine owns, as for the Linux shared store (`_shared`).
pub const PACK_TEMPLATES_DIR: &str = "_pack-templates";

/// Extract `sidecar_path` as the private pack directory of one machine.
///
/// On macOS the image layers are unpacked file by file into a case-sensitive
/// sparse disk image, which takes minutes for a pack with hundreds of thousands
/// of entries, and every machine made from the pack used to repeat it. Here the
/// pack is unpacked once into a template next to the machine directories, and
/// each machine gets an APFS clone of it: made in milliseconds, sharing every
/// block with the template until the machine changes it. The template is never
/// booted, so it stays detached and unchanged. Templates are capped and evicted
/// oldest first like the other extraction caches.
///
/// Elsewhere, and whenever the clone cannot be made (a volume without clones,
/// or a template evicted meanwhile), this extracts straight into `cache_dir`.
pub fn extract_sidecar_for_machine(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(root) = cache_dir
        .parent()
        .and_then(Path::parent)
        .map(|vms| vms.join(PACK_TEMPLATES_DIR))
    {
        match extract_via_template(sidecar_path, cache_dir, footer, &root) {
            Ok(()) => return Ok(()),
            Err(e) => {
                eprintln!(
                    "note: could not reuse the unpacked pack ({e}); unpacking this machine's own copy"
                );
                clear_for_extraction(cache_dir)?;
            }
        }
    }
    extract_sidecar(sidecar_path, cache_dir, footer, false, false)
}

/// Unpack `sidecar_path` into its template under `root` (once per pack), then
/// clone the template to `cache_dir`.
#[cfg(target_os = "macos")]
fn extract_via_template(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    root: &Path,
) -> std::io::Result<()> {
    // A private machine clone inherits the whole template. Use a full
    // identity here too, even when the CLI extraction cache is bypassed.
    let template = root.join(file_sha256(sidecar_path)?);
    // Takes the template's lock, extracts only if it is not already complete,
    // and evicts other templates past the cap without touching this one.
    extract_sidecar_into_pack_cache(sidecar_path, &template, footer, false, false)?;
    // Hold the same lock while cloning, so a concurrent extract or repair of
    // this template cannot mount or change it mid-clone.
    let lock_file = crate::beneath::open_lock(&template.with_extension("lock"))?;
    lock_file_exclusive(&lock_file)?;
    if !is_extracted(&template) {
        return Err(std::io::Error::other("the template was evicted"));
    }
    force_detach_layers_volume(&template);
    // Marks the template as recently used for the oldest-first eviction.
    File::open(&template)?.set_modified(std::time::SystemTime::now())?;
    clear_for_extraction(cache_dir)?;
    if let Some(parent) = cache_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    clone_tree(&template, cache_dir)
}

/// APFS-clone the directory tree `from` to `to`, which must not exist.
#[cfg(target_os = "macos")]
fn clone_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
    };
    let (src, dst) = (c(from)?, c(to)?);
    // SAFETY: both are valid NUL-terminated paths that outlive the call.
    if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// [`extract_sidecar`] for a pack that will boot a different agent than the
/// one it carries.
///
/// The layer decisions here -- whether the host unpacks the image and
/// describes its ownership through the override xattr, or stages the tars for
/// the guest -- depend on what the agent that mounts them can do, and the
/// sidecar's manifest only knows the agent that was packed. A locally baked
/// image cache (`machine run --oci-cache`) boots the running engine's own
/// agent instead, so its caller passes that engine's version as
/// `agent_version`; `None` keeps the manifest's.
pub fn extract_sidecar_for_agent(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    force: bool,
    debug: bool,
    agent_version: Option<&str>,
) -> std::io::Result<()> {
    // Entries of the pack run cache are LRU-capped after extraction; machine
    // extractions and the shared store opt out (see `extract_sidecar_capped`).
    extract_sidecar_capped(
        sidecar_path,
        cache_dir,
        footer,
        force,
        debug,
        true,
        ExtractContext {
            agent_version,
            digest_out: None,
            defer_memory_sync: None,
            shared: false,
        },
    )
}

/// [`extract_sidecar_for_agent`], also returning the sidecar's SHA-256 when
/// this call extracted it. It is hashed from the bytes extraction reads, so a
/// first run does not read the whole pack again just to name it. `None` when
/// nothing was extracted, or the file changed while it was read.
pub fn extract_sidecar_for_agent_hashed(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    force: bool,
    debug: bool,
    agent_version: Option<&str>,
) -> std::io::Result<Option<String>> {
    let mut observed = None;
    extract_sidecar_capped(
        sidecar_path,
        cache_dir,
        footer,
        force,
        debug,
        true,
        ExtractContext {
            agent_version,
            digest_out: cfg!(unix).then_some(&mut observed),
            defer_memory_sync: None,
            shared: false,
        },
    )?;
    Ok(observed.and_then(|mut proof| proof.digest_for(sidecar_path)))
}

struct ExtractContext<'a> {
    agent_version: Option<&'a str>,
    digest_out: Option<&'a mut Option<ArtifactDigestProof>>,
    /// Set when a new extraction leaves its checkpoint RAM for a later
    /// write-back instead of syncing it; the marker is written first.
    defer_memory_sync: Option<&'a mut bool>,
    /// The entry is in the shared store, where any artifact with this footer
    /// checksum lands: its recorded SHA-256 decides whose it is.
    shared: bool,
}

/// Core of [`extract_sidecar`]. `cap_cache` runs the LRU size-cap on
/// `cache_dir.parent()` after a successful extraction.
///
/// It MUST be `false` for a machine's own extraction, whose parent is the
/// machine's data directory, and for the node-shared store (`_shared`): those entries are
/// reference-shared across many VMs via durable `.pack-shared` pointer leases,
/// but this generic size cap does not inspect those pointers. Blindly capping
/// the shared root could therefore evict a pack still mounted by live pool VMs —
/// their `/packed_layers` then reads empty and the guest fails with "no layer
/// directories found in /packed_layers" (exit 255 on connect/exec). Explicit
/// `smolvm pack prune` performs the reference-aware cleanup instead. See
/// `extract_sidecar_shared`, which passes `false`.
fn extract_sidecar_capped(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    force: bool,
    debug: bool,
    cap_cache: bool,
    context: ExtractContext<'_>,
) -> std::io::Result<()> {
    let ExtractContext {
        agent_version,
        mut digest_out,
        defer_memory_sync,
        shared,
    } = context;
    if !sidecar_path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("sidecar file not found: {}", sidecar_path.display()),
        ));
    }

    // Ensure parent directory exists for the lockfile
    if let Some(parent) = cache_dir.parent() {
        fs::create_dir_all(parent)?;
    }

    // Acquire an exclusive lock adjacent to the cache directory.
    // This serializes concurrent first-run extractions of the same checksum.
    let lock_path = cache_dir.with_extension("lock");
    // Held open for the function's duration: backs the advisory lock below
    // (flock on Unix, LockFileEx on Windows) and releases on drop.
    // Beside the extraction, which may be a machine's own: never through a
    // link, never blocking on a FIFO at the name.
    let lock_file = crate::beneath::open_lock(&lock_path)?;

    lock_file_exclusive(&lock_file)?;

    if shared && cache_dir.try_exists()? {
        if shared_artifact_sha256_path(cache_dir).try_exists()? {
            // Before anything below repairs the entry in place: another
            // artifact must not be unpacked over this one's files.
            ensure_shared_artifact_sha256_with_observed(
                sidecar_path,
                cache_dir,
                digest_out.as_deref_mut().and_then(Option::as_mut),
            )?;
        } else {
            // The digest is recorded before this lock is released, so a tree
            // without one was left part-way, by an artifact nobody can name
            // now. Unpacking over it would keep files that are not ours.
            clear_for_extraction(cache_dir)?;
        }
    }

    // An entry whose image layers were removed after it was marked extracted
    // (a cache cleaner, or an older engine's size eviction) can't boot, and its
    // marker would block the re-extract that repairs it. Drop the marker and
    // extract over the entry in place: the directory stays, because guests may
    // still hold its other files.
    if !force && is_extracted(cache_dir) && layers_evicted(sidecar_path, cache_dir) {
        if debug {
            eprintln!("debug: extracted entry lost its image layers; re-extracting");
        }
        crate::beneath::remove(cache_dir, &[EXTRACTION_MARKER])?;
    }

    // RAM left unsynced by an earlier boot may not have survived the restart.
    // Extract over the entry in place, as for evicted layers above.
    let unsynced = unsynced_marker_path(cache_dir);
    if !force
        && crate::beneath::is_file(cache_dir, &[EXTRACTION_MARKER])
        && unsynced_before_this_boot(&unsynced)
    {
        if debug {
            eprintln!("debug: extracted entry was not synced before a host restart; re-extracting");
        }
        crate::beneath::remove(cache_dir, &[EXTRACTION_MARKER])?;
    }

    // Double-check inside the lock: another process may have completed
    // extraction while we were waiting for the lock.
    if !force && is_extracted(cache_dir) {
        if debug {
            eprintln!("debug: assets already extracted (possibly by another process)");
        }
        // An entry extracted before this host could unpack layers itself (an
        // older engine, or a pack whose own agent could not use the result)
        // still holds staged tars, and would hand them to the guest on every
        // start. Finish the job here, once, under the same lock.
        let upgraded = upgrade_staged_layers(sidecar_path, cache_dir, agent_version, debug)?;
        repair_host_layer_owners(cache_dir, debug)?;
        repair_legacy_layer_owners(cache_dir, debug)?;
        // An extraction made before `open_layers_container` existed may hold a
        // `layers` directory only its builder's uid can enter.
        open_layers_container(&cache_dir.join("layers"));
        repair_host_layer_symlink_owners(cache_dir)?;
        if upgraded && cap_cache {
            if let Some(root) = cache_dir.parent() {
                evict_cache_to_size_protecting(root, pack_cache_max_bytes(root), Some(cache_dir));
            }
        }
        // Lock released on drop of lock_file
        return Ok(());
    }

    // If force-extracting over an existing cache, detach any mounted
    // case-sensitive volume first, then remove for a clean slate.
    if force {
        clear_for_extraction(cache_dir)?;
    }

    // The unsynced marker is durable before any RAM is written, so a crash
    // can never leave an extraction marker without it. Without deferral, a
    // stale marker from an earlier attempt must not outlive this extraction.
    match defer_memory_sync {
        Some(deferred) => {
            mark_unsynced(&unsynced)?;
            *deferred = true;
        }
        None => match fs::remove_file(&unsynced) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        },
    }
    let known_digest = digest_out.as_ref().is_some_and(|digest| digest.is_some());
    let result = extract_sidecar_inner(
        sidecar_path,
        cache_dir,
        footer,
        debug,
        agent_version,
        digest_out.as_deref_mut().filter(|_| !known_digest),
    )
    .and_then(|()| {
        if shared {
            ensure_shared_artifact_sha256_with_observed(
                sidecar_path,
                cache_dir,
                digest_out.and_then(Option::as_mut),
            )?;
        }
        Ok(())
    });

    // If extraction failed mid-stream, partially extracted files remain on
    // disk. Subsequent retries hit the same error at the same tar entry,
    // never completing. Clean up the partial directory so the next attempt
    // starts fresh. Whatever marker it holds is not believed: past the
    // cache-hit return above the entry is this call's, and this call failed.
    // The marker goes first, in case the removal stops part-way.
    // A packed app's own disks are never part of what failed.
    if result.is_err() && cache_dir.exists() {
        let _ = invalidate_extraction(cache_dir);
        if matches!(persistent_daemon_disk(cache_dir), Ok(None)) {
            let _ = remove_extraction(cache_dir);
        }
    }

    // After a successful new extraction (cache miss — the early-return above
    // handles cache hits), cap the cache so old, unused extractions don't grow
    // without bound. LRU + lease-aware: keeps the newest (incl. what we just
    // wrote) and never evicts a running pack.
    if result.is_ok() && cap_cache {
        if let Some(root) = cache_dir.parent() {
            // Protect the directory we just extracted: the caller has not yet
            // acquired its layers lease, so without this the eviction can delete
            // the assets this very run is about to boot (→ virtio-fs ENOENT →
            // vcpu BadActivate). A torch pack (~13 GiB) alone exceeds the 5 GiB
            // default cap, which is exactly when oldest-first eviction reaches it.
            let freed =
                evict_cache_to_size_protecting(root, pack_cache_max_bytes(root), Some(cache_dir));
            if freed > 0 && debug {
                eprintln!("debug: pack cache evicted {freed} bytes to stay under cap");
            }
        }
    }

    result
    // Lock released on drop of lock_file
}

/// Whether the shared content-addressed pack store is usable on this host.
///
/// The shared store extracts each build-constant pack exactly once per node into
/// `_shared/<checksum>` (root-owned, read-only) and presents it to each VM via a
/// per-VM idmapped bind mount, instead of re-extracting + re-chowning a private
/// copy per machine. That mechanism is Linux-only (idmapped mounts, kernel ≥5.12)
/// and the per-VM uid isolation it preserves only exists on the Linux fleet.
/// `SMOLVM_DISABLE_SHARED_EXTRACT` is a kill-switch to fall back to the per-machine
/// path without a redeploy.
pub fn shared_extract_enabled() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("SMOLVM_DISABLE_SHARED_EXTRACT").is_none()
}

/// Directory holding the shared copy for one pack checksum, under `shared_root`.
pub fn shared_pack_dir(shared_root: &Path, checksum: u32) -> PathBuf {
    shared_root.join(format!("{:08x}", checksum))
}

/// Directory holding, for the same pack, the copy whose layers the host has
/// unpacked for an agent newer than the pack's own.
///
/// Apart from [`shared_pack_dir`], because machines made earlier are on that one
/// with layers they unpacked themselves. Their overlays hide what they deleted
/// in the way that goes with that copy, so over layers the host unpacked it
/// would all be there again, under any agent that does not know to look
/// ([`SharedExtractOptions::agent_version`]). It is named like any other entry,
/// so an engine that is put back to an earlier version still finds it.
pub fn shared_unpacked_pack_dir(shared_root: &Path, checksum: u32) -> PathBuf {
    shared_pack_dir(shared_root, !checksum)
}

/// The entry a new machine made from `sidecar_path` is put on, and the agent
/// version to extract it for when that is not the pack's own.
pub fn shared_pack_dir_for_agent(
    sidecar_path: &Path,
    shared_root: &Path,
    footer: &PackFooter,
    agent_version: Option<&'static str>,
) -> (PathBuf, Option<&'static str>) {
    let own = shared_pack_dir(shared_root, footer.checksum);
    let Some(agent) = agent_version else {
        return (own, None);
    };
    // A checkpoint's guest goes on running the agent it was saved with.
    let newer_unpacks = crate::packer::read_manifest_from_sidecar(sidecar_path).is_ok_and(|m| {
        m.checkpoint.is_none()
            && !m.assets.layers.is_empty()
            && fs::create_dir_all(shared_root).is_ok()
            && !host_layers_via_override_stat(Some(&m.smolvm_version), shared_root)
            && host_layers_via_override_stat(Some(agent), shared_root)
    });
    if newer_unpacks {
        let dir = shared_unpacked_pack_dir(shared_root, footer.checksum);
        (dir, Some(agent))
    } else {
        (own, None)
    }
}

/// Retain the owned, immutable staging tree used to produce a local checkpoint.
/// Only the capture path may call this: `prepared` must be the exact tree just
/// packed into `sidecar`, with no live guest writers or untrusted path aliases.
#[cfg(target_os = "linux")]
pub fn retain_prepared_checkpoint(
    sidecar: &Path,
    prepared: &Path,
    shared_root: &Path,
) -> std::io::Result<()> {
    retain_prepared_checkpoint_with_identity(sidecar, prepared, shared_root, None)
}

/// Retain capture-owned state using the packer's request-local digest when
/// available; changed inputs still take the full verification path.
#[cfg(target_os = "linux")]
pub fn retain_prepared_checkpoint_with_identity(
    sidecar: &Path,
    prepared: &Path,
    shared_root: &Path,
    identity: Option<&crate::packer::PackedArtifactIdentity>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let footer = crate::packer::read_footer_from_sidecar(sidecar).map_err(std::io::Error::other)?;
    let manifest =
        crate::packer::read_manifest_from_sidecar(sidecar).map_err(std::io::Error::other)?;
    if !crate::packer::verify_sidecar_checksum(sidecar, &footer).map_err(std::io::Error::other)? {
        return Err(std::io::Error::other(
            "prepared checkpoint checksum mismatch",
        ));
    }
    if manifest.checkpoint.is_none() || !manifest.assets.layers.is_empty() {
        return Err(std::io::Error::other(
            "prepared cache requires a captured checkpoint",
        ));
    }
    fs::create_dir_all(shared_root)?;
    fs::set_permissions(shared_root, fs::Permissions::from_mode(0o700))?;
    let target = shared_pack_dir(shared_root, footer.checksum);
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(target.with_extension("lock"))?;
    lock_file_exclusive(&lock)?;
    if is_extracted(&target) {
        ensure_shared_artifact_sha256(sidecar, &target)?;
        return Ok(());
    }
    // Do not expose the completion marker until all payloads are durable.
    post_process_extraction(prepared, &[], true, false, false)?;
    fs::set_permissions(
        prepared.join("checkpoint/memory.bin"),
        fs::Permissions::from_mode(0o600),
    )?;
    fn sync_tree(path: &Path) -> std::io::Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                sync_tree(&entry.path())?;
            } else if kind.is_file() {
                File::open(entry.path())?.sync_all()?;
            }
        }
        File::open(path)?.sync_all()
    }
    sync_tree(prepared)?;
    fs::set_permissions(prepared, fs::Permissions::from_mode(0o700))?;
    // A previous incomplete extraction is disposable under the entry lock.
    if target.exists() {
        fs::remove_dir_all(&target)?;
    }
    let retained_artifact = target.with_extension("prepared.smolcheckpoint");
    if retained_artifact.exists() {
        fs::remove_file(&retained_artifact)?;
    }
    // Consume the packer's proof before our own hard-link operation changes
    // ctime. A stale proof falls back to full verification.
    ensure_shared_artifact_sha256_with_identity(sidecar, &target, identity)?;
    let produced_locally = fs::read(shared_artifact_source_path(&target))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ArtifactSourceIdentity>(&bytes).ok())
        .is_some_and(|source| source.locally_produced);
    fs::hard_link(sidecar, &retained_artifact)?;
    // Capture owns both names under the cache lock; publish the post-link
    // fingerprint rather than paying another hash for our own metadata change.
    let mut retained_identity = artifact_source_identity(&retained_artifact)?;
    retained_identity.locally_produced = produced_locally;
    write_atomic_marker(
        &shared_artifact_source_path(&target),
        &serde_json::to_vec(&retained_identity).map_err(std::io::Error::other)?,
    )?;
    fs::rename(prepared, &target)?;
    File::open(shared_root)?.sync_all()?;
    Ok(())
}

/// Extract a sidecar pack ONCE into the shared content-addressed store and return
/// the path to the shared copy (`shared_root/<checksum>`).
///
/// Unlike [`extract_sidecar`] (which writes a private per-machine copy), this is
/// keyed purely by `footer.checksum` (a CRC32 content fingerprint), so every
/// machine on a node whose pack hashes identically reuses the same extracted tree.
/// The build-constant agent-rootfs (~28.6 MB / 362 files) therefore decodes once
/// per node instead of once per machine — the cold-start tax this removes.
///
/// The shared copy is left **root-owned** (the extractor runs as root and the tar
/// crate does not preserve ownership by default, so all files land `root:root`)
/// and the store directories are locked to `0700 root`. No other uid can read the
/// copy directly; a VM reaches it only through its own idmapped bind mount, which
/// re-presents on-disk uid 0 as that VM's uid — preserving the per-VM isolation
/// (#456) without a per-machine chown. Image layers whose archived owners must
/// survive are staged for in-guest unpack rather than host-unpacked into this
/// store (see [`host_unpack_preserves_ownership`]).
///
/// Idempotent + concurrency-safe: delegates to [`extract_sidecar`], whose flock +
/// `.smolvm-extracted` marker serialize concurrent first extractions of the same
/// checksum and make a warm hit a no-op.
pub fn extract_sidecar_shared(
    sidecar_path: &Path,
    shared_root: &Path,
    footer: &PackFooter,
    debug: bool,
) -> std::io::Result<PathBuf> {
    extract_sidecar_shared_with_options(
        sidecar_path,
        shared_root,
        footer,
        debug,
        SharedExtractOptions::default(),
    )
}

/// How [`extract_sidecar_shared_with_options`] may shorten a restore.
#[derive(Default)]
pub struct SharedExtractOptions {
    /// SHA-256 already known for the artifact's exact inode, so neither a
    /// cold extraction nor a warm hit hashes it again.
    pub digest: Option<ArtifactDigestProof>,
    /// Return once a checkpoint's RAM is extracted instead of once it is on
    /// disk. Until the caller completes the write-back with
    /// [`sync_extracted_memory`], the entry carries a marker naming this boot,
    /// and after a host restart it is extracted again rather than trusted
    /// (see [`is_extracted`]). Only for a long-lived process, which is there
    /// to finish the write-back.
    pub defer_memory_sync: bool,
    /// The version of the agent that will boot the machines made from the pack,
    /// when that is not the one it was packed with. It decides who unpacks the
    /// image's layers: a pack built before [`MIN_HOST_LAYERS_VERSION`] is
    /// otherwise left as tars, and every machine made from it unpacks the whole
    /// image again on its first start. For machines being created: they are put
    /// on an entry of their own ([`shared_unpacked_pack_dir`]).
    pub agent_version: Option<&'static str>,
}

/// [`extract_sidecar_shared`] with [`SharedExtractOptions`].
pub fn extract_sidecar_shared_with_options(
    sidecar_path: &Path,
    shared_root: &Path,
    footer: &PackFooter,
    debug: bool,
    options: SharedExtractOptions,
) -> std::io::Result<PathBuf> {
    let (shared_dir, agent_version) =
        shared_pack_dir_for_agent(sidecar_path, shared_root, footer, options.agent_version);
    // An entry no digest vouches for is extracted again below.
    let was_extracted =
        shared_artifact_sha256_path(&shared_dir).exists() && is_extracted(&shared_dir);
    let holds_checkpoint = crate::packer::read_manifest_from_sidecar(sidecar_path)
        .is_ok_and(|m| m.checkpoint.is_some());
    let checkpoint = cfg!(target_os = "linux")
        && std::env::var_os("SMOLVM_DISABLE_CHECKPOINT_WRITEBACK").is_none()
        && holds_checkpoint;
    let defer = checkpoint && options.defer_memory_sync && host_boot_id().is_some();
    let mut deferred = false;
    let mut digest = options.digest;
    // cap_cache=false: never perform blind automatic LRU eviction here. Shared
    // entries are maintained explicitly by `smolvm pack prune`, which treats
    // each machine's `.pack-shared` pointer as a durable lease and therefore
    // cannot delete a pack mounted by a running or stopped VM.
    extract_sidecar_capped(
        sidecar_path,
        &shared_dir,
        footer,
        false,
        debug,
        false,
        ExtractContext {
            agent_version,
            digest_out: (cfg!(unix) || digest.is_some()).then_some(&mut digest),
            defer_memory_sync: defer.then_some(&mut deferred),
            shared: true,
        },
    )?;
    // With deferral requested, whoever extracted the entry owns its
    // write-back: this call when it extracted, otherwise the other extractor.
    if checkpoint && !was_extracted && !defer {
        File::open(shared_dir.join("checkpoint/memory.bin"))?.sync_all()?;
    }
    // Lock down the store so a dropped per-VM uid can't read the shared copy
    // directly (it must go through its idmapped mount). Best-effort: traversal
    // by root (the VMM before it drops privileges) is unaffected by 0700.
    restrict_to_owner(shared_root);
    restrict_to_owner(&shared_dir);
    Ok(shared_dir)
}

/// Path of the cached SHA-256 identity for one shared artifact extraction.
///
/// The digest sits beside (rather than inside) the extracted tree so the tree
/// remains byte-for-byte identical to a private extraction and can continue to
/// be mounted read-only into guests.
pub fn shared_artifact_sha256_path(shared_dir: &Path) -> PathBuf {
    shared_dir.with_extension("artifact-sha256")
}

/// Read and validate the full-artifact SHA-256 cached for a shared extraction.
/// Returns the lowercase 64-character hex digest without an algorithm prefix.
pub fn read_shared_artifact_sha256(shared_dir: &Path) -> std::io::Result<String> {
    let path = shared_artifact_sha256_path(shared_dir);
    let digest = fs::read_to_string(&path)?.trim().to_string();
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid artifact SHA-256 marker: {}", path.display()),
        ));
    }
    Ok(digest)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct ArtifactSourceIdentity {
    canonical_path: String,
    len: u64,
    modified_secs: Option<u64>,
    modified_nanos: Option<u32>,
    #[serde(default)]
    inode: Option<(u64, u64, i64, i64)>,
    #[serde(default)]
    locally_produced: bool,
    /// The digest came from a full read of this inode, during which only the
    /// service could write it and its identity did not change.
    #[serde(default)]
    hashed_while_service_only: bool,
}

impl ArtifactSourceIdentity {
    fn same_inode(&self, other: &Self) -> bool {
        self.inode
            .zip(other.inode)
            .is_some_and(|(a, b)| a.0 == b.0 && a.1 == b.1)
    }

    /// Whether this record's full-read digest still describes `other`: the
    /// same inode, unchanged (length, mtime and kernel-maintained ctime).
    /// The caller must also confirm only the service can write it now.
    fn covers_hashed(&self, other: &Self) -> bool {
        self.hashed_while_service_only
            && self.inode.is_some()
            && self.inode == other.inode
            && self.len == other.len
            && self.modified_secs == other.modified_secs
            && self.modified_nanos == other.modified_nanos
    }

    fn covers_local(&self, other: &Self) -> bool {
        self.locally_produced
            && self.inode.is_some()
            && self.inode == other.inode
            && self.len == other.len
            && self.modified_secs == other.modified_secs
            && self.modified_nanos == other.modified_nanos
    }
}

fn service_owned_artifact(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(file) = fs::symlink_metadata(path) else {
            return false;
        };
        let Some(parent) = path.parent() else {
            return false;
        };
        let Ok(parent) = fs::metadata(parent) else {
            return false;
        };
        file.is_file()
            && file.uid() == 0
            && file.mode() & 0o077 == 0
            && parent.is_dir()
            && parent.uid() == 0
            && parent.mode() & 0o022 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Whether only the service principal can change `path`'s bytes: a regular
/// file (not a symlink) owned by root or by the uid this process runs as, not
/// group- or world-writable, in a directory with the same properties.
///
/// Then an unchanged identity (inode, length, mtime and the kernel-maintained
/// ctime) means unchanged bytes: nobody else can write the file, relink it or
/// replace it. This lets a full verification of the file be reused. Readable
/// permissions are irrelevant here; only who can write matters.
pub fn only_service_can_write(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let service = |uid: u32| uid == 0 || uid == unsafe { libc::geteuid() };
        let Ok(file) = fs::symlink_metadata(path) else {
            return false;
        };
        let Some(parent) = path.parent() else {
            return false;
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let Ok(parent) = fs::metadata(parent) else {
            return false;
        };
        file.is_file()
            && service(file.uid())
            && file.mode() & 0o022 == 0
            && parent.is_dir()
            && service(parent.uid())
            && parent.mode() & 0o022 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn artifact_source_identity(sidecar_path: &Path) -> std::io::Result<ArtifactSourceIdentity> {
    let canonical = sidecar_path.canonicalize()?;
    let metadata = fs::metadata(&canonical)?;
    Ok(artifact_metadata_identity(
        canonical.to_string_lossy().into_owned(),
        &metadata,
    ))
}

fn artifact_metadata_identity(
    canonical_path: String,
    metadata: &fs::Metadata,
) -> ArtifactSourceIdentity {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    ArtifactSourceIdentity {
        canonical_path,
        len: metadata.len(),
        modified_secs: modified.map(|duration| duration.as_secs()),
        modified_nanos: modified.map(|duration| duration.subsec_nanos()),
        #[cfg(unix)]
        inode: {
            use std::os::unix::fs::MetadataExt;
            Some((
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ))
        },
        #[cfg(not(unix))]
        inode: None,
        locally_produced: false,
        hashed_while_service_only: false,
    }
}

fn shared_artifact_source_path(shared_dir: &Path) -> PathBuf {
    shared_dir.with_extension("artifact-source.json")
}

/// Release a private transfer alias without invalidating its local digest.
/// This is best effort: contention or stale provenance leaves ordinary TempDir
/// cleanup to invalidate the identity, requiring verification on the next use.
#[cfg(target_os = "linux")]
pub fn release_checkpoint_artifact_alias(source: &Path, shared_root: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if !service_owned_artifact(source) {
        return Ok(());
    }
    let footer = crate::packer::read_footer_from_sidecar(source).map_err(std::io::Error::other)?;
    let shared = shared_pack_dir(shared_root, footer.checksum);
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(shared_artifact_sha256_path(&shared).with_extension("artifact-sha256.lock"))?;
    // Drop may execute on an async worker. Never wait behind a full-file hash.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Ok(());
    }
    let before = artifact_source_identity(source)?;
    let cached: ArtifactSourceIdentity =
        serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared))?)
            .map_err(std::io::Error::other)?;
    if !cached.covers_local(&before) {
        return Ok(());
    }
    let pinned = File::open(source)?;
    if !before.same_inode(&artifact_metadata_identity(
        before.canonical_path.clone(),
        &pinned.metadata()?,
    )) {
        return Ok(());
    }
    fs::remove_file(source)?;
    let mut after = artifact_metadata_identity(before.canonical_path.clone(), &pinned.metadata()?);
    if !before.same_inode(&after)
        || before.len != after.len
        || before.modified_secs != after.modified_secs
        || before.modified_nanos != after.modified_nanos
    {
        return Ok(());
    }
    after.locally_produced = true;
    write_atomic_marker(
        &shared_artifact_source_path(&shared),
        &serde_json::to_vec(&after).map_err(std::io::Error::other)?,
    )
}

/// Create a service-owned cache alias and account for its metadata-only change.
/// The caller must hold its cache namespace lock. Only an unchanged locally
/// produced inode can carry its digest through this operation; other sources
/// retain the ordinary full-verification path.
pub fn link_checkpoint_artifact(
    source: &Path,
    destination: &Path,
    shared_root: &Path,
    replace: bool,
) -> std::io::Result<()> {
    let provenance = (|| -> std::io::Result<_> {
        if !service_owned_artifact(source) {
            return Err(std::io::Error::other("not a service-owned capture"));
        }
        let footer =
            crate::packer::read_footer_from_sidecar(source).map_err(std::io::Error::other)?;
        let shared = shared_pack_dir(shared_root, footer.checksum);
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(shared_artifact_sha256_path(&shared).with_extension("artifact-sha256.lock"))?;
        lock_file_exclusive(&lock)?;
        let before = artifact_source_identity(source)?;
        let cached: ArtifactSourceIdentity =
            serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared))?)
                .map_err(std::io::Error::other)?;
        if !cached.covers_local(&before) {
            return Err(std::io::Error::other("local capture identity changed"));
        }
        let pinned = File::open(source)?;
        Ok((lock, shared, before, pinned))
    })()
    .ok();

    if replace {
        let parent = destination
            .parent()
            .ok_or_else(|| std::io::Error::other("cache destination has no parent"))?;
        let staging = tempfile::tempdir_in(parent)?;
        let link = staging.path().join("artifact");
        fs::hard_link(source, &link)?;
        fs::rename(&link, destination)?;
    } else {
        fs::hard_link(source, destination)?;
    }
    // Record LRU use before refreshing ctime. Neither operation changes bytes.
    if let Ok(file) = File::open(destination) {
        let _ = file.set_times(fs::FileTimes::new().set_accessed(std::time::SystemTime::now()));
    }
    if let Some((_lock, shared, before, pinned)) = provenance {
        let refresh = (|| -> std::io::Result<()> {
            let mut after = artifact_source_identity(destination)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let pinned = pinned.metadata()?;
                if after.inode.map(|id| (id.0, id.1)) != Some((pinned.dev(), pinned.ino())) {
                    return Err(std::io::Error::other(
                        "cache alias replaced during publication",
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = pinned;
            if !service_owned_artifact(destination)
                || !before.same_inode(&after)
                || before.len != after.len
                || before.modified_secs != after.modified_secs
                || before.modified_nanos != after.modified_nanos
            {
                return Err(std::io::Error::other(
                    "capture changed during cache publication",
                ));
            }
            after.locally_produced = true;
            write_atomic_marker(
                &shared_artifact_source_path(&shared),
                &serde_json::to_vec(&after).map_err(std::io::Error::other)?,
            )
        })();
        // A missed fingerprint refresh only costs a later full hash. Cache
        // publication itself must not fail after a valid alias was installed.
        let _ = refresh;
    }
    Ok(())
}

fn hash_artifact_sha256(sidecar_path: &Path) -> std::io::Result<String> {
    let mut source = File::open(sidecar_path)?;
    let mut hasher = Context::new(&SHA256);
    let mut buffer = vec![0_u8; 4 * 1024 * 1024];
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let mut digest = String::with_capacity(64);
    for byte in hasher.finish().as_ref() {
        write!(&mut digest, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(digest)
}

/// Checksums of an artifact taken over its bytes as they were received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedArtifactHashes {
    /// Bytes seen.
    pub len: u64,
    /// Lowercase hex SHA-256 of every byte.
    pub sha256: String,
    /// CRC32 of every byte except the trailing pack footer: the range a
    /// single-file artifact's footer checksum covers. `None` when fewer bytes
    /// than a footer were seen.
    pub crc32_before_footer: Option<u32>,
}

/// Incremental hashing of an artifact while it streams in, so verifying the
/// footer checksum and naming the artifact by SHA-256 need no second read.
///
/// The footer is the last [`crate::format::FOOTER_SIZE`] bytes, which are not
/// known to be the end until the stream ends, so that many bytes are held back
/// from the CRC until more arrive.
pub struct ArtifactStreamHasher {
    sha256: Context,
    crc32: crc32fast::Hasher,
    held: Vec<u8>,
    len: u64,
}

impl Default for ArtifactStreamHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl ArtifactStreamHasher {
    /// Start an empty stream.
    pub fn new() -> Self {
        Self {
            sha256: Context::new(&SHA256),
            crc32: crc32fast::Hasher::new(),
            held: Vec::with_capacity(2 * crate::format::FOOTER_SIZE),
            len: 0,
        }
    }

    /// Add the next bytes of the stream.
    pub fn update(&mut self, bytes: &[u8]) {
        const HOLD: usize = crate::format::FOOTER_SIZE;
        self.sha256.update(bytes);
        self.len += bytes.len() as u64;
        if self.held.len() + bytes.len() <= HOLD {
            self.held.extend_from_slice(bytes);
            return;
        }
        // Everything except the last HOLD bytes seen so far is now known not
        // to be part of the footer.
        let release = self.held.len() + bytes.len() - HOLD;
        let from_held = release.min(self.held.len());
        self.crc32.update(&self.held[..from_held]);
        let from_bytes = release - from_held;
        self.crc32.update(&bytes[..from_bytes]);
        self.held.drain(..from_held);
        self.held.extend_from_slice(&bytes[from_bytes..]);
    }

    /// Finish the stream.
    pub fn finish(self) -> ReceivedArtifactHashes {
        let mut sha256 = String::with_capacity(64);
        for byte in self.sha256.finish().as_ref() {
            write!(&mut sha256, "{byte:02x}").expect("writing to a String cannot fail");
        }
        ReceivedArtifactHashes {
            len: self.len,
            sha256,
            crc32_before_footer: (self.held.len() == crate::format::FOOTER_SIZE)
                .then(|| self.crc32.finalize()),
        }
    }
}

#[test]
fn stream_hashes_match_whole_file_hashes_for_any_chunking() {
    use sha2::{Digest, Sha256};
    let footer = crate::format::FOOTER_SIZE;
    let bytes: Vec<u8> = (0..10_000_u32)
        .map(|index| (index * 7 % 251) as u8)
        .collect();
    for size in [0, 1, footer - 1, footer, footer + 1, 4096, bytes.len()] {
        let data = &bytes[..size];
        let expected_crc = (size >= footer).then(|| crc32fast::hash(&data[..size - footer]));
        for chunk in [1, 3, footer - 1, footer, footer + 1, 1000, 1 << 20] {
            let mut hasher = ArtifactStreamHasher::new();
            for piece in data.chunks(chunk) {
                hasher.update(piece);
            }
            let hashes = hasher.finish();
            assert_eq!(hashes.len, size as u64);
            assert_eq!(hashes.sha256, format!("{:x}", Sha256::digest(data)));
            assert_eq!(
                hashes.crc32_before_footer, expected_crc,
                "size {size} chunk {chunk}"
            );
        }
    }
}

/// Hash the exact compressed bytes consumed by extraction on a bounded worker.
/// The reader also consumes the trailing manifest and footer before the proof
/// can be used, so the digest names the entire artifact rather than only the
/// zstd stream. The worker can finish while checkpoint RAM is being synced.
struct ExtractDigestWorker {
    sender: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    worker: Option<std::thread::JoinHandle<String>>,
}

impl ExtractDigestWorker {
    fn spawn() -> std::io::Result<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
        let worker = std::thread::Builder::new()
            .name("extract-sha256".into())
            .spawn(move || {
                let mut hasher = Context::new(&SHA256);
                for bytes in receiver {
                    hasher.update(&bytes);
                }
                let mut digest = String::with_capacity(64);
                for byte in hasher.finish().as_ref() {
                    write!(&mut digest, "{byte:02x}").expect("writing to a String cannot fail");
                }
                digest
            })?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
        })
    }

    fn update(&self, bytes: &[u8]) -> bool {
        bytes.chunks(1024 * 1024).all(|chunk| {
            self.sender
                .as_ref()
                .is_some_and(|sender| sender.send(chunk.to_vec()).is_ok())
        })
    }

    fn finish(mut self) -> Option<String> {
        drop(self.sender.take());
        self.worker.take()?.join().ok()
    }
}

impl Drop for ExtractDigestWorker {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct ExtractDigestReader {
    file: File,
    before: Option<fs::Metadata>,
    service_only_before: bool,
    worker: Option<ExtractDigestWorker>,
    bytes: u64,
}

impl ExtractDigestReader {
    fn open(path: &Path, capture_digest: bool) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let before = capture_digest.then(|| file.metadata()).transpose()?;
        let worker = if capture_digest {
            ExtractDigestWorker::spawn().ok()
        } else {
            None
        };
        Ok(Self {
            file,
            before,
            service_only_before: capture_digest && only_service_can_write(path),
            worker,
            bytes: 0,
        })
    }

    fn finish(mut self) -> std::io::Result<Option<ArtifactDigestProof>> {
        if self.worker.is_none() {
            return Ok(None);
        }
        std::io::copy(&mut self, &mut std::io::sink())?;
        let Some(before) = self.before else {
            return Ok(None);
        };
        if self.bytes != before.len() {
            return Ok(None);
        }
        Ok(self.worker.take().map(|worker| ArtifactDigestProof {
            file: self.file,
            before,
            service_only_before: self.service_only_before,
            worker: Some(worker),
            known: None,
        }))
    }
}

impl Read for ExtractDigestReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let count = self.file.read(bytes)?;
        self.bytes = self.bytes.saturating_add(count as u64);
        if count > 0
            && self
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.update(&bytes[..count]))
        {
            self.worker.take();
        }
        Ok(count)
    }
}

/// The SHA-256 of an artifact's exact bytes, bound to the inode they are in.
///
/// It comes either from extraction reading the file, or from the service
/// hashing the bytes as it wrote them ([`ArtifactDigestProof::received`]).
/// Either way it is only ever used while the pinned descriptor and the path
/// still name that same, unchanged inode, so it stands in for a full read.
pub struct ArtifactDigestProof {
    file: File,
    before: fs::Metadata,
    service_only_before: bool,
    worker: Option<ExtractDigestWorker>,
    known: Option<String>,
}

impl ArtifactDigestProof {
    /// A digest the service computed over the bytes it wrote into `file`.
    /// `service_only` must say whether nobody but the service could write the
    /// file from its creation until now.
    pub fn received(file: File, digest: String, service_only: bool) -> std::io::Result<Self> {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "artifact digest must be lowercase hex SHA-256",
            ));
        }
        let before = file.metadata()?;
        Ok(Self {
            file,
            before,
            service_only_before: service_only,
            worker: None,
            known: Some(digest),
        })
    }

    fn digest_for(&mut self, path: &Path) -> Option<String> {
        // An open descriptor pins the inode through extraction and hashing.
        // A changed descriptor or path cannot provide a cache identity.
        let after = self.file.metadata().ok()?;
        let path_after = fs::metadata(path).ok()?;
        if !same_checkpoint_identity(&self.before, &after)
            || !same_checkpoint_identity(&self.before, &path_after)
        {
            return None;
        }
        let digest = match self.known.take() {
            Some(digest) => digest,
            None => self.worker.take()?.finish()?,
        };
        let after = self.file.metadata().ok()?;
        let path_after = fs::metadata(path).ok()?;
        (same_checkpoint_identity(&self.before, &after)
            && same_checkpoint_identity(&self.before, &path_after))
        .then_some(digest)
    }
}

#[test]
fn artifact_hash_matches_existing_sha256_across_read_boundaries() {
    use sha2::{Digest, Sha256};
    let directory = tempfile::tempdir().unwrap();
    let artifact = directory.path().join("artifact");
    let bytes: Vec<u8> = (0..4 * 1024 * 1024 + 65)
        .map(|index| (index % 251) as u8)
        .collect();
    for size in [0, 1, 63, 64, 65, bytes.len()] {
        fs::write(&artifact, &bytes[..size]).unwrap();
        assert_eq!(
            hash_artifact_sha256(&artifact).unwrap(),
            format!("{:x}", Sha256::digest(&bytes[..size]))
        );
    }
}

fn write_atomic_marker(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp_path = path.with_extension(format!("tmp-{}", std::process::id()));
    // A process may have died after creating its PID-scoped temp file. The
    // caller's flock proves no live writer owns it now.
    if tmp_path.exists() {
        fs::remove_file(&tmp_path)?;
    }
    let write_result = (|| {
        let mut tmp = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        tmp.write_all(contents)?;
        tmp.sync_all()?;
        fs::rename(&tmp_path, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Compute a shared artifact's full SHA-256 once, atomically, under a lock.
///
/// The pack footer uses CRC32 for compatibility. Disk COW bases need a
/// collision-resistant identity, so the first shared extraction pays one
/// streaming hash pass and every later machine only reads this tiny marker.
fn ensure_shared_artifact_sha256(
    sidecar_path: &Path,
    shared_dir: &Path,
) -> std::io::Result<String> {
    ensure_shared_artifact_sha256_with_identity(sidecar_path, shared_dir, None)
}

/// Record which artifact a shared entry at `shared_dir` holds, before the
/// entry is published: the first caller writes the artifact's SHA-256, and an
/// artifact with another digest at the same CRC32 key is refused.
pub fn record_shared_artifact_sha256(
    sidecar_path: &Path,
    shared_dir: &Path,
) -> std::io::Result<String> {
    ensure_shared_artifact_sha256(sidecar_path, shared_dir)
}

/// [`record_shared_artifact_sha256`] reusing a SHA-256 the service already
/// took over `sidecar_path`'s bytes, as it received them, instead of reading
/// the whole artifact again. The proof stands in only while it still covers
/// that exact, unchanged inode; otherwise the artifact is hashed as before.
pub fn record_shared_artifact_sha256_observed(
    sidecar_path: &Path,
    shared_dir: &Path,
    observed: Option<&mut ArtifactDigestProof>,
) -> std::io::Result<String> {
    ensure_shared_artifact_sha256_with_observed(sidecar_path, shared_dir, observed)
}

fn ensure_shared_artifact_sha256_with_observed(
    sidecar_path: &Path,
    shared_dir: &Path,
    observed: Option<&mut ArtifactDigestProof>,
) -> std::io::Result<String> {
    if cfg!(unix) {
        ensure_shared_artifact_sha256_with_proofs(sidecar_path, shared_dir, None, observed)
    } else {
        ensure_shared_artifact_sha256(sidecar_path, shared_dir)
    }
}

fn ensure_shared_artifact_sha256_with_identity(
    sidecar_path: &Path,
    shared_dir: &Path,
    identity: Option<&crate::packer::PackedArtifactIdentity>,
) -> std::io::Result<String> {
    ensure_shared_artifact_sha256_with_proofs(sidecar_path, shared_dir, identity, None)
}

fn ensure_shared_artifact_sha256_with_proofs(
    sidecar_path: &Path,
    shared_dir: &Path,
    identity: Option<&crate::packer::PackedArtifactIdentity>,
    mut observed: Option<&mut ArtifactDigestProof>,
) -> std::io::Result<String> {
    let digest_path = shared_artifact_sha256_path(shared_dir);
    let lock_path = digest_path.with_extension("artifact-sha256.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file_exclusive(&lock_file)?;

    let source_path = shared_artifact_source_path(shared_dir);
    let trusted_before = only_service_can_write(sidecar_path);
    let mut source_identity = artifact_source_identity(sidecar_path)?;
    if digest_path.exists() {
        let cached_digest = read_shared_artifact_sha256(shared_dir)?;
        let cached_source = fs::read(&source_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ArtifactSourceIdentity>(&bytes).ok());
        if service_owned_artifact(sidecar_path)
            && cached_source
                .as_ref()
                .is_some_and(|cached| cached.covers_local(&source_identity))
        {
            return Ok(cached_digest);
        }
        // A warm create from the same unchanged pack that only the service can
        // write reuses the digest of its earlier full read, instead of hashing
        // the whole pack again (and serializing concurrent creates on this lock).
        if only_service_can_write(sidecar_path)
            && cached_source
                .as_ref()
                .is_some_and(|cached| cached.covers_hashed(&source_identity))
        {
            return Ok(cached_digest);
        }

        // The shared extraction directory is historically keyed by the pack's
        // CRC32 footer. If a different artifact ever collides with that key,
        // fail instead of associating its SHA-256 with the already-extracted
        // bytes. A second path to identical content is safe and refreshes the
        // cheap source fingerprint for later warm creates. A digest already
        // taken over this exact inode's bytes answers that without a re-read.
        let observed_digest = observed.as_deref_mut().and_then(|observed| {
            observed
                .digest_for(sidecar_path)
                .map(|digest| (digest, observed.service_only_before))
        });
        let (actual_digest, full_read_trusted) = match observed_digest {
            Some((digest, trusted)) => (digest, trusted),
            None => (hash_artifact_sha256(sidecar_path)?, true),
        };
        if actual_digest != cached_digest {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "shared pack checksum collision at {}: artifact SHA-256 differs",
                    shared_dir.display()
                ),
            ));
        }
        // A changed inode has crossed a provenance boundary, even if its
        // bytes matched. Only the original locally produced inode keeps this
        // property after a successful full re-verification.
        source_identity.locally_produced = service_owned_artifact(sidecar_path)
            && cached_source.as_ref().is_some_and(|cached| {
                cached.locally_produced && cached.same_inode(&source_identity)
            });
        source_identity.hashed_while_service_only = full_read_trusted
            && hashed_while_service_only(sidecar_path, &source_identity, trusted_before)?;
        write_atomic_marker(
            &source_path,
            &serde_json::to_vec(&source_identity)
                .map_err(|error| std::io::Error::other(error.to_string()))?,
        )?;
        return Ok(cached_digest);
    }

    let written_digest = identity.and_then(|identity| identity.digest_for(sidecar_path));
    source_identity.locally_produced =
        written_digest.is_some() && service_owned_artifact(sidecar_path);
    let observed_digest = if written_digest.is_none() {
        observed.and_then(|observed| {
            observed
                .digest_for(sidecar_path)
                .map(|digest| (digest, observed.service_only_before))
        })
    } else {
        None
    };
    let observed_service_only = observed_digest
        .as_ref()
        .is_some_and(|(_, trusted)| *trusted);
    let digest = match written_digest
        .map(str::to_owned)
        .or_else(|| observed_digest.map(|(digest, _)| digest))
    {
        Some(digest) => {
            if observed_service_only {
                source_identity.hashed_while_service_only =
                    hashed_while_service_only(sidecar_path, &source_identity, trusted_before)?;
            }
            digest
        }
        None => {
            let digest = hash_artifact_sha256(sidecar_path)?;
            source_identity.hashed_while_service_only =
                hashed_while_service_only(sidecar_path, &source_identity, trusted_before)?;
            digest
        }
    };
    write_atomic_marker(&digest_path, format!("{digest}\n").as_bytes())?;
    write_atomic_marker(
        &source_path,
        &serde_json::to_vec(&source_identity)
            .map_err(|error| std::io::Error::other(error.to_string()))?,
    )?;
    Ok(digest)
}

/// Whether a full read of `sidecar_path` just finished with only the service
/// able to write it throughout, and with its identity unchanged since `before`.
fn hashed_while_service_only(
    sidecar_path: &Path,
    before: &ArtifactSourceIdentity,
    trusted_before: bool,
) -> std::io::Result<bool> {
    if !trusted_before || !only_service_can_write(sidecar_path) {
        return Ok(false);
    }
    let after = artifact_source_identity(sidecar_path)?;
    Ok(before.inode.is_some()
        && before.inode == after.inode
        && before.len == after.len
        && before.modified_secs == after.modified_secs
        && before.modified_nanos == after.modified_nanos)
}

/// Set a directory to `0700` (owner-only) if possible. Best-effort; errors are
/// swallowed because the store is already root-owned and root traversal ignores
/// the mode — this only hardens against a *dropped* sibling uid reading the copy.
fn restrict_to_owner(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            let _ = fs::set_permissions(dir, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Give root, on the host, every file of a host-extracted layer cache made
/// before [`HOST_LAYER_OWNERS_MARKER`], once.
///
/// Those extractions chowned each file to its archived owner although the
/// guest reads ownership from the override xattr. Under the per-VM uid drop the
/// VMM sees the cache through an idmapped mount that maps only on-disk id 0, so
/// a private file owned by anyone else could not be opened and the guest saw
/// 65534 and EACCES, in every machine and branch built on the entry. The xattr
/// already holds the true owner, so giving the host copy to root loses nothing
/// (host copies never carry setuid bits; the xattr does). Only root can chown,
/// and only a root extraction could have left another owner behind.
fn repair_host_layer_owners(cache_dir: &Path, debug: bool) -> std::io::Result<()> {
    if !crate::beneath::is_file(cache_dir, &[HOST_LAYERS_MARKER])
        || crate::beneath::is_file(cache_dir, &[HOST_LAYER_OWNERS_MARKER])
    {
        return Ok(());
    }
    // The entry may be a machine's own extraction, whose user could swap a
    // directory in it for a link: walk it through descriptors, never by path.
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::MetadataExt;
        let mut repaired = 0u64;
        let mut first = true;
        let walked = crate::beneath::walk(
            cache_dir,
            &["layers"],
            &mut |path, meta| {
                // `layers` itself keeps its owner, as before
                if std::mem::take(&mut first) {
                    return Ok(());
                }
                if meta.uid() != 0 || meta.gid() != 0 {
                    set_owner(path, 0, 0);
                    repaired += 1;
                }
                Ok(())
            },
            &mut |_, _| Ok(()),
        );
        match walked {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            other => other?,
        }
        if debug && repaired > 0 {
            eprintln!("debug: gave {repaired} host-extracted layer entries back to root");
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::MetadataExt;
        let mut repaired = 0u64;
        let mut pending = vec![cache_dir.join("layers")];
        while let Some(dir) = pending.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let path = entry?.path();
                let meta = fs::symlink_metadata(&path)?;
                if meta.uid() != 0 || meta.gid() != 0 {
                    set_owner(&path, 0, 0);
                    repaired += 1;
                }
                if meta.is_dir() {
                    pending.push(path);
                }
            }
        }
        if debug && repaired > 0 {
            eprintln!("debug: gave {repaired} host-extracted layer entries back to root");
        }
    }
    let _ = debug;
    crate::beneath::write(cache_dir, &[HOST_LAYER_OWNERS_MARKER], b"")
}

/// Record the symlink owners of a Linux host-extracted layer cache made before
/// [`HOST_LAYER_SYMLINKS_MARKER`], once.
///
/// Those extractions could not record a link's owner (no user xattrs on Linux
/// symlinks), so every image symlink reached the guest as the host's: root on
/// a root host, the VMM's user otherwise. The layer tars stay beside their
/// unpacked trees, and only their headers are needed, so this seeks past every
/// file body instead of re-reading the image.
fn repair_host_layer_symlink_owners(cache_dir: &Path) -> std::io::Result<()> {
    if !crate::beneath::is_file(cache_dir, &[HOST_LAYERS_MARKER])
        || crate::beneath::is_file(cache_dir, &[HOST_LAYER_SYMLINKS_MARKER])
    {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        // Held through a descriptor: `layers` swapped for a link meanwhile
        // leads nowhere else ([`crate::beneath::pin`]).
        let (_held, layers) = crate::beneath::pin(cache_dir, &["layers"])?;
        for entry in fs::read_dir(&layers)? {
            let tar = entry?.path();
            if !tar.extension().is_some_and(|ext| ext == "tar") {
                continue;
            }
            let layer_dir = layers.join(tar.file_stem().unwrap_or_default());
            if !fs::symlink_metadata(&layer_dir).is_ok_and(|meta| meta.is_dir()) {
                continue;
            }
            let canonical = normalize_path(&layer_dir);
            let mut owners = PendingSymlinkOwners::default();
            let mut archive = crate::meta_guard::guarded_archive(crate::beneath::open_path(&tar)?);
            for entry in archive.entries_with_seek()? {
                let entry = entry?;
                let header = entry.header();
                let path = normalize_path(&layer_dir.join(entry.path()?));
                // The same containment the extraction enforced.
                if !path.starts_with(&canonical) {
                    continue;
                }
                // A later entry at a link's path replaces it, as on disk.
                let owner = if header.entry_type() == tar::EntryType::Symlink {
                    (header.uid().unwrap_or(0), header.gid().unwrap_or(0))
                } else {
                    (0, 0)
                };
                owners.set(&path, owner);
            }
            owners.write();
        }
    }
    crate::beneath::write(cache_dir, &[HOST_LAYER_SYMLINKS_MARKER], b"")
}

/// Whether `path` itself (never a link's target) carries the user xattr `name`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn has_user_xattr(path: &Path, name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let (Ok(c_path), Ok(c_name)) = (
            std::ffi::CString::new(path.as_os_str().as_bytes()),
            std::ffi::CString::new(name),
        ) else {
            return false;
        };
        unsafe { libc::lgetxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) >= 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, name);
        false
    }
}

/// The unpacked layer trees of `cache_dir`: each `layers/<id>` beside its tar.
fn unpacked_layer_dirs(cache_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let layers = cache_dir.join("layers");
    let mut dirs = Vec::new();
    let entries = match fs::read_dir(&layers) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dirs),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let tar = entry?.path();
        if !tar.extension().is_some_and(|ext| ext == "tar") {
            continue;
        }
        let dir = layers.join(tar.file_stem().unwrap_or_default());
        if fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
            dirs.push(dir);
        }
    }
    Ok(dirs)
}

/// Whether `cache_dir` holds older-layout layers that
/// [`repair_legacy_layer_owners`] still has to repair. Cheap: markers and one
/// directory listing.
fn legacy_layer_owners_unrecorded(cache_dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    let uid_drop = per_vm_uid_drop_active();
    #[cfg(not(target_os = "linux"))]
    let uid_drop = false;
    uid_drop
        && !crate::beneath::is_file(cache_dir, &[HOST_LAYERS_MARKER])
        && !crate::beneath::is_file(cache_dir, &["layers", OWNER_XATTR_MARKER])
        && unpacked_layer_dirs(cache_dir).is_ok_and(|dirs| !dirs.is_empty())
}

/// Give root, on the host, every file of layers an older engine unpacked with
/// their archived owners, recording those owners and modes in the override
/// xattr first, once. See [`OWNER_XATTR_MARKER`] for why.
///
/// The layout is otherwise left exactly as it is: whiteouts, opaque
/// directories and the guest's overlay options do not change, so a checkpoint
/// taken over this entry resumes over the same tree. What the guest sees is
/// what the files held on disk, now presented through the override instead of
/// being unreadable.
///
/// Two passes keep it resumable. The first records and changes no owner, so
/// running it again reads the same owners; an entry that already carries a
/// record (a layer unpacked with one) keeps it. Only once every record is
/// written ([`LEGACY_OWNERS_RECORDED_MARKER`]) does the second pass hand each
/// host copy to root, keeping the owner bits the VMM needs to open it. The
/// share turns on the override only when [`OWNER_XATTR_MARKER`] is written at
/// the very end; a machine launched before that sees the files as root's.
///
/// User xattrs cover regular files and directories only: a symlink's owner
/// goes in its directory's [`SYMLINK_OWNERS_XATTR`], and a device node, fifo
/// or socket (a whiteout is a 0:0 device already) is presented as root's.
/// Must run under the extraction lock.
fn repair_legacy_layer_owners(cache_dir: &Path, debug: bool) -> std::io::Result<()> {
    if !legacy_layer_owners_unrecorded(cache_dir) || !host_copies_need_owner_record(cache_dir) {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let layer_dirs = unpacked_layer_dirs(cache_dir)?;
        // The entry may be a machine's own extraction, whose user could swap
        // a directory in it for a link: every layer is walked through
        // descriptors ([`crate::beneath::walk`]), never by path, and each
        // directory's symlink owners are recorded while it is held.
        let walk = |visit: &mut crate::beneath::Visit<'_>,
                    dir_done: &mut crate::beneath::DirDone<'_>| {
            for root in &layer_dirs {
                let Some(name) = root.file_name().and_then(|name| name.to_str()) else {
                    continue;
                };
                crate::beneath::walk(cache_dir, &["layers", name], visit, dir_done)?;
            }
            Ok::<(), std::io::Error>(())
        };
        if !crate::beneath::is_file(cache_dir, &[LEGACY_OWNERS_RECORDED_MARKER]) {
            walk(
                &mut |path, meta| {
                    let kind = meta.file_type();
                    if (kind.is_file() || kind.is_dir())
                        && !has_user_xattr(path, OVERRIDE_STAT_XATTR)
                    {
                        record_override_stat(
                            path,
                            u64::from(meta.uid()),
                            u64::from(meta.gid()),
                            meta.mode() & 0o7777,
                        )?;
                    }
                    Ok(())
                },
                &mut |dir, entries| {
                    let names: std::collections::BTreeMap<_, _> = entries
                        .iter()
                        .filter(|(_, meta)| meta.file_type().is_symlink())
                        .map(|(name, meta)| {
                            (name.clone(), (u64::from(meta.uid()), u64::from(meta.gid())))
                        })
                        .filter(|(_, owner)| *owner != (0, 0))
                        .collect();
                    if !names.is_empty() {
                        let _ = set_user_xattr(
                            dir,
                            SYMLINK_OWNERS_XATTR,
                            &symlink_owners_record(&names),
                        );
                    }
                    Ok(())
                },
            )?;
            crate::beneath::write(cache_dir, &[LEGACY_OWNERS_RECORDED_MARKER], b"")?;
        }
        let mut handed = 0u64;
        walk(
            &mut |path, meta| {
                let kind = meta.file_type();
                if kind.is_file() || kind.is_dir() {
                    let owner_bits = if kind.is_dir() { 0o700 } else { 0o600 };
                    if meta.mode() & owner_bits != owner_bits {
                        set_mode(path, (meta.mode() & 0o777) | owner_bits);
                    }
                }
                if meta.uid() != 0 || meta.gid() != 0 {
                    set_owner(path, 0, 0);
                    handed += 1;
                }
                Ok(())
            },
            &mut |_, _| Ok(()),
        )?;
        crate::beneath::write(cache_dir, &["layers", OWNER_XATTR_MARKER], b"")?;
        let _ = crate::beneath::remove(cache_dir, &[LEGACY_OWNERS_RECORDED_MARKER]);
        if debug || handed > 0 {
            eprintln!(
                "Recorded the image's file owners for this host's per-machine users \
                 ({handed} files handed to root) in {}",
                cache_dir.display()
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = debug;
    Ok(())
}

/// Repair, before a machine boots from `cache_dir`, layers an older engine
/// unpacked with their archived owners (see [`repair_legacy_layer_owners`]).
/// Machines created before the repair existed start without going through
/// an extraction, so the launcher calls this too. Does nothing, without taking
/// the lock, once the entry is repaired or needs no repair.
pub fn ensure_layer_owner_records(cache_dir: &Path) -> std::io::Result<()> {
    if !legacy_layer_owners_unrecorded(cache_dir) {
        return Ok(());
    }
    let lock_file = crate::beneath::open_lock(&cache_dir.with_extension("lock"))?;
    lock_file_exclusive(&lock_file)?;
    repair_legacy_layer_owners(cache_dir, false)
}

/// Inner extraction logic (called under the lock).
/// Unpack, on the host, the layer tars an earlier extraction left staged for
/// the guest, when this host can now describe their ownership through the
/// override xattr and the agent that will boot them honors it.
///
/// An extraction is a one-shot: the marker freezes whatever layer decision the
/// engine of the day made. An entry made before the host could unpack layers
/// itself therefore keeps handing its tars to the guest, which unpacks the
/// whole image on every fresh machine -- tens of seconds for a large image,
/// forever, unless the user clears the cache by hand. This runs on every cache
/// hit, does nothing once the entry carries [`HOST_LAYERS_MARKER`] or when the
/// decision still says "guest", and otherwise finishes the extraction the way a
/// fresh one would. The tars stay in place: a guest that already mounted them
/// keeps reading them, and the unpack is idempotent per layer, so an
/// interrupted upgrade simply resumes on the next hit.
///
/// Returns whether any layer was unpacked, so the caller knows the entry grew.
fn upgrade_staged_layers(
    sidecar_path: &Path,
    cache_dir: &Path,
    agent_version: Option<&str>,
    debug: bool,
) -> std::io::Result<bool> {
    if crate::beneath::is_file(cache_dir, &[HOST_LAYERS_MARKER]) || !has_layer_tars(cache_dir) {
        return Ok(false);
    }
    let manifest = crate::packer::read_manifest_from_sidecar(sidecar_path).ok();
    let agent = agent_version.or_else(|| manifest.as_ref().map(|m| m.smolvm_version.as_str()));
    if !host_layers_via_override_stat(agent, cache_dir) {
        return Ok(false);
    }
    // The stacking order the guest needs: the manifest's, else the one the
    // staging extraction recorded against the tars.
    let layer_order: Vec<String> = match manifest.as_ref() {
        Some(m) if !m.assets.layers.is_empty() => m
            .assets
            .layers
            .iter()
            .filter_map(|l| layer_id_from_asset_path(&l.path))
            .collect(),
        _ => crate::beneath::read_to_string(cache_dir, &["layers", LAYER_ORDER_FILE])
            .map(|s| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default(),
    };
    eprintln!(
        "Unpacking this image's layers on the host once, so later machines start without \
         unpacking them themselves..."
    );
    if debug {
        eprintln!(
            "debug: upgrading staged layers in {} to host-unpacked layers",
            cache_dir.display()
        );
    }
    post_process_extraction(cache_dir, &layer_order, false, debug, true)?;
    Ok(true)
}

/// Unpack the payload of a checkpoint file that carries its history (a
/// `chunked` payload: `checkpoint.json`, `generations/` and `objects/`) into
/// `dest`.
///
/// The caller must already have verified the file's checksum. Only the
/// `assets_size` bytes the footer declares are read, and every entry goes
/// through the same hardened unpacker as any other artifact: paths and link
/// targets stay inside `dest`, and entry and byte limits apply.
pub fn unpack_checkpoint_history(
    sidecar_path: &Path,
    footer: &PackFooter,
    dest: &Path,
) -> std::io::Result<()> {
    fs::create_dir_all(dest)?;
    let payload = File::open(sidecar_path)?.take(footer.assets_size);
    let decoder = zstd::stream::Decoder::new(payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut archive = crate::meta_guard::guarded_archive(decoder);
    safe_unpack_with_policy(
        &mut archive,
        dest,
        &SafeUnpackLimits::from_env(),
        false,
        false,
    )?;
    Ok(())
}

/// Extract a checkpoint sidecar's assets into `dest`, leaving out the archive
/// paths in `skip` and everything under them.
///
/// For a restore that installs only some of the assets: a pause checkpoint
/// also carries the runtime libraries, agent rootfs and storage template, so
/// the checkpoint can move to another host, but resuming it here uses the
/// host's own. Unlike [`extract_sidecar`] this writes no cache markers and
/// does no layer post-processing. When `required` is nonempty, extraction
/// stops after those files; callers must verify the full sidecar first.
pub fn extract_checkpoint_sidecar(
    sidecar_path: &Path,
    dest: &Path,
    footer: &PackFooter,
    skip: &[PathBuf],
    required: &[PathBuf],
) -> std::io::Result<()> {
    fs::create_dir_all(dest)?;
    let decoder = zstd::stream::Decoder::new(File::open(sidecar_path)?.take(footer.assets_size))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut archive = crate::meta_guard::guarded_archive(decoder);
    let skip: Vec<PathBuf> = skip.iter().map(|path| normalize_path(path)).collect();
    safe_unpack_skipping(
        &mut archive,
        dest,
        &SafeUnpackLimits::from_env(),
        true,
        false,
        true,
        false,
        false,
        &skip,
        required,
    )?;
    Ok(())
}

/// Extract the local resume inputs and verify the complete sidecar in one
/// sequential read. No extracted input may be installed until this returns.
pub fn extract_verified_checkpoint_sidecar(
    sidecar_path: &Path,
    dest: &Path,
    footer: &PackFooter,
    skip: &[PathBuf],
    required: &[PathBuf],
) -> std::io::Result<()> {
    extract_checkpoint_sidecar_checked(sidecar_path, dest, footer, skip, required, false)
}

/// [`extract_verified_checkpoint_sidecar`] for a checkpoint that may gain or
/// lose names meanwhile: a resume reads its pause while an export links it, and
/// an export reads its link while the resume removes the original. Each moves
/// the change time without changing the checkpoint, so only its bytes, size,
/// modification time and inode must still be what they were.
pub fn extract_linked_checkpoint_sidecar(
    sidecar_path: &Path,
    dest: &Path,
    footer: &PackFooter,
    skip: &[PathBuf],
    required: &[PathBuf],
) -> std::io::Result<()> {
    extract_checkpoint_sidecar_checked(sidecar_path, dest, footer, skip, required, true)
}

fn extract_checkpoint_sidecar_checked(
    sidecar_path: &Path,
    dest: &Path,
    footer: &PackFooter,
    skip: &[PathBuf],
    required: &[PathBuf],
    links_may_change: bool,
) -> std::io::Result<()> {
    let mut file = File::open(sidecar_path)?;
    let before = file.metadata()?;
    let actual_footer =
        crate::packer::read_footer_from_file(&mut file).map_err(std::io::Error::other)?;
    if actual_footer.to_bytes() != footer.to_bytes() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint footer changed before extraction",
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    #[cfg(target_os = "linux")]
    unsafe {
        libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
    }
    fs::create_dir_all(dest)?;
    let mut reader = ChecksumReader::new(file);
    {
        let assets = (&mut reader).take(footer.assets_size);
        let decoder = zstd::stream::Decoder::new(assets)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let mut archive = crate::meta_guard::guarded_archive(decoder);
        let skip: Vec<PathBuf> = skip.iter().map(|path| normalize_path(path)).collect();
        safe_unpack_skipping(
            &mut archive,
            dest,
            &SafeUnpackLimits::from_env(),
            true,
            false,
            true,
            false,
            false,
            &skip,
            required,
        )?;
    }
    let checked_size = footer
        .assets_size
        .checked_add(footer.manifest_size)
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "checkpoint size overflow")
        })?;
    let mut remaining = checked_size.checked_sub(reader.bytes).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint reader passed manifest",
        )
    })?;
    let mut buffer = [0u8; 256 * 1024];
    while remaining != 0 {
        let chunk = remaining.min(buffer.len() as u64) as usize;
        let count = reader.read(&mut buffer[..chunk])?;
        if count == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "checkpoint ended before checksum completed",
            ));
        }
        remaining -= count as u64;
    }
    let after = reader.inner.metadata()?;
    let path_after = fs::metadata(sidecar_path)?;
    let same = |after: &fs::Metadata| {
        same_checkpoint_identity(&before, after)
            || (links_may_change && same_checkpoint_across_links(&before, after))
    };
    if !same(&after) || !same(&path_after) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint changed during extraction",
        ));
    }
    if reader.hasher.finalize() != footer.checksum {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "checkpoint checksum mismatch",
        ));
    }
    Ok(())
}

struct ChecksumReader<R> {
    inner: R,
    hasher: crc32fast::Hasher,
    bytes: u64,
}

impl<R> ChecksumReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            bytes: 0,
        }
    }
}

impl<R: Read> Read for ChecksumReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..count]);
        self.bytes += count as u64;
        Ok(count)
    }
}

#[cfg(unix)]
fn same_checkpoint_identity(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

/// The same checkpoint after its names changed: adding or removing one moves
/// its change time even when the count ends where it began (an export links
/// it and drops the link), and nothing about its contents may differ. Only
/// root writes a checkpoint's metadata, and the checksum covers every byte.
#[cfg(unix)]
fn same_checkpoint_across_links(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
}

#[cfg(not(unix))]
fn same_checkpoint_across_links(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    same_checkpoint_identity(before, after)
}

#[cfg(not(unix))]
fn same_checkpoint_identity(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.len() == after.len() && before.modified().ok() == after.modified().ok()
}

#[cfg(test)]
mod resume_extract_tests {
    use super::*;

    /// Adding or removing another name of a checkpoint moves its change time;
    /// that is accepted across links, while a content change is not.
    #[cfg(unix)]
    #[test]
    fn only_a_link_count_change_is_tolerated_across_links() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("pause.smolcheckpoint");
        fs::write(&original, b"saved").unwrap();
        let linked = temp.path().join("linked.smolcheckpoint");
        fs::hard_link(&original, &linked).unwrap();
        let before = fs::metadata(&linked).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::remove_file(&original).unwrap();
        let unlinked = fs::metadata(&linked).unwrap();
        assert!(
            !same_checkpoint_identity(&before, &unlinked),
            "an unlink moves the change time"
        );
        assert!(same_checkpoint_across_links(&before, &unlinked));

        // A link added and dropped again leaves the count where it began.
        let before = unlinked;
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::hard_link(&linked, &original).unwrap();
        fs::remove_file(&original).unwrap();
        let relinked = fs::metadata(&linked).unwrap();
        assert_eq!(before.nlink(), relinked.nlink());
        assert!(!same_checkpoint_identity(&before, &relinked));
        assert!(same_checkpoint_across_links(&before, &relinked));

        let before = fs::metadata(&linked).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::hard_link(&linked, &original).unwrap();
        fs::write(&linked, b"other").unwrap();
        assert!(!same_checkpoint_across_links(
            &before,
            &fs::metadata(&linked).unwrap()
        ));
    }

    /// A checkpoint sidecar holding `checkpoint/memory.bin` = `memory`.
    #[cfg(unix)]
    fn sidecar_with_memory(artifact: &Path, memory: &[u8]) -> PackFooter {
        let encoder = zstd::stream::Encoder::new(File::create(artifact).unwrap(), 1).unwrap();
        let mut tar = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(memory.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, "checkpoint/memory.bin", memory)
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
        let assets_size = fs::metadata(artifact).unwrap().len();
        let manifest = b"{}";
        File::options()
            .append(true)
            .open(artifact)
            .unwrap()
            .write_all(manifest)
            .unwrap();
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size,
            manifest_offset: assets_size,
            manifest_size: manifest.len() as u64,
            checksum: crate::assets::crc32_file_range(
                artifact,
                0,
                assets_size + manifest.len() as u64,
            )
            .unwrap(),
        };
        File::options()
            .append(true)
            .open(artifact)
            .unwrap()
            .write_all(&footer.to_bytes())
            .unwrap();
        footer
    }

    /// A first extraction names the pack by the bytes it read, so the caller
    /// need not hash the whole file again; one that extracts nothing names
    /// nothing.
    #[cfg(unix)]
    #[test]
    fn a_first_extraction_hashes_the_pack_it_reads() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("app.smolmachine");
        let footer = sidecar_with_memory(&artifact, &[7; 3 * 1024 * 1024]);
        let cache = temp.path().join("cache");

        let digest =
            extract_sidecar_for_agent_hashed(&artifact, &cache, &footer, false, false, None)
                .unwrap();
        assert_eq!(digest, Some(file_sha256(&artifact).unwrap()));
        assert!(is_extracted(&cache));

        let again =
            extract_sidecar_for_agent_hashed(&artifact, &cache, &footer, false, false, None)
                .unwrap();
        assert_eq!(again, None);
    }

    /// A resume extracts its pause while an off-host export links and unlinks
    /// the same file: the strict check reads that as a change (the 500 a
    /// resume right after a pause hit in production), the link-aware one
    /// verifies the same bytes and accepts it.
    #[cfg(unix)]
    #[test]
    fn a_resume_extracts_its_pause_while_an_export_links_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("pause.smolcheckpoint");
        let mut memory = vec![0_u8; 32 << 20];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for chunk in memory.chunks_mut(8) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            chunk.copy_from_slice(&seed.to_le_bytes()[..chunk.len()]);
        }
        let footer = sidecar_with_memory(&artifact, &memory);
        let extract = |linked: bool, dest: &Path| {
            let done = std::sync::Arc::new(AtomicBool::new(false));
            let exporter = {
                let (done, artifact) = (done.clone(), artifact.clone());
                let link = temp.path().join("export.smolcheckpoint");
                std::thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        fs::hard_link(&artifact, &link).unwrap();
                        fs::remove_file(&link).unwrap();
                    }
                })
            };
            let required = ["checkpoint/memory.bin".into()];
            let result = if linked {
                extract_linked_checkpoint_sidecar(&artifact, dest, &footer, &[], &required)
            } else {
                extract_verified_checkpoint_sidecar(&artifact, dest, &footer, &[], &required)
            };
            done.store(true, Ordering::Relaxed);
            exporter.join().unwrap();
            result
        };
        let strict = extract(false, &temp.path().join("strict")).unwrap_err();
        assert!(
            strict.to_string().contains("changed during extraction"),
            "{strict}"
        );
        let resumed = temp.path().join("resumed");
        extract(true, &resumed).unwrap();
        assert_eq!(
            fs::read(resumed.join("checkpoint/memory.bin")).unwrap(),
            memory
        );
    }

    #[test]
    fn one_pass_extract_checks_unneeded_archive_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("pause.smolcheckpoint");
        let mut unused = vec![0; 1024 * 1024];
        let mut seed = 0x1234_5678_9abc_def0u64;
        for chunk in unused.chunks_mut(8) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            chunk.copy_from_slice(&seed.to_le_bytes()[..chunk.len()]);
        }
        let encoder = zstd::stream::Encoder::new(File::create(&artifact).unwrap(), 1).unwrap();
        let mut tar = tar::Builder::new(encoder);
        for (path, bytes) in [
            ("checkpoint/memory.bin", b"memory".as_slice()),
            ("portable-after.txt", unused.as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        let assets_size = fs::metadata(&artifact).unwrap().len();
        let manifest = b"{}";
        File::options()
            .append(true)
            .open(&artifact)
            .unwrap()
            .write_all(manifest)
            .unwrap();
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size,
            manifest_offset: assets_size,
            manifest_size: manifest.len() as u64,
            checksum: crate::assets::crc32_file_range(
                &artifact,
                0,
                assets_size + manifest.len() as u64,
            )
            .unwrap(),
        };
        File::options()
            .append(true)
            .open(&artifact)
            .unwrap()
            .write_all(&footer.to_bytes())
            .unwrap();
        let restored = temp.path().join("restored");
        extract_verified_checkpoint_sidecar(
            &artifact,
            &restored,
            &footer,
            &[],
            &["checkpoint/memory.bin".into()],
        )
        .unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            b"memory"
        );
        assert!(!restored.join("portable-after.txt").exists());

        let bad_footer = PackFooter {
            checksum: footer.checksum ^ 1,
            ..footer
        };
        let mut file = File::options()
            .read(true)
            .write(true)
            .open(&artifact)
            .unwrap();
        file.seek(SeekFrom::End(-(crate::format::FOOTER_SIZE as i64)))
            .unwrap();
        file.write_all(&bad_footer.to_bytes()).unwrap();
        let error = extract_verified_checkpoint_sidecar(
            &artifact,
            &temp.path().join("rejected"),
            &bad_footer,
            &[],
            &["checkpoint/memory.bin".into()],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("checksum mismatch"));

        file.seek(SeekFrom::End(-(crate::format::FOOTER_SIZE as i64)))
            .unwrap();
        file.write_all(&footer.to_bytes()).unwrap();
        assert!(footer.assets_size > 512 * 1024);
        let corrupt_at = footer.assets_size - 32;
        file.seek(SeekFrom::Start(corrupt_at)).unwrap();
        let mut original = [0];
        file.read_exact(&mut original).unwrap();
        file.seek(SeekFrom::Start(corrupt_at)).unwrap();
        file.write_all(&[original[0] ^ 0x80]).unwrap();
        let error = extract_verified_checkpoint_sidecar(
            &artifact,
            &temp.path().join("corrupt-unused-tail"),
            &footer,
            &[],
            &["checkpoint/memory.bin".into()],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("checksum mismatch"));

        file.seek(SeekFrom::Start(corrupt_at)).unwrap();
        file.write_all(&original).unwrap();
        file.seek(SeekFrom::Start(footer.manifest_offset + 1))
            .unwrap();
        file.write_all(b"!").unwrap();
        let error = extract_verified_checkpoint_sidecar(
            &artifact,
            &temp.path().join("corrupt-manifest"),
            &footer,
            &[],
            &["checkpoint/memory.bin".into()],
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("checksum mismatch"));
    }

    #[test]
    fn old_archive_order_still_restores_required_assets() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("old.smolcheckpoint");
        let encoder = zstd::stream::Encoder::new(File::create(&artifact).unwrap(), 1).unwrap();
        let mut tar = tar::Builder::new(encoder);
        for (path, bytes) in [
            ("agent-rootfs.tar", b"runtime".as_slice()),
            ("checkpoint/disks/storage/0", b"disk".as_slice()),
            ("checkpoint/checkpoint.bin", b"state".as_slice()),
            ("checkpoint/manifest.bin", b"layout".as_slice()),
            ("checkpoint/memory.bin", b"memory".as_slice()),
            ("portable-after.txt", b"unused".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: fs::metadata(&artifact).unwrap().len(),
            manifest_offset: 0,
            manifest_size: 0,
            checksum: 0,
        };
        let required = vec![
            "checkpoint/checkpoint.bin".into(),
            "checkpoint/manifest.bin".into(),
            "checkpoint/memory.bin".into(),
        ];
        let restored = temp.path().join("restored");
        extract_checkpoint_sidecar(
            &artifact,
            &restored,
            &footer,
            &["agent-rootfs.tar".into(), "checkpoint/disks".into()],
            &required,
        )
        .unwrap();
        assert_eq!(
            fs::read(restored.join("checkpoint/memory.bin")).unwrap(),
            b"memory"
        );
        assert!(!restored.join("agent-rootfs.tar").exists());
        assert!(!restored.join("checkpoint/disks").exists());

        let with_prefix = temp.path().join("with-prefix");
        extract_checkpoint_sidecar(&artifact, &with_prefix, &footer, &[], &required).unwrap();
        assert_eq!(
            fs::read(with_prefix.join("agent-rootfs.tar")).unwrap(),
            b"runtime"
        );
        assert!(!with_prefix.join("portable-after.txt").exists());

        let missing = temp.path().join("missing");
        assert!(extract_checkpoint_sidecar(
            &artifact,
            &missing,
            &footer,
            &[],
            &["checkpoint/not-present.bin".into()],
        )
        .is_err());
    }
}

fn extract_sidecar_inner(
    sidecar_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    debug: bool,
    agent_version: Option<&str>,
    digest_out: Option<&mut Option<ArtifactDigestProof>>,
) -> std::io::Result<()> {
    fs::create_dir_all(cache_dir)?;

    if debug {
        eprintln!(
            "debug: reading {} bytes of compressed assets from sidecar {}",
            footer.assets_size,
            sidecar_path.display()
        );
    }

    let mut sidecar_file = ExtractDigestReader::open(sidecar_path, digest_out.is_some())?;
    let manifest = crate::packer::read_manifest_from_sidecar(sidecar_path).ok();
    {
        let limited_reader = (&mut sidecar_file).take(footer.assets_size);
        let decoder = zstd::stream::Decoder::new(limited_reader)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut archive = crate::meta_guard::guarded_archive(decoder);
        safe_unpack_with_policy(
            &mut archive,
            cache_dir,
            &SafeUnpackLimits::from_env(),
            manifest
                .as_ref()
                .is_some_and(|manifest| manifest.checkpoint.is_some()),
            false,
        )?;
    }

    if debug {
        eprintln!("debug: extracted assets to {}", cache_dir.display());
    }

    // A sidecar can be any age while the smolvm running it is current, so its
    // manifest is the only thing that says what the agent inside can do.

    // Layer order from the sidecar manifest (bottom→top). Best-effort: if the
    // manifest can't be read the agent falls back to a name sort.
    let layer_order = manifest
        .as_ref()
        .map(|m| {
            m.assets
                .layers
                .iter()
                .filter_map(|l| layer_id_from_asset_path(&l.path))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // What the agent that boots this pack can do decides how its layers are
    // presented; that is the packed agent unless the caller boots its own.
    let pack_version =
        agent_version.or_else(|| manifest.as_ref().map(|m| m.smolvm_version.as_str()));
    let host_layers =
        has_layer_tars(cache_dir) && host_layers_via_override_stat(pack_version, cache_dir);
    let guest_unpacks_layers =
        !host_layers && pack_version.is_some_and(packed_agent_unpacks_staged_layers);
    if !host_layers
        && !guest_unpacks_layers
        && !host_unpack_preserves_ownership()
        && !host_copies_need_owner_record(cache_dir)
        && has_layer_tars(cache_dir)
    {
        // Extracting here is what every smolvm did before staging existed, so
        // the pack runs exactly as it always has. Say why anyway: the ownership
        // this loses is silent at extraction time and only shows up later as a
        // service that cannot read its own data directory.
        eprintln!(
            "warning: this pack was built by smolvm {}, whose in-guest agent cannot unpack \
             staged layers; extracting them on the host instead.\n\
             warning: {}.\n\
             warning: re-pack with smolvm {}.{}.{} or later to restore the image's \
             ownership. A pack this old cannot carry it, so re-packing is the only fix \
             -- see docs/pack-layer-ownership.md and smol-machines/smolvm#1095.",
            pack_version
                .filter(|v| !v.is_empty())
                .unwrap_or("an unknown version"),
            how_host_unpack_loses_ownership(),
            MIN_STAGED_LAYERS_VERSION.0,
            MIN_STAGED_LAYERS_VERSION.1,
            MIN_STAGED_LAYERS_VERSION.2,
        );
    }

    post_process_extraction(
        cache_dir,
        &layer_order,
        guest_unpacks_layers,
        debug,
        host_layers,
    )?;
    if let Some(slot) = digest_out {
        *slot = sidecar_file.finish()?;
    }
    Ok(())
}

/// Extract assets from a packed binary to the cache directory.
///
/// Supports both sidecar mode (assets_offset == 0) and embedded mode.
/// This is used by the stub executable.
pub fn extract_from_binary(
    exe_path: &Path,
    cache_dir: &Path,
    footer: &PackFooter,
    debug: bool,
) -> std::io::Result<()> {
    fs::create_dir_all(cache_dir)?;

    if is_sidecar_mode(footer) {
        let sidecar = sidecar_path_for(exe_path);
        extract_sidecar_into_pack_cache(&sidecar, cache_dir, footer, false, debug)
    } else {
        // Embedded mode: read compressed assets from the executable
        let mut exe_file = File::open(exe_path)?;
        exe_file.seek(SeekFrom::Start(footer.assets_offset))?;

        if debug {
            eprintln!(
                "debug: reading {} bytes of compressed assets from offset {}",
                footer.assets_size, footer.assets_offset
            );
        }

        let limited_reader = (&mut exe_file).take(footer.assets_size);

        let decoder = zstd::stream::Decoder::new(limited_reader)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut archive = crate::meta_guard::guarded_archive(decoder);
        safe_unpack(&mut archive, cache_dir)?;

        if debug {
            eprintln!("debug: extracted assets to {}", cache_dir.display());
        }

        // Embedded self-exec stub: no separate sidecar manifest to source layer
        // order from here, so let the agent fall back to a name sort. The stub
        // and the agent it carries were built by the same release, so staging
        // can never outrun the agent the way a sidecar from another version can.
        post_process_extraction(cache_dir, &[], true, debug, false)?;
        Ok(())
    }
}

/// Extract assets from a memory pointer (for Mach-O section mode on macOS).
///
/// # Safety
///
/// `assets_ptr` must point to a valid, readable memory region of at least
/// `assets_size` bytes that remains valid for the duration of the call.
#[cfg(target_os = "macos")]
pub unsafe fn extract_from_section(
    cache_dir: &Path,
    assets_ptr: *const u8,
    assets_size: usize,
    debug: bool,
) -> std::io::Result<()> {
    fs::create_dir_all(cache_dir)?;

    if debug {
        eprintln!(
            "debug: extracting {} bytes of compressed assets from section",
            assets_size
        );
    }

    let assets_slice = unsafe { std::slice::from_raw_parts(assets_ptr, assets_size) };
    let cursor = std::io::Cursor::new(assets_slice);

    let decoder = zstd::stream::Decoder::new(cursor)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let mut archive = crate::meta_guard::guarded_archive(decoder);
    safe_unpack(&mut archive, cache_dir)?;

    if debug {
        eprintln!("debug: extracted assets to {}", cache_dir.display());
    }

    // Mach-O section self-exec stub: same as embedded mode — name-sort fallback,
    // and likewise self-consistent on staging.
    post_process_extraction(cache_dir, &[], true, debug, false)?;
    Ok(())
}

/// Suffix of a directory that an extraction is still writing into.
///
/// A tar is never unpacked straight into its final directory. It goes into
/// `<final>.partial`, and only a complete, verified unpack is renamed into
/// place. That makes "the final directory exists" a proof of completeness
/// rather than a hint: an extraction cut short by a full disk, a crash or a
/// kill leaves a `.partial` behind, which the next attempt discards, and
/// nothing that enumerates layers can pick up a half-written tree, because
/// the half-written tree never carries a layer's name. Both this crate and
/// the guest agent skip directories with this suffix when enumerating layers.
pub const PARTIAL_DIR_SUFFIX: &str = ".partial";

/// Whether a directory name is an in-progress extraction rather than a layer.
pub fn is_partial_dir_name(name: &str) -> bool {
    name.ends_with(PARTIAL_DIR_SUFFIX)
}

fn partial_dir_for(final_dir: &Path) -> std::io::Result<PathBuf> {
    let name = final_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("cannot stage extraction for {}", final_dir.display()),
            )
        })?;
    Ok(final_dir.with_file_name(format!("{name}{PARTIAL_DIR_SUFFIX}")))
}

/// Unpack `tar` so that `final_dir` exists only once it holds the whole
/// archive.
///
/// The archive is written to a sibling `.partial` directory (always started
/// from empty, so a leftover from an earlier failed attempt is never built
/// on) and renamed into place when the unpack finishes; the rename is atomic
/// on the same filesystem, which a sibling guarantees. A `final_dir` that
/// already exists is complete by construction and is left alone. On any
/// failure the staging directory is removed on a best-effort basis and the
/// error is returned, so the caller cannot mistake the attempt for a success.
fn materialize_tar_dir(
    tar: &Path,
    final_dir: &Path,
    debug: bool,
    owner_xattr: bool,
    translate_whiteouts: bool,
) -> std::io::Result<Option<UnpackReport>> {
    if final_dir.is_dir() {
        return Ok(None);
    }
    let staging = partial_dir_for(final_dir)?;
    if staging.exists() {
        if debug {
            eprintln!(
                "debug: discarding incomplete extraction {}",
                staging.display()
            );
        }
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;
    let unpacked = (|| {
        let tar_file = File::open(tar)?;
        let mut archive = crate::meta_guard::guarded_archive(tar_file);
        safe_unpack_skipping(
            &mut archive,
            &staging,
            &SafeUnpackLimits::from_env(),
            false,
            owner_xattr,
            translate_whiteouts,
            true,
            final_dir.ends_with(CARRIED_AGENT_ROOTFS_DIR),
            &[],
            &[],
        )
    })();
    let report = match unpacked {
        Ok(report) => report,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "extracting {} into {} failed, nothing was kept: {}",
                    tar.display(),
                    final_dir.display(),
                    e
                ),
            ));
        }
    };
    fs::rename(&staging, final_dir)?;
    Ok(Some(report))
}

/// Bytes a non-root user can still write on the filesystem holding `path`.
#[cfg(unix)]
fn available_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is a
    // properly sized, writable statvfs buffer for the duration of the call.
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

/// Bytes the calling user can still write on the volume holding `path`.
#[cfg(windows)]
fn available_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available: u64 = 0;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call,
    // `available` is a writable u64, and the two totals are optional (null).
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(available)
}

/// Refuse to start an extraction that cannot fit, naming the shortfall.
///
/// Running out of room part-way through is recoverable now that extraction
/// is transactional, but it is still a slow, confusing way to learn that the
/// disk is full. Check up front so the user sees one clear number instead.
fn preflight_free_space(dest: &Path, needed: u64, what: &str) -> std::io::Result<()> {
    let available = available_bytes(dest)?;
    if needed > available {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            format!(
                "not enough free disk to extract {what}: it needs {:.1} GB but only \
                 {:.1} GB is free on {}. Free some space and start again.",
                needed as f64 / 1e9,
                available as f64 / 1e9,
                dest.display()
            ),
        ));
    }
    Ok(())
}

/// Name of the index file written into the extracted-layers dir recording the
/// layers in OCI order (bottom-most first), one short layer id per line. The
/// guest agent honors it when stacking overlayfs lowerdirs; without it, layers
/// (which are named by content digest) sort arbitrarily and a multi-layer pack
/// can be mis-stacked. Must match the agent's `LAYER_ORDER_FILE`.
const LAYER_ORDER_FILE: &str = "layer-order";

/// Layer id used as the on-disk layer dir name, derived from the manifest asset
/// path stem so old short paths and new full-digest paths both preserve order.
fn layer_id_from_asset_path(path: &str) -> Option<String> {
    let rel = Path::new(path);
    (!rel.is_absolute())
        .then_some(rel)?
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Post-process extracted assets: unpack agent rootfs, OCI layers, fix
/// permissions, and (when `layer_order` is non-empty) write the layer-order
/// index so the guest stacks the layers in true OCI order rather than by their
/// content-addressed names. `layer_order` is the short layer ids bottom→top.
/// Make a pack's `layers` directory root's and 0755, as `agent-rootfs` is.
///
/// It is packaging, not a guest file: the host and the VMM, which runs as the
/// machine's own uid, walk through it to the layers. The assets archive still
/// carries the builder's owner and mode for it, and those now land on disk, so
/// a pack built under umask 077 (`layers/` 0700, owned by the builder's uid)
/// left the VMM unable to reach any layer: every start of such a pack failed
/// with EACCES right after the agent came up. Only the directory itself
/// changes; what is inside each layer keeps its archived owner and mode. A
/// symlink in its place is left alone.
fn open_layers_container(layers_dir: &Path) {
    if fs::symlink_metadata(layers_dir).is_ok_and(|m| m.is_dir()) {
        set_owner(layers_dir, 0, 0);
        set_mode(layers_dir, 0o755);
    }
}

fn post_process_extraction(
    cache_dir: &Path,
    layer_order: &[String],
    guest_unpacks_layers: bool,
    debug: bool,
    owner_xattr: bool,
) -> std::io::Result<()> {
    // Extract agent-rootfs.tar to agent-rootfs directory
    let rootfs_tar = cache_dir.join("agent-rootfs.tar");
    let rootfs_dir = cache_dir.join("agent-rootfs");
    if rootfs_tar.exists() {
        if debug && !rootfs_dir.exists() {
            eprintln!("debug: extracting agent-rootfs.tar...");
        }
        materialize_tar_dir(&rootfs_tar, &rootfs_dir, debug, false, true)?;
    }

    // Extract OCI layer tars to layers/{digest}/ directories.
    //
    // On macOS, the default APFS filesystem is case-insensitive. Linux OCI
    // layers may contain paths that differ only in case (e.g., "gdebi" script
    // and "GDebi/" directory). Extracting these onto case-insensitive APFS
    // would silently lose files. Since the extracted directories are mounted
    // into the guest via virtiofs as overlayfs lowerdirs, any missing files
    // would corrupt the packed image.
    //
    // To preserve all paths faithfully, we extract layers into a case-sensitive
    // APFS sparse disk image on macOS. The image is persisted in the cache and
    // re-mounted on subsequent runs.
    let layers_dir = cache_dir.join("layers");
    open_layers_container(&layers_dir);
    if layers_dir.exists() && !host_unpack_preserves_ownership() && guest_unpacks_layers {
        // This host cannot reproduce the archived uid/gid (see
        // `host_unpack_preserves_ownership`), so leave the tars staged and let
        // the guest agent unpack them, where it is root on every host OS.
        // Only the stacking order has to be recorded here, against the tars.
        if debug {
            eprintln!("debug: staging OCI layers for in-guest extraction...");
        }
        if !layer_order.is_empty() {
            let lines: Vec<&str> = layer_order
                .iter()
                .filter(|id| layers_dir.join(format!("{id}.tar")).is_file())
                .map(String::as_str)
                .collect();
            if !lines.is_empty() {
                fs::write(layers_dir.join(LAYER_ORDER_FILE), lines.join("\n"))?;
            }
        }
    } else if layers_dir.exists() {
        if debug {
            eprintln!("debug: extracting OCI layers...");
        }
        // On macOS, extract into a case-sensitive volume to preserve Linux
        // paths that differ only in case. On Linux (ext4/xfs), the layers
        // dir is already case-sensitive. If the volume can't be created on
        // macOS, fail rather than silently corrupting case-colliding paths.
        let extract_dir = extraction_layers_dir(cache_dir, debug)?;
        // The layout the pack's agent reads decides how whiteouts are written,
        // but not who owns the host copies: under the per-VM uid drop an
        // older-layout unpack still leaves them to root and records the
        // archived owners in the override xattr (see [`OWNER_XATTR_MARKER`]).
        let record_owners = owner_xattr || host_copies_need_owner_record(cache_dir);

        // Only the tars whose layer is not already in place still cost disk.
        // A tar's size is a faithful upper bound on the tree it unpacks to.
        let mut pending: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut needed = 0u64;
        let mut layer_tars = 0usize;
        for entry in fs::read_dir(&layers_dir)? {
            let path = entry?.path();
            if !path.extension().is_some_and(|ext| ext == "tar") {
                continue;
            }
            layer_tars += 1;
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            let layer_dir = extract_dir.join(&*stem);
            if !layer_dir.is_dir() {
                needed = needed.saturating_add(fs::metadata(&path)?.len());
                pending.push((path, layer_dir));
            }
        }
        if !pending.is_empty() {
            // Each tar is unpacked under a budget of its own, so the byte limit
            // has to hold for them together as well. The assets archive was
            // charged for what it stores, but a hard link there stores nothing
            // and still names the tar it points at as one more layer to unpack
            // in full: one small pack could write any multiple of the limit.
            let limit = max_extract_total_bytes();
            if needed > limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("the packed image layers exceed max total size ({limit} bytes)"),
                ));
            }
            preflight_free_space(&extract_dir, needed, "the packed image layers")?;
        }
        for (tar, layer_dir) in &pending {
            if debug {
                eprintln!(
                    "debug: extracting layer {}...",
                    layer_dir.file_name().unwrap_or_default().to_string_lossy()
                );
            }
            if let Some(report) = materialize_tar_dir(
                tar,
                layer_dir,
                debug,
                record_owners,
                owner_xattr && layer_tars > 1,
            )? {
                if debug && report.skipped > 0 {
                    eprintln!(
                        "debug: layer {}: {} entries the host could not represent were skipped",
                        layer_dir.file_name().unwrap_or_default().to_string_lossy(),
                        report.skipped
                    );
                }
            }
        }

        if owner_xattr {
            fs::write(extract_dir.join(OPAQUE_XATTR_MARKER), "user\n")?;
            crate::beneath::write(cache_dir, &[HOST_LAYER_OWNERS_MARKER], b"")?;
            crate::beneath::write(cache_dir, &[HOST_LAYER_SYMLINKS_MARKER], b"")?;
            crate::beneath::write(cache_dir, &[HOST_LAYERS_MARKER], b"")?;
        } else if record_owners && layer_tars > 0 && pending.len() == layer_tars {
            // Every layer was unpacked just now with its owners recorded. A
            // layer already in place predates this and is left to the repair.
            fs::write(extract_dir.join(OWNER_XATTR_MARKER), "")?;
        }
        // Record the manifest's layer order so the guest stacks overlayfs
        // lowerdirs correctly (layer dirs are named by digest and don't sort
        // into stack order). Only ids backed by an extracted dir are written.
        if !layer_order.is_empty() {
            let lines: Vec<&str> = layer_order
                .iter()
                .filter(|id| extract_dir.join(id).is_dir())
                .map(String::as_str)
                .collect();
            if !lines.is_empty() {
                fs::write(extract_dir.join(LAYER_ORDER_FILE), lines.join("\n"))?;
                // Re-export stages the retained tars from the pack root, not
                // the macOS case-sensitive volume. Keep its order there too.
                if extract_dir != layers_dir {
                    fs::write(layers_dir.join(LAYER_ORDER_FILE), lines.join("\n"))?;
                }
            }
        }
    }

    // Make libraries executable (they need to be loadable).
    let lib_dir = cache_dir.join("lib");
    if lib_dir.exists() {
        #[cfg(unix)]
        {
            for entry in fs::read_dir(&lib_dir)? {
                let entry = entry?;
                let path = entry.path();
                // the library itself, never what a link in its place names
                if entry.file_type()?.is_file() {
                    #[cfg(target_os = "linux")]
                    crate::beneath::set_mode(&path, 0o755)?;
                    #[cfg(not(target_os = "linux"))]
                    {
                        let mut perms = fs::symlink_metadata(&path)?.permissions();
                        perms.set_mode(0o755);
                        fs::set_permissions(&path, perms)?;
                    }
                }
            }
        }
    }

    // Write marker file, last: a step that fails above (a pack whose `lib` is
    // not a directory) must not leave an entry that claims to be whole.
    crate::beneath::write(cache_dir, &[EXTRACTION_MARKER], b"")?;

    Ok(())
}

// =============================================================================
// Case-sensitive layer extraction (macOS)
//
// On macOS, default APFS is case-insensitive. Linux OCI layers may contain
// paths that differ only in case (e.g., `gdebi` vs `GDebi/`). Extracting
// onto case-insensitive APFS silently drops one variant, corrupting the
// packed image.
//
// We extract layers into a case-sensitive APFS sparse disk image. The image
// lives in the cache directory and is mounted on demand. Because the cache
// is shared across concurrent runs of the same packed artifact, we use a
// lease-file protocol to coordinate mount/unmount:
//
//   cache_dir/layers-cs.sparseimage   — persisted sparse image
//   cache_dir/layers-cs/              — mount point
//   cache_dir/leases/<pid>            — one file per active user
//   cache_dir/leases.lock             — flock for lease operations
//
// Acquire: lock → gc stale leases → ensure mounted → write lease → unlock
// Release: lock → remove lease → if no leases remain, detach → unlock
// =============================================================================

/// Name of the sparse disk image used for case-sensitive layer extraction.
#[cfg(target_os = "macos")]
const CS_IMAGE_NAME: &str = "layers-cs.sparseimage";

/// Subdirectory name for the case-sensitive mount point.
#[cfg(target_os = "macos")]
const CS_MOUNT_DIR: &str = "layers-cs";

/// Subdirectory for lease files.
#[cfg(target_os = "macos")]
const LEASES_DIR: &str = "leases";

/// Lock file for lease coordination.
#[cfg(target_os = "macos")]
const LEASES_LOCK: &str = "leases.lock";

/// A lease on the case-sensitive layers volume. On macOS, this ensures the
/// APFS sparse image is mounted while any lease exists, and detaches it
/// when the last lease is released. On Linux, this is a no-op wrapper.
///
/// Implements `Drop` so all `?` error paths release the lease automatically.
pub struct LayersVolumeLease {
    /// Path to the layers directory (case-sensitive mount on macOS, or
    /// `cache_dir/layers` on Linux).
    pub path: PathBuf,
    /// Cache directory this lease belongs to (needed for cleanup on drop).
    #[cfg(target_os = "macos")]
    cache_dir: PathBuf,
}

impl Drop for LayersVolumeLease {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            release_lease(&self.cache_dir);
        }
    }
}

/// Acquire a lease on the case-sensitive layers volume.
///
/// On macOS: creates the sparse image if needed, mounts it, writes a
/// per-PID lease file. The volume stays mounted until the last lease is
/// released. Returns a `LayersVolumeLease` whose `Drop` releases the lease.
///
/// On Linux: returns the `cache_dir/layers` path directly (no-op).
///
/// Called by `post_process_extraction` during first-time extraction and by
/// `pack_run` before launching the VM.
pub fn acquire_layers_lease(cache_dir: &Path, debug: bool) -> std::io::Result<LayersVolumeLease> {
    #[cfg(target_os = "macos")]
    {
        // The case-sensitive volume only ever holds HOST-extracted layers.
        // When the host stages tars for in-guest extraction instead (see
        // `host_unpack_preserves_ownership`), the tars live in
        // `cache_dir/layers` and the volume was never created — returning it
        // here would hand the guest an empty directory. An existing sparse
        // image still wins, so packs extracted by an earlier version (or by a
        // root run) keep mounting the volume they were extracted into.
        let image_path = cache_dir.join(CS_IMAGE_NAME);
        if image_path.exists() || (host_unpack_preserves_ownership() && has_layer_tars(cache_dir)) {
            // Case-sensitive volume is required on macOS to preserve Linux
            // paths faithfully. Fail if it can't be acquired rather than
            // silently falling back to case-insensitive extraction.
            let path = acquire_lease(cache_dir, debug)?;
            return Ok(LayersVolumeLease {
                path,
                cache_dir: cache_dir.to_path_buf(),
            });
        }
    }

    let _ = debug;
    Ok(LayersVolumeLease {
        path: cache_dir.join("layers"),
        #[cfg(target_os = "macos")]
        cache_dir: cache_dir.to_path_buf(),
    })
}

/// Acquire a persistent daemon lease that survives process exit.
///
/// Unlike `acquire_layers_lease` (RAII, released on Drop), this creates a
/// lease file named `daemon` that persists until explicitly released by
/// `release_daemon_lease`. The daemon child PID is recorded in the file
/// so stale daemon leases can be garbage-collected.
///
/// On Linux this is a no-op that returns the layers path.
pub fn acquire_daemon_lease(
    cache_dir: &Path,
    daemon_pid: i32,
    debug: bool,
) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        // Same gate as `acquire_layers_lease`: staged tars are shared to the
        // guest from `cache_dir/layers` directly, so the case-sensitive volume
        // is only in play when the host extracted into it.
        let image_path = cache_dir.join(CS_IMAGE_NAME);
        if image_path.exists() || (host_unpack_preserves_ownership() && has_layer_tars(cache_dir)) {
            let leases_dir = cache_dir.join(LEASES_DIR);
            fs::create_dir_all(&leases_dir)?;
            let lock = lock_leases(cache_dir)?;
            gc_stale_leases(&leases_dir);
            ensure_cs_volume_mounted(cache_dir, debug)?;
            fs::write(leases_dir.join("daemon"), format!("{}", daemon_pid))?;
            drop(lock);
            return Ok(cache_dir.join(CS_MOUNT_DIR));
        }
    }

    let _ = (daemon_pid, debug);
    Ok(cache_dir.join("layers"))
}

/// Release the persistent daemon lease and detach if no leases remain.
///
/// Called from `daemon_stop()` after the VM process has been terminated.
pub fn release_daemon_lease(cache_dir: &Path) {
    #[cfg(target_os = "macos")]
    {
        let leases_dir = cache_dir.join(LEASES_DIR);
        let daemon_lease = leases_dir.join("daemon");
        if !daemon_lease.exists() {
            return;
        }

        let Ok(lock) = lock_leases(cache_dir) else {
            let _ = fs::remove_file(&daemon_lease);
            return;
        };

        let _ = fs::remove_file(&daemon_lease);
        gc_stale_leases(&leases_dir);
        detach_if_unused(cache_dir);
        drop(lock);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = cache_dir;
    }
}

/// Check whether any active leases exist for this cache directory: an in-use
/// lease beside it ([`mark_in_use`], [`mark_daemon_in_use`]) or, on macOS, a
/// lease on its layers volume.
///
/// Used by `pack prune` to skip in-use caches. Garbage-collects stale
/// leases first (dead PIDs, dead daemon processes).
pub fn has_active_leases(cache_dir: &Path) -> bool {
    if has_live_in_use_lease(cache_dir) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        let leases_dir = cache_dir.join(LEASES_DIR);
        if !leases_dir.exists() {
            return false;
        }

        let Ok(lock) = lock_leases(cache_dir) else {
            return false;
        };
        gc_stale_leases(&leases_dir);
        let active = count_leases(&leases_dir);
        drop(lock);
        active > 0
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = cache_dir;
        false
    }
}

// =============================================================================
// In-use leases on pack cache entries
//
// A process booting from an entry of a size-capped cache holds a lease file
// beside it, `<entry>.lease-<pid>`, or for a `pack start` machine
// `<entry>.lease-daemon` holding the VM process's PID. They are files beside
// the entry, not in it, so the listings of the cache skip them and an
// extraction never clears them. Eviction and `pack prune` skip an entry with a
// live lease, and decide and delete under the entry's extraction lock
// (`<entry>.lock`). A run takes its lease before it takes that lock to extract
// or reuse the entry, so a run that starts during an eviction waits for it and
// then extracts again instead of booting a deleted tree.
// =============================================================================

const IN_USE_LEASE: &str = ".lease-";
const DAEMON_LEASE_NAME: &str = "daemon";

fn in_use_lease_path(entry: &Path, holder: &str) -> std::io::Result<PathBuf> {
    let name = entry.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("cache entry has no name: {}", entry.display()),
        )
    })?;
    let mut lease = name.to_os_string();
    lease.push(IN_USE_LEASE);
    lease.push(holder);
    Ok(entry.with_file_name(lease))
}

/// This process's in-use lease on a pack cache entry; dropping it releases it.
/// `std::process::exit` skips destructors, so drop it before exiting.
#[must_use = "the entry is only protected while the lease is held"]
pub struct PackInUse {
    path: PathBuf,
}

impl Drop for PackInUse {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Mark a pack cache entry in use by this process, before extracting or
/// reusing it, so no eviction or prune deletes it until the lease drops.
pub fn mark_in_use(entry: &Path) -> std::io::Result<PackInUse> {
    let path = in_use_lease_path(entry, &std::process::id().to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, "")?;
    Ok(PackInUse { path })
}

/// Mark a pack cache entry in use by a `pack start` VM process that outlives
/// this one, until [`clear_daemon_in_use`] or the process exits.
pub fn mark_daemon_in_use(entry: &Path, pid: u32) -> std::io::Result<()> {
    fs::write(
        in_use_lease_path(entry, DAEMON_LEASE_NAME)?,
        pid.to_string(),
    )
}

/// Release a `pack start` VM's lease once it has stopped.
pub fn clear_daemon_in_use(entry: &Path) {
    if let Ok(path) = in_use_lease_path(entry, DAEMON_LEASE_NAME) {
        let _ = fs::remove_file(path);
    }
}

/// Whether a live process holds an in-use lease on `entry`, removing the
/// leases of processes that have exited. A lease whose holder cannot be read
/// counts as live: keeping an entry is safe, deleting one in use is not.
fn has_live_in_use_lease(entry: &Path) -> bool {
    let (Some(parent), Some(name)) = (entry.parent(), entry.file_name()) else {
        return false;
    };
    let mut prefix = name.to_os_string();
    prefix.push(IN_USE_LEASE);
    let prefix = prefix.to_string_lossy().into_owned();
    let Ok(read_dir) = fs::read_dir(parent) else {
        return false;
    };
    let mut live = false;
    for lease in read_dir.flatten() {
        let file_name = lease.file_name();
        let Some(holder) = file_name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        let pid = if holder == DAEMON_LEASE_NAME {
            fs::read_to_string(lease.path())
                .ok()
                .and_then(|pid| pid.trim().parse::<u32>().ok())
        } else {
            holder.parse::<u32>().ok()
        };
        match pid {
            Some(pid) if !process_alive(pid) => {
                let _ = fs::remove_file(lease.path());
            }
            _ => live = true,
        }
    }
    live
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return true;
    };
    if pid <= 0 {
        return true;
    }
    // SAFETY: signal 0 only checks that the process exists.
    let exists = unsafe { libc::kill(pid, 0) } == 0;
    exists || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: the handle is checked before use and closed once.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok == 0 || code == STILL_ACTIVE as u32
    }
}

/// Take the advisory lock on `lock_file` if no one holds it, without waiting.
#[cfg(unix)]
fn try_lock_file_exclusive(lock_file: &fs::File) -> std::io::Result<bool> {
    // SAFETY: flock on a file descriptor this `File` owns.
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn try_lock_file_exclusive(lock_file: &fs::File) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = lock_file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: a zeroed OVERLAPPED locks from offset 0 on a handle this `File` owns.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ret != 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Delete a pack cache entry unless a process is using or extracting it.
/// Returns whether it was removed.
///
/// The entry's extraction lock is held across the lease check and the
/// removal, and its lock file is kept: removing it would let a later run lock
/// a new file while a waiter still holds the old one.
pub fn remove_unused_cache_entry(entry: &Path) -> std::io::Result<bool> {
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(entry.with_extension("lock"))?;
    if !try_lock_file_exclusive(&lock_file)? || has_active_leases(entry) {
        return Ok(false);
    }
    force_detach_layers_volume(entry);
    invalidate_extraction(entry)?;
    fs::remove_dir_all(entry)?;
    Ok(true)
}

/// Move this process's lease on a named machine's layers volume (`mount` is
/// the path [`acquire_layers_lease`] returned) to the VMM that uses it, so the
/// lease ends with the VM. A long-lived launcher such as `smolvm serve` would
/// otherwise keep it live forever, and [`release_unused_machine_layers_volume`]
/// would never see the volume as free. Standalone packs keep their own leases.
pub fn hand_machine_layers_lease_to(mount: &Path, pid: i32) {
    #[cfg(target_os = "macos")]
    {
        if mount.file_name().is_none_or(|name| name != CS_MOUNT_DIR) {
            return;
        }
        let Some(cache_dir) = mount.parent() else {
            return;
        };
        if !is_machine_layers_cache(cache_dir) {
            return;
        }
        let Ok(lock) = lock_leases(cache_dir) else {
            return;
        };
        let leases_dir = cache_dir.join(LEASES_DIR);
        if fs::write(leases_dir.join(pid.to_string()), "").is_ok() {
            let _ = fs::remove_file(leases_dir.join(std::process::id().to_string()));
        }
        drop(lock);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (mount, pid);
    }
}

/// Detach a stopped named machine's layers volume once its last fork child is
/// gone. The caller has checked that the owning VMM is not alive; this keeps
/// the volume when a live process holds a lease (a start is mid-launch) or a
/// child still links to it. Holding the lease lock across the check and the
/// detach keeps a concurrent acquire from mounting in between.
pub fn release_unused_machine_layers_volume(cache_dir: &Path) {
    #[cfg(target_os = "macos")]
    {
        if !cache_dir.join(LEASES_LOCK).exists() {
            return;
        }
        let Ok(lock) = lock_leases(cache_dir) else {
            return;
        };
        let leases_dir = cache_dir.join(LEASES_DIR);
        gc_stale_leases(&leases_dir);
        if count_leases(&leases_dir) == 0 {
            force_detach_layers_volume(cache_dir);
        }
        drop(lock);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = cache_dir;
    }
}

/// Force-detach and clean up all leases for a cache directory.
///
/// Used by `--force-extract` before clearing the cache. NOT used by normal
/// `pack prune` — prune should check `has_active_leases` first and skip
/// active caches.
///
/// A named machine's volume is also shared by its fork children. Their pack
/// symlinks pin it until the children are deleted, even if the source stops.
/// Once those references are gone, stopping/deleting the source reclaims it,
/// and so does deleting the last child of a stopped source
/// ([`release_unused_machine_layers_volume`]).
pub fn force_detach_layers_volume(cache_dir: &Path) {
    // A fork clone's cache dir is a symlink to its golden's — the clone doesn't
    // own the volume or the leases behind it, so detaching through the link
    // would rip the layers out from under the frozen golden and its siblings.
    if cache_dir
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let mount_point = cache_dir.join(CS_MOUNT_DIR);
        if mount_point.exists() && is_mount_point(&mount_point) {
            match machine_layers_have_dependents(cache_dir) {
                Ok(true) => return,
                Err(error) => {
                    // An unreadable ownership inventory is not permission to
                    // tear a filesystem out from under a possible live child.
                    eprintln!(
                        "warning: retaining layers volume {}: {error}",
                        cache_dir.display()
                    );
                    return;
                }
                Ok(false) => {}
            }
            let _ = std::process::Command::new("hdiutil")
                .args(["detach", "-quiet", "-force"])
                .arg(&mount_point)
                .output();
        }
        // Remove all lease files.
        let _ = fs::remove_dir_all(cache_dir.join(LEASES_DIR));
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = cache_dir;
    }
}

/// Mount the case-sensitive volume (if needed) and return the extraction
/// directory. Called during initial extraction (already under flock — no
/// lease needed). For runtime use, call `acquire_layers_lease()` instead.
fn extraction_layers_dir(cache_dir: &Path, debug: bool) -> std::io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        ensure_cs_volume_mounted(cache_dir, debug)?;
        Ok(cache_dir.join(CS_MOUNT_DIR))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = debug;
        Ok(cache_dir.join("layers"))
    }
}

// --- macOS-only implementation details ---

/// Whether the cache holds layer tars the host has not unpacked.
fn has_layer_tars(cache_dir: &Path) -> bool {
    let layers_dir = cache_dir.join("layers");
    layers_dir.exists()
        && fs::read_dir(&layers_dir)
            .ok()
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .any(|e| e.path().extension().is_some_and(|ext| ext == "tar"))
            })
            .unwrap_or(false)
}

/// Sum the sizes of all `.tar` files in a directory.
#[cfg(target_os = "macos")]
fn sum_tar_sizes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let layers: u64 = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "tar"))
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum();
    // The guest reads the workspace archive from the same mounted volume.
    let workspace = dir
        .join(crate::assets::WORKSPACE_SEED_DIR)
        .join(crate::assets::WORKSPACE_SEED_FILE);
    layers.saturating_add(fs::metadata(workspace).map(|m| m.len()).unwrap_or(0))
}

/// Keep the workspace archive beside the layers the guest actually mounts.
/// On macOS that directory is a separate case-sensitive volume, not `layers/`.
/// Called on cache hits too, to repair packs extracted before this was copied.
#[cfg(any(target_os = "macos", test))]
fn materialize_workspace_seed(cache_dir: &Path, mounted_layers: &Path) -> std::io::Result<()> {
    use crate::assets::{WORKSPACE_SEED_DIR, WORKSPACE_SEED_FILE};

    let source_dir = cache_dir.join("layers").join(WORKSPACE_SEED_DIR);
    match fs::symlink_metadata(&source_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::other(
                "workspace seed directory is not a directory",
            ))
        }
    }
    let source = source_dir.join(WORKSPACE_SEED_FILE);
    let metadata = fs::symlink_metadata(&source)?;
    if !metadata.is_file() {
        return Err(std::io::Error::other(
            "workspace seed is not a regular file",
        ));
    }
    if cache_dir
        .join("layers")
        .join(format!("{WORKSPACE_SEED_DIR}.tar"))
        .exists()
    {
        return Err(std::io::Error::other(
            "workspace seed conflicts with an image layer",
        ));
    }
    let destination_dir = mounted_layers.join(WORKSPACE_SEED_DIR);
    match fs::create_dir(&destination_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(&destination_dir)?.is_dir() {
                return Err(std::io::Error::other(
                    "mounted workspace seed directory is not a directory",
                ));
            }
        }
        Err(error) => return Err(error),
    }
    let destination = destination_dir.join(WORKSPACE_SEED_FILE);
    match fs::symlink_metadata(&destination) {
        // Artifact caches are immutable; an already published archive is reused.
        Ok(existing) if existing.is_file() && existing.len() == metadata.len() => return Ok(()),
        Ok(existing) if !existing.is_file() => {
            return Err(std::io::Error::other(
                "mounted workspace seed is not a regular file",
            ));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    preflight_free_space(mounted_layers, metadata.len(), "the packed workspace")?;
    let mut input = fs::OpenOptions::new();
    input.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        input.custom_flags(libc::O_NOFOLLOW);
    }
    let mut input = input.open(source)?;
    let mut staged = tempfile::NamedTempFile::new_in(&destination_dir)?;
    if std::io::copy(&mut input, staged.as_file_mut())? != metadata.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "workspace seed changed during copying",
        ));
    }
    staged.as_file().set_permissions(metadata.permissions())?;
    staged.as_file().sync_all()?;
    staged.persist(destination).map_err(|error| error.error)?;
    Ok(())
}

/// Check whether `path` is a mount point by comparing device IDs with parent.
#[cfg(target_os = "macos")]
fn is_mount_point(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(parent_meta) = fs::metadata(path.parent().unwrap_or(Path::new("/"))) else {
        return false;
    };
    meta.dev() != parent_meta.dev()
}

/// Acquire a lease: lock → gc stale leases → ensure mounted → write lease.
#[cfg(target_os = "macos")]
fn acquire_lease(cache_dir: &Path, debug: bool) -> std::io::Result<PathBuf> {
    let mount_point = cache_dir.join(CS_MOUNT_DIR);
    let leases_dir = cache_dir.join(LEASES_DIR);
    fs::create_dir_all(&leases_dir)?;

    let lock = lock_leases(cache_dir)?;

    // Garbage-collect leases from dead processes.
    gc_stale_leases(&leases_dir);

    // Reclaim volumes stranded by runs that were killed before releasing.
    reap_orphan_volumes(cache_dir);

    // Ensure the sparse image exists and is mounted.
    ensure_cs_volume_mounted(cache_dir, debug)?;

    // Write a lease file for this process.
    let lease_path = leases_dir.join(format!("{}", std::process::id()));
    fs::write(&lease_path, "")?;

    drop(lock);
    Ok(mount_point)
}

/// Release a lease: lock → remove lease → if no leases remain, detach.
#[cfg(target_os = "macos")]
fn release_lease(cache_dir: &Path) {
    let leases_dir = cache_dir.join(LEASES_DIR);
    let lease_path = leases_dir.join(format!("{}", std::process::id()));

    let Ok(lock) = lock_leases(cache_dir) else {
        let _ = fs::remove_file(&lease_path);
        return;
    };

    let _ = fs::remove_file(&lease_path);
    gc_stale_leases(&leases_dir);
    detach_if_unused(cache_dir);
    drop(lock);
}

/// Remove lease files whose PID is no longer alive.
///
/// Handles both per-PID leases (named by PID number) and daemon leases
/// (named "daemon", containing the daemon PID as text content).
#[cfg(target_os = "macos")]
fn gc_stale_leases(leases_dir: &Path) {
    let Ok(entries) = fs::read_dir(leases_dir) else {
        return;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if name_str == "daemon" {
            // Daemon lease: PID is stored as file content.
            if let Ok(content) = fs::read_to_string(entry.path()) {
                if let Ok(pid) = content.trim().parse::<i32>() {
                    if unsafe { libc::kill(pid, 0) } != 0 {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        } else if let Ok(pid) = name_str.parse::<i32>() {
            // Per-PID lease: file name is the PID.
            if unsafe { libc::kill(pid, 0) } != 0 {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Count active lease files in the leases directory.
#[cfg(target_os = "macos")]
fn count_leases(leases_dir: &Path) -> usize {
    fs::read_dir(leases_dir)
        .ok()
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(0)
}

/// Detach the case-sensitive volume if no leases remain.
#[cfg(target_os = "macos")]
fn detach_if_unused(cache_dir: &Path) {
    let leases_dir = cache_dir.join(LEASES_DIR);
    if count_leases(&leases_dir) == 0 {
        let mount_point = cache_dir.join(CS_MOUNT_DIR);
        if mount_point.exists() && is_mount_point(&mount_point) {
            let _ = std::process::Command::new("hdiutil")
                .args(["detach", "-quiet"])
                .arg(&mount_point)
                .output();
        }
    }
}

/// Named machines use `<vm-root>/<hash>/pack`; standalone packs use
/// `<pack-root>/<checksum>`. Named volumes outlive the process that mounts them
/// and are reclaimed by machine stop/delete, never by process-lease GC.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn is_machine_layers_cache(cache_dir: &Path) -> bool {
    cache_dir.file_name().is_some_and(|name| name == "pack")
}

/// Fork children link their pack directory to the source (possibly through
/// another child). Keep that immutable volume while any such reference exists.
/// Stopped children count too: liveness lives in machine records, which this
/// crate cannot see, so a link is treated as a possible user. Deleting the last
/// child of a stopped source releases the volume
/// ([`release_unused_machine_layers_volume`]).
#[cfg(any(target_os = "macos", all(test, unix)))]
fn machine_layers_have_dependents(cache_dir: &Path) -> std::io::Result<bool> {
    if !is_machine_layers_cache(cache_dir) {
        return Ok(false);
    }
    let Some(root) = cache_dir.parent().and_then(Path::parent) else {
        return Ok(false);
    };
    let source = fs::canonicalize(cache_dir)?;
    for entry in fs::read_dir(root)? {
        let peer = entry?.path().join("pack");
        let metadata = match peer.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue
            }
            Err(error) => {
                eprintln!(
                    "warning: ignoring unreadable sibling layers reference {}: {error}",
                    peer.display()
                );
                continue;
            }
        };
        if metadata.file_type().is_symlink() {
            match fs::canonicalize(&peer) {
                Ok(target) if target == source => return Ok(true),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    // A malformed peer or a chain exceeding the OS symlink
                    // limit must not pin every unrelated machine's volume.
                    // Valid fork trees retain their direct child reference:
                    // deleting an ancestor while it has children is refused.
                    eprintln!(
                        "warning: ignoring unresolved sibling layers reference {}: {error}",
                        peer.display()
                    );
                }
            }
        }
    }
    Ok(false)
}

/// Standalone sibling caches that may hold a stranded process-owned volume.
/// The start CLI's exit says nothing about a named VMM's liveness. In particular,
/// walking `<vm-root>/<hash>/pack` peers would detach running sibling machines.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn sibling_cache_dirs(cache_dir: &Path) -> Vec<PathBuf> {
    if is_machine_layers_cache(cache_dir) {
        return Vec::new();
    }
    let Some(root) = cache_dir.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p != cache_dir && p.is_dir() && !p.is_symlink())
        .collect()
}

/// Detach case-sensitive volumes stranded by runs that never released.
///
/// A run that is killed (or crashes) skips [`release_lease`], leaving its volume
/// mounted with a lease file whose PID is dead. Its *own* directory self-heals —
/// the next run of that same artifact acquires, GCs the dead lease, and detaches
/// on release. What never heals is an artifact that is not run again: its volume
/// holds a `/dev/diskN` for the life of the login session, and enough of them
/// exhaust the device table. So the sweep is over *siblings*, not self.
///
/// Each peer is locked non-blocking: a directory whose lock is held has a live
/// process inside acquire/release, which by definition is not stranded, and
/// blocking on it would let an unrelated artifact stall this run.
#[cfg(target_os = "macos")]
fn reap_orphan_volumes(cache_dir: &Path) {
    for dir in sibling_cache_dirs(cache_dir) {
        let mount_point = dir.join(CS_MOUNT_DIR);
        if !mount_point.exists() || !is_mount_point(&mount_point) {
            continue;
        }
        let Ok(lock) = try_lock_leases(&dir) else {
            continue;
        };
        gc_stale_leases(&dir.join(LEASES_DIR));
        detach_if_unused(&dir);
        drop(lock);
    }
}

/// Acquire the leases lock, or fail immediately if another process holds it.
#[cfg(target_os = "macos")]
fn try_lock_leases(cache_dir: &Path) -> std::io::Result<File> {
    let lock_path = cache_dir.join(LEASES_LOCK);
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(lock_file)
}

/// Acquire the leases lock (flock-based, like extract_sidecar).
#[cfg(target_os = "macos")]
fn lock_leases(cache_dir: &Path) -> std::io::Result<File> {
    let lock_path = cache_dir.join(LEASES_LOCK);
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(lock_file)
}

/// Create the sparse image if needed and mount it.
#[cfg(target_os = "macos")]
fn ensure_cs_volume_mounted(cache_dir: &Path, debug: bool) -> std::io::Result<()> {
    let image_path = cache_dir.join(CS_IMAGE_NAME);
    let mount_point = cache_dir.join(CS_MOUNT_DIR);

    // Also repair an existing cache while the caller holds the volume lock.
    if mount_point.exists() && is_mount_point(&mount_point) {
        return materialize_workspace_seed(cache_dir, &mount_point);
    }

    // Create the sparse image if it doesn't exist.
    if !image_path.exists() {
        let layers_dir = cache_dir.join("layers");
        let total_tar_bytes = sum_tar_sizes(&layers_dir);
        // 2.5x headroom + 512 MiB for fs metadata, minimum 1 GiB.
        // Sparse format: only written bytes use real disk.
        let size_bytes = std::cmp::max(
            (total_tar_bytes as f64 * 2.5) as u64 + 512 * 1024 * 1024,
            1024 * 1024 * 1024,
        );
        let size_gib = size_bytes / (1024 * 1024 * 1024) + 1;
        let size_arg = format!("{}g", size_gib);

        if debug {
            eprintln!(
                "debug: creating case-sensitive APFS sparse image ({}g from {} bytes of tars)...",
                size_gib, total_tar_bytes
            );
        }
        create_cs_image(&image_path, &size_arg, debug)?;
    }

    // Mount it.
    fs::create_dir_all(&mount_point)?;
    if debug {
        eprintln!(
            "debug: mounting case-sensitive volume at {}",
            mount_point.display()
        );
    }
    let output = std::process::Command::new("hdiutil")
        .args(["attach", "-mountpoint"])
        .arg(&mount_point)
        .args(["-nobrowse", "-noautoopen"])
        .arg(&image_path)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "hdiutil attach failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    materialize_workspace_seed(cache_dir, &mount_point)
}

/// Create the case-sensitive sparse image at `image_path`.
///
/// `hdiutil create` formats a new APFS container every time, which takes about
/// a second when packed layers need host-side extraction. The blank image
/// for each size is cached once and each layers volume gets an APFS clone
/// of it, which attaches as an independent volume. Without a template the
/// image is created directly, as before.
#[cfg(target_os = "macos")]
fn create_cs_image(image_path: &Path, size_arg: &str, debug: bool) -> std::io::Result<()> {
    create_cs_image_with_cache(image_path, size_arg, debug, cs_template_dir().as_deref())
}

#[cfg(target_os = "macos")]
fn create_cs_image_with_cache(
    image_path: &Path,
    size_arg: &str,
    debug: bool,
    cache_dir: Option<&Path>,
) -> std::io::Result<()> {
    if let Some(template) = cache_dir.and_then(|dir| cs_image_template(dir, size_arg, debug)) {
        if clone_file(&template, image_path).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(image_path);
    }
    hdiutil_create_cs_image(image_path, size_arg)
}

/// The blank image of `size_arg` in the shared cache, made on first use.
#[cfg(target_os = "macos")]
fn cs_image_template(dir: &Path, size_arg: &str, debug: bool) -> Option<PathBuf> {
    build_cs_image_template(dir, size_arg, |staging| {
        if debug {
            eprintln!("debug: creating {size_arg} case-sensitive volume template...");
        }
        hdiutil_create_cs_image(staging, size_arg)
    })
    .ok()
}

#[cfg(any(target_os = "macos", test))]
fn build_cs_image_template(
    dir: &Path,
    size_arg: &str,
    build: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<PathBuf> {
    let template = dir.join(format!("{size_arg}.sparseimage"));
    if template.is_file() {
        return Ok(template);
    }
    fs::create_dir_all(dir)?;
    // Each request owns its staging directory, including concurrent calls in
    // the same process. Publish only after hdiutil has finished formatting.
    let staging = tempfile::Builder::new()
        .prefix(".cs-template-")
        .tempdir_in(dir)?;
    let image = staging.path().join("blank.sparseimage");
    build(&image)?;
    fs::rename(&image, &template)?;
    Ok(template)
}

/// Where blank images are kept. Tests use a private directory so they never
/// write into the user's cache.
#[cfg(target_os = "macos")]
fn cs_template_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return Some(
            std::env::temp_dir().join(format!("smolvm-cs-templates-{}", std::process::id())),
        );
    }
    Some(
        smolvm_paths::cache_dir()?
            .join("smolvm")
            .join("cs-volume-templates"),
    )
}

#[cfg(target_os = "macos")]
fn clone_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
    // Safety: both are valid NUL-terminated paths for the duration of the call.
    if unsafe { libc::clonefile(source.as_ptr(), destination.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn hdiutil_create_cs_image(image_path: &Path, size_arg: &str) -> std::io::Result<()> {
    let output = std::process::Command::new("hdiutil")
        .args([
            "create",
            "-size",
            size_arg,
            "-fs",
            "Case-sensitive APFS",
            "-type",
            "SPARSE",
            "-volname",
            "smolvm-layers",
        ])
        .arg(image_path)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "hdiutil create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

/// Marker file indicating libs extraction is complete.
const LIBS_EXTRACTION_MARKER: &str = ".smolvm-libs-extracted";

/// Extract runtime libraries from a packed stub binary.
///
/// Reads the last 32 bytes of the executable looking for a SMOLLIBS footer.
/// If found, extracts the compressed libs bundle to a cache directory and
/// returns the path to the `lib/` directory containing libkrun/libkrunfw.
///
/// Returns `None` if the binary has no embedded libs (e.g., the base smolvm binary).
pub fn extract_libs_from_binary(exe_path: &Path, debug: bool) -> std::io::Result<Option<PathBuf>> {
    use crate::format::{LibsFooter, LIBS_FOOTER_SIZE};

    let mut file = File::open(exe_path)?;
    let file_size = file.metadata()?.len();
    if file_size < LIBS_FOOTER_SIZE as u64 {
        return Ok(None);
    }

    // Read the last 32 bytes
    file.seek(SeekFrom::End(-(LIBS_FOOTER_SIZE as i64)))?;
    let mut footer_buf = [0u8; LIBS_FOOTER_SIZE];
    file.read_exact(&mut footer_buf)?;

    let footer = match LibsFooter::from_bytes(&footer_buf) {
        Ok(f) => f,
        Err(_) => return Ok(None), // No SMOLLIBS footer — no embedded libs
    };

    if debug {
        eprintln!(
            "debug: found SMOLLIBS footer: offset={}, size={}",
            footer.libs_offset, footer.libs_size
        );
    }

    // Cache key: the libs' SHA-256. A CRC-32 key let a packed binary crafted
    // to share another's checksum leave its own libkrun for that one to load.
    file.seek(SeekFrom::Start(footer.libs_offset))?;
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    let mut remaining = footer.libs_size;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let libs_digest = format!("{:x}", hasher.finalize());

    let cache_base = smolvm_paths::cache_dir()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no cache directory"))?;
    let libs_cache_dir = cache_base.join("smolvm-libs").join(libs_digest);
    let lib_dir = libs_cache_dir.join("lib");

    // Acquire exclusive lock to prevent concurrent extraction races.
    if let Some(parent) = libs_cache_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = libs_cache_dir.with_extension("lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;

    lock_file_exclusive(&lock_file)?;

    // Re-check after acquiring lock (another process may have finished)
    if libs_cache_dir.join(LIBS_EXTRACTION_MARKER).exists() {
        if debug {
            eprintln!("debug: libs already extracted at {}", lib_dir.display());
        }
        // Lock released on drop of lock_file
        let _ = lock_file;
        return Ok(Some(lib_dir));
    }

    // Extract
    fs::create_dir_all(&libs_cache_dir)?;
    file.seek(SeekFrom::Start(footer.libs_offset))?;
    let limited_reader = (&mut file).take(footer.libs_size);
    let decoder = zstd::stream::Decoder::new(limited_reader)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut archive = crate::meta_guard::guarded_archive(decoder);
    safe_unpack(&mut archive, &libs_cache_dir)?;

    // Make libs executable
    if lib_dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for entry in fs::read_dir(&lib_dir)? {
                let entry = entry?;
                if entry.path().is_file() {
                    let mut perms = fs::metadata(entry.path())?.permissions();
                    perms.set_mode(0o755);
                    fs::set_permissions(entry.path(), perms)?;
                }
            }
        }
    }

    fs::write(libs_cache_dir.join(LIBS_EXTRACTION_MARKER), "")?;
    // Lock released on drop of lock_file
    let _ = lock_file;

    if debug {
        eprintln!("debug: extracted libs to {}", lib_dir.display());
    }

    Ok(Some(lib_dir))
}

/// Copy `src` to `dst` while preserving holes (sparseness), regardless of the
/// platform or filesystem.
///
/// `std::fs::copy` is *not* reliably hole-preserving. On Linux it prefers
/// `copy_file_range`/`sendfile`, but those fall back to a dense byte-for-byte
/// copy when the source and destination live on different mounts or on a
/// filesystem where the accelerated path isn't available — both common in CI
/// containers and under overlayfs. When that happens, a multi-GiB sparse
/// template (e.g. the 20 GiB `storage-template.ext4`, only ~25 MiB of which is
/// real data) is rehydrated into its full logical size of literal zeros on
/// disk, so two extractions can exhaust the runner and fail with ENOSPC.
///
/// This copy creates the destination as a sparse skeleton (`set_len` to the
/// source's logical size) and then writes only the regions that hold real data,
/// leaving every zero run as a hole. It mirrors the write-side
/// `assets::sparse_copy_overlay`, so behavior is consistent on both ends and on
/// APFS/ext4/xfs/NTFS alike.
///
/// The holes are located by asking the filesystem (`SEEK_DATA`/`SEEK_HOLE`)
/// rather than by reading across them. Reading a hole costs no *disk* I/O — the
/// kernel serves zero pages — but it still costs a syscall and a memory scan per
/// chunk, and that is not free at scale: the 20 GiB `storage-template.ext4`
/// holds ~9 MiB of real data, so a linear scan performed 40,960 read-and-compare
/// iterations to find it and took ~11 s, which landed on the critical path of
/// every packed `run`. Seeking straight between data extents reduces that to a
/// handful of syscalls.
///
/// Used on both ends: the extract/run side here, and the pack-create side in
/// `assets::create_storage_template` when it copies the pre-formatted
/// `storage-template.ext4` into the staging directory.
pub(crate) fn sparse_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut src_file = File::open(src)?;
    let size = src_file.metadata()?.len();

    let mut dst_file = File::create(dst)?;
    // On Windows/NTFS a fresh file is dense: set_len-ing to a large size and then
    // writing chunks at high offsets would allocate the whole gap. Mark it sparse
    // first. Unix filesystems are sparse by default.
    #[cfg(windows)]
    mark_file_sparse(&dst_file)?;
    dst_file.set_len(size)?;

    // Fast path: copy only the extents the filesystem reports as data. Falls
    // through to the scan below on any filesystem that does not implement the
    // SEEK_DATA/SEEK_HOLE extension.
    #[cfg(unix)]
    if copy_data_extents(&mut src_file, &mut dst_file, size)? {
        return Ok(());
    }

    // Portable fallback: read in 512 KiB chunks, writing only chunks that contain
    // a non-zero byte. Zero chunks are skipped, so they stay as holes in `dst`.
    src_file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; 512 * 1024];
    let mut offset: u64 = 0;
    while offset < size {
        let to_read = (size - offset).min(buf.len() as u64) as usize;
        let n = src_file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if !crate::is_zero_filled(chunk) {
            dst_file.seek(SeekFrom::Start(offset))?;
            dst_file.write_all(chunk)?;
        }
        offset += n as u64;
    }

    Ok(())
}

/// Copy just the data extents of `src` into `dst`, skipping holes outright.
///
/// Returns `Ok(false)` — having written nothing — when the filesystem does not
/// support `SEEK_DATA`, so the caller can fall back to scanning. Support is
/// per-filesystem rather than per-OS (APFS, ext4, xfs and btrfs have it; some
/// network and FUSE filesystems do not), which is why this is detected at run
/// time instead of by `cfg`.
#[cfg(unix)]
fn copy_data_extents(src: &mut File, dst: &mut File, size: u64) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd;

    let fd = src.as_raw_fd();
    let seek = |from: u64, whence: libc::c_int| -> Option<i64> {
        let r = unsafe { libc::lseek(fd, from as libc::off_t, whence) };
        if r < 0 {
            None
        } else {
            Some(r as i64)
        }
    };

    // Probe before writing anything: an unsupported filesystem must leave `dst`
    // untouched so the fallback starts from a clean slate. ENXIO means "no data
    // at or after this offset", which for offset 0 is a legitimately empty file.
    if seek(0, libc::SEEK_DATA).is_none() {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENXIO) {
            return Ok(true); // entirely holes — the skeleton is already correct
        }
        return Ok(false);
    }

    let mut buf = vec![0u8; 512 * 1024];
    let mut offset: u64 = 0;
    while offset < size {
        // Start of the next region containing data.
        let Some(data_start) = seek(offset, libc::SEEK_DATA) else {
            break; // ENXIO: only holes remain
        };
        let data_start = data_start as u64;
        if data_start >= size {
            break;
        }
        // Where that region ends. A file always has an implicit hole at EOF, so
        // this resolves even for a trailing extent; clamp anyway for safety.
        let data_end = seek(data_start, libc::SEEK_HOLE)
            .map(|v| (v as u64).min(size))
            .unwrap_or(size);

        src.seek(SeekFrom::Start(data_start))?;
        dst.seek(SeekFrom::Start(data_start))?;
        let mut remaining = data_end.saturating_sub(data_start);
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = src.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            // An extent may be allocated yet zero-filled; keeping the zero test
            // means such regions stay holes in `dst` exactly as before.
            let chunk = &buf[..n];
            if !crate::is_zero_filled(chunk) {
                dst.write_all(chunk)?;
            } else {
                dst.seek(SeekFrom::Current(n as i64))?;
            }
            remaining -= n as u64;
        }
        offset = data_end.max(data_start + 1);
    }

    Ok(true)
}

/// Create a storage disk file (empty sparse file).
pub fn create_storage_disk(path: &Path, size: u64) -> std::io::Result<()> {
    let file = File::create(path)?;
    // On Windows/NTFS, File::create makes a dense file; set_len to a multi-GiB
    // size would allocate every block. Mark it sparse first.
    #[cfg(windows)]
    mark_file_sparse(&file)?;
    file.set_len(size)?;
    Ok(())
}

/// Copy overlay disk template from cache to a runtime directory.
///
/// Copies the overlay template to `dest`, then restores the full sparse
/// skeleton if `overlay_logical_size` is set (new packs store a truncated
/// copy with the trailing hole stripped), and optionally extends further
/// when `size_gb_override` is larger still.
///
/// Returns an error if the template path is `None` or the template file
/// does not exist in the cache.
pub fn copy_overlay_template(
    cache_dir: &Path,
    template_path: Option<&str>,
    dest: &Path,
    size_gb_override: Option<u64>,
    overlay_logical_size: Option<u64>,
) -> std::io::Result<()> {
    let template = template_path.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "overlay template not specified in manifest",
        )
    })?;

    let src = resolve_cache_asset_path(cache_dir, template, "overlay template")?;
    if !src.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("overlay template not found: {}", src.display()),
        ));
    }

    // Hole-preserving copy: fs::copy can densify a sparse template on some
    // Linux filesystems/mounts, ballooning the overlay to its full logical size.
    sparse_copy(&src, dest)?;

    // Determine target size: max of the copied size, overlay_logical_size
    // (original sparse extent before trailing-hole truncation), and
    // size_gb_override (user-requested larger disk).  A single ftruncate
    // handles all three cases; ftruncate is instant and allocates no disk
    // blocks for the extended region.
    let copied_size = fs::metadata(dest)?.len();
    let target = [
        Some(copied_size),
        overlay_logical_size,
        size_gb_override.map(|gb| gb * 1024 * 1024 * 1024),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(copied_size);

    if target > copied_size {
        let file = fs::OpenOptions::new().write(true).open(dest)?;
        // On Windows/NTFS, extending with set_len would allocate every byte of
        // the gap unless the file is sparse. Mark it sparse first (idempotent).
        #[cfg(windows)]
        mark_file_sparse(&file)?;
        file.set_len(target)?;
    }

    Ok(())
}

/// Create or copy storage disk from template.
///
/// If a pre-formatted template exists in the cache, copy it.
/// Otherwise, create an empty sparse file (will be formatted by agent on first boot).
///
/// `size_gb_override` lets callers specify a custom disk size (in GiB).
/// When `None`, falls back to 512 MiB.
pub fn create_or_copy_storage_disk(
    cache_dir: &Path,
    template_path: Option<&str>,
    storage_path: &Path,
    storage_logical_size: Option<u64>,
    size_gb_override: Option<u64>,
) -> std::io::Result<()> {
    if let Some(template) = template_path {
        let template_path = resolve_cache_asset_path(cache_dir, template, "storage template")?;
        if template_path.exists() {
            // Hole-preserving copy: a plain fs::copy densifies the (mostly-empty)
            // multi-GiB storage template on some Linux filesystems/mounts,
            // turning ~25 MiB of real data into its full logical size of zeros on
            // disk and risking ENOSPC when several extractions run.
            sparse_copy(&template_path, storage_path)?;
            // Restore a VM-mode disk's original trailing sparse extent and/or
            // honor a larger requested size. resize2fs in the guest grows only
            // when the requested block device is larger than the inherited FS.
            let current = fs::metadata(storage_path)?.len();
            let desired = [
                Some(current),
                storage_logical_size,
                size_gb_override.map(|gb| gb * 1024 * 1024 * 1024),
            ]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(current);
            if desired > current {
                let file = fs::OpenOptions::new().write(true).open(storage_path)?;
                // On Windows/NTFS, extending with set_len would allocate the
                // whole gap unless the file is sparse. Mark sparse first
                // (idempotent).
                #[cfg(windows)]
                mark_file_sparse(&file)?;
                file.set_len(desired)?;
            }
            return Ok(());
        }
    }
    // Fallback: create empty sparse file (agent will format on first boot)
    let size = [
        storage_logical_size,
        size_gb_override.map(|gb| gb * 1024 * 1024 * 1024),
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(512 * 1024 * 1024);
    create_storage_disk(storage_path, size)
}

// Check member names before normalization, whiteouts or filesystem operations.
// Link targets have their own guest-root resolution rules.
fn validate_archive_member(path: &Path) -> std::io::Result<()> {
    use std::path::Component;
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid archive member path",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn member_names_are_checked_before_normalization() {
        for name in ["", "/absolute", "../parent", "a/../b"] {
            assert!(validate_archive_member(Path::new(name)).is_err());
        }
        for name in [".", "./layers/one", "dir/subdir/file"] {
            validate_archive_member(Path::new(name)).unwrap();
        }
    }

    #[test]
    fn workspace_seed_is_available_in_the_separate_mounted_layers_directory() {
        let cache = tempfile::tempdir().unwrap();
        let mounted = tempfile::tempdir().unwrap();
        let relative =
            Path::new(crate::assets::WORKSPACE_SEED_DIR).join(crate::assets::WORKSPACE_SEED_FILE);
        let source = cache.path().join("layers").join(&relative);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"workspace archive").unwrap();
        materialize_workspace_seed(cache.path(), mounted.path()).unwrap();
        assert_eq!(
            fs::read(mounted.path().join(&relative)).unwrap(),
            fs::read(&source).unwrap()
        );
        fs::write(mounted.path().join(&relative), b"partial").unwrap();
        materialize_workspace_seed(cache.path(), mounted.path()).unwrap();
        assert_eq!(
            fs::read(mounted.path().join(&relative)).unwrap(),
            fs::read(source).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_seed_never_follows_a_destination_directory_symlink() {
        let cache = tempfile::tempdir().unwrap();
        let mounted = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let source = cache
            .path()
            .join("layers")
            .join(crate::assets::WORKSPACE_SEED_DIR);
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join(crate::assets::WORKSPACE_SEED_FILE), b"archive").unwrap();
        std::os::unix::fs::symlink(
            outside.path(),
            mounted.path().join(crate::assets::WORKSPACE_SEED_DIR),
        )
        .unwrap();
        assert!(materialize_workspace_seed(cache.path(), mounted.path()).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_extraction_keeps_tar_order_for_reexport() {
        struct MountedCache(tempfile::TempDir);
        impl Drop for MountedCache {
            fn drop(&mut self) {
                force_detach_layers_volume(self.0.path());
            }
        }
        let cache = MountedCache(tempfile::tempdir().unwrap());
        let layers = cache.0.path().join("layers");
        fs::create_dir(&layers).unwrap();
        fs::write(layers.join("zzz.tar"), tar_of(&[("file", b"base")])).unwrap();
        fs::write(layers.join("aaa.tar"), tar_of(&[("file", b"top")])).unwrap();
        post_process_extraction(
            cache.0.path(),
            &["zzz".into(), "aaa".into()],
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(layers.join(LAYER_ORDER_FILE)).unwrap(),
            "zzz\naaa"
        );
        let lease = acquire_layers_lease(cache.0.path(), false).unwrap();
        assert_eq!(
            fs::read_to_string(lease.path.join(LAYER_ORDER_FILE)).unwrap(),
            "zzz\naaa"
        );
        assert!(layers.join("zzz.tar").is_file());
        assert!(layers.join("aaa.tar").is_file());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn workspace_seed_reaches_fresh_and_already_mounted_case_sensitive_volumes() {
        struct MountedCache(tempfile::TempDir);
        impl Drop for MountedCache {
            fn drop(&mut self) {
                force_detach_layers_volume(self.0.path());
            }
        }
        let cache = MountedCache(tempfile::tempdir().unwrap());
        let relative =
            Path::new(crate::assets::WORKSPACE_SEED_DIR).join(crate::assets::WORKSPACE_SEED_FILE);
        let source = cache.0.path().join("layers").join(&relative);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, b"workspace archive").unwrap();
        ensure_cs_volume_mounted(cache.0.path(), false).unwrap();
        let visible = cache.0.path().join(CS_MOUNT_DIR).join(&relative);
        assert_eq!(fs::read(&visible).unwrap(), b"workspace archive");
        fs::remove_file(&visible).unwrap();
        ensure_cs_volume_mounted(cache.0.path(), false).unwrap();
        assert_eq!(fs::read(&visible).unwrap(), b"workspace archive");
        assert_eq!(sum_tar_sizes(&cache.0.path().join("layers")), 17);
    }

    #[test]
    fn extraction_digest_covers_consumed_bytes_and_trailing_footer() {
        use std::io::Read;

        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("checkpoint.smolcheckpoint");
        let mut bytes = vec![0xA5; 1024 * 1024 + 17];
        bytes.extend_from_slice(b"manifest-and-footer");
        std::fs::write(&artifact, &bytes).unwrap();

        let mut reader = super::ExtractDigestReader::open(&artifact, true).unwrap();
        let mut first = [0_u8; 37];
        reader.read_exact(&mut first).unwrap();
        assert_eq!(first, bytes[..37]);
        let mut observed = reader.finish().unwrap().unwrap();
        assert_eq!(
            observed.digest_for(&artifact).unwrap(),
            super::hash_artifact_sha256(&artifact).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn extraction_digest_rejects_a_changed_inode_even_with_restored_mtime() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("checkpoint.smolcheckpoint");
        std::fs::write(&artifact, b"original-bytes").unwrap();
        let original_mtime = std::fs::metadata(&artifact).unwrap().modified().unwrap();
        let reader = super::ExtractDigestReader::open(&artifact, true).unwrap();
        let mut observed = reader.finish().unwrap().unwrap();

        std::fs::write(&artifact, b"tampered-bytes").unwrap();
        std::fs::File::open(&artifact)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(original_mtime))
            .unwrap();
        assert!(observed.digest_for(&artifact).is_none());
    }

    #[test]
    fn local_digest_identity_ignores_only_path() {
        let original = super::ArtifactSourceIdentity {
            canonical_path: "capture".into(),
            len: 1024,
            modified_secs: Some(10),
            modified_nanos: Some(20),
            inode: Some((1, 2, 30, 40)),
            locally_produced: true,
            hashed_while_service_only: false,
        };
        let mut alias = super::ArtifactSourceIdentity {
            canonical_path: "restore".into(),
            locally_produced: false,
            ..original.clone()
        };
        assert!(original.covers_local(&alias));
        alias.inode = Some((1, 3, 30, 40));
        assert!(
            !original.covers_local(&alias),
            "copied bytes are not local provenance"
        );
        alias.inode = Some((1, 2, 30, 41));
        assert!(
            !original.covers_local(&alias),
            "ctime changes require verification"
        );
        alias.inode = original.inode;
        alias.len += 1;
        assert!(!original.covers_local(&alias));
        alias.len = original.len;
        alias.modified_nanos = Some(21);
        assert!(!original.covers_local(&alias));
        let mut untrusted = original.clone();
        untrusted.locally_produced = false;
        assert!(!untrusted.covers_local(&original));
        untrusted.locally_produced = true;
        untrusted.inode = None;
        assert!(!untrusted.covers_local(&untrusted));
    }

    /// The macOS leniency may only skip the errors it exists for. A destination
    /// that has stopped accepting writes is not one of them: skipping it turns
    /// a failed extraction into one that reports success on a half-written tree.
    #[test]
    fn only_platform_quirks_are_skippable_never_a_failing_filesystem() {
        #[cfg(unix)]
        {
            for code in [
                libc::EPERM,
                libc::EACCES,
                libc::EEXIST,
                libc::ENOTSUP,
                libc::EINVAL,
            ] {
                assert!(
                    super::is_platform_unpack_quirk(&std::io::Error::from_raw_os_error(code)),
                    "errno {code} is a representation problem and stays skippable"
                );
            }
            for code in [
                libc::ENOSPC,
                libc::EDQUOT,
                libc::EROFS,
                libc::EIO,
                libc::ENOMEM,
            ] {
                assert!(
                    !super::is_platform_unpack_quirk(&std::io::Error::from_raw_os_error(code)),
                    "errno {code} must abort the extraction, never be skipped"
                );
            }
        }
        // The tar crate wraps some failures and drops the errno; the kind is
        // still enough to tell a representation problem from a failing disk.
        use std::io::ErrorKind as K;
        for kind in [
            K::AlreadyExists,
            K::PermissionDenied,
            K::NotFound,
            K::Unsupported,
        ] {
            assert!(
                super::is_platform_unpack_quirk(&std::io::Error::new(kind, "wrapped")),
                "{kind:?} without an errno is still a quirk"
            );
        }
        for kind in [
            K::StorageFull,
            K::QuotaExceeded,
            K::ReadOnlyFilesystem,
            K::OutOfMemory,
            K::Other,
        ] {
            assert!(
                !super::is_platform_unpack_quirk(&std::io::Error::new(kind, "wrapped")),
                "{kind:?} without an errno must abort"
            );
        }
    }

    /// Build a tar of `entries`, each `(path, bytes)`, in order.
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// The whole point of staging: a tar that cannot be fully unpacked leaves
    /// no directory under the layer's name, so nothing downstream can trust a
    /// partial tree, and the same call succeeds once the archive is intact.
    #[test]
    fn a_failed_extraction_leaves_no_final_directory_and_a_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let intact = tar_of(&[("bin/first", b"one"), ("bin/second", &[7u8; 4096])]);
        // Cut the archive off inside the second entry's data.
        let truncated = &intact[..intact.len() - 2048];
        let tar_path = dir.path().join("layer.tar");
        let final_dir = dir.path().join("deadbeef");

        std::fs::write(&tar_path, truncated).unwrap();
        let err = super::materialize_tar_dir(&tar_path, &final_dir, false, false, true)
            .expect_err("a truncated archive must not extract successfully");
        assert!(err.to_string().contains("nothing was kept"), "got: {err}");
        assert!(
            !final_dir.exists(),
            "no directory may carry the layer's name"
        );
        assert!(
            !super::partial_dir_for(&final_dir).unwrap().exists(),
            "the staging directory is cleaned up after a failure"
        );

        std::fs::write(&tar_path, &intact).unwrap();
        let report = super::materialize_tar_dir(&tar_path, &final_dir, false, false, true)
            .unwrap()
            .expect("a fresh extraction reports what it wrote");
        assert_eq!(report.entries, 2);
        assert_eq!(std::fs::read(final_dir.join("bin/first")).unwrap(), b"one");
        assert_eq!(
            std::fs::read(final_dir.join("bin/second")).unwrap().len(),
            4096
        );
        assert!(!super::partial_dir_for(&final_dir).unwrap().exists());
    }

    /// A `.partial` left behind by a crash is never built on: the next attempt
    /// starts from empty, so stale content cannot leak into the final tree.
    #[test]
    fn stale_staging_from_a_crash_is_discarded_not_reused() {
        let dir = tempfile::tempdir().unwrap();
        let final_dir = dir.path().join("cafebabe");
        let staging = super::partial_dir_for(&final_dir).unwrap();
        std::fs::create_dir_all(staging.join("usr")).unwrap();
        std::fs::write(staging.join("usr/stale"), b"from a crashed run").unwrap();

        let tar_path = dir.path().join("layer.tar");
        std::fs::write(&tar_path, tar_of(&[("usr/fresh", b"ok")])).unwrap();
        super::materialize_tar_dir(&tar_path, &final_dir, false, false, true).unwrap();

        assert!(final_dir.join("usr/fresh").is_file());
        assert!(
            !final_dir.join("usr/stale").exists(),
            "stale content must not survive"
        );
        assert!(!staging.exists());
    }

    /// A directory that carries the layer's name is complete by construction
    /// and is left exactly as it is.
    #[test]
    fn an_existing_final_directory_is_trusted_and_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let final_dir = dir.path().join("0123abcd");
        std::fs::create_dir_all(&final_dir).unwrap();
        std::fs::write(final_dir.join("already-here"), b"keep").unwrap();
        let tar_path = dir.path().join("layer.tar");
        std::fs::write(&tar_path, tar_of(&[("would-overwrite", b"no")])).unwrap();

        let reused = super::materialize_tar_dir(&tar_path, &final_dir, false, false, true).unwrap();
        assert!(
            reused.is_none(),
            "nothing is extracted over a complete layer"
        );
        assert!(final_dir.join("already-here").is_file());
        assert!(!final_dir.join("would-overwrite").exists());
    }

    /// A failed entry names the OS error the tar crate keeps as its source:
    /// a checkpoint restore on a full disk said only "failed to unpack".
    #[cfg(unix)]
    #[test]
    fn unpack_errors_name_the_os_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, "blocked/file", &b"data"[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();
        // A file where the entry needs its parent directory: the tar crate's
        // own error text is "failed to unpack `<path>`" and nothing more.
        std::fs::write(dir.path().join("blocked"), b"").unwrap();
        let mut archive = tar::Archive::new(&bytes[..]);
        let err = super::safe_unpack(&mut archive, dir.path()).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("blocked/file"), "{text}");
        let os = std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string();
        let os = os.split(" (os error").next().unwrap().to_string();
        assert!(text.contains(&os), "the OS error is missing: {text}");
    }

    /// The preflight names the shortfall instead of letting the extraction
    /// discover it part-way through.
    #[test]
    fn preflight_reports_the_shortfall_before_writing_anything() {
        let dir = tempfile::tempdir().unwrap();
        super::preflight_free_space(dir.path(), 1, "a tiny layer").expect("one byte always fits");
        let err = super::preflight_free_space(dir.path(), u64::MAX, "the packed image layers")
            .expect_err("more than any disk holds must be refused up front");
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        let msg = err.to_string();
        assert!(msg.contains("not enough free disk"), "got: {msg}");
        assert!(msg.contains("the packed image layers"), "got: {msg}");
        assert!(msg.contains("is free on"), "got: {msg}");
    }

    /// The byte limit holds for a pack's layers together, not only for each
    /// tar. A hard link costs the assets archive nothing, so one stored tar
    /// under many names used to be unpacked once per name, each time under a
    /// fresh budget.
    #[cfg(target_os = "linux")]
    #[test]
    fn layer_tars_are_held_to_the_byte_limit_together() {
        let cache = tempfile::tempdir().unwrap();
        let layers = cache.path().join("layers");
        fs::create_dir(&layers).unwrap();
        // One tar of just over half the limit (a hole past its end-of-archive
        // blocks, so it costs this test no disk), named twice.
        let tar = layers.join("aaaa.tar");
        fs::write(&tar, tar_of(&[("file", b"data")])).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&tar)
            .unwrap()
            .set_len(super::max_extract_total_bytes() / 2 + 1)
            .unwrap();
        fs::hard_link(&tar, layers.join("bbbb.tar")).unwrap();

        let err = post_process_extraction(cache.path(), &[], false, false, false)
            .expect_err("two names for one tar must not double what the limit allows");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceed max total size"), "{err}");
        assert!(!layers.join("aaaa").exists() && !layers.join("bbbb").exists());
        assert!(!is_extracted(cache.path()));
    }

    /// Fault injection against a real full filesystem: the case that produced
    /// the bug. A tiny volume runs out of room part-way through the archive;
    /// the extraction must fail, keep nothing under the layer's name, and
    /// succeed on retry once there is room. Needs `hdiutil`, so it runs on
    /// macOS when `SMOLVM_PACK_FAULT_TESTS=1`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_disk_that_fills_up_mid_extraction_fails_loudly_and_keeps_nothing() {
        if std::env::var_os("SMOLVM_PACK_FAULT_TESTS").is_none() {
            eprintln!("skipped: set SMOLVM_PACK_FAULT_TESTS=1 to run the hdiutil fault test");
            return;
        }
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("tiny.dmg");
        let mount = dir.path().join("mnt");
        std::fs::create_dir_all(&mount).unwrap();
        let ok = Command::new("hdiutil")
            .args([
                "create", "-quiet", "-size", "2m", "-fs", "APFS", "-volname", "tiny",
            ])
            .arg(&image)
            .status()
            .unwrap()
            .success();
        assert!(ok, "hdiutil create");
        let ok = Command::new("hdiutil")
            .args(["attach", "-quiet", "-nobrowse", "-mountpoint"])
            .arg(&mount)
            .arg(&image)
            .status()
            .unwrap()
            .success();
        assert!(ok, "hdiutil attach");
        struct Detach(PathBuf);
        impl Drop for Detach {
            fn drop(&mut self) {
                let _ = Command::new("hdiutil")
                    .args(["detach", "-quiet", "-force"])
                    .arg(&self.0)
                    .status();
            }
        }
        let _detach = Detach(mount.clone());

        // Many small directories and links so the failure lands on the
        // non-regular path the leniency used to swallow, plus enough data to
        // overrun a 2 MB volume.
        let mut builder = tar::Builder::new(Vec::new());
        for i in 0..64 {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            h.set_cksum();
            builder
                .append_data(&mut h, format!("d{i}/"), std::io::empty())
                .unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_size(48 * 1024);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, format!("d{i}/blob"), &[1u8; 48 * 1024][..])
                .unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            builder
                .append_link(&mut h, format!("d{i}/link"), "blob")
                .unwrap();
        }
        let tar_path = dir.path().join("big.tar");
        std::fs::write(&tar_path, builder.into_inner().unwrap()).unwrap();

        let final_dir = mount.join("layer0");
        let err = super::materialize_tar_dir(&tar_path, &final_dir, false, false, true)
            .expect_err("3 MB of entries cannot fit a 2 MB volume");
        assert!(
            err.raw_os_error() == Some(libc::ENOSPC)
                || err.to_string().contains("nothing was kept"),
            "got: {err}"
        );
        assert!(
            !final_dir.exists(),
            "a partial tree must never carry the layer's name"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&mount)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with('.'))
            .collect();
        assert!(
            leftovers.is_empty(),
            "nothing kept on the volume, found {leftovers:?}"
        );

        // With room to spare the very same call completes.
        let roomy = dir.path().join("roomy");
        super::materialize_tar_dir(&tar_path, &roomy, false, false, true).unwrap();
        assert!(roomy.join("d63/blob").is_file());
    }

    use super::*;

    /// Unpack a guest tree (an image layer or the agent rootfs), as
    /// `materialize_tar_dir` does: links are allowed, read as the guest does.
    fn safe_unpack_guest_tree<R: Read>(
        archive: &mut tar::Archive<R>,
        dest: &Path,
        limits: &SafeUnpackLimits,
        checkpoint: bool,
        owner_xattr: bool,
    ) -> std::io::Result<UnpackReport> {
        safe_unpack_skipping(
            archive,
            dest,
            limits,
            checkpoint,
            owner_xattr,
            true,
            true,
            false,
            &[],
            &[],
        )
    }

    /// A checkpoint made on another computer brings its directories' modes
    /// with it, and one made where new directories are group-writable (umask
    /// 002, the default on many Linux systems) arrived with its `checkpoint`
    /// directory group-writable. The restore then refused the RAM image in it
    /// ("a shared file in a directory others may write"): a new account's first
    /// two restores of an uploaded checkpoint failed that way (2026-12-10).
    /// That directory is the host's, so it never arrives writable by group or
    /// others. A directory of the guest's own tree keeps the mode it had.
    /// What a checkpoint keeps for the host is told from the guest's tree by
    /// where it is in the archive: the `checkpoint` directory at the root and
    /// all inside it, however the archive spells the path, and nothing else.
    #[test]
    fn a_checkpoints_own_state_is_told_from_the_guests_tree() {
        for path in [
            "checkpoint",
            "checkpoint/",
            "./checkpoint/",
            "checkpoint/memory.bin",
            "./checkpoint/state.json",
            "checkpoint/disks/storage.img",
        ] {
            assert!(in_checkpoint_state_dir(Path::new(path)), "{path}");
        }
        for path in [
            "layers/",
            "layers/checkpoint/",
            "layers/home/checkpoint/memory.bin",
            "checkpoint2/",
            "checkpoints/memory.bin",
            "agent-rootfs/checkpoint",
        ] {
            assert!(!in_checkpoint_state_dir(Path::new(path)), "{path}");
        }
    }

    /// A checkpoint made by an ordinary user brings that user's id on every
    /// entry. Restored by root, as a worker restores, its own state belongs to
    /// root, so the restore will open the RAM image in it; the guest's tree
    /// keeps the owners it had. Needs root: only root may give a file away.
    #[cfg(unix)]
    #[test]
    fn a_checkpoints_own_state_never_takes_the_owner_it_was_made_under() {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: only root can chown to another user");
            return;
        }
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut entry = |path: &str, kind: tar::EntryType, body: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(if kind == tar::EntryType::Directory {
                0o755
            } else {
                0o644
            });
            header.set_uid(501);
            header.set_gid(20);
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
        };
        entry("checkpoint/", tar::EntryType::Directory, b"");
        entry("checkpoint/memory.bin", tar::EntryType::Regular, b"ram");
        entry("checkpoint/state.json", tar::EntryType::Regular, b"{}");
        entry("layers/", tar::EntryType::Directory, b"");
        entry("layers/owned-by-the-guest", tar::EntryType::Regular, b"x");
        let bytes = builder.into_inner().unwrap();
        safe_unpack_skipping(
            &mut tar::Archive::new(&bytes[..]),
            &dest,
            &SafeUnpackLimits::from_env(),
            true,
            false,
            true,
            false,
            false,
            &[],
            &[],
        )
        .unwrap();
        let owner = |path: &str| {
            let meta = fs::metadata(dest.join(path)).unwrap();
            (meta.uid(), meta.gid())
        };
        for path in [
            "checkpoint",
            "checkpoint/memory.bin",
            "checkpoint/state.json",
        ] {
            assert_eq!(owner(path), (0, 0), "{path}");
        }
        assert_eq!(owner("layers/owned-by-the-guest"), (501, 20));
    }

    #[cfg(unix)]
    #[test]
    fn a_checkpoints_state_directory_never_arrives_group_or_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        for (given, expected) in [
            (0o775, 0o755),
            (0o777, 0o755),
            (0o770, 0o750),
            (0o700, 0o700),
        ] {
            let temp_dir = tempfile::tempdir().unwrap();
            let dest = temp_dir.path().join("dest");
            fs::create_dir(&dest).unwrap();
            let mut builder = tar::Builder::new(Vec::new());
            let mut dir = |path: &str, mode: u32| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(mode);
                header.set_size(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            };
            dir("checkpoint/", given);
            dir("layers/", 0o755);
            dir("layers/guest-tmp/", 0o777);
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(3);
            header.set_cksum();
            builder
                .append_data(&mut header, "checkpoint/memory.bin", &b"ram"[..])
                .unwrap();
            let bytes = builder.into_inner().unwrap();
            safe_unpack_skipping(
                &mut tar::Archive::new(&bytes[..]),
                &dest,
                &SafeUnpackLimits::from_env(),
                true,
                false,
                true,
                false,
                false,
                &[],
                &[],
            )
            .unwrap();
            let mode =
                |path: &str| fs::metadata(dest.join(path)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode("checkpoint"), expected, "given {given:o}");
            assert_eq!(
                fs::read(dest.join("checkpoint/memory.bin")).unwrap(),
                b"ram"
            );
            assert_eq!(
                mode("layers/guest-tmp"),
                0o777,
                "a guest directory keeps its mode"
            );
        }
    }

    /// A restore boots a checkpoint's carried agent rootfs only when it
    /// unpacks to the digest the checkpoint recorded, and that digest counts
    /// the sticky bit of `/tmp` and `/var/tmp`. A setgid bit still never
    /// reaches the host.
    #[cfg(unix)]
    #[test]
    fn a_carried_agent_rootfs_unpacks_to_the_digest_it_was_captured_with() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = tempfile::tempdir().unwrap();
        let source = temp_dir.path().join("source");
        for dir in ["bin", "tmp", "var/tmp"] {
            fs::create_dir_all(source.join(dir)).unwrap();
        }
        fs::write(source.join("bin/sh"), b"busybox").unwrap();
        for dir in ["tmp", "var/tmp"] {
            fs::set_permissions(source.join(dir), fs::Permissions::from_mode(0o1777)).unwrap();
        }
        let mut builder = tar::Builder::new(Vec::new());
        builder.append_dir_all("agent-rootfs", &source).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(0o3777);
        header.set_size(0);
        header.set_cksum();
        builder
            .append_data(&mut header, "agent-rootfs/shared/", &b""[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();
        safe_unpack_skipping(
            &mut tar::Archive::new(&bytes[..]),
            &dest,
            &SafeUnpackLimits::from_env(),
            true,
            false,
            true,
            false,
            false,
            &[],
            &[],
        )
        .unwrap();
        let carried = dest.join("agent-rootfs");
        let mode = |path: &str| {
            fs::metadata(carried.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("shared"), 0o1777);
        fs::remove_dir(carried.join("shared")).unwrap();
        let captured = crate::assets::agent_rootfs_digest(&source).unwrap();
        assert_eq!(
            crate::assets::agent_rootfs_digest(&carried).unwrap(),
            captured
        );

        // The same tree carried as `agent-rootfs.tar`, unpacked on extraction.
        let cache = temp_dir.path().join("cache");
        fs::create_dir(&cache).unwrap();
        let mut builder =
            tar::Builder::new(fs::File::create(cache.join("agent-rootfs.tar")).unwrap());
        builder.append_dir_all(".", &source).unwrap();
        builder.finish().unwrap();
        post_process_extraction(&cache, &[], true, false, false).unwrap();
        assert_eq!(
            crate::assets::agent_rootfs_digest(&cache.join("agent-rootfs")).unwrap(),
            captured
        );
    }

    // A pack's or checkpoint's own files are opened by the host, which would
    // follow a link out of the extraction directory, so none is accepted
    // there, however harmless its target looks.
    #[test]
    fn pack_level_unpack_refuses_every_symlink() {
        for (name, target) in [
            ("layers/layer-order", "/home/alice/.bashrc"),
            ("s", "."),
            ("link", "target"),
        ] {
            let temp_dir = tempfile::tempdir().unwrap();
            let dest = temp_dir.path().join("dest");
            fs::create_dir(&dest).unwrap();
            let tar_bytes = make_symlink_tar(name, target);
            let mut archive = tar::Archive::new(tar_bytes.as_slice());
            let error = safe_unpack(&mut archive, &dest).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
            assert!(
                fs::symlink_metadata(dest.join(name)).is_err(),
                "{name} not created"
            );
        }
    }

    // The completion marker and the record of the artifact an extraction came
    // from are smolvm's to write: an archive that names either among a pack's
    // or checkpoint's own files is refused before anything lands, under any
    // spelling that reaches the same name. A guest tree, and a directory
    // below the top, are not read for them.
    #[test]
    fn pack_level_unpack_refuses_smolvm_extraction_records() {
        for name in [
            EXTRACTION_MARKER,
            EXTRACTED_FROM,
            ".smolvm-extracted/inside",
            ".SMOLVM-Extracted",
            ".extracted-from-\u{17f}ha256",
            ".smolvm-extracted. .",
        ] {
            let temp_dir = tempfile::tempdir().unwrap();
            let dest = temp_dir.path().join("dest");
            fs::create_dir(&dest).unwrap();
            let tar = layer_tar_with(temp_dir.path(), &["lib/kept", name]);
            let mut archive = tar::Archive::new(File::open(&tar).unwrap());
            let error = safe_unpack(&mut archive, &dest).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
            assert!(error.to_string().contains("reserved"), "{name}: {error}");
            let landed: Vec<_> = fs::read_dir(&dest)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(landed, ["lib"], "{name} not created");
        }

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();
        let tar = layer_tar_with(temp_dir.path(), &["layers/.smolvm-extracted"]);
        let mut archive = tar::Archive::new(File::open(&tar).unwrap());
        safe_unpack(&mut archive, &dest).unwrap();
        assert!(dest.join("layers").join(EXTRACTION_MARKER).is_file());

        let tar = layer_tar_with(temp_dir.path(), &[EXTRACTION_MARKER, EXTRACTED_FROM]);
        let mut archive = tar::Archive::new(File::open(&tar).unwrap());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            false,
        )
        .unwrap();
        assert!(dest.join(EXTRACTION_MARKER).is_file() && dest.join(EXTRACTED_FROM).is_file());
    }

    /// The version that shipped in the pack this was written for. A regression
    /// here is not cosmetic: crediting an old pack with staging support hands
    /// its agent an empty `/packed_layers` and the machine never boots.
    #[test]
    fn a_pack_older_than_staging_is_not_credited_with_it() {
        assert!(!packed_agent_unpacks_staged_layers("0.9.0"));
        assert!(!packed_agent_unpacks_staged_layers("1.8.0"));
        assert!(packed_agent_unpacks_staged_layers("1.8.1"));
        assert!(packed_agent_unpacks_staged_layers("1.12.0"));
        // Numeric order alone would rank 1.10 below 1.9 on a string compare.
        assert!(packed_agent_unpacks_staged_layers("1.10.0"));
    }

    /// A prerelease sorts BELOW its release, so the rc that predates the
    /// staging agent must not inherit the release's capability.
    #[test]
    fn a_prerelease_does_not_inherit_its_releases_capability() {
        assert!(!packed_agent_unpacks_staged_layers("1.8.1-rc.1"));
        assert!(packed_agent_unpacks_staged_layers("1.8.2-rc.1"));
        // Build metadata is not precedence.
        assert!(packed_agent_unpacks_staged_layers("1.8.1+build.5"));
    }

    /// `smolvm_version` is a defaulted field, so its absence means "older than
    /// the field" — never "new enough".
    #[test]
    fn an_unreadable_version_is_treated_as_too_old() {
        assert!(!packed_agent_unpacks_staged_layers(""));
        assert!(!packed_agent_unpacks_staged_layers("   "));
        assert!(!packed_agent_unpacks_staged_layers("not-a-version"));
        assert!(!packed_agent_unpacks_staged_layers("1.2.3.4"));
    }

    #[test]
    fn version_parsing_tolerates_what_packs_actually_record() {
        assert_eq!(parse_pack_version("v1.8.1"), Some(((1, 8, 1), true)));
        // Two components is not valid semver but is unambiguous.
        assert_eq!(parse_pack_version("1.8"), Some(((1, 8, 0), true)));
        assert_eq!(parse_pack_version("1.8.1-rc.1"), Some(((1, 8, 1), false)));
    }

    #[test]
    fn cached_layers_usable_requires_the_layers_not_just_the_marker() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path();
        // Marker alone (a cache cleaner deleted the layer files): unusable.
        fs::write(cache.join(EXTRACTION_MARKER), "").unwrap();
        assert!(!cached_layers_usable(cache));
        // Order file whose ids all resolve (dir or staged tar): usable.
        let layers = cache.join("layers");
        fs::create_dir_all(layers.join("aaa")).unwrap();
        fs::write(layers.join("bbb.tar"), "x").unwrap();
        fs::write(layers.join("layer-order"), "aaa\nbbb\n").unwrap();
        assert!(cached_layers_usable(cache));
        // An id in the order with no backing form: unusable again.
        fs::write(layers.join("layer-order"), "aaa\nbbb\nccc\n").unwrap();
        assert!(!cached_layers_usable(cache));
        // No order file, at least one layer entry: usable (legacy caches).
        fs::remove_file(layers.join("layer-order")).unwrap();
        assert!(cached_layers_usable(cache));
    }

    /// A link at `layers` is not the extraction's layers, whatever directory
    /// it names and however much that one looks like a layer cache.
    #[cfg(unix)]
    #[test]
    fn cached_layers_usable_refuses_a_link_at_the_layers_directory() {
        let temp = tempfile::tempdir().unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir_all(elsewhere.join("aaa")).unwrap();
        fs::write(elsewhere.join("bbb.tar"), "x").unwrap();
        let cache = temp.path().join("pack");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join(EXTRACTION_MARKER), "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, cache.join("layers")).unwrap();
        assert!(is_extracted(&cache));
        assert!(!cached_layers_usable(&cache));
        fs::write(elsewhere.join("layer-order"), "aaa\nbbb\n").unwrap();
        assert!(!cached_layers_usable(&cache));
        // The same directory under the name itself is a cache again.
        fs::remove_file(cache.join("layers")).unwrap();
        fs::rename(&elsewhere, cache.join("layers")).unwrap();
        assert!(cached_layers_usable(&cache));
    }

    #[test]
    fn shared_artifact_digest_rejects_a_different_artifact_for_the_same_store() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let first = temp.path().join("first.smolmachine");
        let second = temp.path().join("second.smolmachine");
        fs::write(&first, b"first artifact").unwrap();
        fs::write(&second, b"different artifact").unwrap();

        let first_digest = ensure_shared_artifact_sha256(&first, &shared).unwrap();
        let error = ensure_shared_artifact_sha256(&second, &shared).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("checksum collision"));
        assert_eq!(read_shared_artifact_sha256(&shared).unwrap(), first_digest);
    }

    #[cfg(unix)]
    fn digest_of(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(bytes))
    }

    #[cfg(unix)]
    #[test]
    fn a_received_digest_answers_a_warm_hit_without_reading_the_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let first = temp.path().join("first");
        fs::write(&first, b"artifact bytes").unwrap();
        let digest = ensure_shared_artifact_sha256(&first, &shared).unwrap();

        let second = temp.path().join("second");
        fs::write(&second, b"artifact bytes").unwrap();
        let mut proof =
            ArtifactDigestProof::received(File::open(&second).unwrap(), digest.clone(), true)
                .unwrap();
        assert_eq!(
            ensure_shared_artifact_sha256_with_observed(&second, &shared, Some(&mut proof))
                .unwrap(),
            digest
        );

        // A proof is taken at its word for its inode: a wrong digest for the
        // very same bytes is reported as a collision, so nothing re-read them.
        let third = temp.path().join("third");
        fs::write(&third, b"artifact bytes").unwrap();
        let mut wrong =
            ArtifactDigestProof::received(File::open(&third).unwrap(), digest_of(b"other"), true)
                .unwrap();
        let error = ensure_shared_artifact_sha256_with_observed(&third, &shared, Some(&mut wrong))
            .unwrap_err();
        assert!(error.to_string().contains("checksum collision"));
    }

    #[cfg(unix)]
    #[test]
    fn a_new_restore_tree_records_the_digest_taken_as_its_artifact_arrived() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let artifact = temp.path().join("artifact");
        fs::write(&artifact, b"artifact bytes").unwrap();
        // Taken at its word: the recorded identity is the proof's digest, so
        // the artifact was not read a second time.
        let claimed = digest_of(b"as received");
        let mut proof =
            ArtifactDigestProof::received(File::open(&artifact).unwrap(), claimed.clone(), true)
                .unwrap();
        assert_eq!(
            record_shared_artifact_sha256_observed(&artifact, &shared, Some(&mut proof)).unwrap(),
            claimed
        );
        assert_eq!(read_shared_artifact_sha256(&shared).unwrap(), claimed);
        // Without a proof it is read, as before.
        let other = temp.path().join("other-shared");
        fs::create_dir(&other).unwrap();
        assert_eq!(
            record_shared_artifact_sha256_observed(&artifact, &other, None).unwrap(),
            digest_of(b"artifact bytes")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_received_digest_is_ignored_once_its_inode_changes() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let first = temp.path().join("first");
        fs::write(&first, b"artifact bytes").unwrap();
        let digest = ensure_shared_artifact_sha256(&first, &shared).unwrap();

        let second = temp.path().join("second");
        fs::write(&second, b"artifact bytes").unwrap();
        let mut stale =
            ArtifactDigestProof::received(File::open(&second).unwrap(), digest_of(b"other"), true)
                .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&second, b"artifact bytes").unwrap();
        // The proof no longer names these bytes, so they are hashed instead.
        assert_eq!(
            ensure_shared_artifact_sha256_with_observed(&second, &shared, Some(&mut stale))
                .unwrap(),
            digest
        );
    }

    #[test]
    fn a_received_digest_must_be_a_sha256() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("artifact");
        fs::write(&path, b"x").unwrap();
        for digest in ["", "abc", &"A".repeat(64), &"g".repeat(64)] {
            assert!(
                ArtifactDigestProof::received(File::open(&path).unwrap(), digest.to_string(), true)
                    .is_err(),
                "{digest}"
            );
        }
    }

    #[test]
    fn an_unreadable_or_foreign_unsynced_marker_means_the_data_may_be_lost() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("entry.unsynced");
        assert!(!unsynced_before_this_boot(&marker));
        fs::write(&marker, "another-boot\n").unwrap();
        assert!(unsynced_before_this_boot(&marker));
        fs::create_dir(temp.path().join("dir.unsynced")).unwrap();
        assert!(unsynced_before_this_boot(&temp.path().join("dir.unsynced")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_extraction_left_unsynced_by_an_earlier_boot_is_not_extracted() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("0000abcd");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join(EXTRACTION_MARKER), "").unwrap();
        let marker = unsynced_marker_path(&cache);

        mark_unsynced(&marker).unwrap();
        assert!(is_extracted(&cache), "this boot still holds the data");
        assert!(memory_sync_pending(&cache));

        fs::write(&marker, "another-boot\n").unwrap();
        assert!(!is_extracted(&cache));

        clear_unsynced(&marker).unwrap();
        assert!(is_extracted(&cache));
        assert!(!memory_sync_pending(&cache));
        clear_unsynced(&marker).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn written_back_memory_clears_its_marker_and_a_failed_write_back_withdraws_it() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("0000abcd");
        fs::create_dir_all(cache.join("checkpoint")).unwrap();
        fs::write(cache.join("checkpoint/memory.bin"), b"ram").unwrap();
        fs::write(cache.join(EXTRACTION_MARKER), "").unwrap();
        mark_unsynced(&unsynced_marker_path(&cache)).unwrap();
        sync_extracted_memory(&cache).unwrap();
        assert!(!memory_sync_pending(&cache));
        assert!(is_extracted(&cache));

        fs::remove_file(cache.join("checkpoint/memory.bin")).unwrap();
        mark_unsynced(&unsynced_marker_path(&cache)).unwrap();
        assert!(sync_extracted_memory(&cache).is_err());
        assert!(!is_extracted(&cache));
    }

    #[cfg(unix)]
    #[test]
    fn shared_digest_rejects_same_length_edit_with_restored_mtime() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let artifact = temp.path().join("artifact");
        fs::write(&artifact, b"original").unwrap();
        let digest = ensure_shared_artifact_sha256(&artifact, &shared).unwrap();
        let modified = fs::metadata(&artifact).unwrap().modified().unwrap();
        // Separate timestamps even on filesystems with coarse clock resolution.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&artifact, b"modified").unwrap();
        File::open(&artifact)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert!(ensure_shared_artifact_sha256(&artifact, &shared).is_err());
        assert_eq!(read_shared_artifact_sha256(&shared).unwrap(), digest);
    }

    #[test]
    fn legacy_digest_identity_has_no_local_provenance() {
        let identity: super::ArtifactSourceIdentity = serde_json::from_str(
            r#"{"canonical_path":"old","len":1,"modified_secs":1,"modified_nanos":0}"#,
        )
        .unwrap();
        assert!(!identity.locally_produced);
        assert!(identity.inode.is_none());
        assert!(!identity.covers_local(&identity));
    }

    /// A private pack (only the service can write it) that is unchanged since
    /// its full read reuses that digest instead of hashing the pack again: a
    /// warm create from a large pack must not read the whole pack (#1454).
    #[cfg(unix)]
    #[test]
    fn an_unchanged_private_artifact_reuses_its_full_read_digest() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let artifact = temp.path().join("download");
        fs::write(&artifact, b"downloaded bytes").unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(only_service_can_write(&artifact));
        let digest = ensure_shared_artifact_sha256(&artifact, &shared).unwrap();
        // Proof that the second call reads no bytes: a digest the bytes no
        // longer match is returned as is, because the file cannot have changed.
        fs::write(shared_artifact_sha256_path(&shared), "0".repeat(64)).unwrap();
        assert_eq!(
            ensure_shared_artifact_sha256(&artifact, &shared).unwrap(),
            "0".repeat(64)
        );
        fs::write(shared_artifact_sha256_path(&shared), format!("{digest}\n")).unwrap();
        // Any write moves ctime, so the reuse ends and the bytes are read again.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&artifact, b"different bytes!").unwrap();
        assert!(ensure_shared_artifact_sha256(&artifact, &shared).is_err());
    }

    /// A pack someone other than the service can write must be read in full
    /// every time: its bytes can change without its identity changing.
    #[cfg(unix)]
    #[test]
    fn an_artifact_others_can_write_still_requires_digest_verification() {
        use std::os::unix::fs::PermissionsExt;
        for (file_mode, dir_mode) in [(0o666, 0o755), (0o644, 0o777)] {
            let temp = tempfile::tempdir().unwrap();
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(dir_mode)).unwrap();
            let shared = temp.path().join("shared");
            fs::create_dir(&shared).unwrap();
            let artifact = temp.path().join("download");
            fs::write(&artifact, b"downloaded bytes").unwrap();
            fs::set_permissions(&artifact, fs::Permissions::from_mode(file_mode)).unwrap();
            assert!(!only_service_can_write(&artifact));
            ensure_shared_artifact_sha256(&artifact, &shared).unwrap();
            fs::write(shared_artifact_sha256_path(&shared), "0".repeat(64)).unwrap();
            assert!(ensure_shared_artifact_sha256(&artifact, &shared).is_err());
        }
    }

    /// A digest from a read that happened while others could write the pack
    /// is never reused, even after the pack becomes private: a writer that
    /// already held it open can still change it.
    #[cfg(unix)]
    #[test]
    fn a_digest_read_while_others_could_write_is_not_reused_later() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let shared = temp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        let artifact = temp.path().join("download");
        fs::write(&artifact, b"downloaded bytes").unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o666)).unwrap();
        ensure_shared_artifact_sha256(&artifact, &shared).unwrap();
        let recorded: ArtifactSourceIdentity =
            serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared)).unwrap())
                .unwrap();
        assert!(!recorded.hashed_while_service_only);
        fs::set_permissions(&artifact, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(shared_artifact_sha256_path(&shared), "0".repeat(64)).unwrap();
        assert!(ensure_shared_artifact_sha256(&artifact, &shared).is_err());
    }

    /// An entry that lost its image layers after extraction is repaired by the
    /// next extraction instead of being trusted because of its marker; one
    /// that still has them, and a pack without layers, are left alone.
    #[test]
    fn a_marked_entry_that_lost_its_layers_is_re_extracted() {
        let temp = tempfile::tempdir().unwrap();
        let stub = temp.path().join("stub");
        fs::write(&stub, b"#!/bin/sh\necho stub").unwrap();
        let mut collector =
            crate::assets::AssetCollector::new(temp.path().join("staging")).unwrap();
        // A real tar: other tests may switch on host-side layer unpacking.
        collector
            .add_layer("sha256:abc123def456", &make_tar("hello", b"world"))
            .unwrap();
        let manifest = crate::format::PackManifest::new(
            "test:latest".into(),
            "sha256:test".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let packed = temp.path().join("packed");
        crate::packer::Packer::new(manifest)
            .with_stub(&stub)
            .with_assets(collector)
            .pack(&packed)
            .unwrap();
        let sidecar = packed.with_extension("smolmachine");
        let footer = crate::packer::read_footer_from_sidecar(&sidecar).unwrap();
        let root = temp.path().join("shared");

        let entry = extract_sidecar_shared(&sidecar, &root, &footer, false).unwrap();
        assert!(is_extracted(&entry) && cached_layers_usable(&entry));
        let untouched = entry.join("untouched");
        fs::write(&untouched, b"kept").unwrap();

        // A cleaner removes the layers but leaves the marker.
        for layer in fs::read_dir(entry.join("layers")).unwrap() {
            let path = layer.unwrap().path();
            if path.is_dir() {
                fs::remove_dir_all(path).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }
        assert!(is_extracted(&entry) && !cached_layers_usable(&entry));

        extract_sidecar_shared(&sidecar, &root, &footer, false).unwrap();
        assert!(is_extracted(&entry) && cached_layers_usable(&entry));
        assert!(untouched.exists(), "the entry is repaired in place");

        // A healthy entry is a no-op, as before.
        fs::write(&untouched, b"still kept").unwrap();
        extract_sidecar_shared(&sidecar, &root, &footer, false).unwrap();
        assert_eq!(fs::read(&untouched).unwrap(), b"still kept");
    }

    /// The agent the host boots decides who unpacks an old pack's layers: the
    /// next extraction unpacks them once, for every machine. A checkpoint's
    /// guest still runs the agent it was saved with, so its layers stay tars.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_old_pack_is_unpacked_once_for_the_agent_that_boots_it() {
        let temp = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(temp.path()) {
            return;
        }
        set_host_layers_probe(|| true);
        let asset = |name: &str| serde_json::json!({"path": format!("checkpoint/{name}"), "size": 0, "sha256": ""});
        let checkpoint = serde_json::json!({
            "version": 1, "runtime_abi": "test", "host_platform": "linux/amd64",
            "cpu_contract": {"kind": "exact-v1", "fingerprint": "test"},
            "cpus": 1, "memory_mib": 128, "device_profile": "test",
            "state": asset("state"), "memory": asset("memory.bin"), "layout": asset("layout"),
        });
        for (name, checkpoint) in [("image", None), ("checkpoint", Some(checkpoint))] {
            let dir = temp.path().join(name);
            fs::create_dir(&dir).unwrap();
            let stub = dir.join("stub");
            fs::write(&stub, b"#!/bin/sh\necho stub").unwrap();
            let mut collector = crate::assets::AssetCollector::new(dir.join("staging")).unwrap();
            collector
                .add_layer("sha256:abc123def456", &make_tar("hello", b"world"))
                .unwrap();
            let mut manifest = crate::format::PackManifest::new(
                "test:latest".into(),
                "sha256:test".into(),
                "linux/amd64".into(),
                "linux/amd64".into(),
            );
            manifest.smolvm_version = "1.13.1".into();
            let is_checkpoint = checkpoint.is_some();
            manifest.checkpoint = checkpoint.map(|c| serde_json::from_value(c).unwrap());
            let packed = dir.join("packed");
            crate::packer::Packer::new(manifest)
                .with_stub(&stub)
                .with_assets(collector)
                .pack(&packed)
                .unwrap();
            let sidecar = packed.with_extension("smolmachine");
            let footer = crate::packer::read_footer_from_sidecar(&sidecar).unwrap();
            let root = dir.join("shared");
            let extract = |agent_version| {
                let options = SharedExtractOptions {
                    defer_memory_sync: true,
                    agent_version,
                    ..Default::default()
                };
                extract_sidecar_shared_with_options(&sidecar, &root, &footer, false, options)
                    .unwrap()
            };
            let unpacked = |entry: &Path| entry.join(HOST_LAYERS_MARKER).exists();
            let own = extract(None);
            assert!(!unpacked(&own), "{name}: its own agent cannot use them");
            let newer = extract(Some("1.46.0"));
            assert_eq!(unpacked(&newer), !is_checkpoint, "{name}");
            assert_eq!(newer == own, is_checkpoint, "{name}");
            // Machines made before are on the first entry, which stays as it is.
            assert!(!unpacked(&own) && has_layer_tars(&own), "{name}");
            // For an agent as old as the pack's nothing is unpacked either.
            assert_eq!(extract(Some("1.13.2")), own, "{name}");
        }
    }

    #[test]
    fn legacy_digest_identity_is_never_reused_by_the_hashed_path() {
        let identity: super::ArtifactSourceIdentity = serde_json::from_str(
            r#"{"canonical_path":"old","len":1,"modified_secs":1,"modified_nanos":0,"inode":[1,2,3,4]}"#,
        )
        .unwrap();
        assert!(!identity.hashed_while_service_only);
        assert!(!identity.covers_hashed(&identity));
    }

    #[cfg(unix)]
    #[test]
    fn locally_produced_digest_survives_controlled_alias_publication() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("capture");
        let manifest = crate::format::PackManifest::new(
            "vm://saved".into(),
            "none".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        let (info, proof) = crate::packer::Packer::new(manifest)
            .pack_artifact_with_identity(&artifact)
            .unwrap();
        // Pack files inherit the private staging directory. Do not chmod after
        // obtaining the proof: that would correctly invalidate its ctime.
        let private = fs::metadata(&artifact).unwrap().permissions().mode() & 0o077 == 0;
        let shared = shared_pack_dir(temp.path(), info.checksum);
        fs::create_dir(&shared).unwrap();
        let digest =
            ensure_shared_artifact_sha256_with_identity(&artifact, &shared, Some(&proof)).unwrap();
        let local = service_owned_artifact(&artifact);
        let cache = temp.path().join("cache");
        fs::create_dir(&cache).unwrap();
        // The API cache directory is root-owned 0755. Directory readability
        // does not allow replacing a private 0600 artifact inside it.
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
        let alias = cache.join("artifact");
        link_checkpoint_artifact(&artifact, &alias, temp.path(), true).unwrap();
        let recorded: ArtifactSourceIdentity =
            serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared)).unwrap())
                .unwrap();
        if local {
            assert!(private);
            assert!(recorded.covers_local(&artifact_source_identity(&alias).unwrap()));
        } else {
            assert!(!recorded.locally_produced);
        }
        assert_eq!(
            ensure_shared_artifact_sha256(&alias, &shared).unwrap(),
            digest
        );
        // Service-owned request cleanup must preserve the proof after unlink.
        #[cfg(target_os = "linux")]
        release_checkpoint_artifact_alias(&artifact, temp.path()).unwrap();
        if artifact.exists() {
            fs::remove_file(&artifact).unwrap();
        }
        if local {
            let recorded: ArtifactSourceIdentity =
                serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared)).unwrap())
                    .unwrap();
            assert_eq!(
                recorded.covers_local(&artifact_source_identity(&alias).unwrap()),
                cfg!(target_os = "linux")
            );
            assert_eq!(
                ensure_shared_artifact_sha256(&alias, &shared).unwrap(),
                digest
            );
        }
        let upload = temp.path().join("upload");
        fs::copy(&alias, &upload).unwrap();
        assert_eq!(
            ensure_shared_artifact_sha256(&upload, &shared).unwrap(),
            digest
        );
        let uploaded: ArtifactSourceIdentity =
            serde_json::from_slice(&fs::read(shared_artifact_source_path(&shared)).unwrap())
                .unwrap();
        assert!(
            !uploaded.locally_produced,
            "copied bytes must not inherit provenance"
        );
    }

    /// Build a single-file tar archive in memory with the given name and data.
    /// Write an old-GNU sparse tar entry for `name` whose data runs are the
    /// given `(offset, len)` extents, each filled with a byte derived from its
    /// index, into `out`; returns the logical size.
    fn write_sparse_tar<W: Write>(
        out: &mut W,
        name: &str,
        extents: &[(u64, u64)],
        logical: u64,
    ) -> std::io::Result<()> {
        let stored: u64 = extents.iter().map(|(_, len)| len).sum();
        let mut header = tar::Header::new_gnu();
        header.set_path(name)?;
        header.set_mode(0o600);
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_size(stored);
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(logical);
        let slots = gnu.sparse.len();
        for (&(offset, len), slot) in extents.iter().zip(gnu.sparse.iter_mut()) {
            slot.set_offset(offset);
            slot.set_length(len);
        }
        gnu.set_is_extended(extents.len() > slots);
        header.set_cksum();
        out.write_all(header.as_bytes())?;
        let rest = &extents[slots.min(extents.len())..];
        for (index, chunk) in rest.chunks(21).enumerate() {
            let mut ext = tar::GnuExtSparseHeader::new();
            for (&(offset, len), slot) in chunk.iter().zip(ext.sparse_mut().iter_mut()) {
                slot.set_offset(offset);
                slot.set_length(len);
            }
            ext.set_is_extended((index + 1) * 21 < rest.len());
            out.write_all(ext.as_bytes())?;
        }
        for (index, &(_, len)) in extents.iter().enumerate() {
            out.write_all(&vec![(index % 251) as u8 + 1; len as usize])?;
        }
        out.write_all(&vec![0; ((512 - stored % 512) % 512) as usize])?;
        out.write_all(&[0; 1024])
    }

    /// Unpack time for a RAM image fragmented into many small data runs.
    /// `SPARSE_RUNS` sets the number of 4 KiB runs (default 300000).
    #[test]
    #[ignore = "benchmark; run explicitly"]
    fn bench_unpack_fragmented_sparse_memory() {
        let runs: u64 = std::env::var("SPARSE_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300_000);
        let dir = tempfile::tempdir_in(std::env::var("BENCH_DIR").unwrap_or(".".into())).unwrap();
        let logical = runs * 12288 + 4096;
        // Data runs separated by holes, then a terminal empty run marking the
        // logical end, as the packer writes them.
        let extents: Vec<(u64, u64)> = (0..runs)
            .map(|i| (i * 12288, 4096))
            .chain([(logical, 0)])
            .collect();
        let tar_path = dir.path().join("archive.tar");
        let mut out = std::io::BufWriter::new(File::create(&tar_path).unwrap());
        write_sparse_tar(&mut out, "checkpoint/memory.bin", &extents, logical).unwrap();
        drop(out);
        let dest = dir.path().join("out");
        fs::create_dir(&dest).unwrap();
        let started = std::time::Instant::now();
        let mut archive =
            tar::Archive::new(std::io::BufReader::new(File::open(&tar_path).unwrap()));
        safe_unpack_with_policy(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            true,
            false,
        )
        .unwrap();
        let elapsed = started.elapsed();
        let memory = dest.join("checkpoint/memory.bin");
        assert_eq!(fs::metadata(&memory).unwrap().len(), logical);
        let synced = std::time::Instant::now();
        File::open(&memory).unwrap().sync_all().unwrap();
        eprintln!(
            "BENCH runs={runs} unpack_ms={} fsync_ms={}",
            elapsed.as_millis(),
            synced.elapsed().as_millis()
        );
    }

    fn make_tar(name: &str, data: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, data).unwrap();
        builder.into_inner().unwrap()
    }

    /// A checkpoint file laid out as payload, then `trailer` (the manifest's
    /// place), plus the footer describing it.
    fn checkpoint_file(dir: &Path, tar_bytes: &[u8], trailer: &[u8]) -> (PathBuf, PackFooter) {
        let payload = zstd::encode_all(tar_bytes, 3).unwrap();
        let path = dir.join("history.checkpoint");
        let mut bytes = payload.clone();
        bytes.extend_from_slice(trailer);
        fs::write(&path, &bytes).unwrap();
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: payload.len() as u64,
            manifest_offset: payload.len() as u64,
            manifest_size: trailer.len() as u64,
            checksum: 0,
        };
        (path, footer)
    }

    #[test]
    fn checkpoint_history_unpack_reads_only_the_declared_payload() {
        let temp = tempfile::tempdir().unwrap();
        let (path, footer) = checkpoint_file(
            temp.path(),
            &make_tar("checkpoint.json", b"{}"),
            b"{\"not\": \"part of the payload\"}",
        );
        let dest = temp.path().join("unpacked");
        unpack_checkpoint_history(&path, &footer, &dest).unwrap();
        assert_eq!(fs::read(dest.join("checkpoint.json")).unwrap(), b"{}");
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_history_unpack_rejects_a_link_out_of_the_directory() {
        let temp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder
            .append_link(&mut header, "objects/escape", "../../outside")
            .unwrap();
        let (path, footer) = checkpoint_file(temp.path(), &builder.into_inner().unwrap(), b"{}");
        let dest = temp.path().join("unpacked");
        let error = unpack_checkpoint_history(&path, &footer, &dest).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(fs::symlink_metadata(dest.join("objects/escape")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_unpack_sparse_rejects_symlink_at_destination() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let outside = temp_dir.path().join("outside.bin");
        let dest = temp_dir.path().join("overlay.raw");

        fs::write(&outside, b"untouched").unwrap();
        symlink(&outside, &dest).unwrap(); // dest is now a symlink → outside

        let data = vec![0xFFu8; 512];
        let tar_bytes = make_tar("overlay.raw", &data);
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();

        let real_dest = temp_dir.path().canonicalize().unwrap();
        let result = unpack_sparse(&mut entry, &dest, data.len() as u64, 0o644, &real_dest);

        assert!(result.is_err(), "should reject symlink at destination");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        // The symlink target must not be modified
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_runtime_files_are_host_owned_but_guest_files_keep_their_owner() {
        use std::os::unix::fs::MetadataExt;
        let mut builder = tar::Builder::new(Vec::new());
        for path in ["checkpoint/disks", "checkpoint/disks/storage"] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_uid(999);
            header.set_gid(999);
            header.set_cksum();
            builder.append_data(&mut header, path, &b""[..]).unwrap();
        }
        for path in [
            "checkpoint/memory.bin",
            "checkpoint/disks/storage/1",
            "pgdata",
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o666);
            header.set_uid(999);
            header.set_gid(999);
            header.set_cksum();
            builder
                .append_data(&mut header, path, &b"data"[..])
                .unwrap();
        }
        let bytes = builder.into_inner().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut archive = tar::Archive::new(bytes.as_slice());
        safe_unpack_with_policy(
            &mut archive,
            dir.path(),
            &SafeUnpackLimits::from_env(),
            true,
            false,
        )
        .unwrap();
        let ram = fs::metadata(dir.path().join("checkpoint/memory.bin")).unwrap();
        let guest = fs::metadata(dir.path().join("pgdata")).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert_eq!(ram.uid(), uid);
        assert_eq!(ram.mode() & 0o777, 0o600);
        let disk = fs::metadata(dir.path().join("checkpoint/disks/storage/1")).unwrap();
        assert_eq!(disk.uid(), uid);
        assert_eq!(disk.mode() & 0o777, 0o600);
        let directory = fs::metadata(dir.path().join("checkpoint/disks/storage")).unwrap();
        assert_eq!(directory.uid(), uid);
        assert_eq!(directory.mode() & 0o777, 0o700);
        assert_eq!(guest.uid(), if uid == 0 { 999 } else { uid });
    }

    /// Container images address their service accounts numerically — postgres
    /// is uid 999 — so an extraction that drops the ids hands the service a
    /// data directory it cannot read, and PostgreSQL refuses to start on it.
    /// As root the ids must survive; unprivileged, extraction must still
    /// succeed rather than failing on the EPERM it cannot avoid.
    #[cfg(unix)]
    #[test]
    fn unpacking_preserves_the_headers_numeric_owner() {
        use std::os::unix::fs::MetadataExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("out");
        fs::create_dir_all(&dest).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o600);
        header.set_uid(999);
        header.set_gid(999);
        header.set_cksum();
        builder
            .append_data(&mut header, "pgdata", &b"data"[..])
            .unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack(&mut archive, &dest).expect("extraction succeeds at either privilege level");

        let meta = fs::metadata(dest.join("pgdata")).unwrap();
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            assert_eq!(meta.uid(), 999, "the header's uid must survive extraction");
            assert_eq!(meta.gid(), 999, "the header's gid must survive extraction");
        } else {
            assert_eq!(
                meta.uid(),
                euid,
                "unprivileged extraction leaves the caller as owner, without erroring"
            );
        }
    }

    /// `lchown`, not `chown`: re-owning a symlink entry must not reach through
    /// the link and re-own whatever it points at.
    #[cfg(unix)]
    #[test]
    fn re_owning_a_symlink_leaves_its_target_untouched() {
        use std::os::unix::fs::{symlink, MetadataExt};

        if unsafe { libc::geteuid() } != 0 {
            return; // chown is a no-op unprivileged, so there is nothing to assert
        }

        let temp_dir = tempfile::tempdir().unwrap();
        let target = temp_dir.path().join("target");
        let link = temp_dir.path().join("link");
        fs::write(&target, b"x").unwrap();
        symlink(&target, &link).unwrap();

        set_owner(&link, 999, 999);

        assert_eq!(
            fs::metadata(&target).unwrap().uid(),
            0,
            "the link's target must keep its own owner"
        );
        assert_eq!(
            fs::symlink_metadata(&link).unwrap().uid(),
            999,
            "the link itself is re-owned"
        );
    }

    /// Host extraction is faithful only as root *and* only without the per-VM
    /// uid drop -- the whole table, not just the row this process happens to run
    /// under. The root+drop row is #1095 itself: the shared copy reaches the
    /// guest through a count-1 idmapped mount that maps only on-disk id 0, so a
    /// preserved owner is corrupted (non-zero -> overflow uid, zero -> the raw
    /// VM uid), and the layers must stage for in-guest unpack instead.
    ///
    /// Checking the pure decision rather than the live functions is what gives
    /// this test teeth: reverting the guard to a bare `is_root` flips the second
    /// row and fails here even when the suite runs unprivileged, which is how CI
    /// runs it. Deterministic at any privilege level, and it mutates nothing.
    /// Unix-only for the same reason as the function it exercises: there is no
    /// uid drop on Windows. Linux and macOS CI both run it.
    #[cfg(unix)]
    #[test]
    fn host_unpack_is_faithful_only_as_root_without_the_uid_drop() {
        for (is_root, uid_drop_active, expected, why) in [
            (
                true,
                false,
                true,
                "root without the drop reproduces archived owners",
            ),
            (
                true,
                true,
                false,
                "root under the drop must stage instead (#1095)",
            ),
            (
                false,
                false,
                false,
                "unprivileged chown cannot set foreign owners",
            ),
            (
                false,
                true,
                false,
                "unprivileged is never faithful, drop or not",
            ),
        ] {
            assert_eq!(
                host_unpack_preserves_ownership_for(is_root, uid_drop_active),
                expected,
                "is_root={is_root} uid_drop_active={uid_drop_active}: {why}"
            );
        }
    }

    /// The live predicate must stay a pure function of the two inputs the table
    /// above pins, so a future edit cannot drift the shipped decision away from
    /// the tested one while leaving that test green.
    #[cfg(unix)]
    #[test]
    fn the_live_decision_matches_the_table() {
        let is_root = unsafe { libc::geteuid() == 0 };
        assert_eq!(
            host_unpack_preserves_ownership(),
            host_unpack_preserves_ownership_for(is_root, per_vm_uid_drop_active())
        );
    }

    /// The warning must name the failure the run will actually hit. Under the
    /// uid drop `set_owner`'s chown succeeds -- it is not gated by
    /// [`host_unpack_preserves_ownership`] -- so owners reach disk and are then
    /// mapped to the overflow uid; saying they "follow the current user" there
    /// describes a different bug and sends the reader hunting the wrong symptom.
    #[test]
    fn the_ownership_warning_names_the_failure_this_run_will_hit() {
        assert!(
            ownership_loss_wording(true).contains("overflow uid"),
            "under the uid drop the warning must name the overflow uid"
        );
        assert!(
            ownership_loss_wording(false).contains("current user"),
            "without the drop the warning must name the current user"
        );
        assert_ne!(ownership_loss_wording(true), ownership_loss_wording(false));
    }

    /// Build a tar archive carrying a single symlink entry whose link target
    /// is `link_target`, plus (optionally) a trailing regular-file entry. The
    /// archive is built in memory, so every platform's tests can use it.
    fn make_symlink_tar(name: &str, link_target: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        builder.append_link(&mut header, name, link_target).unwrap();
        builder.into_inner().unwrap()
    }

    /// Build a tar holding `dir/` at `dir_mode` with one regular file inside.
    #[cfg(unix)]
    fn make_dir_with_child_tar(dir: &str, dir_mode: u32) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_mode(dir_mode);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, format!("{dir}/"), std::io::empty())
            .unwrap();

        let contents = b"data";
        let mut file_header = tar::Header::new_gnu();
        file_header.set_entry_type(tar::EntryType::Regular);
        file_header.set_size(contents.len() as u64);
        file_header.set_mode(0o600);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, format!("{dir}/child"), &contents[..])
            .unwrap();

        builder.into_inner().unwrap()
    }

    #[test]
    #[cfg(unix)]
    fn a_pack_built_under_umask_077_keeps_its_layers_reachable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // The assets archive of a pack built under umask 077: `layers/` 0700.
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(0o700);
        header.set_size(0);
        header.set_cksum();
        builder
            .append_data(&mut header, "layers/", std::io::empty())
            .unwrap();
        let bytes = builder.into_inner().unwrap();
        let mut archive = tar::Archive::new(bytes.as_slice());
        safe_unpack(&mut archive, dir.path()).unwrap();
        let layers = dir.path().join("layers");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&layers), 0o700, "the archived mode lands first");

        open_layers_container(&layers);
        assert_eq!(mode(&layers), 0o755);

        // A symlink standing where `layers` should be is not followed.
        let elsewhere = tempfile::tempdir().unwrap();
        fs::set_permissions(elsewhere.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let linked = dir.path().join("linked");
        std::os::unix::fs::symlink(elsewhere.path(), &linked).unwrap();
        open_layers_container(&linked);
        assert_eq!(mode(elsewhere.path()), 0o700);
    }

    /// Directories are forced writable mid-extraction so their children can be
    /// created, so every non-default mode has to be restored afterwards.
    ///
    /// Restoring only directories the owner could not write left every
    /// restrictive-but-writable mode widened to 0755: a packed PostgreSQL data
    /// directory arrived world-readable and the server refused to start on it,
    /// and a packed 0700 `.ssh` lost its privacy the same way.
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_restores_restrictive_but_writable_directory_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let tar_bytes = make_dir_with_child_tar("pgdata", 0o700);
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack(&mut archive, &dest).unwrap();

        let extracted = dest.join("pgdata");
        let mode = fs::metadata(&extracted).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "0700 directory must not be widened to 0755 by the extraction"
        );
        assert_eq!(
            fs::read(extracted.join("child")).unwrap(),
            b"data",
            "the child still has to be written while the directory was writable"
        );
    }

    /// A read-only directory keeps working — the case the original condition
    /// was written for — and its children are still extracted.
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_restores_read_only_directory_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let tar_bytes = make_dir_with_child_tar("readonly", 0o555);
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack(&mut archive, &dest).unwrap();

        let extracted = dest.join("readonly");
        let mode = fs::metadata(&extracted).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o555, "read-only directory mode must be restored");
        assert!(extracted.join("child").exists());
    }

    /// A directory entry's mode is queued for restoring only once the directory
    /// is on disk. Queued ahead of the unpack, a skipped entry's mode was kept
    /// all the same: a name too long to create stayed in memory until the
    /// archive ended (a megabyte per entry, for about a kilobyte of pack).
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_queues_no_mode_for_a_skipped_directory() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let dir_header = |mode: u32| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(mode);
            header.set_cksum();
            header
        };
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_data(&mut dir_header(0o755), "keep/", std::io::empty())
            .unwrap();
        // One component over NAME_MAX: no filesystem creates it.
        builder
            .append_data(
                &mut dir_header(0o700),
                format!("{}/", "x".repeat(300)),
                std::io::empty(),
            )
            .unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let report = safe_unpack(&mut archive, &dest).unwrap();
        assert_eq!(
            report,
            UnpackReport {
                entries: 1,
                skipped: 1
            }
        );
        let mode = fs::metadata(dest.join("keep"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "a skipped entry's mode must land nowhere");
    }

    /// A directory listed more than once, under whatever spelling, is queued
    /// once and takes the last mode queued for it, as it did when every entry
    /// was queued.
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_restores_a_repeated_directory_to_its_last_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        for (name, mode) in [("data/", 0o700), ("./data/", 0o711), ("data/", 0o750)] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(mode);
            header.set_cksum();
            builder
                .append_data(&mut header, name, std::io::empty())
                .unwrap();
        }
        let tar_bytes = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack(&mut archive, &dest).unwrap();

        let mode = fs::metadata(dest.join("data"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o750);
    }

    /// A directory entry standing on a link is skipped, never unpacked through
    /// it, and the directory the link names inside the layer still takes the
    /// entry's mode.
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_restores_the_mode_of_a_directory_entry_on_a_link() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |name: &str, kind: tar::EntryType, mode: u32, target: Option<&str>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(0);
            header.set_mode(mode);
            if let Some(target) = target {
                header.set_link_name(target).unwrap();
            }
            header.set_cksum();
            builder
                .append_data(&mut header, name, std::io::empty())
                .unwrap();
        };
        add("real/", tar::EntryType::Directory, 0o755, None);
        add("alias", tar::EntryType::Symlink, 0o777, Some("real"));
        add("alias/", tar::EntryType::Directory, 0o700, None);
        // Nothing is on disk where this link leads, so nothing is queued.
        add("dangling", tar::EntryType::Symlink, 0o777, Some("missing"));
        add("dangling/", tar::EntryType::Directory, 0o700, None);
        let tar_bytes = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let report = safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            report,
            UnpackReport {
                entries: 3,
                skipped: 2
            }
        );
        assert!(fs::symlink_metadata(dest.join("alias"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!dest.join("missing").exists());
        let mode = fs::metadata(dest.join("real"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_rejects_symlink_entry_escaping_dest_relative() {
        // A crafted tar entry `evil -> ../../outside.bin` must be rejected by
        // safe_unpack before it is materialized: otherwise a later write
        // through `evil` would land outside the extraction directory.
        let temp_dir = tempfile::tempdir().unwrap();
        let outside = temp_dir.path().join("outside.bin");
        fs::write(&outside, b"untouched").unwrap();

        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let tar_bytes = make_symlink_tar("evil", "../../outside.bin");
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let result = safe_unpack(&mut archive, &dest);

        assert!(
            result.is_err(),
            "escaping relative symlink must be rejected"
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        assert!(!dest.join("evil").exists(), "symlink must not be created");
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_allows_in_dest_symlink() {
        // A well-behaved relative symlink that stays within dest is accepted.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let tar_bytes = make_symlink_tar("link", "target");
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            false,
        )
        .unwrap();

        let meta = fs::symlink_metadata(dest.join("link")).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "in-dest symlink should exist"
        );
    }

    // ---------------------------------------------------------------------
    // Fix 1 (PRIMARY): the sparse-write path must NOT follow a symlink parent
    // component out of `dest`. Reproduces the host-escape: a prior entry plants
    // `foo -> <abs path OUTSIDE dest>`, then a sparse regular file under
    // `foo/...` tries to redirect the write through it. `safe_unpack` must
    // error AND write nothing at the escape target.
    // ---------------------------------------------------------------------
    #[cfg(unix)]
    #[test]
    fn test_safe_unpack_sparse_symlink_parent_escape_blocked() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();

        // Sentinel directory OUTSIDE dest (sibling under the temp dir). If the
        // escape worked, the payload would land here.
        let sentinel = temp_dir.path().join("ESCAPE");
        fs::create_dir(&sentinel).unwrap();

        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        // Plant the escaping symlink exactly as a prior tar entry would have:
        // `dest/foo` -> the sentinel dir outside dest. (Pre-planting instead of
        // relying on the tar crate's symlink-creation semantics keeps the test
        // deterministic; it reproduces the same on-disk state.)
        symlink(&sentinel, dest.join("foo")).unwrap();

        // A sparse regular file under `foo/...`: create_dir_all + open would
        // traverse the symlink parent and write into the sentinel. Small payload
        // + low sparse threshold forces the `unpack_sparse` path.
        let payload = vec![0xABu8; 4096];
        let tar_bytes = make_tar("foo/pwned.bin", &payload);

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let limits = SafeUnpackLimits {
            max_entries: 1_000,
            max_total_bytes: 1 << 30,
            sparse_threshold: 512, // 4096-byte payload takes the sparse path
        };
        let result = safe_unpack_with_limits(&mut archive, &dest, &limits);

        assert!(
            result.is_err(),
            "symlink-parent escape via the sparse path must be rejected"
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        // Nothing may have been written through the escaping symlink.
        assert!(
            !sentinel.join("pwned.bin").exists(),
            "host file was written OUTSIDE dest — escape not blocked"
        );
    }

    /// A machine's disk holds links to `/` (Wine's `z:`) and links with more
    /// `..` than directories above them. Each is restored as written, whatever
    /// name it goes by, and nothing under one is written to the host.
    #[cfg(unix)]
    #[test]
    fn a_guest_link_to_the_root_or_above_it_is_kept_as_written() {
        let link = |builder: &mut tar::Builder<Vec<u8>>, name: &str, target: &str, hard: bool| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(if hard {
                tar::EntryType::Link
            } else {
                tar::EntryType::Symlink
            });
            header.set_size(0);
            header.set_mode(0o777);
            builder.append_link(&mut header, name, target).unwrap();
        };
        let unpack = |tar_bytes: Vec<u8>, dest: &Path, owner_xattr: bool| {
            safe_unpack_guest_tree(
                &mut tar::Archive::new(tar_bytes.as_slice()),
                dest,
                &SafeUnpackLimits::from_env(),
                false,
                owner_xattr,
            )
        };
        for owner_xattr in [false, true] {
            let root = tempfile::tempdir().unwrap();
            if owner_xattr && !user_xattrs_supported(root.path()) {
                continue;
            }
            let dest = root.path().join("layer");
            fs::create_dir(&dest).unwrap();
            let links = [
                ("wine/dosdevices/z:", "/"),
                ("up", "../../../usr/lib"),
                ("over", "/../../x"),
                ("dot", "/."),
            ];
            let mut builder = tar::Builder::new(Vec::new());
            for (name, target) in links {
                link(&mut builder, name, target, false);
            }
            link(&mut builder, "copy/dosdevices/z:", links[0].0, true);
            link(&mut builder, "up", "up", true);
            unpack(builder.into_inner().unwrap(), &dest, owner_xattr).unwrap();
            for (name, target) in links.into_iter().chain([("copy/dosdevices/z:", "/")]) {
                assert_eq!(
                    fs::read_link(dest.join(name)).unwrap(),
                    Path::new(target),
                    "{name}"
                );
            }

            // A hostile layer: what it puts beneath the link stays off the host.
            let host = root.path().canonicalize().unwrap().join("host");
            fs::create_dir(&host).unwrap();
            fs::write(host.join("secret"), b"host data").unwrap();
            let beneath = format!("z{}", host.display());
            for size in [16usize, 4 << 20] {
                let mut builder = tar::Builder::new(Vec::new());
                link(&mut builder, "z", "/", false);
                let mut file = tar::Header::new_gnu();
                file.set_size(size as u64);
                file.set_mode(0o644);
                builder
                    .append_data(
                        &mut file,
                        format!("{beneath}/planted"),
                        vec![7u8; size].as_slice(),
                    )
                    .unwrap();
                let dest = root.path().join(format!("hostile-{size}"));
                fs::create_dir(&dest).unwrap();
                let _ = unpack(builder.into_inner().unwrap(), &dest, owner_xattr);
                assert!(!host.join("planted").exists(), "size={size}");
            }
            let mut builder = tar::Builder::new(Vec::new());
            link(&mut builder, "z", "/", false);
            link(&mut builder, "taken", &format!("{beneath}/secret"), true);
            let dest = root.path().join("hostile-hard-link");
            fs::create_dir(&dest).unwrap();
            let _ = unpack(builder.into_inner().unwrap(), &dest, owner_xattr);
            assert!(fs::symlink_metadata(dest.join("taken")).is_err());
        }
    }

    // ---------------------------------------------------------------------
    // Fix 1 (G): the sparse path must strip setuid/setgid/sticky bits, matching
    // the dense path — a hostile header must not yield a setuid host file.
    // ---------------------------------------------------------------------
    #[cfg(unix)]
    #[test]
    fn test_unpack_sparse_strips_setuid() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("suid.bin");
        let real_dest = temp_dir.path().canonicalize().unwrap();

        let data = vec![0x11u8; 4096];
        let tar_bytes = make_tar("suid.bin", &data);
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();

        // Header mode carries setuid (0o4000) + setgid (0o2000) + rwxr-xr-x.
        unpack_sparse(&mut entry, &dest, data.len() as u64, 0o6755, &real_dest).unwrap();

        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o0755,
            "setuid/setgid/sticky bits must be stripped on the sparse path"
        );
    }

    // ---------------------------------------------------------------------
    // Fix 3: an archive exceeding the entry-count ceiling is rejected.
    // ---------------------------------------------------------------------
    #[test]
    fn test_safe_unpack_rejects_too_many_entries() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        for i in 0..10 {
            let data = b"x";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            builder
                .append_data(&mut h, format!("file{i}.txt"), &data[..])
                .unwrap();
        }
        let tar_bytes = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let limits = SafeUnpackLimits {
            max_entries: 3,
            max_total_bytes: 1 << 30,
            sparse_threshold: SPARSE_WRITE_THRESHOLD,
        };
        let err = safe_unpack_with_limits(&mut archive, &dest, &limits).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("max entry count"));
    }

    // ---------------------------------------------------------------------
    // Fix 3: an archive exceeding the total-bytes ceiling is rejected.
    // ---------------------------------------------------------------------
    #[test]
    fn test_safe_unpack_rejects_total_bytes_over_cap() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let data = vec![0u8; 4096];
        let tar_bytes = make_tar("big.bin", &data);

        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let limits = SafeUnpackLimits {
            max_entries: 1_000,
            max_total_bytes: 1024, // 4096-byte entry exceeds this
            sparse_threshold: SPARSE_WRITE_THRESHOLD,
        };
        let err = safe_unpack_with_limits(&mut archive, &dest, &limits).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("max total size"));
    }

    /// A sparse disk is charged the bytes it stores, not its logical length:
    /// a large machine's checkpoint (here 64 MiB declared, 4 KiB stored) must
    /// extract under a ceiling far below its declared size.
    /// A sparse entry built with `write_sparse_header`, `logical` bytes long
    /// with 4 KiB stored, at `path`.
    fn sparse_archive(path: &str, logical: u64) -> Vec<u8> {
        let mut archive_bytes = Vec::new();
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_mode(0o644);
        header.set_mtime(0);
        crate::assets::write_sparse_header(&mut archive_bytes, header, logical, &[(0, 4096)])
            .unwrap();
        archive_bytes.extend_from_slice(&[9u8; 4096]);
        archive_bytes.extend(std::iter::repeat_n(0u8, 1024 * 2));
        archive_bytes
    }

    fn small_limits() -> SafeUnpackLimits {
        SafeUnpackLimits {
            max_entries: 1_000,
            max_total_bytes: 1024 * 1024,
            sparse_threshold: SPARSE_WRITE_THRESHOLD,
        }
    }

    /// Only checkpoint RAM and disk images are charged what they store: a hole
    /// anywhere else (an agent rootfs, a pack layer) is charged its length.
    #[test]
    fn a_sparse_entry_outside_checkpoint_images_is_charged_its_length() {
        let dest = tempfile::tempdir().unwrap();
        let bytes = sparse_archive("agent-rootfs/usr/lib/huge", 64 * 1024 * 1024);
        let mut archive = crate::meta_guard::guarded_archive(bytes.as_slice());
        let err = safe_unpack_with_limits(&mut archive, dest.path(), &small_limits()).unwrap_err();
        assert!(err.to_string().contains("exceeds max total size"), "{err}");
    }

    /// A checkpoint image may be sparse, but not claim a hole the host would
    /// hash for hours.
    #[test]
    fn a_checkpoint_image_past_the_logical_ceiling_is_refused() {
        let dest = tempfile::tempdir().unwrap();
        let bytes = sparse_archive("checkpoint/memory.bin", MAX_RUNTIME_IMAGE_BYTES + 1);
        let mut archive = crate::meta_guard::guarded_archive(bytes.as_slice());
        let err = safe_unpack_with_limits(&mut archive, dest.path(), &small_limits()).unwrap_err();
        assert!(
            err.to_string().contains("limit for a checkpoint image"),
            "{err}"
        );
    }

    /// The bytes a PAX `size` record makes the tar crate write are charged,
    /// though the header's own size field says 0.
    #[test]
    fn a_pax_size_record_is_charged() {
        let dest = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("size", b"2097152".as_slice())])
            .unwrap();
        let mut bytes = builder.into_inner().unwrap();
        bytes.truncate(bytes.len() - 1024);
        let mut header = tar::Header::new_ustar();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("big").unwrap();
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend(std::iter::repeat_n(1u8, 2 * 1024 * 1024));
        bytes.extend(std::iter::repeat_n(0u8, 1024));
        let mut archive = crate::meta_guard::guarded_archive(bytes.as_slice());
        let err = safe_unpack_with_limits(&mut archive, dest.path(), &small_limits()).unwrap_err();
        assert!(err.to_string().contains("exceeds max total size"), "{err}");
    }

    #[test]
    fn a_sparse_entry_is_charged_what_it_stores() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("dest");
        fs::create_dir(&dest).unwrap();
        const LOGICAL: u64 = 64 * 1024 * 1024;
        let data = vec![9u8; 4096];
        let mut archive_bytes = Vec::new();
        {
            let mut header = tar::Header::new_gnu();
            header.set_path("checkpoint/disks/storage/1").unwrap();
            header.set_mode(0o644);
            header.set_mtime(0);
            let stored = crate::assets::write_sparse_header(
                &mut archive_bytes,
                header,
                LOGICAL,
                &[(0, 4096)],
            )
            .unwrap();
            assert_eq!(stored, 4096);
            archive_bytes.extend_from_slice(&data);
            archive_bytes.extend(std::iter::repeat_n(0u8, 1024 * 2));
        }
        let mut archive = tar::Archive::new(archive_bytes.as_slice());
        let limits = SafeUnpackLimits {
            max_entries: 1_000,
            max_total_bytes: 1024 * 1024, // far below the 64 MiB declared size
            sparse_threshold: SPARSE_WRITE_THRESHOLD,
        };
        safe_unpack_with_limits(&mut archive, &dest, &limits).unwrap();
        let out = dest.join("checkpoint/disks/storage/1");
        assert_eq!(fs::metadata(&out).unwrap().len(), LOGICAL);
        assert_eq!(&fs::read(&out).unwrap()[..4096], &data[..]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn safe_unpack_uses_the_archived_sparse_extent_map() {
        use crate::assets::AssetCollector;
        use std::os::unix::fs::MetadataExt;

        const LOGICAL_SIZE: u64 = 64 * 1024 * 1024;
        let temp_dir = tempfile::tempdir().unwrap();
        let staging = temp_dir.path().join("staging");
        let collector = AssetCollector::new(staging.clone()).unwrap();
        let checkpoint = staging.join("checkpoint");
        fs::create_dir_all(&checkpoint).unwrap();
        let source = checkpoint.join("memory.bin");
        let mut source_file = File::create(&source).unwrap();
        source_file.set_len(LOGICAL_SIZE).unwrap();
        source_file.seek(SeekFrom::Start(4096)).unwrap();
        source_file.write_all(&[0xA5; 4096]).unwrap();
        source_file.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
        source_file.write_all(&[0x5A; 4096]).unwrap();
        source_file.sync_all().unwrap();

        let compressed = temp_dir.path().join("assets.tar.zst");
        collector.compress(&compressed, false).unwrap();
        let decoder = zstd::stream::Decoder::new(File::open(&compressed).unwrap()).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let output = temp_dir.path().join("output");
        fs::create_dir(&output).unwrap();
        safe_unpack(&mut archive, &output).unwrap();

        let restored = output.join("checkpoint/memory.bin");
        let metadata = fs::metadata(&restored).unwrap();
        assert_eq!(metadata.len(), LOGICAL_SIZE);
        assert!(metadata.blocks() * 512 < LOGICAL_SIZE / 4);
        let mut restored = File::open(restored).unwrap();
        let mut page = [0_u8; 4096];
        restored.seek(SeekFrom::Start(4096)).unwrap();
        restored.read_exact(&mut page).unwrap();
        assert_eq!(page, [0xA5; 4096]);
        restored.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
        restored.read_exact(&mut page).unwrap();
        assert_eq!(page, [0x5A; 4096]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn archived_sparse_extent_cannot_escape_through_a_symlink_parent() {
        use crate::assets::AssetCollector;
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let staging = temp_dir.path().join("staging");
        let collector = AssetCollector::new(staging.clone()).unwrap();
        let source_dir = staging.join("foo");
        fs::create_dir_all(&source_dir).unwrap();
        let mut source = File::create(source_dir.join("pwned.bin")).unwrap();
        source.set_len(64 * 1024 * 1024).unwrap();
        source.seek(SeekFrom::Start(4096)).unwrap();
        source.write_all(&[0xA5; 4096]).unwrap();
        source.sync_all().unwrap();
        let compressed = temp_dir.path().join("assets.tar.zst");
        collector.compress(&compressed, false).unwrap();

        let output = temp_dir.path().join("output");
        let outside = temp_dir.path().join("outside");
        fs::create_dir(&output).unwrap();
        fs::create_dir(&outside).unwrap();
        symlink(&outside, output.join("foo")).unwrap();
        let decoder = zstd::stream::Decoder::new(File::open(&compressed).unwrap()).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let error = safe_unpack(&mut archive, &output).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!outside.join("pwned.bin").exists());
    }

    #[test]
    fn test_unpack_sparse_preserves_data_integrity() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("data.raw");

        // Alternating 64 KiB zero and non-zero blocks: covers the skip-zero
        // path, the write-nonzero path, correct seek offsets, and the
        // ftruncate skeleton giving the right final size.
        let block = 64 * 1024;
        let mut data = vec![0u8; 8 * block];
        for i in (0..8).step_by(2) {
            data[i * block..(i + 1) * block].fill(0xFF);
        }

        let tar_bytes = make_tar("data.raw", &data);
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let mut entry = archive.entries().unwrap().next().unwrap().unwrap();

        let real_dest = temp_dir.path().canonicalize().unwrap();
        unpack_sparse(&mut entry, &dest, data.len() as u64, 0o644, &real_dest).unwrap();

        assert_eq!(fs::read(&dest).unwrap(), data);
    }

    #[test]
    fn test_cache_dir_format() {
        let dir = get_cache_dir(0xDEADBEEF).unwrap();
        assert!(dir.to_string_lossy().contains("deadbeef"));
    }

    #[test]
    fn test_is_extracted() {
        let temp_dir = tempfile::tempdir().unwrap();

        assert!(!is_extracted(temp_dir.path()));

        fs::write(temp_dir.path().join(EXTRACTION_MARKER), "").unwrap();
        assert!(is_extracted(temp_dir.path()));
    }

    #[test]
    fn an_invalidated_extraction_is_extracted_again() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("abcd1234");
        std::fs::create_dir_all(dir.join("checkpoint/disks")).unwrap();
        std::fs::write(dir.join(EXTRACTION_MARKER), "").unwrap();
        assert!(is_extracted(&dir));

        // A removal stopped right after this must not leave a tree that still
        // claims to be whole.
        invalidate_extraction(&dir).unwrap();
        assert!(!is_extracted(&dir));
        assert!(dir.join("checkpoint/disks").is_dir());
        invalidate_extraction(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_tree_must_be_gone_before_replacement() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("entry");
        let dir = cache.join("readonly");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old"), b"old").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        // Privileged callers may succeed even with read-only directories.
        let result = clear_for_extraction(&cache);
        if dir.exists() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(result.is_err() || !cache.exists());
    }

    #[test]
    fn replacing_a_cache_keeps_stopped_daemon_disks() {
        for disk in ["storage.ext4", "overlay.raw"] {
            let temp = tempfile::tempdir().unwrap();
            let cache = temp.path().join("entry");
            let daemon = cache.join("daemon");
            fs::create_dir_all(&daemon).unwrap();
            fs::write(daemon.join(disk), b"saved").unwrap();
            assert!(clear_for_extraction(&cache).is_err());
            assert_eq!(fs::read(daemon.join(disk)).unwrap(), b"saved");
            fs::remove_file(daemon.join(disk)).unwrap();
            clear_for_extraction(&cache).unwrap();
        }
    }

    #[test]
    fn test_is_extracted_partial() {
        let temp_dir = tempfile::tempdir().unwrap();

        // Simulate partial extraction - files exist but no marker
        fs::create_dir_all(temp_dir.path().join("lib")).unwrap();
        fs::write(temp_dir.path().join("lib/libkrun.dylib"), "partial").unwrap();

        assert!(!is_extracted(temp_dir.path()));
    }

    /// A private cache is named by a CRC-32 anyone can forge: one extracted from
    /// a different artifact, or from before its digest was recorded, is never
    /// taken for an extraction of this one.
    #[test]
    fn a_cache_is_reused_only_for_the_artifact_it_was_extracted_from() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("deadbeef");
        fs::create_dir_all(&cache).unwrap();
        mark_extracted(&cache).unwrap();
        let trusted = temp.path().join("trusted.smolmachine");
        let colliding = temp.path().join("colliding.smolmachine");
        fs::write(&trusted, b"trusted pack").unwrap();
        fs::write(&colliding, b"colliding pack").unwrap();
        let hashed = std::cell::Cell::new(0);
        let reuse = |path: &Path| {
            extracted_from(&cache, path, || {
                hashed.set(hashed.get() + 1);
                file_sha256(path)
            })
            .unwrap()
            .0
        };
        assert!(!reuse(&trusted), "an unrecorded cache is extracted again");
        let later = std::time::SystemTime::now() + 5 * SETTLED_AFTER;
        record_extracted_from_at(&cache, &file_sha256(&colliding).unwrap(), &colliding, later)
            .unwrap();
        assert!(
            !reuse(&trusted),
            "another artifact's extraction is not reused"
        );
        hashed.set(0);
        assert!(reuse(&colliding));
        assert_eq!(hashed.get(), 0, "the same unchanged file is not read again");
        // A copy of the same bytes is another file: hashed, then reused.
        let copy = temp.path().join("copy.smolmachine");
        fs::copy(&colliding, &copy).unwrap();
        assert!(reuse(&copy));
        assert_eq!(hashed.get(), 1);
        fs::write(cache.join("planted"), b"x").unwrap();
        clear_for_extraction(&cache).unwrap();
        assert!(!cache.exists(), "nothing the other artifact left survives");
    }

    /// Rewrite `pack` in place with the bytes it has, as a later rewrite: one
    /// inside the tick of the write before it is what `SETTLED_AFTER` is for.
    fn rewrite_later(pack: &Path) {
        let contents = fs::read(pack).unwrap();
        let before = fs::metadata(pack).unwrap().modified().unwrap();
        fs::write(pack, contents).unwrap();
        let file = fs::OpenOptions::new().write(true).open(pack).unwrap();
        file.set_modified(before + std::time::Duration::from_secs(1))
            .unwrap();
    }

    /// A launch skips re-checking a pack only while the file it extracted
    /// from is untouched: a rewrite in place is a different file.
    #[test]
    fn a_pack_is_unchanged_only_until_it_is_rewritten() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("deadbeef");
        fs::create_dir_all(&cache).unwrap();
        let pack = temp.path().join("app.smolmachine");
        fs::write(&pack, b"the pack").unwrap();
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);

        let later = std::time::SystemTime::now() + 5 * SETTLED_AFTER;
        record_extracted_from_at(&cache, "abc", &pack, later).unwrap();
        assert_eq!(
            extracted_unchanged(&cache, &pack).unwrap(),
            None,
            "an incomplete extraction is not reused"
        );
        mark_extracted(&cache).unwrap();
        assert_eq!(
            extracted_unchanged(&cache, &pack).unwrap().as_deref(),
            Some("abc")
        );

        rewrite_later(&pack);
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);
    }

    /// A pack just written is not known by its identity: a rewrite within the
    /// tick of that write would have the same one. It is hashed until it has
    /// been left alone, and known by its identity from then on.
    #[test]
    fn a_pack_just_written_is_hashed_until_it_has_been_left_alone() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("deadbeef");
        fs::create_dir_all(&cache).unwrap();
        mark_extracted(&cache).unwrap();
        let pack = temp.path().join("app.smolmachine");
        fs::write(&pack, b"the pack").unwrap();
        let digest = file_sha256(&pack).unwrap();
        let hashed = std::cell::Cell::new(0);
        let reuse = |now: std::time::SystemTime| {
            extracted_from_at(
                &cache,
                &pack,
                || {
                    hashed.set(hashed.get() + 1);
                    file_sha256(&pack)
                },
                now,
            )
            .unwrap()
            .0
        };
        let now = std::time::SystemTime::now();

        record_extracted_from(&cache, &digest, &pack).unwrap();
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);
        assert!(reuse(now), "the same bytes are still reused");
        assert!(reuse(now));
        assert_eq!(hashed.get(), 2, "and read each time while the file is new");

        // Left alone long enough, one more read records its identity.
        let later = now + 5 * SETTLED_AFTER;
        assert!(reuse(later));
        assert_eq!(hashed.get(), 3);
        assert_eq!(
            extracted_unchanged(&cache, &pack).unwrap(),
            Some(digest.clone())
        );
        assert!(reuse(later));
        assert_eq!(hashed.get(), 3, "the unchanged file is not read again");

        rewrite_later(&pack);
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);

        // A file whose time is ahead of the clock never settles.
        let ahead = fs::OpenOptions::new().write(true).open(&pack).unwrap();
        ahead.set_modified(later + 5 * SETTLED_AFTER).unwrap();
        record_extracted_from_at(&cache, &digest, &pack, later).unwrap();
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);
    }

    /// A pack whose metadata alone changed (a chmod, a touch, the same release
    /// downloaded again) is hashed once, then known by its new identity: not
    /// read in full on every launch after.
    #[cfg(unix)]
    #[test]
    fn a_pack_whose_metadata_changed_is_hashed_once_then_known_again() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("deadbeef");
        fs::create_dir_all(&cache).unwrap();
        mark_extracted(&cache).unwrap();
        let pack = temp.path().join("app.smolmachine");
        fs::write(&pack, b"the pack").unwrap();
        let digest = file_sha256(&pack).unwrap();
        let hashed = std::cell::Cell::new(0);
        let reuse = |now: std::time::SystemTime| {
            extracted_from_at(
                &cache,
                &pack,
                || {
                    hashed.set(hashed.get() + 1);
                    file_sha256(&pack)
                },
                now,
            )
            .unwrap()
            .0
        };
        let later = || std::time::SystemTime::now() + 5 * SETTLED_AFTER;
        record_extracted_from(&cache, &digest, &pack).unwrap();
        assert!(reuse(later()));
        assert_eq!(hashed.get(), 1);

        fs::set_permissions(&pack, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(extracted_unchanged(&cache, &pack).unwrap(), None);
        assert!(reuse(later()), "the same bytes are still reused");
        assert_eq!(hashed.get(), 2);
        assert!(reuse(later()));
        assert!(reuse(later()));
        assert_eq!(hashed.get(), 2, "known by its new identity, not read again");
    }

    /// A pack cannot vouch for its own extraction. One that carries the
    /// completion marker and a trusted artifact's digest is refused, and what
    /// it had unpacked goes with it, so there is no entry for that artifact to
    /// reuse; nor does a pack leave one that fails only once its files are in
    /// place.
    #[test]
    fn a_failed_extraction_leaves_no_entry_for_another_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let trusted = temp.path().join("trusted.smolmachine");
        fs::write(&trusted, b"trusted pack").unwrap();
        let digest = format!("{}\n", file_sha256(&trusted).unwrap());
        let cache = temp.path().join("deadbeef");
        let reusable = || {
            extracted_from(&cache, &trusted, || file_sha256(&trusted))
                .unwrap()
                .0
        };
        let regular = |builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        };

        let mut builder = tar::Builder::new(Vec::new());
        regular(&mut builder, "lib/libkrunfw.so.5", b"another pack's");
        regular(&mut builder, EXTRACTION_MARKER, b"");
        regular(&mut builder, EXTRACTED_FROM, digest.as_bytes());
        // Refused on its own account, and last: no later step would have
        // replaced the records above.
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        builder
            .append_link(&mut link, "refused", "anything")
            .unwrap();
        let (colliding, footer) = checkpoint_file(temp.path(), &builder.into_inner().unwrap(), b"");
        extract_sidecar(&colliding, &cache, &footer, true, false).unwrap_err();
        assert!(!cache.exists(), "a refused pack's files are not kept");
        assert!(!reusable());

        // Unpacks whole, and fails after: `lib` is where the libraries go.
        #[cfg(unix)]
        {
            let mut builder = tar::Builder::new(Vec::new());
            regular(&mut builder, "lib", b"not a directory");
            let (colliding, footer) =
                checkpoint_file(temp.path(), &builder.into_inner().unwrap(), b"");
            extract_sidecar(&colliding, &cache, &footer, true, false).unwrap_err();
            assert!(!cache.exists(), "a failed extraction is not kept");
            assert!(!reusable());
        }
    }

    #[test]
    fn test_sidecar_path_for() {
        let exe = Path::new("/path/to/my-app");
        let sidecar = sidecar_path_for(exe);
        assert_eq!(sidecar, PathBuf::from("/path/to/my-app.smolmachine"));
    }

    #[test]
    fn test_sidecar_mode_detection() {
        let sidecar_footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 1000,
            manifest_offset: 1000,
            manifest_size: 500,
            checksum: 0x12345678,
        };
        assert!(is_sidecar_mode(&sidecar_footer));

        let embedded_footer = PackFooter {
            stub_size: 50000,
            assets_offset: 50000,
            assets_size: 1000,
            manifest_offset: 51000,
            manifest_size: 500,
            checksum: 0x12345678,
        };
        assert!(!is_sidecar_mode(&embedded_footer));
    }

    #[test]
    fn test_create_storage_disk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let disk_path = temp_dir.path().join("test.ext4");

        create_storage_disk(&disk_path, 1024 * 1024).unwrap();

        assert!(disk_path.exists());
        assert_eq!(fs::metadata(&disk_path).unwrap().len(), 1024 * 1024);
    }

    #[test]
    fn test_copy_overlay_template_fails_when_none() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("overlay.raw");

        let result = copy_overlay_template(temp_dir.path(), None, &dest, None, None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn test_copy_overlay_template_fails_when_missing() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest = temp_dir.path().join("overlay.raw");

        let result =
            copy_overlay_template(temp_dir.path(), Some("nonexistent.raw"), &dest, None, None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn test_copy_overlay_template_copies_and_extends() {
        let temp_dir = tempfile::tempdir().unwrap();
        let template = temp_dir.path().join("overlay.raw");
        let dest = temp_dir.path().join("output.raw");

        // Create a small template file (1 KB)
        let template_data = vec![0u8; 1024];
        fs::write(&template, &template_data).unwrap();

        // Copy without any size override or logical size
        copy_overlay_template(temp_dir.path(), Some("overlay.raw"), &dest, None, None).unwrap();
        assert_eq!(fs::metadata(&dest).unwrap().len(), 1024);

        // Copy with overlay_logical_size set — dest should be extended
        let dest2 = temp_dir.path().join("output2.raw");
        copy_overlay_template(
            temp_dir.path(),
            Some("overlay.raw"),
            &dest2,
            None,
            Some(4096),
        )
        .unwrap();
        assert_eq!(fs::metadata(&dest2).unwrap().len(), 4096);
    }

    #[test]
    fn test_copy_overlay_template_size_gb_takes_max() {
        let temp_dir = tempfile::tempdir().unwrap();
        let template = temp_dir.path().join("overlay.raw");
        fs::write(&template, vec![0u8; 1024]).unwrap();

        // size_gb_override wins when larger than overlay_logical_size
        let dest = temp_dir.path().join("out_a.raw");
        copy_overlay_template(
            temp_dir.path(),
            Some("overlay.raw"),
            &dest,
            Some(1), // 1 GiB
            Some(4096),
        )
        .unwrap();
        assert_eq!(fs::metadata(&dest).unwrap().len(), 1024 * 1024 * 1024);

        // overlay_logical_size wins when larger than size_gb_override
        let dest2 = temp_dir.path().join("out_b.raw");
        copy_overlay_template(
            temp_dir.path(),
            Some("overlay.raw"),
            &dest2,
            None,
            Some(8192), // overlay_logical_size bigger than template but smaller than size_gb_override test above
        )
        .unwrap();
        assert_eq!(fs::metadata(&dest2).unwrap().len(), 8192);
    }

    #[test]
    fn test_copy_overlay_template_rejects_traversal_path() {
        let temp_dir = tempfile::tempdir().unwrap();
        let outside = temp_dir.path().join("outside.raw");
        let dest = temp_dir.path().join("overlay.raw");
        fs::write(&outside, b"x").unwrap();

        let result =
            copy_overlay_template(temp_dir.path(), Some("../outside.raw"), &dest, None, None);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn test_create_or_copy_storage_disk_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let temp_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("storage-template.ext4");
        fs::write(&outside_file, b"template").unwrap();

        symlink(outside_dir.path(), temp_dir.path().join("symlink-out")).unwrap();

        let storage_path = temp_dir.path().join("storage.ext4");
        let result = create_or_copy_storage_disk(
            temp_dir.path(),
            Some("symlink-out/storage-template.ext4"),
            &storage_path,
            None,
            None,
        );
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn host_layers_gate_needs_a_pack_whose_agent_mounts_userxattr() {
        assert!(!packed_agent_mounts_userxattr("1.16.1"));
        assert!(!packed_agent_mounts_userxattr("1.8.2"));
        assert!(packed_agent_mounts_userxattr("1.16.2"));
        assert!(packed_agent_mounts_userxattr("1.17.0"));
        assert!(packed_agent_mounts_userxattr("2.0.0"));
    }

    /// A cache entry whose layers were staged for the guest: one layer tar,
    /// the stacking order beside it, and the completion marker that freezes
    /// the decision.
    fn staged_cache_entry(root: &Path, layer_id: &str) -> PathBuf {
        let cache_dir = root.join("entry");
        let layers = cache_dir.join("layers");
        fs::create_dir_all(&layers).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o600);
        header.set_uid(1000);
        header.set_gid(1000);
        header.set_size(1);
        header.set_cksum();
        builder
            .append_data(&mut header, "secret", &b"s"[..])
            .unwrap();
        fs::write(
            layers.join(format!("{layer_id}.tar")),
            builder.into_inner().unwrap(),
        )
        .unwrap();
        fs::write(layers.join(LAYER_ORDER_FILE), layer_id).unwrap();
        fs::write(cache_dir.join(EXTRACTION_MARKER), "").unwrap();
        cache_dir
    }

    /// A layer tar holding one small regular file per name, in order.
    fn layer_tar_with(dir: &Path, names: &[&str]) -> PathBuf {
        let mut builder = tar::Builder::new(Vec::new());
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(1);
            // `append_data` would refuse some of these names on a Windows
            // host; the bytes are what a Linux-built layer carries.
            header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_cksum();
            builder.append(&header, &b"x"[..]).unwrap();
        }
        let tar = dir.join("layer.tar");
        fs::write(&tar, builder.into_inner().unwrap()).unwrap();
        tar
    }

    /// The names Win32 refuses or rewrites are told apart from the ones it
    /// stores as written, Debian's `<package>:amd64.list` among them.
    #[test]
    fn names_windows_cannot_hold_are_recognised() {
        for name in [
            "libss2:amd64.triggers",
            "a:b.txt",
            "what?",
            "a*b",
            "quo\"te",
            "pipe|d",
            "<x>",
            "back\\slash",
            "tab\there",
            "trailing.",
            "trailing ",
            "NUL",
            "con",
            "com1",
            "LPT9",
        ] {
            assert!(
                windows_cannot_hold_name(name.as_bytes(), false).is_some(),
                "{name:?} should be refused"
            );
        }
        assert!(windows_cannot_hold_name(&[0xff, 0xfe], false).is_some());
        for name in [
            ".",
            "..",
            "",
            "libss2",
            ".hidden",
            "a b",
            "a.b.c",
            "null",
            "console",
            "com10",
            "aux.h",
            "nul.txt",
            "\u{e9}t\u{e9}",
        ] {
            assert!(
                windows_cannot_hold_name(name.as_bytes(), false).is_none(),
                "{name:?} should be accepted"
            );
        }
        // A device name with an extension is the device on some Windows
        // versions only, so only the cautious reading counts it.
        assert!(windows_cannot_hold_name(b"aux.h", true).is_some());
        assert!(windows_cannot_hold_name(b"nul.txt", true).is_some());
        assert!(windows_cannot_hold_name(b"auxiliary.h", true).is_none());
        assert!(
            windows_cannot_hold_path(b"./var/lib/dpkg/info/libss2:amd64.list", false).is_some()
        );
        assert!(windows_cannot_hold_path(b"./var/lib/dpkg/info/libss2.list", false).is_none());
    }

    /// A layer is scanned for the first entry a Windows directory cannot hold:
    /// a reserved name, or a name that differs from an earlier one only in
    /// case, at any depth. A layer without either passes.
    #[test]
    fn a_layer_windows_cannot_hold_names_its_first_such_entry() {
        let root = tempfile::tempdir().unwrap();
        let fits = layer_tar_with(
            root.path(),
            &[
                "./etc/hostname",
                "./usr/lib/a.so",
                "./usr/lib/b.so",
                "./usr/lib/a.so",
            ],
        );
        assert_eq!(layer_entry_windows_cannot_hold(&fits), None);

        let colon = layer_tar_with(
            root.path(),
            &[
                "./etc/hostname",
                "./var/lib/dpkg/info/libss2:amd64.triggers",
            ],
        );
        let found = layer_entry_windows_cannot_hold(&colon).unwrap();
        assert!(found.contains("libss2:amd64.triggers"), "{found}");

        let case = layer_tar_with(
            root.path(),
            &["./usr/include/xt_CONNMARK.h", "./usr/include/xt_connmark.h"],
        );
        let found = layer_entry_windows_cannot_hold(&case).unwrap();
        assert!(found.contains("only in case"), "{found}");

        let dir_case = layer_tar_with(root.path(), &["./usr/Share/a", "./usr/share/b"]);
        let found = layer_entry_windows_cannot_hold(&dir_case).unwrap();
        assert!(found.contains("usr/share"), "{found}");

        assert_eq!(
            layer_entry_windows_cannot_hold(&root.path().join("missing.tar")),
            None
        );
    }

    /// The verdict for a cache entry is computed once and kept beside its
    /// layers, so a later start does not read the tars again.
    #[test]
    fn the_layer_name_verdict_is_recorded_per_cache_entry() {
        let root = tempfile::tempdir().unwrap();
        let cache_dir = root.path().join("entry");
        let layers = cache_dir.join("layers");
        fs::create_dir_all(&layers).unwrap();
        let tar = layer_tar_with(root.path(), &["./root/a:b.txt"]);
        fs::rename(&tar, layers.join("aaaa.tar")).unwrap();
        let found = layers_windows_cannot_hold(&cache_dir).unwrap();
        assert!(found.contains("a:b.txt"), "{found}");
        assert_eq!(
            fs::read_to_string(cache_dir.join(LAYER_NAMES_MARKER)).unwrap(),
            found
        );
        fs::remove_file(layers.join("aaaa.tar")).unwrap();
        assert_eq!(layers_windows_cannot_hold(&cache_dir), Some(found));

        let clean = root.path().join("clean");
        fs::create_dir_all(clean.join("layers")).unwrap();
        let tar = layer_tar_with(root.path(), &["./root/ab.txt"]);
        fs::rename(&tar, clean.join("layers").join("bbbb.tar")).unwrap();
        assert_eq!(layers_windows_cannot_hold(&clean), None);
        assert_eq!(
            fs::read_to_string(clean.join(LAYER_NAMES_MARKER)).unwrap(),
            ""
        );
        // Only a Windows host acts on the verdict.
        assert_eq!(host_can_hold_layer_names(&cache_dir), !cfg!(windows));
        assert!(host_can_hold_layer_names(&clean));
    }

    /// On Windows a pack whose layer holds a name the host cannot store keeps
    /// its layers staged for the guest on every cache hit, where it used to
    /// fail the extraction (os error 123); a layer the host can hold is still
    /// unpacked there.
    #[cfg(windows)]
    #[test]
    fn windows_leaves_layers_it_cannot_hold_staged_for_the_guest() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let engine = env!("CARGO_PKG_VERSION");
        let no_sidecar = root.path().join("missing.smolmachine");

        let cache_dir = staged_cache_entry(&root.path().join("debian"), "cccc");
        let tar = layer_tar_with(
            root.path(),
            &[
                "./etc/hostname",
                "./var/lib/dpkg/info/libss2:amd64.triggers",
            ],
        );
        fs::rename(&tar, cache_dir.join("layers").join("cccc.tar")).unwrap();
        for _ in 0..2 {
            assert!(!upgrade_staged_layers(&no_sidecar, &cache_dir, Some(engine), false).unwrap());
            assert!(!cache_dir.join(HOST_LAYERS_MARKER).exists());
            assert!(cache_dir.join("layers").join("cccc.tar").is_file());
            assert!(!cache_dir.join("layers").join("cccc").exists());
        }

        let clean = staged_cache_entry(&root.path().join("alpine"), "dddd");
        assert!(upgrade_staged_layers(&no_sidecar, &clean, Some(engine), false).unwrap());
        assert!(clean.join(HOST_LAYERS_MARKER).exists());
        assert!(clean.join("layers").join("dddd").join("secret").is_file());
    }

    /// Where the host has to unpack a tar itself, a file Windows would store
    /// under another name fails the unpack and names the entry, and nothing
    /// is written under the rewritten name.
    #[cfg(windows)]
    #[test]
    fn windows_refuses_to_unpack_a_file_under_another_name() {
        let root = tempfile::tempdir().unwrap();
        for name in [
            "./root/a:b.txt",
            "./var/lib/dpkg/info/libss2:amd64.triggers",
        ] {
            let tar = layer_tar_with(root.path(), &["./etc/hostname", name]);
            let dest = root.path().join("out");
            let _ = fs::remove_dir_all(&dest);
            fs::create_dir_all(&dest).unwrap();
            let mut archive = tar::Archive::new(File::open(&tar).unwrap());
            let err = safe_unpack(&mut archive, &dest).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidFilename, "{err}");
            assert!(
                err.to_string().contains(name.trim_start_matches("./")),
                "{err}"
            );
            assert!(dest.join("etc").join("hostname").is_file());
            assert!(!dest.join("root").join("a").exists());
            assert!(!dest.join("var/lib/dpkg/info/libss2").exists());
        }
    }

    /// The upgrade is decided for the agent that will boot the entry: a pack
    /// that carries an agent unable to mount the override xattr keeps its
    /// staged tars, and an entry already unpacked on the host is left alone.
    #[test]
    fn staged_layers_stay_staged_unless_the_booting_agent_can_use_host_layers() {
        let root = tempfile::tempdir().unwrap();
        let cache_dir = staged_cache_entry(root.path(), "aaaa");
        let no_sidecar = root.path().join("missing.smolmachine");
        assert!(!upgrade_staged_layers(&no_sidecar, &cache_dir, Some("1.16.0"), false).unwrap());
        assert!(!upgrade_staged_layers(&no_sidecar, &cache_dir, None, false).unwrap());
        assert!(!cache_dir.join(HOST_LAYERS_MARKER).exists());
        assert!(cache_dir.join("layers").join("aaaa.tar").is_file());
        fs::write(cache_dir.join(HOST_LAYERS_MARKER), "").unwrap();
        assert!(!upgrade_staged_layers(&no_sidecar, &cache_dir, Some("9.0.0"), false).unwrap());
    }

    /// A cache hit finishes an extraction that an older engine left staged:
    /// the tars are unpacked on the host with their ownership in the override
    /// xattr, the entry is marked so the next hit does nothing, and the tars
    /// stay for any guest already reading them. Linux only: on macOS the
    /// unpacked layers live in a case-sensitive volume this test would have
    /// to mount.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cache_hit_unpacks_staged_layers_on_the_host_for_an_agent_that_can_use_them() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        set_host_layers_probe(|| true);
        let cache_dir = staged_cache_entry(root.path(), "bbbb");
        let no_sidecar = root.path().join("missing.smolmachine");
        let engine = env!("CARGO_PKG_VERSION");
        assert!(upgrade_staged_layers(&no_sidecar, &cache_dir, Some(engine), false).unwrap());
        assert!(cache_dir.join(HOST_LAYERS_MARKER).exists());
        let layers = cache_dir.join("layers");
        let secret = layers.join("bbbb").join("secret");
        assert!(secret.is_file());
        assert_eq!(
            read_user_xattr(&secret, OVERRIDE_STAT_XATTR).as_deref(),
            Some("1000:1000:0600")
        );
        assert_eq!(
            fs::read_to_string(layers.join(OPAQUE_XATTR_MARKER))
                .unwrap()
                .trim(),
            "user"
        );
        assert_eq!(
            fs::read_to_string(layers.join(LAYER_ORDER_FILE)).unwrap(),
            "bbbb"
        );
        assert!(layers.join("bbbb.tar").is_file());
        assert!(!upgrade_staged_layers(&no_sidecar, &cache_dir, Some(engine), false).unwrap());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn read_user_xattr(path: &Path, name: &str) -> Option<String> {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let c_name = std::ffi::CString::new(name).unwrap();
        let mut buf = vec![0u8; 64];
        #[cfg(target_os = "macos")]
        let n = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        #[cfg(target_os = "linux")]
        let n = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        (n >= 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    #[cfg(windows)]
    fn read_user_xattr(path: &Path, name: &str) -> Option<String> {
        let mut stream = path.as_os_str().to_os_string();
        stream.push(":");
        stream.push(name);
        fs::read(stream)
            .ok()
            .map(|value| String::from_utf8_lossy(&value).into_owned())
    }

    /// A pack's only layer is a merged view, so its `.wh.` names are files the
    /// machine held (a container runtime's overlay data, say) and are kept as
    /// files; over other layers the same name is a whiteout and is translated.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_single_layer_keeps_wh_files_and_a_stacked_layer_translates_them() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let tar_path = root.path().join("layer.tar");
        let mut builder = tar::Builder::new(File::create(&tar_path).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(4);
        header.set_cksum();
        builder
            .append_data(
                &mut header,
                "var/lib/docker/diff/etc/.wh.gone",
                &b"kept"[..],
            )
            .unwrap();
        builder.finish().unwrap();
        drop(builder);

        let single = root.path().join("single");
        super::materialize_tar_dir(&tar_path, &single, false, true, false).unwrap();
        assert_eq!(
            fs::read(single.join("var/lib/docker/diff/etc/.wh.gone")).unwrap(),
            b"kept"
        );
        assert_eq!(
            read_user_xattr(
                &single.join("var/lib/docker/diff/etc"),
                OVERLAY_OPAQUE_XATTR
            ),
            None,
            "a kept .wh. file must not turn its directory into xwhiteouts"
        );

        let stacked = root.path().join("stacked");
        super::materialize_tar_dir(&tar_path, &stacked, false, true, true).unwrap();
        assert!(!stacked.join("var/lib/docker/diff/etc/.wh.gone").exists());
        assert!(
            stacked.join("var/lib/docker/diff/etc/gone").exists(),
            "becomes the whiteout"
        );
        assert_eq!(
            read_user_xattr(
                &stacked.join("var/lib/docker/diff/etc"),
                OVERLAY_OPAQUE_XATTR
            )
            .as_deref(),
            Some("x"),
            "the translated whiteout's directory must be marked xwhiteouts"
        );
    }

    /// A translated whiteout is a regular file on the host, so virtiofs
    /// reports it as DT_REG and overlayfs never confirms it during a merged
    /// readdir: the deleted name leaked while lookup (which sees the faked 0:0
    /// device) hid it. The extraction must mark the whiteout's directory as an
    /// xwhiteouts directory, which makes overlayfs verify regular entries by
    /// lookup. An opaque directory keeps `y` regardless of tar order.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_translated_whiteout_marks_its_directory_for_readdir() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(&mut header, path, &b""[..]).unwrap();
        };
        add("plain/.wh.gone");
        add(".wh.rootgone");
        // The opaque marker comes first: the later whiteout must not downgrade
        // the directory to `x`.
        add("opaque/.wh..wh..opq");
        add("opaque/.wh.gone");
        let bytes = builder.into_inner().unwrap();

        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(bytes.as_slice());
        safe_unpack_with_policy(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        let marker = |rel: &str| read_user_xattr(&dest.join(rel), OVERLAY_OPAQUE_XATTR);
        assert_eq!(marker("plain").as_deref(), Some("x"));
        assert_eq!(marker("").as_deref(), Some("x"));
        assert_eq!(
            marker("opaque").as_deref(),
            Some("y"),
            "an opaque directory must keep y, whichever marker the tar lists last"
        );
    }

    /// A layer's link to a host path (`abs -> /home/me`) names the image's own
    /// A pack that plants a link to a host directory must not reach it through
    /// a later entry: a directory entry standing on the link, or a `..` name
    /// beneath it, never changes the host directory's mode.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn entries_through_a_planted_link_leave_host_modes_alone() {
        use std::os::unix::fs::PermissionsExt;
        for owner_xattr in [false, true] {
            let root = tempfile::tempdir().unwrap();
            if owner_xattr && !user_xattrs_supported(root.path()) {
                continue;
            }
            let host = root.path().join("host");
            fs::create_dir_all(host.join("inner")).unwrap();
            fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(host.join("inner"), fs::Permissions::from_mode(0o700)).unwrap();
            let host_abs = host.canonicalize().unwrap();

            let mut builder = tar::Builder::new(Vec::new());
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_mode(0o777);
            link.set_size(0);
            link.set_link_name(&host_abs).unwrap();
            link.set_cksum();
            builder.append_data(&mut link, "data", &b""[..]).unwrap();
            let mut inner = tar::Header::new_gnu();
            inner.set_entry_type(tar::EntryType::Symlink);
            inner.set_mode(0o777);
            inner.set_size(0);
            inner.set_link_name(host_abs.join("inner")).unwrap();
            inner.set_cksum();
            builder.append_data(&mut inner, "a", &b""[..]).unwrap();
            // A directory entry standing on the link.
            let mut dir = tar::Header::new_gnu();
            dir.set_entry_type(tar::EntryType::Directory);
            dir.set_mode(0o777);
            dir.set_size(0);
            dir.set_cksum();
            builder.append_data(&mut dir, "data/", &b""[..]).unwrap();
            // `a/../` resolves, through the link, to the host directory. The
            // tar crate refuses to write such names, so set it in the header.
            let mut dotdot = tar::Header::new_gnu();
            dotdot.set_entry_type(tar::EntryType::Directory);
            dotdot.set_mode(0o777);
            dotdot.set_size(0);
            dotdot.as_old_mut().name[..5].copy_from_slice(b"a/../");
            dotdot.set_cksum();
            builder.append(&dotdot, &b""[..]).unwrap();
            let tar_bytes = builder.into_inner().unwrap();

            let dest = root.path().join("layer");
            fs::create_dir(&dest).unwrap();
            let mut archive = tar::Archive::new(tar_bytes.as_slice());
            let _ = safe_unpack_guest_tree(
                &mut archive,
                &dest,
                &SafeUnpackLimits::from_env(),
                false,
                owner_xattr,
            );
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&host), 0o700, "owner_xattr={owner_xattr}");
            assert_eq!(
                mode(&host.join("inner")),
                0o700,
                "owner_xattr={owner_xattr}"
            );
            assert!(!host.join("x").exists(), "owner_xattr={owner_xattr}");
        }
    }

    /// path: whiteouts beneath it land inside the layer, never on the host.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_whiteout_beneath_a_link_out_of_the_layer_never_touches_the_host() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        // What a hostile layer aims at: files outside the extraction.
        let host = root.path().join("host");
        fs::create_dir_all(host.join("victim-dir")).unwrap();
        fs::write(host.join("victim-file"), b"host data").unwrap();
        fs::write(host.join("victim-dir/inner"), b"host data").unwrap();
        let host_abs = host.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        header.set_link_name(&host_abs).unwrap();
        header.set_cksum();
        builder.append_data(&mut header, "abs", &b""[..]).unwrap();
        for whiteout in [
            "abs/.wh.victim-file",
            "abs/.wh.victim-dir",
            "abs/.wh..wh..opq",
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_size(0);
            header.set_cksum();
            builder
                .append_data(&mut header, whiteout, &b""[..])
                .unwrap();
        }
        let tar_bytes = builder.into_inner().unwrap();

        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        assert_eq!(fs::read(host.join("victim-file")).unwrap(), b"host data");
        assert_eq!(
            fs::read(host.join("victim-dir/inner")).unwrap(),
            b"host data"
        );
        assert_eq!(read_user_xattr(&host, OVERLAY_OPAQUE_XATTR), None);
        // The link names the image's own path, as it does in the guest.
        let inside = dest.join(host_abs.strip_prefix("/").unwrap());
        assert!(
            inside.join("victim-file").exists(),
            "the whiteout lands inside the layer"
        );
        assert!(inside.join("victim-dir").is_file());
    }

    /// Host-side extraction that describes ownership to the guest: every
    /// entry's archived owner and mode land in libkrun's override xattr, the
    /// host copy stays readable, OCI whiteouts become faked 0:0 character
    /// devices and opaque markers become `user.overlay.opaque`.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn owner_xattr_extraction_records_owners_and_translates_whiteouts() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str,
                       kind: tar::EntryType,
                       mode: u32,
                       uid: u64,
                       gid: u64,
                       data: &[u8],
                       link: Option<&str>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_uid(uid);
            header.set_gid(gid);
            header.set_size(data.len() as u64);
            if let Some(link) = link {
                header.set_link_name(link).unwrap();
            }
            header.set_cksum();
            builder.append_data(&mut header, path, data).unwrap();
        };
        add(
            "private/",
            tar::EntryType::Directory,
            0o700,
            1000,
            1000,
            b"",
            None,
        );
        add(
            "private/secret",
            tar::EntryType::Regular,
            0o600,
            1000,
            1000,
            b"s",
            None,
        );
        add("bin/", tar::EntryType::Directory, 0o755, 0, 0, b"", None);
        add(
            "bin/passwd",
            tar::EntryType::Regular,
            0o4755,
            0,
            0,
            b"p",
            None,
        );
        add(
            "bin/ln",
            tar::EntryType::Symlink,
            0o777,
            0,
            0,
            b"",
            Some("passwd"),
        );
        add(
            "bin/.wh.gone",
            tar::EntryType::Regular,
            0o644,
            0,
            0,
            b"",
            None,
        );
        add(
            ".wh.rootgone",
            tar::EntryType::Regular,
            0o644,
            0,
            0,
            b"",
            None,
        );
        add("ro/", tar::EntryType::Directory, 0o555, 0, 0, b"", None);
        add(
            "ro/readme",
            tar::EntryType::Regular,
            0o444,
            0,
            0,
            b"r",
            None,
        );
        add(
            "ro/.wh.old",
            tar::EntryType::Regular,
            0o644,
            0,
            0,
            b"",
            None,
        );
        // A whiteout inside a directory that this same layer marks opaque:
        // `y` must survive no matter which marker the tar lists last.
        add(
            "private/.wh.gone-private",
            tar::EntryType::Regular,
            0o644,
            0,
            0,
            b"",
            None,
        );
        add(
            "private/.wh..wh..opq",
            tar::EntryType::Regular,
            0o644,
            0,
            0,
            b"",
            None,
        );
        let tar_bytes = builder.into_inner().unwrap();

        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        let xattr = |rel: &str| read_user_xattr(&dest.join(rel), OVERRIDE_STAT_XATTR);
        assert_eq!(xattr("private").as_deref(), Some("1000:1000:0700"));
        assert_eq!(xattr("private/secret").as_deref(), Some("1000:1000:0600"));
        assert_eq!(xattr("bin/passwd").as_deref(), Some("0:0:04755"));
        assert!(
            dest.join("bin/ln").is_symlink(),
            "symlinks are extracted, never mode-stamped"
        );
        assert_eq!(
            xattr("bin/gone").as_deref(),
            Some("0:0:020000"),
            "whiteout becomes a faked 0:0 char device"
        );
        assert_eq!(fs::metadata(dest.join("bin/gone")).unwrap().len(), 0);
        assert!(!dest.join("bin/.wh.gone").exists());
        assert!(!dest.join("private/.wh..wh..opq").exists());
        assert_eq!(xattr("private/gone-private").as_deref(), Some("0:0:020000"));
        assert_eq!(
            read_user_xattr(&dest.join("private"), OVERLAY_OPAQUE_XATTR).as_deref(),
            Some("y")
        );
        // A directory holding a translated whiteout is an xwhiteouts
        // directory, so overlayfs verifies its regular entries by lookup
        // during readdir instead of trusting the DT_REG virtiofs reports for
        // the faked 0:0 device.
        assert_eq!(
            read_user_xattr(&dest.join("bin"), OVERLAY_OPAQUE_XATTR).as_deref(),
            Some("x")
        );
        assert_eq!(
            read_user_xattr(&dest.join("ro"), OVERLAY_OPAQUE_XATTR).as_deref(),
            Some("x")
        );
        assert_eq!(
            read_user_xattr(&dest, OVERLAY_OPAQUE_XATTR).as_deref(),
            Some("x"),
            "a whiteout at the layer root marks the root"
        );
        // The host copy is readable regardless of the archived mode.
        let host_mode =
            |rel: &str| fs::metadata(dest.join(rel)).unwrap().permissions().mode() & 0o777;
        assert_eq!(host_mode("private") & 0o500, 0o500);
        assert_eq!(host_mode("private/secret") & 0o400, 0o400);
        assert_eq!(
            host_mode("bin/passwd") & 0o4000,
            0,
            "setuid is virtual, never on the host copy"
        );
        // Read-only entries in the archive still take the xattr and stay writable on the host.
        assert_eq!(xattr("ro").as_deref(), Some("0:0:0555"));
        assert_eq!(xattr("ro/readme").as_deref(), Some("0:0:0444"));
        assert_eq!(xattr("ro/old").as_deref(), Some("0:0:020000"));
        assert_eq!(host_mode("ro") & 0o700, 0o700);
        assert_eq!(host_mode("ro/readme") & 0o600, 0o600);
    }

    /// A tar of symlinks in `usr/bin/`: `a` owned 1234, `b` root's, and `x`
    /// owned 33 until a later regular file replaces it.
    #[cfg(target_os = "linux")]
    fn symlink_owner_layer() -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: tar::EntryType, uid: u64, link: Option<&str>| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(if kind == tar::EntryType::Directory {
                0o755
            } else {
                0o777
            });
            header.set_uid(uid);
            header.set_gid(uid);
            header.set_size(0);
            if let Some(link) = link {
                header.set_link_name(link).unwrap();
            }
            header.set_cksum();
            builder.append_data(&mut header, path, &b""[..]).unwrap();
        };
        add("usr/bin/", tar::EntryType::Directory, 0, None);
        add("usr/bin/a", tar::EntryType::Symlink, 1234, Some("t"));
        add("usr/bin/b", tar::EntryType::Symlink, 0, Some("t"));
        add("usr/bin/x", tar::EntryType::Symlink, 33, Some("t"));
        add("usr/bin/x", tar::EntryType::Regular, 0, None);
        builder.into_inner().unwrap()
    }

    /// Linux symlinks cannot carry user xattrs, so a host extraction records
    /// their non-root owners on the parent directory for libkrun to present.
    #[cfg(target_os = "linux")]
    #[test]
    fn owner_xattr_extraction_records_symlink_owners_on_the_directory() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let layer = symlink_owner_layer();
        let mut archive = tar::Archive::new(layer.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            read_user_xattr(&dest.join("usr/bin"), SYMLINK_OWNERS_XATTR).as_deref(),
            Some("a\u{0}1234:1234\u{0}")
        );
    }

    /// A Linux cache extracted before symlink owners were recorded gets them
    /// once from its kept layer tars, then is left alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn host_layer_cache_gains_symlink_owners_once() {
        let cache = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(cache.path()) {
            return;
        }
        let layers = cache.path().join("layers");
        let tree = layers.join("abcd");
        fs::create_dir_all(&tree).unwrap();
        let layer = symlink_owner_layer();
        fs::write(layers.join("abcd.tar"), &layer).unwrap();
        // An old extraction: the tree, but no directory record.
        let mut archive = tar::Archive::new(layer.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &tree,
            &SafeUnpackLimits::from_env(),
            false,
            false,
        )
        .unwrap();
        let record = || read_user_xattr(&tree.join("usr/bin"), SYMLINK_OWNERS_XATTR);
        assert_eq!(record(), None);

        // Not a host-layers cache: untouched.
        repair_host_layer_symlink_owners(cache.path()).unwrap();
        assert_eq!(record(), None);

        fs::write(cache.path().join(HOST_LAYERS_MARKER), "").unwrap();
        repair_host_layer_symlink_owners(cache.path()).unwrap();
        assert_eq!(record().as_deref(), Some("a\u{0}1234:1234\u{0}"));
        assert!(cache.path().join(HOST_LAYER_SYMLINKS_MARKER).exists());

        // Once: a later hit does not rewrite it.
        set_user_xattr(&tree.join("usr/bin"), SYMLINK_OWNERS_XATTR, b"kept").unwrap();
        repair_host_layer_symlink_owners(cache.path()).unwrap();
        assert_eq!(record().as_deref(), Some("kept"));
    }

    /// A directory entry is spelled with a trailing separator in a tar (`etc/`),
    /// and its owner record still has to land on the directory. On Windows the
    /// record is an alternate data stream, and `...\etc/:name` is not a valid
    /// stream path: every layer holding a directory failed to extract with
    /// os error 123, so no packed image could run. A stream is also refused on
    /// a read-only entry (os error 5), which every image's `0555` `proc/` is.
    #[test]
    fn owner_xattr_extraction_records_owners_of_directory_entries() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: tar::EntryType, mode: u32, uid: u64, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_uid(uid);
            header.set_gid(uid);
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, path, data).unwrap();
        };
        add("private/", tar::EntryType::Directory, 0o700, 1000, b"");
        add("private/secret", tar::EntryType::Regular, 0o600, 1000, b"s");
        add("etc/", tar::EntryType::Directory, 0o755, 0, b"");
        add("etc/nested/", tar::EntryType::Directory, 0o755, 0, b"");
        add("etc/nested/conf", tar::EntryType::Regular, 0o644, 0, b"c");
        add("proc/", tar::EntryType::Directory, 0o555, 0, b"");
        add("etc/readonly", tar::EntryType::Regular, 0o444, 0, b"r");
        let tar_bytes = builder.into_inner().unwrap();

        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        let xattr = |rel: &str| read_user_xattr(&dest.join(rel), OVERRIDE_STAT_XATTR);
        assert_eq!(xattr("private").as_deref(), Some("1000:1000:0700"));
        assert_eq!(xattr("private/secret").as_deref(), Some("1000:1000:0600"));
        assert_eq!(xattr("etc").as_deref(), Some("0:0:0755"));
        assert_eq!(xattr("etc/nested").as_deref(), Some("0:0:0755"));
        assert_eq!(xattr("etc/nested/conf").as_deref(), Some("0:0:0644"));
        assert_eq!(xattr("proc").as_deref(), Some("0:0:0555"));
        assert_eq!(xattr("etc/readonly").as_deref(), Some("0:0:0444"));
        assert_eq!(fs::read(dest.join("private/secret")).unwrap(), b"s");
    }

    /// The incident: as root, owner-xattr extraction chowned each host file to
    /// its archived owner. Under the per-VM uid drop the idmapped mount maps
    /// only on-disk id 0, so a private `42:0` directory reached the guest as
    /// 65534 and refused even root. The host copy must belong to root, and the
    /// archived owner live only in the xattr. Needs root to mean anything.
    #[cfg(target_os = "linux")]
    #[test]
    fn owner_xattr_extraction_leaves_host_copies_owned_by_root() {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut add =
            |path: &str, kind: tar::EntryType, mode: u32, uid: u64, gid: u64, data: &[u8]| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(kind);
                header.set_mode(mode);
                header.set_uid(uid);
                header.set_gid(gid);
                header.set_size(data.len() as u64);
                header.set_cksum();
                builder.append_data(&mut header, path, data).unwrap();
            };
        add("data/", tar::EntryType::Directory, 0o700, 42, 0, b"");
        add("data/secret", tar::EntryType::Regular, 0o600, 42, 0, b"s");
        add(
            "home/app/",
            tar::EntryType::Directory,
            0o755,
            1000,
            1000,
            b"",
        );
        let tar_bytes = builder.into_inner().unwrap();
        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        for rel in ["data", "data/secret", "home/app"] {
            let meta = fs::symlink_metadata(dest.join(rel)).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (0, 0), "{rel} host owner");
        }
        let xattr = |rel: &str| read_user_xattr(&dest.join(rel), OVERRIDE_STAT_XATTR);
        assert_eq!(xattr("data").as_deref(), Some("42:0:0700"));
        assert_eq!(xattr("data/secret").as_deref(), Some("42:0:0600"));
        assert_eq!(xattr("home/app").as_deref(), Some("1000:1000:0755"));

        // Without the xattr the host copy keeps the archived owner, as before.
        let plain = root.path().join("plain");
        fs::create_dir(&plain).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &plain,
            &SafeUnpackLimits::from_env(),
            false,
            false,
        )
        .unwrap();
        let meta = fs::symlink_metadata(plain.join("data/secret")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (42, 0));
    }

    /// A cache extracted by an engine that chowned host copies to their
    /// archived owners is repaired once on its next hit: every entry goes back
    /// to root, the xattr is untouched, and the marker stops a second walk.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_host_layer_cache_with_archived_host_owners_is_repaired_once() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("entry");
        let dir = cache.join("layers").join("aaaa").join("data");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink("secret", dir.join("link")).unwrap();
        fs::write(cache.join(HOST_LAYERS_MARKER), "").unwrap();
        let is_root = unsafe { libc::geteuid() } == 0;
        if is_root {
            for path in [dir.clone(), dir.join("secret"), dir.join("link")] {
                set_owner(&path, 42, 7);
            }
        }

        repair_host_layer_owners(&cache, false).unwrap();
        assert!(cache.join(HOST_LAYER_OWNERS_MARKER).exists());
        if is_root {
            for path in [dir.clone(), dir.join("secret"), dir.join("link")] {
                let meta = fs::symlink_metadata(&path).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (0, 0), "{}", path.display());
            }
            // Once marked, the walk does not run again.
            set_owner(&dir.join("secret"), 42, 7);
            repair_host_layer_owners(&cache, false).unwrap();
            assert_eq!(fs::metadata(dir.join("secret")).unwrap().uid(), 42);
        }

        // An entry that never used host layers is left alone and unmarked.
        let staged = root.path().join("staged");
        fs::create_dir_all(staged.join("layers")).unwrap();
        repair_host_layer_owners(&staged, false).unwrap();
        assert!(!staged.join(HOST_LAYER_OWNERS_MARKER).exists());
    }

    /// Whether this test host can exercise the per-VM uid drop's layer path:
    /// root with the drop on, and a temp filesystem that stores user xattrs.
    #[cfg(target_os = "linux")]
    fn uid_drop_layer_host(dir: &Path) -> bool {
        set_host_layers_probe(|| true);
        (unsafe { libc::geteuid() } == 0) && per_vm_uid_drop_active() && user_xattrs_supported(dir)
    }

    /// The incident: a pack built by smolvm 1.6.13 was unpacked on the host in
    /// the layout that predates host layers, with its archived owners on disk.
    /// Under the per-VM uid drop the VMM could not open `/run/gini/f` (0600,
    /// uid 1000), and crun's copy-up of /run failed with EACCES. The repair
    /// records every owner and mode in the override xattr, hands the host copies
    /// to root and turns the override on for the share, without changing the
    /// layout the guest mounts.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_older_layout_cache_with_archived_owners_is_recorded_and_handed_to_root() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        if !uid_drop_layer_host(root.path()) {
            return;
        }
        let cache = root.path().join("entry");
        let layers = cache.join("layers");
        let layer = layers.join("aaaa");
        let gini = layer.join("run").join("gini");
        fs::create_dir_all(&gini).unwrap();
        fs::write(layers.join("aaaa.tar"), b"").unwrap();
        fs::write(gini.join("f"), b"secret").unwrap();
        std::os::unix::fs::symlink("f", gini.join("link")).unwrap();
        // A record an earlier unpack wrote is the archived owner: kept.
        fs::write(layer.join("kept"), b"k").unwrap();
        record_override_stat(&layer.join("kept"), 42, 43, 0o640).unwrap();
        set_mode(&gini.join("f"), 0o600);
        set_mode(&gini, 0o700);
        for path in [gini.clone(), gini.join("f"), gini.join("link")] {
            set_owner(&path, 1000, 1001);
        }
        assert!(!shares_override_stat_layers(&layers));

        ensure_layer_owner_records(&cache).unwrap();

        let xattr = |path: &Path| read_user_xattr(path, OVERRIDE_STAT_XATTR);
        assert_eq!(xattr(&gini).as_deref(), Some("1000:1001:0700"));
        assert_eq!(xattr(&gini.join("f")).as_deref(), Some("1000:1001:0600"));
        assert_eq!(xattr(&layer.join("kept")).as_deref(), Some("42:43:0640"));
        let links = read_user_xattr(&gini, SYMLINK_OWNERS_XATTR).unwrap_or_default();
        assert!(links.contains("link\u{0}1000:1001"), "{links:?}");
        for path in [gini.clone(), gini.join("f"), gini.join("link")] {
            let meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (0, 0), "{}", path.display());
        }
        assert_eq!(fs::metadata(&gini).unwrap().mode() & 0o700, 0o700);
        assert_eq!(fs::metadata(gini.join("f")).unwrap().mode() & 0o600, 0o600);
        assert!(shares_override_stat_layers(&layers));
        assert!(
            !cache.join(HOST_LAYERS_MARKER).exists(),
            "the layout is unchanged"
        );
        assert!(
            !layers.join(OPAQUE_XATTR_MARKER).exists(),
            "the guest's mount is unchanged"
        );
        assert!(!cache.join(LEGACY_OWNERS_RECORDED_MARKER).exists());

        // Once marked, the walk does not run again.
        set_owner(&gini.join("f"), 1000, 1001);
        ensure_layer_owner_records(&cache).unwrap();
        assert_eq!(fs::metadata(gini.join("f")).unwrap().uid(), 1000);
    }

    /// A repair stopped after its record pass resumes with the hand-over and
    /// does not record again: by then some owners may already be root's.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_interrupted_owner_repair_resumes_without_recording_again() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        if !uid_drop_layer_host(root.path()) {
            return;
        }
        let cache = root.path().join("entry");
        let layer = cache.join("layers").join("bbbb");
        fs::create_dir_all(&layer).unwrap();
        fs::write(cache.join("layers").join("bbbb.tar"), b"").unwrap();
        let handed = layer.join("handed");
        let pending = layer.join("pending");
        fs::write(&handed, b"h").unwrap();
        fs::write(&pending, b"p").unwrap();
        record_override_stat(&handed, 5, 5, 0o600).unwrap();
        record_override_stat(&pending, 1000, 1000, 0o600).unwrap();
        set_owner(&pending, 1000, 1000);
        fs::write(cache.join(LEGACY_OWNERS_RECORDED_MARKER), "").unwrap();

        ensure_layer_owner_records(&cache).unwrap();

        assert_eq!(
            read_user_xattr(&handed, OVERRIDE_STAT_XATTR).as_deref(),
            Some("5:5:0600"),
            "a host copy already handed to root keeps its record"
        );
        assert_eq!(fs::metadata(&pending).unwrap().uid(), 0);
        assert!(cache.join("layers").join(OWNER_XATTR_MARKER).exists());
    }

    /// A fresh extraction in the older layout on a uid-drop host records the
    /// archived owners instead of chowning to them, and leaves the overlay
    /// options alone: no `opaque-xattr`, no host-layers marker.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_older_layout_extraction_under_the_uid_drop_leaves_host_copies_to_root() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        if !uid_drop_layer_host(root.path()) {
            return;
        }
        let cache = root.path().join("entry");
        let layers = cache.join("layers");
        fs::create_dir_all(&layers).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, mode) in [
            ("run/", tar::EntryType::Directory, 0o755),
            ("run/gini/", tar::EntryType::Directory, 0o700),
            ("run/gini/f", tar::EntryType::Regular, 0o600),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(mode);
            let owner = if path.starts_with("run/gini") {
                1000
            } else {
                0
            };
            header.set_uid(owner);
            header.set_gid(owner);
            let body: &[u8] = if kind == tar::EntryType::Regular {
                b"secret"
            } else {
                b""
            };
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
        }
        fs::write(layers.join("cccc.tar"), builder.into_inner().unwrap()).unwrap();

        post_process_extraction(&cache, &["cccc".to_string()], false, false, false).unwrap();

        let gini = layers.join("cccc").join("run").join("gini");
        for path in [gini.clone(), gini.join("f")] {
            let meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (0, 0), "{}", path.display());
        }
        assert_eq!(
            read_user_xattr(&gini, OVERRIDE_STAT_XATTR).as_deref(),
            Some("1000:1000:0700")
        );
        assert_eq!(
            read_user_xattr(&gini.join("f"), OVERRIDE_STAT_XATTR).as_deref(),
            Some("1000:1000:0600")
        );
        assert!(shares_override_stat_layers(&layers));
        assert!(!layers.join(OPAQUE_XATTR_MARKER).exists());
        assert!(!cache.join(HOST_LAYERS_MARKER).exists());
        // Nothing is left for the repair to do.
        assert!(!legacy_layer_owners_unrecorded(&cache));
    }

    /// A symlink entry's archived owner reaches the guest through the override
    /// xattr, on the link itself. Without it the server presents the host's own
    /// stat, so an unprivileged host extraction (macOS: no chown) showed every
    /// symlink in the image owned by the host user — `/bin/sh` as `502:20`
    /// while the regular file it points at was correctly `0:0`.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn owner_xattr_extraction_records_a_symlinks_owner_on_the_link() {
        let root = tempfile::tempdir().unwrap();
        if !user_xattrs_supported(root.path()) {
            return;
        }
        let mut builder = tar::Builder::new(Vec::new());
        let mut add =
            |path: &str, kind: tar::EntryType, mode: u32, uid: u64, gid: u64, link: &str| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(kind);
                header.set_mode(mode);
                header.set_uid(uid);
                header.set_gid(gid);
                header.set_size(0);
                if !link.is_empty() {
                    header.set_link_name(link).unwrap();
                }
                header.set_cksum();
                builder.append_data(&mut header, path, &[][..]).unwrap();
            };
        // `bin/sh` points at a file that exists (so a write that followed the
        // link would land on that file's xattr), `bin/dangling` at one that
        // does not. Their header mode is deliberately not 0777: a link's mode
        // is not settable, so the record must say 0777 either way.
        add("bin/busybox", tar::EntryType::Regular, 0o755, 0, 0, "");
        add(
            "bin/sh",
            tar::EntryType::Symlink,
            0o755,
            1001,
            1001,
            "busybox",
        );
        add(
            "bin/dangling",
            tar::EntryType::Symlink,
            0o644,
            1001,
            1001,
            "missing",
        );
        let tar_bytes = builder.into_inner().unwrap();

        let dest = root.path().join("layer");
        fs::create_dir(&dest).unwrap();
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        safe_unpack_guest_tree(
            &mut archive,
            &dest,
            &SafeUnpackLimits::from_env(),
            false,
            true,
        )
        .unwrap();

        for link in ["bin/sh", "bin/dangling"] {
            let path = dest.join(link);
            assert!(path.is_symlink(), "{link} is still a symlink");
            let xattr = read_user_xattr(&path, OVERRIDE_STAT_XATTR);
            // APFS stores user xattrs on symlinks, and libkrun's server reads
            // this one there. The mode is the 0777 a link always reports, not
            // the archived 0755/0644, matching an in-guest unpack of the same
            // layer.
            #[cfg(target_os = "macos")]
            assert_eq!(xattr.as_deref(), Some("1001:1001:0777"), "{link}");
            // Linux's user.* namespace does not cover symlinks: the write
            // fails with EPERM and is ignored, so nothing is recorded and the
            // host's own stat shows through — exactly the pre-fix behaviour.
            #[cfg(target_os = "linux")]
            assert_eq!(xattr, None, "user.* xattrs are not allowed on symlinks");
        }
        // The link's record is the link's own: `bin/sh` points at `bin/busybox`,
        // which keeps the record of its own entry, and a stamp that followed
        // would have overwritten it with the link's owner.
        assert_eq!(
            read_user_xattr(&dest.join("bin/busybox"), OVERRIDE_STAT_XATTR).as_deref(),
            Some("0:0:0755")
        );
        assert!(!dest.join("bin/missing").exists(), "no target was created");
    }

    #[cfg(unix)]
    #[test]
    fn test_create_or_copy_storage_disk_preserves_sparseness() {
        use std::os::unix::fs::MetadataExt;

        // Build a sparse template: a small run of real data at the front, then a
        // large trailing hole (the shape of the real storage-template.ext4).
        let cache_dir = tempfile::tempdir().unwrap();
        let template = cache_dir.path().join("storage-template.ext4");
        {
            let mut f = File::create(&template).unwrap();
            // A few real (non-zero) bytes at the front...
            f.write_all(b"real ext4 superblock stand-in").unwrap();
            // ...then 1 GiB logical size, so the rest is a trailing hole.
            f.set_len(1024 * 1024 * 1024).unwrap();
        }

        let dest = cache_dir.path().join("storage.ext4");
        create_or_copy_storage_disk(
            cache_dir.path(),
            Some("storage-template.ext4"),
            &dest,
            None,
            None,
        )
        .unwrap();

        let meta = fs::metadata(&dest).unwrap();
        // Logical size is preserved...
        assert_eq!(meta.len(), 1024 * 1024 * 1024);
        // ...but the destination must NOT be densified: allocated blocks
        // (512-byte units) should be a tiny fraction of the logical size. A
        // dense copy would report ~2M blocks (1 GiB); a sparse one only a few.
        let allocated_bytes = meta.blocks() * 512;
        assert!(
            allocated_bytes < 16 * 1024 * 1024,
            "storage disk was densified: {allocated_bytes} bytes allocated for a sparse template"
        );
    }

    /// A machine gets a copy-on-write clone of the pack's unpacked template, so
    /// changing the machine's copy leaves the template as it was.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_machine_gets_its_own_clone_of_the_unpacked_pack() {
        let temp_dir = tempfile::tempdir().unwrap();
        let vms = temp_dir.path().join("vms");
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 0,
            manifest_offset: 0,
            manifest_size: 0,
            checksum: 0x5eed,
        };
        let template = vms.join(PACK_TEMPLATES_DIR).join(bytes_sha256(b""));
        fs::create_dir_all(template.join("layers").join("l1")).unwrap();
        fs::write(template.join(EXTRACTION_MARKER), "").unwrap();
        fs::write(
            template.join("layers").join("l1").join("f"),
            b"from the pack",
        )
        .unwrap();
        let sidecar = temp_dir.path().join("p.smolmachine");
        fs::write(&sidecar, b"").unwrap();

        let cache_dir = vms.join("0123456789abcdef").join("pack");
        extract_sidecar_for_machine(&sidecar, &cache_dir, &footer).unwrap();
        let copy = cache_dir.join("layers").join("l1").join("f");
        assert_eq!(fs::read(&copy).unwrap(), b"from the pack");
        assert!(is_extracted(&cache_dir));

        fs::write(&copy, b"changed by the machine").unwrap();
        assert_eq!(
            fs::read(template.join("layers").join("l1").join("f")).unwrap(),
            b"from the pack"
        );
        // A second machine starts from the unchanged template.
        let second = vms.join("fedcba9876543210").join("pack");
        extract_sidecar_for_machine(&sidecar, &second, &footer).unwrap();
        assert_eq!(
            fs::read(second.join("layers").join("l1").join("f")).unwrap(),
            b"from the pack"
        );
    }

    #[test]
    fn test_extract_sidecar_skips_when_already_extracted() {
        // Verifies the double-check pattern inside the lock:
        // if the marker exists and force=false, extraction is a no-op.
        let temp_dir = tempfile::tempdir().unwrap();
        let cache_dir = temp_dir.path().join("cache");
        fs::create_dir_all(&cache_dir).unwrap();

        // Write marker to simulate completed extraction
        fs::write(cache_dir.join(EXTRACTION_MARKER), "").unwrap();

        let dummy_footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 0,
            manifest_offset: 0,
            manifest_size: 0,
            checksum: 0,
        };

        // Should succeed without trying to open a nonexistent sidecar,
        // because the marker check short-circuits.
        let result = extract_sidecar(
            Path::new("/nonexistent/sidecar.smolmachine"),
            &cache_dir,
            &dummy_footer,
            false, // force=false
            false,
        );
        // The sidecar doesn't exist, but we never try to open it because
        // the marker file is already present.
        // Note: the exists() check at the top will fail here, so this test
        // verifies the locking path only when the sidecar exists.
        // Let's adjust: use a real (empty) sidecar file for the existence check.
        drop(result);

        let dummy_sidecar = temp_dir.path().join("dummy.smolmachine");
        fs::write(&dummy_sidecar, b"").unwrap();

        let result = extract_sidecar(
            &dummy_sidecar,
            &cache_dir,
            &dummy_footer,
            false, // force=false
            false,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_extract_sidecar_force_clears_marker() {
        // Verifies that force=true re-extracts even when the marker exists.
        // We can't do a full extraction without a real sidecar, so we verify
        // that force=true proceeds past the marker check (and then fails on
        // the actual extraction — which is fine for this test).
        let temp_dir = tempfile::tempdir().unwrap();
        let cache_dir = temp_dir.path().join("cache-force");
        fs::create_dir_all(&cache_dir).unwrap();

        // Write marker
        fs::write(cache_dir.join(EXTRACTION_MARKER), "").unwrap();
        assert!(is_extracted(&cache_dir));

        // Create a dummy sidecar (empty — will fail during decompression)
        let dummy_sidecar = temp_dir.path().join("force.smolmachine");
        fs::write(&dummy_sidecar, b"not-a-real-zstd-stream").unwrap();

        let dummy_footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size: 22, // matches "not-a-real-zstd-stream".len()
            manifest_offset: 22,
            manifest_size: 0,
            checksum: 0,
        };

        let result = extract_sidecar(
            &dummy_sidecar,
            &cache_dir,
            &dummy_footer,
            true, // force=true should bypass marker
            false,
        );

        // Should fail during decompression (not short-circuit on marker),
        // proving that force=true re-enters the extraction path.
        assert!(
            result.is_err(),
            "force extraction should attempt (and fail on dummy data)"
        );
    }

    /// Builds a tar archive in memory with the given entries.
    /// Each entry is (path, is_dir, content).
    fn build_tar(entries: &[(&str, bool, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, is_dir, content) in entries {
            let mut header = tar::Header::new_gnu();
            if *is_dir {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
            } else {
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
            }
            header.set_cksum();
            builder
                .append_data(&mut header, *path, &content[..])
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    #[test]
    fn test_safe_unpack_normal_tar() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        // Canonicalize to resolve macOS /tmp -> /private/tmp symlink
        let dest = dest_raw.canonicalize().unwrap();

        let tar_data = build_tar(&[("dir/", true, b""), ("dir/file.txt", false, b"hello")]);
        let mut archive = tar::Archive::new(tar_data.as_slice());
        safe_unpack(&mut archive, &dest).unwrap();

        assert!(dest.join("dir").is_dir());
        assert_eq!(
            fs::read_to_string(dest.join("dir/file.txt")).unwrap(),
            "hello"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_safe_unpack_case_collision_fails_on_case_insensitive_fs() {
        // On macOS case-insensitive APFS, extracting a tar with paths that
        // differ only in case (e.g., "lower" file vs "Lower/" directory)
        // should fail — callers must use a case-sensitive volume instead.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let tar_data = build_tar(&[
            ("share/", true, b""),
            ("share/pkg/", true, b""),
            ("share/pkg/lower", false, b"script content"),
            ("share/pkg/Lower/", true, b""),
            ("share/pkg/Lower/__init__.py", false, b"python code"),
        ]);
        let mut archive = tar::Archive::new(tar_data.as_slice());

        // Should fail on case-insensitive APFS — the caller is responsible
        // for providing a case-sensitive destination (via acquire_layers_lease).
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_err(),
            "case collision should fail on case-insensitive FS"
        );
    }

    /// Staged tars (in-guest extraction mode) must be shared from the plain
    /// `layers` dir — a case-sensitive volume was never created for them, so
    /// mounting one would hand the guest an empty directory.
    #[test]
    #[cfg(target_os = "macos")]
    fn staged_tars_do_not_mount_a_volume() {
        if host_unpack_preserves_ownership() {
            return; // as root the host extracts into the volume; covered below
        }
        let temp_dir = tempfile::tempdir().unwrap();
        let cache_dir = temp_dir.path().join("cache");
        fs::create_dir_all(cache_dir.join("layers")).unwrap();
        fs::write(cache_dir.join("layers/dummy.tar"), b"").unwrap();

        let lease = acquire_layers_lease(&cache_dir, false).unwrap();
        assert_eq!(
            lease.path,
            cache_dir.join("layers"),
            "staged tars are shared to the guest as-is"
        );
        assert!(!is_mount_point(&lease.path));
    }

    #[test]
    fn concurrent_cs_template_builders_never_publish_another_builders_partial_image() {
        use std::io::Write;
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let spawn_builder = |prefix: &'static [u8]| {
            let directory = directory.path().to_path_buf();
            let (ready_tx, ready_rx) = mpsc::channel();
            let (finish_tx, finish_rx) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                build_cs_image_template(&directory, "1g", |staging| {
                    // Hold the opened file, as hdiutil does during formatting.
                    let mut image = fs::File::create(staging)?;
                    image.write_all(prefix)?;
                    ready_tx.send(()).unwrap();
                    finish_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    image.write_all(b"-complete")?;
                    image.sync_all()
                })
            });
            (thread, ready_rx, finish_tx)
        };
        let (first, first_ready, finish_first) = spawn_builder(b"first");
        first_ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let (second, second_ready, finish_second) = spawn_builder(b"second");
        second_ready.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!directory.path().join("1g.sparseimage").exists());
        finish_first.send(()).unwrap();
        let first_result = first.join().unwrap();
        let first_contents = fs::read(directory.path().join("1g.sparseimage"));
        // Always release the other builder before checking the result.
        finish_second.send(()).unwrap();
        let second_result = second.join().unwrap();
        first_result.unwrap();
        assert_eq!(first_contents.unwrap(), b"first-complete");
        second_result.unwrap();
        assert_eq!(
            fs::read(directory.path().join("1g.sparseimage")).unwrap(),
            b"second-complete"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn case_sensitive_images_cloned_from_one_template_mount_independently() {
        struct Mount(PathBuf);
        impl Drop for Mount {
            fn drop(&mut self) {
                let _ = std::process::Command::new("hdiutil")
                    .args(["detach", "-quiet", "-force"])
                    .arg(&self.0)
                    .status();
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("templates");
        let (first, second) = (
            temp.path().join("a.sparseimage"),
            temp.path().join("b.sparseimage"),
        );
        if let Err(e) = create_cs_image_with_cache(&first, "1g", false, Some(&cache)) {
            eprintln!("SKIP: hdiutil unavailable: {}", e);
            return;
        }
        let template = cache.join("1g.sparseimage");
        let before = hash_artifact_sha256(&template).unwrap();
        create_cs_image_with_cache(&second, "1g", false, Some(&cache)).unwrap();

        let mut mounts = Vec::new();
        for (image, name) in [(&first, "ma"), (&second, "mb")] {
            let mount = temp.path().join(name);
            fs::create_dir_all(&mount).unwrap();
            let ok = std::process::Command::new("hdiutil")
                .args(["attach", "-mountpoint"])
                .arg(&mount)
                .args(["-nobrowse", "-noautoopen"])
                .arg(image)
                .status()
                .unwrap()
                .success();
            assert!(ok, "attach {}", image.display());
            mounts.push(Mount(mount));
        }
        // Both clones are attached at once, keep their own files, and are
        // case-sensitive.
        fs::write(mounts[0].0.join("lower"), "a").unwrap();
        fs::write(mounts[0].0.join("LOWER"), "A").unwrap();
        fs::write(mounts[1].0.join("lower"), "b").unwrap();
        assert_eq!(fs::read_to_string(mounts[0].0.join("lower")).unwrap(), "a");
        assert_eq!(fs::read_to_string(mounts[0].0.join("LOWER")).unwrap(), "A");
        assert_eq!(fs::read_to_string(mounts[1].0.join("lower")).unwrap(), "b");
        assert!(!mounts[1].0.join("LOWER").exists());
        for mount in mounts {
            let path = mount.0.clone();
            drop(mount);
            assert!(!is_mount_point(&path), "test image must detach");
        }
        assert_eq!(
            hash_artifact_sha256(&template).unwrap(),
            before,
            "the template is never written"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_layers_lease_creates_and_cleans_volume() {
        // Verify the case-sensitive volume lifecycle: created and mounted on
        // acquire, detached on lease drop, and — once the sparse image exists
        // (a pack extracted by root or an earlier version) — chosen again by
        // the public accessor. Skips gracefully if hdiutil is unavailable
        // (CI, sandboxed envs).
        let temp_dir = tempfile::tempdir().unwrap();
        let cache_dir = temp_dir.path().join("cache");
        // Create a dummy tar so has_layer_tars() returns true.
        fs::create_dir_all(cache_dir.join("layers")).unwrap();
        fs::write(cache_dir.join("layers/dummy.tar"), b"").unwrap();

        // Drive the volume machinery directly (the public accessor only takes
        // this path for root extraction or a pre-existing image).
        let lease = match acquire_lease(&cache_dir, false) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("SKIP: hdiutil unavailable: {}", e);
                return;
            }
        };
        assert!(lease.exists());
        assert!(is_mount_point(&lease));

        // Both "lower" and "Lower" should coexist on the case-sensitive volume.
        fs::write(lease.join("lower"), "file").unwrap();
        fs::create_dir_all(lease.join("Lower")).unwrap();
        assert!(lease.join("lower").exists());
        assert!(lease.join("Lower").is_dir());

        // Lease file should exist while lease is held.
        let lease_file = cache_dir
            .join(LEASES_DIR)
            .join(format!("{}", std::process::id()));
        assert!(lease_file.exists());

        // Release — should detach volume (last lease).
        release_lease(&cache_dir);
        assert!(
            !is_mount_point(&lease),
            "volume should be detached after last lease drop"
        );

        // The sparse image persists; the public accessor must now pick the
        // volume back up even though extraction mode would stage tars.
        let compat = acquire_layers_lease(&cache_dir, false).unwrap();
        assert!(is_mount_point(&compat.path), "existing image is honored");
        assert!(compat.path.join("lower").exists());
        drop(compat);
    }

    #[test]
    fn test_safe_unpack_skips_char_and_block_devices() {
        // Char/Block entries appear in overlayfs exports from Debian images
        // (e.g., update-alternatives). They should be skipped, not rejected.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());

        // Regular file before device entries
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(5);
        header.set_mode(0o644);
        header.set_path("before.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "before.txt", &b"hello"[..])
            .unwrap();

        // Char device entry (should be skipped)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Char);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("etc/alternatives/pager.1.gz").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "etc/alternatives/pager.1.gz", &b""[..])
            .unwrap();

        // Block device entry (should be skipped)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Block);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("dev/sda").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "dev/sda", &b""[..])
            .unwrap();

        // Regular file after device entries (must survive)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(5);
        header.set_mode(0o644);
        header.set_path("after.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "after.txt", &b"world"[..])
            .unwrap();

        let tar_data = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_data.as_slice());
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_ok(),
            "Char/Block entries should be skipped: {:?}",
            result.err()
        );

        // Files before AND after device entries are extracted
        assert_eq!(
            fs::read_to_string(dest.join("before.txt")).unwrap(),
            "hello"
        );
        assert_eq!(fs::read_to_string(dest.join("after.txt")).unwrap(), "world");

        // Device entries are not created
        assert!(!dest.join("etc/alternatives/pager.1.gz").exists());
        assert!(!dest.join("dev/sda").exists());
    }

    #[test]
    fn test_safe_unpack_skips_hardlink_to_whiteout() {
        // Overlayfs exports from Fedora produce hardlinks to char-device
        // whiteout entries (e.g., .build-id symlinks referencing replaced
        // base-layer files). The whiteout is skipped, so the hardlink target
        // doesn't exist — the hardlink must be skipped too.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());

        // Char device whiteout (will be skipped)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Char);
        header.set_size(0);
        header.set_mode(0o000);
        header.set_path("usr/lib/.build-id/84/target").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/lib/.build-id/84/target", &b""[..])
            .unwrap();

        // Hardlink to the skipped whiteout (should also be skipped)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o000);
        header.set_path("usr/lib/.build-id/d9/link").unwrap();
        header.set_link_name("usr/lib/.build-id/84/target").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/lib/.build-id/d9/link", &b""[..])
            .unwrap();

        // Regular file after (must survive)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(2);
        header.set_mode(0o644);
        header.set_path("ok.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "ok.txt", &b"ok"[..])
            .unwrap();

        let tar_data = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_data.as_slice());
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_ok(),
            "hardlink to skipped whiteout should be skipped: {:?}",
            result.err()
        );

        // Whiteout and hardlink are not created
        assert!(!dest.join("usr/lib/.build-id/84/target").exists());
        assert!(!dest.join("usr/lib/.build-id/d9/link").exists());
        // Regular file survives
        assert_eq!(fs::read_to_string(dest.join("ok.txt")).unwrap(), "ok");
    }

    #[test]
    fn test_safe_unpack_readonly_parent_dir_does_not_block_children() {
        // Reproduces the Fedora extraction bug: a mode-555 directory entry
        // appears before its children in the tar. Without deferred permissions,
        // creating files inside the read-only directory fails.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());

        // Parent directory with restrictive mode (read-only, no write)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o555); // read + execute only, no write
        header.set_path("usr/lib64/pm-utils/").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/lib64/pm-utils/", &b""[..])
            .unwrap();

        // Child directory inside the read-only parent
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o555);
        header.set_path("usr/lib64/pm-utils/module.d/").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/lib64/pm-utils/module.d/", &b""[..])
            .unwrap();

        // File inside the nested read-only directory
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o644);
        header
            .set_path("usr/lib64/pm-utils/module.d/test.conf")
            .unwrap();
        header.set_cksum();
        builder
            .append_data(
                &mut header,
                "usr/lib64/pm-utils/module.d/test.conf",
                &b"data"[..],
            )
            .unwrap();

        let tar_data = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_data.as_slice());
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_ok(),
            "read-only parent should not block children: {:?}",
            result.err()
        );

        // Child directory and file must exist
        assert!(dest.join("usr/lib64/pm-utils/module.d").is_dir());
        assert_eq!(
            fs::read_to_string(dest.join("usr/lib64/pm-utils/module.d/test.conf")).unwrap(),
            "data"
        );

        // Final permissions should be restored to the tar's mode (555)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest.join("usr/lib64/pm-utils"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o555, "deferred directory mode should be 555");
        }
    }

    #[test]
    fn test_safe_unpack_mixed_fedora_overlay_layer() {
        // Realistic Fedora overlay layer: regular files interspersed with
        // whiteout char devices and hardlinks to those whiteouts.
        // All good files should extract; bad entries should be skipped.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());

        // Directory
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_path("usr/").unwrap();
        header.set_cksum();
        builder.append_data(&mut header, "usr/", &b""[..]).unwrap();

        // Good file 1
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(11);
        header.set_mode(0o644);
        header.set_path("usr/good1.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/good1.txt", &b"good file 1"[..])
            .unwrap();

        // Char device whiteout
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Char);
        header.set_size(0);
        header.set_mode(0o000);
        header.set_device_major(0).unwrap();
        header.set_device_minor(0).unwrap();
        header.set_path("usr/.wh.removed-pkg").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/.wh.removed-pkg", &b""[..])
            .unwrap();

        // Good file 2
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(11);
        header.set_mode(0o644);
        header.set_path("usr/good2.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/good2.txt", &b"good file 2"[..])
            .unwrap();

        // Hardlink to the whiteout (should be skipped)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o000);
        header.set_path("usr/link-to-removed").unwrap();
        header.set_link_name("usr/.wh.removed-pkg").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/link-to-removed", &b""[..])
            .unwrap();

        // Good file 3
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(19); // == len("#!/usr/bin/env bash")
        header.set_mode(0o755);
        header.set_path("usr/good3.sh").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/good3.sh", &b"#!/usr/bin/env bash"[..])
            .unwrap();

        // Another char device whiteout
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Char);
        header.set_size(0);
        header.set_mode(0o000);
        header.set_device_major(0).unwrap();
        header.set_device_minor(0).unwrap();
        header.set_path("usr/.wh.another-removed").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/.wh.another-removed", &b""[..])
            .unwrap();

        // Good file 4 (final entry)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(5);
        header.set_mode(0o644);
        header.set_path("usr/good4.dat").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/good4.dat", &b"final"[..])
            .unwrap();

        let tar_data = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_data.as_slice());
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_ok(),
            "mixed Fedora overlay should extract cleanly: {:?}",
            result.err()
        );

        // Good files are all extracted
        assert_eq!(
            fs::read_to_string(dest.join("usr/good1.txt")).unwrap(),
            "good file 1"
        );
        assert_eq!(
            fs::read_to_string(dest.join("usr/good2.txt")).unwrap(),
            "good file 2"
        );
        assert_eq!(
            fs::read_to_string(dest.join("usr/good3.sh")).unwrap(),
            "#!/usr/bin/env bash"
        );
        assert_eq!(
            fs::read_to_string(dest.join("usr/good4.dat")).unwrap(),
            "final"
        );

        // Bad entries are not created
        assert!(!dest.join("usr/.wh.removed-pkg").exists());
        assert!(!dest.join("usr/link-to-removed").exists());
        assert!(!dest.join("usr/.wh.another-removed").exists());
    }

    #[test]
    fn test_safe_unpack_unknown_tar_type_byte() {
        // Entry with unknown tar type byte (0x41 = 'A') — a vendor extension
        // not recognized by the tar crate (maps to __Nonexhaustive).
        // Should be skipped gracefully by safe_unpack's catch-all arm.
        // Note: byte '7' maps to EntryType::Continuous which is allowed.
        let temp_dir = tempfile::tempdir().unwrap();
        let dest_raw = temp_dir.path().join("out");
        fs::create_dir_all(&dest_raw).unwrap();
        let dest = dest_raw.canonicalize().unwrap();

        let mut builder = tar::Builder::new(Vec::new());

        // Regular file before the unknown entry
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(6);
        header.set_mode(0o644);
        header.set_path("before.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "before.txt", &b"before"[..])
            .unwrap();

        // Unknown type byte entry ('A' = 0x41, truly unrecognized)
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::new(b'A'));
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("unknown-type-entry").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "unknown-type-entry", &b""[..])
            .unwrap();

        // Regular file after
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(5);
        header.set_mode(0o644);
        header.set_path("after.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "after.txt", &b"after"[..])
            .unwrap();

        let tar_data = builder.into_inner().unwrap();

        let mut archive = tar::Archive::new(tar_data.as_slice());
        let result = safe_unpack(&mut archive, &dest);
        assert!(
            result.is_ok(),
            "unknown tar type should be skipped: {:?}",
            result.err()
        );

        assert_eq!(
            fs::read_to_string(dest.join("before.txt")).unwrap(),
            "before"
        );
        assert_eq!(fs::read_to_string(dest.join("after.txt")).unwrap(), "after");
        assert!(!dest.join("unknown-type-entry").exists());
    }

    /// `SMOLVM_PACK_CACHE_MAX_BYTES` is process-global, so the tests that set and
    /// clear it must not run concurrently with the one that reads the default.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The cap must track the disk, not a constant: a fixed 5 GiB evicted a pack
    /// between one start and the next on a large host, so each boot re-extracted
    /// it. Asserted against the real filesystem the test runs on.
    #[test]
    fn cache_cap_scales_with_the_filesystem_it_lives_on() {
        let dir = tempfile::tempdir().unwrap();
        // Serialised with the override test below: both touch the same env var.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("SMOLVM_PACK_CACHE_MAX_BYTES");

        let cap = pack_cache_max_bytes(dir.path());
        let total_fs = filesystem_capacity_bytes(dir.path());
        // the floor holds wherever the filesystem can hold it; a filesystem smaller
        // than the floor (a small CI machine root) gets the whole filesystem instead
        let floor = total_fs.map_or(PACK_CACHE_MIN_BYTES, |t| t.min(PACK_CACHE_MIN_BYTES));
        assert!(
            cap >= floor,
            "the cap must never fall below the old fixed default (or the whole filesystem when that is smaller), got {cap}"
        );
        if let Some(total) = total_fs {
            // A big disk must yield a bigger cache than the old constant did.
            if total / PACK_CACHE_DISK_FRACTION > PACK_CACHE_MIN_BYTES {
                assert!(
                    cap > PACK_CACHE_MIN_BYTES,
                    "a {total}-byte filesystem should give more than the {PACK_CACHE_MIN_BYTES}-byte floor, got {cap}"
                );
            }
            assert!(
                cap <= total,
                "the cache may never be allowed to exceed the whole filesystem"
            );
        }
    }

    /// An operator sharing the disk with something else must still be able to pin
    /// the cache, including to a value below the floor.
    #[test]
    fn explicit_override_beats_the_disk_derived_default() {
        let dir = tempfile::tempdir().unwrap();
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SMOLVM_PACK_CACHE_MAX_BYTES", "1048576");
        let cap = pack_cache_max_bytes(dir.path());
        std::env::remove_var("SMOLVM_PACK_CACHE_MAX_BYTES");
        assert_eq!(cap, 1024 * 1024, "an explicit cap must win outright");
    }

    /// Only the pack cache is capped. A machine's own extraction sits in its
    /// data directory, beside the machine's other directories, which the cap
    /// would otherwise delete.
    #[test]
    fn extracting_a_machines_pack_leaves_its_data_directory_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let collector = crate::assets::AssetCollector::new(staging.clone()).unwrap();
        fs::create_dir(staging.join("checkpoint")).unwrap();
        fs::write(staging.join("checkpoint/memory.bin"), vec![7u8; 512 * 1024]).unwrap();
        let manifest = crate::PackManifest::new(
            "vm://saved".to_string(),
            "none".to_string(),
            "linux/amd64".to_string(),
            "linux/amd64".to_string(),
        );
        let sidecar = tmp.path().join("saved.smolmachine");
        crate::packer::Packer::new(manifest)
            .with_asset_collector(collector)
            .pack_artifact(&sidecar)
            .unwrap();
        let footer = crate::packer::read_footer_from_sidecar(&sidecar).unwrap();

        let vm = tmp.path().join("vms").join("0123456789abcdef");
        let sockets = vm.join("s");
        fs::create_dir_all(&sockets).unwrap();
        fs::write(sockets.join("keep"), vec![1u8; 256 * 1024]).unwrap();

        let cache = tmp.path().join("smolvm-pack");
        let old = cache.join("aaaa");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("data"), vec![1u8; 256 * 1024]).unwrap();

        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SMOLVM_PACK_CACHE_MAX_BYTES", "1");
        let machine = extract_sidecar(&sidecar, &vm.join("pack"), &footer, false, false);
        let pack =
            extract_sidecar_into_pack_cache(&sidecar, &cache.join("bbbb"), &footer, false, false);
        std::env::remove_var("SMOLVM_PACK_CACHE_MAX_BYTES");
        machine.unwrap();
        pack.unwrap();

        assert!(
            sockets.join("keep").exists(),
            "the machine's directories stay"
        );
        assert!(!old.exists(), "the pack cache is still capped");
        assert!(cache.join("bbbb").join("checkpoint/memory.bin").exists());
    }

    /// A cache root that does not exist yet (first extraction) must still size
    /// from the filesystem it is about to be created on, not fall to the floor.
    #[test]
    fn sizes_from_the_nearest_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let unborn = dir.path().join("not").join("created").join("yet");
        assert_eq!(
            filesystem_capacity_bytes(&unborn),
            filesystem_capacity_bytes(dir.path()),
            "an unwritten cache root must resolve to its filesystem"
        );
    }

    // Sets directory mtimes via libc::utimes to drive the LRU ordering, so it
    // only compiles on Unix; the eviction logic under test is platform-agnostic.
    #[cfg(unix)]
    #[test]
    fn test_evict_cache_to_size_lru() {
        use std::ffi::CString;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mk = |name: &str, mtime_secs: i64| {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("data"), vec![0u8; 1024 * 1024]).unwrap(); // ~1 MiB real
            let c = CString::new(d.to_string_lossy().as_bytes()).unwrap();
            let tv = libc::timeval {
                tv_sec: mtime_secs,
                tv_usec: 0,
            };
            let times = [tv, tv];
            unsafe {
                libc::utimes(c.as_ptr(), times.as_ptr());
            }
            d
        };
        let old = mk("aaaa", 1_000_000);
        let mid = mk("bbbb", 2_000_000);
        let new = mk("cccc", 3_000_000);

        // Total (~3 MiB) is under the cap → nothing evicted.
        assert_eq!(evict_cache_to_size(root, 100 * 1024 * 1024), 0);
        assert!(old.exists() && mid.exists() && new.exists());

        // Cap (~2.5 MiB) forces evicting the single oldest entry, LRU-first.
        let freed = evict_cache_to_size(root, 5 * 1024 * 1024 / 2);
        assert!(freed > 0, "expected some bytes freed");
        assert!(!old.exists(), "oldest extraction should be evicted");
        assert!(mid.exists() && new.exists(), "newer extractions kept");
    }

    #[cfg(unix)]
    #[test]
    fn test_evict_cache_protects_current_extraction() {
        use std::ffi::CString;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mk = |name: &str, mtime_secs: i64| {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("data"), vec![0u8; 4 * 1024 * 1024]).unwrap(); // ~4 MiB real
            let c = CString::new(d.to_string_lossy().as_bytes()).unwrap();
            let tv = libc::timeval {
                tv_sec: mtime_secs,
                tv_usec: 0,
            };
            let times = [tv, tv];
            unsafe {
                libc::utimes(c.as_ptr(), times.as_ptr());
            }
            d
        };
        // The dir we just wrote is the NEWEST but still larger than the cap on
        // its own — the exact torch-pack shape (one ~13 GiB extraction vs a 5 GiB
        // cap). Without protection, oldest-first eviction would reach it and
        // delete the very assets about to boot.
        let old = mk("aaaa", 1_000_000);
        let current = mk("cccc", 3_000_000);

        // Cap smaller than `current` alone: everything is "over cap".
        let freed = evict_cache_to_size_protecting(root, 1024 * 1024, Some(&current));
        assert!(freed > 0, "the old entry should still be evicted");
        assert!(!old.exists(), "oldest unprotected extraction evicted");
        assert!(
            current.exists() && current.join("data").exists(),
            "the protected (just-extracted) dir must survive even over cap"
        );
    }

    // The case-sensitive volume's leases live inside the entry, on macOS only;
    // the in-use leases beside it are covered on every platform below.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_evict_cache_skips_active_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let d = root.join("aaaa");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("data"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        // Simulate a running pack: a live daemon lease file (current PID).
        let leases = d.join(LEASES_DIR);
        fs::create_dir_all(&leases).unwrap();
        fs::write(leases.join("daemon"), format!("{}", std::process::id())).unwrap();
        assert!(has_active_leases(&d), "live lease should be detected");
        // Cap of 0 would evict everything — but the active lease must be spared.
        let freed = evict_cache_to_size(root, 0);
        assert_eq!(freed, 0, "leased extraction must not be evicted");
        assert!(d.exists());
    }
}

/// In-use leases protect a pack cache entry on every platform.
#[cfg(test)]
mod in_use_tests {
    use super::*;

    /// Retry `done` for up to 2 s. A lock released by dropping its file can
    /// stay held for a moment by a child another test thread just forked:
    /// the child inherits the descriptor until it execs. Eviction then sees
    /// the entry as busy and skips it, which the next eviction corrects.
    fn eventually(mut done: impl FnMut() -> bool) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if done() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn entry(root: &Path, name: &str) -> PathBuf {
        let d = root.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("data"), vec![1u8; 256 * 1024]).unwrap();
        d
    }

    /// A pack run or `pack start` machine on Linux or Windows used to have no
    /// lease at all, so another pack's extraction past the cap deleted the
    /// disks of running packs.
    #[test]
    fn an_entry_in_use_is_never_evicted() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let running = entry(root, "aaaa");
        let daemon = entry(root, "bbbb");
        let stopped_machine = entry(root, "cccc");
        let unused = entry(root, "dddd");

        let lease = mark_in_use(&running).unwrap();
        mark_daemon_in_use(&daemon, std::process::id()).unwrap();
        fs::create_dir_all(stopped_machine.join("daemon")).unwrap();

        evict_cache_to_size(root, 0);
        assert!(
            running.join("data").exists(),
            "a running pack keeps its entry"
        );
        assert!(
            daemon.join("data").exists(),
            "a running daemon keeps its entry"
        );
        assert!(
            stopped_machine.join("data").exists(),
            "a stopped `pack start` machine keeps its disk"
        );
        assert!(!unused.exists(), "an unused entry is evicted");

        drop(lease);
        clear_daemon_in_use(&daemon);
        assert!(
            eventually(|| {
                evict_cache_to_size(root, 0);
                !running.exists() && !daemon.exists()
            }),
            "released entries are evicted"
        );
    }

    /// A lease left by a process that has exited does not pin the entry forever.
    #[cfg(unix)]
    #[test]
    fn a_lease_of_an_exited_process_is_cleared() {
        let tmp = tempfile::tempdir().unwrap();
        let stale = entry(tmp.path(), "aaaa");
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        mark_daemon_in_use(&stale, pid).unwrap();
        let lease = in_use_lease_path(&stale, DAEMON_LEASE_NAME).unwrap();

        assert!(!has_active_leases(&stale));
        assert!(!lease.exists(), "the stale lease is removed");
        assert!(remove_unused_cache_entry(&stale).unwrap());
    }

    /// Removal decides under the entry's extraction lock, so it never deletes
    /// an entry a run is extracting or about to reuse.
    #[test]
    fn removal_waits_out_an_extraction() {
        let tmp = tempfile::tempdir().unwrap();
        let busy = entry(tmp.path(), "aaaa");
        let lock = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(busy.with_extension("lock"))
            .unwrap();
        lock_file_exclusive(&lock).unwrap();
        assert!(!remove_unused_cache_entry(&busy).unwrap());
        assert!(busy.join("data").exists());
        drop(lock);
        assert!(eventually(|| remove_unused_cache_entry(&busy).unwrap()));
        assert!(!busy.exists());
    }
}

/// Ownership selection is portable; actual volume operations are macOS-only.
#[cfg(all(test, unix))]
mod orphan_reap_tests {
    use super::*;

    /// Standalone packs live at `<root>/<hash>`, so peers are the other hashes.
    #[test]
    fn flat_layout_sees_its_peers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        for h in ["aaa", "bbb", "ccc"] {
            fs::create_dir_all(root.join(h)).expect("mkdir");
        }
        let peers = sibling_cache_dirs(&root.join("aaa"));

        assert_eq!(peers.len(), 2, "both peers, and never itself");
        assert!(peers.contains(&root.join("bbb")));
        assert!(peers.contains(&root.join("ccc")));
        assert!(!peers.contains(&root.join("aaa")));
    }

    /// Named machines outlive the CLI that acquired their layers. Its dead PID
    /// is not evidence that a sibling machine's volume can be detached.
    #[test]
    fn machine_layout_is_not_subject_to_process_orphan_reaping() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        for h in ["aaa", "bbb"] {
            fs::create_dir_all(root.join(h).join("pack")).expect("mkdir");
        }
        let peers = sibling_cache_dirs(&root.join("aaa").join("pack"));

        assert!(peers.is_empty());
    }

    /// A hash directory with no `pack` subdir is simply skipped, rather than
    /// yielding a path that does not exist.
    #[test]
    fn nested_layout_skips_peers_without_a_pack_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("aaa").join("pack")).expect("mkdir");
        fs::create_dir_all(root.join("bbb")).expect("mkdir");

        assert!(sibling_cache_dirs(&root.join("aaa").join("pack")).is_empty());
    }

    #[test]
    fn standalone_reaper_does_not_follow_cache_aliases() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join("aaa")).unwrap();
        fs::create_dir(root.join("bbb")).unwrap();
        std::os::unix::fs::symlink(root.join("bbb"), root.join("alias")).unwrap();
        assert_eq!(
            sibling_cache_dirs(&root.join("aaa")),
            vec![root.join("bbb")]
        );
    }

    #[test]
    fn machine_references_include_relative_and_transitive_children() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let source = root.join("source/pack");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(root.join("unrelated/pack")).unwrap();
        assert!(!machine_layers_have_dependents(&source).unwrap());
        fs::create_dir(root.join("child")).unwrap();
        std::os::unix::fs::symlink("../source/pack", root.join("child/pack")).unwrap();
        fs::create_dir(root.join("grandchild")).unwrap();
        std::os::unix::fs::symlink("../child/pack", root.join("grandchild/pack")).unwrap();
        assert!(machine_layers_have_dependents(&source).unwrap());
        fs::remove_file(root.join("grandchild/pack")).unwrap();
        assert!(machine_layers_have_dependents(&source).unwrap());
        fs::remove_file(root.join("child/pack")).unwrap();
        assert!(!machine_layers_have_dependents(&source).unwrap());
    }

    #[test]
    fn unrelated_and_dangling_references_do_not_pin_a_source() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let source = root.join("source/pack");
        for name in ["source/pack", "other/pack", "child", "dangling"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        std::os::unix::fs::symlink("../other/pack", root.join("child/pack")).unwrap();
        std::os::unix::fs::symlink("../missing/pack", root.join("dangling/pack")).unwrap();
        assert!(!machine_layers_have_dependents(&source).unwrap());
    }

    #[test]
    fn broken_sibling_reference_does_not_pin_unrelated_source() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let source = root.join("source/pack");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(root.join("loop")).unwrap();
        std::os::unix::fs::symlink("pack", root.join("loop/pack")).unwrap();
        assert!(!machine_layers_have_dependents(&source).unwrap());
        fs::create_dir(root.join("child")).unwrap();
        std::os::unix::fs::symlink("../source/pack", root.join("child/pack")).unwrap();
        assert!(machine_layers_have_dependents(&source).unwrap());
    }

    #[test]
    fn long_fork_chain_pins_its_source_without_pinning_unrelated_machines() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let source = root.join("source/pack");
        let unrelated = root.join("unrelated/pack");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&unrelated).unwrap();
        let mut parent = source.clone();
        // Exceed OS path-resolution limits. The direct child still proves
        // ownership, regardless of whether deeper descendants resolve.
        for index in 0..64 {
            let child = root.join(format!("child-{index}/pack"));
            fs::create_dir(child.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&parent, &child).unwrap();
            parent = child;
        }
        assert!(machine_layers_have_dependents(&source).unwrap());
        assert!(!machine_layers_have_dependents(&unrelated).unwrap());
    }

    /// The launcher's lease moves to the VMM for named machines only; a
    /// standalone pack's lease stays with the process that took it.
    #[test]
    #[cfg(target_os = "macos")]
    fn named_machine_lease_moves_to_the_vmm() {
        let tmp = tempfile::tempdir().unwrap();
        let own = std::process::id().to_string();
        let machine = tmp.path().join("vms/aaa/pack");
        let standalone = tmp.path().join("packs/aaa");
        for dir in [&machine, &standalone] {
            fs::create_dir_all(dir.join(LEASES_DIR)).unwrap();
            fs::write(dir.join(LEASES_DIR).join(&own), "").unwrap();
            hand_machine_layers_lease_to(&dir.join(CS_MOUNT_DIR), 4242);
        }
        assert!(machine.join(LEASES_DIR).join("4242").exists());
        assert!(!machine.join(LEASES_DIR).join(&own).exists());
        assert!(standalone.join(LEASES_DIR).join(&own).exists());
        assert!(!standalone.join(LEASES_DIR).join("4242").exists());
    }

    #[test]
    fn unreadable_source_state_still_rejects_detach() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(machine_layers_have_dependents(&tmp.path().join("missing/pack")).is_err());
    }

    /// The reaper must never block: a peer mid-acquire holds its lock, and
    /// waiting on it would stall an unrelated artifact's run.
    #[test]
    #[cfg(target_os = "macos")]
    fn a_held_lock_is_skipped_not_waited_on() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        let held = lock_leases(dir).expect("first lock");

        assert!(
            try_lock_leases(dir).is_err(),
            "must fail immediately while held"
        );

        drop(held);
        assert!(try_lock_leases(dir).is_ok(), "succeeds once released");
    }

    /// Reaping is a no-op when nothing is mounted — the common case, and it must
    /// not disturb a peer's directory contents.
    #[test]
    #[cfg(target_os = "macos")]
    fn unmounted_peers_are_left_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let peer = root.join("bbb");
        fs::create_dir_all(peer.join(LEASES_DIR)).expect("mkdir");
        fs::create_dir_all(root.join("aaa")).expect("mkdir");
        let marker = peer.join(LEASES_DIR).join("12345");
        fs::write(&marker, "").expect("write lease");

        reap_orphan_volumes(&root.join("aaa"));

        assert!(peer.exists(), "peer directory must survive");
    }

    /// Real hdiutil control: dead standalone leases are reclaimed, while the
    /// same dead CLI lease in a named-machine layout must not be reclaimed.
    #[test]
    #[cfg(target_os = "macos")]
    #[ignore = "creates disposable APFS sparse images with hdiutil"]
    fn native_orphan_sweep_respects_machine_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let machine = root.join("vms/aaa/pack");
        let peer = root.join("vms/bbb/pack");
        let standalone = root.join("packs/aaa");
        let standalone_peer = root.join("packs/bbb");
        let paths = [&machine, &peer, &standalone, &standalone_peer];
        for path in paths {
            fs::create_dir_all(path.join(LEASES_DIR)).unwrap();
        }
        struct Cleanup(Vec<PathBuf>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for path in &self.0 {
                    force_detach_layers_volume(path);
                }
            }
        }
        let _cleanup = Cleanup(paths.iter().map(|p| p.to_path_buf()).collect());
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let exited_pid = child.id();
        child.wait().unwrap();
        for path in [&machine, &standalone] {
            ensure_cs_volume_mounted(path, false).unwrap();
            fs::write(path.join(LEASES_DIR).join(exited_pid.to_string()), "").unwrap();
        }
        ensure_cs_volume_mounted(&peer, false).unwrap();
        let lease = acquire_layers_lease(&peer, false).unwrap();
        assert!(is_mount_point(&lease.path));
        assert!(is_mount_point(&machine.join(CS_MOUNT_DIR)));
        reap_orphan_volumes(&standalone_peer);
        assert!(!is_mount_point(&standalone.join(CS_MOUNT_DIR)));
        assert!(is_mount_point(&machine.join(CS_MOUNT_DIR)));
        drop(lease);
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[ignore = "creates a disposable APFS sparse image with hdiutil"]
    fn native_source_volume_is_pinned_by_child_reference() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let source = root.join("source/pack");
        let child = root.join("child/pack");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(child.parent().unwrap()).unwrap();
        struct Cleanup(PathBuf, PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.1);
                force_detach_layers_volume(&self.0);
            }
        }
        let _cleanup = Cleanup(source.clone(), child.clone());
        ensure_cs_volume_mounted(&source, false).unwrap();
        fs::write(source.join(CS_MOUNT_DIR).join("marker"), "source").unwrap();
        std::os::unix::fs::symlink(&source, &child).unwrap();
        // A broken, unrelated machine must neither release this live source
        // early nor prevent its eventual detach after the child is removed.
        fs::create_dir(root.join("broken")).unwrap();
        std::os::unix::fs::symlink("pack", root.join("broken/pack")).unwrap();
        force_detach_layers_volume(&source);
        force_detach_layers_volume(&child);
        assert!(is_mount_point(&source.join(CS_MOUNT_DIR)));
        assert_eq!(
            fs::read_to_string(child.join(CS_MOUNT_DIR).join("marker")).unwrap(),
            "source"
        );
        fs::remove_file(&child).unwrap();
        // Deleting the last child releases a stopped source, unless a live
        // process holds a lease because the source is mid-start.
        drop(lock_leases(&source).unwrap());
        fs::create_dir_all(source.join(LEASES_DIR)).unwrap();
        let live_lease = source.join(LEASES_DIR).join(std::process::id().to_string());
        fs::write(&live_lease, "").unwrap();
        release_unused_machine_layers_volume(&source);
        assert!(is_mount_point(&source.join(CS_MOUNT_DIR)));
        fs::remove_file(&live_lease).unwrap();
        release_unused_machine_layers_volume(&source);
        assert!(!is_mount_point(&source.join(CS_MOUNT_DIR)));
    }
}

/// `sparse_copy` must reproduce the source exactly while preserving holes.
#[cfg(test)]
mod sparse_copy_tests {
    use super::*;

    /// Write `src`, copy it, and assert the bytes round-trip identically.
    fn roundtrip(build: impl FnOnce(&mut File)) -> (Vec<u8>, Vec<u8>, u64) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src.img");
        let dst = tmp.path().join("dst.img");
        let mut f = File::create(&src).expect("create src");
        build(&mut f);
        f.sync_all().expect("sync");
        drop(f);

        sparse_copy(&src, &dst).expect("sparse_copy");

        let want = fs::read(&src).expect("read src");
        let got = fs::read(&dst).expect("read dst");
        let blocks = dst_blocks(&dst);
        (want, got, blocks)
    }

    #[cfg(unix)]
    fn dst_blocks(p: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).expect("stat").blocks()
    }
    #[cfg(not(unix))]
    fn dst_blocks(_p: &Path) -> u64 {
        0
    }

    /// Data at both ends with a large hole between — the storage-template shape.
    #[test]
    fn data_separated_by_a_large_hole_round_trips() {
        let (want, got, _) = roundtrip(|f| {
            f.write_all(b"HEAD").expect("head");
            f.seek(SeekFrom::Start(64 * 1024 * 1024)).expect("seek");
            f.write_all(b"TAIL").expect("tail");
        });
        assert_eq!(want.len(), 64 * 1024 * 1024 + 4);
        assert_eq!(want, got, "copy must be byte-identical across the hole");
    }

    /// The hole must survive the copy rather than being filled with zeros.
    #[cfg(unix)]
    #[test]
    fn the_hole_is_not_materialized() {
        let (want, _got, blocks) = roundtrip(|f| {
            f.write_all(b"HEAD").expect("head");
            f.seek(SeekFrom::Start(64 * 1024 * 1024)).expect("seek");
            f.write_all(b"TAIL").expect("tail");
        });
        // A dense 64 MiB copy would be ~131072 512-byte blocks; a sparse one is
        // a few. Assert well under a tenth to stay robust across filesystems.
        let dense = (want.len() as u64) / 512;
        assert!(
            blocks < dense / 10,
            "destination should stay sparse: {blocks} blocks vs {dense} if dense"
        );
    }

    /// A fully-zero file has no data extents at all — the SEEK_DATA probe
    /// returns ENXIO immediately, which must not be mistaken for failure.
    #[test]
    fn an_all_zero_file_round_trips() {
        let (want, got, _) = roundtrip(|f| {
            f.set_len(8 * 1024 * 1024).expect("set_len");
        });
        assert_eq!(want.len(), 8 * 1024 * 1024);
        assert_eq!(got, want, "all-zero file must copy as all zeros");
    }

    /// Dense, non-zero content must copy verbatim — the no-holes case.
    #[test]
    fn a_dense_file_round_trips() {
        let (want, got, _) = roundtrip(|f| {
            let data: Vec<u8> = (0..=255u8).cycle().take(3 * 1024 * 1024).collect();
            f.write_all(&data).expect("write");
        });
        assert_eq!(want, got, "dense content must be preserved exactly");
        assert!(want.iter().any(|&b| b != 0));
    }

    /// An empty file is a degenerate case both paths must survive.
    #[test]
    fn an_empty_file_round_trips() {
        let (want, got, _) = roundtrip(|_f| {});
        assert!(want.is_empty() && got.is_empty());
    }

    /// Data crossing the 512 KiB buffer boundary must not be truncated or
    /// misaligned by the chunked read inside an extent.
    #[test]
    fn an_extent_larger_than_the_buffer_round_trips() {
        let (want, got, _) = roundtrip(|f| {
            let data: Vec<u8> = (0..=255u8).cycle().take(1_500_000).collect();
            f.write_all(&data).expect("write");
            f.seek(SeekFrom::Start(32 * 1024 * 1024)).expect("seek");
            f.write_all(b"END").expect("end");
        });
        assert_eq!(want, got, "multi-chunk extent must copy exactly");
    }
}

/// Differential tests: the extent-based copy must agree with the exhaustive
/// scan it replaced, on every shape of sparse file.
#[cfg(test)]
mod sparse_copy_differential_tests {
    use super::*;
    /// The algorithm exactly as it was before the SEEK_DATA change, kept here as
    /// the reference oracle. Any divergence from this is a regression.
    fn reference_scan_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
        let mut src_file = File::open(src)?;
        let size = src_file.metadata()?.len();
        let mut dst_file = File::create(dst)?;
        dst_file.set_len(size)?;
        let mut buf = vec![0u8; 512 * 1024];
        let mut offset: u64 = 0;
        while offset < size {
            let to_read = (size - offset).min(buf.len() as u64) as usize;
            let n = src_file.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if chunk.iter().any(|&b| b != 0) {
                dst_file.seek(SeekFrom::Start(offset))?;
                dst_file.write_all(chunk)?;
            }
            offset += n as u64;
        }
        Ok(())
    }

    /// Stream-compare two files. `memcmp` stays fast even in the unoptimized
    /// test profile, unlike a cryptographic digest — and comparing the bytes is
    /// a stronger check than comparing hashes of them.
    fn files_equal(a: &Path, b: &Path) -> bool {
        let (mut fa, mut fb) = (
            File::open(a).expect("open a"),
            File::open(b).expect("open b"),
        );
        if fa.metadata().expect("meta").len() != fb.metadata().expect("meta").len() {
            return false;
        }
        let (mut ba, mut bb) = (vec![0u8; 4 << 20], vec![0u8; 4 << 20]);
        loop {
            let na = fa.read(&mut ba).expect("read a");
            let nb = fb.read(&mut bb).expect("read b");
            if na != nb {
                return false;
            }
            if na == 0 {
                return true;
            }
            if ba[..na] != bb[..nb] {
                return false;
            }
        }
    }

    #[cfg(unix)]
    fn blocks(p: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).expect("stat").blocks()
    }

    /// Deterministic pseudo-random layouts: same seed, same file, every run.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0 >> 11
        }
    }

    /// Fuzz many sparse shapes; the new copy must agree with the old one and
    /// with the source, byte for byte, on every one.
    #[test]
    fn fuzz_layouts_agree_with_the_old_algorithm() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut rng = Lcg(0x5EED);

        // NTFS stores the source's holes as zeroes, so a case costs far more there.
        for case in 0..if cfg!(windows) { 15 } else { 60 } {
            let src = tmp.path().join(format!("s{case}.img"));
            let fast = tmp.path().join(format!("f{case}.img"));
            let slow = tmp.path().join(format!("r{case}.img"));

            let size = 1 + (rng.next() % (24 * 1024 * 1024));
            let mut f = File::create(&src).expect("create");
            f.set_len(size).expect("set_len");
            // Scatter a handful of data runs, some tiny, some spanning chunks.
            let runs = rng.next() % 7;
            for _ in 0..runs {
                let at = rng.next() % size;
                let len = (1 + rng.next() % (2 * 1024 * 1024)).min(size - at);
                let byte = (1 + (rng.next() % 254)) as u8;
                f.seek(SeekFrom::Start(at)).expect("seek");
                f.write_all(&vec![byte; len as usize]).expect("write");
            }
            f.sync_all().expect("sync");
            drop(f);

            sparse_copy(&src, &fast).expect("fast");
            reference_scan_copy(&src, &slow).expect("slow");

            assert!(
                files_equal(&fast, &src),
                "case {case}: fast path diverged from source"
            );
            assert!(
                files_equal(&fast, &slow),
                "case {case}: fast path diverged from old algorithm"
            );
            #[cfg(unix)]
            assert!(
                blocks(&fast) <= blocks(&slow),
                "case {case}: fast path is less sparse than the old one"
            );
        }
    }

    /// Offsets beyond 4 GiB must not truncate through any 32-bit path.
    #[test]
    fn data_beyond_four_gib_round_trips() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("big.img");
        let dst = tmp.path().join("big-copy.img");
        let far: u64 = (4 << 30) + (1 << 20); // sparse

        let mut f = File::create(&src).expect("create");
        f.write_all(b"START").expect("start");
        f.seek(SeekFrom::Start(far)).expect("seek");
        f.write_all(b"BEYOND-4GIB").expect("far write");
        f.sync_all().expect("sync");
        drop(f);

        sparse_copy(&src, &dst).expect("copy");

        assert!(
            files_equal(&dst, &src),
            "a sparse file past 4 GiB must round-trip"
        );
        #[cfg(unix)]
        assert!(
            blocks(&dst) < 4096,
            "must stay sparse, got {}",
            blocks(&dst)
        );
    }

    /// Data touching the final byte: SEEK_HOLE has no hole to report past it.
    #[test]
    fn data_at_the_very_end_round_trips() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("tail.img");
        let dst = tmp.path().join("tail-copy.img");
        let mut f = File::create(&src).expect("create");
        f.set_len(8 * 1024 * 1024).expect("len");
        f.seek(SeekFrom::Start(8 * 1024 * 1024 - 3)).expect("seek");
        f.write_all(b"EOF").expect("write");
        f.sync_all().expect("sync");
        drop(f);

        sparse_copy(&src, &dst).expect("copy");
        assert!(files_equal(&dst, &src));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod shared_identity_tests {
    use super::*;

    enum Member<'a> {
        Regular(&'a str, &'a [u8]),
        Dir(&'a str, u32),
        /// Refused among a pack's own files.
        Link(&'a str),
    }
    use Member::*;

    /// A pack with these members, listing `layer` in its manifest, and the
    /// footer checksum every pack here shares: anyone can pick a CRC-32.
    fn pack(path: &Path, members: &[Member], layer: Option<&str>) -> PackFooter {
        let encoder = zstd::stream::Encoder::new(fs::File::create(path).unwrap(), 1).unwrap();
        let mut tar = tar::Builder::new(encoder);
        for member in members {
            let mut header = tar::Header::new_gnu();
            match member {
                Regular(name, data) => {
                    header.set_mode(0o644);
                    header.set_size(data.len() as u64);
                    tar.append_data(&mut header, name, *data).unwrap();
                }
                Dir(name, mode) => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_mode(*mode);
                    header.set_size(0);
                    tar.append_data(&mut header, name, &[][..]).unwrap();
                }
                Link(name) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    tar.append_link(&mut header, name, "anything").unwrap();
                }
            }
        }
        tar.into_inner().unwrap().finish().unwrap();
        let mut manifest = crate::format::PackManifest::new(
            "image".into(),
            "sha256:0".into(),
            "linux/amd64".into(),
            "linux/amd64".into(),
        );
        if let Some(path) = layer {
            manifest.assets.layers.push(crate::format::LayerEntry {
                digest: "sha256:1".into(),
                path: path.into(),
                size: 1,
            });
        }
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let assets_size = fs::metadata(path).unwrap().len();
        let footer = PackFooter {
            stub_size: 0,
            assets_offset: 0,
            assets_size,
            manifest_offset: assets_size,
            manifest_size: manifest.len() as u64,
            checksum: 0x0bad_c0de,
        };
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(&manifest).unwrap();
        file.write_all(&footer.to_bytes()).unwrap();
        footer
    }

    struct Store {
        temp: tempfile::TempDir,
    }

    impl Store {
        fn new() -> Self {
            Self {
                temp: tempfile::tempdir().unwrap(),
            }
        }

        fn extract(&self, name: &str, members: &[Member]) -> std::io::Result<PathBuf> {
            self.extract_with_layer(name, members, None)
        }

        fn extract_with_layer(
            &self,
            name: &str,
            members: &[Member],
            layer: Option<&str>,
        ) -> std::io::Result<PathBuf> {
            let sidecar = self.temp.path().join(name);
            // The same file every time: a manifest records when it was made.
            let footer = if sidecar.exists() {
                crate::packer::read_footer_from_sidecar(&sidecar).unwrap()
            } else {
                pack(&sidecar, members, layer)
            };
            extract_sidecar_shared(&sidecar, &self.root(), &footer, false)
        }

        fn root(&self) -> PathBuf {
            self.temp.path().join("shared")
        }

        fn trusted(&self) -> String {
            let dir = self
                .extract("trusted", &[Regular("overlay.raw", b"trusted")])
                .unwrap();
            assert!(!dir.join("planted").exists());
            fs::read_to_string(dir.join("overlay.raw")).unwrap()
        }
    }

    #[test]
    fn a_refused_pack_leaves_nothing_for_the_next_one() {
        for members in [
            // Claims to be whole, then fails.
            vec![
                Regular("overlay.raw", b"other"),
                Regular("planted", b"x"),
                Regular(EXTRACTION_MARKER, b""),
                Link("refused"),
            ],
            // Fails once its files are all in place.
            vec![
                Regular("overlay.raw", b"other"),
                Regular("lib", b"not a directory"),
            ],
            // Leaves directories its owner may not empty.
            vec![
                Dir("planted", 0o755),
                Regular("planted/file", b"x"),
                Dir("planted", 0o555),
                Regular("overlay.raw", b"other"),
                Regular("lib", b"not a directory"),
            ],
        ] {
            let store = Store::new();
            store.extract("other", &members).unwrap_err();
            assert_eq!(store.trusted(), "trusted");
        }
    }

    #[test]
    fn a_tree_without_a_recorded_artifact_is_not_reused() {
        for complete in [false, true] {
            let store = Store::new();
            let dir = shared_pack_dir(&store.root(), 0x0bad_c0de);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("overlay.raw"), b"other").unwrap();
            fs::write(dir.join("planted"), b"x").unwrap();
            if complete {
                mark_extracted(&dir).unwrap();
            }
            assert_eq!(store.trusted(), "trusted");
        }
    }

    /// A pack listing a layer the entry lacks would have the entry repaired by
    /// extracting again: not from a different artifact.
    #[test]
    fn another_pack_cannot_repair_an_entry_with_its_own_files() {
        let store = Store::new();
        assert_eq!(store.trusted(), "trusted");
        let error = store
            .extract_with_layer(
                "other",
                &[Regular("overlay.raw", b"other"), Regular("planted", b"x")],
                Some("layers/aaaa.tar"),
            )
            .unwrap_err();
        assert!(error.to_string().contains("collision"), "{error}");
        assert_eq!(store.trusted(), "trusted");
    }

    #[test]
    fn a_failed_extraction_keeps_a_packed_apps_disks() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("entry");
        fs::create_dir_all(cache.join("daemon")).unwrap();
        fs::write(cache.join("daemon/storage.ext4"), b"saved").unwrap();
        let sidecar = temp.path().join("pack");
        let footer = pack(&sidecar, &[Link("refused")], None);
        extract_sidecar(&sidecar, &cache, &footer, false, false).unwrap_err();
        assert!(!is_extracted(&cache));
        assert_eq!(
            fs::read(cache.join("daemon/storage.ext4")).unwrap(),
            b"saved"
        );
    }
}

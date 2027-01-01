//! Shared storage seeds for registry images.
//!
//! A machine created with `--image` pulls that image inside the guest on its
//! first start: the manifest, config and every layer come over the network and
//! are extracted onto the machine's own storage disk. Nothing is shared, so every
//! new machine of the same image repeats the whole pull (seconds, and two
//! rate-limited manifest GETs against Docker Hub).
//!
//! A seed is that pulled state, captured once per image: the storage disk of a
//! throwaway machine that pulled the image and never ran a workload. It is a
//! read-only qcow2 over the storage template. A new machine's `storage.qcow2` is
//! created as a copy-on-write overlay on the seed instead of on the bare template,
//! so its guest finds the image already present and its first start skips the
//! pull, exactly as a restart does.
//!
//! The key includes the digest the image reference points to, resolved on the
//! host with the caller's credentials on every first start (one manifest HEAD,
//! the same registry authorization a pull gets). A moved tag gets a new seed, and
//! a caller the registry refuses never reaches a cached one. Portable checkpoints
//! copy the whole disk chain, so they do not depend on a seed staying on disk.
//! Seeding is best-effort: any failure falls back to the in-guest pull.
//! `SMOLVM_IMAGE_SEEDS=0` turns it off.
//!
//! A machine with no network boots its registry image from an archive the host
//! fetched (and a machine created from `--image ./app.tar` boots the archive it
//! was given). The guest flattens that archive onto the machine's storage disk
//! on its first start, which every new machine of the same archive repeats.
//! Such an archive gets a seed too, keyed by its content hash: the builder boots
//! the same archive with no network and flattens it once. The content cannot
//! move, so there is no registry to consult.
//!
//! Without a sized storage template (macOS, or an SDK install that ships none)
//! the seed is the builder's raw disk instead, and each machine takes a
//! copy-on-write clone of it: an APFS clone on macOS, a reflink or sparse copy
//! on Linux. Clones are independent of the seed, so eviction never has to keep
//! one alive.

/// How long this process trusts a digest it resolved for an image, in seconds;
/// 0 (the default) resolves at the registry on every first start.
static DIGEST_TTL_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Trust an image digest resolved at most `secs` seconds ago instead of asking
/// the registry on every first start; 0 turns it off. Process-wide: `serve
/// start --seed-digest-ttl` sets it for the API, and a program embedding the
/// engine for the machines it starts. Within the window an image already on
/// this host boots with no registry contact, and a moved tag or a revoked
/// credential is not noticed.
pub fn set_digest_ttl(secs: u64) {
    DIGEST_TTL_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// The digest TTL [`set_digest_ttl`] set, or `None` when it is off.
pub fn digest_ttl() -> Option<u64> {
    Some(DIGEST_TTL_SECS.load(std::sync::atomic::Ordering::Relaxed)).filter(|secs| *secs > 0)
}

/// Whether eviction after a seed build runs on its own thread instead of in the
/// request that built the seed. Only `smolvm serve` turns it on: its process is
/// long-lived, while a CLI run or an embedding process may exit or fork at any
/// point and keeps pruning inline.
static BACKGROUND_PRUNE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Run seed eviction off the request path (`smolvm serve`).
pub fn prune_in_background() {
    BACKGROUND_PRUNE.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(unix)]
pub use imp::{
    discard_unbooted_storage, ensure_image_seed, exit_by_signal, interruptible, keep_images_warm,
    prewarm_recent_seeds, revalidate_seed, seed_root, seed_storage, seed_storage_with_trust,
    seedable_image, shared_disk_of, wants_seed, Account, SharedDisk, SEED_MACHINE_PREFIX,
};

/// Whether a seed can serve a pull for `platform`. A seed holds the image for
/// the guest's own architecture, which is also what `None` asks for. A machine
/// that pulls another platform (a Rosetta machine pulls `linux/amd64`) starts
/// without one: the guest would find the wrong architecture and pull again.
pub fn serves_platform(platform: Option<&str>) -> bool {
    platform
        .is_none_or(|platform| platform.eq_ignore_ascii_case(crate::vm::rosetta::native_platform()))
}

/// The smolvm binary that builds seeds. The SDKs run inside `node` or `python`,
/// so their own executable is not smolvm; they point `SMOLVM_BOOT_BINARY` at the
/// smolvm they bundle. The CLI and the server build with themselves.
pub fn builder_exe() -> std::io::Result<std::path::PathBuf> {
    match crate::embedded::bundle::boot_binary() {
        Some(path) => Ok(path),
        None => std::env::current_exe(),
    }
}

/// Image seeding is not built for this platform: nothing is seeded and the
/// notice is never given, as [`seed_first_start`] does nothing here.
#[cfg(not(unix))]
pub fn seed_first_start_with_download_notice(
    _: &str,
    _: &crate::config::VmRecord,
    _: bool,
    _: Option<u64>,
    _: Option<&str>,
    _: Option<&str>,
    _: fn(),
) {
}

/// Give a fresh registry-image machine a seeded storage disk before its first
/// start. Best-effort: without a seed the guest pulls as before.
pub fn seed_first_start(
    name: &str,
    record: &crate::config::VmRecord,
    from_snapshot: bool,
    digest_ttl: Option<u64>,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
) {
    seed_first_start_with_download_notice(
        name,
        record,
        from_snapshot,
        digest_ttl,
        proxy,
        no_proxy,
        || {},
    );
}

/// Like [`seed_first_start`], but notify the caller before a registry image
/// needs a new seed. Reusing a seed or preparing a local archive is silent.
#[cfg(unix)]
pub fn seed_first_start_with_download_notice(
    name: &str,
    record: &crate::config::VmRecord,
    from_snapshot: bool,
    digest_ttl: Option<u64>,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
    on_download: fn(),
) {
    let Some(image) = wants_seed(name, record, from_snapshot) else {
        return;
    };
    // A seed is built by a separate VM. Carry the same opt-in host trust
    // mount to that VM so a private-CA registry can use the seed fast path.
    let trust_host_certs = record.host_mounts().iter().any(|mount| {
        mount.read_only && mount.target == std::path::Path::new("/etc/smolvm-host-trust")
    });
    let seeded = builder_exe()
        .map_err(|e| crate::Error::config("image seed", e.to_string()))
        .and_then(|exe| {
            imp::seed_storage_with_download_notice(
                &exe,
                name,
                &image,
                &crate::registry::PullAuth::FromConfig,
                record.storage_gb,
                digest_ttl,
                proxy,
                no_proxy,
                trust_host_certs,
                on_download,
            )
        });
    if let Err(error) = seeded {
        report_no_seed(name, &error);
    }
}

/// Log why a start goes on without a seed. An interrupted build is no fallback:
/// the CLI ends the command (see [`interruptible`]), so nothing pulls.
#[cfg(unix)]
fn report_no_seed(name: &str, error: &crate::Error) {
    if seed_interrupted() {
        tracing::debug!(machine = name, %error, "image seed build interrupted");
    } else {
        tracing::warn!(machine = name, %error, "no image seed; pulling in the guest");
    }
}

/// [`seed_first_start`] for the ephemeral `machine run` path, which boots
/// before any record exists. The record-level gates cannot apply to a machine
/// this very run is creating: it has completed no init, was not created from a
/// pack (the `--from` and cached-artifact paths branch off earlier), and has
/// no branch golden or foreign uid owner. Gating on the image and storage size
/// is therefore the whole check, exactly [`seedable_image`]. Best-effort like
/// every seed: without one the guest pulls as before.
pub fn seed_ephemeral_run(
    name: &str,
    image: Option<&str>,
    storage_gb: Option<u64>,
    digest_ttl: Option<u64>,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
) -> bool {
    seed_ephemeral_run_with_trust(
        name,
        image,
        storage_gb,
        digest_ttl,
        proxy,
        no_proxy,
        false,
        || {},
    )
}

/// Image seeding is not built for this platform: nothing is seeded and the
/// notice is never given, as [`seed_ephemeral_run`] does nothing here.
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub fn seed_ephemeral_run_with_trust(
    _: &str,
    _: Option<&str>,
    _: Option<u64>,
    _: Option<u64>,
    _: Option<&str>,
    _: Option<&str>,
    _: bool,
    _: fn(),
) -> bool {
    false
}

/// Seed an ephemeral run whose workload also trusts the host's certificates,
/// and notify the caller before a registry image needs a new seed.
/// Returns `true` when a seeded storage disk was placed for `name`.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub fn seed_ephemeral_run_with_trust(
    name: &str,
    image: Option<&str>,
    storage_gb: Option<u64>,
    digest_ttl: Option<u64>,
    proxy: Option<&str>,
    no_proxy: Option<&str>,
    trust_host_certs: bool,
    on_download: fn(),
) -> bool {
    let Some(image) = seedable_image(name, image, storage_gb) else {
        return false;
    };
    let seeded = builder_exe()
        .map_err(|e| crate::Error::config("image seed", e.to_string()))
        .and_then(|exe| {
            imp::seed_storage_with_download_notice(
                &exe,
                name,
                &image,
                &crate::registry::PullAuth::FromConfig,
                storage_gb,
                digest_ttl,
                proxy,
                no_proxy,
                trust_host_certs,
                on_download,
            )
        });
    match seeded {
        Ok(placed) => placed,
        Err(error) => {
            report_no_seed(name, &error);
            false
        }
    }
}

/// Whether a signal cut off the seed build of this process (see [`interruptible`]).
#[cfg(unix)]
fn seed_interrupted() -> bool {
    imp::interrupt_signal().is_some()
}

/// Seeds need a Unix host; elsewhere `seed` runs with no signal handling.
#[cfg(not(unix))]
pub fn interruptible(seed: impl FnOnce()) -> Option<i32> {
    seed();
    None
}

/// Seeds need a Unix host, so no seed build is interrupted elsewhere.
#[cfg(not(unix))]
pub fn exit_by_signal(signal: i32) -> ! {
    std::process::exit(128 + signal)
}

/// Seeds need a Unix host; elsewhere nothing seeds.
#[cfg(not(unix))]
pub fn wants_seed(_: &str, _: &crate::config::VmRecord, _: bool) -> Option<String> {
    None
}

/// Seeds need a Unix host; elsewhere nothing seeds.
#[cfg(not(unix))]
pub fn seedable_image(_: &str, _: Option<&str>, _: Option<u64>) -> Option<String> {
    None
}

/// Seeds need a Unix host; elsewhere nothing seeds.
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub fn seed_storage(
    _: &std::path::Path,
    _: &str,
    _: &str,
    _: &crate::registry::PullAuth,
    _: Option<u64>,
    _: Option<u64>,
    _: Option<&str>,
    _: Option<&str>,
) -> crate::Result<bool> {
    Ok(false)
}

/// Seeds need a Unix host; on other platforms a trust-aware seed is unavailable.
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub fn seed_storage_with_trust(
    _: &std::path::Path,
    _: &str,
    _: &str,
    _: &crate::registry::PullAuth,
    _: Option<u64>,
    _: Option<u64>,
    _: Option<&str>,
    _: Option<&str>,
    _: bool,
) -> crate::Result<bool> {
    Ok(false)
}

/// Seeds need a Unix host; elsewhere there is no seed to make room for.
#[cfg(not(unix))]
pub fn discard_unbooted_storage(_: &str, _: &str, _: bool) -> bool {
    false
}

#[cfg(not(unix))]
/// Seeds need a Unix host, so other platforms have nothing to revalidate.
pub fn revalidate_seed(
    _: &str,
    _: &str,
    _: &crate::registry::PullAuth,
    _: Option<u64>,
) -> crate::Result<bool> {
    Ok(false)
}

#[cfg(unix)]
mod imp {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    use sha2::{Digest, Sha256};

    use crate::config::VmRecord;
    use crate::digest_cache::{self, Asked, Resolved};
    use crate::registry::PullAuth;
    use crate::storage::DiskFormat;
    use crate::{Error, Result};

    /// Bumped when the guest's storage layout changes in a way an old seed would not
    /// satisfy.
    const SEED_FORMAT: &str = "image-seed-v4";

    /// Name prefix of the throwaway machines that build seeds.
    pub const SEED_MACHINE_PREFIX: &str = "image-seed-";

    /// A builder machine older than this is left over from a crashed build, even
    /// when its owner's PID now names another process.
    pub(super) const STALE_BUILDER_SECS: u64 = 30 * 60;

    /// Default cap on the seed cache before unreferenced seeds are evicted;
    /// `SMOLVM_IMAGE_SEED_MAX_BYTES` overrides it.
    const DEFAULT_MAX_BYTES: u64 = 20 * 1024 * 1024 * 1024;

    /// The signals [`interruptible`] catches while this process has a builder.
    const INTERRUPT_SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

    /// The signal that cut off this process's seed build, 0 when none did.
    static INTERRUPT: AtomicI32 = AtomicI32::new(0);

    /// Builds of this process that have a builder machine to delete.
    static BUILDS: AtomicUsize = AtomicUsize::new(0);

    /// The builder step (a `smolvm` child process) running now, 0 when none.
    static STEP_PID: AtomicI32 = AtomicI32::new(0);

    /// Run `seed`, a CLI seed call, so that SIGINT or SIGTERM during a seed
    /// build stops the build and deletes its builder machine instead of
    /// leaving it behind. Returns the signal when one cut the build off; the
    /// caller then ends the command with [`exit_by_signal`]. A signal outside
    /// a build has its usual effect at once.
    ///
    /// Only the CLI calls this. The API, the SDKs and the server keep their
    /// own signal handling.
    pub fn interruptible(seed: impl FnOnce()) -> Option<i32> {
        INTERRUPT.store(0, Ordering::SeqCst);
        let handlers = InterruptHandlers::install();
        seed();
        drop(handlers);
        interrupt_signal()
    }

    /// The signal that cut off this process's seed build, if one did.
    pub(crate) fn interrupt_signal() -> Option<i32> {
        match INTERRUPT.load(Ordering::SeqCst) {
            0 => None,
            signal => Some(signal),
        }
    }

    /// End this process as `signal` would have, after an interrupted build
    /// has cleaned up, so a shell sees the same exit status as before.
    pub fn exit_by_signal(signal: i32) -> ! {
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
        std::process::exit(128 + signal)
    }

    /// The handlers of [`INTERRUPT_SIGNALS`] that were in place before
    /// [`interruptible`]; dropping this puts them back.
    struct InterruptHandlers(Vec<(libc::c_int, libc::sigaction)>);

    impl InterruptHandlers {
        fn install() -> Self {
            let mut previous = Vec::with_capacity(INTERRUPT_SIGNALS.len());
            for signal in INTERRUPT_SIGNALS {
                unsafe {
                    let mut old: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal, std::ptr::null(), &mut old) != 0
                        || old.sa_sigaction == libc::SIG_IGN
                    {
                        // An ignored signal (a background job of a
                        // non-interactive shell ignores SIGINT) stays ignored.
                        continue;
                    }
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = on_interrupt as *const () as libc::sighandler_t;
                    libc::sigemptyset(&mut action.sa_mask);
                    // The build's own calls see no EINTR; it stops at its
                    // next step instead.
                    action.sa_flags = libc::SA_RESTART;
                    if libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 {
                        previous.push((signal, old));
                    }
                }
            }
            Self(previous)
        }
    }

    impl Drop for InterruptHandlers {
        fn drop(&mut self) {
            for (signal, old) in &self.0 {
                unsafe { libc::sigaction(*signal, old, std::ptr::null_mut()) };
            }
        }
    }

    /// With no builder in this process, the signal has its usual effect.
    /// Otherwise record it and stop the running step: a SIGINT makes a
    /// `machine start` step stop its VM, as a Ctrl-C at a terminal does.
    /// The build then fails at its next step and deletes the builder.
    ///
    /// SAFETY: only atomics, `signal`, `raise` and `kill`, all
    /// async-signal-safe.
    extern "C" fn on_interrupt(signal: libc::c_int) {
        if BUILDS.load(Ordering::SeqCst) == 0 {
            unsafe {
                libc::signal(signal, libc::SIG_DFL);
                libc::raise(signal);
            }
            return;
        }
        INTERRUPT.store(signal, Ordering::SeqCst);
        let step = STEP_PID.load(Ordering::SeqCst);
        if step > 0 {
            unsafe { libc::kill(step, libc::SIGINT) };
        }
    }

    /// Fail a build step that would start after a signal.
    fn check_interrupt() -> Result<()> {
        match interrupt_signal() {
            Some(signal) => Err(Error::config(
                "image seed",
                format!("build interrupted by signal {signal}"),
            )),
            None => Ok(()),
        }
    }

    /// Counts a build in [`BUILDS`] while it lives.
    struct Building;

    impl Building {
        fn start() -> Self {
            BUILDS.fetch_add(1, Ordering::SeqCst);
            Self
        }
    }

    impl Drop for Building {
        fn drop(&mut self) {
            BUILDS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The name of the machine that builds seed `key` for process `pid`.
    pub(super) fn builder_name(key: &str, pid: u32) -> String {
        format!("{SEED_MACHINE_PREFIX}{}-{pid}", &key[..16])
    }

    /// The process that started builder `name`: the PID its name ends with.
    pub(super) fn builder_owner(name: &str) -> Option<libc::pid_t> {
        let (_, pid) = name.strip_prefix(SEED_MACHINE_PREFIX)?.rsplit_once('-')?;
        pid.parse().ok().filter(|pid| *pid > 0)
    }

    /// Whether the process that started builder `name` no longer runs. A
    /// process of another user still runs (EPERM); a name with no PID is
    /// never taken as gone.
    pub(super) fn builder_owner_gone(name: &str) -> bool {
        builder_owner(name).is_some_and(|pid| {
            let probe = unsafe { libc::kill(pid, 0) };
            probe != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        })
    }

    /// The image a machine's first start can seed from, or `None` when it cannot
    /// (not a fresh registry-image machine, a clone, a checkpoint restore) or
    /// seeding is off.
    pub fn wants_seed(name: &str, record: &VmRecord, from_snapshot: bool) -> Option<String> {
        if record.init_completed
            || from_snapshot
            || record.source_smolmachine.is_some()
            || record.vm_uid_owner().is_some()
            || record.golden.is_some()
            || !super::serves_platform(record.image_platform())
        {
            return None;
        }
        seedable_image(name, record.image.as_deref(), record.storage_gb)
    }

    /// `image` when a machine called `name` with that image can start on a
    /// seed: a registry image or staged archive, no storage disk yet, and
    /// seeding on. A disk at or above the default size is the default seed
    /// grown (see [`grow`]); a smaller one gets a seed built at its own size
    /// (see [`small_seed_gb`]).
    pub fn seedable_image(
        name: &str,
        image: Option<&str>,
        storage_gb: Option<u64>,
    ) -> Option<String> {
        // The builder's own machine pulls the normal way.
        if name.starts_with(SEED_MACHINE_PREFIX)
            || std::env::var("SMOLVM_IMAGE_SEEDS").is_ok_and(|v| v.trim() == "0")
            || storage_gb == Some(0)
            // Such a disk is a volume with another filesystem than a seed's.
            || storage_gb.is_some_and(|gib| gib > crate::storage::MAX_DISK_FILE_GIB)
        {
            return None;
        }
        let image = image?;
        match local_archive(image) {
            // A staged archive seeds while its file is still in the cache.
            Some(archive) => {
                if !archive.is_file() {
                    return None;
                }
            }
            None => {
                if crate::data::image_source::is_local_ref(image)
                    || crate::data::image_source::packed_layers_dir_for_ref(image).is_some()
                {
                    return None;
                }
            }
        }
        // An existing disk already holds whatever it pulled.
        let storage = crate::agent::vm_data_dir(name).join(crate::storage::STORAGE_DISK_FILENAME);
        if storage.exists()
            || storage
                .with_extension(DiskFormat::Qcow2.extension())
                .exists()
        {
            return None;
        }
        Some(image.to_string())
    }

    /// Remove the blank storage disk a fresh machine `name` got at create, so its
    /// first start can take a seed of `image`. The server creates a machine's
    /// disks before its first start, so the disk exists but holds nothing; two
    /// kinds of image only become seedable at that start:
    ///
    /// - a staged archive, which the start fetches on the host;
    /// - a registry image whose create made no seed (`left_to_start`): it was
    ///   refused without the credentials the start brings, or the disk is a
    ///   volume, which the start makes from the image's stored disk.
    ///
    /// Callers pass only machines that have never completed a start.
    pub fn discard_unbooted_storage(name: &str, image: &str, left_to_start: bool) -> bool {
        let archive = local_archive(image).is_some_and(|archive| archive.is_file());
        let registry = left_to_start
            && local_archive(image).is_none()
            && !crate::data::image_source::is_local_ref(image)
            && crate::data::image_source::packed_layers_dir_for_ref(image).is_none();
        if !archive && !registry {
            return false;
        }
        let base = crate::agent::vm_data_dir(name).join(crate::storage::STORAGE_DISK_FILENAME);
        for path in [
            base.with_extension(DiskFormat::Qcow2.extension()),
            base.with_extension("formatted"),
            source_marker(&base),
            base.clone(),
        ] {
            if let Err(error) = std::fs::remove_file(&path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(path = %path.display(), %error, "could not clear an unbooted storage disk");
                    return false;
                }
            }
        }
        true
    }

    /// The staged archive file a `local:` archive reference boots from, or
    /// `None` for a registry reference or a rootfs directory.
    fn local_archive(image: &str) -> Option<PathBuf> {
        crate::data::image_source::local_archive_hash(image)?;
        crate::data::image_source::archive_file_for_ref(image)
    }

    /// The digest `image` points to, through the opt-in TTL cache
    /// (`--seed-digest-ttl`). With no TTL (the default) this is exactly
    /// `resolve()`: every first start resolves at the registry, which doubles
    /// as the per-start authorization check. Within a window a moved tag or a
    /// revoked credential is not observed, so the TTL is for tight loops
    /// starting many machines of one image, not a general default.
    fn resolved_digest(
        image: &str,
        auth: &PullAuth,
        digest_ttl: Option<u64>,
        resolve: impl Fn() -> Result<(String, bool)>,
    ) -> Result<(String, Option<Asked>)> {
        if let Some(digest) = digest_cache::fresh(Resolved::Reference, image, auth, digest_ttl) {
            return Ok((digest, None));
        }
        let started = std::time::Instant::now();
        let (digest, public) = resolve()?;
        tracing::info!(
            image,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "asked the registry for the image's digest"
        );
        digest_cache::remember(Resolved::Reference, image, auth, digest_ttl, &digest);
        let asked = Asked {
            image: image.to_string(),
            digest: digest.clone(),
            public,
            at: started,
        };
        Ok((digest, Some(asked)))
    }

    /// Give machine `name` a storage disk over the seed for `image`, building the
    /// seed first (with `exe`, this smolvm binary) if its digest has none yet,
    /// and grown to `storage_gb` when that is larger than the seed.
    /// Returns `Ok(false)` when the storage template cannot back a seed.
    #[allow(clippy::too_many_arguments)]
    pub fn seed_storage(
        exe: &Path,
        name: &str,
        image: &str,
        auth: &PullAuth,
        storage_gb: Option<u64>,
        digest_ttl: Option<u64>,
        proxy: Option<&str>,
        no_proxy: Option<&str>,
    ) -> Result<bool> {
        seed_storage_with_trust(
            exe, name, image, auth, storage_gb, digest_ttl, proxy, no_proxy, false,
        )
    }

    /// Build or attach an image seed with host trust in its throwaway builder
    /// when `trust_host_certs` was selected on the parent machine.
    #[allow(clippy::too_many_arguments)]
    pub fn seed_storage_with_trust(
        exe: &Path,
        name: &str,
        image: &str,
        auth: &PullAuth,
        storage_gb: Option<u64>,
        digest_ttl: Option<u64>,
        proxy: Option<&str>,
        no_proxy: Option<&str>,
        trust_host_certs: bool,
    ) -> Result<bool> {
        seed_storage_with_download_notice(
            exe,
            name,
            image,
            auth,
            storage_gb,
            digest_ttl,
            proxy,
            no_proxy,
            trust_host_certs,
            || {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn seed_storage_with_download_notice(
        exe: &Path,
        name: &str,
        image: &str,
        auth: &PullAuth,
        storage_gb: Option<u64>,
        digest_ttl: Option<u64>,
        proxy: Option<&str>,
        no_proxy: Option<&str>,
        trust_host_certs: bool,
        on_download: fn(),
    ) -> Result<bool> {
        let small_gb = small_seed_gb(storage_gb);
        // Asked with this start's credentials, and before anything else: the
        // machine may have the image, wherever it then comes from.
        let (digest, asked) = resolve_image(image, auth, digest_ttl)?;
        if start_on_stored_image(name, image, &digest, auth, small_gb) {
            return Ok(true);
        }
        let EnsuredSeed {
            root,
            key_dir,
            cache,
            built,
        } = ensure_seed(
            exe,
            image,
            &digest,
            auth,
            proxy,
            no_proxy,
            trust_host_certs,
            small_gb,
            on_download,
        )?;
        let Some((seed, format)) = seed_disk(&key_dir) else {
            return Err(Error::config(
                "image seed",
                "seed disappeared before overlay creation",
            ));
        };
        // Before the machine's disk is on the seed: its first start reads this.
        if let Some(file) = disk_note(image, auth) {
            note_disk(&key_dir, file, image, &digest, small_gb);
        }
        attach_seed_disk(name, &seed, format, storage_gb)?;
        if let Some(asked) = asked.filter(|_| matches!(auth, PullAuth::FromConfig)) {
            digest_cache::asked_at_create(name, asked);
        }
        // Recently used seeds are the last to be evicted.
        let _ =
            std::fs::File::open(&seed).and_then(|f| f.set_modified(std::time::SystemTime::now()));
        drop(cache);
        note_recent_image(&root, image);
        if built {
            prune_after_build(&root, &seed);
        }
        Ok(true)
    }

    /// Make sure the seed of `image` exists, building it with `exe` when it
    /// does not, without giving it to any machine yet. A container engine
    /// calls this on `docker pull`, so the image's containers start on it.
    pub fn ensure_image_seed(
        exe: &Path,
        image: &str,
        auth: &PullAuth,
        digest_ttl: Option<u64>,
    ) -> Result<()> {
        let (digest, _) = resolve_image(image, auth, digest_ttl)?;
        let EnsuredSeed {
            root,
            key_dir,
            cache,
            built,
        } = ensure_seed(exe, image, &digest, auth, None, None, false, None, || {})?;
        // Prune takes the cache's exclusive lock: let go of the shared one.
        drop(cache);
        note_recent_image(&root, image);
        if built {
            if let Some((seed, _)) = seed_disk(&key_dir) {
                prune_after_build(&root, &seed);
            }
        }
        Ok(())
    }

    /// The size of the seed a disk of `storage_gb` needs when it is below the
    /// default: a seed's filesystem fills the builder's disk and cannot be cut
    /// down without resize2fs, so a smaller disk gets a seed built at exactly
    /// its size. `None` means the default seed, grown as needed.
    pub(super) fn small_seed_gb(storage_gb: Option<u64>) -> Option<u64> {
        storage_gb.filter(|gb| *gb < crate::storage::DEFAULT_STORAGE_SIZE_GIB)
    }

    /// The seed directory for `image` once its seed exists, holding the shared
    /// cache lock so prune cannot remove it before the caller attaches it.
    struct EnsuredSeed {
        root: PathBuf,
        key_dir: PathBuf,
        cache: CacheLock,
        built: bool,
    }

    /// Beside a seed: the volume that holds the same disk in the host's volume
    /// store, for machines whose storage disk is a volume, and its size.
    pub(super) const SHARED_DISK_FILE: &str = "shared-disk";

    /// The same for an image pulled with an account's own credentials: what
    /// the name of each account's own volume of it is made from. The seed's
    /// directory also has an empty file named for each of those volumes, by
    /// which they are deleted when the seed is evicted.
    pub(super) const OWN_DISK_FILE: &str = "own-disk";

    /// A seed's disk as a volume every host of the store can clone.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SharedDisk {
        /// The volume's name in the store.
        pub volume: String,
        /// Its size, which is the seed's.
        pub size_gib: u64,
        /// The seed on this host it is made from.
        pub seed: PathBuf,
        /// Whether it is one account's own, and so encrypted with its key.
        pub own: bool,
    }

    /// The account a machine's storage volume belongs to: its namespace, and
    /// the key its volumes are encrypted with where they are (which is why this
    /// has no `Debug`).
    pub struct Account {
        /// The namespace its volumes are named in.
        pub namespace: String,
        /// What its data key file holds.
        pub key: Option<Vec<u8>>,
    }

    /// Which note the disk of `image` gets. Every account of a store may start
    /// from the disk of an image the host itself can pull. One pulled with a
    /// caller's own credentials is that caller's, and each account has a disk
    /// of its own of it. An archive a caller gave stays on this host.
    pub(super) fn disk_note(image: &str, auth: &PullAuth) -> Option<&'static str> {
        if local_archive(image).is_some() {
            return None;
        }
        Some(match auth {
            PullAuth::FromConfig | PullAuth::Anonymous => SHARED_DISK_FILE,
            PullAuth::Basic { .. } | PullAuth::Bearer(_) | PullAuth::Identity(_) => OWN_DISK_FILE,
        })
    }

    /// The size of an image's disk, for machines whose own is `small_gb` or the
    /// default and up.
    fn disk_gib(small_gb: Option<u64>) -> u64 {
        small_gb.unwrap_or(crate::storage::DEFAULT_STORAGE_SIZE_GIB)
    }

    /// The volume that holds the disk of `image` at `digest`. The same on every
    /// host and in every version, unlike [`seed_key`], which is of this version
    /// and the template file on this host: a machine's disk outlives the version
    /// that made it, so an image's does. [`SEED_FORMAT`] says when it does not.
    /// The same too however `image` is written, as it is in the guest's store.
    pub(super) fn shared_disk_name(image: &str, digest: &str, size_gib: u64) -> String {
        let mut hash = Sha256::new();
        for part in [
            SEED_FORMAT,
            &smolvm_protocol::normalize_image_ref(image),
            digest,
            std::env::consts::ARCH,
            &size_gib.to_string(),
        ] {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        let id = hex::encode(&hash.finalize()[..16]);
        format!("{}.{id}", crate::mighty_volume::IMAGE_NAMESPACE)
    }

    /// The volume that holds one account's own disk of the image noted as
    /// `noted`. The key is in the name: a volume is a clone of one only where
    /// it is read with the key that one was written with, also where two hosts
    /// of a store have each made the account a key.
    pub(super) fn own_disk_name(noted: &str, account: &Account) -> String {
        let mut hash = Sha256::new();
        hash.update(b"own image disk\0");
        hash.update(noted.as_bytes());
        hash.update([0, u8::from(account.key.is_some())]);
        hash.update(account.key.as_deref().unwrap_or_default());
        let id = hex::encode(&hash.finalize()[..16]);
        format!(
            "{}.{}.{id}",
            crate::mighty_volume::IMAGE_NAMESPACE,
            account.namespace
        )
    }

    pub(super) fn note_disk(
        key_dir: &Path,
        file: &str,
        image: &str,
        digest: &str,
        small_gb: Option<u64>,
    ) {
        let file = key_dir.join(file);
        if file.exists() {
            return;
        }
        let size = disk_gib(small_gb);
        let line = format!("{} {size}", shared_disk_name(image, digest, size));
        if let Err(error) = crate::nofollow::replace_file(&file, line.as_bytes(), 0o600) {
            tracing::debug!(%error, "could not note the image's disk");
        }
    }

    fn noted_disk(seed: &Path, file: &str) -> Option<SharedDisk> {
        let noted = crate::nofollow::read_file(&seed.with_file_name(file), 4096).ok()?;
        let (volume, size) = std::str::from_utf8(&noted).ok()?.trim().split_once(' ')?;
        Some(SharedDisk {
            volume: volume.to_string(),
            size_gib: size.parse().ok()?,
            seed: seed.to_path_buf(),
            own: file == OWN_DISK_FILE,
        })
    }

    /// The disk a volume of `account` may be a clone of, for the seed at
    /// `seed`: the one all accounts share if the image is one the host can
    /// pull, else the account's own, else none.
    pub(super) fn disk_for(seed: &Path, account: Option<Account>) -> Option<SharedDisk> {
        if let Some(shared) = noted_disk(seed, SHARED_DISK_FILE) {
            return Some(shared);
        }
        let account = account?;
        let mut own = noted_disk(seed, OWN_DISK_FILE)?;
        own.volume = own_disk_name(&own.volume, &account);
        // Not without the file its eviction is told by.
        let file = seed.with_file_name(&own.volume);
        if !file.exists() {
            crate::nofollow::replace_file(&file, b"", 0o600)
                .inspect_err(
                    |error| tracing::debug!(%error, "could not note the account's image disk"),
                )
                .ok()?;
        }
        Some(own)
    }

    /// Every volume that holds the disk of the seed at `seed`: the shared one
    /// and each account's own.
    pub(super) fn volumes_of(seed: &Path) -> Vec<String> {
        let prefix = format!("{}.", crate::mighty_volume::IMAGE_NAMESPACE);
        let own = seed
            .parent()
            .and_then(|dir| std::fs::read_dir(dir).ok())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(&prefix));
        noted_disk(seed, SHARED_DISK_FILE)
            .map(|disk| disk.volume)
            .into_iter()
            .chain(own)
            .collect()
    }

    /// The image's disk that a machine of `account` that has never started
    /// begins from, if its storage disk is on a seed of this host. The seed is
    /// there only because the registry gave the image to the credentials this
    /// start came with.
    pub fn shared_disk_of(vm_dir: &Path, account: Option<Account>) -> Option<SharedDisk> {
        let (_, seed) = seed_behind(&vm_dir.join(crate::storage::STORAGE_DISK_FILENAME))?;
        if seed.parent()?.parent()? != seed_root() {
            return None;
        }
        disk_for(&seed, account)
    }

    /// The storage disk at `base` and the seed it was made from: what a chain
    /// is on, or what the marker beside a clone names.
    fn seed_behind(base: &Path) -> Option<(PathBuf, PathBuf)> {
        let qcow2 = base.with_extension(DiskFormat::Qcow2.extension());
        if let Some(backing) = qcow2_backing(&qcow2) {
            return Some((qcow2, backing));
        }
        let bytes = crate::nofollow::read_file(&source_marker(base), 4096).ok()?;
        // SAFETY: written by `seed_storage` from an `OsStr` on this host.
        let seed = unsafe { std::ffi::OsString::from_encoded_bytes_unchecked(bytes) };
        Some((base.to_path_buf(), PathBuf::from(seed)))
    }

    /// The digest `image` is at for a caller with `auth`, and what the registry
    /// was asked for it, when it was.
    fn resolve_image(
        image: &str,
        auth: &PullAuth,
        digest_ttl: Option<u64>,
    ) -> Result<(String, Option<Asked>)> {
        // A staged archive is named by its content hash, which is its digest.
        if let Some(hash) = crate::data::image_source::local_archive_hash(image) {
            return Ok((hash.to_string(), None));
        }
        resolved_digest(image, auth, digest_ttl, || ask_registry(image, auth))
    }

    fn ask_registry(image: &str, auth: &PullAuth) -> Result<(String, bool)> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::config("image seed", e.to_string()))?
            .block_on(crate::image_store::authorized_reference(image, auth))
    }

    /// Start machine `name` on the disk of `image` that some host of the store
    /// put there, with nothing fetched or copied to this one. `false` when its
    /// storage disk is no volume, or no host has stored the image.
    fn start_on_stored_image(
        name: &str,
        image: &str,
        digest: &str,
        auth: &PullAuth,
        small_gb: Option<u64>,
    ) -> bool {
        let Some(note) = disk_note(image, auth) else {
            return false;
        };
        let size = disk_gib(small_gb);
        let shared = shared_disk_name(image, digest, size);
        let cloned = crate::mighty_volume::start_on_stored_image(
            &crate::agent::vm_data_dir(name),
            |account| {
                let volume = match note {
                    OWN_DISK_FILE => own_disk_name(&shared, &account?),
                    _ => shared,
                };
                Some((volume, size))
            },
        );
        if cloned {
            mark_used(image, digest, small_gb);
        }
        cloned
    }

    /// This host's own seed of the image, if it has one, is in use as much as
    /// the stored disk is, which goes when the seed does.
    fn mark_used(image: &str, digest: &str, small_gb: Option<u64>) {
        let used = seed_key(image, digest, storage_template().as_deref(), small_gb)
            .ok()
            .and_then(|key| seed_disk(&seed_root().join(key)));
        if let Some((seed, _)) = used {
            let _ = std::fs::File::open(seed)
                .and_then(|f| f.set_modified(std::time::SystemTime::now()));
        }
    }

    /// Make sure the seed for `image` at `digest` exists, building it
    /// (with `exe`) when it does not. `small_gb` asks for the seed of a disk
    /// below the default size (see [`small_seed_gb`]).
    #[allow(clippy::too_many_arguments)]
    fn ensure_seed(
        exe: &Path,
        image: &str,
        digest: &str,
        auth: &PullAuth,
        proxy: Option<&str>,
        no_proxy: Option<&str>,
        trust_host_certs: bool,
        small_gb: Option<u64>,
        on_download: fn(),
    ) -> Result<EnsuredSeed> {
        let template = storage_template();
        let is_archive = crate::data::image_source::local_archive_hash(image).is_some();
        let key = seed_key(image, digest, template.as_deref(), small_gb)?;
        let root = seed_root();
        std::fs::create_dir_all(&root).map_err(|e| Error::config("image seed", e.to_string()))?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o711))
            .map_err(|e| Error::config("image seed", e.to_string()))?;
        let key_dir = root.join(&key);
        let mut built = false;
        // A cache hit holds the shared lock through overlay publication. Prune
        // takes the exclusive lock before scanning backing references, so it
        // cannot miss an overlay being created and then delete its base.
        let mut cache = CacheLock::shared(&root)?;
        if seed_disk(&key_dir).is_none() {
            drop(cache);
            // One builder per image; concurrent first starts wait for it and
            // then share it. This lock file is permanent: unlinking a locked
            // file would let new callers lock a different inode for this key.
            let _build = Lock::exclusive(&root.join(format!("{key}.lock")))?;
            if seed_disk(&key_dir).is_none() {
                if !is_archive {
                    on_download();
                }
                build_seed(
                    exe,
                    image,
                    auth,
                    &key,
                    &key_dir,
                    proxy,
                    no_proxy,
                    trust_host_certs,
                    small_gb,
                )?;
                // The builder pulled the tag, not the digest. If the tag moved
                // in the meantime, discard the seed rather than miskey it. An
                // archive is its content, so it cannot have moved.
                if !is_archive && ask_registry(image, auth)?.0 != digest {
                    let _ = std::fs::remove_dir_all(&key_dir);
                    // The cached digest is what moved. Drop it, or every
                    // retry inside the TTL window repeats this build and
                    // fails the same way.
                    digest_cache::forget(Resolved::Reference, image, auth);
                    return Err(Error::config(
                        "image seed",
                        format!("{image} moved during the seed build"),
                    ));
                }
                built = true;
            }
            cache = CacheLock::shared(&root)?;
        }
        Ok(EnsuredSeed {
            root,
            key_dir,
            cache,
            built,
        })
    }

    /// Give machine `name` its storage disk over `seed`, grown to `storage_gb`.
    fn attach_seed_disk(
        name: &str,
        seed: &Path,
        format: DiskFormat,
        storage_gb: Option<u64>,
    ) -> Result<()> {
        let dir = crate::agent::ensure_vm_dir(name)
            .map_err(|e| Error::config("image seed", e.to_string()))?;
        let storage = dir
            .join(crate::storage::STORAGE_DISK_FILENAME)
            .with_extension(format.extension());
        // Build under a unique name and publish with a no-replace hard link.
        // A failed libkrun call cannot leave a partial final disk, and a
        // concurrent start cannot have its finished disk removed or replaced.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let staging = dir.join(format!(
            ".seed-disk-{}-{nonce}.{}",
            std::process::id(),
            format.extension()
        ));
        let size_bytes = storage_gb
            .unwrap_or(crate::storage::DEFAULT_STORAGE_SIZE_GIB)
            .saturating_mul(crate::data::consts::BYTES_PER_GIB);
        let created = attach(&staging, seed, format).and_then(|()| {
            grow(&staging, format, size_bytes)?;
            // A clone keeps no link to its seed; record it for revalidation.
            if matches!(format, DiskFormat::Raw) {
                crate::nofollow::replace_file(
                    &source_marker(&storage),
                    seed.as_os_str().as_encoded_bytes(),
                    0o644,
                )
                .map_err(|e| Error::config("image seed", e.to_string()))?;
            }
            Ok(())
        });
        if let Err(error) = created {
            let _ = std::fs::remove_file(staging);
            return Err(error);
        }
        let published = std::fs::hard_link(&staging, &storage)
            .map_err(|e| Error::config("image seed", e.to_string()));
        let _ = std::fs::remove_file(staging);
        published?;
        if matches!(format, DiskFormat::Raw) {
            // A raw disk without its format marker counts as blank, and the
            // launcher would copy the empty template over the clone.
            crate::nofollow::replace_file(&storage.with_extension("formatted"), b"1", 0o644)
                .map_err(|e| Error::config("image seed", e.to_string()))?;
        }
        Ok(())
    }

    /// Images whose seeds machines used recently, newest first: what to rebuild
    /// after a new smolvm version invalidates every seed.
    const RECENT_IMAGES: &str = ".recent-images.json";
    /// Images the index remembers.
    const RECENT_IMAGES_KEPT: usize = 32;
    /// How far back a seed counts as recently used for prewarming.
    pub(super) const PREWARM_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;
    /// Seeds rebuilt at most per prewarm, so a server start does not spend
    /// long building images nobody needs.
    const PREWARM_MAX_IMAGES: usize = 8;

    pub(super) fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn read_recent_images(root: &Path) -> Vec<(String, u64)> {
        std::fs::read(root.join(RECENT_IMAGES))
            .ok()
            .and_then(|raw| serde_json::from_slice::<Vec<(String, u64)>>(&raw).ok())
            .unwrap_or_default()
    }

    /// Record that a machine just used the seed for `image`. Best effort: the
    /// index only steers prewarming.
    pub(super) fn note_recent_image(root: &Path, image: &str) {
        let Ok(_lock) = Lock::exclusive(&root.join(".recent-images.lock")) else {
            return;
        };
        let mut images = read_recent_images(root);
        images.retain(|(seen, _)| seen != image);
        images.insert(0, (image.to_string(), now_secs()));
        images.truncate(RECENT_IMAGES_KEPT);
        let staging = root.join(format!("{RECENT_IMAGES}.{}.tmp", std::process::id()));
        let written = serde_json::to_vec(&images)
            .map_err(std::io::Error::other)
            .and_then(|raw| std::fs::write(&staging, raw))
            .and_then(|()| std::fs::rename(&staging, root.join(RECENT_IMAGES)));
        if written.is_err() {
            let _ = std::fs::remove_file(&staging);
        }
    }

    /// The images to prewarm: used within the window, newest first, capped.
    pub(super) fn prewarm_candidates(root: &Path, now: u64) -> Vec<String> {
        read_recent_images(root)
            .into_iter()
            .filter(|(_, used)| now.saturating_sub(*used) <= PREWARM_WINDOW_SECS)
            .map(|(image, _)| image)
            .take(PREWARM_MAX_IMAGES)
            .collect()
    }

    /// Build seeds for the images machines used recently on this host, so the
    /// first machine of each after an upgrade (whose version change made every
    /// seed stale) does not wait for a build. Runs the builds one at a time;
    /// an image this host cannot pull without the machine's own credentials is
    /// skipped and seeds on its next machine as before.
    ///
    /// First it deletes the builders an earlier serve left running: a serve
    /// stopped or killed in the middle of a build leaves its builder VM up (a VM
    /// outlives the serve by design), and until now only the next build reaped
    /// it, which never comes when every recent image already has its seed.
    pub fn prewarm_recent_seeds(exe: &Path) {
        reap_stale_builders(exe);
        let root = seed_root();
        for image in prewarm_candidates(&root, now_secs()) {
            let started = std::time::Instant::now();
            let auth = PullAuth::FromConfig;
            let ensured = resolve_image(&image, &auth, None).and_then(|(digest, _)| {
                ensure_seed(exe, &image, &digest, &auth, None, None, false, None, || {})
            });
            match ensured {
                Ok(EnsuredSeed { built, .. }) => tracing::info!(
                    %image,
                    built,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "prewarmed image seed"
                ),
                Err(error) => {
                    tracing::info!(%image, %error, "could not prewarm image seed; it seeds on first use")
                }
            }
        }
    }

    /// How often the images to keep ready are looked at again: a tag that moved
    /// since, or a disk that was evicted, is made ready again.
    const WARM_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    /// Keep the disks of `images` ready (`smolvm serve --warm-image`), so that
    /// the first machine of each starts as fast as the next one. With a volume
    /// store the disk goes there, once for every host that shares the store, and
    /// a host that finds it there fetches nothing. Without one this host keeps a
    /// seed of its own. One image at a time; never returns.
    pub fn keep_images_warm(exe: &Path, images: &[String]) {
        loop {
            for image in images {
                let started = std::time::Instant::now();
                match warm_image(exe, image) {
                    Ok(made) => tracing::info!(
                        %image,
                        made,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "image is ready to start from"
                    ),
                    Err(error) => {
                        tracing::warn!(%image, %error, "could not make an image ready; its first machine will fetch it")
                    }
                }
            }
            std::thread::sleep(WARM_EVERY);
        }
    }

    /// Make the disk of `image` ready. Whether anything had to be made.
    fn warm_image(exe: &Path, image: &str) -> Result<bool> {
        // What the host itself can pull: its disk is for every account.
        let auth = PullAuth::FromConfig;
        let Some(note) = disk_note(image, &auth) else {
            return Err(Error::config("warm image", "not an image in a registry"));
        };
        let (digest, _) = resolve_image(image, &auth, None)?;
        let size_gib = disk_gib(None);
        let volume = shared_disk_name(image, &digest, size_gib);
        // Here before the store is asked: a seed evicted in between would take
        // the disk just found there with it.
        mark_used(image, &digest, None);
        let in_store = crate::mighty_volume::stores_image_disks();
        if in_store && crate::mighty_volume::image_disk_is_stored(&volume)? {
            return Ok(false);
        }
        let EnsuredSeed {
            root,
            key_dir,
            cache,
            built,
        } = ensure_seed(exe, image, &digest, &auth, None, None, false, None, || {})?;
        let (seed, _) = seed_disk(&key_dir)
            .ok_or_else(|| Error::config("warm image", "the image's seed disappeared"))?;
        note_disk(&key_dir, note, image, &digest, None);
        drop(cache);
        if in_store {
            crate::mighty_volume::store_image_disk_now(&SharedDisk {
                volume,
                size_gib,
                seed: seed.clone(),
                own: false,
            })?;
        }
        if built {
            prune_after_build(&root, &seed);
        }
        Ok(built || in_store)
    }

    /// Reauthorize a seed attached at API create with the credentials supplied
    /// at start, unless that create asked the registry seconds ago and left
    /// nothing to check ([`digest_cache::take_asked_at_create`]). A moved tag or
    /// denied request discards the untouched overlay; the start path can then
    /// seed again or let the guest pull normally.
    pub fn revalidate_seed(
        name: &str,
        image: &str,
        auth: &PullAuth,
        digest_ttl: Option<u64>,
    ) -> Result<bool> {
        let asked = digest_cache::take_asked_at_create(name, image, auth);
        let dir = crate::agent::vm_data_dir(name);
        let base = dir.join(crate::storage::STORAGE_DISK_FILENAME);
        let Some((storage, backing)) = seed_behind(&base) else {
            return Ok(false);
        };
        let root = seed_root();
        let Some(key_dir) = backing.parent() else {
            return Ok(false);
        };
        if key_dir.parent() != Some(root.as_path())
            || seed_disk(key_dir).is_none_or(|(seed, _)| seed.file_name() != backing.file_name())
        {
            return Ok(false);
        }
        let expected = (|| -> Result<PathBuf> {
            let template = storage_template();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::config("image seed", e.to_string()))?;
            // A staged archive is named by its content hash; there is no
            // registry to ask.
            let digest = match (crate::data::image_source::local_archive_hash(image), asked) {
                (Some(hash), _) => hash.to_string(),
                (None, Some(digest)) => digest,
                (None, None) => {
                    resolved_digest(image, auth, digest_ttl, || {
                        rt.block_on(crate::image_store::authorized_reference(image, auth))
                    })?
                    .0
                }
            };
            let small_gb = small_seed_gb(
                crate::db::SmolvmDb::open()?
                    .get_vm(name)?
                    .and_then(|record| record.storage_gb),
            );
            let key_dir = root.join(seed_key(image, &digest, template.as_deref(), small_gb)?);
            seed_disk(&key_dir)
                .map(|(seed, _)| seed)
                .ok_or_else(|| Error::config("image seed", "no seed for the authorized digest"))
        })();
        match expected {
            Ok(expected)
                if expected.canonicalize().ok() == backing.canonicalize().ok()
                    && backing.is_file() =>
            {
                Ok(true)
            }
            result => {
                // Only a fresh machine's storage overlay is passed here. Do not
                // leave unauthorized or stale image contents for the guest.
                std::fs::remove_file(&storage)
                    .map_err(|e| Error::config("image seed", e.to_string()))?;
                let _ = std::fs::remove_file(source_marker(&base));
                result?;
                Ok(false)
            }
        }
    }

    /// Pull `image` once in a throwaway machine that never runs a workload, and
    /// publish its storage disk as the seed.
    #[allow(clippy::too_many_arguments)]
    fn build_seed(
        exe: &Path,
        image: &str,
        auth: &PullAuth,
        key: &str,
        key_dir: &Path,
        proxy: Option<&str>,
        no_proxy: Option<&str>,
        trust_host_certs: bool,
        small_gb: Option<u64>,
    ) -> Result<()> {
        reap_stale_builders(exe);
        // From here a signal in the CLI deletes the builder (see `interruptible`).
        let _building = Building::start();
        let tmp = builder_name(key, std::process::id());
        let _ = run(exe, &["machine", "delete", "--name", &tmp, "-f"]);
        // Set once the builder's disk format is known.
        let mut staged: Option<(PathBuf, PathBuf)> = None;
        let started = std::time::Instant::now();
        let archive = local_archive(image);
        let archive_path = archive
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned());
        let built = (|| -> Result<()> {
            // An archive boots from its staged file with no network, exactly as
            // the machines that will use the seed do.
            let mut create = match archive_path.as_deref() {
                Some(path) => vec!["machine", "create", "--name", &tmp, "--image", path],
                None => vec![
                    "machine", "create", "--name", &tmp, "--image", image, "--net",
                ],
            };
            if trust_host_certs {
                create.push("--trust-host-certs");
            }
            // Frontends can keep setup work out of the user's environments
            // list without guessing from a machine's name.
            create.extend(["--label", "smolvm.internal/image-seed=1"]);
            // A small disk's seed is built on a disk of that size, so the
            // filesystem the guest grows into it fits the machines it seeds.
            let small_size = small_gb.map(|gb| gb.to_string());
            if let Some(size) = small_size.as_deref() {
                create.extend(["--storage", size]);
            }
            run(exe, &create)?;
            let mut start = vec!["machine", "start", "--name", &tmp, "--no-workload"];
            if let Some(proxy) = proxy {
                start.extend(["--proxy", proxy]);
            }
            if let Some(no_proxy) = no_proxy {
                start.extend(["--no-proxy", no_proxy]);
            }
            // The builder pulls with the caller's credentials, as the caller's own
            // machine would, not with the host's registry config: a private image
            // the start brought credentials for is otherwise refused here.
            let credentials = match auth {
                PullAuth::Basic { username, password } => {
                    start.push("--registry-auth-stdin");
                    let auth = crate::registry::RegistryAuth {
                        username: username.clone(),
                        password: password.clone(),
                    };
                    let mut line = serde_json::to_vec(&auth)
                        .map_err(|e| Error::config("image seed", e.to_string()))?;
                    line.push(b'\n');
                    Some(line)
                }
                _ => None,
            };
            run_with_input(exe, &start, credentials.as_deref())?;
            // Compare the guest's stored config and layer digests to the
            // caller-authorized platform manifest. A second HEAD alone misses
            // tag ABA and a registry mirror serving different image bytes.
            let manager = crate::agent::AgentManager::for_vm(&tmp)?;
            let mut client = manager.connect()?;
            if archive.is_some() {
                // A start skips the pull for an archive; the guest flattens it
                // when first asked for the image. Ask now, with no workload.
                client.pull(image, crate::agent::PullOptions::new())?;
                client.query(image)?.ok_or_else(|| {
                    Error::config("image seed", "builder did not flatten its archive")
                })?;
                run(exe, &["machine", "stop", "--name", &tmp])?;
                return stage_builder_disk(&tmp, key_dir, &mut staged);
            }
            let pulled = client
                .query(image)?
                .ok_or_else(|| Error::config("image seed", "builder did not cache its image"))?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| Error::config("image seed", e.to_string()))?;
            let (config, layers) =
                rt.block_on(crate::image_store::authorized_image_content(image, auth))?;
            if pulled.digest != config || pulled.layers != layers {
                return Err(Error::config(
                    "image seed",
                    "builder image differs from authorized registry image",
                ));
            }
            run(exe, &["machine", "stop", "--name", &tmp])?;
            stage_builder_disk(&tmp, key_dir, &mut staged)
        })();
        let _ = run_cleanup(exe, &["machine", "delete", "--name", &tmp, "-f"]);
        let published = built.and_then(|()| {
            let (staging, seed) = staged.as_ref().expect("a built seed is staged");
            publish(staging, seed)
        });
        if published.is_err() {
            if let Some((staging, _)) = &staged {
                let _ = std::fs::remove_file(staging);
            }
        }
        published?;
        tracing::info!(
            image,
            key,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "built image seed"
        );
        Ok(())
    }

    /// Move the stopped builder `tmp`'s storage disk into `key_dir` as the
    /// seed-to-be: a template overlay where the host has a sized template, else
    /// the builder's own raw disk.
    fn stage_builder_disk(
        tmp: &str,
        key_dir: &Path,
        staged: &mut Option<(PathBuf, PathBuf)>,
    ) -> Result<()> {
        let builder = crate::agent::vm_data_dir(tmp);
        let (disk, format) = seed_disk_in(&builder, crate::storage::STORAGE_DISK_FILENAME)
            .ok_or_else(|| Error::config("image seed", "the builder has no storage disk"))?;
        std::fs::create_dir_all(key_dir).map_err(|e| Error::config("image seed", e.to_string()))?;
        std::fs::set_permissions(key_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::config("image seed", e.to_string()))?;
        let seed = key_dir.join(seed_file(format));
        let staging = seed.with_extension(format!("{}.{}", format.extension(), std::process::id()));
        // The builder ran an image as its own uid, which owns its directory:
        // the disk is taken only as that machine's own regular file, its chain
        // naming only what smolvm attached, and exactly that file is moved.
        let checked = checked_builder_disk(&builder, &disk, format)?;
        std::fs::rename(&disk, &staging).map_err(|e| Error::config("image seed", e.to_string()))?;
        *staged = Some((staging.clone(), seed));
        let moved = crate::nofollow::open_file(&staging, false)
            .and_then(|file| file.metadata())
            .map_err(|e| Error::config("image seed", e.to_string()))?;
        if (moved.dev(), moved.ino()) != checked {
            return Err(Error::config(
                "image seed",
                "the builder's storage disk changed while it was staged",
            ));
        }
        Ok(())
    }

    /// The device and inode of the builder's storage disk `disk` in its
    /// machine directory `builder`, once it is known to be a regular file with
    /// one name, owned by the builder's user or this one, and (as a chain)
    /// naming only backings smolvm attached ([`crate::disk_grants`]).
    pub(super) fn checked_builder_disk(
        builder: &Path,
        disk: &Path,
        format: DiskFormat,
    ) -> Result<(u64, u64)> {
        let owner = crate::disk_grants::machine_owner(builder);
        match format {
            DiskFormat::Qcow2 => crate::disk_grants::admit_chain(disk, owner, "image seed")?,
            DiskFormat::Raw => crate::disk_grants::admit_raw(disk, owner, "image seed")?,
        };
        let meta = crate::nofollow::open_file(disk, false)
            .and_then(|file| file.metadata())
            .map_err(|e| Error::config("image seed", format!("{}: {e}", disk.display())))?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.nlink() != 1 || !(meta.uid() == me || Some(meta.uid()) == owner)
        {
            return Err(Error::config(
                "image seed",
                format!("{} is not the builder's own storage disk", disk.display()),
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }

    /// Publish the seed privately. A dropped VMM uid sees its selected seed
    /// through a read-only idmapped mount in its private mount namespace.
    fn publish(staging: &Path, seed: &Path) -> Result<()> {
        let seed_error = |e: std::io::Error| Error::config("image seed", e.to_string());
        // never through a link, and its owner and mode set on the file opened
        let file = crate::nofollow::open_file(staging, false).map_err(seed_error)?;
        if !file.metadata().map_err(seed_error)?.is_file() {
            return Err(seed_error(std::io::Error::other("not a regular file")));
        }
        if unsafe { libc::fchown(file.as_raw_fd(), libc::geteuid(), libc::getegid()) } != 0 {
            return Err(seed_error(std::io::Error::last_os_error()));
        }
        file.sync_all().map_err(seed_error)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(seed_error)?;
        std::fs::set_permissions(
            seed.parent().expect("seed path has a parent"),
            std::fs::Permissions::from_mode(0o700),
        )
        .map_err(seed_error)?;
        std::fs::rename(staging, seed).map_err(seed_error)
    }

    /// A seed depends on the exact template bytes under it, the image content, the
    /// guest architecture and the guest's storage layout, and for a disk below
    /// the default size on that size. A default-size key is unchanged by the
    /// size, so existing seeds stay valid.
    pub(super) fn seed_key(
        image: &str,
        digest: &str,
        template: Option<&Path>,
        small_gb: Option<u64>,
    ) -> Result<String> {
        // Without a template the disk is formatted by this smolvm version,
        // which the key already carries.
        let (path, identity) = match template {
            Some(template) => {
                let meta = std::fs::metadata(template)
                    .map_err(|e| Error::config("image seed", e.to_string()))?;
                (
                    template.display().to_string(),
                    format!(
                        "{}:{}:{}:{}",
                        meta.dev(),
                        meta.ino(),
                        meta.len(),
                        meta.mtime()
                    ),
                )
            }
            None => (String::from("no-template"), String::new()),
        };
        let mut hash = Sha256::new();
        for part in [
            SEED_FORMAT,
            env!("CARGO_PKG_VERSION"),
            image,
            digest,
            std::env::consts::ARCH,
            &path,
            &identity,
        ] {
            hash.update(part.as_bytes());
            hash.update([0]);
        }
        if let Some(gb) = small_gb {
            hash.update(format!("storage-gib:{gb}").as_bytes());
            hash.update([0]);
        }
        Ok(hex::encode(hash.finalize()))
    }

    /// The storage template a machine's disk starts from, if the host has one.
    /// Its identity is part of the seed key.
    fn storage_template() -> Option<PathBuf> {
        smolvm_pack::assets::find_existing_template("storage-template.ext4")?
            .canonicalize()
            .ok()
    }

    /// A seed's file name: `storage.qcow2` over the template, `storage.raw` as a
    /// standalone disk.
    fn seed_file(format: DiskFormat) -> String {
        format!("storage.{}", format.extension())
    }

    /// The published seed in `key_dir`, and its format.
    fn seed_disk(key_dir: &Path) -> Option<(PathBuf, DiskFormat)> {
        seed_disk_in(key_dir, "storage")
    }

    #[cfg(test)]
    pub(super) fn seed_disk_for_test(key_dir: &Path) -> Option<PathBuf> {
        seed_disk(key_dir).map(|(seed, _)| seed)
    }

    /// The storage disk named `stem` in `dir` (either extension), preferring a
    /// template overlay.
    fn seed_disk_in(dir: &Path, stem: &str) -> Option<(PathBuf, DiskFormat)> {
        let base = dir.join(stem);
        [DiskFormat::Qcow2, DiskFormat::Raw]
            .into_iter()
            .map(|format| (base.with_extension(format.extension()), format))
            .find(|(path, _)| path.is_file())
    }

    /// Where a raw clone records the seed it came from.
    fn source_marker(storage: &Path) -> PathBuf {
        storage.with_extension("seed")
    }

    /// Make `staging` a new machine's storage on `seed`: a qcow2 overlay on a
    /// template-overlay seed, a copy-on-write clone of a raw one.
    fn attach(staging: &Path, seed: &Path, format: DiskFormat) -> Result<()> {
        if matches!(format, DiskFormat::Qcow2) {
            return crate::agent::create_disk_overlays(&[(
                staging.to_path_buf(),
                seed.to_path_buf(),
                DiskFormat::Qcow2,
            )]);
        }
        clone_raw(seed, staging)?;
        // The clone keeps the seed's read-only mode; the machine writes its disk.
        std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::config("image seed", e.to_string()))
    }

    /// Grow a freshly attached disk to `size_bytes` (sparse; never shrinks). The
    /// guest grows the seed's ext4 into the new space at boot, as it does for a
    /// template disk, so a larger machine starts from the same seed.
    pub(super) fn grow(disk: &Path, format: DiskFormat, size_bytes: u64) -> Result<()> {
        let fail = |e: std::io::Error| Error::config("grow seeded disk", e.to_string());
        match format {
            DiskFormat::Raw => {
                let file = crate::disk_utils::open_disk(disk, true).map_err(fail)?;
                if file.metadata().map_err(fail)?.len() < size_bytes {
                    file.set_len(size_bytes).map_err(fail)?;
                }
                Ok(())
            }
            DiskFormat::Qcow2 => {
                use imago::FormatDriverBuilder;
                // the machine's own regular file, never a link or FIFO left there
                crate::disk_utils::open_disk(disk, false).map_err(fail)?;
                let qcow = imago::qcow2::Qcow2::<imago::file::File>::builder_path(disk)
                    .write(true)
                    .open_sync(crate::disk_grants::RegularFileGate)
                    .map_err(fail)?;
                let access = imago::SyncFormatAccess::new(qcow).map_err(fail)?;
                if access.size() < size_bytes {
                    access
                        .resize_grow(size_bytes, imago::format::PreallocateMode::None)
                        .map_err(fail)?;
                }
                access.flush().map_err(fail)
            }
        }
    }

    /// An APFS clone. Never a full copy: that would write the whole 20 GiB disk,
    /// far slower than the pull it replaces.
    #[cfg(target_os = "macos")]
    fn clone_raw(seed: &Path, staging: &Path) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let path = |p: &Path| {
            std::ffi::CString::new(p.as_os_str().as_bytes())
                .map_err(|e| Error::config("image seed", e.to_string()))
        };
        let (src, dst) = (path(seed)?, path(staging)?);
        if unsafe { libc::clonefile(src.as_ptr(), dst.as_ptr(), 0) } != 0 {
            return Err(Error::config(
                "image seed",
                format!("clone seed: {}", std::io::Error::last_os_error()),
            ));
        }
        Ok(())
    }

    /// A reflink where the filesystem has one, else a copy of only the seed's
    /// data (the pulled image), skipping its holes.
    #[cfg(not(target_os = "macos"))]
    fn clone_raw(seed: &Path, staging: &Path) -> Result<()> {
        crate::disk_utils::clone_or_copy_file(seed, staging)
    }

    /// `~/.cache/smolvm/image-seeds`.
    pub fn seed_root() -> PathBuf {
        crate::agent::vm_cache_root()
            .parent()
            .map(|root| root.join("image-seeds"))
            .unwrap_or_else(|| PathBuf::from("/tmp/smolvm-image-seeds"))
    }

    fn max_bytes() -> u64 {
        std::env::var("SMOLVM_IMAGE_SEED_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(DEFAULT_MAX_BYTES)
    }

    /// Evict least recently used seeds after a build, on a thread of its own
    /// when the process asked for that (`smolvm serve`), else in the caller.
    fn prune_after_build(root: &Path, keep: &Path) {
        if super::BACKGROUND_PRUNE.load(std::sync::atomic::Ordering::Relaxed) {
            let (root, keep) = (root.to_path_buf(), keep.to_path_buf());
            let spawned = std::thread::Builder::new()
                .name("seed-prune".into())
                .spawn(move || prune(&root, max_bytes(), &keep));
            if spawned.is_ok() {
                return;
            }
        }
        prune(root, max_bytes(), keep);
    }

    /// Evict least recently used seeds while the cache is over `max_bytes`. A seed
    /// is only evicted when no disk image under smolvm's cache backs onto it: every
    /// machine, fork generation and paused disk that uses one keeps it.
    fn prune(root: &Path, max_bytes: u64, keep: &Path) {
        let scan_root = crate::agent::vm_cache_root()
            .parent()
            .map_or_else(crate::agent::vm_cache_root, Path::to_path_buf);
        let evicted = prune_with(root, max_bytes, keep, || backing_references(&scan_root));
        crate::mighty_volume::delete_image_disks(&evicted);
    }

    /// Slack under the scan's start time for filesystems with coarse timestamps.
    const SCAN_START_SLACK: std::time::Duration = std::time::Duration::from_secs(2);
    /// Prefix of a seed directory being deleted. Eviction renames the directory
    /// first, so a pruner that dies mid-delete never leaves a half-deleted seed
    /// under its key; the next prune removes what is left.
    const EVICTING_PREFIX: &str = ".evicting-";

    /// `prune` with the backing-reference scan supplied, so tests can act during it.
    ///
    /// The scan walks every disk image under smolvm's cache, which takes minutes
    /// on a host with thousands of branches, so it runs WITHOUT the cache lock:
    /// creates keep attaching seeds while it runs. A seed attached during the scan
    /// may be missed by it, but attaching stamps the seed's mtime while the
    /// shared cache lock is held, and the eviction below runs under the exclusive
    /// lock, so every such attach has finished and stamped by then. Any seed used
    /// since the scan started is kept. Returns the volumes that hold the disks of
    /// the seeds that went, which go with them: another host that still has one
    /// of those seeds stores its disk again.
    pub(super) fn prune_with(
        root: &Path,
        max_bytes: u64,
        keep: &Path,
        scan: impl FnOnce() -> std::io::Result<std::collections::HashSet<PathBuf>>,
    ) -> Vec<String> {
        let mut shared = Vec::new();
        // One pruner at a time: a second scan would find nothing the first misses.
        let Some(_pruning) = Lock::try_exclusive(&root.join(".prune.lock")) else {
            return shared;
        };
        remove_evicting(root);
        let total: u64 = cached_seeds(root).iter().map(|(_, bytes, _)| bytes).sum();
        if total <= max_bytes {
            return shared;
        }
        let scan_started = std::time::SystemTime::now()
            .checked_sub(SCAN_START_SLACK)
            .unwrap_or(std::time::UNIX_EPOCH);
        let Ok(referenced) = scan() else {
            // An incomplete scan cannot prove an old seed is unreferenced.
            return shared;
        };
        let Ok(_cache) = CacheLock::exclusive(root) else {
            return shared;
        };
        let mut seeds = cached_seeds(root);
        let mut total: u64 = seeds.iter().map(|(_, bytes, _)| bytes).sum();
        seeds.sort_by_key(|(_, _, used)| *used);
        let mut nonce = 0u32;
        for (seed, bytes, used) in seeds {
            if total <= max_bytes {
                break;
            }
            let canonical = seed.canonicalize().unwrap_or_else(|_| seed.clone());
            if seed == keep || used >= scan_started || referenced.contains(&canonical) {
                continue;
            }
            let dir = seed.parent().expect("seed path has a parent");
            let key = dir.file_name().unwrap_or_default().to_string_lossy();
            let lock = root.join(format!("{key}.lock"));
            // Skip a seed another process is building or about to use.
            let Some(_lock) = Lock::try_exclusive(&lock) else {
                continue;
            };
            nonce += 1;
            let disks = volumes_of(&seed);
            let evicting = root.join(format!(
                "{EVICTING_PREFIX}{key}-{}-{nonce}",
                std::process::id()
            ));
            if std::fs::rename(dir, &evicting).is_ok() {
                total = total.saturating_sub(bytes);
                shared.extend(disks);
                let _ = std::fs::remove_dir_all(&evicting);
                tracing::info!(seed = %seed.display(), "evicted image seed");
            }
        }
        shared
    }

    /// Every seed in the cache with its allocated size and last use.
    fn cached_seeds(root: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
            .filter_map(|entry| seed_disk(&entry.path()).map(|(seed, _)| seed))
            .filter_map(|seed| {
                let meta = std::fs::metadata(&seed).ok()?;
                Some((seed, meta.blocks() * 512, meta.modified().ok()?))
            })
            .collect()
    }

    /// Finish deleting seeds an earlier pruner renamed but did not remove.
    fn remove_evicting(root: &Path) {
        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(EVICTING_PREFIX)
            {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    /// Every backing file named by a qcow2 image under `dir`, recursively (seeds
    /// themselves excluded).
    fn backing_references(dir: &Path) -> std::io::Result<std::collections::HashSet<PathBuf>> {
        let mut found = std::collections::HashSet::new();
        let mut stack = vec![dir.to_path_buf()];
        let seeds = seed_root();
        while let Some(dir) = stack.pop() {
            let entries = std::fs::read_dir(&dir)?;
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    if path != seeds {
                        stack.push(path);
                    }
                } else if kind.is_file() {
                    if path.extension().is_some_and(|ext| ext == "qcow2") {
                        // Treat unreadable disk headers as an incomplete scan.
                        // A machine's disk: never through a link or blocking on a FIFO.
                        let _ = crate::disk_utils::open_disk(&path, false)?;
                    }
                    if let Some(backing) = qcow2_backing(&path) {
                        let backing = if backing.is_absolute() {
                            backing
                        } else {
                            dir.join(backing)
                        };
                        found.insert(backing.canonicalize().unwrap_or(backing));
                    }
                }
            }
        }
        Ok(found)
    }

    /// The backing file a qcow2 image names in its header, if it is one.
    pub(super) fn qcow2_backing(path: &Path) -> Option<PathBuf> {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::ffi::OsStrExt;
        // Machine disks are scanned too, in directories their VMMs own: no
        // link followed at the name, no FIFO blocked on, a regular file only.
        let mut file = crate::disk_utils::open_disk(path, false).ok()?;
        let mut header = [0u8; 20];
        file.read_exact(&mut header).ok()?;
        if header[..4] != *b"QFI\xfb" {
            return None;
        }
        let offset = u64::from_be_bytes(header[8..16].try_into().ok()?);
        let len = u32::from_be_bytes(header[16..20].try_into().ok()?) as usize;
        if offset == 0 || len == 0 || len > 4096 {
            return None;
        }
        let mut name = vec![0u8; len];
        file.seek(SeekFrom::Start(offset)).ok()?;
        file.read_exact(&mut name).ok()?;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(&name)))
    }

    /// Of the machines `(name, created_at)`, the seed builders left behind by a
    /// build that crashed or was killed: those whose owner process no longer
    /// runs, and any old enough to be stale whatever their owner.
    pub(super) fn stale_builders<'a>(
        machines: impl Iterator<Item = (&'a str, u64)>,
        now: u64,
        owner_gone: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        machines
            .filter(|(name, _)| name.starts_with(SEED_MACHINE_PREFIX))
            .filter(|(name, created_at)| {
                owner_gone(name) || now.saturating_sub(*created_at) >= STALE_BUILDER_SECS
            })
            .map(|(name, _)| name.to_string())
            .collect()
    }

    /// Delete the seed builders [`stale_builders`] names, VM and all.
    fn reap_stale_builders(exe: &Path) {
        let Ok(config) = crate::config::SmolvmConfig::load() else {
            return;
        };
        let now = crate::util::current_timestamp();
        let stale = stale_builders(
            config
                .list_vms()
                .map(|(name, record)| (name.as_str(), record.created_at)),
            now,
            builder_owner_gone,
        );
        for name in stale {
            tracing::info!(builder = %name, "deleting an image seed builder its owner left behind");
            let _ = run(exe, &["machine", "delete", "--name", &name, "-f"]);
        }
    }

    /// Run one step of a seed build with this smolvm binary, capturing its output so
    /// the builder's chatter stays off the caller's terminal. After a signal
    /// (see [`interruptible`]) no new step starts.
    fn run(exe: &Path, args: &[&str]) -> Result<()> {
        run_with_input(exe, args, None)
    }

    /// [`run`], writing `input` to the step's stdin (and closing it) first.
    fn run_with_input(exe: &Path, args: &[&str], input: Option<&[u8]>) -> Result<()> {
        check_interrupt()?;
        run_step(exe, args, input, false)
    }

    /// Run the step that deletes a builder. It also runs after a signal, in
    /// its own process group, so a second Ctrl-C at the terminal does not
    /// cut it off.
    fn run_cleanup(exe: &Path, args: &[&str]) -> Result<()> {
        run_step(exe, args, None, true)
    }

    fn run_step(exe: &Path, args: &[&str], input: Option<&[u8]>, cleanup: bool) -> Result<()> {
        use std::io::Write;
        use std::os::unix::process::CommandExt;
        let seed_error = |e: std::io::Error| Error::config("image seed", e.to_string());
        let mut command = crate::engine_cli::command(exe);
        command
            .args(args)
            .env("SMOLVM_IMAGE_SEEDS", "0")
            // An embedder's helper variable would tie the builder VM's life to
            // this short-lived CLI process, killing it as soon as `start` returns.
            .env_remove("SMOLVM_BOOT_BINARY")
            .stdin(if input.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if cleanup {
            command.process_group(0);
        }
        let mut child = command.spawn().map_err(seed_error)?;
        if !cleanup {
            // The signal handler stops this step. A signal that came before
            // the handler could see the step stops it here.
            STEP_PID.store(child.id() as i32, Ordering::SeqCst);
            if interrupt_signal().is_some() {
                unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
            }
        }
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            // A step that exits before reading reports its own error below.
            let _ = stdin.write_all(input);
        }
        let out = child.wait_with_output();
        if !cleanup {
            STEP_PID.store(0, Ordering::SeqCst);
        }
        let out = out.map_err(seed_error)?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
        Err(Error::config(
            "image seed",
            format!(
                "`smolvm {}` failed ({}): {}",
                args.join(" "),
                out.status,
                tail[tail.len().saturating_sub(6)..].join("\n")
            ),
        ))
    }

    struct Lock(std::fs::File);

    struct CacheLock {
        _lock: Lock,
    }

    impl CacheLock {
        fn shared(root: &Path) -> Result<Self> {
            Lock::with_mode(&root.join(".cache.lock"), libc::LOCK_SH)
                .map(|lock| Self { _lock: lock })
        }

        fn exclusive(root: &Path) -> Result<Self> {
            Lock::with_mode(&root.join(".cache.lock"), libc::LOCK_EX)
                .map(|lock| Self { _lock: lock })
        }
    }

    impl Lock {
        fn open(path: &Path) -> Result<std::fs::File> {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .write(true)
                .open(path)
                .map_err(|e| Error::config("image seed lock", e.to_string()))
        }

        fn with_mode(path: &Path, mode: libc::c_int) -> Result<Self> {
            let file = Self::open(path)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::config("image seed lock", e.to_string()))?;
            if unsafe { libc::flock(file.as_raw_fd(), mode) } != 0 {
                return Err(Error::config(
                    "image seed lock",
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            Ok(Self(file))
        }

        fn exclusive(path: &Path) -> Result<Self> {
            Self::with_mode(path, libc::LOCK_EX)
        }

        fn try_exclusive(path: &Path) -> Option<Self> {
            let file = Self::open(path).ok()?;
            (unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)
                .then_some(Self(file))
        }
    }

    impl Drop for Lock {
        fn drop(&mut self) {
            let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::imp::*;
    use std::path::PathBuf;

    /// A seed directory `key` under `root` holding a 64 KiB disk last used
    /// `age_secs` ago; returns the disk's path.
    fn fake_seed(root: &std::path::Path, key: &str, age_secs: u64) -> PathBuf {
        let dir = root.join(key);
        std::fs::create_dir_all(&dir).unwrap();
        let disk = dir.join("storage.qcow2");
        std::fs::write(&disk, vec![7u8; 64 * 1024]).unwrap();
        let used = std::time::SystemTime::now() - std::time::Duration::from_secs(age_secs);
        std::fs::File::options()
            .write(true)
            .open(&disk)
            .unwrap()
            .set_modified(used)
            .unwrap();
        disk
    }

    fn an_account(namespace: &str, key: &[u8]) -> Account {
        Account {
            namespace: namespace.into(),
            key: Some(key.to_vec()),
        }
    }

    #[test]
    fn only_an_image_the_host_can_pull_is_shared_under_one_name_everywhere() {
        use crate::registry::PullAuth;
        let shared = Some(SHARED_DISK_FILE);
        assert_eq!(disk_note("alpine", &PullAuth::FromConfig), shared);
        assert_eq!(disk_note("alpine", &PullAuth::Anonymous), shared);
        let basic = PullAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        let own = Some(OWN_DISK_FILE);
        assert_eq!(disk_note("alpine", &basic), own);
        assert_eq!(disk_note("alpine", &PullAuth::Bearer("t".into())), own);
        let name = shared_disk_name("alpine", "sha256:1", 20);
        assert!(name.starts_with("imagedisk."));
        assert_eq!(name, shared_disk_name("alpine", "sha256:1", 20));
        assert_ne!(name, shared_disk_name("alpine", "sha256:2", 20));
        assert_ne!(name, shared_disk_name("alpine", "sha256:1", 10));
        // However it is written, as the guest finds it on the disk.
        let written = "docker.io/library/alpine:latest";
        assert_eq!(name, shared_disk_name(written, "sha256:1", 20));
        assert_ne!(name, shared_disk_name("alpine:3", "sha256:1", 20));
    }

    #[test]
    fn an_account_starts_a_private_image_from_its_own_disk_and_no_other() {
        let root = tempfile::tempdir().unwrap();
        let seed = fake_seed(root.path(), "a".repeat(64).as_str(), 0);
        let dir = seed.parent().unwrap();
        note_disk(dir, OWN_DISK_FILE, "r.example/app", "sha256:1", None);
        let disk = |namespace: &str, key: &[u8]| {
            let disk = disk_for(&seed, Some(an_account(namespace, key))).unwrap();
            assert!(disk.own && disk.volume.starts_with(&format!("imagedisk.{namespace}.")));
            disk.volume
        };
        let one = disk("t1", b"k1");
        assert_eq!(one, disk("t1", b"k1"), "the same at every start");
        assert_ne!(one, disk("t2", b"k1"), "another account has another");
        // Written with a key this host does not have for the account.
        assert_ne!(one, disk("t1", b"k2"));
        assert_eq!(disk_for(&seed, None), None, "and none without an account");
        assert_eq!(volumes_of(&seed).len(), 3, "each is known at the eviction");
        // Once the host itself can pull the image, all start from one disk.
        note_disk(dir, SHARED_DISK_FILE, "r.example/app", "sha256:1", None);
        let shared = disk_for(&seed, Some(an_account("t1", b"k1"))).unwrap();
        assert!(!shared.own);
        assert_eq!(shared, disk_for(&seed, None).unwrap());
    }

    #[test]
    fn prune_evicts_old_unreferenced_seeds_and_keeps_referenced_and_kept_ones() {
        let root = tempfile::tempdir().unwrap();
        let old = fake_seed(root.path(), "a".repeat(64).as_str(), 3600);
        let referenced = fake_seed(root.path(), "b".repeat(64).as_str(), 3600);
        let keep = fake_seed(root.path(), "c".repeat(64).as_str(), 3600);
        let canonical = referenced.canonicalize().unwrap();
        for seed in [&old, &referenced, &keep] {
            note_disk(
                seed.parent().unwrap(),
                OWN_DISK_FILE,
                "alpine",
                &seed.to_string_lossy(),
                None,
            );
        }
        let mut disks: Vec<_> = ["t1", "t2"]
            .map(|account| {
                disk_for(&old, Some(an_account(account, b"k")))
                    .unwrap()
                    .volume
            })
            .into();
        disk_for(&keep, Some(an_account("t1", b"k"))).unwrap();
        let mut evicted = prune_with(root.path(), 1, &keep, || {
            Ok([canonical].into_iter().collect())
        });
        assert!(!old.exists(), "an old unreferenced seed is evicted");
        evicted.sort();
        disks.sort();
        assert_eq!(evicted, disks, "and every account's volume of its disk");
        assert!(referenced.exists(), "a seed a disk backs onto is kept");
        assert!(keep.exists(), "the seed just built is kept");
    }

    #[test]
    fn prune_scans_without_the_cache_lock_and_keeps_a_seed_attached_during_the_scan() {
        use std::os::fd::AsRawFd;
        let root = tempfile::tempdir().unwrap();
        let attached = fake_seed(root.path(), "d".repeat(64).as_str(), 3600);
        let idle = fake_seed(root.path(), "e".repeat(64).as_str(), 3600);
        let keep = fake_seed(root.path(), "f".repeat(64).as_str(), 3600);
        let lock_path = root.path().join(".cache.lock");
        prune_with(root.path(), 1, &keep, || {
            // A create takes the shared cache lock while the scan runs...
            let lock = std::fs::File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&lock_path)
                .unwrap();
            let got = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
            assert_eq!(got, 0, "a create must not wait for the scan");
            // ...and attaches a disk to a seed in a directory the scan already
            // passed, stamping the seed as used.
            std::fs::File::options()
                .write(true)
                .open(&attached)
                .unwrap()
                .set_modified(std::time::SystemTime::now())
                .unwrap();
            Ok(Default::default())
        });
        assert!(attached.exists(), "a seed used during the scan is kept");
        assert!(!idle.exists(), "an idle seed is still evicted");
    }

    #[test]
    fn prune_finishes_an_interrupted_eviction_and_does_not_count_it_as_a_seed() {
        let root = tempfile::tempdir().unwrap();
        // A pruner that died mid-delete left this behind.
        let leftover = root
            .path()
            .join(format!(".evicting-{}-1-1", "a".repeat(64)));
        std::fs::create_dir_all(&leftover).unwrap();
        std::fs::write(leftover.join("storage.qcow2"), vec![0u8; 64 * 1024]).unwrap();
        let only = fake_seed(root.path(), "b".repeat(64).as_str(), 3600);
        let scanned = std::cell::Cell::new(false);
        // The one real seed fits the budget: nothing to scan or evict.
        prune_with(root.path(), 1 << 30, &only, || {
            scanned.set(true);
            Ok(Default::default())
        });
        assert!(!leftover.exists(), "the half-deleted seed is removed");
        assert!(only.exists());
        assert!(!scanned.get(), "a cache under budget is not scanned");
    }

    #[test]
    fn recently_used_images_are_prewarmed_newest_first_within_the_window() {
        let root = tempfile::tempdir().unwrap();
        assert!(prewarm_candidates(root.path(), 0).is_empty());
        note_recent_image(root.path(), "alpine");
        note_recent_image(root.path(), "docker:dind");
        note_recent_image(root.path(), "alpine"); // used again: moves to the front
        let now = now_secs();
        assert_eq!(
            prewarm_candidates(root.path(), now),
            vec!["alpine".to_string(), "docker:dind".to_string()]
        );
        // Outside the window, nothing is prewarmed.
        assert!(prewarm_candidates(root.path(), now + PREWARM_WINDOW_SECS + 1).is_empty());
    }

    #[test]
    fn every_disk_size_seeds_and_a_small_one_gets_its_own_seed() {
        let default = crate::storage::DEFAULT_STORAGE_SIZE_GIB;
        let name = "seed-size-gate-test";
        assert!(seedable_image(name, Some("alpine"), None).is_some());
        assert!(seedable_image(name, Some("alpine"), Some(default)).is_some());
        assert!(seedable_image(name, Some("alpine"), Some(default * 5)).is_some());
        assert!(seedable_image(name, Some("alpine"), Some(8)).is_some());
        assert!(seedable_image(name, Some("alpine"), Some(16_001)).is_none());
        assert_eq!(small_seed_gb(None), None);
        assert_eq!(small_seed_gb(Some(default)), None);
        assert_eq!(small_seed_gb(Some(default * 5)), None);
        assert_eq!(small_seed_gb(Some(8)), Some(8));
    }

    #[test]
    fn a_staged_archive_seeds_while_its_file_is_cached() {
        let name = "seed-archive-gate-test";
        let hash = format!("{:064x}", std::process::id());
        let reference = format!("local:{hash}");
        // Not staged: nothing to seed from.
        assert!(seedable_image(name, Some(&reference), None).is_none());
        let archive = crate::data::image_source::archive_file_for_ref(&reference).unwrap();
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(&archive, b"archive").unwrap();
        let seedable = seedable_image(name, Some(&reference), None);
        let _ = std::fs::remove_dir_all(archive.parent().unwrap());
        assert_eq!(seedable.as_deref(), Some(reference.as_str()));
        // A rootfs directory still boots as it is.
        assert!(seedable_image(name, Some("local-dir:/srv/rootfs"), None).is_none());
    }

    #[test]
    fn a_first_start_with_credentials_replaces_the_blank_disk_of_a_private_image() {
        let name = format!("seed-private-discard-test-{}", std::process::id());
        let image = "registry.example.com/team/private@sha256:".to_string() + &"a".repeat(64);
        let dir = crate::agent::vm_data_dir(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let disk = dir.join(crate::storage::STORAGE_DISK_FILENAME);
        std::fs::write(&disk, b"").unwrap();
        // The create left a blank disk, which blocks a seed.
        assert!(seedable_image(&name, Some(&image), None).is_none());

        // A start without credentials keeps the disk: nothing new can seed.
        assert!(!discard_unbooted_storage(&name, &image, false));
        assert!(disk.exists());
        // A local rootfs never seeds, credentials or not.
        assert!(!discard_unbooted_storage(
            &name,
            "local-dir:/srv/rootfs",
            true
        ));
        assert!(disk.exists());

        // A start that brings the registry credentials drops it and can seed.
        assert!(discard_unbooted_storage(&name, &image, true));
        assert!(!disk.exists());
        let seedable = seedable_image(&name, Some(&image), None);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(seedable.as_deref(), Some(image.as_str()));
    }

    #[test]
    fn a_seeded_disk_grows_to_the_requested_size_and_keeps_the_seed() {
        use crate::storage::DiskFormat;
        use imago::{FormatCreateBuilder, FormatDriverBuilder};
        const MIB: u64 = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();

        // A raw clone grows sparsely and keeps its bytes.
        let raw = dir.path().join("storage.raw");
        std::fs::write(&raw, b"seeded").unwrap();
        grow(&raw, DiskFormat::Raw, 64 * MIB).unwrap();
        assert_eq!(std::fs::metadata(&raw).unwrap().len(), 64 * MIB);
        assert_eq!(&std::fs::read(&raw).unwrap()[..6], b"seeded");
        // Never shrinks.
        grow(&raw, DiskFormat::Raw, MIB).unwrap();
        assert_eq!(std::fs::metadata(&raw).unwrap().len(), 64 * MIB);

        // A qcow2 overlay over a seed grows its virtual size and still reads
        // the seed through its backing.
        let base = dir.path().join("seed.raw");
        let mut seed = vec![0_u8; (16 * MIB) as usize];
        seed[..6].copy_from_slice(b"seeded");
        std::fs::write(&base, &seed).unwrap();
        let overlay = dir.path().join("storage.qcow2");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&overlay)
            .unwrap();
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(
                imago::qcow2::Qcow2::<imago::file::File>::create_builder(
                    imago::file::File::try_from(file).unwrap(),
                )
                .size(16 * MIB)
                .backing("seed.raw".to_string(), "raw".to_string())
                .create(),
            )
            .unwrap();
        grow(&overlay, DiskFormat::Qcow2, 64 * MIB).unwrap();
        let qcow = imago::qcow2::Qcow2::<imago::file::File>::builder_path(&overlay)
            .open_sync(imago::PermissiveImplicitOpenGate::default())
            .unwrap();
        let access = imago::SyncFormatAccess::new(qcow).unwrap();
        assert_eq!(access.size(), 64 * MIB);
        let mut head = [0_u8; 6];
        access.read(&mut head[..], 0).unwrap();
        assert_eq!(&head, b"seeded");
        let mut tail = [0xff_u8; 4];
        access.read(&mut tail[..], 64 * MIB - 4).unwrap();
        assert_eq!(tail, [0; 4]);
    }

    #[test]
    fn a_started_machine_does_not_seed_again() {
        let mut record = crate::config::VmRecord::new(
            "seed-test-started-machine".to_string(),
            1,
            512,
            vec![],
            vec![],
            false,
        );
        record.image = Some("alpine:3.20".to_string());
        record.mark_image_on_storage();
        assert_eq!(wants_seed(&record.name, &record, false), None);
    }

    #[test]
    fn a_machine_that_pulls_another_platform_does_not_seed() {
        let native = crate::vm::rosetta::native_platform();
        assert!(super::serves_platform(None));
        assert!(super::serves_platform(Some(native)));
        let other = if native == "linux/arm64" {
            "linux/amd64"
        } else {
            "linux/arm64"
        };
        assert!(!super::serves_platform(Some(other)));

        let mut record = crate::config::VmRecord::new(
            "seed-test-other-platform".to_string(),
            1,
            512,
            vec![],
            vec![],
            false,
        );
        record.image = Some("alpine:3.20".to_string());
        record.oci_platform = Some(other.to_string());
        assert_eq!(wants_seed(&record.name, &record, false), None);
    }

    #[test]
    fn a_small_disk_seed_has_its_own_key_per_size() {
        let default = seed_key("alpine", "sha256:aa", None, None).unwrap();
        let eight = seed_key("alpine", "sha256:aa", None, Some(8)).unwrap();
        assert_ne!(default, eight);
        assert_ne!(
            eight,
            seed_key("alpine", "sha256:aa", None, Some(4)).unwrap()
        );
        assert_eq!(
            eight,
            seed_key("alpine", "sha256:aa", None, Some(8)).unwrap()
        );
    }

    #[test]
    fn a_builder_name_carries_its_owner_pid() {
        let key = "0123456789abcdef0123456789abcdef";
        let name = builder_name(key, 4242);
        assert_eq!(name, "image-seed-0123456789abcdef-4242");
        assert_eq!(builder_owner(&name), Some(4242));
        // Never a PID that `kill` takes as a process group.
        assert_eq!(builder_owner("image-seed-0123456789abcdef-0"), None);
        assert_eq!(builder_owner("image-seed-0123456789abcdef-x1"), None);
        assert_eq!(builder_owner("image-seed-0123456789abcdef"), None);
        assert_eq!(builder_owner("init-bake-0123456789abcdef-4242"), None);
    }

    #[test]
    fn a_builder_whose_owner_exited_is_reaped_and_a_live_one_is_not() {
        let me = builder_name("0123456789abcdef", std::process::id());
        assert!(!builder_owner_gone(&me));
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(builder_owner_gone(&builder_name("0123456789abcdef", pid)));
        // A name with no owner is left to the age rule.
        assert!(!builder_owner_gone("image-seed-0123456789abcdef"));
    }

    /// The builders reaped are exactly the seed builders whose owner is gone or
    /// that are stale; a running owner's young builder and every other machine
    /// stay.
    #[test]
    fn only_orphaned_or_stale_builders_are_reaped() {
        let now = 1_000_000;
        let machines = [
            ("image-seed-0123456789abcdef-111", now - 60),
            ("image-seed-0123456789abcdef-222", now - 60),
            ("image-seed-fedcba9876543210-222", now - STALE_BUILDER_SECS),
            ("web", now - 10 * STALE_BUILDER_SECS),
            ("image-seedling", now - 10 * STALE_BUILDER_SECS),
        ];
        let gone = |name: &str| name.ends_with("-111");
        assert_eq!(
            stale_builders(machines.iter().copied(), now, gone),
            vec![
                "image-seed-0123456789abcdef-111".to_string(),
                "image-seed-fedcba9876543210-222".to_string(),
            ]
        );
    }

    #[test]
    fn key_changes_with_digest_and_image() {
        let template = std::env::temp_dir().join("seed-key-template");
        std::fs::write(&template, b"t").unwrap();
        let template = Some(template.as_path());
        let a = seed_key("alpine", "sha256:aa", template, None).unwrap();
        assert_eq!(a, seed_key("alpine", "sha256:aa", template, None).unwrap());
        assert_ne!(a, seed_key("alpine", "sha256:bb", template, None).unwrap());
        assert_ne!(a, seed_key("busybox", "sha256:aa", template, None).unwrap());
        // A raw seed built without a template never answers for one built on it.
        let bare = seed_key("alpine", "sha256:aa", None, None).unwrap();
        assert_ne!(a, bare);
        assert_eq!(bare, seed_key("alpine", "sha256:aa", None, None).unwrap());
    }

    #[test]
    fn finds_a_seed_of_either_format_preferring_the_overlay() {
        let dir = tempfile::tempdir().unwrap();
        assert!(seed_disk_for_test(dir.path()).is_none());
        std::fs::write(dir.path().join("storage.raw"), b"raw").unwrap();
        assert_eq!(
            seed_disk_for_test(dir.path()),
            Some(dir.path().join("storage.raw"))
        );
        std::fs::write(dir.path().join("storage.qcow2"), b"qcow2").unwrap();
        assert_eq!(
            seed_disk_for_test(dir.path()),
            Some(dir.path().join("storage.qcow2"))
        );
    }

    #[test]
    fn reads_qcow2_backing_and_ignores_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let backing = b"/seeds/k/storage.qcow2";
        let mut image = vec![0u8; 512];
        image[..4].copy_from_slice(b"QFI\xfb");
        image[8..16].copy_from_slice(&256u64.to_be_bytes());
        image[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        image[256..256 + backing.len()].copy_from_slice(backing);
        std::fs::write(dir.path().join("a.qcow2"), &image).unwrap();
        std::fs::write(dir.path().join("b.raw"), b"not an image").unwrap();
        assert_eq!(
            qcow2_backing(&dir.path().join("a.qcow2")),
            Some(PathBuf::from("/seeds/k/storage.qcow2"))
        );
        assert_eq!(qcow2_backing(&dir.path().join("b.raw")), None);
    }

    /// The builder's storage disk becomes a seed only as its own regular
    /// file: a link its user left there (to a host file, another machine's
    /// disk), a FIFO or a second name for another file is refused.
    #[test]
    fn a_builder_disk_swapped_for_a_link_fifo_or_hard_link_is_refused() {
        use crate::storage::DiskFormat;
        let dir = tempfile::tempdir().unwrap();
        let builder = dir.path().join("builder");
        std::fs::create_dir(&builder).unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"host file").unwrap();
        let disk = builder.join("storage.raw");
        std::os::unix::fs::symlink(&victim, &disk).unwrap();
        assert!(checked_builder_disk(&builder, &disk, DiskFormat::Raw).is_err());

        std::fs::remove_file(&disk).unwrap();
        let fifo = std::ffi::CString::new(disk.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(checked_builder_disk(&builder, &disk, DiskFormat::Raw).is_err());

        std::fs::remove_file(&disk).unwrap();
        std::fs::hard_link(&victim, &disk).unwrap();
        assert!(checked_builder_disk(&builder, &disk, DiskFormat::Raw).is_err());

        std::fs::remove_file(&disk).unwrap();
        std::fs::write(&disk, vec![0u8; 4096]).unwrap();
        assert!(checked_builder_disk(&builder, &disk, DiskFormat::Raw).is_ok());
    }
}

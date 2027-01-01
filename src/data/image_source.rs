//! Classifying the `--image` value into an image *source*.
//!
//! smolvm is a microVM runtime, not a container runtime: it delegates producing
//! a root filesystem to container-specific tooling (the guest's bundled `crane`
//! for registries and local image archives, or the user for an already-
//! unpacked directory). This module's only job is to decide *which* kind of
//! source the user gave, so the right delegation runs.
//!
//! Detection is intentionally conservative so a bare registry reference is never
//! mistaken for a local path:
//! - `-` → an archive streamed on stdin (`docker save img | smolvm … --image -`).
//! - an explicit path (`/…`, `./…`, `../…`) or an archive-extensioned name
//!   (`*.tar`, `*.tar.gz`, `*.tgz`) → a local source. A directory is used as a
//!   ready-made rootfs; anything else is treated as a local image archive.
//! - everything else (`alpine`, `repo:tag`, `ghcr.io/owner/repo@sha256:…`) → a
//!   registry reference, even if a same-named file happens to sit in the cwd.

use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Where a machine's root filesystem comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// An OCI registry reference (`alpine`, `repo:tag`, `repo@sha256:…`).
    /// Resolved by the guest agent pulling with `crane` — the existing path.
    Registry(String),
    /// A `docker save`, `podman save`, or OCI tar archive (optionally gzipped), read
    /// from a file or stdin. Flattened into a rootfs by `crane export`.
    Archive(ArchiveInput),
    /// An already-unpacked root filesystem directory (apptainer-style). Used
    /// as-is — no extraction.
    Directory(PathBuf),
    /// A value that is recognisably meant as a local source but in a form
    /// smolvm does not read. Carries the exact syntax to use instead, so the
    /// error names the fix rather than a registry-parser failure.
    Unsupported {
        /// The value exactly as the user wrote it.
        given: String,
        /// The syntax to use instead.
        hint: String,
    },
}

/// Where an [`ImageSource::Archive`]'s bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveInput {
    /// Read the archive from this file path.
    File(PathBuf),
    /// Read the archive from stdin (`--image -`).
    Stdin,
}

/// Known archive filename suffixes that mark a bare name as a local archive
/// even without an explicit path prefix (e.g. `image.tar` in the cwd).
const ARCHIVE_SUFFIXES: [&str; 3] = [".tar", ".tar.gz", ".tgz"];

/// Classify a `--image` value into its [`ImageSource`].
///
/// This decides *intent* only; whether the path actually exists (and is a valid
/// archive) is validated when the source is resolved, so a missing `./foo.tar`
/// produces a clear "no such file" rather than a confusing registry error.
pub fn classify(image: &str) -> ImageSource {
    if image == "-" {
        return ImageSource::Archive(ArchiveInput::Stdin);
    }
    // `file://` is not a scheme smolvm reads; left alone it either fell through
    // to the registry parser or was handed to the filesystem with the prefix
    // still attached. Name it so the caller can reject it with the real syntax.
    if let Some(rest) = image.strip_prefix("file://") {
        return ImageSource::Unsupported {
            given: image.to_string(),
            hint: format!(
                "`file://` is not a supported prefix; give the path directly: `{}`",
                rest
            ),
        };
    }
    if looks_local(image) {
        let path = Path::new(image);
        // Only an existing directory is treated as a ready-made rootfs; a
        // missing path or a regular file is treated as an archive (resolve
        // surfaces a clear error if it's absent).
        if path.is_dir() {
            return ImageSource::Directory(path.to_path_buf());
        }
        return ImageSource::Archive(ArchiveInput::File(path.to_path_buf()));
    }
    ImageSource::Registry(image.to_string())
}

/// Whether a value should be treated as a local path rather than a registry
/// reference: an explicit path prefix or a known archive suffix.
fn looks_local(image: &str) -> bool {
    image.starts_with('/')
        || image.starts_with("./")
        || image.starts_with("../")
        || has_windows_drive_prefix(image)
        || ARCHIVE_SUFFIXES
            .iter()
            .any(|suffix| image.ends_with(suffix))
}

/// `C:\…` or `C:/…` — a Windows absolute path. A registry reference can carry
/// a `:` (`repo:tag`, `host:port/repo`) but never a single letter followed by
/// `:` and a path separator, so this cannot mistake a reference for a path.
fn has_windows_drive_prefix(image: &str) -> bool {
    let bytes = image.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Whether a local path is a Dockerfile rather than an image archive — so we can
/// reject it with a build-first hint instead of a confusing flatten failure.
/// Detected by the conventional name (`Dockerfile`/`Containerfile`, or a
/// `*.Dockerfile`/`*.Containerfile` suffix) or a first meaningful line of `FROM`.
fn looks_like_dockerfile(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == "dockerfile"
            || lower == "containerfile"
            || lower.ends_with(".dockerfile")
            || lower.ends_with(".containerfile")
        {
            return true;
        }
    }
    // Content sniff over the first few KB only (never slurp a multi-GB archive):
    // skip blank/comment lines; a Dockerfile opens with FROM (or an ARG before
    // it). A tar archive's header is binary, so the UTF-8 read simply fails.
    let mut head = [0u8; 4096];
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(n) = std::io::Read::read(&mut file, &mut head) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&head[..n]) else {
        return false;
    };
    for line in text.lines().take(50) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let word = line.split_whitespace().next().unwrap_or("");
        return word.eq_ignore_ascii_case("FROM") || word.eq_ignore_ascii_case("ARG");
    }
    false
}

/// A classified source resolved into something launchable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedImage {
    /// Pulled from a registry by the guest agent — the existing path.
    Registry(String),
    /// A local source materialized on the host. `reference` is the stable ref
    /// persisted on the machine record; `packed_layers_dir` is mounted into the
    /// guest via virtiofs (the same path `.smolmachine` layers use).
    Local {
        /// Stable `local:<hash>` / `local-dir:<path>` reference to persist on
        /// the machine record so later starts re-resolve to the same source.
        reference: String,
        /// Host directory mounted into the guest via virtiofs — the staged
        /// archive's cache dir, or the rootfs directory itself.
        packed_layers_dir: PathBuf,
    },
}

/// Largest archive accepted. The staged copy plus the guest's flattened rootfs
/// both consume disk, so the default guards against runaway/hostile inputs while
/// still covering very large dev images.
///
/// Override with `SMOLVM_MAX_IMAGE_BYTES` (in bytes), or per-invocation with the
/// `--max-image-size` flag on `machine run`/`machine create` (which sets that
/// env var). A legitimate large image is a valid reason to raise it; the cap
/// only exists to bound disk use for untrusted inputs.
pub fn max_archive_bytes() -> u64 {
    const DEFAULT: u64 = 8 * 1024 * 1024 * 1024;
    std::env::var("SMOLVM_MAX_IMAGE_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT)
}
/// Streaming hash/copy buffer.
const COPY_CHUNK: usize = 1 << 20;
/// Filename the staged archive is stored under inside its cache dir.
const ARCHIVE_FILE: &str = "archive.tar";

/// Resolve a classified [`ImageSource`] into a [`ResolvedImage`].
///
/// Registry refs pass straight through (the guest pulls them). Archives are
/// content-hashed and staged into a shared cache, so identical inputs dedupe
/// and re-runs skip the staging; directories are validated and used in place.
/// Both local kinds yield a `packed_layers_dir` to mount and a `local:…`
/// reference to persist on the machine record.
pub fn resolve(source: ImageSource) -> Result<ResolvedImage> {
    match source {
        ImageSource::Registry(reference) => Ok(ResolvedImage::Registry(reference)),
        ImageSource::Directory(path) => resolve_directory(&path),
        ImageSource::Archive(input) => resolve_archive(input),
        ImageSource::Unsupported { given, hint } => Err(Error::config(
            "image source",
            format!("unsupported image reference '{given}': {hint}"),
        )),
    }
}

fn resolve_directory(path: &Path) -> Result<ResolvedImage> {
    let canonical = path.canonicalize().map_err(|e| {
        Error::config(
            "--image",
            format!("cannot use rootfs directory {}: {}", path.display(), e),
        )
    })?;
    if !canonical.is_dir() {
        return Err(Error::config(
            "--image",
            format!("{} is not a directory", canonical.display()),
        ));
    }
    Ok(ResolvedImage::Local {
        reference: format!("{LOCAL_DIR_PREFIX}{}", canonical.display()),
        packed_layers_dir: canonical,
    })
}

fn resolve_archive(input: ArchiveInput) -> Result<ResolvedImage> {
    let cache_base = archive_cache_base()?;
    create_shared_dir(&cache_base)?;
    let hash = match input {
        ArchiveInput::File(path) => stage_from_file(&path, &cache_base)?,
        ArchiveInput::Stdin => stage_from_stdin(&cache_base)?,
    };
    Ok(ResolvedImage::Local {
        reference: format!("{LOCAL_ARCHIVE_PREFIX}{hash}"),
        packed_layers_dir: cache_base.join(hash),
    })
}

/// Hash an on-disk archive and copy it into `cache/<hash>/` (linking only one
/// built in the cache's own scratch).
fn stage_from_file(path: &Path, cache_base: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        Error::config(
            "--image",
            format!("cannot read archive {}: {}", path.display(), e),
        )
    })?;
    if !meta.is_file() {
        return Err(Error::config(
            "--image",
            format!("{} is not a file", path.display()),
        ));
    }
    if looks_like_dockerfile(path) {
        return Err(Error::config(
            "--image",
            format!(
                "{} looks like a Dockerfile, not an image.\n\
                 smolvm boots images, it does not build them — build first, then \
                 pass the result:\n  \
                 docker build -t myapp . && docker save myapp | smolvm machine run --image - -- ...",
                path.display()
            ),
        ));
    }
    if meta.len() > max_archive_bytes() {
        return Err(too_large(meta.len()));
    }
    // Stage the file a symlink points at, not the link: a hardlink to a
    // symlink is itself a symlink to a host path, which the guest cannot
    // follow through the share.
    let path = &file_named(path)?;
    let hash = hash_file(path)?;
    let archive_path = cache_base.join(&hash).join(ARCHIVE_FILE);
    // A cache hit is trusted only if the staged file is still the size we just
    // hashed. Earlier versions HARDLINKED the caller's archive, so the entry
    // and their file shared an inode: a later in-place rewrite of that path
    // (`docker save -o the-same-file.tar` truncates rather than replaces)
    // mutated the cache too, and keyed by content hash the damaged copy was
    // reused for that content forever. Re-stage instead.
    // An entry is reused only while it is the cache's own file: one still
    // hard-linked to a caller's archive (as earlier versions staged) is
    // rewritten by whoever can write that archive, which may be a guest that
    // has it in a volume.
    if !is_private_entry(&archive_path, meta.len()) {
        create_shared_dir(archive_path.parent().expect("hash dir has a parent"))?;
        // An archive built in the cache's own scratch ([`archive_staging_dir`])
        // is the cache's file already; link it rather than copy gigabytes.
        let ours = cache_base
            .canonicalize()
            .is_ok_and(|base| path.starts_with(base));
        if !(ours && link_archive(path, &archive_path).is_ok()) {
            copy_verified_archive(path, &archive_path, &hash)?;
        }
    }
    // Also for an entry staged before this was done, whatever umask it got.
    create_shared_dir(archive_path.parent().expect("hash dir has a parent"))?;
    make_archive_readable(&archive_path)?;
    Ok(hash)
}

/// The file `path` names, behind any symlinks, by the name it was given. Not
/// `canonicalize`: on macOS that may answer with any of a file's hard links,
/// and another machine staging the same archive links and removes one.
fn file_named(path: &Path) -> std::io::Result<PathBuf> {
    const MAX_LINKS: usize = 40;
    let mut path = path.to_path_buf();
    for _ in 0..MAX_LINKS {
        let Some(name) = path.file_name() else {
            return path.canonicalize();
        };
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        }
        .canonicalize()?;
        let file = dir.join(name);
        if !std::fs::symlink_metadata(&file)?.is_symlink() {
            return Ok(file);
        }
        path = dir.join(std::fs::read_link(&file)?);
    }
    Err(std::io::Error::other("too many symbolic links"))
}

/// Stream stdin to a temp file (hashing as we go), then place it at
/// `cache/<hash>/`. Single-pass, so one write is unavoidable.
fn stage_from_stdin(cache_base: &Path) -> Result<String> {
    let mut tmp = tempfile::NamedTempFile::new_in(cache_base)?;
    let mut hasher = Sha256::new();
    let mut stdin = std::io::stdin().lock();
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_archive_bytes() {
            return Err(too_large(total));
        }
        hasher.update(&buf[..n]);
        tmp.write_all(&buf[..n])?;
    }
    tmp.flush()?;
    let hash = hex::encode(hasher.finalize());
    let archive_path = cache_base.join(&hash).join(ARCHIVE_FILE);
    // Same validation as the file path: an entry staged earlier may have been
    // truncated through a hardlink to the original archive, and reusing it
    // would fail the boot with a misleading "manifest.json not found in tar".
    if std::fs::metadata(&archive_path).is_ok_and(|m| m.len() == total) {
        // Already staged; the temp file is dropped/removed.
        create_shared_dir(archive_path.parent().expect("hash dir has a parent"))?;
        make_archive_readable(&archive_path)?;
        return Ok(hash);
    }
    create_shared_dir(archive_path.parent().expect("hash dir has a parent"))?;
    // A temp file is created 0600 whatever the umask.
    tmp.persist(&archive_path)
        .map_err(|e| Error::storage("stage stdin archive", e.to_string()))?;
    make_archive_readable(&archive_path)?;
    Ok(hash)
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Whether the staged archive at `path` is the cache's own file of `len`
/// bytes, sharing its inode with nothing else.
fn is_private_entry(path: &Path, len: u64) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        #[cfg(unix)]
        let private = {
            use std::os::unix::fs::MetadataExt;
            meta.nlink() == 1
        };
        #[cfg(not(unix))]
        let private = true;
        meta.is_file() && meta.len() == len && private
    })
}

/// Put a link to `src` in the cache at `dst`, replacing what is there without a
/// moment in which nothing is.
fn link_archive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let dir = dst
        .parent()
        .expect("an archive lives in its hash directory");
    let link = tempfile::Builder::new()
        .make_in(dir, |path| std::fs::hard_link(src, path))?
        .into_temp_path();
    // Renaming one name of a file over another of the same file leaves both;
    // `link` removes its own when dropped.
    std::fs::rename(&link, dst)
}

/// Copy `src` into the cache at `dst`, never as a link, then hash the copy: a
/// file changed after it was hashed must not be staged under the hash it no
/// longer has. `fs::copy` clones where the filesystem can (APFS, and reflinks
/// on Linux), so a large archive is not written out a second time.
fn copy_verified_archive(src: &Path, dst: &Path, hash: &str) -> Result<()> {
    let dir = dst
        .parent()
        .expect("an archive lives in its hash directory");
    let tmp = tempfile::Builder::new().make_in(dir, |path| {
        if path.exists() {
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        let staged = std::fs::copy(src, path)
            .and_then(|_| private_to_owner(path))
            .and_then(|()| std::fs::File::open(path));
        if staged.is_err() {
            let _ = std::fs::remove_file(path);
        }
        staged
    })?;
    let mut copy = tmp.as_file();
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = copy.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hex::encode(hasher.finalize()) != hash {
        return Err(Error::config(
            "--image",
            format!("{} changed while it was being staged", src.display()),
        ));
    }
    // Replaced and not removed first: another machine made from the same archive
    // may be about to read the entry it just found.
    tmp.persist(dst)
        .map_err(|e| Error::storage("image archive cache", e.to_string()))?;
    Ok(())
}

/// Give a copied file the mode a new file of the cache has. `fs::copy` brings
/// the source's mode with it, and an archive anyone may write would leave a
/// cache entry anyone may change after its hash was checked.
fn private_to_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions)
    }
}

/// Create `dir` and its missing parents, and leave `dir` enterable by every
/// uid. The VMM that serves a staged archive runs as the machine's own uid, so
/// a cache directory left at the umask's mode (0700 under umask 077) hid the
/// archive and the boot failed with "packed layers directory not found".
fn create_shared_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Make the staged archive at `path` readable by every uid, for the same
/// reason as [`create_shared_dir`]. An entry hardlinked to the caller's own
/// file is replaced with a private copy first, so the caller's file keeps its
/// mode.
fn make_archive_readable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(path)?;
        if meta.mode() & 0o004 != 0 {
            return Ok(());
        }
        if meta.nlink() > 1 {
            let dir = path
                .parent()
                .expect("an archive lives in its hash directory");
            let copy = tempfile::NamedTempFile::new_in(dir)?;
            std::fs::copy(path, copy.path())?;
            copy.persist(path)
                .map_err(|e| Error::storage("image archive cache", e.to_string()))?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Reference prefixes produced by [`resolve`] for the two local-source kinds.
const LOCAL_ARCHIVE_PREFIX: &str = "local:";
const LOCAL_DIR_PREFIX: &str = "local-dir:";

/// Whether a persisted image reference points at a local source (produced by
/// [`resolve`]) rather than a registry.
pub fn is_local_ref(reference: &str) -> bool {
    reference.starts_with(LOCAL_ARCHIVE_PREFIX) || reference.starts_with(LOCAL_DIR_PREFIX)
}

/// Map a persisted `local:…`/`local-dir:…` reference back to the host directory
/// to mount into the guest via virtiofs, so a later `start` re-resolves to the
/// same source without re-staging. Returns `None` for a registry reference. The
/// directory may be gone if the archive cache was pruned — `start` then fails
/// with a clear "no such directory" rather than silently pulling.
pub fn packed_layers_dir_for_ref(reference: &str) -> Option<PathBuf> {
    if reference.starts_with(LOCAL_ARCHIVE_PREFIX) {
        // A key is one name in the cache, never a path out of it.
        let hash = local_archive_hash(reference)?;
        return archive_cache_base().ok().map(|base| base.join(hash));
    }
    reference.strip_prefix(LOCAL_DIR_PREFIX).map(PathBuf::from)
}

/// A scratch directory inside the archive cache, so an archive built there is
/// staged by hardlink rather than copied (see [`stage_from_file`]).
pub fn archive_staging_dir() -> Result<tempfile::TempDir> {
    let base = archive_cache_base()?;
    create_shared_dir(&base)?;
    Ok(tempfile::TempDir::new_in(base)?)
}

/// The `local:` reference a host fetch keyed by `key` staged earlier, if its
/// archive is still in the cache.
pub fn fetched_archive(key: &str) -> Option<String> {
    let reference = std::fs::read_to_string(archive_cache_base().ok()?.join(FETCHED_DIR).join(key))
        .ok()?
        .trim()
        .to_string();
    let dir = packed_layers_dir_for_ref(&reference)?;
    dir.join(ARCHIVE_FILE).is_file().then_some(reference)
}

/// Remember that a host fetch keyed by `key` staged `reference`.
pub fn record_fetched_archive(key: &str, reference: &str) -> Result<()> {
    let dir = archive_cache_base()?.join(FETCHED_DIR);
    std::fs::create_dir_all(&dir)?;
    let mut staged = tempfile::NamedTempFile::new_in(&dir)?;
    staged.write_all(reference.as_bytes())?;
    staged
        .persist(dir.join(key))
        .map_err(|e| Error::storage("image archive cache", e.to_string()))?;
    Ok(())
}

/// Where [`record_fetched_archive`] keeps its index, beside the archives.
const FETCHED_DIR: &str = "fetched";

/// The cache key of a `local:` archive reference, or `None` for anything else
/// (a `local-dir:` rootfs directory or a registry reference).
pub fn local_archive_hash(reference: &str) -> Option<&str> {
    reference
        .strip_prefix(LOCAL_ARCHIVE_PREFIX)
        .filter(|key| !key.is_empty() && !key.contains('/') && *key != "." && *key != "..")
}

/// The staged archive file a `local:` reference boots from.
pub fn archive_file_for_ref(reference: &str) -> Option<PathBuf> {
    local_archive_hash(reference)?;
    packed_layers_dir_for_ref(reference).map(|dir| dir.join(ARCHIVE_FILE))
}

/// Size in bytes and modification time (whole seconds since the epoch) of a
/// staged archive: what the guest keys its flattened copy of the image on.
pub fn archive_signature(archive: &Path) -> Result<(u64, u64)> {
    let meta = std::fs::metadata(archive)?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok((meta.len(), mtime))
}

/// Set a staged archive's modification time to `mtime` seconds since the epoch.
pub fn set_archive_mtime(archive: &Path, mtime: u64) -> Result<()> {
    std::fs::File::options()
        .write(true)
        .open(archive)?
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime))?;
    Ok(())
}

/// A `local:` reference serving the same bytes as `reference` with
/// modification time `mtime`.
///
/// The guest keys its flattened copy of an archive on size and modification
/// time, so a restored guest must be served an archive with the times it read
/// at capture or it flattens the image again under its running workload. When
/// this host's copy has another time, a copy with the captured time is staged
/// beside it (cache entries are shared, so the original is never touched).
pub fn archive_with_mtime(reference: &str, mtime: u64) -> Result<String> {
    archive_with_mtime_in(&archive_cache_base()?, reference, mtime)
}

fn archive_with_mtime_in(base: &Path, reference: &str, mtime: u64) -> Result<String> {
    let key = local_archive_hash(reference).ok_or_else(|| {
        Error::config(
            "image archive cache",
            format!("{reference} is not a staged image archive"),
        )
    })?;
    let source = base.join(key).join(ARCHIVE_FILE);
    let (size, current) = archive_signature(&source)?;
    if current == mtime {
        return Ok(reference.to_string());
    }
    let variant = format!("{key}-m{mtime}");
    let dir = base.join(&variant);
    let target = dir.join(ARCHIVE_FILE);
    if archive_signature(&target).ok() == Some((size, mtime)) {
        return Ok(format!("{LOCAL_ARCHIVE_PREFIX}{variant}"));
    }
    create_shared_dir(&dir)?;
    let mut staged = tempfile::NamedTempFile::new_in(&dir)?;
    std::io::copy(&mut std::fs::File::open(&source)?, staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    staged
        .as_file()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(mtime))?;
    // Readable by the per-machine uid that serves it, like any staged archive.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    staged
        .persist(&target)
        .map_err(|e| Error::storage("image archive cache", e.to_string()))?;
    Ok(format!("{LOCAL_ARCHIVE_PREFIX}{variant}"))
}

/// The root of the local image archive cache (`smolvm-image-archives`).
pub(crate) fn archive_cache_base() -> Result<PathBuf> {
    let base = smolvm_paths::cache_dir()
        .ok_or_else(|| Error::storage("image archive cache", "no cache directory available"))?;
    Ok(base.join("smolvm-image-archives"))
}

fn too_large(bytes: u64) -> Error {
    let limit = max_archive_bytes();
    Error::config(
        "--image",
        format!(
            "image archive is {bytes} bytes, over the {limit}-byte limit. \
             Raise it with --max-image-size (e.g. --max-image-size 16GiB) or the \
             SMOLVM_MAX_IMAGE_BYTES env var if this is a legitimate large image."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_cache_directory_is_enterable_whatever_the_umask_left() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("cache").join("hash");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        create_shared_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[cfg(unix)]
    #[test]
    fn a_private_staged_archive_becomes_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join(ARCHIVE_FILE);
        std::fs::write(&archive, b"tar bytes").unwrap();
        std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600)).unwrap();
        make_archive_readable(&archive).unwrap();
        let mode = std::fs::metadata(&archive).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    /// Machines created at once from one archive each stage it. None may find
    /// the entry missing while another puts its own in place.
    #[test]
    fn an_archive_staged_by_many_at_once_is_never_missing() {
        let dir = tempfile::tempdir().unwrap();
        let callers = dir.path().join("mine.tar");
        std::fs::write(&callers, vec![7u8; 4096]).unwrap();
        for round in 0..50 {
            let cache = dir.path().join(format!("cache-{round}"));
            std::fs::create_dir_all(&cache).unwrap();
            // Built in the cache's own scratch, so linked and not copied.
            let ours = cache.join("built.tar");
            std::fs::write(&ours, vec![8u8; 4096]).unwrap();
            for archive in [&callers, &ours] {
                let start = std::sync::Barrier::new(4);
                let staged = std::thread::scope(|scope| {
                    let each: Vec<_> = (0..4)
                        .map(|_| {
                            scope.spawn(|| {
                                start.wait();
                                stage_from_file(archive, &cache)
                            })
                        })
                        .collect();
                    each.into_iter()
                        .map(|one| one.join().unwrap())
                        .collect::<Vec<_>>()
                });
                let hash = hash_file(archive).unwrap();
                for one in staged {
                    assert_eq!(one.unwrap(), hash, "round {round}");
                }
                let entry: Vec<_> = std::fs::read_dir(cache.join(&hash))
                    .unwrap()
                    .map(|file| file.unwrap().file_name())
                    .collect();
                assert_eq!(entry, [ARCHIVE_FILE], "nothing else is left behind");
            }
        }
    }

    /// An archive with more than one name resolves to the one it was asked for,
    /// through relative and chained symlinks too.
    #[cfg(unix)]
    #[test]
    fn an_archive_resolves_to_the_name_it_was_given() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        let archive = root.join("a/mine.tar");
        std::fs::write(&archive, b"tar bytes").unwrap();
        std::fs::hard_link(&archive, root.join("a/b/other.tar")).unwrap();
        assert_eq!(file_named(&archive).unwrap(), archive);
        assert_eq!(file_named(&root.join("a/b/../mine.tar")).unwrap(), archive);
        symlink("../mine.tar", root.join("a/b/one")).unwrap();
        symlink(root.join("a/b/one"), root.join("two")).unwrap();
        assert_eq!(file_named(&root.join("two")).unwrap(), archive);
        symlink("loop", root.join("loop")).unwrap();
        assert!(file_named(&root.join("loop")).is_err());
        assert!(file_named(&root.join("absent")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_hardlinked_archive_is_copied_rather_than_changing_the_callers_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let callers = dir.path().join("mine.tar");
        std::fs::write(&callers, b"tar bytes").unwrap();
        std::fs::set_permissions(&callers, std::fs::Permissions::from_mode(0o600)).unwrap();
        let hash_dir = dir.path().join("hash");
        std::fs::create_dir(&hash_dir).unwrap();
        let archive = hash_dir.join(ARCHIVE_FILE);
        std::fs::hard_link(&callers, &archive).unwrap();
        make_archive_readable(&archive).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&callers), 0o600, "the caller's file keeps its mode");
        assert_eq!(mode(&archive), 0o644);
        assert_eq!(
            std::fs::metadata(&callers).unwrap().nlink(),
            1,
            "the cache has its own copy"
        );
        assert_eq!(std::fs::read(&archive).unwrap(), b"tar bytes");
    }

    // A `local:` key is one name in the archive cache, never a path out of it.
    #[test]
    fn a_local_archive_key_never_leaves_the_cache() {
        for bad in [
            "local:/etc",
            "local:../../.ssh",
            "local:a/b",
            "local:..",
            "local:",
        ] {
            assert_eq!(packed_layers_dir_for_ref(bad), None, "{bad}");
        }
        if let Ok(base) = archive_cache_base() {
            assert_eq!(
                packed_layers_dir_for_ref("local:abc123"),
                Some(base.join("abc123"))
            );
        }
    }

    #[test]
    fn only_a_staged_archive_reference_has_an_archive_key() {
        assert_eq!(local_archive_hash("local:abc"), Some("abc"));
        assert_eq!(local_archive_hash("local-dir:/srv/rootfs"), None);
        assert_eq!(local_archive_hash("alpine:3.20"), None);
        assert_eq!(local_archive_hash("local:"), None);
        assert_eq!(local_archive_hash("local:../escape"), None);
    }

    #[test]
    fn an_archive_is_served_with_the_time_the_guest_read() {
        let base = tempfile::tempdir().expect("tempdir");
        let dir = base.path().join("abc");
        std::fs::create_dir_all(&dir).expect("archive dir");
        let archive = dir.join(ARCHIVE_FILE);
        std::fs::write(&archive, b"image bytes").expect("write archive");
        set_archive_mtime(&archive, 1_000).expect("set mtime");

        // The same time: the shared entry itself.
        assert_eq!(
            archive_with_mtime_in(base.path(), "local:abc", 1_000).unwrap(),
            "local:abc"
        );
        // Another time: a copy beside it with that time, the original untouched.
        let variant = archive_with_mtime_in(base.path(), "local:abc", 2_000).unwrap();
        assert_eq!(variant, "local:abc-m2000");
        let copy = base.path().join("abc-m2000").join(ARCHIVE_FILE);
        assert_eq!(archive_signature(&copy).unwrap(), (11, 2_000));
        assert_eq!(std::fs::read(&copy).unwrap(), b"image bytes");
        assert_eq!(archive_signature(&archive).unwrap(), (11, 1_000));
        // A second restore reuses the copy.
        assert_eq!(
            archive_with_mtime_in(base.path(), "local:abc", 2_000).unwrap(),
            variant
        );
        assert!(archive_with_mtime_in(base.path(), "local-dir:/x", 1).is_err());
    }

    /// Rewriting the caller's archive in place (what `docker save -o
    /// same-file.tar` does) never reaches the cache entry, and an entry that is
    /// short (as one hardlinked by earlier versions could be) is re-staged.
    #[test]
    fn a_truncated_cache_entry_is_restaged_rather_than_reused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, b"a valid archive's bytes").expect("write archive");

        let hash = stage_from_file(&archive, &cache).expect("first stage");
        let staged = cache.join(&hash).join(ARCHIVE_FILE);
        assert_eq!(
            std::fs::read(&staged).expect("staged"),
            b"a valid archive's bytes"
        );

        // Truncating the caller's file leaves the private copy as it was.
        std::fs::write(&archive, b"").expect("truncate");
        assert_eq!(
            std::fs::read(&staged).expect("staged"),
            b"a valid archive's bytes"
        );
        // An entry left short by an earlier hardlinking version is re-staged.
        std::fs::write(&staged, b"").expect("damage the entry");
        std::fs::write(&archive, b"a valid archive's bytes").expect("rewrite");

        let again = stage_from_file(&archive, &cache).expect("second stage");
        assert_eq!(again, hash, "same content still hashes the same");
        assert_eq!(
            std::fs::read(cache.join(&again).join(ARCHIVE_FILE)).expect("restaged"),
            b"a valid archive's bytes",
            "a stale/short entry must be replaced, not trusted"
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_staged_archive_never_shares_the_callers_inode() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, b"the image").expect("write archive");
        let hash = stage_from_file(&archive, &cache).expect("stage");
        let staged = cache.join(&hash).join(ARCHIVE_FILE);
        assert_ne!(
            std::fs::metadata(&staged).unwrap().ino(),
            std::fs::metadata(&archive).unwrap().ino()
        );
        // An entry an earlier version hardlinked is replaced by a private copy.
        std::fs::remove_file(&staged).unwrap();
        std::fs::hard_link(&archive, &staged).unwrap();
        stage_from_file(&archive, &cache).expect("restage");
        assert_eq!(std::fs::metadata(&staged).unwrap().nlink(), 1);
        assert_eq!(std::fs::read(&staged).unwrap(), b"the image");
        // An archive built in the cache's own scratch is linked, not copied.
        let scratch = cache.join(".scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let built = scratch.join("built.tar");
        std::fs::write(&built, b"built here").unwrap();
        let hash = stage_from_file(&built, &cache).expect("stage built");
        assert_eq!(
            std::fs::metadata(cache.join(&hash).join(ARCHIVE_FILE))
                .unwrap()
                .ino(),
            std::fs::metadata(&built).unwrap().ino()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_archive_does_not_take_its_source_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let entry = dir.path().join("cache");
        std::fs::create_dir_all(&entry).unwrap();
        let hash = hex::encode(Sha256::digest(b"the image"));
        // Staged for the owner alone whatever the archive allowed; the caller
        // then opens it to readers, never to writers.
        for mode in [0o444, 0o666] {
            let archive = dir.path().join(format!("image-{mode:o}.tar"));
            std::fs::write(&archive, b"the image").expect("write archive");
            std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(mode)).unwrap();
            let staged = entry.join(ARCHIVE_FILE);

            copy_verified_archive(&archive, &staged, &hash).expect("stage");
            let staged_mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
            assert_eq!(staged_mode, 0o600, "source mode {mode:o}");
            make_archive_readable(&staged).unwrap();
            let shared_mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
            assert_eq!(shared_mode, 0o644, "source mode {mode:o}");
        }
    }

    #[test]
    fn an_archive_that_no_longer_matches_its_hash_is_not_staged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, b"the image").expect("write archive");
        let entry = dir.path().join("cache");
        std::fs::create_dir_all(&entry).unwrap();
        let staged = entry.join(ARCHIVE_FILE);

        let stale = hex::encode(Sha256::digest(b"what it held before"));
        assert!(copy_verified_archive(&archive, &staged, &stale).is_err());
        assert_eq!(
            std::fs::read_dir(&entry).unwrap().count(),
            0,
            "nothing is left behind"
        );

        let hash = hex::encode(Sha256::digest(b"the image"));
        copy_verified_archive(&archive, &staged, &hash).expect("stage");
        assert_eq!(std::fs::read(&staged).unwrap(), b"the image");
    }

    #[test]
    fn an_intact_cache_entry_is_reused_without_recopying() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, b"stable bytes").expect("write archive");

        let hash = stage_from_file(&archive, &cache).expect("first stage");
        let staged = cache.join(&hash).join(ARCHIVE_FILE);
        let before = std::fs::metadata(&staged)
            .expect("meta")
            .modified()
            .expect("mtime");
        let again = stage_from_file(&archive, &cache).expect("second stage");
        assert_eq!(again, hash);
        let after = std::fs::metadata(&staged)
            .expect("meta")
            .modified()
            .expect("mtime");
        assert_eq!(before, after, "an intact entry must not be re-staged");
    }

    #[test]
    fn registry_refs_are_not_treated_as_local() {
        for r in [
            "alpine",
            "alpine:3.20",
            "ghcr.io/owner/repo",
            "ghcr.io/owner/repo:v1",
            "repo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "localhost:5000/myimage:dev",
        ] {
            assert_eq!(classify(r), ImageSource::Registry(r.to_string()), "{r}");
        }
    }

    #[test]
    fn stdin_dash_is_an_archive() {
        assert_eq!(classify("-"), ImageSource::Archive(ArchiveInput::Stdin));
    }

    #[test]
    fn archive_extensions_and_paths_are_local_archives() {
        // Suffix-based (bare name in cwd) — file need not exist to classify.
        for a in ["image.tar", "image.tar.gz", "image.tgz"] {
            assert_eq!(
                classify(a),
                ImageSource::Archive(ArchiveInput::File(PathBuf::from(a))),
                "{a}"
            );
        }
        // Explicit path prefixes, even without an archive extension.
        for a in ["./img", "/abs/img.tar", "../up/img"] {
            assert_eq!(
                classify(a),
                ImageSource::Archive(ArchiveInput::File(PathBuf::from(a))),
                "{a}"
            );
        }
    }

    #[test]
    fn dockerfiles_are_rejected_with_a_build_hint() {
        let dir = tempfile::tempdir().unwrap();

        // By name: `Dockerfile` (any case) and `*.Dockerfile`.
        for name in [
            "Dockerfile",
            "dockerfile",
            "Containerfile",
            "app.Dockerfile",
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, b"unreadable as a name test").unwrap();
            assert!(looks_like_dockerfile(&p), "{name}");
        }

        // By content: a file not named Dockerfile but opening with FROM.
        let by_content = dir.path().join("build-recipe");
        std::fs::write(
            &by_content,
            b"# build\nFROM alpine:3.20\nRUN apk add curl\n",
        )
        .unwrap();
        assert!(looks_like_dockerfile(&by_content));

        // A binary archive must not be mistaken for a Dockerfile.
        let archive = dir.path().join("image.bin");
        std::fs::write(&archive, [0u8, 1, 2, 0xff, b'F', b'R', b'O', b'M']).unwrap();
        assert!(!looks_like_dockerfile(&archive));

        // And resolve surfaces the build-first hint, not a flatten failure.
        let err = stage_from_file(&dir.path().join("Dockerfile"), dir.path()).unwrap_err();
        assert!(err.to_string().contains("build"), "{err}");
    }

    #[test]
    fn existing_directory_is_a_directory_source() {
        let dir = tempfile::tempdir().unwrap();
        // Reference it with an explicit path prefix so it reads as local.
        let as_path = format!("{}/.", dir.path().display());
        match classify(&as_path) {
            ImageSource::Directory(p) => assert!(p.is_dir()),
            other => panic!("expected Directory, got {other:?}"),
        }
    }

    #[test]
    fn bare_name_matching_a_cwd_file_still_resolves_to_registry() {
        // A registry ref like `alpine` must not be hijacked by a same-named
        // file: it isn't an explicit path and has no archive suffix.
        assert_eq!(
            classify("alpine"),
            ImageSource::Registry("alpine".to_string())
        );
    }

    #[test]
    fn resolve_registry_passes_through() {
        assert_eq!(
            resolve(ImageSource::Registry("alpine".into())).unwrap(),
            ResolvedImage::Registry("alpine".into())
        );
    }

    #[test]
    fn stage_from_file_hashes_and_dedupes() {
        let cache = tempfile::tempdir().unwrap();
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), b"fake docker save archive").unwrap();

        let h1 = stage_from_file(src.path(), cache.path()).unwrap();
        let staged = cache.path().join(&h1).join(ARCHIVE_FILE);
        assert!(staged.exists(), "archive staged at {}", staged.display());
        assert_eq!(std::fs::read(&staged).unwrap(), b"fake docker save archive");

        // Identical content → identical hash, idempotent (no error, reused).
        let h2 = stage_from_file(src.path(), cache.path()).unwrap();
        assert_eq!(h1, h2);
    }

    #[cfg(unix)]
    #[test]
    fn stage_from_file_stages_the_file_behind_a_symlink() {
        let cache = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("image.tar");
        std::fs::write(&real, b"fake docker save archive").unwrap();
        let link = dir.path().join("link.tar");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let hash = stage_from_file(&link, cache.path()).unwrap();
        let staged = cache.path().join(&hash).join(ARCHIVE_FILE);
        assert!(
            std::fs::symlink_metadata(&staged).unwrap().is_file(),
            "staged archive must be a regular file, not a link to the host path"
        );
        assert_eq!(std::fs::read(&staged).unwrap(), b"fake docker save archive");
    }

    #[test]
    fn local_refs_round_trip_to_a_packed_layers_dir() {
        assert!(is_local_ref("local:abc123"));
        assert!(is_local_ref("local-dir:/srv/rootfs"));
        assert!(!is_local_ref("alpine"));
        assert!(!is_local_ref("ghcr.io/o/r:v1"));

        // A dir ref maps straight back to the directory.
        assert_eq!(
            packed_layers_dir_for_ref("local-dir:/srv/rootfs"),
            Some(PathBuf::from("/srv/rootfs"))
        );
        // An archive ref maps under the shared cache base, keyed by hash.
        let dir = packed_layers_dir_for_ref("local:deadbeef").unwrap();
        assert!(dir.ends_with("smolvm-image-archives/deadbeef"));
        // Registry refs have no packed-layers dir.
        assert_eq!(packed_layers_dir_for_ref("alpine"), None);
    }

    #[test]
    fn resolve_directory_yields_local_with_the_dir() {
        let dir = tempfile::tempdir().unwrap();
        match resolve_directory(dir.path()).unwrap() {
            ResolvedImage::Local {
                reference,
                packed_layers_dir,
            } => {
                assert!(reference.starts_with("local-dir:"));
                assert_eq!(packed_layers_dir, dir.path().canonicalize().unwrap());
            }
            other => panic!("expected Local, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod classify_tests {
    use super::*;

    /// `file://` is not a scheme smolvm reads. It used to fall through to the
    /// registry parser, which appended `:latest` to a `.tar` path and failed
    /// with an unparseable-reference error that named neither the cause nor
    /// the fix.
    #[test]
    fn a_file_scheme_is_rejected_with_the_real_syntax() {
        match classify("file://D:/images/debian.tar") {
            ImageSource::Unsupported { given, hint } => {
                assert_eq!(given, "file://D:/images/debian.tar");
                assert!(
                    hint.contains("D:/images/debian.tar"),
                    "hint names the bare path: {hint}"
                );
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }

        let err = resolve(classify("file:///srv/x.tar")).expect_err("must not resolve");
        let msg = err.to_string();
        assert!(
            msg.contains("file://") && msg.contains("/srv/x.tar"),
            "{msg}"
        );
    }

    /// A Windows absolute path is a local source whether or not it carries an
    /// archive suffix; a registry reference never has a one-letter drive
    /// prefix, so `repo:tag` and `host:5000/repo` are untouched.
    #[test]
    fn windows_drive_paths_are_local_and_references_are_not() {
        for local in [
            "D:/images/rootfs",
            "C:\\Users\\me\\rootfs",
            "D:/images/debian.tar",
        ] {
            assert!(
                !matches!(classify(local), ImageSource::Registry(_)),
                "{local} must be local"
            );
        }

        // `ab:/x` has a two-letter "drive", `a:x` has no separator: neither is
        // a Windows path, and both fall through as references as before.
        for reference in [
            "alpine",
            "python:3.12",
            "localhost:5000/repo:tag",
            "ab:/x",
            "a:x",
        ] {
            assert!(
                matches!(classify(reference), ImageSource::Registry(_)),
                "{reference} must be a registry reference"
            );
        }
    }
}

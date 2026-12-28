//! Host-side registry authorization for OCI images, shared by the local CLI and
//! the cloud worker path so both authorize identically (issue #756).
//!
//! [`authorized_digest`] resolves an image reference with the CALLER's
//! credentials and returns its manifest digest. Two properties fall out:
//!
//! * **Authorization is the registry's own decision.** Resolving the manifest
//!   makes the registry authorize `repository:<repo>:pull` for these
//!   credentials, so a caller who cannot pull the image is rejected here (401/
//!   403) before anything is cached or booted on their behalf.
//! * **The digest is a content address.** Callers key their caches on it, so an
//!   entry tracks the image's CONTENT rather than a mutable tag: when `:latest`
//!   moves upstream the digest changes and the stale entry is not reused.
//!
//! A caller that caches image CONTENT keyed by this digest must also bind the
//! entry to the registry and repository that authorized it — resolution accepts
//! the first candidate registry that answers, including one the caller controls,
//! so a digest alone is not proof of entitlement to previously cached bytes.

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use smolvm_registry::{OciManifest, RegistryClient, StallGuard};

use crate::digest_cache::{self, Resolved};
use crate::registry::{registry_client, PullAuth, Reference};
use crate::{Error, Result};

/// Resolve `reference` against the candidate registries the guest would try and
/// return its manifest digest, authorized with `auth`.
///
/// The registry authorizes `repository:<repo>:pull` for the caller's credentials
/// during resolution; an unauthorized caller is rejected here.
pub async fn authorized_digest(reference: &str, auth: &PullAuth) -> Result<String> {
    let (_client, _repo, manifest_bytes) = resolve_manifest(reference, auth, None).await?;
    Ok(manifest_digest(&manifest_bytes))
}

/// The digest `reference` currently points to (for a multi-arch tag, its image
/// index), authorized with `auth`, from a single manifest HEAD. The registry
/// authorizes `repository:<repo>:pull` for the request exactly as it does for a
/// GET, so this is the same gate as [`authorized_digest`] at a fraction of the
/// cost. A caller keying cached content on it must add the platform.
pub async fn authorized_reference_digest(reference: &str, auth: &PullAuth) -> Result<String> {
    Ok(authorized_reference(reference, auth).await?.0)
}

/// [`authorized_reference_digest`], and whether the registry gave it to a
/// request with no credentials at all: the image is then public, and there is
/// no permission left to check for anyone else who asks for it.
pub(crate) async fn authorized_reference(
    reference: &str,
    auth: &PullAuth,
) -> Result<(String, bool)> {
    let reference = &without_pinned_tag(reference);
    let parsed = Reference::parse(reference)
        .map_err(|e| Error::config("image-auth", format!("bad reference: {}", e.reason)))?;
    let want = parsed
        .digest
        .clone()
        .or_else(|| parsed.tag.clone())
        .unwrap_or_else(|| "latest".to_string());
    let config = crate::SmolSettings::load()?.images;
    let host = crate::registry::extract_registry(reference);
    let client = registry_client(&host, &config, auth);
    let repo = repo_for(&host, &parsed);
    let digest = client
        .head_manifest_digest(&repo, &want)
        .await
        .map_err(|e| Error::agent("image-auth", e.to_string()))?;
    Ok((digest, client.is_anonymous()))
}

/// The config and ordered layers of the platform image the caller can pull.
/// This identifies the bytes the guest actually stores even when a tag moves
/// during a seed build or a registry mirror serves different content.
pub async fn authorized_image_content(
    reference: &str,
    auth: &PullAuth,
) -> Result<(String, Vec<String>)> {
    let (_, _, bytes) = resolve_manifest(reference, auth, None).await?;
    let manifest: ManifestOutline =
        serde_json::from_slice(&bytes).map_err(|e| Error::agent("image-auth", e.to_string()))?;
    let config = manifest
        .config
        .and_then(|config| config.digest)
        .ok_or_else(|| Error::agent("image-auth", "manifest lacks config digest"))?;
    let layers = manifest
        .layers
        .ok_or_else(|| Error::agent("image-auth", "manifest lacks layers"))?
        .into_iter()
        .map(|layer| layer.digest)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::agent("image-auth", "manifest layer lacks digest"))?;
    Ok((config, layers))
}

/// The image's default command, resolved without pulling its layers.
///
/// The `--oci-cache` run path needs the image's declared ENTRYPOINT/CMD to run
/// it as a workload, but must not re-pull the image on a cache hit. Fetching the
/// manifest and config blob is a few hundred bytes over the same authorized
/// round-trip that resolves the digest — never the layer pull the cache avoids.
#[derive(Debug, Clone, Default)]
pub struct ImageRunConfig {
    /// Manifest digest — the content address callers key their cache on.
    pub digest: String,
    /// The image's ENTRYPOINT; empty when the image declares none.
    pub entrypoint: Vec<String>,
    /// The image's CMD; empty when the image declares none.
    pub cmd: Vec<String>,
}

/// Resolve `reference`'s digest AND its declared ENTRYPOINT/CMD, authorized with
/// `auth`. Same authorization gate as [`authorized_digest`] — the registry
/// authorizes the pull during manifest resolution — plus one small config-blob
/// fetch. No image layers are pulled.
pub async fn authorized_image_config(reference: &str, auth: &PullAuth) -> Result<ImageRunConfig> {
    let (client, repo, manifest_bytes) = resolve_manifest(reference, auth, None).await?;
    let digest = manifest_digest(&manifest_bytes);
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::agent("parse image manifest", e.to_string()))?;
    let config_bytes = client
        .pull_blob(&repo, &manifest.config.digest)
        .await
        .map_err(|e| Error::agent("fetch image config", e.to_string()))?;
    let blob: OciImageConfigBlob = serde_json::from_slice(&config_bytes)
        .map_err(|e| Error::agent("parse image config", e.to_string()))?;
    Ok(ImageRunConfig {
        digest,
        entrypoint: blob.config.entrypoint.unwrap_or_default(),
        cmd: blob.config.cmd.unwrap_or_default(),
    })
}

/// An image's identity and full config, as a container engine reports it.
#[derive(Debug, Clone)]
pub struct ImageMetadata {
    /// Digest of the original registry manifest or multi-platform index.
    pub reference_digest: String,
    /// Digest of the resolved single-platform manifest.
    pub manifest_digest: String,
    /// Digest of the config blob: the image id.
    pub config_digest: String,
    /// The whole config blob (`architecture`, `os`, `config`, `rootfs`,
    /// `history`, ...).
    pub config: serde_json::Value,
    /// Sum of the compressed layer sizes.
    pub compressed_size: u64,
}

/// Resolve `reference` (for `oci_platform`, or this host's platform) and
/// fetch its config blob, authorized with `auth`. Same authorization as
/// [`authorized_digest`]; no image layers are pulled.
pub async fn authorized_image_metadata(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
) -> Result<ImageMetadata> {
    let (client, repo, manifest_bytes, reference_digest) =
        resolve_manifest_with_reference_digest(reference, auth, oci_platform).await?;
    let manifest_digest = manifest_digest(&manifest_bytes);
    let manifest: ManifestOutline = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::agent("parse image manifest", e.to_string()))?;
    let config_digest = manifest
        .config
        .and_then(|config| config.digest)
        .ok_or_else(|| Error::agent("parse image manifest", "manifest has no config"))?;
    let compressed_size = manifest
        .layers
        .map(|layers| layers.iter().map(|l| l.size.unwrap_or(0)).sum())
        .unwrap_or(0);
    let config_bytes = client
        .pull_blob(&repo, &config_digest)
        .await
        .map_err(|e| Error::agent("fetch image config", e.to_string()))?;
    if manifest_digest_matches(&config_bytes, &config_digest).is_err() {
        return Err(Error::agent(
            "fetch image config",
            format!("config blob does not match {config_digest}"),
        ));
    }
    let config = serde_json::from_slice(&config_bytes)
        .map_err(|e| Error::agent("parse image config", e.to_string()))?;
    Ok(ImageMetadata {
        reference_digest,
        manifest_digest,
        config_digest,
        config,
        compressed_size,
    })
}

fn manifest_digest_matches(bytes: &[u8], digest: &str) -> std::result::Result<(), ()> {
    if manifest_digest(bytes) == digest {
        Ok(())
    } else {
        Err(())
    }
}

/// Resolve `reference` to its platform manifest and return the summed
/// `layers[].size` — the image's total COMPRESSED footprint, authorized with
/// `auth`. `oci_platform` selects the index entry the way the guest's pull
/// would (`None` = this host's architecture, matching `authorized_digest`).
///
/// Callers use this to provision for an image BEFORE it is pulled: the
/// manifest is the only pre-pull bound on how much data the pull will write.
/// The returned bytes are compressed; extraction inflates them.
pub async fn image_compressed_size(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
) -> Result<u64> {
    let (_client, _repo, manifest_bytes) = resolve_manifest(reference, auth, oci_platform).await?;
    let manifest: ManifestOutline = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::agent("image-size", format!("bad manifest JSON: {e}")))?;
    let layers = manifest.layers.ok_or_else(|| {
        Error::agent(
            "image-size",
            "resolved manifest has no layers array".to_string(),
        )
    })?;
    Ok(layers.iter().map(|l| l.size.unwrap_or(0)).sum())
}

/// What the host reads from an image manifest before a pull: the config
/// digest and the layers' digests and sizes, all optional so an OCI or Docker
/// v2 manifest of any shape parses. Not `serde_json::Value`: the registry
/// chooses the document, and a tree of every value in one costs a hundred
/// times its size. Fields not named here are skipped without being built.
#[derive(Deserialize)]
struct ManifestOutline {
    config: Option<ManifestConfigOutline>,
    layers: Option<Vec<ManifestLayerOutline>>,
}

#[derive(Deserialize)]
struct ManifestConfigOutline {
    digest: Option<String>,
}

#[derive(Deserialize)]
struct ManifestLayerOutline {
    digest: Option<String>,
    size: Option<u64>,
}

fn manifest_digest(manifest_bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(manifest_bytes)))
}

/// The winning registry client, its repo path, and the resolved (single-
/// platform) manifest bytes for `reference`. Shared by [`authorized_digest`],
/// [`authorized_image_config`] and [`image_compressed_size`] so all authorize
/// identically and so the config fetch reuses the same client/repo that
/// resolved the manifest. `oci_platform` selects an index entry; `None` is this
/// host's architecture.
async fn resolve_manifest(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
) -> Result<(RegistryClient, String, Vec<u8>)> {
    let (client, repo, bytes, _) =
        resolve_manifest_with_reference_digest(reference, auth, oci_platform).await?;
    Ok((client, repo, bytes))
}

async fn resolve_manifest_with_reference_digest(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
) -> Result<(RegistryClient, String, Vec<u8>, String)> {
    let reference = &without_pinned_tag(reference);
    let parsed = Reference::parse(reference)
        .map_err(|e| Error::config("image-auth", format!("bad reference: {}", e.reason)))?;
    let want = parsed
        .digest
        .clone()
        .or_else(|| parsed.tag.clone())
        .unwrap_or_else(|| "latest".to_string());
    // OCI-image credentials live under `images` (docker.io/ghcr/...), the same
    // config the in-guest pull consults.
    let config = crate::SmolSettings::load()?.images;

    // Ask the reference's own registry, as the in-guest pull does. Not
    // `registry_pull_hosts`: that is an egress allow-list of DNS apexes (Docker
    // Hub's includes its `docker.com` blob CDN, whose website answers any path
    // with a 200 page), and querying it masked the real 401/404/429.
    let host = crate::registry::extract_registry(reference);
    let client = registry_client(&host, &config, auth);
    let repo = repo_for(&host, &parsed);
    let platform = oci_platform
        .map(smolvm_registry::OciPlatform::parse)
        .unwrap_or_else(|| smolvm_registry::OciPlatform {
            os: "linux".into(),
            architecture: smolvm_registry::OciPlatform::current().architecture,
            variant: None,
        });
    let (manifest_bytes, reference_digest) = client
        .get_manifest_resolved_with_reference_digest(&repo, &want, &platform)
        .await
        .map_err(|e| Error::agent("image-auth", e.to_string()))?;
    // A manifest is a JSON object. Anything else is not from a registry, and
    // must not be hashed into a digest or trusted as one. Checked without
    // building the document, which is as large as the registry made it.
    let mut document = serde_json::Deserializer::from_slice(&manifest_bytes);
    if document.deserialize_map(IgnoredAny).is_err() || document.end().is_err() {
        return Err(Error::agent(
            "image-auth",
            format!("{host} did not return an image manifest for {reference}"),
        ));
    }
    Ok((client, repo, manifest_bytes, reference_digest))
}

/// A registry image the host fetched: the `local:` reference it boots from and
/// the manifest digest that was fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedImage {
    /// The `local:<hash>` reference the machine boots from.
    pub local: String,
    /// The manifest digest of the image that was fetched.
    pub digest: String,
}

/// Fetch `reference` on the HOST into a `docker save` archive and stage it in
/// the local image cache, returning the `local:<hash>` reference to boot from
/// and the manifest digest that was fetched.
///
/// This is how a machine with no network gets a registry image: the guest
/// would pull it itself, but it has no network to pull with. The archive is
/// what `--image ./saved.tar` would have produced, so the guest flattens it
/// offline exactly as it does a user's own `docker save`.
///
/// Authorization is the registry's, with `auth`, on every call, as for the
/// guest's own pull. Every blob is checked against its manifest digest and
/// size before anything is staged. A repeat fetch of the same image from the
/// same registry and repository reuses the staged archive.
pub async fn fetch_image_archive(reference: &str, auth: &PullAuth) -> Result<FetchedImage> {
    fetch_image_archive_for_platform(reference, auth, None).await
}

/// [`fetch_image_archive`] for the OCI platform the guest runs, when it is
/// not the host's (`--oci-platform`, or Rosetta's `linux/amd64`).
pub async fn fetch_image_archive_for_platform(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
) -> Result<FetchedImage> {
    fetch_image_archive_with_download_notice(reference, auth, oci_platform, || {}).await
}

/// Like [`fetch_image_archive_for_platform`], but notify the caller before
/// downloading image blobs. A staged archive is reused without notice.
pub async fn fetch_image_archive_with_download_notice(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
    on_download: fn(),
) -> Result<FetchedImage> {
    fetch_archive(reference, auth, oci_platform, on_download, false).await
}

/// Like [`fetch_image_archive`], but an image `auth` resolved at most
/// `digest_ttl` seconds ago and whose archive is still staged is reused with no
/// registry contact (see [`crate::image_seed::set_digest_ttl`]).
pub async fn fetch_image_archive_within(
    reference: &str,
    auth: &PullAuth,
    digest_ttl: Option<u64>,
    on_download: fn(),
) -> Result<FetchedImage> {
    if let Some(digest) = digest_cache::fresh(Resolved::HostFetch, reference, auth, digest_ttl) {
        let unpinned = without_pinned_tag(reference);
        if let Ok(parsed) = Reference::parse(&unpinned) {
            let host = crate::registry::extract_registry(&unpinned);
            let key = fetched_key(&host, &repo_for(&host, &parsed), &digest);
            if let Some(local) = crate::data::image_source::fetched_archive(&key) {
                return Ok(FetchedImage { local, digest });
            }
        }
    }
    let fetched =
        fetch_image_archive_with_download_notice(reference, auth, None, on_download).await?;
    digest_cache::remember(
        Resolved::HostFetch,
        reference,
        auth,
        digest_ttl,
        &fetched.digest,
    );
    Ok(fetched)
}

#[cfg(unix)]
pub(crate) async fn fetch_engine_archive(reference: &str, auth: &PullAuth) -> Result<FetchedImage> {
    fetch_archive(reference, auth, None, || {}, true).await
}

pub(crate) fn verify_image_layers(
    config: &serde_json::Value,
    layers: &[std::path::PathBuf],
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let invalid = || Error::new(ErrorKind::InvalidData, "invalid image layer DiffIDs");
    let ids = config["rootfs"]["diff_ids"]
        .as_array()
        .filter(|ids| ids.len() == layers.len())
        .ok_or_else(invalid)?;
    for (file, id) in layers.iter().zip(ids) {
        let input = std::io::BufReader::new(std::fs::File::open(file)?);
        smolvm_oci_layer::verify_layer(input, id.as_str().ok_or_else(invalid)?, None)?;
    }
    Ok(())
}

async fn fetch_archive(
    reference: &str,
    auth: &PullAuth,
    oci_platform: Option<&str>,
    on_download: fn(),
    verify: bool,
) -> Result<FetchedImage> {
    let (client, repo, manifest_bytes) = resolve_manifest(reference, auth, oci_platform)
        .await
        .map_err(|error| match &error {
            // Say what the guest's own pull says for a reference that does not
            // exist, so callers tell a typo (never retryable) from a fault.
            Error::Agent { reason, .. }
                if reason.contains("registry returned 404")
                    || reason.contains("blob not found")
                    || reason.contains("MANIFEST_UNKNOWN")
                    || reason.contains("NAME_UNKNOWN") =>
            {
                Error::agent_not_found(
                    "fetch image",
                    format!("image not found in the registry: {reference}"),
                )
            }
            _ => error,
        })?;
    let digest = manifest_digest(&manifest_bytes);
    let key = fetched_key(
        &crate::registry::extract_registry(reference),
        &repo,
        &digest,
    );
    // Engine image IDs identify the config. Older staged archives did
    // not prove that their layers match it.
    let key = if verify {
        hex::encode(Sha256::digest(format!("diffids-v1:{key}")))
    } else {
        key
    };
    if let Some(local) = crate::data::image_source::fetched_archive(&key) {
        return Ok(FetchedImage { local, digest });
    }
    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::agent("fetch image", format!("parse manifest: {e}")))?;
    let total = declared_total(&manifest);
    let limit = crate::data::image_source::max_archive_bytes();
    if total > limit {
        return Err(Error::config(
            "fetch image",
            format!("{reference} is {total} bytes, over the {limit}-byte image limit"),
        ));
    }

    let staging = crate::data::image_source::archive_staging_dir()?;
    on_download();
    // A manifest may name one layer twice (the 32-byte empty layer, often).
    // Each digest is one file in staging, so fetch it once: two downloads
    // of the same digest would truncate and write the same path at once.
    let mut seen = std::collections::HashSet::new();
    let blobs = std::iter::once(&manifest.config)
        .chain(manifest.layers.iter())
        .filter(|blob| seen.insert(blob.digest.clone()));
    // A bounded number at a time: the registry writes the manifest, and one
    // listing thousands of layers it never answers would otherwise open a
    // connection per layer at once and run serve out of file descriptors.
    {
        use futures_util::{StreamExt, TryStreamExt};
        let downloads: Vec<_> = blobs
            .map(|blob| download_blob(&client, &repo, blob, staging.path().join(blob_file(blob))))
            .collect();
        futures_util::stream::iter(downloads)
            .buffer_unordered(MAX_CONCURRENT_BLOB_DOWNLOADS)
            .try_collect::<Vec<_>>()
            .await?;
    }

    let dir = staging.path().to_path_buf();
    let OciManifest { config, layers, .. } = manifest;
    let mtime = archive_mtime_for(&digest);
    let fetch_started = std::time::SystemTime::now();
    let local = tokio::task::spawn_blocking(move || -> Result<String> {
        let archive = dir.join("image.tar");
        if verify {
            let bytes = std::fs::read(dir.join(blob_file(&config)))
                .map_err(|e| Error::agent("read image config", e.to_string()))?;
            let json = serde_json::from_slice(&bytes)
                .map_err(|e| Error::agent("parse image config", e.to_string()))?;
            let paths = layers
                .iter()
                .map(|blob| dir.join(blob_file(blob)))
                .collect::<Vec<_>>();
            verify_image_layers(&json, &paths)
                .map_err(|e| Error::agent("verify image layers", e.to_string()))?;
        }
        write_save_archive(&dir, &archive, &config, &layers)?;
        match crate::data::image_source::resolve(crate::data::image_source::ImageSource::Archive(
            crate::data::image_source::ArchiveInput::File(archive),
        ))? {
            crate::data::image_source::ResolvedImage::Local { reference, .. } => {
                // The guest keys its flattened copy on the archive's size and
                // time, so the same image gets the same time on every host: a
                // checkpoint then restores onto a fresh fetch without a copy.
                // Only an archive this fetch staged gets it. One already cached
                // is shared read-only into running machines, and changing its
                // time (a second manifest for the same layers names a different
                // time) makes every one of their guests discard and rebuild its
                // image under a mounted container.
                if let Some(staged) = crate::data::image_source::archive_file_for_ref(&reference) {
                    if staged_by_this_fetch(&staged, fetch_started) {
                        crate::data::image_source::set_archive_mtime(&staged, mtime)?;
                    }
                }
                Ok(reference)
            }
            crate::data::image_source::ResolvedImage::Registry(_) => {
                unreachable!("an archive resolves to a local reference")
            }
        }
    })
    .await
    .map_err(|e| Error::agent("fetch image", e.to_string()))??;
    crate::data::image_source::record_fetched_archive(&key, &local)?;
    drop(staging);
    Ok(FetchedImage { local, digest })
}

/// The index key of a fetched image: the registry and repository that
/// authorized it, and its manifest digest.
fn fetched_key(host: &str, repo: &str, digest: &str) -> String {
    hex::encode(Sha256::digest(format!("{host}/{repo}@{digest}")))
}

/// The modification time a fetched archive is given: derived from its manifest
/// digest, so the same image gets the same time on every host and another
/// image almost never shares it.
fn archive_mtime_for(digest: &str) -> u64 {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    // 31 bits keeps the time well inside every platform's file-time range.
    u64::from_str_radix(hex.get(..8).unwrap_or("0"), 16).unwrap_or(0) & 0x7fff_ffff
}

/// Fetch the image a checkpoint's machine booted from a host-fetched archive,
/// for a restore. Unlike [`fetch_image_archive`], a digest-pinned reference
/// this host already fetched is reused after a manifest HEAD (which the
/// registry authorizes for `auth` like a pull, without counting it as one),
/// so restoring many copies does not download the manifest again for each.
pub async fn fetch_checkpoint_image(reference: &str, auth: &PullAuth) -> Result<FetchedImage> {
    let unpinned = without_pinned_tag(reference);
    if let Ok(parsed) = Reference::parse(&unpinned) {
        if let Some(digest) = parsed.digest.clone() {
            let host = crate::registry::extract_registry(&unpinned);
            let key = fetched_key(&host, &repo_for(&host, &parsed), &digest);
            if let Some(local) = crate::data::image_source::fetched_archive(&key) {
                let authorized = authorized_reference_digest(reference, auth).await?;
                if authorized == digest {
                    return Ok(FetchedImage { local, digest });
                }
            }
        }
    }
    fetch_image_archive(reference, auth).await
}

/// The config digest a `docker save` archive's `manifest.json` names.
pub fn archive_config_digest(archive: &std::path::Path) -> Result<String> {
    let fail = |message: String| {
        Error::agent(
            "read image archive",
            format!("{}: {message}", archive.display()),
        )
    };
    let mut tar = tar::Archive::new(std::fs::File::open(archive)?);
    for entry in tar.entries().map_err(|e| fail(e.to_string()))? {
        let mut entry = entry.map_err(|e| fail(e.to_string()))?;
        if entry.path().map_err(|e| fail(e.to_string()))?.as_os_str() != "manifest.json" {
            continue;
        }
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut body)?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| fail(e.to_string()))?;
        let config = manifest[0]["Config"]
            .as_str()
            .ok_or_else(|| fail("manifest.json names no config".to_string()))?;
        // `sha256-<hex>` as written by this host's fetch, or a `docker save`
        // path such as `blobs/sha256/<hex>` / `<hex>.json`.
        let name = config.rsplit('/').next().unwrap_or(config);
        let name = name.strip_suffix(".json").unwrap_or(name);
        let hex = name.strip_prefix("sha256-").unwrap_or(name);
        return Ok(format!("sha256:{hex}"));
    }
    Err(fail("no manifest.json".to_string()))
}

/// The local reference `record` should boot from when its registry image must
/// be fetched on the host (see [`crate::config::VmRecord::image_needs_host_fetch`]),
/// or `None` when the guest pulls it as usual. For the synchronous start
/// paths; the caller persists the pin with
/// [`crate::config::VmRecord::pin_host_fetched_image`].
pub fn host_fetch_for(
    record: &crate::config::VmRecord,
    auth: &PullAuth,
    digest_ttl: Option<u64>,
) -> Result<Option<FetchedImage>> {
    host_fetch_with_download_notice(record, auth, digest_ttl, || {})
}

fn host_fetch_with_download_notice(
    record: &crate::config::VmRecord,
    auth: &PullAuth,
    digest_ttl: Option<u64>,
    on_download: fn(),
) -> Result<Option<FetchedImage>> {
    if !record.image_needs_host_fetch() {
        return Ok(None);
    }
    let Some(image) = record.image.as_deref() else {
        return Ok(None);
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::agent("fetch image", e.to_string()))?;
    rt.block_on(fetch_image_archive_within(
        image,
        auth,
        digest_ttl,
        on_download,
    ))
    .map(Some)
}

/// [`host_fetch_for`], then persist the pin on `name`'s record so this and every
/// later start boot the same bytes. Returns the record to launch.
pub fn pin_for_start(
    db: &crate::db::SmolvmDb,
    name: &str,
    record: crate::config::VmRecord,
    auth: &PullAuth,
    digest_ttl: Option<u64>,
) -> Result<crate::config::VmRecord> {
    pin_for_start_with_download_notice(db, name, record, auth, digest_ttl, || {})
}

/// Like [`pin_for_start`], but notify the caller before downloading image blobs.
pub fn pin_for_start_with_download_notice(
    db: &crate::db::SmolvmDb,
    name: &str,
    record: crate::config::VmRecord,
    auth: &PullAuth,
    digest_ttl: Option<u64>,
    on_download: fn(),
) -> Result<crate::config::VmRecord> {
    let review = crate::db::launch_admission::LaunchReview::from_record(&record)?;
    review.validate(db)?;
    let Some(fetched) = host_fetch_with_download_notice(&record, auth, digest_ttl, on_download)?
    else {
        return Ok(record);
    };
    db.update_reviewed_vm_durable(&review, name, |r| {
        r.pin_host_fetched_image(fetched.local.clone(), fetched.digest.clone())
    })?
    .ok_or_else(|| Error::vm_not_found(name))
}

/// The file a blob is written to in a staged archive: its digest, which the
/// archive's `manifest.json` names.
fn blob_file(blob: &smolvm_registry::OciDescriptor) -> String {
    blob.digest.replace(':', "-")
}

/// Stream one blob to `dest`, refusing it unless it is exactly the bytes the
/// manifest names.
async fn download_blob(
    client: &RegistryClient,
    repo: &str,
    blob: &smolvm_registry::OciDescriptor,
    dest: std::path::PathBuf,
) -> Result<()> {
    download_blob_paced(client, repo, blob, dest, StallGuard::new).await
}

/// [`download_blob`], held to the pace of the guard `pace` makes once the
/// registry has answered: a start waits on this download, and a registry that
/// trickles a layer must not decide for how long.
async fn download_blob_paced(
    client: &RegistryClient,
    repo: &str,
    blob: &smolvm_registry::OciDescriptor,
    dest: std::path::PathBuf,
    pace: impl FnOnce() -> StallGuard,
) -> Result<()> {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let fail = |message: String| Error::agent("fetch image", message);
    let mut stream = client
        .pull_blob_stream(repo, &blob.digest)
        .await
        .map_err(|e| fail(format!("{}: {e}", blob.digest)))?;
    let mut file = tokio::fs::File::create(&dest).await?;
    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    let mut stall = pace();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| fail(format!("{}: {e}", blob.digest)))?;
        stall
            .note(chunk.len(), &blob.digest, blob.size)
            .map_err(|e| fail(e.to_string()))?;
        written += chunk.len() as u64;
        if written > blob.size {
            return Err(fail(format!(
                "{} is larger than the {} bytes its manifest declares",
                blob.digest, blob.size
            )));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    let got = format!("sha256:{}", hex::encode(hasher.finalize()));
    if got != blob.digest || written != blob.size {
        return Err(fail(format!(
            "{} arrived as {got} ({written} bytes); refusing it",
            blob.digest
        )));
    }
    Ok(())
}

/// Write the blobs downloaded into `dir` as a `docker save` archive at
/// `archive`: a `manifest.json` naming the config and the layers in order,
/// beside the blobs themselves. This is the format the guest's `crane export`
/// flattens and its config recovery reads.
fn write_save_archive(
    dir: &std::path::Path,
    archive: &std::path::Path,
    config: &smolvm_registry::OciDescriptor,
    layers: &[smolvm_registry::OciDescriptor],
) -> Result<()> {
    let manifest = serde_json::json!([{
        "Config": blob_file(config),
        "RepoTags": [],
        "Layers": layers.iter().map(blob_file).collect::<Vec<_>>(),
    }]);
    let manifest =
        serde_json::to_vec(&manifest).map_err(|e| Error::agent("fetch image", e.to_string()))?;
    let mut tar = tar::Builder::new(std::fs::File::create(archive)?);
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "manifest.json", manifest.as_slice())?;
    let mut archived = std::collections::HashSet::new();
    for blob in std::iter::once(config).chain(layers) {
        let name = blob_file(blob);
        // A layer the manifest names twice goes in once: `manifest.json`
        // points at the same file for both positions, and the loose copy is
        // gone after the first pass.
        if !archived.insert(name.clone()) {
            continue;
        }
        // Fixed metadata, so the same image makes the same archive bytes on
        // every host rather than carrying this download's time and owner.
        let file = std::fs::File::open(dir.join(&name))?;
        let mut header = tar::Header::new_gnu();
        header.set_size(file.metadata()?.len());
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, &name, file)?;
        // The archive now holds the blob; drop the loose copy as we go so
        // staging peaks near one image's size, not two.
        std::fs::remove_file(dir.join(&name))?;
    }
    tar.into_inner()?.sync_all()?;
    Ok(())
}

/// `reference` without its tag when a digest also pins it (`alpine:3.21@sha256:…`
/// → `alpine@sha256:…`). The digest decides the content, as it does for Docker
/// and `crane`; the tag is only a label, and the parser takes one or the other.
fn without_pinned_tag(reference: &str) -> String {
    let Some((name, digest)) = reference.split_once('@') else {
        return reference.to_string();
    };
    let tag_at = name
        .rfind(':')
        .filter(|at| name.rfind('/').is_none_or(|slash| *at > slash));
    match tag_at {
        Some(at) => format!("{}@{digest}", &name[..at]),
        None => reference.to_string(),
    }
}

/// The slice of an OCI image config blob the run path needs: its default
/// command. OCI/Docker spell these fields `Entrypoint`/`Cmd` (PascalCase), and
/// either may be absent.
#[derive(Deserialize)]
struct OciImageConfigBlob {
    #[serde(default)]
    config: OciImageConfigInner,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct OciImageConfigInner {
    #[serde(default)]
    entrypoint: Option<Vec<String>>,
    #[serde(default)]
    cmd: Option<Vec<String>>,
}

/// The repository path for a reference against a candidate `host`. Docker Hub
/// official images (no namespace) live under the implicit `library/` namespace,
/// so a bare `alpine` becomes `library/alpine` — without which the pull-scope is
/// wrong and the registry answers 401.
fn repo_for(host: &str, r: &Reference) -> String {
    let docker_hub = matches!(
        host,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    );
    match &r.namespace {
        Some(ns) => format!("{}/{}", ns, r.name),
        None if docker_hub => format!("library/{}", r.name),
        None => r.name.clone(),
    }
}

/// Whether `staged` was written by the fetch that started at `started`. A
/// freshly staged archive has a write time from this fetch; one already cached
/// carries the canonical time it was given when first staged, a value derived
/// from a digest and nowhere near the present.
fn staged_by_this_fetch(staged: &std::path::Path, started: std::time::SystemTime) -> bool {
    let since = started
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or(std::time::UNIX_EPOCH);
    std::fs::metadata(staged)
        .and_then(|m| m.modified())
        .is_ok_and(|written| written >= since)
}

/// Blobs of one image fetched at once.
const MAX_CONCURRENT_BLOB_DOWNLOADS: usize = 8;

/// The image's size as its manifest declares it: the config plus every layer.
/// The sizes are the registry's to declare: summed unchecked, two layers of
/// 2^63 bytes wrap to 0 and pass the image limit. An overflowing sum is as far
/// over the limit as a sum can be.
fn declared_total(manifest: &OciManifest) -> u64 {
    manifest
        .layers
        .iter()
        .try_fold(manifest.config.size, |sum, layer| {
            sum.checked_add(layer.size)
        })
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #[test]
    fn image_config_binds_layer_order_and_count() {
        use sha2::{Digest, Sha256};
        let root = tempfile::tempdir().unwrap();
        let files = [root.path().join("a"), root.path().join("b")];
        for (file, bytes) in files.iter().zip(["one", "two"]) {
            std::fs::write(file, bytes).unwrap();
        }
        let ids = ["one", "two"].map(|v| format!("sha256:{:x}", Sha256::digest(v)));
        let config = serde_json::json!({"rootfs":{"diff_ids":ids}});
        super::verify_image_layers(&config, &files).unwrap();
        assert!(super::verify_image_layers(&config, &files[..1]).is_err());
        std::fs::write(&files[0], "two").unwrap();
        assert!(super::verify_image_layers(&config, &files).is_err());
    }
    /// An archive already cached keeps its time when another fetch resolves
    /// to it; only one staged now is given the canonical time.
    #[test]
    fn only_a_freshly_staged_archive_is_retimed() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("image.tar");
        std::fs::write(&archive, b"x").unwrap();
        let started = std::time::SystemTime::now();
        assert!(
            super::staged_by_this_fetch(&archive, started),
            "just written"
        );
        crate::data::image_source::set_archive_mtime(&archive, 1_234_567).unwrap();
        assert!(
            !super::staged_by_this_fetch(&archive, std::time::SystemTime::now()),
            "an archive carrying its canonical time is left alone"
        );
    }

    #[test]
    fn declared_sizes_that_overflow_count_as_the_largest_image() {
        let manifest = |layers: &[u64]| -> OciManifest {
            serde_json::from_value(serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           "digest": format!("sha256:{}", "0".repeat(64)), "size": 37},
                "layers": layers.iter().map(|size| serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{}", "1".repeat(64)), "size": size})).collect::<Vec<_>>()
            }))
            .unwrap()
        };
        assert_eq!(declared_total(&manifest(&[100, 200])), 337);
        // Two layers of 2^63 wrapped to 0 and passed the 8 GiB check.
        assert_eq!(declared_total(&manifest(&[1 << 63, 1 << 63])), u64::MAX);
        assert_eq!(declared_total(&manifest(&[u64::MAX - 36])), u64::MAX);
        assert!(
            declared_total(&manifest(&[1 << 63, 1 << 63]))
                > crate::data::image_source::max_archive_bytes()
        );
    }
    use super::*;

    fn descriptor(bytes: &[u8]) -> smolvm_registry::OciDescriptor {
        smolvm_registry::OciDescriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            digest: format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
            size: bytes.len() as u64,
        }
    }

    #[test]
    fn a_digest_pinned_reference_drops_its_tag() {
        assert_eq!(
            without_pinned_tag("alpine:3.21@sha256:ab"),
            "alpine@sha256:ab"
        );
        assert_eq!(
            without_pinned_tag("reg.io:5000/org/app:v1@sha256:ab"),
            "reg.io:5000/org/app@sha256:ab"
        );
        // A registry port is not a tag.
        assert_eq!(
            without_pinned_tag("reg.io:5000/app@sha256:ab"),
            "reg.io:5000/app@sha256:ab"
        );
        assert_eq!(without_pinned_tag("alpine:3.21"), "alpine:3.21");
        assert!(Reference::parse(&without_pinned_tag(
            "alpine:3.21@sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507"
        ))
        .is_ok());
    }

    #[test]
    fn a_fetched_image_is_written_as_a_docker_save_archive() {
        let dir = tempfile::tempdir().unwrap();
        let config = descriptor(br#"{"architecture":"arm64"}"#);
        let layer = descriptor(b"layer bytes");
        std::fs::write(
            dir.path().join(blob_file(&config)),
            br#"{"architecture":"arm64"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(blob_file(&layer)), b"layer bytes").unwrap();
        let archive = dir.path().join("image.tar");
        write_save_archive(dir.path(), &archive, &config, std::slice::from_ref(&layer)).unwrap();

        let mut entries = std::collections::HashMap::new();
        for entry in tar::Archive::new(std::fs::File::open(&archive).unwrap())
            .entries()
            .unwrap()
        {
            let mut entry = entry.unwrap();
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut body).unwrap();
            entries.insert(name, body);
        }
        // What the guest's config recovery and `crane export` read.
        let manifest: serde_json::Value =
            serde_json::from_slice(&entries["manifest.json"]).unwrap();
        assert_eq!(manifest[0]["Config"], blob_file(&config));
        assert_eq!(manifest[0]["Layers"][0], blob_file(&layer));
        assert_eq!(entries[&blob_file(&layer)], b"layer bytes");
        assert!(
            !dir.path().join(blob_file(&layer)).exists(),
            "loose blobs are dropped once archived"
        );
    }

    /// `ghcr.io/tobi/wrap:desktop` names the empty layer twice; the archive
    /// holds it once and `manifest.json` lists it at both positions (issue #2024).
    #[test]
    fn a_layer_the_manifest_names_twice_is_archived_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = descriptor(br#"{"architecture":"amd64"}"#);
        let empty = descriptor(b"empty layer");
        let other = descriptor(b"other layer");
        std::fs::write(
            dir.path().join(blob_file(&config)),
            br#"{"architecture":"amd64"}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(blob_file(&empty)), b"empty layer").unwrap();
        std::fs::write(dir.path().join(blob_file(&other)), b"other layer").unwrap();
        let archive = dir.path().join("image.tar");
        write_save_archive(
            dir.path(),
            &archive,
            &config,
            &[
                descriptor(b"empty layer"),
                descriptor(b"other layer"),
                descriptor(b"empty layer"),
            ],
        )
        .unwrap();

        // one entry per distinct file, each name once
        let mut names = Vec::new();
        for entry in tar::Archive::new(std::fs::File::open(&archive).unwrap())
            .entries()
            .unwrap()
        {
            let entry = entry.unwrap();
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            if name == "manifest.json" {
                let manifest: serde_json::Value = serde_json::from_reader(entry).unwrap();
                let layers = manifest[0]["Layers"].as_array().unwrap();
                assert_eq!(layers.len(), 3);
                assert_eq!(layers[0], blob_file(&empty));
                assert_eq!(layers[2], blob_file(&empty));
            }
            names.push(name);
        }
        names.sort();
        let mut expected = vec![
            blob_file(&config),
            blob_file(&empty),
            blob_file(&other),
            "manifest.json".to_string(),
        ];
        expected.sort();
        assert_eq!(names, expected);
    }

    #[test]
    fn a_fetched_archive_is_the_same_bytes_on_every_host() {
        let config = descriptor(br#"{"architecture":"amd64"}"#);
        let layer = descriptor(b"layer bytes");
        let build = || {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(blob_file(&config)),
                br#"{"architecture":"amd64"}"#,
            )
            .unwrap();
            std::fs::write(dir.path().join(blob_file(&layer)), b"layer bytes").unwrap();
            let archive = dir.path().join("image.tar");
            write_save_archive(dir.path(), &archive, &config, std::slice::from_ref(&layer))
                .unwrap();
            (dir, archive)
        };
        let (_first_dir, first) = build();
        // Another download lands with another time.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (_second_dir, second) = build();
        assert_eq!(
            std::fs::read(&first).unwrap(),
            std::fs::read(&second).unwrap()
        );
        assert_eq!(archive_config_digest(&first).unwrap(), config.digest);
    }

    #[test]
    fn a_fetched_archives_time_follows_its_digest() {
        let a = archive_mtime_for(
            "sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507",
        );
        assert_eq!(a, 0xce64758a & 0x7fff_ffff);
        assert_eq!(a, archive_mtime_for("sha256:ce64758aff"));
        assert_ne!(a, archive_mtime_for("sha256:0164758aff"));
    }

    #[test]
    fn a_save_archives_config_digest_is_read_from_its_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("save.tar");
        let mut tar = tar::Builder::new(std::fs::File::create(&archive).unwrap());
        let manifest = br#"[{"Config":"blobs/sha256/abcd","Layers":[]}]"#;
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "manifest.json", &manifest[..])
            .unwrap();
        tar.into_inner().unwrap();
        assert_eq!(archive_config_digest(&archive).unwrap(), "sha256:abcd");
    }

    #[test]
    fn a_blob_that_is_not_what_the_manifest_names_is_refused() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            let wanted = descriptor(b"the real layer");
            Mock::given(method("GET"))
                .and(path(format!("/v2/library/x/blobs/{}", wanted.digest)))
                .respond_with(
                    ResponseTemplate::new(200).set_body_bytes(b"a substituted layer".to_vec()),
                )
                .mount(&server)
                .await;
            let client = RegistryClient::new(server.uri());
            let dir = tempfile::tempdir().unwrap();
            let error = download_blob(&client, "library/x", &wanted, dir.path().join("blob"))
                .await
                .expect_err("substituted bytes must be refused");
            assert!(error.to_string().contains(&wanted.digest), "{error}");

            Mock::given(method("GET"))
                .and(path(
                    "/v2/library/x/blobs/sha256:".to_string() + &hex::encode(Sha256::digest(b"ok")),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
                .mount(&server)
                .await;
            download_blob(
                &client,
                "library/x",
                &descriptor(b"ok"),
                dir.path().join("ok"),
            )
            .await
            .unwrap();
            assert_eq!(std::fs::read(dir.path().join("ok")).unwrap(), b"ok");
        });
    }

    #[test]
    fn repo_for_maps_docker_hub_and_namespaced_refs() {
        // Docker Hub official image (no namespace) → implicit `library/`.
        let bare = Reference::parse("alpine").unwrap();
        assert_eq!(repo_for("docker.io", &bare), "library/alpine");
        // A namespaced ref keeps its namespace on any host.
        let ns = Reference::parse("ghcr.io/org/tool:v1").unwrap();
        assert_eq!(repo_for("ghcr.io", &ns), "org/tool");
        // A bare name on a non-Docker-Hub host is not `library/`-prefixed.
        assert_eq!(repo_for("ghcr.io", &bare), "alpine");
    }

    #[tokio::test]
    async fn metadata_retains_index_identity_and_platform_config() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let config = br#"{"architecture":"arm64","os":"linux","config":{"Cmd":["true"]}}"#.to_vec();
        let config_digest = manifest_digest(&config);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": {"digest": config_digest, "size": config.len()},
            "layers": [{"size": 123}]
        }))
        .unwrap();
        let child_digest = manifest_digest(&manifest);
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": child_digest,
                "size": manifest.len(),
                "platform": {"os": "linux", "architecture": "arm64"}
            }]
        }))
        .unwrap();
        let index_digest = manifest_digest(&index);
        for (endpoint, body, media_type) in [
            (
                format!("manifests/{index_digest}"),
                index,
                "application/vnd.oci.image.index.v1+json",
            ),
            (
                format!("manifests/{child_digest}"),
                manifest,
                "application/vnd.oci.image.manifest.v1+json",
            ),
            (
                format!("blobs/{config_digest}"),
                config,
                "application/vnd.oci.image.config.v1+json",
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/{endpoint}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", media_type)
                        .set_body_bytes(body),
                )
                .expect(1)
                .mount(&server)
                .await;
        }
        let host = server.uri().strip_prefix("http://").unwrap().to_string();
        let meta = authorized_image_metadata(
            &format!("{host}/app@{index_digest}"),
            &PullAuth::Anonymous,
            Some("linux/arm64"),
        )
        .await
        .unwrap();
        assert_eq!(meta.reference_digest, index_digest);
        assert_eq!(meta.manifest_digest, child_digest);
        assert_eq!(meta.config_digest, config_digest);
        assert_eq!(meta.config["config"]["Cmd"][0], "true");
        assert_eq!(meta.compressed_size, 123);
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    /// Only the config digest and the layers' digests and sizes are read from
    /// a manifest. A field the host does not know is skipped, not built (this
    /// one is nested deeper than `serde_json` builds a value).
    #[tokio::test]
    async fn a_manifest_is_read_past_the_fields_the_host_does_not_know() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let unread = (0..200).fold(serde_json::json!({"": 0}), |v, _| serde_json::json!([v]));
        let digest = |of: &str| format!("sha256:{}", of.repeat(64));
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "padding": unread,
            "config": {"digest": digest("c"), "urls": [unread]},
            "layers": [
                {"digest": digest("1"), "size": 100, "annotations": {"a": unread}},
                {"digest": digest("2"), "size": 23}
            ]
        });
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/app/manifests/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&manifest))
            .mount(&server)
            .await;
        let host = server.uri().strip_prefix("http://").unwrap().to_string();
        let reference = format!("{host}/app:latest");
        assert_eq!(
            authorized_image_content(&reference, &PullAuth::Anonymous)
                .await
                .unwrap(),
            (digest("c"), vec![digest("1"), digest("2")])
        );
        assert_eq!(
            image_compressed_size(&reference, &PullAuth::Anonymous, None)
                .await
                .unwrap(),
            123
        );
    }

    /// THE security property: authorization is the registry's decision, made with
    /// the CALLER's credentials on every call. An unauthorized caller is rejected
    /// even though the image plainly exists and another caller can resolve it.
    #[test]
    fn resolution_requires_authorization() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            let body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0},"layers":[]}"#.to_vec();

            // Authorized bearer → 200 with the manifest.
            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/latest"))
                .and(header("authorization", "Bearer good-token"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/vnd.oci.image.manifest.v1+json")
                        .set_body_bytes(body.clone()),
                )
                .with_priority(1)
                .mount(&server)
                .await;
            // Anyone else → 401 (no challenge header → the client does not retry).
            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/latest"))
                .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
                .with_priority(5)
                .mount(&server)
                .await;

            let host = server.uri().strip_prefix("http://").unwrap().to_string();
            let reference = format!("{host}/myrepo:latest");

            // DENY: an unauthorized caller cannot resolve the image at all.
            let denied = authorized_digest(&reference, &PullAuth::Anonymous).await;
            assert!(denied.is_err(), "unauthorized caller must be rejected");

            // ALLOW: the authorized caller gets the manifest's content digest.
            let digest = authorized_digest(&reference, &PullAuth::Bearer("good-token".into()))
                .await
                .expect("authorized caller should resolve");
            assert_eq!(
                digest,
                format!("sha256:{}", hex::encode(Sha256::digest(&body))),
                "the digest is the content address of the manifest"
            );
            let content = authorized_image_content(
                &reference,
                &PullAuth::Bearer("good-token".into()),
            )
            .await
            .expect("authorized caller should resolve image content");
            assert_eq!(
                content,
                (format!("sha256:{}", "0".repeat(64)), Vec::new())
            );
        });
    }

    /// A host that answers 200 with something other than a manifest, like the
    /// web page Docker Hub's `docker.com` returns for any path, is not a
    /// registry: its body must never become a digest.
    #[test]
    fn non_manifest_response_is_rejected() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/latest"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "text/html")
                        .set_body_string("<!doctype html><title>Docker</title>"),
                )
                .mount(&server)
                .await;
            let host = server.uri().strip_prefix("http://").unwrap().to_string();
            let err = authorized_digest(&format!("{host}/myrepo:latest"), &PullAuth::Anonymous)
                .await
                .expect_err("a web page is not a manifest");
            assert!(
                err.to_string().contains("did not return an image manifest"),
                "{err}"
            );
            // JSON, but not an object: still not a manifest.
            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/list"))
                .respond_with(ResponseTemplate::new(200).set_body_string(r#"[{"layers":[]}]"#))
                .mount(&server)
                .await;
            let err = authorized_digest(&format!("{host}/myrepo:list"), &PullAuth::Anonymous)
                .await
                .expect_err("a JSON array is not a manifest");
            assert!(
                err.to_string().contains("did not return an image manifest"),
                "{err}"
            );
        });
    }

    /// A registry that keeps sending a layer, but hardly any of it, fails the
    /// download instead of holding the start that waits on it.
    #[test]
    fn a_trickled_layer_is_given_up_on() {
        use std::io::{Read, Write};
        use std::time::Duration;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0; 4096]);
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
            while conn.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let blob = smolvm_registry::OciDescriptor {
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            size: 100_000,
        };
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let outcome = rt.block_on(async {
            let client = RegistryClient::new(base);
            let pace = || StallGuard::with(Duration::from_millis(300), 1000);
            let download =
                download_blob_paced(&client, "app", &blob, dir.path().join("layer"), pace);
            tokio::time::timeout(Duration::from_secs(20), download).await
        });
        outcome
            .expect("the download outlived the stall window")
            .expect_err("a trickled layer was accepted");
    }

    /// The registry's own failure reaches the caller: nothing else is asked
    /// that could replace a real "not found" with an unrelated error.
    #[test]
    fn registry_error_is_reported_as_is() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/no-such-tag"))
                .respond_with(ResponseTemplate::new(404))
                .expect(1)
                .mount(&server)
                .await;
            let host = server.uri().strip_prefix("http://").unwrap().to_string();
            let err =
                authorized_digest(&format!("{host}/myrepo:no-such-tag"), &PullAuth::Anonymous)
                    .await
                    .expect_err("a missing tag must fail");
            assert!(err.to_string().contains("myrepo:no-such-tag"), "{err}");
        });
    }

    /// Regression for #1334: `--oci-cache` lost the image's own ENTRYPOINT/CMD
    /// because the bake records `/bin/true`. `authorized_image_config` recovers
    /// them from the image config over the same authorized round-trip, without
    /// pulling layers, so the run path can run the image's command.
    #[test]
    fn image_config_resolves_entrypoint_and_cmd() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;

            // The image config blob, with a real ENTRYPOINT + CMD. pull_blob
            // verifies the blob hashes to the digest the manifest names, so the
            // manifest below must reference this content's actual sha256.
            let config_body =
                br#"{"config":{"Entrypoint":["/usr/local/bin/greet"],"Cmd":["--loud"]}}"#.to_vec();
            let config_digest =
                format!("sha256:{}", hex::encode(Sha256::digest(&config_body)));
            let manifest = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
                config_body.len()
            )
            .into_bytes();

            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/latest"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/vnd.oci.image.manifest.v1+json")
                        .set_body_bytes(manifest.clone()),
                )
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v2/myrepo/blobs/{config_digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(config_body.clone()))
                .mount(&server)
                .await;

            let host = server.uri().strip_prefix("http://").unwrap().to_string();
            let reference = format!("{host}/myrepo:latest");

            let cfg = authorized_image_config(&reference, &PullAuth::Anonymous)
                .await
                .expect("config should resolve");
            assert_eq!(cfg.entrypoint, vec!["/usr/local/bin/greet".to_string()]);
            assert_eq!(cfg.cmd, vec!["--loud".to_string()]);
            assert_eq!(
                cfg.digest,
                format!("sha256:{}", hex::encode(Sha256::digest(&manifest))),
                "digest still tracks the manifest content, as the cache key needs"
            );
        });
    }

    /// An image that declares neither ENTRYPOINT nor CMD yields empty vectors
    /// (not an error), so the run path falls through to its shell/idle default
    /// exactly as the non-cached path does.
    #[test]
    fn image_config_tolerates_missing_command() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let server = MockServer::start().await;
            let config_body = br#"{"config":{}}"#.to_vec();
            let config_digest =
                format!("sha256:{}", hex::encode(Sha256::digest(&config_body)));
            let manifest = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
                config_body.len()
            )
            .into_bytes();

            Mock::given(method("GET"))
                .and(path("/v2/myrepo/manifests/latest"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/vnd.oci.image.manifest.v1+json")
                        .set_body_bytes(manifest),
                )
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/v2/myrepo/blobs/{config_digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(config_body))
                .mount(&server)
                .await;

            let host = server.uri().strip_prefix("http://").unwrap().to_string();
            let reference = format!("{host}/myrepo:latest");

            let cfg = authorized_image_config(&reference, &PullAuth::Anonymous)
                .await
                .expect("config should resolve");
            assert!(cfg.entrypoint.is_empty());
            assert!(cfg.cmd.is_empty());
        });
    }
}

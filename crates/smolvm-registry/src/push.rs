//! Push a `.smolmachine` artifact to an OCI registry.
//!
//! The push flow:
//! 1. Compute SHA256 digest of the sidecar (streamed, no full-file buffer)
//! 2. Parse PackManifest from the footer for the OCI config blob
//! 3. Stream-upload the sidecar as a single OCI layer blob
//! 4. Upload the PackManifest JSON as the OCI config blob
//! 5. Build and PUT the OCI Image Manifest referencing both blobs

use crate::client::RegistryClient;
use crate::{
    OciDescriptor, OciIndex, OciIndexManifest, OciManifest, OciPlatform, RegistryError, Result,
    CONFIG_MEDIA_TYPE, INDEX_MEDIA_TYPE, LAYER_MEDIA_TYPE, MANIFEST_MEDIA_TYPE,
};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::io::AsyncReadExt;

/// Result of a successful push.
#[derive(Debug)]
pub struct PushResult {
    /// Digest of the uploaded sidecar blob.
    pub layer_digest: String,
    /// Size of the sidecar blob in bytes.
    pub layer_size: u64,
    /// Digest of the OCI manifest.
    pub manifest_digest: String,
    /// Host platform this artifact targets (e.g. `linux/amd64`).
    pub platform: String,
    /// The per-platform tag the manifest was also tagged under (e.g.
    /// `latest-linux-amd64`).
    pub platform_tag: String,
}

/// The `os` or `architecture` of a pack's platform as it may appear in the
/// per-platform tag: a plain word such as `linux`, `amd64` or `riscv64`.
fn is_platform_word(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Push a `.smolmachine` sidecar to the registry.
///
/// Uses a two-pass approach: pass 1 computes the SHA256 digest by streaming
/// through the file, pass 2 streams the file to the registry. The OS page
/// cache makes the second read essentially free.
pub async fn push(
    client: &RegistryClient,
    repo: &str,
    reference: &str,
    smolmachine_path: &Path,
) -> Result<PushResult> {
    // 1. Compute SHA256 digest (pass 1: stream through hasher, no full-file buffer).
    let file = tokio::fs::File::open(smolmachine_path).await?;
    let file_meta = file.metadata().await?;
    let layer_size = file_meta.len();

    let mut reader = tokio::io::BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let layer_digest = format!("sha256:{}", hex::encode(hasher.finalize()));

    tracing::info!(
        path = %smolmachine_path.display(),
        size = layer_size,
        digest = %layer_digest,
        "computed sidecar digest"
    );

    // 2. Parse PackManifest from the footer to use as OCI config.
    let manifest = smolvm_pack::read_manifest_from_sidecar(smolmachine_path)?;
    // The platform is the pack's own claim, and its os and architecture are
    // formatted into the per-platform tag's manifest URL, where `..` and `\`
    // would steer the request to another tag or repository. Refuse it before
    // anything is uploaded.
    let platform = OciPlatform::parse(&manifest.platform);
    if !is_platform_word(&platform.os) || !is_platform_word(&platform.architecture) {
        return Err(RegistryError::InvalidManifest(format!(
            "pack platform {:?} is not a plain os/architecture pair",
            manifest.platform
        )));
    }
    let config_json = serde_json::to_vec_pretty(&manifest)?;

    // 3. Upload the sidecar as the layer blob: a SINGLE streamed request first,
    // falling back to uniform chunked PATCHes when that is rejected.
    //
    // Monolithic is preferred because it lets the registry's storage driver
    // choose its own multipart part sizes — historically the safest shape for
    // S3-compatible backends (R2 rejects unequal non-trailing parts). But some
    // stacks cannot take a large blob in one request at all: proxies cap the
    // body (413), and a registry may deadline the body read (zot cuts the
    // connection ~60 s in, so a blob slower than that can never arrive whole).
    // `push_blob_file` handles the fallback; its chunks are uniform with only
    // the final one short, which S3-compatible backends accept.
    tracing::info!("uploading sidecar blob...");
    client
        .push_blob_file(repo, &layer_digest, smolmachine_path)
        .await?;

    // 4. Upload config blob (small, buffered is fine).
    tracing::info!("uploading config blob...");
    let config_digest = client.push_blob(repo, &config_json).await?;
    let config_size = config_json.len() as u64;

    // 5. Build OCI Image Manifest. `artifactType` + annotations make the
    // manifest a well-behaved OCI 1.1 artifact: any generic client (oras,
    // crane) can pull and classify it, while container runtimes still refuse
    // to run it because the layer media type is not an image layer.
    let annotations = std::collections::BTreeMap::from([
        (
            "org.opencontainers.image.title".to_string(),
            format!("{repo}:{reference}"),
        ),
        (
            "com.smolmachines.pack.mode".to_string(),
            format!("{:?}", manifest.mode).to_lowercase(),
        ),
    ]);
    let oci_manifest = OciManifest {
        schema_version: 2,
        media_type: MANIFEST_MEDIA_TYPE.to_string(),
        artifact_type: Some(LAYER_MEDIA_TYPE.to_string()),
        config: OciDescriptor {
            media_type: CONFIG_MEDIA_TYPE.to_string(),
            digest: config_digest,
            size: config_size,
        },
        layers: vec![OciDescriptor {
            media_type: LAYER_MEDIA_TYPE.to_string(),
            digest: layer_digest.clone(),
            size: layer_size,
        }],
        annotations: Some(annotations),
    };

    let manifest_json = serde_json::to_vec_pretty(&oci_manifest)?;
    let manifest_size = manifest_json.len() as u64;
    let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_json)));

    // 6. Store the single-platform manifest content-addressably (by digest), and
    //    also tag it per platform (e.g. `latest-linux-amd64`) so a specific
    //    platform is directly pullable.
    //
    //    Key the index entry on the GUEST platform (`linux/<arch>`), not the
    //    builder's `host_platform`. The `.smolmachine` sidecar is selected on
    //    pull by guest arch (client.rs matches `os == linux && arch == host
    //    arch`); keying on `host_platform` made artifacts built on macOS index
    //    as `darwin/arm64`, which pull could never select. On Linux builders
    //    `platform == host_platform`, so this is a no-op there.
    let platform_tag = format!("{reference}-{}-{}", platform.os, platform.architecture);
    tracing::info!(digest = %manifest_digest, platform = %platform.label(), "uploading manifest...");
    client
        .put_manifest(repo, &manifest_digest, &manifest_json)
        .await?;
    client
        .put_manifest(repo, &platform_tag, &manifest_json)
        .await?;

    // 7. Maintain an image index at `reference` so the tag fans out by platform.
    //    Merge with any existing index (replacing this platform's entry); a
    //    legacy single-manifest tag is replaced by a fresh index.
    let entry = OciIndexManifest {
        media_type: MANIFEST_MEDIA_TYPE.to_string(),
        digest: manifest_digest.clone(),
        size: manifest_size,
        platform: Some(platform.clone()),
    };
    let mut manifests = match client.get_manifest_raw(repo, reference).await {
        Ok((bytes, ct)) if ct.contains(INDEX_MEDIA_TYPE) => {
            serde_json::from_slice::<OciIndex>(&bytes)
                .map(|i| i.manifests)
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };
    manifests.retain(|m| m.platform.as_ref() != Some(&platform));
    manifests.push(entry);
    let index = OciIndex {
        schema_version: 2,
        media_type: INDEX_MEDIA_TYPE.to_string(),
        manifests,
    };
    let index_json = serde_json::to_vec_pretty(&index)?;
    tracing::info!(reference = %reference, platforms = index.manifests.len(), "updating image index...");
    client.put_manifest(repo, reference, &index_json).await?;

    tracing::info!(digest = %manifest_digest, layer_size, "push complete");

    Ok(PushResult {
        layer_digest,
        layer_size,
        manifest_digest,
        platform: platform.label(),
        platform_tag,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use smolvm_pack::{PackManifest, Packer};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A sidecar with no assets whose manifest claims `platform`.
    fn sidecar_with_platform(dir: &Path, platform: &str) -> std::path::PathBuf {
        let manifest = PackManifest::new(
            "docker.io/vendor/tool:1".to_string(),
            "none".to_string(),
            platform.to_string(),
            "linux/amd64".to_string(),
        );
        let sidecar = dir.join("tool.smolmachine");
        Packer::new(manifest).pack_artifact(&sidecar).unwrap();
        sidecar
    }

    #[tokio::test]
    async fn a_pack_platform_that_could_reshape_the_tag_url_is_refused() {
        for platform in [
            r"linux/amd64\..\prod",
            r"linux/amd64\..\..\..\..\other\repo\manifests\prod",
            r"linux\..\prod/amd64",
            "linux/..",
            "linux/amd64?x=1",
            "linux/amd64#",
            "linux/%2e%2e",
            "linux/amd64 ",
            "linux/",
            "/amd64",
            "",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let sidecar = sidecar_with_platform(tmp.path(), platform);
            let server = MockServer::start().await;
            let client = RegistryClient::new(server.uri());

            let err = push(&client, "team/app", "evaluation", &sidecar)
                .await
                .expect_err(platform);
            assert!(
                matches!(err, RegistryError::InvalidManifest(_)),
                "{platform:?}: {err}"
            );
            // Refused before the registry is contacted at all.
            assert!(
                server.received_requests().await.unwrap().is_empty(),
                "{platform:?} reached the registry"
            );
        }
    }

    #[tokio::test]
    async fn a_plain_platform_is_pushed_under_its_own_tag() {
        for (platform, platform_tag) in [
            ("linux/amd64", "evaluation-linux-amd64"),
            ("linux/aarch64", "evaluation-linux-arm64"),
            ("linux/arm/v7", "evaluation-linux-arm"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let sidecar = sidecar_with_platform(tmp.path(), platform);
            let server = MockServer::start().await;
            // Both blobs are already present, so only manifests are written.
            Mock::given(method("HEAD"))
                .and(path_regex("^/v2/team/app/blobs/sha256:[0-9a-f]{64}$"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            for reference in ["sha256:[0-9a-f]{64}", platform_tag, "evaluation"] {
                Mock::given(method("PUT"))
                    .and(path_regex(format!("^/v2/team/app/manifests/{reference}$")))
                    .respond_with(ResponseTemplate::new(201))
                    .expect(1)
                    .mount(&server)
                    .await;
            }
            Mock::given(method("GET"))
                .and(path("/v2/team/app/manifests/evaluation"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            let client = RegistryClient::new(server.uri());

            let pushed = push(&client, "team/app", "evaluation", &sidecar)
                .await
                .expect(platform);
            assert_eq!(pushed.platform_tag, platform_tag);
            // MockServer drop asserts each manifest was written exactly once.
        }
    }
}

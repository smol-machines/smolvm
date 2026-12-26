//! A machine with no network boots a registry image the host fetched. With a
//! digest TTL set, a new machine of an image already on this host starts
//! without asking the registry; without one, every first start asks.

use sha2::{Digest, Sha256};
use smolvm::image_store::fetch_image_archive_within;
use smolvm::registry::PullAuth;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

// One test per process: it points the engine's data root at a scratch directory.
#[tokio::test]
async fn a_cached_image_needs_no_registry_within_the_ttl() {
    let root = tempfile::tempdir().unwrap();
    std::env::set_var("SMOLVM_DATA_DIR", root.path());

    let config = br#"{"config":{}}"#.to_vec();
    let digest = sha256(&config);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": digest,
            "size": config.len(),
        },
        "layers": [],
    }))
    .unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/app/manifests/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/vnd.oci.image.manifest.v1+json")
                .set_body_bytes(manifest),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/app/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(config))
        .mount(&server)
        .await;
    let image = format!(
        "{}/app:latest",
        server.uri().strip_prefix("http://").unwrap()
    );
    let auth = PullAuth::Anonymous;
    let fetch = |auth: PullAuth, ttl| {
        let image = image.clone();
        async move { fetch_image_archive_within(&image, &auth, ttl, || {}).await }
    };

    assert_eq!(smolvm::image_seed::digest_ttl(), None, "off by default");
    smolvm::embedded::set_seed_digest_ttl(300);
    let ttl = smolvm::image_seed::digest_ttl();
    assert_eq!(ttl, Some(300));
    let first = fetch(auth.clone(), ttl).await.unwrap();

    // The registry now refuses everything.
    server.reset().await;
    assert_eq!(fetch(auth.clone(), ttl).await.unwrap(), first);
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a start within the TTL asked the registry"
    );

    // Another caller's resolution is not reused, and neither is any without a TTL.
    let other = PullAuth::Bearer("other".into());
    assert!(fetch(other, ttl).await.is_err());
    assert!(fetch(auth, None).await.is_err());
}

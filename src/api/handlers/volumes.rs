//! Volume provisioning endpoints — node-side storage for the control plane.
//!
//! smolfleet's `create_volume`/`delete_volume` call these to materialize a `local`
//! volume ON the worker (not on the control plane's own disk, which the worker
//! can't see): a directory under the smolvm data dir that the worker
//! virtiofs-shares into a guest at mount time.
//!
//! Persistent-disk (`pd`) volumes are NOT handled here — disk create/format/attach
//! run on the control plane (which has cloud credentials and no `serve` syscall
//! reaper), and the node-agent does the final mount out-of-band. See smolfleet
//! docs/d3-replicated-volumes.md.

use axum::{extract::Path, http::StatusCode, Json};
use serde::{Deserialize, Serialize};

use crate::api::error::ApiError;

/// Request body for `POST /api/v1/volumes`.
#[derive(Deserialize)]
pub struct ProvisionVolumeRequest {
    /// Control-plane volume id (e.g. `vol-<hex>`); names the on-node directory.
    pub id: String,
    /// Requested size. Advisory for the `local` backend — a plain directory has no
    /// hard quota.
    #[serde(default)]
    pub size_gb: u64,
    /// Storage backend. Only `local` (a worker dir, the default) is handled on the
    /// node; `pd` volumes are driven from the control plane, not here.
    #[serde(default)]
    pub backend: Option<String>,
}

/// Response body for `POST /api/v1/volumes`.
#[derive(Serialize)]
pub struct ProvisionVolumeResponse {
    /// Host path the volume is mounted at on this node — becomes a workload mount
    /// `source`.
    pub node_path: String,
}

/// Base directory for node-local volumes: `<data_local_dir>/smolvm/volumes`.
/// Where node volumes live on this host.
pub(crate) fn volumes_base() -> std::path::PathBuf {
    smolvm_paths::data_local_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("smolvm")
        .join("volumes")
}

/// Reject ids that could escape the volumes base (path traversal / separators).
/// The control plane generates `vol-<hex>`; this is defense in depth.
fn safe_volume_id(id: &str) -> Result<(), ApiError> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!("invalid volume id: {id:?}")))
    }
}

/// Canonical string form of a volume's backing dir, for comparison against a
/// machine's mount `source` (which `HostMount` canonicalizes at attach). Falls
/// back to the raw path when the dir is absent — nothing to guard, and the
/// deprovision remove is a no-op on a missing dir.
fn canonical_volume_path_str(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// `POST /api/v1/volumes` — create the backing storage and return its host path.
pub async fn provision_volume(
    Json(req): Json<ProvisionVolumeRequest>,
) -> Result<Json<ProvisionVolumeResponse>, ApiError> {
    safe_volume_id(&req.id)?;
    match req.backend.as_deref().unwrap_or("local") {
        "local" => {
            let path = volumes_base().join(&req.id);
            std::fs::create_dir_all(&path).map_err(ApiError::internal)?;
            // Private to its owner. Under per-VM uid isolation the machine it
            // is attached to writes it as its own dropped uid, so the launcher
            // hands the volume to that uid (0700) when the machine boots; a
            // world-writable volume was open to every other machine's VMM,
            // including fork clones, which run without Landlock.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                    .map_err(ApiError::internal)?;
            }
            let node_path = path.to_string_lossy().to_string();
            tracing::info!(volume_id = %req.id, node_path = %node_path, size_gb = req.size_gb, "provisioned local volume");
            Ok(Json(ProvisionVolumeResponse { node_path }))
        }
        other => Err(ApiError::BadRequest(format!(
            "unsupported node volume backend: {other:?} (pd volumes are driven from the control plane)"
        ))),
    }
}

/// `DELETE /api/v1/volumes/{id}` — tear down the backing storage. Idempotent:
/// deleting an already-absent volume succeeds.
pub async fn deprovision_volume(
    axum::extract::State(state): axum::extract::State<std::sync::Arc<crate::api::state::ApiState>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    safe_volume_id(&id)?;
    let path = volumes_base().join(&id);
    // Volumes are single-attach with the control plane driving detach-then-
    // deprovision ordering — but the node must not yank a virtiofs backing dir
    // out from under a live VM if that ordering breaks (the machine's mounts
    // go dark and its execs start failing). Refuse while any running machine
    // still lists this volume's path as a mount source.
    //
    // Compare against the CANONICAL path: a machine's mount `source` is
    // canonicalized at attach (`HostMount::try_from` → `canonicalize`), so if the
    // volumes base has any symlink component (common on container/cloud nodes and
    // macOS `/var`→`/private/var`), the raw `volumes_base()/id` would never equal a
    // running machine's stored source and this guard would silently pass — exactly
    // the yank it exists to prevent. Fall back to the raw path if the dir is
    // already gone (nothing to guard, and the remove below is a no-op).
    let path_str = canonical_volume_path_str(&path);
    if let Ok(vms) = state.db().list_vms() {
        for (name, record) in vms {
            let attached = record
                .mounts
                .iter()
                .any(|(source, _, _)| source.as_str() == path_str.as_str());
            if attached && record.is_process_alive() {
                return Err(ApiError::Conflict(format!(
                    "volume '{id}' is mounted by running machine '{name}'; stop or detach it first"
                )));
            }
        }
    }
    // A guest that had the volume mounted chose its contents, nesting
    // included: remove it without recursion, and off the reactor, since a
    // large tree takes a while.
    let removal = tokio::task::spawn_blocking(move || crate::util::remove_dir_all_flat(&path))
        .await
        .map_err(|e| ApiError::internal(format!("volume removal task failed: {e}")))?;
    match removal {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // already gone
        Err(e) => return Err(ApiError::internal(e)),
    }
    tracing::info!(volume_id = %id, "deprovisioned local volume");
    Ok(StatusCode::NO_CONTENT)
}

/// What each namespace keeps in the host's volume store.
#[derive(Debug, serde::Serialize)]
pub struct NamedVolumeUsageResponse {
    /// One entry for each namespace that has a volume.
    #[cfg(unix)]
    pub namespaces: Vec<crate::mighty_volume::NamespaceUsage>,
    /// Seconds since the store's collector last finished a run, as this
    /// host's volume engine reports it. Left out when the engine does not
    /// say: the store has never been collected, or the engine did not answer.
    #[cfg(unix)]
    #[serde(
        rename = "collectorAgeSeconds",
        skip_serializing_if = "Option::is_none"
    )]
    pub collector_age_seconds: Option<u64>,
    /// `false` when this host's volume engine did not answer: the store was
    /// read, but no volume is served here. Left out when it answered.
    #[cfg(unix)]
    #[serde(rename = "engineAnswered", skip_serializing_if = "is_true")]
    pub engine_answered: bool,
}

#[cfg(unix)]
fn is_true(value: &bool) -> bool {
    *value
}

/// What each namespace keeps in the host's volume store: the bytes its
/// volumes still need there, with what they share counted once. The store is
/// the same from every host that names it, so a caller asks one host.
pub async fn named_volume_usage() -> Result<Json<NamedVolumeUsageResponse>, ApiError> {
    #[cfg(not(unix))]
    {
        Err(ApiError::BadRequest(
            "named volumes need a Linux host".into(),
        ))
    }
    #[cfg(unix)]
    {
        let (namespaces, engine) = tokio::task::spawn_blocking(|| {
            crate::mighty_volume::usage_by_namespace()
                .map(|namespaces| (namespaces, crate::mighty_volume::engine_report()))
        })
        .await
        .map_err(|e| ApiError::internal(format!("task error: {e}")))?
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
        Ok(Json(NamedVolumeUsageResponse {
            namespaces,
            collector_age_seconds: engine.collector_age_seconds,
            engine_answered: engine.answered,
        }))
    }
}

/// Which namespace a named volume is in.
#[derive(Debug, serde::Deserialize)]
pub struct NamedVolumeQuery {
    /// The tenant's namespace, as on the create that mounted the volume.
    #[serde(default)]
    pub namespace: Option<String>,
}

/// Delete a named volume from the host's volume store: its name goes now, and
/// the store's collector removes what no other volume needs. A volume a
/// machine on this host has attached is refused (409); one that does not
/// exist is not an error, so a caller may ask again.
pub async fn delete_named_volume(
    Path(name): Path<String>,
    axum::extract::Query(query): axum::extract::Query<NamedVolumeQuery>,
) -> Result<StatusCode, ApiError> {
    #[cfg(not(unix))]
    {
        let _ = (name, query);
        Err(ApiError::BadRequest(
            "named volumes need a Linux host".into(),
        ))
    }
    #[cfg(unix)]
    {
        let deleted = tokio::task::spawn_blocking(move || {
            crate::mighty_volume::delete_named(query.namespace.as_deref(), &name)
        })
        .await
        .map_err(|e| ApiError::internal(format!("task error: {e}")))?;
        match deleted {
            Ok(()) => Ok(StatusCode::NO_CONTENT),
            Err(error) if error.to_string().contains("is attached") => {
                Err(ApiError::Conflict(error.to_string()))
            }
            Err(error) => Err(ApiError::BadRequest(error.to_string())),
        }
    }
}

/// Request body for `PUT /api/v1/volumes/named/{name}`.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrowNamedVolumeRequest {
    /// The size the volume is to have, in GiB.
    pub size_gb: u64,
}

/// Make a named volume larger. The next machine to mount it, on any host of
/// the store, has the new size; one that has it mounted now is not disturbed.
/// A volume that is as large already, or that no machine has mounted yet, is
/// left as it is.
pub async fn grow_named_volume(
    Path(name): Path<String>,
    axum::extract::Query(query): axum::extract::Query<NamedVolumeQuery>,
    Json(request): Json<GrowNamedVolumeRequest>,
) -> Result<StatusCode, ApiError> {
    #[cfg(not(unix))]
    {
        let _ = (name, query, request);
        Err(ApiError::BadRequest(
            "named volumes need a Linux host".into(),
        ))
    }
    #[cfg(unix)]
    {
        tokio::task::spawn_blocking(move || {
            crate::mighty_volume::grow_named(query.namespace.as_deref(), &name, request.size_gb)
        })
        .await
        .map_err(|e| ApiError::internal(format!("task error: {e}")))?
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
        Ok(StatusCode::NO_CONTENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(safe_volume_id("vol-abc123").is_ok());
        assert!(safe_volume_id("vol_1").is_ok());
        assert!(safe_volume_id("../etc").is_err());
        assert!(safe_volume_id("a/b").is_err());
        assert!(safe_volume_id("").is_err());
        assert!(safe_volume_id(&"x".repeat(200)).is_err());
    }

    #[test]
    fn volumes_base_is_under_smolvm() {
        let b = volumes_base();
        assert!(b.ends_with("smolvm/volumes"), "got {b:?}");
    }

    #[cfg(unix)]
    #[test]
    fn canonical_volume_path_matches_a_symlinked_base() {
        // A machine's mount source is canonicalized at attach, so the deprovision
        // guard must compare canonically or a symlinked volumes base defeats it.
        let tmp = tempfile::tempdir().unwrap();
        let real_base = tmp.path().join("real");
        std::fs::create_dir_all(real_base.join("vol-1")).unwrap();
        let link_base = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_base, &link_base).unwrap();

        // What a machine stores as its mount source: the canonicalized real path.
        let stored_source = real_base.join("vol-1").canonicalize().unwrap();
        // What deprovision computes from the (symlinked) volumes base.
        let computed = canonical_volume_path_str(&link_base.join("vol-1"));

        assert_eq!(computed, stored_source.to_string_lossy());
        // The raw (un-canonicalized) path would NOT match — the bug this fixes.
        assert_ne!(
            link_base.join("vol-1").to_string_lossy(),
            stored_source.to_string_lossy()
        );
    }

    #[test]
    fn canonical_volume_path_falls_back_when_absent() {
        // A non-existent dir can't canonicalize; fall back to the raw path so the
        // guard is a no-op (there's nothing to yank) rather than erroring.
        let p = std::path::Path::new("/no/such/volume/dir-xyz");
        assert_eq!(canonical_volume_path_str(p), p.to_string_lossy());
    }
}

#[cfg(all(test, unix))]
mod usage_answer_tests {
    use super::NamedVolumeUsageResponse;

    /// The collector's age and the engine's silence are each said only when
    /// there is something to say: a caller reads a missing age as "not known"
    /// and a missing `engineAnswered` as an engine that answered.
    #[test]
    fn the_usage_answer_says_the_collectors_age_and_an_engine_that_did_not_answer() {
        let answer = |collector_age_seconds, engine_answered| {
            serde_json::to_value(NamedVolumeUsageResponse {
                namespaces: Vec::new(),
                collector_age_seconds,
                engine_answered,
            })
            .unwrap()
        };
        assert_eq!(
            answer(Some(1260), true),
            serde_json::json!({"namespaces": [], "collectorAgeSeconds": 1260})
        );
        assert_eq!(answer(None, true), serde_json::json!({"namespaces": []}));
        assert_eq!(
            answer(None, false),
            serde_json::json!({"namespaces": [], "engineAnswered": false})
        );
    }
}

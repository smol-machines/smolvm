//! The HTTP surface: routes of the Docker Engine API.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::Deserialize;

use super::filters::{Filters, PruneFilters};
use super::model::{API_VERSION, ENGINE_VERSION, MIN_API_VERSION};
use super::util::{ApiError, ApiResult};
use super::Engine;

type S = State<Arc<Engine>>;
type Q = Query<HashMap<String, String>>;

/// All routes, with Docker's optional `/v1.NN` path prefix accepted.
pub(crate) fn router(engine: Arc<Engine>) -> Router {
    let api = Router::new()
        .route("/_ping", get(ping).head(ping))
        .route("/version", get(version))
        .route("/info", get(info))
        .route("/events", get(events))
        .route("/system/df", get(system_df))
        .route("/smol/transfers/plan", post(super::transfer::plan))
        .route("/smol/transfers/prepare", post(super::transfer::prepare))
        .route(
            "/smol/transfers/{operation}",
            get(super::transfer::status).delete(super::transfer::cancel),
        )
        .route("/auth", post(auth))
        .route("/containers/create", post(container_create))
        .route("/containers/json", get(container_list))
        .route("/containers/prune", post(container_prune))
        .route("/containers/{id}/json", get(container_inspect))
        .route("/containers/{id}/smol/ports", get(super::app_ports::list))
        .route(
            "/containers/{id}/smol/ports/{port}/connect",
            post(super::app_ports::connect),
        )
        .route("/containers/{id}/start", post(container_start))
        .route("/containers/{id}/stop", post(container_stop))
        .route("/containers/{id}/restart", post(container_restart))
        .route("/containers/{id}/kill", post(container_kill))
        .route("/containers/{id}/wait", post(container_wait))
        .route("/containers/{id}/rename", post(container_rename))
        .route("/containers/{id}/attach", post(container_attach))
        .route("/containers/{id}/resize", post(container_resize))
        .route("/containers/{id}/logs", get(container_logs))
        .route("/containers/{id}/top", get(container_top))
        .route("/containers/{id}/stats", get(container_stats))
        .route("/containers/{id}/exec", post(exec_create))
        .route("/containers/{id}/update", post(container_update))
        .route("/containers/{id}/pause", post(container_pause))
        .route("/containers/{id}/unpause", post(container_unpause))
        .route(
            "/containers/{id}/archive",
            get(super::archive::get_archive)
                .head(super::archive::head_archive)
                .put(super::archive::put_archive),
        )
        .route("/containers/{id}/export", get(super::archive::export))
        .route("/containers/{id}/smol/files", get(super::files::list))
        .route("/containers/{id}", axum::routing::delete(container_remove))
        .route("/commit", post(container_commit))
        .route("/exec/{id}/start", post(exec_start))
        .route("/exec/{id}/resize", post(exec_resize))
        .route("/exec/{id}/json", get(exec_inspect))
        .route("/images/create", post(image_pull))
        .route("/images/json", get(image_list))
        .route("/images/prune", post(image_prune))
        .route("/images/load", post(image_load))
        .route("/images/get", get(images_get))
        .route("/images/{*rest}", any(image_dispatch))
        .route("/build", post(super::build::build))
        .route("/build/prune", post(super::build::build_prune))
        .route("/session", post(super::build::session))
        .route("/grpc", post(super::build::session))
        .route("/volumes", get(volume_list))
        .route("/volumes/create", post(volume_create))
        .route("/volumes/prune", post(volume_prune))
        .route("/volumes/{name}", get(volume_inspect).delete(volume_remove))
        .route("/plugins", get(|| async { Json(serde_json::json!([])) }))
        .route("/distribution/{*rest}", get(distribution))
        .merge(super::network::routes())
        .fallback(not_found)
        .with_state(engine.clone());
    let mut outer = Router::new()
        .fallback_service(api)
        .layer(axum::middleware::from_fn(move |req, next| {
            super::supervisor::dispatch(engine.clone(), req, next)
        }))
        .layer(axum::middleware::map_request(strip_version));
    if let Some(path) = std::env::var_os("SMOLVM_ENGINE_RECORD") {
        let recorder = Arc::new(Recorder {
            file: parking_lot::Mutex::new(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok(),
            ),
        });
        outer = outer.layer(axum::middleware::from_fn(move |req, next| {
            let recorder = recorder.clone();
            record_request(recorder, req, next)
        }));
    }
    outer
}

/// Appends every request to a file as one JSON line (`SMOLVM_ENGINE_RECORD`),
/// which is how the conformance fixtures were captured from real clients.
struct Recorder {
    file: parking_lot::Mutex<Option<std::fs::File>>,
}

async fn record_request(
    recorder: Arc<Recorder>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    use std::io::Write as _;
    let (parts, body) = req.into_parts();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // Only a body small enough to hold, and declared so: buffering an upload
    // (an image tar the CLI sends untyped) would cut it off at the limit.
    let small = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .is_some_and(|n| n <= 4 << 20);
    let json = small
        && (content_type.contains("json")
            || (content_type.is_empty() && !parts.uri.path().ends_with("/archive")));
    let (body, recorded) = if json && parts.method != Method::GET {
        match axum::body::to_bytes(body, 4 << 20).await {
            Ok(bytes) => {
                let value = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .unwrap_or(serde_json::Value::Null);
                (Body::from(bytes), value)
            }
            Err(_) => (Body::empty(), serde_json::Value::Null),
        }
    } else {
        (body, serde_json::Value::Null)
    };
    let mut line = serde_json::json!({
        "method": parts.method.as_str(),
        "path": parts.uri.path(),
        "query": parts.uri.query().unwrap_or(""),
        "upgrade": parts.headers.contains_key(header::UPGRADE),
        "contentType": content_type,
        "userAgent": parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(""),
        "body": recorded,
    });
    let response = next.run(Request::from_parts(parts.clone(), body)).await;
    // The answer goes with the request: its status, and its body when it is
    // a complete JSON document rather than a stream.
    use http_body::Body as _;
    let (rparts, rbody) = response.into_parts();
    let complete = rbody.size_hint().exact().is_some();
    let json_answer = rparts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("json"));
    line["status"] = serde_json::json!(rparts.status.as_u16());
    line["streaming"] = serde_json::json!(!complete);
    let rbody = if complete && json_answer {
        match axum::body::to_bytes(rbody, 16 << 20).await {
            Ok(bytes) => {
                line["response"] = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .unwrap_or(serde_json::Value::Null);
                Body::from(bytes)
            }
            Err(_) => Body::empty(),
        }
    } else {
        rbody
    };
    if let Some(file) = recorder.file.lock().as_mut() {
        let _ = writeln!(file, "{line}");
    }
    Response::from_parts(rparts, rbody)
}

/// Drop a `/v1.NN` prefix so every route matches with or without it.
async fn strip_version(mut req: Request) -> Request {
    let path = req.uri().path();
    if let Some(rest) = path.strip_prefix("/v") {
        if let Some(slash) = rest.find('/') {
            let version = &rest[..slash];
            if version
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            {
                let new_path = rest[slash..].to_string();
                let pq = match req.uri().query() {
                    Some(q) => format!("{new_path}?{q}"),
                    None => new_path,
                };
                if let Ok(uri) = pq.parse() {
                    *req.uri_mut() = uri;
                }
            }
        }
    }
    req
}

async fn not_found(method: Method, uri: axum::http::Uri) -> ApiError {
    tracing::debug!(%method, %uri, "unhandled engine API request");
    ApiError::not_found("page not found")
}

fn q_bool(q: &HashMap<String, String>, key: &str) -> bool {
    q.get(key)
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "True" | "yes"))
}

fn q_i64(q: &HashMap<String, String>, key: &str) -> Option<i64> {
    q.get(key).and_then(|v| v.parse().ok())
}

fn filters(q: &HashMap<String, String>) -> ApiResult<Filters> {
    Filters::parse(q.get("filters").map(String::as_str)).map_err(ApiError::bad_request)
}

/// The filters of a prune that takes the `accepted` keys; any other, or a
/// repeated `filters` query parameter, is refused.
pub(crate) fn prune_filters(
    pairs: &[(String, String)],
    accepted: &[&str],
) -> ApiResult<PruneFilters> {
    let mut values = pairs
        .iter()
        .filter(|(k, _)| k == "filters")
        .map(|(_, v)| v.as_str());
    let first = values.next();
    if values.next().is_some() {
        return Err(ApiError::bad_request(
            "multiple 'filters' query parameters are not allowed",
        ));
    }
    PruneFilters::parse(first, accepted).map_err(ApiError::bad_request)
}

fn container(engine: &Engine, id: &str) -> ApiResult<Arc<super::containers::Container>> {
    engine
        .find_container(id)
        .ok_or_else(|| ApiError::no_such_container(id))
}

fn json_body<T: for<'de> Deserialize<'de> + Default>(body: &Bytes) -> ApiResult<T> {
    super::util::parse_body(body)
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

fn not_modified() -> Response {
    StatusCode::NOT_MODIFIED.into_response()
}

// ============================================================================
// System
// ============================================================================

async fn ping() -> Response {
    let mut r = Response::new(Body::from("OK"));
    let h = r.headers_mut();
    h.insert("API-Version", HeaderValue::from_static(API_VERSION));
    h.insert("Builder-Version", HeaderValue::from_static("1"));
    h.insert("Docker-Experimental", HeaderValue::from_static("false"));
    h.insert("OSType", HeaderValue::from_static("linux"));
    h.insert("Swarm", HeaderValue::from_static("inactive"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// The daemon architecture in Docker's (Go) naming.
fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn kernel_version() -> String {
    format!("smolvm {}", crate::ENGINE_BUILD)
}

async fn version() -> Json<serde_json::Value> {
    let details = serde_json::json!({
        "ApiVersion": API_VERSION,
        "MinAPIVersion": MIN_API_VERSION,
        "Os": "linux",
        "Arch": go_arch(),
        "KernelVersion": kernel_version(),
        "GitCommit": crate::ENGINE_BUILD,
        "GoVersion": "",
        "BuildTime": "",
        "Experimental": "false",
    });
    Json(serde_json::json!({
        "Platform": {"Name": format!("smolvm {}", env!("CARGO_PKG_VERSION"))},
        "Components": [{"Name": "Engine", "Version": ENGINE_VERSION, "Details": details}],
        "Version": ENGINE_VERSION,
        "ApiVersion": API_VERSION,
        "MinAPIVersion": MIN_API_VERSION,
        "GitCommit": crate::ENGINE_BUILD,
        "GoVersion": "",
        "Os": "linux",
        "Arch": go_arch(),
        "KernelVersion": kernel_version(),
        "Experimental": false,
        "BuildTime": "",
    }))
}

async fn info(State(engine): S) -> Json<serde_json::Value> {
    let containers: Vec<_> = engine.containers.read().values().cloned().collect();
    let running = containers.iter().filter(|c| c.is_running()).count();
    let paused = containers
        .iter()
        .filter(|c| c.record().state.status == "paused")
        .count();
    let host = crate::process::host_memory_stats()
        .map(|m| m.total_bytes)
        .or_else(|| crate::data::resources::host_physical_memory_mib().map(|mib| mib << 20))
        .unwrap_or(0);
    let ncpu = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let hostname = std::process::Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let mut info = serde_json::Map::new();
    if let serde_json::Value::Object(part) = serde_json::json!({
        "ID": engine_id(&engine),
        "Containers": containers.len(),
        "ContainersRunning": running - paused.min(running),
        "ContainersPaused": paused,
        "ContainersStopped": containers.len() - running,
        "Images": engine.images.all().len(),
        "Driver": "smolvm",
        "DriverStatus": [["Isolation", "one machine per container"]],
        "Plugins": {
            "Volume": ["local"],
            "Network": ["bridge", "host", "null"],
            "Authorization": null,
            "Log": ["json-file"],
        },
        "MemoryLimit": true,
        "SwapLimit": false,
        "KernelMemoryTCP": false,
    }) {
        info.extend(part);
    }
    if let serde_json::Value::Object(part) = serde_json::json!({
        "CpuCfsPeriod": true,
        "CpuCfsQuota": true,
        "CPUShares": false,
        "CPUSet": false,
        "PidsLimit": false,
        "IPv4Forwarding": true,
        "Debug": false,
        "NFd": 0,
        "OomKillDisable": false,
        "NGoroutines": 0,
        "SystemTime": super::util::now_rfc3339(),
        "LoggingDriver": "json-file",
    }) {
        info.extend(part);
    }
    if let serde_json::Value::Object(part) = serde_json::json!({
        "CgroupDriver": "none",
        "CgroupVersion": "2",
        "NEventsListener": 0,
        "KernelVersion": kernel_version(),
        "OperatingSystem": "smolvm",
        "OSVersion": env!("CARGO_PKG_VERSION"),
        "OSType": "linux",
        "Architecture": std::env::consts::ARCH,
        "IndexServerAddress": "https://index.docker.io/v1/",
        "RegistryConfig": {
            "IndexConfigs": {"docker.io": {"Name": "docker.io", "Mirrors": [], "Secure": true, "Official": true}},
            "InsecureRegistryCIDRs": ["127.0.0.0/8"],
            "Mirrors": [],
        },
        "NCPU": ncpu,
        "MemTotal": host,
    }) {
        info.extend(part);
    }
    if let serde_json::Value::Object(part) = serde_json::json!({
        "GenericResources": null,
        "DockerRootDir": engine.config.root,
        "HttpProxy": std::env::var("HTTP_PROXY").unwrap_or_default(),
        "HttpsProxy": std::env::var("HTTPS_PROXY").unwrap_or_default(),
        "NoProxy": std::env::var("NO_PROXY").unwrap_or_default(),
        "Name": hostname,
        "Labels": [],
        "ExperimentalBuild": false,
        "ServerVersion": ENGINE_VERSION,
        "Runtimes": {"smolvm": {"path": "smolvm"}},
        "DefaultRuntime": "smolvm",
        "Swarm": {
            "NodeID": "", "NodeAddr": "", "LocalNodeState": "inactive",
            "ControlAvailable": false, "Error": "", "RemoteManagers": null,
        },
    }) {
        info.extend(part);
    }
    if let serde_json::Value::Object(part) = serde_json::json!({
        "LiveRestoreEnabled": false,
        "Isolation": "",
        "InitBinary": "",
        "ContainerdCommit": {"ID": ""},
        "RuncCommit": {"ID": ""},
        "InitCommit": {"ID": ""},
        "SecurityOptions": [],
        "Warnings": null,
    }) {
        info.extend(part);
    }
    Json(serde_json::Value::Object(info))
}

fn engine_id(engine: &Engine) -> String {
    let path = engine.config.root.join("engine-id");
    if let Ok(id) = std::fs::read_to_string(&path) {
        return id.trim().to_string();
    }
    let id = super::util::new_id();
    let _ = std::fs::write(&path, &id);
    id
}

async fn auth(body: Bytes) -> ApiResult<Json<serde_json::Value>> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Login {
        username: String,
        password: String,
        serveraddress: String,
    }
    let login: Login = json_body(&body)?;
    let registry = if login.serveraddress.is_empty() {
        "docker.io".to_string()
    } else {
        login
            .serveraddress
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .replace("index.docker.io", "docker.io")
    };
    // Check the credentials by asking the registry for a token, as a pull
    // would; nothing is stored here (the docker CLI keeps them). They are the
    // registry's own, so the registry itself is asked, never a pull mirror
    // configured for it.
    let auth = crate::registry::PullAuth::Basic {
        username: login.username,
        password: login.password,
    };
    let client = super::image_ops::upstream_client(&registry, &auth)?;
    match client
        .head_manifest_digest("library/hello-world", "latest")
        .await
    {
        Err(e)
            if e.to_string().contains("401")
                || e.to_string().to_lowercase().contains("unauthorized") =>
        {
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                format!("login attempt to {registry} failed: unauthorized"),
            ))
        }
        _ => Ok(Json(
            serde_json::json!({"Status": "Login Succeeded", "IdentityToken": ""}),
        )),
    }
}

async fn events(State(engine): S, Query(q): Q) -> ApiResult<Response> {
    let f = filters(&q)?;
    let since = q
        .get("since")
        .and_then(|s| super::util::parse_time_filter(s));
    let until = q
        .get("until")
        .and_then(|s| super::util::parse_time_filter(s));
    let nanos = |t: std::time::SystemTime| {
        t.duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    };
    let until_nanos = until.map(nanos);
    let now = std::time::SystemTime::now();
    let start = since.map(nanos).unwrap_or_else(|| nanos(now));
    // Register before the first history snapshot, including events published by
    // independent workload supervisors while the response is being prepared.
    let mut subscription =
        if until.is_some_and(|u| u <= now) {
            None
        } else {
            Some(engine.events.subscribe().map_err(|error| {
                ApiError::internal(format!("Cannot watch engine events: {error}"))
            })?)
        };
    let (tx, body) = super::stream::json_lines();
    let mut app_updates = if q.get("smol_apps").is_some_and(|value| value == "true")
        && until.is_none_or(|until| until > now)
    {
        Some(super::app_ports::subscribe(&engine).map_err(|error| {
            ApiError::internal(format!("Cannot observe app listeners: {error}"))
        })?)
    } else {
        None
    };
    tokio::spawn(async move {
        let mut seen = std::collections::BTreeSet::new();
        // Ephemeral listener changes do not modify persisted Docker history.
        let mut history_changed = true;
        loop {
            if history_changed {
                history_changed = false;
                for e in engine.events.pending(start, &mut seen) {
                    if until_nanos.is_some_and(|u| e.time_nano > u) {
                        return;
                    }
                    if super::events::matches(&e, &f)
                        && tx
                            .send(serde_json::to_value(&e).unwrap_or_default())
                            .await
                            .is_err()
                    {
                        return;
                    }
                }
            }
            if until.is_some_and(|u| std::time::SystemTime::now() >= u) {
                return;
            }
            tokio::select! {
                _ = tx.closed() => return,
                result = async {
                    match &mut app_updates {
                        Some(updates) => updates.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if result.is_err() || tx.send(serde_json::json!({
                        "Type":"smol", "Action":"app_ports", "Actor":{"ID":""}
                    })).await.is_err() {
                        return;
                    }
                },
                result = async {
                    match &mut subscription {
                        Some(subscription) => subscription.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "Engine event watch failed; closing stream");
                        return;
                    }
                    history_changed = true;
                }
                _ = async {
                    match until {
                        Some(until) => tokio::time::sleep(
                            until.duration_since(std::time::SystemTime::now()).unwrap_or_default()
                        ).await,
                        None => std::future::pending().await,
                    }
                } => {
                    // Preserve the final inclusive history read at `until`,
                    // even if its filesystem notification is still queued.
                    history_changed = true;
                }
            }
        }
    });
    let mut r = Response::new(body);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

async fn system_df(State(engine): S) -> Json<serde_json::Value> {
    let containers: Vec<serde_json::Value> = engine
        .containers
        .read()
        .values()
        .map(|c| super::containers::summary(&engine, c))
        .collect();
    let images: Vec<serde_json::Value> =
        engine.images.all().iter().map(|i| i.summary(-1)).collect();
    let volumes: Vec<serde_json::Value> = engine
        .volumes
        .all()
        .iter()
        .map(|v| engine.volumes.inspect(v))
        .collect();
    Json(serde_json::json!({
        "LayersSize": 0,
        "Images": images,
        "Containers": containers,
        "Volumes": volumes,
        "BuildCache": [],
    }))
}

async fn distribution(
    Path(rest): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let name = rest.strip_suffix("/json").unwrap_or(&rest);
    let reference = super::images::ImageRef::parse(name).map_err(ApiError::bad_request)?;
    let auth =
        super::images::pull_auth(headers.get("X-Registry-Auth").and_then(|h| h.to_str().ok()));
    let meta = super::images::resolve(&reference, &auth, None).await?;
    Ok(Json(serde_json::json!({
        "Descriptor": {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": meta.manifest_digest,
            "size": 0,
        },
        "Platforms": [{
            "architecture": meta.config["architecture"],
            "os": meta.config["os"],
        }],
    })))
}

// ============================================================================
// Containers
// ============================================================================

async fn container_create(State(engine): S, Query(q): Q, body: Bytes) -> ApiResult<Response> {
    let mut raw: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON: {e}")))?;
    super::util::strip_nulls(&mut raw);
    let req: super::model::CreateRequest = serde_json::from_value(raw.clone())
        .map_err(|e| ApiError::bad_request(format!("invalid container config: {e}")))?;
    if req.config.image.is_empty() {
        return Err(ApiError::bad_request("config.Image is required"));
    }
    let raw_host = raw.get("HostConfig").cloned().unwrap_or_default();
    let (id, warnings) = super::containers::create(
        &engine,
        q.get("name").cloned(),
        req,
        raw_host,
        q.get("platform").cloned(),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"Id": id, "Warnings": warnings})),
    )
        .into_response())
}

async fn container_list(State(engine): S, Query(q): Q) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let f = filters(&q)?;
    let all = q_bool(&q, "all");
    let mut containers: Vec<_> = engine.containers.read().values().cloned().collect();
    containers.sort_by_key(|c| std::cmp::Reverse(c.record().created));
    let mut out: Vec<serde_json::Value> = containers
        .iter()
        .filter(|c| all || c.is_running() || f.has("status"))
        .filter(|c| super::containers::matches(&engine, c, &f))
        .map(|c| super::containers::summary(&engine, c))
        .collect();
    if let Some(limit) = q_i64(&q, "limit").filter(|l| *l > 0) {
        out.truncate(limit as usize);
    }
    Ok(Json(out))
}

async fn container_inspect(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Json<serde_json::Value>> {
    let c = container(&engine, &id)?;
    Ok(Json(super::containers::inspect(
        &engine,
        &c,
        q_bool(&q, "size"),
    )))
}

async fn container_start(State(engine): S, Path(id): Path<String>) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    if super::containers::start(&engine, &c).await? {
        Ok(no_content())
    } else {
        Ok(not_modified())
    }
}

async fn container_stop(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let t = q_i64(&q, "t").or_else(|| q_i64(&q, "timeout"));
    if super::containers::stop(&engine, &c, t, q.get("signal").cloned()).await? {
        Ok(no_content())
    } else {
        Ok(not_modified())
    }
}

async fn container_restart(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let t = q_i64(&q, "t").or_else(|| q_i64(&q, "timeout"));
    super::containers::restart(&engine, &c, t, q.get("signal").cloned()).await?;
    Ok(no_content())
}

async fn container_kill(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let signal = q.get("signal").cloned().unwrap_or_else(|| "SIGKILL".into());
    super::containers::kill(&engine, &c, &signal).await?;
    Ok(no_content())
}

async fn container_wait(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let condition = q.get("condition").cloned().unwrap_or_default();
    // Answer the headers at once, as Docker does, so a client that waits
    // before it starts the container can go on to start it.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    tokio::spawn(async move {
        let result = tokio::select! {
            result = super::containers::wait(&c, &condition) => result,
            _ = tx.closed() => return,
        };
        let body = match result {
            Ok(code) => serde_json::json!({"StatusCode": code, "Error": null}),
            Err(e) => serde_json::json!({"StatusCode": -1, "Error": {"Message": e.message}}),
        };
        let _ = tx.send(Ok(Bytes::from(body.to_string()))).await;
    });
    let mut r = Response::new(Body::from_stream(
        tokio_stream::wrappers::ReceiverStream::new(rx),
    ));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

async fn container_rename(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let name = q
        .get("name")
        .ok_or_else(|| ApiError::bad_request("name is required"))?;
    super::containers::rename(&engine, &c, name).await?;
    Ok(no_content())
}

async fn container_remove(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    super::containers::remove(&engine, &c, q_bool(&q, "force"), q_bool(&q, "v")).await?;
    Ok(no_content())
}

async fn container_prune(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
) -> ApiResult<Json<serde_json::Value>> {
    let f = prune_filters(&pairs, &["label", "label!", "until"])?;
    let candidates: Vec<_> = engine
        .containers
        .read()
        .values()
        .filter(|c| !c.is_running() && c.record().state.status != "restarting")
        .filter(|c| {
            let record = c.record();
            f.admits(&record.created, &record.config.labels)
        })
        .cloned()
        .collect();
    let mut deleted = Vec::new();
    for c in candidates {
        let id = c.id();
        if super::containers::remove(&engine, &c, false, false)
            .await
            .is_ok()
        {
            deleted.push(id);
        }
    }
    Ok(Json(
        serde_json::json!({"ContainersDeleted": deleted, "SpaceReclaimed": 0}),
    ))
}

async fn container_attach(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
    req: Request,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let record = c.record();
    let tty = record.config.tty;
    let want_stdin = q_bool(&q, "stdin");
    let want_stdout = q_bool(&q, "stdout");
    let want_stderr = q_bool(&q, "stderr");
    let stream = q_bool(&q, "stream");
    let logs = q_bool(&q, "logs");
    // Subscribe before anything else so no output after this point is lost.
    let mut live = c.output.subscribe();
    // Capture the execution before awaiting the HTTP upgrade, so a delayed
    // old attachment cannot acquire the next run's input queue.
    let stdin = c.input.sender();
    let content_type = if tty {
        super::stream::RAW
    } else {
        super::stream::MULTIPLEXED
    };
    let (response, session) = super::stream::hijack(req, content_type);
    let eng = engine.clone();
    tokio::spawn(async move {
        let Some(session) = session.await else { return };
        let super::stream::Session {
            input,
            mut output,
            _activity,
        } = session;
        let mut attrs = record.event_attributes();
        attrs.remove("__");
        eng.events
            .emit("container", "attach", &record.id, record.event_attributes());
        let _stdin = if let (true, Some(input)) = (want_stdin, input) {
            Some(super::stream::forward_input(
                input,
                stdin,
                record.config.stdin_once,
            ))
        } else {
            None
        };
        let query = super::logs::LogQuery {
            stdout: want_stdout,
            stderr: want_stderr,
            ..Default::default()
        };
        if logs {
            let (entries, _) =
                super::logs::read(&super::logs::path(&eng.store, &record.id), &query);
            for e in entries {
                if !output.write(super::logs::encode(&e, &query, tty)).await {
                    return;
                }
            }
        }
        // `docker start -a` attaches before starting both new and exited
        // containers. Keep a streaming attach open for the next execution.
        if !stream {
            output.close().await;
            return;
        }
        loop {
            let event = tokio::select! {
                event = live.recv() => event,
                _ = output.closed() => return,
            };
            match event {
                Ok(super::runtime::Output::Data(s, data)) => {
                    if (s == 1 && !want_stdout) || (s == 2 && !want_stderr) {
                        continue;
                    }
                    let bytes = if tty {
                        data.to_vec()
                    } else {
                        super::stream::frame(s, &data)
                    };
                    if !output.write(bytes).await {
                        return;
                    }
                }
                Ok(super::runtime::Output::End) => break,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
        output.close().await;
    });
    Ok(response)
}

async fn container_resize(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let h = q_i64(&q, "h").unwrap_or(24).clamp(1, 1000) as u16;
    let w = q_i64(&q, "w").unwrap_or(80).clamp(1, 1000) as u16;
    if !c.is_running() {
        return Err(ApiError::conflict(format!(
            "Container {} is not running",
            c.id()
        )));
    }
    c.input.resize(w, h);
    Ok(StatusCode::OK.into_response())
}

/// Run `work`, which writes log output for `tx`, on a blocking thread: a log
/// is sent in large chunks as it is read, not loaded whole first. `None` once
/// the log cannot be read or the client is gone.
async fn send_log<T: Send + 'static>(
    tx: &super::archive::transfer::Sender,
    work: impl FnOnce(&mut super::archive::transfer::Writer) -> std::io::Result<T> + Send + 'static,
) -> Option<T> {
    let tx = tx.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = super::archive::transfer::Writer::new(tx);
        let done = work(&mut out)?;
        std::io::Write::flush(&mut out)?;
        Ok::<_, std::io::Error>(done)
    })
    .await
    .ok()?
    .ok()
}

async fn container_logs(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let record = c.record();
    let tty = record.config.tty;
    let mut query = super::logs::LogQuery {
        stdout: q_bool(&q, "stdout"),
        stderr: q_bool(&q, "stderr"),
        since: q
            .get("since")
            .and_then(|s| super::util::parse_time_filter(s))
            .filter(|t| *t > std::time::UNIX_EPOCH),
        until: q
            .get("until")
            .and_then(|s| super::util::parse_time_filter(s))
            .filter(|t| *t > std::time::UNIX_EPOCH),
        timestamps: q_bool(&q, "timestamps"),
        tail: q
            .get("tail")
            .filter(|t| t.as_str() != "all")
            .and_then(|t| t.parse().ok()),
    };
    if !query.stdout && !query.stderr {
        return Err(ApiError::bad_request("You must choose at least one stream"));
    }
    let follow = q_bool(&q, "follow");
    let path = super::logs::path(&engine.store, &record.id);
    let (tx, rx) = super::archive::transfer::channel();
    tokio::spawn(async move {
        let first = {
            let (path, query) = (path.clone(), query.clone());
            move |out: &mut super::archive::transfer::Writer| {
                if query.tail.is_none() {
                    return super::logs::stream(&path, &query, tty, out);
                }
                let (entries, follower) = super::logs::read(&path, &query);
                for e in &entries {
                    std::io::Write::write_all(out, &super::logs::encode(e, &query, tty))?;
                }
                Ok(follower)
            }
        };
        let Some(mut follower) = send_log(&tx, first).await else {
            return;
        };
        if !follow || tx.is_closed() {
            return;
        }
        query.tail = None;
        loop {
            let notified = c.log_written.notified();
            // Looked at before reading, so that the last read has what the
            // exit flushed.
            let ended = !c.is_running() && c.record().state.status != "restarting";
            let query = query.clone();
            let read = send_log(&tx, move |out| {
                let more = follower.stream(&query, tty, out)?;
                Ok((follower, more))
            });
            let Some((next, more)) = read.await else {
                return;
            };
            follower = next;
            if tx.is_closed() {
                return;
            }
            if more {
                // The log was rotated; the next file is waiting.
                continue;
            }
            if ended {
                return;
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), notified).await;
            if tx.is_closed() {
                return;
            }
        }
    });
    let mut r = Response::new(Body::from_stream(
        tokio_stream::wrappers::ReceiverStream::new(rx),
    ));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if tty {
            super::stream::RAW
        } else {
            super::stream::MULTIPLEXED
        }),
    );
    Ok(r)
}

async fn container_top(
    State(engine): S,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let c = container(&engine, &id)?;
    let socket = c
        .socket()
        .ok_or_else(|| ApiError::conflict(format!("Container {} is not running", c.id())))?;
    let reply = super::runtime::request(
        &socket,
        &smolvm_protocol::AgentRequest::ContainerTop {
            overlay_id: super::containers::overlay_id(&c.record()),
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    match reply {
        smolvm_protocol::AgentResponse::Ok { data: Some(data) } => Ok(Json(serde_json::json!({
            "Titles": data["titles"],
            "Processes": data["processes"],
        }))),
        other => Err(ApiError::internal(
            super::runtime::error_text(&other).unwrap_or_else(|| "no process list".into()),
        )),
    }
}

async fn container_stats(
    State(engine): S,
    Path(id): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let one_shot = q_bool(&q, "one-shot");
    let stream = !q.get("stream").is_some_and(|v| v == "0" || v == "false") && !one_shot;
    // Validate the first sample before committing HTTP 200: an old guest or
    // unavailable cgroup must not masquerade as an idle container.
    let first = super::stats::sample(&engine, &c).await?;
    if !stream {
        let mut sample = first;
        if !one_shot && c.is_running() {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let previous = sample;
            sample = super::stats::sample(&engine, &c).await?;
            sample["precpu_stats"] = previous["cpu_stats"].clone();
            sample["preread"] = previous["read"].clone();
        }
        return Ok(Json(sample).into_response());
    }
    let (tx, body) = super::stream::json_lines();
    tokio::spawn(async move {
        let mut previous = first;
        if tx.send(previous.clone()).await.is_err() {
            return;
        }
        loop {
            tokio::select! {
                _ = tx.closed() => return,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
            }
            let next = tokio::select! {
                _ = tx.closed() => return,
                sample = super::stats::sample(&engine, &c) => sample,
            };
            let mut sample = match next {
                Ok(sample) => sample,
                Err(error) => {
                    tracing::warn!(container = %c.id(), error = %error.message, "container stats stream ended");
                    return;
                }
            };
            sample["precpu_stats"] = previous["cpu_stats"].clone();
            sample["preread"] = previous["read"].clone();
            if tx.send(sample.clone()).await.is_err() {
                return;
            }
            previous = sample;
        }
    });
    Ok(Response::new(body))
}

async fn container_update(
    State(engine): S,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let c = container(&engine, &id)?;
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Update {
        restart_policy: Option<super::model::RestartPolicy>,
    }
    let update: Update = json_body(&body)?;
    let mut warnings = Vec::new();
    if let Some(policy) = update.restart_policy {
        let _op = c.op_lock().await;
        let _admission = c.admit_mutation(&engine, false)?;
        c.update(&engine, |r| {
            r.host_config.restart_policy = policy.clone();
            if let Some(obj) = r.host_config_raw.as_object_mut() {
                obj.insert(
                    "RestartPolicy".into(),
                    serde_json::to_value(&policy).unwrap_or_default(),
                );
            }
        });
    } else {
        warnings.push("only the restart policy can change on a running container".to_string());
    }
    Ok(Json(serde_json::json!({"Warnings": warnings})))
}

async fn container_pause(State(engine): S, Path(id): Path<String>) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    super::containers::pause(&engine, &c, true).await?;
    Ok(no_content())
}

async fn container_unpause(State(engine): S, Path(id): Path<String>) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    super::containers::pause(&engine, &c, false).await?;
    Ok(no_content())
}

// ============================================================================
// Exec
// ============================================================================

async fn exec_create(State(engine): S, Path(id): Path<String>, body: Bytes) -> ApiResult<Response> {
    let c = container(&engine, &id)?;
    let req: super::model::ExecCreateRequest = json_body(&body)?;
    let exec_id = super::exec::create(&engine, &c, req)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"Id": exec_id})),
    )
        .into_response())
}

fn exec_of(engine: &Engine, id: &str) -> ApiResult<Arc<super::exec::Exec>> {
    engine
        .execs
        .lock()
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("No such exec instance: {id}")))
}

async fn exec_start(State(engine): S, Path(id): Path<String>, req: Request) -> ApiResult<Response> {
    let exec = exec_of(&engine, &id)?;
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let start: super::model::ExecStartRequest = json_body(&bytes)?;
    let req = Request::from_parts(parts, Body::empty());
    super::exec::start(&engine, exec, start, req).await
}

async fn exec_resize(State(engine): S, Path(id): Path<String>, Query(q): Q) -> ApiResult<Response> {
    let exec = exec_of(&engine, &id)?;
    let h = q_i64(&q, "h").unwrap_or(24).clamp(1, 1000) as u16;
    let w = q_i64(&q, "w").unwrap_or(80).clamp(1, 1000) as u16;
    super::exec::resize(&exec, h, w);
    Ok(StatusCode::CREATED.into_response())
}

async fn exec_inspect(
    State(engine): S,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let exec = exec_of(&engine, &id)?;
    Ok(Json(super::exec::inspect(&exec)))
}

// ============================================================================
// Images
// ============================================================================

/// A JSON-lines response, as the image endpoints stream their progress.
fn json_stream(body: axum::body::Body) -> Response {
    let mut r = Response::new(body);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

/// Every value a query parameter has (`changes` and `names` repeat).
fn q_all(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

async fn image_pull(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let q: HashMap<String, String> = pairs.iter().cloned().collect();
    if let Some(src) = q.get("fromSrc").filter(|s| !s.is_empty()) {
        let (tx, out) = super::stream::json_lines();
        let src = src.clone();
        let changes = q_all(&pairs, "changes");
        tokio::spawn(async move {
            super::image_ops::import(
                &engine,
                &src,
                q.get("repo").map(String::as_str).unwrap_or(""),
                q.get("tag").map(String::as_str).unwrap_or(""),
                q.get("message").map(String::as_str).unwrap_or(""),
                &changes,
                q.get("platform")
                    .map(String::as_str)
                    .filter(|p| !p.is_empty()),
                body,
                tx,
            )
            .await;
        });
        return Ok(json_stream(out));
    }
    let from = q
        .get("fromImage")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("fromImage or fromSrc is required"))?;
    let tag = q.get("tag").cloned().unwrap_or_default();
    let name = if tag.is_empty() {
        from.clone()
    } else if tag.starts_with("sha256:") {
        format!("{from}@{tag}")
    } else {
        format!("{from}:{tag}")
    };
    let reference = super::images::ImageRef::parse(&name).map_err(ApiError::bad_request)?;
    let platform = q.get("platform").cloned().filter(|p| !p.is_empty());
    let auth =
        super::images::pull_auth(headers.get("X-Registry-Auth").and_then(|h| h.to_str().ok()));
    // Resolve before answering, so a missing image is a 404 as clients expect.
    let meta = super::images::resolve(&reference, &auth, platform.as_deref()).await?;
    let (tx, body) = super::stream::json_lines();
    tokio::spawn(super::images::finish_pull(
        engine, reference, meta, auth, tx,
    ));
    let mut r = Response::new(body);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(r)
}

/// `GET /images/get?names=`: one archive of every named image.
async fn images_get(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
) -> ApiResult<Response> {
    super::image_ops::save(&engine, &q_all(&pairs, "names")).await
}

/// `POST /images/load`: the images of a `docker save` or OCI archive.
async fn image_load(State(engine): S, body: Body) -> ApiResult<Response> {
    let (tx, out) = super::stream::json_lines();
    tokio::spawn(async move { super::image_ops::load(&engine, body, tx).await });
    Ok(json_stream(out))
}

/// `POST /commit`: a new image from a container's changes.
async fn container_commit(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
    body: Bytes,
) -> ApiResult<Response> {
    let q: HashMap<String, String> = pairs.iter().cloned().collect();
    let container = q
        .get("container")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| ApiError::bad_request("container is required"))?;
    let config = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let req = super::image_ops::CommitRequest {
        repo: q.get("repo").cloned().unwrap_or_default(),
        tag: q.get("tag").cloned().unwrap_or_default(),
        comment: q.get("comment").cloned().unwrap_or_default(),
        author: q.get("author").cloned().unwrap_or_default(),
        changes: q_all(&pairs, "changes"),
        config,
    };
    let image = super::image_ops::commit(&engine, container, req).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "Id": image.id })),
    )
        .into_response())
}

async fn image_list(State(engine): S, Query(q): Q) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let f = filters(&q)?;
    let all_containers: Vec<_> = engine
        .containers
        .read()
        .values()
        .map(|c| c.record())
        .collect();
    let mut images = engine.images.all();
    images.sort_by_key(|i| std::cmp::Reverse(i.created()));
    Ok(Json(
        images
            .iter()
            .filter(|i| super::images::matches(i, &f))
            .filter(|i| q_bool(&q, "all") || !i.repo_tags.is_empty() || f.has("dangling"))
            .map(|i| {
                let n = all_containers.iter().filter(|c| c.image_id == i.id).count() as i64;
                i.summary(n)
            })
            .collect(),
    ))
}

async fn image_dispatch(
    State(engine): S,
    Path(rest): Path<String>,
    method: Method,
    Query(q): Q,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if method == Method::GET {
        if let Some(name) = rest.strip_suffix("/json") {
            let img = engine
                .images
                .resolve(name)
                .ok_or_else(|| ApiError::not_found(format!("No such image: {name}")))?;
            return Ok(Json(img.inspect()).into_response());
        }
        if let Some(name) = rest.strip_suffix("/history") {
            let img = engine
                .images
                .resolve(name)
                .ok_or_else(|| ApiError::not_found(format!("No such image: {name}")))?;
            return Ok(Json(img.history()).into_response());
        }
        if let Some(name) = rest.strip_suffix("/get") {
            return super::image_ops::save(&engine, &[name.to_string()]).await;
        }
    }
    if method == Method::POST {
        if let Some(name) = rest.strip_suffix("/tag") {
            let repo = q
                .get("repo")
                .ok_or_else(|| ApiError::bad_request("repo is required"))?;
            engine.images.tag(
                &engine.store,
                name,
                repo,
                q.get("tag").map(String::as_str).unwrap_or(""),
            )?;
            let img = engine.images.resolve(name);
            engine.events.emit(
                "image",
                "tag",
                &img.map(|i| i.id).unwrap_or_default(),
                BTreeMap::from([(
                    "name".to_string(),
                    format!(
                        "{repo}:{}",
                        q.get("tag").map(String::as_str).unwrap_or("latest")
                    ),
                )]),
            );
            return Ok(StatusCode::CREATED.into_response());
        }
        if let Some(name) = rest.strip_suffix("/push") {
            let auth = super::images::pull_auth(
                headers.get("X-Registry-Auth").and_then(|h| h.to_str().ok()),
            );
            let (tx, out) = super::stream::json_lines();
            let (name, tag) = (name.to_string(), q.get("tag").cloned().unwrap_or_default());
            tokio::spawn(async move {
                super::image_ops::push(&engine, &name, &tag, auth, tx).await;
            });
            return Ok(json_stream(out));
        }
    }
    if method == Method::DELETE {
        let containers: Vec<_> = engine
            .containers
            .read()
            .values()
            .map(|c| c.record())
            .collect();
        let out = engine
            .images
            .remove(&engine.store, &rest, q_bool(&q, "force"), |id| {
                containers
                    .iter()
                    .find(|c| c.image_id == id)
                    .map(|c| c.id.clone())
            })?;
        for item in &out {
            if let Some(id) = item.get("Deleted").and_then(|v| v.as_str()) {
                engine.events.emit("image", "delete", id, BTreeMap::new());
            } else if let Some(tag) = item.get("Untagged").and_then(|v| v.as_str()) {
                engine.events.emit(
                    "image",
                    "untag",
                    tag,
                    BTreeMap::from([("name".to_string(), tag.to_string())]),
                );
            }
        }
        return Ok(Json(out).into_response());
    }
    Err(ApiError::not_found("page not found"))
}

async fn image_prune(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
) -> ApiResult<Json<serde_json::Value>> {
    let f = prune_filters(&pairs, &["dangling", "label", "label!", "until"])?;
    let dangling_only = f.dangling();
    let used: std::collections::HashSet<String> = engine
        .containers
        .read()
        .values()
        .map(|c| c.record().image_id)
        .collect();
    let mut deleted = Vec::new();
    for img in engine.images.all() {
        if used.contains(&img.id) || (dangling_only && !img.repo_tags.is_empty()) {
            continue;
        }
        let created = img.config["created"].as_str().unwrap_or("");
        if !f.admits(created, &img.labels()) {
            continue;
        }
        if let Ok(out) = engine.images.remove(&engine.store, &img.id, true, |_| None) {
            deleted.extend(out);
        }
    }
    Ok(Json(
        serde_json::json!({"ImagesDeleted": deleted, "SpaceReclaimed": 0}),
    ))
}

// ============================================================================
// Volumes
// ============================================================================

async fn volume_list(State(engine): S, Query(q): Q) -> ApiResult<Json<serde_json::Value>> {
    let f = filters(&q)?;
    let volumes: Vec<serde_json::Value> = engine
        .volumes
        .all()
        .iter()
        .filter(|v| {
            super::volumes::matches(v, &f, super::containers::volume_in_use(&engine, &v.name))
        })
        .map(|v| engine.volumes.inspect(v))
        .collect();
    Ok(Json(
        serde_json::json!({"Volumes": volumes, "Warnings": []}),
    ))
}

async fn volume_create(State(engine): S, body: Bytes) -> ApiResult<Response> {
    let req: super::model::VolumeCreateRequest = json_body(&body)?;
    if !req.driver.is_empty() && req.driver != "local" {
        return Err(ApiError::bad_request(format!(
            "volume driver \"{}\" is not supported (local is)",
            req.driver
        )));
    }
    let (v, created) = engine.volumes.create(
        &engine.store,
        Some(req.name.as_str()),
        req.labels,
        req.driver_opts,
        false,
    )?;
    if created {
        engine.events.emit(
            "volume",
            "create",
            &v.name,
            BTreeMap::from([("driver".to_string(), "local".to_string())]),
        );
    }
    Ok((StatusCode::CREATED, Json(engine.volumes.inspect(&v))).into_response())
}

async fn volume_inspect(
    State(engine): S,
    Path(name): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let v = engine
        .volumes
        .get(&name)
        .ok_or_else(|| ApiError::not_found(format!("get {name}: no such volume")))?;
    Ok(Json(engine.volumes.inspect(&v)))
}

async fn volume_remove(
    State(engine): S,
    Path(name): Path<String>,
    Query(q): Q,
) -> ApiResult<Response> {
    if engine.volumes.get(&name).is_none() {
        if q_bool(&q, "force") {
            return Ok(no_content());
        }
        return Err(ApiError::not_found(format!("get {name}: no such volume")));
    }
    if super::containers::volume_in_use(&engine, &name) {
        return Err(ApiError::conflict(format!(
            "remove {name}: volume is in use"
        )));
    }
    engine.volumes.remove(&engine.store, &name)?;
    engine
        .events
        .emit("volume", "destroy", &name, BTreeMap::new());
    Ok(no_content())
}

async fn volume_prune(
    State(engine): S,
    Query(pairs): Query<Vec<(String, String)>>,
) -> ApiResult<Json<serde_json::Value>> {
    let f = prune_filters(&pairs, &["all", "label", "label!"])?;
    let all = f.all();
    let mut deleted = Vec::new();
    for v in engine.volumes.all() {
        if super::containers::volume_in_use(&engine, &v.name) {
            continue;
        }
        if !all && !v.anonymous {
            continue;
        }
        if !v.options.is_empty() {
            continue;
        }
        if !f.admits(&v.created, &v.labels) {
            continue;
        }
        engine.volumes.remove(&engine.store, &v.name)?;
        engine
            .events
            .emit("volume", "destroy", &v.name, BTreeMap::new());
        deleted.push(v.name);
    }
    Ok(Json(
        serde_json::json!({"VolumesDeleted": deleted, "SpaceReclaimed": 0}),
    ))
}

#[cfg(test)]
mod event_tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn listener_changes_do_not_rescan_history_but_lifecycle_events_still_arrive() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let socket = root.path().join("guest.sock");
        let record = serde_json::from_value(serde_json::json!({
            "id":"a".repeat(64),"name":"web","created":"2026-11-18T00:00:00Z","image":"fixture","image_id":"fixture","pull_ref":"","machine":"fixture","agent_socket":socket,
            "config":{},"host_config":{},"host_config_raw":{},"networks":{},"path":"/web","args":[],"restart_count":0,"ports":[],"mounts":[],
            "state":{"status":"running","pid":123,"exit_code":0,"error":"","started_at":"2026-11-18T00:00:01Z","finished_at":"","oom_killed":false}
        })).unwrap();
        engine.store.save_container(&record).unwrap();
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let response = request(engine.clone(), &[("smol_apps", "true".into())]).await;
        let mut stream = response.into_body().into_data_stream();
        let (mut guest, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let length = guest.read_u32().await.unwrap();
        let mut bytes = vec![0; length as usize];
        guest.read_exact(&mut bytes).await.unwrap();
        assert!(matches!(
            smolvm_protocol::binary_stream::decode_request(&bytes)
                .unwrap()
                .body,
            smolvm_protocol::AgentRequest::WatchListeners
        ));
        guest
            .write_all(
                &smolvm_protocol::encode_message(&smolvm_protocol::AgentResponse::ok_with_data(
                    serde_json::json!({"protocol":"smol-listener-watch-v1"}),
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        // The initial scan is complete before the watch handshake arrives.
        let scans = engine.events.history_reads();
        assert!(scans > 0);
        for generation in 1u64..=10 {
            guest.write_all(&generation.to_le_bytes()).await.unwrap();
            let line = tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let event: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(event["Type"], "smol");
            assert_eq!(event["Action"], "app_ports");
        }
        assert_eq!(
            engine.events.history_reads(),
            scans,
            "ephemeral listener events reread persistent history"
        );
        let writer = super::super::events::Events::persistent(&engine.config.root).unwrap();
        writer.emit("container", "start", "external-supervisor", BTreeMap::new());
        let line = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(event["Actor"]["ID"], "external-supervisor");
        assert!(engine.events.history_reads() > scans);
        drop(stream);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), guest.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    async fn request(engine: Arc<Engine>, query: &[(&str, String)]) -> Response {
        events(
            State(engine),
            Query(
                query
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
            ),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn events_published_before_the_stream_task_runs_are_delivered_once() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let response = request(engine.clone(), &[]).await;
        let writer = super::super::events::Events::persistent(&engine.config.root).unwrap();
        for id in ["one", "two", "three"] {
            writer.emit("container", "start", id, BTreeMap::new());
        }
        let mut stream = response.into_body().into_data_stream();
        for id in ["one", "two", "three"] {
            let line = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let event: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(event["Actor"]["ID"], id);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), stream.next())
                .await
                .is_err()
        );
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while Arc::strong_count(&engine) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disconnected stream kept its engine and watcher alive");
    }

    #[tokio::test]
    async fn delayed_publication_is_not_discarded_by_a_newer_timestamp() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let response = request(engine.clone(), &[("since", "0".into())]).await;
        let mut stream = response.into_body().into_data_stream();
        engine
            .events
            .emit("container", "start", "newer", BTreeMap::new());
        let line = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut delayed: serde_json::Value = serde_json::from_slice(&line).unwrap();
        let stamp = delayed["timeNano"].as_i64().unwrap() - 1;
        delayed["timeNano"] = stamp.into();
        delayed["Actor"]["ID"] = "delayed".into();
        let dir = engine.config.root.join("events");
        let temp = dir.join("delayed.tmp");
        std::fs::write(&temp, delayed.to_string()).unwrap();
        std::fs::rename(temp, dir.join(format!("{stamp}-delayed.json"))).unwrap();
        let line = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let delivered: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(delivered["Actor"]["ID"], "delayed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_subscribers_receive_a_burst_while_history_is_pruned() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        for n in 0..2048 {
            engine
                .events
                .emit("container", "seed", &n.to_string(), BTreeMap::new());
        }
        let mut readers = Vec::new();
        for _ in 0..4 {
            let response = request(engine.clone(), &[]).await;
            readers.push(tokio::spawn(async move {
                let mut stream = response.into_body().into_data_stream();
                let mut ids = std::collections::BTreeSet::new();
                for _ in 0..30 {
                    let line = tokio::time::timeout(Duration::from_secs(10), stream.next())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    let event: serde_json::Value = serde_json::from_slice(&line).unwrap();
                    assert!(
                        ids.insert(event["Actor"]["ID"].as_str().unwrap().to_string()),
                        "duplicate event"
                    );
                }
                assert_eq!(ids, (0..30).map(|n| format!("burst-{n}")).collect());
                assert!(
                    tokio::time::timeout(Duration::from_millis(200), stream.next())
                        .await
                        .is_err()
                );
            }));
        }
        let writer = super::super::events::Events::persistent(&engine.config.root).unwrap();
        for n in 0..30 {
            writer.emit("container", "start", &format!("burst-{n}"), BTreeMap::new());
            tokio::task::yield_now().await;
        }
        for reader in readers {
            reader.await.unwrap();
        }
    }

    #[tokio::test]
    async fn until_deadline_ends_an_idle_filtered_stream() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let until = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 1;
        let response = request(
            engine.clone(),
            &[
                ("until", until.to_string()),
                ("filters", r#"{"event":["die"]}"#.into()),
            ],
        )
        .await;
        engine
            .events
            .emit("container", "start", "one", BTreeMap::new());
        let bytes = tokio::time::timeout(
            Duration::from_secs(3),
            axum::body::to_bytes(response.into_body(), 1024),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn historical_events_work_without_registering_a_live_watch() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        // A historical request must finish even if no live watch can be made.
        std::fs::remove_dir(engine.config.root.join("events")).unwrap();
        let response = request(
            engine.clone(),
            &[("since", "1".into()), ("until", "2".into())],
        )
        .await;
        assert!(axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap()
            .is_empty());
        let error = events(State(engine), Query(HashMap::new()))
            .await
            .unwrap_err();
        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error.message.contains("Cannot watch engine events"));
    }

    #[tokio::test]
    async fn reconnect_replays_history_with_filters_and_inclusive_time_bounds() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::test_engine(root.path());
        let dir = engine.config.root.join("events");
        for (stamp, id, action) in [
            (1, "before", "start"),
            (2, "first", "start"),
            (2, "second", "start"),
            (2, "filtered", "die"),
            (3, "last", "start"),
            (4, "after", "start"),
        ] {
            let event = serde_json::json!({"Type":"container","Action":action,
                "Actor":{"ID":id,"Attributes":{}},"scope":"local","time":stamp,"timeNano":stamp*1_000_000_000_i64});
            std::fs::write(
                dir.join(format!("{}-{id}.json", stamp * 1_000_000_000_i64)),
                event.to_string(),
            )
            .unwrap();
        }
        for _ in 0..2 {
            let response = request(
                engine.clone(),
                &[
                    ("since", "2".into()),
                    ("until", "3".into()),
                    ("filters", r#"{"event":["start"]}"#.into()),
                ],
            )
            .await;
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let events: Vec<serde_json::Value> = bytes
                .split(|b| *b == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();
            let ids: Vec<_> = events
                .iter()
                .map(|event| event["Actor"]["ID"].as_str().unwrap())
                .collect();
            assert_eq!(ids, ["first", "second", "last"]);
        }
        // The Docker CLI sends local midnight on 1970-01-01 in UTC+8 as negative seconds.
        let response = request(
            engine,
            &[("since", "-28800.000000000".into()), ("until", "1".into())],
        )
        .await;
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(event["Actor"]["ID"], "before");
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn login(registry: &MockServer) -> ApiResult<Json<serde_json::Value>> {
        let body = serde_json::json!({
            "username": "u",
            "password": "p",
            "serveraddress": registry.uri(),
        });
        auth(Bytes::from(body.to_string())).await
    }

    #[tokio::test]
    async fn a_login_is_checked_with_the_registry_it_names() {
        let probe =
            || Mock::given(method("HEAD")).and(path("/v2/library/hello-world/manifests/latest"));
        let refusing = MockServer::start().await;
        probe()
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&refusing)
            .await;
        let refused = login(&refusing).await.expect_err("a refused login");
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

        let accepting = MockServer::start().await;
        probe()
            .respond_with(ResponseTemplate::new(200).insert_header(
                "docker-content-digest",
                format!("sha256:{}", "a".repeat(64)),
            ))
            .expect(1)
            .mount(&accepting)
            .await;
        assert_eq!(
            login(&accepting).await.unwrap().0["Status"],
            "Login Succeeded"
        );
    }
}

#[cfg(test)]
mod prune_tests {
    use super::*;
    use crate::engine::{
        containers::{Container, ContainerRecord},
        images::ImageRecord,
        test_engine, util,
    };
    use serde_json::{json, Value};
    use tower::ServiceExt;

    const OLD: &str = "2020-01-01T00:00:00Z";

    fn engine(root: &std::path::Path) -> Arc<Engine> {
        let mut engine = test_engine(root);
        // Act as a supervisor so container removal runs in this process.
        Arc::get_mut(&mut engine).unwrap().owner = Some(util::new_id());
        engine
    }

    async fn prune(
        engine: &Arc<Engine>,
        resource: &str,
        filters: Value,
        expected: StatusCode,
    ) -> Value {
        let url = reqwest::Url::parse_with_params(
            &format!("http://localhost/v1.51/{resource}/prune"),
            [("filters", filters.to_string())],
        )
        .unwrap();
        let request = axum::http::Request::post(url.as_str())
            .body(Body::empty())
            .unwrap();
        let response = router(engine.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "{resource}: {filters}");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn stopped(engine: &Engine, name: &str, created: &str, labels: Value) -> String {
        let id = util::new_id();
        let record = serde_json::from_value(json!({
            "id": id, "name": name, "created": created, "config": {"Labels": labels},
            "image": "", "image_id": "", "pull_ref": "", "machine": "",
            "host_config": {}, "host_config_raw": {}, "networks": {}, "path": "sh",
            "args": [], "restart_count": 0, "ports": [], "mounts": [],
            "state": {
                "status": "exited", "pid": 0, "exit_code": 0, "error": "",
                "started_at": created, "finished_at": created, "oom_killed": false
            }
        }))
        .unwrap();
        engine.store.save_container(&record).unwrap();
        id
    }

    fn untagged(engine: &Engine, created: &str, labels: Value) -> String {
        let id = format!("sha256:{}", util::new_id());
        let record = ImageRecord {
            id: id.clone(),
            repo_tags: Vec::new(),
            repo_digests: Vec::new(),
            pull_ref: String::new(),
            config: json!({"created": created, "config": {"Labels": labels}}),
            size: 1,
            pulled: util::now_rfc3339(),
            last_tag_time: String::new(),
        };
        engine.images.insert(&engine.store, record).unwrap();
        id
    }

    async fn volume(engine: &Arc<Engine>, name: &str, labels: Value) {
        let body = json!({"Name": name, "Labels": labels});
        volume_create(State(engine.clone()), Bytes::from(body.to_string()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn container_prune_keeps_recent_and_excluded_containers() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = stopped(&engine, "old", OLD, json!({"stage": "ci"}));
        let recent = stopped(&engine, "new", &util::now_rfc3339(), json!({"stage": "ci"}));
        let pinned = stopped(
            &engine,
            "pinned",
            OLD,
            json!({"stage": "ci", "keep": "true"}),
        );
        let other = stopped(&engine, "other", OLD, json!({"stage": "prod"}));

        let filters = json!({
            "until": {"24h": true},
            "label": {"stage=ci": true},
            "label!": {"keep=true": true}
        });
        let report = prune(&engine, "containers", filters, StatusCode::OK).await;
        assert_eq!(report["ContainersDeleted"], json!([old]));
        assert!(engine.find_container(&old).is_none());
        assert!(engine.find_container(&recent).is_some());
        assert!(engine.find_container(&pinned).is_some());
        assert!(engine.find_container(&other).is_some());
    }

    #[tokio::test]
    async fn image_prune_keeps_recent_and_excluded_images() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = untagged(&engine, OLD, json!({"stage": "ci"}));
        let recent = untagged(&engine, &util::now_rfc3339(), json!({"stage": "ci"}));
        let pinned = untagged(&engine, OLD, json!({"stage": "ci", "keep": ""}));
        let other = untagged(&engine, OLD, json!({}));

        let filters = json!({
            "until": {"24h": true},
            "label": {"stage=ci": true},
            "label!": {"keep": true}
        });
        let report = prune(&engine, "images", filters, StatusCode::OK).await;
        assert_eq!(report["ImagesDeleted"], json!([{"Deleted": old}]));
        assert!(engine.images.resolve(&old).is_none());
        assert!(engine.images.resolve(&recent).is_some());
        assert!(engine.images.resolve(&pinned).is_some());
        assert!(engine.images.resolve(&other).is_some());
    }

    #[tokio::test]
    async fn prune_uses_daemon_local_time_for_until_without_a_timezone() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let zone = *chrono::Local::now().offset();
        let cutoff = format!("2017-01-04T00:00:00{zone}");
        let after = format!("2017-01-04T00:00:00.000000001{zone}");
        let container = stopped(&engine, "at", &cutoff, json!({}));
        let newer_container = stopped(&engine, "after", &after, json!({}));
        let image = untagged(&engine, &cutoff, json!({}));
        let newer_image = untagged(&engine, &after, json!({}));

        let filters = json!({"until": {"2017-01-04T00:00:00": true}});
        let report = prune(&engine, "containers", filters.clone(), StatusCode::OK).await;
        assert_eq!(report["ContainersDeleted"], json!([container]));
        assert!(engine.find_container(&container).is_none());
        assert!(engine.find_container(&newer_container).is_some());

        let report = prune(&engine, "images", filters, StatusCode::OK).await;
        assert_eq!(report["ImagesDeleted"], json!([{"Deleted": image}]));
        assert!(engine.images.resolve(&image).is_none());
        assert!(engine.images.resolve(&newer_image).is_some());
    }

    #[tokio::test]
    async fn volume_prune_only_removes_matching_named_volumes_without_keep() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        volume(&engine, "scratch", json!({"stage": "ci"})).await;
        volume(&engine, "cache", json!({"stage": "ci", "keep": ""})).await;
        volume(&engine, "data", json!({})).await;

        let filters = json!({
            "all": {"true": true},
            "label": {"stage=ci": true},
            "label!": {"keep": true}
        });
        let report = prune(&engine, "volumes", filters, StatusCode::OK).await;
        assert_eq!(report["VolumesDeleted"], json!(["scratch"]));
        assert!(engine.volumes.get("scratch").is_none());
        assert!(engine.volumes.get("cache").is_some());
        assert!(engine.volumes.get("data").is_some());
    }

    #[tokio::test]
    async fn refused_prune_filters_return_400_without_removing_anything() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let container = stopped(&engine, "stopped", OLD, json!({}));
        let image = untagged(&engine, OLD, json!({}));
        volume(&engine, "data", json!({})).await;

        for (resource, filters) in [
            ("containers", json!({"name": {"web": true}})),
            ("images", json!({"until": {"yesterday": true}})),
            (
                "volumes",
                json!({"all": {"true": true}, "until": {"24h": true}}),
            ),
        ] {
            prune(&engine, resource, filters, StatusCode::BAD_REQUEST).await;
        }
        assert!(engine.find_container(&container).is_some());
        assert!(engine.images.resolve(&image).is_some());
        assert!(engine.volumes.get("data").is_some());
    }

    async fn network(engine: &Arc<Engine>, name: &str, created: &str, labels: Value) -> String {
        let body = json!({"Name": name, "Labels": labels});
        let request = axum::http::Request::post("/v1.51/networks/create")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router(engine.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let created_body: Value = serde_json::from_slice(&bytes).unwrap();
        let id = created_body["Id"].as_str().unwrap().to_string();
        let mut record = engine.networks.find(&id).unwrap();
        record.created = created.to_string();
        engine
            .store
            .save_object("networks", &record.id, &record)
            .unwrap();
        engine.networks.refresh(&engine.store).unwrap();
        id
    }

    fn tag_builtin_network(engine: &Engine, name: &str, created: &str, labels: Value) {
        let mut record = engine.networks.find(name).unwrap();
        assert!(record.builtin);
        record.created = created.to_string();
        record.labels = serde_json::from_value(labels).unwrap();
        engine
            .store
            .save_object("networks", &record.id, &record)
            .unwrap();
        engine.networks.refresh(&engine.store).unwrap();
    }

    fn attach_container(engine: &Engine, name: &str, status: &str, network_name: &str) {
        let mut networks = serde_json::Map::new();
        networks.insert(
            network_name.to_string(),
            json!({
                "network_id": network_name,
                "endpoint_id": util::new_id(),
                "aliases": []
            }),
        );
        let record: ContainerRecord = serde_json::from_value(json!({
            "id": util::new_id(), "name": name, "created": OLD,
            "config": {"Labels": {}},
            "image": "", "image_id": "", "pull_ref": "", "machine": "",
            "host_config": {}, "host_config_raw": {}, "networks": networks,
            "path": "sh", "args": [], "restart_count": 0, "ports": [], "mounts": [],
            "state": {
                "status": status, "pid": 0, "exit_code": 0, "error": "",
                "started_at": OLD, "finished_at": OLD, "oom_killed": false
            }
        }))
        .unwrap();
        engine.store.save_container(&record).unwrap();
        engine
            .containers
            .write()
            .insert(record.id.clone(), Container::from_record(record));
    }

    #[tokio::test]
    async fn network_prune_keeps_recent_and_excluded_networks() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = network(&engine, "old-net", OLD, json!({"stage": "ci"})).await;
        let recent = network(
            &engine,
            "recent-net",
            &util::now_rfc3339(),
            json!({"stage": "ci"}),
        )
        .await;
        let pinned = network(
            &engine,
            "pinned-net",
            OLD,
            json!({"stage": "ci", "keep": ""}),
        )
        .await;
        let other = network(&engine, "other-net", OLD, json!({"stage": "prod"})).await;

        let filters = json!({
            "until": {"24h": true},
            "label": {"stage=ci": true},
            "label!": {"keep": true}
        });
        let report = prune(&engine, "networks", filters, StatusCode::OK).await;
        assert_eq!(report["NetworksDeleted"], json!(["old-net"]));
        assert!(engine.networks.find(&old).is_none());
        assert!(engine.networks.find(&recent).is_some());
        assert!(engine.networks.find(&pinned).is_some());
        assert!(engine.networks.find(&other).is_some());
    }

    #[tokio::test]
    async fn network_prune_preserves_matching_builtin_and_in_use_networks() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let labels = json!({"stage": "ci"});
        tag_builtin_network(&engine, "bridge", OLD, labels.clone());
        let in_use_running = network(&engine, "in-use-running", OLD, labels.clone()).await;
        let in_use_stopped = network(&engine, "in-use-stopped", OLD, labels.clone()).await;
        let idle = network(&engine, "idle-net", OLD, labels).await;
        attach_container(&engine, "running-box", "running", "in-use-running");
        attach_container(&engine, "stopped-box", "exited", "in-use-stopped");

        let report = prune(
            &engine,
            "networks",
            json!({
                "until": {"24h": true},
                "label": {"stage=ci": true},
                "label!": {"keep": true}
            }),
            StatusCode::OK,
        )
        .await;
        assert_eq!(report["NetworksDeleted"], json!(["idle-net"]));
        assert!(engine.networks.find(&idle).is_none());
        assert!(engine.networks.find("bridge").is_some());
        assert!(engine.networks.find(&in_use_running).is_some());
        assert!(engine.networks.find(&in_use_stopped).is_some());
    }

    async fn check_network_prune_ambiguous_label(filters: serde_json::Value) {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let dual = network(
            &engine,
            "dual-net",
            OLD,
            json!({"keep": "true", "keep!": "true"}),
        )
        .await;
        let literal = network(&engine, "literal-net", OLD, json!({"keep!": "true"})).await;
        let other = network(&engine, "other-net", OLD, json!({})).await;
        let report = prune(&engine, "networks", filters, StatusCode::OK).await;
        assert_eq!(report["NetworksDeleted"], json!(["literal-net"]));
        assert!(engine.networks.find(&dual).is_some());
        assert!(engine.networks.find(&literal).is_none());
        assert!(engine.networks.find(&other).is_some());
    }

    #[tokio::test]
    async fn network_prune_keeps_protected_networks_with_list_labels() {
        check_network_prune_ambiguous_label(json!({"label": ["keep!=true"]})).await;
    }

    #[tokio::test]
    async fn network_prune_keeps_protected_networks_with_map_labels() {
        check_network_prune_ambiguous_label(json!({"label": {"keep!=true": true}})).await;
    }

    #[tokio::test]
    async fn network_prune_matches_literal_values_and_exclusions() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = network(&engine, "old-net", OLD, json!({"note": "a!=b"})).await;
        let pinned = network(
            &engine,
            "pinned-net",
            OLD,
            json!({"note": "a!=b", "keep!": "true"}),
        )
        .await;
        let other = network(&engine, "other-net", OLD, json!({"note": "x!=b"})).await;

        let filters = json!({"label": ["note=a!=b"], "label!": ["keep!=true"]});
        let report = prune(&engine, "networks", filters, StatusCode::OK).await;
        assert_eq!(report["NetworksDeleted"], json!(["old-net"]));
        assert!(engine.networks.find(&old).is_none());
        assert!(engine.networks.find(&pinned).is_some());
        assert!(engine.networks.find(&other).is_some());
    }

    #[tokio::test]
    async fn network_prune_uses_daemon_local_time_for_until_without_a_timezone() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let zone = *chrono::Local::now().offset();
        let cutoff = format!("2017-01-04T00:00:00{zone}");
        let after = format!("2017-01-04T00:00:00.000000001{zone}");
        let at = network(&engine, "at-net", &cutoff, json!({})).await;
        let newer = network(&engine, "after-net", &after, json!({})).await;

        let filters = json!({"until": {"2017-01-04T00:00:00": true}});
        let report = prune(&engine, "networks", filters, StatusCode::OK).await;
        assert_eq!(report["NetworksDeleted"], json!(["at-net"]));
        assert!(engine.networks.find(&at).is_none());
        assert!(engine.networks.find(&newer).is_some());
    }

    #[tokio::test]
    async fn network_prune_refuses_invalid_and_duplicate_filters_with_400() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = network(&engine, "keep-me", OLD, json!({})).await;

        for filters in [
            json!({"name": {"web": true}}),
            json!({"label": "stage=ci"}),
            json!({"until": {"yesterday": true}}),
        ] {
            prune(&engine, "networks", filters, StatusCode::BAD_REQUEST).await;
        }

        let duplicate_url = reqwest::Url::parse_with_params(
            "http://localhost/v1.51/networks/prune",
            [
                ("filters", r#"{"until":{"24h":true}}"#),
                ("filters", r#"{"label":{"stage=ci":true}}"#),
            ],
        )
        .unwrap();
        let request = axum::http::Request::post(duplicate_url.as_str())
            .body(Body::empty())
            .unwrap();
        let response = router(engine.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let invalid_json_url = reqwest::Url::parse_with_params(
            "http://localhost/v1.51/networks/prune",
            [("filters", "{not-json")],
        )
        .unwrap();
        let request = axum::http::Request::post(invalid_json_url.as_str())
            .body(Body::empty())
            .unwrap();
        let response = router(engine.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        assert!(engine.networks.find(&old).is_some());
    }
}

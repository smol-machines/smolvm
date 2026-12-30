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
fn prune_filters(pairs: &[(String, String)], accepted: &[&str]) -> ApiResult<PruneFilters> {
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

    const OLD: &str = "2020-01-01T00:00:00Z";

    /// An engine that removes its containers itself, as a supervisor does.
    fn engine(root: &std::path::Path) -> Arc<Engine> {
        Engine::open_with_db(
            super::super::EngineConfig {
                root: root.join("engine"),
                socket: root.join("api.sock"),
            },
            Some(super::super::util::new_id()),
            crate::db::SmolvmDb::open_at(&root.join("test.db")).unwrap(),
        )
        .unwrap()
    }

    fn query(filters: serde_json::Value) -> Query<Vec<(String, String)>> {
        Query(vec![("filters".into(), filters.to_string())])
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn sorted(report: &serde_json::Value, key: &str) -> Vec<String> {
        let mut names: Vec<String> = report[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    }

    fn stopped(engine: &Arc<Engine>, name: &str, created: &str, labels: &[(&str, &str)]) -> String {
        let id = super::super::util::new_id();
        let record: super::super::containers::ContainerRecord =
            serde_json::from_value(serde_json::json!({
                "id":id,"name":name,"created":created,"image":"","image_id":"","pull_ref":"",
                "machine":"","config":{"Labels":self::labels(labels)},"host_config":{},
                "host_config_raw":{},"networks":{},"path":"sh","args":[],"restart_count":0,
                "ports":[],"mounts":[],
                "state":{"status":"exited","pid":0,"exit_code":0,"error":"","started_at":created,
                    "finished_at":created,"oom_killed":false}
            }))
            .unwrap();
        engine.store.save_container(&record).unwrap();
        engine.containers.write().insert(
            id.clone(),
            super::super::containers::Container::from_record(record),
        );
        id
    }

    fn untagged(engine: &Engine, digit: char, created: &str, labels: &[(&str, &str)]) -> String {
        let id = format!("sha256:{}", digit.to_string().repeat(64));
        let record = super::super::images::ImageRecord {
            id: id.clone(),
            repo_tags: Vec::new(),
            repo_digests: Vec::new(),
            pull_ref: String::new(),
            config: serde_json::json!({
                "created": created,
                "config": {"Labels": self::labels(labels)},
            }),
            size: 1,
            pulled: super::super::util::now_rfc3339(),
            last_tag_time: String::new(),
        };
        engine.images.insert(&engine.store, record).unwrap();
        id
    }

    fn volume(engine: &Engine, name: &str, labels: &[(&str, &str)]) {
        engine
            .volumes
            .create(
                &engine.store,
                Some(name),
                self::labels(labels),
                BTreeMap::new(),
                false,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn container_prune_spares_what_was_created_after_until() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let old = stopped(&engine, "old", OLD, &[]);
        let recent = stopped(&engine, "recent", &super::super::util::now_rfc3339(), &[]);
        let report = container_prune(
            State(engine.clone()),
            query(serde_json::json!({"until": {"24h": true}})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(sorted(&report, "ContainersDeleted"), [old.as_str()]);
        assert!(engine.find_container(&old).is_none());
        assert!(engine.find_container(&recent).is_some());
        assert!(engine.store.load_container(&recent).unwrap().is_some());
    }

    #[tokio::test]
    async fn container_prune_spares_what_a_negated_label_names() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let kept = stopped(&engine, "kept", OLD, &[("keep", "true")]);
        let other = stopped(&engine, "other", OLD, &[("keep", "false")]);
        let plain = stopped(&engine, "plain", OLD, &[]);
        let report = container_prune(
            State(engine.clone()),
            query(serde_json::json!({"label!": {"keep=true": true}})),
        )
        .await
        .unwrap()
        .0;
        let mut pruned = vec![other, plain];
        pruned.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), pruned);
        assert!(engine.find_container(&kept).is_some());
    }

    #[tokio::test]
    async fn image_prune_spares_recent_and_excluded_images() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let kept = untagged(&engine, 'a', OLD, &[("keep", "")]);
        let old = untagged(&engine, 'b', OLD, &[]);
        let recent = untagged(&engine, 'c', &super::super::util::now_rfc3339(), &[]);
        let report = image_prune(
            State(engine.clone()),
            query(serde_json::json!({"until": {"24h": true}, "label!": {"keep": true}})),
        )
        .await
        .unwrap()
        .0;
        let deleted: Vec<_> = report["ImagesDeleted"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["Deleted"].as_str())
            .collect();
        assert_eq!(deleted, [old.as_str()]);
        assert!(engine.images.resolve(&kept).is_some());
        assert!(engine.images.resolve(&recent).is_some());
    }

    #[tokio::test]
    async fn volume_prune_spares_what_a_negated_label_names() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        volume(&engine, "pinned", &[("keep", "")]);
        volume(&engine, "scratch", &[]);
        let report = volume_prune(
            State(engine.clone()),
            query(serde_json::json!({"all": {"true": true}, "label!": {"keep": true}})),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(sorted(&report, "VolumesDeleted"), ["scratch"]);
        assert!(engine.volumes.get("pinned").is_some());
        assert!(engine.volumes.mountpoint("pinned").is_dir());
    }

    #[tokio::test]
    async fn a_prune_refuses_a_filter_it_cannot_apply() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let container = stopped(&engine, "stopped", OLD, &[]);
        let image = untagged(&engine, 'a', OLD, &[]);
        volume(&engine, "data", &[]);
        for filters in [
            serde_json::json!({"name": {"other": true}}),
            serde_json::json!({"until": {"yesterday": true}}),
            serde_json::json!({"until": {"24h": true, "48h": true}}),
        ] {
            let error = container_prune(State(engine.clone()), query(filters.clone()))
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST, "{filters}");
            let error = image_prune(State(engine.clone()), query(filters.clone()))
                .await
                .unwrap_err();
            assert_eq!(error.status, StatusCode::BAD_REQUEST, "{filters}");
        }
        // Docker's volumes have no `until`: the client is told, not obeyed in part.
        let error = volume_prune(
            State(engine.clone()),
            query(serde_json::json!({"all": {"true": true}, "until": {"24h": true}})),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.message, "invalid filter 'until'");
        assert!(engine.find_container(&container).is_some());
        assert!(engine.images.resolve(&image).is_some());
        assert!(engine.volumes.get("data").is_some());
    }

    fn percent_encode(input: &str) -> String {
        let mut out = String::with_capacity(input.len() * 3);
        for byte in input.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(byte as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
        out
    }

    async fn post_prune(
        engine: Arc<Engine>,
        resource: &str,
        raw_query: &str,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let uri = if raw_query.is_empty() {
            format!("/v1.51/{resource}/prune")
        } else {
            format!("/v1.51/{resource}/prune?{raw_query}")
        };
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = router(engine).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    async fn post_prune_filters(
        engine: Arc<Engine>,
        resource: &str,
        filters: &str,
    ) -> (StatusCode, serde_json::Value) {
        let query = format!("filters={}", percent_encode(filters));
        post_prune(engine, resource, &query).await
    }

    fn image_record(
        engine: &Engine,
        digit: char,
        repo_tags: Vec<String>,
        config: serde_json::Value,
        pulled: &str,
    ) -> String {
        let id = format!("sha256:{}", digit.to_string().repeat(64));
        let record = super::super::images::ImageRecord {
            id: id.clone(),
            repo_tags,
            repo_digests: Vec::new(),
            pull_ref: String::new(),
            config,
            size: 1,
            pulled: pulled.to_string(),
            last_tag_time: String::new(),
        };
        engine.images.insert(&engine.store, record).unwrap();
        id
    }

    fn anonymous_volume(engine: &Engine, name: &str, labels: &[(&str, &str)]) {
        engine
            .volumes
            .create(
                &engine.store,
                Some(name),
                self::labels(labels),
                BTreeMap::new(),
                true,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn prune_accepts_until_without_a_timezone() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let zone = *chrono::Local::now().offset();
        let cutoff = format!("2017-01-04T00:00:00{zone}");
        let after = format!("2017-01-04T00:00:00.000000001{zone}");
        let at = stopped(&engine, "at", &cutoff, &[]);
        let newer = stopped(&engine, "newer", &after, &[]);
        let image = untagged(&engine, 'a', &cutoff, &[]);
        let newer_image = untagged(&engine, 'b', &after, &[]);
        let filters = r#"{"until":["2017-01-04T00:00:00"]}"#;
        let (status, report) = post_prune_filters(engine.clone(), "containers", filters).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(sorted(&report, "ContainersDeleted"), [at]);
        assert!(engine.find_container(&newer).is_some());
        let (status, report) = post_prune_filters(engine.clone(), "images", filters).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert!(engine.images.resolve(&image).is_none());
        assert!(engine.images.resolve(&newer_image).is_some());
    }

    #[tokio::test]
    async fn until_keeps_nanosecond_precision_and_honors_offsets() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let c_offset = stopped(&engine, "offset", "2026-01-01T20:00:00+08:00", &[]);
        let c_before = stopped(&engine, "before", "2026-01-01T23:59:59.999999999Z", &[]);
        let c_exact = stopped(&engine, "exact", "2026-01-02T00:00:00Z", &[]);
        let c_after = stopped(&engine, "after", "2026-01-02T00:00:00.000000001Z", &[]);

        // 1 ns before 2026-01-02T00:00:00Z must not round up and delete c_exact.
        let (status, report) = post_prune_filters(
            engine.clone(),
            "containers",
            r#"{"until":["1767311999.999999999"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut expected = vec![c_offset.clone(), c_before.clone()];
        expected.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), expected);
        assert!(engine.find_container(&c_exact).is_some());
        assert!(engine.find_container(&c_after).is_some());

        // 1 ns after 2026-01-02T00:00:00Z must not round down and spare c_after.
        let (status, report) = post_prune_filters(
            engine.clone(),
            "containers",
            r#"{"until":["1767312000.000000001"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut expected = vec![c_exact.clone(), c_after.clone()];
        expected.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), expected);

        // Explicit timezone offsets on both `until` and `created` are evaluated accurately.
        let earlier = stopped(&engine, "earlier", "2026-01-01T16:00:00Z", &[]);
        let earlier_off = stopped(&engine, "earlier_off", "2026-01-02T00:00:00+08:00", &[]);
        let later = stopped(&engine, "later", "2026-01-01T20:00:00Z", &[]);
        let later_off = stopped(&engine, "later_off", "2026-01-02T00:00:01+08:00", &[]);
        let (status, report) = post_prune_filters(
            engine.clone(),
            "containers",
            r#"{"until":["2026-01-02T00:00:00+08:00"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut expected = vec![earlier, earlier_off];
        expected.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), expected);
        assert!(engine.find_container(&later).is_some());
        assert!(engine.find_container(&later_off).is_some());
    }

    #[tokio::test]
    async fn malformed_or_duplicate_prune_filters_never_drop_constraints_and_delete() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let c_kept = stopped(&engine, "kept", OLD, &[("keep", "true")]);
        let c_plain = stopped(&engine, "plain", OLD, &[]);
        let i_kept = untagged(&engine, 'a', OLD, &[("keep", "true")]);
        let i_plain = untagged(&engine, 'b', OLD, &[]);
        anonymous_volume(&engine, "v_kept", &[("keep", "true")]);
        anonymous_volume(&engine, "v_plain", &[]);

        for bad in [
            r#"{"until":[123]}"#,
            r#"{"until":123}"#,
            r#"{"until":false}"#,
            r#"{"until":"24h"}"#,
            r#"{"until":["24h",123]}"#,
            r#"{"until":{"24h":123}}"#,
            r#"{"until":{}}"#,
            r#"{"until":[]}"#,
            r#"{"label":[123]}"#,
            r#"{"label":false}"#,
            r#"{"label":{"a=b":true},"until":["24h"]}"#,
            "   ",
        ] {
            for resource in ["containers", "images"] {
                let (status, _) = post_prune_filters(engine.clone(), resource, bad).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{resource}: {bad}");
            }
        }
        for bad in [r#"{"label":[123]}"#, r#"{"label":false}"#, "   "] {
            let (status, _) = post_prune_filters(engine.clone(), "volumes", bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "volumes: {bad}");
        }

        // Duplicate `filters` query parameters must be rejected regardless of order.
        let bogus = percent_encode(r#"{"bogus":["x"]}"#);
        let empty = percent_encode("{}");
        for query in [
            format!("filters={bogus}&filters={empty}"),
            format!("filters={empty}&filters={bogus}"),
        ] {
            for resource in ["containers", "images", "volumes"] {
                let (status, _) = post_prune(engine.clone(), resource, &query).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{resource}: {query}");
            }
        }

        // Present but empty `label!` keeps every candidate, matching Moby.
        for empty_negated in [r#"{"label!":{}}"#, r#"{"label!":[]}"#] {
            for resource in ["containers", "images", "volumes"] {
                let (status, _) = post_prune_filters(engine.clone(), resource, empty_negated).await;
                assert_eq!(status, StatusCode::OK, "{resource}: {empty_negated}");
            }
        }
        assert!(engine.find_container(&c_kept).is_some());
        assert!(engine.find_container(&c_plain).is_some());
        assert!(engine.images.resolve(&i_kept).is_some());
        assert!(engine.images.resolve(&i_plain).is_some());
        assert!(engine.volumes.get("v_kept").is_some());
        assert!(engine.volumes.get("v_plain").is_some());

        // Map entries with `false` are still active keys in Moby's filter set.
        let (status, _) =
            post_prune_filters(engine.clone(), "containers", r#"{"until":{"1":false}}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.find_container(&c_kept).is_some());
        assert!(engine.find_container(&c_plain).is_some());

        // Identical duplicate `until` entries in the legacy array deduplicate.
        let (status, _) =
            post_prune_filters(engine.clone(), "containers", r#"{"until":["1","1"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.find_container(&c_kept).is_some());
        assert!(engine.find_container(&c_plain).is_some());

        let (status, report) =
            post_prune_filters(engine.clone(), "containers", r#"{"label!":{"keep":false}}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "ContainersDeleted"), [c_plain.as_str()]);
        assert!(engine.find_container(&c_kept).is_some());

        let (status, _) =
            post_prune_filters(engine.clone(), "images", r#"{"label!":{"keep":false}}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&i_kept).is_some());
        assert!(engine.images.resolve(&i_plain).is_none());

        let (status, report) =
            post_prune_filters(engine.clone(), "volumes", r#"{"label!":{"keep":false}}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "VolumesDeleted"), ["v_plain"]);
        assert!(engine.volumes.get("v_kept").is_some());
    }

    #[tokio::test]
    async fn boolean_prune_filters_reject_invalid_or_conflicting_values() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let tagged = image_record(
            &engine,
            '1',
            vec!["app:1".into()],
            serde_json::json!({"created": OLD}),
            OLD,
        );
        let dangling = untagged(&engine, '2', OLD, &[]);

        for bad in [
            r#"{"dangling":["invalid"]}"#,
            r#"{"dangling":[""]}"#,
            r#"{"dangling":["TRUE"]}"#,
            r#"{"dangling":[]}"#,
            r#"{"dangling":{}}"#,
            r#"{"dangling":["true","false"]}"#,
            r#"{"dangling":["0","1"]}"#,
            r#"{"dangling":{"true":true,"false":true}}"#,
        ] {
            let (status, _) = post_prune_filters(engine.clone(), "images", bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "images: {bad}");
        }
        assert!(engine.images.resolve(&tagged).is_some());
        assert!(engine.images.resolve(&dangling).is_some());

        // Matching synonyms (`true` + `1`) are accepted by Moby's GetBoolOrDefault.
        let (status, _) =
            post_prune_filters(engine.clone(), "images", r#"{"dangling":["true","1"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&dangling).is_none());
        assert!(engine.images.resolve(&tagged).is_some());

        let (status, _) =
            post_prune_filters(engine.clone(), "images", r#"{"dangling":["false","0"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&tagged).is_none());

        anonymous_volume(&engine, "anon", &[]);
        volume(&engine, "named", &[]);
        for bad in [
            r#"{"all":["invalid"]}"#,
            r#"{"all":[""]}"#,
            r#"{"all":[]}"#,
            r#"{"all":{}}"#,
            r#"{"all":["true","false"]}"#,
            r#"{"all":["true","1"]}"#,
            r#"{"all":["false","0"]}"#,
        ] {
            let (status, _) = post_prune_filters(engine.clone(), "volumes", bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "volumes: {bad}");
        }
        assert!(engine.volumes.get("anon").is_some());
        assert!(engine.volumes.get("named").is_some());

        // Volume `all` follows Go's strconv.ParseBool: `T` / `True` / `TRUE` mean true.
        let (status, report) =
            post_prune_filters(engine.clone(), "volumes", r#"{"all":["F"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "VolumesDeleted"), ["anon"]);
        assert!(engine.volumes.get("named").is_some());

        let (status, report) =
            post_prune_filters(engine.clone(), "volumes", r#"{"all":["TRUE"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "VolumesDeleted"), ["named"]);
    }

    #[tokio::test]
    async fn positive_label_filter_matches_values_containing_not_equals() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let c_target = stopped(&engine, "target", OLD, &[("note", "a!=b")]);
        let c_other = stopped(&engine, "other", OLD, &[("note", "a=b")]);
        let c_plain = stopped(&engine, "plain", OLD, &[]);

        let i_target = untagged(&engine, 'a', OLD, &[("note", "a!=b")]);
        let i_other = untagged(&engine, 'b', OLD, &[("note", "a=b")]);
        let i_plain = untagged(&engine, 'c', OLD, &[]);

        anonymous_volume(&engine, "v_target", &[("note", "a!=b")]);
        anonymous_volume(&engine, "v_other", &[("note", "a=b")]);
        anonymous_volume(&engine, "v_plain", &[]);

        let filter = r#"{"label":["note=a!=b"]}"#;
        let (status, report) = post_prune_filters(engine.clone(), "containers", filter).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "ContainersDeleted"), [c_target.as_str()]);
        assert!(engine.find_container(&c_other).is_some());
        assert!(engine.find_container(&c_plain).is_some());

        let (status, _) = post_prune_filters(engine.clone(), "images", filter).await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&i_target).is_none());
        assert!(engine.images.resolve(&i_other).is_some());
        assert!(engine.images.resolve(&i_plain).is_some());

        let (status, report) = post_prune_filters(engine.clone(), "volumes", filter).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "VolumesDeleted"), ["v_target"]);
        assert!(engine.volumes.get("v_other").is_some());
        assert!(engine.volumes.get("v_plain").is_some());

        // Negated `label!` with `!=` in the value spares only the matching object.
        let c_keep = stopped(&engine, "keep_ne", OLD, &[("note", "a!=b")]);
        let (status, report) =
            post_prune_filters(engine.clone(), "containers", r#"{"label!":["note=a!=b"]}"#).await;
        assert_eq!(status, StatusCode::OK);
        let mut expected = vec![c_other, c_plain];
        expected.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), expected);
        assert!(engine.find_container(&c_keep).is_some());
    }

    #[tokio::test]
    async fn image_prune_spares_images_without_created_time_when_until_is_set() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let missing = image_record(
            &engine,
            'a',
            Vec::new(),
            serde_json::json!({"config": {"Labels": {}}}),
            OLD,
        );
        let zero = image_record(
            &engine,
            'b',
            Vec::new(),
            serde_json::json!({"created": super::super::util::ZERO_TIME, "config": {"Labels": {}}}),
            OLD,
        );
        let bad = image_record(
            &engine,
            'c',
            Vec::new(),
            serde_json::json!({"created": "not-a-timestamp", "config": {"Labels": {}}}),
            OLD,
        );
        let old = untagged(&engine, 'd', OLD, &[]);

        let (status, report) = post_prune_filters(
            engine.clone(),
            "images",
            r#"{"until":["2026-01-02T00:00:00Z"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let deleted: Vec<_> = report["ImagesDeleted"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["Deleted"].as_str())
            .collect();
        assert_eq!(deleted, [old.as_str()]);
        assert!(engine.images.resolve(&missing).is_some());
        assert!(engine.images.resolve(&zero).is_some());
        assert!(engine.images.resolve(&bad).is_some());

        // Without `until`, an untagged image missing `created` is still pruned normally.
        let (status, _) = post_prune_filters(engine.clone(), "images", "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&missing).is_none());
    }

    #[tokio::test]
    async fn dangling_and_all_map_booleans_match_moby_without_deleting_tagged_images() {
        let setup_images = || {
            let root = tempfile::tempdir().unwrap();
            let engine = engine(root.path());
            let a = untagged(&engine, 'a', OLD, &[]);
            let b = untagged(&engine, 'b', OLD, &[]);
            let c = image_record(
                &engine,
                'c',
                vec!["gamma:1".into()],
                serde_json::json!({"created": OLD}),
                OLD,
            );
            (root, engine, a, b, c)
        };

        // Disabled or conflicting `dangling` entries must return 400 and leave
        // every image record (in memory and on disk) and tag intact.
        for bad in [
            r#"{"dangling":{"false":false}}"#,
            r#"{"dangling":{"0":false}}"#,
            r#"{"dangling":{"true":false}}"#,
            r#"{"dangling":{"1":false}}"#,
            r#"{"dangling":{"true":false,"false":false}}"#,
            r#"{"dangling":{"true":true,"false":true}}"#,
        ] {
            let (_root, engine, a, b, c) = setup_images();
            let (status, _) = post_prune_filters(engine.clone(), "images", bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "images: {bad}");
            assert!(engine.images.resolve(&a).is_some(), "{bad}");
            assert!(engine.images.resolve(&b).is_some(), "{bad}");
            assert!(engine.images.resolve(&c).is_some(), "{bad}");
            let tagged = engine
                .images
                .resolve("gamma:1")
                .expect("gamma:1 tag must remain resolvable");
            assert_eq!(tagged.id, c, "{bad}");
            assert_eq!(tagged.repo_tags, ["gamma:1"], "{bad}");
            let on_disk = engine
                .store
                .load_objects::<super::super::images::ImageRecord>("images")
                .unwrap();
            assert_eq!(on_disk.len(), 3, "{bad}");
            assert!(
                on_disk
                    .iter()
                    .any(|r| r.id == c && r.repo_tags == ["gamma:1"]),
                "{bad}"
            );
        }

        // Enabled `true`/`1` with disabled `false`/`0` prunes only untagged images.
        for dangling_true in [
            r#"{"dangling":{"false":false,"true":true}}"#,
            r#"{"dangling":{"true":false,"1":true}}"#,
        ] {
            let (_root, engine, a, b, c) = setup_images();
            let (status, _) = post_prune_filters(engine.clone(), "images", dangling_true).await;
            assert_eq!(status, StatusCode::OK, "{dangling_true}");
            assert!(engine.images.resolve(&a).is_none(), "{dangling_true}");
            assert!(engine.images.resolve(&b).is_none(), "{dangling_true}");
            assert!(engine.images.resolve(&c).is_some(), "{dangling_true}");
            assert_eq!(
                engine.images.resolve("gamma:1").unwrap().id,
                c,
                "{dangling_true}"
            );
        }

        // Enabled `false`/`0` with disabled `true`/`1` prunes tagged images too.
        for dangling_false in [
            r#"{"dangling":{"true":false,"false":true}}"#,
            r#"{"dangling":{"false":false,"0":true}}"#,
        ] {
            let (_root, engine, a, b, c) = setup_images();
            let (status, _) = post_prune_filters(engine.clone(), "images", dangling_false).await;
            assert_eq!(status, StatusCode::OK, "{dangling_false}");
            assert!(engine.images.resolve(&a).is_none(), "{dangling_false}");
            assert!(engine.images.resolve(&b).is_none(), "{dangling_false}");
            assert!(engine.images.resolve(&c).is_none(), "{dangling_false}");
            assert!(
                engine.images.resolve("gamma:1").is_none(),
                "{dangling_false}"
            );
        }

        // Volume `all` follows Moby's `filters.Get` key-name semantics.
        {
            let _root = tempfile::tempdir().unwrap();
            let engine = engine(_root.path());
            anonymous_volume(&engine, "anon_a", &[]);
            anonymous_volume(&engine, "anon_b", &[]);
            volume(&engine, "named_c", &[]);
            let (status, report) =
                post_prune_filters(engine.clone(), "volumes", r#"{"all":{"true":false}}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                sorted(&report, "VolumesDeleted"),
                ["anon_a", "anon_b", "named_c"]
            );
        }
        {
            let _root = tempfile::tempdir().unwrap();
            let engine = engine(_root.path());
            anonymous_volume(&engine, "anon_a", &[]);
            anonymous_volume(&engine, "anon_b", &[]);
            volume(&engine, "named_c", &[]);
            let (status, report) =
                post_prune_filters(engine.clone(), "volumes", r#"{"all":{"false":false}}"#).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sorted(&report, "VolumesDeleted"), ["anon_a", "anon_b"]);
            assert!(engine.volumes.get("named_c").is_some());
            assert!(engine.volumes.mountpoint("named_c").is_dir());
        }
        {
            let _root = tempfile::tempdir().unwrap();
            let engine = engine(_root.path());
            anonymous_volume(&engine, "anon_a", &[("keep", "yes")]);
            anonymous_volume(&engine, "anon_b", &[]);
            volume(&engine, "named_c", &[]);
            let (status, report) = post_prune_filters(
                engine.clone(),
                "volumes",
                r#"{"all":{"true":false},"label!":{"keep":false}}"#,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sorted(&report, "VolumesDeleted"), ["anon_b", "named_c"]);
            assert!(engine.volumes.get("anon_a").is_some());
            assert!(engine.volumes.mountpoint("anon_a").is_dir());
        }
    }

    #[tokio::test]
    async fn invalid_until_returns_400_without_deleting_containers_or_images() {
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        let c1 = stopped(&engine, "c1", OLD, &[]);
        let c2 = stopped(&engine, "c2", "2020-01-01T00:00:00.000000001Z", &[]);
        let c3 = stopped(&engine, "c3", "2019-12-31T19:00:00-05:00", &[]);
        let i1 = untagged(&engine, 'a', OLD, &[]);
        let i2 = untagged(&engine, 'b', "2020-01-01T00:00:00.000000001Z", &[]);
        let i3 = image_record(
            &engine,
            'c',
            vec!["gamma:1".into()],
            serde_json::json!({"created": OLD}),
            OLD,
        );

        for bad in [
            "",
            "   ",
            "2026-01-02 00:00:00",
            "1e10",
            "1e30",
            "inf",
            "-inf",
            "NaN",
            "-1",
            "-28800.000000000",
            "1d",
            "1 month",
            "1week",
            "1h 30m",
            "18446744073709551615s1000000000ns",
            "2017-01-04T00:00:00.1+24:00",
            "2017-02-29",
            "-9223372036854775808ns",
            "-2562047h47m16.854775808s",
            "-9223372036.854775808s",
            "-9223372036854.775808ms",
            "-9223372036854775.808us",
            "-9223372036.8547758079999999999s",
            "9223371974719179008",
            "9223371974719179008.0",
            "9223372036854775807",
            "9223372036854775807.999999999",
            "2026-01-02T00:00:00z",
            "2026-01-02t00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-01-02T00:00:00.Z",
            "2026-01-02T00:00:00.1234567890Z",
            "2026-01-02T00:00:00+24:00",
            "2026-01-02T00:00:00.123+24:00",
            "1767312000.",
            ".5",
            "1767312000.0000000001",
            "-0",
            "+0",
            "1h-30m",
            ".s",
            "10000000h",
            "-9223372036854775.808\u{00b5}s",
            "-9223372036854775.808\u{03bc}s",
            "-2562047h47m16s854ms775us808ns",
            "-9223372036854775807ns1ns",
            "-2562047.788015215502222222h",
            "+9223372036854775808ns",
            "2562047h47m16.854775808s",
            "9223372036854775808",
            "2026-01-02t00:00:00z",
        ] {
            let filters = serde_json::json!({"until": [bad]}).to_string();
            for resource in ["containers", "images"] {
                let (status, _) = post_prune_filters(engine.clone(), resource, &filters).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{resource}: until={bad}");
            }
        }
        for cid in [&c1, &c2, &c3] {
            assert!(engine.find_container(cid).is_some());
            assert!(engine.store.load_container(cid).unwrap().is_some());
        }
        for iid in [&i1, &i2, &i3] {
            assert!(engine.images.resolve(iid).is_some());
        }
        assert_eq!(engine.images.resolve("gamma:1").unwrap().id, i3);
        assert_eq!(
            engine
                .store
                .load_objects::<super::super::images::ImageRecord>("images")
                .unwrap()
                .len(),
            3
        );

        // Adjacent safe Unix boundary (`i64::MAX - 62_135_596_800`) works normally.
        let (status, report) = post_prune_filters(
            engine.clone(),
            "containers",
            r#"{"until":["9223371974719179007"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut expected = vec![c1, c2, c3];
        expected.sort();
        assert_eq!(sorted(&report, "ContainersDeleted"), expected);

        let (status, _) = post_prune_filters(
            engine.clone(),
            "images",
            r#"{"until":["9223371974719179007"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(engine.images.resolve(&i1).is_none());
        assert!(engine.images.resolve(&i2).is_none());
        assert_eq!(engine.images.resolve("gamma:1").unwrap().id, i3);

        // Adjacent safe negative Go duration (`-i64::MAX` ns) works normally.
        let c4 = stopped(&engine, "c4", OLD, &[]);
        let (status, report) = post_prune_filters(
            engine.clone(),
            "containers",
            r#"{"until":["-9223372036854775807ns"]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "ContainersDeleted"), [c4.as_str()]);
    }

    async fn post_json(
        engine: Arc<Engine>,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt as _;
        let request = axum::http::Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router(engine).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    #[tokio::test]
    async fn volume_prune_spares_volumes_with_driver_opts() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                r#"{"all":{"true":false}}"#,
                &["anon_a", "anon_b", "plain_named"],
                &["gamma"],
            ),
            (
                r#"{"all":{"true":false},"label!":{"keep":false}}"#,
                &["anon_b", "plain_named"],
                &["anon_a", "gamma"],
            ),
            (
                r#"{"all":["TRUE"]}"#,
                &["anon_a", "anon_b", "plain_named"],
                &["gamma"],
            ),
            (
                r#"{"all":["true"]}"#,
                &["anon_a", "anon_b", "plain_named"],
                &["gamma"],
            ),
        ];

        for (filters, expected_deleted, expected_kept) in cases {
            let root = tempfile::tempdir().unwrap();
            let engine = engine(root.path());

            let (status, created_gamma) = post_json(
                engine.clone(),
                "/v1.51/volumes/create",
                serde_json::json!({
                    "Name": "gamma",
                    "Driver": "local",
                    "DriverOpts": {"type": "tmpfs", "device": "tmpfs", "o": "size=1m"},
                }),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{filters}");
            assert_eq!(
                created_gamma["Options"],
                serde_json::json!({"type": "tmpfs", "device": "tmpfs", "o": "size=1m"}),
                "{filters}"
            );
            let gamma_file = engine.volumes.mountpoint("gamma").join("probe.txt");
            std::fs::write(&gamma_file, "gamma-data").unwrap();

            let (status, created_plain) = post_json(
                engine.clone(),
                "/v1.51/volumes/create",
                serde_json::json!({
                    "Name": "plain_named",
                    "Driver": "local",
                }),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{filters}");
            assert!(created_plain["Options"].is_null(), "{filters}");
            let plain_file = engine.volumes.mountpoint("plain_named").join("probe.txt");
            std::fs::write(&plain_file, "plain-data").unwrap();

            anonymous_volume(&engine, "anon_a", &[("keep", "yes")]);
            let anon_a_file = engine.volumes.mountpoint("anon_a").join("probe.txt");
            std::fs::write(&anon_a_file, "anon-a-data").unwrap();
            anonymous_volume(&engine, "anon_b", &[]);

            let (status, report) = post_prune_filters(engine.clone(), "volumes", filters).await;
            assert_eq!(status, StatusCode::OK, "{filters}");
            assert_eq!(
                sorted(&report, "VolumesDeleted"),
                *expected_deleted,
                "{filters}"
            );

            // The DriverOpts volume keeps its in-memory record, persisted store
            // record, mountpoint directory, and file contents intact.
            let gamma_mem = engine
                .volumes
                .get("gamma")
                .expect("gamma must remain in memory");
            assert_eq!(
                gamma_mem.options,
                labels(&[("device", "tmpfs"), ("o", "size=1m"), ("type", "tmpfs")]),
                "{filters}"
            );
            assert!(engine.volumes.mountpoint("gamma").is_dir(), "{filters}");
            assert_eq!(
                std::fs::read_to_string(&gamma_file).unwrap(),
                "gamma-data",
                "{filters}"
            );

            // The no-options named volume control is pruned and removed from disk.
            assert!(engine.volumes.get("plain_named").is_none(), "{filters}");
            assert!(!plain_file.exists(), "{filters}");
            assert!(
                !engine.volumes.mountpoint("plain_named").exists(),
                "{filters}"
            );

            // Persistent volume records match the exact set of kept volumes.
            let on_disk = engine
                .store
                .load_objects::<super::super::volumes::VolumeRecord>("volumes")
                .unwrap();
            let mut on_disk_names: Vec<&str> = on_disk.iter().map(|v| v.name.as_str()).collect();
            on_disk_names.sort();
            assert_eq!(on_disk_names, *expected_kept, "{filters}");
            let gamma_disk = on_disk
                .iter()
                .find(|v| v.name == "gamma")
                .expect("gamma record must remain persisted");
            assert_eq!(gamma_disk.options, gamma_mem.options, "{filters}");

            if expected_kept.contains(&"anon_a") {
                assert!(engine.volumes.get("anon_a").is_some(), "{filters}");
                assert_eq!(
                    std::fs::read_to_string(&anon_a_file).unwrap(),
                    "anon-a-data",
                    "{filters}"
                );
            } else {
                assert!(engine.volumes.get("anon_a").is_none(), "{filters}");
                assert!(!anon_a_file.exists(), "{filters}");
            }
            assert!(engine.volumes.get("anon_b").is_none(), "{filters}");
        }

        // Even an anonymous volume carrying DriverOpts is spared by default prune.
        let root = tempfile::tempdir().unwrap();
        let engine = engine(root.path());
        engine
            .volumes
            .create(
                &engine.store,
                Some("anon_opts"),
                BTreeMap::new(),
                labels(&[("type", "tmpfs")]),
                true,
            )
            .unwrap();
        let anon_opts_file = engine.volumes.mountpoint("anon_opts").join("probe.txt");
        std::fs::write(&anon_opts_file, "opts-data").unwrap();
        anonymous_volume(&engine, "anon_plain", &[]);

        let (status, report) = post_prune_filters(engine.clone(), "volumes", "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(sorted(&report, "VolumesDeleted"), ["anon_plain"]);
        assert!(engine.volumes.get("anon_opts").is_some());
        assert_eq!(
            std::fs::read_to_string(&anon_opts_file).unwrap(),
            "opts-data"
        );
    }
}

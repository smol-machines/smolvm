//! Command execution handlers.

use axum::{
    extract::{
        ws::{Message, WebSocketUpgrade},
        Path, Query, State,
    },
    response::sse::{Event, KeepAlive, Sse},
    Json,
};
use futures_util::{SinkExt, StreamExt};
use std::convert::Infallible;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::api::error::{classify_ensure_running_error, ApiError};
use crate::api::state::{ensure_running_and_persist, with_machine_client_traced, ApiState};
use crate::api::types::{ApiErrorResponse, ExecRequest, ExecResponse, LogsQuery, RunRequest};
use crate::api::validate_command;
use crate::api::TraceId;
use crate::data::consts::BYTES_PER_MIB;
use crate::data::storage::HostMount;
use tokio::sync::Semaphore;

/// Refuse, rather than boot, a machine that is not already running.
///
/// The entry is this server's copy of the machine, and a launch it did not see
/// (a resume, a restore, the CLI, a restart after a crash) can leave it saying
/// stopped while the machine runs. The record decides: when the entry cannot
/// reach the machine but the record says its process is alive, the entry is
/// rebuilt from the record and asked again, briefly, since a machine just
/// launched may still be restoring. Only then is the machine not running.
/// (An exec right after a resume answered "not running" for a second, #2692.)
pub(crate) async fn require_running(
    state: &Arc<ApiState>,
    name: &str,
    entry: &std::sync::Arc<parking_lot::Mutex<crate::api::state::MachineEntry>>,
) -> Result<(), ApiError> {
    let (state, name, entry) = (state.clone(), name.to_string(), entry.clone());
    let running = tokio::task::spawn_blocking(move || -> Result<bool, ApiError> {
        if entry.lock().manager.try_connect_existing().is_some() {
            return Ok(true);
        }
        let Some(record) = state.db().get_vm(&name).map_err(ApiError::database)? else {
            return Ok(false);
        };
        if !record.is_process_alive() {
            return Ok(false);
        }
        // A frozen fork base is alive but paused and never answers: each probe
        // below would wait out its timeout, then report it as not running.
        if crate::agent::state_probe::is_frozen_fork_base(&name, &record) {
            return Err(ApiError::Conflict(format!(
                "machine '{name}' is a frozen fork base and cannot run commands"
            )));
        }
        let manager = crate::agent::AgentManager::for_existing_vm_record(&record)?;
        {
            let mut current = entry.lock();
            let interceptor = current.external_interceptor;
            let replaced = std::mem::replace(
                &mut *current,
                crate::api::handlers::machines::machine_entry_from_record(&record, manager),
            );
            replaced.manager.detach();
            if record.external_interceptor_required {
                current.external_interceptor = interceptor;
            }
        }
        tracing::info!(machine = %name, "machine entry was stale; rebuilt from its record");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while entry.lock().manager.try_connect_existing().is_none() {
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(true)
    })
    .await??;
    if running {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "machine is not running and autoStart is false".to_string(),
        ))
    }
}

/// Execute a command in a machine.
///
/// This executes directly in the VM (not in a container).
#[utoipa::path(
    post,
    path = "/api/v1/machines/{id}/exec",
    tag = "Execution",
    params(
        ("id" = String, Path, description = "Machine name")
    ),
    request_body = ExecRequest,
    responses(
        (status = 200, description = "Command executed; with `stream`, its output as Server-Sent Events", body = ExecResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 404, description = "Machine not found", body = ApiErrorResponse),
        (status = 409, description = "Machine not running and autoStart is false", body = ApiErrorResponse),
        (status = 500, description = "Execution failed", body = ApiErrorResponse)
    )
)]
pub async fn exec_command(
    state: State<Arc<ApiState>>,
    id: Path<String>,
    trace_id: Option<axum::Extension<TraceId>>,
    Json(req): Json<ExecRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    // `stream` answers as `/exec/stream` does, as the cloud API's exec does.
    if req.stream {
        return exec_stream(state, id, trace_id, Json(req))
            .await
            .map(IntoResponse::into_response);
    }
    let asked = id.0.clone();
    let answered = exec_buffered(state, id, trace_id, req).await;
    if let Err(ApiError::NotFound(answer)) = &answered {
        note_exec_not_found(&asked, answer);
    }
    answered.map(IntoResponse::into_response)
}

/// Say which machine an exec was asked of when it is answered "not found".
/// Requests are not logged, and the answer may name another machine: a caller
/// was told `machine not found` of a branch being deleted for an exec it had
/// sent to the branch's source (2026-12-06), and nothing here recorded which
/// of the two it had asked.
fn note_exec_not_found(asked: &str, answer: &str) {
    tracing::warn!(
        machine = %asked,
        answer = %answer,
        names_another = !answer.contains(asked),
        "exec answered not found"
    );
}

async fn exec_buffered(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    trace_id: Option<axum::Extension<TraceId>>,
    req: ExecRequest,
) -> Result<Json<ExecResponse>, ApiError> {
    let tid = trace_id.map(|t| t.0 .0.clone());
    validate_command(&req.command)?;

    let entry = state.get_machine(&id)?;

    if req.auto_start {
        // Ensure machine is running and persist state to DB
        ensure_running_and_persist(&state, &id, &entry)
            .await
            .map_err(classify_ensure_running_error)?;
    } else {
        require_running(&state, &id, &entry).await?;
    }

    // Resolve secrets ONCE, before the background/foreground split, so a
    // detached workload gets them too (a long-lived daemon usually needs its
    // credentials more than a one-shot exec does). Env precedence (low → high):
    // req.env (caller-plaintext) → record.secret_refs (persisted by a
    // TrustedLocal actor) → req.secrets (ad-hoc, Untrusted). Validation runs
    // before resolution so structural/scope violations surface as 400 without
    // the resolution audit firing.
    let machine_rec = state.lookup_vm(&id).await?;
    let (env, workdir) = crate::api::handlers::machine_command_context(
        &entry,
        machine_rec.as_ref(),
        &req.env,
        &req.secrets,
        req.workdir.clone(),
    )?;

    // Detached/background: spawn the process and return its PID immediately, so a
    // long-lived daemon (dev server, agent runner) keeps running after the
    // request returns. Image machines run it in their container (persistent
    // overlay); plain machines run it in the VM.
    if req.background {
        let command = req.command.clone();
        let user =
            crate::api::handlers::machine_command_user(req.user.clone(), machine_rec.as_ref());
        let machine_rec = machine_rec.clone();
        // An exec may be what establishes the workload container — the machine's
        // command exited, or the image's own default was short-lived — and that
        // container is where the mount lives, so the config has to target the
        // machine rather than merely reuse its overlay.
        let machine_for_run = machine_rec.clone();
        let machine_image = machine_rec.and_then(|r| r.image);
        let timeout = req.timeout_secs.map(Duration::from_secs);
        let pid = if let Some(image) = machine_image {
            let mounts_config = {
                let e = entry.lock();
                e.mounts
                    .iter()
                    .enumerate()
                    .map(|(i, m)| (HostMount::mount_tag(i), m.target.clone(), m.readonly))
                    .collect::<Vec<_>>()
            };
            with_machine_client_traced(&entry, tid, move |c| {
                if c.query(&image)?.is_none() {
                    c.pull_for_command(&image, timeout)?;
                }
                // The volumes are derived from the env the machine will see, so
                // keep a copy before the builder consumes it.
                let env_for_volumes = env.clone();
                let config = crate::agent::RunConfig::new(image, command)
                    .with_env(env)
                    .with_workdir(workdir)
                    .with_user(user)
                    .with_mounts(mounts_config)
                    .in_machine_opt(machine_for_run.as_ref(), &id, &env_for_volumes);
                c.run_background(config)
            })
            .await?
        } else {
            with_machine_client_traced(&entry, tid, move |c| {
                c.vm_exec_background(command, env, workdir)
            })
            .await?
        };
        let stdout = format!("pid={pid}\n");
        return Ok(Json(ExecResponse {
            exit_code: 0,
            stdout_b64: stdout.clone().into_bytes(),
            stdout,
            stderr_b64: Vec::new(),
            stderr: String::new(),
        }));
    }

    // Env and workdir were resolved once above, shared with the background
    // path (see `machine_command_context` for precedence).
    let command = req.command.clone();
    let user = crate::api::handlers::machine_command_user(req.user.clone(), machine_rec.as_ref());
    let timeout = req.timeout_secs.map(Duration::from_secs);
    let stdin_data = req.stdin.clone();

    // Image-based machines exec INSIDE a container from their image, with a
    // per-machine persistent overlay so filesystem changes persist across exec
    // sessions. Without this, exec runs in the bare agent VM (no `python3`,
    // etc.) — the image is never entered. Plain machines exec in the VM
    // directly via `vm_exec`.
    // An exec may be what establishes the workload container — the machine's
    // command exited, or the image's own default was short-lived — and that
    // container is where the mount lives, so the config has to target the
    // machine rather than merely reuse its overlay.
    let machine_for_run = machine_rec.clone();
    let machine_image = machine_rec.and_then(|r| r.image);

    let start = std::time::Instant::now();
    let (exit_code, stdout, stderr) = if let Some(image) = machine_image {
        let mounts_config = {
            let e = entry.lock();
            e.mounts
                .iter()
                .enumerate()
                .map(|(i, m)| (HostMount::mount_tag(i), m.target.clone(), m.readonly))
                .collect::<Vec<_>>()
        };
        // A fork clone's inherited overlay lives under the golden's id.
        let stdin_data = stdin_data.clone();
        with_machine_client_traced(&entry, tid, move |c| {
            // Pull only if the image isn't already present — avoids a registry
            // round-trip on every exec, and works once cached even on
            // network-restricted machines.
            if c.query(&image)?.is_none() {
                c.pull_for_command(&image, timeout)?;
            }
            let env_for_volumes = env.clone();
            let config = crate::agent::RunConfig::new(image, command)
                .with_env(env)
                .with_workdir(workdir)
                .with_user(user)
                .with_mounts(mounts_config)
                .with_timeout(timeout)
                .in_machine_opt(machine_for_run.as_ref(), &id, &env_for_volumes)
                .with_stdin(stdin_data);
            c.run_non_interactive(config)
        })
        .await?
    } else {
        with_machine_client_traced(&entry, tid, move |c| {
            c.vm_exec(command, env, workdir, timeout, stdin_data)
        })
        .await?
    };
    metrics::histogram!("smolvm_exec_seconds").record(start.elapsed().as_secs_f64());

    Ok(Json(ExecResponse {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_b64: stdout,
        stderr_b64: stderr,
    }))
}

/// Execute a command with streaming output (Server-Sent Events).
///
/// Returns real-time stdout/stderr as SSE events. Useful for long-running
/// commands where buffering the entire output is impractical.
#[utoipa::path(
    post,
    path = "/api/v1/machines/{id}/exec/stream",
    tag = "Execution",
    params(
        ("id" = String, Path, description = "Machine name")
    ),
    request_body = ExecRequest,
    responses(
        (status = 200, description = "Streaming output (SSE)", content_type = "text/event-stream"),
        (status = 404, description = "Machine not found", body = ApiErrorResponse),
        (status = 409, description = "Machine not running and autoStart is false", body = ApiErrorResponse),
        (status = 500, description = "Execution failed", body = ApiErrorResponse)
    )
)]
pub async fn exec_stream(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    trace_id: Option<axum::Extension<TraceId>>,
    Json(req): Json<ExecRequest>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let tid = trace_id.map(|t| t.0 .0.clone());
    validate_command(&req.command)?;

    let entry = state.get_machine(&id)?;
    if req.auto_start {
        ensure_running_and_persist(&state, &id, &entry)
            .await
            .map_err(classify_ensure_running_error)?;
    } else {
        require_running(&state, &id, &entry).await?;
    }

    let machine_rec = state.lookup_vm(&id).await?;
    let (env, workdir) = crate::api::handlers::machine_command_context(
        &entry,
        machine_rec.as_ref(),
        &req.env,
        &req.secrets,
        req.workdir.clone(),
    )?;

    let command = req.command.clone();
    let user = crate::api::handlers::machine_command_user(req.user.clone(), machine_rec.as_ref());
    let timeout = req.timeout_secs.map(Duration::from_secs);
    let stdin_data = req.stdin.map(String::into_bytes);

    // Image-based machines stream from a container in their image (persistent
    // overlay keyed by machine name); plain machines stream from the VM
    // directly. Without this, streaming exec on an image machine produces no
    // output (the agent-base streaming path doesn't enter the container).
    let machine_rec = machine_rec.clone();
    // An exec may be what establishes the workload container — the machine's
    // command exited, or the image's own default was short-lived — and that
    // container is where the mount lives, so the config has to target the
    // machine rather than merely reuse its overlay.
    let machine_for_run = machine_rec.clone();
    let machine_image = machine_rec.and_then(|r| r.image);

    // Bridge blocking vsock exec to a bounded async SSE channel. The callback
    // runs inside spawn_blocking, so backpressure does not block the reactor;
    // preserve the existing stdin forwarding and UTF-8 decoding paths.
    let (tx, rx) = tokio::sync::mpsc::channel::<crate::agent::ExecEvent>(EXEC_STREAM_QUEUE_SIZE);
    let err_tx = tx.clone();
    let entry_exec = entry.clone();
    let start = std::time::Instant::now();
    tokio::spawn(async move {
        let result = if let Some(image) = machine_image {
            let mounts_config = {
                let e = entry_exec.lock();
                e.mounts
                    .iter()
                    .enumerate()
                    .map(|(i, m)| (HostMount::mount_tag(i), m.target.clone(), m.readonly))
                    .collect::<Vec<_>>()
            };
            with_machine_client_traced(&entry_exec, tid, move |c| {
                if c.query(&image)?.is_none() {
                    c.pull_for_command(&image, timeout)?;
                }
                // The volumes are derived from the env the machine will see, so
                // keep a copy before the builder consumes it.
                let env_for_volumes = env.clone();
                let config = crate::agent::RunConfig::new(image, command)
                    .with_env(env)
                    .with_workdir(workdir)
                    .with_user(user)
                    .with_mounts(mounts_config)
                    .with_timeout(timeout)
                    .in_machine_opt(machine_for_run.as_ref(), &id, &env_for_volumes);
                c.run_streaming_with_stdin(config, stdin_data, |e| {
                    forward_exec_event(&tx, e);
                })
            })
            .await
        } else {
            with_machine_client_traced(&entry_exec, tid, move |c| {
                c.vm_exec_streaming_with_stdin(command, env, workdir, timeout, stdin_data, |e| {
                    forward_exec_event(&tx, e);
                })
            })
            .await
        };
        metrics::histogram!("smolvm_exec_seconds").record(start.elapsed().as_secs_f64());
        // Setup/transport failures (image pull, vsock) can't become an HTTP
        // status once the SSE has begun, so surface them as a terminal error
        // event instead of silently ending the stream.
        if let Err(e) = result {
            let _ = err_tx
                .send(crate::agent::ExecEvent::Error(e.message().to_string()))
                .await;
        }
    });

    // Yield each event as an SSE frame the instant it lands in the channel.
    Ok(Sse::new(exec_event_stream(rx)).keep_alive(KeepAlive::default()))
}

fn exec_event_stream(
    mut rx: tokio::sync::mpsc::Receiver<crate::agent::ExecEvent>,
) -> impl futures_util::Stream<Item = Result<Event, Infallible>> {
    async_stream::stream! {
        let mut stdout = Utf8ExecOutput::default();
        let mut stderr = Utf8ExecOutput::default();
        while let Some(event) = rx.recv().await {
            match event {
                crate::agent::ExecEvent::Stdout(bytes) => {
                    if let Some(text) = stdout.decode(&bytes) {
                        yield Ok::<_, Infallible>(Event::default().event("stdout").data(text));
                    }
                }
                crate::agent::ExecEvent::Stderr(bytes) => {
                    if let Some(text) = stderr.decode(&bytes) {
                        yield Ok::<_, Infallible>(Event::default().event("stderr").data(text));
                    }
                }
                terminal => {
                    // A stream can end in the middle of a UTF-8 character. Emit
                    // the replacement before exit/error, while keeping complete
                    // characters intact across guest output chunks.
                    if let Some(text) = stdout.finish() {
                        yield Ok::<_, Infallible>(Event::default().event("stdout").data(text));
                    }
                    if let Some(text) = stderr.finish() {
                        yield Ok::<_, Infallible>(Event::default().event("stderr").data(text));
                    }
                    yield Ok::<_, Infallible>(exec_event_to_sse(terminal));
                }
            }
        }
        if let Some(text) = stdout.finish() {
            yield Ok::<_, Infallible>(Event::default().event("stdout").data(text));
        }
        if let Some(text) = stderr.finish() {
            yield Ok::<_, Infallible>(Event::default().event("stderr").data(text));
        }
    }
}

/// Decode one output stream without replacing a valid code point split across
/// two agent frames. Only an incomplete trailing character is retained.
#[derive(Default)]
struct Utf8ExecOutput {
    partial: Vec<u8>,
}

impl Utf8ExecOutput {
    fn decode(&mut self, bytes: &[u8]) -> Option<String> {
        if self.partial.is_empty() {
            if let Ok(valid) = std::str::from_utf8(bytes) {
                return (!valid.is_empty()).then(|| valid.to_owned());
            }
        }
        let mut buffer = std::mem::take(&mut self.partial);
        buffer.extend_from_slice(bytes);
        let mut result = String::new();
        let mut cursor = 0;
        while cursor < buffer.len() {
            match std::str::from_utf8(&buffer[cursor..]) {
                Ok(valid) => {
                    result.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_end = cursor + err.valid_up_to();
                    result.push_str(std::str::from_utf8(&buffer[cursor..valid_end]).unwrap());
                    cursor = valid_end;
                    match err.error_len() {
                        Some(len) => {
                            result.push('\u{fffd}');
                            cursor += len;
                        }
                        None => {
                            self.partial.extend_from_slice(&buffer[cursor..]);
                            break;
                        }
                    }
                }
            }
        }
        (!result.is_empty()).then_some(result)
    }

    fn finish(&mut self) -> Option<String> {
        let partial = std::mem::take(&mut self.partial);
        (!partial.is_empty()).then(|| String::from_utf8_lossy(&partial).into_owned())
    }
}

/// Maximum number of guest events waiting for a slow HTTP reader.
const EXEC_STREAM_QUEUE_SIZE: usize = 8;

fn forward_exec_event(
    tx: &tokio::sync::mpsc::Sender<crate::agent::ExecEvent>,
    event: crate::agent::ExecEvent,
) {
    // Called only from the spawn_blocking agent callback. A closed HTTP stream
    // drops its receiver, which releases a blocked sender immediately.
    let _ = tx.blocking_send(event);
}

/// Encode a guest exec event as an SSE frame. Errors can include arbitrary
/// guest or transport text, so JSON-escape their payload before sending it.
fn exec_event_to_sse(event: crate::agent::ExecEvent) -> Event {
    match event {
        crate::agent::ExecEvent::Stdout(data) => Event::default()
            .event("stdout")
            .data(String::from_utf8_lossy(&data)),
        crate::agent::ExecEvent::Stderr(data) => Event::default()
            .event("stderr")
            .data(String::from_utf8_lossy(&data)),
        crate::agent::ExecEvent::Exit(code) => Event::default()
            .event("exit")
            .data(serde_json::json!({"exitCode": code}).to_string()),
        crate::agent::ExecEvent::Error(msg) => Event::default()
            .event("error")
            .data(serde_json::json!({"message": msg}).to_string()),
    }
}

/// Run a command in an image.
///
/// This creates a temporary overlay from the image and runs the command.
#[utoipa::path(
    post,
    path = "/api/v1/machines/{id}/run",
    tag = "Execution",
    params(
        ("id" = String, Path, description = "Machine name")
    ),
    request_body = RunRequest,
    responses(
        (status = 200, description = "Command executed", body = ExecResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 404, description = "Machine not found", body = ApiErrorResponse),
        (status = 500, description = "Execution failed", body = ApiErrorResponse)
    )
)]
pub async fn run_command(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    trace_id: Option<axum::Extension<TraceId>>,
    Json(req): Json<RunRequest>,
) -> Result<Json<ExecResponse>, ApiError> {
    let tid = trace_id.map(|t| t.0 .0.clone());
    validate_command(&req.command)?;

    let entry = state.get_machine(&id)?;

    // Ensure machine is running and persist state to DB
    ensure_running_and_persist(&state, &id, &entry)
        .await
        .map_err(classify_ensure_running_error)?;

    let machine_rec = state.lookup_vm(&id).await?;
    // `run` starts a different image in the machine, where the machine's own
    // workdir may not exist: it takes the machine's env, not its workdir.
    let (env, _) = crate::api::handlers::machine_command_context(
        &entry,
        machine_rec.as_ref(),
        &req.env,
        &req.secrets,
        None,
    )?;
    let workdir = req.workdir.clone();

    let image = req.image.clone();
    let command = req.command.clone();
    let user = req.user.clone();
    let timeout = req.timeout_secs.map(Duration::from_secs);

    // Get mounts from machine config (converted to protocol format)
    let mounts_config = {
        let entry = entry.lock();
        entry
            .mounts
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let tag = HostMount::mount_tag(i);
                (tag, m.target.clone(), m.readonly)
            })
            .collect::<Vec<_>>()
    };

    let start = std::time::Instant::now();
    let (exit_code, stdout, stderr) = with_machine_client_traced(&entry, tid, move |c| {
        let config = crate::agent::RunConfig::new(image, command)
            .with_env(env)
            .with_workdir(workdir)
            .with_user(user)
            .with_mounts(mounts_config)
            .with_timeout(timeout);
        c.run_non_interactive(config)
    })
    .await?;
    metrics::histogram!("smolvm_exec_seconds").record(start.elapsed().as_secs_f64());

    Ok(Json(ExecResponse {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_b64: stdout,
        stderr_b64: stderr,
    }))
}

/// Query parameters for an interactive session.
#[derive(Debug, serde::Deserialize)]
pub struct InteractiveQuery {
    /// Program to run (argv[0]); defaults to `/bin/sh`. Its arguments follow as
    /// repeated `arg` parameters, in order.
    pub cmd: Option<String>,
    /// Initial terminal width in columns (`tty=true` only).
    pub cols: Option<u16>,
    /// Initial terminal height in rows (`tty=true` only).
    pub rows: Option<u16>,
    /// Run the command on a PTY (the default). `tty=false` runs it on pipes
    /// instead: a byte stream in both directions with nothing between them and
    /// the command, no terminal line discipline, and stderr kept apart.
    pub tty: Option<bool>,
    /// Run as this user: a name from the image or a numeric `uid[:gid]`.
    /// Without one, the program runs as the machine's user, else the image's
    /// USER. Only meaningful for image machines.
    pub user: Option<String>,
}

/// Largest piece of a WebSocket message forwarded to the command as one stdin
/// frame. The agent protocol carries stdin as JSON and bounds a frame, so a
/// large message is split rather than ending the session.
const STDIN_CHUNK_BYTES: usize = 64 * 1024;

/// Stdin events that may wait for the session to take them. Beyond this the
/// WebSocket is no longer read, which pushes back on the client.
const INPUT_QUEUE_EVENTS: usize = 64;

/// Largest output chunk queued for the WebSocket. [`send_output`] splits a
/// larger agent frame (a guest may send up to the protocol's frame limit), so
/// the queue's memory is counted in bytes, not in frames of any size.
const OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

/// Output chunks that may wait for the WebSocket: at most
/// `OUTPUT_QUEUE_CHUNKS * OUTPUT_CHUNK_BYTES` (4 MiB) per session. Beyond it
/// the session stops reading the agent, which pushes back on the guest.
const OUTPUT_QUEUE_CHUNKS: usize = 64;

/// How long a terminal whose client went away waits for its session to wind
/// down before it stops waiting. Its agent connection is closed first, so the
/// session ends at once whatever the guest does.
const SESSION_END_GRACE: Duration = Duration::from_secs(10);

/// Queue one session output event for the WebSocket, in chunks of at most
/// [`OUTPUT_CHUNK_BYTES`], waiting while the queue is full. Returns `false`
/// once the WebSocket side is gone. Call from a blocking thread.
fn send_output(
    out_tx: &tokio::sync::mpsc::Sender<crate::agent::InteractiveOutput>,
    output: crate::agent::InteractiveOutput,
) -> bool {
    use crate::agent::InteractiveOutput;
    let (data, stderr) = match output {
        InteractiveOutput::Stdout(data) => (data, false),
        InteractiveOutput::Stderr(data) => (data, true),
    };
    if data.len() <= OUTPUT_CHUNK_BYTES {
        let event = if stderr {
            InteractiveOutput::Stderr(data)
        } else {
            InteractiveOutput::Stdout(data)
        };
        return out_tx.blocking_send(event).is_ok();
    }
    data.chunks(OUTPUT_CHUNK_BYTES).all(|chunk| {
        let chunk = chunk.to_vec();
        let event = if stderr {
            InteractiveOutput::Stderr(chunk)
        } else {
            InteractiveOutput::Stdout(chunk)
        };
        out_tx.blocking_send(event).is_ok()
    })
}

/// Close `stream` (a session's dedicated agent connection) when the terminal's
/// output queue closes, which [`bridge_interactive`] does once the client is
/// gone. That ends the session at once, even while it waits on a guest that
/// stalls a reply. Abort the returned task when the session has ended.
fn close_agent_on_disconnect(
    out_tx: &tokio::sync::mpsc::Sender<crate::agent::InteractiveOutput>,
    stream: Option<crate::platform::uds::UdsStream>,
) -> tokio::task::JoinHandle<()> {
    let watch = out_tx.clone();
    tokio::spawn(async move {
        watch.closed().await;
        if let Some(stream) = stream {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    })
}

/// The command an interactive session runs: the program, then every `arg`
/// query parameter in the order given (an empty argument is an argument).
fn interactive_command(
    program: Option<String>,
    parameters: Vec<(String, String)>,
) -> Result<Vec<String>, ApiError> {
    let mut command = vec![program.unwrap_or_else(|| "/bin/sh".to_string())];
    if command[0].is_empty() {
        return Err(ApiError::BadRequest("command cannot be empty".into()));
    }
    command.extend(
        parameters
            .into_iter()
            .filter(|(name, _)| name == "arg")
            .map(|(_, value)| value),
    );
    validate_command(&command)?;
    Ok(command)
}

/// Interactive session over a WebSocket.
///
/// The client connects a WebSocket; binary frames are forwarded to the
/// command's stdin and its output is sent back as binary frames. A JSON text
/// frame `{"type":"resize","cols":N,"rows":N}` resizes the terminal. When the
/// command exits, a final text frame `{"type":"exit","code":N}` is sent before
/// the socket closes. Closing the socket ends the session, and the command is
/// killed.
///
/// Query parameters: `cmd` is the program and each `arg` one argument to it;
/// `tty` chooses between a PTY (the default, which merges stderr into stdout)
/// and pipes.
///
/// With `tty=false` stdin is written with backpressure and nothing is ever
/// dropped: the WebSocket is read only as fast as the command takes its input.
/// Standard output is the binary frames, byte for byte. Standard error is
/// reported as text frames `{"type":"stderr","data":"..."}` (lossily decoded
/// as UTF-8), so it never mixes into the stream.
///
/// Image machines run the program in their persistent-overlay container (the
/// same filesystem `exec` uses); plain machines run it directly in the VM.
#[utoipa::path(
    get,
    path = "/api/v1/machines/{id}/exec/interactive",
    tag = "Execution",
    params(
        ("id" = String, Path, description = "Machine name"),
        ("cmd" = Option<String>, Query, description = "Program to run (the machine's shell when absent)"),
        ("arg" = Option<Vec<String>>, Query, description = "One argument to the program, repeated in order"),
        ("tty" = Option<bool>, Query, description = "Run on a pseudo-terminal (the default) or on pipes"),
        ("user" = Option<String>, Query, description = "User to run as (image machines): a name or `uid[:gid]`; the machine's user when absent")
    ),
    responses(
        (status = 101, description = "Switching to the WebSocket terminal protocol"),
        (status = 400, description = "Invalid command", body = ApiErrorResponse),
        (status = 404, description = "Machine not found", body = ApiErrorResponse),
        (status = 500, description = "The machine could not be started", body = ApiErrorResponse)
    )
)]
pub async fn exec_interactive(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    Query(q): Query<InteractiveQuery>,
    Query(parameters): Query<Vec<(String, String)>>,
    _trace_id: Option<axum::Extension<TraceId>>,
    ws: WebSocketUpgrade,
) -> Result<axum::response::Response, ApiError> {
    let command = interactive_command(q.cmd.clone(), parameters)?;
    let tty = q.tty.unwrap_or(true);

    let entry = state.get_machine(&id)?;
    ensure_running_and_persist(&state, &id, &entry)
        .await
        .map_err(classify_ensure_running_error)?;

    let machine_record = state.lookup_vm(&id).await?;
    let machine_image = machine_record.as_ref().and_then(|r| r.image.clone());
    let user = crate::api::handlers::machine_command_user(q.user.clone(), machine_record.as_ref());
    // An interactive session may be what establishes the workload container,
    // and the mount lives there.
    let machine_for_run = machine_record.clone();
    // A terminal sees what an `exec` sees: the machine's environment, secrets
    // and working directory. Without them a console shell ran with none, so a
    // tool reading an API key from the environment found nothing.
    let (env, workdir) = crate::api::handlers::machine_command_context(
        &entry,
        machine_record.as_ref(),
        &[],
        &Default::default(),
        None,
    )?;

    let init_size = (q.cols.unwrap_or(80), q.rows.unwrap_or(24));

    // Snapshot mounts now (used only for image runs) so the upgrade closure
    // doesn't need to re-lock the entry.
    let mounts_config = {
        let e = entry.lock();
        e.mounts
            .iter()
            .enumerate()
            .map(|(i, m)| (HostMount::mount_tag(i), m.target.clone(), m.readonly))
            .collect::<Vec<_>>()
    };

    Ok(ws.on_upgrade(move |socket| {
        bridge_interactive(socket, tty, init_size, move |input, out_tx| {
            // Run the session on a DEDICATED agent connection — NOT the shared
            // per-machine client. A PTY can outlive its usefulness (a client
            // that disconnects while a `sleep` or daemon keeps running), and
            // holding the shared client lock for the whole session would block
            // every other operation on that machine until the command exits. A
            // fresh connection also lets the agent kill the child the moment we
            // drop it on disconnect. We lock the entry only briefly, to dial.
            async move {
                let connect = { entry.lock().manager.connect() };
                let mut client = match connect {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = ?e, "interactive: failed to open dedicated agent connection");
                        return -1;
                    }
                };
                let watcher = close_agent_on_disconnect(&out_tx, client.clone_stream().ok());
                let code = tokio::task::spawn_blocking(move || {
                    let on_output = move |o| {
                        // If the WS side is gone, the receiver is dropped and
                        // the watcher has closed the agent connection.
                        send_output(&out_tx, o);
                    };
                    if let Some(image) = machine_image {
                        match client.query(&image) {
                            Ok(Some(_)) => {}
                            Ok(None) => {
                                if let Err(e) = client.pull_with_registry_config(&image) {
                                    tracing::warn!(error = ?e, "interactive: image pull failed");
                                    return -1;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = ?e, "interactive: image query failed");
                                return -1;
                            }
                        }
                        let config = crate::agent::RunConfig::new(image, command)
                            .with_env(env.clone())
                            .with_workdir(workdir)
                            .with_user(user)
                            .with_mounts(mounts_config)
                            .with_tty(tty)
                            .in_machine_opt(machine_for_run.as_ref(), &id, &env);
                        client
                            .run_interactive_io(config, input, on_output)
                            .unwrap_or_else(|e| {
                                tracing::warn!(error = ?e, "interactive: run failed");
                                -1
                            })
                    } else {
                        client
                            .vm_exec_interactive_io(command, env, workdir, tty, input, on_output)
                            .unwrap_or_else(|e| {
                                tracing::warn!(error = ?e, "interactive: vm exec failed");
                                -1
                            })
                    }
                })
                .await
                .unwrap_or(-1);
                watcher.abort();
                code
            }
        })
    }))
}

/// Carry one WebSocket to an interactive agent session and back.
///
/// `session` starts the session, given the receiving half of the input channel
/// and the sending half of the output channel, and returns the command's exit
/// code (or a sentinel: -1 on internal error, 130 on disconnect).
pub(crate) async fn bridge_interactive<S, F>(
    socket: axum::extract::ws::WebSocket,
    tty: bool,
    size: (u16, u16),
    session: S,
) where
    S: FnOnce(
        crate::agent::InteractiveInputReceiver,
        tokio::sync::mpsc::Sender<crate::agent::InteractiveOutput>,
    ) -> F,
    F: std::future::Future<Output = i32> + Send + 'static,
{
    use crate::agent::{InteractiveInput, InteractiveOutput};

    let (mut ws_tx, mut ws_rx) = socket.split();
    let exit_frame =
        |code: i32| Message::Text(format!("{{\"type\":\"exit\",\"code\":{code}}}").into());

    let (in_tx, in_rx) = match crate::agent::interactive_input(INPUT_QUEUE_EVENTS) {
        Ok(channel) => channel,
        Err(e) => {
            tracing::warn!(error = ?e, "interactive: could not create the input channel");
            let _ = ws_tx.send(exit_frame(-1)).await;
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };
    // Output channel: blocking session -> WS task (the session blocks in send).
    // Bounded in bytes: every queued chunk is at most OUTPUT_CHUNK_BYTES.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<InteractiveOutput>(OUTPUT_QUEUE_CHUNKS);
    // Cancelled once the client is gone (its socket ended or a send to it
    // failed), which stops both pumps and the session.
    let client_gone = tokio_util::sync::CancellationToken::new();

    // Seed the initial PTY size before any input.
    if tty {
        let _ = in_tx
            .send(InteractiveInput::Resize {
                cols: size.0,
                rows: size.1,
            })
            .await;
    }

    let session = tokio::spawn(session(in_rx, out_tx));

    // Pump WS -> session input. Dropping `in_tx` (when this task ends) tells the
    // session its peer is gone.
    let gone = client_gone.clone();
    let input_pump = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            let sent = match msg {
                Message::Binary(b) => {
                    let mut sent = Ok(());
                    for chunk in b.chunks(STDIN_CHUNK_BYTES) {
                        sent = in_tx.send(InteractiveInput::Stdin(chunk.to_vec())).await;
                        if sent.is_err() {
                            break;
                        }
                    }
                    sent
                }
                Message::Text(t) => {
                    // Control frames are JSON; anything else is treated as raw stdin.
                    match serde_json::from_str::<serde_json::Value>(t.as_str()) {
                        Ok(v) if v["type"] == "resize" => {
                            if tty {
                                let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                                let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                                in_tx.send(InteractiveInput::Resize { cols, rows }).await
                            } else {
                                Ok(())
                            }
                        }
                        Ok(v) if v["type"] == "stdin" => match v["data"].as_str() {
                            Some(d) => {
                                in_tx
                                    .send(InteractiveInput::Stdin(d.as_bytes().to_vec()))
                                    .await
                            }
                            None => Ok(()),
                        },
                        _ => {
                            in_tx
                                .send(InteractiveInput::Stdin(t.as_bytes().to_vec()))
                                .await
                        }
                    }
                }
                Message::Close(_) => {
                    let _ = in_tx.send(InteractiveInput::Eof).await;
                    return;
                }
                _ => Ok(()),
            };
            if sent.is_err() {
                return;
            }
        }
        // The socket ended without a close frame, or failed: the client is gone.
        gone.cancel();
    });

    // Pump session output -> WS. Ends when the session drops `out_tx` (command
    // exit), or when the client is gone, even while a send to it is stuck.
    loop {
        let o = tokio::select! {
            biased;
            _ = client_gone.cancelled() => break,
            o = out_rx.recv() => match o {
                Some(o) => o,
                None => break,
            },
        };
        let message = match o {
            InteractiveOutput::Stdout(d) => Message::Binary(d.into()),
            // A PTY has one output stream, which the agent reports as stdout. On
            // pipes stderr is a stream of its own and must not join the bytes.
            InteractiveOutput::Stderr(d) if tty => Message::Binary(d.into()),
            InteractiveOutput::Stderr(d) => Message::Text(
                serde_json::json!({"type": "stderr", "data": String::from_utf8_lossy(&d)})
                    .to_string()
                    .into(),
            ),
        };
        let sent = tokio::select! {
            _ = client_gone.cancelled() => false,
            sent = ws_tx.send(message) => sent.is_ok(),
        };
        if !sent {
            client_gone.cancel();
            break;
        }
    }

    if client_gone.is_cancelled() {
        // Nobody reads the output any more. Closing the queue frees a session
        // blocked on a full one (and makes the session's owner close its agent
        // connection); ending the input pump drops the session's input, which
        // it takes as the peer hanging up. Neither waits on the guest.
        drop(out_rx);
        input_pump.abort();
        match tokio::time::timeout(SESSION_END_GRACE, session).await {
            Ok(_) => {}
            Err(_) => tracing::warn!(
                "interactive: session did not end within {SESSION_END_GRACE:?} of its client leaving"
            ),
        }
        return;
    }

    // Report the exit code and close.
    let code = session.await.unwrap_or(-1);
    let _ = ws_tx.send(exit_frame(code)).await;
    let _ = ws_tx.send(Message::Close(None)).await;
    input_pump.abort();
}

/// Maximum number of concurrent log-follow SSE streams.
/// Each follower polls via `spawn_blocking` every 100ms, so capping concurrency
/// prevents blocking-pool saturation under high follower counts.
static LOG_FOLLOW_SEMAPHORE: std::sync::LazyLock<Semaphore> =
    std::sync::LazyLock::new(|| Semaphore::new(16));

/// Stream machine console logs via SSE.
#[utoipa::path(
    get,
    path = "/api/v1/machines/{id}/logs",
    tag = "Logs",
    params(
        ("id" = String, Path, description = "Machine name"),
        ("follow" = Option<bool>, Query, description = "Follow the logs (like tail -f)"),
        ("tail" = Option<usize>, Query, description = "Number of lines to show from the end"),
        ("source" = Option<String>, Query, description = "\"console\" (default) for the agent and kernel console, or \"workload\" for the workload's stdout and stderr, readable while the machine is stopped")
    ),
    responses(
        (status = 200, description = "Log stream (SSE)", content_type = "text/event-stream"),
        (status = 404, description = "Machine or log file not found", body = ApiErrorResponse)
    )
)]
pub async fn stream_logs(
    State(state): State<Arc<ApiState>>,
    Path(id): Path<String>,
    Query(query): Query<LogsQuery>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let log_path = match query.source.as_deref() {
        None | Some("console") => {
            // Locks the machine's entry, which can be held for a whole boot,
            // and may read the database: both off the reactor.
            let (state, id) = (state.clone(), id.clone());
            tokio::task::spawn_blocking(move || console_log_path(&state, &id)).await??
        }
        Some("workload") => workload_log_path(&state, &id).await?,
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "unknown log source '{other}': use \"console\" or \"workload\""
            )))
        }
    };
    stream_log_file(&id, log_path, query, last_event_id).await
}

/// A machine's workload log. It lives in the machine's data directory and is
/// kept across restarts, so it is served whether or not the machine runs.
async fn workload_log_path(state: &ApiState, id: &str) -> Result<PathBuf, ApiError> {
    let db = state.db().clone();
    let name = id.to_string();
    let known = tokio::task::spawn_blocking(move || matches!(db.get_vm(&name), Ok(Some(_))))
        .await
        .map_err(ApiError::internal)?;
    if !known {
        return Err(ApiError::NotFound(format!("machine '{id}' not found")));
    }
    Ok(crate::workload_log::workload_log_path(
        &crate::agent::vm_data_dir(id),
    ))
}

fn console_log_path(state: &ApiState, id: &str) -> Result<PathBuf, ApiError> {
    // get_machine only knows machines in the running map. Distinguish a real
    // typo (absent from the DB too) from a machine that exists but was never
    // started (present in the DB, no console log yet) so clients don't read a
    // created machine as "not found".
    let entry = match state.get_machine(id) {
        Ok(e) => e,
        Err(_) => {
            let known = matches!(state.db().get_vm(id), Ok(Some(_)));
            return Err(if known {
                ApiError::NotFound(format!(
                    "machine '{id}' has not been started yet — no logs available"
                ))
            } else {
                ApiError::NotFound(format!("machine '{id}' not found"))
            });
        }
    };

    let entry = entry.lock();
    Ok(entry
        .manager
        .console_log()
        .ok_or_else(|| ApiError::NotFound("console log not configured".into()))?
        .to_path_buf())
}

async fn stream_log_file(
    id: &str,
    log_path: PathBuf,
    query: LogsQuery,
    last_event_id: Option<u64>,
) -> Result<axum::response::Response, ApiError> {
    // Check if file exists (blocking check is acceptable here since it's fast)
    let path_check = log_path.clone();
    let exists = tokio::task::spawn_blocking(move || path_check.exists())
        .await
        .map_err(ApiError::internal)?;

    if !exists {
        // The machine is registered (get_machine succeeded above) but has no
        // console log yet — it was created and never started, or hasn't produced
        // output. Report that plainly instead of leaking the internal host log
        // path, and give the same not-started-shaped hint as the DB-miss branch
        // (which a created machine skips, since it's in the running map).
        return Err(ApiError::NotFound(format!(
            "machine '{id}' has no logs yet — it may not have been started"
        )));
    }

    let follow = query.follow;
    let tail = query.tail;
    let json_only = query.format.as_deref() == Some("json");
    // A resumed read starts at the offset the client last received (`after`,
    // or the SSE `Last-Event-ID` its client library sends on reconnect), and
    // every event then carries the offset just past its line as its `id`.
    let resume_from = query.after.or(last_event_id);
    let with_ids = query.ids || resume_from.is_some();

    // Validate tail value upfront
    const MAX_TAIL_LINES: usize = 10_000;
    if let Some(n) = tail {
        if n > MAX_TAIL_LINES {
            return Err(ApiError::BadRequest(format!(
                "tail value {} exceeds maximum of {}",
                n, MAX_TAIL_LINES,
            )));
        }
    }

    // Acquire a follow permit if the client wants to follow. This limits
    // concurrent long-lived polling streams to prevent blocking-pool saturation.
    // The permit is moved into the stream so it's held for the stream's lifetime.
    let follow_permit = if follow {
        Some(
            LOG_FOLLOW_SEMAPHORE
                .try_acquire()
                .map_err(|_| ApiError::Conflict("too many concurrent log followers".into()))?,
        )
    } else {
        None
    };

    // For tail, read last N lines upfront using spawn_blocking with bounded
    // memory. A resumed read has no tail: it continues where it left off.
    let (initial_lines, start_pos) = match (tail, resume_from) {
        (Some(n), None) => {
            let path = log_path.clone();
            tokio::task::spawn_blocking(move || read_last_n_lines_bounded(&path, n))
                .await
                .map_err(ApiError::internal)?
                .map_err(ApiError::internal)?
        }
        _ => (Vec::new(), 0),
    };

    let stream = log_event_stream(
        log_path,
        LogRead {
            follow,
            tail: tail.filter(|_| resume_from.is_none()),
            start_pos: resume_from.unwrap_or(start_pos),
            json_only,
            with_ids,
        },
        initial_lines,
        follow_permit,
    );

    use axum::response::IntoResponse as _;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/event-stream"),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}

/// How to read a log for [`log_event_stream`].
#[derive(Debug, Clone, Copy)]
struct LogRead {
    /// Keep reading as the file grows.
    follow: bool,
    /// The read began with this many tail lines (already read).
    tail: Option<usize>,
    /// The file offset to read from: where the tail lines end, or where a
    /// resumed read left off; 0 for a read of the whole file.
    start_pos: u64,
    /// Only lines that parse as JSON.
    json_only: bool,
    /// Give every event the offset just past its line as its SSE `id`.
    with_ids: bool,
}

/// The log at `log_path` as an SSE body: the `tail` lines already read
/// (`initial_lines`, each with the offset just past it), then the file from
/// `start_pos`, to its end or, with `follow`, as it grows.
///
/// The live log is rotated by copying it to `<log>.1` and truncating it. A
/// read whose offset is past the end of the file therefore lost the race
/// with a rotation: it finishes the copied part from `<log>.1` and goes on
/// from the start of the live file, instead of waiting for the file to grow
/// back past its old offset.
fn log_event_stream(
    log_path: PathBuf,
    read: LogRead,
    initial_lines: Vec<(String, u64)>,
    follow_permit: Option<tokio::sync::SemaphorePermit<'static>>,
) -> impl tokio_stream::Stream<Item = Result<axum::body::Bytes, Infallible>> {
    let LogRead {
        follow,
        tail,
        start_pos,
        json_only,
        with_ids,
    } = read;
    // One SSE event per line, as before, but many lines per write. Each write
    // reaches an HTTP/2 client as its own DATA frame, and a client that receives
    // too many small frames faster than it reads them (h2 counts them per
    // connection) closes the whole connection, failing everything else on it.
    async_stream::stream! {
        // Hold the follow permit for the stream's lifetime so it's released
        // when the client disconnects or the stream ends.
        let _permit = follow_permit;
        let mut batch = LogEvents::default();
        let keep = |line: &str| !json_only || serde_json::from_str::<serde_json::Value>(line).is_ok();

        // Emit initial tail lines first
        for (line, end) in initial_lines {
            if !keep(&line) {
                continue; // skip non-JSON lines in json mode
            }
            batch.push_event(&line, with_ids.then_some(end));
            if batch.is_full() {
                yield Ok::<_, Infallible>(batch.take());
            }
        }
        if !batch.is_empty() {
            yield Ok(batch.take());
        }

        if tail.is_some() && !follow {
            return;
        }

        // A resumable read names where it stands before any line arrives, so a
        // client that loses the stream before the first line still resumes
        // from here (an event of an id alone sets the client's last id).
        if with_ids {
            yield Ok(axum::body::Bytes::from(format!("id: {start_pos}\n\n")));
        }

        // For following or full read, poll the file for new content
        let mut pos = start_pos;
        let mut partial: Vec<u8> = Vec::new();
        let mut last_write = tokio::time::Instant::now();
        // A read from the copy of a rotated log, then the live file from 0.
        let mut reading_rotated = false;

        loop {
            // Read new content in spawn_blocking
            let path = if reading_rotated { rotated_log_path(&log_path) } else { log_path.clone() };
            let current_pos = pos;

            let result = tokio::task::spawn_blocking(move || {
                read_from_position(&path, current_pos)
            })
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));

            let read_more = match result {
                Ok(ReadAt::Data(data)) => {
                    let chunk_start = pos;
                    pos += data.len() as u64;
                    let mut line_start = 0;
                    for (i, b) in data.iter().enumerate() {
                        if *b != b'\n' {
                            continue;
                        }
                        partial.extend_from_slice(&data[line_start..i]);
                        line_start = i + 1;
                        let line = String::from_utf8_lossy(&partial).trim_end_matches('\r').to_string();
                        partial.clear();
                        if keep(&line) {
                            batch.push_event(&line, with_ids.then_some(chunk_start + i as u64 + 1));
                        }
                    }
                    partial.extend_from_slice(&data[line_start..]);
                    // Flush partial line if it exceeds the safety cap
                    if partial.len() > MAX_PARTIAL_LINE {
                        let line = String::from_utf8_lossy(&partial).into_owned();
                        partial.clear();
                        batch.push_event(&line, with_ids.then_some(pos));
                    }
                    true
                }
                Ok(ReadAt::End) => false,
                Ok(ReadAt::PastEnd) if !reading_rotated => {
                    // Rotated since this offset: finish the copy, if it is
                    // the generation the offset belongs to.
                    reading_rotated = true;
                    true
                }
                Ok(ReadAt::PastEnd) => {
                    // The copy is shorter too: it was rotated more than once.
                    // Go on from the start of the live file.
                    reading_rotated = false;
                    pos = 0;
                    partial.clear();
                    true
                }
                Err(e) if reading_rotated && e.kind() == std::io::ErrorKind::NotFound => {
                    reading_rotated = false;
                    pos = 0;
                    true
                }
                Err(e) => {
                    batch.push_event(&format!("error: {}", e), None);
                    yield Ok(batch.take());
                    break;
                }
            };
            if reading_rotated && !read_more {
                // The copy is read to its end: its last line is complete (a
                // rotation copies whole writes). Continue with the live file.
                if !partial.is_empty() {
                    let line = String::from_utf8_lossy(&partial).into_owned();
                    partial.clear();
                    if keep(&line) {
                        batch.push_event(&line, with_ids.then_some(pos));
                    }
                }
                reading_rotated = false;
                pos = 0;
                continue;
            }
            if !batch.is_empty() {
                yield Ok(batch.take());
                last_write = tokio::time::Instant::now();
            }

            if !follow {
                // A full read goes on to the end of the file, a chunk at a time.
                if read_more {
                    continue;
                }
                // Yield any remaining partial line
                if !partial.is_empty() {
                    let line = String::from_utf8_lossy(&partial).into_owned();
                    batch.push_event(&line, with_ids.then_some(pos));
                    yield Ok(batch.take());
                }
                break;
            }
            if read_more {
                continue;
            }

            // Keep an idle follower's connection open, as SSE keep-alive did.
            if last_write.elapsed() >= LOG_KEEP_ALIVE {
                yield Ok(axum::body::Bytes::from_static(b":\n\n"));
                last_write = tokio::time::Instant::now();
            }

            // Wait before polling again
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Where the log rotation copies the live log.
fn rotated_log_path(path: &std::path::Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// How long a followed log stream may go quiet before it sends a keep-alive
/// comment, the interval axum's SSE keep-alive used.
const LOG_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Log lines encoded as SSE events, written out together once they fill a
/// read's worth.
#[derive(Default)]
struct LogEvents(Vec<u8>);

impl LogEvents {
    /// Appends `line` as one SSE event, encoded exactly as axum's
    /// `Event::default().data(line)`: a `data: ` field per `\r`- or
    /// `\n`-delimited piece, then a blank line; an empty line is the blank line
    /// alone.
    #[cfg(test)]
    fn push(&mut self, line: &str) {
        self.push_event(line, None)
    }

    /// [`Self::push`], with an `id: <offset>` field first when given.
    fn push_event(&mut self, line: &str, id: Option<u64>) {
        let out = &mut self.0;
        if let Some(id) = id {
            out.extend_from_slice(format!("id: {id}\n").as_bytes());
        }
        if !line.is_empty() {
            out.extend_from_slice(b"data: ");
            let bytes = line.as_bytes();
            let mut last = 0;
            let delimiters = bytes
                .iter()
                .enumerate()
                .filter(|(_, b)| matches!(b, b'\n' | b'\r'));
            for (delimiter, _) in delimiters {
                out.extend_from_slice(&bytes[last..=delimiter]);
                out.extend_from_slice(b"data: ");
                last = delimiter + 1;
            }
            out.extend_from_slice(&bytes[last..]);
            out.push(b'\n');
        } else if id.is_some() {
            // An event of an id alone is dispatched by no client; an empty
            // line still has to reach it as an (empty) data field.
            out.extend_from_slice(b"data: \n");
        }
        out.push(b'\n');
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn is_full(&self) -> bool {
        self.0.len() >= MAX_READ_CHUNK as usize
    }

    fn take(&mut self) -> axum::body::Bytes {
        axum::body::Bytes::from(std::mem::take(&mut self.0))
    }
}

/// Read the last N lines from a file using a bounded ring buffer.
/// Returns each line with the offset just past it, and the file's length.
fn read_last_n_lines_bounded(
    path: &std::path::Path,
    n: usize,
) -> std::io::Result<(Vec<(String, u64)>, u64)> {
    use std::collections::VecDeque;

    let mut file = open_log(path)?;
    let metadata = file.metadata()?;
    let file_len = metadata.len();

    // n == 0 means "no tail lines" — skip reading the file entirely
    if n == 0 {
        return Ok((Vec::new(), file_len));
    }

    // Only the end of a long log is scanned for its last lines: the machine's
    // own process writes it and can make it as long as its disk allows.
    let mut pos = file_len.saturating_sub(MAX_TAIL_SCAN);
    file.seek(SeekFrom::Start(pos))?;
    let mut reader = BufReader::new(std::io::Read::take(file, file_len - pos));
    if pos > 0 {
        // The scan starts mid-line: skip to the first whole one.
        let mut skipped = Vec::new();
        pos += reader.read_until(b'\n', &mut skipped)? as u64;
    }

    // Use a ring buffer to keep only the last N lines in memory
    let mut ring: VecDeque<(String, u64)> = VecDeque::with_capacity(n + 1);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = reader.read_until(b'\n', &mut buf)?;
        if read == 0 {
            break;
        }
        pos += read as u64;
        let mut line = &buf[..];
        if line.last() == Some(&b'\n') {
            line = &line[..line.len() - 1];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
        }
        if ring.len() == n {
            ring.pop_front();
        }
        ring.push_back((String::from_utf8_lossy(line).into_owned(), pos));
    }

    Ok((ring.into_iter().collect(), pos))
}

/// Open a machine's log to read. It lives in the machine's data directory,
/// which the machine's own user controls under per-VM uid isolation, so it
/// is opened as [`crate::nofollow::open_read_file`] does: a link, FIFO or
/// second name planted at its name is refused, never read through.
fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    crate::nofollow::open_read_file(path)
}

/// How far from its end a log is scanned for its last lines (16 MiB).
const MAX_TAIL_SCAN: u64 = 16 * BYTES_PER_MIB;

/// Maximum bytes to read per poll cycle (64 KiB).
/// Bounds memory usage per follower and prevents a single large write from
/// blocking the async runtime.
const MAX_READ_CHUNK: u64 = 64 * 1024;

/// Maximum size of the partial (incomplete) line buffer (1 MiB).
/// If a log produces data without newlines beyond this limit, the partial
/// buffer is flushed as-is to prevent unbounded memory growth.
const MAX_PARTIAL_LINE: usize = BYTES_PER_MIB as usize;

/// What a read at an offset found.
enum ReadAt {
    /// Up to [`MAX_READ_CHUNK`] new bytes.
    Data(Vec<u8>),
    /// Nothing past the offset yet.
    End,
    /// The file is shorter than the offset: it was rotated.
    PastEnd,
}

/// Read new content from a file starting at a given position.
/// Reads at most `MAX_READ_CHUNK` bytes per call.
fn read_from_position(path: &std::path::Path, pos: u64) -> std::io::Result<ReadAt> {
    use std::io::Read as _;

    let mut file = open_log(path)?;
    let metadata = file.metadata()?;
    let file_len = metadata.len();

    if pos > file_len {
        return Ok(ReadAt::PastEnd);
    }
    if pos == file_len {
        return Ok(ReadAt::End);
    }

    file.seek(SeekFrom::Start(pos))?;
    let to_read = std::cmp::min(file_len - pos, MAX_READ_CHUNK) as usize;
    let mut buf = vec![0u8; to_read];
    file.read_exact(&mut buf)?;
    Ok(ReadAt::Data(buf))
}

#[cfg(all(test, unix))]
mod interactive_tests {
    //! The interactive WebSocket, end to end but for the VM: a real server and
    //! client, the handler's query parsing and bridge, the agent client's session
    //! loop, and a stand-in guest that runs the command as a real process on pipes.
    use super::*;
    use crate::agent::{test_guest::FakeGuest, AgentClient};
    use crate::platform::uds::UdsStream;
    use axum::{routing::get, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_tungstenite::{connect_async, tungstenite::Message as Wire};

    #[derive(Default)]
    struct Guests {
        resizes: std::sync::Mutex<Vec<Arc<AtomicUsize>>>,
        /// Sessions whose guest saw the host hang up or the command end.
        ended: Arc<AtomicUsize>,
    }

    /// A guest that starts the command, sends five bytes of a frame and then
    /// nothing more, until the host closes the connection.
    fn stalling_guest(mut stream: UdsStream, ended: Arc<AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        std::thread::spawn(move || {
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).unwrap();
            let mut request = vec![0u8; u32::from_be_bytes(header) as usize];
            stream.read_exact(&mut request).unwrap();
            let started =
                smolvm_protocol::encode_message(&smolvm_protocol::AgentResponse::Started).unwrap();
            stream.write_all(&started).unwrap();
            stream.write_all(&100u32.to_be_bytes()).unwrap();
            stream.write_all(b"{").unwrap();
            let mut sink = [0u8; 4096];
            while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
            ended.fetch_add(1, Ordering::SeqCst);
        });
    }

    /// Parses the same query as [`exec_interactive`] and bridges to a stand-in
    /// guest instead of a machine.
    async fn session(
        State(guests): State<Arc<Guests>>,
        Query(q): Query<InteractiveQuery>,
        Query(parameters): Query<Vec<(String, String)>>,
        ws: WebSocketUpgrade,
    ) -> Result<axum::response::Response, ApiError> {
        let stall = parameters.iter().any(|(k, v)| k == "guest" && v == "stall");
        let command = interactive_command(q.cmd, parameters)?;
        let tty = q.tty.unwrap_or(true);
        let (client_stream, guest_stream) = UdsStream::pair().unwrap();
        let ended = guests.ended.clone();
        let guest = if stall {
            stalling_guest(guest_stream, ended.clone());
            None
        } else {
            let guest = FakeGuest::spawn(guest_stream);
            guests.resizes.lock().unwrap().push(guest.resizes.clone());
            Some(guest)
        };
        Ok(ws.on_upgrade(move |socket| {
            bridge_interactive(socket, tty, (100, 40), move |input, out_tx| async move {
                // As in `exec_interactive`.
                let watcher = close_agent_on_disconnect(&out_tx, client_stream.try_clone().ok());
                let code = tokio::task::spawn_blocking(move || {
                    let on_output = move |o| {
                        send_output(&out_tx, o);
                    };
                    AgentClient::from_stream(client_stream)
                        .vm_exec_interactive_io(command, Vec::new(), None, tty, input, on_output)
                        .unwrap_or(-1)
                })
                .await
                .unwrap_or(-1);
                watcher.abort();
                if let Some(guest) = guest {
                    let _ = tokio::task::spawn_blocking(move || guest.finish()).await;
                    ended.fetch_add(1, Ordering::SeqCst);
                }
                code
            })
        }))
    }

    async fn args(
        Query(q): Query<InteractiveQuery>,
        Query(parameters): Query<Vec<(String, String)>>,
    ) -> Result<Json<Vec<String>>, ApiError> {
        Ok(Json(interactive_command(q.cmd, parameters)?))
    }

    async fn server() -> (String, Arc<Guests>) {
        let guests = Arc::new(Guests::default());
        let app = Router::new()
            .route("/session", get(session))
            .route("/args", get(args))
            .with_state(guests.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (address.to_string(), guests)
    }

    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    async fn connect(address: &str, query: &str) -> Client {
        connect_async(format!("ws://{address}/session?{query}"))
            .await
            .expect("upgrade")
            .0
    }

    /// Everything the session sends until it says the command exited.
    struct Transcript {
        stdout: Vec<u8>,
        stderr: String,
        exit: Option<i64>,
    }

    async fn transcript(client: &mut Client) -> Transcript {
        let mut all = Transcript {
            stdout: Vec::new(),
            stderr: String::new(),
            exit: None,
        };
        while let Some(message) = tokio::time::timeout(Duration::from_secs(20), client.next())
            .await
            .expect("the session stalled")
        {
            match message.unwrap() {
                Wire::Binary(data) => all.stdout.extend(data.iter()),
                Wire::Text(text) => {
                    let frame: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                    match frame["type"].as_str() {
                        Some("stderr") => all.stderr.push_str(frame["data"].as_str().unwrap()),
                        Some("exit") => all.exit = frame["code"].as_i64(),
                        other => panic!("unexpected frame type {other:?}"),
                    }
                }
                Wire::Close(_) => break,
                _ => {}
            }
        }
        all
    }

    /// Read binary frames until `count` bytes have arrived.
    async fn receive(client: &mut Client, count: usize) -> Vec<u8> {
        let mut received = Vec::new();
        while received.len() < count {
            match tokio::time::timeout(Duration::from_secs(20), client.next())
                .await
                .expect("the echo stalled")
                .expect("the session ended early")
                .unwrap()
            {
                Wire::Binary(data) => received.extend(data.iter()),
                Wire::Text(text) => panic!("unexpected text frame {text}"),
                _ => {}
            }
        }
        received
    }

    fn pattern(length: usize, seed: usize) -> Vec<u8> {
        (0..length).map(|i| ((seed + i) % 251) as u8).collect()
    }

    #[tokio::test]
    async fn arguments_arrive_in_order_and_empty_ones_count() {
        let (address, _) = server().await;
        let get = |query: &str| {
            let url = format!("http://{address}/args?{query}");
            async move { reqwest::get(url).await.unwrap() }
        };
        let answer = get("cmd=/bin/printf&arg=%25s-%25s&arg=a%20b&arg=&arg=c%26d")
            .await
            .json::<Vec<String>>()
            .await
            .unwrap();
        assert_eq!(answer, ["/bin/printf", "%s-%s", "a b", "", "c&d"]);
        // Without arguments the program is the whole command, and the default is a shell.
        let answer = get("cmd=/bin/cat")
            .await
            .json::<Vec<String>>()
            .await
            .unwrap();
        assert_eq!(answer, ["/bin/cat"]);
        let answer = get("cols=80").await.json::<Vec<String>>().await.unwrap();
        assert_eq!(answer, ["/bin/sh"]);
        assert_eq!(get("cmd=").await.status(), 400);
    }

    #[tokio::test]
    async fn the_command_runs_with_the_given_argument_vector() {
        let (address, _) = server().await;
        let mut client = connect(
            &address,
            "tty=false&cmd=/bin/sh&arg=-c&arg=printf%20%25s%20%22%241%7C%242%22&arg=x&arg=one%20two&arg=",
        )
        .await;
        let all = transcript(&mut client).await;
        assert_eq!(all.exit, Some(0));
        assert_eq!(String::from_utf8(all.stdout).unwrap(), "one two|");
    }

    #[tokio::test]
    async fn stdin_on_pipes_arrives_intact_whatever_its_size_and_pacing() {
        let (address, _) = server().await;
        let mut client = connect(&address, "tty=false&cmd=/bin/cat").await;

        // The message the terminal path delivered only 9,728 bytes of.
        let large = pattern(256 * 1024, 7);
        client
            .send(Wire::Binary(large.clone().into()))
            .await
            .unwrap();
        assert!(receive(&mut client, large.len()).await == large);

        // A burst that delivered less than a third of it.
        let mut burst = Vec::new();
        for i in 0..50 {
            let piece = pattern(1000, i);
            client
                .send(Wire::Binary(piece.clone().into()))
                .await
                .unwrap();
            burst.extend(piece);
        }
        assert!(receive(&mut client, burst.len()).await == burst);

        // Every byte value, including the ones a terminal treats specially.
        let all: Vec<u8> = (0..=255).collect();
        client.send(Wire::Binary(all.clone().into())).await.unwrap();
        assert_eq!(receive(&mut client, all.len()).await, all);

        client.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn a_message_bigger_than_a_frame_is_split_rather_than_refused() {
        let (address, _) = server().await;
        let mut client = connect(&address, "tty=false&cmd=/bin/cat").await;
        let huge = pattern(3 * 1024 * 1024 + 5, 3);
        client
            .send(Wire::Binary(huge.clone().into()))
            .await
            .unwrap();
        assert!(receive(&mut client, huge.len()).await == huge);
        client.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn an_echo_needs_no_help_from_the_guest_to_be_prompt() {
        // The session loop used to notice input only when its 100 ms poll timed
        // out, so an idle round trip took anywhere from 0 to 100 ms. The gaps are
        // jittered so no timer can phase-lock with the loop's.
        let (address, _) = server().await;
        let mut client = connect(&address, "tty=false&cmd=/bin/cat").await;
        let mut trips = Vec::new();
        for i in 0..30u64 {
            tokio::time::sleep(Duration::from_millis(20 + (i * 37) % 61)).await;
            let message = pattern(100, i as usize);
            let began = std::time::Instant::now();
            client
                .send(Wire::Binary(message.clone().into()))
                .await
                .unwrap();
            assert_eq!(receive(&mut client, message.len()).await, message);
            trips.push(began.elapsed());
        }
        trips.sort();
        eprintln!(
            "idle echo round trip over 30 messages: min {:?}, median {:?}, max {:?}",
            trips[0], trips[15], trips[29]
        );
        assert!(
            trips[15] < Duration::from_millis(40),
            "an idle round trip takes {:?} at the median; input waits for the poll timeout",
            trips[15]
        );
        client.close(None).await.unwrap();
    }

    #[tokio::test]
    async fn on_pipes_stderr_is_a_frame_of_its_own_and_the_exit_code_is_reported() {
        let (address, _) = server().await;
        let mut client = connect(
            &address,
            "tty=false&cmd=/bin/sh&arg=-c&arg=printf%20out%3B%20printf%20err%20%3E%262%3B%20exit%207",
        )
        .await;
        let all = transcript(&mut client).await;
        assert_eq!(all.stdout, b"out");
        assert_eq!(all.stderr, "err");
        assert_eq!(all.exit, Some(7));
    }

    async fn wait_for_ended(guests: &Guests, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        while tokio::time::Instant::now() < deadline {
            if guests.ended.load(Ordering::SeqCst) > 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_client_that_leaves_while_the_output_queue_is_full_ends_the_session() {
        // `yes` fills the socket to the client and then the output queue, so
        // the session is blocked queueing output when the client goes. It
        // used to stay blocked for good, with the command still running.
        let (address, guests) = server().await;
        let client = connect(&address, "cmd=yes&tty=false").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(client);
        assert!(
            wait_for_ended(&guests, Duration::from_secs(10)).await,
            "the session outlived its client"
        );
    }

    #[tokio::test]
    async fn a_client_that_leaves_while_the_guest_stalls_a_reply_ends_the_session() {
        // The guest stops in the middle of a frame, which the session waits
        // on; the client leaving must still end it, promptly.
        let (address, guests) = server().await;
        let client = connect(&address, "cmd=sleep&arg=600&tty=false&guest=stall").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let left = std::time::Instant::now();
        drop(client);
        assert!(
            wait_for_ended(&guests, Duration::from_secs(5)).await,
            "a stalled guest kept the session of a departed client alive"
        );
        assert!(left.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_is_queued_in_bounded_chunks() {
        // A guest may send one frame of up to the protocol limit; the queue
        // must hold it in chunks, so its capacity bounds bytes, not frames.
        let (tx, mut rx) = tokio::sync::mpsc::channel(OUTPUT_QUEUE_CHUNKS);
        let big = pattern(3 * OUTPUT_CHUNK_BYTES + 5, 7);
        let sender = std::thread::spawn({
            let big = big.clone();
            move || {
                assert!(send_output(
                    &tx,
                    crate::agent::InteractiveOutput::Stderr(big)
                ));
                assert!(send_output(
                    &tx,
                    crate::agent::InteractiveOutput::Stdout(b"tail".to_vec())
                ));
            }
        });
        sender.join().unwrap();
        let mut stderr = Vec::new();
        let mut chunks = 0;
        while let Ok(event) = rx.try_recv() {
            match event {
                crate::agent::InteractiveOutput::Stderr(data) => {
                    assert!(data.len() <= OUTPUT_CHUNK_BYTES);
                    stderr.extend(data);
                    chunks += 1;
                }
                crate::agent::InteractiveOutput::Stdout(data) => assert_eq!(data, b"tail"),
            }
        }
        assert_eq!(chunks, 4);
        assert_eq!(stderr, big);
        // Closed queue: the sender learns the reader is gone.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        assert!(!send_output(
            &tx,
            crate::agent::InteractiveOutput::Stdout(vec![0; 10])
        ));
    }

    #[tokio::test]
    async fn on_a_terminal_output_stays_one_stream_and_the_size_is_sent() {
        let (address, guests) = server().await;
        let mut client = connect(
            &address,
            "cmd=/bin/sh&arg=-c&arg=printf%20out%3B%20printf%20err%20%3E%262",
        )
        .await;
        let all = transcript(&mut client).await;
        // A PTY has one output stream, so stderr is not reported apart.
        assert_eq!(all.stderr, "");
        assert_eq!(all.stdout.len(), 6);
        assert_eq!(all.exit, Some(0));
        let mut piped = connect(&address, "tty=false&cmd=/bin/true").await;
        transcript(&mut piped).await;
        let resizes: Vec<_> = guests
            .resizes
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.load(Ordering::SeqCst))
            .collect();
        assert_eq!(resizes, [1, 0], "only a terminal is told its size");
    }
}

#[cfg(test)]
mod exec_stream_queue_tests {
    use super::*;

    #[tokio::test]
    async fn slow_sse_reader_applies_backpressure_without_losing_events() {
        use crate::agent::ExecEvent;
        let (tx, mut rx) = tokio::sync::mpsc::channel(EXEC_STREAM_QUEUE_SIZE);
        let (filled_tx, filled_rx) = tokio::sync::oneshot::channel();
        let mut sender = tokio::task::spawn_blocking(move || {
            for n in 0..EXEC_STREAM_QUEUE_SIZE {
                forward_exec_event(&tx, ExecEvent::Stdout(vec![n as u8]));
            }
            let _ = filled_tx.send(());
            forward_exec_event(&tx, ExecEvent::Exit(7));
        });
        filled_rx.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut sender)
                .await
                .is_err(),
            "sender must wait until the HTTP reader consumes an event"
        );
        for n in 0..EXEC_STREAM_QUEUE_SIZE {
            assert!(matches!(rx.recv().await, Some(ExecEvent::Stdout(data)) if data == [n as u8]));
        }
        assert!(matches!(rx.recv().await, Some(ExecEvent::Exit(7))));
        sender.await.unwrap();
    }
}

#[cfg(test)]
mod log_stream_tests {
    use super::*;
    use futures_util::StreamExt;

    /// The log API never reads a machine's log through a link (to a root-only
    /// file or another machine's), a FIFO or a second name.
    #[cfg(unix)]
    #[test]
    fn logs_are_never_read_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"ROOT-ONLY\n").unwrap();
        let log = dir.path().join("agent-console.log");
        std::os::unix::fs::symlink(&secret, &log).unwrap();
        assert!(read_last_n_lines_bounded(&log, 5).is_err());
        assert!(read_from_position(&log, 0).is_err());
        std::fs::remove_file(&log).unwrap();
        std::fs::write(&log, b"one\ntwo\n").unwrap();
        let (lines, end) = read_last_n_lines_bounded(&log, 1).unwrap();
        assert_eq!(lines, vec![("two".to_string(), 8)]);
        assert_eq!(end, 8);
    }

    /// A tail of a log longer than the scan window is its last lines, with
    /// offsets into the whole file.
    #[test]
    fn a_long_logs_tail_is_read_from_its_end_with_true_offsets() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("workload.log");
        let line = vec![b'x'; 1023];
        let mut body = Vec::new();
        while (body.len() as u64) < MAX_TAIL_SCAN + 4096 {
            body.extend_from_slice(&line);
            body.push(b'\n');
        }
        body.extend_from_slice(b"last\n");
        std::fs::write(&log, &body).unwrap();
        let (lines, end) = read_last_n_lines_bounded(&log, 2).unwrap();
        assert_eq!(end, body.len() as u64);
        assert_eq!(
            lines.last().unwrap(),
            &("last".to_string(), body.len() as u64)
        );
        assert_eq!(lines[0].1, body.len() as u64 - 5);
    }

    #[tokio::test]
    async fn streamed_exec_keeps_split_utf8_intact_and_flushes_incomplete_output_before_exit() {
        use crate::agent::ExecEvent;
        use axum::response::IntoResponse as _;

        let (tx, rx) = tokio::sync::mpsc::channel(EXEC_STREAM_QUEUE_SIZE);
        tx.try_send(ExecEvent::Stdout(vec![b'h', b'i', b' ', 0xf0]))
            .unwrap();
        tx.try_send(ExecEvent::Stderr(vec![0xe2])).unwrap();
        tx.try_send(ExecEvent::Stdout(vec![0x9f])).unwrap();
        tx.try_send(ExecEvent::Stderr(vec![0x82, 0xac])).unwrap();
        tx.try_send(ExecEvent::Stdout(vec![0x90, 0xb1, 0xff, b'!', 0xe2]))
            .unwrap();
        tx.try_send(ExecEvent::Exit(0)).unwrap();
        drop(tx);

        let response = Sse::new(exec_event_stream(rx)).into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert_eq!(
            body,
            concat!(
                "event: stdout\ndata: hi \n\n",
                "event: stderr\ndata: €\n\n",
                "event: stdout\ndata: 🐱�!\n\n",
                "event: stdout\ndata: �\n\n",
                "event: exit\ndata: {\"exitCode\":0}\n\n",
            )
        );
    }

    /// What axum's `Sse` writes for these lines, one `Event::default().data(line)` each.
    async fn axum_sse_bytes(lines: &[&str]) -> Vec<u8> {
        use axum::response::IntoResponse as _;
        let events: Vec<Result<Event, Infallible>> = lines
            .iter()
            .map(|line| Ok(Event::default().data(*line)))
            .collect();
        let response = Sse::new(futures_util::stream::iter(events)).into_response();
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn exec_error_preserves_quotes_backslashes_newlines_and_control_bytes() {
        use axum::response::IntoResponse as _;
        let original = "guest \"failure\" at C:\\tmp\\file\nsecond line\u{0001} ✓";
        let response = Sse::new(futures_util::stream::iter([Ok::<_, Infallible>(
            exec_event_to_sse(crate::agent::ExecEvent::Error(original.into())),
        )]))
        .into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.starts_with("event: error\ndata: "), "{text}");
        let payload = text
            .strip_prefix("event: error\ndata: ")
            .unwrap()
            .strip_suffix("\n\n")
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(payload).unwrap();
        assert_eq!(parsed["message"], original);
    }

    #[tokio::test]
    async fn log_events_are_encoded_as_axum_sse_encoded_them() {
        let lines = [
            "[    0.000000] Linux version 6.12",
            "",
            "carriage\rreturn inside",
            "data: looks like a field",
            "  leading spaces and ünïcode ✓",
            ":starts like a comment",
        ];
        let mut ours = LogEvents::default();
        for line in lines {
            ours.push(line);
        }
        assert_eq!(ours.take().to_vec(), axum_sse_bytes(&lines).await);
    }

    async fn read_all(
        stream: impl tokio_stream::Stream<Item = Result<axum::body::Bytes, Infallible>>,
    ) -> Vec<axum::body::Bytes> {
        let mut writes = Vec::new();
        let mut stream = std::pin::pin!(stream);
        while let Some(chunk) = stream.next().await {
            writes.push(chunk.unwrap());
        }
        writes
    }

    /// Splits an SSE body of single-field events back into their lines.
    fn lines_of(writes: &[axum::body::Bytes]) -> Vec<String> {
        let body: Vec<u8> = writes.iter().flat_map(|w| w.to_vec()).collect();
        String::from_utf8(body)
            .unwrap()
            .split("\n\n")
            .filter(|event| !event.is_empty())
            .map(|event| event.strip_prefix("data: ").unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn a_full_read_sends_the_whole_log_a_read_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let lines: Vec<String> = (0..12_000)
            .map(|i| format!("[{i:>6}] console line {i}"))
            .collect();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size > 3 * MAX_READ_CHUNK, "the log must span several reads");

        let writes = read_all(log_event_stream(
            path,
            LogRead {
                follow: false,
                tail: None,
                start_pos: 0,
                json_only: false,
                with_ids: false,
            },
            Vec::new(),
            None,
        ))
        .await;

        // Every line, past the first read's 64 KiB, which a full read used to stop at.
        assert_eq!(lines_of(&writes), lines);
        // A write per read of the file, not per line.
        assert!(
            writes.len() as u64 <= size / MAX_READ_CHUNK + 2,
            "{} writes for {} lines",
            writes.len(),
            lines.len()
        );
    }

    #[tokio::test]
    async fn a_tail_sends_only_its_lines_in_one_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        std::fs::write(&path, "one\ntwo\nthree\n").unwrap();
        let (initial, end) = read_last_n_lines_bounded(&path, 2).unwrap();

        let writes = read_all(log_event_stream(
            path,
            LogRead {
                follow: false,
                tail: Some(2),
                start_pos: end,
                json_only: false,
                with_ids: false,
            },
            initial,
            None,
        ))
        .await;

        assert_eq!(writes.len(), 1);
        assert_eq!(lines_of(&writes), ["two", "three"]);
    }

    /// Splits an SSE body of `id` + `data` events into (id, line) pairs.
    fn events_of(writes: &[axum::body::Bytes]) -> Vec<(u64, String)> {
        let body: Vec<u8> = writes.iter().flat_map(|w| w.to_vec()).collect();
        String::from_utf8(body)
            .unwrap()
            .split("\n\n")
            .filter(|event| !event.is_empty() && event.contains('\n'))
            .map(|event| {
                let (id, data) = event.split_once('\n').unwrap();
                (
                    id.strip_prefix("id: ").unwrap().parse().unwrap(),
                    data.strip_prefix("data: ").unwrap().to_string(),
                )
            })
            .collect()
    }

    fn resumed(
        path: PathBuf,
        from: u64,
    ) -> impl tokio_stream::Stream<Item = Result<axum::body::Bytes, Infallible>> {
        log_event_stream(
            path,
            LogRead {
                follow: false,
                tail: None,
                start_pos: from,
                json_only: false,
                with_ids: true,
            },
            Vec::new(),
            None,
        )
    }

    #[tokio::test]
    async fn a_read_resumed_from_an_event_id_continues_after_that_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        std::fs::write(&path, "one\r\ntwo\n\nfour\n").unwrap();
        let all = events_of(&read_all(resumed(path.clone(), 0)).await);
        assert_eq!(
            all,
            [
                (5, "one".to_string()),
                (9, "two".to_string()),
                (10, String::new()),
                (15, "four".to_string())
            ]
        );
        let rest = events_of(&read_all(resumed(path.clone(), 9)).await);
        assert_eq!(rest, [(10, String::new()), (15, "four".to_string())]);
        let (tail, end) = read_last_n_lines_bounded(&path, 2).unwrap();
        assert_eq!(tail, [(String::new(), 10), ("four".to_string(), 15)]);
        assert_eq!(end, 15);
    }

    #[tokio::test]
    async fn a_read_resumed_past_a_rotation_finishes_the_copy_then_reads_the_live_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        // Rotated by copy and truncate after "b": the copy holds a..c, the
        // live log restarted with d.
        std::fs::write(rotated_log_path(&path), "a\nb\nc\n").unwrap();
        std::fs::write(&path, "d\n").unwrap();
        let rest = events_of(&read_all(resumed(path.clone(), 4)).await);
        assert_eq!(rest, [(6, "c".to_string()), (2, "d".to_string())]);
    }
}

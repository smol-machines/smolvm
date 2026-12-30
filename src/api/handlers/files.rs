//! File I/O handlers — upload and download files to/from a running machine.

use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::{
    body::Bytes,
    extract::{Path, State},
    Json,
};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;

use crate::agent::WorkloadTarget;
use crate::api::error::{classify_ensure_running_error, ApiError};
use crate::api::state::{ensure_running_and_persist, with_machine_client_traced, ApiState};
use crate::api::TraceId;

/// Response from file upload.
#[derive(Debug, Serialize, ToSchema)]
pub struct FileUploadResponse {
    /// Path where the file was written.
    pub path: String,
    /// Size of the file in bytes.
    pub size: u64,
}

/// The filesystem the machine's commands run in, which its file operations
/// must act on too; see [`crate::workload::machine_target`]. A fork clone's
/// inherited overlay lives under its golden's id, as exec resolves it.
async fn machine_target(state: &ApiState, id: &str) -> Result<WorkloadTarget, ApiError> {
    Ok(state
        .lookup_vm(id)
        .await?
        .map_or(WorkloadTarget::Vm, |record| {
            crate::workload::machine_target(&record)
        }))
}

/// Ownership and permission bits for an uploaded file. Without them a file lands
/// as the agent writes it (root, 0644), which a workload running as another user
/// (`runner`, `node`) can read but not own; `uid`/`gid` give it to that user.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UploadOptions {
    /// Permission bits in octal, such as `0755` or `644`.
    pub mode: Option<String>,
    /// Owner uid inside the machine.
    pub uid: Option<u32>,
    /// Owner gid inside the machine.
    pub gid: Option<u32>,
}

impl UploadOptions {
    fn into_meta(self) -> Result<crate::agent::FileWriteMeta, ApiError> {
        let mode = match self
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            Some(m) => Some(
                u32::from_str_radix(m.trim_start_matches("0o"), 8)
                    .ok()
                    .filter(|bits| *bits <= 0o7777)
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "mode must be octal permission bits such as 0644, got '{m}'"
                        ))
                    })?,
            ),
            None => None,
        };
        Ok(crate::agent::FileWriteMeta {
            mode,
            uid: self.uid,
            gid: self.gid,
        })
    }
}

/// Upload a file to a machine.
///
/// Writes the request body as a file at the specified path inside the VM.
/// Creates parent directories automatically. `?mode=`, `?uid=` and `?gid=` set
/// the file's permission bits and owner (see [`UploadOptions`]).
#[utoipa::path(
    put,
    path = "/api/v1/machines/{id}/files/{path}",
    tag = "Files",
    params(
        ("id" = String, Path, description = "Machine name"),
        ("path" = String, Path, description = "File path inside the VM (e.g., workspace/script.py)"),
        UploadOptions
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "File uploaded", body = FileUploadResponse),
        (status = 400, description = "Bad mode, uid or gid"),
        (status = 404, description = "Machine not found"),
        (status = 409, description = "The machine's disk is full"),
        (status = 500, description = "Write failed")
    )
)]
pub async fn upload_file(
    State(state): State<Arc<ApiState>>,
    Path((id, file_path)): Path<(String, String)>,
    axum::extract::Query(opts): axum::extract::Query<UploadOptions>,
    trace_id: Option<axum::Extension<TraceId>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<Json<FileUploadResponse>, ApiError> {
    let tid = trace_id.map(|t| t.0 .0.clone());
    let meta = opts.into_meta()?;
    let limit = crate::api::MAX_FILE_UPLOAD_BYTES as u64;
    let too_large =
        || ApiError::PayloadTooLarge(format!("file exceeds the {} MiB upload limit", limit >> 20));
    let unsized_too_large = || {
        ApiError::PayloadTooLarge(format!(
            "an upload without a Content-Length is limited to {} MiB; send its length to upload up to {} MiB",
            crate::api::MAX_BUFFERED_UPLOAD_BYTES >> 20,
            limit >> 20
        ))
    };
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let entry = state.get_machine(&id)?;
    ensure_running_and_persist(&state, &id, &entry)
        .await
        .map_err(classify_ensure_running_error)?;

    let target = machine_target(&state, &id).await?;

    let file_path = file_path.trim_start_matches('/');
    let guest_path = format!("/{}", file_path);

    // A large body of known size is written into the guest as it arrives,
    // so the upload costs one pass over the network, not that plus a second
    // pass from memory once it has all arrived. Anything else is read whole.
    let source = match declared {
        Some(len) if len > smolvm_protocol::FILE_WRITE_SINGLE_SHOT_MAX as u64 => {
            UploadSource::Streamed(len, BodyReader::spawn(body, len))
        }
        _ => UploadSource::Whole(
            axum::body::to_bytes(body, crate::api::MAX_BUFFERED_UPLOAD_BYTES)
                .await
                .map_err(|e| {
                    if e.to_string().contains("length limit") {
                        unsized_too_large()
                    } else {
                        ApiError::BadRequest(format!("upload body did not arrive in full: {e}"))
                    }
                })?,
        ),
    };
    let size = match &source {
        UploadSource::Streamed(len, _) => *len,
        UploadSource::Whole(bytes) => bytes.len() as u64,
    };

    with_machine_client_traced(&entry, tid, move |c| {
        c.use_target(target)?;
        match source {
            // The agent stages a streamed file and renames it into place only
            // once all of it is written, so a body that stops short leaves
            // nothing at the path.
            UploadSource::Streamed(len, reader) => {
                c.write_file_from_reader_with_progress(&guest_path, reader, len, meta, |_| {})
            }
            UploadSource::Whole(bytes) => {
                c.write_file_with_progress(&guest_path, &bytes, meta, |_| {})
            }
        }
    })
    .await
    .map_err(machine_disk_full)?;

    Ok(Json(FileUploadResponse {
        path: format!("/{}", file_path),
        size,
    }))
}

/// A write that found the machine's disk full is the caller's to fix, so it is a
/// 409 that says so and not a failure of the server.
fn machine_disk_full(error: ApiError) -> ApiError {
    match error {
        ApiError::Internal(m) if m.contains("No space left on device") => ApiError::Conflict(
            format!("the machine's disk is full; free some space and send the file again ({m})"),
        ),
        other => other,
    }
}

enum UploadSource {
    Streamed(u64, BodyReader),
    Whole(Bytes),
}

/// A request body read synchronously, as the agent client reads its source,
/// while a task feeds it the chunks as they arrive.
struct BodyReader {
    chunks: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    current: Bytes,
    /// Bytes still owed by the declared length.
    remaining: u64,
}

impl BodyReader {
    fn spawn(body: axum::body::Body, len: u64) -> Self {
        use futures_util::StreamExt;
        // A few chunks of slack keep the network and the guest writes
        // overlapping without holding the body in memory.
        let (tx, chunks) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            let mut stream = body.into_data_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| std::io::Error::other(e.to_string()));
                let failed = chunk.is_err();
                if failed {
                    let _ = tx.send(chunk).await;
                    return;
                }
                // The write has failed and nobody reads any more. The rest of
                // the body is still taken off the connection: closed with a
                // body half sent, it gives the caller a broken pipe in place of
                // the answer that says why.
                if tx.send(chunk).await.is_err() {
                    while let Some(Ok(_)) = stream.next().await {}
                    return;
                }
            }
        });
        Self {
            chunks,
            current: Bytes::new(),
            remaining: len,
        }
    }
}

impl std::io::Read for BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.chunks.blocking_recv() {
                Some(chunk) => self.current = chunk?,
                None if self.remaining == 0 => return Ok(0),
                // A body that ends before its declared length must fail the
                // write, never finish a short file.
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("upload ended {} bytes short", self.remaining),
                    ))
                }
            }
        }
        let n = buf
            .len()
            .min(self.current.len())
            .min(self.remaining as usize);
        self.remaining -= n as u64;
        buf[..n].copy_from_slice(&self.current[..n]);
        self.current = self.current.slice(n..);
        Ok(n)
    }
}

/// Download a file, or list a directory, from a machine.
///
/// A file returns its contents as a raw byte stream. A directory returns its
/// entries as JSON, so a caller exploring a tree does not have to know in
/// advance which paths are files, and does not have to guess names and eat a
/// 404 for each miss.
#[utoipa::path(
    get,
    path = "/api/v1/machines/{id}/files/{path}",
    tag = "Files",
    params(
        ("id" = String, Path, description = "Machine name"),
        ("path" = String, Path, description = "File or directory path inside the VM")
    ),
    responses(
        (status = 200, description = "File contents (application/octet-stream) or, for a directory, an `entries` array of name/kind/size (application/json)"),
        (status = 404, description = "Machine or path not found"),
        (status = 500, description = "Read failed")
    )
)]
pub async fn download_file(
    State(state): State<Arc<ApiState>>,
    Path((id, file_path)): Path<(String, String)>,
    trace_id: Option<axum::Extension<TraceId>>,
) -> Result<axum::response::Response, ApiError> {
    let tid = trace_id.map(|t| t.0 .0.clone());
    let entry = state.get_machine(&id)?;
    ensure_running_and_persist(&state, &id, &entry)
        .await
        .map_err(classify_ensure_running_error)?;

    let target = machine_target(&state, &id).await?;

    let file_path = file_path.trim_start_matches('/');
    let guest_path = format!("/{}", file_path);

    let (first_tx, first_rx) = tokio::sync::oneshot::channel();
    let (chunk_tx, chunk_rx) = tokio::sync::mpsc::channel(DOWNLOAD_QUEUE_CHUNKS);
    let entry_clone = entry.clone();
    tokio::task::spawn_blocking(move || {
        // Connect under the per-machine lock and release it at once, as
        // `with_machine_client_traced` does: the read may be long.
        let connected = {
            let entry = entry_clone.lock();
            entry.manager.connect()
        };
        let mut client = match connected {
            Ok(mut client) => {
                if let Some(tid) = tid {
                    client.set_trace_id(tid);
                }
                client
            }
            Err(e) => {
                let _ = first_tx.send(Err(ApiError::from(e)));
                return;
            }
        };
        relay_file(&mut client, target, &guest_path, first_tx, chunk_tx);
    });

    match first_rx
        .await
        .map_err(|_| ApiError::internal("file read task ended early"))??
    {
        FileStart::File => {
            let body = futures_util::stream::unfold(chunk_rx, |mut chunks| async move {
                chunks.recv().await.map(|chunk| (chunk, chunks))
            });
            Ok((
                [(CONTENT_TYPE, "application/octet-stream")],
                axum::body::Body::from_stream(body),
            )
                .into_response())
        }
        FileStart::Directory(entries) => {
            let body = serde_json::to_vec(&serde_json::json!({ "entries": entries }))
                .map_err(|e| ApiError::internal(format!("serialize directory listing: {e}")))?;
            Ok(([(CONTENT_TYPE, "application/json")], Bytes::from(body)).into_response())
        }
    }
}

/// Largest piece of a file queued for the response body.
const DOWNLOAD_CHUNK_BYTES: usize = 1024 * 1024;

/// Pieces of a file that may wait for the client: a download holds at most
/// `DOWNLOAD_QUEUE_CHUNKS * DOWNLOAD_CHUNK_BYTES` (4 MiB) queued, plus the
/// guest frame being relayed, however large the file. A client that reads
/// slower than the guest sends pushes back on the guest.
const DOWNLOAD_QUEUE_CHUNKS: usize = 4;

/// What a downloaded path turned out to be.
enum FileStart {
    /// A file, whose bytes follow on the chunk channel.
    File,
    /// A directory, with its entries.
    Directory(Vec<smolvm_protocol::DirectoryEntry>),
}

/// Read `guest_path` on `client` and relay it: what the path is, or the error
/// that kept it from being read, on `first`; then, for a file, its bytes on
/// `chunks` as they arrive. An error after the first bytes ends the chunk
/// stream with that error, which aborts the response. A client that goes away
/// closes `chunks`, which closes the agent connection, so the read stops at
/// once even if the guest is stalling it. Call on a blocking thread.
fn relay_file(
    client: &mut crate::agent::AgentClient,
    target: WorkloadTarget,
    guest_path: &str,
    first: tokio::sync::oneshot::Sender<Result<FileStart, ApiError>>,
    chunks: tokio::sync::mpsc::Sender<std::io::Result<Bytes>>,
) {
    let mut first = Some(first);
    let watcher = client.clone_stream().ok().map(|stream| {
        let watch = chunks.clone();
        tokio::runtime::Handle::current().spawn(async move {
            watch.closed().await;
            let _ = stream.shutdown(std::net::Shutdown::Both);
        })
    });
    let result = client.use_target(target).and_then(|()| {
        client.read_file_chunks(guest_path, |data| {
            if let Some(first) = first.take() {
                first.send(Ok(FileStart::File)).map_err(|_| ())?;
            }
            data.chunks(DOWNLOAD_CHUNK_BYTES).try_for_each(|piece| {
                chunks
                    .blocking_send(Ok(Bytes::copy_from_slice(piece)))
                    .map_err(|_| ())
            })
        })
    });
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    let Err(error) = result else {
        return;
    };
    match first.take() {
        // Asking for a directory returns its listing rather than an error: a
        // caller exploring a tree should not have to know in advance which
        // paths are files, and guessing names costs a request per miss.
        Some(first) if is_directory_error(&error.to_string()) => {
            let listing = client
                .list_directory(guest_path)
                .map(FileStart::Directory)
                .map_err(ApiError::from);
            let _ = first.send(listing);
        }
        Some(first) => {
            let _ = first.send(Err(ApiError::from(error)));
        }
        None => {
            tracing::warn!(path = guest_path, %error, "file download ended early");
            let _ = chunks.blocking_send(Err(std::io::Error::other(error.to_string())));
        }
    }
}

/// Whether a guest read failed because the path is a directory.
///
/// The agent refuses a non-regular file before it starts streaming and names a
/// directory specifically, so match that. `os error 21` (EISDIR) covers a
/// kernel message that reached the caller untranslated. Deliberately NOT
/// matching the agent's generic "not a regular file", which also covers
/// sockets, fifos and devices: retrying those as a listing would replace one
/// confusing error with another.
fn is_directory_error(message: &str) -> bool {
    let lowered = message.to_ascii_lowercase();
    lowered.contains("is a directory") || lowered.contains("os error 21")
}

#[cfg(test)]
mod directory_listing_tests {
    use super::*;

    /// The guest read fails with the OS message, so the fallback keys on that.
    /// Getting this wrong turns a directory request back into a hard error.
    #[test]
    fn a_directory_read_is_recognised_from_the_os_message() {
        assert!(is_directory_error("read file /workspace: Is a directory"));
        assert!(is_directory_error(
            "failed to read /root/workspace/skills: is a directory: /root/workspace/skills"
        ));
        assert!(is_directory_error("agent: os error 21"));
    }

    /// A missing path must stay a 404 rather than being retried as a listing,
    /// and an unrelated failure must not be swallowed either.
    #[test]
    fn other_failures_are_not_mistaken_for_a_directory() {
        assert!(!is_directory_error("No such file or directory"));
        assert!(!is_directory_error("os error 2"));
        assert!(!is_directory_error("permission denied"));
        assert!(!is_directory_error("connection reset"));
        assert!(
            !is_directory_error("not a regular file: /run/docker.sock"),
            "a socket must not be retried as a listing"
        );
    }
}

#[cfg(test)]
mod body_reader_tests {
    use super::{machine_disk_full, ApiError, BodyReader};
    use std::io::Read;

    fn body(chunks: Vec<Result<&'static [u8], std::io::Error>>) -> axum::body::Body {
        axum::body::Body::from_stream(futures_util::stream::iter(chunks))
    }

    /// A body that delivers its declared length reads back whole.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_whole_body_reads_back_in_full() {
        let reader = BodyReader::spawn(body(vec![Ok(b"hello "), Ok(b"world")]), 11);
        let out = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut reader = reader;
            reader.read_to_end(&mut out).map(|_| out)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out, b"hello world");
    }

    /// A write that fails early still takes the whole body off the connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_nobody_reads_is_still_taken_to_its_end() {
        use futures_util::StreamExt;
        let (done, taken) = tokio::sync::oneshot::channel();
        let mut done = Some(done);
        let chunks = futures_util::stream::iter(0..64).map(move |n| {
            if n == 63 {
                let _ = done.take().unwrap().send(());
            }
            Ok::<_, std::io::Error>("x")
        });
        drop(BodyReader::spawn(axum::body::Body::from_stream(chunks), 64));
        tokio::time::timeout(std::time::Duration::from_secs(5), taken)
            .await
            .expect("the body was left unread")
            .unwrap();
    }

    #[test]
    fn only_a_full_machine_disk_is_the_callers_to_fix() {
        let full = "failed to write chunk to staging file: No space left on device (os error 28)";
        assert!(matches!(
            machine_disk_full(ApiError::Internal(full.into())),
            ApiError::Conflict(m) if m.contains("disk is full")
        ));
        assert!(matches!(
            machine_disk_full(ApiError::Internal("connection reset".into())),
            ApiError::Internal(_)
        ));
    }

    /// A producer's final chunk can be larger than the declared remainder.
    /// A synchronous reader must never hand more than the advertised bytes
    /// to the guest, even when an upstream body is malformed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_reader_stops_at_the_declared_size() {
        let reader = BodyReader::spawn(body(vec![Ok(b"hello world")]), 5);
        let out = tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut out = Vec::new();
            reader.read_to_end(&mut out).map(|_| out)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out, b"hello");
    }

    /// A body that stops before its declared length is an error, so the
    /// write fails instead of finishing a short file.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_body_that_ends_short_is_an_error() {
        let reader = BodyReader::spawn(body(vec![Ok(b"hello")]), 11);
        let error = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut reader = reader;
            reader.read_to_end(&mut out)
        })
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// A body the client breaks off is an error too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_broken_body_is_an_error() {
        let reader = BodyReader::spawn(
            body(vec![
                Ok(b"hello"),
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "gone",
                )),
            ]),
            11,
        );
        let result = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut reader = reader;
            reader.read_to_end(&mut out)
        })
        .await
        .unwrap();
        assert!(result.is_err());
    }
}

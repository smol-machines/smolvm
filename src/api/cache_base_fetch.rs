//! Download a cache disk base from its signed source URL.
//!
//! A base is the whole cache filesystem image (tens of GiB), and one HTTP
//! stream from object storage runs at a few hundred MB/s, so a cold create
//! waited minutes on a single GET. When the source answers ranged requests, the
//! base is fetched as fixed-size parts over several streams and written in
//! place; otherwise it falls back to one stream. Either way the caller gets the
//! file's SHA-256 to verify before the base appears under its name. A base
//! fetched in parts is hashed while it downloads: a reader follows the parts
//! through the file in order, so the fetch takes the longer of the two, not
//! their sum.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;

use crate::api::error::ApiError;

/// How a base is fetched. The defaults are for object storage over a data
/// center link; tests shrink them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FetchPlan {
    /// Bases smaller than this use one stream: ranged parts only pay off for
    /// large files.
    pub parallel_min_bytes: u64,
    /// Bytes per ranged request. Each part is held in memory while it is
    /// written, so `part_bytes * streams` bounds the buffering.
    pub part_bytes: u64,
    /// Ranged requests in flight at once.
    pub streams: usize,
    /// Tries per part before the download fails.
    pub part_attempts: u32,
    /// The wait before a part's second try; it doubles for each try after.
    pub retry_base: Duration,
}

impl Default for FetchPlan {
    fn default() -> Self {
        Self {
            parallel_min_bytes: 256 << 20,
            part_bytes: 16 << 20,
            // From a GCE worker to object storage, 32 x 16 MiB parts ran at
            // about 2 GB/s against 120 MB/s for one stream.
            streams: 32,
            // One failed part fails the whole download, and the next try starts
            // over: a 138 GB base is about 8,600 parts, so a few seconds of
            // throttling must not use up a part's tries.
            part_attempts: 6,
            retry_base: Duration::from_millis(250),
        }
    }
}

/// Download `url` into the new file `path` (which must not exist), refusing
/// anything larger than `max_bytes`, and return the file's SHA-256 as lowercase
/// hex.
pub(crate) async fn download(
    client: &reqwest::Client,
    url: &reqwest::Url,
    path: &std::path::Path,
    max_bytes: u64,
    plan: FetchPlan,
) -> Result<String, ApiError> {
    // One byte tells whether the source serves ranges, and how big the base is.
    let probe = client
        .get(url.clone())
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("fetch cache base: {}", e.without_url())))?;
    let status = probe.status();
    if status == reqwest::StatusCode::PARTIAL_CONTENT {
        let total = content_range_total(&probe).ok_or_else(|| {
            ApiError::internal("cache base source answered a range without its size")
        })?;
        if total > max_bytes {
            return Err(ApiError::BadRequest(format!(
                "cache base exceeds {max_bytes} bytes"
            )));
        }
        if total >= plan.parallel_min_bytes {
            return fetch_parts(client, url, path, total, plan).await;
        }
        let full =
            client.get(url.clone()).send().await.map_err(|e| {
                ApiError::internal(format!("fetch cache base: {}", e.without_url()))
            })?;
        return stream_to_file(full, path, max_bytes).await;
    }
    if !status.is_success() {
        return Err(ApiError::BadRequest(format!(
            "cache base source url returned {status}"
        )));
    }
    // The source ignored the range and sent the whole base: keep it.
    stream_to_file(probe, path, max_bytes).await
}

/// The total size from a `Content-Range: bytes a-b/total` header.
fn content_range_total(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)?
        .to_str()
        .ok()?
        .rsplit_once('/')?
        .1
        .parse()
        .ok()
}

/// Write one full-body response to `path`, hashing as it arrives.
async fn stream_to_file(
    response: reqwest::Response,
    path: &std::path::Path,
    max_bytes: u64,
) -> Result<String, ApiError> {
    if !response.status().is_success() {
        return Err(ApiError::BadRequest(format!(
            "cache base source url returned {}",
            response.status()
        )));
    }
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|e| ApiError::internal(format!("create {}: {e}", path.display())))?;
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    let mut received = 0_u64;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|e| ApiError::internal(format!("read cache base: {}", e.without_url())))?;
        received += chunk.len() as u64;
        if received > max_bytes {
            return Err(ApiError::BadRequest(format!(
                "cache base exceeds {max_bytes} bytes"
            )));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|e| ApiError::internal(format!("write cache base: {e}")))?;
    }
    file.sync_all()
        .await
        .map_err(|e| ApiError::internal(format!("sync cache base: {e}")))?;
    Ok(hex::encode(hasher.finish()))
}

/// Fill `path` with the `total` bytes of `url`, part by part over
/// `plan.streams` concurrent ranged requests, and return the file's SHA-256 as
/// lowercase hex. The hash is read back from the file, in order, behind the
/// parts as they are written ([`hash_behind`]), so it describes what the file
/// holds as a pass over it afterwards did, without that pass's time: a 138 GB
/// base took 178 s of which more than half was the second read (2026-12-12).
async fn fetch_parts(
    client: &reqwest::Client,
    url: &reqwest::Url,
    path: &std::path::Path,
    total: u64,
    plan: FetchPlan,
) -> Result<String, ApiError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| ApiError::internal(format!("create {}: {e}", path.display())))?;
    let file = Arc::new(file);
    let started = std::time::Instant::now();
    let landed = Arc::new(Landed::new(total.div_ceil(plan.part_bytes)));
    let _guard = DownloadGuard(&landed);
    let hasher = {
        let (file, landed) = (file.clone(), landed.clone());
        tokio::task::spawn_blocking(move || hash_behind(&file, total, plan.part_bytes, &landed))
    };
    let fetched =
        fetch_all_parts(client, url, &file, total, plan, "cache base", Some(&landed)).await;
    let downloaded = started.elapsed();
    if fetched.is_err() {
        // Nothing more lands: the reader stops instead of waiting for it.
        landed.abandon();
    }
    let hashed = hasher
        .await
        .map_err(|e| ApiError::internal(format!("cache base hash task: {e}")));
    fetched?;
    let digest = hashed?
        .map_err(|e| ApiError::internal(format!("hash cache base: {e}")))?
        .ok_or_else(|| ApiError::internal("cache base hash stopped before the base was whole"))?;
    let hash_done = started.elapsed();
    tokio::task::spawn_blocking(move || file.sync_all())
        .await
        .map_err(|e| ApiError::internal(format!("cache base sync task: {e}")))?
        .map_err(|e| ApiError::internal(format!("sync cache base: {e}")))?;
    tracing::info!(
        size_bytes = total,
        download_ms = downloaded.as_millis() as u64,
        hash_ms = hash_done.as_millis() as u64,
        sync_ms = (started.elapsed() - hash_done).as_millis() as u64,
        "cache base parts fetched and hashed"
    );
    Ok(digest)
}

/// Which parts of a download are in the file, for the reader that hashes them
/// in order. A part is landed once its bytes are written, after any retries.
struct Landed {
    state: Mutex<LandedState>,
    changed: Condvar,
}

// The async downloader owns this guard. A blocking reader holds another
// Arc, so dropping the last Arc cannot be relied on to wake that reader.
struct DownloadGuard<'a>(&'a Landed);

impl Drop for DownloadGuard<'_> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

struct LandedState {
    done: Vec<bool>,
    /// Parts from the start of the file that have all landed.
    contiguous: u64,
    abandoned: bool,
}

impl Landed {
    fn new(parts: u64) -> Self {
        Self {
            state: Mutex::new(LandedState {
                done: vec![false; parts as usize],
                contiguous: 0,
                abandoned: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn mark(&self, part: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.done[part as usize] = true;
        while state
            .done
            .get(state.contiguous as usize)
            .copied()
            .unwrap_or(false)
        {
            state.contiguous += 1;
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The download failed: no further part will land.
    fn abandon(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abandoned = true;
        self.changed.notify_all();
    }

    /// Wait for more than `have` parts from the start to have landed: how many
    /// have, or `None` once the download is abandoned.
    fn wait_past(&self, have: u64) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.abandoned {
                return None;
            }
            if state.contiguous > have {
                return Some(state.contiguous);
            }
            state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The SHA-256 of `file`'s `total` bytes as lowercase hex, read in order as its
/// parts land, or `None` when the download is abandoned first. Uses ring's
/// SHA-256, several times faster than sha2's: this one core bounds a large
/// fetch once the download no longer does.
fn hash_behind(
    file: &std::fs::File,
    total: u64,
    part_bytes: u64,
    landed: &Landed,
) -> std::io::Result<Option<String>> {
    let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
    if !read_behind(file, total, part_bytes, landed, |bytes| {
        hasher.update(bytes)
    })? {
        return Ok(None);
    }
    Ok(Some(hex::encode(hasher.finish())))
}

/// Hand `each` the `total` bytes of `file` in order, as its parts land.
/// `false` when the download is abandoned first.
fn read_behind(
    file: &std::fs::File,
    total: u64,
    part_bytes: u64,
    landed: &Landed,
    mut each: impl FnMut(&[u8]),
) -> std::io::Result<bool> {
    let parts = total.div_ceil(part_bytes);
    let mut buffer = vec![0_u8; 8 << 20];
    let mut offset = 0_u64;
    let mut have = 0_u64;
    while have < parts {
        let Some(now) = landed.wait_past(have) else {
            return Ok(false);
        };
        let until = (now * part_bytes).min(total);
        while offset < until {
            let want = ((until - offset) as usize).min(buffer.len());
            read_exact_at(file, offset, &mut buffer[..want])?;
            each(&buffer[..want]);
            offset += want as u64;
        }
        have = now;
    }
    Ok(true)
}

/// Fill `buffer` from `offset` without a shared cursor, beside the writers.
fn read_exact_at(file: &std::fs::File, offset: u64, buffer: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buffer, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut read = 0;
        while read < buffer.len() {
            let count = file.seek_read(&mut buffer[read..], offset + read as u64)?;
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "cache base ended before its size",
                ));
            }
            read += count;
        }
        Ok(())
    }
}

/// The size of `url`'s body when it answers ranged requests, from a one-byte
/// probe, or `None` when it does not and must be streamed whole.
pub(crate) async fn ranged_size(
    client: &reqwest::Client,
    url: &reqwest::Url,
) -> Result<Option<u64>, ApiError> {
    let probe = client
        .get(url.clone())
        .header(reqwest::header::RANGE, "bytes=0-0")
        .send()
        .await
        .map_err(|e| {
            ApiError::internal(format!("probe source url for ranges: {}", e.without_url()))
        })?;
    if probe.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        return Ok(None);
    }
    Ok(content_range_total(&probe))
}

/// Fetch the `total` bytes of `url` into `file` over parallel ranged requests,
/// sizing it first, and hand `each` its bytes in order as the parts land, on a
/// blocking thread: a caller that hashes them waits for the longer of the
/// download and the hash rather than their sum. `file` must be readable.
/// `what` names the download in errors.
pub(crate) async fn fetch_parts_reading_behind(
    client: &reqwest::Client,
    url: &reqwest::Url,
    file: Arc<std::fs::File>,
    total: u64,
    plan: FetchPlan,
    what: &'static str,
    each: impl FnMut(&[u8]) + Send + 'static,
) -> Result<(), ApiError> {
    let landed = Arc::new(Landed::new(total.div_ceil(plan.part_bytes)));
    let _guard = DownloadGuard(&landed);
    let read = {
        let (file, landed) = (file.clone(), landed.clone());
        tokio::task::spawn_blocking(move || {
            read_behind(&file, total, plan.part_bytes, &landed, each)
        })
    };
    let fetched = fetch_all_parts(client, url, &file, total, plan, what, Some(&landed)).await;
    if fetched.is_err() {
        // Nothing more lands: the reader stops instead of waiting for it.
        landed.abandon();
    }
    let read = read
        .await
        .map_err(|e| ApiError::internal(format!("{what} read task: {e}")))?;
    fetched?;
    if !read.map_err(|e| ApiError::internal(format!("read {what} back: {e}")))? {
        return Err(ApiError::internal(format!(
            "{what} read stopped before it was whole"
        )));
    }
    Ok(())
}

/// Size `file` to `total` and fill it from `url` over `plan.streams` ranged
/// requests, telling `landed` of each part once it is written.
async fn fetch_all_parts(
    client: &reqwest::Client,
    url: &reqwest::Url,
    file: &Arc<std::fs::File>,
    total: u64,
    plan: FetchPlan,
    what: &'static str,
    landed: Option<&Arc<Landed>>,
) -> Result<(), ApiError> {
    file.set_len(total)
        .map_err(|e| ApiError::internal(format!("size {what}: {e}")))?;
    let parts = total.div_ceil(plan.part_bytes);
    let next = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicBool::new(false));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..plan.streams.max(1).min(parts as usize) {
        let (client, url, file, next, failed, landed) = (
            client.clone(),
            url.clone(),
            file.clone(),
            next.clone(),
            failed.clone(),
            landed.cloned(),
        );
        workers.spawn(async move {
            loop {
                if failed.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let part = next.fetch_add(1, Ordering::Relaxed);
                if part >= parts {
                    return Ok(());
                }
                let start = part * plan.part_bytes;
                let end = (start + plan.part_bytes).min(total) - 1;
                if let Err(error) = fetch_part(&client, &url, &file, start, end, plan, what).await {
                    failed.store(true, Ordering::Relaxed);
                    return Err(error);
                }
                if let Some(landed) = &landed {
                    landed.mark(part);
                }
            }
        });
    }
    let mut first_error = None;
    while let Some(joined) = workers.join_next().await {
        let result = joined.map_err(|e| ApiError::internal(format!("{what} fetch task: {e}")))?;
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Fetch bytes `start..=end` and write them at `start`, retrying a part that
/// fails or comes back short.
async fn fetch_part(
    client: &reqwest::Client,
    url: &reqwest::Url,
    file: &Arc<std::fs::File>,
    start: u64,
    end: u64,
    plan: FetchPlan,
    what: &'static str,
) -> Result<(), ApiError> {
    let want = end - start + 1;
    let mut last_error = String::new();
    for attempt in 1..=plan.part_attempts.max(1) {
        let result = async {
            let response = client
                .get(url.clone())
                .header(reqwest::header::RANGE, format!("bytes={start}-{end}"))
                .send()
                .await
                .map_err(|e| PartError::retry(e.without_url().to_string()))?;
            let status = response.status();
            if status != reqwest::StatusCode::PARTIAL_CONTENT {
                let message = format!("range request returned {status}");
                // Throttling and server errors pass; any other answer (an
                // expired signed URL, a missing object) is the same next time.
                return Err(
                    if status.is_server_error()
                        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || status == reqwest::StatusCode::REQUEST_TIMEOUT
                    {
                        PartError {
                            message,
                            retry: true,
                            after: retry_after(response.headers()),
                        }
                    } else {
                        PartError {
                            message,
                            retry: false,
                            after: None,
                        }
                    },
                );
            }
            let body = response
                .bytes()
                .await
                .map_err(|e| PartError::retry(e.without_url().to_string()))?;
            if body.len() as u64 != want {
                return Err(PartError::retry(format!(
                    "range returned {} of {want} bytes",
                    body.len()
                )));
            }
            Ok(body)
        }
        .await;
        match result {
            Ok(body) => {
                let file = file.clone();
                return tokio::task::spawn_blocking(move || write_at(&file, start, &body))
                    .await
                    .map_err(|e| ApiError::internal(format!("{what} write task: {e}")))?
                    .map_err(|e| ApiError::internal(format!("write {what}: {e}")));
            }
            Err(error) => {
                last_error = error.message;
                if !error.retry {
                    break;
                }
                if attempt < plan.part_attempts {
                    tokio::time::sleep(retry_delay(plan.retry_base, attempt, error.after)).await;
                }
            }
        }
    }
    Err(ApiError::internal(format!(
        "fetch {what} bytes {start}-{end}: {last_error}"
    )))
}

/// Why a part's try failed, and whether another try could succeed.
struct PartError {
    message: String,
    retry: bool,
    /// The wait the server asked for (`Retry-After`).
    after: Option<Duration>,
}

impl PartError {
    fn retry(message: String) -> Self {
        Self {
            message,
            retry: true,
            after: None,
        }
    }
}

/// A `Retry-After` given in seconds. The date form is not used by object
/// stores and is ignored.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

/// The wait after a part's try `attempt` failed: what the server asked for, up
/// to 30 s, else `base` doubled for each earlier try up to 8 s, jittered so
/// parts throttled together do not all come back at once.
fn retry_delay(base: Duration, attempt: u32, after: Option<Duration>) -> Duration {
    if let Some(after) = after {
        return after.min(Duration::from_secs(30));
    }
    let doubled = base
        .saturating_mul(1 << attempt.saturating_sub(1).min(16))
        .min(Duration::from_secs(8));
    doubled.mul_f64(rand::random_range(0.5..=1.0))
}

/// Write `bytes` at `offset` without a shared cursor, so parts can be written
/// concurrently.
fn write_at(file: &std::fs::File, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(bytes, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0;
        while written < bytes.len() {
            let count = file.seek_write(&bytes[written..], offset + written as u64)?;
            if count == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "cache base write returned zero bytes",
                ));
            }
            written += count;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serve `body` over HTTP. With `ranges`, answer `Range: bytes=a-b` with a
    /// 206 of exactly that slice; without, always send the whole body. Counts
    /// the requests it answered.
    async fn serve(body: Vec<u8>, ranges: bool) -> (reqwest::Url, Arc<AtomicU64>) {
        serve_failing(body, ranges, Vec::new()).await
    }

    /// [`serve`], answering 500 to the first `times` requests for the range that
    /// starts at each `(start, times)` in `faults`.
    async fn serve_failing(
        body: Vec<u8>,
        ranges: bool,
        faults: Vec<(usize, u32)>,
    ) -> (reqwest::Url, Arc<AtomicU64>) {
        serve_failing_with(body, ranges, faults, "500 Internal Server Error").await
    }

    /// [`serve_failing`], answering a faulted part with `status`.
    async fn serve_failing_with(
        body: Vec<u8>,
        ranges: bool,
        faults: Vec<(usize, u32)>,
        status: &'static str,
    ) -> (reqwest::Url, Arc<AtomicU64>) {
        let faults = Arc::new(Mutex::new(
            faults
                .into_iter()
                .collect::<std::collections::HashMap<_, _>>(),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = reqwest::Url::parse(&format!("http://{}/base", listener.local_addr().unwrap()))
            .unwrap();
        let body = Arc::new(body);
        let served = Arc::new(AtomicU64::new(0));
        let count = served.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                let count = count.clone();
                let faults = faults.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = socket.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    let range = head
                        .lines()
                        .find_map(|l| l.strip_prefix("range: bytes="))
                        .and_then(|r| r.trim().split_once('-'))
                        .and_then(|(a, b)| {
                            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                        });
                    let faulted = range.is_some_and(|(a, b)| {
                        let mut faults = faults.lock().unwrap();
                        // The one-byte probe is not a part.
                        b > a
                            && faults.get_mut(&a).is_some_and(|left| {
                                let fail = *left > 0;
                                *left = left.saturating_sub(1);
                                fail
                            })
                    });
                    let response = match range {
                        _ if faulted => format!(
                            "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .into_bytes(),
                        Some((a, b)) if ranges => {
                            let b = b.min(body.len() - 1);
                            let mut r = format!(
                                "HTTP/1.1 206 Partial Content\r\ncontent-length: {}\r\ncontent-range: bytes {a}-{b}/{}\r\nconnection: close\r\n\r\n",
                                b - a + 1,
                                body.len()
                            )
                            .into_bytes();
                            r.extend_from_slice(&body[a..=b]);
                            r
                        }
                        _ => {
                            let mut r = format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            r.extend_from_slice(&body);
                            r
                        }
                    };
                    let _ = socket.write_all(&response).await;
                });
            }
        });
        (url, served)
    }

    fn body(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn sha(bytes: &[u8]) -> String {
        format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes))
    }

    const SMALL_PLAN: FetchPlan = FetchPlan {
        parallel_min_bytes: 1000,
        part_bytes: 1000,
        streams: 4,
        part_attempts: 2,
        retry_base: Duration::from_millis(1),
    };

    #[tokio::test]
    async fn a_large_base_arrives_in_ranged_parts_byte_for_byte() {
        let data = body(10_500);
        let (url, served) = serve(data.clone(), true).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let digest = download(&reqwest::Client::new(), &url, &path, 1 << 20, SMALL_PLAN)
            .await
            .unwrap();
        assert_eq!(digest, sha(&data));
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // The probe plus eleven 1000-byte parts.
        assert_eq!(served.load(Ordering::Relaxed), 12);
    }

    /// The hash follows the parts through the file in order, whatever order they
    /// land in: it waits for the start of the file, never hashes a hole, and
    /// ends with the digest a pass over the whole file gives.
    #[tokio::test]
    async fn parts_that_land_out_of_order_are_hashed_in_file_order() {
        let data = body(10_500);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap(),
        );
        file.set_len(data.len() as u64).unwrap();
        let landed = Arc::new(Landed::new(11));
        let hasher = {
            let (file, landed) = (file.clone(), landed.clone());
            tokio::task::spawn_blocking(move || hash_behind(&file, 10_500, 1000, &landed))
        };
        // Last part first, the first part last.
        for part in (0..11_u64).rev() {
            let start = part as usize * 1000;
            let end = (start + 1000).min(data.len());
            write_at(&file, start as u64, &data[start..end]).unwrap();
            landed.mark(part);
            if part > 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
                assert!(
                    !hasher.is_finished(),
                    "hashed past a part that has not landed"
                );
            }
        }
        assert_eq!(hasher.await.unwrap().unwrap(), Some(sha(&data)));
    }

    #[test]
    fn cancelled_download_releases_blocking_reader() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let released = runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                reqwest::Url::parse(&format!("http://{}/base", listener.local_addr().unwrap()))
                    .unwrap();
            let file = Arc::new(tempfile::tempfile().unwrap());
            let (feed, mut receiver) = tokio::sync::mpsc::channel::<()>(1);
            let reader = tokio::spawn(async move {
                fetch_parts_reading_behind(
                    &reqwest::Client::new(),
                    &url,
                    file,
                    1000,
                    SMALL_PLAN,
                    "checkpoint",
                    move |_| {
                        let _ = feed.try_send(());
                    },
                )
                .await
            });
            // Hold the request open without sending any bytes. Aborting the
            // download must drop the reader's sender, letting the hasher exit.
            let (_socket, _) = listener.accept().await.unwrap();
            reader.abort();
            assert!(reader.await.unwrap_err().is_cancelled());
            tokio::time::timeout(Duration::from_secs(3), receiver.recv()).await
        });
        // A regression must fail the test rather than hang runtime shutdown.
        runtime.shutdown_timeout(Duration::from_secs(1));
        assert_eq!(released.unwrap(), None);
    }

    /// A part that fails and is fetched again is hashed once, from the bytes
    /// that were finally written.
    #[tokio::test]
    async fn a_retried_part_is_hashed_from_what_was_written() {
        let data = body(10_500);
        let (url, served) = serve_failing(data.clone(), true, vec![(3000, 1), (0, 1)]).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let digest = download(&reqwest::Client::new(), &url, &path, 1 << 20, SMALL_PLAN)
            .await
            .unwrap();
        assert_eq!(digest, sha(&data));
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // The probe, eleven parts and the two that were asked for twice.
        assert_eq!(served.load(Ordering::Relaxed), 14);
    }

    /// A part refused for a while, as object storage throttling does, arrives
    /// once the server lets it: tries back off instead of running out.
    #[tokio::test]
    async fn a_part_refused_for_a_while_still_arrives() {
        let data = body(10_500);
        let (url, _) = serve_failing(data.clone(), true, vec![(4000, 4)]).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let plan = FetchPlan {
            part_attempts: 6,
            ..SMALL_PLAN
        };
        let digest = download(&reqwest::Client::new(), &url, &path, 1 << 20, plan)
            .await
            .unwrap();
        assert_eq!(digest, sha(&data));
        assert_eq!(std::fs::read(&path).unwrap(), data);
    }

    /// A refusal that will be the same next time (an expired signed URL) fails
    /// the part at once instead of spending its tries.
    #[tokio::test]
    async fn a_forbidden_part_is_not_tried_again() {
        let (url, served) =
            serve_failing_with(body(10_500), true, vec![(4000, u32::MAX)], "403 Forbidden").await;
        let dir = tempfile::tempdir().unwrap();
        let plan = FetchPlan {
            part_attempts: 6,
            streams: 1,
            ..SMALL_PLAN
        };
        let failed = download(
            &reqwest::Client::new(),
            &url,
            &dir.path().join("base.partial"),
            1 << 20,
            plan,
        )
        .await;
        assert!(matches!(failed, Err(ApiError::Internal(_))), "{failed:?}");
        // The probe, parts 0 to 3 once each, and part 4 once.
        assert_eq!(served.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn a_retry_waits_what_the_server_asks_or_backs_off_with_jitter() {
        let base = Duration::from_millis(250);
        for _ in 0..100 {
            let first = retry_delay(base, 1, None);
            assert!(first >= base / 2 && first <= base, "{first:?}");
            let late = retry_delay(base, 12, None);
            assert!(
                late >= Duration::from_secs(4) && late <= Duration::from_secs(8),
                "{late:?}"
            );
        }
        assert_eq!(
            retry_delay(base, 1, Some(Duration::from_secs(3))),
            Duration::from_secs(3)
        );
        assert_eq!(
            retry_delay(base, 1, Some(Duration::from_secs(600))),
            Duration::from_secs(30)
        );
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_after(&headers), None);
        headers.insert(reqwest::header::RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(retry_after(&headers), Some(Duration::from_secs(7)));
        headers.insert(
            reqwest::header::RETRY_AFTER,
            "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(retry_after(&headers), None);
    }

    /// A part that never arrives fails the download, and the hash stops with
    /// it rather than waiting for a part that will not land.
    #[tokio::test]
    async fn a_download_that_fails_does_not_wait_for_its_hash() {
        let data = body(10_500);
        let (url, _) = serve_failing(data, true, vec![(5000, u32::MAX)]).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let failed = tokio::time::timeout(
            Duration::from_secs(20),
            download(&reqwest::Client::new(), &url, &path, 1 << 20, SMALL_PLAN),
        )
        .await
        .expect("the failed download returned");
        assert!(matches!(failed, Err(ApiError::Internal(_))), "{failed:?}");
    }

    /// A checkpoint restore probes for ranges, then fetches into the upload file
    /// it already created, handed every byte in order as the parts land.
    #[tokio::test]
    async fn a_checkpoint_is_fetched_in_parts_and_read_in_order_as_they_land() {
        let data = body(10_500);
        let (url, served) = serve(data.clone(), true).await;
        let client = reqwest::Client::new();
        assert_eq!(ranged_size(&client, &url).await.unwrap(), Some(10_500));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload.smolcheckpoint");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let read = Arc::new(Mutex::new(Vec::new()));
        let each = {
            let read = read.clone();
            move |bytes: &[u8]| read.lock().unwrap().extend_from_slice(bytes)
        };
        fetch_parts_reading_behind(
            &client,
            &url,
            Arc::new(file),
            10_500,
            SMALL_PLAN,
            "checkpoint",
            each,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert_eq!(*read.lock().unwrap(), data);
        // The probe plus eleven 1000-byte parts.
        assert_eq!(served.load(Ordering::Relaxed), 12);
    }

    /// A checkpoint part that never arrives fails the fetch instead of leaving
    /// it waiting on a reader that waits for that part.
    #[tokio::test]
    async fn a_checkpoint_fetch_that_fails_does_not_wait_for_its_reader() {
        let (url, _) = serve_failing(body(10_500), true, vec![(5000, u32::MAX)]).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload.smolcheckpoint");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let failed = tokio::time::timeout(
            Duration::from_secs(20),
            fetch_parts_reading_behind(
                &reqwest::Client::new(),
                &url,
                Arc::new(file),
                10_500,
                SMALL_PLAN,
                "checkpoint",
                |_: &[u8]| {},
            ),
        )
        .await
        .expect("the failed fetch returned");
        assert!(matches!(failed, Err(ApiError::Internal(_))), "{failed:?}");
    }

    #[tokio::test]
    async fn a_source_without_ranges_reports_no_ranged_size() {
        let (url, _) = serve(body(10_500), false).await;
        assert_eq!(
            ranged_size(&reqwest::Client::new(), &url).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_source_without_ranges_is_read_in_one_stream() {
        let data = body(10_500);
        let (url, served) = serve(data.clone(), false).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.partial");
        let digest = download(&reqwest::Client::new(), &url, &path, 1 << 20, SMALL_PLAN)
            .await
            .unwrap();
        assert_eq!(digest, sha(&data));
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert_eq!(
            served.load(Ordering::Relaxed),
            1,
            "the probe already carried the base"
        );
    }

    #[tokio::test]
    async fn a_small_base_uses_one_stream_and_an_oversized_one_is_refused() {
        let data = body(600);
        let (url, served) = serve(data.clone(), true).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small.partial");
        let digest = download(&reqwest::Client::new(), &url, &path, 1 << 20, SMALL_PLAN)
            .await
            .unwrap();
        assert_eq!(digest, sha(&data));
        assert_eq!(served.load(Ordering::Relaxed), 2, "probe plus one full GET");

        let too_big = dir.path().join("big.partial");
        let refused = download(&reqwest::Client::new(), &url, &too_big, 500, SMALL_PLAN).await;
        assert!(matches!(refused, Err(ApiError::BadRequest(_))));
        assert!(!too_big.exists());
    }
}

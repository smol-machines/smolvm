//! Container logs, in Docker's `json-file` format: one JSON object per line
//! of output, `{"log": "...", "stream": "stdout", "time": "..."}`.
//!
//! A log is kept within its [`Limits`] by rotation, as Docker's is: once the
//! live file is full it becomes `<log>.1`, the older ones move up a number
//! and the oldest is deleted.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Longest line kept as one entry before it is split, as Docker does.
const MAX_ENTRY: usize = 16 * 1024;

/// One logged piece of output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub log: String,
    pub stream: String,
    pub time: String,
}

/// How much of a container's output the host keeps (`--log-opt max-size`,
/// `--log-opt max-file`). The workload decides how much it writes, so there
/// is always a limit: without one it could fill the host's disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Size in bytes a log file is rotated at.
    pub max_size: u64,
    /// Files kept, the live one included.
    pub max_file: usize,
}

impl Default for Limits {
    /// What a container that names no size gets: the limits of a machine's
    /// other logs (see [`crate::log_rotation`]), where Docker has none.
    fn default() -> Self {
        Self {
            max_size: crate::log_rotation::MAX_LOG_SIZE,
            max_file: crate::log_rotation::MAX_LOG_FILES + 1,
        }
    }
}

impl Limits {
    /// The limits `config` asks for, read as Docker reads them.
    pub(crate) fn of(config: &super::model::LogConfig) -> Result<Self, String> {
        let mut limits = match config.config.get("max-size") {
            // As with Docker, a size alone keeps one file.
            Some(size) => Self {
                max_size: parse_size(size)?,
                max_file: 1,
            },
            None => Self::default(),
        };
        if let Some(files) = config.config.get("max-file") {
            limits.max_file = files
                .parse()
                .ok()
                .filter(|n| *n >= 1)
                .ok_or("max-file cannot be less than 1")?;
        }
        Ok(limits)
    }
}

/// A size as Docker's log options give one: a number and an optional unit,
/// a power of 1000 (`10m` is 10,000,000 bytes).
fn parse_size(value: &str) -> Result<u64, String> {
    let digits = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(digits);
    let scale = match unit.trim_start().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "m" | "mb" => 1e6,
        "g" | "gb" => 1e9,
        "t" | "tb" => 1e12,
        _ => return Err(format!("invalid size: '{value}'")),
    };
    let bytes = number
        .parse::<f64>()
        .map_err(|_| format!("invalid size: '{value}'"))?
        * scale;
    if bytes < 1.0 {
        return Err("max-size must be a positive number".into());
    }
    Ok(bytes as u64)
}

/// Appends a running container's output to its log.
pub(crate) struct LogWriter {
    path: PathBuf,
    file: std::fs::File,
    /// Size of the live file.
    size: u64,
    limits: Limits,
    tty: bool,
    partial: [Vec<u8>; 3],
    /// Entries of the current chunk, written to the file in one call.
    pending: Vec<u8>,
}

impl LogWriter {
    pub(crate) fn open(path: &Path, tty: bool, limits: Limits) -> std::io::Result<Self> {
        let file = open_live(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            // A restarted container, or a supervisor that took one over,
            // carries on in the log that is there.
            size: file.metadata()?.len(),
            limits,
            file,
            tty,
            partial: Default::default(),
            pending: Vec::new(),
        })
    }

    /// Log `data` written on `stream` (1 stdout, 2 stderr). Complete lines
    /// are logged at once; a trailing partial line waits for its end.
    pub(crate) fn write(&mut self, stream: u8, mut data: &[u8]) {
        let idx = (stream as usize).min(2);
        let mut partial = std::mem::take(&mut self.partial[idx]);
        while !data.is_empty() {
            let (end, complete) = if self.tty {
                // Terminal output need not end in a newline.
                (data.len(), true)
            } else {
                let room = MAX_ENTRY - partial.len();
                let take = data.len().min(room);
                match data[..take].iter().position(|b| *b == b'\n') {
                    Some(pos) => (pos + 1, true),
                    None => (take, take == room),
                }
            };
            let piece = &data[..end];
            data = &data[end..];
            if partial.is_empty() && complete {
                // Log directly from the input, keeping only a split character.
                let written = self.write_prefix(stream, piece);
                partial.extend_from_slice(&piece[written..]);
            } else {
                partial.extend_from_slice(piece);
                if complete {
                    let written = self.write_prefix(stream, &partial);
                    partial.drain(..written);
                }
            }
        }
        self.partial[idx] = partial;
        self.write_pending();
    }

    // A terminal write or the entry limit can split a UTF-8 character. Only
    // the last three bytes can be incomplete. Leave malformed bytes to entry.
    fn write_prefix(&mut self, stream: u8, data: &[u8]) -> usize {
        let mut end = data.len();
        for (i, &byte) in data.iter().enumerate().rev().take(3) {
            if byte.is_ascii() {
                break;
            }
            if std::str::from_utf8(&data[i..]).is_err_and(|e| e.error_len().is_none()) {
                end = i;
                break;
            }
        }
        if end > 0 {
            self.entry(stream, &data[..end]);
        }
        end
    }

    /// Log whatever partial lines are left, at the process's exit.
    pub(crate) fn flush(&mut self) {
        for stream in [1u8, 2] {
            let rest = std::mem::take(&mut self.partial[stream as usize]);
            if !rest.is_empty() {
                self.entry(stream, &rest);
            }
        }
        self.write_pending();
        let _ = self.file.flush();
    }

    // One write per chunk of output rather than one per line: a chatty
    // container's lines arrive many to a chunk.
    fn write_pending(&mut self) {
        if !self.pending.is_empty() {
            self.size = match self.file.write_all(&self.pending) {
                Ok(()) => self.size + self.pending.len() as u64,
                Err(_) => self.file.metadata().map_or(self.size, |m| m.len()),
            };
            self.pending.clear();
        }
    }

    fn entry(&mut self, stream: u8, data: &[u8]) {
        let entry = Entry {
            log: String::from_utf8_lossy(data).into_owned(),
            stream: if stream == 2 { "stderr" } else { "stdout" }.into(),
            time: super::util::now_rfc3339(),
        };
        let start = self.pending.len();
        if serde_json::to_writer(&mut self.pending, &entry).is_err() {
            self.pending.truncate(start);
            return;
        }
        self.pending.push(b'\n');
        let before = self.size + start as u64;
        if before > 0 && self.size + self.pending.len() as u64 > self.limits.max_size {
            // The entry does not fit: it is the first of the next file.
            let entry = self.pending.split_off(start);
            self.write_pending();
            // The limit holds even where the full file cannot be moved aside:
            // its entries are dropped then, and failing that, this one is.
            if self.rotate().is_err() && self.file.set_len(0).is_err() {
                return;
            }
            self.size = 0;
            self.pending = entry;
        }
    }

    /// Start a new live file: the full one becomes `.1` and the older ones
    /// move up a number, the oldest making room. With one file to keep, the
    /// full one is deleted. It is renamed or unlinked, never truncated, so a
    /// reader that has it open still reads it to its end.
    fn rotate(&mut self) -> std::io::Result<()> {
        let missing_is_fine = |result: std::io::Result<()>| match result {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        let oldest = self.limits.max_file.saturating_sub(1);
        if oldest == 0 {
            missing_is_fine(std::fs::remove_file(&self.path))?;
        } else {
            // Only as far up as there are files: `max-file` may be any number.
            let free = (1..oldest)
                .find(|n| !rotated(&self.path, *n).exists())
                .unwrap_or(oldest);
            for n in (1..free).rev() {
                let (from, to) = (rotated(&self.path, n), rotated(&self.path, n + 1));
                missing_is_fine(std::fs::rename(from, to))?;
            }
            missing_is_fine(std::fs::rename(&self.path, rotated(&self.path, 1)))?;
        }
        self.file = open_live(&self.path)?;
        Ok(())
    }
}

fn open_live(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// The `n`th rotated file of the log at `path`, 1 being the newest.
fn rotated(path: &Path, n: usize) -> PathBuf {
    PathBuf::from(format!("{}.{n}", path.display()))
}

/// The files of the log at `path` that exist, newest first: the live one,
/// then the rotated ones. During a rotation the live one may be missing.
fn files(path: &Path) -> Vec<std::fs::File> {
    let mut files: Vec<_> = std::fs::File::open(path).into_iter().collect();
    for n in 1.. {
        let Ok(file) = std::fs::File::open(rotated(path, n)) else {
            break;
        };
        // A rotation going on can show a file under two names in turn.
        if !files.last().is_some_and(|last| same_file(last, &file)) {
            files.push(file);
        }
    }
    files
}

fn same_file(a: &std::fs::File, b: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (a.metadata(), b.metadata()) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// What a `docker logs` request asks for.
#[derive(Debug, Clone, Default)]
pub(crate) struct LogQuery {
    pub stdout: bool,
    pub stderr: bool,
    pub since: Option<std::time::SystemTime>,
    pub until: Option<std::time::SystemTime>,
    pub timestamps: bool,
    /// Only the last `n` entries.
    pub tail: Option<usize>,
}

impl LogQuery {
    fn wants(&self, entry: &Entry) -> bool {
        let stream_ok = match entry.stream.as_str() {
            "stderr" => self.stderr,
            _ => self.stdout,
        };
        if !stream_ok {
            return false;
        }
        if self.since.is_some() || self.until.is_some() {
            let Ok(t) = humantime::parse_rfc3339_weak(&entry.time) else {
                return true;
            };
            if self.since.is_some_and(|s| t < s) || self.until.is_some_and(|u| t > u) {
                return false;
            }
        }
        true
    }
}

/// Entries already in the log at `path` that `query` asks for, rotated files
/// included, and where reading stopped (to follow from).
pub(crate) fn read(path: &Path, query: &LogQuery) -> (Vec<Entry>, Follower) {
    let mut entries = Vec::new();
    let Some(n) = query.tail else {
        let follower = Follower::after(path, |file| {
            each_entry(file, 0, query, |entry| {
                entries.push(entry);
                Ok(())
            })
        });
        return (entries, follower.unwrap_or_else(|_| Follower::new(path)));
    };
    let mut files = files(path);
    let mut offset = 0;
    // Newest first, and into an older file only for what is still missing.
    for (i, file) in files.iter_mut().enumerate() {
        if i > 0 && entries.len() >= n {
            break;
        }
        let Ok((mut tail, complete)) = read_tail(file, query, n - entries.len()) else {
            break;
        };
        if i == 0 {
            offset = complete;
        }
        tail.append(&mut entries);
        entries = tail;
    }
    files.truncate(1);
    let follower = Follower {
        file: files.pop(),
        offset,
        ..Follower::new(path)
    };
    (entries, follower)
}

/// The whole log at `path`, rotated files included, as [`Follower::stream`]
/// writes it, and where reading stopped.
pub(crate) fn stream(
    path: &Path,
    query: &LogQuery,
    tty: bool,
    out: &mut impl Write,
) -> std::io::Result<Follower> {
    Follower::after(path, |file| stream_file(file, 0, query, tty, out))
}

// Scan a snapshot backwards, retaining only one record and the requested
// matching entries. An unfinished last record stays available to a follower.
fn read_tail<R: std::io::Read + std::io::Seek>(
    file: &mut R,
    query: &LogQuery,
    n: usize,
) -> std::io::Result<(Vec<Entry>, u64)> {
    use std::io::SeekFrom;
    let mut position = file.seek(SeekFrom::End(0))?;
    let mut block = [0u8; 64 * 1024];
    let mut complete = None;
    let mut reversed = Vec::new();
    let mut entries = Vec::new();
    while position > 0 {
        let count = position.min(block.len() as u64) as usize;
        position -= count as u64;
        file.seek(SeekFrom::Start(position))?;
        file.read_exact(&mut block[..count])?;
        for (i, &byte) in block[..count].iter().enumerate().rev() {
            if complete.is_none() {
                if byte == b'\n' {
                    complete = Some(position + i as u64 + 1);
                    if n == 0 {
                        return Ok((entries, complete.unwrap()));
                    }
                }
                continue;
            }
            if byte == b'\n' {
                take_reversed_entry(&mut reversed, query, &mut entries);
                if entries.len() == n {
                    entries.reverse();
                    return Ok((entries, complete.unwrap()));
                }
            } else {
                reversed.push(byte);
            }
        }
    }
    take_reversed_entry(&mut reversed, query, &mut entries);
    entries.reverse();
    Ok((entries, complete.unwrap_or(0)))
}

fn take_reversed_entry(bytes: &mut Vec<u8>, query: &LogQuery, entries: &mut Vec<Entry>) {
    bytes.reverse();
    if let Ok(entry) = serde_json::from_slice::<Entry>(bytes) {
        if query.wants(&entry) {
            entries.push(entry);
        }
    }
    bytes.clear();
}

/// The bytes a client receives for `entry`: a multiplexed frame (unless the
/// container has a TTY), with a timestamp prefix when asked.
pub(crate) fn encode(entry: &Entry, query: &LogQuery, tty: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(entry.log.len() + 40);
    if query.timestamps {
        payload.extend_from_slice(entry.time.as_bytes());
        payload.push(b' ');
    }
    payload.extend_from_slice(entry.log.as_bytes());
    if tty {
        payload
    } else {
        super::stream::frame(if entry.stream == "stderr" { 2 } else { 1 }, &payload)
    }
}

/// The entries of `file` from byte `offset` that `query` asks for, written to
/// `out` encoded for a `docker logs` reply. Returns the offset just past the
/// last complete entry.
fn stream_file(
    file: &mut std::fs::File,
    offset: u64,
    query: &LogQuery,
    tty: bool,
    out: &mut impl Write,
) -> std::io::Result<u64> {
    each_entry(file, offset, query, |entry| {
        out.write_all(&encode(&entry, query, tty))
    })
}

/// Hand each entry of `file` from byte `offset` that `query` asks for to
/// `take`, as it is read rather than after the whole file is. Reading stops at
/// the file's length when the call starts, as Docker's does: what the
/// container writes meanwhile, and an unfinished last entry, are left for a
/// later call. Returns the offset just past the last complete entry read.
fn each_entry(
    file: &mut std::fs::File,
    offset: u64,
    query: &LogQuery,
    mut take: impl FnMut(Entry) -> std::io::Result<()>,
) -> std::io::Result<u64> {
    use std::io::{BufRead, Read, Seek, SeekFrom};
    let len = file.metadata()?.len();
    if len <= offset {
        return Ok(offset);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file.take(len - offset));
    let mut line = Vec::new();
    let mut end = offset;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line)? {
            n if n > 0 && line.last() == Some(&b'\n') => end += n as u64,
            _ => break,
        }
        if let Ok(entry) = serde_json::from_slice::<Entry>(&line) {
            if query.wants(&entry) {
                take(entry)?;
            }
        }
    }
    Ok(end)
}

/// A reader's place in a container's log: the newest file it has read, which
/// a rotation may since have renamed or deleted, and how far into it.
pub(crate) struct Follower {
    path: PathBuf,
    file: Option<std::fs::File>,
    offset: u64,
}

impl Follower {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            file: None,
            offset: 0,
        }
    }

    /// The place after every file the log at `path` has now, each of which
    /// `read` is given, oldest first, and returns how far it read into.
    fn after(
        path: &Path,
        mut read: impl FnMut(&mut std::fs::File) -> std::io::Result<u64>,
    ) -> std::io::Result<Self> {
        let mut follower = Self::new(path);
        for mut file in files(path).into_iter().rev() {
            follower.offset = read(&mut file)?;
            follower.file = Some(file);
        }
        Ok(follower)
    }

    /// Write the entries logged since the last read that `query` asks for to
    /// `out`, encoded for a `docker logs` reply. Returns whether a newer file
    /// is still to be read: one call reads to the end of one file. Files
    /// rotated out before the reader reached them are skipped.
    pub(crate) fn stream(
        &mut self,
        query: &LogQuery,
        tty: bool,
        out: &mut impl Write,
    ) -> std::io::Result<bool> {
        // Listed before reading: a file found rotated here has all of its
        // entries by the time it is read.
        let mut newer = if self.at_live_file() {
            Vec::new()
        } else {
            files(&self.path)
        };
        if let Some(file) = self.file.as_mut() {
            if let Some(at) = newer.iter().position(|f| same_file(f, file)) {
                newer.truncate(at);
            }
            if file.metadata().is_ok_and(|m| m.len() < self.offset) {
                // Truncated by hand; start over.
                self.offset = 0;
            }
            self.offset = stream_file(file, self.offset, query, tty, out)?;
        }
        // The oldest of the files after the one just read comes next.
        let Some(next) = newer.pop() else {
            return Ok(false);
        };
        self.file = Some(next);
        self.offset = 0;
        Ok(true)
    }

    /// Whether the file being read is still the live one, as it is between
    /// rotations: there is no other to look for then.
    fn at_live_file(&self) -> bool {
        let live = std::fs::File::open(&self.path);
        matches!((&self.file, live), (Some(file), Ok(live)) if same_file(file, &live))
    }
}

/// The log path of a container, given the engine's store.
pub(crate) fn path(store: &super::store::Store, id: &str) -> PathBuf {
    store.container_log(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_streams_as_read_whole_and_stops_where_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c-json.log");
        let mut w = LogWriter::open(&path, false, Limits::default()).unwrap();
        for i in 0..20_000 {
            w.write(
                if i % 3 == 0 { 2 } else { 1 },
                format!("line {i}\n").as_bytes(),
            );
        }
        w.flush();
        let whole = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"log\":\"unfinis")
            .unwrap();
        let all = LogQuery {
            stdout: true,
            stderr: true,
            ..Default::default()
        };
        let (entries, read_end) = read(&path, &all);
        let expected: Vec<u8> = entries
            .iter()
            .flat_map(|e| encode(e, &all, false))
            .collect();

        // A container still writing while the log streams: its new lines
        // belong to a later read, not to this one.
        struct Appending<'a> {
            log: &'a Path,
            appended: bool,
            out: Vec<u8>,
        }
        impl Write for Appending<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.appended, true) {
                    let mut log = std::fs::OpenOptions::new().append(true).open(self.log)?;
                    log.write_all(
                        b"te\"}\n{\"log\":\"later\\n\",\"stream\":\"stdout\",\"time\":\"t\"}\n",
                    )?;
                }
                self.out.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = Appending {
            log: &path,
            appended: false,
            out: Vec::new(),
        };
        let mut follower = stream(&path, &all, false, &mut out).unwrap();
        assert_eq!(out.out, expected);
        assert_eq!(follower.offset, read_end.offset);
        assert_eq!(follower.offset, whole, "the unfinished entry waits");
        let mut later = Vec::new();
        assert!(!follower.stream(&all, true, &mut later).unwrap());
        assert_eq!(later, b"later\n");
    }

    #[test]
    fn lines_are_split_and_partials_wait() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c-json.log");
        let mut w = LogWriter::open(&path, false, Limits::default()).unwrap();
        w.write(1, b"one\ntw");
        w.write(2, b"err\n");
        w.write(1, b"o\n");
        w.write(1, b"tail");
        w.flush();
        let all = LogQuery {
            stdout: true,
            stderr: true,
            ..Default::default()
        };
        let (entries, _) = read(&path, &all);
        let logs: Vec<_> = entries
            .iter()
            .map(|e| (e.stream.as_str(), e.log.as_str()))
            .collect();
        assert_eq!(
            logs,
            [
                ("stdout", "one\n"),
                ("stderr", "err\n"),
                ("stdout", "two\n"),
                ("stdout", "tail")
            ]
        );
        let only_err = LogQuery {
            stderr: true,
            ..Default::default()
        };
        assert_eq!(read(&path, &only_err).0.len(), 1);
        let tail = LogQuery {
            tail: Some(2),
            ..all.clone()
        };
        assert_eq!(read(&path, &tail).0[0].log, "two\n");
    }

    #[test]
    fn tty_keeps_utf8_across_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c-json.log");
        let mut writer = LogWriter::open(&path, true, Limits::default()).unwrap();
        let query = LogQuery {
            stdout: true,
            ..Default::default()
        };
        writer.write(1, b"price: \xe2");
        assert_eq!(logged(&path, &query), ["price: "]);
        writer.write(1, b"\x82");
        writer.write(1, b"\xac5");
        assert_eq!(logged(&path, &query), ["price: ", "€5"]);

        // Invalid bytes are still replaced, as is an unfinished character at exit.
        writer.write(1, b"\xff\xe2");
        writer.flush();
        assert_eq!(logged(&path, &query).concat(), "price: €5\u{fffd}\u{fffd}");
    }

    #[test]
    fn long_lines_keep_utf8_across_entry_boundaries() {
        let prefix = "x".repeat(MAX_ENTRY - 2);
        let line = format!("{prefix}🦀!\n");
        let query = LogQuery {
            stdout: true,
            ..Default::default()
        };
        for chunk_size in [1, MAX_ENTRY, line.len()] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("c-json.log");
            let mut writer = LogWriter::open(&path, false, Limits::default()).unwrap();
            for chunk in line.as_bytes().chunks(chunk_size) {
                writer.write(1, chunk);
            }
            let logs = logged(&path, &query);
            assert_eq!(logs[1], "🦀!\n");
            assert_eq!(logs[0], prefix);
        }
    }

    #[test]
    fn long_lines_have_the_same_entries_for_every_input_chunk_size() {
        let mut output = b"first\n".to_vec();
        output.extend(vec![b'x'; MAX_ENTRY * 3 + 7]);
        output.extend_from_slice(b"\nlast");
        let expected = vec![
            "first\n".to_string(),
            "x".repeat(MAX_ENTRY),
            "x".repeat(MAX_ENTRY),
            "x".repeat(MAX_ENTRY),
            "xxxxxxx\n".to_string(),
            "last".to_string(),
        ];
        for chunk_size in [1, 4096, MAX_ENTRY, 64 * 1024] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("c-json.log");
            let mut writer = LogWriter::open(&path, false, Limits::default()).unwrap();
            for chunk in output.chunks(chunk_size) {
                writer.write(1, chunk);
                assert!(writer.partial[1].len() < MAX_ENTRY);
            }
            writer.flush();
            let query = LogQuery {
                stdout: true,
                ..Default::default()
            };
            let logs: Vec<_> = read(&path, &query).0.into_iter().map(|e| e.log).collect();
            assert_eq!(logs, expected, "input chunk size {chunk_size}");
        }
    }

    #[test]
    fn reverse_tail_matches_forward_filtering_across_blocks_and_partial_records() {
        use std::io::Cursor;
        let mut bytes = Vec::new();
        for i in 0..1500 {
            let entry = Entry {
                log: format!("{i}: {}\n", "λ".repeat(i % 113)),
                stream: if i % 3 == 0 { "stderr" } else { "stdout" }.into(),
                time: if i % 2 == 0 {
                    "2026-01-01T00:00:00Z"
                } else {
                    "2026-01-02T00:00:00Z"
                }
                .into(),
            };
            serde_json::to_writer(&mut bytes, &entry).unwrap();
            bytes.push(b'\n');
            if i % 17 == 0 {
                bytes.extend_from_slice(b"invalid\n\n");
            }
        }
        let complete = bytes.len() as u64;
        bytes.extend_from_slice(b"{\"log\":\"unfinished");
        for stdout in [false, true] {
            for stderr in [false, true] {
                for since in [
                    None,
                    Some(humantime::parse_rfc3339("2026-01-02T00:00:00Z").unwrap()),
                ] {
                    let query = LogQuery {
                        stdout,
                        stderr,
                        since,
                        ..Default::default()
                    };
                    let expected: Vec<Entry> = bytes[..complete as usize]
                        .split(|b| *b == b'\n')
                        .filter_map(|line| serde_json::from_slice::<Entry>(line).ok())
                        .filter(|e| query.wants(e))
                        .collect();
                    for n in [0, 1, 100, 2000, usize::MAX] {
                        let (actual, offset) =
                            read_tail(&mut Cursor::new(&bytes), &query, n).unwrap();
                        assert_eq!(offset, complete);
                        assert_eq!(
                            serde_json::to_value(actual).unwrap(),
                            serde_json::to_value(&expected[expected.len().saturating_sub(n)..])
                                .unwrap()
                        );
                    }
                }
            }
        }
        for input in [b"".as_slice(), b"unfinished", b"\n", b"invalid\n"] {
            assert!(read_tail(&mut Cursor::new(input), &LogQuery::default(), 1)
                .unwrap()
                .0
                .is_empty());
        }
    }

    #[test]
    fn short_tail_reads_only_the_last_block_of_a_large_log() {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        struct Counted {
            inner: Cursor<Vec<u8>>,
            bytes: usize,
        }
        impl Read for Counted {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(out)?;
                self.bytes += n;
                Ok(n)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(position)
            }
        }
        let entry =
            b"{\"log\":\"hello\\n\",\"stream\":\"stdout\",\"time\":\"2026-01-01T00:00:00Z\"}\n";
        let mut file = Counted {
            inner: Cursor::new(entry.repeat(100_000)),
            bytes: 0,
        };
        let query = LogQuery {
            stdout: true,
            ..Default::default()
        };
        assert_eq!(read_tail(&mut file, &query, 100).unwrap().0.len(), 100);
        assert_eq!(file.bytes, 64 * 1024);
    }

    #[test]
    fn frames_carry_the_stream_and_length() {
        let e = Entry {
            log: "hi\n".into(),
            stream: "stderr".into(),
            time: "2026-01-01T00:00:00Z".into(),
        };
        let q = LogQuery {
            timestamps: true,
            ..Default::default()
        };
        let framed = encode(&e, &q, false);
        assert_eq!(framed[0], 2);
        assert_eq!(&framed[4..8], &(24u32).to_be_bytes());
        assert!(framed.ends_with(b"2026-01-01T00:00:00Z hi\n"));
        assert_eq!(encode(&e, &LogQuery::default(), true), b"hi\n");
    }

    fn limits(options: &[(&str, &str)]) -> Result<Limits, String> {
        Limits::of(&crate::engine::model::LogConfig {
            r#type: "json-file".into(),
            config: options
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
    }

    fn logged(path: &Path, query: &LogQuery) -> Vec<String> {
        read(path, query).0.into_iter().map(|e| e.log).collect()
    }

    #[test]
    fn limits_are_read_as_docker_reads_them_and_never_absent() {
        let default = limits(&[]).unwrap();
        assert_eq!(default, Limits::default());
        assert!(default.max_size <= 10 << 20 && default.max_file <= 4);
        let (size, file) = ("max-size", "max-file");
        assert_eq!(
            limits(&[(size, "1m")]).unwrap(),
            Limits {
                max_size: 1_000_000,
                max_file: 1
            }
        );
        assert_eq!(
            limits(&[(size, "1.5GB"), (file, "3")]).unwrap(),
            Limits {
                max_size: 1_500_000_000,
                max_file: 3
            }
        );
        assert_eq!(limits(&[(size, "4096")]).unwrap().max_size, 4096);
        assert_eq!(limits(&[(size, "2 kb")]).unwrap().max_size, 2000);
        assert_eq!(
            limits(&[(file, "2")]).unwrap(),
            Limits {
                max_file: 2,
                ..default
            }
        );
        for bad in ["", "0", "0.5", "-1", "m", "1x", "1mm", "1.2.3m", "none"] {
            assert!(limits(&[(size, bad)]).is_err(), "max-size={bad}");
        }
        for bad in ["", "0", "-1", "1.5", "many"] {
            assert!(limits(&[(file, bad)]).is_err(), "max-file={bad}");
        }
    }

    #[test]
    fn a_log_is_rotated_at_its_size_and_keeps_no_more_than_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c-json.log");
        let limits = Limits {
            max_size: 4096,
            max_file: 3,
        };
        let mut writer = LogWriter::open(&path, false, limits).unwrap();
        let line = |i: usize| format!("{i:04} {}\n", "x".repeat(100));
        for i in 0..300 {
            writer.write(1, line(i).as_bytes());
            if i == 150 {
                // A restart carries on in the same log, from its size.
                writer = LogWriter::open(&path, false, limits).unwrap();
            }
        }
        writer.flush();

        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["c-json.log", "c-json.log.1", "c-json.log.2"]);
        for name in &names {
            let size = std::fs::metadata(dir.path().join(name)).unwrap().len();
            assert!(size <= limits.max_size, "{name} is {size} bytes");
        }

        // What is kept is the end of the output, whole and in order.
        let all = LogQuery {
            stdout: true,
            ..Default::default()
        };
        let kept = logged(&path, &all);
        assert!(kept.len() > 40 && kept.len() < 300, "{} kept", kept.len());
        let expected: Vec<_> = (300 - kept.len()..300).map(line).collect();
        assert_eq!(kept, expected);
        // A tail reaches into the rotated files for what the live one lacks.
        for n in [0, 1, 30, 60, 1000] {
            let tail = LogQuery {
                tail: Some(n),
                ..all.clone()
            };
            assert_eq!(logged(&path, &tail), kept[kept.len().saturating_sub(n)..]);
        }
    }

    #[test]
    fn one_file_holds_the_output_of_a_noisy_container_within_max_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c-json.log");
        let limits = limits(&[("max-size", "64k"), ("max-file", "1")]).unwrap();
        // A log from before there were limits is not grown any further.
        std::fs::write(&path, vec![b'\n'; 200_000]).unwrap();
        let mut writer = LogWriter::open(&path, false, limits).unwrap();
        // Bare newlines make the largest log for what is written.
        for _ in 0..64 {
            writer.write(1, &[b'\n'; 1024]);
            let size = std::fs::metadata(&path).unwrap().len();
            assert!(size <= limits.max_size, "{size} bytes");
        }
        writer.write(2, b"end\n");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let all = LogQuery {
            stdout: true,
            stderr: true,
            ..Default::default()
        };
        assert_eq!(logged(&path, &all).last().unwrap(), "end\n");
    }

    #[test]
    fn a_follower_reads_on_through_rotations() {
        let query = LogQuery {
            stdout: true,
            ..Default::default()
        };
        let line = |i: usize| format!("{i:04} {}\n", "x".repeat(100));
        for max_file in [1, 2, 4] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("c-json.log");
            let limits = Limits {
                max_size: 4096,
                max_file,
            };
            // Following may start before the container has logged anything.
            let (entries, mut follower) = read(&path, &query);
            assert!(entries.is_empty());
            let mut writer = LogWriter::open(&path, false, limits).unwrap();
            let mut seen = Vec::new();
            let follow = |follower: &mut Follower, seen: &mut Vec<String>| loop {
                let mut out = Vec::new();
                let more = follower.stream(&query, true, &mut out).unwrap();
                // One read returns no more than one file holds.
                assert!(out.len() <= 4096);
                let out = String::from_utf8(out).unwrap();
                seen.extend(out.split_inclusive('\n').map(String::from));
                if !more {
                    break;
                }
            };
            // A reader that keeps up loses nothing, whichever file an entry
            // is in, or was in, by the time it reads.
            for i in 0..200 {
                writer.write(1, line(i).as_bytes());
                if i % 7 == 0 {
                    follow(&mut follower, &mut seen);
                }
            }
            follow(&mut follower, &mut seen);
            assert_eq!(seen, (0..200).map(line).collect::<Vec<_>>());

            // One that fell behind by more than is kept gets what is left,
            // in order and once.
            for i in 200..600 {
                writer.write(1, line(i).as_bytes());
            }
            follow(&mut follower, &mut seen);
            let late = &seen[200..];
            assert!(late.len() < 400);
            assert!(late.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(late.ends_with(&logged(&path, &query)));
        }
    }
}

//! A reader that refuses oversized tar metadata members before the `tar` crate
//! reads them.
//!
//! The `tar` crate reads a GNU long-name (`L`) or long-link (`K`) member, and a
//! PAX extended header (`x`, `g`), whole into memory inside its own entry
//! iterator, sized by that member's header. Those members never reach the
//! extraction loop's entry and byte limits, and zstd compresses a run of one
//! byte about 32768:1, so a 10 KB pack could make the host allocate gigabytes
//! for a single name. This reader follows the tar framing in the bytes it passes
//! through and fails the read at the header of any such member larger than
//! [`MAX_META_MEMBER_BYTES`], before the crate allocates for it.
//!
//! This is the early refusal, not the bound: the crate holds the same members
//! to the same size where it reads them (`EntryFields::read_all` in
//! `vendor/tar`), which also covers an archive built so that this reader and
//! the crate disagree on where a header is.
//!
//! To find each header it must know how long every member's data is, so it also
//! reads a PAX `size` record (which overrides the next entry's length) and steps
//! over GNU sparse extension headers, as the crate does.

use std::io::{self, Read};

/// Largest long-name, long-link or PAX member accepted: far beyond any real
/// path or attribute set.
pub(crate) const MAX_META_MEMBER_BYTES: u64 = 1024 * 1024;

const BLOCK: usize = 512;

enum State {
    /// Collecting the next 512-byte header.
    Header,
    /// Collecting a GNU sparse extension block; data of `data` bytes follows.
    SparseExtension { data: u64 },
    /// Passing `remaining` bytes of member data (padding included). When
    /// `pax` is set the bytes are kept, to read a `size` record from.
    Data {
        remaining: u64,
        pax: Option<Vec<u8>>,
    },
}

/// Wraps a tar stream; see the module docs.
pub struct MetaMemberGuard<R> {
    inner: R,
    state: State,
    block: [u8; BLOCK],
    filled: usize,
    /// A `size` from the PAX header just read, for the entry that follows.
    pax_size: Option<u64>,
}

impl<R: Read> MetaMemberGuard<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            state: State::Header,
            block: [0; BLOCK],
            filled: 0,
            pax_size: None,
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            match &mut self.state {
                State::Header | State::SparseExtension { .. } => {
                    let take = (BLOCK - self.filled).min(bytes.len());
                    self.block[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
                    self.filled += take;
                    bytes = &bytes[take..];
                    if self.filled == BLOCK {
                        self.filled = 0;
                        self.on_block()?;
                    }
                }
                State::Data { remaining, pax } => {
                    let take = (*remaining).min(bytes.len() as u64) as usize;
                    if let Some(kept) = pax {
                        kept.extend_from_slice(&bytes[..take]);
                    }
                    *remaining -= take as u64;
                    bytes = &bytes[take..];
                    if *remaining == 0 {
                        if let State::Data {
                            pax: Some(kept), ..
                        } = std::mem::replace(&mut self.state, State::Header)
                        {
                            self.pax_size = pax_size(&kept);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn on_block(&mut self) -> io::Result<()> {
        if let State::SparseExtension { data } = self.state {
            // Byte 504 says whether another extension block follows.
            self.state = if self.block[504] != 0 {
                State::SparseExtension { data }
            } else {
                data_state(data, None)
            };
            return Ok(());
        }
        if self.block.iter().all(|b| *b == 0) {
            // End-of-archive padding: stay on header boundaries.
            return Ok(());
        }
        let kind = self.block[156];
        let header_size = parse_size(&self.block[124..136])?;
        if matches!(kind, b'L' | b'K' | b'x' | b'g') {
            if header_size > MAX_META_MEMBER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "tar metadata member of {header_size} bytes, over the {MAX_META_MEMBER_BYTES}-byte limit"
                    ),
                ));
            }
            let keep = (kind == b'x').then(Vec::new);
            self.state = data_state(header_size, keep);
            return Ok(());
        }
        // A regular member: its data is the PAX size if one was given, else
        // the header's. An old-GNU sparse header may be followed by extension
        // blocks before its data.
        let size = self.pax_size.take().unwrap_or(header_size);
        self.state = if kind == b'S' && self.block[482] != 0 {
            State::SparseExtension { data: size }
        } else {
            data_state(size, None)
        };
        Ok(())
    }
}

/// The state that passes `size` bytes of data, rounded up to whole blocks.
fn data_state(size: u64, pax: Option<Vec<u8>>) -> State {
    let padded = size.div_ceil(BLOCK as u64).saturating_mul(BLOCK as u64);
    if padded == 0 {
        return State::Header;
    }
    State::Data {
        remaining: padded,
        pax,
    }
}

/// A tar size field: octal digits, or base-256 when the high bit is set.
fn parse_size(field: &[u8]) -> io::Result<u64> {
    if field[0] & 0x80 != 0 {
        let mut value: u64 = 0;
        for (i, b) in field.iter().enumerate() {
            let b = if i == 0 { b & 0x7f } else { *b };
            value = value
                .checked_mul(256)
                .and_then(|v| v.checked_add(b as u64))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tar size overflows"))?;
        }
        return Ok(value);
    }
    let text = field
        .iter()
        .skip_while(|b| **b == b' ')
        .take_while(|b| **b != 0 && **b != b' ')
        .copied()
        .collect::<Vec<u8>>();
    let text = std::str::from_utf8(&text).unwrap_or("").trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tar size is not octal"))
}

/// The `size` record of a PAX extended header, if it has one.
fn pax_size(data: &[u8]) -> Option<u64> {
    let mut rest = data;
    let mut size = None;
    // Each record: "<len> <key>=<value>\n", where <len> counts the record. The
    // block padding after the last one (zeros) ends the walk.
    while let Some(space) = rest.iter().position(|b| *b == b' ') {
        let Some(len) = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|n| n.parse::<usize>().ok())
        else {
            break;
        };
        if len <= space || len > rest.len() {
            break;
        }
        let record = &rest[space + 1..len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(value) = record.strip_prefix(b"size=") {
            size = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
        }
        rest = &rest[len..];
    }
    size
}

impl<R: Read> Read for MetaMemberGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.observe(&buf[..n])?;
        Ok(n)
    }
}

/// The `tar` crate seeks (with `entries_with_seek`) only forward, past the rest
/// of an entry's data and padding: that is the same as passing those bytes
/// through, so the framing stays in step. Any other seek is refused rather than
/// guessed at.
impl<R: Read + io::Seek> io::Seek for MetaMemberGuard<R> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        let io::SeekFrom::Current(delta) = pos else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tar metadata guard only follows forward skips",
            ));
        };
        if delta < 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tar metadata guard only follows forward skips",
            ));
        }
        let skip = delta as u64;
        match &mut self.state {
            State::Data {
                remaining,
                pax: None,
            } if skip <= *remaining => {
                *remaining -= skip;
                if *remaining == 0 {
                    self.state = State::Header;
                }
            }
            _ if skip == 0 => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tar skip does not match the entry it skips",
                ))
            }
        }
        self.inner.seek(pos)
    }
}

/// A tar archive over `reader` whose metadata members are held to
/// [`MAX_META_MEMBER_BYTES`] before the `tar` crate reads them.
pub fn guarded_archive<R: Read>(reader: R) -> tar::Archive<MetaMemberGuard<R>> {
    tar::Archive::new(MetaMemberGuard::new(reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(bytes: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut archive = guarded_archive(bytes);
        let mut out = Vec::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            out.push((path, data));
        }
        Ok(out)
    }

    /// Ordinary archives, long names, PAX headers and empty members pass
    /// through unchanged: the guard keeps the tar framing in step.
    #[test]
    fn real_archives_read_as_before() {
        let mut builder = tar::Builder::new(Vec::new());
        let long = format!("{}/file", "d".repeat(300));
        for (path, data) in [
            ("small", b"hello".as_slice()),
            (long.as_str(), b"long name".as_slice()),
            ("empty", b"".as_slice()),
            ("block", &[7u8; 512][..]),
            ("odd", &[1u8; 1000][..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            builder.append_data(&mut header, path, data).unwrap();
        }
        let mut pax = tar::Header::new_ustar();
        pax.set_size(3);
        pax.set_mode(0o644);
        builder
            .append_pax_extensions([("comment", b"x".as_slice())])
            .unwrap();
        builder
            .append_data(&mut pax, "after-pax", &b"abc"[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();

        let read = entries(&bytes).unwrap();
        let names: Vec<&str> = read.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            names,
            ["small", long.as_str(), "empty", "block", "odd", "after-pax"]
        );
        assert_eq!(read[4].1.len(), 1000);
        assert_eq!(read[5].1, b"abc");
    }

    /// A PAX `size` record sets the next entry's length: the guard follows it
    /// and still finds the header after.
    #[test]
    fn a_pax_size_record_moves_the_next_header() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("size", b"600".as_slice())])
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("big").unwrap();
        header.set_cksum();
        let mut bytes = builder.into_inner().unwrap();
        // `into_inner` ends the archive with two zero blocks; drop them so the
        // hand-built entry follows its PAX header.
        bytes.truncate(bytes.len() - 1024);
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(&[9u8; 600]);
        bytes.extend_from_slice(&[0u8; 1024 - 600]);
        let mut tail = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(2);
        h.set_mode(0o644);
        tail.append_data(&mut h, "next", &b"ok"[..]).unwrap();
        bytes.extend_from_slice(&tail.into_inner().unwrap());

        let read = entries(&bytes).unwrap();
        assert_eq!(read[0].0, "big");
        assert_eq!(read[0].1.len(), 600);
        assert_eq!(read[1], ("next".to_string(), b"ok".to_vec()));
    }

    /// A long-name member past the limit fails at its header, before the
    /// crate would read it into memory.
    #[test]
    fn an_oversized_long_name_is_refused_at_its_header() {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNULongName);
        header.set_size(MAX_META_MEMBER_BYTES + 1);
        header.set_path("././@LongLink").unwrap();
        header.set_cksum();
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend_from_slice(&[b'a'; 4096]);
        let err = entries(&bytes).unwrap_err();
        assert!(err.to_string().contains("over the"), "{err}");
    }

    /// The limit does not rest on this reader and the crate agreeing where
    /// the headers are. Of two PAX `size` records the crate takes the first
    /// and this reader the last, so the long-name header below sits where this
    /// reader sees the data of `empty`; the crate's own limit refuses it.
    #[test]
    fn an_oversized_long_name_passed_off_as_data_is_refused() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("size", b"0".as_slice()), ("size", b"1024".as_slice())])
            .unwrap();
        let mut bytes = builder.into_inner().unwrap();
        bytes.truncate(bytes.len() - 1024);
        let mut empty = tar::Header::new_ustar();
        empty.set_size(0);
        empty.set_mode(0o644);
        empty.set_path("empty").unwrap();
        empty.set_cksum();
        bytes.extend_from_slice(empty.as_bytes());
        let mut long_name = tar::Header::new_gnu();
        long_name.set_entry_type(tar::EntryType::GNULongName);
        long_name.set_size(MAX_META_MEMBER_BYTES + 1);
        long_name.set_path("././@LongLink").unwrap();
        long_name.set_cksum();
        bytes.extend_from_slice(long_name.as_bytes());
        // A name of NUL bytes: blocks this reader passes as archive padding.
        bytes.extend_from_slice(&[0u8; 4096]);
        let err = entries(&bytes).unwrap_err();
        assert!(err.to_string().contains("over the"), "{err}");
    }

    /// Seeking over data (as `entries_with_seek` does) keeps the framing.
    #[test]
    fn seeking_past_data_keeps_the_framing() {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, len) in [("a", 1000usize), ("b", 3), ("c", 0)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(len as u64);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, path, &vec![5u8; len][..])
                .unwrap();
        }
        let bytes = builder.into_inner().unwrap();
        let mut archive = guarded_archive(std::io::Cursor::new(bytes));
        let names: Vec<String> = archive
            .entries_with_seek()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[test]
    fn sizes_parse_in_octal_and_base_256() {
        assert_eq!(parse_size(b"00000001750\0").unwrap(), 1000);
        let mut field = [0u8; 12];
        field[0] = 0x80;
        field[11] = 5;
        assert_eq!(parse_size(&field).unwrap(), 5);
        assert_eq!(pax_size(b"11 size=42\n"), Some(42));
    }
}

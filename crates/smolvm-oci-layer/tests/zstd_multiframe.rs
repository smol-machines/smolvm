use std::io::{self, Read, Write};

use smolvm_oci_layer::{decompress_layer_reader, extract_oci_layer_with_size};

fn frame(data: &[u8]) -> Vec<u8> {
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
    encoder.include_checksum(true).unwrap();
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn skip(id: u32, data: &[u8]) -> Vec<u8> {
    let mut out = (0x184d_2a50 + id).to_le_bytes().to_vec();
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn decode(input: impl Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    decompress_layer_reader(input)?.read_to_end(&mut out)?;
    Ok(out)
}

struct ShortReads<'a> {
    bytes: &'a [u8],
    max: usize,
}

impl Read for ShortReads<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(self.max);
        self.bytes.read(&mut buf[..len])
    }
}

#[test]
fn reads_all_frames_and_all_skippable_magic_values() {
    let mut blob = skip(0, b"leading metadata");
    let mut expected = Vec::new();
    for id in 0..16 {
        blob.extend(frame(b""));
        let data = vec![id as u8; 9000];
        blob.extend(frame(&data));
        blob.extend(skip(id, b"metadata"));
        blob.extend(skip(id, b""));
        expected.extend(data);
    }
    blob.extend(frame(b""));
    for max in [1, 3, 17, 8192] {
        assert_eq!(decode(ShortReads { bytes: &blob, max }).unwrap(), expected);
    }
    assert_eq!(decode(skip(15, b"metadata only").as_slice()).unwrap(), b"");
}

#[test]
fn resets_decoder_state_between_different_frames() {
    let mut blob = Vec::new();
    let mut expected = Vec::new();
    let mut seed = 42u64;
    for level in [-5, 1, 3, 9, 19] {
        for pattern in 0..3 {
            let data: Vec<u8> = (0..262_145)
                .map(|i| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    match pattern {
                        0 => seed as u8,
                        1 => (i % 31) as u8,
                        _ => 0,
                    }
                })
                .collect();
            blob.extend(zstd::stream::encode_all(data.as_slice(), level).unwrap());
            blob.extend(skip(0, b"metadata"));
            expected.extend(data);
        }
    }
    assert_eq!(decode(blob.as_slice()).unwrap(), expected);
    assert_eq!(zstd::stream::decode_all(blob.as_slice()).unwrap(), expected);
}

#[test]
fn extracts_files_across_frame_boundaries() {
    let first = vec![b'a'; 4097];
    let second = vec![b'b'; 200_000];
    let dest = tempfile::tempdir().unwrap();
    let mut tar = tar::Builder::new(Vec::new());
    for (path, data) in [("dir/first", &first), ("dir/second", &second)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let owner = std::fs::metadata(dest.path()).unwrap();
            header.set_uid(owner.uid() as u64);
            header.set_gid(owner.gid() as u64);
        }
        header.set_cksum();
        tar.append_data(&mut header, path, data.as_slice()).unwrap();
    }
    let tar = tar.into_inner().unwrap();
    // Split in a file body, not at a tar boundary. Single-frame decoding fails
    // to extract even the first file, as it does with podman zstd:chunked.
    let mut blob = skip(0, b"leading");
    for chunk in tar.chunks(7777) {
        blob.extend(frame(chunk));
        blob.extend(skip(1, b"metadata"));
    }
    assert_eq!(decode(blob.as_slice()).unwrap(), tar);
    let size = extract_oci_layer_with_size(
        ShortReads {
            bytes: &blob,
            max: 3,
        },
        dest.path(),
    )
    .unwrap();
    assert_eq!(size, (first.len() + second.len()) as u64);
    assert_eq!(std::fs::read(dest.path().join("dir/first")).unwrap(), first);
    assert_eq!(
        std::fs::read(dest.path().join("dir/second")).unwrap(),
        second
    );
}

#[test]
fn rejects_truncated_later_frames_and_skippable_metadata() {
    let first = frame(b"first");
    for tail in [frame(b"second"), skip(7, b"metadata")] {
        let mut blob = first.clone();
        blob.extend(&tail);
        assert!(decode(&blob[..first.len()]).is_ok());
        for end in first.len() + 1..blob.len() {
            assert!(decode(&blob[..end]).is_err(), "accepted prefix {end}");
        }
        assert!(decode(blob.as_slice()).is_ok());
    }
    let mut huge_metadata = first;
    huge_metadata.extend_from_slice(&0x184d_2a50u32.to_le_bytes());
    huge_metadata.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode(huge_metadata.as_slice()).is_err());
}

#[test]
fn rejects_bad_checksums_in_each_frame_and_trailing_garbage() {
    for corrupt in [0, 1] {
        let mut frames = [frame(b"first"), frame(b"second")];
        *frames[corrupt].last_mut().unwrap() ^= 1;
        assert!(decode(frames.concat().as_slice()).is_err());
    }
    let mut blob = frame(b"valid");
    blob.extend_from_slice(b"garbage");
    assert!(decode(blob.as_slice()).is_err());
}

#[test]
fn empty_reads_do_not_advance_and_frames_are_read_on_demand() {
    let first = frame(b"first");
    let mut blob = first.clone();
    blob.extend_from_slice(b"bad!");
    let mut reader = decompress_layer_reader(&blob[..]).unwrap();
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let mut out = [0; 5];
    reader.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"first");
    assert!(reader.read(&mut out).is_err());
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    // A decoder may not reinterpret bytes after an error as a new frame.
    assert!(reader.read(&mut out).is_err());
}

#[test]
fn retains_the_decoder_window_limit_for_every_frame() {
    // Non-single-segment frame with a 2 GiB window: reject the header before
    // allocating its window, including after a valid preceding frame.
    let oversized = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xa8];
    assert!(decode(&oversized[..]).is_err());
    let mut blob = frame(b"first");
    blob.extend_from_slice(&oversized);
    assert!(decode(blob.as_slice()).is_err());
}

#[test]
fn propagates_underlying_io_errors() {
    struct FailingReader<'a>(&'a [u8]);
    impl Read for FailingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected failure",
                ))
            } else {
                self.0.read(buf)
            }
        }
    }
    let first = frame(b"first");
    for end in [first.len() / 2, first.len()] {
        assert!(decode(FailingReader(&first[..end])).is_err());
    }
}

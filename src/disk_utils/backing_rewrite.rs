//! Redo journal for the two writes that change a qcow2 backing name.
//!
//! A new name and its length cannot be published together in place. Keep
//! the intended update durable until both writes are synced, so recovery never
//! has to guess the old path from a partially overwritten name. The caller
//! holds the migration lock; these operations are not concurrent writers.

use super::open_disk;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_BACKING_BYTES: usize = 4096;
const MAX_INTENT_BYTES: u64 = 32 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u8,
    file_id: [u64; 2],
    offset: u64,
    capacity: u32,
    backing: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    IntentDurable,
    NameWritten,
    LengthWritten,
    ImageDurable,
}

pub(super) fn rewrite(path: &Path, backing: &str) -> io::Result<()> {
    rewrite_with(path, backing, |_| Ok(()))
}

fn rewrite_with(
    path: &Path,
    backing: &str,
    mut after: impl FnMut(Stage) -> io::Result<()>,
) -> io::Result<()> {
    recover(path)?;
    let mut image = open_disk(path, true)?;
    let (offset, stored) = backing_header(&mut image)?;
    // A longer name grows into the zero padding after it in the header
    // cluster, where the checkpoint rebase's checks of the layout allow it.
    let capacity = if backing.len() > stored as usize {
        crate::portable_checkpoint::qcow2_backing_patches(&mut image, path, backing)
            .map_err(|e| invalid(&e.to_string()))?;
        backing.len() as u32
    } else {
        stored
    };
    let intent = Intent {
        version: 1,
        file_id: file_id(&image)?,
        offset,
        capacity,
        backing: backing.to_owned(),
    };
    validate(&mut image, &intent)?;
    let journal = intent_path(path);
    let parent = parent(&journal);
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(staged.as_file_mut(), &intent)?;
    staged.as_file().sync_all()?;
    // Recovery cleared any previous intent under the migration lock. Publish
    // by rename, never by truncating or following the destination's name.
    // In particular, avoid link-then-unlink publication: an interruption
    // could leave two names, which the safe journal reader rightly refuses.
    drop(staged.persist(&journal).map_err(|e| e.error)?);
    sync_parent(&journal)?;
    after(Stage::IntentDurable)?;
    apply(&mut image, &intent, &journal, &mut after)
}

pub(super) fn recover(path: &Path) -> io::Result<()> {
    let journal = intent_path(path);
    let mut file = match crate::nofollow::open_read_file(&journal) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    // The image directory may belong to a dropped VMM uid. Only replay an
    // intent made by the host, not one that uid planted for root to execute.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if (meta.uid() != me && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
            return Err(invalid("untrusted backing rewrite intent"));
        }
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_INTENT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INTENT_BYTES {
        return Err(invalid("backing rewrite intent is too large"));
    }
    let intent: Intent = serde_json::from_slice(&bytes)?;
    let mut image = open_disk(path, true)?;
    apply(&mut image, &intent, &journal, &mut |_| Ok(()))
}

fn apply(
    image: &mut File,
    intent: &Intent,
    journal: &Path,
    after: &mut impl FnMut(Stage) -> io::Result<()>,
) -> io::Result<()> {
    validate(image, intent)?;
    image.seek(SeekFrom::Start(intent.offset))?;
    image.write_all(intent.backing.as_bytes())?;
    after(Stage::NameWritten)?;
    image.seek(SeekFrom::Start(16))?;
    image.write_all(&(intent.backing.len() as u32).to_be_bytes())?;
    after(Stage::LengthWritten)?;
    image.sync_all()?;
    after(Stage::ImageDurable)?;
    fs::remove_file(journal)?;
    sync_parent(journal)
}

fn validate(image: &mut File, intent: &Intent) -> io::Result<()> {
    if intent.version != 1 || intent.file_id != file_id(image)? {
        return Err(invalid("backing rewrite intent belongs to another image"));
    }
    let mut header = [0u8; 20];
    image.seek(SeekFrom::Start(0))?;
    image.read_exact(&mut header)?;
    let image_len = image.metadata()?.len();
    // Do not trust the current name or length: either may be a torn write.
    if header[..4] != *b"QFI\xfb"
        || u64::from_be_bytes(header[8..16].try_into().unwrap()) != intent.offset
        || intent.offset < header.len() as u64
        || intent.capacity == 0
        || intent.capacity as usize > MAX_BACKING_BYTES
        || intent.backing.is_empty()
        || intent.backing.len() > intent.capacity as usize
        || intent.backing.as_bytes().contains(&0)
        || intent
            .offset
            .checked_add(u64::from(intent.capacity))
            .is_none_or(|end| end > image_len)
    {
        return Err(invalid("invalid qcow2 backing rewrite"));
    }
    Ok(())
}

fn backing_header(image: &mut File) -> io::Result<(u64, u32)> {
    let mut header = [0u8; 20];
    image.seek(SeekFrom::Start(0))?;
    image.read_exact(&mut header)?;
    if header[..4] != *b"QFI\xfb" {
        return Err(invalid("not a qcow2 image"));
    }
    Ok((
        u64::from_be_bytes(header[8..16].try_into().unwrap()),
        u32::from_be_bytes(header[16..20].try_into().unwrap()),
    ))
}

fn intent_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".backing-rewrite");
    PathBuf::from(name)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(parent(path))?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> {
    // Windows never migrates the root: cache and data already share a path.
    Ok(())
}

#[cfg(unix)]
fn file_id(file: &File) -> io::Result<[u64; 2]> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok([meta.dev(), meta.ino()])
}

#[cfg(windows)]
fn file_id(file: &File) -> io::Result<[u64; 2]> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    // SAFETY: every field in this output-only integer struct permits zero.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the file owns its handle and info is writable for this call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok([
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    ])
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
pub(crate) fn interrupt_backing_rewrite_for_test(path: &Path, backing: &str) {
    let error = rewrite_with(path, backing, |stage| {
        if stage == Stage::NameWritten {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(path: &Path) {
        let backing = b"/original/cache/base/storage.qcow2";
        let mut bytes = vec![0u8; 512];
        bytes[..4].copy_from_slice(b"QFI\xfb");
        bytes[8..16].copy_from_slice(&256u64.to_be_bytes());
        bytes[16..20].copy_from_slice(&(backing.len() as u32).to_be_bytes());
        bytes[256..256 + backing.len()].copy_from_slice(backing);
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn every_interrupted_stage_replays_the_complete_header() {
        for stop in [
            Stage::IntentDurable,
            Stage::NameWritten,
            Stage::LengthWritten,
            Stage::ImageDurable,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("disk.qcow2");
            image(&path);
            let error = rewrite_with(&path, "../base/storage.qcow2", |stage| {
                if stage == stop {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert!(intent_path(&path).is_file());
            recover(&path).unwrap();
            let (backing, _, _) = super::super::qcow2_backing_entry(&path).unwrap();
            assert_eq!(backing, Path::new("../base/storage.qcow2"), "{stop:?}");
            assert_eq!(fs::metadata(&path).unwrap().len(), 512);
            assert!(!intent_path(&path).exists());
            recover(&path).unwrap();
        }
    }

    #[test]
    fn retry_finishes_a_pending_rewrite_before_starting_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        image(&path);
        interrupt_backing_rewrite_for_test(&path, "../base/storage.qcow2");
        rewrite(&path, "base.qcow2").unwrap();
        assert_eq!(
            super::super::qcow2_backing_entry(&path).unwrap().0,
            Path::new("base.qcow2")
        );
        assert!(!intent_path(&path).exists());
    }

    #[test]
    fn a_torn_length_is_repaired_without_trusting_the_damaged_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        image(&path);
        interrupt_backing_rewrite_for_test(&path, "base.qcow2");
        let mut file = open_disk(&path, true).unwrap();
        file.seek(SeekFrom::Start(16)).unwrap();
        file.write_all(&[0xff, 0xff]).unwrap();
        drop(file);
        assert!(super::super::qcow2_backing_entry(&path).is_none());
        recover(&path).unwrap();
        assert_eq!(
            super::super::qcow2_backing_entry(&path).unwrap().0,
            Path::new("base.qcow2")
        );
    }

    #[test]
    fn a_stale_intent_never_changes_a_replacement_image() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        image(&path);
        interrupt_backing_rewrite_for_test(&path, "base.qcow2");
        let replacement = dir.path().join("replacement");
        image(&replacement);
        fs::rename(&replacement, &path).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(recover(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(intent_path(&path).is_file());
    }

    #[test]
    fn malformed_intent_is_refused_before_any_image_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        image(&path);
        fs::write(intent_path(&path), b"not a complete intent").unwrap();
        let before = fs::read(&path).unwrap();
        assert!(recover(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_journal_symlink_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.qcow2");
        image(&path);
        let outside = dir.path().join("outside");
        fs::write(&outside, b"leave this alone").unwrap();
        std::os::unix::fs::symlink(&outside, intent_path(&path)).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(rewrite(&path, "base.qcow2").is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&outside).unwrap(), b"leave this alone");
    }
}

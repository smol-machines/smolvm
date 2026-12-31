//! Experimental host half of the smolvm NVIDIA device. One trusted VM per process.
//! The broker and guest module must speak the same private protocol.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[cfg(feature = "supervisor")]
mod supervisor;
#[cfg(feature = "supervisor")]
pub use supervisor::Broker;

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// Linux 6.18 x86-64 guest boot hints for dense pinned workloads.
/// CUDA allocates shared anonymous memory and also registers private pages.
/// These affect all eligible guest allocations, including sparse ones.
/// Use only for a dedicated GPU guest with enough RAM for 64 KiB faults.
pub const PIN_PAGE_HINTS: &str = "thp_anon=64K:always;2M:inherit thp_shmem=64K:within_size";

const HIGH: u64 = 1 << 32;
const LOW_END: u64 = HIGH - (768 << 20);
const DEVICE_BASE: u64 = 64 << 30;
const DOORBELL: u64 = DEVICE_BASE + 0x6000000;

// The guest sends transitions for its first open and last close. The
// authoritative check runs after the vCPUs have stopped. This is a lifecycle
// guard for cooperative guests, never a tenant isolation boundary.
static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn pause_ready() -> Option<bool> {
    CHANNEL
        .get()
        .map(|_| !BUSY.load(std::sync::atomic::Ordering::Acquire))
}

static INIT: Mutex<()> = Mutex::new(());
static CHANNEL: OnceLock<UnixStream> = OnceLock::new();

/// Shared, zero-offset RAM backing. Only pass ordinary guest RAM.
pub struct Ram<'a> {
    pub fd: BorrowedFd<'a>,
    pub gpa: u64,
    pub len: u64,
}

#[repr(C)]
struct Region {
    fd: RawFd,
    gpa: u64,
    len: u64,
    offset: u64,
}

unsafe extern "C" {
    fn smolnv_protocol_version() -> u8;
    fn smolnv_test_slots() -> u32;
    fn smolnv_serve(vm: RawFd, socket: RawFd, slot: u32, ram: *const Region, count: usize);
    fn smolnv_test_notify(socket: RawFd, addr: u64, data: *const u8, len: usize) -> i32;
}

fn layout(ranges: &[(u64, u64)]) -> bool {
    if !(1..=4).contains(&ranges.len()) {
        return false;
    }
    let mut end = 0;
    for &(start, len) in ranges {
        if end == LOW_END && start == HIGH {
            end = HIGH;
        }
        let limit = if start < HIGH { LOW_END } else { DEVICE_BASE };
        if start != end || len == 0 || len % 4096 != 0 || len > limit.saturating_sub(start) {
            return false;
        }
        end = start + len;
    }
    true
}

/// Private ABI shared by the guest, broker and VMM adapter.
pub fn protocol_version() -> u8 {
    // SAFETY: returns a compile-time protocol constant.
    unsafe { smolnv_protocol_version() }
}

/// Reserve this many consecutive KVM slots before starting vCPUs.
pub fn required_slots() -> u32 {
    // SAFETY: returns a compile-time protocol constant.
    unsafe { smolnv_test_slots() }
}

/// Connect the private broker before starting vCPUs. Runs for the VM process lifetime.
///
/// # Safety
/// The VM descriptor and shared RAM must belong to the same VM. Reserve the slot
/// range and GPAs [64 GiB, 128 GiB) exclusively for this device. Keep the RAM
/// mapping and its backing stable. Only connect a trusted, matching broker.
pub unsafe fn install(
    vm: BorrowedFd<'_>,
    slot: u32,
    ram: &[Ram<'_>],
    path: &Path,
) -> io::Result<()> {
    let _guard = INIT
        .lock()
        .map_err(|_| io::Error::other("device initialization failed"))?;
    if CHANNEL.get().is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    if slot.checked_add(required_slots()).is_none()
        || !layout(&ram.iter().map(|r| (r.gpa, r.len)).collect::<Vec<_>>())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid NVIDIA slot or guest RAM layout",
        ));
    }
    let vm = vm.try_clone_to_owned()?;
    let mut files = Vec::new();
    for r in ram {
        let file = File::from(r.fd.try_clone_to_owned()?);
        if file.metadata()?.len() < r.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "short guest RAM backing",
            ));
        }
        files.push((file, r.gpa, r.len));
    }
    let control = UnixStream::connect(path)?;
    let notify = UnixStream::connect(path)?;
    notify.set_write_timeout(Some(Duration::from_secs(2)))?;
    notify.set_read_timeout(Some(Duration::from_secs(2)))?;
    std::thread::Builder::new()
        .name("smol-nvidia".into())
        .spawn(move || {
            let regions: Vec<_> = files
                .iter()
                .map(|(f, gpa, len)| Region {
                    fd: f.as_raw_fd(),
                    gpa: *gpa,
                    len: *len,
                    offset: 0,
                })
                .collect();
            // SAFETY: layout and count were checked above. This thread owns all
            // descriptors for the duration of the blocking call.
            unsafe {
                smolnv_serve(
                    vm.as_raw_fd(),
                    control.as_raw_fd(),
                    slot,
                    regions.as_ptr(),
                    regions.len(),
                );
            }
        })?;
    CHANNEL
        .set(notify)
        .map_err(|_| io::ErrorKind::AlreadyExists)?;
    Ok(())
}

/// Return true only while the process owns this device's write-only MMIO window.
pub fn handles(addr: u64) -> bool {
    (DOORBELL..DOORBELL + 65536).contains(&addr) && CHANNEL.get().is_some()
}

/// Deliver one MMIO notification. Reject all reads in the VMM.
pub fn write(addr: u64, data: &[u8]) -> io::Result<()> {
    let channel = CHANNEL.get().ok_or(io::ErrorKind::NotConnected)?;
    if addr == DOORBELL + 0xa0 {
        let busy = match data {
            [0, 0, 0, 0] => false,
            [1, 0, 0, 0] => true,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        BUSY.store(busy, std::sync::atomic::Ordering::Release);
        return Ok(());
    }
    // SAFETY: the native implementation checks the address and exact byte count
    // before copying and never retains the slice.
    if unsafe { smolnv_test_notify(channel.as_raw_fd(), addr, data.as_ptr(), data.len()) } != 0 {
        return Err(io::Error::other("NVIDIA notification rejected"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordinary_and_split_ram() {
        for gib in [1, 2, 3, 4, 6, 8, 16, 32, 63] {
            let bytes: u64 = gib << 30;
            let mut ranges = vec![(0, bytes.min(LOW_END))];
            if bytes > LOW_END {
                ranges.push((HIGH, bytes - LOW_END));
            }
            assert!(layout(&ranges));
        }
        assert!(layout(&[(0, 4096), (4096, 8192)]));
    }
    #[test]
    fn rejects_non_ram_and_wraparound() {
        assert!(!layout(&[]));
        assert!(!layout(&[(0, 4096); 5]));
        for bad in [0, 4095, 4097, HIGH, u64::MAX] {
            assert!(!layout(&[(0, bad)]));
        }
        for bad in [0, 4096, LOW_END - 4096, LOW_END, HIGH + 4096, u64::MAX] {
            assert!(!layout(&[(0, LOW_END), (bad, 4096)]));
        }
        assert!(!layout(&[(0, LOW_END), (HIGH, DEVICE_BASE - HIGH + 4096)]));
        assert!(!layout(&[(0, LOW_END), (HIGH, u64::MAX)]));
        assert!(!handles(DOORBELL));
        assert!(write(DOORBELL, &[0; 4]).is_err());
    }
}

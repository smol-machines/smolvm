//! Give a restored child its own kernel random numbers.

use smolvm_protocol::forkpoint::{RESEED_RNG_ARG, RESEED_RNG_DONE};
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;

/// The host's seed: this many hex digits, 4 random bits in each.
const SEED_LEN: usize = 64;

/// Whether this invocation is the reseed helper.
pub fn helper_requested() -> bool {
    std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(RESEED_RNG_ARG))
}

/// Reseed from the seed on stdin, and print [`RESEED_RNG_DONE`] once it is in use.
pub fn run_helper() -> i32 {
    match reseed() {
        Ok(()) => {
            println!("{RESEED_RNG_DONE}");
            0
        }
        Err(error) => {
            eprintln!("reseed the kernel random generator: {error}");
            1
        }
    }
}

fn reseed() -> io::Result<()> {
    /// Linux UAPI `struct rand_pool_info`.
    #[repr(C)]
    struct RandPoolInfo {
        entropy_bits: libc::c_int,
        len: libc::c_int,
        buf: [u8; SEED_LEN],
    }
    // Linux UAPI: _IOW('R', 0x03, int[2]) and _IO('R', 0x07).
    let add_entropy = libc::_IOW::<[libc::c_int; 2]>(b'R' as u32, 0x03);
    let reseed_crng = libc::_IO(b'R' as u32, 0x07);

    let mut seed = RandPoolInfo {
        entropy_bits: SEED_LEN as libc::c_int * 4,
        len: SEED_LEN as libc::c_int,
        buf: [0; SEED_LEN],
    };
    io::stdin().read_exact(&mut seed.buf)?;
    let random = std::fs::File::open("/dev/urandom")?;
    // New input alone waits in the pool: the generator keeps the key it had in
    // the checkpoint until its next timed reseed, so the second call makes it
    // take a new key now.
    // SAFETY: `seed` is a complete `rand_pool_info` that outlives both calls.
    if unsafe { libc::ioctl(random.as_raw_fd(), add_entropy, &seed) } != 0
        || unsafe { libc::ioctl(random.as_raw_fd(), reseed_crng) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

//! vsock support for the helper daemon.
//!
//! This module provides vsock server functionality for Linux guests.

use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::io::AsRawFd;

/// vsock listener.
pub struct VsockListener {
    #[allow(dead_code)] // Accessed via AsRawFd trait
    fd: OwnedFd,
}

/// vsock stream (connection).
pub struct VsockStream {
    #[allow(dead_code)] // Accessed via AsRawFd trait
    fd: OwnedFd,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::mem;

    // vsock constants
    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_ANY: u32 = u32::MAX;

    /// Host connections the kernel holds until the agent accepts them. Past
    /// this many the guest refuses, and the host has to ask again.
    const LISTEN_BACKLOG: libc::c_int = 128;

    #[repr(C)]
    struct sockaddr_vm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    impl VsockListener {
        /// Create a new vsock listener on the given port.
        pub fn bind(port: u32) -> std::io::Result<Self> {
            unsafe {
                // Create socket
                let fd = libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }

                let fd = OwnedFd::from_raw_fd(fd);

                // Bind to port
                let addr = sockaddr_vm {
                    svm_family: AF_VSOCK as u16,
                    svm_reserved1: 0,
                    svm_port: port,
                    svm_cid: VMADDR_CID_ANY,
                    svm_zero: [0; 4],
                };

                if libc::bind(
                    fd.as_raw_fd(),
                    &addr as *const sockaddr_vm as *const libc::sockaddr,
                    mem::size_of::<sockaddr_vm>() as libc::socklen_t,
                ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }

                // Listen
                if libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) < 0 {
                    return Err(std::io::Error::last_os_error());
                }

                Ok(Self { fd })
            }
        }

        /// Accept the next connection from the host.
        ///
        /// The listener is bound on every CID, so code inside the guest (an
        /// unprivileged workload included) can reach it too, through the
        /// loopback CID or the guest's own: the agent serves only the host, so
        /// any other peer is closed here and the next connection awaited.
        pub fn accept(&self) -> std::io::Result<VsockStream> {
            loop {
                let mut peer: sockaddr_vm = unsafe { mem::zeroed() };
                let mut len = mem::size_of::<sockaddr_vm>() as libc::socklen_t;
                let fd = unsafe {
                    libc::accept(
                        self.fd.as_raw_fd(),
                        &mut peer as *mut sockaddr_vm as *mut libc::sockaddr,
                        &mut len,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let stream = VsockStream {
                    fd: unsafe { OwnedFd::from_raw_fd(fd) },
                };
                if peer_is_host(peer.svm_cid) {
                    return Ok(stream);
                }
                tracing::warn!(
                    cid = peer.svm_cid,
                    "refused a vsock connection from inside the guest"
                );
            }
        }
    }
}

/// The host's CID: the only peer the agent's listeners serve.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const HOST_CID: u32 = 2;

/// Whether a connection's peer CID is the host's.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn peer_is_host(cid: u32) -> bool {
    cid == HOST_CID
}

#[cfg(not(target_os = "linux"))]
mod stub {
    use super::*;

    impl VsockListener {
        pub fn bind(_port: u32) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "vsock only supported on Linux",
            ))
        }

        pub fn accept(&self) -> std::io::Result<VsockStream> {
            unreachable!()
        }
    }
}

#[cfg(target_os = "linux")]
impl AsRawFd for VsockStream {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(target_os = "linux")]
impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        unsafe {
            let n = libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len());
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        unsafe {
            let n = libc::write(self.fd.as_raw_fd(), buf.as_ptr() as *const _, buf.len());
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
impl AsRawFd for VsockStream {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        unreachable!("vsock only supported on Linux")
    }
}

#[cfg(not(target_os = "linux"))]
impl Read for VsockStream {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        unreachable!("vsock only supported on Linux")
    }
}

#[cfg(not(target_os = "linux"))]
impl Write for VsockStream {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        unreachable!("vsock only supported on Linux")
    }

    fn flush(&mut self) -> std::io::Result<()> {
        unreachable!("vsock only supported on Linux")
    }
}

/// Listen on a vsock port.
pub fn listen(port: u32) -> std::io::Result<VsockListener> {
    VsockListener::bind(port)
}

/// Connect to a vsock port on the host (CID 2).
#[cfg(target_os = "linux")]
pub fn connect(port: u32) -> std::io::Result<VsockStream> {
    use std::mem;
    use std::os::fd::FromRawFd;

    const AF_VSOCK: libc::c_int = 40;
    const HOST_CID: u32 = 2;

    #[repr(C)]
    struct sockaddr_vm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_zero: [u8; 4],
    }

    unsafe {
        let fd = libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);

        let addr = sockaddr_vm {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: HOST_CID,
            svm_zero: [0; 4],
        };

        if libc::connect(
            fd.as_raw_fd(),
            &addr as *const sockaddr_vm as *const libc::sockaddr,
            mem::size_of::<sockaddr_vm>() as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }

        Ok(VsockStream { fd })
    }
}

/// Connect stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn connect(_port: u32) -> std::io::Result<VsockStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "vsock only supported on Linux",
    ))
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    /// Only the host is served: the loopback CID (1) and the guest's own CID
    /// (3 and up) are how code inside the VM reaches a listener bound on every
    /// CID, and the hypervisor's (0) is never a client.
    #[test]
    fn only_the_host_is_a_peer() {
        assert!(peer_is_host(2));
        for cid in [0, 1, 3, 4, u32::MAX] {
            assert!(!peer_is_host(cid), "cid {cid}");
        }
    }
}

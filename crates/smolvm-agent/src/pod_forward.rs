//! `PodPortForward`: carry one host connection to a TCP port on the pod's
//! loopback, where a pod's containers listen (they share the guest's network
//! namespace). The containerd shim asks for this on behalf of
//! `kubectl port-forward`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::Duration;

use smolvm_protocol::{error_codes, tcp_forward, AgentResponse};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Connect to `port`, answer, and relay until both sides have finished. The
/// connection is spent afterwards: the caller closes it.
pub fn handle(
    stream: &mut crate::WireStream<impl crate::ReadWrite>,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let tcp = match connect(port) {
        Ok(tcp) => tcp,
        Err(error) => {
            crate::send_response(
                stream,
                &AgentResponse::error(
                    format!("connect to port {port} in the pod: {error}"),
                    error_codes::NOT_FOUND,
                ),
            )?;
            return Ok(());
        }
    };
    crate::send_response(stream, &AgentResponse::Ok { data: None })?;

    let fd = stream.as_raw_fd();
    // SAFETY: `fd` is this connection's open socket; the duplicate is owned
    // by the file that reads it.
    let duplicate = unsafe { libc::dup(fd) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: a descriptor just returned by dup, owned from here.
    let framed_in = unsafe { std::fs::File::from_raw_fd(duplicate) };
    tcp_forward::relay(tcp, framed_in, ChannelWriter(stream), move || {
        // SAFETY: shuts down a socket that stays open until `handle` returns,
        // which is after the relay has joined every user of this closure.
        unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
    })?;
    Ok(())
}

/// Writes through the connection without taking it over.
struct ChannelWriter<'a, 'b, T>(&'a mut crate::WireStream<'b, T>);

impl<T: Read + Write> Write for ChannelWriter<'_, '_, T> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// IPv4 loopback first, then IPv6: a server may listen on either.
fn connect(port: u16) -> std::io::Result<TcpStream> {
    if port == 0 {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    TcpStream::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        CONNECT_TIMEOUT,
    )
    .or_else(|_| {
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            CONNECT_TIMEOUT,
        )
    })
}

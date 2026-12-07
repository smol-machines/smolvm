//! Bounded output framing for a controlled TCP helper's stdout.
//! Input is raw TCP payload and pipe EOF closes only the socket's write half.
//! Output frames distinguish connection readiness, data and a read-half EOF.

/// The guest has connected successfully.
pub const CONNECTED: u8 = 0;
/// A big-endian u32 payload length and that many TCP bytes follow.
pub const DATA: u8 = 1;
/// The TCP peer closed its write half; client input remains valid.
pub const EOF: u8 = 2;
/// Maximum payload in one helper frame.
pub const MAX_DATA: usize = 32768;

/// One decoded helper event.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The destination accepted the TCP connection.
    Connected,
    /// Unmodified bytes received from the destination.
    Data(Vec<u8>),
    /// No further bytes will arrive from the destination.
    Eof,
}

/// Incremental decoder that buffers at most one bounded helper frame.
pub struct Decoder {
    pending: Vec<u8>,
    expected: usize,
    connected: bool,
    eof: bool,
}
impl Default for Decoder {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            expected: 1,
            connected: false,
            eof: false,
        }
    }
}
impl Decoder {
    /// Consume input until one event is ready or this chunk is exhausted.
    /// The caller continues with the remaining input after each returned event.
    pub fn consume(&mut self, input: &mut &[u8]) -> Result<Option<Event>, &'static str> {
        while !input.is_empty() {
            let take = (self.expected - self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            *input = &input[take..];
            if self.pending.len() != self.expected {
                return Ok(None);
            }
            if self.eof {
                return Err("TCP output followed EOF");
            }
            if self.expected == 1 {
                match self.pending[0] {
                    CONNECTED if !self.connected => {
                        self.connected = true;
                        self.pending.clear();
                        return Ok(Some(Event::Connected));
                    }
                    EOF if self.connected => {
                        self.eof = true;
                        self.pending.clear();
                        return Ok(Some(Event::Eof));
                    }
                    DATA if self.connected => self.expected = 5,
                    _ => return Err("invalid TCP helper event"),
                }
            } else if self.expected == 5 {
                let length = u32::from_be_bytes(self.pending[1..5].try_into().unwrap()) as usize;
                if length == 0 || length > MAX_DATA {
                    return Err("invalid TCP payload length");
                }
                self.expected += length;
            } else {
                let bytes = self.pending.split_off(5);
                self.pending.clear();
                self.expected = 1;
                return Ok(Some(Event::Data(bytes)));
            }
        }
        Ok(None)
    }

    /// A successful relay must finish at a frame boundary after read-half EOF.
    pub fn finish(&self) -> Result<(), &'static str> {
        if self.connected && self.eof && self.pending.is_empty() {
            Ok(())
        } else {
            Err("incomplete TCP helper stream")
        }
    }
}

/// Read one frame of a relay that carries [`DATA`] and [`EOF`] only: the
/// payload's length in `buffer`, or `None` when the sender has finished.
pub fn read_frame(
    reader: &mut impl std::io::Read,
    buffer: &mut [u8; MAX_DATA],
) -> std::io::Result<Option<usize>> {
    let invalid = |what| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
    let mut tag = [0u8; 1];
    reader.read_exact(&mut tag)?;
    match tag[0] {
        EOF => Ok(None),
        DATA => {
            let mut length = [0u8; 4];
            reader.read_exact(&mut length)?;
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 || length > MAX_DATA {
                return Err(invalid("invalid TCP payload length"));
            }
            reader.read_exact(&mut buffer[..length])?;
            Ok(Some(length))
        }
        _ => Err(invalid("invalid TCP relay frame")),
    }
}

/// Carry one TCP connection over a framed channel until both directions have
/// finished: bytes read from `tcp` leave on `framed_out` as [`DATA`] frames
/// and its end as [`EOF`]; frames from `framed_in` are written to `tcp`, and
/// an [`EOF`] closes its write half. Both ends of a channel run this, each
/// with its own TCP connection. When a direction fails `abort` is called; it
/// must close the channel, so the read blocked on `framed_in` returns.
pub fn relay(
    tcp: std::net::TcpStream,
    mut framed_in: impl std::io::Read + Send + 'static,
    mut framed_out: impl std::io::Write,
    abort: impl Fn() + Send + Sync + 'static,
) -> std::io::Result<()> {
    use std::io::{ErrorKind, Read, Write};
    use std::net::Shutdown;

    let abort = std::sync::Arc::new(abort);
    let mut tcp_out = tcp.try_clone()?;
    let abort_inbound = abort.clone();
    let inbound = std::thread::Builder::new()
        .name("tcp-relay-in".into())
        .spawn(move || {
            let mut buffer = Box::new([0u8; MAX_DATA]);
            let result = loop {
                match read_frame(&mut framed_in, &mut buffer) {
                    Ok(Some(length)) => {
                        if let Err(error) = tcp_out.write_all(&buffer[..length]) {
                            break Err(error);
                        }
                    }
                    Ok(None) => break Ok(()),
                    Err(error) => break Err(error),
                }
            };
            if result.is_ok() {
                let _ = tcp_out.shutdown(Shutdown::Write);
            } else {
                // also wakes the read below, which then ends the other side
                let _ = tcp_out.shutdown(Shutdown::Both);
                abort_inbound();
            }
            result
        })?;

    let mut tcp_in = tcp;
    let mut buffer = vec![0u8; MAX_DATA + 5];
    buffer[0] = DATA;
    let outbound = loop {
        match tcp_in.read(&mut buffer[5..]) {
            Ok(0) => {
                break framed_out
                    .write_all(&[EOF])
                    .and_then(|()| framed_out.flush())
            }
            Ok(count) => {
                buffer[1..5].copy_from_slice(&(count as u32).to_be_bytes());
                let sent = framed_out
                    .write_all(&buffer[..count + 5])
                    .and_then(|()| framed_out.flush());
                if let Err(error) = sent {
                    break Err(error);
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => break Err(error),
        }
    };
    if outbound.is_err() {
        let _ = tcp_in.shutdown(Shutdown::Both);
        abort();
    }
    let inbound = inbound
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("TCP relay worker failed")));
    outbound.and(inbound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arbitrary_transport_boundaries_preserve_binary_data_and_half_close() {
        let payload: Vec<_> = (0..=255).cycle().take(MAX_DATA).collect();
        let mut wire = vec![CONNECTED, DATA];
        wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        wire.extend_from_slice(&payload);
        wire.push(EOF);
        for size in [1, 2, 5, 17, 32768, wire.len()] {
            let mut decoder = Decoder::default();
            let mut events = Vec::new();
            for mut chunk in wire.chunks(size) {
                while !chunk.is_empty() {
                    if let Some(event) = decoder.consume(&mut chunk).unwrap() {
                        events.push(event);
                    }
                }
            }
            assert_eq!(
                events,
                vec![Event::Connected, Event::Data(payload.clone()), Event::Eof]
            );
            decoder.finish().unwrap();
        }
    }

    #[test]
    fn malformed_order_lengths_and_truncation_are_rejected() {
        for wire in [
            vec![DATA],
            vec![EOF],
            vec![CONNECTED, CONNECTED],
            vec![CONNECTED, EOF, DATA],
            vec![CONNECTED, DATA, 0, 0, 0, 0],
            vec![CONNECTED, DATA, 0, 1, 0, 0],
        ] {
            let mut decoder = Decoder::default();
            let mut input = wire.as_slice();
            let result = (|| {
                while !input.is_empty() {
                    decoder.consume(&mut input)?;
                }
                decoder.finish()
            })();
            assert!(result.is_err(), "{wire:?}");
            assert!(decoder.pending.len() <= 5);
        }
        for wire in [
            &[][..],
            &[CONNECTED],
            &[CONNECTED, DATA, 0, 0],
            &[CONNECTED, DATA, 0, 0, 0, 2, 7],
        ] {
            let mut decoder = Decoder::default();
            let mut input = wire;
            while !input.is_empty() {
                decoder.consume(&mut input).unwrap();
            }
            assert!(decoder.finish().is_err());
        }
    }
    #[cfg(unix)]
    #[test]
    fn a_relay_carries_both_directions_and_each_half_close() {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::os::unix::net::UnixStream;

        // client <-tcp-> relay A <-channel-> relay B <-tcp-> server
        let near = TcpListener::bind("127.0.0.1:0").unwrap();
        let far = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(near.local_addr().unwrap()).unwrap();
        let to_server = TcpStream::connect(far.local_addr().unwrap()).unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        let side = |tcp: TcpStream, channel: UnixStream| {
            let (read, closer) = (channel.try_clone().unwrap(), channel.try_clone().unwrap());
            std::thread::spawn(move || {
                relay(tcp, read, channel, move || {
                    let _ = closer.shutdown(Shutdown::Both);
                })
            })
        };
        let relay_a = side(near.accept().unwrap().0, a);
        let relay_b = side(to_server, b);
        let mut server = far.accept().unwrap().0;

        let request: Vec<u8> = (0..=255).cycle().take(3 * MAX_DATA + 7).collect();
        client.write_all(&request).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).unwrap();
        assert_eq!(got, request);
        // the server answers after the client has finished sending
        server.write_all(b"reply").unwrap();
        drop(server);
        got.clear();
        client.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"reply");
        relay_a.join().unwrap().unwrap();
        relay_b.join().unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_relay_ends_when_its_channel_breaks() {
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::net::UnixStream;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let tcp = listener.accept().unwrap().0;
        let (a, mut b) = UnixStream::pair().unwrap();
        let (read, closer) = (a.try_clone().unwrap(), a.try_clone().unwrap());
        let relay = std::thread::spawn(move || {
            relay(tcp, read, a, move || {
                let _ = closer.shutdown(std::net::Shutdown::Both);
            })
        });
        std::io::Write::write_all(&mut b, &[9]).unwrap();
        assert!(relay.join().unwrap().is_err());
    }
}

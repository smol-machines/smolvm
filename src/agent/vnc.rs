//! A minimal RFB (VNC) server over the host-side framebuffer.
//!
//! Serving from the host rather than the guest is the point: the guest needs
//! no capture tool, no seat-visible VNC port and no compositor-specific
//! screencopy protocol. Anything that can drive a KMS display — Hyprland,
//! sway, GNOME, a plain framebuffer — is visible through this without knowing
//! it is being watched.
//!
//! Scope is deliberately small: RFB 3.8, no authentication, Raw encoding.
//! When the launcher attaches virtio-input devices, client key and pointer
//! events are injected into the guest; on a libkrun without the input
//! feature the session degrades to view-only and events are discarded.
//!
//! The same port also answers HTTP, serving a small browser client and
//! upgrading it to a WebSocket carrying that identical RFB stream. That is
//! what lets a plain browser open the desktop with nothing installed, and it
//! is also what lets the cloud reach it: an HTTP port traverses an ingress,
//! TLS terminator and authenticating proxy, where a raw RFB socket cannot.
//! Native viewers are unaffected — the protocol is chosen per connection.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use super::display::{self, Cursor, DisplayFramebuffer, Frame};

const RFB_VERSION: &[u8; 12] = b"RFB 003.008\n";
const SECURITY_NONE: u8 = 1;

/// How long a client's incremental update request waits for a new frame
/// before we answer with the current one. Without a bound, a client would
/// hang for as long as the desktop is idle and look disconnected.
///
/// This also bounds INPUT latency, which is why it is short. A session is one
/// loop: read a message, act on it, repeat. While it is parked in
/// `wait_for_frame` nothing is reading the socket, so a keystroke that arrives
/// mid-wait is not seen until the wait ends. With a two-second bound — the
/// value this started at — typing into a still screen stalled for up to two
/// seconds per keypress, because a still screen is exactly the case that runs
/// the wait to its full length. A frame arriving still wakes the wait
/// immediately via the condvar, so shortening it costs only an empty
/// four-byte reply per tick on an idle desktop.
const UPDATE_WAIT: Duration = Duration::from_millis(15);

/// Control messages from a client that may wait for the update loop. Each is a
/// few bytes, except a SetEncodings list (at most 64K encodings, 256 KiB), so
/// a full queue holds at most 16 MiB.
const CLIENT_MSG_QUEUE: usize = 64;

/// Pseudo-encoding letting us tell the client the desktop changed size, which
/// happens when the compositor sets a mode different from the initial one.
const ENCODING_DESKTOP_SIZE: i32 = -223;
/// The Cursor pseudo-encoding: the client draws the pointer itself from an
/// image the server sends, so pointer motion costs no pixels at all.
const ENCODING_CURSOR: i32 = -239;
/// The ContinuousUpdates pseudo-encoding: once enabled, updates are pushed as
/// the display changes instead of answering one request at a time.
const ENCODING_CONTINUOUS_UPDATES: i32 = -313;
const MSG_ENABLE_CONTINUOUS_UPDATES: u8 = 150;
const MSG_END_OF_CONTINUOUS_UPDATES: u8 = 150;
const ENCODING_RAW: i32 = 0;

/// The pixel layout a client asked for. Defaults to what we natively hold, so
/// a client that never sends SetPixelFormat gets a zero-copy path.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PixelFormat {
    bits_per_pixel: u8,
    depth: u8,
    big_endian: bool,
    true_colour: bool,
    red_max: u16,
    green_max: u16,
    blue_max: u16,
    red_shift: u8,
    green_shift: u8,
    blue_shift: u8,
}

impl PixelFormat {
    /// Little-endian 32-bit true colour with R=16/G=8/B=0, i.e. bytes B,G,R,X
    /// in memory — the layout `display::to_bgrx` produces.
    const fn bgrx() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.bits_per_pixel);
        out.push(self.depth);
        out.push(self.big_endian as u8);
        out.push(self.true_colour as u8);
        out.extend_from_slice(&self.red_max.to_be_bytes());
        out.extend_from_slice(&self.green_max.to_be_bytes());
        out.extend_from_slice(&self.blue_max.to_be_bytes());
        out.push(self.red_shift);
        out.push(self.green_shift);
        out.push(self.blue_shift);
        out.extend_from_slice(&[0u8; 3]); // padding
    }

    fn parse(raw: &[u8; 16]) -> Self {
        Self {
            bits_per_pixel: raw[0],
            depth: raw[1],
            big_endian: raw[2] != 0,
            true_colour: raw[3] != 0,
            red_max: u16::from_be_bytes([raw[4], raw[5]]),
            green_max: u16::from_be_bytes([raw[6], raw[7]]),
            blue_max: u16::from_be_bytes([raw[8], raw[9]]),
            red_shift: raw[10],
            green_shift: raw[11],
            blue_shift: raw[12],
        }
    }

    /// Can we serve this layout by rewriting our BGRX bytes? These are the
    /// true-colour pixel sizes RFB defines; colour maps are not served.
    fn is_supported(&self) -> bool {
        matches!(self.bits_per_pixel, 8 | 16 | 32) && self.true_colour
    }

    /// How many bytes the client reads for each pixel in this format.
    fn bytes_per_pixel(&self) -> usize {
        usize::from(self.bits_per_pixel / 8)
    }
}

/// Rewrite BGRX pixels into the client's requested 8, 16 or 32-bit layout.
///
/// The output is exactly `bytes_per_pixel` bytes a pixel. RFB carries no
/// pixel size on the wire: the client reads each rectangle at the size it
/// set and takes any byte beyond that for the next server message.
///
/// Borrows rather than copies when the client wants exactly what we already
/// hold — the common case, and a whole framebuffer per update otherwise.
fn encode_pixels<'a>(bgrx: &'a [u8], fmt: &PixelFormat) -> std::borrow::Cow<'a, [u8]> {
    if *fmt == PixelFormat::bgrx() {
        return std::borrow::Cow::Borrowed(bgrx);
    }
    let size = fmt.bytes_per_pixel();
    let (src_px, _) = bgrx.as_chunks::<4>();
    let mut out = vec![0u8; src_px.len() * size];
    for (src, dst) in src_px.iter().zip(out.chunks_exact_mut(size)) {
        // Our source is B,G,R,X in memory.
        let (b, g, r) = (src[0] as u32, src[1] as u32, src[2] as u32);
        let px = ((r * fmt.red_max as u32) / 255) << fmt.red_shift
            | ((g * fmt.green_max as u32) / 255) << fmt.green_shift
            | ((b * fmt.blue_max as u32) / 255) << fmt.blue_shift;
        // The low `size` bytes of the pixel value, in the client's order.
        if fmt.big_endian {
            dst.copy_from_slice(&px.to_be_bytes()[4 - size..]);
        } else {
            dst.copy_from_slice(&px.to_le_bytes()[..size]);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Start the RFB server. Returns the bound address so callers can log it.
/// With `input` present, client key and pointer events are injected into the
/// guest's virtio-input devices; without it the session is view-only.
pub fn serve(
    addr: &str,
    fb: Arc<DisplayFramebuffer>,
    input: Option<super::input::VncInput>,
) -> std::io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let local = listener.local_addr()?;
    let origins: Arc<[String]> = std::env::var("SMOLVM_VNC_ORIGIN")
        .map(|raw| parse_allowed_origins(&raw))
        .unwrap_or_default()
        .into();

    std::thread::Builder::new()
        .name("smolvm-vnc".into())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let fb = Arc::clone(&fb);
                        let input = input.clone();
                        let origins = Arc::clone(&origins);
                        let peer = s.peer_addr().ok();
                        if let Err(e) = std::thread::Builder::new()
                            .name("smolvm-vnc-client".into())
                            .spawn(move || {
                                if let Err(e) = handle_connection(s, fb, input, &origins) {
                                    tracing::debug!(?peer, error = %e, "vnc client ended");
                                }
                            })
                        {
                            tracing::warn!(error = %e, "could not spawn vnc client thread");
                        }
                    }
                    // A per-connection failure must not retire the listener:
                    // treating every accept error as fatal means one transient
                    // ECONNABORTED/EMFILE silently ends VNC for the life of
                    // the VM, with the port simply gone and nothing logged
                    // after the fact.
                    Err(e) if is_transient_accept_error(&e) => {
                        tracing::debug!(error = %e, "vnc accept failed; continuing");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "vnc listener stopped");
                        break;
                    }
                }
            }
        })?;

    Ok(local)
}

/// Accept errors that say something about one connection or a momentary
/// resource shortage, rather than about the listening socket itself.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionAborted | ConnectionReset | Interrupted | WouldBlock | TimedOut
    ) || e.raw_os_error() == Some(libc::EMFILE)
        || e.raw_os_error() == Some(libc::ENFILE)
        || e.raw_os_error() == Some(libc::ENOBUFS)
        || e.raw_os_error() == Some(libc::ENOMEM)
}

/// Route one accepted connection to whichever protocol the peer speaks.
fn handle_connection(
    s: TcpStream,
    fb: Arc<DisplayFramebuffer>,
    input: Option<super::input::VncInput>,
    allowed_origins: &[String],
) -> std::io::Result<()> {
    s.set_nodelay(true).ok();
    if speaks_http(&s) {
        serve_http(s, fb, input, allowed_origins)
    } else {
        let writer = s.try_clone()?;
        handle_client(s, writer, fb, input)
    }
}

/// Did the peer open with an HTTP request line?
///
/// This has to be a bounded wait rather than a blocking peek, because in RFB
/// the *server* speaks first: a native viewer connects and then stays silent
/// until it has been greeted, so blocking here would hang exactly the clients
/// that must keep working. A browser sends its request immediately. Waiting
/// briefly for bytes therefore tells the two apart, and only costs a native
/// viewer this much delay before its greeting.
fn speaks_http(s: &TcpStream) -> bool {
    const SNIFF_WAIT: Duration = Duration::from_millis(300);

    let restore = s.read_timeout().ok().flatten();
    if s.set_read_timeout(Some(SNIFF_WAIT)).is_err() {
        return false;
    }

    let deadline = std::time::Instant::now() + SNIFF_WAIT;
    let mut probe = [0u8; 4];
    let verdict = loop {
        // Peek leaves the bytes in the socket, so whichever handler runs next
        // sees an untouched stream and needs no hand-off buffer.
        match s.peek(&mut probe) {
            Ok(4) => break &probe == b"GET ",
            // A short read means the request line is still arriving. Only
            // wait on it while what did arrive is still a prefix of "GET ".
            Ok(n) if n > 0 && probe[..n] == b"GET "[..n] => {
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break false,
        }
    };

    let _ = s.set_read_timeout(restore);
    verdict
}

/// The browser client, served from the same port the RFB protocol uses.
const CLIENT_HTML: &str = include_str!("vnc_client.html");

struct HttpRequest {
    path: String,
    /// Present only on a well-formed upgrade request.
    websocket_key: Option<String>,
    wants_binary_subprotocol: bool,
    /// The page origin a browser names on its requests.
    origin: Option<String>,
    /// The `Host` the request was addressed to.
    host: Option<String>,
}

/// Whether a WebSocket upgrade may proceed. Browsers do not hold WebSocket
/// handshakes to the same-origin policy, so a page on any site could open the
/// display: a request that names a page origin must name this port's own and
/// address it as `localhost` or an IP, or a page whose own name re-resolves to
/// one of this host's addresses would pass. That holds whichever address the
/// request arrived from: a display bound beyond loopback is reached from a
/// LAN address even by a browser on this host. A page reached by a DNS name
/// is served only when `SMOLVM_VNC_ORIGIN` lists its origin. A request
/// without an origin is a native client, not a page.
fn upgrade_allowed(request: &HttpRequest, allowed_origins: &[String]) -> bool {
    let Some(origin) = request.origin.as_deref() else {
        return true;
    };
    if allowed_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    {
        return true;
    }
    let Some(host) = request.host.as_deref() else {
        return false;
    };
    let authority = origin.split_once("://").map(|(_, authority)| authority);
    authority.is_some_and(|authority| authority.eq_ignore_ascii_case(host))
        && crate::api::is_local_host_name(host)
}

fn serve_http(
    mut s: TcpStream,
    fb: Arc<DisplayFramebuffer>,
    input: Option<super::input::VncInput>,
    allowed_origins: &[String],
) -> std::io::Result<()> {
    let Some(request) = read_request(&mut s)? else {
        return respond(
            &mut s,
            "400 Bad Request",
            "text/plain",
            b"malformed request",
        );
    };

    if let Some(key) = request.websocket_key.as_deref() {
        let route = request.path.as_str();
        if route != "/websockify" && route != "/video" {
            return respond(&mut s, "404 Not Found", "text/plain", b"not found");
        }
        if !upgrade_allowed(&request, allowed_origins) {
            return respond(
                &mut s,
                "403 Forbidden",
                "text/plain",
                b"the display only accepts its own page",
            );
        }
        if route == "/video" && !super::video::is_available() {
            return respond(
                &mut s,
                "503 Service Unavailable",
                "text/plain",
                b"encoded video unavailable",
            );
        }
        let mut reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n",
            super::websocket::accept_key(key)
        );
        // A client that offered a subprotocol expects to be told which one was
        // taken; staying silent makes some of them close the connection.
        if request.wants_binary_subprotocol {
            reply.push_str("Sec-WebSocket-Protocol: binary\r\n");
        }
        reply.push_str("\r\n");
        s.write_all(reply.as_bytes())?;
        if route == "/video" {
            tracing::info!("encoded video browser client connected");
            return super::video::serve_browser(super::websocket::WsStream::new(s), fb);
        }
        tracing::info!("vnc browser client connected");
        let (reader, writer) = super::websocket::WsStream::new(s).split()?;
        return handle_client(reader, writer, fb, input);
    }

    match request.path.as_str() {
        "/" | "/index.html" => respond(
            &mut s,
            "200 OK",
            "text/html; charset=utf-8",
            CLIENT_HTML.as_bytes(),
        ),
        _ => respond(&mut s, "404 Not Found", "text/plain", b"not found"),
    }
}

/// Read and parse the request head, or `None` if it is not one we serve.
///
/// Deliberately reads a byte at a time instead of wrapping the stream in a
/// `BufReader`: on an upgrade the very next bytes belong to the WebSocket, and
/// anything a buffered reader pulled past the blank line would be stranded in
/// a buffer the frame decoder never sees.
fn read_request<R: Read>(s: &mut R) -> std::io::Result<Option<HttpRequest>> {
    const MAX_HEAD: usize = 8 << 10;

    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD || s.read(&mut byte)? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
    }

    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    if request_line.next() != Some("GET") {
        return Ok(None);
    }
    let path = request_line.next().unwrap_or("/");

    let mut websocket_key = None;
    let mut upgrading = false;
    let mut wants_binary_subprotocol = false;
    let mut origin = None;
    let mut host = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => upgrading = value.eq_ignore_ascii_case("websocket"),
            "sec-websocket-key" => websocket_key = Some(value.to_string()),
            "origin" => origin = Some(value.to_string()),
            "host" => host = Some(value.to_string()),
            "sec-websocket-protocol" => {
                wants_binary_subprotocol = value
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("binary"));
            }
            _ => {}
        }
    }

    Ok(Some(HttpRequest {
        path: path.split('?').next().unwrap_or("/").to_string(),
        websocket_key: upgrading.then_some(websocket_key).flatten(),
        wants_binary_subprotocol,
        origin,
        host,
    }))
}

fn respond<W: Write>(
    s: &mut W,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)
}

/// Drive one RFB session. Generic over the transport so the very same
/// protocol code serves a native viewer on a raw socket and a browser over a
/// WebSocket — the two differ only in how bytes are framed beneath this.
/// The write half of a client connection, which must also be able to close
/// the whole connection so the reader thread unblocks when the session ends.
trait CloseWrite: Write {
    fn close(&self);
}

impl CloseWrite for TcpStream {
    fn close(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

impl CloseWrite for super::websocket::WsWriter {
    fn close(&self) {
        self.close();
    }
}

/// What the reader thread forwards to the update loop; keyboard and pointer
/// events are injected by the reader itself and never wait on a frame.
enum ClientMsg {
    SetPixelFormat([u8; 16]),
    SetEncodings(Vec<i32>),
    UpdateRequest {
        incremental: bool,
    },
    ContinuousUpdates {
        enable: bool,
    },
    /// Where the client just put its pointer, for compositing: the guest
    /// follows it one-to-one, and this is known before the guest says so.
    Pointer {
        x: u32,
        y: u32,
    },
}

fn handle_client<R: Read + Send + 'static, W: CloseWrite>(
    reader: R,
    mut s: W,
    fb: Arc<DisplayFramebuffer>,
    input: Option<super::input::VncInput>,
) -> std::io::Result<()> {
    let result = run_client(reader, &mut s, fb, input);
    // Closing the connection is what unblocks the reader thread.
    s.close();
    result
}

fn run_client<R: Read + Send + 'static, W: Write>(
    mut r: R,
    s: &mut W,
    fb: Arc<DisplayFramebuffer>,
    input: Option<super::input::VncInput>,
) -> std::io::Result<()> {
    let mut s = s;
    // --- handshake -------------------------------------------------------
    s.write_all(RFB_VERSION)?;
    let mut version = [0u8; 12];
    r.read_exact(&mut version)?;

    // Offer only "None"; this port is expected to be bound to loopback or a
    // trusted interface by the caller.
    s.write_all(&[1, SECURITY_NONE])?;
    let mut chosen = [0u8; 1];
    r.read_exact(&mut chosen)?;
    if chosen[0] != SECURITY_NONE {
        // SecurityResult: failure, plus a reason string (3.8 requires one).
        let reason = b"only the None security type is offered";
        let mut msg = 1u32.to_be_bytes().to_vec();
        msg.extend_from_slice(&(reason.len() as u32).to_be_bytes());
        msg.extend_from_slice(reason);
        s.write_all(&msg)?;
        return Ok(());
    }
    s.write_all(&0u32.to_be_bytes())?; // SecurityResult: OK

    let mut shared = [0u8; 1];
    r.read_exact(&mut shared)?; // ClientInit

    // Geometry has to be committed at ServerInit, before the guest may have
    // presented anything. Fall back to the configured display size so a client
    // that connects during boot still gets a sane desktop rather than 0x0.
    let first = fb.latest();
    let (mut width, mut height) = first
        .as_ref()
        .map(|f| (f.width, f.height))
        .unwrap_or((1280, 800));

    let fmt = PixelFormat::bgrx();
    let name = b"smolvm";
    let mut init = Vec::with_capacity(32);
    init.extend_from_slice(&(width as u16).to_be_bytes());
    init.extend_from_slice(&(height as u16).to_be_bytes());
    fmt.write(&mut init);
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name);
    s.write_all(&init)?;

    tracing::info!(width, height, "vnc client connected");

    // --- message loop ----------------------------------------------------
    let mut last_generation = 0u64;
    // BGRX pixels of the last frame this client was sent, for damage diffing.
    let mut last_sent: Option<Vec<u8>> = None;
    let mut fmt_state = ClientState {
        fmt,
        supports_resize: false,
        supports_cursor: false,
        wants_pixels: true,
        pending: None,
        continuous: false,
        pointer: None,
        pointer_moved: false,
    };
    let mut last_cursor_generation = 0u64;
    let mut last_cursor_image_generation = 0u64;

    // The reader thread owns the socket's read half: input is injected the
    // moment it arrives, and control messages reach this loop by channel, so
    // waiting for a frame never delays a keystroke or a pointer move.
    let size = Arc::new((AtomicU32::new(width), AtomicU32::new(height)));
    // Bounded: a client that floods requests while not reading our updates
    // (so this loop is stuck writing to it) stops being read once the queue
    // is full, instead of growing it without limit.
    let (tx, rx) = std::sync::mpsc::sync_channel::<ClientMsg>(CLIENT_MSG_QUEUE);
    {
        let input = input.clone();
        let size = Arc::clone(&size);
        std::thread::Builder::new()
            .name("smolvm-vnc-read".into())
            .spawn(move || {
                if let Err(e) = read_client_messages(&mut r, input, size, tx) {
                    tracing::debug!(error = %e, "vnc reader ended");
                }
            })?;
    }

    loop {
        // Everything the client has said so far, without blocking.
        loop {
            match rx.try_recv() {
                Ok(msg) => apply_client_msg(msg, &mut fmt_state, &mut s)?,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
        if fmt_state.pending.is_none() && !fmt_state.continuous {
            // Nothing to send until the client asks (or enables pushing).
            match rx.recv() {
                Ok(msg) => {
                    apply_client_msg(msg, &mut fmt_state, &mut s)?;
                    continue;
                }
                Err(_) => return Ok(()),
            }
        }
        let incremental = fmt_state.pending.unwrap_or(true);

        let (new_frame, new_cursor) = if incremental {
            fb.wait_for_change(last_generation, last_cursor_generation, UPDATE_WAIT)
        } else {
            (fb.latest(), Some(fb.cursor()))
        };
        let frame_changed = new_frame.is_some();
        // For a client that cannot draw the pointer, its own pointer move is
        // a change too: the pointer is composited where the client put it.
        let cursor_changed =
            new_cursor.is_some() || (fmt_state.pointer_moved && !fmt_state.supports_cursor);
        if !frame_changed && !cursor_changed {
            if fmt_state.pending.is_some() && !fmt_state.continuous {
                // A request the classic way: answer promptly, even if with
                // nothing, so the client's request loop keeps turning.
                s.write_all(&[0u8, 0, 0, 0])?;
                fmt_state.pending = None;
            }
            continue;
        }
        let guest_cursor_generation = new_cursor.as_ref().map(|c| c.generation);
        let mut cursor = new_cursor.unwrap_or_else(|| fb.cursor());
        if let (Some((x, y)), false) = (fmt_state.pointer, fmt_state.supports_cursor) {
            cursor.x = x;
            cursor.y = y;
        }
        fmt_state.pointer_moved = false;

        let mut rects: Vec<Vec<u8>> = Vec::new();
        // A client that draws the pointer itself needs pixels only for a new
        // frame; one that does not needs them whenever the pointer moved,
        // because the pointer lives in the pixels.
        let need_pixels = fmt_state.wants_pixels
            && (frame_changed || (cursor_changed && !fmt_state.supports_cursor));
        if need_pixels {
            let Some(frame) = new_frame.clone().or_else(|| fb.latest()) else {
                if !fmt_state.continuous {
                    s.write_all(&[0u8, 0, 0, 0])?;
                    fmt_state.pending = None;
                }
                continue;
            };
            if (frame.width, frame.height) != (width, height) {
                width = frame.width;
                height = frame.height;
                size.0.store(width, Ordering::Relaxed);
                size.1.store(height, Ordering::Relaxed);
                if fmt_state.supports_resize {
                    send_resize(&mut s, width, height)?;
                } else {
                    tracing::warn!(
                        width,
                        height,
                        "guest changed mode but the vnc client cannot resize; \
                         reconnect to pick up the new size"
                    );
                }
                last_sent = None;
            }
            let mut bgrx = display::to_bgrx(&frame).into_owned();
            if !fmt_state.supports_cursor {
                composite_cursor(&mut bgrx, frame.width, frame.height, &cursor);
            }
            match last_sent.as_ref() {
                Some(prev) if incremental && prev.len() == bgrx.len() => {
                    rects.extend(frame_diff_rects(&frame, &bgrx, prev, &fmt_state.fmt));
                }
                _ => rects.push(frame_rect(&frame, &bgrx, &fmt_state.fmt)),
            }
            last_sent = Some(bgrx);
            last_generation = frame.generation;
        } else if let Some(frame) = new_frame.as_ref() {
            last_generation = frame.generation;
        }
        if fmt_state.supports_cursor
            && (cursor.image_generation != last_cursor_image_generation || !incremental)
        {
            rects.push(cursor_rect(&cursor, &fmt_state.fmt));
            last_cursor_image_generation = cursor.image_generation;
        }
        if let Some(generation) = guest_cursor_generation {
            last_cursor_generation = generation;
        }
        if rects.is_empty() && fmt_state.continuous {
            // A pointer move for a client drawing its own pointer: nothing
            // to push.
            continue;
        }
        write_update(&mut s, &rects)?;
        fmt_state.pending = None;
    }
}

/// Per-client negotiated state that client messages change.
struct ClientState {
    fmt: PixelFormat,
    supports_resize: bool,
    supports_cursor: bool,
    /// A client that lists no pixel encoding at all (only pseudo-encodings)
    /// is here for input and the pointer image, not for pixels.
    wants_pixels: bool,
    /// An unanswered FramebufferUpdateRequest, `Some(incremental)`.
    pending: Option<bool>,
    /// ContinuousUpdates is on: push as the display changes.
    continuous: bool,
    /// The client's own pointer position, if it has sent one.
    pointer: Option<(u32, u32)>,
    /// The client moved its pointer since the last update it was sent.
    pointer_moved: bool,
}

fn apply_client_msg<W: Write>(
    msg: ClientMsg,
    st: &mut ClientState,
    s: &mut W,
) -> std::io::Result<()> {
    match msg {
        ClientMsg::SetPixelFormat(pf) => {
            let requested = PixelFormat::parse(&pf);
            if requested.is_supported() {
                st.fmt = requested;
            } else {
                // End the session rather than carry on in our own format.
                // Nothing tells the client its request was refused, so it
                // reads every later rectangle at the pixel size it set;
                // pixels of any other size run past the rectangle and are
                // parsed as server messages — ones the guest wrote, since
                // the pixels are its own. Warn, because from the client's
                // side this looks like the session simply dropping.
                tracing::warn!(
                    bpp = requested.bits_per_pixel,
                    true_colour = requested.true_colour,
                    "vnc client asked for an unsupported pixel format; \
                     closing the session"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unsupported pixel format",
                ));
            }
        }
        ClientMsg::SetEncodings(listed) => {
            st.supports_resize = listed.contains(&ENCODING_DESKTOP_SIZE);
            st.supports_cursor = listed.contains(&ENCODING_CURSOR);
            // Raw is implicit for ordinary clients, so only a client that
            // asked for the pointer and for no real encoding is pixel-free.
            st.wants_pixels = listed.iter().any(|e| *e >= 0) || !st.supports_cursor;
            if listed.contains(&ENCODING_CONTINUOUS_UPDATES) {
                // Tells the client the extension is available.
                s.write_all(&[MSG_END_OF_CONTINUOUS_UPDATES])?;
            }
        }
        ClientMsg::UpdateRequest { incremental } => {
            // A full request outranks a pending incremental one.
            st.pending = Some(st.pending.unwrap_or(true) && incremental);
        }
        ClientMsg::ContinuousUpdates { enable } => {
            st.continuous = enable;
            if !enable {
                s.write_all(&[MSG_END_OF_CONTINUOUS_UPDATES])?;
            }
        }
        ClientMsg::Pointer { x, y } => {
            if st.pointer != Some((x, y)) {
                st.pointer = Some((x, y));
                st.pointer_moved = true;
            }
        }
    }
    Ok(())
}

/// Parse client messages until the connection ends. Keyboard and pointer
/// events go straight into the guest; the rest goes to the update loop.
fn read_client_messages<R: Read>(
    s: &mut R,
    input: Option<super::input::VncInput>,
    size: Arc<(AtomicU32, AtomicU32)>,
    tx: SyncSender<ClientMsg>,
) -> std::io::Result<()> {
    let mut last_button_mask = 0u8;
    loop {
        let mut kind = [0u8; 1];
        if s.read_exact(&mut kind).is_err() {
            return Ok(()); // client hung up
        }
        match kind[0] {
            0 => {
                // SetPixelFormat: 3 bytes padding + 16 byte PixelFormat
                let mut rest = [0u8; 19];
                s.read_exact(&mut rest)?;
                let mut pf = [0u8; 16];
                pf.copy_from_slice(&rest[3..19]);
                if tx.send(ClientMsg::SetPixelFormat(pf)).is_err() {
                    return Ok(());
                }
            }
            2 => {
                // SetEncodings: 1 byte padding + u16 count + count * i32
                let mut head = [0u8; 3];
                s.read_exact(&mut head)?;
                let count = u16::from_be_bytes([head[1], head[2]]) as usize;
                let mut encodings = vec![0u8; count * 4];
                s.read_exact(&mut encodings)?;
                let (encodings, _) = encodings.as_chunks::<4>();
                let listed: Vec<i32> = encodings.iter().map(|c| i32::from_be_bytes(*c)).collect();
                if tx.send(ClientMsg::SetEncodings(listed)).is_err() {
                    return Ok(());
                }
            }
            3 => {
                // FramebufferUpdateRequest: incremental + x,y,w,h
                let mut req = [0u8; 9];
                s.read_exact(&mut req)?;
                let incremental = req[0] != 0;
                if tx.send(ClientMsg::UpdateRequest { incremental }).is_err() {
                    return Ok(());
                }
            }
            MSG_ENABLE_CONTINUOUS_UPDATES => {
                // EnableContinuousUpdates: enable flag + x,y,w,h
                let mut req = [0u8; 9];
                s.read_exact(&mut req)?;
                let enable = req[0] != 0;
                if tx.send(ClientMsg::ContinuousUpdates { enable }).is_err() {
                    return Ok(());
                }
            }
            4 => {
                // KeyEvent: down-flag, 2 bytes padding, u32 keysym.
                let mut buf = [0u8; 7];
                s.read_exact(&mut buf)?;
                if let Some(ref input) = input {
                    let down = buf[0] != 0;
                    let keysym = u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]]);
                    match super::input::keysym_to_evdev(keysym) {
                        Some(code) => {
                            input
                                .keyboard
                                .push(&[(super::input::EV_KEY, code, down as u32)])
                        }
                        None => tracing::debug!(keysym, "vnc keysym with no evdev mapping"),
                    }
                }
            }
            5 => {
                // PointerEvent: button mask, u16 x, u16 y.
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf)?;
                if let Some(ref input) = input {
                    let mask = buf[0];
                    let x = u16::from_be_bytes([buf[1], buf[2]]) as u32;
                    let y = u16::from_be_bytes([buf[3], buf[4]]) as u32;
                    let width = size.0.load(Ordering::Relaxed);
                    let height = size.1.load(Ordering::Relaxed);
                    if tx.send(ClientMsg::Pointer { x, y }).is_err() {
                        return Ok(());
                    }
                    // Absolute axes use a fixed virtual range; scale from the
                    // framebuffer size the client is looking at so a guest
                    // mode change never needs new absinfo.
                    let scale = |v: u32, span: u32| -> u32 {
                        let span = span.max(2);
                        (v.min(span - 1) * super::input::ABS_RANGE) / (span - 1)
                    };
                    let mut batch: Vec<(u16, u16, u32)> = vec![
                        (super::input::EV_ABS, 0, scale(x, width)),
                        (super::input::EV_ABS, 1, scale(y, height)),
                    ];

                    // RFB buttons: bit 0 = left, 1 = middle, 2 = right;
                    // bits 3/4 are wheel up/down, sent as press+release per
                    // notch, so only the rising edge scrolls.
                    let changed = mask ^ last_button_mask;
                    for (bit, code) in [
                        (0u8, super::input::BTN_LEFT),
                        (1, super::input::BTN_MIDDLE),
                        (2, super::input::BTN_RIGHT),
                    ] {
                        if changed & (1 << bit) != 0 {
                            let down = mask & (1 << bit) != 0;
                            batch.push((super::input::EV_KEY, code, down as u32));
                        }
                    }
                    if changed & mask & (1 << 3) != 0 {
                        batch.push((super::input::EV_REL, super::input::REL_WHEEL, 1));
                    }
                    if changed & mask & (1 << 4) != 0 {
                        batch.push((super::input::EV_REL, super::input::REL_WHEEL, -1i32 as u32));
                    }
                    last_button_mask = mask;

                    input.pointer.push(&batch);
                }
            }
            6 => {
                // ClientCutText: 3 padding + i32 length + text.
                //
                // 🔴 That length is SIGNED. A negative value means the
                // extended-clipboard extension and the payload is |len| bytes.
                // Reading it as unsigned turned -28 into ~4.29 billion, which
                // tripped the size guard and ended the session -- and a viewer
                // announces its clipboard as soon as it takes focus, so the
                // desktop froze a second or two after being touched.
                let mut head = [0u8; 7];
                s.read_exact(&mut head)?;
                let len = i32::from_be_bytes([head[3], head[4], head[5], head[6]]).unsigned_abs()
                    as usize;
                // Discard in bounded chunks. The clipboard is not used here, so
                // neither a huge paste nor an extension we do not implement
                // should cost unbounded memory -- or, far worse, the session.
                let mut remaining = len;
                let mut sink = [0u8; 8192];
                while remaining > 0 {
                    let take = remaining.min(sink.len());
                    s.read_exact(&mut sink[..take])?;
                    remaining -= take;
                }
            }
            251 => {
                // SetDesktopSize: the client asking us to change the guest's
                // resolution. The guest owns its mode, so this is consumed and
                // ignored -- but it must never end the session. A viewer sends
                // it as soon as it shrinks its window to fit the monitor, and
                // dropping the connection there leaves a half-drawn desktop
                // frozen on screen with no hint of why.
                let mut head = [0u8; 7];
                s.read_exact(&mut head)?;
                let screens = head[5] as usize;
                let mut rest = vec![0u8; screens * 16];
                s.read_exact(&mut rest)?;
                tracing::debug!(
                    width = u16::from_be_bytes([head[1], head[2]]),
                    height = u16::from_be_bytes([head[3], head[4]]),
                    "vnc client asked to resize the desktop; the guest owns its mode"
                );
            }
            other => {
                // Nothing else can be skipped safely: without knowing a
                // message's length the stream cannot be resynchronised. Warn
                // rather than debug, because from the client's side this looks
                // like the session simply freezing.
                tracing::warn!(
                    message_type = other,
                    "unknown vnc client message; closing the session"
                );
                return Ok(());
            }
        }
    }
}

fn send_resize<S: Write>(s: &mut S, width: u32, height: u32) -> std::io::Result<()> {
    let mut msg = vec![0u8, 0];
    msg.extend_from_slice(&1u16.to_be_bytes()); // one rectangle
    msg.extend_from_slice(&0u16.to_be_bytes()); // x
    msg.extend_from_slice(&0u16.to_be_bytes()); // y
    msg.extend_from_slice(&(width as u16).to_be_bytes());
    msg.extend_from_slice(&(height as u16).to_be_bytes());
    msg.extend_from_slice(&ENCODING_DESKTOP_SIZE.to_be_bytes());
    s.write_all(&msg)
}

/// One FramebufferUpdate carrying the given already-encoded rectangles.
fn write_update<S: Write>(s: &mut S, rects: &[Vec<u8>]) -> std::io::Result<()> {
    let mut msg = vec![0u8, 0];
    msg.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    for r in rects {
        msg.extend_from_slice(r);
    }
    s.write_all(&msg)
}

fn rect_header(x: u32, y: u32, w: u32, h: u32, encoding: i32) -> Vec<u8> {
    let mut rect = Vec::with_capacity(12);
    rect.extend_from_slice(&(x as u16).to_be_bytes());
    rect.extend_from_slice(&(y as u16).to_be_bytes());
    rect.extend_from_slice(&(w as u16).to_be_bytes());
    rect.extend_from_slice(&(h as u16).to_be_bytes());
    rect.extend_from_slice(&encoding.to_be_bytes());
    rect
}

/// The whole frame as one Raw rectangle.
fn frame_rect(frame: &Frame, bgrx: &[u8], fmt: &PixelFormat) -> Vec<u8> {
    let mut rect = rect_header(0, 0, frame.width, frame.height, ENCODING_RAW);
    rect.extend_from_slice(&encode_pixels(bgrx, fmt));
    rect
}

/// The pointer as a Cursor pseudo-rectangle: the image in the client's pixel
/// format followed by a one-bit-per-pixel mask, hot spot in the position
/// fields. An empty (hidden) pointer is a 0x0 rectangle.
fn cursor_rect(cursor: &Cursor, fmt: &PixelFormat) -> Vec<u8> {
    if !cursor.is_visible() {
        return rect_header(0, 0, 0, 0, ENCODING_CURSOR);
    }
    let (w, h) = (cursor.width as usize, cursor.height as usize);
    let mut rect = rect_header(
        cursor.hot_x,
        cursor.hot_y,
        cursor.width,
        cursor.height,
        ENCODING_CURSOR,
    );
    // The default format is a byte-for-byte pass-through, so the alpha
    // channel survives for clients that can use it; other formats get the
    // mask only.
    rect.extend_from_slice(&encode_pixels(&cursor.bgra, fmt));
    let row_bytes = w.div_ceil(8);
    let mut mask = vec![0u8; row_bytes * h];
    for y in 0..h {
        for x in 0..w {
            if cursor.bgra[(y * w + x) * 4 + 3] >= 0x80 {
                mask[y * row_bytes + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    rect.extend_from_slice(&mask);
    rect
}

/// Draw the pointer into a B,G,R,X frame for a client that cannot draw it
/// itself, straight-alpha blended and clipped to the frame.
fn composite_cursor(bgrx: &mut [u8], width: u32, height: u32, cursor: &Cursor) {
    if !cursor.is_visible() {
        return;
    }
    let (fw, fh) = (width as i64, height as i64);
    let left = cursor.x as i64 - cursor.hot_x as i64;
    let top = cursor.y as i64 - cursor.hot_y as i64;
    for cy in 0..cursor.height as i64 {
        let y = top + cy;
        if y < 0 || y >= fh {
            continue;
        }
        for cx in 0..cursor.width as i64 {
            let x = left + cx;
            if x < 0 || x >= fw {
                continue;
            }
            let src =
                &cursor.bgra[((cy as usize) * cursor.width as usize + cx as usize) * 4..][..4];
            let a = src[3] as u32;
            if a == 0 {
                continue;
            }
            let dst = &mut bgrx[((y as usize) * width as usize + x as usize) * 4..][..4];
            for c in 0..3 {
                dst[c] = ((src[c] as u32 * a + dst[c] as u32 * (255 - a)) / 255) as u8;
            }
        }
    }
}

/// Only the changed tiles since `prev`, as Raw rectangles; empty when the
/// pixels did not change.
fn frame_diff_rects(frame: &Frame, bgrx: &[u8], prev: &[u8], fmt: &PixelFormat) -> Vec<Vec<u8>> {
    const BAND_ROWS: usize = 16;
    const TILE_COLS: usize = 64;
    let width = frame.width as usize;
    let height = frame.height as usize;
    let row = width * 4;

    // Dirty 64x16 tiles, merged horizontally within a band and then
    // vertically across bands. Full-width bands made pointer-sized damage
    // cost ~160 KB per frame at 1280 wide; a tile run costs a few KB.
    struct Rect {
        x: usize,
        y: usize,
        w: usize,
        h: usize,
    }
    let mut rects: Vec<Rect> = Vec::new();
    let mut y = 0;
    while y < height {
        let h = BAND_ROWS.min(height - y);
        let mut x = 0;
        while x < width {
            let w = TILE_COLS.min(width - x);
            let dirty = (y..y + h).any(|r| {
                let a = r * row + x * 4;
                bgrx[a..a + w * 4] != prev[a..a + w * 4]
            });
            if dirty {
                match rects.last_mut() {
                    Some(last) if last.y == y && last.x + last.w == x => last.w += w,
                    _ => rects.push(Rect { x, y, w, h }),
                }
            }
            x += w;
        }
        y += h;
    }
    // Merge a rect with the one directly above it when they span the same
    // columns, so a scrolling window is still one rectangle, not sixteen.
    let mut merged: Vec<Rect> = Vec::new();
    for r in rects {
        match merged
            .iter_mut()
            .rev()
            .find(|m| m.x == r.x && m.w == r.w && m.y + m.h == r.y)
        {
            Some(m) => m.h += r.h,
            None => merged.push(r),
        }
    }

    let mut out = Vec::with_capacity(merged.len());
    let mut pixels = Vec::new();
    for r in merged {
        let mut rect = rect_header(r.x as u32, r.y as u32, r.w as u32, r.h as u32, ENCODING_RAW);
        pixels.clear();
        for line in r.y..r.y + r.h {
            let a = line * row + r.x * 4;
            pixels.extend_from_slice(&bgrx[a..a + r.w * 4]);
        }
        rect.extend_from_slice(&encode_pixels(&pixels, fmt));
        out.push(rect);
    }
    out
}

/// The URL to open in a browser for a server bound to `addr`. A wildcard
/// bind is reported as loopback, because that is the address whoever reads
/// the log can actually open.
pub fn browser_url(addr: std::net::SocketAddr) -> String {
    let ip = addr.ip();
    let host = if ip.is_unspecified() {
        if addr.is_ipv6() {
            "[::1]".to_string()
        } else {
            "127.0.0.1".to_string()
        }
    } else if addr.is_ipv6() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    format!("http://{host}:{}/", addr.port())
}

/// Resolve `SMOLVM_VNC` into a bind address. Accepts a bare port ("5900"), a
/// host:port pair, or a bare host (defaulting to 5900).
pub fn parse_bind_addr(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(port) = raw.parse::<u16>() {
        // Bare port stays on loopback: a desktop framebuffer is not something
        // to expose on every interface because a number was set.
        return Some(format!("127.0.0.1:{port}"));
    }
    // A bare IPv6 address has colons but no port, so it needs brackets too.
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(format!("[{raw}]:5900"));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        return Some(format!("{raw}:5900"));
    }
    if raw.contains(':') {
        return Some(raw.to_string());
    }
    Some(format!("{raw}:5900"))
}

/// Resolve `SMOLVM_VNC_ORIGIN` into the page origins, besides the display's
/// own, that may open its WebSocket: a comma-separated list such as
/// `https://desk.example,http://desk.lan:5900`.
fn parse_allowed_origins(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|origin| origin.trim().trim_end_matches('/'))
        .filter(|origin| !origin.is_empty())
        .filter(|origin| {
            // An origin is scheme://host[:port]. Anything else, `null` and
            // `*` included, would admit pages the operator did not name.
            let valid = origin
                .split_once("://")
                .is_some_and(|(_, authority)| !authority.is_empty() && !authority.contains('/'));
            if !valid {
                tracing::warn!(origin = %origin, "invalid SMOLVM_VNC_ORIGIN entry, skipping");
            }
            valid
        })
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_displays_own_page_may_open_its_websocket() {
        let request = |origin: Option<&str>, host: Option<&str>| HttpRequest {
            path: "/websockify".into(),
            websocket_key: Some("k".into()),
            wants_binary_subprotocol: false,
            origin: origin.map(Into::into),
            host: host.map(Into::into),
        };
        // A native viewer sends no origin.
        assert!(upgrade_allowed(&request(None, Some("127.0.0.1:5900")), &[]));
        // The display's own page.
        assert!(upgrade_allowed(
            &request(Some("http://127.0.0.1:5900"), Some("127.0.0.1:5900")),
            &[]
        ));
        assert!(upgrade_allowed(
            &request(Some("http://localhost:5900"), Some("localhost:5900")),
            &[]
        ));
        assert!(upgrade_allowed(
            &request(Some("http://[::1]:5900"), Some("[::1]:5900")),
            &[]
        ));
        // Another site's page.
        assert!(!upgrade_allowed(
            &request(Some("https://evil.example"), Some("127.0.0.1:5900")),
            &[]
        ));
        assert!(!upgrade_allowed(
            &request(Some("null"), Some("127.0.0.1:5900")),
            &[]
        ));
        // A page whose name was re-pointed at one of this host's addresses,
        // loopback or not.
        assert!(!upgrade_allowed(
            &request(Some("http://evil.example:5900"), Some("evil.example:5900")),
            &[]
        ));
        // Reached over the network by address, its own page is fine.
        assert!(upgrade_allowed(
            &request(Some("http://192.168.1.5:5900"), Some("192.168.1.5:5900")),
            &[]
        ));
        // Reached by name, its own page is indistinguishable from a
        // re-pointed one unless the operator listed that origin.
        let listed = parse_allowed_origins("https://desk.example:5900");
        assert!(!upgrade_allowed(
            &request(Some("https://desk.example:5900"), Some("desk.example:5900")),
            &[]
        ));
        assert!(upgrade_allowed(
            &request(Some("https://desk.example:5900"), Some("desk.example:5900")),
            &listed
        ));
        assert!(!upgrade_allowed(
            &request(Some("http://evil.example:5900"), Some("evil.example:5900")),
            &listed
        ));
    }

    #[test]
    fn allowed_origins_are_a_comma_separated_list_of_origins() {
        assert_eq!(
            parse_allowed_origins(" https://desk.example/ ,http://desk.lan:5900,"),
            ["https://desk.example", "http://desk.lan:5900"]
        );
        // Not origins: listing them must not admit every page.
        assert!(parse_allowed_origins("null, *, desk.example, http://, http://a/b").is_empty());
        assert!(parse_allowed_origins("").is_empty());
    }

    #[test]
    fn bare_port_binds_loopback_only() {
        assert_eq!(parse_bind_addr("5900").as_deref(), Some("127.0.0.1:5900"));
    }

    #[test]
    fn host_port_is_passed_through() {
        assert_eq!(
            parse_bind_addr("0.0.0.0:5901").as_deref(),
            Some("0.0.0.0:5901")
        );
    }

    #[test]
    fn bare_host_gets_the_default_port() {
        assert_eq!(parse_bind_addr("0.0.0.0").as_deref(), Some("0.0.0.0:5900"));
    }

    #[test]
    fn bare_ipv6_host_gets_brackets_and_the_default_port() {
        assert_eq!(parse_bind_addr("::1").as_deref(), Some("[::1]:5900"));
        assert_eq!(parse_bind_addr("[::1]").as_deref(), Some("[::1]:5900"));
        assert_eq!(
            parse_bind_addr("2001:db8::1").as_deref(),
            Some("[2001:db8::1]:5900")
        );
        assert_eq!(parse_bind_addr("[::1]:5901").as_deref(), Some("[::1]:5901"));
    }

    #[test]
    fn blank_means_disabled() {
        assert_eq!(parse_bind_addr(""), None);
        assert_eq!(parse_bind_addr("   "), None);
    }

    #[test]
    fn pixel_format_round_trips() {
        let fmt = PixelFormat::bgrx();
        let mut out = Vec::new();
        fmt.write(&mut out);
        assert_eq!(out.len(), 16);
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&out);
        assert!(PixelFormat::parse(&raw) == fmt);
    }

    #[test]
    fn native_format_encodes_unchanged() {
        let src = vec![0x11, 0x22, 0x33, 0xff];
        let out = encode_pixels(&src, &PixelFormat::bgrx());
        assert_eq!(&*out, &src[..]);
    }

    #[test]
    fn rgbx_client_gets_channels_reordered() {
        // Client wants R at shift 0, B at shift 16 (the mirror of ours).
        let fmt = PixelFormat {
            red_shift: 0,
            blue_shift: 16,
            ..PixelFormat::bgrx()
        };
        // Source memory B,G,R,X = 0x11,0x22,0x33
        let out = encode_pixels(&[0x11, 0x22, 0x33, 0xff], &fmt);
        // px = R<<0 | G<<8 | B<<16 = 0x112233 -> little-endian bytes
        assert_eq!(&*out, &[0x33, 0x22, 0x11, 0x00]);
    }

    /// RGB565, what a viewer set to "thousands of colours" asks for.
    fn rgb565() -> PixelFormat {
        PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            ..PixelFormat::bgrx()
        }
    }

    #[test]
    fn sixteen_bit_client_gets_two_bytes_a_pixel() {
        let fmt = rgb565();
        assert!(fmt.is_supported());
        // Blue + red, then black; the X bytes must not reach the wire.
        let src = [0xff, 0x00, 0xff, 0x03, 0, 0, 0, 0x03];
        assert_eq!(&*encode_pixels(&src, &fmt), &[0x1f, 0xf8, 0, 0]);
        let big_endian = PixelFormat {
            big_endian: true,
            ..fmt
        };
        assert_eq!(&*encode_pixels(&src, &big_endian), &[0xf8, 0x1f, 0, 0]);
    }

    #[test]
    fn eight_bit_client_gets_one_byte_a_pixel() {
        // BGR233, the usual 256-colour layout.
        let fmt = PixelFormat {
            bits_per_pixel: 8,
            depth: 8,
            red_max: 7,
            green_max: 7,
            blue_max: 3,
            red_shift: 0,
            green_shift: 3,
            blue_shift: 6,
            ..PixelFormat::bgrx()
        };
        assert!(fmt.is_supported());
        let out = encode_pixels(&[0xff, 0x00, 0xff, 0x03, 0, 0xff, 0, 0x03], &fmt);
        assert_eq!(&*out, &[0xc7, 0x38]);
    }

    /// Every rectangle must hold exactly the bytes its header and the
    /// client's pixel format announce, whichever builder made it.
    #[test]
    fn rectangles_are_sized_by_the_clients_pixel_format() {
        let fmt = rgb565();
        let frame = Frame {
            buf: vec![3u8; 4 * 2 * 4],
            width: 4,
            height: 2,
            format: display::FORMAT_B8G8R8X8,
            generation: 1,
        };
        assert_eq!(frame_rect(&frame, &frame.buf, &fmt).len(), 12 + 4 * 2 * 2);
        let prev = vec![0u8; frame.buf.len()];
        let diff = frame_diff_rects(&frame, &frame.buf, &prev, &fmt);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].len(), 12 + 4 * 2 * 2);

        let cursor = Cursor {
            width: 4,
            height: 2,
            bgra: vec![0xff; 4 * 2 * 4],
            ..Cursor::default()
        };
        // Pixels, then a one-byte mask row for each of the two rows.
        assert_eq!(cursor_rect(&cursor, &fmt).len(), 12 + 4 * 2 * 2 + 2);
    }

    #[test]
    fn colour_maps_and_undefined_pixel_sizes_are_unsupported() {
        let colour_map = PixelFormat {
            bits_per_pixel: 8,
            true_colour: false,
            ..PixelFormat::bgrx()
        };
        assert!(!colour_map.is_supported());
        let three_bytes = PixelFormat {
            bits_per_pixel: 24,
            ..PixelFormat::bgrx()
        };
        assert!(!three_bytes.is_supported());
    }

    fn request_of(raw: &str) -> Option<HttpRequest> {
        read_request(&mut std::io::Cursor::new(raw.as_bytes().to_vec())).unwrap()
    }

    #[test]
    fn websocket_upgrade_is_recognised() {
        let r = request_of(
            "GET /websockify HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: binary\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.websocket_key.as_deref(), Some("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(r.wants_binary_subprotocol);
    }

    #[test]
    fn a_key_without_an_upgrade_is_not_a_websocket() {
        // Otherwise a plain GET carrying a stray header would be handed to
        // the frame decoder, which would then read HTML as frame bytes.
        let r = request_of("GET / HTTP/1.1\r\nSec-WebSocket-Key: abc\r\n\r\n").unwrap();
        assert!(r.websocket_key.is_none());
    }

    #[test]
    fn header_names_are_case_insensitive() {
        let r = request_of("GET / HTTP/1.1\r\nUPGRADE: WebSocket\r\nSEC-WEBSOCKET-KEY: k\r\n\r\n")
            .unwrap();
        assert_eq!(r.websocket_key.as_deref(), Some("k"));
    }

    #[test]
    fn query_strings_do_not_change_the_route() {
        assert_eq!(
            request_of("GET /?scale=1 HTTP/1.1\r\n\r\n").unwrap().path,
            "/"
        );
    }

    #[test]
    fn non_get_methods_are_refused() {
        assert!(request_of("POST / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn a_truncated_head_is_not_a_request() {
        assert!(request_of("GET / HTTP/1.1\r\nHost: x\r\n").is_none());
    }

    #[test]
    fn an_endless_head_is_bounded() {
        // A client that never sends the blank line must not grow the buffer
        // without limit.
        let mut raw = String::from("GET / HTTP/1.1\r\n");
        while raw.len() < 16 << 10 {
            raw.push_str("X-Pad: filler\r\n");
        }
        assert!(request_of(&raw).is_none());
    }

    #[test]
    fn responses_carry_a_length_and_close() {
        let mut out = Vec::new();
        respond(&mut out, "200 OK", "text/plain", b"hi").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.ends_with("\r\n\r\nhi"));
    }

    #[test]
    fn wildcard_bind_is_advertised_as_loopback() {
        assert_eq!(
            browser_url("0.0.0.0:5900".parse().unwrap()),
            "http://127.0.0.1:5900/"
        );
    }

    #[test]
    fn a_concrete_address_is_kept() {
        assert_eq!(
            browser_url("192.168.1.5:5901".parse().unwrap()),
            "http://192.168.1.5:5901/"
        );
    }

    #[test]
    fn ipv6_hosts_are_bracketed() {
        assert_eq!(
            browser_url("[::]:5900".parse().unwrap()),
            "http://[::1]:5900/"
        );
    }

    #[test]
    fn the_embedded_client_is_a_whole_document() {
        // A truncated or mis-pathed asset would only show up as a blank page
        // in a browser, long after the build went green.
        assert!(CLIENT_HTML.starts_with("<!doctype html>"));
        assert!(CLIENT_HTML.contains("/websockify"));
        assert!(CLIENT_HTML.contains("/video"));
        assert!(CLIENT_HTML.contains("VideoDecoder"));
        assert!(CLIENT_HTML.trim_end().ends_with("</html>"));
    }

    // --- end to end over a real socket ----------------------------------
    //
    // These drive the listener the way a client does, so the sniffer, the
    // HTTP layer, the frame codec and the RFB code are exercised together
    // rather than each in isolation.

    const TEST_W: u32 = 64;
    const TEST_H: u32 = 32;

    fn serve_a_test_desktop() -> std::net::SocketAddr {
        let fb = Arc::new(display::DisplayFramebuffer::with_presented_frame(
            TEST_W,
            TEST_H,
            [9, 8, 7, 255],
        ));
        serve("127.0.0.1:0", fb, None).unwrap()
    }

    fn connect(addr: std::net::SocketAddr) -> TcpStream {
        let s = TcpStream::connect(addr).unwrap();
        // Never let a protocol bug turn into a hung test run.
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s
    }

    /// Run a client-side RFB 3.8 session and pull one full-frame update.
    /// Returns the pixel bytes of the rectangle received.
    fn drive_rfb_session<S: Read + Write>(s: &mut S) -> Vec<u8> {
        let mut version = [0u8; 12];
        s.read_exact(&mut version).unwrap();
        assert_eq!(&version, RFB_VERSION);
        s.write_all(RFB_VERSION).unwrap();

        let mut offered = [0u8; 1];
        s.read_exact(&mut offered).unwrap();
        let mut types = vec![0u8; offered[0] as usize];
        s.read_exact(&mut types).unwrap();
        assert!(types.contains(&SECURITY_NONE));
        s.write_all(&[SECURITY_NONE]).unwrap();

        let mut result = [0u8; 4];
        s.read_exact(&mut result).unwrap();
        assert_eq!(u32::from_be_bytes(result), 0, "security handshake rejected");

        s.write_all(&[1]).unwrap(); // ClientInit: shared

        let mut init = [0u8; 24];
        s.read_exact(&mut init).unwrap();
        assert_eq!(u16::from_be_bytes([init[0], init[1]]) as u32, TEST_W);
        assert_eq!(u16::from_be_bytes([init[2], init[3]]) as u32, TEST_H);
        let name_len = u32::from_be_bytes(init[20..24].try_into().unwrap()) as usize;
        let mut name = vec![0u8; name_len];
        s.read_exact(&mut name).unwrap();

        // FramebufferUpdateRequest, non-incremental so we get pixels now.
        let mut req = vec![3u8, 0];
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&(TEST_W as u16).to_be_bytes());
        req.extend_from_slice(&(TEST_H as u16).to_be_bytes());
        s.write_all(&req).unwrap();

        let mut head = [0u8; 4];
        s.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 0, "expected a FramebufferUpdate");
        assert_eq!(u16::from_be_bytes([head[2], head[3]]), 1, "one rectangle");

        let mut rect = [0u8; 12];
        s.read_exact(&mut rect).unwrap();
        let w = u16::from_be_bytes([rect[4], rect[5]]) as usize;
        let h = u16::from_be_bytes([rect[6], rect[7]]) as usize;
        assert_eq!(
            i32::from_be_bytes(rect[8..12].try_into().unwrap()),
            ENCODING_RAW
        );

        let mut pixels = vec![0u8; w * h * 4];
        s.read_exact(&mut pixels).unwrap();
        pixels
    }

    #[test]
    fn a_native_viewer_still_gets_a_plain_rfb_session() {
        // The back-compat guarantee: adding HTTP to this port must not
        // disturb a client that opens with silence and waits to be greeted.
        let mut s = connect(serve_a_test_desktop());
        let pixels = drive_rfb_session(&mut s);
        assert_eq!(pixels.len(), (TEST_W * TEST_H * 4) as usize);
        assert_eq!(&pixels[..4], &[9, 8, 7, 255]);
    }

    #[test]
    fn an_idle_incremental_request_returns_promptly_so_input_is_not_starved() {
        // A session is one loop: read a message, act on it, repeat. While it
        // is parked in `wait_for_frame` nothing is reading the socket, so a
        // keystroke arriving mid-wait is not seen until the wait ends — and a
        // still screen is exactly what runs the wait to its full length.
        // Bounding the wait is therefore what keeps typing responsive, so
        // assert the bound rather than the constant.
        let mut s = connect(serve_a_test_desktop());
        drive_rfb_session(&mut s); // consume the first, full-frame update

        // Nothing has changed since, so this request exercises the wait path.
        let mut req = vec![3u8, 1]; // incremental
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&(TEST_W as u16).to_be_bytes());
        req.extend_from_slice(&(TEST_H as u16).to_be_bytes());

        let started = std::time::Instant::now();
        s.write_all(&req).unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).unwrap();
        let waited = started.elapsed();

        assert_eq!(head[0], 0, "expected a FramebufferUpdate");
        assert!(
            waited < Duration::from_millis(500),
            "an idle incremental request took {waited:?}; input would stall for \
             that long behind it"
        );
    }

    #[test]
    fn a_browser_is_served_the_embedded_client() {
        let mut s = connect(serve_a_test_desktop());
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut page = Vec::new();
        s.read_to_end(&mut page).unwrap();
        let page = String::from_utf8_lossy(&page);
        assert!(page.starts_with("HTTP/1.1 200 OK"), "got: {page:.60}");
        assert!(page.contains("<!doctype html>"));
    }

    #[test]
    fn an_unknown_path_is_a_404() {
        let mut s = connect(serve_a_test_desktop());
        s.write_all(b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).unwrap();
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn video_upgrade_without_a_prestarted_helper_is_503() {
        // Encoded video is optional. A page receiving this response starts
        // Raw RFB on its already-established input/display connection.
        assert!(std::env::var_os("SMOLVM_VIDEO_SOCKET").is_none());
        let mut s = connect(serve_a_test_desktop());
        s.write_all(
            b"GET /video HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .unwrap();
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).unwrap();
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 503"));
    }

    /// The client half of a WebSocket: masks what it writes, unmasks what it
    /// reads. Only as much of RFC 6455 as our server speaks.
    struct ClientWs(TcpStream, Vec<u8>, usize);

    impl Write for ClientWs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mask = [0x37u8, 0xfa, 0x21, 0x3d];
            let mut frame = vec![0x82]; // FIN + binary
            match buf.len() {
                n if n < 126 => frame.push(0x80 | n as u8),
                n => {
                    frame.push(0x80 | 126);
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                }
            }
            frame.extend_from_slice(&mask);
            frame.extend(buf.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
            self.0.write_all(&frame)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    impl Read for ClientWs {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            while self.2 >= self.1.len() {
                let mut head = [0u8; 2];
                self.0.read_exact(&mut head)?;
                let len = match head[1] & 0x7f {
                    126 => {
                        let mut e = [0u8; 2];
                        self.0.read_exact(&mut e)?;
                        u16::from_be_bytes(e) as usize
                    }
                    127 => {
                        let mut e = [0u8; 8];
                        self.0.read_exact(&mut e)?;
                        u64::from_be_bytes(e) as usize
                    }
                    n => n as usize,
                };
                // Server frames are never masked, so the payload is literal.
                let mut payload = vec![0u8; len];
                self.0.read_exact(&mut payload)?;
                self.1 = payload;
                self.2 = 0;
            }
            let n = (self.1.len() - self.2).min(buf.len());
            buf[..n].copy_from_slice(&self.1[self.2..self.2 + n]);
            self.2 += n;
            Ok(n)
        }
    }

    /// Clipboard announcements must not end the session, in either form.
    ///
    /// Regression: the ClientCutText length is signed, and a negative value
    /// means the extended-clipboard extension. Parsed as unsigned it became
    /// ~4.29 billion, tripped the size guard and closed the connection —
    /// which looked like the desktop freezing seconds after a viewer touched
    /// it, because TigerVNC announces its clipboard on focus.
    #[test]
    fn a_clipboard_announcement_does_not_end_the_session() {
        for (label, len) in [("normal", 5i32), ("extended", -28i32)] {
            let addr = serve_a_test_desktop();
            let mut s = connect(addr);
            let _ = drive_rfb_session(&mut s);

            let mut msg = vec![6u8, 0, 0, 0];
            msg.extend_from_slice(&len.to_be_bytes());
            msg.extend_from_slice(&vec![b'x'; len.unsigned_abs() as usize]);
            s.write_all(&msg).unwrap();

            let mut req = vec![3u8, 0];
            req.extend_from_slice(&0u16.to_be_bytes());
            req.extend_from_slice(&0u16.to_be_bytes());
            req.extend_from_slice(&(TEST_W as u16).to_be_bytes());
            req.extend_from_slice(&(TEST_H as u16).to_be_bytes());
            s.write_all(&req).unwrap();
            let mut head = [0u8; 4];
            s.read_exact(&mut head)
                .unwrap_or_else(|e| panic!("{label} clipboard ended the session ({e})"));
            assert_eq!(head[0], 0, "{label}: expected a FramebufferUpdate");
        }
    }

    /// A client asking to resize the desktop must not end the session.
    ///
    /// Regression: TigerVNC shrinks its window to fit the monitor as soon as it
    /// connects, and with RemoteResize on that sends SetDesktopSize. The server
    /// used to close on any unrecognised message, so the viewer was left with a
    /// half-drawn desktop that never updated again and swallowed all input.
    #[test]
    fn a_desktop_resize_request_does_not_end_the_session() {
        let addr = serve_a_test_desktop();
        let mut s = connect(addr);
        let _ = drive_rfb_session(&mut s); // handshake + first update

        // SetDesktopSize: type, padding, w, h, screen count, padding, 1 screen.
        let mut msg = vec![251u8, 0];
        msg.extend_from_slice(&1024u16.to_be_bytes());
        msg.extend_from_slice(&640u16.to_be_bytes());
        msg.extend_from_slice(&[1, 0]);
        msg.extend_from_slice(&1u32.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&1024u16.to_be_bytes());
        msg.extend_from_slice(&640u16.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        s.write_all(&msg).unwrap();

        // The session must still answer a full update request.
        let mut req = vec![3u8, 0];
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&(TEST_W as u16).to_be_bytes());
        req.extend_from_slice(&(TEST_H as u16).to_be_bytes());
        s.write_all(&req).unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head)
            .expect("server closed after SetDesktopSize instead of ignoring it");
        assert_eq!(head[0], 0, "expected a FramebufferUpdate");
    }

    /// A FramebufferUpdateRequest for the whole test desktop.
    fn update_request(incremental: bool) -> Vec<u8> {
        let mut req = vec![3u8, incremental as u8];
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&(TEST_W as u16).to_be_bytes());
        req.extend_from_slice(&(TEST_H as u16).to_be_bytes());
        req
    }

    fn set_pixel_format(fmt: &PixelFormat) -> Vec<u8> {
        let mut msg = vec![0u8, 0, 0, 0]; // type + padding
        fmt.write(&mut msg);
        msg
    }

    /// A viewer that sets 16-bit colour is sent two bytes a pixel from then
    /// on, and the next server message follows the rectangle directly.
    ///
    /// Regression: the request was logged and ignored, so every rectangle
    /// still carried four bytes a pixel. RFB has no reply to SetPixelFormat
    /// and no pixel size on the wire, so the viewer read half of each
    /// rectangle as pixels and the rest — the guest's own pixels — as server
    /// messages: a guest could hand the viewer a ServerCutText of its choice.
    #[test]
    fn a_sixteen_bit_viewer_stays_in_step_with_the_stream() {
        let mut s = connect(serve_a_test_desktop());
        let _ = drive_rfb_session(&mut s); // handshake + first update

        s.write_all(&set_pixel_format(&rgb565())).unwrap();
        s.write_all(&update_request(false)).unwrap();
        let mut head = [0u8; 16];
        s.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 0, "expected a FramebufferUpdate");
        assert_eq!(u16::from_be_bytes([head[2], head[3]]), 1, "one rectangle");
        assert_eq!(u16::from_be_bytes([head[8], head[9]]) as u32, TEST_W);
        assert_eq!(u16::from_be_bytes([head[10], head[11]]) as u32, TEST_H);
        // What a 16-bit viewer reads for this rectangle, and no more.
        let mut pixels = vec![0u8; (TEST_W * TEST_H * 2) as usize];
        s.read_exact(&mut pixels).unwrap();
        // B,G,R = 9,8,7 in RGB565, little-endian.
        assert_eq!(&pixels[..2], &[0x21, 0x00]);

        // Nothing changed since, so the next thing on the wire must be the
        // empty update answering this request, not leftover pixels.
        s.write_all(&update_request(true)).unwrap();
        let mut next = [0u8; 4];
        s.read_exact(&mut next).unwrap();
        assert_eq!(
            next,
            [0, 0, 0, 0],
            "the viewer lost its place in the stream"
        );
    }

    /// A format we cannot produce must end the session: carrying on in our
    /// own would send the viewer pixels of a size it is not reading.
    #[test]
    fn an_unsupported_pixel_format_ends_the_session() {
        let colour_map = PixelFormat {
            bits_per_pixel: 8,
            true_colour: false,
            ..PixelFormat::bgrx()
        };
        let three_bytes = PixelFormat {
            bits_per_pixel: 24,
            ..PixelFormat::bgrx()
        };
        for (label, fmt) in [("colour map", colour_map), ("24 bpp", three_bytes)] {
            let mut s = connect(serve_a_test_desktop());
            let _ = drive_rfb_session(&mut s); // handshake + first update

            s.write_all(&set_pixel_format(&fmt)).unwrap();
            // The peer may already be gone by the time this is written.
            let _ = s.write_all(&update_request(false));
            let mut head = [0u8; 4];
            assert!(
                s.read_exact(&mut head).is_err(),
                "{label}: the session carried on in a format the viewer did not set"
            );
        }
    }

    #[test]
    fn a_browser_gets_the_same_rfb_session_over_a_websocket() {
        let mut s = connect(serve_a_test_desktop());
        s.write_all(
            b"GET /websockify HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Protocol: binary\r\n\r\n",
        )
        .unwrap();

        // Read exactly the response head, leaving frame bytes in the socket.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut byte).unwrap(), 1, "connection closed early");
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        assert!(
            head.starts_with("HTTP/1.1 101 Switching Protocols"),
            "{head}"
        );
        assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(head.contains("Sec-WebSocket-Protocol: binary"));

        // The identical protocol now runs inside frames.
        let mut ws = ClientWs(s, Vec::new(), 0);
        let pixels = drive_rfb_session(&mut ws);
        assert_eq!(pixels.len(), (TEST_W * TEST_H * 4) as usize);
        assert_eq!(&pixels[..4], &[9, 8, 7, 255]);
    }

    #[test]
    fn a_client_that_floods_requests_without_reading_is_pushed_back() {
        // Each request makes the server write a full frame. A client that
        // never reads soon has the server stuck in that write; the server
        // must then stop reading its requests too, instead of queueing every
        // one it is sent, so the client's own writes stall. Before the queue
        // was bounded the server read them all, holding each in memory.
        let mut s = connect(serve_a_test_desktop());
        drive_rfb_session(&mut s);
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut request = vec![3u8, 0];
        for value in [0u16, 0, TEST_W as u16, TEST_H as u16] {
            request.extend_from_slice(&value.to_be_bytes());
        }
        let batch: Vec<u8> = request.repeat(6554); // ~64 KiB per write
        const LIMIT: usize = 64 << 20;
        let mut written = 0usize;
        let stalled = loop {
            if written >= LIMIT {
                break false;
            }
            match s.write(&batch) {
                Ok(n) => written += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break true
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        };
        assert!(
            stalled,
            "the server kept reading {written} bytes of requests from a client that reads nothing"
        );
    }
}

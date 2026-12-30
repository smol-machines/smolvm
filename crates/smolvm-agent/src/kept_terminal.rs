//! Terminals that outlive the host connection they were opened on.
//!
//! A terminal's program normally dies with its connection. Before a machine
//! moves to another host every connection to it is about to break, so the host
//! asks the agent to keep the terminals open at that moment
//! (`AgentRequest::KeepTerminals`). Such a terminal waits here once its
//! connection is gone, its program still running, and the next plain shell
//! opened in the same place by the same user is handed it instead of a new one.
//! It stays kept from then on, and ends when its program exits.

use crate::pty::PtyMaster;
use crate::{process, send_response, PtyEnd, ReadWrite, WireStream};
use smolvm_protocol::AgentResponse;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Recent output replayed to whoever picks the terminal up.
const HISTORY_BYTES: usize = 64 * 1024;

/// How long a shell waits for a terminal whose connection the move is breaking:
/// after a resume the guest takes a moment to learn that its peers are gone.
const BREAKS_WITHIN: Duration = Duration::from_secs(3);

/// Every terminal a connection opened and has not finished with.
static OPEN: Mutex<Vec<Weak<Terminal>>> = Mutex::new(Vec::new());
/// Kept terminals with nobody connected, oldest first.
static WAITING: Mutex<Vec<Arc<Terminal>>> = Mutex::new(Vec::new());

/// Where a terminal runs and as whom: a shell is only handed one like itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    /// The image whose container it runs in, or `None` for the machine itself.
    pub image: bool,
    /// The user the command was started as, as resolved for the launch.
    pub user: Option<String>,
}

/// The next connection to a waiting terminal.
struct Client {
    socket: UnixStream,
    binary: bool,
}

pub(crate) struct Terminal {
    place: Place,
    keep: AtomicBool,
    /// Kept, and still on the connection it had when the move was announced.
    breaking: AtomicBool,
    history: Mutex<VecDeque<u8>>,
    client: Mutex<Option<Client>>,
    wake: (UnixStream, UnixStream),
}

impl Terminal {
    pub(crate) fn open(place: Place) -> io::Result<Arc<Self>> {
        let wake = UnixStream::pair()?;
        wake.0.set_nonblocking(true)?;
        wake.1.set_nonblocking(true)?;
        let terminal = Arc::new(Self {
            place,
            keep: AtomicBool::new(false),
            breaking: AtomicBool::new(false),
            history: Mutex::new(VecDeque::new()),
            client: Mutex::new(None),
            wake,
        });
        let mut open = OPEN.lock();
        open.retain(|entry| entry.strong_count() > 0);
        open.push(Arc::downgrade(&terminal));
        Ok(terminal)
    }

    pub(crate) fn is_kept(&self) -> bool {
        self.keep.load(Ordering::Acquire)
    }

    /// Remember output, dropping the oldest past [`HISTORY_BYTES`].
    pub(crate) fn record(&self, bytes: &[u8]) {
        let bytes = &bytes[bytes.len().saturating_sub(HISTORY_BYTES)..];
        let mut history = self.history.lock();
        let excess = (history.len() + bytes.len()).saturating_sub(HISTORY_BYTES);
        history.drain(..excess);
        history.extend(bytes);
    }

    /// The output to replay. A trimmed history starts at a line, so it cannot
    /// open in the middle of a character or an escape sequence.
    fn replay(&self) -> Vec<u8> {
        let history: Vec<u8> = self.history.lock().iter().copied().collect();
        let start = if history.len() < HISTORY_BYTES {
            0
        } else {
            history
                .iter()
                .position(|b| *b == b'\n')
                .map_or(0, |i| i + 1)
        };
        history[start..].to_vec()
    }

    /// Own the program after its connection closed, serving whoever picks the
    /// terminal up, until the program exits. Returns its exit code.
    pub(crate) fn hold(
        self: &Arc<Self>,
        child: &mut Child,
        pty: &PtyMaster,
        timeout: Option<(Instant, u64)>,
    ) -> i32 {
        loop {
            WAITING.lock().push(self.clone());
            self.breaking.store(false, Ordering::Release);
            let waited = self.wait_for_client(child, pty, timeout.map(|(at, _)| at));
            // Leaving the list and taking a client handed over meanwhile are
            // one step, so a shell is never given a terminal nobody serves.
            let client = {
                let mut waiting = WAITING.lock();
                waiting.retain(|other| !Arc::ptr_eq(self, other));
                self.client.lock().take()
            };
            if let Some(code) = waited {
                if let Some(mut client) = client {
                    let mut wire = client.wire();
                    let _ = send_response(&mut wire, &AgentResponse::Started);
                    let _ = self.send_history(&mut wire);
                    let _ = send_response(
                        &mut wire,
                        &AgentResponse::Exited {
                            exit_code: code,
                            oom: false,
                        },
                    );
                }
                return code;
            }
            let Some(mut client) = client else { continue };
            let mut wire = client.wire();
            if send_response(&mut wire, &AgentResponse::Started).is_err()
                || self.send_history(&mut wire).is_err()
            {
                continue;
            }
            redraw(pty);
            match crate::serve_pty(&mut wire, child, pty, timeout, None, Some(self)) {
                Ok(PtyEnd::Exited(exit_code)) => {
                    let _ = send_response(
                        &mut wire,
                        &AgentResponse::Exited {
                            exit_code,
                            oom: false,
                        },
                    );
                    return exit_code;
                }
                Ok(PtyEnd::Disconnected) => {}
                // The program exited while its last output was being sent, or a
                // malformed frame ended it: either way the wait above reaps it.
                Err(error) => tracing::debug!(%error, "kept terminal connection failed"),
            }
        }
    }

    fn send_history(&self, wire: &mut WireStream<impl Write>) -> io::Result<()> {
        for chunk in self.replay().chunks(crate::IO_BUFFER_SIZE) {
            send_response(
                wire,
                &AgentResponse::Stdout {
                    data: chunk.to_vec(),
                },
            )
            .map_err(|error| io::Error::other(error.to_string()))?;
        }
        Ok(())
    }

    /// Keep reading the program's output, which it would otherwise block on,
    /// until it exits (`Some` exit code) or a client arrives (`None`).
    fn wait_for_client(
        &self,
        child: &mut Child,
        pty: &PtyMaster,
        deadline: Option<Instant>,
    ) -> Option<i32> {
        let exit_signal = process::ExitSignal::open(child);
        let mut buf = [0u8; crate::IO_BUFFER_SIZE];
        let mut pty_open = true;
        loop {
            while pty_open {
                match pty.read(&mut buf) {
                    Ok(0) => pty_open = false,
                    Ok(n) => self.record(&buf[..n]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => pty_open = false,
                }
            }
            match child.try_wait() {
                Ok(Some(status)) => return Some(process::exit_code_from_status(&status)),
                Ok(None) => {}
                Err(_) => return Some(1),
            }
            if deadline.is_some_and(|at| Instant::now() >= at) {
                process::kill_child_tree(child);
                let _ = child.wait();
                return Some(124);
            }
            if self.client.lock().is_some() {
                let _ = (&self.wake.0).read(&mut buf);
                return None;
            }
            let mut fds = [
                (if pty_open { pty.as_raw_fd() } else { -1 }),
                exit_signal.raw_fd().unwrap_or(-1),
                self.wake.0.as_raw_fd(),
            ]
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // SAFETY: a valid array of three pollfds this frame owns.
            unsafe { libc::poll(fds.as_mut_ptr(), 3, exit_signal.poll_timeout_ms(deadline)) };
        }
    }
}

impl Client {
    fn wire(&mut self) -> WireStream<'_, UnixStream> {
        let mut wire = WireStream::new(&mut self.socket);
        wire.binary = self.binary;
        wire
    }
}

/// Have a full-screen program draw itself again: it does so when its window
/// changes size, and the new window may be exactly as large as the old one.
fn redraw(pty: &PtyMaster) {
    let Ok((cols, rows)) = pty.window_size() else {
        return;
    };
    if cols > 1 && pty.set_window_size(cols - 1, rows).is_ok() {
        std::thread::sleep(Duration::from_millis(50));
        let _ = pty.set_window_size(cols, rows);
    }
}

/// Set whether the terminals open now outlive their connections. Returns how
/// many there are.
pub(crate) fn keep_open(keep: bool) -> usize {
    let open: Vec<_> = OPEN.lock().iter().filter_map(Weak::upgrade).collect();
    for terminal in &open {
        terminal.keep.store(keep, Ordering::Release);
        terminal.breaking.store(keep, Ordering::Release);
    }
    open.len()
}

/// Wait for a terminal in `place` that is about to lose its connection to do so.
fn await_breaking(place: &Place) {
    let deadline = Instant::now() + BREAKS_WITHIN;
    let breaking = || {
        OPEN.lock()
            .iter()
            .filter_map(Weak::upgrade)
            .any(|t| &t.place == place && t.breaking.load(Ordering::Acquire))
    };
    while breaking() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether `command` asks for just a shell, the only thing handed a terminal
/// someone left open.
fn is_plain_shell(command: &[String]) -> bool {
    matches!(command, [shell] if matches!(shell.as_str(), "/bin/sh" | "sh" | "/bin/bash" | "bash"))
}

/// Hand `stream` a terminal waiting in `place`, if `command` is a plain shell
/// and there is one, and serve it until either end closes. `false` leaves
/// `stream` untouched for a new shell.
pub(crate) fn pick_up(
    stream: &mut WireStream<impl ReadWrite>,
    command: &[String],
    place: &Place,
) -> io::Result<bool> {
    if !is_plain_shell(command) {
        return Ok(false);
    }
    await_breaking(place);
    let (ours, theirs) = {
        let mut waiting = WAITING.lock();
        let Some(index) = waiting.iter().position(|t| &t.place == place) else {
            return Ok(false);
        };
        let (ours, theirs) = UnixStream::pair()?;
        let terminal = waiting.remove(index);
        *terminal.client.lock() = Some(Client {
            socket: ours,
            binary: stream.binary,
        });
        (terminal, theirs)
    };
    let _ = (&ours.wake.1).write(&[1]);
    drop(ours);
    tracing::info!("shell picked up a terminal left open");
    crate::relay::relay_half_close(WireStream::new(&mut *stream.inner), theirs)?;
    Ok(true)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use smolvm_protocol::AgentRequest;

    struct Host(UnixStream);
    impl Host {
        fn next(&mut self) -> AgentResponse {
            let mut header = [0; 4];
            self.0.read_exact(&mut header).unwrap();
            let mut body = vec![0; u32::from_be_bytes(header) as usize];
            self.0.read_exact(&mut body).unwrap();
            serde_json::from_slice(&body).unwrap()
        }
        /// Read output until it holds `text`, and return all of it.
        fn until(&mut self, text: &str) -> String {
            let mut seen = String::new();
            while !seen.contains(text) {
                match self.next() {
                    AgentResponse::Started => {}
                    AgentResponse::Stdout { data } => seen += &String::from_utf8_lossy(&data),
                    other => panic!("{other:?} before {text:?}, after {seen:?}"),
                }
            }
            seen
        }
        fn exit(&mut self) -> i32 {
            loop {
                match self.next() {
                    AgentResponse::Exited { exit_code, .. } => return exit_code,
                    AgentResponse::Started | AgentResponse::Stdout { .. } => {}
                    other => panic!("{other:?}"),
                }
            }
        }
        fn send(&mut self, request: AgentRequest) {
            let frame = smolvm_protocol::encode_message(&request).unwrap();
            self.0.write_all(&frame).unwrap();
        }
        fn enter(&mut self, line: &str) {
            self.send(AgentRequest::Stdin {
                data: format!("{line}\n").into_bytes(),
            });
        }
    }

    fn pair() -> (UnixStream, Host) {
        let (agent, host) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        (agent, Host(host))
    }

    fn place(user: &str) -> Place {
        Place {
            image: false,
            user: Some(user.into()),
        }
    }

    /// Run `script` in a terminal at `place`, its host connection returned.
    fn open(place: Place, script: &str) -> (Arc<Terminal>, Host, std::thread::JoinHandle<i32>) {
        let (mut agent, host) = pair();
        let terminal = Terminal::open(place).unwrap();
        let (owned, script) = (terminal.clone(), script.to_string());
        let run = std::thread::spawn(move || {
            let command = ["sh".to_string(), "-c".to_string(), script];
            let (mut child, pty) =
                crate::spawn_direct_interactive_command(&command, &[], None, true).unwrap();
            crate::run_interactive_loop_pty_controlled(
                &mut WireStream::new(&mut agent),
                &mut child,
                pty.unwrap(),
                None,
                None,
                Some(&owned),
            )
            .unwrap()
        });
        (terminal, host, run)
    }

    /// Open a shell at `place`, waiting for the terminal left there.
    fn shell(place: Place) -> Host {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !WAITING.lock().iter().any(|t| t.place == place) {
            assert!(Instant::now() < deadline, "no terminal waits at {place:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (mut agent, host) = pair();
        std::thread::spawn(move || {
            let mut wire = WireStream::new(&mut agent);
            assert!(pick_up(&mut wire, &["/bin/sh".into()], &place).unwrap_or(true));
        });
        host
    }

    /// [`keep_open`] reaches every terminal open in the process.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    const ASK: &str = "echo pid $$; while read x; do echo got $x; [ $x = end ] && exit 7; done";

    #[test]
    fn a_kept_terminal_carries_on_with_the_next_shells() {
        let _alone = ONE_AT_A_TIME.lock();
        let (terminal, mut host, run) = open(place("carries"), ASK);
        let pid = host.until("\r\n");
        host.enter("one");
        host.until("got one");
        assert!(keep_open(true) >= 1);
        assert!(terminal.is_kept());
        drop(host);

        let mut host = shell(place("carries"));
        let seen = host.until("got one");
        assert!(seen.starts_with(&pid), "{seen:?} is not the same program");
        host.enter("two");
        host.until("got two");
        drop(host);

        // Kept from the first pick-up on, with no further asking.
        let mut host = shell(place("carries"));
        host.until("got two");
        host.enter("end");
        assert_eq!(host.exit(), 7);
        assert_eq!(run.join().unwrap(), 7);
        assert!(!WAITING.lock().iter().any(|t| t.place == place("carries")));
    }

    #[test]
    fn a_shell_that_beats_the_broken_connection_still_gets_the_terminal() {
        let _alone = ONE_AT_A_TIME.lock();
        let (terminal, mut host, run) = open(place("early"), ASK);
        let pid = host.until("\r\n");
        terminal.keep.store(true, Ordering::Release);
        terminal.breaking.store(true, Ordering::Release);
        let (mut agent, mut next) = pair();
        std::thread::spawn(move || {
            let mut wire = WireStream::new(&mut agent);
            let _ = pick_up(&mut wire, &["/bin/sh".into()], &place("early"));
        });
        std::thread::sleep(Duration::from_millis(200));
        drop(host);
        assert!(next.until("\r\n").starts_with(&pid));
        next.enter("end");
        assert_eq!(next.exit(), 7);
        run.join().unwrap();
    }

    #[test]
    fn a_terminal_not_kept_ends_with_its_connection() {
        let _alone = ONE_AT_A_TIME.lock();
        let (terminal, mut host, run) = open(place("ends"), ASK);
        host.until("pid");
        terminal.keep.store(false, Ordering::Release);
        drop(host);
        assert_ne!(run.join().unwrap(), 7);
    }

    #[test]
    fn only_a_plain_shell_of_the_same_user_is_handed_a_terminal() {
        let _alone = ONE_AT_A_TIME.lock();
        let (terminal, mut host, run) = open(place("mine"), ASK);
        host.until("pid");
        terminal.keep.store(true, Ordering::Release);
        drop(host);
        let mut kept = shell(place("mine"));
        kept.until("pid");
        drop(kept);
        let mut last = shell(place("mine"));
        last.until("pid");
        // Taken: a second shell gets one of its own.
        let (mut agent, _host) = pair();
        let mut wire = WireStream::new(&mut agent);
        assert!(!pick_up(&mut wire, &["/bin/sh".into()], &place("mine")).unwrap());
        assert!(!pick_up(&mut wire, &["/bin/sh".into()], &place("other")).unwrap());
        assert!(!pick_up(&mut wire, &["top".into()], &place("mine")).unwrap());
        assert!(!is_plain_shell(&["sh".into(), "-c".into(), "id".into()]));
        last.enter("end");
        assert_eq!(last.exit(), 7);
        run.join().unwrap();
    }

    #[test]
    fn output_printed_with_nobody_connected_is_replayed_and_bounded() {
        let _alone = ONE_AT_A_TIME.lock();
        let script = "read x; i=0; while [ $i -lt 20000 ]; do echo line $i; i=$((i+1)); done; \
                      echo finished; read x; exit 3";
        let (terminal, mut host, run) = open(place("busy"), script);
        terminal.keep.store(true, Ordering::Release);
        host.enter("go");
        host.until("line 5");
        drop(host);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !String::from_utf8_lossy(&terminal.replay()).contains("finished") {
            assert!(Instant::now() < deadline, "the program stalled unread");
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut host = shell(place("busy"));
        let seen = host.until("finished");
        assert!(seen.len() <= HISTORY_BYTES && seen.starts_with("line "));
        host.enter("");
        assert_eq!(host.exit(), 3);
        run.join().unwrap();
    }
}

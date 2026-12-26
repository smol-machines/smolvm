//! Interactive exec sessions: commands driven through stdin, resize and
//! streamed output, on a dedicated agent connection.
//!
//! [`super::runtime::EmbeddedRuntime::exec_with_options`] and its streaming
//! kin run a command to completion with, at most, one blob of stdin known up
//! front. An embedded host that drives a shell, a REPL or a test runner needs
//! the command to stay open while it writes input as it goes and reads output
//! as it arrives — the same shape the guest agent has always served a
//! terminal, and the one the serve API's exec sessions give a remote client.
//!
//! [`ExecSession`] is that shape for in-process embedders. It is plumbing
//! only: the command travels as the interactive `VmExec`/`Run` request the
//! agent already serves, over its own connection, with stdin frames, resize
//! frames and streamed output. Nothing about the guest protocol changes.
//!
//! Output is delivered through a bounded queue: a command may run at most
//! [`OUTPUT_WINDOW_BYTES`] ahead of the bytes its reader has taken, past which
//! the session stops reading the agent's output and the command's own writes
//! block, exactly as they would behind a slow pipe reader. Nothing is
//! dropped. A session nobody drains is ended by [`ExecSession::kill`] or by
//! dropping every handle, which disconnects it and the agent kills the
//! command.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

use super::inflight::Operation;
use crate::agent::{
    interactive_input, ExecEvent, InteractiveInput, InteractiveInputReceiver,
    InteractiveInputSender, InteractiveOutput,
};
use crate::{Error, Result};

/// Output a session holds for its reader before the command is held back.
/// Mirrors the serve API's exec-session output window.
const OUTPUT_WINDOW_BYTES: usize = 8 * 1024 * 1024;

/// Input events that may wait for the command to take them, as in the serve
/// API's exec sessions.
const SESSION_INPUT_EVENTS: usize = 64;

/// Longest a writer waits between looks for room in a full input channel,
/// and so the longest a kill takes to release it.
const INPUT_ROOM_POLL: Duration = Duration::from_millis(20);

/// A session's command, driven by whoever opened it: the input receiver goes
/// to the runner, `on_started` runs once the agent has spawned the command,
/// and each chunk of output reaches `on_output`. Returns when the command
/// exits (its exit code), its connection ends, or its input side is killed.
pub(crate) type SessionRunner = Box<
    dyn FnOnce(
            InteractiveInputReceiver,
            Box<dyn FnOnce() + Send>,
            Box<dyn FnMut(InteractiveOutput) + Send>,
        ) -> Result<i32>
        + Send,
>;

/// How to start one interactive session; see
/// [`EmbeddedRuntime::exec_session_open`](super::EmbeddedRuntime::exec_session_open).
///
/// The machine's own environment, working directory and user are layered
/// under these exactly as for a plain exec, so a session in a machine made
/// with `user = "1000:1000"` runs as that user unless it names another.
#[derive(Debug, Clone, Default)]
pub struct ExecSessionOptions {
    /// Extra environment variables.
    pub env: Vec<(String, String)>,
    /// Working directory for the command; the machine's when `None`.
    pub workdir: Option<String>,
    /// Run the command as this user: a name from the image or a numeric
    /// `uid[:gid]`. Image machines only, as for a plain exec.
    pub user: Option<String>,
    /// Kill the command after this long; it then exits 124.
    pub timeout: Option<Duration>,
    /// Run the command on a PTY, as `-it` does: stdin bytes become terminal
    /// input, output is the terminal's, and [`ExecSession::resize`] changes
    /// its size.
    pub tty: bool,
    /// Initial PTY width in character cells when `tty`. Zero means 80.
    pub cols: u16,
    /// Initial PTY height in character cells when `tty`. Zero means 24.
    pub rows: u16,
}

impl ExecSessionOptions {
    /// The terminal size a TTY session opens with, from `cols`/`rows` or the
    /// 80x24 default.
    pub fn terminal_size(&self) -> (u16, u16) {
        (
            if self.cols == 0 { 80 } else { self.cols },
            if self.rows == 0 { 24 } else { self.rows },
        )
    }
}

/// One interactive command: write its stdin, resize its terminal, read its
/// output events until it exits.
///
/// Clones share one session, so an embedder can pump stdin from one thread
/// and drain output from another. Output arrives through
/// [`next_event`](Self::next_event) — one draining reader at a time, events
/// already taken never come back. The session ends when its exit event has
/// been read; [`kill`](Self::kill) ends it early from any handle.
#[derive(Clone)]
pub struct ExecSession {
    shared: Arc<SessionShared>,
}

/// What every handle of a session can reach: its output queue and the
/// command's input. Dropping the last handle closes the queue, which ends
/// the worker thread and, with its connection gone, the agent kills the
/// command — an abandoned session cannot keep a machine busy.
struct SessionShared {
    queue: OutputQueue,
    input: Mutex<Option<InteractiveInputSender>>,
    /// Set by [`ExecSession::kill`]: later stdin writes fail at once instead
    /// of queueing behind a command that is being torn down.
    killed: AtomicBool,
    /// Whether end of input was already sent.
    stdin_closed: AtomicBool,
}

impl Drop for SessionShared {
    fn drop(&mut self) {
        // The reader is gone. Close the output queue, releasing a worker
        // held back behind a full window, and drop the input side: the
        // session's connection then ends and the agent kills the command,
        // so an abandoned session cannot keep a machine busy.
        self.queue.close();
        if let Ok(input) = self.input.get_mut() {
            drop(input.take());
        }
    }
}

impl ExecSession {
    /// Forward `data` to the command's stdin. Blocks while the command has
    /// not taken earlier input — the session's backpressure — and fails once
    /// the session has ended or been killed, or its stdin was closed.
    pub fn write_stdin(&self, data: Vec<u8>) -> Result<()> {
        if self.shared.stdin_closed.load(Ordering::SeqCst) {
            return Err(Error::agent_conflict(
                "session stdin",
                "the session's stdin was closed",
            ));
        }
        self.send_input(InteractiveInput::Stdin(data))
    }

    /// Signal end of input: the command's stdin closes, as a pipe's would.
    /// Later writes fail. Idempotent.
    pub fn close_stdin(&self) -> Result<()> {
        if self.shared.stdin_closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.send_input(InteractiveInput::Eof)
    }

    /// Set the terminal size, in character cells, of a TTY session. A session
    /// without a terminal ignores it.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        if cols == 0 || rows == 0 {
            return Err(Error::config(
                "resize session",
                "terminal columns and rows must be nonzero",
            ));
        }
        self.send_input(InteractiveInput::Resize { cols, rows })
    }

    /// Kill the command and end the session. Output already produced stays
    /// readable until the queue runs dry; the terminal exit event does not
    /// arrive. Idempotent, and safe while another thread is blocked writing
    /// stdin to a command that is not taking it: that write fails, then the
    /// session is gone.
    pub fn kill(&self) {
        self.shared.killed.store(true, Ordering::SeqCst);
        // Before the input goes, which ends the command: its exit would
        // otherwise reach the queue first. This also wakes a worker held back
        // behind a full output window so it can see the command's end.
        self.shared.queue.close();
        let input = self
            .shared
            .input
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        drop(input);
    }

    /// The next output event, blocking until one arrives. `None` once the
    /// session has ended and every event has been read; the exit event is the
    /// last one a command that ran to completion produces.
    pub fn next_event(&self) -> Option<ExecEvent> {
        self.shared.queue.next()
    }

    /// An iterator over [`Self::next_event`], for SDK bridges.
    pub fn events(&self) -> impl Iterator<Item = ExecEvent> + use<'_> {
        std::iter::from_fn(move || self.next_event())
    }

    /// Whether [`Self::kill`] has been called on this session.
    pub fn is_killed(&self) -> bool {
        self.shared.killed.load(Ordering::SeqCst)
    }

    fn send_input(&self, mut input: InteractiveInput) -> Result<()> {
        // A clone, so a kill from another thread never waits on this send.
        let sender = {
            let input = self
                .shared
                .input
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            input.clone()
        };
        let Some(sender) = sender else {
            return Err(Error::agent_conflict(
                "session stdin",
                "the session has ended",
            ));
        };
        // Wait for room in steps, not parked in the channel: a kill has to
        // release this thread even when the command never takes its input.
        // Parked, this thread's own sender would keep the channel open, the
        // session's connection would never see it close, and the kill would
        // end neither the write nor the command.
        let mut wait = Duration::from_micros(200);
        loop {
            if self.is_killed() {
                return Err(Error::agent_conflict(
                    "session stdin",
                    "the session was killed",
                ));
            }
            match sender.try_send(input) {
                Ok(None) => return Ok(()),
                Ok(Some(back)) => input = back,
                Err(_) => {
                    return Err(Error::agent_conflict(
                        "session stdin",
                        "the session has ended",
                    ))
                }
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(INPUT_ROOM_POLL);
        }
    }
}

/// Start a session on its own thread and return its handle once the command
/// is running, so a caller that named a command the machine cannot run hears
/// it from this call rather than as a later event. `initial` input events
/// (an opening terminal size) are queued before the command starts.
///
/// `op` is held for the command's whole life, so a stop or delete that cuts
/// the session off is reported as that, not as whatever the closing
/// connection said.
pub(crate) fn spawn_session(
    run: SessionRunner,
    op: Operation,
    initial: Vec<InteractiveInput>,
) -> Result<ExecSession> {
    let (input_tx, input_rx) = interactive_input(SESSION_INPUT_EVENTS)
        .map_err(|e| Error::agent("session input channel", e.to_string()))?;
    for input in initial {
        input_tx
            .blocking_send(input)
            .map_err(|_| Error::agent("session input channel", "input is closed"))?;
    }
    let shared = Arc::new(SessionShared {
        queue: OutputQueue::default(),
        input: Mutex::new(Some(input_tx)),
        killed: AtomicBool::new(false),
        stdin_closed: AtomicBool::new(false),
    });
    let (started_tx, started_rx) = mpsc::channel::<Result<()>>();
    let started = Arc::new(Mutex::new(Some(started_tx)));
    let queue = Arc::clone(&shared.queue.core);
    let push_queue = Arc::clone(&queue);
    let on_started = {
        let started = Arc::clone(&started);
        move || answer_start(&started, Ok(()))
    };
    let push = move |output: InteractiveOutput| {
        push_queue.push(match output {
            InteractiveOutput::Stdout(data) => ExecEvent::Stdout(data),
            InteractiveOutput::Stderr(data) => ExecEvent::Stderr(data),
        })
    };
    let spawned = std::thread::Builder::new()
        .name("exec-session".into())
        .spawn(move || {
            let result = run(input_rx, Box::new(on_started), Box::new(push));
            // A stop or delete that cut the session off is reported as that.
            let result = match result {
                Err(e) => Err(op.interrupted(e.to_string()).unwrap_or(e)),
                Ok(code) => Ok(code),
            };
            // The command's outcome is its last event.
            match &result {
                Ok(code) => queue.push(ExecEvent::Exit(*code)),
                Err(e) => queue.push(ExecEvent::Error(e.to_string())),
            }
            queue.close();
            // Answer the open: `on_started` already did when the command ran.
            // One that never started answers with its failure — or with
            // success when it was killed first, so the caller sees the
            // session end rather than a start that never happened.
            if start_is_unanswered(&started) {
                match result {
                    Ok(_) => answer_start(&started, Ok(())),
                    Err(e) => answer_start(&started, Err(e)),
                }
            }
            // `op` drops here: the command is done.
        });
    spawned.map_err(|e| Error::agent("start exec session", e.to_string()))?;
    let session = ExecSession { shared };
    match started_rx.recv() {
        Ok(Ok(())) => Ok(session),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::agent(
            "exec session",
            "the session worker ended unexpectedly",
        )),
    }
}

/// The command never called `on_started` (or its answer is still pending).
fn start_is_unanswered(started: &Arc<Mutex<Option<mpsc::Sender<Result<()>>>>>) -> bool {
    started
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_some()
}

/// Answer [`spawn_session`]'s wait for the command's start, once.
fn answer_start(started: &Arc<Mutex<Option<mpsc::Sender<Result<()>>>>>, answer: Result<()>) {
    let mut slot = started
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(tx) = slot.take() {
        let _ = tx.send(answer);
    }
}

// ---------------------------------------------------------------------------
// The bounded output queue
// ---------------------------------------------------------------------------

/// A session's output events, bounded by [`OUTPUT_WINDOW_BYTES`] of unread
/// data. Producers block past the window, which carries the session's
/// backpressure to the command exactly as a slow pipe reader would; nothing
/// is dropped.
#[derive(Clone, Default)]
struct OutputQueue {
    core: Arc<QueueCore>,
}

#[derive(Default)]
struct QueueCore {
    inner: Mutex<QueueInner>,
    /// Producers waiting for room (or for the queue to close).
    room: Condvar,
    /// Consumers waiting for an event (or for the queue to close).
    ready: Condvar,
}

#[derive(Default)]
struct QueueInner {
    events: VecDeque<ExecEvent>,
    /// Output bytes held. Exit and error events carry none.
    bytes: usize,
    closed: bool,
}

impl QueueCore {
    fn push(&self, event: ExecEvent) {
        let len = event_bytes(&event);
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            // Nobody will ever read an event pushed after the close.
            if inner.closed {
                return;
            }
            // Always admit one event: a single chunk larger than the window
            // must not wedge the queue.
            if inner.bytes + len <= OUTPUT_WINDOW_BYTES || inner.events.is_empty() {
                break;
            }
            inner = self
                .room
                .wait_timeout(inner, Duration::from_millis(250))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        inner.bytes += len;
        inner.events.push_back(event);
        drop(inner);
        self.ready.notify_one();
    }

    fn next(&self) -> Option<ExecEvent> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(event) = inner.events.pop_front() {
                inner.bytes = inner.bytes.saturating_sub(event_bytes(&event));
                drop(inner);
                self.room.notify_all();
                return Some(event);
            }
            if inner.closed {
                return None;
            }
            inner = self.ready.wait(inner).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.closed = true;
        drop(inner);
        self.room.notify_all();
        self.ready.notify_all();
    }
}

impl OutputQueue {
    fn next(&self) -> Option<ExecEvent> {
        self.core.next()
    }

    fn close(&self) {
        self.core.close()
    }
}

/// The bytes an event holds against the output window.
fn event_bytes(event: &ExecEvent) -> usize {
    match event {
        ExecEvent::Stdout(data) | ExecEvent::Stderr(data) => data.len(),
        ExecEvent::Exit(_) | ExecEvent::Error(_) => 0,
    }
}

// The fake guest agent these tests run against is Unix-only.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::agent::test_guest::FakeGuest;
    use crate::agent::AgentClient;
    use crate::platform::uds::UdsStream;
    use std::time::Instant;

    /// A session running `command` against the fake guest agent, started the
    /// way the embedded runtime starts one. Returns the session and the fake
    /// guest, whose `resizes` counter says how many resize frames arrived.
    fn session(command: Vec<String>) -> (ExecSession, FakeGuest) {
        let (client_stream, guest_stream) = UdsStream::pair().unwrap();
        let guest = FakeGuest::spawn(guest_stream);
        let run_command = command;
        let run: SessionRunner = Box::new(move |input, on_started, on_output| {
            AgentClient::from_stream(client_stream).vm_exec_session_io(
                run_command,
                Vec::new(),
                None,
                None,
                false,
                input,
                on_started,
                on_output,
            )
        });
        let session = spawn_session(run, test_operation("session"), Vec::new()).unwrap();
        (session, guest)
    }

    /// An inflight operation the tests can satisfy and drop.
    fn test_operation(name: &str) -> Operation {
        super::super::inflight::Inflight::default()
            .begin(name, "exec")
            .unwrap()
    }

    /// Collect the session's remaining events, failing after a deadline.
    fn drain(session: &ExecSession) -> Vec<ExecEvent> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut events = Vec::new();
        while let Some(event) = session.next_event() {
            events.push(event);
            assert!(Instant::now() < deadline, "session kept producing events");
        }
        events
    }

    fn stdout_of(events: &[ExecEvent]) -> Vec<u8> {
        events
            .iter()
            .filter_map(|e| match e {
                ExecEvent::Stdout(data) => Some(data.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    fn exit_of(events: &[ExecEvent]) -> Option<i32> {
        events.iter().find_map(|e| match e {
            ExecEvent::Exit(code) => Some(*code),
            _ => None,
        })
    }

    #[test]
    fn stdin_flows_and_eof_ends_the_command() {
        let (session, guest) = session(vec!["cat".into()]);
        session.write_stdin(b"round-trip".to_vec()).unwrap();
        session.close_stdin().unwrap();
        // A second EOF is a no-op, not an error.
        session.close_stdin().unwrap();
        let events = drain(&session);
        assert_eq!(stdout_of(&events), b"round-trip");
        assert_eq!(exit_of(&events), Some(0));
        guest.finish();
    }

    #[test]
    fn resize_reaches_the_guest() {
        let (session, guest) = session(vec!["cat".into()]);
        session.resize(120, 40).unwrap();
        session.close_stdin().unwrap();
        drain(&session);
        assert_eq!(guest.resizes.load(Ordering::SeqCst), 1);
        guest.finish();
    }

    #[test]
    fn a_zero_terminal_size_is_refused_before_the_guest_sees_it() {
        let (session, guest) = session(vec!["cat".into()]);
        assert!(session.resize(0, 40).is_err());
        assert!(session.resize(120, 0).is_err());
        session.close_stdin().unwrap();
        drain(&session);
        assert_eq!(guest.resizes.load(Ordering::SeqCst), 0);
        guest.finish();
    }

    #[test]
    fn a_nonzero_exit_is_an_event_not_an_open_failure() {
        let (session, guest) = session(vec![
            "sh".into(),
            "-c".into(),
            "echo oops >&2; exit 7".into(),
        ]);
        let events = drain(&session);
        assert_eq!(exit_of(&events), Some(7));
        assert!(stdout_of(&events).is_empty());
        assert!(matches!(events.last(), Some(ExecEvent::Exit(7))));
        guest.finish();
    }

    #[test]
    fn kill_ends_the_session_and_keeps_the_output_already_read() {
        let (session, guest) = session(vec![
            "sh".into(),
            "-c".into(),
            // exec: the fake guest kills this one process, not a group
            "echo before; exec sleep 30".into(),
        ]);
        // Wait for the command's first output so the kill races nothing.
        match session.next_event() {
            Some(ExecEvent::Stdout(data)) => assert_eq!(data, b"before\n"),
            other => panic!("unexpected event {other:?}"),
        }
        session.kill();
        session.kill();
        assert!(session.is_killed());
        assert!(session.write_stdin(b"late".to_vec()).is_err());
        // The command is dead, so the session ends without an exit event.
        assert_eq!(drain(&session), Vec::new());
        assert!(session.next_event().is_none());
        guest.finish();
    }

    /// A writer blocked on a command that never takes its input is released
    /// by a kill, and the session's runner then sees its input side close.
    #[test]
    fn kill_releases_a_writer_the_command_never_reads_from() {
        let (ended_tx, ended_rx) = mpsc::channel();
        // A runner that starts and then never takes an input event, as a
        // connection backed up behind a command that ignores stdin does.
        let run: SessionRunner = Box::new(move |input, on_started, _on_output| {
            on_started();
            while !input.is_closed() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = ended_tx.send(());
            Ok(0)
        });
        let session = spawn_session(run, test_operation("stuck"), Vec::new()).unwrap();
        let (blocked_tx, blocked_rx) = mpsc::channel();
        let writer = {
            let session = session.clone();
            std::thread::spawn(move || {
                // One more event than the channel holds: the last one waits.
                for _ in 0..SESSION_INPUT_EVENTS {
                    session.write_stdin(vec![0; 16]).unwrap();
                }
                let _ = blocked_tx.send(());
                session.write_stdin(vec![0; 16])
            })
        };
        blocked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!writer.is_finished(), "the channel should be full");
        session.kill();
        assert!(
            ended_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the kill never closed the session's input"
        );
        assert!(writer.join().unwrap().is_err());
    }

    #[test]
    fn a_write_after_stdin_is_closed_fails() {
        let (session, guest) = session(vec!["cat".into()]);
        session.write_stdin(b"kept".to_vec()).unwrap();
        session.close_stdin().unwrap();
        assert!(session.write_stdin(b"late".to_vec()).is_err());
        let events = drain(&session);
        assert_eq!(stdout_of(&events), b"kept");
        assert_eq!(exit_of(&events), Some(0));
        guest.finish();
    }

    /// Output larger than the window flows through the bounded queue without
    /// a byte dropped and with the exit event after it.
    #[test]
    fn output_past_the_window_is_not_dropped() {
        // 12 MiB against an 8 MiB window: the worker must block mid-stream
        // and the whole stream must still arrive.
        let script = "dd if=/dev/zero bs=65536 count=192 2>/dev/null";
        let (session, guest) = session(vec!["sh".into(), "-c".into(), script.into()]);
        let events = drain(&session);
        assert_eq!(stdout_of(&events).len(), 192 * 65536);
        assert_eq!(exit_of(&events), Some(0));
        guest.finish();
    }

    #[test]
    fn dropping_every_handle_ends_the_command() {
        // More output than the window and no reader: the worker is held
        // back, and dropping the last handle must still end it.
        let (session, guest) = session(vec![
            "sh".into(),
            "-c".into(),
            "dd if=/dev/zero bs=65536 count=1024 2>/dev/null".into(),
        ]);
        std::thread::sleep(Duration::from_millis(200));
        drop(session);
        let (ended, ended_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            guest.finish();
            let _ = ended.send(());
        });
        assert!(
            ended_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the dropped session never ended the command"
        );
    }

    #[test]
    fn a_blocked_producer_is_released_by_the_close() {
        let queue = Arc::new(QueueCore::default());
        queue.push(ExecEvent::Stdout(vec![0; OUTPUT_WINDOW_BYTES]));
        let producer = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                // Blocks: the window is full and nobody reads.
                queue.push(ExecEvent::Stdout(vec![7; 1024]));
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        queue.close();
        producer.join().expect("the producer was released");
        // The queued event survives the close and is still readable.
        assert!(matches!(
            queue.next(),
            Some(ExecEvent::Stdout(data)) if data.len() == OUTPUT_WINDOW_BYTES
        ));
    }

    /// A single event larger than the window is admitted, so one huge chunk
    /// cannot wedge the queue.
    #[test]
    fn one_event_larger_than_the_window_is_admitted() {
        let queue = OutputQueue::default();
        queue
            .core
            .push(ExecEvent::Stdout(vec![0; OUTPUT_WINDOW_BYTES + 1]));
        assert!(matches!(
            queue.next(),
            Some(ExecEvent::Stdout(data)) if data.len() == OUTPUT_WINDOW_BYTES + 1
        ));
        // Drained but not closed: `next` would wait for more. Closing ends it.
        queue.close();
        assert!(queue.next().is_none());
    }
}

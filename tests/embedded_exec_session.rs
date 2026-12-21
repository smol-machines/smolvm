//! An interactive exec session through the embedded runtime drives a real
//! command in a real machine: its stdin, end of input, terminal size, exit
//! code, and a kill or an abandoned handle that ends it. The machine's logs
//! and the record updates the same hosts make are read back here too.
//!
//! Boots real machines, so it is `#[ignore]`d by default. Run on a host the
//! engine supports, with network access to pull the test image and a signed
//! boot binary:
//!   cargo build --release --bin smolvm   (codesign it with smolvm.entitlements on macOS)
//!   SMOLVM_BOOT_BINARY=$PWD/target/release/smolvm \
//!     cargo test --release --test embedded_exec_session -- --ignored --test-threads=1

use smolvm::agent::{ExecEvent, VmResources};
use smolvm::embedded::{
    runtime, EmbeddedRuntime, ExecOptions, ExecSession, ExecSessionOptions, MachineSpec,
};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

/// A machine deleted when the test ends, however it ends.
struct Machine {
    runtime: Arc<EmbeddedRuntime>,
    name: String,
}

impl Machine {
    fn create(name: &str, image: Option<&str>) -> Self {
        let runtime = runtime().expect("embedded runtime");
        // Named for this run, so no machine that already exists is replaced.
        let name = &format!("{name}-{}", std::process::id());
        let spec = MachineSpec {
            name: name.to_string(),
            image: image.map(str::to_string),
            resources: VmResources {
                cpus: 1,
                memory_mib: 1024,
                network: true,
                ..Default::default()
            },
            ..Default::default()
        };
        runtime
            .create_machine_with_workload(spec, Vec::new(), None, None)
            .expect("create machine");
        let machine = Self {
            runtime,
            name: name.to_string(),
        };
        machine.runtime.start_machine(name).expect("start machine");
        machine
    }

    fn open(&self, script: &str, options: ExecSessionOptions) -> ExecSession {
        self.runtime
            .exec_session_open(
                &self.name,
                vec!["sh".into(), "-c".into(), script.into()],
                options,
            )
            .expect("open session")
    }

    /// Runs `script` to completion, returning its exit code and stdout.
    fn sh(&self, script: &str) -> (i32, String) {
        let (code, stdout, _) = self
            .runtime
            .exec_with_options(
                &self.name,
                vec!["sh".into(), "-c".into(), script.into()],
                ExecOptions::default(),
            )
            .expect("exec");
        (code, String::from_utf8_lossy(&stdout).into_owned())
    }

    /// Whether a process whose command line holds `marker` runs in the machine.
    fn runs(&self, marker: &str) -> bool {
        // The bracket keeps the search from finding itself.
        let (head, tail) = marker.split_at(1);
        self.sh(&format!("ps -o args | grep -q '[{head}]{tail}'")).0 == 0
    }

    /// Waits for the process marked `marker` to be gone.
    fn assert_ends(&self, marker: &str, why: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.runs(marker) {
            assert!(Instant::now() < deadline, "{why}");
            thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.runtime.delete_machine(&self.name);
    }
}

/// The session's remaining stdout and its exit code, failing after a minute.
fn drain(session: &ExecSession) -> (Vec<u8>, Option<i32>) {
    let (done, wait) = mpsc::channel();
    let reader = session.clone();
    thread::spawn(move || {
        let mut stdout = Vec::new();
        let mut code = None;
        while let Some(event) = reader.next_event() {
            match event {
                ExecEvent::Stdout(data) => stdout.extend(data),
                ExecEvent::Exit(c) => code = Some(c),
                ExecEvent::Error(message) => panic!("session error: {message}"),
                ExecEvent::Stderr(_) => {}
            }
        }
        let _ = done.send((stdout, code));
    });
    wait.recv_timeout(Duration::from_secs(60))
        .expect("the session ended")
}

/// Reads stdout until it holds `needle`, failing after a minute.
fn read_until(session: &ExecSession, needle: &str) -> String {
    let (found, wait) = mpsc::channel();
    let reader = session.clone();
    let needle = needle.to_string();
    thread::spawn(move || {
        let mut seen = String::new();
        while let Some(event) = reader.next_event() {
            if let ExecEvent::Stdout(data) = event {
                seen.push_str(&String::from_utf8_lossy(&data));
                if seen.contains(&needle) {
                    let _ = found.send(seen);
                    return;
                }
            }
        }
    });
    wait.recv_timeout(Duration::from_secs(60))
        .expect("the session printed what was waited for")
}

fn assert_a_session_is_driven(machine: &Machine) {
    // Input written as it goes reaches the command, end of input ends it,
    // and its exit code is its last event.
    let session = machine.open("cat; exit 3", ExecSessionOptions::default());
    session.write_stdin(b"first ".to_vec()).unwrap();
    session.write_stdin(b"second".to_vec()).unwrap();
    session.close_stdin().unwrap();
    assert!(
        session.write_stdin(b"late".to_vec()).is_err(),
        "a write after end of input must fail"
    );
    let (stdout, code) = drain(&session);
    assert_eq!(String::from_utf8_lossy(&stdout), "first second");
    assert_eq!(code, Some(3));

    // Input larger than the input channel and the output of it arrive whole
    // while one thread writes and another reads.
    let session = machine.open("wc -c", ExecSessionOptions::default());
    let writer = {
        let session = session.clone();
        thread::spawn(move || {
            for _ in 0..256 {
                session.write_stdin(vec![b'x'; 64 * 1024]).unwrap();
            }
            session.close_stdin().unwrap();
        })
    };
    let (stdout, code) = drain(&session);
    writer.join().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&stdout).trim(),
        (256 * 64 * 1024).to_string()
    );
    assert_eq!(code, Some(0));

    // A command the machine cannot start fails the open or exits nonzero at
    // once; it never looks like a session that is running.
    match machine.runtime.exec_session_open(
        &machine.name,
        vec!["/no/such/program".into()],
        ExecSessionOptions::default(),
    ) {
        Err(_) => {}
        Ok(session) => {
            let (_, code) = drain(&session);
            assert_ne!(code, Some(0), "a missing program must not exit 0");
        }
    }
}

fn assert_a_terminal_session_has_its_size(machine: &Machine) {
    let session = machine.open(
        "sh",
        ExecSessionOptions {
            tty: true,
            cols: 100,
            rows: 30,
            ..Default::default()
        },
    );
    session
        .write_stdin(b"echo size-a $(stty size)\n".to_vec())
        .unwrap();
    assert!(read_until(&session, "size-a 30 100").contains("size-a 30 100"));
    session.resize(132, 43).unwrap();
    session
        .write_stdin(b"echo size-b $(stty size)\n".to_vec())
        .unwrap();
    assert!(read_until(&session, "size-b 43 132").contains("size-b 43 132"));
    session.write_stdin(b"exit 5\n".to_vec()).unwrap();
    assert_eq!(drain(&session).1, Some(5));
}

fn assert_a_kill_ends_a_command_that_ignores_its_input(machine: &Machine) {
    let session = machine.open("echo up; sleep 86001", ExecSessionOptions::default());
    read_until(&session, "up");
    assert!(machine.runs("sleep 86001"));
    // A writer that keeps writing to a command that never reads ends up
    // waiting for room. The kill has to release it and end the command.
    let (progress, written) = mpsc::channel();
    let writer = {
        let session = session.clone();
        thread::spawn(move || loop {
            if let Err(error) = session.write_stdin(vec![0; 256 * 1024]) {
                return error.to_string();
            }
            let _ = progress.send(());
        })
    };
    // Blocked: no write has gone through for two seconds.
    while written.recv_timeout(Duration::from_secs(2)).is_ok() {}
    assert!(
        !writer.is_finished(),
        "the writer should be waiting for room"
    );
    let killed = Instant::now();
    session.kill();
    let (ended, wait) = mpsc::channel();
    thread::spawn(move || {
        let _ = ended.send(writer.join().expect("writer thread"));
    });
    let error = wait
        .recv_timeout(Duration::from_secs(10))
        .expect("the kill released the blocked writer");
    assert!(error.contains("killed"), "{error}");
    assert!(killed.elapsed() < Duration::from_secs(10));
    machine.assert_ends("sleep 86001", "the command outlived the kill");
    assert!(session.next_event().is_none() || session.is_killed());
}

fn assert_an_abandoned_session_ends_its_command(machine: &Machine) {
    let session = machine.open("echo up; sleep 86002", ExecSessionOptions::default());
    read_until(&session, "up");
    assert!(machine.runs("sleep 86002"));
    drop(session);
    machine.assert_ends("sleep 86002", "the command outlived its last handle");
}

fn assert_a_session_is_driven_every_way(machine: &Machine) {
    assert_a_session_is_driven(machine);
    assert_a_terminal_session_has_its_size(machine);
    assert_a_kill_ends_a_command_that_ignores_its_input(machine);
    assert_an_abandoned_session_ends_its_command(machine);
}

#[test]
#[ignore = "boots real machines"]
fn a_bare_machines_session_is_driven_and_ended() {
    assert_a_session_is_driven_every_way(&Machine::create("exec-session-bare", None));
}

#[test]
#[ignore = "boots real machines"]
fn an_image_machines_session_is_driven_and_ended() {
    assert_a_session_is_driven_every_way(&Machine::create(
        "exec-session-image",
        Some("alpine:3.20"),
    ));
}

#[test]
#[ignore = "boots real machines"]
fn a_machines_logs_and_record_updates_are_read_back() {
    let machine = Machine::create("exec-session-record", Some("alpine:3.20"));
    let runtime = &machine.runtime;

    // The environment set on the record is what the next command starts
    // with, in a plain exec and in a session alike.
    runtime
        .set_machine_env(&machine.name, vec![("SESSION_MARK".into(), "set".into())])
        .unwrap();
    assert_eq!(machine.sh("echo $SESSION_MARK").1.trim(), "set");
    let session = machine.open("echo $SESSION_MARK", ExecSessionOptions::default());
    assert_eq!(String::from_utf8_lossy(&drain(&session).0).trim(), "set");
    assert!(runtime
        .set_machine_env(&machine.name, vec![("A=B".into(), "x".into())])
        .is_err());

    runtime
        .set_machine_labels(
            &machine.name,
            [("owner".to_string(), Some("test".to_string()))].into(),
        )
        .unwrap();

    // The console log holds this boot's output; the workload log is readable
    // and its path is inside the machine's own directory.
    let console = runtime.console_log(&machine.name, None).unwrap();
    assert!(!console.is_empty(), "a started machine has console output");
    let tail = runtime.console_log(&machine.name, Some(3)).unwrap();
    assert!(tail.len() <= console.len());
    assert!(String::from_utf8_lossy(&tail).lines().count() <= 3);
    runtime.workload_log(&machine.name, None).unwrap();
    runtime.workload_log(&machine.name, Some(5)).unwrap();
    assert!(runtime
        .workload_log_path(&machine.name)
        .unwrap()
        .is_absolute());
}

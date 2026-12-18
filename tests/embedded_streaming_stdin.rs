//! A streamed exec through the embedded runtime every SDK drives writes
//! `ExecOptions::stdin` to the command and then closes it, on bare and image
//! machines alike, as the non-streamed exec does. Before, the streamed exec
//! dropped the stdin, so the command read end of input at once.
//!
//! Boots real machines, so it is `#[ignore]`d by default. Run on a host the
//! engine supports, with network access to pull the test image and a signed
//! boot binary:
//!   cargo build --release --bin smolvm   (codesign it with smolvm.entitlements on macOS)
//!   SMOLVM_BOOT_BINARY=$PWD/target/release/smolvm \
//!     cargo test --release --test embedded_streaming_stdin -- --ignored --test-threads=1

use smolvm::agent::{ExecEvent, VmResources};
use smolvm::embedded::{runtime, EmbeddedRuntime, ExecCancel, ExecOptions, MachineSpec};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

/// Where the cancel test's command counts while it runs.
const BEAT: &str = "/stream-stdin-beat";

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

    /// Streams `script` with `stdin`, returning its stdout and exit code.
    fn stream(&self, script: &str, stdin: &str) -> (String, Option<i32>) {
        let mut stdout = Vec::new();
        let mut code = None;
        self.runtime
            .exec_streaming_with_options(
                &self.name,
                vec!["sh".into(), "-c".into(), script.into()],
                ExecOptions {
                    stdin: Some(stdin.into()),
                    ..Default::default()
                },
                &ExecCancel::default(),
                |event| match event {
                    ExecEvent::Stdout(data) => stdout.extend(data),
                    ExecEvent::Exit(c) => code = Some(c),
                    ExecEvent::Error(message) => panic!("exec error: {message}"),
                    ExecEvent::Stderr(_) => {}
                },
            )
            .expect("streamed exec");
        (String::from_utf8_lossy(&stdout).into_owned(), code)
    }

    /// The command reads the whole stdin and then end of input, so `cat`
    /// returns, and its exit is the command's own.
    fn assert_stdin_reaches_the_command(&self) {
        let input = "first line\nsecond line, no newline at the end";
        let (stdout, code) = self.stream("cat", input);
        assert_eq!(stdout, input);
        assert_eq!(code, Some(0));

        // Input larger than one stdin frame arrives whole.
        let big = "x".repeat(600 * 1024);
        let (stdout, code) = self.stream("wc -c", &big);
        assert_eq!(stdout.trim(), big.len().to_string());
        assert_eq!(code, Some(0));
    }

    /// The count the cancel test's command keeps writing in the machine.
    fn beat(&self) -> String {
        let (code, stdout, _) = self
            .runtime
            .exec_with_options(
                &self.name,
                vec!["cat".into(), BEAT.into()],
                ExecOptions::default(),
            )
            .expect("read the beat");
        assert_eq!(code, 0, "the command never wrote its beat");
        String::from_utf8_lossy(&stdout).into_owned()
    }

    /// A cancel ends a streamed command that was given stdin and is still
    /// running after reading it: the call returns and the command stops.
    fn assert_cancel_ends_a_command_with_stdin(&self) {
        let cancel = ExecCancel::default();
        let (read, wait_read) = mpsc::channel();
        let streaming = {
            let runtime = self.runtime.clone();
            let name = self.name.clone();
            let cancel = cancel.clone();
            thread::spawn(move || {
                let mut announced = false;
                runtime.exec_streaming_with_options(
                    &name,
                    vec![
                        "sh".into(),
                        "-c".into(),
                        format!(
                            "read line; echo \"got $line\"; i=0; \
                             while :; do i=$((i+1)); echo $i > {BEAT}; sleep 0.1; done"
                        ),
                    ],
                    ExecOptions {
                        stdin: Some("hello\n".into()),
                        ..Default::default()
                    },
                    &cancel,
                    |event| {
                        if let ExecEvent::Stdout(data) = event {
                            if !announced && String::from_utf8_lossy(&data).contains("got hello") {
                                announced = true;
                                let _ = read.send(());
                            }
                        }
                    },
                )
            })
        };
        wait_read
            .recv_timeout(Duration::from_secs(60))
            .expect("the command read its stdin");
        let cancelled = Instant::now();
        cancel.cancel();
        let result = streaming.join().expect("streaming thread");
        assert!(
            result.is_ok(),
            "a cancelled exec is not an error: {result:?}"
        );
        assert!(
            cancelled.elapsed() < Duration::from_secs(10),
            "the cancel took {:?}",
            cancelled.elapsed()
        );
        // The agent kills the command when its client leaves: the count it
        // was writing stops changing.
        let mut last = self.beat();
        let stopped = (0..20).any(|_| {
            thread::sleep(Duration::from_millis(500));
            let now = self.beat();
            let same = now == last;
            last = now;
            same
        });
        assert!(stopped, "the command kept running after the cancel");
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.runtime.delete_machine(&self.name);
    }
}

#[test]
#[ignore = "boots real machines"]
fn a_bare_machines_streamed_command_reads_its_stdin() {
    Machine::create("stream-stdin-bare", None).assert_stdin_reaches_the_command();
}

#[test]
#[ignore = "boots real machines"]
fn an_image_machines_streamed_command_reads_its_stdin() {
    Machine::create("stream-stdin-image", Some("alpine:3.20")).assert_stdin_reaches_the_command();
}

#[test]
#[ignore = "boots real machines"]
fn a_cancel_ends_a_streamed_command_given_stdin() {
    let machine = Machine::create("stream-stdin-cancel", Some("alpine:3.20"));
    machine.assert_cancel_ends_a_command_with_stdin();
}

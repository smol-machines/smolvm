//! Runs a host command and takes what it prints as the secret.
use super::{ResolutionFailure, Zeroizing, MAX_FROM_FILE_BYTES};
use std::io::{IsTerminal, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Long enough to approve a password manager's prompt, short enough that a
/// stuck command does not hold a start or an exec forever.
pub(super) const TIMEOUT: Duration = Duration::from_secs(60);

/// Run `command` in the host's shell. Its error output goes to the terminal,
/// or wherever this process's does for a command the user `just_supplied`,
/// so a locked password manager can say so; it is never put in our own logs.
pub(super) fn read(
    command: &str,
    just_supplied: bool,
) -> std::result::Result<Zeroizing<String>, ResolutionFailure> {
    // API handlers resolve secrets on the server's own threads, which other
    // requests are waiting for.
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| run(command, just_supplied, TIMEOUT))
        }
        _ => run(command, just_supplied, TIMEOUT),
    }
}

fn run(
    command: &str,
    just_supplied: bool,
    timeout: Duration,
) -> std::result::Result<Zeroizing<String>, ResolutionFailure> {
    let deadline = Instant::now() + timeout;
    let at_terminal = std::io::stderr().is_terminal();
    let mut child = shell(command, at_terminal)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if at_terminal || just_supplied {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| ResolutionFailure::CommandFailed)?;
    // Read on a thread: a program the command left running can hold the pipe
    // open after the command itself is gone.
    let stdout = child.stdout.take().ok_or(ResolutionFailure::Internal)?;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        let read = stdout.take(MAX_FROM_FILE_BYTES + 1).read_to_end(&mut bytes);
        let _ = send.send(read.map(|_| bytes));
    });
    let output = receive.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let bytes = match output {
        Ok(Ok(bytes)) if bytes.len() as u64 <= MAX_FROM_FILE_BYTES => bytes,
        Ok(_) => {
            stop(&mut child, at_terminal);
            return Err(ResolutionFailure::CommandOutputInvalid);
        }
        Err(_) => {
            stop(&mut child, at_terminal);
            return Err(ResolutionFailure::CommandTimedOut);
        }
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(2)),
            Ok(None) => {
                stop(&mut child, at_terminal);
                return Err(ResolutionFailure::CommandTimedOut);
            }
            Err(_) => return Err(ResolutionFailure::CommandFailed),
        }
    };
    if !status.success() {
        return Err(ResolutionFailure::CommandFailed);
    }
    let value = std::str::from_utf8(&bytes)
        .map_err(|_| ResolutionFailure::CommandOutputInvalid)?
        .trim_end_matches(['\n', '\r']);
    if value.is_empty() || value.contains('\0') {
        return Err(ResolutionFailure::CommandOutputInvalid);
    }
    Ok(Zeroizing::new(value.to_string()))
}

#[cfg(unix)]
fn shell(command: &str, at_terminal: bool) -> Command {
    use std::os::unix::process::CommandExt;
    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(command);
    // Its own group lets a timeout stop everything it started. At a terminal
    // it stays in ours: a background group cannot ask for a password there.
    if !at_terminal {
        shell.process_group(0);
    }
    shell
}

#[cfg(windows)]
fn shell(command: &str, _at_terminal: bool) -> Command {
    use std::os::windows::process::CommandExt;
    let mut shell = Command::new("cmd");
    // cmd reads its own quoting, so the command is passed as written.
    shell
        .args(["/D", "/S", "/C"])
        .raw_arg(format!("\"{command}\""));
    shell
}

fn stop(child: &mut Child, _at_terminal: bool) {
    #[cfg(unix)]
    if !_at_terminal {
        // SAFETY: the child leads its own group (see `shell`) and has not been
        // waited for, so its id still names that group.
        unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn value(command: &str) -> std::result::Result<String, ResolutionFailure> {
        run(command, false, Duration::from_secs(20)).map(|v| v.to_string())
    }

    #[test]
    fn the_value_is_the_output_without_its_last_newline() {
        assert_eq!(value("printf 'a b\\n'").unwrap(), "a b");
        assert_eq!(value("printf 'one\\ntwo\\n'").unwrap(), "one\ntwo");
        assert_eq!(value("echo secret | tr a-z A-Z").unwrap(), "SECRET");
        // More than a pipe holds, so it must be read while the command runs.
        assert_eq!(
            value("head -c 300000 /dev/zero | tr '\\0' x")
                .unwrap()
                .len(),
            300000
        );
    }

    #[test]
    fn bad_commands_and_output_are_refused() {
        use ResolutionFailure::*;
        assert_eq!(value("echo partial; exit 3"), Err(CommandFailed));
        assert_eq!(
            value("/no/such/smolvm-program 2>/dev/null"),
            Err(CommandFailed)
        );
        assert_eq!(value("true"), Err(CommandOutputInvalid));
        assert_eq!(value("printf '\\377'"), Err(CommandOutputInvalid));
        assert_eq!(value("yes"), Err(CommandOutputInvalid));
    }

    #[test]
    fn a_stuck_command_is_stopped_at_the_limit() {
        let started = Instant::now();
        // The second one exits at once but leaves a program holding its output.
        for stuck in ["sleep 30; echo late", "sleep 30 & echo early"] {
            assert_eq!(
                run(stuck, false, Duration::from_millis(300)).map(|v| v.to_string()),
                Err(ResolutionFailure::CommandTimedOut),
                "{stuck}"
            );
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn other_requests_go_on_while_a_command_runs() {
        let slow = tokio::spawn(async { read("sleep 1; echo v", false).map(|v| v.to_string()) });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        tokio::spawn(async {}).await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(slow.await.unwrap().unwrap(), "v");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    fn value(command: &str) -> std::result::Result<String, ResolutionFailure> {
        run(command, false, Duration::from_secs(20)).map(|v| v.to_string())
    }

    #[test]
    fn commands_run_in_cmd_with_their_own_quoting() {
        assert_eq!(value("echo hello").unwrap(), "hello");
        assert_eq!(value("echo hello| findstr hel").unwrap(), "hello");
        // A quoted program followed by a quoted argument, as a password
        // manager under Program Files is called.
        assert_eq!(
            value(r#""%SystemRoot%\System32\cmd.exe" /d /c "echo a b""#).unwrap(),
            "a b"
        );
    }

    #[test]
    fn failures_and_stuck_commands_are_reported() {
        use ResolutionFailure::*;
        assert_eq!(value("echo partial& exit /b 3"), Err(CommandFailed));
        assert_eq!(value("no-such-smolvm-program 2>nul"), Err(CommandFailed));
        assert_eq!(value("rem"), Err(CommandOutputInvalid));
        assert_eq!(
            run("ping -n 30 127.0.0.1", false, Duration::from_millis(300)).map(|v| v.to_string()),
            Err(CommandTimedOut)
        );
    }
}

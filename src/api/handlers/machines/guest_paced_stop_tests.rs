use super::*;
use crate::db::SmolvmDb;
use smolvm_protocol::AgentResponse;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};

/// Run `test` in a copy of the test binary with a home of its own: a stop goes
/// through the user's database and the machine's data directory. `true` in
/// that copy, which runs the test body; `false` in the original, which has
/// checked that the copy passed.
fn isolated(test: &str) -> bool {
    const FLAG: &str = "SMOL_GUEST_PACED_STOP_TEST";
    if std::env::var_os(FLAG).is_some() {
        return true;
    }
    // Short enough that the agent socket in the machine's directory fits
    // `sun_path`.
    let root = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("api::handlers::machines::guest_paced_stop_tests::{test}"),
            "--test-threads=1",
            "--nocapture",
        ])
        .env(FLAG, "1")
        .env("HOME", root.path())
        .env("SMOLVM_DATA_DIR", root.path())
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reply(peer: &mut UnixStream, response: AgentResponse) -> std::io::Result<()> {
    let body = serde_json::to_vec(&response).unwrap();
    peer.write_all(&(body.len() as u32).to_be_bytes())?;
    peer.write_all(&body)
}

/// What root in a guest can make its agent do: answer `shutdown` with progress,
/// which keeps the host waiting, for as long as it likes. Here that is until
/// `release` is set, when it confirms. `asked` hears of each shutdown request.
fn answer_as_stalling_guest(
    mut peer: UnixStream,
    asked: tokio::sync::mpsc::UnboundedSender<()>,
    release: Arc<AtomicBool>,
) {
    loop {
        let mut header = [0; 4];
        if peer.read_exact(&mut header).is_err() {
            return;
        }
        let mut body = vec![0; u32::from_be_bytes(header) as usize];
        if peer.read_exact(&mut body).is_err() {
            return;
        }
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if request["method"] != "shutdown" {
            let pong = AgentResponse::Pong {
                version: smolvm_protocol::PROTOCOL_VERSION,
                capabilities: vec![smolvm_protocol::QUIESCED_SHUTDOWN_CAPABILITY.into()],
            };
            if reply(&mut peer, pong).is_err() {
                return;
            }
            continue;
        }
        let _ = asked.send(());
        while !release.load(Ordering::SeqCst) {
            let progress = AgentResponse::Progress {
                message: "stopping workload".into(),
                percent: None,
                layer: None,
            };
            if reply(&mut peer, progress).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = reply(
            &mut peer,
            AgentResponse::Ok {
                data: Some(serde_json::json!({"filesystems_quiesced": true})),
            },
        );
        return;
    }
}

// REGRESSION: the guest decides how long a stop waits on it, so the stop must
// not hold the machine's entry meanwhile. `GET .../images` and `GET .../logs`
// lock the entry, and with it held every such request parked a thread until
// the guest let go: one per CPU and `serve` answered nothing for any machine.
#[tokio::test]
async fn a_stop_waiting_on_its_guest_leaves_the_machine_entry_unlocked() {
    if !isolated("a_stop_waiting_on_its_guest_leaves_the_machine_entry_unlocked") {
        return;
    }
    let name = "guest-paced-stop";
    let vmm = Child(
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap(),
    );
    let pid = vmm.0.id() as i32;
    let start = crate::process::process_start_time(pid).unwrap();
    let db = SmolvmDb::open().unwrap();
    let mut record = VmRecord::new(name.into(), 1, 128, vec![], vec![], false);
    record.state = RecordState::Running;
    record.pid = Some(pid);
    record.pid_start_time = Some(start);
    db.insert_vm(name, &record).unwrap();

    // A VMM bridges the guest agent to `agent.sock` in the machine's directory.
    let dir = crate::agent::vm_data_dir(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("agent.pid"), format!("{pid}\n{start}\n")).unwrap();
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    let (asked, mut was_asked) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(AtomicBool::new(false));
    let guest_release = release.clone();
    std::thread::spawn(move || {
        for peer in listener.incoming().flatten() {
            let (asked, release) = (asked.clone(), guest_release.clone());
            std::thread::spawn(move || answer_as_stalling_guest(peer, asked, release));
        }
    });

    let state = Arc::new(ApiState::with_db(db));
    assert_eq!(state.load_persisted_machines(), vec![name.to_string()]);
    let entry = state.get_machine(name).unwrap();

    let stop = tokio::spawn(stop_machine_transaction(
        state.clone(),
        name.to_string(),
        Default::default(),
    ));
    tokio::time::timeout(Duration::from_secs(30), was_asked.recv())
        .await
        .expect("the stop never asked the guest to shut down")
        .unwrap();
    // The stop is now waiting on the guest, for as long as the guest likes.
    let unlocked = entry.try_lock().is_some();
    // Let the guest confirm before judging, so a failure does not leave the
    // stop waiting out its whole deadline.
    release.store(true, Ordering::SeqCst);
    let stopped = stop.await.unwrap();
    assert!(
        unlocked,
        "the stop held the machine's entry while it waited on the guest"
    );
    assert!(
        stopped.is_ok(),
        "the stop completes once the guest confirms: {:?}",
        stopped.err()
    );
    let record = state.db().get_vm(name).unwrap().unwrap();
    assert_eq!(record.state, RecordState::Stopped);
    assert_eq!(record.pid, None);
}

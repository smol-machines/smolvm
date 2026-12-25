#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// A volume engine on `dir/ctl.sock` that answers usage, metrics and delete,
/// and keeps every request it was sent.
fn fake_engine(dir: &Path) -> Arc<Mutex<Vec<String>>> {
    std::fs::create_dir_all(dir).unwrap();
    let listener = UnixListener::bind(dir.join("ctl.sock")).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let kept = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            // A reachability check connects and sends nothing.
            if BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap_or(0)
                == 0
            {
                continue;
            }
            let line = line.trim().to_string();
            let reply = match line.as_str() {
                "usage-by-namespace" => {
                    r#"[{"namespace":"","volumes":2,"storedBytes":3145728},{"namespace":"acme","volumes":1,"storedBytes":5368709120}]"#
                }
                "metrics" => "mighty_volumes_attached 0\nmighty_collector_last_run_age_seconds 120",
                _ => "ok",
            };
            writeln!(stream, "{reply}").unwrap();
            kept.lock().unwrap().push(line);
        }
    });
    requests
}

fn smolvm(state: &Path, args: &[&str]) -> std::process::Output {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_smolvm"))
        .arg("--state-dir")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "smolvm {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn volume_usage_and_rm_ask_the_hosts_engine() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let engine = temp.path().join("e");
    let requests = fake_engine(&engine);
    smolvm(
        &state,
        &["config", "volumes", "--dir", engine.to_str().unwrap()],
    );

    let table = String::from_utf8(smolvm(&state, &["volume", "usage"]).stdout).unwrap();
    assert!(table.contains("acme             1  5.0 GB"), "{table}");
    assert!(table.contains("Collector last ran 2m ago."), "{table}");

    let json: serde_json::Value =
        serde_json::from_slice(&smolvm(&state, &["volume", "usage", "--json"]).stdout).unwrap();
    assert_eq!(json["namespaces"][1]["namespace"], "acme");
    assert_eq!(json["namespaces"][1]["storedBytes"], 5368709120_u64);
    assert_eq!(json["collectorAgeSeconds"], 120);

    let deleted =
        String::from_utf8(smolvm(&state, &["volume", "rm", "data", "--namespace", "acme"]).stdout)
            .unwrap();
    assert_eq!(deleted.trim(), "Deleted volume 'data'");
    assert!(
        requests
            .lock()
            .unwrap()
            .contains(&"delete acme.data".to_string()),
        "{:?}",
        requests.lock().unwrap()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn damaged_pause_record_never_sends_a_delete() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let engine = temp.path().join("e");
    let requests = fake_engine(&engine);
    smolvm(
        &state,
        &["config", "volumes", "--dir", engine.to_str().unwrap()],
    );
    let db =
        smolvm::db::SmolvmDb::open_at(&state.join(".local/share/smolvm/server/smolvm.db")).unwrap();
    let mut record = smolvm::VmRecord::new("paused".into(), 1, 512, vec![], vec![], false);
    record.state = smolvm::RecordState::Paused;
    db.insert_vm("paused", &record).unwrap();
    let dir = state
        .join(".cache/smolvm/disk-volumes")
        .join(smolvm::agent::vm_dir_hash("paused"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("mounts"), "damaged").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_smolvm"))
        .arg("--state-dir")
        .arg(&state)
        .args(["volume", "rm", "data"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot verify volumes of paused machine"),
        "{stderr}"
    );
    assert!(!requests
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.starts_with("delete ")));
}

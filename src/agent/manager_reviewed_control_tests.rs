use super::*;
use crate::{config::VmRecord, db::SmolvmDb, storage::DiskFormat};

fn isolated(test: &str, run: impl FnOnce(&std::path::Path)) {
    isolated_in(test, tempfile::tempdir, run)
}

/// [`isolated`] under a root short enough that a socket bound in a machine's
/// data directory fits `sun_path` (104 bytes on macOS, whose default temporary
/// directory alone takes half of that).
fn isolated_short(test: &str, run: impl FnOnce(&std::path::Path)) {
    isolated_in(
        test,
        || tempfile::Builder::new().prefix("s").tempdir_in("/tmp"),
        run,
    )
}

fn isolated_in(
    test: &str,
    make_root: impl FnOnce() -> std::io::Result<tempfile::TempDir>,
    run: impl FnOnce(&std::path::Path),
) {
    const ROOT: &str = "SMOL_REVIEWED_CONTROL_TEST";
    if let Ok(root) = std::env::var(ROOT) {
        run(std::path::Path::new(&root));
        return;
    }
    let root = make_root().unwrap();
    std::fs::create_dir(root.path().join("rootfs")).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("agent::manager::reviewed_control_tests::{test}"),
            "--test-threads=1",
            "--nocapture",
        ])
        .env(ROOT, root.path())
        .env("SMOLVM_DATA_DIR", root.path().join("data"))
        .env("SMOLVM_AGENT_ROOTFS", root.path().join("rootfs"))
        .env("HOME", root.path().join("data"))
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn make_manager(root: &std::path::Path) -> AgentManager {
    let storage = root.join("storage");
    let overlay = root.join("overlay");
    std::fs::write(&storage, b"storage sentinel").unwrap();
    std::fs::write(&overlay, b"overlay sentinel").unwrap();
    let manager = AgentManager::new_named(
        "reviewed-control",
        root.join("rootfs"),
        StorageDisk::open_existing_with_format(&storage, DiskFormat::Raw).unwrap(),
        OverlayDisk::open_existing_with_format(&overlay, DiskFormat::Raw).unwrap(),
    )
    .unwrap();
    manager.detach();
    std::fs::create_dir_all(manager.pid_file.parent().unwrap()).unwrap();
    manager
}

fn fixture() -> (SmolvmDb, VmRecord) {
    let db = SmolvmDb::open().unwrap();
    let record = VmRecord::new("reviewed-control".into(), 1, 128, vec![], vec![], false);
    db.insert_vm(&record.name, &record).unwrap();
    let record = db.get_vm(&record.name).unwrap().unwrap();
    (db, record)
}

struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn child() -> Child {
    Child(
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap(),
    )
}

#[test]
fn retained_manager_never_adopts_a_new_pid_file_or_replacement() {
    isolated(
        "retained_manager_never_adopts_a_new_pid_file_or_replacement",
        |root| {
            let (db, record) = fixture();
            let manager = make_manager(root);
            let mut child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            let marker = format!("{pid}\n{start}");
            std::fs::write(&manager.pid_file, &marker).unwrap();
            let current = db
                .update_vm(&record.name, |r| {
                    r.pid = Some(pid);
                    r.pid_start_time = Some(start);
                })
                .unwrap()
                .unwrap();
            assert_eq!(
                manager.pid_and_start_time(),
                None,
                "a stopped handle must not adopt a newer PID file"
            );
            assert!(manager.stop().is_err());
            manager.kill_and_wait(Duration::ZERO);
            assert!(child.0.try_wait().unwrap().is_none());
            assert_eq!(std::fs::read_to_string(&manager.pid_file).unwrap(), marker);
            let fresh = make_manager(root);
            fresh.detach();
            db.remove_vm(&record.name).unwrap();
            db.insert_vm(&record.name, &current).unwrap();
            assert!(fresh.stop().is_err());
            fresh.kill_and_wait(Duration::ZERO);
            assert!(child.0.try_wait().unwrap().is_none());
            assert_eq!(std::fs::read_to_string(&manager.pid_file).unwrap(), marker);
            let mut stale = crate::embedded::handle::VmHandle::new(manager, None);
            assert!(stale
                .sync_staged_mounts(&current)
                .unwrap_err()
                .to_string()
                .contains("changed"));
        },
    );
}

#[test]
fn manager_refuses_transfer_before_shutdown_or_signal_side_effects() {
    isolated(
        "manager_refuses_transfer_before_shutdown_or_signal_side_effects",
        |root| {
            let (db, record) = fixture();
            let manager = make_manager(root);
            let mut child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            std::fs::write(&manager.pid_file, format!("{pid}\n{start}")).unwrap();
            let before = std::fs::read(&manager.pid_file).unwrap();
            let member = db.review_workload_member(&record.name).unwrap();
            db.claim_workload_transfer("moving", vec![member], &[])
                .unwrap();
            assert!(manager.stop().is_err());
            manager.kill_and_wait(Duration::ZERO);
            assert_eq!(std::fs::read(&manager.pid_file).unwrap(), before);
            assert!(child.0.try_wait().unwrap().is_none());
            assert!(!crate::agent::vm_data_dir(&record.name)
                .join("vmm-stop-requested")
                .exists());
            let mut handle = crate::embedded::handle::VmHandle::new(manager, None);
            assert!(handle
                .sync_staged_mounts(&record)
                .unwrap_err()
                .to_string()
                .contains("moving"));
            db.retire_workload_transfer("moving").unwrap();
        },
    );
}

#[test]
fn shutdown_and_cached_kill_refuse_a_recycled_process_identity() {
    isolated(
        "shutdown_and_cached_kill_refuse_a_recycled_process_identity",
        |root| {
            let (db, record) = fixture();
            let mut child = child();
            let pid = child.0.id() as i32;
            let wrong_start = process::process_start_time(pid)
                .unwrap()
                .saturating_add(123456789);
            db.update_vm(&record.name, |r| {
                r.pid = Some(pid);
                r.pid_start_time = Some(wrong_start);
            })
            .unwrap();
            let manager = make_manager(root);
            manager.inner.lock().child = Some(ChildProcess::from_identity(pid, Some(wrong_start)));
            std::fs::write(&manager.pid_file, b"keep pid file").unwrap();
            assert!(manager
                .stop_vm_process(pid, Some(wrong_start), ShutdownMode::Graceful, None)
                .is_err());
            manager.kill_and_wait(Duration::ZERO);
            assert!(child.0.try_wait().unwrap().is_none());
            assert_eq!(std::fs::read(&manager.pid_file).unwrap(), b"keep pid file");
            assert_eq!(manager.pid_and_start_time(), Some((pid, Some(wrong_start))));
        },
    );
}

/// The launch check's answer when only the PID file, then only the record,
/// names `pid` with `start`.
fn launch_checks(
    manager: &AgentManager,
    db: &SmolvmDb,
    pid: i32,
    start: Option<u64>,
) -> [Result<()>; 2] {
    let line = start.map_or(String::new(), |start| start.to_string());
    std::fs::write(&manager.pid_file, format!("{pid}\n{line}")).unwrap();
    let from_file = manager.verify_no_persisted_process();
    std::fs::remove_file(&manager.pid_file).unwrap();
    let record = |pid, start| {
        db.update_vm("reviewed-control", |r| {
            r.pid = pid;
            r.pid_start_time = start;
        })
        .unwrap()
    };
    record(Some(pid), start);
    let from_record = manager.verify_no_persisted_process();
    record(None, None);
    [from_file, from_record]
}

#[test]
fn launch_passes_a_saved_pid_that_another_process_now_has() {
    isolated(
        "launch_passes_a_saved_pid_that_another_process_now_has",
        |root| {
            let (db, _) = fixture();
            let manager = make_manager(root);
            let child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            for check in launch_checks(&manager, &db, pid, Some(start + 60_000_000)) {
                check.unwrap();
            }
        },
    );
}

#[test]
fn launch_refuses_a_saved_pid_that_may_still_be_the_vm() {
    isolated(
        "launch_refuses_a_saved_pid_that_may_still_be_the_vm",
        |root| {
            let (db, _) = fixture();
            let manager = make_manager(root);
            let child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            let mut saved = vec![Some(start), None, Some(0)];
            // Old macOS records hold seconds.
            if cfg!(target_os = "macos") {
                saved.push(Some(start / 1_000_000));
            }
            for saved in saved {
                for check in launch_checks(&manager, &db, pid, saved) {
                    let error = check.unwrap_err().to_string();
                    assert!(error.contains("refusing a second launch"), "{saved:?}");
                }
            }
            // A start time that cannot be read is not a different one.
            assert!(!process::is_reused_pid(i32::MAX, Some(start)));
        },
    );
}

#[test]
fn manager_control_fences_original_record_and_external_disks_until_release() {
    isolated(
        "manager_control_fences_original_record_and_external_disks_until_release",
        |root| {
            let (db, record) = fixture();
            let manager = make_manager(root);
            let operation = manager.reserve_control_operation().unwrap();
            let raw = rusqlite::Connection::open(SmolvmDb::default_path().unwrap()).unwrap();
            assert!(raw
                .execute("DELETE FROM vms WHERE name='reviewed-control'", [])
                .unwrap_err()
                .to_string()
                .contains("owned by recovery"));
            assert!(db
                .reserve_vm_preparation(None, manager.storage_disk.path(), &[])
                .is_err());
            assert!(db
                .reserve_vm_preparation(None, manager.overlay_disk.path(), &[])
                .is_err());
            assert!(
                manager.reserve_control_operation().is_err(),
                "ownership is not reentrant"
            );
            let other = VmRecord::new("unrelated-control".into(), 1, 128, vec![], vec![], false);
            db.insert_vm(&other.name, &other).unwrap();
            assert_eq!(db.load_all().unwrap().1.len(), 2);
            drop(operation);
            db.update_vm(&record.name, |r| r.mem = 256).unwrap();
            assert_eq!(
                std::fs::read(manager.storage_disk.path()).unwrap(),
                b"storage sentinel"
            );
        },
    );
}

#[test]
fn paused_stop_retains_ownership_through_signal_wait_and_cleanup() {
    isolated(
        "paused_stop_retains_ownership_through_signal_wait_and_cleanup",
        |root| {
            let (db, record) = fixture();
            let ready = root.join("child-ready");
            let mut child = Child(
                std::process::Command::new("sh")
                    .args([
                        "-c",
                        "trap '' TERM; touch \"$1\"; exec sleep 60",
                        "owned-test",
                    ])
                    .arg(&ready)
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.exists() {
                assert!(Instant::now() < deadline);
                assert!(child.0.try_wait().unwrap().is_none());
                std::thread::sleep(Duration::from_millis(5));
            }
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let manager = make_manager(root);
            std::fs::write(&manager.pid_file, format!("{pid}\n{start}")).unwrap();
            std::thread::scope(|scope| {
                let stopping = scope.spawn(|| manager.stop_paused());
                let raw = rusqlite::Connection::open(SmolvmDb::default_path().unwrap()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let count: i64 = raw
                        .query_row("SELECT count(*) FROM vm_recovery_owners", [], |r| r.get(0))
                        .unwrap();
                    if count == 1 {
                        break;
                    }
                    assert!(Instant::now() < deadline && !stopping.is_finished());
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(raw
                    .execute("UPDATE vms SET data=data WHERE name='reviewed-control'", [])
                    .unwrap_err()
                    .to_string()
                    .contains("owned by recovery"));
                let other = VmRecord::new("during-stop".into(), 1, 128, vec![], vec![], false);
                db.insert_vm(&other.name, &other).unwrap();
                assert!(!stopping.is_finished());
                stopping.join().unwrap().unwrap();
                assert_eq!(
                    raw.query_row("SELECT count(*) FROM vm_recovery_owners", [], |r| r
                        .get::<_, i64>(0))
                        .unwrap(),
                    0
                );
            });
            assert!(!process::is_our_process_strict(pid, Some(start)));
            assert!(!manager.pid_file.exists());
            db.update_vm(&record.name, |r| r.mark_process_stopped())
                .unwrap();
        },
    );
}

#[test]
fn staged_sync_refuses_retargeted_settings_before_connecting() {
    isolated(
        "staged_sync_refuses_retargeted_settings_before_connecting",
        |root| {
            let (db, record) = fixture();
            let manager = make_manager(root);
            let mut handle = crate::embedded::handle::VmHandle::new(manager, None);
            let mut altered = record.clone();
            altered.staged_mounts_detached_from = Some("another-machine".into());
            assert!(handle
                .sync_staged_mounts(&altered)
                .unwrap_err()
                .to_string()
                .contains("staged mount settings changed"));
            db.update_vm(&record.name, |r| r.mem = 256).unwrap();
        },
    );
}

#[test]
fn staged_sync_reviews_changes_committed_before_control_reservation() {
    isolated(
        "staged_sync_reviews_changes_committed_before_control_reservation",
        |_root| {
            let (db, reviewed) = fixture();
            let current = db
                .update_vm(&reviewed.name, |record| {
                    record.staged_mounts_detached_from = Some("changed-before-reservation".into());
                })
                .unwrap()
                .unwrap();
            let guard = db.reserve_vm_recovery(&reviewed).unwrap();
            assert!(guard
                .validate_staged_record(&reviewed)
                .unwrap_err()
                .to_string()
                .contains("settings changed"));
            guard.validate_staged_record(&current).unwrap();
            assert!(db
                .update_vm(&reviewed.name, |record| record
                    .staged_mounts_detached_from =
                    None)
                .is_err());
            drop(guard);
            db.update_vm(&reviewed.name, |record| {
                record.staged_mounts_detached_from = None
            })
            .unwrap();
        },
    );
}

fn staged_fixture(root: &std::path::Path) -> (SmolvmDb, VmRecord) {
    let (db, record) = fixture();
    let host = root.join("staged-host");
    std::fs::create_dir(&host).unwrap();
    std::fs::write(host.join("sentinel"), b"host copy").unwrap();
    db.update_vm(&record.name, |r| {
        r.staged_mounts = vec![(0, host.to_string_lossy().into_owned(), "/staged".into())];
    })
    .unwrap();
    let current = db.get_vm(&record.name).unwrap().unwrap();
    (db, current)
}

#[test]
fn staged_sync_does_not_start_a_stopped_machine_or_change_host_data() {
    isolated(
        "staged_sync_does_not_start_a_stopped_machine_or_change_host_data",
        |root| {
            let (db, record) = staged_fixture(root);
            let manager = make_manager(root);
            let error = crate::staged_mount::sync_with_manager(&record, &manager).unwrap_err();
            assert!(error.to_string().contains("must be running"));
            assert!(!manager.pid_file.exists());
            assert_eq!(db.get_vm(&record.name).unwrap().unwrap().pid, None);
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

#[test]
fn staged_sync_preserves_saved_execution_and_host_data() {
    isolated(
        "staged_sync_preserves_saved_execution_and_host_data",
        |root| {
            let (db, record) = staged_fixture(root);
            db.update_vm(&record.name, |r| {
                r.paused_checkpoint = Some("saved-checkpoint".into())
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = make_manager(root);
            let error = crate::staged_mount::sync_with_manager(&record, &manager).unwrap_err();
            assert!(error
                .to_string()
                .contains("saved execution must be resumed"));
            assert_eq!(
                db.get_vm(&record.name).unwrap().unwrap().paused_checkpoint,
                record.paused_checkpoint
            );
            assert!(!manager.pid_file.exists());
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

#[test]
fn failed_staged_sync_releases_ownership_and_preserves_the_running_process() {
    isolated(
        "failed_staged_sync_releases_ownership_and_preserves_the_running_process",
        |root| {
            let (db, record) = staged_fixture(root);
            let mut child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = make_manager(root);
            assert!(crate::staged_mount::sync_with_manager(&record, &manager).is_err());
            assert!(child.0.try_wait().unwrap().is_none());
            assert_eq!(db.get_vm(&record.name).unwrap().unwrap().pid, Some(pid));
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

#[test]
fn power_off_ends_the_reviewed_execution_without_guest_sync() {
    isolated(
        "power_off_ends_the_reviewed_execution_without_guest_sync",
        |root| {
            let (db, record) = staged_fixture(root);
            let child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.state = crate::config::RecordState::Running;
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = make_manager(root);
            std::fs::write(&manager.pid_file, format!("{pid}\n{start}")).unwrap();
            assert!(manager.power_off_persisted(&record, pid + 1).is_err());
            assert!(process::is_our_process_strict(pid, Some(start)));
            let stopped = manager.power_off_persisted(&record, pid).unwrap();
            assert!(!process::is_our_process_strict(pid, Some(start)));
            assert_eq!(stopped.pid, None);
            assert!(stopped.restart.user_stopped);
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            assert_eq!(
                std::fs::read(root.join("storage")).unwrap(),
                b"storage sentinel"
            );
        },
    );
}

#[test]
fn stop_force_cli_ends_an_unresponsive_execution_and_retains_disks() {
    isolated(
        "stop_force_cli_ends_an_unresponsive_execution_and_retains_disks",
        |root| {
            let (db, record) = staged_fixture(root);
            let dir = ensure_vm_dir(&record.name).unwrap();
            let storage = dir.join(crate::storage::STORAGE_DISK_FILENAME);
            let overlay = dir.join(crate::storage::OVERLAY_DISK_FILENAME);
            std::fs::write(&storage, b"storage sentinel").unwrap();
            std::fs::write(&overlay, b"overlay sentinel").unwrap();
            let child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.state = crate::config::RecordState::Running;
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = AgentManager::for_existing_vm_record(&record).unwrap();
            manager.detach();
            std::fs::write(&manager.pid_file, format!("{pid}\n{start}")).unwrap();
            // There is no agent socket: any guest sync would fail. Exercise
            // the command dispatcher, not just the manager's force-stop API.
            let stop = |pid| {
                crate::cli::machine::StopCmd {
                    name: Some(record.name.clone()),
                    timeout: None,
                    force: true,
                    pid,
                }
                .run()
            };
            let stale_pid = std::process::id() as i32;
            assert!(stop(Some(stale_pid)).is_err());
            assert!(process::is_our_process_strict(pid, Some(start)));
            assert_eq!(db.get_vm(&record.name).unwrap().unwrap().pid, Some(pid));
            stop(Some(pid)).unwrap();
            assert!(!process::is_our_process_strict(pid, Some(start)));
            let stopped = db.get_vm(&record.name).unwrap().unwrap();
            assert_eq!(stopped.pid, None);
            assert!(stopped.restart.user_stopped);
            assert_eq!(std::fs::read(&storage).unwrap(), b"storage sentinel");
            assert_eq!(std::fs::read(&overlay).unwrap(), b"overlay sentinel");
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            assert!(stop(Some(pid)).is_err());
            stop(None).unwrap(); // A repeated force stop is idempotent.
            db.update_vm(&record.name, |r| {
                r.paused_checkpoint = Some("saved-checkpoint".into());
            })
            .unwrap();
            assert!(stop(None)
                .unwrap_err()
                .to_string()
                .contains("saved execution"));
            assert_eq!(
                db.get_vm(&record.name)
                    .unwrap()
                    .unwrap()
                    .paused_checkpoint
                    .as_deref(),
                Some(std::path::Path::new("saved-checkpoint"))
            );
            assert_eq!(
                crate::cli::vm_common::force_stop_vm_named("missing", Some(pid))
                    .unwrap_err()
                    .code(),
                "NOT_FOUND"
            );
        },
    );
}

#[test]
fn persisted_stop_retains_ownership_until_stopped_state_is_published() {
    isolated(
        "persisted_stop_retains_ownership_until_stopped_state_is_published",
        |root| {
            let (db, record) = fixture();
            let child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = make_manager(root);
            std::fs::write(&manager.pid_file, format!("{pid}\n{start}")).unwrap();
            let operation = manager.reserve_control_operation().unwrap();
            operation.validate_staged_record(&record).unwrap();
            manager
                .stop_owned(&operation, ShutdownMode::WithoutGuest, None)
                .unwrap();
            assert!(!process::is_our_process_strict(pid, Some(start)));
            assert_eq!(db.get_vm(&record.name).unwrap().unwrap().pid, Some(pid));
            let raw = rusqlite::Connection::open(SmolvmDb::default_path().unwrap()).unwrap();
            assert!(raw
                .execute("UPDATE vms SET data=data WHERE name='reviewed-control'", [])
                .unwrap_err()
                .to_string()
                .contains("owned by recovery"));
            let stopped = operation.finish_stop().unwrap();
            assert_eq!(stopped.pid, None);
            assert!(stopped.restart.user_stopped);
            assert_eq!(stopped.database_identity, record.database_identity);
            assert_eq!(db.get_vm(&record.name).unwrap().unwrap().pid, None);
            db.admit_machine_mutation(&record.name).unwrap();
            assert_eq!(
                std::fs::read(root.join("storage")).unwrap(),
                b"storage sentinel"
            );
        },
    );
}

#[test]
fn a_control_operation_cannot_be_used_by_another_manager() {
    isolated(
        "a_control_operation_cannot_be_used_by_another_manager",
        |root| {
            let (db, record) = fixture();
            let manager = make_manager(root);
            let other = make_manager(root);
            let operation = manager.reserve_control_operation().unwrap();
            assert!(other
                .stop_owned(&operation, ShutdownMode::WithoutGuest, None)
                .unwrap_err()
                .to_string()
                .contains("another manager"));
            assert!(
                crate::staged_mount::sync_with_operation(&record, &other, &operation)
                    .unwrap_err()
                    .to_string()
                    .contains("another manager")
            );
            drop(operation);
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

#[test]
fn persisted_stop_of_a_stopped_staged_machine_never_boots_or_syncs() {
    isolated(
        "persisted_stop_of_a_stopped_staged_machine_never_boots_or_syncs",
        |root| {
            let (db, record) = staged_fixture(root);
            let manager = make_manager(root);
            let stopped = manager.stop_persisted(&record, None).unwrap();
            assert_eq!(stopped.pid, None);
            assert!(stopped.restart.user_stopped);
            assert!(!manager.pid_file.exists());
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            manager.stop_persisted(&stopped, None).unwrap();
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

#[test]
fn failed_persisted_stop_preserves_execution_and_releases_ownership() {
    isolated(
        "failed_persisted_stop_preserves_execution_and_releases_ownership",
        |root| {
            let (db, record) = staged_fixture(root);
            let mut child = child();
            let pid = child.0.id() as i32;
            let start = process::process_start_time(pid).unwrap();
            db.update_vm(&record.name, |r| {
                r.pid = Some(pid);
                r.pid_start_time = Some(start);
            })
            .unwrap();
            let record = db.get_vm(&record.name).unwrap().unwrap();
            let manager = make_manager(root);
            assert!(manager.stop_persisted(&record, None).is_err());
            assert!(child.0.try_wait().unwrap().is_none());
            let after = db.get_vm(&record.name).unwrap().unwrap();
            assert_eq!(
                (after.pid, after.pid_start_time),
                (record.pid, record.pid_start_time)
            );
            assert!(!after.restart.user_stopped);
            assert_eq!(
                std::fs::read(root.join("staged-host/sentinel")).unwrap(),
                b"host copy"
            );
            db.admit_machine_mutation(&record.name).unwrap();
        },
    );
}

/// Root never writes the running configuration through a link planted beside
/// it in the machine's directory, nor reads one through a link at its name.
#[test]
fn running_config_is_never_written_or_read_through_a_link() {
    isolated(
        "running_config_is_never_written_or_read_through_a_link",
        |root| {
            let manager = make_manager(root);
            let victim = root.join("victim");
            std::fs::write(&victim, b"root's").unwrap();
            let tmp = manager.config_file.with_extension("json.tmp");
            std::os::unix::fs::symlink(&victim, &tmp).unwrap();
            manager.save_running_config(&[], &[], &VmResources::default());
            assert_eq!(std::fs::read(&victim).unwrap(), b"root's");
            assert!(manager.load_running_config().is_ok(), "the config is saved");

            let elsewhere = root.join("elsewhere.json");
            std::fs::copy(&manager.config_file, &elsewhere).unwrap();
            std::fs::remove_file(&manager.config_file).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &manager.config_file).unwrap();
            assert!(manager.load_running_config().is_err());
            assert_eq!(forkable_in_running_config(&manager.config_file), None);
        },
    );
}

/// A credentials socket replaced by a link to a socket elsewhere is refused
/// before anything is sent: a machine's values never reach another listener.
/// The machine's own socket, served by this user, still takes them.
#[test]
fn live_changes_refuse_a_socket_replaced_by_a_link() {
    isolated_short("live_changes_refuse_a_socket_replaced_by_a_link", |root| {
        use std::io::{Read, Write};
        let dir = vm_data_dir("linked-socket");
        std::fs::create_dir_all(&dir).unwrap();
        let ours = dir.join(crate::credentials::CREDENTIALS_SOCKET);
        let decoy = root.join("decoy.sock");
        let listener = std::os::unix::net::UnixListener::bind(&decoy).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::os::unix::fs::symlink(&decoy, &ours).unwrap();
        let values = std::collections::BTreeMap::from([(
            "notion".to_string(),
            zeroize::Zeroizing::new("secret".to_string()),
        )]);
        assert!(apply_live_credential_values("linked-socket", &values).is_err());
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the linked socket was connected to"
        );
        // a second name for the socket elsewhere (a hard link) is refused the same way
        std::fs::remove_file(&ours).unwrap();
        std::fs::hard_link(&decoy, &ours).unwrap();
        assert!(apply_live_credential_values("linked-socket", &values).is_err());
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the hard-linked socket was connected to"
        );

        std::fs::remove_file(&ours).unwrap();
        let own = std::os::unix::net::UnixListener::bind(&ours).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = own.accept().unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).unwrap();
            stream.write_all(b"ok").unwrap();
            request
        });
        apply_live_credential_values("linked-socket", &values).unwrap();
        assert!(server.join().unwrap().contains("secret"));
    });
}

/// A machine whose directory's path is past `sun_path` (a long state
/// directory or user name) still takes live changes on the control socket its
/// boot process serves, which binds such a path through a temporary alias.
#[test]
fn live_changes_reach_a_machine_whose_socket_path_is_long() {
    isolated_in(
        "live_changes_reach_a_machine_whose_socket_path_is_long",
        || {
            tempfile::Builder::new()
                .prefix(&"long".repeat(20))
                .tempdir()
        },
        |_| {
            let dir = vm_data_dir("long-socket");
            std::fs::create_dir_all(&dir).unwrap();
            let ours = dir.join(crate::credentials::CREDENTIALS_SOCKET);
            assert!(ours.as_os_str().len() > 108, "{}", ours.display());
            let (sent, received) = std::sync::mpsc::channel();
            crate::network::launch::serve_control_socket(
                ours.clone(),
                "long-socket-test",
                1024 * 1024,
                move |request| {
                    let _ = sent.send(request.to_string());
                    Ok(())
                },
            );
            assert!(ours.exists(), "the control socket is served");
            let values = std::collections::BTreeMap::from([(
                "notion".to_string(),
                zeroize::Zeroizing::new("secret".to_string()),
            )]);
            apply_live_credential_values("long-socket", &values).unwrap();
            assert!(received.recv().unwrap().contains("secret"));
        },
    );
}

/// What answers on a live-change socket may be the machine's own user: a
/// reply without end is refused at the byte limit instead of being held in
/// memory, and one trickled inside every read timeout still ends at the one
/// deadline.
#[test]
fn a_live_reply_is_capped_and_ends_at_one_deadline() {
    use std::io::{Read, Write};
    let (stream, mut peer) = crate::platform::uds::UdsStream::pair().unwrap();
    let flood = std::thread::spawn(move || {
        let mut request = String::new();
        peer.read_to_string(&mut request).unwrap();
        while peer.write_all(&[b'a'; 4096]).is_ok() {}
        request
    });
    let started = Instant::now();
    let refusal = exchange_live_request(stream, "18080:80\n", Duration::from_secs(5)).unwrap_err();
    assert_eq!(refusal, "reply exceeds byte limit");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(flood.join().unwrap(), "18080:80\n");

    let (stream, mut peer) = crate::platform::uds::UdsStream::pair().unwrap();
    let trickle = std::thread::spawn(move || {
        while peer.write_all(b"a").is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let started = Instant::now();
    let refusal =
        exchange_live_request(stream, "18080:80\n", Duration::from_millis(300)).unwrap_err();
    assert!(refusal.starts_with("no reply within"), "{refusal}");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(2),
        "the trickled reply was read for {elapsed:?}"
    );
    trickle.join().unwrap();
}

/// A request longer than the socket buffer does not wait on a peer that never
/// reads it, and reaches whole a peer that does.
#[test]
fn a_live_request_never_read_ends_at_the_deadline() {
    use std::io::{Read, Write};
    let request = "cidr 192.0.2.0/24\n".repeat(64 * 1024);
    let (stream, peer) = crate::platform::uds::UdsStream::pair().unwrap();
    let started = Instant::now();
    let refusal = exchange_live_request(stream, &request, Duration::from_millis(300)).unwrap_err();
    assert!(refusal.starts_with("no reply within"), "{refusal}");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "the unread request was held for {elapsed:?}"
    );
    drop(peer);

    let (stream, mut peer) = crate::platform::uds::UdsStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut received = String::new();
        peer.read_to_string(&mut received).unwrap();
        peer.write_all(b"ok\n").unwrap();
        received
    });
    let reply = exchange_live_request(stream, &request, Duration::from_secs(5)).unwrap();
    assert_eq!(reply, "ok\n");
    assert!(
        server.join().unwrap() == request,
        "the request arrived whole"
    );
}

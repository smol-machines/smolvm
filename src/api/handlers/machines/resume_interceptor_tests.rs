use super::*;
use axum::{
    http::{Request, StatusCode},
    routing::post,
    Router,
};
use tower::ServiceExt;

fn paused_state(mediated: bool) -> (tempfile::TempDir, Arc<ApiState>, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let db = crate::db::SmolvmDb::open_at(&dir.path().join("test.db")).unwrap();
    let artifact = dir.path().join("pause.smolcheckpoint");
    // A valid binding must get past request validation and fail at checkpoint
    // verification, without needing a hypervisor.
    std::fs::write(&artifact, b"saved execution sentinel").unwrap();
    let mut record = VmRecord::new("resume-binding".into(), 1, 512, vec![], vec![], true);
    record.state = RecordState::Paused;
    record.paused_checkpoint = Some(artifact.clone());
    record.external_interceptor_required = true;
    record.mediated_egress_required = mediated;
    db.insert_vm(&record.name, &record).unwrap();
    (dir, Arc::new(ApiState::with_db(db)), artifact)
}

async fn ask(state: Arc<ApiState>, body: &str) -> (StatusCode, String) {
    let router = Router::new()
        .route("/machines/{name}/resume", post(resume_machine))
        .with_state(state);
    let response = router
        .oneshot(
            Request::post("/machines/resume-binding/resume")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn resume_binding_errors_are_400_and_keep_saved_execution() {
    let token = "a5".repeat(32);
    for mediated in [false, true] {
        let (_dir, state, artifact) = paused_state(mediated);
        let binding = |address: &str, token: &str, mode: bool| {
            format!(
                r#"{{"egressInterceptor":{{"address":"{address}","token":"{token}","mediated":{mode}}}}}"#
            )
        };
        let mut rejected = vec![
            String::new(),
            "{}".into(),
            "{bad json".into(),
            binding("127.0.0.1:12345", "secret-must-not-appear", mediated),
            binding("192.0.2.1:12345", &token, mediated),
            binding("127.0.0.1:0", &token, mediated),
            binding("127.0.0.1:12345", &"00".repeat(32), mediated),
        ];
        if mediated {
            rejected.push(binding("127.0.0.1:12345", &token, false));
        }
        for body in rejected {
            // No binding survives in this fresh server registry.
            let fresh = Arc::new(ApiState::with_db(state.db().clone()));
            let (status, message) = ask(fresh, &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
            assert!(!message.contains("secret-must-not-appear"));
            assert!(!message.contains(&token));
            let after = state.db().get_vm("resume-binding").unwrap().unwrap();
            assert_eq!(after.state, RecordState::Paused);
            assert_eq!(after.paused_checkpoint.as_ref(), Some(&artifact));
            assert_eq!(
                std::fs::read(&artifact).unwrap(),
                b"saved execution sentinel"
            );
        }
        let (status, message) =
            ask(state.clone(), &binding("127.0.0.1:12345", &token, mediated)).await;
        assert_ne!(
            status,
            StatusCode::BAD_REQUEST,
            "valid binding refused: {message}"
        );
        assert!(!status.is_success(), "invalid checkpoint must not boot");
        assert!(state
            .db()
            .get_vm("resume-binding")
            .unwrap()
            .unwrap()
            .paused_checkpoint
            .is_some());
        assert_eq!(
            std::fs::read(&artifact).unwrap(),
            b"saved execution sentinel"
        );
    }
}

#[tokio::test]
async fn resume_without_binding_remains_compatible_for_unmediated_machines() {
    let (_dir, state, artifact) = paused_state(false);
    state
        .db()
        .update_vm_durable("resume-binding", |r| {
            r.external_interceptor_required = false
        })
        .unwrap();
    for body in ["", "{}", " \n"] {
        let (status, message) = ask(state.clone(), body).await;
        assert_ne!(status, StatusCode::BAD_REQUEST, "{message}");
        assert!(!status.is_success());
        assert_eq!(
            std::fs::read(&artifact).unwrap(),
            b"saved execution sentinel"
        );
    }
}

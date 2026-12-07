use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use altor_proto::{ErrorBody, VaultDoc};
use altor_server::store::Store;
use altor_server::{AppState, build_app};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

struct Fixture {
    _dir: tempfile::TempDir,
    db: std::path::PathBuf,
    token: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.db");
    let token = Store::open(&db).unwrap().init_token(false).unwrap();
    Fixture { _dir: dir, db, token }
}

fn app(db: &Path) -> Router {
    build_app(AppState { store: Arc::new(Store::open(db).unwrap()) })
}

fn doc(vault_id: &str, updated_at: i64) -> VaultDoc {
    VaultDoc {
        vault_id: vault_id.into(),
        salt: "c2FsdA".into(),
        kdf_params: serde_json::json!({"m": 65536, "t": 3, "p": 4}),
        wrapped_key: "d3JhcHBlZA".into(),
        key_check: "Y2hlY2s".into(),
        updated_at,
    }
}

async fn send(app: &Router, method: Method, uri: &str, token: Option<&str>, body: Option<&VaultDoc>) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let body = match body {
        Some(d) => {
            req = req.header("content-type", "application/json");
            Body::from(serde_json::to_vec(d).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

#[tokio::test]
async fn vault_requires_correct_bearer_token() {
    let f = fixture();
    let app = app(&f.db);
    let (status, body) = send(&app, Method::GET, "/v1/vault", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(serde_json::from_slice::<ErrorBody>(&body).is_ok());
    assert_eq!(send(&app, Method::GET, "/v1/vault", Some("wrong"), None).await.0, StatusCode::UNAUTHORIZED);
    assert_ne!(send(&app, Method::GET, "/v1/vault", Some(&f.token), None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_needs_no_token() {
    let f = fixture();
    assert_eq!(send(&app(&f.db), Method::GET, "/v1/health", None, None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn vault_is_404_then_roundtrips_after_put() {
    let f = fixture();
    let app = app(&f.db);
    let t = Some(f.token.as_str());
    assert_eq!(send(&app, Method::GET, "/v1/vault", t, None).await.0, StatusCode::NOT_FOUND);
    let d = doc("v1", 100);
    assert_eq!(send(&app, Method::PUT, "/v1/vault", t, Some(&d)).await.0, StatusCode::OK);
    let (status, body) = send(&app, Method::GET, "/v1/vault", t, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<VaultDoc>(&body).unwrap(), d);
}

#[tokio::test]
async fn put_with_different_vault_id_is_409_and_keeps_stored_doc() {
    let f = fixture();
    let app = app(&f.db);
    let t = Some(f.token.as_str());
    let stored = doc("v1", 100);
    send(&app, Method::PUT, "/v1/vault", t, Some(&stored)).await;
    let (status, _) = send(&app, Method::PUT, "/v1/vault", t, Some(&doc("other", 999))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, body) = send(&app, Method::GET, "/v1/vault", t, None).await;
    assert_eq!(serde_json::from_slice::<VaultDoc>(&body).unwrap(), stored);
}

#[tokio::test]
async fn put_older_than_stored_is_409_with_current_doc() {
    let f = fixture();
    let app = app(&f.db);
    let t = Some(f.token.as_str());
    let stored = doc("v1", 200);
    send(&app, Method::PUT, "/v1/vault", t, Some(&stored)).await;
    let (status, body) = send(&app, Method::PUT, "/v1/vault", t, Some(&doc("v1", 100))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(serde_json::from_slice::<VaultDoc>(&body).unwrap(), stored);
    let newer = doc("v1", 300);
    assert_eq!(send(&app, Method::PUT, "/v1/vault", t, Some(&newer)).await.0, StatusCode::OK);
    let (_, body) = send(&app, Method::GET, "/v1/vault", t, None).await;
    assert_eq!(serde_json::from_slice::<VaultDoc>(&body).unwrap(), newer);
}

#[test]
fn init_stores_only_the_token_hash() {
    let f = fixture();
    let mut bytes = std::fs::read(&f.db).unwrap();
    if let Ok(wal) = std::fs::read(f.db.with_extension("db-wal")) {
        bytes.extend(wal);
    }
    let needle = f.token.as_bytes();
    assert!(!bytes.windows(needle.len()).any(|w| w == needle));
}

#[tokio::test]
async fn init_refuses_existing_token_and_rotate_invalidates_old() {
    let f = fixture();
    let store = Store::open(&f.db).unwrap();
    assert!(store.init_token(false).is_err());
    let new_token = store.init_token(true).unwrap();
    drop(store);
    let app = app(&f.db);
    assert_ne!(send(&app, Method::GET, "/v1/vault", Some(&new_token), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, Method::GET, "/v1/vault", Some(&f.token), None).await.0, StatusCode::UNAUTHORIZED);
}

#[test]
fn init_cli_refuses_second_run_without_rotate() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.db");
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_altor-server"))
            .args(["init", "--data"])
            .arg(&db)
            .args(extra)
            .output()
            .unwrap()
    };
    let first = run(&[]);
    assert!(first.status.success());
    assert!(!String::from_utf8_lossy(&first.stdout).trim().is_empty());
    assert!(!run(&[]).status.success());
    assert!(run(&["--rotate"]).status.success());
}

#[test]
fn serve_without_init_exits_nonzero_before_binding() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.db");
    let out = Command::new(env!("CARGO_BIN_EXE_altor-server"))
        .args(["serve", "--port", "0", "--data"])
        .arg(&db)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("altor-server init"));
}

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use altor_proto::{ErrorBody, ItemsPage, PushItem, PushResult, VaultDoc};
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
        version: 2,
        vault_id: vault_id.into(),
        salt: "c2FsdA".into(),
        kdf_params: serde_json::json!({"m": 65536, "t": 3, "p": 4}),
        wrapped_key: "d3JhcHBlZA".into(),
        key_check: "Y2hlY2s".into(),
        updated_at,
        mac: "bWFj".into(),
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
async fn database_from_before_the_vault_mac_still_serves_its_doc_marked_version_1() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.db");
    let old = rusqlite::Connection::open(&db).unwrap();
    old.execute_batch(
        "CREATE TABLE vault (id INTEGER PRIMARY KEY CHECK (id = 1), vault_id TEXT NOT NULL, salt TEXT NOT NULL,
             kdf_params TEXT NOT NULL, wrapped_key TEXT NOT NULL, key_check TEXT NOT NULL, updated_at INTEGER NOT NULL);
         INSERT INTO vault VALUES (1, 'v1', 'c2FsdA', '{}', 'd3JhcHBlZA', 'Y2hlY2s', 100);",
    )
    .unwrap();
    drop(old);
    let token = Store::open(&db).unwrap().init_token(false).unwrap();

    let (status, body) = send(&app(&db), Method::GET, "/v1/vault", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let served = serde_json::from_slice::<VaultDoc>(&body).unwrap();
    assert_eq!((served.version, served.mac.as_str(), served.updated_at), (1, "", 100));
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

// ---- items ----

const VAULT: &str = "v1";

async fn call(app: &Router, method: Method, uri: &str, token: &str, vault_id: Option<&str>, body: Option<Vec<u8>>) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    if let Some(v) = vault_id {
        req = req.header(altor_proto::VAULT_ID_HEADER, v);
    }
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Body::from(b)
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

/// Fixture with vault `v1` already stored.
async fn vault_fixture() -> (Fixture, Router) {
    let f = fixture();
    let app = app(&f.db);
    assert_eq!(send(&app, Method::PUT, "/v1/vault", Some(&f.token), Some(&doc(VAULT, 1))).await.0, StatusCode::OK);
    (f, app)
}

fn item(id: &str, base_rev: i64, ciphertext: &str) -> PushItem {
    PushItem { id: id.into(), kind: "host".into(), base_rev, ciphertext: ciphertext.into(), deleted: false, updated_at: 10 }
}

async fn push(app: &Router, token: &str, items: &[PushItem]) -> PushResult {
    let (status, body) = call(app, Method::POST, "/v1/items", token, Some(VAULT), Some(serde_json::to_vec(items).unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

async fn pull(app: &Router, token: &str, since: i64) -> ItemsPage {
    let (status, body) = call(app, Method::GET, &format!("/v1/items?since={since}"), token, Some(VAULT), None).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

fn rev_of(result: &PushResult, id: &str) -> i64 {
    result.applied.iter().find(|a| a.id == id).unwrap_or_else(|| panic!("{id} not applied")).rev
}

fn error_code(body: &[u8]) -> String {
    serde_json::from_slice::<ErrorBody>(body).unwrap().error
}

#[tokio::test]
async fn since_returns_only_newer_rows_in_ascending_rev_order() {
    let (f, app) = vault_fixture().await;
    let first = push(&app, &f.token, &[item("a", 0, "YQ"), item("b", 0, "Yg"), item("c", 0, "Yw")]).await;
    let a_rev = rev_of(&first, "a");
    let b_rev = rev_of(&first, "b");
    let updated = push(&app, &f.token, &[item("a", a_rev, "YTI")]).await;

    let page = pull(&app, &f.token, b_rev).await;
    let ids: Vec<&str> = page.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["c", "a"]);
    assert!(page.items.iter().all(|i| i.rev > b_rev));
    assert!(page.items.windows(2).all(|w| w[0].rev < w[1].rev));
    assert_eq!(page.items[1].ciphertext, "YTI");
    assert_eq!(page.latest_rev, rev_of(&updated, "a"));
}

#[tokio::test]
async fn new_item_gets_rev_above_every_existing_rev() {
    let (f, app) = vault_fixture().await;
    let first = push(&app, &f.token, &[item("a", 0, "YQ"), item("b", 0, "Yg")]).await;
    push(&app, &f.token, &[item("a", rev_of(&first, "a"), "YTI")]).await;
    let max_existing = pull(&app, &f.token, 0).await.items.iter().map(|i| i.rev).max().unwrap();

    let added = push(&app, &f.token, &[item("c", 0, "Yw")]).await;
    assert!(added.conflicts.is_empty());
    assert!(rev_of(&added, "c") > max_existing);
}

#[tokio::test]
async fn stale_base_rev_is_a_conflict_carrying_the_current_row() {
    let (f, app) = vault_fixture().await;
    let r1 = rev_of(&push(&app, &f.token, &[item("a", 0, "djE")]).await, "a");
    push(&app, &f.token, &[item("a", r1, "djI")]).await;
    let before = pull(&app, &f.token, 0).await;

    let result = push(&app, &f.token, &[item("a", r1, "c3RhbGU")]).await;
    assert!(result.applied.is_empty());
    assert_eq!(result.conflicts, before.items);
    assert_eq!(pull(&app, &f.token, 0).await, before);
}

#[tokio::test]
async fn mixed_batch_applies_valid_items_and_reports_stale_ones() {
    let (f, app) = vault_fixture().await;
    let a_rev = rev_of(&push(&app, &f.token, &[item("a", 0, "YQ")]).await, "a");
    let a_row = pull(&app, &f.token, 0).await.items[0].clone();

    let result = push(&app, &f.token, &[item("b", 0, "Yg"), item("a", 0, "eA"), item("a", a_rev + 7, "eQ")]).await;
    assert_eq!(result.applied.len(), 1);
    assert!(rev_of(&result, "b") > a_rev);
    assert_eq!(result.conflicts, vec![a_row.clone(), a_row.clone()]);
    let page = pull(&app, &f.token, 0).await;
    assert_eq!(page.items.iter().find(|i| i.id == "a").unwrap(), &a_row);
    assert!(page.items.iter().any(|i| i.id == "b"));
}

#[tokio::test]
async fn tombstones_are_kept_and_returned_by_later_queries() {
    let (f, app) = vault_fixture().await;
    let r1 = rev_of(&push(&app, &f.token, &[item("a", 0, "YQ")]).await, "a");
    let tomb = PushItem { deleted: true, ciphertext: String::new(), ..item("a", r1, "") };
    let r2 = rev_of(&push(&app, &f.token, &[tomb]).await, "a");

    for uri in ["/v1/items", "/v1/items/a", "/v1/items?id=a"] {
        let (status, _) = call(&app, Method::DELETE, uri, &f.token, Some(VAULT), None).await;
        assert!(!status.is_success(), "DELETE {uri} -> {status}");
    }
    for since in [0, r1] {
        let page = pull(&app, &f.token, since).await;
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id, "a");
        assert!(page.items[0].deleted);
        assert_eq!(page.items[0].rev, r2);
    }
}

#[tokio::test]
async fn revs_strictly_increase_across_batches_and_restarts() {
    let (f, app) = vault_fixture().await;
    let r1 = rev_of(&push(&app, &f.token, &[item("a", 0, "YQ")]).await, "a");
    let r2 = rev_of(&push(&app, &f.token, &[item("b", 0, "Yg")]).await, "b");
    assert!(r2 > r1);
    drop(app);

    let restarted = self::app(&f.db);
    let r3 = rev_of(&push(&restarted, &f.token, &[item("c", 0, "Yw")]).await, "c");
    assert!(r3 > r2);
    let r4 = rev_of(&push(&restarted, &f.token, &[item("a", r1, "YTI")]).await, "a");
    assert!(r4 > r3);
}

#[tokio::test]
async fn push_body_over_8_mib_is_413() {
    let (f, app) = vault_fixture().await;
    let ciphertext = "A".repeat(8 * 1024 * 1024);
    let body = serde_json::to_vec(&[item("big", 0, &ciphertext)]).unwrap();
    let (status, _) = call(&app, Method::POST, "/v1/items", &f.token, Some(VAULT), Some(body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(pull(&app, &f.token, 0).await.items.is_empty());
}

#[tokio::test]
async fn items_refuse_a_different_vault_id_and_leave_rows_unchanged() {
    let (f, app) = vault_fixture().await;
    push(&app, &f.token, &[item("a", 0, "YQ")]).await;
    let before = pull(&app, &f.token, 0).await;
    let batch = serde_json::to_vec(&[item("b", 0, "Yg")]).unwrap();

    let (status, body) = call(&app, Method::GET, "/v1/items?since=0", &f.token, Some("other"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "vault_mismatch");
    let (status, body) = call(&app, Method::POST, "/v1/items", &f.token, Some("other"), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "vault_mismatch");

    assert_eq!(call(&app, Method::GET, "/v1/items?since=0", &f.token, None, None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, Method::POST, "/v1/items", &f.token, None, Some(batch)).await.0, StatusCode::BAD_REQUEST);

    assert_eq!(pull(&app, &f.token, 0).await, before);
}

#[tokio::test]
async fn items_are_409_when_no_vault_is_stored() {
    let f = fixture();
    let app = app(&f.db);
    let (status, body) = call(&app, Method::GET, "/v1/items?since=0", &f.token, Some(VAULT), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "no_vault");
    let batch = serde_json::to_vec(&[item("a", 0, "YQ")]).unwrap();
    let (status, body) = call(&app, Method::POST, "/v1/items", &f.token, Some(VAULT), Some(batch)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&body), "no_vault");

    send(&app, Method::PUT, "/v1/vault", Some(&f.token), Some(&doc(VAULT, 1))).await;
    assert!(pull(&app, &f.token, 0).await.items.is_empty());
}

#[tokio::test]
async fn latest_rev_never_exceeds_the_returned_rows() {
    let (f, app) = vault_fixture().await;
    let pushed = push(&app, &f.token, &[item("a", 0, "YQ"), item("b", 0, "Yg")]).await;
    let max_row = rev_of(&pushed, "b").max(rev_of(&pushed, "a"));
    // The global counter can run ahead of the rows a reader sees (a batch committed after its SELECT).
    rusqlite::Connection::open(&f.db)
        .unwrap()
        .execute("UPDATE meta SET value = '100' WHERE key = 'rev'", [])
        .unwrap();

    assert_eq!(pull(&app, &f.token, 0).await.latest_rev, max_row);
    let empty = pull(&app, &f.token, max_row).await;
    assert!(empty.items.is_empty());
    assert_eq!(empty.latest_rev, max_row);
    assert_eq!(pull(&app, &f.token, 50).await.latest_rev, 50);
}

#[tokio::test]
async fn since_must_be_a_non_negative_integer() {
    let (f, app) = vault_fixture().await;
    for uri in ["/v1/items", "/v1/items?since=abc", "/v1/items?since=-1"] {
        let (status, _) = call(&app, Method::GET, uri, &f.token, Some(VAULT), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }
}

#[tokio::test]
async fn invalid_items_are_400_and_nothing_is_stored() {
    let (f, app) = vault_fixture().await;
    let bad = [
        PushItem { id: "x".repeat(65), ..item("", 0, "YQ") },
        PushItem { id: String::new(), ..item("", 0, "YQ") },
        PushItem { kind: "k".repeat(33), ..item("a", 0, "YQ") },
        item("a", 0, "not base64!"),
    ];
    for it in bad {
        let body = serde_json::to_vec(&[item("ok", 0, "YQ"), it.clone()]).unwrap();
        let (status, _) = call(&app, Method::POST, "/v1/items", &f.token, Some(VAULT), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{it:?}");
    }
    assert!(pull(&app, &f.token, 0).await.items.is_empty());
    let at_limit = PushItem { id: "x".repeat(64), kind: "k".repeat(32), ..item("", 0, "YWJj") };
    assert_eq!(push(&app, &f.token, &[at_limit]).await.applied.len(), 1);
}

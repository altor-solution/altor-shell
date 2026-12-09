//! Accounts mode over HTTP: sign-in, sessions, devices, credential change, rate limits.
//!
//! The app is built in-process with `build_accounts_app`; every request carries a peer address
//! (`ConnectInfo`) so per-IP and per-network limits see distinct clients. Time-based rules run on
//! a per-test clock injected into `Control`. The server treats an authKey as 32 opaque bytes, so
//! fixed byte patterns stand in for real 2SKD keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::task::Poll;
use std::time::Duration;

use altor_proto::{ItemsPage, PushItem, VaultDoc};
use altor_server::auth::{ProxyNet, trust_proxies};
use altor_server::control::{
    AccountStatus, CONTROL_FILE, Control, PEPPER_FILE, Pepper, StatusChange, init_data_dir,
};
use altor_server::store::Store;
use altor_server::tenants::{TENANTS_DIR, TenantRegistry};
use altor_server::{AccountsState, AppState, build_accounts_app, build_app};
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

// ---- clock ----

const START_MS: i64 = 1_765_000_000_000;
const SECOND: i64 = 1000;
const MINUTE: i64 = 60 * SECOND;
const DAY: i64 = 24 * 60 * MINUTE;

/// A clock private to the calling test: `Control` takes a plain `fn`, so each expansion site
/// gets its own static. Returns the handle to move time and the function to inject.
macro_rules! test_clock {
    () => {{
        static NOW: AtomicI64 = AtomicI64::new(START_MS);
        fn now() -> i64 {
            NOW.load(Ordering::SeqCst)
        }
        (&NOW, now as fn() -> i64)
    }};
}

fn set_clock(clock: &AtomicI64, at: i64) {
    clock.store(at, Ordering::SeqCst);
}

// ---- server fixture ----

struct Server {
    _root: tempfile::TempDir,
    data: PathBuf,
    control: Arc<Control>,
    app: Router,
}

fn server_with(clock: fn() -> i64, behind_proxy: bool) -> Server {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    init_data_dir(&data, &data.join(PEPPER_FILE)).unwrap();
    let control = Arc::new(Control::open_with_clock(&data.join(CONTROL_FILE), clock).unwrap());
    let pepper = Arc::new(Pepper::load(&data.join(PEPPER_FILE)).unwrap());
    let tenants = Arc::new(TenantRegistry::new(&data));
    let app = build_accounts_app(AccountsState { control: control.clone(), tenants, pepper, behind_proxy });
    Server { _root: root, data, control, app }
}

fn server(clock: fn() -> i64) -> Server {
    server_with(clock, false)
}

// ---- clients and networks ----

static NEXT_NET: AtomicU32 = AtomicU32::new(1);

/// An address in a /24 no other request of the process uses: never shares a rate-limit bucket.
fn fresh_ip() -> IpAddr {
    let n = NEXT_NET.fetch_add(1, Ordering::SeqCst);
    IpAddr::V4(Ipv4Addr::new(10, (n >> 8) as u8, n as u8, 1))
}

/// Host `host` inside the /24 `net`.
fn ip_in(net: [u8; 3], host: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(net[0], net[1], net[2], host))
}

static NEXT_DEVICE: AtomicU32 = AtomicU32::new(1);

fn new_device_id() -> String {
    format!("00000000-0000-4000-8000-{:012x}", NEXT_DEVICE.fetch_add(1, Ordering::SeqCst))
}

fn device(id: &str) -> Value {
    json!({"id": id, "name": "Work laptop", "platform": "linux", "app_version": "0.1.0"})
}

/// 32 bytes that look like a derived key (no long runs a database page could contain).
fn key_bytes(seed: u8) -> [u8; 32] {
    std::array::from_fn(|i| seed.wrapping_mul(97).wrapping_add((i as u8).wrapping_mul(29)) ^ 0x5a)
}

fn auth_key(seed: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode(key_bytes(seed))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A version-2 vault doc as a client writes it: v2 KDF params at the server floor, sealed MAC.
fn vault_doc(vault_id: &str, updated_at: i64) -> VaultDoc {
    VaultDoc {
        version: 2,
        vault_id: vault_id.into(),
        salt: b64(&[0x3c; 16]),
        kdf_params: json!({
            "alg": "argon2id", "m": 65536, "t": 3, "p": 4, "v": 19,
            "kdf_version": 2, "sk_id": "K7Q2MX", "key_version": 1
        }),
        wrapped_key: b64(b"wrapped-vault-key-under-the-kek-48-bytes-long!!!"),
        key_check: b64(b"key-check-ciphertext"),
        updated_at,
        mac: b64(&[0xa7; 32]),
    }
}

// ---- requests ----

struct Req {
    method: Method,
    uri: String,
    token: Option<String>,
    body: Option<Value>,
    peer: IpAddr,
    headers: Vec<(String, String)>,
}

fn req(method: Method, uri: &str) -> Req {
    Req { method, uri: uri.into(), token: None, body: None, peer: fresh_ip(), headers: Vec::new() }
}

struct Resp {
    status: StatusCode,
    retry_after: Option<String>,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("body is not JSON ({e}): {}", String::from_utf8_lossy(&self.body)))
    }

    fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or_default().to_owned()
    }

    fn doc(&self) -> VaultDoc {
        serde_json::from_slice(&self.body).unwrap()
    }
}

impl Req {
    fn bearer(mut self, token: &str) -> Self {
        self.token = Some(token.into());
        self
    }

    fn json(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    fn peer(mut self, ip: IpAddr) -> Self {
        self.peer = ip;
        self
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    async fn send(self, app: &Router) -> Resp {
        let mut builder = Request::builder().method(self.method).uri(&self.uri);
        if let Some(t) = &self.token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        for (k, v) in &self.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let body = match &self.body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(v).unwrap())
            }
            None => Body::empty(),
        };
        let mut request = builder.body(body).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(self.peer, 50_000)));
        let resp = app.clone().oneshot(request).await.unwrap();
        let status = resp.status();
        let retry_after = resp.headers().get("retry-after").map(|v| v.to_str().unwrap().to_owned());
        let body = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        Resp { status, retry_after, body }
    }
}

// ---- account flows ----

fn setup_code(control: &Control, login: &str) -> String {
    control.add_account(login).unwrap().setup_code.code
}

fn register_body(login: &str, code: &str, key: &str, doc: &VaultDoc, device_id: &str) -> Value {
    json!({
        "login": login, "setup_code": code, "auth_key": key,
        "vault": serde_json::to_value(doc).unwrap(), "device": device(device_id),
    })
}

async fn register(app: &Router, login: &str, code: &str, key: &str, doc: &VaultDoc, device_id: &str) -> Resp {
    req(Method::POST, "/v1/auth/register").json(register_body(login, code, key, doc, device_id)).send(app).await
}

async fn login_from(app: &Router, login: &str, key: &str, device_id: &str, peer: IpAddr) -> Resp {
    req(Method::POST, "/v1/auth/login")
        .json(json!({"login": login, "auth_key": key, "totp": null, "device": device(device_id)}))
        .peer(peer)
        .send(app)
        .await
}

async fn login(app: &Router, login: &str, key: &str, device_id: &str) -> Resp {
    login_from(app, login, key, device_id, fresh_ip()).await
}

fn token_of(resp: &Resp) -> String {
    resp.json()["session_token"].as_str().expect("no session_token").to_owned()
}

struct Account {
    login: String,
    key: String,
    doc: VaultDoc,
    token: String,
    device_id: String,
}

/// Adds `login`, registers it from a new device and returns the signed-in account.
async fn registered(srv: &Server, login: &str, key_seed: u8) -> Account {
    let code = setup_code(&srv.control, login);
    let key = auth_key(key_seed);
    let doc = vault_doc(&format!("vault-{login}"), START_MS);
    let device_id = new_device_id();
    let resp = register(&srv.app, login, &code, &key, &doc, &device_id).await;
    assert_eq!(resp.status, StatusCode::CREATED, "register {login}: {}", String::from_utf8_lossy(&resp.body));
    Account { login: login.into(), key, doc, token: token_of(&resp), device_id }
}

/// Signs `account` in again from another device; returns (token, device id).
async fn second_device(srv: &Server, account: &Account) -> (String, String) {
    let device_id = new_device_id();
    let resp = login(&srv.app, &account.login, &account.key, &device_id).await;
    assert_eq!(resp.status, StatusCode::OK, "second sign-in: {}", String::from_utf8_lossy(&resp.body));
    (token_of(&resp), device_id)
}

async fn get_vault(app: &Router, token: &str) -> Resp {
    req(Method::GET, "/v1/vault").bearer(token).send(app).await
}

async fn change_credentials(
    app: &Router,
    token: &str,
    old_key: &str,
    new_key: &str,
    doc: &VaultDoc,
    sign_out_others: bool,
) -> Resp {
    change_credentials_from(app, token, old_key, new_key, doc, sign_out_others, fresh_ip()).await
}

async fn change_credentials_from(
    app: &Router,
    token: &str,
    old_key: &str,
    new_key: &str,
    doc: &VaultDoc,
    sign_out_others: bool,
    peer: IpAddr,
) -> Resp {
    req(Method::POST, "/v1/auth/change-credentials")
        .bearer(token)
        .peer(peer)
        .json(json!({
            "old_auth_key": old_key, "new_auth_key": new_key,
            "vault": serde_json::to_value(doc).unwrap(), "sign_out_other_devices": sign_out_others,
        }))
        .send(app)
        .await
}

/// The doc a credential change uploads: same vault, new wrap, later timestamp.
fn rewrapped(doc: &VaultDoc, step: i64) -> VaultDoc {
    VaultDoc {
        salt: b64(&[0x40 + step as u8; 16]),
        wrapped_key: b64(format!("rewrapped-vault-key-{step}").as_bytes()),
        updated_at: doc.updated_at + step * SECOND,
        mac: b64(&[0xb0 + step as u8; 32]),
        ..doc.clone()
    }
}

async fn push_item(app: &Router, token: &str, vault_id: &str, id: &str) -> Resp {
    let item = PushItem {
        id: id.into(),
        kind: "host".into(),
        base_rev: 0,
        ciphertext: b64(format!("ciphertext-of-{id}").as_bytes()),
        deleted: false,
        updated_at: 10,
    };
    req(Method::POST, "/v1/items")
        .bearer(token)
        .header("x-altor-vault-id", vault_id)
        .json(serde_json::to_value(vec![item]).unwrap())
        .send(app)
        .await
}

async fn pull_items(app: &Router, token: &str, vault_id: &str) -> Resp {
    req(Method::GET, "/v1/items?since=0").bearer(token).header("x-altor-vault-id", vault_id).send(app).await
}

fn item_ids(resp: &Resp) -> Vec<String> {
    assert_eq!(resp.status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp.body));
    let page: ItemsPage = serde_json::from_slice(&resp.body).unwrap();
    page.items.into_iter().map(|i| i.id).collect()
}

async fn device_ids(app: &Router, token: &str) -> Vec<String> {
    let resp = req(Method::GET, "/v1/devices").bearer(token).send(app).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp.body));
    resp.json().as_array().unwrap().iter().map(|d| d["id"].as_str().unwrap().to_owned()).collect()
}

fn status_of(control: &Control, login: &str) -> AccountStatus {
    control.list().unwrap().into_iter().find(|a| a.login == login).unwrap().status
}

fn db_bytes(db: &Path) -> Vec<u8> {
    let mut all = std::fs::read(db).unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut side = db.as_os_str().to_owned();
        side.push(suffix);
        if let Ok(bytes) = std::fs::read(PathBuf::from(side)) {
            all.extend(bytes);
        }
    }
    all
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Object keys in the order they appear in raw JSON text.
fn keys_in_order(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    text.split('"')
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[1].trim_start().starts_with(':'))
        .map(|w| w[0].to_owned())
        .collect()
}

// ---- tenant isolation ----

#[tokio::test]
async fn a_session_only_reaches_its_own_tenants_items_and_devices() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;

    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-alice").await.status, StatusCode::OK);
    assert_eq!(push_item(&srv.app, &bob.token, &bob.doc.vault_id, "host-bob").await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &alice.token, &alice.doc.vault_id).await), ["host-alice"]);

    // Alice's session naming Bob's vault reaches Alice's tenant, which holds another vault.
    let push = push_item(&srv.app, &alice.token, &bob.doc.vault_id, "planted").await;
    assert_eq!(push.status, StatusCode::CONFLICT);
    assert_eq!(pull_items(&srv.app, &alice.token, &bob.doc.vault_id).await.status, StatusCode::CONFLICT);
    assert_eq!(item_ids(&pull_items(&srv.app, &alice.token, &alice.doc.vault_id).await), ["host-alice"]);
    assert_eq!(item_ids(&pull_items(&srv.app, &bob.token, &bob.doc.vault_id).await), ["host-bob"]);

    assert_eq!(device_ids(&srv.app, &alice.token).await, [alice.device_id.clone()]);
    let other = req(Method::DELETE, &format!("/v1/devices/{}", bob.device_id)).bearer(&alice.token).send(&srv.app).await;
    let unknown = req(Method::DELETE, &format!("/v1/devices/{}", new_device_id())).bearer(&alice.token).send(&srv.app).await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    assert_eq!(other.error(), "not_found");
    assert_eq!((other.status, &other.body), (unknown.status, &unknown.body), "another account's device is distinguishable");
    assert_eq!(get_vault(&srv.app, &bob.token).await.status, StatusCode::OK, "Bob was signed out by Alice");
    assert_eq!(device_ids(&srv.app, &bob.token).await, [bob.device_id.clone()]);
}

// ---- account enumeration ----

#[tokio::test]
async fn prelogin_for_a_login_without_an_active_account_looks_like_a_real_one() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    setup_code(&srv.control, "pending-carol");

    let prelogin = |login: &'static str| {
        let app = srv.app.clone();
        async move { req(Method::POST, "/v1/auth/prelogin").json(json!({"login": login})).send(&app).await }
    };
    let real = prelogin("alice").await;
    assert_eq!(real.status, StatusCode::OK);
    assert_eq!(real.json()["salt"], json!(alice.doc.salt));
    assert_eq!(real.json()["kdf_params"], alice.doc.kdf_params);

    let ghost = prelogin("ghost").await;
    let ghost_again = prelogin("ghost").await;
    let other_ghost = prelogin("phantom").await;
    let pending = prelogin("pending-carol").await;
    for (label, fake) in [("unknown", &ghost), ("pending", &pending)] {
        assert_eq!(fake.status, StatusCode::OK, "{label}");
        assert_eq!(keys_in_order(&fake.body), keys_in_order(&real.body), "{label}: JSON shape differs from a real account");
        let salt = base64::engine::general_purpose::STANDARD.decode(fake.json()["salt"].as_str().unwrap()).unwrap();
        assert_eq!(salt.len(), 16, "{label}: salt length differs");
        let sk_id = fake.json()["kdf_params"]["sk_id"].as_str().unwrap().to_owned();
        assert_eq!(sk_id.len(), 6, "{label}: sk_id {sk_id}");
        assert!(sk_id.chars().all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c)), "{label}: sk_id {sk_id}");
    }
    assert_eq!(ghost.body, ghost_again.body, "a fake salt changes between requests");
    assert_ne!(ghost.json()["salt"], other_ghost.json()["salt"], "two unknown logins share a salt");
}

#[tokio::test]
async fn every_kind_of_failed_login_returns_the_same_response() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let dave = registered(&srv, "dave", 4).await;
    srv.control.set_status("dave", StatusChange::Disable).unwrap();
    setup_code(&srv.control, "pending-carol");

    let wrong_key = login(&srv.app, &alice.login, &auth_key(99), &new_device_id()).await;
    let unknown = login(&srv.app, "nobody", &auth_key(1), &new_device_id()).await;
    let disabled = login(&srv.app, "dave", &dave.key, &new_device_id()).await;
    let pending = login(&srv.app, "pending-carol", &auth_key(3), &new_device_id()).await;

    assert_eq!(wrong_key.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_key.error(), "invalid_credentials");
    for (label, other) in [("unknown login", &unknown), ("disabled account", &disabled), ("pending account", &pending)] {
        assert_eq!((other.status, &other.body), (wrong_key.status, &wrong_key.body), "{label} is distinguishable");
    }
}

// ---- register ----

#[tokio::test]
async fn a_setup_code_registers_its_own_account_once_within_seven_days() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let code = setup_code(&srv.control, "alice");
    let doc = vault_doc("vault-alice", START_MS);

    let first = register(&srv.app, "alice", &code, &auth_key(1), &doc, &new_device_id()).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&first.body));
    assert_eq!(get_vault(&srv.app, &token_of(&first)).await.status, StatusCode::OK, "the new session does not work");

    let reused = register(&srv.app, "alice", &code, &auth_key(2), &doc, &new_device_id()).await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reused.error(), "invalid_setup_code");

    let bob_code = setup_code(&srv.control, "bob");
    setup_code(&srv.control, "eve");
    let wrong_login = register(&srv.app, "eve", &bob_code, &auth_key(5), &vault_doc("vault-eve", START_MS), &new_device_id()).await;
    assert_eq!((wrong_login.status, &wrong_login.body), (reused.status, &reused.body), "code for another login");

    // The refused attempt with Bob's code did not use it up.
    let bob = register(&srv.app, "bob", &bob_code, &auth_key(4), &vault_doc("vault-bob", START_MS), &new_device_id()).await;
    assert_eq!(bob.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&bob.body));

    let carol_code = setup_code(&srv.control, "carol");
    set_clock(clock, START_MS + 7 * DAY);
    let expired = register(&srv.app, "carol", &carol_code, &auth_key(3), &vault_doc("vault-carol", START_MS), &new_device_id()).await;
    assert_eq!((expired.status, &expired.body), (reused.status, &reused.body), "expired code");
}

#[tokio::test]
async fn register_refuses_weak_kdf_and_malformed_docs_without_using_the_code() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let code = setup_code(&srv.control, "alice");
    let good = vault_doc("vault-alice", START_MS);

    let with_params = |patch: Value| {
        let mut doc = good.clone();
        for (k, v) in patch.as_object().unwrap() {
            doc.kdf_params[k] = v.clone();
        }
        doc
    };
    let weak = [
        ("memory below floor", with_params(json!({"m": 32768}))),
        ("passes below floor", with_params(json!({"t": 2}))),
        ("lanes below floor", with_params(json!({"p": 2}))),
        ("kdf_version 1", with_params(json!({"kdf_version": 1}))),
    ];
    for (label, doc) in weak {
        let resp = register(&srv.app, "alice", &code, &auth_key(1), &doc, &new_device_id()).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(resp.error(), "weak_kdf", "{label}");
    }
    let malformed = [
        ("doc version 1", VaultDoc { version: 1, ..good.clone() }),
        ("empty mac", VaultDoc { mac: String::new(), ..good.clone() }),
    ];
    for (label, doc) in malformed {
        let resp = register(&srv.app, "alice", &code, &auth_key(1), &doc, &new_device_id()).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(resp.error(), "invalid_request", "{label}");
    }

    assert_eq!(status_of(&srv.control, "alice"), AccountStatus::PendingSetup);
    let ok = register(&srv.app, "alice", &code, &auth_key(1), &good, &new_device_id()).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&ok.body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_registrations_racing_on_one_code_yield_exactly_one_account() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let code = setup_code(&srv.control, "alice");
    let doc = vault_doc("vault-alice", START_MS);

    let (key_a, key_b, device_a, device_b) = (auth_key(1), auth_key(2), new_device_id(), new_device_id());
    let (a, b) = tokio::join!(
        register(&srv.app, "alice", &code, &key_a, &doc, &device_a),
        register(&srv.app, "alice", &code, &key_b, &doc, &device_b),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::UNAUTHORIZED]);
    let (winner, loser) = if a.status == StatusCode::CREATED { (a, b) } else { (b, a) };
    assert_eq!(loser.error(), "invalid_setup_code");

    let token = token_of(&winner);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-1").await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), ["host-1"]);
}

/// A register request carrying a peer address, for tests that drive the future by hand.
fn register_request(body: Value) -> Request<Body> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(fresh_ip(), 50_000)));
    request
}

/// Polls `request` once, far enough for the handler to start its blocking work, then drops it:
/// what the server does when the client disconnects mid-request.
async fn hang_up_after_first_poll(app: &Router, request: Request<Body>) {
    let mut in_flight = Box::pin(app.clone().oneshot(request));
    std::future::poll_fn(|cx| {
        let _ = in_flight.as_mut().poll(cx);
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_registration_whose_client_hung_up_still_gives_the_code_back() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let code = setup_code(&srv.control, "alice");
    let doc = vault_doc("vault-alice", START_MS);
    // A plain file where the tenants directory belongs: creating the tenant fails.
    let tenants_dir = srv.data.join(TENANTS_DIR);
    std::fs::write(&tenants_dir, b"not a directory").unwrap();

    let body = register_body("alice", &code, &auth_key(1), &doc, &new_device_id());
    hang_up_after_first_poll(&srv.app, register_request(body)).await;

    // Registrations run one at a time, so this one starts after the abandoned one is done.
    let retry = register(&srv.app, "alice", &code, &auth_key(1), &doc, &new_device_id()).await;
    assert_eq!(retry.status, StatusCode::INTERNAL_SERVER_ERROR, "abandoned request burnt the code: {}", retry.error());

    std::fs::remove_file(&tenants_dir).unwrap();
    let ok = register(&srv.app, "alice", &code, &auth_key(1), &doc, &new_device_id()).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&ok.body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_whose_client_hung_up_still_activates_the_account() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let code = setup_code(&srv.control, "alice");
    let doc = vault_doc("vault-alice", START_MS);
    let body = register_body("alice", &code, &auth_key(1), &doc, &new_device_id());
    hang_up_after_first_poll(&srv.app, register_request(body)).await;

    for _ in 0..500 {
        if status_of(&srv.control, "alice") != AccountStatus::PendingSetup {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status_of(&srv.control, "alice"), AccountStatus::Active, "the abandoned registration stopped midway");
    let resp = login(&srv.app, "alice", &auth_key(1), &new_device_id()).await;
    assert_eq!(resp.status, StatusCode::OK);
    let token = token_of(&resp);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-1").await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_tenant_file_left_by_an_unfinished_registration_does_not_block_the_next() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let account = srv.control.add_account("alice").unwrap();
    // What an attempt that died between creating the tenant and activating the account leaves.
    let tenants_dir = srv.data.join(TENANTS_DIR);
    std::fs::create_dir_all(&tenants_dir).unwrap();
    let leftover = Store::open(&tenants_dir.join(format!("{}.sqlite", account.id))).unwrap();
    leftover.put_vault(&vault_doc("vault-from-the-first-try", START_MS)).unwrap();
    drop(leftover);

    let doc = vault_doc("vault-alice", START_MS);
    let resp = register(&srv.app, "alice", &account.setup_code.code, &auth_key(1), &doc, &new_device_id()).await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&resp.body));
    let token = token_of(&resp);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-1").await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), ["host-1"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_with_a_second_code_never_deletes_the_winners_tenant() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let account = srv.control.add_account("alice").unwrap();
    let second = srv.control.issue_setup_code(&account.id).unwrap();
    let (doc_a, doc_b) = (vault_doc("vault-a", START_MS), vault_doc("vault-b", START_MS));

    let (key_a, key_b, device_a, device_b) = (auth_key(1), auth_key(2), new_device_id(), new_device_id());
    let (a, b) = tokio::join!(
        register(&srv.app, "alice", &account.setup_code.code, &key_a, &doc_a, &device_a),
        register(&srv.app, "alice", &second.code, &key_b, &doc_b, &device_b),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::UNAUTHORIZED]);
    let (winner, loser, doc) = if a.status == StatusCode::CREATED { (a, b, doc_a) } else { (b, a, doc_b) };
    assert_eq!(loser.error(), "invalid_setup_code");

    let token = token_of(&winner);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-1").await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), ["host-1"]);
}

// ---- login backoff ----

#[tokio::test]
async fn five_wrong_keys_from_one_network_lock_only_that_network_for_that_login() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let net_a = [192, 168, 7];

    for host in 1..=5 {
        let resp = login_from(&srv.app, "alice", &auth_key(99), &new_device_id(), ip_in(net_a, host)).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {host}");
    }
    let locked = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in(net_a, 6)).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "correct key from the locked network");
    assert_eq!(locked.error(), "rate_limited");
    let wait: u64 = locked.retry_after.as_deref().expect("no Retry-After").parse().unwrap();
    assert!(wait >= 1);

    let net_b = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in([192, 168, 8], 1)).await;
    assert_eq!(net_b.status, StatusCode::OK, "another network is locked out too");

    set_clock(clock, START_MS + 2 * SECOND);
    let after = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in(net_a, 7)).await;
    assert_eq!(after.status, StatusCode::OK, "still locked after the lock expired");
    // The success reset the counter: one more miss is a plain failure, not a fresh lock.
    let miss = login_from(&srv.app, "alice", &auth_key(99), &new_device_id(), ip_in(net_a, 8)).await;
    assert_eq!(miss.status, StatusCode::UNAUTHORIZED);
    let again = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in(net_a, 9)).await;
    assert_eq!(again.status, StatusCode::OK, "the failure counter was not reset by the successful sign-in");
}

#[tokio::test]
async fn an_unknown_login_locks_after_five_failures_like_a_real_one() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let net = [192, 168, 9];
    for host in 1..=5 {
        let resp = login_from(&srv.app, "ghost", &auth_key(99), &new_device_id(), ip_in(net, host)).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {host}");
    }
    let sixth = login_from(&srv.app, "ghost", &auth_key(99), &new_device_id(), ip_in(net, 6)).await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(sixth.retry_after.is_some(), "no Retry-After");
}

#[tokio::test]
async fn a_signed_in_device_changes_credentials_while_its_login_is_locked() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let net_a = [192, 168, 10];
    for host in 1..=5 {
        login_from(&srv.app, "alice", &auth_key(99), &new_device_id(), ip_in(net_a, host)).await;
    }
    let locked = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in(net_a, 6)).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "precondition: login locked from net A");

    let new_doc = rewrapped(&alice.doc, 1);
    let resp =
        change_credentials_from(&srv.app, &alice.token, &alice.key, &auth_key(2), &new_doc, false, ip_in(net_a, 7)).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp.body));
}

#[tokio::test]
async fn failed_logins_spread_over_many_networks_never_lock_the_owner_out() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    for n in 0..100u32 {
        let resp = login(&srv.app, "alice", &auth_key(99), &new_device_id()).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "failed attempt {n}");
    }
    let owner = login(&srv.app, "alice", &alice.key, &new_device_id()).await;
    assert_eq!(owner.status, StatusCode::OK, "the owner was locked out by attempts from other networks");
}

#[tokio::test]
async fn wrong_old_keys_lock_credential_change_on_that_session_only() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (other_token, _) = second_device(&srv, &alice).await;
    let new_doc = rewrapped(&alice.doc, 1);

    for n in 1..=5 {
        let resp = change_credentials(&srv.app, &alice.token, &auth_key(99), &auth_key(2), &new_doc, false).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {n}");
        assert_eq!(resp.error(), "invalid_credentials");
    }
    let locked = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &new_doc, false).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "the guessing session can keep guessing");

    let other = change_credentials(&srv.app, &other_token, &alice.key, &auth_key(2), &new_doc, false).await;
    assert_eq!(other.status, StatusCode::OK, "another session of the account was locked too");
}

// ---- per-IP limit ----

async fn prelogin_burst(app: &Router, peer: IpAddr, forwarded_for: Option<&str>) -> Vec<Resp> {
    let mut out = Vec::new();
    for _ in 0..11 {
        let mut r = req(Method::POST, "/v1/auth/prelogin").json(json!({"login": "alice"})).peer(peer);
        if let Some(xff) = forwarded_for {
            r = r.header("x-forwarded-for", xff);
        }
        out.push(r.send(app).await);
    }
    out
}

#[tokio::test]
async fn one_ip_bursting_auth_requests_is_limited_without_affecting_others() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let peer = fresh_ip();

    let burst = prelogin_burst(&srv.app, peer, None).await;
    assert!(burst[..10].iter().all(|r| r.status == StatusCode::OK), "a request inside the burst was refused");
    assert_eq!(burst[10].status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(burst[10].error(), "rate_limited");
    assert!(burst[10].retry_after.is_some(), "no Retry-After");

    let other = req(Method::POST, "/v1/auth/prelogin").json(json!({"login": "alice"})).send(&srv.app).await;
    assert_eq!(other.status, StatusCode::OK, "another IP was limited");
}

#[tokio::test]
async fn behind_a_proxy_each_forwarded_client_has_its_own_limit() {
    let (_clock, now) = test_clock!();
    let srv = server_with(now, true);
    let proxy = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let burst = prelogin_burst(&srv.app, proxy, Some("203.0.113.7")).await;
    assert!(burst[..10].iter().all(|r| r.status == StatusCode::OK));
    assert_eq!(burst[10].status, StatusCode::TOO_MANY_REQUESTS);

    let other = req(Method::POST, "/v1/auth/prelogin")
        .json(json!({"login": "alice"}))
        .peer(proxy)
        .header("x-forwarded-for", "203.0.113.8")
        .send(&srv.app)
        .await;
    assert_eq!(other.status, StatusCode::OK, "all clients behind the proxy share one bucket");
}

/// Behind a CDN (edges in 192.0.2.0/24) and Caddy on loopback, trusted with `--trusted-proxies`.
fn server_behind_cdn(clock: fn() -> i64) -> Server {
    let mut srv = server_with(clock, true);
    let proxies = ["127.0.0.1", "192.0.2.0/24"].map(|p| p.parse::<ProxyNet>().unwrap()).to_vec();
    srv.app = trust_proxies(srv.app, proxies);
    srv
}

#[tokio::test]
async fn behind_a_cdn_and_a_proxy_the_limit_keys_on_the_real_client() {
    let (_clock, now) = test_clock!();
    let srv = server_behind_cdn(now);
    let caddy = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let prelogin = |xff: String| {
        req(Method::POST, "/v1/auth/prelogin").json(json!({"login": "alice"})).peer(caddy).header("x-forwarded-for", &xff)
    };

    // Each request carries a different forged entry on the left; the CDN appended the real
    // client, Caddy the CDN edge.
    for n in 0..10 {
        let resp = prelogin(format!("198.18.0.{n}, 198.51.100.20, 192.0.2.{}", 10 + n)).send(&srv.app).await;
        assert_eq!(resp.status, StatusCode::OK, "request {n} inside the burst was refused");
    }
    let forged = prelogin("198.18.0.99, 198.51.100.20, 192.0.2.10".into()).send(&srv.app).await;
    assert_eq!(forged.status, StatusCode::TOO_MANY_REQUESTS, "a forged entry gave the client a fresh budget");

    let other = prelogin("198.51.100.21, 192.0.2.10".into()).send(&srv.app).await;
    assert_eq!(other.status, StatusCode::OK, "clients behind one CDN edge share a bucket");
}

#[tokio::test]
async fn an_untrusted_peer_cannot_choose_its_client_address() {
    let (_clock, now) = test_clock!();
    let srv = server_behind_cdn(now);
    let direct = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));

    for n in 0..10 {
        let resp = req(Method::POST, "/v1/auth/prelogin")
            .json(json!({"login": "alice"}))
            .peer(direct)
            .header("x-forwarded-for", &format!("198.51.100.{n}"))
            .send(&srv.app)
            .await;
        assert_eq!(resp.status, StatusCode::OK, "request {n} inside the burst was refused");
    }
    let forged = req(Method::POST, "/v1/auth/prelogin")
        .json(json!({"login": "alice"}))
        .peer(direct)
        .header("x-forwarded-for", "198.51.100.99")
        .send(&srv.app)
        .await;
    assert_eq!(forged.status, StatusCode::TOO_MANY_REQUESTS, "an untrusted peer picked its own address");
}

#[tokio::test]
async fn ipv6_addresses_in_one_slash_64_share_a_per_ip_budget() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let in_64 = |net: u16, host: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x64, net, 0x1234, 0, 0, host));
    let prelogin = |peer: IpAddr| req(Method::POST, "/v1/auth/prelogin").json(json!({"login": "alice"})).peer(peer);

    for host in 1..=10 {
        let resp = prelogin(in_64(1, host)).send(&srv.app).await;
        assert_eq!(resp.status, StatusCode::OK, "request {host} inside the burst was refused");
    }
    let rotated = prelogin(in_64(1, 0xbeef)).send(&srv.app).await;
    assert_eq!(rotated.status, StatusCode::TOO_MANY_REQUESTS, "a new address in the same /64 got a fresh budget");

    let other = prelogin(in_64(2, 1)).send(&srv.app).await;
    assert_eq!(other.status, StatusCode::OK, "another /64 was limited");
}

// ---- sessions ----

#[tokio::test]
async fn revoking_a_device_signs_it_out_on_its_next_request() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, phone_id) = second_device(&srv, &alice).await;
    assert_eq!(get_vault(&srv.app, &phone_token).await.status, StatusCode::OK);

    let revoke = req(Method::DELETE, &format!("/v1/devices/{phone_id}")).bearer(&alice.token).send(&srv.app).await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT);

    let after = get_vault(&srv.app, &phone_token).await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after.error(), "unauthorized");
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK);
    assert_eq!(device_ids(&srv.app, &alice.token).await, [alice.device_id.clone()]);
}

#[tokio::test]
async fn logout_ends_the_session() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let out = req(Method::POST, "/v1/auth/logout").bearer(&alice.token).send(&srv.app).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_idle_for_thirty_days_expires() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    set_clock(clock, START_MS + 30 * DAY + 1);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_in_regular_use_lives_until_180_days_after_sign_in() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    for k in 1..=6 {
        set_clock(clock, START_MS + k * 29 * DAY);
        assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK, "day {}", k * 29);
    }
    set_clock(clock, START_MS + 180 * DAY - MINUTE);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK, "just before 180 days");
    set_clock(clock, START_MS + 180 * DAY + 1);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED, "past 180 days");
}

#[tokio::test]
async fn a_database_fault_during_session_lookup_is_a_server_error_not_a_sign_out() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let conn = rusqlite::Connection::open(srv.data.join(CONTROL_FILE)).unwrap();
    conn.execute_batch("DROP TABLE sessions").unwrap();
    drop(conn);

    let resp = get_vault(&srv.app, &alice.token).await;
    assert_eq!(resp.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(resp.error(), "internal");
}

fn row_count(data: &Path, table: &str) -> i64 {
    let conn = rusqlite::Connection::open(data.join(CONTROL_FILE)).unwrap();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn purging_drops_dead_sessions_and_sign_in_counters_and_keeps_live_ones() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, _) = second_device(&srv, &alice).await;
    let out = req(Method::POST, "/v1/auth/logout").bearer(&phone_token).send(&srv.app).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    let (_tablet_token, _) = second_device(&srv, &alice).await;
    for host in 1..=5 {
        login_from(&srv.app, "alice", &auth_key(99), &new_device_id(), ip_in([192, 168, 21], host)).await;
    }

    // The laptop keeps its session in use; the tablet's idles out; the first lock runs out.
    set_clock(clock, START_MS + 29 * DAY);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK);
    set_clock(clock, START_MS + 30 * DAY + 1);
    let net_b = [192, 168, 22];
    for host in 1..=5 {
        login_from(&srv.app, "alice", &auth_key(99), &new_device_id(), ip_in(net_b, host)).await;
    }
    assert_eq!(row_count(&srv.data, "sessions"), 3);
    assert_eq!(row_count(&srv.data, "login_attempts"), 3);

    srv.control.purge_expired().unwrap();

    assert_eq!(row_count(&srv.data, "sessions"), 1, "a revoked or expired session survived");
    assert_eq!(row_count(&srv.data, "login_attempts"), 2, "a run-out counter survived, or a live one was dropped");
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK, "the live session was purged");
    let locked = login_from(&srv.app, "alice", &alice.key, &new_device_id(), ip_in(net_b, 6)).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "a live lock was purged");
}

// ---- change credentials ----

#[tokio::test]
async fn a_wrong_old_key_or_another_vault_changes_nothing() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let wrong = change_credentials(&srv.app, &alice.token, &auth_key(99), &auth_key(2), &rewrapped(&alice.doc, 1), false).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.error(), "invalid_credentials");

    let foreign = VaultDoc { vault_id: "vault-mallory".into(), ..rewrapped(&alice.doc, 1) };
    let mismatch = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &foreign, false).await;
    assert_eq!(mismatch.status, StatusCode::CONFLICT);
    assert_eq!(mismatch.error(), "vault_mismatch");

    assert_eq!(login(&srv.app, "alice", &alice.key, &new_device_id()).await.status, StatusCode::OK, "old key stopped working");
    assert_eq!(login(&srv.app, "alice", &auth_key(2), &new_device_id()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(get_vault(&srv.app, &alice.token).await.doc(), alice.doc, "the vault doc changed");
}

#[tokio::test]
async fn changed_credentials_replace_the_old_key_and_doc_and_keep_other_devices_signed_in() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, _) = second_device(&srv, &alice).await;
    let new_doc = rewrapped(&alice.doc, 1);

    let resp = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &new_doc, false).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(resp.doc(), new_doc, "the 200 body is not the doc that was sent");

    assert_eq!(login(&srv.app, "alice", &alice.key, &new_device_id()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&srv.app, "alice", &auth_key(2), &new_device_id()).await.status, StatusCode::OK);
    assert_eq!(get_vault(&srv.app, &alice.token).await.doc(), new_doc);
    let phone = get_vault(&srv.app, &phone_token).await;
    assert_eq!(phone.status, StatusCode::OK, "another device was signed out by default");
    assert_eq!(phone.doc(), new_doc);
}

#[tokio::test]
async fn changing_credentials_can_sign_out_every_other_device() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, _) = second_device(&srv, &alice).await;

    let resp = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &rewrapped(&alice.doc, 1), true).await;
    assert_eq!(resp.status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(get_vault(&srv.app, &phone_token).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::OK, "the caller was signed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_credential_changes_from_the_same_state_let_exactly_one_win() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, _) = second_device(&srv, &alice).await;
    let (doc_a, doc_b) = (rewrapped(&alice.doc, 1), rewrapped(&alice.doc, 2));

    let (key_a, key_b) = (auth_key(2), auth_key(3));
    let (a, b) = tokio::join!(
        change_credentials(&srv.app, &alice.token, &alice.key, &key_a, &doc_a, false),
        change_credentials(&srv.app, &phone_token, &alice.key, &key_b, &doc_b, false),
    );
    let wins = [&a, &b].iter().filter(|r| r.status == StatusCode::OK).count();
    assert_eq!(wins, 1, "statuses {} / {}", a.status, b.status);

    let (winner_key, winner_doc) = if a.status == StatusCode::OK { (key_a, doc_a) } else { (key_b, doc_b) };
    assert_eq!(login(&srv.app, "alice", &winner_key, &new_device_id()).await.status, StatusCode::OK);
    assert_eq!(get_vault(&srv.app, &alice.token).await.doc(), winner_doc);
}

// ---- vault doc ----

#[tokio::test]
async fn the_vault_doc_is_served_exactly_as_the_client_sent_it() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let served = get_vault(&srv.app, &alice.token).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.doc(), alice.doc, "a field (version, mac, ...) was dropped or re-encoded");

    let new_doc = rewrapped(&alice.doc, 1);
    let changed = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &new_doc, false).await;
    assert_eq!(changed.status, StatusCode::OK);
    let after = get_vault(&srv.app, &alice.token).await.doc();
    assert_eq!(after, new_doc);
    assert_eq!(after, changed.doc());
}

#[tokio::test]
async fn uploading_a_vault_doc_directly_is_refused_in_accounts_mode() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let put = req(Method::PUT, "/v1/vault")
        .bearer(&alice.token)
        .json(serde_json::to_value(rewrapped(&alice.doc, 1)).unwrap())
        .send(&srv.app)
        .await;
    assert_eq!(put.status, StatusCode::CONFLICT);
    assert_eq!(put.error(), "use_change_credentials");
    assert_eq!(get_vault(&srv.app, &alice.token).await.doc(), alice.doc);
}

// ---- secrets at rest ----

#[tokio::test]
async fn the_control_database_never_holds_an_auth_key_or_session_token() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let (phone_token, _) = second_device(&srv, &alice).await;
    let changed = change_credentials(&srv.app, &alice.token, &alice.key, &auth_key(2), &rewrapped(&alice.doc, 1), false).await;
    assert_eq!(changed.status, StatusCode::OK);

    let bytes = db_bytes(&srv.data.join(CONTROL_FILE));
    for seed in [1u8, 2] {
        let raw = key_bytes(seed);
        for (form, needle) in [
            ("raw", raw.to_vec()),
            ("base64", base64::engine::general_purpose::STANDARD.encode(raw).into_bytes()),
            ("base64url", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw).into_bytes()),
        ] {
            assert!(!contains(&bytes, &needle), "control.sqlite holds authKey {seed} ({form})");
        }
    }
    for token in [&alice.token, &phone_token] {
        let secret = token.strip_prefix("alts_").unwrap_or(token);
        assert!(!contains(&bytes, token.as_bytes()), "control.sqlite holds a session token");
        assert!(!contains(&bytes, secret.as_bytes()), "control.sqlite holds a session token's secret part");
        if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(secret) {
            assert!(!contains(&bytes, &raw), "control.sqlite holds a session token's raw bytes");
        }
    }
}

// ---- server mode discovery ----

#[tokio::test]
async fn info_reports_the_server_mode_and_its_source() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.db");
    Store::open(&db).unwrap().init_token(false).unwrap();
    let token_app = build_app(AppState { store: Arc::new(Store::open(&db).unwrap()) });
    let token_info = req(Method::GET, "/v1/info").send(&token_app).await;
    assert_eq!(token_info.status, StatusCode::OK);
    assert_eq!(token_info.json()["mode"], "token");

    let (_clock, now) = test_clock!();
    let srv = server(now);
    let accounts_info = req(Method::GET, "/v1/info").send(&srv.app).await;
    assert_eq!(accounts_info.status, StatusCode::OK);
    assert_eq!(accounts_info.json()["mode"], "accounts");
    for info in [&token_info, &accounts_info] {
        assert_eq!(info.json()["source"], "https://github.com/altor-solution/altor-shell");
    }
}

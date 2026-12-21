//! Accounts mode, second factor and operator lifecycle: TOTP at sign-in, the admin API on its
//! own router and bearer, account delete through `trash/` with a grace period, and account reset.
//!
//! Apps are built in-process; every request carries a peer address (`ConnectInfo`) so per-IP and
//! per-network limits see distinct clients. Time runs on a per-test clock injected into `Control`
//! (TOTP steps, grace periods). TOTP codes are computed here (RFC 6238, SHA-1, 6 digits, 30 s)
//! from the secret the server hands out at enrolment.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use altor_proto::{ItemsPage, PushItem, VaultDoc};
use altor_server::admin::{AdminState, build_admin_app};
use altor_server::control::{CONTROL_FILE, Control, PEPPER_FILE, Pepper, init_data_dir};
use altor_server::tenants::{TENANTS_DIR, TenantRegistry};
use altor_server::{AccountsState, build_accounts_app};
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
const STEP_MS: i64 = 30 * SECOND;
const DAY: i64 = 24 * 60 * 60 * SECOND;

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

fn advance(clock: &AtomicI64, by: i64) {
    clock.fetch_add(by, Ordering::SeqCst);
}

// ---- TOTP (RFC 6238 over RFC 4226, SHA-1) ----

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hi = hi.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).chain(msg.iter().copied()).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).chain(sha1(&inner)).collect();
    sha1(&outer)
}

fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut n, mut out) = (0u64, 0u32, Vec::new());
    for c in text.trim_end_matches('=').chars() {
        let v = ALPHABET.find(c.to_ascii_uppercase()).unwrap_or_else(|| panic!("secret is not base32: {text}"));
        bits = (bits << 5) | v as u64;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    out
}

/// The TOTP secret handed out at enrolment (base32, as an authenticator app scans it).
struct Totp {
    base32: String,
    key: Vec<u8>,
}

impl Totp {
    fn new(base32: &str) -> Self {
        Self { base32: base32.to_owned(), key: base32_decode(base32) }
    }

    fn at_step(&self, step: i64) -> String {
        let mac = hmac_sha1(&self.key, &(step as u64).to_be_bytes());
        let off = (mac[19] & 0x0f) as usize;
        let bin = u32::from_be_bytes(mac[off..off + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", bin % 1_000_000)
    }

    fn now(&self, clock: &AtomicI64) -> String {
        self.at_step(step_of(clock))
    }

    /// A six-digit code valid for none of the steps the server accepts around now.
    fn wrong(&self, clock: &AtomicI64) -> String {
        let s = step_of(clock);
        let valid: Vec<String> = (s - 2..=s + 2).map(|k| self.at_step(k)).collect();
        (0..)
            .map(|n: u32| format!("{:06}", (n * 7919) % 1_000_000))
            .find(|c| !valid.contains(c))
            .unwrap()
    }
}

fn step_of(clock: &AtomicI64) -> i64 {
    clock.load(Ordering::SeqCst).div_euclid(STEP_MS)
}

// ---- server fixture ----

const GRACE_DAYS: u32 = 30;

struct Server {
    _root: tempfile::TempDir,
    data: PathBuf,
    control: Arc<Control>,
    tenants: Arc<TenantRegistry>,
    /// The public listener's router.
    app: Router,
    /// The admin listener's router.
    admin: Router,
    admin_token: String,
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_altor-server"))
}

fn server(clock: fn() -> i64) -> Server {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    init_data_dir(&data, &data.join(PEPPER_FILE)).unwrap();
    // The operator mints the admin token with the CLI, which prints it once.
    let out = bin().args(["admin-token", "--data"]).arg(&data).output().unwrap();
    assert!(out.status.success(), "admin-token failed: {}", String::from_utf8_lossy(&out.stderr));
    let admin_token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert!(!admin_token.is_empty() && !admin_token.contains(char::is_whitespace), "admin-token printed {admin_token:?}");

    let control = Arc::new(Control::open_with_clock(&data.join(CONTROL_FILE), clock).unwrap());
    let pepper = Arc::new(Pepper::load(&data.join(PEPPER_FILE)).unwrap());
    let tenants = Arc::new(TenantRegistry::new(&data));
    let app = build_accounts_app(AccountsState {
        control: control.clone(),
        tenants: tenants.clone(),
        pepper,
        behind_proxy: false,
    });
    let admin = build_admin_app(AdminState {
        control: control.clone(),
        tenants: tenants.clone(),
        trash_grace_days: GRACE_DAYS,
    });
    Server { _root: root, data, control, tenants, app, admin, admin_token }
}

/// Purge as `serve` runs it at startup / every 24 h and `purge-trash` runs it: retry pending
/// moves, then remove trash entries older than the grace period.
fn purge(srv: &Server) {
    srv.tenants.purge_trash(&srv.control, GRACE_DAYS).unwrap();
}

// ---- clients and networks ----

static NEXT_NET: AtomicU32 = AtomicU32::new(1);

/// An address in a /24 no other request of the process uses: never shares a rate-limit bucket.
fn fresh_ip() -> IpAddr {
    let n = NEXT_NET.fetch_add(1, Ordering::SeqCst);
    IpAddr::V4(Ipv4Addr::new(10, (n >> 8) as u8, n as u8, 1))
}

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

fn key_bytes(seed: u8) -> [u8; 32] {
    std::array::from_fn(|i| seed.wrapping_mul(97).wrapping_add((i as u8).wrapping_mul(29)) ^ 0x5a)
}

fn auth_key(seed: u8) -> String {
    b64(&key_bytes(seed))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn vault_doc(vault_id: &str, salt_byte: u8) -> VaultDoc {
    VaultDoc {
        version: 2,
        vault_id: vault_id.into(),
        salt: b64(&[salt_byte; 16]),
        kdf_params: json!({
            "alg": "argon2id", "m": 65536, "t": 3, "p": 4, "v": 19,
            "kdf_version": 2, "sk_id": "K7Q2MX", "key_version": 1
        }),
        wrapped_key: b64(b"wrapped-vault-key-under-the-kek-48-bytes-long!!!"),
        key_check: b64(b"key-check-ciphertext"),
        updated_at: START_MS,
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

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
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

// ---- public API flows ----

fn register_body(login: &str, code: &str, key: &str, doc: &VaultDoc, device_id: &str) -> Value {
    json!({
        "login": login, "setup_code": code, "auth_key": key,
        "vault": serde_json::to_value(doc).unwrap(), "device": device(device_id),
    })
}

async fn register(app: &Router, login: &str, code: &str, key: &str, doc: &VaultDoc) -> Resp {
    req(Method::POST, "/v1/auth/register").json(register_body(login, code, key, doc, &new_device_id())).send(app).await
}

async fn login_with(app: &Router, login: &str, key: &str, totp: Option<&str>, peer: IpAddr) -> Resp {
    req(Method::POST, "/v1/auth/login")
        .json(json!({"login": login, "auth_key": key, "totp": totp, "device": device(&new_device_id())}))
        .peer(peer)
        .send(app)
        .await
}

async fn login(app: &Router, login: &str, key: &str) -> Resp {
    login_with(app, login, key, None, fresh_ip()).await
}

async fn prelogin(app: &Router, login: &str) -> Resp {
    req(Method::POST, "/v1/auth/prelogin").json(json!({"login": login})).send(app).await
}

fn token_of(resp: &Resp) -> String {
    resp.json()["session_token"].as_str().unwrap_or_else(|| panic!("no session_token: {}", resp.text())).to_owned()
}

struct Account {
    id: String,
    login: String,
    key: String,
    doc: VaultDoc,
    token: String,
}

/// Adds `login` (operator CLI path), registers it from a new device, returns it signed in.
async fn registered(srv: &Server, login: &str, key_seed: u8) -> Account {
    let new = srv.control.add_account(login).unwrap();
    let key = auth_key(key_seed);
    let doc = vault_doc(&format!("vault-{login}"), 0x30 + key_seed);
    let resp = register(&srv.app, login, &new.setup_code.code, &key, &doc).await;
    assert_eq!(resp.status, StatusCode::CREATED, "register {login}: {}", resp.text());
    Account { id: new.id, login: login.into(), key, doc, token: token_of(&resp) }
}

/// Signs `account` in again from another device; returns the new session token.
async fn second_device(srv: &Server, account: &Account) -> String {
    let resp = login(&srv.app, &account.login, &account.key).await;
    assert_eq!(resp.status, StatusCode::OK, "second sign-in: {}", resp.text());
    token_of(&resp)
}

async fn get_vault(app: &Router, token: &str) -> Resp {
    req(Method::GET, "/v1/vault").bearer(token).send(app).await
}

fn push_body(id: &str) -> Value {
    let item = PushItem {
        id: id.into(),
        kind: "host".into(),
        base_rev: 0,
        ciphertext: ciphertext_of(id),
        deleted: false,
        updated_at: 10,
    };
    serde_json::to_value(vec![item]).unwrap()
}

fn ciphertext_of(id: &str) -> String {
    b64(format!("ciphertext-of-{id}").as_bytes())
}

async fn push_item(app: &Router, token: &str, vault_id: &str, id: &str) -> Resp {
    req(Method::POST, "/v1/items").bearer(token).header("x-altor-vault-id", vault_id).json(push_body(id)).send(app).await
}

async fn pull_items(app: &Router, token: &str, vault_id: &str) -> Resp {
    req(Method::GET, "/v1/items?since=0").bearer(token).header("x-altor-vault-id", vault_id).send(app).await
}

fn item_ids(resp: &Resp) -> Vec<String> {
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    let page: ItemsPage = serde_json::from_slice(&resp.body).unwrap();
    page.items.into_iter().map(|i| i.id).collect()
}

// ---- TOTP flows ----

async fn totp_enroll(app: &Router, token: &str, key: &str) -> Resp {
    req(Method::POST, "/v1/auth/totp/enroll").bearer(token).json(json!({"auth_key": key})).send(app).await
}

async fn totp_confirm_from(app: &Router, token: &str, code: &str, peer: IpAddr) -> Resp {
    req(Method::POST, "/v1/auth/totp/confirm").bearer(token).json(json!({"code": code})).peer(peer).send(app).await
}

async fn totp_confirm(app: &Router, token: &str, code: &str) -> Resp {
    totp_confirm_from(app, token, code, fresh_ip()).await
}

async fn totp_disable(app: &Router, token: &str, key: &str, code: &str) -> Resp {
    req(Method::POST, "/v1/auth/totp/disable").bearer(token).json(json!({"auth_key": key, "code": code})).send(app).await
}

/// Enrols and confirms TOTP for `account`, then moves the clock one step on so the next
/// code is one the server has not seen yet.
async fn enable_totp(srv: &Server, clock: &AtomicI64, account: &Account) -> Totp {
    let enrolled = totp_enroll(&srv.app, &account.token, &account.key).await;
    assert_eq!(enrolled.status, StatusCode::OK, "enroll: {}", enrolled.text());
    let totp = Totp::new(enrolled.json()["secret"].as_str().expect("no secret"));
    let confirmed = totp_confirm(&srv.app, &account.token, &totp.now(clock)).await;
    assert_eq!(confirmed.status, StatusCode::NO_CONTENT, "confirm: {}", confirmed.text());
    advance(clock, STEP_MS);
    totp
}

// ---- admin flows ----

fn admin_req(srv: &Server, method: Method, uri: &str) -> Req {
    req(method, uri).bearer(&srv.admin_token)
}

fn account_uri(id: &str) -> String {
    format!("/admin/v1/accounts/{id}")
}

async fn admin_get(srv: &Server, id: &str) -> Resp {
    admin_req(srv, Method::GET, &account_uri(id)).send(&srv.admin).await
}

async fn admin_create(srv: &Server, login: &str) -> Resp {
    admin_req(srv, Method::POST, "/admin/v1/accounts").json(json!({"login": login})).send(&srv.admin).await
}

async fn admin_delete(srv: &Server, id: &str) -> Resp {
    admin_req(srv, Method::DELETE, &account_uri(id)).send(&srv.admin).await
}

async fn admin_reset(srv: &Server, id: &str) -> Resp {
    admin_req(srv, Method::POST, &format!("{}/reset", account_uri(id))).send(&srv.admin).await
}

async fn admin_patch(srv: &Server, id: &str, status: &str) -> Resp {
    admin_req(srv, Method::PATCH, &account_uri(id)).json(json!({"status": status})).send(&srv.admin).await
}

async fn admin_new_code(srv: &Server, id: &str) -> Resp {
    admin_req(srv, Method::POST, &format!("{}/setup-code", account_uri(id))).send(&srv.admin).await
}

async fn admin_totp_off(srv: &Server, id: &str) -> Resp {
    admin_req(srv, Method::DELETE, &format!("{}/totp", account_uri(id))).send(&srv.admin).await
}

// ---- files ----

fn tenant_file(srv: &Server, id: &str) -> PathBuf {
    srv.data.join(TENANTS_DIR).join(format!("{id}.sqlite"))
}

/// Trash entries `trash/<id>-<unix_ms>-<kind>/` of account `id`.
fn trash_entries(srv: &Server, id: &str, kind: &str) -> Vec<PathBuf> {
    let Ok(dir) = std::fs::read_dir(srv.data.join("trash")) else { return Vec::new() };
    dir.map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix(&format!("{id}-")) else { return false };
            let Some(ts) = rest.strip_suffix(&format!("-{kind}")) else { return false };
            p.is_dir() && ts.parse::<i64>().is_ok()
        })
        .collect()
}

/// Bytes of every file inside a trash entry (database plus any WAL side files).
fn entry_bytes(entry: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for file in std::fs::read_dir(entry).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() {
            all.extend(std::fs::read(path).unwrap());
        }
    }
    all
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

fn keys_in_order(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    text.split('"')
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[1].trim_start().starts_with(':'))
        .map(|w| w[0].to_owned())
        .collect()
}

/// Control rows still referring to account `id`, per table.
fn control_rows(srv: &Server, id: &str) -> Vec<(&'static str, i64)> {
    let conn = rusqlite::Connection::open(srv.data.join(CONTROL_FILE)).unwrap();
    ["accounts", "devices", "sessions", "setup_codes"]
        .into_iter()
        .map(|table| {
            let column = if table == "accounts" { "id" } else { "account_id" };
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"), [id], |r| r.get(0))
                .unwrap();
            (table, n)
        })
        .collect()
}

/// Makes the next move of `id`'s tenant into `trash/` fail. Unix: `trash/` read-only (`None`
/// when running as root, which ignores the permission). Windows: an open handle on the tenant
/// file, which is exactly what makes the rename fail there.
struct MoveBlocker {
    #[cfg(unix)]
    trash: PathBuf,
    #[cfg(windows)]
    _handle: rusqlite::Connection,
}

#[cfg(unix)]
fn block_moves(srv: &Server, _id: &str) -> Option<MoveBlocker> {
    use std::os::unix::fs::PermissionsExt as _;
    let trash = srv.data.join("trash");
    std::fs::create_dir_all(&trash).unwrap();
    std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = trash.join("probe");
    if std::fs::create_dir(&probe).is_ok() {
        std::fs::remove_dir(&probe).unwrap();
        std::fs::set_permissions(&trash, std::fs::Permissions::from_mode(0o755)).unwrap();
        return None;
    }
    Some(MoveBlocker { trash })
}

#[cfg(windows)]
fn block_moves(srv: &Server, id: &str) -> Option<MoveBlocker> {
    let handle = rusqlite::Connection::open(tenant_file(srv, id)).unwrap();
    let _: i64 = handle.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0)).unwrap();
    Some(MoveBlocker { _handle: handle })
}

impl Drop for MoveBlocker {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.trash, std::fs::Permissions::from_mode(0o755));
        }
    }
}

// ---- TOTP ----

#[tokio::test]
async fn totp_is_enforced_only_after_confirmation_and_only_asked_for_after_a_correct_auth_key() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let wrong_key = totp_enroll(&srv.app, &alice.token, &auth_key(99)).await;
    assert_eq!(wrong_key.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_key.error(), "invalid_credentials");

    let enrolled = totp_enroll(&srv.app, &alice.token, &alice.key).await;
    assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.text());
    let totp = Totp::new(enrolled.json()["secret"].as_str().unwrap());
    let uri = enrolled.json()["otpauth_uri"].as_str().unwrap().to_owned();
    assert!(uri.starts_with("otpauth://totp/"), "{uri}");
    assert!(uri.contains("alice") && uri.contains(&totp.base32) && uri.contains("issuer=Altor"), "{uri}");

    let unconfirmed = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(unconfirmed.status, StatusCode::OK, "an unconfirmed enrolment already asks for a code");

    let confirmed = totp_confirm(&srv.app, &alice.token, &totp.now(clock)).await;
    assert_eq!(confirmed.status, StatusCode::NO_CONTENT, "{}", confirmed.text());
    advance(clock, STEP_MS);

    let no_code = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(no_code.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_code.error(), "totp_required");

    let unknown = login(&srv.app, "nobody", &auth_key(1)).await;
    let wrong_no_code = login(&srv.app, "alice", &auth_key(99)).await;
    let wrong_with_code = login_with(&srv.app, "alice", &auth_key(99), Some(&totp.now(clock)), fresh_ip()).await;
    for (label, resp) in [("wrong key, no code", &wrong_no_code), ("wrong key, valid code", &wrong_with_code)] {
        assert_eq!((resp.status, &resp.body), (unknown.status, &unknown.body), "{label} reveals TOTP is on");
    }

    advance(clock, STEP_MS);
    let ok = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(get_vault(&srv.app, &token_of(&ok)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_totp_code_signs_in_once_and_codes_older_than_one_step_are_refused() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;

    let code = totp.now(clock);
    let first = login_with(&srv.app, "alice", &alice.key, Some(&code), fresh_ip()).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    let replay = login_with(&srv.app, "alice", &alice.key, Some(&code), fresh_ip()).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED, "a code was accepted twice in its step");
    assert_eq!(replay.error(), "invalid_totp");

    // Three steps on, the code of the step after the used one is two steps old: never replayed,
    // only outside the ±1 step window.
    let unused_step = step_of(clock) + 1;
    advance(clock, 3 * STEP_MS);
    let stale = login_with(&srv.app, "alice", &alice.key, Some(&totp.at_step(unused_step)), fresh_ip()).await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED, "a code two steps old was accepted");
    assert_eq!(stale.error(), "invalid_totp");

    let current = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.text());
}

#[tokio::test]
async fn five_wrong_totp_codes_from_one_network_lock_that_network_out() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;
    let net_a = [192, 168, 20];

    for host in 1..=5 {
        let resp = login_with(&srv.app, "alice", &alice.key, Some(&totp.wrong(clock)), ip_in(net_a, host)).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {host}");
        assert_eq!(resp.error(), "invalid_totp", "attempt {host}");
    }
    let locked = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), ip_in(net_a, 6)).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "correct key and code from the locked network");
    assert_eq!(locked.error(), "rate_limited");
    assert!(locked.retry_after.is_some(), "no Retry-After");

    let other_net = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), ip_in([192, 168, 21], 1)).await;
    assert_eq!(other_net.status, StatusCode::OK, "another network is locked out too: {}", other_net.text());
}

#[tokio::test]
async fn ten_wrong_totp_codes_from_any_networks_lock_the_second_factor_of_that_account() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;

    // A key holder rotating networks stays under every per-network limit.
    for attempt in 1..=10 {
        let resp = login_with(&srv.app, "alice", &alice.key, Some(&totp.wrong(clock)), fresh_ip()).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
        assert_eq!(resp.error(), "invalid_totp", "attempt {attempt}");
    }
    let locked = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "a correct code from yet another network");
    assert_eq!(locked.error(), "rate_limited");
    assert!(locked.retry_after.is_some(), "no Retry-After");

    // Someone without the auth key never reaches the second factor, so it cannot hold the lock
    // against the owner or learn about it.
    let no_key = login_with(&srv.app, "alice", &auth_key(99), Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(no_key.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_key.error(), "invalid_credentials");

    advance(clock, 2_000);
    let after_lock = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(after_lock.status, StatusCode::OK, "the lock never ran out: {}", after_lock.text());
}

#[tokio::test]
async fn turning_totp_off_needs_the_auth_key_and_a_valid_code() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;

    let wrong_key = totp_disable(&srv.app, &alice.token, &auth_key(99), &totp.now(clock)).await;
    assert_eq!(wrong_key.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_key.error(), "invalid_credentials");

    advance(clock, STEP_MS);
    let wrong_code = totp_disable(&srv.app, &alice.token, &alice.key, &totp.wrong(clock)).await;
    assert_eq!(wrong_code.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong_code.error(), "invalid_totp");

    let still_on = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(still_on.error(), "totp_required", "a refused disable turned TOTP off");

    advance(clock, STEP_MS);
    let off = totp_disable(&srv.app, &alice.token, &alice.key, &totp.now(clock)).await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{}", off.text());
    let after = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(after.status, StatusCode::OK, "a code is still required after disable: {}", after.text());
}

#[tokio::test]
async fn the_device_list_tells_the_device_that_asks_whether_a_sign_in_needs_a_code() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;
    second_device(&srv, &alice).await;
    let told = async |account: &Account| {
        let resp = req(Method::GET, "/v1/devices").bearer(&account.token).send(&srv.app).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let devices = resp.json();
        for other in devices.as_array().unwrap().iter().filter(|d| d["current"] == json!(false)) {
            assert!(other.get("two_step").is_none(), "{other}");
        }
        devices.as_array().unwrap().iter().find(|d| d["current"] == json!(true)).unwrap()["two_step"].clone()
    };

    assert_eq!(told(&alice).await, json!(false));
    totp_enroll(&srv.app, &alice.token, &alice.key).await;
    assert_eq!(told(&alice).await, json!(false), "an unconfirmed enrolment asks for nothing yet");
    let totp = enable_totp(&srv, clock, &alice).await;
    assert_eq!(told(&alice).await, json!(true));
    assert_eq!(told(&bob).await, json!(false), "another account's second factor");
    let off = totp_disable(&srv.app, &alice.token, &alice.key, &totp.now(clock)).await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{}", off.text());
    assert_eq!(told(&alice).await, json!(false));
}

#[tokio::test]
async fn the_control_database_never_holds_a_totp_seed_in_readable_form() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;

    let enrolled = totp_enroll(&srv.app, &alice.token, &alice.key).await;
    assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.text());
    let totp = Totp::new(enrolled.json()["secret"].as_str().unwrap());
    let needles = |t: &Totp| {
        let unpadded = t.base32.trim_end_matches('=').to_owned();
        [
            ("base32", unpadded.to_ascii_uppercase().into_bytes()),
            ("base32 lower", unpadded.to_ascii_lowercase().into_bytes()),
            ("raw", t.key.clone()),
            ("base64", b64(&t.key).into_bytes()),
        ]
    };
    let check = |stage: &str| {
        let bytes = db_bytes(&srv.data.join(CONTROL_FILE));
        for (form, needle) in needles(&totp) {
            assert!(!contains(&bytes, &needle), "control.sqlite holds the TOTP seed ({form}) {stage}");
        }
    };
    check("while enrolment is pending");

    let confirmed = totp_confirm(&srv.app, &alice.token, &totp.now(clock)).await;
    assert_eq!(confirmed.status, StatusCode::NO_CONTENT, "{}", confirmed.text());
    check("after confirmation");
}

#[tokio::test]
async fn totp_setup_ignores_the_login_lock_and_wrong_codes_lock_only_the_guessing_session() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let phone = second_device(&srv, &alice).await;
    let net_a = [192, 168, 30];
    for host in 1..=5 {
        login_with(&srv.app, "alice", &auth_key(99), None, ip_in(net_a, host)).await;
    }
    let locked = login_with(&srv.app, "alice", &alice.key, None, ip_in(net_a, 6)).await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS, "precondition: login locked from net A");

    let enrolled = req(Method::POST, "/v1/auth/totp/enroll")
        .bearer(&alice.token)
        .json(json!({"auth_key": alice.key}))
        .peer(ip_in(net_a, 7))
        .send(&srv.app)
        .await;
    assert_eq!(enrolled.status, StatusCode::OK, "enrolment refused under a login lock: {}", enrolled.text());
    let totp = Totp::new(enrolled.json()["secret"].as_str().unwrap());

    for n in 1..=5u8 {
        let resp = totp_confirm_from(&srv.app, &alice.token, &totp.wrong(clock), ip_in(net_a, 10 + n)).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST, "attempt {n}");
        assert_eq!(resp.error(), "invalid_totp", "attempt {n}");
    }
    let guessing = totp_confirm_from(&srv.app, &alice.token, &totp.now(clock), ip_in(net_a, 20)).await;
    assert_eq!(guessing.status, StatusCode::TOO_MANY_REQUESTS, "the guessing session can keep guessing");

    let other = totp_confirm_from(&srv.app, &phone, &totp.now(clock), ip_in(net_a, 21)).await;
    assert_eq!(other.status, StatusCode::NO_CONTENT, "another session of the account was locked: {}", other.text());
    advance(clock, STEP_MS);
    let enforced = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(enforced.error(), "totp_required", "confirmation under a login lock did not take effect");
}

// ---- admin API ----

#[tokio::test]
async fn the_admin_api_needs_its_own_token_and_does_not_exist_on_the_public_listener() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let uri = account_uri(&alice.id);

    let missing = req(Method::GET, &uri).send(&srv.admin).await;
    let wrong = req(Method::GET, &uri).bearer(&format!("{}x", srv.admin_token)).send(&srv.admin).await;
    let session = req(Method::GET, &uri).bearer(&alice.token).send(&srv.admin).await;
    for (label, resp) in [("no token", &missing), ("wrong token", &wrong), ("session token", &session)] {
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{label}: {}", resp.text());
    }
    let create_without = req(Method::POST, "/admin/v1/accounts").json(json!({"login": "mallory"})).send(&srv.admin).await;
    assert_eq!(create_without.status, StatusCode::UNAUTHORIZED);

    let ok = admin_get(&srv, &alice.id).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["login"], "alice");
    assert_eq!(ok.json()["status"], "active");

    let public_get = req(Method::GET, &uri).bearer(&srv.admin_token).send(&srv.app).await;
    let public_create =
        req(Method::POST, "/admin/v1/accounts").bearer(&srv.admin_token).json(json!({"login": "mallory"})).send(&srv.app).await;
    assert_eq!(public_get.status, StatusCode::NOT_FOUND, "admin route reachable on the public listener");
    assert_eq!(public_create.status, StatusCode::NOT_FOUND, "admin route reachable on the public listener");
    assert!(srv.control.list().unwrap().iter().all(|a| a.login != "mallory"), "an account was created");
}

#[tokio::test]
async fn an_admin_created_account_registers_with_its_latest_setup_code_only() {
    let (_clock, now) = test_clock!();
    let srv = server(now);

    let created = admin_create(&srv, "carol").await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let body = created.json();
    let id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["login"], "carol");
    assert_eq!(body["setup_url"], Value::Null, "setup_url without a public URL");
    let first_code = body["setup_code"].as_str().unwrap().to_owned();

    let taken = admin_create(&srv, "carol").await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(taken.error(), "login_taken");
    let invalid = admin_create(&srv, "carol smith").await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.error(), "invalid_login");

    let renewed = admin_new_code(&srv, &id).await;
    assert_eq!(renewed.status, StatusCode::CREATED, "{}", renewed.text());
    let new_code = renewed.json()["setup_code"].as_str().unwrap().to_owned();
    assert_ne!(new_code, first_code);

    let doc = vault_doc("vault-carol", 0x51);
    let old = register(&srv.app, "carol", &first_code, &auth_key(3), &doc).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED, "a replaced setup code still registers");
    assert_eq!(old.error(), "invalid_setup_code");
    let ok = register(&srv.app, "carol", &new_code, &auth_key(3), &doc).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());
    assert_eq!(get_vault(&srv.app, &token_of(&ok)).await.status, StatusCode::OK);
    assert_eq!(login(&srv.app, "carol", &auth_key(3)).await.status, StatusCode::OK);

    let on_active = admin_new_code(&srv, &id).await;
    assert_eq!(on_active.status, StatusCode::CONFLICT);
    assert_eq!(on_active.error(), "already_set_up");
    assert_eq!(admin_new_code(&srv, "zzzzzzzzzzzzzzzz").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_portal_that_lost_the_create_response_finds_the_account_by_login_and_issues_a_new_code() {
    let (_clock, now) = test_clock!();
    let srv = server(now);

    // The account is committed, but the portal never saw the reply; its retry is refused.
    let lost = admin_create(&srv, "dave@example.com").await;
    assert_eq!(lost.status, StatusCode::CREATED, "{}", lost.text());
    let id = lost.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(admin_create(&srv, "dave@example.com").await.error(), "login_taken");

    let found = admin_req(&srv, Method::GET, "/admin/v1/accounts?login=Dave@Example.com").send(&srv.admin).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.text());
    assert_eq!(found.json()["id"], id.as_str());
    assert_eq!(found.json()["status"], "pending_setup");

    let code = admin_new_code(&srv, &id).await;
    assert_eq!(code.status, StatusCode::CREATED, "{}", code.text());
    let setup_code = code.json()["setup_code"].as_str().unwrap().to_owned();
    let doc = vault_doc("vault-dave", 0x52);
    let ok = register(&srv.app, "dave@example.com", &setup_code, &auth_key(4), &doc).await;
    assert_eq!(ok.status, StatusCode::CREATED, "{}", ok.text());

    let unknown = admin_req(&srv, Method::GET, "/admin/v1/accounts?login=nobody").send(&srv.admin).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let no_query = admin_req(&srv, Method::GET, "/admin/v1/accounts").send(&srv.admin).await;
    assert_eq!(no_query.status, StatusCode::BAD_REQUEST);
    let no_token = req(Method::GET, "/admin/v1/accounts?login=dave@example.com").send(&srv.admin).await;
    assert_eq!(no_token.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn disabling_an_account_signs_it_out_at_once_and_re_enabling_does_not_revive_sessions() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let phone = second_device(&srv, &alice).await;

    let disabled = admin_patch(&srv, &alice.id, "disabled").await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text());
    for token in [&alice.token, &phone] {
        assert_eq!(get_vault(&srv.app, token).await.status, StatusCode::UNAUTHORIZED, "a session survived disable");
    }
    let unknown = login(&srv.app, "nobody", &auth_key(1)).await;
    let refused = login(&srv.app, "alice", &alice.key).await;
    assert_eq!((refused.status, &refused.body), (unknown.status, &unknown.body), "a disabled account is distinguishable");

    let enabled = admin_patch(&srv, &alice.id, "active").await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.text());
    let back = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.text());
    assert_eq!(get_vault(&srv.app, &token_of(&back)).await.status, StatusCode::OK);
    for token in [&alice.token, &phone] {
        assert_eq!(get_vault(&srv.app, token).await.status, StatusCode::UNAUTHORIZED, "re-enable revived a session");
    }

    assert_eq!(admin_patch(&srv, &alice.id, "deleted").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(admin_patch(&srv, "zzzzzzzzzzzzzzzz", "disabled").await.status, StatusCode::NOT_FOUND);
}

// ---- delete ----

#[tokio::test]
async fn a_deleted_account_is_signed_out_indistinguishable_from_unknown_and_its_vault_moves_to_trash() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-alice").await.status, StatusCode::OK);
    assert_eq!(push_item(&srv.app, &bob.token, &bob.doc.vault_id, "host-bob").await.status, StatusCode::OK);
    let phone = second_device(&srv, &alice).await;

    let deleted = admin_delete(&srv, &alice.id).await;
    assert_eq!(deleted.status, StatusCode::ACCEPTED, "{}", deleted.text());
    assert!(deleted.json()["purge_after"].as_i64().is_some(), "no purge_after: {}", deleted.text());

    for token in [&alice.token, &phone] {
        assert_eq!(get_vault(&srv.app, token).await.status, StatusCode::UNAUTHORIZED, "a session survived delete");
        assert_eq!(pull_items(&srv.app, token, &alice.doc.vault_id).await.status, StatusCode::UNAUTHORIZED);
    }
    let unknown = login(&srv.app, "nobody", &auth_key(1)).await;
    let refused = login(&srv.app, "alice", &alice.key).await;
    assert_eq!((refused.status, &refused.body), (unknown.status, &unknown.body), "a deleted login is distinguishable");
    let real = prelogin(&srv.app, "bob").await;
    let pre = prelogin(&srv.app, "alice").await;
    assert_eq!(pre.status, StatusCode::OK);
    assert_eq!(keys_in_order(&pre.body), keys_in_order(&real.body));
    assert_ne!(pre.json()["salt"], json!(alice.doc.salt), "prelogin still serves the deleted account's salt");
    assert_eq!(pre.body, prelogin(&srv.app, "alice").await.body, "the fake salt changes between requests");

    assert!(!tenant_file(&srv, &alice.id).exists(), "the tenant file is still under tenants/");
    let entries = trash_entries(&srv, &alice.id, "delete");
    assert_eq!(entries.len(), 1, "no trash/<id>-<ts>-delete/ entry");
    assert!(contains(&entry_bytes(&entries[0]), ciphertext_of("host-alice").as_bytes()), "the trash entry lacks the vault");

    let account = admin_get(&srv, &alice.id).await;
    assert_eq!(account.json()["status"], "deleted");
    assert_eq!(account.json()["trash_pending"], Value::Null);

    assert_eq!(item_ids(&pull_items(&srv.app, &bob.token, &bob.doc.vault_id).await), ["host-bob"]);
    assert_eq!(push_item(&srv.app, &bob.token, &bob.doc.vault_id, "host-bob-2").await.status, StatusCode::OK);
    assert_eq!(login(&srv.app, "bob", &bob.key).await.status, StatusCode::OK);
}

#[tokio::test]
#[cfg_attr(windows, ignore = "open SQLite files cannot be renamed on Windows")]
async fn a_request_in_flight_during_delete_finishes_and_the_next_one_is_refused() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-1").await.status, StatusCode::OK);

    // What a handler that already passed the session check holds.
    let in_flight = srv.tenants.get(&alice.id).unwrap();
    let deleted = admin_delete(&srv, &alice.id).await;
    assert_eq!(deleted.status, StatusCode::ACCEPTED, "{}", deleted.text());

    let items: Vec<PushItem> = serde_json::from_value(push_body("host-2")).unwrap();
    let finished = in_flight.apply_batch(&alice.doc.vault_id, &items).unwrap();
    assert!(finished.is_ok(), "the in-flight write failed");
    drop(in_flight);

    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-3").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED);
    assert!(!tenant_file(&srv, &alice.id).exists(), "a new tenant file appeared under tenants/");
    assert!(srv.tenants.get(&alice.id).is_err(), "the deleted tenant is still served");
    assert_eq!(trash_entries(&srv, &alice.id, "delete").len(), 1);
}

#[tokio::test]
async fn purge_removes_deleted_accounts_past_the_grace_period_and_frees_their_login() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;

    assert_eq!(admin_delete(&srv, &alice.id).await.status, StatusCode::ACCEPTED);
    set_clock(clock, START_MS + 10 * DAY);
    assert_eq!(admin_delete(&srv, &bob.id).await.status, StatusCode::ACCEPTED);
    let reuse_early = admin_create(&srv, "alice").await;
    assert_eq!(reuse_early.status, StatusCode::CONFLICT, "a deleted login was reusable before purge");
    assert_eq!(reuse_early.error(), "login_taken");

    set_clock(clock, START_MS + 31 * DAY);
    purge(&srv);

    assert!(trash_entries(&srv, &alice.id, "delete").is_empty(), "an entry past the grace period was kept");
    assert_eq!(admin_get(&srv, &alice.id).await.status, StatusCode::NOT_FOUND);
    for (table, n) in control_rows(&srv, &alice.id) {
        assert_eq!(n, 0, "purged account still has rows in {table}");
    }
    assert_eq!(trash_entries(&srv, &bob.id, "delete").len(), 1, "an entry inside the grace period was purged");
    assert_eq!(admin_get(&srv, &bob.id).await.json()["status"], "deleted");

    assert_eq!(admin_create(&srv, "alice").await.status, StatusCode::CREATED, "the purged login is not reusable");
    assert_eq!(admin_create(&srv, "bob").await.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_delete_whose_tenant_move_fails_is_recorded_and_finished_by_the_next_purge() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-alice").await.status, StatusCode::OK);
    let Some(blocker) = block_moves(&srv, &alice.id) else {
        eprintln!("skipped: running as root, a read-only trash dir does not block the move");
        return;
    };

    let deleted = admin_delete(&srv, &alice.id).await;
    assert_eq!(deleted.status, StatusCode::ACCEPTED, "a failed move failed the delete: {}", deleted.text());
    let account = admin_get(&srv, &alice.id).await.json();
    assert_eq!(account["status"], "deleted");
    let pending = account["trash_pending"].as_str().expect("trash_pending not recorded").to_owned();
    assert!(pending.starts_with(&format!("{}-", alice.id)) && pending.ends_with("-delete"), "{pending}");
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(pull_items(&srv.app, &alice.token, &alice.doc.vault_id).await.status, StatusCode::UNAUTHORIZED);
    assert!(tenant_file(&srv, &alice.id).exists(), "precondition: the move did not happen");

    drop(blocker);
    purge(&srv);
    assert_eq!(admin_get(&srv, &alice.id).await.json()["trash_pending"], Value::Null, "trash_pending not cleared");
    assert!(!tenant_file(&srv, &alice.id).exists(), "the retried move left the tenant in tenants/");
    let entries = trash_entries(&srv, &alice.id, "delete");
    assert_eq!(entries.len(), 1);
    assert!(contains(&entry_bytes(&entries[0]), ciphertext_of("host-alice").as_bytes()));
}

// ---- reset ----

#[tokio::test]
async fn a_reset_account_registers_again_as_new_and_its_old_vault_is_never_served() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-alice").await.status, StatusCode::OK);
    assert_eq!(push_item(&srv.app, &bob.token, &bob.doc.vault_id, "host-bob").await.status, StatusCode::OK);
    let phone = second_device(&srv, &alice).await;
    let totp = enable_totp(&srv, clock, &alice).await;

    let reset = admin_reset(&srv, &alice.id).await;
    assert_eq!(reset.status, StatusCode::CREATED, "{}", reset.text());
    let code = reset.json()["setup_code"].as_str().unwrap().to_owned();
    assert!(reset.json()["purge_after"].as_i64().is_some(), "{}", reset.text());

    for token in [&alice.token, &phone] {
        assert_eq!(get_vault(&srv.app, token).await.status, StatusCode::UNAUTHORIZED, "a session survived reset");
    }
    let unknown = login(&srv.app, "nobody", &auth_key(1)).await;
    let old_key = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!((old_key.status, &old_key.body), (unknown.status, &unknown.body), "the old key is distinguishable");

    let entries = trash_entries(&srv, &alice.id, "reset");
    assert_eq!(entries.len(), 1, "no trash/<id>-<ts>-reset/ entry");
    assert!(contains(&entry_bytes(&entries[0]), ciphertext_of("host-alice").as_bytes()), "the trash entry lacks the old vault");
    if tenant_file(&srv, &alice.id).exists() {
        let live = db_bytes(&tenant_file(&srv, &alice.id));
        assert!(!contains(&live, ciphertext_of("host-alice").as_bytes()), "old vault data left in the live tenant");
    }

    let new_doc = vault_doc("vault-alice-2", 0x77);
    let again = register(&srv.app, "alice", &code, &auth_key(5), &new_doc).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    let token = token_of(&again);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &new_doc.vault_id).await), Vec::<String>::new(), "old items served");
    assert_eq!(prelogin(&srv.app, "alice").await.json()["salt"], json!(new_doc.salt));
    assert_eq!(login(&srv.app, "alice", &auth_key(5)).await.status, StatusCode::OK, "TOTP survived the reset");
    assert_eq!(login(&srv.app, "alice", &alice.key).await.error(), "invalid_credentials");
    let account = admin_get(&srv, &alice.id).await.json();
    assert_eq!((account["login"].clone(), account["status"].clone()), (json!("alice"), json!("active")));

    assert_eq!(item_ids(&pull_items(&srv.app, &bob.token, &bob.doc.vault_id).await), ["host-bob"]);

    let dave = registered(&srv, "dave", 4).await;
    assert_eq!(admin_delete(&srv, &dave.id).await.status, StatusCode::ACCEPTED);
    let on_deleted = admin_reset(&srv, &dave.id).await;
    assert_eq!(on_deleted.status, StatusCode::CONFLICT);
    assert_eq!(on_deleted.error(), "not_active");
    assert_eq!(admin_reset(&srv, "zzzzzzzzzzzzzzzz").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn purging_a_reset_entry_never_touches_the_live_re_registered_account() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-old").await.status, StatusCode::OK);

    let reset = admin_reset(&srv, &alice.id).await;
    assert_eq!(reset.status, StatusCode::CREATED, "{}", reset.text());
    let doc = vault_doc("vault-alice-2", 0x77);
    let again = register(&srv.app, "alice", reset.json()["setup_code"].as_str().unwrap(), &auth_key(5), &doc).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    let token = token_of(&again);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-new").await.status, StatusCode::OK);

    set_clock(clock, START_MS + 29 * DAY);
    assert_eq!(get_vault(&srv.app, &token).await.status, StatusCode::OK, "precondition: session in use");
    set_clock(clock, START_MS + 31 * DAY);
    purge(&srv);

    assert!(trash_entries(&srv, &alice.id, "reset").is_empty(), "the reset entry past the grace period was kept");
    let account = admin_get(&srv, &alice.id).await;
    assert_eq!(account.status, StatusCode::OK, "purge deleted the live account: {}", account.text());
    assert_eq!(account.json()["status"], "active");
    assert!(account.json()["devices"].as_i64().unwrap() >= 1, "purge deleted the account's devices");
    assert_eq!(get_vault(&srv.app, &token).await.status, StatusCode::OK, "purge revoked the live session");
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-after").await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), ["host-new", "host-after"]);
    assert_eq!(login(&srv.app, "alice", &auth_key(5)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn register_after_a_reset_waits_until_the_old_vault_has_been_moved() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-old").await.status, StatusCode::OK);
    let Some(blocker) = block_moves(&srv, &alice.id) else {
        eprintln!("skipped: running as root, a read-only trash dir does not block the move");
        return;
    };

    let reset = admin_reset(&srv, &alice.id).await;
    assert_eq!(reset.status, StatusCode::CREATED, "a failed move failed the reset: {}", reset.text());
    let code = reset.json()["setup_code"].as_str().unwrap().to_owned();
    let pending = admin_get(&srv, &alice.id).await.json()["trash_pending"].as_str().map(str::to_owned);
    assert!(pending.as_deref().is_some_and(|p| p.ends_with("-reset")), "trash_pending: {pending:?}");
    assert_eq!(get_vault(&srv.app, &alice.token).await.status, StatusCode::UNAUTHORIZED);

    let doc = vault_doc("vault-alice-2", 0x77);
    let early = register(&srv.app, "alice", &code, &auth_key(5), &doc).await;
    assert_eq!(early.status, StatusCode::SERVICE_UNAVAILABLE, "{}", early.text());
    assert_eq!(early.error(), "try_again");

    drop(blocker);
    let ok = register(&srv.app, "alice", &code, &auth_key(5), &doc).await;
    assert_eq!(ok.status, StatusCode::CREATED, "the 503 used up the setup code: {}", ok.text());
    let token = token_of(&ok);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), Vec::<String>::new(), "old items served");
    assert_eq!(admin_get(&srv, &alice.id).await.json()["trash_pending"], Value::Null);
    let entries = trash_entries(&srv, &alice.id, "reset");
    assert_eq!(entries.len(), 1);
    assert!(contains(&entry_bytes(&entries[0]), ciphertext_of("host-old").as_bytes()));
}

#[tokio::test]
async fn a_move_retried_from_a_stale_record_never_takes_the_tenant_of_the_re_registered_account() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(push_item(&srv.app, &alice.token, &alice.doc.vault_id, "host-old").await.status, StatusCode::OK);
    let Some(blocker) = block_moves(&srv, &alice.id) else {
        eprintln!("skipped: running as root, a read-only trash dir does not block the move");
        return;
    };

    let reset = admin_reset(&srv, &alice.id).await;
    assert_eq!(reset.status, StatusCode::CREATED, "{}", reset.text());
    let code = reset.json()["setup_code"].as_str().unwrap().to_owned();
    // What the purge timer or `purge-trash` read before the registration below ran.
    let stale = srv.control.pending_trash_moves().unwrap();
    assert_eq!(stale.len(), 1, "precondition: the move is pending");

    drop(blocker);
    let doc = vault_doc("vault-alice-2", 0x77);
    let again = register(&srv.app, "alice", &code, &auth_key(5), &doc).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    let token = token_of(&again);
    assert_eq!(push_item(&srv.app, &token, &doc.vault_id, "host-new").await.status, StatusCode::OK);

    for (id, entry) in &stale {
        srv.tenants.finish_pending_move(&srv.control, id, entry).unwrap();
    }

    assert!(tenant_file(&srv, &alice.id).exists(), "the stale retry moved the new tenant out of tenants/");
    assert_eq!(get_vault(&srv.app, &token).await.status, StatusCode::OK);
    assert_eq!(item_ids(&pull_items(&srv.app, &token, &doc.vault_id).await), ["host-new"]);
    let entries = trash_entries(&srv, &alice.id, "reset");
    assert_eq!(entries.len(), 1);
    let trashed = entry_bytes(&entries[0]);
    assert!(contains(&trashed, ciphertext_of("host-old").as_bytes()), "the old vault in trash was replaced");
    assert!(!contains(&trashed, ciphertext_of("host-new").as_bytes()), "the new vault ended up in trash");
}

#[tokio::test]
async fn a_session_and_auth_key_without_a_current_code_cannot_replace_or_turn_off_totp() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;

    let enroll = totp_enroll(&srv.app, &alice.token, &alice.key).await;
    assert_eq!(enroll.status, StatusCode::CONFLICT, "a new seed was handed out: {}", enroll.text());
    assert_eq!(enroll.error(), "totp_enabled");
    assert!(enroll.json().get("secret").is_none());
    let confirm = totp_confirm(&srv.app, &alice.token, &totp.wrong(clock)).await;
    assert_eq!(confirm.status, StatusCode::CONFLICT);
    assert_eq!(confirm.error(), "totp_enabled");
    let disable = totp_disable(&srv.app, &alice.token, &alice.key, &totp.wrong(clock)).await;
    assert_eq!(disable.error(), "invalid_totp");

    assert_eq!(login(&srv.app, "alice", &alice.key).await.error(), "totp_required");
    let ok = login_with(&srv.app, "alice", &alice.key, Some(&totp.now(clock)), fresh_ip()).await;
    assert_eq!(ok.status, StatusCode::OK, "the original seed stopped working: {}", ok.text());

    // With a current code the seed can still be changed: off first, then a new enrolment.
    advance(clock, STEP_MS);
    let off = totp_disable(&srv.app, &alice.token, &alice.key, &totp.now(clock)).await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{}", off.text());
    assert_eq!(totp_enroll(&srv.app, &alice.token, &alice.key).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_disabled_account_can_be_reset_but_one_still_waiting_for_setup_cannot() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    assert_eq!(admin_patch(&srv, &alice.id, "disabled").await.status, StatusCode::OK);

    let reset = admin_reset(&srv, &alice.id).await;
    assert_eq!(reset.status, StatusCode::CREATED, "{}", reset.text());
    let doc = vault_doc("vault-alice-2", 0x77);
    let again = register(&srv.app, "alice", reset.json()["setup_code"].as_str().unwrap(), &auth_key(5), &doc).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text());
    assert_eq!(admin_get(&srv, &alice.id).await.json()["status"], "active");
    assert_eq!(login(&srv.app, "alice", &alice.key).await.error(), "invalid_credentials", "the old key still signs in");

    let created = admin_create(&srv, "carol").await;
    let carol = created.json()["id"].as_str().unwrap().to_owned();
    let pending = admin_reset(&srv, &carol).await;
    assert_eq!(pending.status, StatusCode::CONFLICT);
    assert_eq!(pending.error(), "not_active");
}

#[tokio::test]
async fn a_new_setup_code_for_a_deleted_account_is_refused_as_not_active() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let created = admin_create(&srv, "carol").await;
    let carol = created.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(admin_delete(&srv, &carol).await.status, StatusCode::ACCEPTED);

    let code = admin_new_code(&srv, &carol).await;
    assert_eq!(code.status, StatusCode::CONFLICT);
    assert_eq!(code.error(), "not_active");
}

#[tokio::test]
async fn one_deleted_account_whose_rows_cannot_be_purged_does_not_stop_the_others() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;
    assert_eq!(admin_delete(&srv, &alice.id).await.status, StatusCode::ACCEPTED);
    assert_eq!(admin_delete(&srv, &bob.id).await.status, StatusCode::ACCEPTED);
    // A control-database failure on alice's rows only.
    let conn = rusqlite::Connection::open(srv.data.join(CONTROL_FILE)).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_alice BEFORE DELETE ON accounts WHEN OLD.id = '{}' BEGIN SELECT RAISE(ABORT, 'broken'); END;",
        alice.id
    ))
    .unwrap();

    set_clock(clock, START_MS + 31 * DAY);
    srv.tenants.purge_trash(&srv.control, GRACE_DAYS).expect("one failing account failed the whole purge");

    assert!(trash_entries(&srv, &bob.id, "delete").is_empty(), "the other account was not purged");
    assert_eq!(admin_get(&srv, &bob.id).await.status, StatusCode::NOT_FOUND);
    assert_eq!(trash_entries(&srv, &alice.id, "delete").len(), 1, "files removed although the rows were kept");
    assert_eq!(admin_get(&srv, &alice.id).await.json()["status"], "deleted");
}

#[tokio::test]
async fn purge_removes_an_expired_trash_entry_whatever_the_spelling_of_its_timestamp() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let entry = srv.data.join("trash").join(format!("abcdefghij0123456789-0{}-reset", START_MS - 40 * DAY));
    std::fs::create_dir_all(&entry).unwrap();
    std::fs::write(entry.join("abcdefghij0123456789.sqlite"), b"old vault").unwrap();

    purge(&srv);
    assert!(!entry.exists(), "an expired entry was kept");
}

#[tokio::test]
async fn the_admin_rate_limit_counts_an_ipv6_client_rotating_through_its_slash_64_once() {
    let (_clock, now) = test_clock!();
    let srv = server(now);
    let in_64 = |net: u16, host: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xad, net, 0x1234, 0, 0, host));
    let get = |peer: IpAddr| admin_req(&srv, Method::GET, &account_uri("zzzzzzzzzzzzzzzz")).peer(peer);

    let mut refused = 0;
    for host in 1..=20 {
        if get(in_64(1, host)).send(&srv.admin).await.status == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        }
    }
    assert!(refused > 0, "every new address in one /64 got a fresh admin budget");
    assert_eq!(get(in_64(2, 1)).send(&srv.admin).await.status, StatusCode::NOT_FOUND, "another /64 was limited");
}

// ---- admin turns TOTP off ----

#[tokio::test]
async fn an_admin_turning_totp_off_lets_the_user_sign_in_with_password_and_secret_key_alone() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let totp = enable_totp(&srv, clock, &alice).await;
    assert_eq!(login(&srv.app, "alice", &alice.key).await.error(), "totp_required", "precondition");

    let off = admin_totp_off(&srv, &alice.id).await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{}", off.text());

    let signed_in = login(&srv.app, "alice", &alice.key).await;
    assert_eq!(signed_in.status, StatusCode::OK, "a code is still required: {}", signed_in.text());
    assert_eq!(get_vault(&srv.app, &token_of(&signed_in)).await.status, StatusCode::OK);
    // The old authenticator's seed is gone: it can be enrolled afresh.
    let again = totp_enroll(&srv.app, &alice.token, &alice.key).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_ne!(again.json()["secret"].as_str().unwrap(), totp.base32, "the old seed was kept");

    // Turning it off when it is already off, or while an enrolment is only pending, is fine.
    assert_eq!(admin_totp_off(&srv, &alice.id).await.status, StatusCode::NO_CONTENT);
    assert_eq!(login(&srv.app, "alice", &alice.key).await.status, StatusCode::OK, "a pending enrolment survived");
}

#[tokio::test]
async fn turning_totp_off_needs_the_admin_token_and_a_session_token_cannot_do_it() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    enable_totp(&srv, clock, &alice).await;
    let uri = format!("{}/totp", account_uri(&alice.id));

    let missing = req(Method::DELETE, &uri).send(&srv.admin).await;
    let wrong = req(Method::DELETE, &uri).bearer(&format!("{}x", srv.admin_token)).send(&srv.admin).await;
    let session = req(Method::DELETE, &uri).bearer(&alice.token).send(&srv.admin).await;
    for (label, resp) in [("no token", &missing), ("wrong token", &wrong), ("session token", &session)] {
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{label}: {}", resp.text());
    }
    let public = req(Method::DELETE, &uri).bearer(&srv.admin_token).send(&srv.app).await;
    assert_eq!(public.status, StatusCode::NOT_FOUND, "reachable on the public listener");

    assert_eq!(login(&srv.app, "alice", &alice.key).await.error(), "totp_required", "a refused call turned TOTP off");
}

#[tokio::test]
async fn turning_totp_off_touches_one_account_and_an_unknown_id_is_not_found() {
    let (clock, now) = test_clock!();
    let srv = server(now);
    let alice = registered(&srv, "alice", 1).await;
    let bob = registered(&srv, "bob", 2).await;
    enable_totp(&srv, clock, &alice).await;
    enable_totp(&srv, clock, &bob).await;

    assert_eq!(admin_totp_off(&srv, &alice.id).await.status, StatusCode::NO_CONTENT);
    assert_eq!(login(&srv.app, "alice", &alice.key).await.status, StatusCode::OK);
    assert_eq!(login(&srv.app, "bob", &bob.key).await.error(), "totp_required", "another account lost its second factor");

    let unknown = admin_totp_off(&srv, "zzzzzzzzzzzzzzzz").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.error(), "not_found");
    assert_eq!(login(&srv.app, "bob", &bob.key).await.error(), "totp_required");
}

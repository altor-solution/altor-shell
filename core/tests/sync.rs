//! Sync rules end to end: real altor-server processes on 127.0.0.1, real client stores.

use std::future::Future;
use std::net::TcpListener as StdListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use altor_shell_core::store::{RawRow, Store, db_path};
use altor_shell_core::sync::{
    SyncClient, SyncConfig, SyncEngine, SyncError, SyncEvent, SyncReport, SyncStatus, backup_path,
    bootstrap, bootstrap_path, bootstrap_replacing, validate_url,
};
use altor_shell_core::vault::{
    AuthMethod, Host, Item, ItemData, KdfParams, UnlockedVault, Vault, VaultError,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

const PW: &str = "correct horse battery staple";

/// Cheap Argon2id params so tests stay fast.
fn cheap() -> KdfParams {
    KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
}

// ---------------------------------------------------------------------------------------------
// Server process

/// Builds the real `altor-server` binary once per test run (a no-op when it is up to date) and
/// returns its path as cargo reports it.
fn server_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let out = Command::new(env!("CARGO"))
            .args(["build", "--locked", "--message-format=json", "-p", "altor-server", "--bin", "altor-server"])
            .stderr(Stdio::inherit())
            .output()
            .expect("run cargo build for altor-server");
        assert!(out.status.success(), "building altor-server failed");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|msg| msg["reason"] == "compiler-artifact" && msg["target"]["name"] == "altor-server")
            .find_map(|msg| msg["executable"].as_str().map(PathBuf::from))
            .expect("cargo reported no altor-server executable")
    })
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Server {
    child: Option<Child>,
    port: u16,
    token: String,
    dir: TempDir,
}

impl Server {
    async fn start() -> Server {
        let dir = TempDir::new().unwrap();
        let out = Command::new(server_bin())
            .args(["init", "--data"])
            .arg(dir.path().join("server.db"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let mut server = Server { child: None, port: 0, token, dir };
        server.run().await;
        server
    }

    /// Starts the process on a fresh port over the same database.
    async fn run(&mut self) {
        self.port = free_port();
        let child = Command::new(server_bin())
            .args(["serve", "--bind", "127.0.0.1", "--port", &self.port.to_string(), "--data"])
            .arg(self.db_path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        let health = format!("http://127.0.0.1:{}/v1/health", self.port);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if reqwest::get(&health).await.is_ok_and(|r| r.status().is_success()) {
                return;
            }
            assert!(Instant::now() < deadline, "altor-server did not come up");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn db_path(&self) -> PathBuf {
        self.dir.path().join("server.db")
    }

    fn cfg(&self) -> SyncConfig {
        self.cfg_via(self.port)
    }

    fn cfg_via(&self, port: u16) -> SyncConfig {
        SyncConfig { url: format!("http://127.0.0.1:{port}"), token: self.token.clone() }
    }

    /// Direct access to the server's database, as a compromised server would have.
    fn sql(&self) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(self.db_path()).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        conn
    }

    fn item_count(&self) -> i64 {
        self.sql().query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0)).unwrap()
    }

    fn max_rev(&self) -> i64 {
        self.sql().query_row("SELECT COALESCE(MAX(rev), 0) FROM items", [], |r| r.get(0)).unwrap()
    }

    /// Rewrites a stored item and gives it the next revision, so clients pull it.
    fn tamper_item(&self, id: &str, set: &str) {
        let conn = self.sql();
        let current: String = conn.query_row("SELECT value FROM meta WHERE key = 'rev'", [], |r| r.get(0)).unwrap();
        let rev = current.parse::<i64>().unwrap() + 1;
        conn.execute(&format!("UPDATE items SET {set}, rev = ?1 WHERE id = ?2"), rusqlite::params![rev, id]).unwrap();
        conn.execute("UPDATE meta SET value = ?1 WHERE key = 'rev'", [rev.to_string()]).unwrap();
    }

    /// Every byte the server keeps on disk.
    fn raw_bytes(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for suffix in ["", "-wal"] {
            let mut name = self.db_path().into_os_string();
            name.push(suffix);
            if let Ok(bytes) = std::fs::read(PathBuf::from(name)) {
                all.extend(bytes);
            }
        }
        all
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------------------------
// Interposing proxy: lets a test act while a request is in flight, or cut the connection.

type Hook = Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

struct Proxy {
    port: u16,
    upstream: Arc<Mutex<Option<u16>>>,
    hook: Arc<Mutex<Option<Hook>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    async fn start(upstream: u16) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = Arc::new(Mutex::new(Some(upstream)));
        let hook: Arc<Mutex<Option<Hook>>> = Arc::new(Mutex::new(None));
        let (up, hk) = (upstream.clone(), hook.clone());
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                tokio::spawn(relay(conn, up.clone(), hk.clone()));
            }
        });
        Proxy { port, upstream, hook, task }
    }

    fn set_upstream(&self, port: Option<u16>) {
        *self.upstream.lock().unwrap() = port;
    }

    /// Runs `hook` on each request line before it is forwarded; `false` cuts the connection.
    fn set_hook(&self, hook: Option<Hook>) {
        *self.hook.lock().unwrap() = hook;
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn relay(client: TcpStream, upstream: Arc<Mutex<Option<u16>>>, hook: Arc<Mutex<Option<Hook>>>) {
    let Some(port) = *upstream.lock().unwrap() else { return };
    let Ok(server) = TcpStream::connect(("127.0.0.1", port)).await else { return };
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let back = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut sr, &mut cw).await;
    });
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match cr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let chunk = &buf[..n];
        if [&b"GET "[..], b"POST ", b"PUT "].iter().any(|m| chunk.starts_with(m)) {
            let line = String::from_utf8_lossy(chunk).lines().next().unwrap_or_default().to_owned();
            let current = hook.lock().unwrap().clone();
            if let Some(h) = current
                && !h(line).await
            {
                back.abort();
                return;
            }
        }
        if sw.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = sw.shutdown().await;
    let _ = back.await;
}

/// A hook that runs `action` the first time a request line contains `needle`.
fn once_on(needle: &'static str, action: impl FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + 'static) -> Hook {
    let action = Arc::new(Mutex::new(Some(action)));
    Arc::new(move |line: String| {
        let action = action.clone();
        Box::pin(async move {
            if line.contains(needle) {
                let taken = action.lock().unwrap().take();
                if let Some(f) = taken {
                    f().await;
                }
            }
            true
        })
    })
}

// ---------------------------------------------------------------------------------------------
// Devices

struct Device {
    dir: TempDir,
    vault: Arc<Mutex<UnlockedVault>>,
    key: Arc<Zeroizing<[u8; 32]>>,
    store: Store,
    client: SyncClient,
}

impl Device {
    fn open(dir: TempDir, vault: UnlockedVault, cfg: &SyncConfig) -> Device {
        let key = Arc::new(vault.export_key());
        let store = Store::open(&db_path(dir.path())).unwrap();
        Device { dir, vault: Arc::new(Mutex::new(vault)), key, store, client: SyncClient::new(cfg).unwrap() }
    }

    /// A device with a brand-new vault.
    fn create(cfg: &SyncConfig) -> Device {
        let dir = TempDir::new().unwrap();
        let vault = Vault::create(Store::open(&db_path(dir.path())).unwrap(), PW, cheap()).unwrap();
        Device::open(dir, vault, cfg)
    }

    /// A second device set up from the vault on the server.
    async fn join(cfg: &SyncConfig) -> Device {
        let dir = TempDir::new().unwrap();
        bootstrap(cfg, PW, &db_path(dir.path())).await.unwrap();
        let vault = Vault::unlock(Store::open(&db_path(dir.path())).unwrap(), PW).unwrap();
        Device::open(dir, vault, cfg)
    }

    fn path(&self) -> PathBuf {
        db_path(self.dir.path())
    }

    /// Closes the device's database but keeps its folder, so a test can reopen it. Dropping the device would delete
    /// the folder: Windows refuses while the database is still open, macOS and Linux do it at once.
    fn close(self) -> (TempDir, PathBuf) {
        let path = self.path();
        (self.dir, path)
    }

    async fn sync(&self) -> Result<SyncReport, SyncError> {
        let report = self.client.sync(&self.store, &self.key).await?;
        self.vault.lock().unwrap().reload(&report.changed).unwrap();
        Ok(report)
    }

    async fn sync_ok(&self) -> SyncReport {
        let report = self.sync().await.unwrap();
        assert!(matches!(report.status(), SyncStatus::Synced(_)), "{report:?}");
        report
    }

    fn put(&self, item: &Item) {
        self.vault.lock().unwrap().put(item.clone()).unwrap();
    }

    fn get(&self, id: &str) -> Option<Item> {
        self.vault.lock().unwrap().get(id).unwrap().cloned()
    }

    fn set_clock(&self, now: fn() -> i64) {
        self.vault.lock().unwrap().set_clock(now);
    }

    fn row(&self, id: &str) -> RawRow {
        self.store.row(id).unwrap().unwrap()
    }

    fn dirty_count(&self) -> usize {
        self.store.dirty_rows().unwrap().len()
    }
}

fn host(label: &str) -> Item {
    Item::new(ItemData::Host(Host {
        label: label.into(),
        address: format!("{label}.example.com"),
        port: 22,
        user: "root".into(),
        auth: AuthMethod::Password,
        password: Zeroizing::new("s3cret".into()),
        ..Host::default()
    }))
}

fn relabel(item: &Item, label: &str) -> Item {
    let mut item = item.clone();
    if let ItemData::Host(h) = &mut item.data {
        h.label = label.into();
    }
    item
}

fn label(item: Option<Item>) -> Option<String> {
    item.map(|i| match i.data {
        ItemData::Host(h) => h.label,
        _ => panic!("not a host"),
    })
}

/// A device with one item, synced, and a second device joined after it.
async fn pair_with_item(server: &Server) -> (Device, Device, Item) {
    let a = Device::create(&server.cfg());
    let x = host("x");
    a.put(&x);
    a.sync_ok().await;
    let b = Device::join(&server.cfg()).await;
    assert_eq!(b.get(&x.id), Some(x.clone()));
    (a, b, x)
}

async fn wait_status(events: &Receiver<SyncEvent>, want: impl Fn(&SyncStatus) -> bool) -> SyncStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        while let Ok(event) = events.try_recv() {
            if let SyncEvent::Status(s) = event
                && want(&s)
            {
                return s;
            }
        }
        assert!(Instant::now() < deadline, "status not reached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Rules

#[tokio::test(flavor = "multi_thread")]
async fn item_created_on_one_device_appears_identical_on_the_other() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    a.sync_ok().await;
    let b = Device::join(&server.cfg()).await;

    let x = host("web");
    a.put(&x);
    a.sync_ok().await;
    let report = b.sync_ok().await;
    assert_eq!(report.changed, vec![x.id.clone()]);
    assert_eq!(b.get(&x.id), Some(x));
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_offline_edits_converge_on_the_later_one_in_any_sync_order() {
    for a_first in [true, false] {
        let server = Server::start().await;
        let (a, b, x) = pair_with_item(&server).await;
        a.set_clock(|| 4_000_000_000_000);
        b.set_clock(|| 4_000_000_000_500);
        a.put(&relabel(&x, "from-a"));
        b.put(&relabel(&x, "from-b"));

        let (first, second) = if a_first { (&a, &b) } else { (&b, &a) };
        first.sync_ok().await;
        second.sync_ok().await;
        first.sync_ok().await;

        assert_eq!(label(a.get(&x.id)).as_deref(), Some("from-b"), "a_first={a_first}");
        assert_eq!(label(b.get(&x.id)).as_deref(), Some("from-b"), "a_first={a_first}");
        assert_eq!((a.dirty_count(), b.dirty_count()), (0, 0));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn equal_timestamps_converge_on_the_server_version_without_ping_pong() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    a.set_clock(|| 4_000_000_000_000);
    b.set_clock(|| 4_000_000_000_000);
    a.put(&relabel(&x, "from-a"));
    b.put(&relabel(&x, "from-b"));
    assert_eq!(a.row(&x.id).updated_at, b.row(&x.id).updated_at);

    a.sync_ok().await;
    b.sync_ok().await;
    let settled_rev = server.max_rev();
    for _ in 0..3 {
        a.sync_ok().await;
        b.sync_ok().await;
    }
    assert_eq!(server.max_rev(), settled_rev, "rows kept bouncing");
    assert_eq!(label(a.get(&x.id)).as_deref(), Some("from-a"));
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("from-a"));
    assert_eq!((a.dirty_count(), b.dirty_count()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn push_conflict_with_newer_local_edit_is_resolved_and_stored_in_the_same_cycle() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    let proxy = Proxy::start(server.port).await;
    let b = Device { client: SyncClient::new(&server.cfg_via(proxy.port)).unwrap(), ..b };
    a.set_clock(|| 4_000_000_000_000);
    b.set_clock(|| 4_000_000_000_500);
    a.put(&relabel(&x, "older-a"));
    b.put(&relabel(&x, "newer-b"));

    // A's older edit reaches the server between B's pull and B's push.
    let a = Arc::new(a);
    let a2 = a.clone();
    proxy.set_hook(Some(once_on("POST /v1/items", move || {
        Box::pin(async move {
            a2.sync_ok().await;
        })
    })));
    let rev_before = server.max_rev();
    b.sync_ok().await;
    assert_eq!(b.dirty_count(), 0);
    assert_eq!(server.max_rev(), rev_before + 2, "A's push, then B's re-push");

    a.sync_ok().await;
    assert_eq!(label(a.get(&x.id)).as_deref(), Some("newer-b"));
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("newer-b"));
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_versus_edit_is_decided_by_which_happened_later() {
    // Delete is later: the tombstone wins on both.
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    b.set_clock(|| 4_000_000_000_000);
    a.set_clock(|| 4_000_000_000_500);
    b.put(&relabel(&x, "edited"));
    a.vault.lock().unwrap().delete(&x.id).unwrap();
    a.sync_ok().await;
    b.sync_ok().await;
    a.sync_ok().await;
    assert_eq!(a.get(&x.id), None);
    assert_eq!(b.get(&x.id), None);

    // Edit is later: the item comes back on both.
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    a.set_clock(|| 4_000_000_000_000);
    b.set_clock(|| 4_000_000_000_500);
    a.vault.lock().unwrap().delete(&x.id).unwrap();
    b.put(&relabel(&x, "restored"));
    a.sync_ok().await;
    b.sync_ok().await;
    a.sync_ok().await;
    assert_eq!(label(a.get(&x.id)).as_deref(), Some("restored"));
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("restored"));
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_edits_stay_dirty_and_upload_once_the_server_is_back() {
    let mut server = Server::start().await;
    let a = Device::create(&server.cfg());
    a.sync_ok().await;
    let proxy = Proxy::start(server.port).await;
    let (engine, events) = SyncEngine::start(
        &tokio::runtime::Handle::current(),
        &server.cfg_via(proxy.port),
        a.store.clone(),
        a.key.clone(),
    )
    .unwrap();
    wait_status(&events, |s| matches!(s, SyncStatus::Synced(_))).await;

    server.stop();
    proxy.set_upstream(None);
    let x = host("made-offline");
    a.put(&x);
    engine.sync_now();
    wait_status(&events, |s| *s == SyncStatus::Offline).await;
    assert_eq!(a.dirty_count(), 1);
    assert_eq!(a.row(&x.id).rev, 0);

    // The server comes back; the engine retries by itself.
    server.run().await;
    proxy.set_upstream(Some(server.port));
    wait_status(&events, |s| matches!(s, SyncStatus::Synced(_))).await;
    assert_eq!(a.dirty_count(), 0);
    drop(engine);

    let b = Device::join(&server.cfg()).await;
    assert_eq!(b.get(&x.id), Some(x));
}

#[tokio::test(flavor = "multi_thread")]
async fn server_database_never_holds_plaintext() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    let mut secret = host("prod");
    if let ItemData::Host(h) = &mut secret.data {
        h.address = "secret-host.example".into();
        h.password = Zeroizing::new("hunter2-xyz".into());
    }
    a.put(&secret);
    a.sync_ok().await;
    assert_eq!(server.item_count(), 1);

    let raw = server.raw_bytes();
    for needle in [&b"secret-host.example"[..], b"hunter2-xyz"] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle), "{}", String::from_utf8_lossy(needle));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn second_device_bootstrap_needs_the_right_password_and_copies_the_vault() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    for label in ["one", "two", "three"] {
        a.put(&host(label));
    }
    a.sync_ok().await;

    let dir = TempDir::new().unwrap();
    let target = db_path(dir.path());
    let err = bootstrap(&server.cfg(), "wrong password", &target).await.unwrap_err();
    assert!(matches!(err, SyncError::Vault(VaultError::WrongPassword)), "{err:?}");
    assert!(!target.exists());
    assert!(!bootstrap_path(&target).exists());

    bootstrap(&server.cfg(), PW, &target).await.unwrap();
    let b = Vault::unlock(Store::open(&target).unwrap(), PW).unwrap();
    let a_items: Vec<Item> = a.vault.lock().unwrap().items().cloned().collect();
    let b_items: Vec<Item> = b.items().cloned().collect();
    assert_eq!(a_items.len(), 3);
    assert_eq!(b_items, a_items);
}

#[tokio::test(flavor = "multi_thread")]
async fn password_change_on_one_device_is_adopted_by_the_other_at_unlock() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    a.vault.lock().unwrap().change_password(PW, "new password").unwrap();
    a.sync_ok().await;
    let report = b.sync_ok().await;
    assert!(report.vault_pending);

    let (_b_dir, b_path) = b.close();
    // Not promoted yet: the old password still opens this device.
    drop(Vault::unlock(Store::open(&b_path).unwrap(), PW).unwrap());
    let v = Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap();
    assert_eq!(v.get(&x.id).unwrap(), Some(&x));
    drop(v);
    let err = Vault::unlock(Store::open(&b_path).unwrap(), PW).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");

    // Promoted row equals the server's; the next cycle has nothing to do.
    let v = Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap();
    let key = Arc::new(v.export_key());
    let store = Store::open(&b_path).unwrap();
    let report = SyncClient::new(&server.cfg()).unwrap().sync(&store, &key).await.unwrap();
    assert!(!report.vault_pending && !report.vault_doc_rejected, "{report:?}");
    assert!(store.pending_vault().unwrap().is_none());
}

#[test]
fn sync_url_must_be_https_except_on_loopback() {
    assert!(validate_url("http://example.com").is_err());
    assert!(validate_url("http://10.0.0.5:1234").is_err());
    assert!(validate_url("ftp://example.com").is_err());
    assert!(validate_url("not a url").is_err());
    assert!(validate_url("https://example.com").is_ok());
    assert!(validate_url("http://127.0.0.1:1234").is_ok());
    assert!(validate_url("http://localhost:1234").is_ok());
    assert!(validate_url("http://[::1]:1234").is_ok());
    assert!(SyncClient::new(&SyncConfig { url: "http://example.com".into(), token: "t".into() }).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn device_with_another_vault_aborts_before_moving_any_item() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    a.put(&host("a-item"));
    a.sync_ok().await;

    let b = Device::create(&server.cfg());
    b.put(&host("b-item"));
    let b_rows = b.store.rows().unwrap();
    let server_items = server.item_count();

    let (engine, events) =
        SyncEngine::start(&tokio::runtime::Handle::current(), &server.cfg(), b.store.clone(), b.key.clone()).unwrap();
    let status = wait_status(&events, |s| matches!(s, SyncStatus::Error(_) | SyncStatus::Synced(_))).await;
    drop(engine);
    assert_eq!(status, SyncStatus::Error("server holds a different vault".into()));
    assert_eq!(server.item_count(), server_items);
    assert_eq!(b.store.rows().unwrap(), b_rows);
    assert_eq!(b.store.last_pulled_rev().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_saved_while_its_previous_version_is_pushed_stays_dirty_and_syncs_next() {
    let server = Server::start().await;
    let (other, b, x) = pair_with_item(&server).await;
    let proxy = Proxy::start(server.port).await;
    let b = Device { client: SyncClient::new(&server.cfg_via(proxy.port)).unwrap(), ..b };
    b.put(&relabel(&x, "v2"));

    let vault = b.vault.clone();
    let v3 = relabel(&x, "v3");
    proxy.set_hook(Some(once_on("POST /v1/items", move || {
        Box::pin(async move {
            vault.lock().unwrap().put(v3).unwrap();
        })
    })));
    b.sync_ok().await;
    let row = b.row(&x.id);
    assert!(row.dirty, "the edit made during the push must stay dirty");
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("v3"));
    assert_eq!(row.rev, server.max_rev(), "the pushed version's revision is kept");

    b.sync_ok().await;
    assert_eq!(b.dirty_count(), 0);
    other.sync_ok().await;
    assert_eq!(label(other.get(&x.id)).as_deref(), Some("v3"));
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_tombstones_from_the_server_are_rejected() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    let y = host("y");
    a.put(&y);
    a.sync_ok().await;
    b.sync_ok().await;

    server.tamper_item(&x.id, "deleted = 1");
    server.tamper_item(&y.id, "deleted = 1, ciphertext = ''");
    let report = b.sync().await.unwrap();
    assert_eq!(report.rejected, 2);
    assert_eq!(report.status(), SyncStatus::Error("2 items failed verification".into()));
    assert_eq!(b.get(&x.id), Some(x.clone()));
    assert_eq!(b.get(&y.id), Some(y.clone()));
    assert!(!b.row(&x.id).deleted && !b.row(&y.id).deleted);

    // Rejected rows are not retried: the next cycle is clean.
    b.sync_ok().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn server_shifted_timestamp_is_rejected_and_later_local_edits_still_win() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    server.tamper_item(&x.id, "updated_at = 9000000000000000");
    let report = b.sync().await.unwrap();
    assert_eq!(report.rejected, 1);
    assert_eq!(b.get(&x.id), Some(x.clone()));

    b.put(&relabel(&x, "after-tamper"));
    b.sync().await.unwrap();
    assert_eq!(b.dirty_count(), 0);
    a.sync().await.unwrap();
    assert_eq!(label(a.get(&x.id)).as_deref(), Some("after-tamper"));
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("after-tamper"));
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_older_ciphertext_is_rejected() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    let (old_ct, old_at): (String, i64) = server
        .sql()
        .query_row("SELECT ciphertext, updated_at FROM items WHERE id = ?1", [&x.id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    a.put(&relabel(&x, "v2"));
    a.sync_ok().await;
    b.sync_ok().await;
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("v2"));

    server.tamper_item(&x.id, &format!("ciphertext = '{old_ct}', updated_at = {old_at}"));
    let report = b.sync().await.unwrap();
    assert_eq!(report.rejected, 1);
    assert_eq!(label(b.get(&x.id)).as_deref(), Some("v2"));
    assert!(!b.row(&x.id).dirty);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_vault_doc_that_fails_verification_is_not_adopted() {
    let server = Server::start().await;
    let (_a, b, _x) = pair_with_item(&server).await;
    let other = Server::start().await;
    let stranger = Device::create(&other.cfg());
    stranger.sync_ok().await;
    let foreign_check: String = other.sql().query_row("SELECT key_check FROM vault", [], |r| r.get(0)).unwrap();
    let original: (String, String, String, i64) = server
        .sql()
        .query_row("SELECT wrapped_key, key_check, kdf_params, updated_at FROM vault", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap();
    let local_before = b.store.vault_row().unwrap();

    let cases = [
        "wrapped_key = 'Z2FyYmFnZQ=='".to_owned(),
        format!("key_check = '{foreign_check}'"),
        r#"kdf_params = '{"alg":"argon2id","m":4294967295,"t":10,"p":16,"v":19}'"#.to_owned(),
        // Within the bounds: only the document MAC tells it from a genuine change.
        r#"kdf_params = '{"alg":"argon2id","m":1048576,"t":10,"p":16,"v":19}'"#.to_owned(),
    ];
    for (n, set) in cases.iter().enumerate() {
        let conn = server.sql();
        conn.execute(
            "UPDATE vault SET wrapped_key = ?1, key_check = ?2, kdf_params = ?3",
            rusqlite::params![original.0, original.1, original.2],
        )
        .unwrap();
        conn.execute(&format!("UPDATE vault SET {set}, updated_at = ?1"), [original.3 + 1000 * (n as i64 + 1)]).unwrap();

        let started = Instant::now();
        let report = b.sync().await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2), "{set}");
        assert_eq!(report.status(), SyncStatus::Error("server vault doc failed verification".into()), "{set}");
        assert!(!report.vault_pending);
        assert!(b.store.pending_vault().unwrap().is_none(), "{set}");
        assert_eq!(b.store.vault_row().unwrap(), local_before, "{set}");
    }
    let (_b_dir, b_path) = b.close();
    Vault::unlock(Store::open(&b_path).unwrap(), PW).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_vault_doc_cannot_bring_back_the_password_it_replaced() {
    let server = Server::start().await;
    let (a, b, _x) = pair_with_item(&server).await;
    type Doc = (String, String, String, String, String, i64);
    let read_doc = || -> Doc {
        server
            .sql()
            .query_row("SELECT salt, kdf_params, wrapped_key, key_check, mac, updated_at FROM vault", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .unwrap()
    };
    let old = read_doc();
    a.vault.lock().unwrap().change_password(PW, "new password").unwrap();
    a.sync_ok().await;
    assert!(b.sync_ok().await.vault_pending);
    let (_b_dir, b_path) = b.close();
    drop(Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap());
    let new_at = read_doc().5;

    let v = Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap();
    let key = Arc::new(v.export_key());
    drop(v);
    let store = Store::open(&b_path).unwrap();
    let client = SyncClient::new(&server.cfg()).unwrap();
    // As it was, and re-dated past the change.
    for (n, updated_at) in [old.5, new_at + 1000].into_iter().enumerate() {
        server
            .sql()
            .execute(
                "UPDATE vault SET salt = ?1, kdf_params = ?2, wrapped_key = ?3, key_check = ?4, mac = ?5, updated_at = ?6",
                rusqlite::params![old.0, old.1, old.2, old.3, old.4, updated_at],
            )
            .unwrap();
        let report = client.sync(&store, &key).await.unwrap();
        assert!(!report.vault_pending, "{n}: {report:?}");
        assert_eq!(report.vault_doc_rejected, n == 1, "{n}: {report:?}");
        assert!(store.pending_vault().unwrap().is_none(), "{n}");
    }
    drop(store);
    let err = Vault::unlock(Store::open(&b_path).unwrap(), PW).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
    Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forged_vault_doc_cannot_replace_a_genuine_pending_password_change() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    a.vault.lock().unwrap().change_password(PW, "new password").unwrap();
    a.sync_ok().await;
    assert!(b.sync_ok().await.vault_pending);
    let genuine = b.store.pending_vault().unwrap().expect("the change is queued");

    // The genuine document with attacker-chosen KDF params, dated after it.
    server
        .sql()
        .execute(
            r#"UPDATE vault SET kdf_params = '{"alg":"argon2id","m":1048576,"t":10,"p":16,"v":19}', updated_at = updated_at + 1000"#,
            [],
        )
        .unwrap();
    let report = b.sync().await.unwrap();
    assert!(report.vault_doc_rejected && !report.vault_pending, "{report:?}");
    assert_eq!(b.store.pending_vault().unwrap(), Some(genuine));

    let (_b_dir, b_path) = b.close();
    let v = Vault::unlock(Store::open(&b_path).unwrap(), "new password").unwrap();
    assert_eq!(v.get(&x.id).unwrap(), Some(&x));
}

#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_interrupted_by_the_server_leaves_no_database_and_can_be_retried() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    a.put(&host("one"));
    a.sync_ok().await;
    let proxy = Proxy::start(server.port).await;
    let cfg = server.cfg_via(proxy.port);
    let dir = TempDir::new().unwrap();
    let target = db_path(dir.path());

    // The server goes away once the vault document has been fetched.
    proxy.set_hook(Some(Arc::new(|line: String| Box::pin(async move { !line.contains("/v1/items") }))));
    let err = bootstrap(&cfg, PW, &target).await.unwrap_err();
    assert!(matches!(err, SyncError::Offline(_)), "{err:?}");
    assert!(!target.exists());
    assert!(!bootstrap_path(&target).exists());

    // A leftover from a killed run does not get in the way.
    std::fs::write(bootstrap_path(&target), b"partial").unwrap();
    proxy.set_hook(None);
    bootstrap(&cfg, PW, &target).await.unwrap();
    assert!(!bootstrap_path(&target).exists());
    let b = Vault::unlock(Store::open(&target).unwrap(), PW).unwrap();
    assert_eq!(b.items().count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_this_device_vault_keeps_it_as_a_backup_and_leaves_the_server_untouched() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    a.put(&host("on-server"));
    a.sync_ok().await;
    let server_items = server.item_count();

    // This device holds a vault of its own, with its own password.
    let dir = TempDir::new().unwrap();
    let target = db_path(dir.path());
    let mine = host("only-here");
    {
        let mut local = Vault::create(Store::open(&target).unwrap(), "local password", cheap()).unwrap();
        local.put(mine.clone()).unwrap();
    }

    // The server vault's password is checked before anything moves.
    let err = bootstrap_replacing(&server.cfg(), "local password", &target).await.unwrap_err();
    assert!(matches!(err, SyncError::Vault(VaultError::WrongPassword)), "{err:?}");
    assert!(!backup_path(&target).exists());
    assert!(!bootstrap_path(&target).exists());
    let local = Vault::unlock(Store::open(&target).unwrap(), "local password").unwrap();
    assert_eq!(local.get(&mine.id).unwrap(), Some(&mine));
    drop(local);

    bootstrap_replacing(&server.cfg(), PW, &target).await.unwrap();
    assert!(!bootstrap_path(&target).exists());
    let replaced = Vault::unlock(Store::open(&target).unwrap(), PW).unwrap();
    let server_vault: Vec<Item> = a.vault.lock().unwrap().items().cloned().collect();
    assert_eq!(replaced.items().cloned().collect::<Vec<_>>(), server_vault);
    let backup = Vault::unlock(Store::open(&backup_path(&target)).unwrap(), "local password").unwrap();
    assert_eq!(backup.get(&mine.id).unwrap(), Some(&mine));
    assert_eq!(server.item_count(), server_items);
}

#[tokio::test(flavor = "multi_thread")]
async fn probing_a_server_reports_whose_vault_it_holds_and_moves_nothing() {
    let server = Server::start().await;
    let client = SyncClient::new(&server.cfg()).unwrap();
    client.health().await.unwrap();
    assert_eq!(client.server_vault_id().await.unwrap(), None);

    let a = Device::create(&server.cfg());
    a.put(&host("x"));
    a.sync_ok().await;
    let b = Device::create(&server.cfg());
    b.put(&host("y"));
    let server_items = server.item_count();

    let held = client.server_vault_id().await.unwrap();
    assert_eq!(held.as_deref(), Some(a.vault.lock().unwrap().vault_id()));
    assert_ne!(held.as_deref(), Some(b.vault.lock().unwrap().vault_id()));
    assert_eq!(server.item_count(), server_items);
    assert_eq!(b.dirty_count(), 1);

    let wrong = SyncConfig { url: server.cfg().url, token: "not the token".into() };
    let err = SyncClient::new(&wrong).unwrap().server_vault_id().await.unwrap_err();
    assert!(matches!(err, SyncError::Unauthorized), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_the_engine_still_pushes_an_edit_made_just_before() {
    let server = Server::start().await;
    let (a, b, _x) = pair_with_item(&server).await;
    let (engine, events) =
        SyncEngine::start(&tokio::runtime::Handle::current(), &server.cfg(), a.store.clone(), a.key.clone()).unwrap();
    wait_status(&events, |s| matches!(s, SyncStatus::Synced(_))).await;

    // Saved and stopped at once, long before the change debounce would have pushed it.
    let late = host("late");
    a.put(&late);
    let stopped = engine.stop();
    let ended = tokio::task::spawn_blocking(move || stopped.recv_timeout(Duration::from_secs(10))).await.unwrap();
    assert_eq!(ended, Err(std::sync::mpsc::RecvTimeoutError::Disconnected));
    drop(events);

    assert_eq!(a.dirty_count(), 0);
    b.sync_ok().await;
    assert_eq!(b.get(&late.id), Some(late));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_after_a_push_builds_on_the_pushed_revision_without_a_conflict_round() {
    let server = Server::start().await;
    let (a, _b, x) = pair_with_item(&server).await;
    let pushed_rev = a.row(&x.id).rev;
    assert!(pushed_rev > 0);
    a.put(&relabel(&x, "edited"));
    assert_eq!(a.row(&x.id).rev, pushed_rev, "the edit names the revision the server holds");

    let proxy = Proxy::start(server.port).await;
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = posts.clone();
    let hook: Hook = Arc::new(move |line: String| -> Pin<Box<dyn Future<Output = bool> + Send>> {
        if line.starts_with("POST /v1/items") {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async { true })
    });
    proxy.set_hook(Some(hook));
    let a = Device { client: SyncClient::new(&server.cfg_via(proxy.port)).unwrap(), ..a };
    a.sync_ok().await;
    assert_eq!(posts.load(Ordering::SeqCst), 1, "one push, no conflict to settle");
    assert_eq!(a.dirty_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_lost_its_vault_gets_every_item_again() {
    let server = Server::start().await;
    let a = Device::create(&server.cfg());
    let (x, y) = (host("x"), host("y"));
    a.put(&x);
    a.put(&y);
    a.sync_ok().await;
    assert_eq!(a.dirty_count(), 0);

    // The server is reset: its vault and items are gone.
    server
        .sql()
        .execute_batch("DELETE FROM vault; DELETE FROM items; UPDATE meta SET value = '0' WHERE key = 'rev';")
        .unwrap();
    a.sync_ok().await;
    assert_eq!(server.item_count(), 2);
    assert_eq!(a.dirty_count(), 0);

    let b = Device::join(&server.cfg()).await;
    assert_eq!(b.get(&x.id), Some(x));
    assert_eq!(b.get(&y.id), Some(y));
}

#[tokio::test(flavor = "multi_thread")]
async fn password_changed_on_both_devices_settles_on_the_later_change() {
    let server = Server::start().await;
    let (a, b, x) = pair_with_item(&server).await;
    a.set_clock(|| 4_000_000_000_000);
    b.set_clock(|| 4_000_000_000_500);
    a.vault.lock().unwrap().change_password(PW, "from a").unwrap();
    b.vault.lock().unwrap().change_password(PW, "from b").unwrap();
    b.sync_ok().await;
    let report = a.sync_ok().await;
    assert!(report.vault_pending, "the later change waits for the next unlock on the device whose change was older");

    let (_a_dir, a_path) = a.close();
    let v = Vault::unlock(Store::open(&a_path).unwrap(), "from b").unwrap();
    assert_eq!(v.get(&x.id).unwrap(), Some(&x));
    let key = Arc::new(v.export_key());
    drop(v);
    let err = Vault::unlock(Store::open(&a_path).unwrap(), "from a").unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "{err:?}");

    // Settled: nothing left to push or adopt.
    let store = Store::open(&a_path).unwrap();
    assert!(!store.vault_row().unwrap().unwrap().dirty);
    let report = SyncClient::new(&server.cfg()).unwrap().sync(&store, &key).await.unwrap();
    assert!(!report.vault_pending && !report.vault_doc_rejected, "{report:?}");
    assert!(store.pending_vault().unwrap().is_none());
}

// ---------------------------------------------------------------------------------------------
// Accounts mode

mod accounts {
    use altor_server::control::Pepper;
    use altor_shell_core::account::{
        self, AccountError, AccountResult, AccountSession, DeviceInfo, LinkError, META_ACCOUNT, ServerMode, SetupLink,
        change_credentials, device_info, register, resume_register, sign_in, split_account_label,
    };
    use altor_shell_core::secret_key::SecretKey;
    use altor_shell_core::settings::{self, Settings};
    use altor_shell_core::store::VaultRow;
    use altor_shell_core::vault::{
        ACCOUNT_SECRET_ID, AccountSecret, Forward, KDF_PASSWORD_ONLY, Key, auth_key, derive_kek_v2, open_vault_row,
        open_vault_row_v2, verify_vault_row,
    };

    use super::*;

    const NEW_PW: &str = "a brand new password";

    fn device() -> DeviceInfo {
        device_info(None, "laptop", "test", "0.0.0")
    }

    fn new_sk() -> SecretKey {
        SecretKey::generate().unwrap()
    }

    /// Another Secret Key with the same id: only its secret value differs.
    fn same_id(sk: &SecretKey) -> SecretKey {
        const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let original: Vec<char> = sk.display().chars().filter(|c| *c != '-').collect();
        let at = original.len() - 2;
        for c in ALPHABET.chars().filter(|c| *c != original[at]) {
            for check in ALPHABET.chars() {
                let mut chars = original.clone();
                chars[at] = c;
                chars[at + 1] = check;
                if let Ok(found) = SecretKey::parse(&chars.iter().collect::<String>()) {
                    return found;
                }
            }
        }
        unreachable!("some other character is always possible");
    }

    // -----------------------------------------------------------------------------------------
    // Servers

    /// A real accounts-mode server. It lets one address make ten sign-in requests at once, then one every six seconds,
    /// so a test stays within ten per server.
    struct AccountServer {
        child: Child,
        port: u16,
        dir: TempDir,
    }

    impl AccountServer {
        async fn start() -> AccountServer {
            let dir = TempDir::new().unwrap();
            let data = dir.path().join("data");
            let out = Command::new(server_bin()).args(["init", "--accounts", "--data"]).arg(&data).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let port = free_port();
            let child = Command::new(server_bin())
                .args(["serve", "--bind", "127.0.0.1", "--port", &port.to_string(), "--data"])
                .arg(&data)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let server = AccountServer { child, port, dir };
            let health = format!("{}/v1/health", server.url());
            let deadline = Instant::now() + Duration::from_secs(20);
            while !reqwest::get(&health).await.is_ok_and(|r| r.status().is_success()) {
                assert!(Instant::now() < deadline, "altor-server did not come up");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            server
        }

        fn url(&self) -> String {
            local(self.port)
        }

        fn data(&self) -> PathBuf {
            self.dir.path().join("data")
        }

        /// Creates an account and returns the setup link the server prints for it.
        fn add(&self, login: &str) -> SetupLink {
            let out = Command::new(server_bin())
                .args(["user", "add", login, "--public-url", &self.url(), "--data"])
                .arg(self.data())
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let text = String::from_utf8(out.stdout).unwrap();
            let link = text.lines().find_map(|l| l.strip_prefix("setup link: ")).expect("a setup link is printed");
            SetupLink::parse(link).unwrap()
        }

        /// Direct access to the server's databases, as a compromised server would have.
        fn control(&self) -> rusqlite::Connection {
            open_db(&self.data().join("control.sqlite"))
        }

        /// The items database of the only account.
        fn tenant_path(&self) -> PathBuf {
            let files: Vec<PathBuf> = std::fs::read_dir(self.data().join("tenants"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "sqlite"))
                .collect();
            assert_eq!(files.len(), 1, "{files:?}");
            files.into_iter().next().unwrap()
        }

        /// `(id, ciphertext, rev)` of every item the server holds.
        fn items(&self) -> Vec<(String, String, i64)> {
            let conn = open_db(&self.tenant_path());
            let mut stmt = conn.prepare("SELECT id, ciphertext, rev FROM items ORDER BY id").unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
        }

        fn live_sessions(&self) -> i64 {
            self.control()
                .query_row("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL", [], |r| r.get(0))
                .unwrap()
        }
    }

    impl Drop for AccountServer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn local(port: u16) -> String {
        format!("http://127.0.0.1:{port}")
    }

    fn open_db(path: &Path) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        conn
    }

    /// Passes requests on and keeps a copy of them. The answer to a request whose first line contains `lose` never
    /// arrives, although the server has given it.
    struct LossyRelay {
        port: u16,
        lose: Arc<Mutex<Option<&'static str>>>,
        seen: Arc<Mutex<Vec<u8>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl LossyRelay {
        async fn start(upstream: u16) -> LossyRelay {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (lose, seen) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(Vec::new())));
            let (l, s) = (lose.clone(), seen.clone());
            let task = tokio::spawn(async move {
                while let Ok((conn, _)) = listener.accept().await {
                    tokio::spawn(lossy_relay(conn, upstream, l.clone(), s.clone()));
                }
            });
            LossyRelay { port, lose, seen, task }
        }

        fn lose_answer_to(&self, request: Option<&'static str>) {
            *self.lose.lock().unwrap() = request;
        }

        fn saw(&self, needle: &str) -> bool {
            self.seen.lock().unwrap().windows(needle.len()).any(|w| w == needle.as_bytes())
        }
    }

    impl Drop for LossyRelay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn lossy_relay(
        mut client: TcpStream,
        upstream: u16,
        lose: Arc<Mutex<Option<&'static str>>>,
        seen: Arc<Mutex<Vec<u8>>>,
    ) {
        let Ok(mut server) = TcpStream::connect(("127.0.0.1", upstream)).await else { return };
        let (mut up, mut down) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
        let mut losing = false;
        loop {
            tokio::select! {
                n = client.read(&mut up) => {
                    let Ok(n @ 1..) = n else { return };
                    let chunk = &up[..n];
                    seen.lock().unwrap().extend_from_slice(chunk);
                    if let Some(needle) = *lose.lock().unwrap() {
                        losing |= String::from_utf8_lossy(chunk).lines().next().is_some_and(|l| l.contains(needle));
                    }
                    if server.write_all(chunk).await.is_err() { return }
                }
                n = server.read(&mut down) => {
                    let Ok(n @ 1..) = n else { return };
                    if losing || client.write_all(&down[..n]).await.is_err() { return }
                }
            }
        }
    }

    /// A server that answers as `reply(request line, body)` says: status and extra headers, then the body. For answers a
    /// real server does not give.
    struct Stub {
        port: u16,
        seen: Arc<Mutex<Vec<String>>>,
        task: tokio::task::JoinHandle<()>,
    }

    type Reply = (String, String);

    fn reply(status: &str, body: serde_json::Value) -> Reply {
        (status.to_owned(), body.to_string())
    }

    fn accounts_info() -> Reply {
        reply("200 OK", serde_json::json!({ "mode": "accounts", "source": "" }))
    }

    impl Stub {
        async fn start(answer: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) -> Stub {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (log, answer) = (seen.clone(), Arc::new(answer));
            let task = tokio::spawn(async move {
                while let Ok((mut conn, _)) = listener.accept().await {
                    let (log, answer) = (log.clone(), answer.clone());
                    tokio::spawn(async move {
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 8192];
                        let (head, body) = loop {
                            let Ok(n @ 1..) = conn.read(&mut buf).await else { return };
                            raw.extend_from_slice(&buf[..n]);
                            let text = String::from_utf8_lossy(&raw).into_owned();
                            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                            let len = head
                                .lines()
                                .filter_map(|l| l.split_once(": "))
                                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .map_or(0, |(_, v)| v.parse().unwrap());
                            if body.len() >= len {
                                break (head.to_owned(), body.to_owned());
                            }
                        };
                        let line = head.lines().next().unwrap_or_default().to_owned();
                        let (status, out) = answer(&line, &body);
                        log.lock().unwrap().push(line);
                        let text = format!(
                            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
                            out.len()
                        );
                        let _ = conn.write_all(text.as_bytes()).await;
                    });
                }
            });
            Stub { port, seen, task }
        }

        fn url(&self) -> String {
            local(self.port)
        }

        fn saw(&self, needle: &str) -> bool {
            self.seen.lock().unwrap().iter().any(|line| line.contains(needle))
        }

        fn requests(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl Drop for Stub {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    // -----------------------------------------------------------------------------------------
    // Devices

    fn open_store(dir: &TempDir) -> Store {
        Store::open(&db_path(dir.path())).unwrap()
    }

    /// A vault on this device only, at the key derivation cost the app uses.
    fn local_vault(dir: &TempDir) -> UnlockedVault {
        Vault::create(open_store(dir), PW, KdfParams::default()).unwrap()
    }

    /// A device signed in to an account.
    struct Member {
        dir: TempDir,
        vault: UnlockedVault,
        store: Store,
        key: Arc<Zeroizing<[u8; 32]>>,
        session: AccountSession,
        password: String,
        sk: SecretKey,
    }

    impl Member {
        fn new(dir: TempDir, vault: UnlockedVault, session: AccountSession, password: &str, sk: SecretKey) -> Member {
            let (store, key) = (open_store(&dir), Arc::new(vault.export_key()));
            Member { dir, vault, store, key, session, password: password.to_owned(), sk }
        }

        /// The first device of a new account.
        async fn found(server: &AccountServer, login: &str) -> Member {
            let dir = TempDir::new().unwrap();
            let mut vault = local_vault(&dir);
            let link = server.add(login);
            let (session, sk) =
                register(&server.url(), &link, &open_store(&dir), &mut vault, PW, &device()).await.unwrap();
            Member::new(dir, vault, session, PW, sk)
        }

        /// Another device signing in.
        async fn join(url: &str, login: &str, password: &str, sk: &SecretKey) -> AccountResult<Member> {
            let dir = TempDir::new().unwrap();
            let target = db_path(dir.path());
            let session = match sign_in(url, login, password, sk, None, &device(), &target, false).await {
                Ok(session) => session,
                Err(e) => {
                    assert!(!target.exists(), "{e:?}");
                    assert!(!bootstrap_path(&target).exists(), "{e:?}");
                    return Err(e);
                }
            };
            assert!(!bootstrap_path(&target).exists());
            let vault = Vault::unlock_with_secret_key(open_store(&dir), password, sk).unwrap();
            Ok(Member::new(dir, vault, session, password, sk.clone()))
        }

        fn client(&self) -> SyncClient {
            SyncClient::for_session(&self.session.url, &self.session.token).unwrap()
        }

        async fn sync(&mut self) -> Result<SyncReport, SyncError> {
            let report = self.client().sync(&self.store, &self.key).await?;
            self.vault.reload(&report.changed).unwrap();
            Ok(report)
        }

        async fn sync_ok(&mut self) -> SyncReport {
            let report = self.sync().await.unwrap();
            assert!(matches!(report.status(), SyncStatus::Synced(_)), "{report:?}");
            report
        }

        async fn change(
            &mut self,
            new_pw: &str,
            sk: Option<SecretKey>,
            sign_out_others: bool,
        ) -> AccountResult<Option<SecretKey>> {
            let (session, store) = (&self.session, &self.store);
            change_credentials(session, store, &mut self.vault, &self.password, &self.sk, new_pw, sk, sign_out_others)
                .await
        }

        fn row(&self) -> VaultRow {
            self.store.vault_row().unwrap().unwrap()
        }

        fn items(&self) -> Vec<Item> {
            self.vault.items().cloned().collect()
        }

        fn secret(&self) -> AccountSecret {
            account_secret(&self.vault).expect("the vault holds its account")
        }

        /// The local vault row still opens with the credentials this device had.
        fn assert_opens_with_old_credentials(&self) {
            assert!(open_vault_row_v2(&self.row(), &self.password, &self.sk).is_ok());
        }
    }

    fn account_secret(vault: &UnlockedVault) -> Option<AccountSecret> {
        vault.get(ACCOUNT_SECRET_ID).unwrap().map(|item| match &item.data {
            ItemData::AccountSecret(s) => s.clone(),
            _ => panic!("not the account item"),
        })
    }

    fn stored_sk(vault: &UnlockedVault) -> SecretKey {
        SecretKey::parse(&account_secret(vault).unwrap().secret_key).unwrap()
    }

    fn meta(store_path: &Path) -> Vec<(String, String)> {
        let conn = open_db(store_path);
        let mut stmt = conn.prepare("SELECT key, value FROM meta ORDER BY key").unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
    }

    // -----------------------------------------------------------------------------------------
    // Setting up and signing in

    #[tokio::test(flavor = "multi_thread")]
    async fn a_local_vault_becomes_an_account_that_a_second_device_signs_in_to() {
        let server = AccountServer::start().await;
        let link = server.add("alice@example.com");
        let dir = TempDir::new().unwrap();
        let mut vault = local_vault(&dir);
        vault.put(host("web")).unwrap();
        vault.put(Item::new(ItemData::Key(Key { label: "deploy".into(), ..Key::default() }))).unwrap();
        vault.put(Item::new(ItemData::Forward(Forward { label: "db".into(), ..Forward::default() }))).unwrap();
        // Left over from an earlier password change; it still opens with a password alone.
        let mut queued = open_store(&dir).vault_row().unwrap().unwrap();
        queued.updated_at += 1;
        assert!(open_store(&dir).set_pending_vault(&queued, queued.updated_at - 1).unwrap());
        let (session, sk) =
            register(&server.url(), &link, &open_store(&dir), &mut vault, PW, &device()).await.unwrap();
        let mut a = Member::new(dir, vault, session, PW, sk.clone());
        a.sync_ok().await;

        assert_eq!(a.store.pending_vault().unwrap(), None, "no copy is left that needs no Secret Key");

        let from_item = stored_sk(&a.vault);
        let mut b = Member::join(&server.url(), "alice@example.com", PW, &from_item).await.unwrap();
        assert_eq!(b.items(), a.items());
        assert_eq!(b.items().len(), 4, "three items and the account's own");
        assert_eq!((b.row().mac, b.row().updated_at), (a.row().mac, a.row().updated_at), "the same document");
        verify_vault_row(&b.key, &b.row()).unwrap();
        assert!(!b.sync_ok().await.vault_pending);

        let label = a.store.meta(META_ACCOUNT).unwrap().unwrap();
        assert_eq!(split_account_label(&label), Some(("alice@example.com", server.url().as_str())));
        assert_eq!(b.store.meta(META_ACCOUNT).unwrap(), Some(label));

        let err = Vault::unlock(open_store(&a.dir), PW).unwrap_err();
        assert!(matches!(err, VaultError::SecretKeyRequired), "{err:?}");
        Vault::unlock_with_key(open_store(&a.dir), &a.key).unwrap();
        let err = register(&server.url(), &link, &a.store, &mut a.vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AlreadyAttached), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_or_secret_key_signs_nobody_in_and_leaves_no_database() {
        let server = AccountServer::start().await;
        let a = Member::found(&server, "alice").await;
        for (password, sk) in [("wrong password", a.sk.clone()), (PW, same_id(&a.sk))] {
            // `join` checks that no database is left behind.
            let err = Member::join(&server.url(), "alice", password, &sk).await.err().unwrap();
            assert!(matches!(err, AccountError::InvalidCredentials), "{err:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_secret_key_of_another_account_does_not_count_as_a_failed_sign_in() {
        let server = AccountServer::start().await;
        let a = Member::found(&server, "alice").await;
        for _ in 0..6 {
            let err = Member::join(&server.url(), "alice", PW, &new_sk()).await.err().unwrap();
            assert!(matches!(err, AccountError::WrongSecretKey), "{err:?}");
        }
        Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_asking_for_a_guessable_key_is_never_sent_one() {
        let sk = new_sk();
        let base = serde_json::json!({ "alg": "argon2id", "m": 65_536, "t": 3, "p": 4, "v": 19 });
        let mut cheap_params = base.clone();
        cheap_params["m"] = 8_192.into();
        cheap_params["kdf_version"] = 2.into();
        cheap_params["sk_id"] = sk.id().into();
        for params in [base, cheap_params] {
            let stub = Stub::start(move |_, _| {
                reply("200 OK", serde_json::json!({ "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "kdf_params": params }))
            })
            .await;
            let err = Member::join(&stub.url(), "alice", PW, &sk).await.err().unwrap();
            assert!(matches!(err, AccountError::KdfTooWeak), "{err:?}");
            assert!(stub.saw("/v1/auth/prelogin"));
            assert!(!stub.saw("/v1/auth/login"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_too_weak_for_an_account_is_refused_before_anything_is_written_or_sent() {
        let stub = Stub::start(|_, _| accounts_info()).await;
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = Vault::create(open_store(&dir), PW, cheap()).unwrap();
        let (row, meta_before) = (store.vault_row().unwrap(), meta(&db_path(dir.path())));
        let link = SetupLink { server: stub.url(), login: "alice".into(), code: Zeroizing::new("CODE".into()) };
        let err = register(&stub.url(), &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::KdfTooWeak), "{err:?}");
        assert_eq!(stub.requests(), 0);
        assert_eq!(store.vault_row().unwrap(), row);
        assert!(store.rows().unwrap().is_empty());
        assert_eq!(meta(&db_path(dir.path())), meta_before);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_tells_whether_it_takes_accounts_or_a_token() {
        let (accounts, token) = (AccountServer::start().await, Server::start().await);
        assert_eq!(account::server_info(&accounts.url()).await.unwrap(), ServerMode::Accounts);
        assert_eq!(account::server_info(&token.cfg().url).await.unwrap(), ServerMode::Token);
        let old = Stub::start(|_, _| reply("404 Not Found", serde_json::json!({}))).await;
        assert_eq!(account::server_info(&old.url()).await.unwrap(), ServerMode::Token);

        // Setting up an account on a token server leaves no unfinished setup behind.
        let dir = TempDir::new().unwrap();
        let mut vault = local_vault(&dir);
        let link = SetupLink { server: token.cfg().url, login: "alice".into(), code: Zeroizing::new("CODE".into()) };
        let err = register(&link.server, &link, &open_store(&dir), &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::NotAccountsServer), "{err:?}");
        assert!(account_secret(&vault).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sign_in_says_when_a_two_step_code_or_a_pause_is_needed() {
        let sk = new_sk();
        let id = sk.id().to_owned();
        let stub = Stub::start(move |line, body| {
            if line.contains("prelogin") {
                let params = serde_json::json!({
                    "alg": "argon2id", "m": 65_536, "t": 3, "p": 4, "v": 19, "kdf_version": 2, "sk_id": id
                });
                return reply("200 OK", serde_json::json!({ "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "kdf_params": params }));
            }
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            match body["totp"].as_str() {
                None => reply("401 Unauthorized", serde_json::json!({ "error": "totp_required" })),
                Some("000000") => reply("401 Unauthorized", serde_json::json!({ "error": "invalid_totp" })),
                Some(_) => {
                    reply("429 Too Many Requests\r\nretry-after: 7", serde_json::json!({ "error": "rate_limited" }))
                }
            }
        })
        .await;
        let dir = TempDir::new().unwrap();
        let target = db_path(dir.path());
        let try_code = async |code| {
            sign_in(&stub.url(), "alice", PW, &sk, code, &device(), &target, false).await.unwrap_err()
        };
        assert!(matches!(try_code(None).await, AccountError::TotpRequired));
        assert!(matches!(try_code(Some("000000")).await, AccountError::InvalidTotp));
        let err = try_code(Some("123456")).await;
        assert!(
            matches!(err, AccountError::RateLimited { retry_after } if retry_after == Duration::from_secs(7)),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn signing_in_over_an_existing_vault_keeps_it_as_a_backup() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        a.vault.put(host("on-server")).unwrap();
        a.sync_ok().await;

        let dir = TempDir::new().unwrap();
        let target = db_path(dir.path());
        let mine = host("only-here");
        {
            let mut local = Vault::create(open_store(&dir), "local password", cheap()).unwrap();
            local.put(mine.clone()).unwrap();
        }
        let still_there = || {
            assert!(!bootstrap_path(&target).exists());
            assert!(!backup_path(&target).exists());
            let local = Vault::unlock(Store::open(&target).unwrap(), "local password").unwrap();
            assert_eq!(local.get(&mine.id).unwrap(), Some(&mine));
        };

        let err = sign_in(&server.url(), "alice", PW, &a.sk, None, &device(), &target, false).await.unwrap_err();
        assert!(matches!(err, AccountError::Sync(SyncError::TargetExists(_))), "{err:?}");
        still_there();
        let err = sign_in(&server.url(), "alice", "wrong", &a.sk, None, &device(), &target, true).await.unwrap_err();
        assert!(matches!(err, AccountError::InvalidCredentials), "{err:?}");
        still_there();
        // Signed in, but the items never arrive.
        let relay = LossyRelay::start(server.port).await;
        relay.lose_answer_to(Some("GET /v1/items"));
        let err = sign_in(&local(relay.port), "alice", PW, &a.sk, None, &device(), &target, true).await.unwrap_err();
        assert!(matches!(err, AccountError::Offline), "{err:?}");
        still_there();
        assert_eq!(server.live_sessions(), 1, "the failed sign-in gave its session back");

        sign_in(&server.url(), "alice", PW, &a.sk, None, &device(), &target, true).await.unwrap();
        let replaced = Vault::unlock_with_secret_key(Store::open(&target).unwrap(), PW, &a.sk).unwrap();
        assert_eq!(replaced.items().cloned().collect::<Vec<_>>(), a.items());
        let backup = Vault::unlock(Store::open(&backup_path(&target)).unwrap(), "local password").unwrap();
        assert_eq!(backup.get(&mine.id).unwrap(), Some(&mine));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn signing_in_again_keeps_edits_made_while_signed_out() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        let x = host("x");
        a.vault.put(x.clone()).unwrap();
        a.sync_ok().await;
        let mut b = Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();

        let devices = account::devices(&a.session).await.unwrap();
        assert_eq!(devices.len(), 2);
        let other = devices.iter().find(|d| !d.current).unwrap();
        account::revoke_device(&a.session, &other.id).await.unwrap();
        let err = b.sync().await.unwrap_err();
        assert!(matches!(err, SyncError::Unauthorized), "{err:?}");

        b.vault.put(relabel(&x, "edited offline")).unwrap();
        let state = |m: &Member| (m.row(), m.store.rows().unwrap(), meta(&db_path(m.dir.path())));
        let before = state(&b);
        let id = b.store.meta(account::META_DEVICE_ID).unwrap();
        let this = device_info(id, "laptop", "test", "0.0.0");
        b.session = account::login(&server.url(), "alice", PW, &b.sk, None, &this, &b.vault).await.unwrap();
        assert_eq!(state(&b), before);

        let runtime = tokio::runtime::Handle::current();
        let (engine, events) = SyncEngine::start_client(&runtime, b.client(), b.store.clone(), b.key.clone());
        wait_status(&events, |s| matches!(s, SyncStatus::Synced(_))).await;
        drop(engine);
        a.sync_ok().await;
        assert_eq!(label(a.vault.get(&x.id).unwrap().cloned()).as_deref(), Some("edited offline"));

        // Someone else's account: right credentials, but not this vault.
        let c = Member::found(&server, "carol").await;
        let sessions = server.live_sessions();
        let err = account::login(&server.url(), "carol", PW, &c.sk, None, &this, &b.vault).await.unwrap_err();
        assert!(matches!(err, AccountError::VaultMismatch), "{err:?}");
        assert_eq!(server.live_sessions(), sessions, "the session is given back");
    }

    // -----------------------------------------------------------------------------------------
    // Setups cut off midway

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_whose_answer_was_lost_is_finished_with_the_same_secret_key() {
        let server = AccountServer::start().await;
        let relay = LossyRelay::start(server.port).await;
        let url = local(relay.port);
        let link = server.add("alice");
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = local_vault(&dir);
        let x = host("x");
        vault.put(x.clone()).unwrap();

        relay.lose_answer_to(Some("/v1/auth/register"));
        let err = register(&url, &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AttachPending), "{err:?}");
        relay.lose_answer_to(None);
        let kept = store.row(ACCOUNT_SECRET_ID).unwrap().unwrap();
        let err = register(&url, &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AttachPending), "{err:?}");
        assert_eq!(store.row(ACCOUNT_SECRET_ID).unwrap().unwrap(), kept);

        // While it is unfinished the password must stay the one the server was given.
        let row = store.vault_row().unwrap();
        let err = vault.change_password(PW, NEW_PW).unwrap_err();
        assert!(matches!(err, VaultError::AccountVault), "{err:?}");
        assert_eq!(store.vault_row().unwrap(), row);
        // A mistyped password does not cost the Secret Key.
        let err = resume_register(&store, &mut vault, "mistyped", &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::Vault(VaultError::WrongPassword)), "{err:?}");
        assert_eq!(store.row(ACCOUNT_SECRET_ID).unwrap().unwrap(), kept);

        let session = resume_register(&store, &mut vault, PW, &device()).await.unwrap();
        let sk = stored_sk(&vault);
        Vault::unlock_with_secret_key(open_store(&dir), PW, &sk).unwrap();
        assert_eq!(account::devices(&session).await.unwrap().len(), 1, "still the same device");
        let mut a = Member::new(dir, vault, session, PW, sk.clone());
        a.sync_ok().await;
        let b = Member::join(&server.url(), "alice", PW, &sk).await.unwrap();
        assert_eq!(b.vault.get(&x.id).unwrap(), Some(&x));
        assert_eq!(b.items(), a.items());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_the_server_never_took_is_dropped_and_can_be_started_over() {
        let server = AccountServer::start().await;
        let link = server.add("alice");
        let wrong = SetupLink { code: Zeroizing::new("0".repeat(26)), ..link.clone() };
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = local_vault(&dir);
        let row = store.vault_row().unwrap();
        let err = register(&server.url(), &wrong, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AttachPending), "{err:?}");
        let err = resume_register(&store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AttachDiscarded), "{err:?}");
        assert!(account_secret(&vault).is_none());
        assert_eq!(store.vault_row().unwrap(), row);
        Vault::unlock(open_store(&dir), PW).unwrap();

        register(&server.url(), &link, &store, &mut vault, PW, &device()).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_the_server_is_still_storing_is_not_dropped() {
        let server = AccountServer::start().await;
        let proxy = Proxy::start(server.port).await;
        let relay = LossyRelay::start(proxy.port).await;
        relay.lose_answer_to(Some("/v1/auth/register"));
        let link = server.add("alice");
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = local_vault(&dir);
        let err = register(&local(relay.port), &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::AttachPending), "{err:?}");

        // The account becomes active only between the first question and the second.
        server.control().execute("UPDATE accounts SET status = 'pending_setup'", []).unwrap();
        let (control, asked) = (server.data().join("control.sqlite"), Arc::new(AtomicUsize::new(0)));
        let hook: Hook = Arc::new(move |line: String| -> Pin<Box<dyn Future<Output = bool> + Send>> {
            if line.contains("/v1/auth/prelogin") && asked.fetch_add(1, Ordering::SeqCst) == 1 {
                open_db(&control).execute("UPDATE accounts SET status = 'active'", []).unwrap();
            }
            Box::pin(async { true })
        });
        proxy.set_hook(Some(hook));
        resume_register(&store, &mut vault, PW, &device()).await.unwrap();
        Vault::unlock_with_secret_key(open_store(&dir), PW, &stored_sk(&vault)).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_refused_as_invalid_leaves_nothing_to_finish() {
        let stub = Stub::start(|line, _| {
            if line.contains("/v1/info") {
                accounts_info()
            } else {
                reply("400 Bad Request", serde_json::json!({ "error": "invalid_request" }))
            }
        })
        .await;
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = local_vault(&dir);
        let link = SetupLink { server: stub.url(), login: "alice".into(), code: Zeroizing::new("CODE".into()) };
        let err = register(&stub.url(), &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::Sync(SyncError::Http { status: 400, .. })), "{err:?}");
        assert!(account_secret(&vault).is_none());
        vault.change_password(PW, NEW_PW).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_interrupted_while_it_completes_still_uploads_every_item() {
        for failing_step in ["INSERT ON meta WHEN NEW.key = 'account'", "UPDATE ON items"] {
            let server = AccountServer::start().await;
            let link = server.add("alice");
            let dir = TempDir::new().unwrap();
            let store = open_store(&dir);
            let mut vault = local_vault(&dir);
            let x = host("x");
            vault.put(x.clone()).unwrap();
            // Already on some other server, so nothing would upload it by itself.
            let row = store.row(&x.id).unwrap().unwrap();
            store.mark_synced(&x.id, 7, row.updated_at).unwrap();

            let raw = open_db(&db_path(dir.path()));
            raw.execute_batch(&format!("CREATE TRIGGER disk BEFORE {failing_step} BEGIN SELECT RAISE(ABORT, 'disk'); END"))
                .unwrap();
            let err = register(&server.url(), &link, &store, &mut vault, PW, &device()).await.unwrap_err();
            assert!(matches!(err, AccountError::AttachPending), "{failing_step}: {err:?}");
            Vault::unlock(open_store(&dir), PW).expect("still a local vault");
            raw.execute_batch("DROP TRIGGER disk").unwrap();

            let session = resume_register(&store, &mut vault, PW, &device()).await.unwrap();
            let sk = stored_sk(&vault);
            let mut a = Member::new(dir, vault, session, PW, sk.clone());
            a.sync_ok().await;
            let b = Member::join(&server.url(), "alice", PW, &sk).await.unwrap();
            assert_eq!(b.vault.get(&x.id).unwrap(), Some(&x), "{failing_step}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_vault_syncing_with_a_token_never_sends_its_secret_key_there() {
        let (server, token_server) = (AccountServer::start().await, Server::start().await);
        let relay = LossyRelay::start(token_server.port).await;
        let link = server.add("alice");
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        let mut vault = local_vault(&dir);
        let cfg = token_server.cfg_via(relay.port);
        settings::save_to_vault(&mut vault, &Settings { sync: Some(cfg.clone()), ..Settings::default() }).unwrap();
        vault.put(host("x")).unwrap();
        let key = Arc::new(vault.export_key());
        let runtime = tokio::runtime::Handle::current();
        let (engine, events) = SyncEngine::start(&runtime, &cfg, store.clone(), key).unwrap();
        vault.set_change_listener(Some(engine.change_notifier()));
        wait_status(&events, |s| matches!(s, SyncStatus::Synced(_))).await;

        let rows = (store.vault_row().unwrap(), store.rows().unwrap());
        let err = register(&server.url(), &link, &store, &mut vault, PW, &device()).await.unwrap_err();
        assert!(matches!(err, AccountError::TokenSyncActive), "{err:?}");
        assert_eq!((store.vault_row().unwrap(), store.rows().unwrap()), rows);
        // Long enough for the engine to have pushed a change.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(relay.saw("POST /v1/items"));
        assert!(!relay.saw(ACCOUNT_SECRET_ID));

        vault.set_change_listener(None);
        let stopped = engine.stop();
        tokio::task::spawn_blocking(move || stopped.recv_timeout(Duration::from_secs(10))).await.unwrap().unwrap_err();
        settings::save_to_vault(&mut vault, &Settings::default()).unwrap();
        let (session, sk) = register(&server.url(), &link, &store, &mut vault, PW, &device()).await.unwrap();
        let mut a = Member::new(dir, vault, session, PW, sk.clone());
        a.sync_ok().await;
        let b = Member::join(&server.url(), "alice", PW, &sk).await.unwrap();
        assert_eq!(b.items(), a.items());
        assert_eq!(b.items().len(), 3, "the host, the settings and the account");
        assert_eq!(settings::load_from_vault(&b.vault).unwrap().sync, None);
        assert!(!relay.saw(ACCOUNT_SECRET_ID));
    }

    // -----------------------------------------------------------------------------------------
    // Changing credentials

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_password_reaches_the_other_device_without_signing_it_out() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        a.sync_ok().await;
        let mut b = Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();
        assert!(a.change(NEW_PW, None, false).await.unwrap().is_none());
        assert!(b.sync_ok().await.vault_pending);
        a.sync_ok().await;

        let Member { dir, vault, store, .. } = b;
        drop((vault, store));
        Vault::unlock_with_secret_key(open_store(&dir), NEW_PW, &a.sk).unwrap();
        let err = Member::join(&server.url(), "alice", PW, &a.sk).await.err().unwrap();
        assert!(matches!(err, AccountError::InvalidCredentials), "{err:?}");
        Member::join(&server.url(), "alice", NEW_PW, &a.sk).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_credential_change_can_sign_the_other_devices_out() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        a.sync_ok().await;
        let mut b = Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();
        a.change(NEW_PW, None, true).await.unwrap();
        let err = b.sync().await.unwrap_err();
        assert!(matches!(err, SyncError::Unauthorized), "{err:?}");
        a.sync_ok().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_secret_key_replaces_the_old_one_everywhere_and_touches_no_other_item() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        for label in ["one", "two", "three"] {
            a.vault.put(host(label)).unwrap();
        }
        a.sync_ok().await;
        let before = server.items();
        assert_eq!(before.len(), 4);

        a.change(NEW_PW, None, false).await.unwrap();
        a.password = NEW_PW.to_owned();
        a.sync_ok().await;
        assert_eq!(server.items(), before);

        let (old, new) = (a.sk.clone(), new_sk());
        let returned = a.change(NEW_PW, Some(new.clone()), false).await.unwrap().unwrap();
        assert_eq!(*returned.display(), *new.display());
        assert_eq!(server.items(), before);
        let secret = a.secret();
        assert_eq!(*secret.secret_key, *new.display());
        assert_eq!(secret.sk_id, new.id());
        assert!(secret.pending_secret_key.is_none());
        a.sync_ok().await;
        let others = |items: Vec<(String, String, i64)>| -> Vec<_> {
            items.into_iter().filter(|(id, ..)| id != ACCOUNT_SECRET_ID).collect()
        };
        assert_eq!(others(server.items()), others(before), "only the account's own item went up again");

        let err = Member::join(&server.url(), "alice", NEW_PW, &old).await.err().unwrap();
        assert!(matches!(err, AccountError::WrongSecretKey), "{err:?}");
        let b = Member::join(&server.url(), "alice", NEW_PW, &new).await.unwrap();
        assert_eq!(b.items(), a.items());
        Vault::unlock_with_secret_key(open_store(&a.dir), NEW_PW, &new).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn of_two_devices_changing_credentials_at_once_exactly_one_succeeds() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        a.sync_ok().await;
        let mut b = Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();
        let (a_before, b_before) = (a.row(), b.row());
        assert_eq!(a_before.mac, b_before.mac);

        let (from_a, from_b) = tokio::join!(a.change("from a", None, false), b.change("from b", None, false));
        let (loser, before) = match (&from_a, &from_b) {
            (Ok(_), Err(_)) => (&b, b_before),
            (Err(_), Ok(_)) => (&a, a_before),
            _ => panic!("{from_a:?} {from_b:?}"),
        };
        assert_eq!(loser.row(), before);
        loser.assert_opens_with_old_credentials();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_secret_key_change_whose_answer_was_lost_keeps_the_new_key_and_is_never_overwritten() {
        let server = AccountServer::start().await;
        let relay = LossyRelay::start(server.port).await;
        let mut a = Member::found(&server, "alice").await;
        a.sync_ok().await;
        a.session.url = local(relay.port);
        let (row, new) = (a.row(), new_sk());
        relay.lose_answer_to(Some("/v1/auth/change-credentials"));
        let err = a.change(PW, Some(new.clone()), false).await.unwrap_err();
        assert!(matches!(err, AccountError::Unconfirmed), "{err:?}");
        relay.lose_answer_to(None);

        let secret = a.secret();
        assert_eq!(secret.pending_secret_key.as_deref(), Some(&*new.display()));
        assert_eq!(*secret.secret_key, *a.sk.display());
        assert_eq!(a.row(), row);
        a.assert_opens_with_old_credentials();
        Member::join(&server.url(), "alice", PW, &new).await.unwrap();

        // Retrying with yet another key would lose the one the server holds now.
        let err = a.change(PW, Some(new_sk()), false).await.unwrap_err();
        assert!(matches!(err, AccountError::ChangePending), "{err:?}");
        assert_eq!(a.secret(), secret);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_secret_key_change_leaves_everything_as_it_was() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        let (row, secret) = (a.row(), a.secret());
        account::logout(&a.session).await.unwrap();
        let err = a.change(PW, Some(new_sk()), false).await.unwrap_err();
        assert!(matches!(err, AccountError::Sync(SyncError::Unauthorized)), "{err:?}");
        assert_eq!(a.secret(), secret);
        assert!(secret.pending_secret_key.is_none());
        assert_eq!(a.row(), row);
        a.assert_opens_with_old_credentials();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_that_does_not_match_the_change_is_never_stored() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        let row = a.row();
        type Alter = fn(&mut serde_json::Value);
        let alterations: [Alter; 2] = [
            |doc| doc["updated_at"] = (doc["updated_at"].as_i64().unwrap() + 1).into(),
            |doc| doc["mac"] = "AAAA".into(),
        ];
        for alter in alterations {
            let stub = Stub::start(move |_, body| {
                let mut doc = serde_json::from_str::<serde_json::Value>(body).unwrap()["vault"].take();
                alter(&mut doc);
                reply("200 OK", doc)
            })
            .await;
            a.session.url = stub.url();
            let err = a.change(NEW_PW, None, false).await.unwrap_err();
            assert!(matches!(err, AccountError::Stale), "{err:?}");
            assert_eq!(a.row(), row);
            a.assert_opens_with_old_credentials();
        }
    }

    // -----------------------------------------------------------------------------------------
    // Secrets

    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_token_never_leaves_the_device_it_was_given_to() {
        let server = AccountServer::start().await;
        let mut a = Member::found(&server, "alice").await;
        settings::save_to_vault(&mut a.vault, &Settings::default()).unwrap();
        a.vault.put(host("x")).unwrap();
        a.sync_ok().await;
        let b = Member::join(&server.url(), "alice", PW, &a.sk).await.unwrap();
        let token = a.session.token.as_str();
        assert_eq!(b.items().len(), 3);
        for item in b.items() {
            let text = match &item.data {
                ItemData::Settings(v) => serde_json::to_string(v),
                ItemData::AccountSecret(v) => serde_json::to_string(v),
                ItemData::Host(v) => serde_json::to_string(v),
                other => panic!("unexpected item {}", other.kind()),
            }
            .unwrap();
            assert!(!text.contains(token), "{}", item.id);
        }
        for suffix in ["", "-wal"] {
            let mut path = server.tenant_path().into_os_string();
            path.push(suffix);
            let bytes = std::fs::read(PathBuf::from(path)).unwrap_or_default();
            assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()));
        }
        assert!(!format!("{:?}", a.session).contains(token));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn everything_the_server_has_plus_the_password_does_not_open_the_vault() {
        let server = AccountServer::start().await;
        let a = Member::found(&server, "alice").await;
        let (auth_hash, pepper_id, kdf_params): (Vec<u8>, String, String) = server
            .control()
            .query_row("SELECT auth_hash, pepper_id, kdf_params FROM accounts", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        let pepper = Pepper::load(&server.data().join("pepper.key")).unwrap();
        // The row here is the document the server stores.
        let row = a.row();
        let params: KdfParams = serde_json::from_str(&kdf_params).unwrap();
        let hash_of = |sk: &SecretKey| {
            let kek = derive_kek_v2(PW, &row.salt, &params, sk).unwrap();
            pepper.hmac(&pepper_id, auth_key(&kek).as_bytes()).unwrap().to_vec()
        };
        assert_eq!(hash_of(&a.sk), auth_hash, "the check below is the server's own");

        let guess = same_id(&a.sk);
        let err = open_vault_row_v2(&row, PW, &guess).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
        assert_ne!(hash_of(&guess), auth_hash);
        let password_only = KdfParams { kdf_version: KDF_PASSWORD_ONLY, sk_id: None, ..params.clone() };
        let relabelled = VaultRow { kdf_params: serde_json::to_string(&password_only).unwrap(), ..row.clone() };
        let err = open_vault_row(&relabelled, PW).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn secrets_are_never_sent_on_to_where_a_server_redirects() {
        let sk = new_sk();
        let elsewhere = Stub::start(|_, _| accounts_info()).await;
        let to = elsewhere.url();
        let id = sk.id().to_owned();
        let stub = Stub::start(move |line, _| {
            if line.contains("/v1/info") {
                return accounts_info();
            }
            if line.contains("/v1/auth/prelogin") {
                let params = serde_json::json!({
                    "alg": "argon2id", "m": 65_536, "t": 3, "p": 4, "v": 19, "kdf_version": 2, "sk_id": id
                });
                return reply("200 OK", serde_json::json!({ "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "kdf_params": params }));
            }
            let path = line.split(' ').nth(1).unwrap();
            (format!("307 Temporary Redirect\r\nlocation: {to}{path}"), String::new())
        })
        .await;

        let err = Member::join(&stub.url(), "alice", PW, &sk).await.err().unwrap();
        assert!(matches!(err, AccountError::Sync(SyncError::Http { status: 307, .. })), "{err:?}");
        let dir = TempDir::new().unwrap();
        let mut vault = local_vault(&dir);
        let link = SetupLink { server: stub.url(), login: "alice".into(), code: Zeroizing::new("CODE".into()) };
        register(&stub.url(), &link, &open_store(&dir), &mut vault, PW, &device()).await.unwrap_err();
        let session = AccountSession {
            url: stub.url(),
            login: "alice".into(),
            token: Zeroizing::new("alts_token".into()),
            expires_at: 0,
        };
        account::logout(&session).await.unwrap_err();
        SyncClient::for_session(&stub.url(), &session.token).unwrap().server_vault_id().await.unwrap_err();

        assert!(stub.saw("/v1/auth/login") && stub.saw("/v1/auth/register"));
        assert!(stub.saw("/v1/auth/logout") && stub.saw("/v1/vault"));
        assert_eq!(elsewhere.requests(), 0);
    }

    #[test]
    fn links_carry_an_account_to_a_device_and_refuse_unsafe_servers() {
        let link =
            SetupLink::parse("altor://setup?server=https%3A%2F%2Fsync.example.com&login=a%2Bb%40example.com&code=ABC123")
                .unwrap();
        assert_eq!(link.server, "https://sync.example.com");
        assert_eq!(link.login, "a+b@example.com");
        assert_eq!(*link.code, "ABC123");
        assert!(!format!("{link:?}").contains("ABC123"));
        for (server, code) in [
            ("http%3A%2F%2Fsync.example.com", "ABC"),
            ("https%3A%2F%2Fuser%3Apass%40sync.example.com", "ABC"),
        ] {
            let err = SetupLink::parse(&format!("altor://setup?server={server}&login=a&code={code}")).unwrap_err();
            assert_eq!(err, LinkError::Server, "{server}");
        }
        for link in [
            "altor://setup?server=https%3A%2F%2Fsync.example.com&login=a",
            "altor://add-device?server=https%3A%2F%2Fsync.example.com&login=a&code=ABC",
            "https://setup?server=https%3A%2F%2Fsync.example.com&login=a&code=ABC",
        ] {
            assert_eq!(SetupLink::parse(link).unwrap_err(), LinkError::Format, "{link}");
        }

        let sk = new_sk();
        let uri = account::add_device_uri("https://sync.example.com", "a+b@example.com", &sk);
        let (server, login, read) = account::parse_add_device_uri(&uri).unwrap();
        assert_eq!((server.as_str(), login.as_str()), ("https://sync.example.com", "a+b@example.com"));
        assert_eq!(*read.display(), *sk.display());
        let newer = uri.replace("v=1", "v=2");
        assert_eq!(account::parse_add_device_uri(&newer).unwrap_err(), LinkError::UnsupportedVersion);
        let unsafe_uri = account::add_device_uri("http://sync.example.com", "a", &sk);
        assert_eq!(account::parse_add_device_uri(&unsafe_uri).unwrap_err(), LinkError::Server);
    }

    #[tokio::test]
    async fn an_account_server_address_with_a_password_in_it_is_refused_without_repeating_it() {
        for url in ["https://user:hunter2@sync.example.com", "http://user:hunter2@sync.example.com"] {
            let err = account::server_info(url).await.unwrap_err();
            assert!(matches!(err, AccountError::Sync(SyncError::InvalidUrl(_))), "{err:?}");
            assert!(!format!("{err} {err:?}").contains("hunter2"));
            let err = SyncClient::for_session(url, "alts_token").unwrap_err();
            assert!(!format!("{err} {err:?}").contains("hunter2"));
        }
        // Access-token sync keeps taking such an address: the server may sit behind a proxy that asks for one.
        let url = "https://user:hunter2@sync.example.com".to_owned();
        SyncClient::new(&SyncConfig { url, token: "t".into() }).unwrap();
    }
}

//! Accounts mode: control database, tenant registry and operator CLI.

use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use altor_proto::{PushItem, VaultDoc};
use altor_server::tenants::{CreateOutcome, TenantRegistry};
use base64::Engine as _;
use rusqlite::Connection;

// ---- helpers ----

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_altor-server"))
}

/// Runs `altor-server <args> --data <data>`.
fn cli(args: &[&str], data: &Path) -> Output {
    bin().args(args).arg("--data").arg(data).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Temp root with an initialised accounts-mode data dir at `<root>/data`.
fn accounts_dir() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let out = cli(&["init", "--accounts"], &data);
    assert!(out.status.success(), "init --accounts failed: {}", text(&out.stderr));
    (root, data)
}

fn user_add(data: &Path, login: &str) -> Output {
    cli(&["user", "add", login], data)
}

/// Bytes of an SQLite database together with its WAL / shared-memory side files.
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

fn files_under(root: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            out.insert(path);
        }
    }
    out
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn doc(vault_id: &str) -> VaultDoc {
    VaultDoc {
        version: 2,
        vault_id: vault_id.into(),
        salt: "c2FsdC1mb3ItYWxpY2U".into(),
        kdf_params: serde_json::json!({"m": 65536, "t": 3, "p": 4, "kdf_version": 2, "sk_id": "K7Q2MX"}),
        wrapped_key: "d3JhcHBlZC12YXVsdC1rZXk".into(),
        key_check: "a2V5LWNoZWNr".into(),
        updated_at: 1_765_000_000_000,
        mac: "bWFjLXNlYWxlZC1ieS10aGUtdmF1bHQta2V5".into(),
    }
}

fn item(id: &str, ciphertext: &str) -> PushItem {
    PushItem { id: id.into(), kind: "host".into(), base_rev: 0, ciphertext: ciphertext.into(), deleted: false, updated_at: 10 }
}

fn account_id(control: &Connection, login: &str) -> String {
    control.query_row("SELECT id FROM accounts WHERE login = ?1", [login], |r| r.get(0)).unwrap()
}

// ---- tenant registry ----

#[test]
fn one_tenant_never_sees_or_stores_another_tenants_items() {
    let root = tempfile::tempdir().unwrap();
    let (alice, bob) = ("alicetenant01", "bobtenant0002");
    let secret = "QUxJQ0UtUFJJVkFURS1TU0gtS0VZLUNJUEhFUlRFWFQ";
    {
        let registry = TenantRegistry::new(root.path());
        assert_eq!(registry.create(alice, &doc("vault-alice")).unwrap(), CreateOutcome::Created);
        assert_eq!(registry.create(bob, &doc("vault-bob")).unwrap(), CreateOutcome::Created);

        let a = registry.get(alice).unwrap();
        let applied = a.apply_batch("vault-alice", &[item("host-1", secret)]).unwrap().unwrap();
        assert_eq!(applied.applied.len(), 1);
        assert_eq!(a.items_since("vault-alice", 0).unwrap().unwrap().items.len(), 1);

        let b = registry.get(bob).unwrap();
        let page = b.items_since("vault-bob", 0).unwrap().unwrap();
        assert!(page.items.is_empty(), "tenant B sees tenant A's items: {:?}", page.items);
    }

    let tenants = root.path().join("tenants");
    assert!(contains(&db_bytes(&tenants.join(format!("{alice}.sqlite"))), secret.as_bytes()));
    assert!(!contains(&db_bytes(&tenants.join(format!("{bob}.sqlite"))), secret.as_bytes()));
}

#[test]
fn tenant_ids_that_could_escape_the_tenants_dir_are_refused_without_creating_files() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let registry = TenantRegistry::new(&data);
    assert_eq!(registry.create("validtenant01", &doc("vault-valid")).unwrap(), CreateOutcome::Created);
    assert!(registry.get("validtenant01").is_ok());
    let before = files_under(root.path());

    for bad in ["../x", "ABC", "a/b", "..\\x", "a\\b0000000000", "ABCDEFGHIJKL", "../escapetenant1", ""] {
        assert!(registry.get(bad).is_err(), "get({bad:?}) was accepted");
        assert!(registry.create(bad, &doc("vault-bad")).is_err(), "create({bad:?}) was accepted");
    }

    assert_eq!(files_under(root.path()), before, "a refused tenant id created a file");
}

#[test]
fn created_tenant_serves_back_the_full_vault_doc_and_refuses_a_different_vault() {
    let root = tempfile::tempdir().unwrap();
    let registry = TenantRegistry::new(root.path());
    let original = doc("vault-alice");

    assert_eq!(registry.create("alicetenant01", &original).unwrap(), CreateOutcome::Created);
    let served = registry.get("alicetenant01").unwrap().get_vault().unwrap();
    assert_eq!(served, Some(original.clone()), "version, mac or another field was not kept");

    // A retry for the same vault did not create the file, so it must not be deleted on failure.
    assert_eq!(registry.create("alicetenant01", &original).unwrap(), CreateOutcome::Existed);

    let mut other = doc("vault-mallory");
    other.updated_at += 1;
    other.mac = "b3RoZXItbWFj".into();
    assert_eq!(registry.create("alicetenant01", &other).unwrap(), CreateOutcome::VaultMismatch);

    registry.invalidate("alicetenant01");
    let after = registry.get("alicetenant01").unwrap().get_vault().unwrap();
    assert_eq!(after, Some(original));
}

// ---- operator CLI ----

#[test]
fn accounts_init_creates_control_db_and_pepper_and_never_overwrites_them() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");

    let first = cli(&["init", "--accounts"], &data);
    assert!(first.status.success(), "{}", text(&first.stderr));
    let control = data.join("control.sqlite");
    let pepper_file = data.join("pepper.key");
    assert!(control.is_file());
    let pepper = std::fs::read(&pepper_file).unwrap();
    assert!(!pepper.is_empty());
    let server_secret = |db: &Path| -> String {
        Connection::open(db)
            .unwrap()
            .query_row("SELECT value FROM meta WHERE key = 'server_secret'", [], |r| r.get(0))
            .unwrap()
    };
    let secret_before = server_secret(&control);

    let second = cli(&["init", "--accounts"], &data);
    assert!(!second.status.success(), "a second init succeeded");
    assert_eq!(std::fs::read(&pepper_file).unwrap(), pepper, "the pepper file was rewritten");
    assert_eq!(server_secret(&control), secret_before, "the server secret was rewritten");
}

#[test]
fn accounts_serve_refuses_to_start_without_a_valid_pepper_file() {
    let (_root, data) = accounts_dir();
    let pepper_file = data.join("pepper.key");

    let refuses = |label: &str| {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut child = bin()
            .args(["serve", "--port", &port.to_string(), "--data"])
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            let bound = TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok();
            if bound || Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label}: serve started instead of refusing (bound port: {bound})");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success(), "{label}: serve exited successfully");
        let stderr = text(&out.stderr).to_lowercase();
        assert!(stderr.contains("pepper"), "{label}: error does not name the pepper file: {stderr}");
    };

    std::fs::write(&pepper_file, b"not a pepper line\n").unwrap();
    refuses("malformed pepper file");
    std::fs::remove_file(&pepper_file).unwrap();
    refuses("missing pepper file");
}

#[test]
fn logins_are_normalised_unique_and_restricted_to_the_allowed_charset() {
    let (_root, data) = accounts_dir();

    let first = user_add(&data, "Alice");
    assert!(first.status.success(), "{}", text(&first.stderr));
    let padded = user_add(&data, " Bob ");
    assert!(padded.status.success(), "surrounding spaces are trimmed, not rejected: {}", text(&padded.stderr));

    assert!(!user_add(&data, "alice ").status.success(), "the same login was added twice");
    assert!(!user_add(&data, "bad login!").status.success());
    assert!(!user_add(&data, "").status.success());
    assert!(!user_add(&data, &"a".repeat(255)).status.success());

    let list = cli(&["user", "list"], &data);
    assert!(list.status.success(), "{}", text(&list.stderr));
    let listed = text(&list.stdout);
    let words: Vec<&str> = listed.split_whitespace().collect();
    assert_eq!(words.iter().filter(|w| **w == "alice").count(), 1, "{listed}");
    assert!(words.contains(&"bob"), "{listed}");
    assert!(!listed.contains("Alice") && !listed.contains("Bob"), "logins listed un-normalised: {listed}");
}

#[test]
fn setup_code_is_stored_only_as_a_hash() {
    let (_root, data) = accounts_dir();
    let out = cli(&["user", "add", "alice", "--public-url", "https://sync.example.test"], &data);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);

    let link = stdout
        .split_whitespace()
        .find(|w| w.starts_with("altor://setup?"))
        .unwrap_or_else(|| panic!("no setup link printed: {stdout}"));
    let code = link.split("code=").nth(1).unwrap().split('&').next().unwrap();
    assert_eq!(code.len(), 26, "setup code is not 26 Crockford characters: {code}");
    assert!(code.chars().all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c.to_ascii_uppercase())), "{code}");
    assert!(link.contains("login=alice"), "{link}");

    let control = data.join("control.sqlite");
    {
        let conn = Connection::open(&control).unwrap();
        let alice = account_id(&conn, "alice");
        let hashes: Vec<Vec<u8>> = conn
            .prepare("SELECT code_hash FROM setup_codes WHERE account_id = ?1")
            .unwrap()
            .query_map([&alice], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].len(), 32, "setup code is not stored as a SHA-256 digest");
    }

    let bytes = db_bytes(&control);
    for form in [code.to_string(), code.to_ascii_uppercase(), code.to_ascii_lowercase()] {
        assert!(!contains(&bytes, form.as_bytes()), "control.sqlite holds the setup code in clear");
    }
}

#[test]
fn pepper_never_lands_in_the_control_database() {
    let (_root, data) = accounts_dir();
    assert!(user_add(&data, "alice").status.success());

    let line = std::fs::read_to_string(data.join("pepper.key")).unwrap();
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some("p1"), "pepper line has no id: {line:?}");
    let encoded = parts.next().expect("pepper line has no key");
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded.trim_end_matches('=')).unwrap();
    assert_eq!(key.len(), 32);

    let bytes = db_bytes(&data.join("control.sqlite"));
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    for (form, needle) in [
        ("raw", key.clone()),
        ("base64url", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&key).into_bytes()),
        ("base64", base64::engine::general_purpose::STANDARD.encode(&key).into_bytes()),
        ("hex", hex.into_bytes()),
    ] {
        assert!(!contains(&bytes, &needle), "control.sqlite holds the pepper ({form})");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(data.join("pepper.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "pepper file readable by group/others: {mode:o}");
    }
}

#[test]
fn disabling_an_account_revokes_all_its_sessions_and_only_its_sessions() {
    let (_root, data) = accounts_dir();
    assert!(user_add(&data, "alice").status.success());
    assert!(user_add(&data, "bob").status.success());
    let control = data.join("control.sqlite");

    let (alice, bob) = {
        let conn = Connection::open(&control).unwrap();
        let (alice, bob) = (account_id(&conn, "alice"), account_id(&conn, "bob"));
        let now = now_ms();
        let day = 86_400_000;
        for (hash, account, device) in [(1u8, &alice, "laptop"), (2, &alice, "desktop"), (3, &bob, "laptop")] {
            conn.execute(
                "INSERT INTO sessions (token_hash, account_id, device_id, created_at, last_used_at, expires_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, NULL)",
                rusqlite::params![vec![hash; 32], account, device, now, now + 30 * day],
            )
            .unwrap();
        }
        (alice, bob)
    };

    let out = cli(&["user", "disable", "alice"], &data);
    assert!(out.status.success(), "{}", text(&out.stderr));

    let conn = Connection::open(&control).unwrap();
    let status = |id: &str| -> String {
        conn.query_row("SELECT status FROM accounts WHERE id = ?1", [id], |r| r.get(0)).unwrap()
    };
    let live_sessions = |id: &str| -> i64 {
        conn.query_row("SELECT COUNT(*) FROM sessions WHERE account_id = ?1 AND revoked_at IS NULL", [id], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(status(&alice), "disabled");
    assert_eq!(live_sessions(&alice), 0, "a session of the disabled account is still live");
    assert_eq!(status(&bob), "pending_setup");
    assert_eq!(live_sessions(&bob), 1, "another account's session was revoked");
}

#[test]
fn commands_that_move_vault_files_refuse_while_serve_runs_on_the_data_dir() {
    let (_root, data) = accounts_dir();
    assert!(user_add(&data, "alice").status.success());

    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut serve = bin()
        .args(["serve", "--port", &port.to_string(), "--data"])
        .arg(&data)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_err() {
        if serve.try_wait().unwrap().is_some() || Instant::now() > deadline {
            let _ = serve.kill();
            panic!("serve did not start");
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let refused: Vec<(&[&str], Output)> = [&["purge-trash"][..], &["user", "delete", "alice"], &["user", "reset", "alice"]]
        .into_iter()
        .map(|args| (args, cli(args, &data)))
        .collect();
    let list = cli(&["user", "list"], &data);
    let _ = serve.kill();
    let _ = serve.wait();

    for (args, out) in &refused {
        let stderr = text(&out.stderr);
        assert!(!out.status.success(), "{args:?} ran while serve was running");
        assert!(stderr.contains("in use by a running altor-server"), "{args:?}: {stderr}");
        if args[0] == "user" {
            assert!(stderr.contains("admin API"), "{args:?} does not point to the admin API: {stderr}");
        }
    }
    assert!(list.status.success(), "a control-only command refused: {}", text(&list.stderr));
    assert!(text(&list.stdout).contains("pending_setup"), "a refused command changed the account: {}", text(&list.stdout));

    let deleted = cli(&["user", "delete", "alice"], &data);
    assert!(deleted.status.success(), "user delete refused once serve stopped: {}", text(&deleted.stderr));
}

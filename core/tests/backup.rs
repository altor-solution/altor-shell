//! Backup files through the public API: what a restore may add, change or refuse, on real vault databases.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use altor_shell_core::backup::{self, BackupError, Counts, Done, Includes, Mode, Payload};
use altor_shell_core::keys::generate_ed25519_from_seed;
use altor_shell_core::known_hosts::{HostKeyMatch, HostKeyStore, VaultHostKeyStore, host_port, match_known_host};
use altor_shell_core::settings::{self, AppTheme, Settings};
use altor_shell_core::store::{RawRow, Store, db_path};
use altor_shell_core::sync::{SyncClient, SyncConfig, backup_path, bootstrap};
use altor_shell_core::vault::{
    ACCOUNT_SECRET_ID, AccountSecret, AuthMethod, Forward, ForwardKind, Group, Host, Item, ItemData, KIND_ACCOUNT_SECRET, KdfParams, Key, KnownHost,
    KnownHostSource, UnlockedVault, Vault, VaultError,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload as Sealed};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use flate2::{Compress, Compression, FlushCompress, write::DeflateEncoder};
use russh::keys::ssh_key::PublicKey;
use tempfile::TempDir;
use zeroize::Zeroizing;

const VAULT_PW: &str = "correct horse battery staple";
const FILE_PW: &str = "backup password";
const NOW: i64 = 1_797_000_000_000;

/// Cheap Argon2id params so tests stay fast.
fn cheap() -> KdfParams {
    KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
}

// ---------------------------------------------------------------------------------------------
// Vaults

struct Device {
    // Dropped first: Windows cannot delete the folder while the database is open.
    vault: UnlockedVault,
    dir: TempDir,
}

const ALL: Includes = Includes { groups: true, hosts: true, keys: true, known_hosts: true, forwards: true, appearance: true };

impl Device {
    fn new(items: &[Item]) -> Device {
        Device::with_password(items, VAULT_PW)
    }

    fn with_password(items: &[Item], password: &str) -> Device {
        let dir = TempDir::new().unwrap();
        let mut vault = Vault::create(Store::open(&db_path(dir.path())).unwrap(), password, cheap()).unwrap();
        for item in items {
            vault.put(item.clone()).unwrap();
        }
        Device { vault, dir }
    }

    fn db(&self) -> PathBuf {
        db_path(self.dir.path())
    }

    fn bak(&self) -> PathBuf {
        backup_path(&self.db())
    }

    fn rows(&self) -> Vec<RawRow> {
        Store::open(&self.db()).unwrap().rows().unwrap()
    }

    fn items(&self) -> Vec<Item> {
        self.vault.items().cloned().collect()
    }

    fn payload(&self) -> Payload {
        backup::collect(&self.vault, ALL).0
    }

    fn merge(&mut self, payload: &Payload) -> Done {
        let plan = backup::plan(&self.vault, payload, Mode::Merge);
        backup::apply(&mut self.vault, plan).unwrap()
    }

    fn data(&self, id: &str) -> Option<ItemData> {
        self.vault.get(id).unwrap().map(|i| i.data.clone())
    }

    fn host_item(&self, label: &str) -> (String, Host) {
        self.vault
            .items()
            .find_map(|i| match &i.data {
                ItemData::Host(h) if h.label == label => Some((i.id.clone(), h.clone())),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no host {label}"))
    }

    fn host(&self, label: &str) -> Host {
        self.host_item(label).1
    }

    fn count(&self, kind: &str) -> usize {
        self.vault.items().filter(|i| i.data.kind() == kind).count()
    }
}

fn item(id: &str, data: ItemData) -> Item {
    Item { id: id.into(), data }
}

fn group(id: &str, name: &str, parent: Option<&str>) -> Item {
    item(id, ItemData::Group(Group { name: name.into(), parent_id: parent.map(str::to_owned) }))
}

fn key_with(id: &str, label: &str, seed: u8, passphrase: &str) -> Item {
    let made = generate_ed25519_from_seed(&[seed; 32], label).unwrap();
    item(
        id,
        ItemData::Key(Key {
            label: label.into(),
            kind: made.info.kind,
            private: made.private,
            public: made.info.public,
            passphrase: Zeroizing::new(passphrase.into()),
        }),
    )
}

fn key(id: &str, label: &str, seed: u8) -> Item {
    key_with(id, label, seed, "")
}

fn host(id: &str, label: &str, group: Option<&str>, key: Option<&str>) -> Item {
    item(
        id,
        ItemData::Host(Host {
            label: label.into(),
            address: format!("{id}.example.com"),
            port: 2222,
            user: "deploy".into(),
            group_id: group.map(str::to_owned),
            auth: if key.is_some() { AuthMethod::Key } else { AuthMethod::Password },
            key_id: key.map(str::to_owned),
            password: Zeroizing::new(if key.is_some() { String::new() } else { format!("pw of {id}") }),
            icon: "server".into(),
            os: "debian".into(),
        }),
    )
}

fn edit_host(item: &Item, edit: impl FnOnce(&mut Host)) -> Item {
    let mut item = item.clone();
    if let ItemData::Host(h) = &mut item.data {
        edit(h);
    }
    item
}

fn forward(id: &str, label: &str, host: &str, bind_port: u16) -> Item {
    item(
        id,
        ItemData::Forward(Forward {
            label: label.into(),
            kind: ForwardKind::Local,
            host_id: Some(host.into()),
            bind_addr: "127.0.0.1".into(),
            bind_port,
            dest_host: "db.internal".into(),
            dest_port: 5432,
            auto_start: true,
        }),
    )
}

fn host_key(seed: u8) -> PublicKey {
    PublicKey::from_openssh(&generate_ed25519_from_seed(&[seed; 32], "").unwrap().info.public).unwrap()
}

fn known(id: &str, name: &str, seed: u8) -> Item {
    let made = generate_ed25519_from_seed(&[seed; 32], "").unwrap().info;
    item(
        id,
        ItemData::KnownHost(KnownHost {
            host_port: name.into(),
            key_type: "ssh-ed25519".into(),
            fingerprint: made.fingerprint,
            public_key: made.public,
            hashed: name.starts_with("|1|"),
            source: KnownHostSource::Imported,
            algorithm: "ssh-ed25519".into(),
            added_at: 1_700_000_000_000,
        }),
    )
}

/// Every kind, with nested groups and every reference in use.
fn full() -> Vec<Item> {
    vec![
        group("g-prod", "Production", None),
        group("g-db", "Databases", Some("g-prod")),
        key("k-deploy", "deploy", 1),
        key_with("k-admin", "admin", 2, "key passphrase"),
        host("h-web", "web", Some("g-prod"), Some("k-deploy")),
        host("h-db", "db", Some("g-db"), Some("k-admin")),
        host("h-pw", "nas", None, None),
        forward("f-pg", "postgres", "h-db", 5432),
        forward("f-web", "admin page", "h-web", 8080),
        known("n-web", "h-web.example.com", 10),
        known("n-db", "[h-db.example.com]:2222", 11),
    ]
}

/// What `id` points at, by name.
fn named(all: &BTreeMap<&str, &ItemData>, id: &Option<String>) -> String {
    let Some(id) = id else { return "none".into() };
    match all.get(id.as_str()) {
        Some(ItemData::Group(g)) => format!("{}/{}", named(all, &g.parent_id), g.name),
        Some(ItemData::Key(k)) => format!("{} {}", k.label, k.public),
        Some(ItemData::Host(h)) => format!("{} {}", h.label, h.address),
        _ => "dangling".into(),
    }
}

/// The vault's content with references spelled out by what they point at, so two vaults compare whatever ids they use.
fn described(vault: &UnlockedVault) -> BTreeSet<String> {
    let all: BTreeMap<&str, &ItemData> = vault.items().map(|i| (i.id.as_str(), &i.data)).collect();
    all.values()
        .map(|data| match data {
            ItemData::Group(g) => format!("group {}/{}", named(&all, &g.parent_id), g.name),
            ItemData::Host(h) => {
                let bare = Host { group_id: None, key_id: None, ..h.clone() };
                format!("{bare:?} {} in {} with {}", h.password.as_str(), named(&all, &h.group_id), named(&all, &h.key_id))
            }
            ItemData::Key(k) => format!("{k:?} {} {}", k.private.as_str(), k.passphrase.as_str()),
            ItemData::Forward(f) => format!("{:?} via {}", Forward { host_id: None, ..f.clone() }, named(&all, &f.host_id)),
            other => format!("{other:?}"),
        })
        .collect()
}

/// An authentic item of a kind this build does not know, as a newer app would store it.
fn add_unknown_item(device: &mut Device, id: &str) {
    add_sealed_row(device, id, "snippet", br#"{"body":"echo hi"}"#);
    assert!(matches!(device.vault.get(id), Err(VaultError::UnsupportedItem(_))));
}

/// Signs the vault in to an account, as far as its items show: only signing in itself may write that item.
fn add_account(device: &mut Device) -> ItemData {
    let account: AccountSecret = serde_json::from_value(serde_json::json!({
        "server_url": "https://account.private.example", "login": "alex@private.example",
        "secret_key": "A1-SECRET-KEY-TEXT", "sk_id": "sk-id-private"
    }))
    .unwrap();
    add_sealed_row(device, ACCOUNT_SECRET_ID, KIND_ACCOUNT_SECRET, &serde_json::to_vec(&account).unwrap());
    ItemData::AccountSecret(account)
}

fn add_sealed_row(device: &mut Device, id: &str, kind: &str, plaintext: &[u8]) {
    let mut aad = id.as_bytes().to_vec();
    aad.extend(format!("\0{kind}\0\0\0").as_bytes());
    aad.extend(42i64.to_be_bytes());
    aad.extend(b"v1");
    let nonce = [3u8; 24];
    let key = device.vault.export_key();
    let body = XChaCha20Poly1305::new((&*key).into())
        .encrypt(&XNonce::from(nonce), Sealed { msg: plaintext, aad: &aad })
        .unwrap();
    let row = RawRow {
        id: id.into(),
        kind: kind.into(),
        rev: 0,
        ciphertext: [&nonce[..], &body].concat(),
        deleted: false,
        updated_at: 42,
        dirty: true,
    };
    Store::open(&device.db()).unwrap().put_row(&row).unwrap();
    device.vault.reload(&[id.to_owned()]).unwrap();
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

// ---------------------------------------------------------------------------------------------
// Files built by hand, following the documented format

fn file_key(password: &str, salt: &[u8], kdf: &KdfParams) -> [u8; 32] {
    let mut key = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(kdf.m, kdf.t, kdf.p, Some(32)).unwrap())
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .unwrap();
    key
}

fn head(version: u16, kdf: &KdfParams, salt: &[u8], nonce: &[u8]) -> Vec<u8> {
    let header = serde_json::json!({
        "created_at": NOW, "app_version": "0.1.0", "items": 1, "kdf": kdf, "salt": salt, "nonce": nonce,
    });
    let header = serde_json::to_vec(&header).unwrap();
    let mut out = b"ALTORBAK".to_vec();
    out.extend(version.to_be_bytes());
    out.extend((header.len() as u32).to_be_bytes());
    out.extend(header);
    out
}

/// A backup file around an already compressed payload, with a cheap key derivation.
fn file_around(version: u16, compressed: &[u8]) -> Vec<u8> {
    let (kdf, salt, nonce) = (cheap(), [7u8; 16], [9u8; 24]);
    let mut out = head(version, &kdf, &salt, &nonce);
    let cipher = XChaCha20Poly1305::new((&file_key(FILE_PW, &salt, &kdf)).into());
    let body = cipher.encrypt(&XNonce::from(nonce), Sealed { msg: compressed, aad: &out }).unwrap();
    out.extend(body);
    out
}

fn small_file() -> Vec<u8> {
    let payload = Device::new(&[host("h-1", "one", None, None)]).payload();
    let mut deflate = DeflateEncoder::new(Vec::new(), Compression::default());
    deflate.write_all(&serde_json::to_vec(&payload).unwrap()).unwrap();
    file_around(1, &deflate.finish().unwrap())
}

/// A small deflate stream of `mib` MiB of spaces, which JSON skips, and an empty object: one flushed block, repeated.
fn inflates_to(mib: usize) -> Vec<u8> {
    let mut block = Vec::with_capacity(64 * 1024);
    Compress::new(Compression::best(), false)
        .compress_vec(&vec![b' '; 1024 * 1024], &mut block, FlushCompress::Full)
        .unwrap();
    let mut end = Vec::with_capacity(64);
    Compress::new(Compression::best(), false).compress_vec(b"{}", &mut end, FlushCompress::Finish).unwrap();
    let mut out = block.repeat(mib);
    out.extend(end);
    out
}

// ---------------------------------------------------------------------------------------------
// The file

#[test]
fn a_backup_restored_into_an_empty_vault_loses_nothing() {
    let from = Device::new(&full());
    let (payload, skipped) = backup::collect(&from.vault, ALL);
    assert_eq!(skipped, 0);
    let file = backup::write(&payload, FILE_PW, NOW).unwrap();

    let header = backup::read_header(&file).unwrap();
    assert_eq!((header.created_at, header.items), (NOW, full().len()));

    let mut to = Device::new(&[]);
    to.merge(&backup::open(&file, FILE_PW).unwrap());
    assert_eq!(to.items(), from.items());
}

#[test]
fn references_follow_their_items_when_the_ids_cannot_be_kept() {
    let from = Device::new(&full());
    // The vault once held these very items and deleted them, so their ids are used up.
    let mut to = Device::new(&full());
    for item in full() {
        to.vault.delete(&item.id).unwrap();
    }
    to.merge(&from.payload());
    assert_eq!(described(&to.vault), described(&from.vault));
    for item in full() {
        assert_eq!(to.data(&item.id), None, "{} came back under a deleted id", item.id);
    }
}

#[test]
fn a_backup_never_carries_the_sync_server_or_its_token() {
    let mut from = Device::new(&full());
    let settings = Settings {
        app_theme: AppTheme::Light,
        sync: Some(SyncConfig { url: "https://sync.private.example".into(), token: "tok-very-secret".into() }),
        ..Settings::default()
    };
    settings::save_to_vault(&mut from.vault, &settings).unwrap();
    let file = backup::write(&from.payload(), FILE_PW, NOW).unwrap();
    let opened = backup::open(&file, FILE_PW).unwrap();

    let text = serde_json::to_string(&opened).unwrap();
    assert!(text.contains("h-web.example.com"));
    for secret in ["tok-very-secret", "sync.private.example", from.vault.vault_id()] {
        assert!(!text.contains(secret), "{secret}");
    }
    assert_eq!(opened.appearance, Some(Settings { sync: None, ..settings }));
}

#[test]
fn the_account_of_a_vault_stays_out_of_backups_and_survives_a_replace() {
    let mut from = Device::new(&full());
    let account = add_account(&mut from);

    let (payload, skipped) = backup::collect(&from.vault, ALL);
    assert_eq!(skipped, 0, "the account is not something the user has to be told about");
    let text = serde_json::to_string(&payload).unwrap();
    for secret in ["account.private.example", "alex@private.example", "A1-SECRET-KEY-TEXT", "sk-id-private"] {
        assert!(!text.contains(secret), "{secret}");
    }

    let other = Device::new(&[host("h-1", "one", None, None)]).payload();
    let previous = from.dir.path().join("previous.db");
    backup::replace_all(&mut from.vault, other, &previous).unwrap();
    assert_eq!(backup::collect(&from.vault, ALL).0.len(), 1);
    assert_eq!(from.data(ACCOUNT_SECRET_ID), Some(account));
}

#[test]
fn items_of_a_newer_app_version_are_reported_as_left_out() {
    let mut from = Device::new(&full());
    add_unknown_item(&mut from, "from-newer-app");
    let (payload, skipped) = backup::collect(&from.vault, ALL);
    assert_eq!(skipped, 1);
    assert_eq!(payload.len(), full().len());
}

#[test]
fn a_wrong_password_or_any_altered_byte_is_refused() {
    let file = small_file();
    assert_eq!(backup::open(&file, FILE_PW).unwrap().hosts.len(), 1);

    let err = backup::open(&file, "not the password").unwrap_err();
    assert!(matches!(err, BackupError::WrongPassword), "{err:?}");
    assert_eq!(err.to_string(), "Wrong password, or the file is damaged.");
    for at in 0..file.len() {
        let mut altered = file.clone();
        altered[at] ^= 1;
        assert!(backup::open(&altered, FILE_PW).is_err(), "byte {at} was altered and the file still opened");
    }
}

#[test]
fn a_truncated_file_is_refused_wherever_it_ends() {
    let file = small_file();
    for len in 0..file.len() {
        assert!(backup::open(&file[..len], FILE_PW).is_err(), "opened with {len} of {} bytes", file.len());
    }
    assert!(matches!(backup::read_header(b"SQLite format 3\0"), Err(BackupError::Damaged)));
}

#[test]
fn a_file_of_a_newer_format_asks_for_an_update() {
    let file = file_around(2, b"whatever version 2 holds");
    assert!(matches!(backup::read_header(&file), Err(BackupError::TooNew)));
    assert!(matches!(backup::open(&file, FILE_PW), Err(BackupError::TooNew)));
}

#[test]
fn files_beyond_the_size_limits_are_refused() {
    let bomb = file_around(1, &inflates_to(129));
    assert!(bomb.len() < 1024 * 1024);
    assert!(matches!(backup::open(&bomb, FILE_PW), Err(BackupError::TooLarge)));

    let mut long = small_file();
    long.resize(32 * 1024 * 1024 + 1, 0);
    assert!(matches!(backup::open(&long, FILE_PW), Err(BackupError::TooLarge)));
}

#[test]
fn a_file_asking_for_an_absurd_key_derivation_is_refused_without_running_it() {
    let mut file = head(1, &KdfParams { m: u32::MAX, t: u32::MAX, ..KdfParams::default() }, &[7; 16], &[9; 24]);
    file.extend([0; 64]);
    let started = Instant::now();
    assert!(matches!(backup::open(&file, FILE_PW), Err(BackupError::Damaged)));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn the_password_opens_the_file_however_the_keyboard_composed_it() {
    let payload = Device::new(&[]).payload();
    let file = backup::write(&payload, "m\u{1ead}t kh\u{1ea9}u d\u{e0}i", NOW).unwrap();
    let decomposed = " ma\u{323}\u{302}t kha\u{302}\u{309}u da\u{300}i ";
    assert!(backup::open(&file, decomposed).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Merge

fn already(n: usize) -> Counts {
    Counts { in_file: n, already: n, ..Counts::default() }
}

#[test]
fn restoring_the_same_file_twice_adds_nothing_the_second_time() {
    let payload = Device::new(&full()).payload();
    // One vault takes everything as new. The other differs on a key, a host (so also on the forward through it) and
    // another forward.
    let mut differing = full();
    differing[2] = key_with("k-deploy", "deploy", 1, "added later");
    differing[4] = edit_host(&differing[4], |h| h.icon = "cloud".into());
    differing[7] = forward("f-pg", "renamed", "h-db", 5432);
    for (start, copies) in [(Vec::new(), 0), (differing, 4)] {
        let mut to = Device::new(&start);
        assert_eq!(to.merge(&payload).copies, copies);
        let before = to.rows();

        let plan = backup::plan(&to.vault, &payload, Mode::Merge);
        let rows = plan.rows;
        assert_eq!((rows.groups, rows.hosts, rows.keys), (already(2), already(3), already(2)));
        assert_eq!((rows.known_hosts, rows.forwards), (already(2), already(2)));
        let done = backup::apply(&mut to.vault, plan).unwrap();
        assert_eq!(done, Done { added: 0, copies: 0, already: full().len() });
        assert_eq!(to.rows(), before);
    }
}

#[test]
fn twins_in_a_backup_are_recognised_again_after_their_ids_changed() {
    // Two groups, hosts and forwards that differ in nothing but their ids.
    let twin = |id, group| {
        edit_host(&host(id, "same", Some(group), None), |h| {
            h.address = "same".into();
            h.password = Zeroizing::new("same".into());
        })
    };
    let twins = [
        group("g-1", "twin", None),
        group("g-2", "twin", None),
        twin("h-1", "g-1"),
        twin("h-2", "g-2"),
        forward("f-1", "same", "h-1", 80),
        forward("f-2", "same", "h-2", 80),
    ];
    let mut to = Device::new(&twins);
    let payload = to.payload();
    for item in &twins {
        to.vault.delete(&item.id).unwrap();
    }
    assert_eq!(to.merge(&payload).added, twins.len());
    assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: twins.len() });
}

#[test]
fn a_host_that_differs_is_kept_twice_and_the_copy_signs_in_with_its_own_key() {
    let from = Device::new(&full());
    let own = edit_host(&host("mine", "web", None, None), |h| h.address = "h-web.example.com".into());
    let mut to = Device::new(std::slice::from_ref(&own));
    assert_eq!(to.merge(&from.payload()).copies, 1);

    assert_eq!(to.data("mine"), Some(own.data));
    let (copy_id, copy) = to.host_item("web (backup)");
    assert_eq!(copy.address, "h-web.example.com");
    match to.data(copy.key_id.as_deref().unwrap()) {
        Some(ItemData::Key(k)) => assert_eq!(k.label, "deploy"),
        other => panic!("{:?}", other.map(|d| d.kind())),
    }
    match to.data("f-web") {
        Some(ItemData::Forward(f)) => assert_eq!(f.host_id, Some(copy_id)),
        other => panic!("{:?}", other.map(|d| d.kind())),
    }
}

#[test]
fn what_the_app_detected_by_itself_does_not_make_an_item_different() {
    let mut start = full();
    start[4] = edit_host(&start[4], |h| h.os = "ubuntu".into());
    if let ItemData::KnownHost(k) = &mut start[9].data {
        k.added_at = 5;
        k.source = KnownHostSource::Tofu;
    }
    let mut to = Device::new(&start);
    let done = to.merge(&Device::new(&full()).payload());
    assert_eq!(done, Done { added: 0, copies: 0, already: full().len() });
    assert_eq!(to.host("web").os, "ubuntu");
}

#[test]
fn a_key_the_vault_already_has_is_used_instead_of_added_again() {
    let from = Device::new(&full());
    let mut to = Device::new(&[key("other-id", "deploy", 1), group("other-group", "Production", None)]);
    to.merge(&from.payload());
    assert_eq!((to.count("key"), to.count("group")), (2, 2));
    let web = to.host("web");
    assert_eq!(web.key_id.as_deref(), Some("other-id"));
    assert_eq!(web.group_id.as_deref(), Some("other-group"));
}

/// The name OpenSSH writes for `srv.example.com` with HashKnownHosts, under two different salts.
const HASHED_A: &str = "|1|BwcHBwcHBwcHBwcHBwcHBwcHBwc=|5rOOWo+H/63+1ttl7tSnRA+cY2g=";
const HASHED_B: &str = "|1|CQkJCQkJCQkJCQkJCQkJCQkJCQk=|v1/oYTvtKcnKFKOEa7DNG2/OGjc=";

#[test]
fn a_restore_never_makes_a_second_host_key_trusted() {
    let plain = "srv.example.com";
    let srv = edit_host(&host("h-srv", "srv", None, None), |h| {
        h.address = plain.into();
        h.port = 22;
    });
    let names = [(plain, plain), ("SRV.example.com", plain), (HASHED_A, plain), (plain, HASHED_A), (HASHED_A, HASHED_B)];
    for (mine, theirs) in names {
        let from = Device::new(&[srv.clone(), known("theirs", theirs, 21)]);
        let mut to = Device::new(&[srv.clone(), known("mine", mine, 20)]);
        assert_eq!(to.merge(&from.payload()), Done { added: 0, copies: 0, already: 2 }, "{mine} / {theirs}");

        let Device { vault, dir: _dir } = to;
        let store = VaultHostKeyStore::new(Rc::new(RefCell::new(Some(vault))));
        let stored = store.entries_for(plain, 22);
        let theirs_now = match_known_host(&stored, plain, 22, &host_key(21));
        assert!(matches!(theirs_now, HostKeyMatch::Mismatch(_)), "{mine} / {theirs}");
        assert_eq!(match_known_host(&stored, plain, 22, &host_key(20)), HostKeyMatch::Trusted);
    }
    // The same machine on another port is another host: its key is restored.
    let mut to = Device::new(&[known("mine", plain, 20)]);
    let from = Device::new(&[known("theirs", &host_port(plain, 2222), 21)]);
    assert_eq!(to.merge(&from.payload()).added, 1);
}

fn is_copy(data: &ItemData) -> bool {
    let label = match data {
        ItemData::Host(h) => &h.label,
        ItemData::Key(k) => &k.label,
        ItemData::Forward(f) => &f.label,
        _ => return false,
    };
    label.ends_with(" (backup)")
}

#[test]
fn the_preview_says_exactly_what_the_restore_does() {
    let from = Device::new(&full());
    let mut to = Device::new(&[
        group("g", "Production", None),
        key("k", "deploy", 1),
        edit_host(&host("h", "other name", None, None), |h| h.address = "h-db.example.com".into()),
        known("n", "h-web.example.com", 99),
    ]);
    let plan = backup::plan(&to.vault, &from.payload(), Mode::Merge);
    let rows = plan.rows;
    let per_kind = [
        ("group", rows.groups),
        ("host", rows.hosts),
        ("key", rows.keys),
        ("known_host", rows.known_hosts),
        ("forward", rows.forwards),
    ];
    let counted = |d: &Device| {
        per_kind.map(|(kind, _)| {
            let copies = d.vault.items().filter(|i| i.data.kind() == kind && is_copy(&i.data)).count();
            (d.count(kind), copies)
        })
    };
    let before = counted(&to);
    let done = backup::apply(&mut to.vault, plan).unwrap();
    let after = counted(&to);

    let mut sum = Done { added: 0, copies: 0, already: 0 };
    for (n, (kind, row)) in per_kind.into_iter().enumerate() {
        assert_eq!(after[n].0 - before[n].0, row.new + row.copies, "{kind}");
        assert_eq!(after[n].1 - before[n].1, row.copies, "{kind}");
        assert_eq!(row.in_file, from.count(kind), "{kind}");
        assert_eq!(row.in_file, row.new + row.already + row.copies, "{kind}");
        sum = Done { added: sum.added + row.new, copies: sum.copies + row.copies, already: sum.already + row.already };
    }
    assert_eq!(done, sum);
    assert!(done.added > 0 && done.copies > 0 && done.already > 0, "{done:?}");
}

#[test]
fn a_backup_without_keys_keeps_the_key_of_a_host_only_where_the_vault_has_it() {
    let mut from = Device::new(&full());
    let hosts_only = Includes { hosts: true, ..Includes::default() };
    let file = backup::write(&backup::collect(&from.vault, hosts_only).0, FILE_PW, NOW).unwrap();
    let payload = backup::open(&file, FILE_PW).unwrap();
    assert_eq!(payload.len(), 3);

    let mut to = Device::new(&[key("k-deploy", "deploy", 1)]);
    to.merge(&payload);
    assert_eq!(to.host("web").key_id.as_deref(), Some("k-deploy"));
    assert_eq!(to.host("db").key_id, None);
    assert_eq!((to.host("web").group_id, to.host("db").group_id), (None, None));
    assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: 3 });

    // Back into the vault it came from: nothing is missing there, so nothing changes.
    assert_eq!(from.merge(&payload), Done { added: 0, copies: 0, already: 3 });
}

// ---------------------------------------------------------------------------------------------
// Replace

/// A vault unlike `full()`, with one host id the two share.
fn other_content() -> Vec<Item> {
    vec![
        group("g-old", "Old", None),
        host("h-old", "old", Some("g-old"), None),
        host("h-web", "older web", None, None),
        known("n-old", "old", 30),
    ]
}

#[test]
fn replace_leaves_exactly_the_backup_and_keeps_the_previous_content_aside() {
    let payload = Device::with_password(&full(), "another vault's password").payload();
    let mut to = Device::new(&other_content());
    add_unknown_item(&mut to, "from-newer-app");
    let unknown = Store::open(&to.db()).unwrap().row("from-newer-app").unwrap();
    // An older backup is there already, with a write-ahead log that was never folded in.
    let older = Device::new(&[host("h-ancient", "ancient", None, None)]);
    for suffix in ["", "-wal"] {
        std::fs::copy(with_suffix(&older.db(), suffix), with_suffix(&to.bak(), suffix)).unwrap();
    }

    let bak = to.bak();
    let replaced = backup::replace_all(&mut to.vault, payload, &bak).unwrap();
    assert_eq!(replaced.done, Done { added: full().len(), copies: 0, already: 0 });
    assert_eq!(replaced.previous.as_deref(), Some(bak.as_path()));

    let want = Device::new(&full()).items();
    assert_eq!(to.items(), want);
    assert_eq!(Store::open(&to.db()).unwrap().row("from-newer-app").unwrap(), unknown);
    let reopened = Vault::unlock(Store::open(&to.db()).unwrap(), VAULT_PW).unwrap();
    assert_eq!(reopened.items().cloned().collect::<Vec<_>>(), want);

    let previous = Vault::unlock(Store::open(&bak).unwrap(), VAULT_PW).unwrap();
    assert_eq!(previous.items().cloned().collect::<Vec<_>>(), Device::new(&other_content()).items());
    // The older backup made room, together with its log.
    let (kept, _) = backup::open_vault_file(&with_suffix(&bak, ".1"), VAULT_PW).unwrap();
    assert_eq!(kept.hosts[0].data.label, "ancient");
}

#[test]
fn replacing_with_the_wrong_file_and_then_the_right_one_keeps_the_original_vault() {
    let mut device = Device::new(&full());
    let original = described(&device.vault);
    let bak = device.bak();
    let mut contents = Vec::new();
    for label in ["wrong", "right"] {
        let payload = Device::new(&[host("h-1", label, None, None)]).payload();
        let replaced = backup::replace_all(&mut device.vault, payload, &bak).unwrap();
        assert_eq!(replaced.previous.as_deref(), Some(bak.as_path()));
        contents.push(described(&device.vault));
    }
    let content_of = |file: &Path| {
        let mut opened = Device::new(&[]);
        opened.merge(&backup::open_vault_file(file, VAULT_PW).unwrap().0);
        described(&opened.vault)
    };
    assert_eq!(content_of(&with_suffix(&bak, ".1")), original);
    assert_eq!([content_of(&bak), content_of(&device.db())], contents[..]);
}

#[test]
fn replacing_with_a_backup_without_keys_leaves_no_host_pointing_at_a_deleted_key() {
    let mut to = Device::new(&full());
    let (payload, _) = backup::collect(&to.vault, Includes { hosts: true, ..Includes::default() });
    let bak = to.bak();
    backup::replace_all(&mut to.vault, payload, &bak).unwrap();
    assert_eq!((to.count("host"), to.items().len()), (3, 3));
    assert_eq!((to.host("web").key_id, to.host("web").group_id), (None, None));
}

#[test]
fn replace_changes_nothing_when_the_previous_content_cannot_be_saved() {
    let mut to = Device::new(&other_content());
    let (rows, items) = (to.rows(), to.items());
    // A folder sits where the backup belongs.
    let bak = to.bak();
    std::fs::create_dir(&bak).unwrap();
    std::fs::write(bak.join("keep"), b"").unwrap();

    assert!(backup::replace_all(&mut to.vault, Device::new(&full()).payload(), &bak).is_err());
    assert_eq!((to.rows(), to.items()), (rows, items));
    let left: Vec<_> = std::fs::read_dir(to.dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(left.iter().all(|n| n.to_string_lossy().starts_with("altor.db") && !n.to_string_lossy().contains("tmp")), "{left:?}");
}

#[test]
fn a_replace_that_fails_halfway_leaves_the_vault_as_it_was() {
    let mut to = Device::new(&other_content());
    let (rows, items) = (to.rows(), to.items());
    let sql = rusqlite::Connection::open(to.db()).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER broken BEFORE INSERT ON items WHEN NEW.id = 'k-deploy' BEGIN SELECT RAISE(ABORT, 'disk'); END;",
    )
    .unwrap();
    let bak = to.bak();
    assert!(backup::replace_all(&mut to.vault, Device::new(&full()).payload(), &bak).is_err());
    assert_eq!((to.rows(), to.items()), (rows, items));

    // The open vault is still good: once the disk works, the same restore goes through.
    sql.execute_batch("DROP TRIGGER broken").unwrap();
    drop(sql);
    backup::replace_all(&mut to.vault, Device::new(&full()).payload(), &bak).unwrap();
    assert_eq!(to.items(), Device::new(&full()).items());
}

#[test]
fn a_replace_without_saving_the_previous_content_is_refused() {
    let mut to = Device::new(&other_content());
    let items = to.items();
    let plan = backup::plan(&to.vault, &Device::new(&full()).payload(), Mode::Replace);
    assert!(backup::apply(&mut to.vault, plan).is_err());
    assert_eq!(to.items(), items);
}

#[test]
fn appearance_comes_along_except_into_a_vault_that_has_its_own() {
    let themed = |app_theme, sync| Settings { app_theme, sync, ..Settings::default() };
    let theme = |d: &Device| settings::load_from_vault(&d.vault).map(|s| s.app_theme);
    let mut from = Device::new(&full());
    settings::save_to_vault(&mut from.vault, &themed(AppTheme::Light, None)).unwrap();
    let payload = from.payload();

    let mut empty = Device::new(&[]);
    empty.merge(&payload);
    assert_eq!(theme(&empty), Some(AppTheme::Light));

    let server = SyncConfig { url: "https://mine.example".into(), token: "mine".into() };
    let mut used = Device::new(&other_content());
    settings::save_to_vault(&mut used.vault, &themed(AppTheme::System, Some(server.clone()))).unwrap();
    used.merge(&payload);
    assert_eq!(theme(&used), Some(AppTheme::System));

    let bak = used.bak();
    backup::replace_all(&mut used.vault, payload, &bak).unwrap();
    // The vault goes on syncing with its own server.
    assert_eq!(settings::load_from_vault(&used.vault), Some(themed(AppTheme::Light, Some(server))));
}

// ---------------------------------------------------------------------------------------------
// Old vault files

#[test]
fn an_old_vault_file_is_read_with_its_password_and_left_untouched() {
    let mut old = Device::with_password(&full(), "old password");
    let want = old.items();
    let bak = old.bak();
    backup::replace_all(&mut old.vault, Device::new(&other_content()).payload(), &bak).unwrap();
    let bytes = std::fs::read(&bak).unwrap();

    assert!(matches!(backup::open_vault_file(&bak, "wrong"), Err(BackupError::WrongPassword)));
    let (payload, skipped) = backup::open_vault_file(&bak, "old password").unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(std::fs::read(&bak).unwrap(), bytes);
    assert!(!with_suffix(&bak, "-wal").exists());
    let mut to = Device::new(&[]);
    to.merge(&payload);
    assert_eq!(to.items(), want);

    let garbage = to.dir.path().join("garbage.db");
    std::fs::write(&garbage, vec![b'x'; 8192]).unwrap();
    assert!(matches!(backup::open_vault_file(&garbage, "old password"), Err(BackupError::Damaged)));
}

#[test]
fn a_vault_file_still_in_use_is_read_with_its_latest_changes() {
    let open = Device::new(&full());
    let bytes = || ["", "-wal"].map(|suffix| std::fs::read(with_suffix(&open.db(), suffix)).unwrap());
    let before = bytes();
    assert!(!before[1].is_empty());
    let (payload, _) = backup::open_vault_file(&open.db(), VAULT_PW).unwrap();
    assert_eq!(payload.len(), full().len());
    assert_eq!(bytes(), before);
}

#[test]
fn going_back_to_the_previous_vault_works_while_its_file_is_being_replaced() {
    let mut device = Device::new(&full());
    let first = described(&device.vault);
    let bak = device.bak();
    backup::replace_all(&mut device.vault, Device::new(&other_content()).payload(), &bak).unwrap();
    let second = described(&device.vault);

    let (payload, _) = backup::open_vault_file(&bak, VAULT_PW).unwrap();
    backup::replace_all(&mut device.vault, payload, &bak).unwrap();
    assert_eq!(described(&device.vault), first);

    let mut undone = Device::new(&[]);
    undone.merge(&backup::open_vault_file(&bak, VAULT_PW).unwrap().0);
    assert_eq!(described(&undone.vault), second);
}

// ---------------------------------------------------------------------------------------------
// Sync

async fn server(dir: &TempDir) -> SyncConfig {
    let store = altor_server::store::Store::open(&dir.path().join("server.db")).unwrap();
    let token = store.init_token(false).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = altor_server::build_app(altor_server::AppState { store: Arc::new(store) });
    tokio::spawn(async move { axum::serve(listener, app).await });
    SyncConfig { url, token }
}

async fn sync(device: &mut Device, cfg: &SyncConfig) {
    let store = Store::open(&device.db()).unwrap();
    let key = Arc::new(device.vault.export_key());
    let report = SyncClient::new(cfg).unwrap().sync(&store, &key).await.unwrap();
    device.vault.reload(&report.changed).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_reaches_the_other_devices() {
    let server_dir = TempDir::new().unwrap();
    let cfg = server(&server_dir).await;
    let mut a = Device::new(&other_content());
    sync(&mut a, &cfg).await;
    let dir = TempDir::new().unwrap();
    bootstrap(&cfg, VAULT_PW, &db_path(dir.path())).await.unwrap();
    let vault = Vault::unlock(Store::open(&db_path(dir.path())).unwrap(), VAULT_PW).unwrap();
    let mut b = Device { vault, dir };
    assert_eq!(b.items(), a.items());

    let done = a.merge(&Device::new(&full()).payload());
    assert!(done.added > 0 && done.copies > 0);
    sync(&mut a, &cfg).await;
    sync(&mut b, &cfg).await;
    assert_eq!(b.items(), a.items());
    assert_eq!(b.host("db").address, "h-db.example.com");

    let bak = a.bak();
    let only = Device::new(&[host("h-only", "only", None, None)]);
    backup::replace_all(&mut a.vault, only.payload(), &bak).unwrap();
    sync(&mut a, &cfg).await;
    sync(&mut b, &cfg).await;
    assert_eq!(b.items(), only.items());
}

// ---------------------------------------------------------------------------------------------
// Replace: the backup file it leaves

#[test]
fn a_failed_replace_leaves_the_earlier_backup_as_it_was() {
    let mut device = Device::new(&full());
    let bak = device.bak();
    // From here on the first content exists in the backup file only.
    backup::replace_all(&mut device.vault, Device::new(&other_content()).payload(), &bak).unwrap();
    let kept = std::fs::read(&bak).unwrap();
    let (payload, _) = backup::open_vault_file(&bak, VAULT_PW).unwrap();

    let sql = rusqlite::Connection::open(device.db()).unwrap();
    sql.execute_batch("CREATE TRIGGER broken BEFORE INSERT ON items BEGIN SELECT RAISE(ABORT, 'disk'); END;").unwrap();
    assert!(backup::replace_all(&mut device.vault, payload, &bak).is_err());
    assert_eq!(std::fs::read(&bak).unwrap(), kept);
    let files = std::fs::read_dir(device.dir.path()).unwrap().count();
    assert!(files <= 5, "only the database, its three companions and the backup are left, not {files} files");
}

#[test]
fn replacing_again_with_the_same_backup_leaves_the_backup_file_alone() {
    let payload = Device::new(&full()).payload();
    let deleted = |mut device: Device| {
        for item in full() {
            device.vault.delete(&item.id).unwrap();
        }
        device
    };
    let clash = |device: &mut Device| add_unknown_item(device, "k-admin");
    let mut unreadable = Device::new(&other_content());
    clash(&mut unreadable);
    let vaults = [
        ("other items", Device::new(&other_content())),
        ("the same items, deleted", deleted(Device::new(&full()))),
        ("an id in use for another kind", Device::new(&[group("h-web", "not a host", None)])),
        ("an id in use for an item of a newer app", unreadable),
    ];
    for (what, mut device) in vaults {
        let bak = device.bak();
        backup::replace_all(&mut device.vault, payload.clone(), &bak).unwrap();
        assert_eq!(described(&device.vault), described(&Device::new(&full()).vault), "{what}");
        let (kept, rows) = (std::fs::read(&bak).unwrap(), device.rows());
        let again = backup::replace_all(&mut device.vault, payload.clone(), &bak).unwrap();
        assert_eq!(again.previous, None);
        assert_eq!(device.rows(), rows, "{what}");
        assert!(std::fs::read(&bak).unwrap() == kept, "{what}: the backup file changed");
    }
}

/// Windows refuses to replace a file another program has open.
#[cfg(windows)]
#[test]
fn replace_changes_nothing_while_another_program_holds_the_backup_file() {
    let mut device = Device::new(&other_content());
    let bak = device.bak();
    backup::replace_all(&mut device.vault, Device::new(&[host("h-1", "one", None, None)]).payload(), &bak).unwrap();
    let (rows, kept) = (device.rows(), std::fs::read(&bak).unwrap());
    let held = rusqlite::Connection::open(&bak).unwrap();
    held.query_row("SELECT COUNT(*) FROM items", [], |r| r.get::<_, i64>(0)).unwrap();
    assert!(backup::replace_all(&mut device.vault, Device::new(&full()).payload(), &bak).is_err());
    assert_eq!(device.rows(), rows);
    assert_eq!(std::fs::read(&bak).unwrap(), kept);
}

// ---------------------------------------------------------------------------------------------
// Merge into a vault that syncs

#[tokio::test(flavor = "multi_thread")]
async fn a_merge_never_undoes_what_another_device_changed_or_deleted_meanwhile() {
    let server_dir = TempDir::new().unwrap();
    let cfg = server(&server_dir).await;
    let mut a = Device::new(&[]);
    sync(&mut a, &cfg).await;
    let dir = TempDir::new().unwrap();
    bootstrap(&cfg, VAULT_PW, &db_path(dir.path())).await.unwrap();
    let vault = Vault::unlock(Store::open(&db_path(dir.path())).unwrap(), VAULT_PW).unwrap();
    let mut b = Device { vault, dir };

    // One device backs up two hosts, then edits one and deletes the other; the second has seen none of it.
    a.vault.put(host("h-1", "before", None, Some("k-1"))).unwrap();
    a.vault.put(host("h-2", "deleted", None, None)).unwrap();
    a.vault.put(key("k-1", "signing", 1)).unwrap();
    let payload = a.payload();
    a.vault.put(host("h-1", "after", None, Some("k-1"))).unwrap();
    a.vault.delete("h-2").unwrap();
    sync(&mut a, &cfg).await;
    b.vault.set_clock(|| 4_000_000_000_000);
    b.merge(&payload);
    sync(&mut b, &cfg).await;
    sync(&mut a, &cfg).await;

    for device in [&a, &b] {
        assert_eq!(device.data("h-1").map(|d| d.kind()), Some("host"));
        assert_eq!(device.host_item("after").0, "h-1");
        assert_eq!(device.data("h-2"), None);
        // What was restored is there too, on its own, and still knows its key.
        let restored = device.host("before");
        assert!(matches!(device.data(restored.key_id.as_deref().unwrap()), Some(ItemData::Key(k)) if k.label == "signing"));
    }
}

#[test]
fn any_sign_that_a_vault_syncs_or_did_gives_merged_items_new_ids() {
    let payload = Device::new(&full()).payload();
    let token = SyncConfig { url: "https://mine.example".into(), token: "mine".into() };
    let mut with_token = Device::new(&[]);
    settings::save_to_vault(&mut with_token.vault, &Settings { sync: Some(token), ..Settings::default() }).unwrap();
    let mut with_account = Device::new(&[]);
    add_account(&mut with_account);
    let pulled = Device::new(&[]);
    Store::open(&pulled.db()).unwrap().set_last_pulled_rev(3).unwrap();
    let pushed = Device::new(&[]);
    let store = Store::open(&pushed.db()).unwrap();
    assert!(store.clear_vault_dirty(store.vault_row().unwrap().unwrap().updated_at).unwrap());
    for (what, mut to) in [
        ("a sync server", with_token),
        ("an account", with_account),
        ("a pull in the past", pulled),
        ("a push in the past", pushed),
    ] {
        to.merge(&payload);
        assert_eq!(described(&to.vault).intersection(&described(&Device::new(&full()).vault)).count(), full().len(), "{what}");
        assert!(full().iter().all(|i| to.data(&i.id).is_none()), "{what}");
        assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: full().len() }, "{what}");
    }
}

#[test]
fn a_plan_made_before_the_vault_changed_is_refused() {
    let payload = Device::new(&[known("theirs", "srv.example.com", 21), host("h-1", "from the file", None, None)]).payload();
    type Change = fn(&mut Device);
    let changes: [(&str, Change); 5] = [
        ("put", |d| d.vault.put(known("mine", "srv.example.com", 20)).unwrap()),
        ("delete", |d| d.vault.delete("h-0").unwrap()),
        ("batch", |d| d.vault.apply_batch(&[], vec![host("h-1", "mine", None, None)]).unwrap()),
        ("reload", |d| d.vault.reload(&["h-0".to_owned()]).unwrap()),
        ("another vault", |d| *d = Device::new(&[host("h-0", "zero", None, None)])),
    ];
    for (what, change) in changes {
        let mut to = Device::new(&[host("h-0", "zero", None, None)]);
        let plan = backup::plan(&to.vault, &payload, Mode::Merge);
        change(&mut to);
        let rows = to.rows();
        assert!(matches!(backup::apply(&mut to.vault, plan), Err(BackupError::Stale)), "{what}");
        assert_eq!(to.rows(), rows, "{what}");
    }
}

#[test]
fn a_plan_made_before_sync_stored_a_change_is_refused_and_the_next_one_knows_it() {
    let payload = Device::new(&[known("theirs", "srv.example.com", 21)]).payload();
    let mut to = Device::new(&[host("h-0", "zero", None, None)]);
    // Sync has a handle of its own, and the open vault has not heard of what it stored.
    let store = Store::open(&to.db()).unwrap();
    let elsewhere = TempDir::new().unwrap();
    store.snapshot_to(&db_path(elsewhere.path())).unwrap();
    let mut other = Vault::unlock(Store::open(&db_path(elsewhere.path())).unwrap(), VAULT_PW).unwrap();
    other.put(known("mine", "srv.example.com", 20)).unwrap();
    let row = Store::open(&db_path(elsewhere.path())).unwrap().row("mine").unwrap().unwrap();

    let plan = backup::plan(&to.vault, &payload, Mode::Merge);
    store.apply_remote(&row).unwrap();
    let rows = to.rows();
    assert!(matches!(backup::apply(&mut to.vault, plan), Err(BackupError::Stale)));
    assert_eq!(to.rows(), rows);
    assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: 1 });
    assert_eq!(to.count("known_host"), 1);
}

#[test]
fn a_vault_another_program_keeps_locked_is_reported_as_busy() {
    let payload = Device::new(&full()).payload();
    let attempt = |replace: bool| {
        let mut to = Device::new(&other_content());
        let rows = to.rows();
        let sql = rusqlite::Connection::open(to.db()).unwrap();
        sql.execute_batch("BEGIN IMMEDIATE").unwrap();
        let refused = if replace {
            let bak = to.bak();
            backup::replace_all(&mut to.vault, payload.clone(), &bak).unwrap_err()
        } else {
            let plan = backup::plan(&to.vault, &payload, Mode::Merge);
            backup::apply(&mut to.vault, plan).unwrap_err()
        };
        assert!(matches!(refused, BackupError::Busy), "replace {replace}: {refused:?}");
        assert_eq!(to.rows(), rows);
    };
    // Each waits for seconds before it gives up.
    std::thread::scope(|s| {
        s.spawn(|| attempt(true));
        s.spawn(|| attempt(false));
    });
}

#[test]
fn a_push_to_the_server_does_not_make_a_plan_stale() {
    let mut to = Device::new(&full());
    let payload = Device::new(&[host("h-9", "nine", None, None)]).payload();
    let plan = backup::plan(&to.vault, &payload, Mode::Merge);
    let store = Store::open(&to.db()).unwrap();
    for (rev, row) in (1..).zip(to.rows()) {
        store.mark_synced(&row.id, rev, row.updated_at).unwrap();
        // The next pull brings the pushed version back.
        store.apply_remote(&RawRow { rev, dirty: false, ..row }).unwrap();
    }
    assert_eq!(backup::apply(&mut to.vault, plan).unwrap().added, 1);
}
// ---------------------------------------------------------------------------------------------
// Forwards that start by themselves

fn listening(id: &str, host: &str, kind: ForwardKind, bind: &str, port: u16) -> Item {
    let mut item = forward(id, id, host, port);
    if let ItemData::Forward(f) = &mut item.data {
        f.kind = kind;
        f.bind_addr = bind.into();
    }
    item
}

fn auto_started(device: &Device) -> Vec<String> {
    let mut labels: Vec<_> = device
        .vault
        .items()
        .filter_map(|i| match &i.data {
            ItemData::Forward(f) if f.auto_start => Some(f.label.clone()),
            _ => None,
        })
        .collect();
    labels.sort();
    labels
}

#[test]
fn a_restored_forward_does_not_start_by_itself_where_another_already_listens() {
    use ForwardKind::{Dynamic, Local, Remote};
    let mine = |kind, bind| vec![host("h-staging", "staging", None, None), listening("mine", "h-staging", kind, bind, 5432)];
    let theirs = |kind, bind| vec![host("h-prod", "prod", None, None), listening("theirs", "h-prod", kind, bind, 5432)];
    let cases = [
        ((Local, "127.0.0.1"), (Local, "127.0.0.1"), false),
        ((Local, "127.0.0.1"), (Dynamic, "localhost"), false),
        ((Local, "0.0.0.0"), (Local, "127.0.0.1"), false),
        ((Local, "10.0.0.5"), (Local, "::"), false),
        ((Local, "[::1]"), (Local, "LOCALHOST"), false),
        ((Local, "::1"), (Local, "0:0:0:0:0:0:0:1"), false),
        ((Local, "[0:0::1]"), (Dynamic, "::1"), false),
        ((Local, "10.0.0.5"), (Local, "127.0.0.1"), true),
        // A remote rule listens on its host, not here.
        ((Remote, "127.0.0.1"), (Local, "127.0.0.1"), true),
        ((Remote, "127.0.0.1"), (Remote, "127.0.0.1"), true),
    ];
    for ((my_kind, my_bind), (kind, bind), starts) in cases {
        let mut to = Device::new(&mine(my_kind, my_bind));
        let payload = Device::new(&theirs(kind, bind)).payload();
        assert_eq!(to.merge(&payload).added, 2);
        let want: &[&str] = if starts { &["mine", "theirs"] } else { &["mine"] };
        assert_eq!(auto_started(&to), want, "{my_bind} / {bind}");
        assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: 2 }, "{my_bind} / {bind}");
    }
}

#[test]
fn of_two_forwards_in_one_backup_only_the_first_starts_on_the_shared_port() {
    let from = Device::new(&[
        host("h-prod", "prod", None, None),
        host("h-staging", "staging", None, None),
        listening("f-1", "h-prod", ForwardKind::Local, "127.0.0.1", 5432),
        listening("f-2", "h-staging", ForwardKind::Local, "127.0.0.1", 5432),
        listening("f-3", "h-staging", ForwardKind::Local, "127.0.0.1", 5433),
    ]);
    let mut to = Device::new(&[]);
    assert_eq!(backup::plan(&to.vault, &from.payload(), Mode::Merge).auto_start_off, 1);
    to.merge(&from.payload());
    assert_eq!(auto_started(&to), ["f-1", "f-3"]);
    assert_eq!(to.merge(&from.payload()), Done { added: 0, copies: 0, already: 5 });
}

#[test]
fn an_address_written_another_way_is_the_same_forward() {
    let with = |bind| Device::new(&[host("h-a", "a", None, None), listening("f", "h-a", ForwardKind::Local, bind, 5432)]);
    let done = with("::1").merge(&with("0:0:0:0:0:0:0:1").payload());
    assert_eq!(done, Done { added: 0, copies: 0, already: 2 });
}

#[test]
fn a_forward_restored_without_auto_start_is_recognised_after_the_port_became_free() {
    let mut to = Device::new(&[host("h-a", "a", None, None), listening("mine", "h-a", ForwardKind::Local, "127.0.0.1", 5432)]);
    let theirs = [host("h-b", "b", None, None), listening("theirs", "h-b", ForwardKind::Local, "127.0.0.1", 5432)];
    let payload = Device::new(&theirs).payload();
    to.merge(&payload);
    to.vault.delete("mine").unwrap();
    assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: 2 });
}

#[test]
fn a_forward_without_a_host_does_not_take_the_port_from_a_restored_one() {
    let dead = |id| listening(id, "h-gone", ForwardKind::Local, "127.0.0.1", 5432);
    let works = [host("h-b", "b", None, None), listening("works", "h-b", ForwardKind::Local, "127.0.0.1", 5432)];
    // It cannot start, whether the vault has it or the backup.
    let mut to = Device::new(&[dead("dead")]);
    to.merge(&Device::new(&works).payload());
    assert_eq!(auto_started(&to), ["dead", "works"]);
    let mut empty = Device::new(&[]);
    empty.merge(&Device::new(&[&[dead("a-dead")], &works[..]].concat()).payload());
    assert_eq!(auto_started(&empty), ["a-dead", "works"]);
}

#[test]
fn restoring_a_deleted_forward_does_not_double_the_one_that_shared_its_port() {
    let from = Device::new(&[
        host("h-prod", "prod", None, None),
        host("h-staging", "staging", None, None),
        listening("f-1", "h-prod", ForwardKind::Local, "127.0.0.1", 5432),
        listening("f-2", "h-staging", ForwardKind::Local, "127.0.0.1", 5432),
    ]);
    let mut to = Device::new(&[]);
    to.merge(&from.payload());
    to.vault.delete("f-1").unwrap();
    assert_eq!(to.merge(&from.payload()), Done { added: 1, copies: 0, already: 3 });
    assert_eq!(auto_started(&to), ["f-1"]);
}

// ---------------------------------------------------------------------------------------------
// Known hosts whose name is not known

#[test]
fn a_hashed_known_host_nobody_can_name_is_left_out_when_it_could_be_a_second_key() {
    // Neither side holds the host, so nothing tells whether the two records name the same one.
    let payload = Device::new(&[known("theirs", HASHED_B, 21)]).payload();
    let mut to = Device::new(&[known("mine", HASHED_A, 20)]);
    let rows = backup::plan(&to.vault, &payload, Mode::Merge).rows;
    assert_eq!(rows.known_hosts, Counts { in_file: 1, skipped: 1, ..Counts::default() });
    assert_eq!(to.merge(&payload).added, 0);
    assert_eq!(to.count("known_host"), 1);
    // A key of another type is a second key too: a host is trusted with any of its keys.
    let mut other_type = known("theirs", HASHED_B, 21);
    if let ItemData::KnownHost(k) = &mut other_type.data {
        (k.key_type, k.algorithm) = ("ssh-rsa".into(), "ssh-rsa".into());
    }
    let rows = backup::plan(&to.vault, &Device::new(&[other_type]).payload(), Mode::Merge).rows;
    assert_eq!(rows.known_hosts, Counts { in_file: 1, skipped: 1, ..Counts::default() });
    // The same key again is no second key, and with nothing to clash with all of it is restored.
    let same_key = Device::new(&[known("theirs", HASHED_B, 20)]).payload();
    assert_eq!(to.merge(&same_key).added, 1);
    let both = Device::new(&[known("n-1", HASHED_A, 20), known("n-2", HASHED_B, 21)]).payload();
    let mut empty = Device::new(&[]);
    assert_eq!(empty.merge(&both).added, 2);
    assert_eq!(empty.merge(&both), Done { added: 0, copies: 0, already: 2 });
}

// ---------------------------------------------------------------------------------------------
// New account vaults, reserved ids and odd references

#[test]
fn a_new_account_vault_takes_the_appearance_and_keeps_its_own_sync_settings() {
    let mut from = Device::new(&full());
    settings::save_to_vault(&mut from.vault, &Settings { app_theme: AppTheme::Light, ..Settings::default() }).unwrap();
    let sync = Some(SyncConfig { url: "https://mine.example".into(), token: "mine".into() });
    let mut to = Device::new(&[]);
    let account = add_account(&mut to);
    settings::save_to_vault(&mut to.vault, &Settings { sync: sync.clone(), ..Settings::default() }).unwrap();
    to.merge(&from.payload());
    let want = Settings { app_theme: AppTheme::Light, sync, ..Settings::default() };
    assert_eq!(settings::load_from_vault(&to.vault), Some(want));
    assert_eq!(to.data(ACCOUNT_SECRET_ID), Some(account));

    // A vault whose items were all deleted is not a new one.
    let mut emptied = Device::new(&[host("h-9", "nine", None, None)]);
    emptied.vault.delete("h-9").unwrap();
    emptied.merge(&from.payload());
    assert_eq!(settings::load_from_vault(&emptied.vault), None);
}

#[test]
fn a_restored_item_never_takes_the_place_of_the_settings_or_the_account() {
    for id in [settings::VAULT_ITEM_ID, ACCOUNT_SECRET_ID] {
        let mut payload = Device::new(&[host("h", "odd", None, None), forward("f", "through it", "h", 80)]).payload();
        // No vault holds such a host, but a file can say anything.
        payload.hosts[0].id = id.to_owned();
        payload.forwards[0].data.host_id = Some(id.to_owned());
        let mut merged = Device::new(&[]);
        merged.merge(&payload);
        let mut replaced = Device::new(&[]);
        let bak = replaced.bak();
        backup::replace_all(&mut replaced.vault, payload, &bak).unwrap();
        for device in [&merged, &replaced] {
            assert_eq!(device.data(id), None);
            let (host_id, _) = device.host_item("odd");
            assert!(matches!(device.data("f"), Some(ItemData::Forward(f)) if f.host_id == Some(host_id)));
        }
    }
}

#[test]
fn groups_that_contain_each_other_are_restored_once() {
    let looped = [group("a", "A", Some("b")), group("b", "B", Some("a")), host("h", "inside", Some("a"), None)];
    let payload = Device::new(&looped).payload();
    let mut to = Device::new(&[]);
    assert_eq!(to.merge(&payload).added, 3);
    assert_eq!(to.host("inside").group_id.as_deref(), Some("a"));
    assert_eq!(to.merge(&payload), Done { added: 0, copies: 0, already: 3 });
}

#[test]
fn a_reference_is_kept_to_an_item_of_a_newer_app_and_cleared_when_it_names_the_wrong_kind() {
    let hosts = [
        host("h-new", "newer key", None, Some("from-newer-app")),
        host("h-odd", "group as key", Some("k-mine"), Some("g-mine")),
    ];
    let payload = Device::new(&hosts).payload();
    let vault = || {
        let mut device = Device::new(&[group("g-mine", "Mine", None), key("k-mine", "mine", 1)]);
        add_unknown_item(&mut device, "from-newer-app");
        device
    };
    let mut merged = vault();
    merged.merge(&payload);
    assert_eq!(merged.merge(&payload), Done { added: 0, copies: 0, already: 2 });
    let mut replaced = vault();
    let bak = replaced.bak();
    backup::replace_all(&mut replaced.vault, payload, &bak).unwrap();
    for device in [&merged, &replaced] {
        assert_eq!(device.host("newer key").key_id.as_deref(), Some("from-newer-app"));
        let odd = device.host("group as key");
        assert_eq!((odd.key_id, odd.group_id), (None, None));
    }
}

#[test]
fn an_id_in_use_for_another_kind_does_not_lose_the_restored_item() {
    let mut merged = Device::new(&[group("h-web", "Mine", None)]);
    merged.merge(&Device::new(&full()).payload());
    assert_eq!(merged.data("h-web").map(|d| d.kind()), Some("group"));
    let (web, _) = merged.host_item("web");
    assert!(matches!(merged.data("f-web"), Some(ItemData::Forward(f)) if f.host_id == Some(web)));
}

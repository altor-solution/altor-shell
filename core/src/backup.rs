//! Backup files (`.altorbackup`) and restoring them into an open vault: the only way data moves between vaults.
//!
//! Layout, integers big-endian: `ALTORBAK`, `u16` format version, `u32` header length, header JSON, then the
//! XChaCha20-Poly1305 ciphertext of the deflate-compressed JSON [`Payload`]. The key is Argon2id of the backup
//! password; everything before the ciphertext is authenticated with it. The header is readable without the password.
//! Nothing in the file ties it to a vault: no vault key, vault id, account or sync server.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload as Sealed};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rusqlite::ErrorCode;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::keys::fingerprint_of_line;
use crate::known_hosts::{host_port, names_host};
use crate::settings::{self, Settings, VAULT_ITEM_ID};
use crate::store::{Store, StoreError, db_path};
use crate::vault::{
    Forward, Group, Host, Item, ItemData, KEY_LEN, KIND_GROUP, KIND_HOST, KIND_KEY, KdfParams, Key, KnownHost, NONCE_LEN,
    SALT_LEN, TAG_LEN, UnlockedVault, Vault, VaultError, derive_kek, random_bytes,
};

const MAGIC: &[u8; 8] = b"ALTORBAK";
const FORMAT_VERSION: u16 = 1;
/// Magic, version and header length.
const PREFIX_LEN: usize = 14;
/// Largest backup file read or written.
pub const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
/// Appended to the label of an item kept next to a different one with the same natural key.
const COPY_SUFFIX: &str = " (backup)";

#[derive(Debug)]
pub enum BackupError {
    /// The cipher cannot tell a wrong password from a damaged body.
    WrongPassword,
    /// Not a backup or vault file, or damaged in a way that shows without the password.
    Damaged,
    /// Written by a newer version of the app.
    TooNew,
    TooLarge,
    /// [`apply`] was given a [`Mode::Replace`] plan; only [`replace_all`] saves the previous content first.
    PreviousNotSaved,
    Io(io::Error),
    Vault(VaultError),
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackupError::WrongPassword => f.write_str("Wrong password, or the file is damaged."),
            BackupError::Damaged => f.write_str("This is not a backup file, or it is damaged."),
            BackupError::TooNew => {
                f.write_str("This file was made by a newer version of Altor Shell. Update the app to open it.")
            }
            BackupError::TooLarge => f.write_str("The backup is too large."),
            BackupError::PreviousNotSaved => f.write_str("The vault's previous content must be saved before it is replaced."),
            BackupError::Io(e) => write!(f, "{e}"),
            BackupError::Vault(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BackupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BackupError::Io(e) => Some(e),
            BackupError::Vault(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for BackupError {
    fn from(e: io::Error) -> Self {
        BackupError::Io(e)
    }
}

impl From<VaultError> for BackupError {
    fn from(e: VaultError) -> Self {
        BackupError::Vault(e)
    }
}

// ---------------------------------------------------------------------------------------------
// Payload

/// The kinds of items an export takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Includes {
    pub groups: bool,
    pub hosts: bool,
    pub keys: bool,
    pub known_hosts: bool,
    pub forwards: bool,
    pub appearance: bool,
}

impl Includes {
    const ALL: Includes =
        Includes { groups: true, hosts: true, keys: true, known_hosts: true, forwards: true, appearance: true };
}

/// One item with the id it had in the vault it came from.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry<T> {
    pub id: String,
    pub data: T,
}

/// The content of a backup. Holds saved passwords and private keys in the clear.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Payload {
    pub groups: Vec<Entry<Group>>,
    pub hosts: Vec<Entry<Host>>,
    pub keys: Vec<Entry<Key>>,
    pub known_hosts: Vec<Entry<KnownHost>>,
    pub forwards: Vec<Entry<Forward>>,
    /// The settings without the sync server.
    pub appearance: Option<Settings>,
}

impl fmt::Debug for Payload {
    /// Counts only: the items hold secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payload").field("items", &self.len()).finish_non_exhaustive()
    }
}

impl Payload {
    /// Number of items; the appearance settings are not one.
    pub fn len(&self) -> usize {
        self.groups.len() + self.hosts.len() + self.keys.len() + self.known_hosts.len() + self.forwards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The items of `vault` a backup takes, and how many items had to be left out because this build cannot read them
/// (written by a newer version, or failing their integrity check).
pub fn collect(vault: &UnlockedVault, include: Includes) -> (Payload, usize) {
    fn push<T: Clone>(wanted: bool, to: &mut Vec<Entry<T>>, id: &str, data: &T) {
        if wanted {
            to.push(Entry { id: id.to_owned(), data: data.clone() });
        }
    }
    let mut payload = Payload::default();
    for Item { id, data } in vault.items() {
        match data {
            ItemData::Group(g) => push(include.groups, &mut payload.groups, id, g),
            ItemData::Host(h) => push(include.hosts, &mut payload.hosts, id, h),
            ItemData::Key(k) => push(include.keys, &mut payload.keys, id, k),
            ItemData::KnownHost(k) => push(include.known_hosts, &mut payload.known_hosts, id, k),
            ItemData::Forward(f) => push(include.forwards, &mut payload.forwards, id, f),
            ItemData::Settings(_) => {}
        }
    }
    if include.appearance {
        payload.appearance = settings::load_from_vault(vault).map(|s| Settings { sync: None, ..s });
    }
    let skipped = vault.slots.keys().filter(|id| vault.get(id).is_err()).count();
    (payload, skipped)
}

// ---------------------------------------------------------------------------------------------
// File format

/// What a backup file says about itself without its password. Not to be trusted before [`open`] succeeded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Unix milliseconds.
    pub created_at: i64,
    pub app_version: String,
    pub items: usize,
    kdf: KdfParams,
    salt: Vec<u8>,
    nonce: [u8; NONCE_LEN],
}

/// The password in the form keys are derived from: the same text typed on macOS (decomposed accents) and on Windows
/// (composed) gives the same key. The caller trims.
fn decomposed(password: &str) -> Zeroizing<String> {
    // Sized up front: growing would leave a copy behind that is never wiped.
    let len = password.nfkd().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(password.nfkd());
    out
}

/// Encrypts `payload` under `password`; `now` (Unix milliseconds) is the date the file shows. Fails with
/// [`BackupError::TooLarge`] rather than write a file [`open`] would refuse. Runs Argon2: call off the UI thread.
pub fn write(payload: &Payload, password: &str, now: i64) -> Result<Vec<u8>, BackupError> {
    let json = Zeroizing::new(serde_json::to_vec(payload).map_err(VaultError::Encode)?);
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(BackupError::TooLarge);
    }
    let mut packed = Zeroizing::new(Vec::new());
    let mut deflate = DeflateEncoder::new(&mut *packed, Compression::default());
    deflate.write_all(&json)?;
    deflate.finish()?;

    let header = Header {
        created_at: now,
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        items: payload.len(),
        kdf: KdfParams::default(),
        salt: random_bytes::<SALT_LEN>()?.to_vec(),
        nonce: random_bytes::<NONCE_LEN>()?,
    };
    let header_json = serde_json::to_vec(&header).map_err(VaultError::Encode)?;
    let header_len = u32::try_from(header_json.len()).map_err(|_| BackupError::TooLarge)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_json);

    let key = derive_kek(decomposed(password).trim(), &header.salt, &header.kdf)?;
    let body = cipher(&key)
        .encrypt(&XNonce::from(header.nonce), Sealed { msg: &packed, aad: &out })
        .map_err(|_| VaultError::Crypto)?;
    out.extend_from_slice(&body);
    if out.len() > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    Ok(out)
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

/// The header, and where the ciphertext starts.
fn split(file: &[u8]) -> Result<(Header, usize), BackupError> {
    let prefix = file.get(..PREFIX_LEN).filter(|p| p.starts_with(MAGIC)).ok_or(BackupError::Damaged)?;
    match u16::from_be_bytes([prefix[8], prefix[9]]) {
        FORMAT_VERSION => {}
        0 => return Err(BackupError::Damaged),
        _ => return Err(BackupError::TooNew),
    }
    if file.len() > MAX_FILE_BYTES {
        return Err(BackupError::TooLarge);
    }
    let header_len = u32::from_be_bytes([prefix[10], prefix[11], prefix[12], prefix[13]]);
    let start = usize::try_from(header_len).ok().and_then(|n| n.checked_add(PREFIX_LEN)).ok_or(BackupError::Damaged)?;
    let json = file.get(PREFIX_LEN..start).ok_or(BackupError::Damaged)?;
    let header = serde_json::from_slice(json).map_err(|_| BackupError::Damaged)?;
    Ok((header, start))
}

/// Date, app version and item count of a backup file, without its password.
pub fn read_header(file: &[u8]) -> Result<Header, BackupError> {
    split(file).map(|(header, _)| header)
}

/// Decrypts a backup file. Runs Argon2, with bounded parameters: call off the UI thread.
pub fn open(file: &[u8], password: &str) -> Result<Payload, BackupError> {
    let (header, start) = split(file)?;
    let (aad, body) = file.split_at(start);
    if body.len() < TAG_LEN {
        return Err(BackupError::Damaged);
    }
    let key = derive_kek(decomposed(password).trim(), &header.salt, &header.kdf).map_err(|_| BackupError::Damaged)?;
    let packed = cipher(&key)
        .decrypt(&XNonce::from(header.nonce), Sealed { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| BackupError::WrongPassword)?;

    let mut json = Zeroizing::new(Vec::new());
    DeflateDecoder::new(packed.as_slice())
        .take(MAX_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut json)
        .map_err(|_| BackupError::Damaged)?;
    if json.len() > MAX_PAYLOAD_BYTES {
        return Err(BackupError::TooLarge);
    }
    // Authentic, so an app wrote it: content this build cannot read is content of a newer one.
    serde_json::from_slice(&json).map_err(|_| BackupError::TooNew)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Reads a whole vault database (`altor.db`, or the `.bak` a replace left) with its master password. Returns what
/// [`collect`] returns. Opening a vault writes to its file, so this works on a private copy, still encrypted and
/// deleted before returning. Runs Argon2: call off the UI thread.
pub fn open_vault_file(path: &Path, password: &str) -> Result<(Payload, usize), BackupError> {
    // Declared before the vault that opens the copy, so deleted after it is closed: Windows keeps open files.
    let dir = tempfile::tempdir()?;
    let copy = db_path(dir.path());
    // Content only: a read-only attribute on the original must not carry over.
    io::copy(&mut File::open(path)?, &mut File::create(&copy)?)?;
    match File::open(with_suffix(path, "-wal")) {
        Ok(mut wal) => {
            io::copy(&mut wal, &mut File::create(with_suffix(&copy, "-wal"))?)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let vault = Store::open(&copy).map_err(VaultError::Store).and_then(|s| Vault::unlock(s, password)).map_err(vault_file_error)?;
    Ok(collect(&vault, Includes::ALL))
}

fn vault_file_error(e: VaultError) -> BackupError {
    match e {
        VaultError::WrongPassword => BackupError::WrongPassword,
        VaultError::NoVault | VaultError::CorruptVaultRow | VaultError::BadKdfParams => BackupError::Damaged,
        VaultError::Store(StoreError::UnsupportedSchema(_)) => BackupError::TooNew,
        VaultError::Store(StoreError::Sqlite(ref sql))
            if matches!(sql.sqlite_error_code(), Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)) =>
        {
            BackupError::Damaged
        }
        other => BackupError::Vault(other),
    }
}

// ---------------------------------------------------------------------------------------------
// Plan

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Adds what is missing and never touches what the vault has.
    Merge,
    /// The backup's items take the place of the vault's.
    Replace,
}

/// What a restore does with the items of one kind; `in_file` is the sum of the others.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub in_file: usize,
    /// Written as they are in the file.
    pub new: usize,
    /// Nothing to do: the vault has the item, or (known hosts) its own key for that host.
    pub already: usize,
    /// Written next to a different item with the same natural key, with " (backup)" after the label.
    pub copies: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rows {
    pub groups: Counts,
    pub hosts: Counts,
    pub keys: Counts,
    pub known_hosts: Counts,
    pub forwards: Counts,
}

/// Exactly what a restore will write, worked out against the vault as it was. Make a new one when the vault may have
/// changed since.
pub struct Plan {
    pub rows: Rows,
    mode: Mode,
    deletes: Vec<String>,
    puts: Vec<Item>,
}

/// What a restore did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Done {
    pub added: usize,
    pub copies: usize,
    pub already: usize,
}

/// Works out a restore without writing anything.
///
/// Merge compares by natural key: a key's fingerprint, a host's `user@address:port`, a group's name and parent, a
/// forward's kind, bind address and host. A known host is only added when the vault trusts no key for that host yet:
/// two keys would make it trusted with either.
pub fn plan(vault: &UnlockedVault, payload: &Payload, mode: Mode) -> Plan {
    let mut planner = Planner::new(vault, payload, mode);
    match mode {
        Mode::Merge => planner.merge(),
        Mode::Replace => planner.replace(),
    }
    planner.plan
}

/// Carries out a [`Mode::Merge`] plan in one transaction.
pub fn apply(vault: &mut UnlockedVault, plan: Plan) -> Result<Done, BackupError> {
    match plan.mode {
        Mode::Merge => commit(vault, plan),
        Mode::Replace => Err(BackupError::PreviousNotSaved),
    }
}

/// Makes the backup's items the vault's content, in one transaction, after saving the vault as it is now to
/// `backup_path` (replacing an older file there). Password, sync settings and items of kinds this build does not know
/// stay as they are. When the previous content cannot be saved, nothing changes.
pub fn replace_all(vault: &mut UnlockedVault, payload: Payload, backup_path: &Path) -> Result<Done, BackupError> {
    let plan = plan(vault, &payload, Mode::Replace);
    save_previous(&vault.store, backup_path)?;
    commit(vault, plan)
}

fn commit(vault: &mut UnlockedVault, plan: Plan) -> Result<Done, BackupError> {
    vault.apply_batch(&plan.deletes, plan.puts)?;
    let Rows { groups, hosts, keys, known_hosts, forwards } = plan.rows;
    let mut done = Done { added: 0, copies: 0, already: 0 };
    for row in [groups, hosts, keys, known_hosts, forwards] {
        done.added += row.new;
        done.copies += row.copies;
        done.already += row.already;
    }
    Ok(done)
}

/// Copies the open database to `target`: complete and on disk under a temporary name first, then renamed.
fn save_previous(store: &Store, target: &Path) -> Result<(), BackupError> {
    let temp = with_suffix(target, ".tmp");
    // Left by a run that was killed; SQLite refuses to write over it.
    let _ = fs::remove_file(&temp);
    let saved = store.snapshot_to(&temp).map_err(|e| BackupError::Vault(e.into())).and_then(|()| {
        OpenOptions::new().write(true).open(&temp)?.sync_all()?;
        Ok(rename_database(&temp, target)?)
    });
    if saved.is_err() {
        let _ = fs::remove_file(&temp);
    }
    saved
}

/// Renames a closed database without a log onto `to`. A write-ahead log of the database that was there would be
/// replayed into the new one, so it steps aside first, and comes back when the rename fails.
fn rename_database(from: &Path, to: &Path) -> io::Result<()> {
    let wal = with_suffix(to, "-wal");
    let aside = with_suffix(to, "-wal.old");
    let moved = match fs::rename(&wal, &aside) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Err(e) = fs::rename(from, to) {
        if moved {
            let _ = fs::rename(&aside, &wal);
        }
        return Err(e);
    }
    // Best effort: neither file is ever read again.
    let _ = fs::remove_file(&aside);
    let _ = fs::remove_file(with_suffix(to, "-shm"));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Comparing items whose ids differ

/// Where a group sits: the names from the root down, below a group this build cannot read if there is one.
#[derive(Clone, PartialEq)]
struct GroupPath {
    unreadable_root: Option<String>,
    names: Vec<String>,
}

/// Which key a host signs in with, whatever its item id and label.
#[derive(Clone, PartialEq)]
enum KeyIdentity {
    Fingerprint(String),
    /// The public line does not parse: only the very same text is the same key.
    Text { public: String, private: Zeroizing<String> },
    Unreadable(String),
}

fn identity(key: &Key) -> KeyIdentity {
    match fingerprint_of_line(&key.public) {
        Some(fingerprint) => KeyIdentity::Fingerprint(fingerprint),
        None => KeyIdentity::Text { public: key.public.clone(), private: key.private.clone() },
    }
}

/// A host with its references resolved and without what the app detects by itself.
#[derive(Clone, PartialEq)]
struct HostForm {
    host: Host,
    group: Option<GroupPath>,
    key: Option<KeyIdentity>,
}

impl HostForm {
    fn same_login(&self, other: &HostForm) -> bool {
        let (a, b) = (&self.host, &other.host);
        a.user == b.user && a.address == b.address && a.port == b.port
    }
}

/// The host a forward goes through.
#[derive(Clone, PartialEq)]
enum HostRef {
    Host(Box<HostForm>),
    Unreadable(String),
}

#[derive(Clone, PartialEq)]
struct ForwardForm {
    forward: Forward,
    host: Option<HostRef>,
}

impl ForwardForm {
    fn same_rule(&self, other: &ForwardForm) -> bool {
        let (a, b) = (&self.forward, &other.forward);
        let same_host = match (&self.host, &other.host) {
            (Some(HostRef::Host(a)), Some(HostRef::Host(b))) => a.same_login(b),
            (a, b) => a == b,
        };
        same_host && a.kind == b.kind && a.bind_addr == b.bind_addr && a.bind_port == b.bind_port
    }
}

enum Verdict {
    New,
    /// The vault item it corresponds to.
    Already(String),
    Copy,
}

/// Compares an item of the file with the vault's: the same content, or a copy an earlier restore left, is already
/// here; anything else with the same natural key is a different version to keep next to it.
fn compare<T: PartialEq>(id: &str, item: &T, as_copy: &T, vault: &[(String, T)], same_key: impl Fn(&T) -> bool) -> Verdict {
    let found = vault
        .iter()
        .find(|(vault_id, v)| vault_id == id && v == item)
        .or_else(|| vault.iter().find(|(_, v)| v == item))
        .or_else(|| vault.iter().find(|(_, v)| v == as_copy));
    match found {
        Some((vault_id, _)) => Verdict::Already(vault_id.clone()),
        None if vault.iter().any(|(_, v)| same_key(v)) => Verdict::Copy,
        None => Verdict::New,
    }
}

fn copy_label(label: &str) -> String {
    format!("{label}{COPY_SUFFIX}")
}

/// Every name `record` is known to answer to: its own, and for a hashed name those of `candidates` it hides.
fn names_of(record: &KnownHost, candidates: &BTreeSet<String>) -> Vec<String> {
    if !record.hashed {
        return vec![record.host_port.to_ascii_lowercase()];
    }
    let mut names = vec![record.host_port.clone()];
    names.extend(candidates.iter().filter(|name| names_host(record, name)).cloned());
    names
}

fn is_domain(data: &ItemData) -> bool {
    matches!(
        data,
        ItemData::Group(_) | ItemData::Host(_) | ItemData::Key(_) | ItemData::KnownHost(_) | ItemData::Forward(_)
    )
}

/// The vault item each referenced item of the file ends up as, by its id in the file.
#[derive(Default)]
struct Placed {
    groups: HashMap<String, String>,
    keys: HashMap<String, String>,
    hosts: HashMap<String, String>,
}

struct Planner<'a> {
    vault: &'a UnlockedVault,
    payload: &'a Payload,
    /// Ids given out by this plan.
    taken: HashSet<String>,
    placed: Placed,
    plan: Plan,
}

impl<'a> Planner<'a> {
    fn new(vault: &'a UnlockedVault, payload: &'a Payload, mode: Mode) -> Planner<'a> {
        Planner {
            vault,
            payload,
            // The settings live under a fixed id, also before they are first stored.
            taken: HashSet::from([VAULT_ITEM_ID.to_owned()]),
            placed: Placed::default(),
            plan: Plan { rows: Rows::default(), mode, deletes: Vec::new(), puts: Vec::new() },
        }
    }

    /// `id` when this vault never used it, deleted items included; else a new one.
    fn free_id(&mut self, id: &str) -> String {
        let usable = !id.is_empty() && !id.contains('\0') && !self.vault.slots.contains_key(id);
        if usable && self.taken.insert(id.to_owned()) {
            return id.to_owned();
        }
        uuid::Uuid::new_v4().to_string()
    }

    /// Where a reference of a restored item leads: the item that took the place of its target, or for a target that
    /// is not in the file, the item with that id that stays in the vault.
    fn follow(&self, reference: &Option<String>, placed: &HashMap<String, String>, kind: &str) -> Option<String> {
        let id = reference.as_deref()?;
        if let Some(target) = placed.get(id) {
            return Some(target.clone());
        }
        let stays = match self.vault.get(id) {
            Ok(Some(item)) => self.plan.mode == Mode::Merge && item.data.kind() == kind,
            Ok(None) => false,
            // Written by a newer version: never touched, so still there.
            Err(_) => true,
        };
        stays.then(|| id.to_owned())
    }

    fn put(&mut self, id: String, mut data: ItemData) {
        match &mut data {
            ItemData::Group(g) => g.parent_id = self.follow(&g.parent_id, &self.placed.groups, KIND_GROUP),
            ItemData::Host(h) => {
                h.group_id = self.follow(&h.group_id, &self.placed.groups, KIND_GROUP);
                h.key_id = self.follow(&h.key_id, &self.placed.keys, KIND_KEY);
            }
            ItemData::Forward(f) => f.host_id = self.follow(&f.host_id, &self.placed.hosts, KIND_HOST),
            _ => {}
        }
        // Only a replace writes under an id in use, and there an equal item is left alone.
        if !matches!(self.vault.get(&id), Ok(Some(current)) if current.data == data) {
            self.plan.puts.push(Item { id, data });
        }
    }

    /// Restores the settings, keeping the vault's own sync server.
    fn put_appearance(&mut self) {
        let Some(appearance) = &self.payload.appearance else { return };
        let sync = match self.vault.get(VAULT_ITEM_ID) {
            Ok(Some(Item { data: ItemData::Settings(s), .. })) => s.sync.clone(),
            Ok(None) => None,
            _ => return,
        };
        self.put(VAULT_ITEM_ID.to_owned(), ItemData::Settings(Settings { sync, ..appearance.clone() }));
    }

    // -----------------------------------------------------------------------------------------
    // Replace

    /// The id an item keeps its place under: its own when the vault has that very item, or never used the id.
    fn replacing_id(&mut self, id: &str, kind: &str) -> String {
        let same_item = matches!(self.vault.get(id), Ok(Some(current)) if current.data.kind() == kind);
        if same_item && self.taken.insert(id.to_owned()) { id.to_owned() } else { self.free_id(id) }
    }

    fn replace(&mut self) {
        fn count(planner: &mut Planner<'_>, items: Vec<(String, ItemData)>) -> Counts {
            let (in_file, before) = (items.len(), planner.plan.puts.len());
            for (id, data) in items {
                planner.put(id, data);
            }
            let new = planner.plan.puts.len() - before;
            Counts { in_file, new, already: in_file - new, copies: 0 }
        }
        fn place<T: Clone>(
            planner: &mut Planner<'_>,
            entries: &[Entry<T>],
            wrap: fn(T) -> ItemData,
        ) -> (Vec<(String, ItemData)>, HashMap<String, String>) {
            let mut placed = HashMap::new();
            let mut items = Vec::with_capacity(entries.len());
            for entry in entries {
                let data = wrap(entry.data.clone());
                let id = planner.replacing_id(&entry.id, data.kind());
                placed.insert(entry.id.clone(), id.clone());
                items.push((id, data));
            }
            (items, placed)
        }
        let payload = self.payload;
        // Every id is settled before the first reference is followed.
        let (groups, placed_groups) = place(self, &payload.groups, ItemData::Group);
        let (keys, placed_keys) = place(self, &payload.keys, ItemData::Key);
        let (hosts, placed_hosts) = place(self, &payload.hosts, ItemData::Host);
        let (forwards, _) = place(self, &payload.forwards, ItemData::Forward);
        let (known_hosts, _) = place(self, &payload.known_hosts, ItemData::KnownHost);
        self.placed = Placed { groups: placed_groups, keys: placed_keys, hosts: placed_hosts };
        self.plan.rows = Rows {
            groups: count(self, groups),
            keys: count(self, keys),
            hosts: count(self, hosts),
            forwards: count(self, forwards),
            known_hosts: count(self, known_hosts),
        };
        self.plan.deletes = self
            .vault
            .items()
            .filter(|i| is_domain(&i.data) && !self.taken.contains(&i.id))
            .map(|i| i.id.clone())
            .collect();
        self.put_appearance();
    }

    // -----------------------------------------------------------------------------------------
    // Merge

    fn merge(&mut self) {
        self.merge_groups();
        self.merge_keys();
        let hosts = self.merge_hosts();
        self.merge_forwards(&hosts);
        self.merge_known_hosts();
        if self.vault.slots.is_empty() {
            self.put_appearance();
        }
    }

    /// The path of group `id`, looked up in the file first when `in_file`. A group outside the file has its parents
    /// outside it too.
    fn group_path(&self, id: &str, mut in_file: bool) -> Option<GroupPath> {
        let mut path = GroupPath { unreadable_root: None, names: Vec::new() };
        let mut seen = HashSet::new();
        let mut cursor = Some(id);
        // Synced data can hold a loop of groups; it is walked once.
        while let Some(id) = cursor.filter(|id| seen.insert((in_file, *id))) {
            let entry = if in_file { self.payload.groups.iter().find(|e| e.id == id) } else { None };
            let group = match entry {
                Some(entry) => &entry.data,
                None => {
                    in_file = false;
                    match self.vault.get(id) {
                        Ok(Some(Item { data: ItemData::Group(g), .. })) => g,
                        Err(_) => {
                            path.unreadable_root = Some(id.to_owned());
                            break;
                        }
                        _ => break,
                    }
                }
            };
            path.names.push(group.name.clone());
            cursor = group.parent_id.as_deref();
        }
        path.names.reverse();
        (path.unreadable_root.is_some() || !path.names.is_empty()).then_some(path)
    }

    fn key_identity(&self, id: &str, in_file: bool) -> Option<KeyIdentity> {
        if in_file && let Some(entry) = self.payload.keys.iter().find(|e| e.id == id) {
            return Some(identity(&entry.data));
        }
        match self.vault.get(id) {
            Ok(Some(Item { data: ItemData::Key(k), .. })) => Some(identity(k)),
            Err(_) => Some(KeyIdentity::Unreadable(id.to_owned())),
            _ => None,
        }
    }

    fn host_form(&self, host: &Host, in_file: bool) -> HostForm {
        HostForm {
            group: host.group_id.as_deref().and_then(|id| self.group_path(id, in_file)),
            key: host.key_id.as_deref().and_then(|id| self.key_identity(id, in_file)),
            host: Host { group_id: None, key_id: None, os: String::new(), ..host.clone() },
        }
    }

    fn merge_groups(&mut self) {
        let vault_paths: Vec<(String, Option<GroupPath>)> = self
            .vault
            .items()
            .filter(|i| matches!(i.data, ItemData::Group(_)))
            .map(|i| (i.id.clone(), self.group_path(&i.id, false)))
            .collect();
        let mut new = Vec::new();
        for entry in &self.payload.groups {
            // Name and parent are all a group has, so one with the same path is never a different version.
            let path = self.group_path(&entry.id, true);
            let id = match compare(&entry.id, &path, &path, &vault_paths, |_| false) {
                Verdict::Already(id) => {
                    self.plan.rows.groups.already += 1;
                    id
                }
                _ => {
                    self.plan.rows.groups.new += 1;
                    let id = self.free_id(&entry.id);
                    new.push((id.clone(), entry.data.clone()));
                    id
                }
            };
            self.placed.groups.insert(entry.id.clone(), id);
        }
        self.plan.rows.groups.in_file = self.payload.groups.len();
        for (id, group) in new {
            self.put(id, ItemData::Group(group));
        }
    }

    fn merge_keys(&mut self) {
        let vault_keys: Vec<(String, (KeyIdentity, Key))> = self
            .vault
            .items()
            .filter_map(|i| match &i.data {
                ItemData::Key(k) => Some((i.id.clone(), (identity(k), k.clone()))),
                _ => None,
            })
            .collect();
        for entry in &self.payload.keys {
            let item = (identity(&entry.data), entry.data.clone());
            let as_copy = (item.0.clone(), Key { label: copy_label(&item.1.label), ..item.1.clone() });
            let verdict = compare(&entry.id, &item, &as_copy, &vault_keys, |(identity, _)| *identity == item.0);
            let id = self.settle(&entry.id, verdict, |rows| &mut rows.keys, ItemData::Key(item.1), ItemData::Key(as_copy.1));
            self.placed.keys.insert(entry.id.clone(), id);
        }
    }

    /// Returns each host of the file as it will be in the vault, for the forwards through it.
    fn merge_hosts(&mut self) -> HashMap<String, HostForm> {
        let vault_hosts = self.vault_hosts();
        let mut forms = HashMap::new();
        for entry in &self.payload.hosts {
            let item = self.host_form(&entry.data, true);
            let mut as_copy = item.clone();
            as_copy.host.label = copy_label(&entry.data.label);
            let verdict = compare(&entry.id, &item, &as_copy, &vault_hosts, |v| v.same_login(&item));
            let form = match &verdict {
                Verdict::New => item,
                Verdict::Copy => as_copy,
                Verdict::Already(id) => vault_hosts.iter().find(|(v, _)| v == id).map_or(item, |(_, form)| form.clone()),
            };
            let copy = Host { label: copy_label(&entry.data.label), ..entry.data.clone() };
            let id = self.settle(&entry.id, verdict, |rows| &mut rows.hosts, ItemData::Host(entry.data.clone()), ItemData::Host(copy));
            self.placed.hosts.insert(entry.id.clone(), id);
            forms.insert(entry.id.clone(), form);
        }
        forms
    }

    fn vault_hosts(&self) -> Vec<(String, HostForm)> {
        self.vault
            .items()
            .filter_map(|i| match &i.data {
                ItemData::Host(h) => Some((i.id.clone(), self.host_form(h, false))),
                _ => None,
            })
            .collect()
    }

    fn merge_forwards(&mut self, file_hosts: &HashMap<String, HostForm>) {
        let vault_host = |id: &str| match self.vault.get(id) {
            Ok(Some(Item { data: ItemData::Host(h), .. })) => Some(HostRef::Host(Box::new(self.host_form(h, false)))),
            Err(_) => Some(HostRef::Unreadable(id.to_owned())),
            _ => None,
        };
        let form = |forward: &Forward, host: Option<HostRef>| ForwardForm {
            forward: Forward { host_id: None, ..forward.clone() },
            host,
        };
        let vault_forwards: Vec<(String, ForwardForm)> = self
            .vault
            .items()
            .filter_map(|i| match &i.data {
                ItemData::Forward(f) => Some((i.id.clone(), form(f, f.host_id.as_deref().and_then(vault_host)))),
                _ => None,
            })
            .collect();
        let mut settled = Vec::new();
        for entry in &self.payload.forwards {
            let host = entry.data.host_id.as_deref().and_then(|id| match file_hosts.get(id) {
                Some(form) => Some(HostRef::Host(Box::new(form.clone()))),
                None => vault_host(id),
            });
            let item = form(&entry.data, host);
            let mut as_copy = item.clone();
            as_copy.forward.label = copy_label(&entry.data.label);
            settled.push(compare(&entry.id, &item, &as_copy, &vault_forwards, |v| v.same_rule(&item)));
        }
        for (entry, verdict) in self.payload.forwards.iter().zip(settled) {
            let copy = Forward { label: copy_label(&entry.data.label), ..entry.data.clone() };
            let item = ItemData::Forward(entry.data.clone());
            self.settle(&entry.id, verdict, |rows| &mut rows.forwards, item, ItemData::Forward(copy));
        }
    }

    fn merge_known_hosts(&mut self) {
        // Names a hashed record may hide: every host and every plain record of either side.
        let mut candidates = BTreeSet::new();
        let mut trusted = Vec::new();
        for item in self.vault.items() {
            match &item.data {
                ItemData::Host(h) => {
                    candidates.insert(host_port(&h.address, h.port).to_ascii_lowercase());
                }
                ItemData::KnownHost(k) => trusted.push(k),
                _ => {}
            }
        }
        candidates.extend(self.payload.hosts.iter().map(|e| host_port(&e.data.address, e.data.port).to_ascii_lowercase()));
        let records = trusted.iter().copied().chain(self.payload.known_hosts.iter().map(|e| &e.data));
        candidates.extend(records.filter(|k| !k.hashed).map(|k| k.host_port.to_ascii_lowercase()));

        let named: HashSet<String> = trusted.iter().flat_map(|k| names_of(k, &candidates)).collect();
        for entry in &self.payload.known_hosts {
            let has_key = names_of(&entry.data, &candidates).iter().any(|name| named.contains(name));
            let verdict = if has_key { Verdict::Already(String::new()) } else { Verdict::New };
            let item = ItemData::KnownHost(entry.data.clone());
            self.settle(&entry.id, verdict, |rows| &mut rows.known_hosts, item.clone(), item);
        }
    }

    /// Counts `verdict`, writes what it asks for, and returns the id of the vault item the entry ends up as.
    fn settle(
        &mut self,
        id: &str,
        verdict: Verdict,
        row: fn(&mut Rows) -> &mut Counts,
        item: ItemData,
        copy: ItemData,
    ) -> String {
        let row = row(&mut self.plan.rows);
        row.in_file += 1;
        let data = match verdict {
            Verdict::Already(vault_id) => {
                row.already += 1;
                return vault_id;
            }
            Verdict::New => {
                row.new += 1;
                item
            }
            Verdict::Copy => {
                row.copies += 1;
                copy
            }
        };
        let id = self.free_id(id);
        self.put(id.clone(), data);
        id
    }
}

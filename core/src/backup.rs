//! Backup files (`.altorbackup`) and restoring them into an open vault: the only way data moves between vaults.
//!
//! Layout, integers big-endian: `ALTORBAK`, `u16` format version, `u32` header length, header JSON, then the
//! XChaCha20-Poly1305 ciphertext of the deflate-compressed JSON [`Payload`]. The key is Argon2id of the backup
//! password; everything before the ciphertext is authenticated with it. The header is readable without the password.
//! Nothing in the file ties it to a vault: no vault key, vault id, account or sync server.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chacha20poly1305::aead::{Aead, KeyInit, Payload as Sealed};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use hmac::{Hmac, Mac};
use rusqlite::ErrorCode;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::forward::{DEFAULT_BIND, is_loopback};
use crate::keys::fingerprint_of_line;
use crate::known_hosts::{base64_decode, host_port};
use crate::secret_key::SecretKey;
use crate::settings::{self, Settings, VAULT_ITEM_ID};
use crate::store::{RawRow, Store, StoreError, db_path};
use crate::sync::{DB_FILE_SUFFIXES, db_files_exist, free_numbered, move_db};
use crate::vault::{
    ACCOUNT_SECRET_ID, Forward, ForwardKind, Group, Host, Item, ItemData, KEY_LEN, KIND_GROUP, KIND_HOST, KIND_KEY, KdfParams, Key, KnownHost, NONCE_LEN,
    SALT_LEN, TAG_LEN, UnlockedVault, Vault, VaultError, derive_kek, normalize_password_v2, random_bytes,
};

const MAGIC: &[u8; 8] = b"ALTORBAK";
/// Raise it for every new kind of item or field in [`Payload`]: a build that does not know them would restore the rest
/// and drop them without a word.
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
    /// The vault changed after the [`Plan`] was made; nothing was written. Make a new plan.
    Stale,
    /// The vault kept changing while it was being copied or replaced, another program kept it locked, or another running
    /// copy of the app is replacing it. Nothing was restored.
    Busy,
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
            BackupError::Stale => f.write_str("The vault has changed since this preview. Review the restore again."),
            BackupError::Busy => f.write_str("The vault file is being changed by another program. Try again in a moment."),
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
        match e {
            VaultError::Store(StoreError::Sqlite(ref sql))
                if matches!(sql.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)) =>
            {
                BackupError::Busy
            }
            other => BackupError::Vault(other),
        }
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
            ItemData::Settings(_) | ItemData::AccountSecret(_) => {}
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

    let key = derive_kek(&normalize_password_v2(password), &header.salt, &header.kdf)?;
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
    let key = derive_kek(&normalize_password_v2(password), &header.salt, &header.kdf).map_err(|_| BackupError::Damaged)?;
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
/// deleted before returning. The vault this process has open can be read too; do not open the one at `path` while this
/// runs. Runs Argon2: call off the UI thread.
pub fn open_vault_file(path: &Path, password: &str) -> Result<(Payload, usize), BackupError> {
    open_vault_file_with(path, password, |_| None)
}

/// [`open_vault_file`], also for the vault of an account: `secret_key` is given the file's store and returns the
/// Secret Key that fits it, if this device has one. Without it such a file is [`VaultError::SecretKeyRequired`].
pub fn open_vault_file_with(
    path: &Path,
    password: &str,
    secret_key: impl FnOnce(&Store) -> Option<SecretKey>,
) -> Result<(Payload, usize), BackupError> {
    // Declared before the vault that opens the copy, so deleted after it is closed: Windows keeps open files.
    let dir = tempfile::tempdir()?;
    let copy = db_path(dir.path());
    // On macOS and Linux, closing a file read here would drop every lock SQLite holds on it in this process.
    if !Store::snapshot_if_open(path, &copy).map_err(|e| vault_file_error(e.into()))? {
        copy_database(path, &copy, || ())?;
    }
    let opened = Store::open(&copy).map_err(VaultError::Store).and_then(|store| match secret_key(&store) {
        Some(key) => Vault::unlock_with_secret_key(store, password, &key),
        None => Vault::unlock(store, password),
    });
    let vault = opened.map_err(vault_file_error)?;
    Ok(collect(&vault, Includes::ALL))
}

/// What tells whether copying a database and its log in turn gave one consistent state.
///
/// With a log, the database may be written to during the copy: the log, copied after it, still holds every page that
/// moved. That ends once SQLite starts the log over, which always changes its header. Without one, the database
/// itself must not have changed.
#[derive(PartialEq)]
enum CopyStamp {
    Log(Vec<u8>),
    NoLog(u64, Option<SystemTime>),
}

impl CopyStamp {
    fn of(path: &Path) -> io::Result<CopyStamp> {
        const LOG_HEADER_LEN: u64 = 32;
        if let Some(log) = open_if_exists(&with_suffix(path, "-wal"))? {
            let mut header = Vec::new();
            log.take(LOG_HEADER_LEN).read_to_end(&mut header)?;
            if !header.is_empty() {
                return Ok(CopyStamp::Log(header));
            }
        }
        let meta = fs::metadata(path)?;
        Ok(CopyStamp::NoLog(meta.len(), meta.modified().ok()))
    }
}

fn open_if_exists(path: &Path) -> io::Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Copies a database that may be in use, with its log. `between` runs after the database and before the log.
fn copy_database(from: &Path, to: &Path, mut between: impl FnMut()) -> Result<(), BackupError> {
    const ATTEMPTS: u32 = 6;
    for attempt in 0..ATTEMPTS {
        std::thread::sleep(Duration::from_millis(30) * attempt);
        let before = CopyStamp::of(from)?;
        // Content only: a read-only attribute on the original must not carry over.
        io::copy(&mut File::open(from)?, &mut File::create(to)?)?;
        between();
        // Also empties the one of an earlier attempt: an empty log is no log.
        let mut log = File::create(with_suffix(to, "-wal"))?;
        if let Some(mut from_log) = open_if_exists(&with_suffix(from, "-wal"))? {
            io::copy(&mut from_log, &mut log)?;
        }
        if CopyStamp::of(from)? == before {
            return Ok(());
        }
    }
    Err(BackupError::Busy)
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
        other => other.into(),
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
    /// Left out: a known host whose hashed name nobody can tell, while the vault has such a record with another key,
    /// of the same type or not. Both could name the same host, which would then be trusted with either key. Two such
    /// records of the file are both restored: they were trusted side by side where they come from.
    pub skipped: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rows {
    pub groups: Counts,
    pub hosts: Counts,
    pub keys: Counts,
    pub known_hosts: Counts,
    pub forwards: Counts,
}

/// Exactly what a restore will write, worked out against the vault as it was; [`apply`] refuses it once the vault has
/// changed.
pub struct Plan {
    pub rows: Rows,
    /// Forwards added with their automatic start turned off, because another one already starts on that port.
    pub auto_start_off: usize,
    vault_version: u64,
    remote_changes: u64,
    mode: Mode,
    deletes: Vec<String>,
    puts: Vec<Item>,
}

/// What [`replace_all`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    pub done: Done,
    /// The file holding the content before the replace: the backup path, or a file next to it when that one could not
    /// be renamed into place ([`finish_replace`] will). `None` when the vault already was what the backup holds.
    pub previous: Option<PathBuf>,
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
/// two keys would make it trusted with either. In a vault that syncs or ever did, added items get new ids: an id of the
/// file may belong to an item another device changed or deleted, which this one has not heard of yet.
///
/// Takes up to seconds with thousands of hosts and hashed known hosts: call off the UI thread.
pub fn plan(vault: &UnlockedVault, payload: &Payload, mode: Mode) -> Plan {
    let mut planner = Planner::new(vault, payload, mode);
    match mode {
        Mode::Merge => planner.merge(),
        Mode::Replace => planner.replace(),
    }
    planner.plan
}

/// Carries out a [`Mode::Merge`] plan in one transaction. When the database holds changes `vault` has not heard of, by
/// sync or another program, nothing is written, `vault` takes them in, and the error is [`BackupError::Stale`].
pub fn apply(vault: &mut UnlockedVault, plan: Plan) -> Result<Done, BackupError> {
    if plan.mode == Mode::Replace {
        return Err(BackupError::PreviousNotSaved);
    }
    let done = plan.rows.done();
    let applied = write_plan(vault, plan, None, |_| true);
    if matches!(applied, Err(BackupError::Stale)) {
        // Best effort: without it the next plan is refused as well.
        let _ = take_in_changes(vault);
    }
    applied.map(|()| done)
}

/// Writes `plan`, and `meta` with it, unless the vault is no longer what the plan was made for or `check` refuses the
/// present value of that `meta` key.
fn write_plan(
    vault: &mut UnlockedVault,
    plan: Plan,
    meta: Option<(&str, &str)>,
    check: impl FnOnce(Option<&str>) -> bool,
) -> Result<(), BackupError> {
    if plan.vault_version != vault.version {
        return Err(BackupError::Stale);
    }
    vault.write_batch(&plan.deletes, plan.puts, |vault, rows| {
        let store = &vault.store;
        let unchanged = |stored: &[RawRow], held: Option<&str>| {
            store.remote_changes() == plan.remote_changes && vault.outdated(stored).is_empty() && check(held)
        };
        match store.put_rows_if(rows, meta, unchanged).map_err(VaultError::Store)? {
            true => Ok(()),
            false => Err(BackupError::Stale),
        }
    })
}

/// Reads again what sync or another program changed in the database behind the open vault.
fn take_in_changes(vault: &mut UnlockedVault) -> Result<(), BackupError> {
    let outdated = vault.outdated(&vault.store.rows().map_err(VaultError::Store)?);
    Ok(vault.reload(&outdated)?)
}

impl Rows {
    fn done(&self) -> Done {
        let mut done = Done { added: 0, copies: 0, already: 0 };
        for row in [self.groups, self.hosts, self.keys, self.known_hosts, self.forwards] {
            done.added += row.new;
            done.copies += row.copies;
            done.already += row.already;
        }
        done
    }
}

/// `meta` key of the last replace: a step, and the id in the name of the file holding the content before it.
const META_REPLACE: &str = "replace";
/// The previous content is being saved; the vault still has it.
const STEP_SAVING: &str = "saving";
/// Stored in the same transaction as the new content.
const STEP_REPLACED: &str = "replaced";
/// `meta` key that only exists to be written, with a value never used before.
const META_REPLACE_FLUSH: &str = "replace_flush";
/// `meta` key of the id of a replace, and the number under which it keeps the backup that was there before it.
const META_REPLACE_KEPT: &str = "replace_kept";

/// Makes the backup's items the vault's content, in one transaction, after saving the vault as it is now; that copy
/// then moves to `backup_path`. A backup already there is never deleted: it moves on to a free `<backup_path>.<n>`, as
/// it may be the only copy of a vault. Password, account, sync settings and items of kinds this build does not know
/// stay as they are. After an error the vault and the file at `backup_path` are as they were. When the vault already
/// holds exactly the backup's items, neither is touched.
///
/// What sync or another program stores meanwhile is replaced and saved too; [`BackupError::Busy`] when that does not
/// stop, or while another running copy of the app replaces the content of the same vault.
///
/// The app can be killed at any point: [`finish_replace`] settles what is left. Always pass the same `backup_path` for
/// one vault. Takes as long as copying the database does: call off the UI thread.
pub fn replace_all(vault: &mut UnlockedVault, payload: Payload, backup_path: &Path) -> Result<Replaced, BackupError> {
    const ATTEMPTS: u32 = 4;
    let _lock = lock_replace(&vault.store)?;
    settle_replace(&vault.store, backup_path)?;
    for _ in 0..ATTEMPTS {
        take_in_changes(vault)?;
        let plan = plan(vault, &payload, Mode::Replace);
        let done = plan.rows.done();
        if plan.deletes.is_empty() && plan.puts.is_empty() {
            return Ok(Replaced { done, previous: None });
        }
        check_replaceable(backup_path)?;
        let replaced = save_previous(&vault.store, backup_path).and_then(|id| {
            commit_replace(vault, plan, backup_path, &id)?;
            Ok(id)
        });
        match replaced {
            Ok(id) => return Ok(Replaced { done, previous: Some(put_in_place(&vault.store, backup_path, &id)) }),
            // The next attempt saves under another id, so nothing of this one may be left.
            Err(BackupError::Stale) => settle_replace(&vault.store, backup_path)?,
            Err(e) => {
                // Best effort: what fails here is left for the next start.
                let _ = settle_replace(&vault.store, backup_path);
                return Err(e);
            }
        }
    }
    Err(BackupError::Busy)
}

/// Settles a [`replace_all`] that was cut short. If the vault was replaced, its previous content moves to
/// `backup_path`, and an earlier backup from there to a free `<backup_path>.<n>`; if not, the copy made of that
/// content is deleted and the file at `backup_path` stays. Needs no password and
/// does nothing when there is nothing to settle. Call when the app starts, with the vault's database open and before
/// anything reads, moves or replaces it or the backup file. After an error, everything is still there for another try.
/// [`BackupError::Busy`] means that another running copy of the app is in the middle of a replace, and settles it.
pub fn finish_replace(store: &Store, backup_path: &Path) -> Result<(), BackupError> {
    if unsettled(store, backup_path)?.is_none() {
        return Ok(());
    }
    let _lock = lock_replace(store)?;
    settle_replace(store, backup_path)
}

/// Keeps every other handle on this database, in this process or another, out of a replace until the file is dropped.
/// The system lets go of it when the process ends, in whatever way. The file itself stays: once deleted, two programs
/// could each lock a file of that name.
fn lock_replace(store: &Store) -> Result<File, BackupError> {
    let path = with_suffix(&store.path().map_err(VaultError::Store)?, ".lock");
    let file = OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(BackupError::Busy),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// The step the last replace reached and its id, while the file it saved the previous content to is there.
fn unsettled(store: &Store, backup_path: &Path) -> Result<Option<(String, String)>, BackupError> {
    let Some(state) = store.meta(META_REPLACE).map_err(VaultError::Store)? else { return Ok(None) };
    let Some((step, id)) = state.split_once(' ') else { return Ok(None) };
    Ok(saved_path(backup_path, id).try_exists()?.then(|| (step.to_owned(), id.to_owned())))
}

/// [`finish_replace`] for the holder of the lock.
fn settle_replace(store: &Store, backup_path: &Path) -> Result<(), BackupError> {
    if unsettled(store, backup_path)?.is_none() {
        return Ok(());
    }
    // The step may not be on disk yet, and a commit that reported an error may be in the log all the same. A new write
    // takes the place of such a commit and flushes the step with it: no power loss can then turn the answer around
    // after one of the two files is gone.
    let unused = uuid::Uuid::new_v4().to_string();
    store.set_meta_flushed(META_REPLACE_FLUSH, &unused).map_err(VaultError::Store)?;
    let Some((step, id)) = unsettled(store, backup_path)? else { return Ok(()) };
    let saved = saved_path(backup_path, &id);
    match step.as_str() {
        STEP_REPLACED => {
            check_replaceable(backup_path)?;
            if db_files_exist(backup_path) {
                let kept = place_for_earlier(store, backup_path, &id)?;
                move_db(backup_path, &kept).map_err(|e| naming(backup_path, e))?;
                // On disk before its name is taken.
                flush_dir_of(backup_path)?;
            }
            fs::rename(&saved, backup_path).map_err(|e| naming(backup_path, e))?;
        }
        STEP_SAVING => {
            // SQLite leaves one when it is killed while it writes the copy. First, as the copy is what is looked for.
            match fs::remove_file(with_suffix(&saved, "-journal")) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => fs::remove_file(&saved)?,
            }
        }
        _ => return Ok(()),
    }
    flush_dir_of(backup_path)?;
    Ok(())
}

/// Where the earlier backup goes to make room in the replace `id`. The number is noted before the first file moves: a
/// kill can part a database from its log, and the next try has to bring the rest to the same place.
fn place_for_earlier(store: &Store, backup_path: &Path, id: &str) -> Result<PathBuf, BackupError> {
    let noted = store.meta(META_REPLACE_KEPT).map_err(VaultError::Store)?;
    if let Some((of, n)) = noted.as_deref().and_then(|noted| noted.split_once(' '))
        && of == id
    {
        let kept = saved_path(backup_path, n);
        // Someone else's file in the way is not overwritten.
        let taken = |suffix: &str| with_suffix(backup_path, suffix).exists() && with_suffix(&kept, suffix).exists();
        if !DB_FILE_SUFFIXES.iter().any(|suffix| taken(suffix)) {
            return Ok(kept);
        }
    }
    let (n, kept) = free_numbered(backup_path);
    store.set_meta_flushed(META_REPLACE_KEPT, &format!("{id} {n}")).map_err(VaultError::Store)?;
    Ok(kept)
}

/// Moves the previous content of a vault just replaced to `backup_path`, and returns the file that holds it. The vault
/// is replaced and that content safe, so an error is not one of the replace: the rest is left for the next start.
fn put_in_place(store: &Store, backup_path: &Path, id: &str) -> PathBuf {
    let saved = saved_path(backup_path, id);
    match settle_replace(store, backup_path) {
        // Not after every error: the file is renamed before the folder is flushed.
        Err(_) if saved.try_exists().unwrap_or(true) => saved,
        _ => backup_path.to_owned(),
    }
}

fn saved_path(backup_path: &Path, id: &str) -> PathBuf {
    with_suffix(backup_path, &format!(".{id}"))
}

/// Fails when a file at `path` could not make room, before anything depends on it.
fn check_replaceable(path: &Path) -> io::Result<()> {
    let checked = match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => {
            Err(io::Error::new(io::ErrorKind::IsADirectory, "a folder is in the place of the backup file"))
        }

        // Onto itself: changes nothing, and Windows refuses it while another program has the file open.
        Ok(_) => fs::rename(path, path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    checked.map_err(|e| naming(path, e))
}


/// `e` with the file the user has to look at.
fn naming(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Copies the open database, complete and on disk, to a file of its own next to `backup_path`. Returns its id.
fn save_previous(store: &Store, backup_path: &Path) -> Result<String, BackupError> {
    let id = uuid::Uuid::new_v4().to_string();
    // Noted before the file exists, so that one cut short is recognised.
    store.set_meta_flushed(META_REPLACE, &format!("{STEP_SAVING} {id}")).map_err(VaultError::Store)?;
    let saved = saved_path(backup_path, &id);
    store.snapshot_to(&saved).map_err(VaultError::Store)?;
    OpenOptions::new().write(true).open(&saved)?.sync_all()?;
    flush_dir_of(backup_path)?;
    Ok(id)
}

/// Writes the new content and the note that it is there, in one transaction that no power loss undoes. Refused as
/// [`BackupError::Stale`] unless the copy saved as `id` is there and holds everything this overwrites.
fn commit_replace(vault: &mut UnlockedVault, plan: Plan, backup_path: &Path, id: &str) -> Result<(), BackupError> {
    let (saving, replaced) = (format!("{STEP_SAVING} {id}"), format!("{STEP_REPLACED} {id}"));
    let saved = saved_path(backup_path, id);
    write_plan(vault, plan, Some((META_REPLACE, &replaced)), |step| step == Some(&saving) && saved.exists())
}

/// Puts the names in the folder of `path` on disk. Windows keeps a journal of them and cannot flush a folder.
fn flush_dir_of(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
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

/// A forward with its host resolved and its bind address from [`plain_bind`].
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

impl ForwardForm {
    /// Whether both would listen on one port of one machine.
    fn collides(&self, other: &ForwardForm) -> bool {
        let (a, b) = (&self.forward, &other.forward);
        let same_machine = match (a.kind == ForwardKind::Remote, b.kind == ForwardKind::Remote) {
            (false, false) => true,
            (true, true) => match (&self.host, &other.host) {
                (Some(HostRef::Host(a)), Some(HostRef::Host(b))) => a.host.address.eq_ignore_ascii_case(&b.host.address),
                (a, b) => a == b,
            },
            _ => false,
        };
        same_machine && a.bind_port == b.bind_port && binds_overlap(&a.bind_addr, &b.bind_addr)
    }

    fn without_auto_start(&self) -> ForwardForm {
        ForwardForm { forward: Forward { auto_start: false, ..self.forward.clone() }, host: self.host.clone() }
    }
}

/// The address a forward listens on, written the one way all its spellings share.
fn plain_bind(bind: &str) -> String {
    let bind = bind.trim();
    let bind = if bind.is_empty() { DEFAULT_BIND } else { bind };
    let bind = bind.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    bind.parse::<IpAddr>().map_or(bind, |ip| ip.to_string())
}

/// Whether listening on `a` and on `b`, both from [`plain_bind`], can answer for the same address.
fn binds_overlap(a: &str, b: &str) -> bool {
    let everywhere = |bind: &str| bind == "*" || bind.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified());
    // `localhost` can stand for any loopback address.
    let by_name = (a == "localhost" || b == "localhost") && is_loopback(a) && is_loopback(b);
    a == b || by_name || everywhere(a) || everywhere(b)
}

enum Verdict {
    /// Known hosts only, see [`Counts::skipped`].
    Skip,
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

/// Tells which names hashed known-host records hide. Each salt is decoded once, not once per name.
struct Unhasher {
    /// Every name a record could hide, as OpenSSH hashes it.
    candidates: BTreeSet<String>,
}

impl Unhasher {

    /// The candidates `hashed` (`|1|salt|hash`) hides; `None` when it is malformed, so that it matches no host at all.
    fn names(&self, hashed: &str) -> Option<Vec<&String>> {
        let (salt, hash) = hashed.strip_prefix("|1|")?.split_once('|')?;
        let (salt, hash) = (base64_decode(salt)?, base64_decode(hash)?);
        let keyed = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&salt).ok()?;
        let hides = |name: &&String| {
            let mut mac = keyed.clone();
            mac.update(name.as_bytes());
            mac.verify_slice(&hash).is_ok()
        };
        Some(self.candidates.iter().filter(hides).collect())
    }
}

/// A known host by every name it is known to answer to: its own, and for a hashed one those it hides.
struct KnownNames {
    names: Vec<String>,
    /// Hashed, and none of the names it could hide is known here.
    unresolved: bool,
}

impl KnownNames {
    fn of(record: &KnownHost, unhasher: &Unhasher) -> KnownNames {
        if !record.hashed {
            return KnownNames { names: vec![record.host_port.to_ascii_lowercase()], unresolved: false };
        }
        let hidden = unhasher.names(&record.host_port);
        let unresolved = hidden.as_ref().is_some_and(Vec::is_empty);
        let mut names = vec![record.host_port.clone()];
        names.extend(hidden.into_iter().flatten().cloned());
        KnownNames { names, unresolved }
    }
}

fn host_key_of(record: &KnownHost) -> String {
    fingerprint_of_line(&record.public_key).unwrap_or_else(|| record.fingerprint.clone())
}

/// Whether `vault` syncs with a server or ever did. When in doubt, it does.
fn has_synced(vault: &UnlockedVault) -> bool {
    let names_server = match vault.get(VAULT_ITEM_ID) {
        Ok(Some(Item { data: ItemData::Settings(s), .. })) => s.sync.is_some(),
        Ok(None) => false,
        _ => true,
    };
    let store = &vault.store;
    names_server
        || vault.slots.contains_key(ACCOUNT_SECRET_ID)
        || !matches!(store.last_pulled_rev(), Ok(0))
        || !matches!(store.pending_vault(), Ok(None))
        // A clean row was pushed once, or came from the server.
        || !matches!(store.vault_row(), Ok(Some(row)) if row.dirty)
        || !matches!(store.rows(), Ok(rows) if rows.iter().all(|r| r.dirty && r.rev == 0))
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
    /// Ids of the file are not kept: see [`plan`].
    new_ids: bool,
    placed: Placed,
    plan: Plan,
}

impl<'a> Planner<'a> {
    fn new(vault: &'a UnlockedVault, payload: &'a Payload, mode: Mode) -> Planner<'a> {
        Planner {
            vault,
            payload,
            // Fixed ids, reserved also before anything is stored under them.
            taken: HashSet::from([VAULT_ITEM_ID.to_owned(), ACCOUNT_SECRET_ID.to_owned()]),
            new_ids: mode == Mode::Merge && has_synced(vault),
            placed: Placed::default(),
            plan: Plan {
                rows: Rows::default(),
                auto_start_off: 0,
                vault_version: vault.version,
                remote_changes: vault.store.remote_changes(),
                mode,
                deletes: Vec::new(),
                puts: Vec::new(),
            },
        }
    }

    /// The id an added item gets: `id` in a vault that never synced and never used it, deleted items included; else a
    /// new one.
    fn free_id(&mut self, id: &str) -> String {
        let usable = !self.new_ids && !id.is_empty() && !id.contains('\0') && !self.vault.slots.contains_key(id);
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

    /// The id an item is written under: its own, whatever the vault used it for, so that replacing twice with the same
    /// backup changes nothing the second time. When something a replace leaves alone has it, a name derived from it.
    fn replacing_id(&mut self, id: &str) -> String {
        const MAX_TRIES: usize = 100;
        if !id.is_empty() && !id.contains('\0') {
            for n in 1..=MAX_TRIES {
                let candidate = if n == 1 { id.to_owned() } else { format!("{id}-{n}") };
                let stays = match self.vault.get(&candidate) {
                    Ok(Some(item)) => !is_domain(&item.data),
                    Ok(None) => false,
                    Err(_) => true,
                };
                if !stays && self.taken.insert(candidate.clone()) {
                    return candidate;
                }
            }
        }
        uuid::Uuid::new_v4().to_string()
    }

    fn replace(&mut self) {
        fn count(planner: &mut Planner<'_>, items: Vec<(String, ItemData)>) -> Counts {
            let (in_file, before) = (items.len(), planner.plan.puts.len());
            for (id, data) in items {
                planner.put(id, data);
            }
            let new = planner.plan.puts.len() - before;
            Counts { in_file, new, already: in_file - new, ..Counts::default() }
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
                let id = planner.replacing_id(&entry.id);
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
        // A vault that never held an item is new, whatever it already knows about its account and server.
        if self.vault.slots.keys().all(|id| id == VAULT_ITEM_ID || id == ACCOUNT_SECRET_ID) {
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
                Verdict::New | Verdict::Skip => item,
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
            forward: Forward { host_id: None, bind_addr: plain_bind(&forward.bind_addr), ..forward.clone() },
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
        // Every forward that starts by itself: the vault's, then those added here. Without a host none can.
        let mut listening: Vec<ForwardForm> =
            vault_forwards.iter().filter(|(_, f)| f.forward.auto_start && f.host.is_some()).map(|(_, f)| f.clone()).collect();
        let mut settled = Vec::new();
        for entry in &self.payload.forwards {
            let host = entry.data.host_id.as_deref().and_then(|id| match file_hosts.get(id) {
                Some(form) => Some(HostRef::Host(Box::new(form.clone()))),
                None => vault_host(id),
            });
            let item = form(&entry.data, host);
            let mut as_copy = item.clone();
            as_copy.forward.label = copy_label(&entry.data.label);
            let mut verdict = compare(&entry.id, &item, &as_copy, &vault_forwards, |v| v.same_rule(&item));
            let mut auto_start = item.forward.auto_start;
            if auto_start && !matches!(verdict, Verdict::Already(_)) {
                // An earlier restore may have added it with its automatic start off. The reason can be gone.
                let (off, copy_off) = (item.without_auto_start(), as_copy.without_auto_start());
                if let Verdict::Already(id) = compare(&entry.id, &off, &copy_off, &vault_forwards, |_| false) {
                    verdict = Verdict::Already(id);
                } else if listening.iter().any(|other| other.collides(&item)) {
                    auto_start = false;
                } else if item.host.is_some() {
                    listening.push(item);
                }
            }
            settled.push((verdict, auto_start));
        }
        for (entry, (verdict, auto_start)) in self.payload.forwards.iter().zip(settled) {
            self.plan.auto_start_off += usize::from(entry.data.auto_start && !auto_start);
            let forward = Forward { auto_start, ..entry.data.clone() };
            let copy = Forward { label: copy_label(&forward.label), ..forward.clone() };
            let item = ItemData::Forward(forward);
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
        let unhasher = Unhasher { candidates };

        let mut named = HashSet::new();
        // The keys of the vault's unresolved records, of every type: a host is trusted with any key stored for it.
        let mut unresolved = HashSet::new();
        for record in &trusted {
            let known = KnownNames::of(record, &unhasher);
            if known.unresolved {
                unresolved.insert(host_key_of(record));
            }
            named.extend(known.names);
        }
        for entry in &self.payload.known_hosts {
            let known = KnownNames::of(&entry.data, &unhasher);
            let clashes = || {
                let key = host_key_of(&entry.data);
                unresolved.iter().any(|k| *k != key)
            };
            let verdict = if known.names.iter().any(|name| named.contains(name)) {
                Verdict::Already(String::new())
            } else if known.unresolved && clashes() {
                Verdict::Skip
            } else {
                Verdict::New
            };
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
            Verdict::Skip => {
                row.skipped += 1;
                return String::new();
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

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "pw";

    fn params() -> KdfParams {
        KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
    }

    fn host(label: &str) -> Item {
        Item { id: format!("id-{label}"), data: ItemData::Host(Host { label: label.into(), ..Host::default() }) }
    }

    fn vault_at(path: &Path, labels: &[&str]) -> UnlockedVault {
        let mut vault = Vault::create(Store::open(path).unwrap(), PW, params()).unwrap();
        for label in labels {
            vault.put(host(label)).unwrap();
        }
        vault
    }

    fn labels(file: &Path) -> Vec<String> {
        let (payload, skipped) = open_vault_file(file, PW).unwrap();
        assert_eq!(skipped, 0);
        payload.hosts.into_iter().map(|h| h.data.label).collect()
    }

    /// A vault holding "current", next to a backup file holding "earlier", and a backup with "restored" to replace with.
    struct Scene {
        dir: tempfile::TempDir,
        db: PathBuf,
        bak: PathBuf,
        payload: Payload,
    }

    impl Scene {
        fn new() -> (Scene, UnlockedVault) {
            let dir = tempfile::tempdir().unwrap();
            let (db, bak) = (db_path(dir.path()), dir.path().join("altor.db.bak"));
            drop(vault_at(&bak, &["earlier"]));
            let vault = vault_at(&db, &["current"]);
            let entry = Entry { id: "id-restored".into(), data: Host { label: "restored".into(), ..Host::default() } };
            (Scene { dir, db, bak, payload: Payload { hosts: vec![entry], ..Payload::default() } }, vault)
        }

        /// Without the companions of the database: its log, and the lock that stays.
        fn files(&self) -> Vec<String> {
            let names = fs::read_dir(self.dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<_> = names.filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm") && n != "altor.db.lock").collect();
            names.sort();
            names
        }

        /// Where the earlier backup goes when it makes room.
        fn kept(&self) -> PathBuf {
            with_suffix(&self.bak, ".1")
        }

        /// What the next start does.
        fn restart(&self) -> Result<(), BackupError> {
            finish_replace(&Store::open(&self.db).unwrap(), &self.bak)
        }
    }

    #[test]
    fn a_replace_killed_before_the_vault_changed_leaves_the_earlier_backup() {
        for cut_short in [false, true] {
            let (scene, vault) = Scene::new();
            let id = save_previous(&vault.store, &scene.bak).unwrap();
            drop(vault);
            if cut_short {
                let saved = OpenOptions::new().write(true).open(saved_path(&scene.bak, &id)).unwrap();
                saved.set_len(100).unwrap();
                fs::write(with_suffix(&saved_path(&scene.bak, &id), "-journal"), b"").unwrap();
            }
            scene.restart().unwrap();
            assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec!["current".into()], vec!["earlier".into()]));
            assert_eq!(scene.files(), ["altor.db", "altor.db.bak"]);
        }
    }

    #[test]
    fn a_replace_killed_after_the_vault_changed_still_puts_the_previous_content_in_the_backup() {
        for next_is_a_replace in [false, true] {
            let (scene, mut vault) = Scene::new();
            let id = save_previous(&vault.store, &scene.bak).unwrap();
            let replace = plan(&vault, &scene.payload, Mode::Replace);
            commit_replace(&mut vault, replace, &scene.bak, &id).unwrap();
            drop(vault);
            assert_eq!(labels(&scene.bak), ["earlier"]);
            if next_is_a_replace {
                // With the same backup, as someone would who saw the app die: there is nothing left to write.
                let mut vault = Vault::unlock(Store::open(&scene.db).unwrap(), PW).unwrap();
                assert_eq!(replace_all(&mut vault, scene.payload.clone(), &scene.bak).unwrap().previous, None);
            } else {
                scene.restart().unwrap();
            }
            assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec!["restored".into()], vec!["current".into()]));
            assert_eq!(labels(&scene.kept()), ["earlier"]);
            assert_eq!(scene.files(), ["altor.db", "altor.db.bak", "altor.db.bak.1"]);
        }
    }

    #[test]
    fn a_kill_while_the_earlier_backup_makes_room_loses_no_file() {
        // The files that had moved by then, in any order the disk may have kept.
        let moved: [&[&str]; 7] =
            [&[], &[""], &["-wal"], &["-journal"], &["", "-wal"], &["-wal", "-journal"], &["", "-wal", "-journal"]];
        for moved in moved {
            let (scene, mut vault) = Scene::new();
            // The earlier backup has its content in the log only.
            let other = tempfile::tempdir().unwrap();
            let open = vault_at(&db_path(other.path()), &["earlier"]);
            for suffix in ["", "-wal"] {
                fs::copy(with_suffix(&db_path(other.path()), suffix), with_suffix(&scene.bak, suffix)).unwrap();
            }
            drop(open);
            fs::write(with_suffix(&scene.bak, "-journal"), b"").unwrap();
            // A log nobody claims has the first number.
            fs::write(with_suffix(&scene.kept(), "-wal"), b"stray").unwrap();
            let kept = with_suffix(&scene.bak, ".2");

            let id = save_previous(&vault.store, &scene.bak).unwrap();
            commit(&mut vault, &scene, &id).unwrap();
            assert_eq!(place_for_earlier(&vault.store, &scene.bak, &id).unwrap(), kept);
            for suffix in moved {
                fs::rename(with_suffix(&scene.bak, suffix), with_suffix(&kept, suffix)).unwrap();
            }
            drop(vault);
            for _ in 0..2 {
                scene.restart().unwrap();
                let files = [&scene.db, &scene.bak, &kept].map(|file| labels(file));
                assert_eq!(files, [["restored"], ["current"], ["earlier"]], "{moved:?}");
                assert_eq!(scene.files(), ["altor.db", "altor.db.bak", "altor.db.bak.2", "altor.db.bak.2-journal"]);
                assert!(!with_suffix(&scene.bak, "-wal").exists());
            }
        }
    }

    #[test]
    fn the_previous_content_waits_in_its_own_file_until_the_backup_can_be_replaced() {
        let (scene, mut vault) = Scene::new();
        let id = save_previous(&vault.store, &scene.bak).unwrap();
        let replace = plan(&vault, &scene.payload, Mode::Replace);
        commit_replace(&mut vault, replace, &scene.bak, &id).unwrap();
        drop(vault);
        fs::remove_file(&scene.bak).unwrap();
        fs::create_dir(&scene.bak).unwrap();
        fs::write(scene.bak.join("keep"), b"").unwrap();
        assert!(scene.restart().is_err());
        assert_eq!(labels(&saved_path(&scene.bak, &id)), ["current"]);

        fs::remove_dir_all(&scene.bak).unwrap();
        scene.restart().unwrap();
        assert_eq!(labels(&scene.bak), ["current"]);
    }

    #[cfg(windows)]
    #[allow(clippy::permissions_set_readonly_false)]
    fn set_read_only(path: &Path, on: bool) {
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(on);
        fs::set_permissions(path, permissions).unwrap();
    }

    /// Windows refuses to replace a read-only file, but not to rename it.
    #[cfg(windows)]
    #[test]
    fn a_write_protected_backup_file_makes_room_like_any_other() {
        let (scene, mut vault) = Scene::new();
        set_read_only(&scene.bak, true);
        let replaced = replace_all(&mut vault, scene.payload.clone(), &scene.bak).unwrap();
        assert_eq!(replaced.previous.as_ref(), Some(&scene.bak));
        assert_eq!((labels(&scene.bak), labels(&scene.kept())), (vec!["current".into()], vec!["earlier".into()]));
        assert!(fs::metadata(scene.kept()).unwrap().permissions().readonly());
        set_read_only(&scene.kept(), false);
    }
    /// Not a test by itself: the other process of the test below.
    #[test]
    fn a_vault_opened_and_closed_in_a_process_of_its_own() {
        if let Some(dir) = std::env::var_os(CHILD_DIR).map(PathBuf::from) {
            Store::open(&db_path(&dir)).unwrap().rows().unwrap();
        }
    }

    /// On macOS and Linux a program that closes any handle on a file loses all its locks on it. Another one then takes
    /// itself for the last user of the database and deletes the log.
    #[test]
    fn reading_the_open_vault_as_a_file_does_not_let_go_of_it() {
        let (scene, vault) = Scene::new();
        assert_eq!(labels(&scene.db), ["current"]);
        let other = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "backup::tests::a_vault_opened_and_closed_in_a_process_of_its_own"])
            .env(CHILD_DIR, scene.dir.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(other.success());
        assert!(with_suffix(&scene.db, "-wal").exists());
        drop(vault);
    }

    #[cfg(unix)]
    #[test]
    fn the_previous_content_is_named_where_it_is_when_only_flushing_the_folder_failed() {
        use std::os::unix::fs::PermissionsExt;
        let (scene, mut vault) = Scene::new();
        let id = save_previous(&vault.store, &scene.bak).unwrap();
        commit(&mut vault, &scene, &id).unwrap();
        // Files can be renamed in a folder that cannot be opened.
        let allow = |mode| fs::set_permissions(scene.dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        allow(0o300);
        // Root opens it all the same.
        let fails = flush_dir_of(&scene.bak).is_err();
        let previous = put_in_place(&vault.store, &scene.bak, &id);
        allow(0o700);
        assert!(!fails || !saved_path(&scene.bak, &id).exists());
        assert_eq!(previous, scene.bak);
        assert_eq!(labels(&previous), ["current"]);
    }

    /// Everything written so far moves into the database, and the log starts over with the next write.
    fn start_log_over(vault: &mut UnlockedVault, db: &Path, round: usize) {
        let puts = (0..20).map(|n| host(&format!("{round}-{n}"))).collect();
        vault.apply_batch(&[], puts).unwrap();
        let sql = rusqlite::Connection::open(db).unwrap();
        sql.query_row("PRAGMA wal_checkpoint(RESTART)", [], |_| Ok(())).unwrap();
        vault.put(host(&format!("last-{round}"))).unwrap();
    }

    #[test]
    fn a_vault_file_that_changes_while_it_is_copied_is_copied_again() {
        let dir = tempfile::tempdir().unwrap();
        let (db, copy) = (db_path(dir.path()), dir.path().join("copy.db"));
        let mut vault = vault_at(&db, &["first"]);
        let mut round = 0;
        copy_database(&db, &copy, || {
            round += 1;
            if round == 1 {
                start_log_over(&mut vault, &db, round);
            }
        })
        .unwrap();
        assert_eq!(labels(&copy).len(), 22);
    }

    #[test]
    fn a_vault_file_that_never_stops_changing_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (db, copy) = (db_path(dir.path()), dir.path().join("copy.db"));
        let mut vault = vault_at(&db, &["first"]);
        let mut round = 0;
        let copied = copy_database(&db, &copy, || {
            round += 1;
            start_log_over(&mut vault, &db, round);
        });
        assert!(matches!(copied, Err(BackupError::Busy)));
    }

    fn commit(vault: &mut UnlockedVault, scene: &Scene, id: &str) -> Result<(), BackupError> {
        let replace = plan(vault, &scene.payload, Mode::Replace);
        commit_replace(vault, replace, &scene.bak, id)
    }

    /// `item` as another device or program with the same vault would store it.
    fn written_elsewhere(vault: &UnlockedVault, item: Item) -> RawRow {
        let dir = tempfile::tempdir().unwrap();
        let db = db_path(dir.path());
        vault.store.snapshot_to(&db).unwrap();
        let mut other = Vault::unlock(Store::open(&db).unwrap(), PW).unwrap();
        let id = item.id.clone();
        other.put(item).unwrap();
        RawRow { rev: 7, dirty: false, ..other.store.row(&id).unwrap().unwrap() }
    }

    /// The commit reaches the log, but flushing it fails: the program is told the vault was not replaced, while a start
    /// after a kill would read from the log that it was.
    #[test]
    fn the_previous_content_survives_a_commit_that_failed_only_after_it_was_written() {
        let (scene, vault) = Scene::new();
        let id = save_previous(&vault.store, &scene.bak).unwrap();
        let log = |db: &Path| with_suffix(db, "-wal");
        let copy = |to: &Path| {
            fs::copy(&scene.db, to).unwrap();
            fs::copy(log(&scene.db), log(to)).unwrap();
        };
        let dir = tempfile::tempdir().unwrap();
        let (twin, after_kill) = (db_path(dir.path()), dir.path().join("after-kill.db"));
        copy(&twin);
        let mut twin_vault = Vault::unlock(Store::open(&twin).unwrap(), PW).unwrap();
        commit(&mut twin_vault, &scene, &id).unwrap();
        let (before, written) = (fs::read(log(&scene.db)).unwrap(), fs::read(log(&twin)).unwrap());
        assert!(written.starts_with(&before) && written.len() > before.len());
        OpenOptions::new().append(true).open(log(&scene.db)).unwrap().write_all(&written[before.len()..]).unwrap();

        finish_replace(&vault.store, &scene.bak).unwrap();
        copy(&after_kill);
        assert_eq!((labels(&after_kill), labels(&scene.bak)), (vec!["current".into()], vec!["earlier".into()]));
    }

    /// Only a write is flushed: storing what is there already would leave the answer in memory, where a power loss
    /// takes it back after the file is gone.
    #[test]
    fn whether_the_vault_was_replaced_is_written_again_before_a_file_goes() {
        for replaced in [false, true] {
            let (scene, mut vault) = Scene::new();
            let id = save_previous(&vault.store, &scene.bak).unwrap();
            if replaced {
                commit(&mut vault, &scene, &id).unwrap();
            }
            let log = || fs::read(with_suffix(&scene.db, "-wal")).unwrap();
            let before = log();
            finish_replace(&vault.store, &scene.bak).unwrap();
            assert!(log() != before, "replaced: {replaced}");
        }
    }

    const CHILD_DIR: &str = "ALTOR_TEST_REPLACE_IN";

    /// Not a test by itself: the other process of the test below.
    #[test]
    fn a_replace_in_a_process_of_its_own() {
        let Some(dir) = std::env::var_os(CHILD_DIR).map(PathBuf::from) else { return };
        let mut vault = Vault::unlock(Store::open(&db_path(&dir)).unwrap(), PW).unwrap();
        let entry = Entry { id: "id-restored".into(), data: Host { label: "restored".into(), ..Host::default() } };
        replace_all(&mut vault, Payload { hosts: vec![entry], ..Payload::default() }, &dir.join("altor.db.bak")).unwrap();
    }

    #[test]
    fn a_second_copy_of_the_app_leaves_a_running_replace_alone_and_settles_a_killed_one() {
        for killed in [false, true] {
            let (scene, mut vault) = Scene::new();
            // Keeps the other process busy for a while between saving the previous content and having replaced it.
            let sql = rusqlite::Connection::open(&scene.db).unwrap();
            sql.execute_batch(
                "CREATE TRIGGER slow BEFORE INSERT ON items BEGIN SELECT COUNT(*) FROM \
                 (WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 4000000) SELECT x FROM n); END;",
            )
            .unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "backup::tests::a_replace_in_a_process_of_its_own"])
                .env(CHILD_DIR, scene.dir.path())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let saved = || scene.files().into_iter().any(|name| name.starts_with("altor.db.bak."));
            while !saved() {
                assert!(child.try_wait().unwrap().is_none(), "the replace ended before it was looked at");
                std::thread::sleep(Duration::from_millis(1));
            }
            let started = scene.restart();
            let replaced = replace_all(&mut vault, scene.payload.clone(), &scene.bak);
            if killed {
                child.kill().unwrap();
            }
            assert_eq!(child.wait().unwrap().success(), !killed);
            assert!(matches!(started, Err(BackupError::Busy)), "{started:?}");
            assert!(matches!(replaced, Err(BackupError::Busy)), "{replaced:?}");

            scene.restart().unwrap();
            let want = if killed { ["current", "earlier"] } else { ["restored", "current"] };
            assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec![want[0].into()], vec![want[1].into()]));
            let files = ["altor.db", "altor.db.bak", "altor.db.bak.1"];
            assert_eq!(scene.files(), files[..if killed { 2 } else { 3 }]);
        }
    }

    #[test]
    fn a_replace_never_overwrites_an_edit_its_saved_copy_does_not_hold() {
        let (mut scene, mut vault) = Scene::new();
        scene.payload.hosts[0].id = "id-current".into();
        let edited = Item { id: "id-current".into(), data: host("edited elsewhere").data };
        let row = written_elsewhere(&vault, edited);
        let id = save_previous(&vault.store, &scene.bak).unwrap();
        let replace = plan(&vault, &scene.payload, Mode::Replace);
        vault.store.clone().apply_remote(&row).unwrap();
        assert!(commit_replace(&mut vault, replace, &scene.bak, &id).is_err());
        drop(vault);
        scene.restart().unwrap();
        assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec!["edited elsewhere".into()], vec!["earlier".into()]));
    }

    #[test]
    fn a_replace_without_its_saved_copy_does_not_happen() {
        let (scene, mut vault) = Scene::new();
        let id = save_previous(&vault.store, &scene.bak).unwrap();
        fs::remove_file(saved_path(&scene.bak, &id)).unwrap();
        assert!(commit(&mut vault, &scene, &id).is_err());
        drop(vault);
        assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec!["current".into()], vec!["earlier".into()]));
    }

    /// `count` changes by another program, one each time a replace starts to save the previous content.
    fn change_during_replaces(scene: &Scene, vault: &UnlockedVault, count: usize) {
        let sql = rusqlite::Connection::open(&scene.db).unwrap();
        sql.execute_batch("CREATE TABLE queue AS SELECT * FROM items WHERE 0;").unwrap();
        for n in 0..count {
            let r = written_elsewhere(vault, host(&format!("late-{n}")));
            sql.execute(
                "INSERT INTO queue (id, kind, rev, ciphertext, deleted, updated_at, dirty) VALUES (?1, ?2, ?3, ?4, 0, ?5, 0)",
                rusqlite::params![r.id, r.kind, r.rev, r.ciphertext, r.updated_at],
            )
            .unwrap();
        }
        for event in ["INSERT", "UPDATE"] {
            sql.execute_batch(&format!(
                "CREATE TRIGGER on_{event} AFTER {event} ON meta WHEN NEW.key = 'replace' AND NEW.value LIKE 'saving%' BEGIN \
                 INSERT INTO items SELECT * FROM queue WHERE rowid = (SELECT MIN(rowid) FROM queue); \
                 DELETE FROM queue WHERE rowid = (SELECT MIN(rowid) FROM queue); END;"
            ))
            .unwrap();
        }
    }

    #[test]
    fn a_replace_takes_in_what_another_program_stored_meanwhile() {
        let (scene, mut vault) = Scene::new();
        change_during_replaces(&scene, &vault, 1);
        replace_all(&mut vault, scene.payload.clone(), &scene.bak).unwrap();
        assert_eq!(vault.items().count(), 1);
        drop(vault);
        assert_eq!((labels(&scene.db), labels(&scene.bak)), (vec!["restored".into()], vec!["current".into(), "late-0".into()]));
        assert_eq!(scene.files(), ["altor.db", "altor.db.bak", "altor.db.bak.1"]);
    }

    #[test]
    fn a_replace_gives_up_on_a_vault_that_never_stops_changing() {
        let (scene, mut vault) = Scene::new();
        change_during_replaces(&scene, &vault, 50);
        let replaced = replace_all(&mut vault, scene.payload.clone(), &scene.bak);
        assert!(matches!(replaced, Err(BackupError::Busy)), "{replaced:?}");
        drop(vault);
        let now = labels(&scene.db);
        assert!(now.contains(&"current".into()) && !now.contains(&"restored".into()), "{now:?}");
        assert_eq!(labels(&scene.bak), ["earlier"]);
        assert_eq!(scene.files(), ["altor.db", "altor.db.bak"]);
    }
}

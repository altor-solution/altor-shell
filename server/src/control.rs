//! Accounts-mode control database (`control.sqlite`) and the pepper file that keys auth hashes.
//!
//! Everything that has to change together for an account (status, auth hash, vault document)
//! lives in this one file, so a single SQLite transaction covers it. Each account's items live
//! in its own tenant file (see `tenants`).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use altor_proto::{DeviceInfo, DeviceRecord, PreloginResponse, VaultDoc};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::store::hash_token;
use crate::tenants::{TrashEntry, TrashKind};

pub const CONTROL_FILE: &str = "control.sqlite";
pub const PEPPER_FILE: &str = "pepper.key";
pub const SCHEMA_VERSION: &str = "1";
/// Id given to the pepper `init` generates; later rotations add lines with new ids.
pub const FIRST_PEPPER_ID: &str = "p1";
pub const SETUP_CODE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const MAX_LOGIN_LEN: usize = 254;

const ACCOUNT_ID_LEN: usize = 16;
const ACCOUNT_ID_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Session tokens are this prefix plus 32 random bytes (base64url); only their SHA-256 is stored.
pub const SESSION_TOKEN_PREFIX: &str = "alts_";
const MINUTE_MS: i64 = 60 * 1000;
const DAY_MS: i64 = 24 * 60 * MINUTE_MS;
/// A session left unused this long expires; every use pushes the expiry out again.
pub const SESSION_IDLE_MS: i64 = 30 * DAY_MS;
/// No session outlives this, however often it is used.
pub const SESSION_MAX_MS: i64 = 180 * DAY_MS;
/// The sliding expiry is written at most this often per session, not on every request.
const SESSION_TOUCH_MS: i64 = 5 * MINUTE_MS;
/// Failures within one window after which a counter locks, starting at 1 s and doubling.
const LOCK_AFTER_FAILS: i64 = 5;
const ATTEMPT_WINDOW_MS: i64 = 15 * MINUTE_MS;
const MAX_LOCK_MS: i64 = 15 * MINUTE_MS;
/// Failed sign-ins for one login across all networks, per hour, after which every attempt is
/// slowed down. It never locks: anyone could push a known login past it.
const SLOW_LOGIN_AFTER_FAILS: i64 = 100;
const GLOBAL_WINDOW_MS: i64 = 60 * MINUTE_MS;
/// Wrong second-factor codes for one account from any network, per day, after which its TOTP
/// step locks (1 s, doubling, at most 15 minutes): a key holder spreading guesses over many
/// networks gets about a hundred a day instead of thousands. Only someone holding the auth key
/// reaches that step, so nobody else can hold the lock against the owner.
const TOTP_LOCK_AFTER_FAILS: i64 = 10;
const TOTP_WINDOW_MS: i64 = DAY_MS;
/// The longest window any sign-in counter uses; rows older than that are purged.
const LONGEST_WINDOW_MS: i64 = TOTP_WINDOW_MS;

/// Admin tokens are this prefix plus 32 random bytes (base64url); only their SHA-256 is stored.
pub const ADMIN_TOKEN_PREFIX: &str = "alta_";
const ADMIN_TOKEN_HASH_KEY: &str = "admin_token_hash";
/// TOTP seeds are stored sealed under HMAC(pepper, this label), so a dump of the database
/// alone yields no seed; the AAD binds a sealed seed to its account.
const TOTP_KEY_LABEL: &[u8] = b"altor-totp-v1";
const TOTP_AAD_PREFIX: &[u8] = b"altor-totp-v1\0";
const TOTP_NONCE_LEN: usize = 24;
const TOTP_ISSUER: &str = "Altor Shell";
const TOTP_DIGITS: u8 = 6;
const TOTP_STEP_SECS: u64 = 30;
/// Steps accepted either side of now, for clock drift between server and authenticator.
const TOTP_SKEW: u16 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 10 AND 32),
  login TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending_setup','active','disabled','deleted')),
  auth_hash BLOB, pepper_id TEXT,
  vault_id TEXT, salt TEXT, kdf_params TEXT, wrapped_key TEXT, key_check TEXT, vault_updated_at INTEGER,
  doc_version INTEGER, doc_mac TEXT,
  totp_secret BLOB, totp_pending BLOB, totp_last_step INTEGER,
  trash_pending TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, deleted_at INTEGER);
CREATE TABLE IF NOT EXISTS setup_codes (
  code_hash BLOB PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id),
  expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE IF NOT EXISTS devices (
  account_id TEXT NOT NULL REFERENCES accounts(id), id TEXT NOT NULL,
  name TEXT NOT NULL, platform TEXT NOT NULL, app_version TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, last_ip TEXT,
  PRIMARY KEY (account_id, id));
CREATE TABLE IF NOT EXISTS sessions (
  token_hash BLOB PRIMARY KEY, account_id TEXT NOT NULL, device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE INDEX IF NOT EXISTS sessions_by_device ON sessions(account_id, device_id);
-- key = HMAC(server_secret, scope); scopes: login + client network, login-global, session.
CREATE TABLE IF NOT EXISTS login_attempts (
  key BLOB PRIMARY KEY, fails INTEGER NOT NULL, window_start INTEGER NOT NULL, locked_until INTEGER NOT NULL);
";

#[derive(Debug)]
pub enum ControlError {
    Db(rusqlite::Error),
    Random(getrandom::Error),
    Io(String),
    /// `init --accounts` found an existing control database or pepper file.
    AlreadyInitialised(String),
    InvalidLogin,
    LoginTaken(String),
    UnknownLogin(String),
    /// The account is deleted; its status is owned by the delete/purge flow.
    AccountDeleted(String),
    Pepper(String),
    Corrupt(String),
    /// The account left `pending_setup` between claiming a setup code and activating it.
    NotPendingSetup,
    /// An admin token exists and rotation was not requested.
    AdminTokenExists,
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "database error: {e}"),
            Self::Random(e) => write!(f, "random source error: {e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::AlreadyInitialised(what) => write!(f, "already initialised: {what} exists (nothing was overwritten)"),
            Self::InvalidLogin => write!(
                f,
                "invalid login: use 1-{MAX_LOGIN_LEN} characters from a-z 0-9 . _ @ + - (letters are lowercased)"
            ),
            Self::LoginTaken(login) => write!(f, "login {login} already exists"),
            Self::UnknownLogin(login) => write!(f, "no account with login {login}"),
            Self::AccountDeleted(login) => write!(f, "account {login} is deleted"),
            Self::Pepper(e) => write!(f, "pepper file: {e}"),
            Self::Corrupt(e) => write!(f, "corrupt stored data: {e}"),
            Self::NotPendingSetup => write!(f, "the account is no longer waiting for setup"),
            Self::AdminTokenExists => write!(f, "an admin token already exists; use --rotate to replace it"),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<rusqlite::Error> for ControlError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

/// Account lifecycle states, as stored in `accounts.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    PendingSetup,
    Active,
    Disabled,
    Deleted,
}

impl AccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingSetup => "pending_setup",
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Deleted => "deleted",
        }
    }

    fn parse(s: &str) -> Result<Self, ControlError> {
        Ok(match s {
            "pending_setup" => Self::PendingSetup,
            "active" => Self::Active,
            "disabled" => Self::Disabled,
            "deleted" => Self::Deleted,
            other => return Err(ControlError::Corrupt(format!("unknown account status {other}"))),
        })
    }
}

/// Operator-driven status change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusChange {
    /// Blocks sign-in and revokes every session of the account.
    Disable,
    /// Back to `active` when the account already holds a vault, otherwise `pending_setup`.
    Enable,
}

/// A freshly created account and its one-time setup code (only ever returned, never stored).
#[derive(Debug)]
pub struct NewAccount {
    pub id: String,
    pub login: String,
    pub setup_code: SetupCode,
}

pub struct SetupCode {
    /// 26 Crockford base32 characters (128 random bits).
    pub code: String,
    pub expires_at: i64,
}

impl std::fmt::Debug for SetupCode {
    // The code registers the account to whoever presents it: it must never reach logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupCode").field("code", &"<redacted>").field("expires_at", &self.expires_at).finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: String,
    pub login: String,
    pub status: AccountStatus,
    pub created_at: i64,
    pub devices: i64,
}

/// A session just minted; `token` is returned to the client once and never stored.
pub struct NewSession {
    pub token: String,
    pub expires_at: i64,
}

/// The account and device behind a valid session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub account_id: String,
    pub device_id: String,
}

/// Whether a sign-in may go ahead, checked before any work on the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginGate {
    Locked { retry_after_ms: i64 },
    /// `slow`: the login is past its hourly failure ceiling; the caller delays the attempt.
    Open { slow: bool },
}

/// One sign-in attempt. `net_key` and `global_key` are the `keyed_hash` counter keys for this
/// login from this client network, and for this login overall.
pub struct LoginAttempt<'a> {
    pub login: &'a str,
    pub auth_key: &'a [u8; 32],
    pub net_key: &'a [u8; 32],
    pub global_key: &'a [u8; 32],
    pub device: &'a DeviceInfo,
    pub ip: &'a str,
    /// The current TOTP code, when the client sent one.
    pub totp: Option<&'a str>,
}

pub enum LoginOutcome {
    SignedIn(NewSession),
    /// Unknown login, wrong key, or an account that is not active: deliberately one case.
    Invalid,
    Locked { retry_after_ms: i64 },
    /// The key is right, TOTP is on and no code was sent. Only ever after a correct key.
    TotpRequired,
    /// The key is right but the code is wrong, outside ±1 step, or already used; counted as a
    /// failed attempt like a wrong key.
    InvalidTotp,
}

/// A freshly enrolled TOTP seed, returned once; never `Debug`, so it cannot reach a log line.
pub struct TotpEnrolment {
    pub otpauth_uri: String,
    /// base32 (RFC 4648, unpadded)
    pub secret: String,
}

pub enum TotpEnrollOutcome {
    Enrolled(TotpEnrolment),
    InvalidCredentials,
    /// TOTP is on: the seed is replaced only after a disable, which needs a current code.
    AlreadyOn,
    Locked { retry_after_ms: i64 },
}

/// Result of a session-authenticated TOTP confirm or disable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpOutcome {
    Done,
    InvalidCredentials,
    InvalidCode,
    /// Confirm only: TOTP is already on.
    AlreadyOn,
    Locked { retry_after_ms: i64 },
}

/// One account as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDetail {
    pub id: String,
    pub login: String,
    pub status: AccountStatus,
    pub created_at: i64,
    pub devices: i64,
    pub deleted_at: Option<i64>,
    /// Name of the trash entry the tenant file still has to be moved to.
    pub trash_pending: Option<String>,
}

#[derive(Debug)]
pub enum DeleteOutcome {
    /// The account is `deleted` (now or already). `trash_entry` is where its tenant file
    /// still has to go, when that move has not happened yet.
    Deleted { deleted_at: i64, trash_entry: Option<String> },
    Unknown,
}

#[derive(Debug)]
pub enum ResetOutcome {
    /// Back to `pending_setup` with a new setup code; the old tenant file goes to `trash_entry`.
    Reset { setup_code: SetupCode, trash_entry: String, at: i64 },
    /// Only an active account is reset.
    NotActive,
    Unknown,
}

#[derive(Debug)]
pub enum SetupCodeOutcome {
    Issued(SetupCode),
    /// The account is not waiting for setup; carries its status.
    NotPending(AccountStatus),
    Unknown,
}

/// A credential change from a signed-in session.
pub struct CredentialChange<'a> {
    pub account_id: &'a str,
    /// The caller's session: kept when the other devices are signed out.
    pub token_hash: &'a [u8; 32],
    /// `keyed_hash` counter key for wrong old keys on this session.
    pub session_key: &'a [u8; 32],
    pub old_auth_key: &'a [u8; 32],
    pub new_auth_key: &'a [u8; 32],
    pub doc: &'a VaultDoc,
    pub sign_out_other_devices: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOutcome {
    Changed,
    InvalidCredentials,
    Locked { retry_after_ms: i64 },
    VaultMismatch,
    /// The doc is not newer than the stored one.
    Stale,
}

/// Trims and ASCII-lowercases a login, then checks it against `[a-z0-9._@+-]{1,254}`.
pub fn normalise_login(raw: &str) -> Result<String, ControlError> {
    let login = raw.trim().to_ascii_lowercase();
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._@+-".contains(c);
    if login.is_empty() || login.len() > MAX_LOGIN_LEN || !login.chars().all(allowed) {
        return Err(ControlError::InvalidLogin);
    }
    Ok(login)
}

/// SHA-256 of a setup code in its canonical (upper-case, trimmed) form; the only form stored.
pub fn hash_setup_code(code: &str) -> [u8; 32] {
    hash_token(&code.trim().to_ascii_uppercase())
}

pub fn system_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Creates an accounts-mode data dir: the dir itself, the pepper file and `control.sqlite`
/// with its `server_secret`. Refuses when either file already exists, so a repeated run can
/// never replace the pepper (which would lock every account out) or the server secret.
pub fn init_data_dir(dir: &Path, pepper_file: &Path) -> Result<(), ControlError> {
    let control_path = dir.join(CONTROL_FILE);
    for existing in [control_path.as_path(), pepper_file] {
        if existing.exists() {
            return Err(ControlError::AlreadyInitialised(existing.display().to_string()));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| ControlError::Io(format!("cannot create {}: {e}", dir.display())))?;
    if let Some(parent) = pepper_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| ControlError::Io(format!("cannot create {}: {e}", parent.display())))?;
    }
    write_new_pepper(pepper_file)?;

    let control = Control::open(&control_path)?;
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(ControlError::Random)?;
    let conn = control.lock();
    // Plain INSERT: a row that somehow exists already makes this fail instead of replacing it.
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('server_secret', ?1), ('schema_version', ?2)",
        params![encode_hex(&secret), SCHEMA_VERSION],
    )?;
    Ok(())
}

fn write_new_pepper(path: &Path) -> Result<(), ControlError> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(ControlError::Random)?;
    let line = format!("{FIRST_PEPPER_ID} {}\n", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key));

    let mut options = OpenOptions::new();
    // create_new: never truncate a pepper that appeared since the existence check.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => ControlError::AlreadyInitialised(path.display().to_string()),
        _ => ControlError::Io(format!("cannot create pepper file {}: {e}", path.display())),
    })?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| ControlError::Io(format!("cannot write pepper file {}: {e}", path.display())))
}

/// Server-side HMAC keys, kept outside the database so a database dump alone cannot verify
/// or derive auth hashes. File format: one `<pepper_id> <base64url 32 bytes>` per line; the
/// last line is the current key, earlier lines verify rows hashed before a rotation.
pub struct Pepper {
    pub current_id: String,
    keys: BTreeMap<String, [u8; 32]>,
}

impl std::fmt::Debug for Pepper {
    // Key bytes must never reach logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pepper")
            .field("current_id", &self.current_id)
            .field("ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Pepper {
    pub fn load(path: &Path) -> Result<Self, ControlError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ControlError::Pepper(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&text).map_err(|e| ControlError::Pepper(format!("{} is malformed: {e}", path.display())))
    }

    /// Parses the file contents. Errors never echo the key material.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = BTreeMap::new();
        let mut current_id = None;
        for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let (Some(id), Some(encoded), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(format!("line {} is not `<id> <base64url key>`", n + 1));
            };
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded.trim_end_matches('='))
                .map_err(|_| format!("line {}: key is not base64url", n + 1))?;
            let key: [u8; 32] = raw.try_into().map_err(|_| format!("line {}: key is not 32 bytes", n + 1))?;
            if keys.insert(id.to_owned(), key).is_some() {
                return Err(format!("line {}: duplicate id {id}", n + 1));
            }
            current_id = Some(id.to_owned());
        }
        let current_id = current_id.ok_or_else(|| "no key".to_owned())?;
        Ok(Self { current_id, keys })
    }

    /// HMAC-SHA256 under the key `id`; `None` when the file holds no such key.
    pub fn hmac(&self, id: &str, data: &[u8]) -> Option<[u8; 32]> {
        let key = self.keys.get(id)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
        mac.update(data);
        Some(mac.finalize().into_bytes().into())
    }
}

pub struct Control {
    conn: Mutex<Connection>,
    clock: fn() -> i64,
    /// `meta.server_secret`, read on first use.
    server_secret: OnceLock<[u8; 32]>,
}

impl Control {
    pub fn open(path: &Path) -> Result<Self, ControlError> {
        Self::open_with_clock(path, system_now_ms)
    }

    /// `clock` returns Unix milliseconds; tests inject a fixed or stepped one.
    pub fn open_with_clock(path: &Path, clock: fn() -> i64) -> Result<Self, ControlError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // synchronous stays FULL: with NORMAL a power cut can drop a committed credential
        // change or session revocation and bring the old one back.
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn: Mutex::new(conn), clock, server_secret: OnceLock::new() })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock only means another caller panicked; the connection is still sound.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    /// Creates a `pending_setup` account and its setup code in one transaction, so an account
    /// never exists without a way to set it up. `raw_login` is normalised first.
    pub fn add_account(&self, raw_login: &str) -> Result<NewAccount, ControlError> {
        let login = normalise_login(raw_login)?;
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let taken = tx
            .query_row("SELECT 1 FROM accounts WHERE login = ?1", [&login], |_| Ok(()))
            .optional()?
            .is_some();
        if taken {
            return Err(ControlError::LoginTaken(login));
        }
        // Server-generated and independent of the login: the id names the tenant file, so it
        // must never carry user-chosen characters into a path.
        let id = random_account_id()?;
        tx.execute(
            "INSERT INTO accounts (id, login, status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, login, AccountStatus::PendingSetup.as_str(), now],
        )?;
        let setup_code = insert_setup_code(&tx, &id, now)?;
        tx.commit()?;
        Ok(NewAccount { id, login, setup_code })
    }

    /// Issues an extra setup code for an existing account.
    pub fn issue_setup_code(&self, account_id: &str) -> Result<SetupCode, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let code = insert_setup_code(&tx, account_id, now)?;
        tx.commit()?;
        Ok(code)
    }

    /// Every account, oldest first, with its device count.
    pub fn list(&self) -> Result<Vec<AccountSummary>, ControlError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT a.id, a.login, a.status, a.created_at,
                    (SELECT COUNT(*) FROM devices d WHERE d.account_id = a.id)
             FROM accounts a ORDER BY a.created_at, a.login",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, login, status, created_at, devices)| {
                Ok(AccountSummary { id, login, status: AccountStatus::parse(&status)?, created_at, devices })
            })
            .collect()
    }

    /// Applies `change` to the account `raw_login` and returns its new status. Disabling
    /// revokes all of the account's live sessions in the same transaction, so no request can
    /// slip through on a session that outlived the status change.
    pub fn set_status(&self, raw_login: &str, change: StatusChange) -> Result<AccountStatus, ControlError> {
        let login = normalise_login(raw_login)?;
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, bool)> = tx
            .query_row("SELECT id, status, vault_id IS NOT NULL FROM accounts WHERE login = ?1", [&login], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((id, status, has_vault)) = row else {
            return Err(ControlError::UnknownLogin(login));
        };
        if AccountStatus::parse(&status)? == AccountStatus::Deleted {
            return Err(ControlError::AccountDeleted(login));
        }
        let new_status = match change {
            StatusChange::Disable => AccountStatus::Disabled,
            StatusChange::Enable if has_vault => AccountStatus::Active,
            StatusChange::Enable => AccountStatus::PendingSetup,
        };
        tx.execute(
            "UPDATE accounts SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![new_status.as_str(), now, id],
        )?;
        if change == StatusChange::Disable {
            tx.execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE account_id = ?2 AND revoked_at IS NULL",
                params![now, id],
            )?;
        }
        tx.commit()?;
        Ok(new_status)
    }

    /// Records the URL clients reach this server at, for setup links handed out later.
    pub fn set_public_url(&self, url: &str) -> Result<(), ControlError> {
        self.lock().execute(
            "INSERT INTO meta (key, value) VALUES ('public_url', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [url],
        )?;
        Ok(())
    }

    /// HMAC-SHA256 under the server secret: fake prelogin salts and rate-limit counter keys,
    /// so neither a login nor a client address is stored in the clear.
    pub fn keyed_hash(&self, data: &[u8]) -> Result<[u8; 32], ControlError> {
        let secret = match self.server_secret.get() {
            Some(secret) => *secret,
            None => {
                let hex: String =
                    self.lock().query_row("SELECT value FROM meta WHERE key = 'server_secret'", [], |r| r.get(0))?;
                let secret = decode_hex_32(&hex).ok_or_else(|| ControlError::Corrupt("server_secret".into()))?;
                *self.server_secret.get_or_init(|| secret)
            }
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).map_err(|e| ControlError::Corrupt(e.to_string()))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    /// The KDF inputs of `login`. Logins without an active account get a salt and Secret Key
    /// id derived from the server secret: stable per login, shaped like a real answer, so the
    /// reply does not reveal whether the account exists.
    pub fn prelogin(&self, login: &str) -> Result<PreloginResponse, ControlError> {
        // Computed on every path so a real and a fake answer cost the same.
        let fake_salt = self.keyed_hash(format!("salt\0{login}").as_bytes())?;
        let fake_sk_id = crockford_6(&self.keyed_hash(format!("skid\0{login}").as_bytes())?);
        let row: Option<(String, String)> = self
            .lock()
            .query_row(
                "SELECT salt, kdf_params FROM accounts
                 WHERE login = ?1 AND status = 'active' AND salt IS NOT NULL AND kdf_params IS NOT NULL",
                [login],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((salt, kdf_params)) = row {
            let kdf_params = serde_json::from_str(&kdf_params).map_err(|e| ControlError::Corrupt(e.to_string()))?;
            return Ok(PreloginResponse { salt, kdf_params });
        }
        Ok(PreloginResponse {
            salt: base64::engine::general_purpose::STANDARD.encode(&fake_salt[..16]),
            // The defaults a version-2 client writes, under the same keys.
            kdf_params: serde_json::json!({
                "alg": "argon2id", "m": 65_536, "t": 3, "p": 4, "v": 19,
                "kdf_version": 2, "sk_id": fake_sk_id, "key_version": 1
            }),
        })
    }

    pub fn login_gate(&self, net_key: &[u8; 32], global_key: &[u8; 32]) -> Result<LoginGate, ControlError> {
        let now = self.now();
        let conn = self.lock();
        if let Some(retry_after_ms) = locked_for(&conn, net_key, now)? {
            return Ok(LoginGate::Locked { retry_after_ms });
        }
        let slow = recent_failures(&conn, global_key, now, GLOBAL_WINDOW_MS)? >= SLOW_LOGIN_AFTER_FAILS;
        Ok(LoginGate::Open { slow })
    }

    /// Verifies the key and, on success, registers the device and mints its session, all in one
    /// transaction. The lock is checked again inside it, so attempts that passed `login_gate`
    /// together cannot all be counted as allowed.
    pub fn login(&self, pepper: &Pepper, attempt: &LoginAttempt<'_>) -> Result<LoginOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retry_after_ms) = locked_for(&tx, attempt.net_key, now)? {
            return Ok(LoginOutcome::Locked { retry_after_ms });
        }
        let row: Option<(String, String, Option<Vec<u8>>, Option<String>)> = tx
            .query_row("SELECT id, status, auth_hash, pepper_id FROM accounts WHERE login = ?1", [attempt.login], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        let stored = row.as_ref().and_then(|(_, _, hash, pepper_id)| hash.as_deref().zip(pepper_id.as_deref()));
        let key_ok = auth_key_matches(pepper, stored, attempt.auth_key)?;
        let account = row.filter(|(_, status, _, _)| status == AccountStatus::Active.as_str()).map(|(id, ..)| id);
        let Some(account_id) = account.filter(|_| key_ok) else {
            record_failure(&tx, attempt.net_key, now, ATTEMPT_WINDOW_MS, true)?;
            record_failure(&tx, attempt.global_key, now, GLOBAL_WINDOW_MS, false)?;
            tx.commit()?;
            return Ok(LoginOutcome::Invalid);
        };
        // The second factor is looked at only after the key verified, so its answers tell
        // nothing to someone who does not hold the key.
        let (totp_secret, totp_last_step): (Option<Vec<u8>>, Option<i64>) = tx.query_row(
            "SELECT totp_secret, totp_last_step FROM accounts WHERE id = ?1",
            [&account_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if let Some(sealed) = totp_secret {
            let Some(code) = attempt.totp else { return Ok(LoginOutcome::TotpRequired) };
            let account_key = totp_counter_key(&account_id);
            if let Some(retry_after_ms) = locked_for(&tx, &account_key, now)? {
                return Ok(LoginOutcome::Locked { retry_after_ms });
            }
            let totp = open_totp(pepper, &account_id, attempt.login, &sealed)?;
            let Some(step) = totp_step(&totp, code, now, totp_last_step) else {
                record_failure(&tx, attempt.net_key, now, ATTEMPT_WINDOW_MS, true)?;
                record_failure(&tx, attempt.global_key, now, GLOBAL_WINDOW_MS, false)?;
                count_failure(&tx, &account_key, now, TOTP_WINDOW_MS, Some(TOTP_LOCK_AFTER_FAILS))?;
                tx.commit()?;
                return Ok(LoginOutcome::InvalidTotp);
            };
            // Every later code must be from a later step: a code signs in once.
            tx.execute("UPDATE accounts SET totp_last_step = ?1 WHERE id = ?2", params![step, account_id])?;
        }
        tx.execute("DELETE FROM login_attempts WHERE key = ?1", [attempt.net_key.as_slice()])?;
        upsert_device(&tx, &account_id, attempt.device, attempt.ip, now)?;
        let session = start_session(&tx, &account_id, &attempt.device.id, now)?;
        tx.commit()?;
        Ok(LoginOutcome::SignedIn(session))
    }

    /// Marks the setup code used for `login` and returns its account id. One statement, so of
    /// two registrations racing on a code exactly one claims it. A code for another login, an
    /// expired or used code, or an account no longer awaiting setup all yield `None`.
    pub fn claim_setup_code(&self, login: &str, code: &str) -> Result<Option<String>, ControlError> {
        let now = self.now();
        Ok(self
            .lock()
            .query_row(
                "UPDATE setup_codes SET used_at = ?1
                 WHERE code_hash = ?2 AND used_at IS NULL AND expires_at > ?1
                   AND account_id = (SELECT id FROM accounts WHERE login = ?3 AND status = 'pending_setup')
                 RETURNING account_id",
                params![now, hash_setup_code(code).to_vec(), login],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Makes a claimed code usable again after the registration that claimed it failed.
    pub fn release_setup_code(&self, code: &str) -> Result<(), ControlError> {
        self.lock()
            .execute("UPDATE setup_codes SET used_at = NULL WHERE code_hash = ?1", [hash_setup_code(code).to_vec()])?;
        Ok(())
    }

    /// Finishes a registration: auth hash, vault document (stored as sent, `version` and `mac`
    /// included), status `active`, the device and its first session, in one transaction.
    pub fn activate_account(
        &self,
        pepper: &Pepper,
        account_id: &str,
        auth_key: &[u8; 32],
        doc: &VaultDoc,
        device: &DeviceInfo,
        ip: &str,
    ) -> Result<NewSession, ControlError> {
        let auth_hash = current_auth_hash(pepper, auth_key)?;
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE accounts SET status = 'active', auth_hash = ?1, pepper_id = ?2,
                 vault_id = ?3, salt = ?4, kdf_params = ?5, wrapped_key = ?6, key_check = ?7, vault_updated_at = ?8,
                 doc_version = ?9, doc_mac = ?10, updated_at = ?11
             WHERE id = ?12 AND status = 'pending_setup'",
            params![
                auth_hash.to_vec(),
                pepper.current_id,
                doc.vault_id,
                doc.salt,
                doc.kdf_params.to_string(),
                doc.wrapped_key,
                doc.key_check,
                doc.updated_at,
                doc.version,
                doc.mac,
                now,
                account_id
            ],
        )?;
        if updated == 0 {
            return Err(ControlError::NotPendingSetup);
        }
        upsert_device(&tx, account_id, device, ip, now)?;
        let session = start_session(&tx, account_id, &device.id, now)?;
        tx.commit()?;
        Ok(session)
    }

    /// The session behind `token_hash` when it is live: not revoked, within its idle and
    /// absolute lifetime, on an active account. Slides the idle expiry while in use.
    pub fn session(&self, token_hash: &[u8; 32]) -> Result<Option<SessionInfo>, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let row: Option<(String, String, i64, i64, i64, bool, String)> = conn
            .query_row(
                "SELECT s.account_id, s.device_id, s.created_at, s.last_used_at, s.expires_at,
                        s.revoked_at IS NOT NULL, a.status
                 FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ?1",
                [token_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let Some((account_id, device_id, created_at, last_used_at, expires_at, revoked, status)) = row else {
            return Ok(None);
        };
        let max_at = created_at + SESSION_MAX_MS;
        if revoked || now > expires_at || now > max_at || status != AccountStatus::Active.as_str() {
            return Ok(None);
        }
        if now - last_used_at >= SESSION_TOUCH_MS {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE sessions SET last_used_at = ?1, expires_at = ?2 WHERE token_hash = ?3",
                params![now, (now + SESSION_IDLE_MS).min(max_at), token_hash.to_vec()],
            )?;
            tx.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE account_id = ?2 AND id = ?3",
                params![now, account_id, device_id],
            )?;
            tx.commit()?;
        }
        Ok(Some(SessionInfo { account_id, device_id }))
    }

    pub fn logout(&self, token_hash: &[u8; 32]) -> Result<(), ControlError> {
        let now = self.now();
        self.lock().execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL",
            params![now, token_hash.to_vec()],
        )?;
        Ok(())
    }

    /// The account's devices, oldest first; `current_device` is flagged and tells whether TOTP is on.
    pub fn devices(&self, account_id: &str, current_device: &str) -> Result<Vec<DeviceRecord>, ControlError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, platform, app_version, created_at, last_seen_at, last_ip,
                 EXISTS (SELECT 1 FROM accounts WHERE id = ?1 AND totp_secret IS NOT NULL)
             FROM devices WHERE account_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt
            .query_map([account_id], |r| {
                let id: String = r.get(0)?;
                let current = id == current_device;
                Ok(DeviceRecord {
                    current,
                    two_step: if current { Some(r.get(7)?) } else { None },
                    id,
                    name: r.get(1)?,
                    platform: r.get(2)?,
                    app_version: r.get(3)?,
                    created_at: r.get(4)?,
                    last_seen_at: r.get(5)?,
                    last_ip: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Revokes every session of the account's device and forgets the device. `false` when the
    /// account has no such device, whether or not another account does.
    pub fn revoke_device(&self, account_id: &str, device_id: &str) -> Result<bool, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted =
            tx.execute("DELETE FROM devices WHERE account_id = ?1 AND id = ?2", params![account_id, device_id])?;
        if deleted == 0 {
            return Ok(false);
        }
        tx.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE account_id = ?2 AND device_id = ?3 AND revoked_at IS NULL",
            params![now, account_id, device_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The account's vault document exactly as last stored.
    pub fn vault_doc(&self, account_id: &str) -> Result<Option<VaultDoc>, ControlError> {
        let row: Option<(u32, String, String, String, String, String, i64, String)> = self
            .lock()
            .query_row(
                "SELECT doc_version, vault_id, salt, kdf_params, wrapped_key, key_check, vault_updated_at, doc_mac
                 FROM accounts WHERE id = ?1 AND vault_id IS NOT NULL",
                [account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
            )
            .optional()?;
        let Some((version, vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, mac)) = row else {
            return Ok(None);
        };
        let kdf_params = serde_json::from_str(&kdf_params).map_err(|e| ControlError::Corrupt(e.to_string()))?;
        Ok(Some(VaultDoc { version, vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, mac }))
    }

    /// Swaps the auth hash and the vault document in one transaction, so the old key keeps
    /// working until the new document is stored. Wrong old keys count against the calling
    /// session only: the per-login lock is not consulted, so nobody who merely knows the login
    /// can block a signed-in owner from rotating credentials.
    pub fn change_credentials(
        &self,
        pepper: &Pepper,
        change: &CredentialChange<'_>,
    ) -> Result<ChangeOutcome, ControlError> {
        let new_hash = current_auth_hash(pepper, change.new_auth_key)?;
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retry_after_ms) = locked_for(&tx, change.session_key, now)? {
            return Ok(ChangeOutcome::Locked { retry_after_ms });
        }
        let row: Option<(Option<Vec<u8>>, Option<String>, Option<String>, Option<i64>)> = tx
            .query_row(
                "SELECT auth_hash, pepper_id, vault_id, vault_updated_at FROM accounts WHERE id = ?1 AND status = 'active'",
                [change.account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (hash, pepper_id, vault_id, vault_updated_at) = row.unwrap_or_default();
        let stored = hash.as_deref().zip(pepper_id.as_deref());
        if !auth_key_matches(pepper, stored, change.old_auth_key)? {
            record_failure(&tx, change.session_key, now, ATTEMPT_WINDOW_MS, true)?;
            tx.commit()?;
            return Ok(ChangeOutcome::InvalidCredentials);
        }
        if vault_id.as_deref() != Some(change.doc.vault_id.as_str()) {
            return Ok(ChangeOutcome::VaultMismatch);
        }
        if vault_updated_at.is_some_and(|stored_at| change.doc.updated_at <= stored_at) {
            return Ok(ChangeOutcome::Stale);
        }
        let doc = change.doc;
        tx.execute(
            "UPDATE accounts SET auth_hash = ?1, pepper_id = ?2,
                 salt = ?3, kdf_params = ?4, wrapped_key = ?5, key_check = ?6, vault_updated_at = ?7,
                 doc_version = ?8, doc_mac = ?9, updated_at = ?10
             WHERE id = ?11",
            params![
                new_hash.to_vec(),
                pepper.current_id,
                doc.salt,
                doc.kdf_params.to_string(),
                doc.wrapped_key,
                doc.key_check,
                doc.updated_at,
                doc.version,
                doc.mac,
                now,
                change.account_id
            ],
        )?;
        if change.sign_out_other_devices {
            tx.execute(
                "UPDATE sessions SET revoked_at = ?1
                 WHERE account_id = ?2 AND token_hash != ?3 AND revoked_at IS NULL",
                params![now, change.account_id, change.token_hash.to_vec()],
            )?;
        }
        tx.execute("DELETE FROM login_attempts WHERE key = ?1", [change.session_key.as_slice()])?;
        tx.commit()?;
        Ok(ChangeOutcome::Changed)
    }

    /// Deletes rows that can no longer affect any answer: sign-in counters whose lock has run
    /// out and whose window (the longest any counter uses) has passed, and sessions that are
    /// revoked or past either lifetime. Without it, failed sign-ins for random logins and every
    /// sign-out would grow the tables, and every session lookup with them.
    pub fn purge_expired(&self) -> Result<(), ControlError> {
        let now = self.now();
        let conn = self.lock();
        conn.execute(
            "DELETE FROM login_attempts WHERE locked_until <= ?1 AND window_start + ?2 <= ?1",
            params![now, LONGEST_WINDOW_MS],
        )?;
        conn.execute(
            "DELETE FROM sessions WHERE revoked_at IS NOT NULL OR expires_at < ?1 OR created_at + ?2 < ?1",
            params![now, SESSION_MAX_MS],
        )?;
        Ok(())
    }

    /// The clock every expiry, TOTP step and trash timestamp is measured on.
    pub fn now_ms(&self) -> i64 {
        self.now()
    }

    /// Creates the admin API bearer token and stores only its SHA-256; the token itself is
    /// returned to be shown once. An existing token is only replaced with `rotate`.
    pub fn init_admin_token(&self, rotate: bool) -> Result<String, ControlError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(ControlError::Random)?;
        let token = format!("{ADMIN_TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists = tx
            .query_row("SELECT 1 FROM meta WHERE key = ?1", [ADMIN_TOKEN_HASH_KEY], |_| Ok(()))
            .optional()?
            .is_some();
        if exists && !rotate {
            return Err(ControlError::AdminTokenExists);
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![ADMIN_TOKEN_HASH_KEY, encode_hex(&hash_token(&token))],
        )?;
        tx.commit()?;
        Ok(token)
    }

    /// Whether `presented` is the admin token, compared in constant time on the hashes.
    /// Always `false` while no admin token has been created.
    pub fn admin_token_matches(&self, presented: &str) -> Result<bool, ControlError> {
        let hex: Option<String> = self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [ADMIN_TOKEN_HASH_KEY], |r| r.get(0))
            .optional()?;
        let Some(stored) = hex.as_deref().and_then(decode_hex_32) else { return Ok(false) };
        Ok(stored.ct_eq(&hash_token(presented)).into())
    }

    /// The URL recorded by `set_public_url`, used to build setup links.
    pub fn public_url(&self) -> Result<Option<String>, ControlError> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = 'public_url'", [], |r| r.get(0))
            .optional()?)
    }

    pub fn account(&self, account_id: &str) -> Result<Option<AccountDetail>, ControlError> {
        self.account_where("a.id = ?1", account_id)
    }

    /// `login` must already be normalised.
    pub fn account_by_login(&self, login: &str) -> Result<Option<AccountDetail>, ControlError> {
        self.account_where("a.login = ?1", login)
    }

    fn account_where(&self, condition: &str, value: &str) -> Result<Option<AccountDetail>, ControlError> {
        type Row = (String, String, String, i64, i64, Option<i64>, Option<String>);
        let row: Option<Row> = self
            .lock()
            .query_row(
                &format!(
                    "SELECT a.id, a.login, a.status, a.created_at,
                            (SELECT COUNT(*) FROM devices d WHERE d.account_id = a.id), a.deleted_at, a.trash_pending
                     FROM accounts a WHERE {condition}"
                ),
                [value],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let Some((id, login, status, created_at, devices, deleted_at, trash_pending)) = row else { return Ok(None) };
        let status = AccountStatus::parse(&status)?;
        Ok(Some(AccountDetail { id, login, status, created_at, devices, deleted_at, trash_pending }))
    }

    /// Checks the auth key and stores a new TOTP seed as pending: nothing is enforced until
    /// `totp_confirm`. Wrong keys count on the calling session's counter, never on the
    /// per-login lock, so nobody who merely knows the login can block enrolment. While TOTP is
    /// on nothing is enrolled: replacing the seed takes a disable first, which needs a current
    /// code, so the auth key and a session alone never take over the second factor.
    pub fn totp_enroll(
        &self,
        pepper: &Pepper,
        account_id: &str,
        session_key: &[u8; 32],
        auth_key: &[u8; 32],
    ) -> Result<TotpEnrollOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retry_after_ms) = locked_for(&tx, session_key, now)? {
            return Ok(TotpEnrollOutcome::Locked { retry_after_ms });
        }
        type Row = (String, Option<Vec<u8>>, Option<String>, Option<Vec<u8>>);
        let row: Option<Row> = tx
            .query_row(
                "SELECT login, auth_hash, pepper_id, totp_secret FROM accounts WHERE id = ?1 AND status = 'active'",
                [account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let stored = row.as_ref().and_then(|(_, hash, pepper_id, _)| hash.as_deref().zip(pepper_id.as_deref()));
        let key_ok = auth_key_matches(pepper, stored, auth_key)?;
        let Some((login, _, _, totp_secret)) = row.filter(|_| key_ok) else {
            record_failure(&tx, session_key, now, ATTEMPT_WINDOW_MS, true)?;
            tx.commit()?;
            return Ok(TotpEnrollOutcome::InvalidCredentials);
        };
        if totp_secret.is_some() {
            return Ok(TotpEnrollOutcome::AlreadyOn);
        }
        let totp = totp_builder(&login).with_secret(totp_rs::Secret::generate()).build().map_err(totp_error)?;
        let otpauth_uri = totp.to_url().map_err(totp_error)?;
        let sealed = seal_totp(pepper, account_id, totp.secret().as_bytes())?;
        tx.execute(
            "UPDATE accounts SET totp_pending = ?1, updated_at = ?2 WHERE id = ?3",
            params![sealed, now, account_id],
        )?;
        tx.commit()?;
        Ok(TotpEnrollOutcome::Enrolled(TotpEnrolment { otpauth_uri, secret: totp.secret().to_base32() }))
    }

    /// A current code from the pending seed turns TOTP on; that code's step counts as used.
    /// Wrong codes count on the calling session's counter only. Never replaces a seed that is
    /// already on.
    pub fn totp_confirm(
        &self,
        pepper: &Pepper,
        account_id: &str,
        session_key: &[u8; 32],
        code: &str,
    ) -> Result<TotpOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retry_after_ms) = locked_for(&tx, session_key, now)? {
            return Ok(TotpOutcome::Locked { retry_after_ms });
        }
        let row: Option<(String, Option<Vec<u8>>, bool)> = tx
            .query_row(
                "SELECT login, totp_pending, totp_secret IS NOT NULL FROM accounts WHERE id = ?1 AND status = 'active'",
                [account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if row.as_ref().is_some_and(|(_, _, on)| *on) {
            return Ok(TotpOutcome::AlreadyOn);
        }
        let step = match row {
            Some((login, Some(sealed), _)) => totp_step(&open_totp(pepper, account_id, &login, &sealed)?, code, now, None),
            _ => None,
        };
        let Some(step) = step else {
            record_failure(&tx, session_key, now, ATTEMPT_WINDOW_MS, true)?;
            tx.commit()?;
            return Ok(TotpOutcome::InvalidCode);
        };
        tx.execute(
            "UPDATE accounts SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ?1, updated_at = ?2
             WHERE id = ?3",
            params![step, now, account_id],
        )?;
        tx.execute("DELETE FROM login_attempts WHERE key = ?1", [session_key.as_slice()])?;
        tx.commit()?;
        Ok(TotpOutcome::Done)
    }

    /// Turns TOTP off (and drops a pending enrolment). Needs the auth key and, while TOTP is
    /// on, a current unused code. Failures count on the calling session's counter only.
    pub fn totp_disable(
        &self,
        pepper: &Pepper,
        account_id: &str,
        session_key: &[u8; 32],
        auth_key: &[u8; 32],
        code: &str,
    ) -> Result<TotpOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(retry_after_ms) = locked_for(&tx, session_key, now)? {
            return Ok(TotpOutcome::Locked { retry_after_ms });
        }
        type Row = (String, Option<Vec<u8>>, Option<String>, Option<Vec<u8>>, Option<i64>);
        let row: Option<Row> = tx
            .query_row(
                "SELECT login, auth_hash, pepper_id, totp_secret, totp_last_step
                 FROM accounts WHERE id = ?1 AND status = 'active'",
                [account_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let stored = row.as_ref().and_then(|(_, hash, pepper_id, ..)| hash.as_deref().zip(pepper_id.as_deref()));
        let key_ok = auth_key_matches(pepper, stored, auth_key)?;
        let Some((login, _, _, totp_secret, totp_last_step)) = row.filter(|_| key_ok) else {
            record_failure(&tx, session_key, now, ATTEMPT_WINDOW_MS, true)?;
            tx.commit()?;
            return Ok(TotpOutcome::InvalidCredentials);
        };
        if let Some(sealed) = totp_secret {
            let totp = open_totp(pepper, account_id, &login, &sealed)?;
            if totp_step(&totp, code, now, totp_last_step).is_none() {
                record_failure(&tx, session_key, now, ATTEMPT_WINDOW_MS, true)?;
                tx.commit()?;
                return Ok(TotpOutcome::InvalidCode);
            }
        }
        tx.execute(
            "UPDATE accounts SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL, updated_at = ?1
             WHERE id = ?2",
            params![now, account_id],
        )?;
        tx.execute("DELETE FROM login_attempts WHERE key = ?1", [session_key.as_slice()])?;
        tx.commit()?;
        Ok(TotpOutcome::Done)
    }

    /// Operator override for a lost authenticator: turns TOTP off for `login` (normalised).
    pub fn totp_off(&self, login: &str) -> Result<(), ControlError> {
        if self.clear_totp("login", login)? {
            Ok(())
        } else {
            Err(ControlError::UnknownLogin(login.to_owned()))
        }
    }

    /// Admin override for a lost authenticator: turns TOTP (and a pending enrolment) off for
    /// account `account_id`. `false` for an unknown id; already off is not an error.
    pub fn totp_off_by_id(&self, account_id: &str) -> Result<bool, ControlError> {
        self.clear_totp("id", account_id)
    }

    /// The one UPDATE behind both overrides; `column` is a literal chosen by the callers above.
    fn clear_totp(&self, column: &'static str, value: &str) -> Result<bool, ControlError> {
        let now = self.now();
        let updated = self.lock().execute(
            &format!(
                "UPDATE accounts SET totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL, updated_at = ?1
                 WHERE {column} = ?2"
            ),
            params![now, value],
        )?;
        Ok(updated > 0)
    }

    /// Replaces every setup code of a `pending_setup` account with one new code, so a lost or
    /// expired code can be reissued and an earlier one never works again.
    pub fn replace_setup_code(&self, account_id: &str) -> Result<SetupCodeOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status: Option<String> =
            tx.query_row("SELECT status FROM accounts WHERE id = ?1", [account_id], |r| r.get(0)).optional()?;
        let Some(status) = status else { return Ok(SetupCodeOutcome::Unknown) };
        let status = AccountStatus::parse(&status)?;
        if status != AccountStatus::PendingSetup {
            return Ok(SetupCodeOutcome::NotPending(status));
        }
        // Claimed codes go too: a registration that claimed one and then fails must not give
        // a replaced code back.
        tx.execute("DELETE FROM setup_codes WHERE account_id = ?1", [account_id])?;
        let code = insert_setup_code(&tx, account_id, now)?;
        tx.commit()?;
        Ok(SetupCodeOutcome::Issued(code))
    }

    /// Marks the account `deleted` and revokes its sessions in one transaction, recording the
    /// trash entry its tenant file is to be moved to; the record is cleared once the move is
    /// done. Deleting an account that is already deleted changes nothing.
    pub fn delete_account(&self, account_id: &str) -> Result<DeleteOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, Option<i64>, Option<String>)> = tx
            .query_row("SELECT status, deleted_at, trash_pending FROM accounts WHERE id = ?1", [account_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((status, deleted_at, trash_pending)) = row else { return Ok(DeleteOutcome::Unknown) };
        if AccountStatus::parse(&status)? == AccountStatus::Deleted {
            return Ok(DeleteOutcome::Deleted { deleted_at: deleted_at.unwrap_or(now), trash_entry: trash_pending });
        }
        // A reset whose move is still pending is replaced: the same files now go to the
        // delete entry, whose purge also removes the account's rows.
        let entry = TrashEntry::new(account_id, now, TrashKind::Delete).name();
        tx.execute(
            "UPDATE accounts SET status = 'deleted', deleted_at = ?1, updated_at = ?1, trash_pending = ?2 WHERE id = ?3",
            params![now, entry, account_id],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE account_id = ?2 AND revoked_at IS NULL",
            params![now, account_id],
        )?;
        tx.commit()?;
        Ok(DeleteOutcome::Deleted { deleted_at: now, trash_entry: Some(entry) })
    }

    /// Wipes an active or disabled account back to `pending_setup` under the same id and login:
    /// vault document, auth fields and TOTP cleared, sessions revoked, earlier setup codes
    /// replaced by a new one, and the trash entry for the old tenant file recorded, all in one
    /// transaction.
    pub fn reset_account(&self, account_id: &str) -> Result<ResetOutcome, ControlError> {
        let now = self.now();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let status: Option<String> =
            tx.query_row("SELECT status FROM accounts WHERE id = ?1", [account_id], |r| r.get(0)).optional()?;
        let Some(status) = status else { return Ok(ResetOutcome::Unknown) };
        if !matches!(AccountStatus::parse(&status)?, AccountStatus::Active | AccountStatus::Disabled) {
            return Ok(ResetOutcome::NotActive);
        }
        let entry = TrashEntry::new(account_id, now, TrashKind::Reset).name();
        tx.execute(
            "UPDATE accounts SET status = 'pending_setup', auth_hash = NULL, pepper_id = NULL,
                 vault_id = NULL, salt = NULL, kdf_params = NULL, wrapped_key = NULL, key_check = NULL,
                 vault_updated_at = NULL, doc_version = NULL, doc_mac = NULL,
                 totp_secret = NULL, totp_pending = NULL, totp_last_step = NULL,
                 trash_pending = ?1, updated_at = ?2
             WHERE id = ?3",
            params![entry, now, account_id],
        )?;
        tx.execute(
            "UPDATE sessions SET revoked_at = ?1 WHERE account_id = ?2 AND revoked_at IS NULL",
            params![now, account_id],
        )?;
        tx.execute("DELETE FROM setup_codes WHERE account_id = ?1", [account_id])?;
        let setup_code = insert_setup_code(&tx, account_id, now)?;
        tx.commit()?;
        Ok(ResetOutcome::Reset { setup_code, trash_entry: entry, at: now })
    }

    /// Every recorded tenant move that has not happened yet: `(account id, trash entry)`.
    pub fn pending_trash_moves(&self) -> Result<Vec<(String, String)>, ControlError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT id, trash_pending FROM accounts WHERE trash_pending IS NOT NULL")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn trash_pending(&self, account_id: &str) -> Result<Option<String>, ControlError> {
        let pending: Option<Option<String>> = self
            .lock()
            .query_row("SELECT trash_pending FROM accounts WHERE id = ?1", [account_id], |r| r.get(0))
            .optional()?;
        Ok(pending.flatten())
    }

    /// Clears the record once the move into `entry` is done. A record that changed meanwhile
    /// (a delete replacing a pending reset) is left for its own move.
    pub fn clear_trash_pending(&self, account_id: &str, entry: &str) -> Result<(), ControlError> {
        self.lock().execute(
            "UPDATE accounts SET trash_pending = NULL WHERE id = ?1 AND trash_pending = ?2",
            params![account_id, entry],
        )?;
        Ok(())
    }

    /// Removes a deleted account's control rows when its trash entry is purged; returns whether
    /// it did. Only an account still `deleted` is touched: a reset keeps the id, so a row in any
    /// other status is a live account. Its login becomes free for a new account afterwards.
    pub fn purge_deleted_account(&self, account_id: &str) -> Result<bool, ControlError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = tx
            .query_row("SELECT 1 FROM accounts WHERE id = ?1 AND status = 'deleted'", [account_id], |_| Ok(()))
            .optional()?
            .is_some();
        if !deleted {
            return Ok(false);
        }
        // Rows referring to the account first: they reference it.
        for table in ["devices", "sessions", "setup_codes"] {
            tx.execute(&format!("DELETE FROM {table} WHERE account_id = ?1"), [account_id])?;
        }
        tx.execute("DELETE FROM accounts WHERE id = ?1 AND status = 'deleted'", [account_id])?;
        tx.commit()?;
        Ok(true)
    }
}

fn totp_builder(login: &str) -> totp_rs::Builder {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_skew(TOTP_SKEW)
        .with_step_duration(TOTP_STEP_SECS)
        .with_account_name(login)
        .with_issuer(Some(TOTP_ISSUER))
}

fn totp_error(e: totp_rs::TotpError) -> ControlError {
    ControlError::Corrupt(format!("TOTP: {e}"))
}

fn totp_aad(account_id: &str) -> Vec<u8> {
    [TOTP_AAD_PREFIX, account_id.as_bytes()].concat()
}

fn totp_key(pepper: &Pepper, pepper_id: &str) -> Result<[u8; 32], ControlError> {
    pepper.hmac(pepper_id, TOTP_KEY_LABEL).ok_or_else(|| ControlError::Pepper(format!("no key with id {pepper_id}")))
}

/// `<pepper id length: u8><pepper id><nonce 24><ciphertext||tag>` under the current pepper.
fn seal_totp(pepper: &Pepper, account_id: &str, seed: &[u8]) -> Result<Vec<u8>, ControlError> {
    let id = pepper.current_id.as_bytes();
    let id_len = u8::try_from(id.len()).map_err(|_| ControlError::Pepper("pepper id is too long".into()))?;
    let key = totp_key(pepper, &pepper.current_id)?;
    let mut nonce = [0u8; TOTP_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(ControlError::Random)?;
    let aad = totp_aad(account_id);
    let ct = XChaCha20Poly1305::new((&key).into())
        .encrypt(&XNonce::from(nonce), Payload { msg: seed, aad: &aad })
        .map_err(|_| ControlError::Corrupt("cannot seal the TOTP seed".into()))?;
    let mut out = Vec::with_capacity(1 + id.len() + TOTP_NONCE_LEN + ct.len());
    out.push(id_len);
    out.extend_from_slice(id);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_totp(pepper: &Pepper, account_id: &str, login: &str, sealed: &[u8]) -> Result<totp_rs::Totp, ControlError> {
    let corrupt = || ControlError::Corrupt("sealed TOTP seed".into());
    let (&id_len, rest) = sealed.split_first().ok_or_else(corrupt)?;
    let id_len = usize::from(id_len);
    if rest.len() < id_len + TOTP_NONCE_LEN {
        return Err(corrupt());
    }
    let (id, rest) = rest.split_at(id_len);
    let (nonce, ct) = rest.split_at(TOTP_NONCE_LEN);
    let pepper_id = std::str::from_utf8(id).map_err(|_| corrupt())?;
    let key = totp_key(pepper, pepper_id)?;
    let nonce = <&XNonce>::try_from(nonce).map_err(|_| corrupt())?;
    let aad = totp_aad(account_id);
    let seed = XChaCha20Poly1305::new((&key).into())
        .decrypt(nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| corrupt())?;
    totp_builder(login).with_secret(seed).build().map_err(totp_error)
}

/// The step `code` belongs to when it is valid now (±1 step) and later than `last_step`.
fn totp_step(totp: &totp_rs::Totp, code: &str, now_ms: i64, last_step: Option<i64>) -> Option<i64> {
    let now_secs = u64::try_from(now_ms.div_euclid(1000)).ok()?;
    let step = i64::try_from(totp.check(code, now_secs)?).ok()?;
    last_step.is_none_or(|last| step > last).then_some(step)
}

/// HMAC(pepper, auth key) under the current pepper id, the only form an auth key is stored in.
fn current_auth_hash(pepper: &Pepper, auth_key: &[u8; 32]) -> Result<[u8; 32], ControlError> {
    pepper
        .hmac(&pepper.current_id, auth_key)
        .ok_or_else(|| ControlError::Pepper(format!("no key with id {}", pepper.current_id)))
}

/// Compares `auth_key` with a stored `(hash, pepper_id)` in constant time. Without a stored
/// hash (unknown login, account never set up) it still computes one HMAC, so the missing
/// account is not visible in the response time.
fn auth_key_matches(pepper: &Pepper, stored: Option<(&[u8], &str)>, auth_key: &[u8; 32]) -> Result<bool, ControlError> {
    match stored {
        Some((hash, pepper_id)) => {
            let mac = pepper
                .hmac(pepper_id, auth_key)
                .ok_or_else(|| ControlError::Pepper(format!("no key with id {pepper_id}")))?;
            Ok(mac.as_slice().ct_eq(hash).into())
        }
        None => {
            let mac = current_auth_hash(pepper, auth_key)?;
            let _ = std::hint::black_box(mac.as_slice().ct_eq(&[0u8; 32]));
            Ok(false)
        }
    }
}

/// Remaining lock time of a counter, when it is locked.
fn locked_for(conn: &Connection, key: &[u8; 32], now: i64) -> Result<Option<i64>, ControlError> {
    let until: Option<i64> = conn
        .query_row("SELECT locked_until FROM login_attempts WHERE key = ?1", [key.as_slice()], |r| r.get(0))
        .optional()?;
    Ok(until.filter(|&until| until > now).map(|until| until - now))
}

fn recent_failures(conn: &Connection, key: &[u8; 32], now: i64, window_ms: i64) -> Result<i64, ControlError> {
    let row: Option<(i64, i64)> = conn
        .query_row("SELECT fails, window_start FROM login_attempts WHERE key = ?1", [key.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(row.filter(|&(_, start)| now - start < window_ms).map_or(0, |(fails, _)| fails))
}

/// Counts one failure. With `lock`, the fifth and later failures within the window lock the
/// counter for 1 s, doubling per further failure up to 15 minutes.
fn record_failure(conn: &Connection, key: &[u8; 32], now: i64, window_ms: i64, lock: bool) -> Result<(), ControlError> {
    count_failure(conn, key, now, window_ms, lock.then_some(LOCK_AFTER_FAILS))
}

/// The second-factor counter of one account. Account ids are random and not secret, so a plain
/// hash keeps them apart from the keyed login and network counters.
fn totp_counter_key(account_id: &str) -> [u8; 32] {
    hash_token(&format!("totp\0{account_id}"))
}

/// `record_failure` with the lock threshold given: from the `lock_after`-th failure on.
fn count_failure(
    conn: &Connection,
    key: &[u8; 32],
    now: i64,
    window_ms: i64,
    lock_after: Option<i64>,
) -> Result<(), ControlError> {
    let row: Option<(i64, i64)> = conn
        .query_row("SELECT fails, window_start FROM login_attempts WHERE key = ?1", [key.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let (fails, window_start) = match row {
        Some((fails, start)) if now - start < window_ms => (fails + 1, start),
        _ => (1, now),
    };
    let locked_until = if let Some(lock_after) = lock_after.filter(|&n| fails >= n) {
        let doublings = (fails - lock_after).min(20) as u32;
        now + (1000i64 << doublings).min(MAX_LOCK_MS)
    } else {
        0
    };
    conn.execute(
        "INSERT INTO login_attempts (key, fails, window_start, locked_until) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET
             fails = excluded.fails, window_start = excluded.window_start, locked_until = excluded.locked_until",
        params![key.to_vec(), fails, window_start, locked_until],
    )?;
    Ok(())
}

fn upsert_device(conn: &Connection, account_id: &str, device: &DeviceInfo, ip: &str, now: i64) -> Result<(), ControlError> {
    conn.execute(
        "INSERT INTO devices (account_id, id, name, platform, app_version, created_at, last_seen_at, last_ip)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7)
         ON CONFLICT(account_id, id) DO UPDATE SET
             name = excluded.name, platform = excluded.platform, app_version = excluded.app_version,
             last_seen_at = excluded.last_seen_at, last_ip = excluded.last_ip",
        params![account_id, device.id, device.name, device.platform, device.app_version, now, ip],
    )?;
    Ok(())
}

/// Mints a session for the device, revoking the device's earlier sessions: one live session
/// per device, so a re-sign-in leaves no forgotten token behind.
fn start_session(conn: &Connection, account_id: &str, device_id: &str, now: i64) -> Result<NewSession, ControlError> {
    conn.execute(
        "UPDATE sessions SET revoked_at = ?1 WHERE account_id = ?2 AND device_id = ?3 AND revoked_at IS NULL",
        params![now, account_id, device_id],
    )?;
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(ControlError::Random)?;
    let token = format!("{SESSION_TOKEN_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));
    let expires_at = now + SESSION_IDLE_MS;
    conn.execute(
        "INSERT INTO sessions (token_hash, account_id, device_id, created_at, last_used_at, expires_at, revoked_at)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, NULL)",
        params![hash_token(&token).to_vec(), account_id, device_id, now, expires_at],
    )?;
    Ok(NewSession { token, expires_at })
}

/// The first 30 bits as 6 Crockford base32 characters, the shape of a Secret Key id.
fn crockford_6(bytes: &[u8; 32]) -> String {
    let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    (0..6u32).map(|i| CROCKFORD[((value >> (27 - 5 * i)) & 0x1f) as usize] as char).collect()
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn insert_setup_code(tx: &rusqlite::Transaction<'_>, account_id: &str, now: i64) -> Result<SetupCode, ControlError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(ControlError::Random)?;
    let code = crockford_128(&raw);
    let expires_at = now + SETUP_CODE_TTL_MS;
    // 128 random bits: a plain SHA-256 is enough, no slow hash needed.
    tx.execute(
        "INSERT INTO setup_codes (code_hash, account_id, expires_at, used_at) VALUES (?1, ?2, ?3, NULL)",
        params![hash_setup_code(&code).to_vec(), account_id, expires_at],
    )?;
    Ok(SetupCode { code, expires_at })
}

fn random_account_id() -> Result<String, ControlError> {
    let mut id = String::with_capacity(ACCOUNT_ID_LEN);
    let mut buf = [0u8; 32];
    while id.len() < ACCOUNT_ID_LEN {
        getrandom::fill(&mut buf).map_err(ControlError::Random)?;
        // Rejection sampling keeps every character equally likely (252 = 7 * 36).
        for &b in buf.iter().filter(|&&b| b < 252) {
            if id.len() == ACCOUNT_ID_LEN {
                break;
            }
            id.push(ACCOUNT_ID_ALPHABET[usize::from(b % 36)] as char);
        }
    }
    Ok(id)
}

/// 16 bytes as 26 Crockford base32 characters (big-endian, the last 2 bits zero-padded).
fn crockford_128(bytes: &[u8; 16]) -> String {
    let value = u128::from_be_bytes(*bytes);
    (0..26u32)
        .map(|i| {
            let end = 5 * i + 5;
            let index = if end <= 128 { value >> (128 - end) } else { value << (end - 128) } & 0x1f;
            CROCKFORD[index as usize] as char
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

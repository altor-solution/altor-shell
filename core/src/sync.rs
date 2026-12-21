//! Vault sync client for altor-server.
//!
//! The server only ever holds ciphertext, and it is trusted for availability, not integrity:
//! every row it returns is authenticated with the vault key ([`verify_row`]) before it touches
//! the local store, rows older than the synced local version are refused as replays, and a
//! newer vault document is only queued after its key check opens under the key this device
//! already holds. A cycle first confirms the server holds this vault, then pulls, then pushes,
//! resolving conflicts last-write-wins by `updated_at` (a tie goes to the server).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use altor_proto::{ErrorBody, ItemRecord, ItemsPage, PushItem, PushResult, VAULT_DOC_VERSION, VAULT_ID_HEADER, VaultDoc};
use reqwest::{RequestBuilder, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc as tokio_mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::store::{ApplyOutcome, RawRow, Store, StoreError, VaultRow};
use crate::vault::{
    ACCOUNT_SECRET_ID, KEY_LEN, VaultError, open_vault_row, remote_account_item_wins, verify_row, verify_vault_row,
};

/// Interval between background cycles.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(60);
/// Quiet time after a local change before it is pushed.
pub const CHANGE_DEBOUNCE: Duration = Duration::from_secs(2);
/// Cap of the retry delay after failed cycles.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);
/// Longest a stopping engine spends on its last cycle (lock, exit).
pub const FINAL_PUSH_TIMEOUT: Duration = Duration::from_secs(3);

const PUSH_BATCH_ITEMS: usize = 500;
const PUSH_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Push rounds per cycle; conflicts left after the last round wait for the next cycle.
const PUSH_ROUNDS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------------------------
// Config

/// Where and how to reach the sync server. Lives in the vault's settings item, so it is itself
/// end-to-end encrypted and synced.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConfig {
    pub url: String,
    pub token: String,
}

impl fmt::Debug for SyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncConfig")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Accepts `https://` URLs, and plain `http://` only to this machine (`localhost`,
/// `127.0.0.1`, `[::1]`), so the token and ciphertext never cross a network unencrypted.
pub fn validate_url(url: &str) -> Result<reqwest::Url, SyncError> {
    let invalid = || SyncError::InvalidUrl(url.to_owned());
    let parsed = reqwest::Url::parse(url).map_err(|_| invalid())?;
    let host = parsed.host_str().unwrap_or_default();
    let ok = match parsed.scheme() {
        "https" => !host.is_empty(),
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    };
    if ok { Ok(parsed) } else { Err(invalid()) }
}

/// [`validate_url`] for an account server, which may also carry no user name or password: the address is shown in
/// messages and kept as the vault's account label. The error never repeats the address: a setup or add-device link
/// pasted in its place holds a setup code or the Secret Key.
pub(crate) fn validate_account_url(url: &str) -> Result<reqwest::Url, SyncError> {
    let has_userinfo = match reqwest::Url::parse(url) {
        Ok(parsed) => !parsed.username().is_empty() || parsed.password().is_some(),
        Err(_) => url.contains('@'),
    };
    if has_userinfo {
        return Err(SyncError::InvalidUrl("(the address must not contain a user name or password)".to_owned()));
    }
    validate_url(url).map_err(|_| SyncError::InvalidUrl("(the address entered is not shown)".to_owned()))
}

/// The HTTP client for account servers. It follows no redirect: a repeated request would hand the sign-in key or the
/// session to an address nobody checked.
pub(crate) fn account_http() -> Result<reqwest::Client, SyncError> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SyncError::Offline(e.to_string()))
}

// ---------------------------------------------------------------------------------------------
// Errors and status

#[derive(Debug)]
pub enum SyncError {
    /// Not `https://` (or plain `http://` to a non-loopback host), or not a URL at all.
    InvalidUrl(String),
    /// The server could not be reached or the connection dropped.
    Offline(String),
    /// The server refused the access token.
    Unauthorized,
    /// The server holds a vault with a different id; nothing was transferred.
    VaultMismatch,
    /// Second-device setup against a server that holds no vault yet.
    NoVaultOnServer,
    /// A row received during second-device setup failed its integrity check.
    Integrity(String),
    /// The second-device target database already exists; the caller moves it aside first.
    TargetExists(PathBuf),
    /// Any other HTTP failure.
    Http { status: u16, message: String },
    /// The server answered with a body that is not the expected shape.
    Protocol(String),
    Vault(VaultError),
    Store(StoreError),
    Io(std::io::Error),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::InvalidUrl(url) => write!(
                f,
                "sync URL must use https:// (http:// only for localhost): {url}"
            ),
            SyncError::Offline(e) => write!(f, "sync server unreachable: {e}"),
            SyncError::Unauthorized => f.write_str("sync token rejected by the server"),
            SyncError::VaultMismatch => f.write_str("server holds a different vault"),
            SyncError::NoVaultOnServer => f.write_str("no vault on server"),
            SyncError::Integrity(id) => write!(f, "server item {id} failed verification"),
            SyncError::TargetExists(p) => write!(f, "{} already exists", p.display()),
            SyncError::Http { status, message } => write!(f, "sync server error {status}: {message}"),
            SyncError::Protocol(e) => write!(f, "unexpected sync server response: {e}"),
            SyncError::Vault(e) => write!(f, "{e}"),
            SyncError::Store(e) => write!(f, "{e}"),
            SyncError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        SyncError::Store(e)
    }
}

impl From<VaultError> for SyncError {
    fn from(e: VaultError) -> Self {
        SyncError::Vault(e)
    }
}

impl From<std::io::Error> for SyncError {
    fn from(e: std::io::Error) -> Self {
        SyncError::Io(e)
    }
}

impl SyncError {
    /// How a failed cycle shows in the status stream.
    pub fn status(&self) -> SyncStatus {
        match self {
            SyncError::Offline(_) => SyncStatus::Offline,
            other => SyncStatus::Error(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncStatus {
    Idle,
    Syncing,
    /// Last successful cycle, Unix milliseconds.
    Synced(i64),
    Offline,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    Status(SyncStatus),
    /// Items the cycle changed locally; the UI re-reads only these (`UnlockedVault::reload`).
    ItemsChanged(Vec<String>),
    /// A newer vault document (password changed on another device) is queued; the next
    /// password unlock adopts it.
    VaultPending,
    /// The account session has ended (revoked, expired, or the account was disabled). The engine makes no further
    /// request; local edits stay queued for an engine started with a new session (`account::login`).
    SignedOut,
}

/// Outcome of one completed cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Items changed locally by remote versions.
    pub changed: Vec<String>,
    /// Remote rows refused: failed verification, or replays of older versions.
    pub rejected: usize,
    /// The server's newer vault document failed verification and was not queued.
    pub vault_doc_rejected: bool,
    /// A newer vault document was queued this cycle.
    pub vault_pending: bool,
}

impl SyncReport {
    pub fn status(&self) -> SyncStatus {
        if self.vault_doc_rejected {
            SyncStatus::Error("server vault doc failed verification".to_owned())
        } else if self.rejected > 0 {
            SyncStatus::Error(format!("{} items failed verification", self.rejected))
        } else {
            SyncStatus::Synced(now_unix_ms())
        }
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// Wire encoding

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding, as the server expects.
pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(B64_ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Standard base64, padding optional. `None` on any other character.
pub(crate) fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub(crate) fn doc_from_row(row: &VaultRow) -> VaultDoc {
    VaultDoc {
        version: VAULT_DOC_VERSION,
        vault_id: row.vault_id.clone(),
        salt: b64_encode(&row.salt),
        kdf_params: serde_json::from_str(&row.kdf_params).unwrap_or(serde_json::Value::Null),
        wrapped_key: b64_encode(&row.wrapped_key),
        key_check: b64_encode(&row.key_check),
        updated_at: row.updated_at,
        mac: b64_encode(&row.mac),
    }
}

/// A server vault document as a clean local row; `None` when a binary field is not base64 or the
/// document is of another format version (an earlier one carries no MAC).
pub(crate) fn row_from_doc(doc: &VaultDoc) -> Option<VaultRow> {
    if doc.version != VAULT_DOC_VERSION {
        return None;
    }
    Some(VaultRow {
        vault_id: doc.vault_id.clone(),
        salt: b64_decode(&doc.salt)?,
        kdf_params: doc.kdf_params.to_string(),
        wrapped_key: b64_decode(&doc.wrapped_key)?,
        key_check: b64_decode(&doc.key_check)?,
        updated_at: doc.updated_at,
        mac: b64_decode(&doc.mac)?,
        dirty: false,
    })
}

fn row_from_record(rec: &ItemRecord) -> Option<RawRow> {
    Some(RawRow {
        id: rec.id.clone(),
        kind: rec.kind.clone(),
        rev: rec.rev,
        ciphertext: b64_decode(&rec.ciphertext)?,
        deleted: rec.deleted,
        updated_at: rec.updated_at,
        dirty: false,
    })
}

fn push_item(row: &RawRow) -> PushItem {
    PushItem {
        id: row.id.clone(),
        kind: row.kind.clone(),
        base_rev: row.rev,
        ciphertext: b64_encode(&row.ciphertext),
        deleted: row.deleted,
        updated_at: row.updated_at,
    }
}

/// Splits pushes into requests of at most [`PUSH_BATCH_ITEMS`] items and roughly
/// [`PUSH_BATCH_BYTES`] of body; a single larger item still goes alone.
fn batches(items: Vec<PushItem>) -> Vec<Vec<PushItem>> {
    let mut out = Vec::new();
    let mut current: Vec<PushItem> = Vec::new();
    let mut size = 0usize;
    for item in items {
        let item_size = item.ciphertext.len() + item.id.len() + item.kind.len() + 128;
        if !current.is_empty()
            && (current.len() == PUSH_BATCH_ITEMS || size + item_size > PUSH_BATCH_BYTES)
        {
            out.push(std::mem::take(&mut current));
            size = 0;
        }
        size += item_size;
        current.push(item);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Runs store work (SQLite, AEAD checks) off the async executor.
pub(crate) async fn blocking<T, F>(f: F) -> Result<T, SyncError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, SyncError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SyncError::Io(std::io::Error::other(e.to_string())))?
}

// ---------------------------------------------------------------------------------------------
// HTTP client

enum PutVault {
    Stored,
    /// The server holds a newer document; carries it.
    Stale(VaultDoc),
}

/// HTTP client for one sync server.
pub struct SyncClient {
    http: reqwest::Client,
    base: String,
    token: Zeroizing<String>,
    /// The token is an account session, which can end.
    account_mode: bool,
}

impl fmt::Debug for SyncClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl SyncClient {
    /// Fails on a URL [`validate_url`] rejects.
    pub fn new(cfg: &SyncConfig) -> Result<SyncClient, SyncError> {
        validate_url(&cfg.url)?;
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| SyncError::Offline(e.to_string()))?;
        Ok(SyncClient {
            http,
            base: cfg.url.trim_end_matches('/').to_owned(),
            token: Zeroizing::new(cfg.token.clone()),
            account_mode: false,
        })
    }

    /// A client for an account server, signed in with a session token.
    pub fn for_session(url: &str, token: &str) -> Result<SyncClient, SyncError> {
        validate_account_url(url)?;
        Ok(SyncClient {
            http: account_http()?,
            base: url.trim_end_matches('/').to_owned(),
            token: Zeroizing::new(token.to_owned()),
            account_mode: true,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn send(&self, req: RequestBuilder) -> Result<Response, SyncError> {
        req.bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| SyncError::Offline(e.to_string()))
    }

    async fn error_for(&self, resp: Response) -> SyncError {
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED && !self.account_mode {
            return SyncError::Unauthorized;
        }
        let message = resp
            .json::<ErrorBody>()
            .await
            .map(|b| b.error)
            .unwrap_or_default();
        // Only the account server itself can end a session, not a proxy or a login page in between.
        if status == StatusCode::UNAUTHORIZED && message == "unauthorized" {
            return SyncError::Unauthorized;
        }
        if status == StatusCode::CONFLICT && message == "vault_mismatch" {
            return SyncError::VaultMismatch;
        }
        SyncError::Http {
            status: status.as_u16(),
            message,
        }
    }

    async fn body<T: serde::de::DeserializeOwned>(resp: Response) -> Result<T, SyncError> {
        resp.json::<T>().await.map_err(|e| {
            if e.is_decode() {
                SyncError::Protocol(e.to_string())
            } else {
                SyncError::Offline(e.to_string())
            }
        })
    }

    pub(crate) async fn get_vault(&self) -> Result<Option<VaultDoc>, SyncError> {
        let resp = self.send(self.http.get(self.url("/v1/vault"))).await?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(None),
            s if s.is_success() => Ok(Some(Self::body(resp).await?)),
            _ => Err(self.error_for(resp).await),
        }
    }

    /// `GET /v1/health`: the server answers at all. Sent without the token.
    pub async fn health(&self) -> Result<(), SyncError> {
        let resp = self
            .http
            .get(self.url("/v1/health"))
            .send()
            .await
            .map_err(|e| SyncError::Offline(e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(self.error_for(resp).await)
        }
    }

    /// Id of the vault the server holds, `None` while it holds none. Needs a valid token; reads
    /// and writes nothing else, so it is safe to call before deciding to sync.
    pub async fn server_vault_id(&self) -> Result<Option<String>, SyncError> {
        Ok(self.get_vault().await?.map(|doc| doc.vault_id))
    }

    async fn put_vault(&self, doc: &VaultDoc) -> Result<PutVault, SyncError> {
        let resp = self.send(self.http.put(self.url("/v1/vault")).json(doc)).await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(PutVault::Stored);
        }
        if status == StatusCode::CONFLICT {
            let text = resp.text().await.map_err(|e| SyncError::Offline(e.to_string()))?;
            if let Ok(current) = serde_json::from_str::<VaultDoc>(&text) {
                return Ok(PutVault::Stale(current));
            }
            // An account server takes a vault document only together with the credentials it is wrapped under.
            if let Ok(body) = serde_json::from_str::<ErrorBody>(&text)
                && body.error == "use_change_credentials"
            {
                return Err(SyncError::Http { status: status.as_u16(), message: body.error });
            }
            return Err(SyncError::VaultMismatch);
        }
        Err(self.error_for(resp).await)
    }

    async fn get_items(&self, vault_id: &str, since: i64) -> Result<ItemsPage, SyncError> {
        let req = self
            .http
            .get(self.url(&format!("/v1/items?since={since}")))
            .header(VAULT_ID_HEADER, vault_id);
        let resp = self.send(req).await?;
        if !resp.status().is_success() {
            return Err(self.error_for(resp).await);
        }
        Self::body(resp).await
    }

    async fn post_items(&self, vault_id: &str, items: &[PushItem]) -> Result<PushResult, SyncError> {
        let req = self
            .http
            .post(self.url("/v1/items"))
            .header(VAULT_ID_HEADER, vault_id)
            .json(items);
        let resp = self.send(req).await?;
        if !resp.status().is_success() {
            return Err(self.error_for(resp).await);
        }
        Self::body(resp).await
    }

    /// One full cycle: vault identity and document, pull, push. `key` authenticates every
    /// remote row before it is applied. On error, unpushed rows simply stay dirty.
    pub async fn sync(
        &self,
        store: &Store,
        key: &Arc<Zeroizing<[u8; KEY_LEN]>>,
    ) -> Result<SyncReport, SyncError> {
        let s = store.clone();
        let local = blocking(move || Ok(s.vault_row()?))
            .await?
            .ok_or(SyncError::Vault(VaultError::NoVault))?;
        let mut report = SyncReport::default();
        self.sync_vault_doc(store, key, &local, &mut report).await?;
        self.pull(store, key, &local.vault_id, &mut report).await?;
        self.push(store, key, &local.vault_id, &mut report).await?;
        Ok(report)
    }

    /// Confirms the server holds this vault (aborting the cycle otherwise, before any item is
    /// read or written), uploads the local document when the server has none or an older one,
    /// and queues a newer one only after it verifies against `key`.
    async fn sync_vault_doc(
        &self,
        store: &Store,
        key: &Arc<Zeroizing<[u8; KEY_LEN]>>,
        local: &VaultRow,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        let remote = match self.get_vault().await? {
            None => {
                match self.put_vault(&doc_from_row(local)).await? {
                    PutVault::Stored => {
                        // A server without a vault holds none of the rows either (a new server, or one that was
                        // reset after this device last synced): everything goes up again.
                        let (s, at) = (store.clone(), local.updated_at);
                        blocking(move || {
                            s.clear_vault_dirty(at)?;
                            Ok(s.mark_all_for_upload()?)
                        })
                        .await?;
                        return Ok(());
                    }
                    PutVault::Stale(remote) => remote,
                }
            }
            Some(remote) => remote,
        };
        if remote.vault_id != local.vault_id {
            return Err(SyncError::VaultMismatch);
        }
        let remote = if local.dirty && local.updated_at >= remote.updated_at {
            match self.put_vault(&doc_from_row(local)).await? {
                PutVault::Stored => {
                    let (s, at) = (store.clone(), local.updated_at);
                    blocking(move || Ok(s.clear_vault_dirty(at)?)).await?;
                    return Ok(());
                }
                PutVault::Stale(newer) if newer.vault_id == local.vault_id => newer,
                PutVault::Stale(_) => return Err(SyncError::VaultMismatch),
            }
        } else {
            remote
        };
        if remote.updated_at <= local.updated_at {
            return Ok(());
        }
        let Some(row) = row_from_doc(&remote) else {
            report.vault_doc_rejected = true;
            return Ok(());
        };
        let (s, key, snapshot) = (store.clone(), key.clone(), local.updated_at);
        let (rejected, queued) = blocking(move || {
            if verify_vault_row(&key, &row).is_err() {
                return Ok((true, false));
            }
            if s.pending_vault()?.as_ref() == Some(&row) {
                return Ok((false, false));
            }
            Ok((false, s.set_pending_vault(&row, snapshot)?))
        })
        .await?;
        report.vault_doc_rejected |= rejected;
        report.vault_pending |= queued;
        Ok(())
    }

    async fn pull(
        &self,
        store: &Store,
        key: &Arc<Zeroizing<[u8; KEY_LEN]>>,
        vault_id: &str,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        let s = store.clone();
        let since = blocking(move || Ok(s.last_pulled_rev()?)).await?;
        let page = self.get_items(vault_id, since).await?;
        let (s, key) = (store.clone(), key.clone());
        let (changed, rejected) = blocking(move || {
            let mut changed = Vec::new();
            let mut rejected = 0usize;
            // Advanced past refused rows too, so a hostile row cannot wedge later pulls.
            let mut latest = since;
            for rec in &page.items {
                latest = latest.max(rec.rev);
                match row_from_record(rec) {
                    Some(row) if verify_row(&key, &row).is_ok() => match apply_verified(&s, &key, &row)? {
                        ApplyOutcome::Applied => changed.push(row.id),
                        ApplyOutcome::Replay => rejected += 1,
                        ApplyOutcome::Unchanged | ApplyOutcome::KeptLocal => {}
                    },
                    _ => rejected += 1,
                }
            }
            if latest > since {
                s.set_last_pulled_rev(latest)?;
            }
            Ok((changed, rejected))
        })
        .await?;
        report.changed.extend(changed);
        report.rejected += rejected;
        Ok(())
    }

    async fn push(
        &self,
        store: &Store,
        key: &Arc<Zeroizing<[u8; KEY_LEN]>>,
        vault_id: &str,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        for _ in 0..PUSH_ROUNDS {
            let s = store.clone();
            let dirty: Vec<RawRow> = blocking(move || Ok(s.dirty_rows()?)).await?;
            if dirty.is_empty() {
                return Ok(());
            }
            let pushed_at: HashMap<String, i64> =
                dirty.iter().map(|r| (r.id.clone(), r.updated_at)).collect();
            let items: Vec<PushItem> = dirty.iter().map(push_item).collect();
            let mut conflicted = false;
            for batch in batches(items) {
                let result = self.post_items(vault_id, &batch).await?;
                conflicted |= !result.conflicts.is_empty();
                let (s, key, pushed_at) = (store.clone(), key.clone(), pushed_at.clone());
                let outcome = blocking(move || {
                    for applied in &result.applied {
                        if let Some(at) = pushed_at.get(&applied.id) {
                            s.mark_synced(&applied.id, applied.rev, *at)?;
                        }
                    }
                    resolve_conflicts(&s, &key, &result.conflicts)
                })
                .await?;
                report.changed.extend(outcome.changed);
                report.rejected += outcome.rejected;
            }
            if !conflicted {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// The later version of a row wins, except that the account item holding the later Secret Key does whatever its date.
fn apply_verified(store: &Store, key: &[u8; KEY_LEN], row: &RawRow) -> Result<ApplyOutcome, StoreError> {
    if row.id == ACCOUNT_SECRET_ID {
        store.apply_remote_unless(row, |local| remote_account_item_wins(key, row, local))
    } else {
        store.apply_remote(row)
    }
}

#[derive(Default)]
struct ConflictOutcome {
    changed: Vec<String>,
    rejected: usize,
}

/// Settles push conflicts: the server's current row wins unless the local edit is strictly
/// newer, in which case the local row is rebased onto the server revision and pushed again.
/// A server row that fails verification was not written by any key holder: it is counted as
/// rejected and the local authentic edit is rebased to overwrite it.
fn resolve_conflicts(
    store: &Store,
    key: &[u8; KEY_LEN],
    conflicts: &[ItemRecord],
) -> Result<ConflictOutcome, SyncError> {
    let mut out = ConflictOutcome::default();
    for rec in conflicts {
        // rev 0: the server has no such row; recreate it.
        if rec.rev == 0 {
            store.set_base_rev(&rec.id, 0)?;
            continue;
        }
        match row_from_record(rec) {
            Some(row) if verify_row(key, &row).is_ok() => {
                if apply_verified(store, key, &row)? == ApplyOutcome::Applied {
                    out.changed.push(row.id);
                }
            }
            _ => {
                store.set_base_rev(&rec.id, rec.rev)?;
                out.rejected += 1;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Engine

enum Cmd {
    Changed,
    SyncNow,
    Stop,
}

/// Background sync: a cycle on start, [`CHANGE_DEBOUNCE`] after the last local change, every
/// [`SYNC_INTERVAL`], and on [`SyncEngine::sync_now`]. Failed cycles retry with exponential
/// backoff capped at [`MAX_RETRY_DELAY`], except that an ended account session stops all requests
/// ([`SyncEvent::SignedOut`]). Holds a copy of the vault key until dropped.
pub struct SyncEngine {
    cmds: tokio_mpsc::UnboundedSender<Cmd>,
    task: Option<tokio::task::JoinHandle<()>>,
    stopped: Option<Receiver<()>>,
}

impl fmt::Debug for SyncEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncEngine").finish_non_exhaustive()
    }
}

impl SyncEngine {
    /// Starts the engine on `runtime`. `vault_key` comes from `UnlockedVault::export_key`; it is
    /// dropped (and zeroized) when the engine is dropped. Events are drained by the caller.
    pub fn start(
        runtime: &tokio::runtime::Handle,
        cfg: &SyncConfig,
        store: Store,
        vault_key: Arc<Zeroizing<[u8; KEY_LEN]>>,
    ) -> Result<(SyncEngine, Receiver<SyncEvent>), SyncError> {
        Ok(SyncEngine::start_client(runtime, SyncClient::new(cfg)?, store, vault_key))
    }

    /// [`SyncEngine::start`] over a client already built, e.g. by [`SyncClient::for_session`].
    pub fn start_client(
        runtime: &tokio::runtime::Handle,
        client: SyncClient,
        store: Store,
        vault_key: Arc<Zeroizing<[u8; KEY_LEN]>>,
    ) -> (SyncEngine, Receiver<SyncEvent>) {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        let (event_tx, event_rx) = channel();
        let (stopped_tx, stopped_rx) = channel();
        let release = Release { store, _stopped: stopped_tx };
        let task = runtime.spawn(run_engine(client, release, vault_key, cmd_rx, event_tx));
        (SyncEngine { cmds: cmd_tx, task: Some(task), stopped: Some(stopped_rx) }, event_rx)
    }

    /// Stops the engine without cutting off local changes: when some are still waiting it first
    /// runs one last cycle, for at most [`FINAL_PUSH_TIMEOUT`]. Returns at once; the receiver
    /// disconnects once the engine has let go of its store handle and its copy of the key.
    pub fn stop(mut self) -> Receiver<()> {
        let _ = self.cmds.send(Cmd::Stop);
        // Detached rather than aborted: the task ends on its own after the last cycle.
        drop(self.task.take());
        self.stopped.take().unwrap_or_else(|| channel().1)
    }

    /// Runs a cycle now.
    pub fn sync_now(&self) {
        let _ = self.cmds.send(Cmd::SyncNow);
    }

    /// Schedules a cycle [`CHANGE_DEBOUNCE`] after the last call.
    pub fn notify_change(&self) {
        let _ = self.cmds.send(Cmd::Changed);
    }

    /// A callback for `UnlockedVault::set_change_listener`.
    pub fn change_notifier(&self) -> crate::vault::ChangeListener {
        let cmds = self.cmds.clone();
        Box::new(move || {
            let _ = cmds.send(Cmd::Changed);
        })
    }
}

impl Drop for SyncEngine {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// The engine task's store handle. Fields drop in order, so the store is closed before the
/// sender goes and [`SyncEngine::stop`]'s receiver disconnects, whether the task returned or
/// was aborted.
struct Release {
    store: Store,
    _stopped: Sender<()>,
}

/// True when this device holds edits (or a vault document) the server has not received.
async fn has_local_changes(store: &Store) -> bool {
    let s = store.clone();
    blocking(move || Ok(!s.dirty_rows()?.is_empty() || s.vault_row()?.is_some_and(|v| v.dirty)))
        .await
        .unwrap_or(false)
}

/// Delay before retrying after `failures` consecutive failed cycles: 2 s, 4 s, ... up to
/// [`MAX_RETRY_DELAY`].
fn retry_delay(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.clamp(1, 6)).min(MAX_RETRY_DELAY)
}

async fn run_engine(
    client: SyncClient,
    release: Release,
    key: Arc<Zeroizing<[u8; KEY_LEN]>>,
    mut cmds: tokio_mpsc::UnboundedReceiver<Cmd>,
    events: Sender<SyncEvent>,
) {
    let mut next_cycle = Instant::now();
    let mut change_due: Option<Instant> = None;
    let mut failures = 0u32;
    let mut signed_out = false;
    let store = &release.store;
    loop {
        let due = change_due.map_or(next_cycle, |c| c.min(next_cycle));
        tokio::select! {
            cmd = cmds.recv() => match cmd {
                None => return,
                Some(Cmd::SyncNow) => next_cycle = Instant::now(),
                Some(Cmd::Changed) => change_due = Some(Instant::now() + CHANGE_DEBOUNCE),
                Some(Cmd::Stop) => {
                    if !signed_out && has_local_changes(store).await {
                        // Best effort: whatever does not make it stays dirty for the next start.
                        let _ = tokio::time::timeout(FINAL_PUSH_TIMEOUT, client.sync(store, &key)).await;
                    }
                    return;
                }
            },
            _ = tokio::time::sleep_until(due), if !signed_out => {
                change_due = None;
                if events.send(SyncEvent::Status(SyncStatus::Syncing)).is_err() {
                    return;
                }
                let mut out = Vec::new();
                match client.sync(store, &key).await {
                    Ok(report) => {
                        failures = 0;
                        next_cycle = Instant::now() + SYNC_INTERVAL;
                        if report.vault_pending {
                            out.push(SyncEvent::VaultPending);
                        }
                        let status = report.status();
                        if !report.changed.is_empty() {
                            out.push(SyncEvent::ItemsChanged(report.changed));
                        }
                        out.push(SyncEvent::Status(status));
                    }
                    Err(SyncError::Unauthorized) if client.account_mode => {
                        signed_out = true;
                        out.push(SyncEvent::SignedOut);
                    }
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        next_cycle = Instant::now() + retry_delay(failures);
                        out.push(SyncEvent::Status(e.status()));
                    }
                }
                for event in out {
                    if events.send(event).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Second-device bootstrap

/// Temporary path a second-device setup builds the database at: `<target>.bootstrap`.
pub fn bootstrap_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_owned();
    name.push(".bootstrap");
    target.with_file_name(name)
}

pub(crate) fn remove_db_files(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        // Best effort: absent files are the normal case.
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}

/// Deletes a temporary database left by a setup that was killed midway. Call at launch.
pub fn remove_stale_bootstrap(target: &Path) {
    remove_db_files(&bootstrap_path(target));
}

/// Sets up this device from the vault on the server. The password is checked before anything
/// is written; the database is then built at [`bootstrap_path`] (vault row, every item
/// verified, pull position) and renamed onto `target` only after all of it succeeded. Any
/// failure deletes the temporary file, so no partial database ever exists at `target`. An
/// existing `target` is refused: the caller moves it aside first.
pub async fn bootstrap(cfg: &SyncConfig, password: &str, target: &Path) -> Result<(), SyncError> {
    let temp = build_from_server(&SyncClient::new(cfg)?, target, false, with_password(password)).await?;
    let renamed = if target.exists() {
        Err(SyncError::TargetExists(target.to_owned()))
    } else {
        swap_in(&temp, target)
    };
    remove_db_files(&temp);
    renamed
}

/// Where [`bootstrap_replacing`] keeps the database it replaced: `<target>.bak`.
pub fn backup_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().unwrap_or_default().to_owned();
    name.push(".bak");
    target.with_file_name(name)
}

/// Replaces this device's vault with the one on the server. Same checks as [`bootstrap`]; the
/// current database is not touched until the new one is complete, then it is kept at
/// [`backup_path`] (an older backup moves on to a numbered name) and the new one takes its place. Any failure
/// leaves the current database where it was. Every handle on `target` must be closed first:
/// Windows cannot rename an open file. Without a database at `target` this is [`bootstrap`].
pub async fn bootstrap_replacing(cfg: &SyncConfig, password: &str, target: &Path) -> Result<(), SyncError> {
    let temp = build_from_server(&SyncClient::new(cfg)?, target, true, with_password(password)).await?;
    let swapped = swap_in(&temp, target);
    remove_db_files(&temp);
    swapped
}

fn with_password(
    password: &str,
) -> impl FnOnce(&VaultRow) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> + Send + 'static + use<> {
    let password = Zeroizing::new(password.to_owned());
    move |row| open_vault_row(row, &password)
}

/// Opens the server's vault with `unlock`, then builds the database at
/// [`bootstrap_path`]. Returns that path; on failure nothing is left there. An existing
/// `target` is refused unless `replacing`.
pub(crate) async fn build_from_server(
    client: &SyncClient,
    target: &Path,
    replacing: bool,
    unlock: impl FnOnce(&VaultRow) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> + Send + 'static,
) -> Result<PathBuf, SyncError> {
    let doc = client.get_vault().await?.ok_or(SyncError::NoVaultOnServer)?;
    let row = row_from_doc(&doc)
        .ok_or_else(|| SyncError::Protocol("vault document is malformed or of an unsupported version".to_owned()))?;
    let unlock_row = row.clone();
    let key = blocking(move || Ok(unlock(&unlock_row)?)).await?;
    if !replacing && target.exists() {
        return Err(SyncError::TargetExists(target.to_owned()));
    }
    let temp = bootstrap_path(target);
    remove_db_files(&temp);
    if let Err(e) = build_bootstrap_db(client, &temp, row, key).await {
        remove_db_files(&temp);
        return Err(e);
    }
    Ok(temp)
}

/// Puts the complete database at `temp` onto `target`, moving a database already there to
/// [`backup_path`], and an earlier backup from there to a free `<target>.bak.<n>`: it may be the only copy of a
/// vault. Files are only ever renamed, so an interruption loses none. When the new database cannot be renamed in, the
/// old one is moved back. A write-ahead log at `target` without its database, left by such an interruption, moves to a
/// free `<target>.bak.<n>` too: SQLite would replay it into the new database.
///
/// Nothing is moved while a log lies beside `temp`: [`recover_swap`] takes one for a database still being written.
pub fn swap_in(temp: &Path, target: &Path) -> Result<(), SyncError> {
    drop_log(temp)?;
    let backup = backup_path(target);
    if !target.exists() {
        if db_files_exist(target) {
            move_db(target, &free_numbered(&backup).1)?;
        }
        return std::fs::rename(temp, target).map_err(SyncError::Io);
    }
    if db_files_exist(&backup) {
        move_db(&backup, &free_numbered(&backup).1)?;
    }
    move_db(target, &backup)?;
    if let Err(e) = std::fs::rename(temp, target) {
        let _ = move_db(&backup, target);
        return Err(SyncError::Io(e));
    }
    Ok(())
}

/// Leaves the closed database at `path` without a log. SQLite removes it by itself, unless another program (a virus
/// scanner, an indexer) looks at it just then. An error when that program does not let go of it.
fn drop_log(path: &Path) -> Result<(), SyncError> {
    let logs = DB_FILE_SUFFIXES[1..].iter().map(|suffix| with_suffix(path, suffix)).collect::<Vec<_>>();
    if !logs.iter().any(|log| log.try_exists().unwrap_or(true)) {
        return Ok(());
    }
    Store::merge_log(path).map_err(|e| std::io::Error::other(e.to_string()))?;
    if std::fs::metadata(&logs[0]).is_ok_and(|log| log.len() > 0) {
        return Err(SyncError::Io(std::io::Error::other("another program is using the new database")));
    }
    Ok(logs.iter().try_for_each(|log| remove_if_there(log))?)
}

/// Where one more backup of the database at `target` can be kept: a free `<target>.bak.<n>`.
pub fn next_backup_path(target: &Path) -> PathBuf {
    free_numbered(&backup_path(target)).1
}

/// Undoes a [`swap_in`]: the database at `target` is dropped and, when that swap `replaced` one, the earlier database
/// comes back from [`backup_path`]. No backup is ever deleted or overwritten; one the swap moved on to a numbered name
/// stays there. When nothing was replaced, no database is left at `target`, whatever backups lie beside it.
///
/// Every handle on `target` must be closed first. On an error the database at `target` is still the one swapped in, and
/// the earlier one is still at [`backup_path`]. An interruption is settled by [`recover_swap`].
pub fn swap_back(target: &Path, replaced: bool) -> Result<(), SyncError> {
    if !replaced {
        // The database itself first: what is left of an interruption is a log, which [`swap_in`] moves out of the way.
        remove_if_there(target)?;
        remove_db_files(target);
        return Ok(());
    }
    if !backup_path(target).try_exists()? {
        return Err(SyncError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "the earlier database is gone")));
    }
    let temp = bootstrap_path(target);
    // A log left here would hide an interruption from [`recover_swap`].
    for suffix in &DB_FILE_SUFFIXES {
        remove_if_there(&with_suffix(&temp, suffix))?;
    }
    // Its log goes before it does, so that a log found without its database never belongs to this one.
    for suffix in &DB_FILE_SUFFIXES[1..] {
        remove_if_there(&with_suffix(target, suffix))?;
    }
    rename(target, &temp)?;
    if let Err(e) = put_back(target) {
        let _ = rename(&temp, target);
        return Err(e.into());
    }
    remove_db_files(&temp);
    Ok(())
}

/// Brings the database back that an interrupted [`swap_in`] or [`swap_back`] left at [`backup_path`], with none at
/// `target`. Call at launch before [`remove_stale_bootstrap`]: the complete database beside `target` is what tells
/// such an interruption from a device that has only old backups. One with a log is not complete: a new vault was still
/// being written, and nothing had been moved yet.
pub fn recover_swap(target: &Path) -> Result<(), SyncError> {
    let temp = bootstrap_path(target);
    let swapping = temp.try_exists()? && !with_suffix(&temp, "-wal").try_exists()?;
    if swapping && !target.try_exists()? && backup_path(target).try_exists()? {
        put_back(target)?;
    }
    Ok(())
}

/// Moves the database at [`backup_path`] to `target`, where only logs of its own may lie. The database goes last: until
/// then an interruption leaves none at `target`, and doing it again finishes it.
fn put_back(target: &Path) -> std::io::Result<()> {
    let backup = backup_path(target);
    let mut moved = Vec::new();
    let undo = |moved: Vec<(PathBuf, PathBuf)>, e| {
        for (from, to) in moved.iter().rev() {
            let _ = rename(to, from);
        }
        Err(e)
    };
    for suffix in DB_FILE_SUFFIXES.iter().rev() {
        let (from, to) = (with_suffix(&backup, suffix), with_suffix(target, suffix));
        if !from.exists() {
            continue;
        }
        if to.exists() {
            return undo(moved, std::io::ErrorKind::AlreadyExists.into());
        }
        if let Err(e) = rename(&from, &to) {
            return undo(moved, e);
        }
        moved.push((from, to));
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Runs `f` again for a moment while it is refused: on Windows a virus scanner or an indexer that looks at a file just
/// written keeps it from being renamed or deleted.
fn while_locked(mut f: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    for _ in 0..10 {
        match f() {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(50)),
            done => return done,
        }
    }
    f()
}

fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    while_locked(|| std::fs::rename(from, to))
}

fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match while_locked(|| std::fs::remove_file(path)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// The lowest `n` for which no file of a database is at `<backup>.<n>`, and that path.
pub(crate) fn free_numbered(backup: &Path) -> (u32, PathBuf) {
    let numbered = |n: u32| {
        let mut name = backup.as_os_str().to_owned();
        name.push(format!(".{n}"));
        (n, PathBuf::from(name))
    };
    (1..).map(numbered).find(|(_, path)| !db_files_exist(path)).expect("some number is free")
}

/// What SQLite adds to the name of a database for the files that belong to it, the database itself first.
pub(crate) const DB_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

/// Whether any file of a database at `path` is there. One that cannot be looked at counts as there.
pub(crate) fn db_files_exist(path: &Path) -> bool {
    DB_FILE_SUFFIXES.iter().any(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name).try_exists().unwrap_or(true)
    })
}

/// Moves a closed database together with any WAL, shared-memory or journal file it left. Either all of
/// it moves or nothing does: a WAL left behind would be replayed into whatever database is
/// renamed onto `from` next.
pub(crate) fn move_db(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    for suffix in DB_FILE_SUFFIXES {
        let (mut src, mut dst) = (from.as_os_str().to_owned(), to.as_os_str().to_owned());
        src.push(suffix);
        dst.push(suffix);
        let (src, dst) = (PathBuf::from(src), PathBuf::from(dst));
        if !src.exists() {
            continue;
        }
        if let Err(e) = std::fs::rename(&src, &dst) {
            for (s, d) in moved.iter().rev() {
                let _ = std::fs::rename(d, s);
            }
            return Err(e);
        }
        moved.push((src, dst));
    }
    Ok(())
}

async fn build_bootstrap_db(
    client: &SyncClient,
    temp: &Path,
    row: VaultRow,
    key: Zeroizing<[u8; KEY_LEN]>,
) -> Result<(), SyncError> {
    let vault_id = row.vault_id.clone();
    let path = temp.to_owned();
    let store = blocking(move || {
        let store = Store::open(&path)?;
        store.put_vault_row(&row)?;
        Ok(store)
    })
    .await?;
    let page = client.get_items(&vault_id, 0).await?;
    blocking(move || {
        let mut latest = 0;
        for rec in &page.items {
            let row = row_from_record(rec)
                .filter(|r| verify_row(&key, r).is_ok())
                .ok_or_else(|| SyncError::Integrity(rec.id.clone()))?;
            store.put_row(&row)?;
            latest = latest.max(rec.rev);
        }
        store.set_last_pulled_rev(latest)?;
        // The connection closes here, before the caller renames the file.
        drop(store);
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server decodes with the `base64` crate's standard alphabet; RFC 4648 vectors keep the
    /// two sides byte-compatible.
    #[test]
    fn base64_matches_rfc4648_and_round_trips() {
        let vectors: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, text) in vectors {
            assert_eq!(b64_encode(raw), text);
            assert_eq!(b64_decode(text).as_deref(), Some(raw));
            assert_eq!(b64_decode(text.trim_end_matches('=')).as_deref(), Some(raw));
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)), Some(all));
        assert_eq!(b64_decode("Zm9v!"), None);
        assert_eq!(b64_decode("Z"), None);
    }

    /// Moving a database aside takes one rename per file. After a crash between them its write-ahead log is still there,
    /// and SQLite would replay it into whatever database is put in its place.
    #[test]
    fn a_log_left_by_an_interrupted_move_is_kept_but_not_beside_the_new_database() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        std::fs::write(file("altor.db.bak"), "moved in time").unwrap();
        std::fs::write(file("altor.db-wal"), "left behind").unwrap();
        std::fs::write(file("altor.db.bootstrap"), "new").unwrap();
        swap_in(&file("altor.db.bootstrap"), &file("altor.db")).unwrap();

        let read = |name: &str| std::fs::read_to_string(file(name)).ok();
        assert_eq!(read("altor.db").as_deref(), Some("new"));
        assert_eq!(read("altor.db-wal"), None);
        assert_eq!(read("altor.db.bak").as_deref(), Some("moved in time"));
        assert_eq!(read("altor.db.bak-wal"), None, "nothing says that it belongs to that backup");
        assert_eq!(read("altor.db.bak.1-wal").as_deref(), Some("left behind"));
    }

    /// Every file in `dir` and what it holds.
    fn files(dir: &Path) -> std::collections::BTreeMap<String, String> {
        let entries = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap());
        entries.map(|e| (e.file_name().into_string().unwrap(), std::fs::read_to_string(e.path()).unwrap())).collect()
    }

    fn put(dir: &Path, files: &[(&str, &str)]) {
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
    }

    fn held(files: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        files.iter().map(|(name, text)| ((*name).to_owned(), (*text).to_owned())).collect()
    }

    #[test]
    fn taking_a_replace_back_loses_no_vault() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("altor.db");
        put(dir.path(), &[("altor.db", "current"), ("altor.db.bak", "earlier"), ("altor.db.bootstrap", "new")]);
        swap_in(&bootstrap_path(&db), &db).unwrap();
        put(dir.path(), &[("altor.db-wal", "log of the new one")]);
        swap_back(&db, true).unwrap();
        assert_eq!(files(dir.path()), held(&[("altor.db", "current"), ("altor.db.bak.1", "earlier")]));
    }

    #[test]
    fn taking_back_the_first_vault_of_a_device_leaves_it_without_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("altor.db");
        put(dir.path(), &[("altor.db.bak", "an old one"), ("altor.db.bootstrap", "new")]);
        swap_in(&bootstrap_path(&db), &db).unwrap();
        swap_back(&db, false).unwrap();
        assert_eq!(files(dir.path()), held(&[("altor.db.bak", "an old one")]), "an old backup is not taken for the vault");
    }

    /// A file held open refuses to be renamed on Windows: nothing may be half moved then.
    #[cfg(windows)]
    #[test]
    fn a_backup_that_cannot_be_moved_leaves_both_vaults_whole() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("altor.db");
        let before = [("altor.db", "new"), ("altor.db.bak", "earlier"), ("altor.db.bak-wal", "its log")];
        put(dir.path(), &before);
        let open = std::fs::OpenOptions::new().read(true).share_mode(1).open(backup_path(&db)).unwrap();
        assert!(swap_back(&db, true).is_err());
        drop(open);
        assert_eq!(files(dir.path()), held(&before));
    }

    /// The app was killed with the vault moved aside and nothing in its place yet.
    #[test]
    fn a_vault_left_aside_by_an_interrupted_swap_is_back_at_the_next_launch() {
        let whole = held(&[("altor.db", "current"), ("altor.db-wal", "its log"), ("altor.db.bak.1", "earlier")]);
        for its_log in ["altor.db.bak-wal", "altor.db-wal"] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("altor.db");
            put(dir.path(), &[("altor.db.bak", "current"), (its_log, "its log"), ("altor.db.bak.1", "earlier"), ("altor.db.bootstrap", "new")]);
            recover_swap(&db).unwrap();
            remove_stale_bootstrap(&db);
            assert_eq!(files(dir.path()), whole, "{its_log}");
        }
    }

    /// A database whose log outlived it, because another program held it open or the app was killed.
    #[test]
    fn a_new_vault_takes_the_place_of_the_old_one_with_everything_in_it_and_no_log_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let (source, db) = (dir.path().join("source.db"), dir.path().join("altor.db"));
        put(dir.path(), &[("altor.db", "current")]);
        let store = Store::open(&source).unwrap();
        store.set_meta("written", "last").unwrap();
        let temp = bootstrap_path(&db);
        for suffix in ["", "-wal"] {
            std::fs::copy(with_suffix(&source, suffix), with_suffix(&temp, suffix)).unwrap();
        }
        swap_in(&temp, &db).unwrap();
        assert!(!db_files_exist(&temp));
        assert_eq!(Store::open(&db).unwrap().meta("written").unwrap().as_deref(), Some("last"));
        assert_eq!(std::fs::read_to_string(backup_path(&db)).unwrap(), "current");
    }

    /// Killed between two moves, the next launch would take the log for a vault that was never finished and leave the
    /// user's own one aside.
    #[cfg(windows)]
    #[test]
    fn nothing_is_moved_while_another_program_holds_the_log_of_the_new_vault() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("altor.db");
        put(dir.path(), &[("altor.db", "current"), ("altor.db.bak", "earlier")]);
        let temp = bootstrap_path(&db);
        let store = Store::open(&temp).unwrap();
        store.set_meta("written", "last").unwrap();
        // Shared for reading and writing, not for deleting.
        let held = std::fs::OpenOptions::new().read(true).share_mode(3).open(with_suffix(&temp, "-wal")).unwrap();
        drop(store);
        assert!(with_suffix(&temp, "-wal").exists());

        assert!(swap_in(&temp, &db).is_err());
        assert_eq!(std::fs::read_to_string(&db).unwrap(), "current");
        assert_eq!(std::fs::read_to_string(backup_path(&db)).unwrap(), "earlier");
        drop(held);
        swap_in(&temp, &db).unwrap();
        assert!(!db_files_exist(&temp));
        assert_eq!(Store::open(&db).unwrap().meta("written").unwrap().as_deref(), Some("last"));
    }

    /// The app was killed while it wrote the first vault of a device that has only an old backup.
    #[test]
    fn an_old_backup_does_not_become_the_vault_when_the_first_one_was_never_finished() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("altor.db");
        put(dir.path(), &[("altor.db.bak", "an old one"), ("altor.db.bootstrap", "half"), ("altor.db.bootstrap-wal", "the rest")]);
        recover_swap(&db).unwrap();
        remove_stale_bootstrap(&db);
        assert_eq!(files(dir.path()), held(&[("altor.db.bak", "an old one")]));
    }

    #[test]
    fn push_batches_respect_item_and_size_limits() {
        let item = |n: usize, size: usize| PushItem {
            id: format!("i{n}"),
            kind: "host".into(),
            base_rev: 0,
            ciphertext: "A".repeat(size),
            deleted: false,
            updated_at: 1,
        };
        let many: Vec<PushItem> = (0..1201).map(|n| item(n, 10)).collect();
        let sizes: Vec<usize> = batches(many).iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![500, 500, 201]);

        let big: Vec<PushItem> = (0..3).map(|n| item(n, 3 * 1024 * 1024)).collect();
        let sizes: Vec<usize> = batches(big).iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![1, 1, 1]);
    }
}

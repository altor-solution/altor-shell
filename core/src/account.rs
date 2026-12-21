//! Account client: setting up an account from a local vault, signing devices in and out, and changing the password or
//! the Secret Key together with the server.
//!
//! The server is given a key derived from the password and the Secret Key, never either of them, and every vault
//! document it returns is checked with the vault key before it is used. Two requests can succeed while their answer is
//! lost (setting up, changing the Secret Key), so a new Secret Key is stored on this device before the request leaves
//! ([`UnlockedVault::pending_account`]) and reaches the synced account item only once the server took it.
//!
//! From the moment a vault row needs a new Secret Key nothing else opens it, so [`register`], [`resume_register`] and
//! [`change_credentials`] hand the key to a `persist` callback before that row is stored. The app saves it in the
//! operating system's keychain there, next to the key in use, which it drops only after the call succeeded. When the
//! callback fails the vault stays as it was and the operation can be finished later. The callback runs on the calling
//! task, once at most, and the text it fails with is shown to the user, so it must hold no secret.
//! Items then sync over the session exactly as they do over an access token ([`SyncClient::for_session`]).

use std::fmt;
use std::path::Path;
use std::time::Duration;

use altor_proto::{
    ChangeCredentialsRequest, ErrorBody, LoginRequest, PreloginRequest, PreloginResponse, RegisterRequest, ServerInfo,
    Session, TotpConfirmRequest, TotpDisableRequest, TotpEnrollRequest, TotpEnrollResponse, VaultDoc,
};
pub use altor_proto::{DeviceInfo, DeviceRecord};
use reqwest::{RequestBuilder, Response, StatusCode, Url, header};
use zeroize::{Zeroize, Zeroizing};

use crate::secret_key::{SecretKey, SecretKeyError};
use crate::settings;
pub use crate::store::{META_ACCOUNT, META_DEVICE_ID};
use crate::store::{META_KIT_SAVED, Store, StoreError, VaultRow};
use crate::sync::{
    SyncClient, SyncError, account_http, b64_decode, b64_encode, blocking, build_from_server, doc_from_row,
    remove_db_files, row_from_doc, swap_in, validate_account_url,
};
use crate::vault::{
    ACCOUNT_SECRET_ID, AccountSecret, AuthKey, CredentialChange, Item, ItemData, KDF_PASSWORD_ONLY,
    KDF_WITH_SECRET_KEY, KdfParams, UnlockedVault, Vault, VaultError, auth_key, auth_key_for_row, derive_kek_v2,
    open_vault_row, open_vault_row_v2, verify_vault_row,
};

/// Wait before asking again whether the server has an account whose setup was cut off: it may still be storing it.
const RESUME_RETRY_DELAY: Duration = Duration::from_secs(2);
/// Assumed when a server refuses for too many attempts without saying how long to wait.
const DEFAULT_RETRY_AFTER_SECS: u64 = 60;
/// Longest wait taken from a server; callers add it to the current time, which must not overflow.
const MAX_RETRY_AFTER_SECS: u64 = 3600;
/// Longest device name and other device fields the server takes, in characters.
const MAX_DEVICE_NAME: usize = 64;
const MAX_DEVICE_FIELD: usize = 32;

// ---------------------------------------------------------------------------------------------
// Errors

#[derive(Debug)]
pub enum AccountError {
    /// The server refused the sign-in; it does not say which part was wrong.
    InvalidCredentials,
    /// Everything was right, but the account also asks for a two-step code.
    TotpRequired,
    InvalidTotp,
    /// Two-step verification is on already; it has to be turned off before another authenticator can be set up.
    TotpEnabled,
    /// The server does not take this setup code: mistyped, expired or used. The setup stays unfinished: call [`register`]
    /// again with the right code, or give it up with [`cancel_register`].
    InvalidSetupCode,
    RateLimited { retry_after: Duration },
    /// The Secret Key is not the one this account names.
    WrongSecretKey,
    /// Key derivation parameters no account may have; nothing was derived from the password.
    KdfTooWeak,
    /// The server works with an access token, not with accounts.
    NotAccountsServer,
    /// The vault already belongs to an account.
    AlreadyAttached,
    /// A setup was started and may have reached the server. [`resume_register`] finishes it if so; [`register`] can
    /// be repeated for the same account with a working setup code.
    AttachPending,
    /// The vault still syncs with an access token.
    TokenSyncActive,
    /// The server holds another vault.
    VaultMismatch,
    /// The credentials were changed elsewhere in the meantime; the vault row here is unchanged.
    Stale,
    /// The server may have applied the change, but its answer did not arrive or could not be stored here. The next
    /// sync brings the server's state.
    Unconfirmed,
    /// The server took an earlier Secret Key change that this vault has not adopted yet: sync, then
    /// [`UnlockedVault::adopt_pending`].
    ChangePending,
    /// The `persist` callback failed, for the reason it gave. The server has the new Secret Key, the vault here still
    /// opens as before, and the key is kept in it to finish later.
    KeyNotSaved(String),
    Offline,
    Sync(SyncError),
    Vault(VaultError),
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountError::InvalidCredentials => f.write_str("wrong login, password or Secret Key"),
            AccountError::TotpRequired => f.write_str("this account asks for a two-step code"),
            AccountError::InvalidTotp => f.write_str("wrong two-step code"),
            AccountError::TotpEnabled => f.write_str("two-step verification is on already"),
            AccountError::InvalidSetupCode => f.write_str("this setup code is wrong, expired or already used"),
            AccountError::RateLimited { retry_after } => {
                write!(f, "too many attempts, try again in {} s", retry_after.as_secs())
            }
            AccountError::WrongSecretKey => f.write_str("this Secret Key does not belong to this account"),
            AccountError::KdfTooWeak => f.write_str("the password protection is weaker than accounts allow"),
            AccountError::NotAccountsServer => f.write_str("this server uses an access token, not accounts"),
            AccountError::AlreadyAttached => f.write_str("this vault already belongs to an account"),
            AccountError::AttachPending => f.write_str("the server has not confirmed the account setup yet"),
            AccountError::TokenSyncActive => f.write_str("turn off sync with an access token first"),
            AccountError::VaultMismatch => f.write_str("the server holds a different vault"),
            AccountError::Stale => f.write_str("the credentials were changed on another device, sync and try again"),
            AccountError::Unconfirmed => f.write_str("the server may have applied the change, sync to find out"),
            AccountError::ChangePending => f.write_str("an earlier Secret Key change is not confirmed yet"),
            AccountError::KeyNotSaved(why) => write!(f, "the Secret Key could not be saved on this device: {why}"),
            AccountError::Offline => f.write_str("server unreachable"),
            AccountError::Sync(e) => write!(f, "{e}"),
            AccountError::Vault(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AccountError {}

impl From<VaultError> for AccountError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::WrongSecretKey => AccountError::WrongSecretKey,
            VaultError::Stale => AccountError::Stale,
            other => AccountError::Vault(other),
        }
    }
}

impl From<SyncError> for AccountError {
    fn from(e: SyncError) -> Self {
        match e {
            SyncError::Offline(_) => AccountError::Offline,
            SyncError::VaultMismatch => AccountError::VaultMismatch,
            SyncError::Vault(e) => e.into(),
            other => AccountError::Sync(other),
        }
    }
}

impl From<StoreError> for AccountError {
    fn from(e: StoreError) -> Self {
        AccountError::Vault(VaultError::Store(e))
    }
}

pub type AccountResult<T> = Result<T, AccountError>;

// ---------------------------------------------------------------------------------------------
// Sessions, devices, labels

/// A signed-in device. The token lives here and in the operating system's keychain only, never in the vault: what is
/// in the vault syncs to every device.
#[derive(Clone)]
pub struct AccountSession {
    pub url: String,
    pub login: String,
    pub token: Zeroizing<String>,
    /// Unix milliseconds; the server moves it forward while the session is used.
    pub expires_at: i64,
}

impl fmt::Debug for AccountSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSession")
            .field("url", &self.url)
            .field("login", &self.login)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// How this device introduces itself. `id` is the one kept under [`META_DEVICE_ID`], `None` before the first sign-in.
/// Names longer than the server takes are cut.
pub fn device_info(id: Option<String>, name: &str, platform: &str, app_version: &str) -> DeviceInfo {
    let cut = |text: &str, len: usize| text.chars().take(len).collect();
    DeviceInfo {
        id: id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        name: cut(name, MAX_DEVICE_NAME),
        platform: cut(platform, MAX_DEVICE_FIELD),
        app_version: cut(app_version, MAX_DEVICE_FIELD),
    }
}

/// `<login>@<server origin>`, as kept under [`META_ACCOUNT`].
pub fn account_label(url: &str, login: &str) -> AccountResult<String> {
    let origin = validate_account_url(url)?.origin().ascii_serialization();
    Ok(format!("{}@{origin}", normalise_login(login)))
}

/// The login and the server origin of an [`account_label`]. A login may itself contain `@`, an origin never does.
pub fn split_account_label(label: &str) -> Option<(&str, &str)> {
    label.rsplit_once('@')
}

/// The form the server keeps logins in.
fn normalise_login(login: &str) -> String {
    login.trim().to_ascii_lowercase()
}

// ---------------------------------------------------------------------------------------------
// Links

/// Why an `altor://` link was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Not the expected kind of link, or a part of it is missing.
    Format,
    /// Made by a newer version.
    UnsupportedVersion,
    /// It names a server this app does not connect to.
    Server,
    SecretKey(SecretKeyError),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Format => f.write_str("this link is not valid"),
            LinkError::UnsupportedVersion => f.write_str("this link was made by a newer version"),
            LinkError::Server => f.write_str("the server address in this link is not allowed"),
            LinkError::SecretKey(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LinkError {}

/// What the administrator hands out to activate an account: `altor://setup?server=..&login=..&code=..`.
#[derive(Clone)]
pub struct SetupLink {
    pub server: String,
    pub login: String,
    /// One-time setup code.
    pub code: Zeroizing<String>,
}

impl fmt::Debug for SetupLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupLink").field("server", &self.server).field("login", &self.login).finish_non_exhaustive()
    }
}

impl SetupLink {
    pub fn parse(link: &str) -> Result<SetupLink, LinkError> {
        let [server, login, code] = link_params(link, "setup", ["server", "login", "code"])?;
        Ok(SetupLink { server: checked_server(&server)?, login: login.to_string(), code })
    }
}

/// `altor://add-device?..`: what another device needs to sign in, except the password. Shown as a QR code and printed
/// in the Emergency Kit.
pub fn add_device_uri(url: &str, login: &str, sk: &SecretKey) -> Zeroizing<String> {
    let mut public = Url::parse("altor://add-device").expect("a constant URL parses");
    public.query_pairs_mut().append_pair("v", "1").append_pair("server", url).append_pair("login", login);
    let sk = sk.display();
    // Letters, digits and dashes need no escaping. Exact capacity: a string that grows leaves its old buffer behind.
    let parts = [public.as_str(), "&sk=", sk.as_str()];
    let mut uri = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for part in parts {
        uri.push_str(part);
    }
    uri
}

/// The server, login and Secret Key of an [`add_device_uri`].
pub fn parse_add_device_uri(uri: &str) -> Result<(String, String, SecretKey), LinkError> {
    let [version] = link_params(uri, "add-device", ["v"])?;
    if version.as_str() != "1" {
        return Err(LinkError::UnsupportedVersion);
    }
    let [server, login, sk] = link_params(uri, "add-device", ["server", "login", "sk"])?;
    let sk = SecretKey::parse(&sk).map_err(LinkError::SecretKey)?;
    Ok((checked_server(&server)?, login.to_string(), sk))
}

fn checked_server(server: &str) -> Result<String, LinkError> {
    validate_account_url(server).map_err(|_| LinkError::Server)?;
    Ok(server.to_owned())
}

/// The named query parameters of `altor://<action>?..`; every one must be there and not empty.
fn link_params<const N: usize>(
    link: &str,
    action: &str,
    names: [&str; N],
) -> Result<[Zeroizing<String>; N], LinkError> {
    let url = Url::parse(link.trim()).map_err(|_| LinkError::Format)?;
    let mut found = names.map(|_| Zeroizing::new(String::new()));
    if url.scheme() == "altor" && url.host_str() == Some(action) {
        for (slot, name) in found.iter_mut().zip(names) {
            if let Some((_, value)) = url.query_pairs().find(|(key, _)| key == name) {
                *slot = Zeroizing::new(value.into_owned());
            }
        }
    }
    // The parsed copy holds the same secrets as the link.
    drop(Zeroizing::new(String::from(url)));
    if found.iter().any(|value| value.is_empty()) { Err(LinkError::Format) } else { Ok(found) }
}

// ---------------------------------------------------------------------------------------------
// HTTP

struct Api {
    http: reqwest::Client,
    base: Url,
}

impl Api {
    fn new(url: &str) -> AccountResult<Api> {
        Ok(Api { base: validate_account_url(url)?, http: account_http()? })
    }

    fn url(&self, path: &[&str]) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut().expect("an http URL has a path").pop_if_empty().push("v1").extend(path);
        url
    }

    /// The answer, whatever its status.
    async fn send(req: RequestBuilder) -> AccountResult<Response> {
        req.send().await.map_err(|_| AccountError::Offline)
    }

    async fn ok(req: RequestBuilder) -> AccountResult<Response> {
        let resp = Self::send(req).await?;
        if resp.status().is_success() { Ok(resp) } else { Err(refusal(resp).await) }
    }

    async fn body<T: serde::de::DeserializeOwned>(resp: Response) -> AccountResult<T> {
        resp.json().await.map_err(|e| {
            if e.is_decode() {
                SyncError::Protocol("the answer has an unknown shape".to_owned()).into()
            } else {
                AccountError::Offline
            }
        })
    }
}

/// What a non-success answer means.
async fn refusal(resp: Response) -> AccountError {
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .unwrap_or(DEFAULT_RETRY_AFTER_SECS)
        .min(MAX_RETRY_AFTER_SECS);
    let message = resp.json::<ErrorBody>().await.map(|b| b.error).unwrap_or_default();
    match (status, message.as_str()) {
        (StatusCode::UNAUTHORIZED, "invalid_credentials") => AccountError::InvalidCredentials,
        (StatusCode::UNAUTHORIZED, "totp_required") => AccountError::TotpRequired,
        // Turning two-step verification on or off refuses a code as a bad request, so that the session is not doubted.
        (StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST, "invalid_totp") => AccountError::InvalidTotp,
        (StatusCode::CONFLICT, "totp_enabled") => AccountError::TotpEnabled,
        (StatusCode::UNAUTHORIZED, "invalid_setup_code") => AccountError::InvalidSetupCode,
        // Only the account server itself can end a session, not a proxy or a login page in between.
        (StatusCode::UNAUTHORIZED, "unauthorized") => AccountError::Sync(SyncError::Unauthorized),
        (StatusCode::TOO_MANY_REQUESTS, _) => {
            AccountError::RateLimited { retry_after: Duration::from_secs(retry_after) }
        }
        (StatusCode::CONFLICT, "stale") => AccountError::Stale,
        (StatusCode::CONFLICT, "vault_mismatch") => AccountError::VaultMismatch,
        _ => AccountError::Sync(SyncError::Http { status: status.as_u16(), message }),
    }
}

/// How devices reach a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    /// One vault behind an access token.
    Token,
    Accounts,
}

/// Asks a server how it is used. Servers from before accounts existed do not know the question: they take a token.
pub async fn server_info(url: &str) -> AccountResult<ServerMode> {
    let api = Api::new(url)?;
    let resp = Api::send(api.http.get(api.url(&["info"]))).await?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok(ServerMode::Token);
    }
    if !resp.status().is_success() {
        return Err(refusal(resp).await);
    }
    match Api::body::<ServerInfo>(resp).await?.mode.as_str() {
        "token" => Ok(ServerMode::Token),
        "accounts" => Ok(ServerMode::Accounts),
        _ => Err(SyncError::Protocol("unknown server mode".to_owned()).into()),
    }
}

/// What a sign-in key is derived with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prelogin {
    pub salt: Vec<u8>,
    pub params: KdfParams,
}

impl Prelogin {
    fn names(&self, sk: &SecretKey) -> bool {
        self.params.sk_id.as_deref() == Some(sk.id())
    }
}

/// Asks for the key derivation parameters of `login`. A server asking for a key without the Secret Key, or for a
/// cheaper one than [`crate::vault::KDF_FLOOR_V2`], could guess the password from it and is refused with
/// [`AccountError::KdfTooWeak`]. A login without an account is answered too, with made-up parameters.
pub async fn prelogin(url: &str, login: &str) -> AccountResult<Prelogin> {
    let api = Api::new(url)?;
    let req = api.http.post(api.url(&["auth", "prelogin"])).json(&PreloginRequest { login: normalise_login(login) });
    let resp = Api::send(req).await?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Err(AccountError::NotAccountsServer);
    }
    if !resp.status().is_success() {
        return Err(refusal(resp).await);
    }
    let answer: PreloginResponse = Api::body(resp).await?;
    let salt =
        b64_decode(&answer.salt).ok_or_else(|| SyncError::Protocol("the salt is not valid base64".to_owned()))?;
    let params = KdfParams::parse_checked(&answer.kdf_params.to_string(), &salt)
        .ok()
        .filter(|p| p.kdf_version == KDF_WITH_SECRET_KEY && p.check_floor().is_ok())
        .ok_or(AccountError::KdfTooWeak)?;
    Ok(Prelogin { salt, params })
}

/// Derives the sign-in key and trades it for a session.
async fn authenticate(
    url: &str,
    login: &str,
    password: &str,
    sk: &SecretKey,
    known: Prelogin,
    totp: Option<&str>,
    device: &DeviceInfo,
) -> AccountResult<AccountSession> {
    if !known.names(sk) {
        return Err(AccountError::WrongSecretKey);
    }
    let api = Api::new(url)?;
    let (password, sk) = (Zeroizing::new(password.to_owned()), sk.clone());
    let key = blocking(move || {
        let kek = derive_kek_v2(&password, &known.salt, &known.params, &sk)?;
        Ok(auth_key(&kek))
    })
    .await?;
    let mut body = LoginRequest {
        login: normalise_login(login),
        auth_key: wire_key(&key),
        totp: totp.map(str::to_owned),
        device: device.clone(),
    };
    let req = api.http.post(api.url(&["auth", "login"])).json(&body);
    body.auth_key.zeroize();
    body.totp.zeroize();
    let session: Session = Api::body(Api::ok(req).await?).await?;
    Ok(new_session(url, login, session))
}

fn wire_key(key: &AuthKey) -> String {
    b64_encode(key.as_bytes())
}

fn new_session(url: &str, login: &str, session: Session) -> AccountSession {
    AccountSession {
        url: url.to_owned(),
        login: normalise_login(login),
        token: Zeroizing::new(session.session_token),
        expires_at: session.expires_at,
    }
}

/// Passes `result` on; when it failed, first gives back the session that nobody will use.
async fn or_sign_out<T>(session: &AccountSession, result: AccountResult<T>) -> AccountResult<T> {
    if result.is_err() {
        // Best effort: an orphaned session expires by itself.
        let _ = logout(session).await;
    }
    result
}

/// The server's vault row, once it proved to be a version of `vault`.
async fn fetch_row(session: &AccountSession, vault: &UnlockedVault) -> AccountResult<VaultRow> {
    let client = SyncClient::for_session(&session.url, &session.token)?;
    let doc = client.get_vault().await?.ok_or(SyncError::NoVaultOnServer)?;
    let row = row_from_doc(&doc).ok_or_else(|| {
        SyncError::Protocol("vault document is malformed or of an unsupported version".to_owned())
    })?;
    match verify_vault_row(&vault.export_key(), &row) {
        Ok(()) => Ok(row),
        Err(VaultError::WrongKey) => Err(AccountError::VaultMismatch),
        Err(e) => Err(e.into()),
    }
}

/// [`fetch_row`], refusing with [`AccountError::VaultMismatch`] a row that does not open with exactly these credentials:
/// its MAC only proves that some device wrote it once, under whatever password and Secret Key.
async fn fetch_openable_row(
    session: &AccountSession,
    vault: &UnlockedVault,
    password: &str,
    sk: &SecretKey,
) -> AccountResult<VaultRow> {
    let served = fetch_row(session, vault).await?;
    let (row, password, sk) = (served.clone(), Zeroizing::new(password.to_owned()), sk.clone());
    let opened = blocking(move || Ok(open_vault_row_v2(&row, &password, &sk).ok())).await?;
    if opened.is_some_and(|key| key == vault.export_key()) {
        Ok(served)
    } else {
        Err(AccountError::VaultMismatch)
    }
}

// ---------------------------------------------------------------------------------------------
// Setting up an account

fn account_secret(vault: &UnlockedVault) -> AccountResult<Option<AccountSecret>> {
    match vault.get(ACCOUNT_SECRET_ID)? {
        None => Ok(None),
        Some(Item { data: ItemData::AccountSecret(secret), .. }) => Ok(Some(secret.clone())),
        Some(_) => Err(VaultError::UnsupportedItem(ACCOUNT_SECRET_ID.to_owned()).into()),
    }
}

fn stored_key(text: &str) -> AccountResult<SecretKey> {
    SecretKey::parse(text).map_err(|_| VaultError::UnsupportedItem(ACCOUNT_SECRET_ID.to_owned()).into())
}

fn vault_row(store: &Store) -> AccountResult<(VaultRow, KdfParams)> {
    let row = store.vault_row()?.ok_or(VaultError::NoVault)?;
    let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
    Ok((row, params))
}

fn syncs_with_token(vault: &UnlockedVault) -> bool {
    settings::load_from_vault(vault).is_some_and(|s| s.sync.is_some())
}

/// Re-wraps the vault key under new credentials without writing anything. The key derivations run on the blocking
/// pool, since the async workers also carry the open terminals; there the vault is opened again with the same key.
async fn prepare(
    store: &Store,
    vault: &UnlockedVault,
    (old_pw, old_sk): (&str, Option<&SecretKey>),
    (new_pw, new_sk): (&str, &SecretKey),
    params: KdfParams,
) -> AccountResult<CredentialChange> {
    let (store, key) = (store.clone(), vault.export_key());
    let (old_pw, old_sk) = (Zeroizing::new(old_pw.to_owned()), old_sk.cloned());
    let (new_pw, new_sk) = (Zeroizing::new(new_pw.to_owned()), new_sk.clone());
    let change = blocking(move || {
        let vault = Vault::unlock_with_key(store, &key)?;
        Ok(vault.prepare_credentials(&old_pw, old_sk.as_ref(), &new_pw, &new_sk, params)?)
    })
    .await?;
    Ok(change)
}

/// Activates an account with this device's vault: the vault key is wrapped again under the password and a new Secret
/// Key, and the items, which stay as they are, go up with the next sync. Returns the session and the Secret Key to
/// show to the user.
///
/// Refused, with nothing written or sent, when the vault already has an account, when a setup for another account is
/// unfinished, while the vault syncs with an access token (that server would receive the Secret Key next to a copy of
/// the vault that needs none), when its key derivation is too weak for an account, or when the password is wrong. Once
/// the request is out, anything but a clear answer is [`AccountError::AttachPending`]: the server may have stored it,
/// so the Secret Key stays on this device for [`resume_register`]. Repeating an unfinished setup, or one given up with
/// [`cancel_register`], uses that same key, so whichever request the server took, this device has its key.
///
/// [`AccountError::InvalidSetupCode`] leaves the setup unfinished as well: repeat it with the right code. A code works
/// once, so when an earlier request got through after all this is [`AccountError::AttachPending`] instead.
/// Refused like that for a setup given up before, it is given up again.
/// [`AccountError::RateLimited`] for the first request of a Secret Key means that most likely nothing was registered;
/// the key is kept like one given up.
///
/// `persist` is described at [the module](self).
pub async fn register(
    url: &str,
    link: &SetupLink,
    store: &Store,
    vault: &mut UnlockedVault,
    password: &str,
    device: &DeviceInfo,
    persist: impl FnOnce(&SecretKey) -> Result<(), String> + Send,
) -> AccountResult<(AccountSession, SecretKey)> {
    let api = Api::new(url)?;
    let account = account_label(url, &link.login)?;
    let (_, params) = vault_row(store)?;
    if params.kdf_version != KDF_PASSWORD_ONLY {
        return Err(AccountError::AlreadyAttached);
    }
    let unfinished = vault.pending_account()?;
    if let Some(started) = &unfinished
        && account_label(&started.server_url, &started.login)? != account
    {
        return Err(AccountError::AttachPending);
    }
    if syncs_with_token(vault) {
        return Err(AccountError::TokenSyncActive);
    }
    params.check_floor().map_err(|_| AccountError::KdfTooWeak)?;
    let same_account =
        |sent: &AccountSecret| account_label(&sent.server_url, &sent.login).is_ok_and(|label| label == account);
    let sent_before = match &unfinished {
        Some(started) => Some(started.clone()),
        None => vault.parked_accounts()?.into_iter().rfind(same_account),
    };
    let sk = match &sent_before {
        Some(sent) => stored_key(&sent.secret_key)?,
        None => SecretKey::generate()?,
    };
    let change = prepare(store, vault, (password, None), (password, &sk), params).await?;
    if server_info(url).await? != ServerMode::Accounts {
        return Err(AccountError::NotAccountsServer);
    }

    let secret = AccountSecret {
        server_url: url.to_owned(),
        login: normalise_login(&link.login),
        secret_key: sk.display(),
        sk_id: sk.id().to_owned(),
        vault_updated_at: change.row.updated_at,
    };
    // The same device to the server however often the setup is tried, not one more each time.
    let device = if sent_before.is_some() { this_device(store, device)? } else { device.clone() };
    if unfinished.is_none() {
        store.set_meta(META_DEVICE_ID, &device.id)?;
        vault.set_pending_account(&secret, None)?;
    }

    let mut body = RegisterRequest {
        login: normalise_login(&link.login),
        setup_code: link.code.trim().to_owned(),
        auth_key: wire_key(&change.new_auth_key),
        vault: doc_from_row(&change.row),
        device: device.clone(),
    };
    let req = api.http.post(api.url(&["auth", "register"])).json(&body);
    body.auth_key.zeroize();
    body.setup_code.zeroize();
    let resp = Api::send(req).await.map_err(|_| AccountError::AttachPending)?;
    let too_many = resp.status() == StatusCode::TOO_MANY_REQUESTS && sent_before.is_none();
    if resp.status() == StatusCode::BAD_REQUEST || too_many {
        // The server refuses like this before it looks at the code, so there is nothing to finish, unless an earlier
        // request got through. The key is kept: something in between may have answered in the server's place.
        let error = refusal(resp).await;
        if unfinished.is_none() {
            vault.park_pending_account()?;
        }
        return Err(error);
    }
    if resp.status() != StatusCode::CREATED {
        if !matches!(refusal(resp).await, AccountError::InvalidSetupCode) {
            return Err(AccountError::AttachPending);
        }
        // Something in between may have sent the request twice: the first got through and the second was refused. Only
        // the server can tell, and one that is asked too often did answer the first time.
        let refused = match prelogin(url, &link.login).await {
            Ok(known) if !known.names(&sk) => AccountError::InvalidSetupCode,
            Err(e @ AccountError::RateLimited { .. }) if sent_before.is_none() => e,
            _ => return Err(AccountError::AttachPending),
        };
        let given_up_before = unfinished.is_none() && sent_before.is_some();
        if given_up_before || matches!(refused, AccountError::RateLimited { .. }) {
            vault.park_pending_account()?;
        }
        return Err(refused);
    }
    let session: Session = Api::body(resp).await.map_err(|_| AccountError::AttachPending)?;
    let session = new_session(url, &link.login, session);
    let done = match persist(&sk) {
        Err(why) => Err(AccountError::KeyNotSaved(why)),
        Ok(()) => match vault.complete_setup(change.read_updated_at, &change.row, &secret, &device.id, &account) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(AccountError::AttachPending),
        },
    };
    or_sign_out(&session, done).await?;
    Ok((session, sk))
}

/// Gives up an unfinished setup, so that the password can be changed and another account set up. Call it only after the
/// user confirmed: the server may have taken the setup, and the account then needs the Secret Key kept here. The key stays
/// in the vault on this device, and [`register`] for the same account uses it again; if the password was changed in the
/// meantime, it has to be changed back first. Without an unfinished setup this does nothing;
/// [`AccountError::AlreadyAttached`] when the vault has an account.
pub fn cancel_register(store: &Store, vault: &UnlockedVault) -> AccountResult<()> {
    if vault_row(store)?.1.kdf_version != KDF_PASSWORD_ONLY {
        return Err(AccountError::AlreadyAttached);
    }
    Ok(vault.park_pending_account()?)
}

/// `device` under the id this installation already introduced itself with.
fn this_device(store: &Store, device: &DeviceInfo) -> AccountResult<DeviceInfo> {
    Ok(DeviceInfo { id: store.meta(META_DEVICE_ID)?.unwrap_or_else(|| device.id.clone()), ..device.clone() })
}

/// Finishes a setup whose answer was lost ([`AccountError::AttachPending`]) with the Secret Key kept on this device,
/// once the server shows the vault stored under it and that vault opens with `password` and the key.
///
/// Every error leaves the setup unfinished, to be tried again, and the local vault as it was. The key is never dropped
/// here: a server answers alike for an account that does not exist, one that waits for its setup and one that is
/// disabled, so no answer proves that the setup did not get there.
///
/// `persist` is described at [the module](self).
pub async fn resume_register(
    store: &Store,
    vault: &mut UnlockedVault,
    password: &str,
    device: &DeviceInfo,
    persist: impl FnOnce(&SecretKey) -> Result<(), String> + Send,
) -> AccountResult<AccountSession> {
    let (row, params) = vault_row(store)?;
    if params.kdf_version != KDF_PASSWORD_ONLY {
        return Err(AccountError::AlreadyAttached);
    }
    let secret = vault.pending_account()?.ok_or_else(|| VaultError::NotFound(ACCOUNT_SECRET_ID.to_owned()))?;
    if syncs_with_token(vault) {
        return Err(AccountError::TokenSyncActive);
    }
    let sk = stored_key(&secret.secret_key)?;
    let (url, login) = (secret.server_url.as_str(), secret.login.as_str());
    let account = account_label(url, login)?;
    let device = this_device(store, device)?;

    // A mistyped password is told here, not counted by the server as a failed sign-in.
    let (local, typed) = (row.clone(), Zeroizing::new(password.to_owned()));
    blocking(move || Ok(open_vault_row(&local, &typed).map(drop)?)).await?;

    let mut known = prelogin(url, login).await?;
    if !known.names(&sk) {
        tokio::time::sleep(RESUME_RETRY_DELAY).await;
        known = prelogin(url, login).await?;
    }
    if !known.names(&sk) {
        return Err(AccountError::AttachPending);
    }
    let session = authenticate(url, login, password, &sk, known, None, &device).await?;
    let done = match fetch_openable_row(&session, vault, password, &sk).await {
        Ok(served) => match persist(&sk) {
            Err(why) => Err(AccountError::KeyNotSaved(why)),
            Ok(()) => match vault.complete_setup(row.updated_at, &served, &secret, &device.id, &account) {
                Ok(true) => Ok(()),
                Ok(false) => Err(AccountError::AttachPending),
                Err(e) => Err(e.into()),
            },
        },
        Err(e) => Err(e),
    };
    or_sign_out(&session, done).await?;
    Ok(session)
}

// ---------------------------------------------------------------------------------------------
// Signing in

/// Sets up this device from an account. The database is built next to `target` and put in place only once all of it is
/// there; any failure leaves `target` as it was. An existing `target` is refused unless `replacing`, which keeps it at
/// [`crate::sync::backup_path`]; every handle on it must be closed first.
#[allow(clippy::too_many_arguments)]
pub async fn sign_in(
    url: &str,
    login: &str,
    password: &str,
    sk: &SecretKey,
    totp: Option<&str>,
    device: &DeviceInfo,
    target: &Path,
    replacing: bool,
) -> AccountResult<AccountSession> {
    if !replacing && target.exists() {
        return Err(SyncError::TargetExists(target.to_owned()).into());
    }
    let account = account_label(url, login)?;
    let known = prelogin(url, login).await?;
    let session = authenticate(url, login, password, sk, known, totp, device).await?;
    let installed = install(&session, password, sk, &device.id, account, target, replacing).await;
    or_sign_out(&session, installed).await?;
    Ok(session)
}

async fn install(
    session: &AccountSession,
    password: &str,
    sk: &SecretKey,
    device_id: &str,
    account: String,
    target: &Path,
    replacing: bool,
) -> AccountResult<()> {
    let client = SyncClient::for_session(&session.url, &session.token)?;
    let (password, sk, sk_id) = (Zeroizing::new(password.to_owned()), sk.clone(), sk.id().to_owned());
    let temp =
        build_from_server(&client, target, replacing, move |row| open_vault_row_v2(row, &password, &sk)).await?;
    let (path, device_id, target) = (temp.clone(), device_id.to_owned(), target.to_owned());
    let placed = blocking(move || {
        let store = Store::open(&path)?;
        store.set_meta(META_DEVICE_ID, &device_id)?;
        store.set_meta(META_ACCOUNT, &account)?;
        // Typed in, so the user has it written down.
        store.set_meta(META_KIT_SAVED, &sk_id)?;
        // Windows cannot rename an open file.
        drop(store);
        if !replacing && target.exists() {
            return Err(SyncError::TargetExists(target));
        }
        swap_in(&path, &target)
    })
    .await;
    remove_db_files(&temp);
    Ok(placed?)
}

/// Signs a device in again that already has the account's vault, after its session ended. Nothing in the vault changes,
/// so edits made while signed out go up with the next sync. [`AccountError::VaultMismatch`] when the server holds
/// another vault.
pub async fn login(
    url: &str,
    login: &str,
    password: &str,
    sk: &SecretKey,
    totp: Option<&str>,
    device: &DeviceInfo,
    vault: &UnlockedVault,
) -> AccountResult<AccountSession> {
    let known = prelogin(url, login).await?;
    let session = authenticate(url, login, password, sk, known, totp, device).await?;
    let checked = fetch_row(&session, vault).await;
    or_sign_out(&session, checked).await?;
    Ok(session)
}

// ---------------------------------------------------------------------------------------------
// Signed in

/// Changes the password and/or the Secret Key (`new_sk`) on the server and in this vault. No other item is touched and
/// other devices keep their sessions unless `sign_out_others`. Returns the new Secret Key when it changed.
///
/// A new Secret Key is on this device ([`UnlockedVault::pending_account`]) before the request leaves, and stays there
/// until the vault here needs it. A refusal does not end that: it may come from something in between, after the server
/// took the change. An unconfirmed key is settled by what the server holds:
/// - this vault row: the change never got there, and the next one goes ahead. If that changes the Secret Key too, it
///   uses the unconfirmed key instead of `new_sk`: should the earlier request still arrive, the server ends up on a key
///   this device has either way.
/// - the row under the unconfirmed key: [`AccountError::ChangePending`].
///
/// Once the vault adopts a Secret Key from another device, the server can no longer take the unconfirmed one, which is
/// then not used for later changes.
///
/// Any other row there is a change by another device: [`AccountError::Stale`], with nothing written or sent.
///
/// `persist` is called only when the Secret Key changes and is described at [the module](self).
#[allow(clippy::too_many_arguments)]
pub async fn change_credentials(
    session: &AccountSession,
    store: &Store,
    vault: &mut UnlockedVault,
    old_pw: &str,
    old_sk: &SecretKey,
    new_pw: &str,
    new_sk: Option<SecretKey>,
    sign_out_others: bool,
    persist: impl FnOnce(&SecretKey) -> Result<(), String> + Send,
) -> AccountResult<Option<SecretKey>> {
    let api = Api::new(&session.url)?;
    let (row, params) = vault_row(store)?;
    if params.kdf_version != KDF_WITH_SECRET_KEY {
        return Err(AccountError::AttachPending);
    }
    vault.settle_pending_account()?;
    let unconfirmed = vault.pending_account()?;
    let new_sk = match (new_sk, &unconfirmed) {
        (Some(_), Some(sent)) => Some(stored_key(&sent.secret_key)?),
        (new_sk, _) => new_sk,
    };
    // The item may not have reached this device yet.
    let secret = account_secret(vault)?.unwrap_or_else(|| AccountSecret {
        server_url: session.url.clone(),
        login: session.login.clone(),
        secret_key: old_sk.display(),
        sk_id: old_sk.id().to_owned(),
        vault_updated_at: row.updated_at,
    });
    let used_sk = new_sk.as_ref().unwrap_or(old_sk);
    let change = prepare(store, vault, (old_pw, Some(old_sk)), (new_pw, used_sk), params).await?;
    let old_auth_key = change.old_auth_key.as_ref().ok_or(AccountError::AttachPending)?;
    let served = fetch_row(session, vault).await?;
    if (served.updated_at, &served.mac) != (row.updated_at, &row.mac) {
        let served_id = KdfParams::parse_checked(&served.kdf_params, &served.salt)?.sk_id;
        let ours = unconfirmed.is_some_and(|sent| served_id.as_deref() == Some(sent.sk_id.as_str()));
        return Err(if ours { AccountError::ChangePending } else { AccountError::Stale });
    }
    let doc = doc_from_row(&change.row);
    let mut body = ChangeCredentialsRequest {
        old_auth_key: wire_key(old_auth_key),
        new_auth_key: wire_key(&change.new_auth_key),
        vault: doc.clone(),
        sign_out_other_devices: sign_out_others,
    };
    let req = api.http.post(api.url(&["auth", "change-credentials"])).bearer_auth(session.token.as_str()).json(&body);
    body.old_auth_key.zeroize();
    body.new_auth_key.zeroize();
    let new_secret = new_sk.as_ref().map(|sk| AccountSecret {
        secret_key: sk.display(),
        sk_id: sk.id().to_owned(),
        vault_updated_at: change.row.updated_at,
        ..secret
    });
    if let Some(secret) = new_secret.as_ref().filter(|_| unconfirmed.is_none()) {
        vault.set_pending_account(secret, Some(old_sk.id()))?;
    }

    let resp = Api::send(req).await.map_err(|_| AccountError::Unconfirmed)?;
    match resp.status() {
        StatusCode::OK => {}
        // The key that was sent stays: neither these nor any other answer proves that no request got through.
        StatusCode::BAD_REQUEST
        | StatusCode::UNAUTHORIZED
        | StatusCode::CONFLICT
        | StatusCode::TOO_MANY_REQUESTS => {
            return Err(match refusal(resp).await {
                // The old credentials opened the very row the server showed, so it was given others since, perhaps by an
                // earlier copy of this request.
                AccountError::InvalidCredentials => AccountError::Stale,
                error => error,
            });
        }
        _ => return Err(AccountError::Unconfirmed),
    }
    let stored: VaultDoc = Api::body(resp).await.map_err(|_| AccountError::Unconfirmed)?;
    if stored != doc {
        return Err(AccountError::Stale);
    }
    match new_sk.as_ref().zip(new_secret.as_ref()) {
        Some((sk, secret)) => {
            if let Err(why) = persist(sk) {
                // The vault here goes on needing the old key. The new row waits as if sync had brought it, so the key
                // that was sent counts as the server's from now on ([`UnlockedVault::adopt_pending`]).
                if let Some(row) = row_from_doc(&stored) {
                    let _ = store.set_pending_vault(&row, change.read_updated_at);
                }
                return Err(AccountError::KeyNotSaved(why));
            }
            vault.commit_secret_key(&change, secret)
        }
        None => vault.commit_credentials(&change),
    }
    .map_err(|_| AccountError::Unconfirmed)?;
    Ok(new_sk)
}

/// Ends the session on the server. One that the server says has already ended counts as done.
pub async fn logout(session: &AccountSession) -> AccountResult<()> {
    let api = Api::new(&session.url)?;
    match Api::ok(api.http.post(api.url(&["auth", "logout"])).bearer_auth(session.token.as_str())).await {
        Ok(_) | Err(AccountError::Sync(SyncError::Unauthorized)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Every device that has signed in to the account.
pub async fn devices(session: &AccountSession) -> AccountResult<Vec<DeviceRecord>> {
    let api = Api::new(&session.url)?;
    Api::body(Api::ok(api.http.get(api.url(&["devices"])).bearer_auth(session.token.as_str())).await?).await
}

/// Signs a device out at once. Its local vault stays on it.
pub async fn revoke_device(session: &AccountSession, id: &str) -> AccountResult<()> {
    let api = Api::new(&session.url)?;
    Api::ok(api.http.delete(api.url(&["devices", id])).bearer_auth(session.token.as_str())).await.map(drop)
}

/// What proves the password and the Secret Key of the vault in `store` to its server. Both are checked here first
/// ([`VaultError::WrongPassword`]), so a mistyped password does not count as a failed attempt there.
pub async fn auth_key_for(store: &Store, password: &str, sk: &SecretKey) -> AccountResult<AuthKey> {
    let (row, _) = vault_row(store)?;
    let (password, sk) = (Zeroizing::new(password.to_owned()), sk.clone());
    Ok(blocking(move || Ok(auth_key_for_row(&row, &password, &sk)?)).await?)
}

/// What an authenticator app is set up with.
pub struct TotpEnrolment {
    /// `otpauth://totp/..`, for the QR code.
    pub uri: Zeroizing<String>,
    /// The same secret to type by hand, base32.
    pub secret: Zeroizing<String>,
}

/// Starts setting up two-step verification; repeating it gives a new secret. Nothing is asked for at sign-in before
/// [`totp_confirm`]. [`AccountError::TotpEnabled`] when it is on already.
pub async fn totp_enroll(session: &AccountSession, key: &AuthKey) -> AccountResult<TotpEnrolment> {
    let api = Api::new(&session.url)?;
    let mut body = TotpEnrollRequest { auth_key: wire_key(key) };
    let req = api.http.post(api.url(&["auth", "totp", "enroll"])).bearer_auth(session.token.as_str()).json(&body);
    body.auth_key.zeroize();
    let answer: TotpEnrollResponse = Api::body(Api::ok(req).await?).await?;
    Ok(TotpEnrolment { uri: Zeroizing::new(answer.otpauth_uri), secret: Zeroizing::new(answer.secret) })
}

/// Turns two-step verification on with a code of the secret [`totp_enroll`] gave.
pub async fn totp_confirm(session: &AccountSession, code: &str) -> AccountResult<()> {
    let api = Api::new(&session.url)?;
    let mut body = TotpConfirmRequest { code: code.to_owned() };
    let req = api.http.post(api.url(&["auth", "totp", "confirm"])).bearer_auth(session.token.as_str()).json(&body);
    body.code.zeroize();
    applied(req).await
}

/// Turns two-step verification off; done as well when it was off.
pub async fn totp_disable(session: &AccountSession, key: &AuthKey, code: &str) -> AccountResult<()> {
    let api = Api::new(&session.url)?;
    let mut body = TotpDisableRequest { auth_key: wire_key(key), code: code.to_owned() };
    let req = api.http.post(api.url(&["auth", "totp", "disable"])).bearer_auth(session.token.as_str()).json(&body);
    body.auth_key.zeroize();
    body.code.zeroize();
    applied(req).await
}

/// Sends a request that changes the account. Only when no connection was made is it certain that the server never got
/// it; without a clear answer it is [`AccountError::Unconfirmed`].
async fn applied(req: RequestBuilder) -> AccountResult<()> {
    let resp = req.send().await.map_err(|e| match e.is_connect() {
        true => AccountError::Offline,
        false => AccountError::Unconfirmed,
    })?;
    match resp.status() {
        status if status.is_success() => Ok(()),
        status if status.is_server_error() => Err(AccountError::Unconfirmed),
        _ => Err(refusal(resp).await),
    }
}

//! Account client: setting up an account from a local vault, signing devices in and out, and changing the password or
//! the Secret Key together with the server.
//!
//! The server is given a key derived from the password and the Secret Key, never either of them, and every vault
//! document it returns is checked with the vault key before it is used. Two requests can succeed while their answer is
//! lost (setting up, changing the Secret Key), so a new Secret Key is stored in the vault before the request leaves.
//! Items then sync over the session exactly as they do over an access token ([`SyncClient::for_session`]).

use std::fmt;
use std::path::Path;
use std::time::Duration;

use altor_proto::{
    ChangeCredentialsRequest, ErrorBody, LoginRequest, PreloginRequest, PreloginResponse, RegisterRequest, ServerInfo,
    Session, VaultDoc,
};
pub use altor_proto::{DeviceInfo, DeviceRecord};
use reqwest::{RequestBuilder, Response, StatusCode, Url, header};
use zeroize::{Zeroize, Zeroizing};

use crate::secret_key::{SecretKey, SecretKeyError};
use crate::settings;
pub use crate::store::{META_ACCOUNT, META_DEVICE_ID};
use crate::store::{Store, StoreError, VaultRow};
use crate::sync::{
    SyncClient, SyncError, account_http, b64_decode, b64_encode, blocking, build_from_server, doc_from_row,
    remove_db_files, row_from_doc, swap_in, validate_account_url,
};
use crate::vault::{
    ACCOUNT_SECRET_ID, AccountSecret, AuthKey, CredentialChange, Item, ItemData, KDF_PASSWORD_ONLY,
    KDF_WITH_SECRET_KEY, KdfParams, UnlockedVault, Vault, VaultError, auth_key, derive_kek_v2, open_vault_row,
    open_vault_row_v2, verify_vault_row,
};

/// Wait before asking again whether the server has an account whose setup was cut off: it may still be storing it.
const RESUME_RETRY_DELAY: Duration = Duration::from_secs(2);
/// Assumed when a server refuses for too many attempts without saying how long to wait.
const DEFAULT_RETRY_AFTER_SECS: u64 = 60;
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
    RateLimited { retry_after: Duration },
    /// The Secret Key is not the one this account names.
    WrongSecretKey,
    /// Key derivation parameters no account may have; nothing was derived from the password.
    KdfTooWeak,
    /// The server works with an access token, not with accounts.
    NotAccountsServer,
    /// The vault already belongs to an account.
    AlreadyAttached,
    /// A setup was started and may have reached the server; [`resume_register`] settles it.
    AttachPending,
    /// The server never stored the setup; the vault is a plain local one again.
    AttachDiscarded,
    /// The vault still syncs with an access token.
    TokenSyncActive,
    /// The server holds another vault.
    VaultMismatch,
    /// The credentials were changed elsewhere in the meantime; the vault row here is unchanged.
    Stale,
    /// The server may have applied the change, but its answer did not arrive or could not be stored here. The next
    /// sync brings the server's state.
    Unconfirmed,
    /// An earlier Secret Key change is still unconfirmed.
    ChangePending,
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
            AccountError::RateLimited { retry_after } => {
                write!(f, "too many attempts, try again in {} s", retry_after.as_secs())
            }
            AccountError::WrongSecretKey => f.write_str("this Secret Key does not belong to this account"),
            AccountError::KdfTooWeak => f.write_str("the password protection is weaker than accounts allow"),
            AccountError::NotAccountsServer => f.write_str("this server uses an access token, not accounts"),
            AccountError::AlreadyAttached => f.write_str("this vault already belongs to an account"),
            AccountError::AttachPending => f.write_str("the server has not confirmed the account setup yet"),
            AccountError::AttachDiscarded => f.write_str("the server did not accept the account setup"),
            AccountError::TokenSyncActive => f.write_str("turn off sync with an access token first"),
            AccountError::VaultMismatch => f.write_str("the server holds a different vault"),
            AccountError::Stale => f.write_str("the credentials were changed on another device, sync and try again"),
            AccountError::Unconfirmed => f.write_str("the server may have applied the change, sync to find out"),
            AccountError::ChangePending => f.write_str("an earlier Secret Key change is not confirmed yet"),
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
        .unwrap_or(DEFAULT_RETRY_AFTER_SECS);
    let message = resp.json::<ErrorBody>().await.map(|b| b.error).unwrap_or_default();
    match (status, message.as_str()) {
        (StatusCode::UNAUTHORIZED, "invalid_credentials") => AccountError::InvalidCredentials,
        (StatusCode::UNAUTHORIZED, "totp_required") => AccountError::TotpRequired,
        (StatusCode::UNAUTHORIZED, "invalid_totp") => AccountError::InvalidTotp,
        (StatusCode::UNAUTHORIZED, _) => AccountError::Sync(SyncError::Unauthorized),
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

// ---------------------------------------------------------------------------------------------
// Setting up an account

fn account_secret(vault: &UnlockedVault) -> AccountResult<Option<AccountSecret>> {
    match vault.get(ACCOUNT_SECRET_ID)? {
        None => Ok(None),
        Some(Item { data: ItemData::AccountSecret(secret), .. }) => Ok(Some(secret.clone())),
        Some(_) => Err(VaultError::UnsupportedItem(ACCOUNT_SECRET_ID.to_owned()).into()),
    }
}

fn put_account_secret(vault: &mut UnlockedVault, secret: AccountSecret) -> Result<(), VaultError> {
    vault.put(Item { id: ACCOUNT_SECRET_ID.to_owned(), data: ItemData::AccountSecret(secret) })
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
/// Refused, with nothing written or sent, when the vault already has an account, when an earlier setup is unfinished,
/// while the vault syncs with an access token (that server would receive the Secret Key next to a copy of the vault
/// that needs none), when its key derivation is too weak for an account, or when the password is wrong. Once the request is out, anything but a
/// clear answer is [`AccountError::AttachPending`]: the server may have stored it, so the Secret Key stays in the
/// vault for [`resume_register`].
pub async fn register(
    url: &str,
    link: &SetupLink,
    store: &Store,
    vault: &mut UnlockedVault,
    password: &str,
    device: &DeviceInfo,
) -> AccountResult<(AccountSession, SecretKey)> {
    let api = Api::new(url)?;
    let account = account_label(url, &link.login)?;
    let (_, params) = vault_row(store)?;
    if params.kdf_version != KDF_PASSWORD_ONLY {
        return Err(AccountError::AlreadyAttached);
    }
    if account_secret(vault)?.is_some() {
        return Err(AccountError::AttachPending);
    }
    if syncs_with_token(vault) {
        return Err(AccountError::TokenSyncActive);
    }
    params.check_floor().map_err(|_| AccountError::KdfTooWeak)?;
    let sk = SecretKey::generate()?;
    let change = prepare(store, vault, (password, None), (password, &sk), params).await?;
    if server_info(url).await? != ServerMode::Accounts {
        return Err(AccountError::NotAccountsServer);
    }

    // Kept so that a resumed setup is the same device to the server, not a second one.
    store.set_meta(META_DEVICE_ID, &device.id)?;
    let secret = AccountSecret {
        server_url: url.to_owned(),
        login: normalise_login(&link.login),
        secret_key: sk.display(),
        sk_id: sk.id().to_owned(),
        pending_secret_key: None,
        kit_saved: false,
    };
    put_account_secret(vault, secret)?;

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
    if resp.status() == StatusCode::BAD_REQUEST {
        // Refused before the server looked at the code: nothing was stored there.
        let error = refusal(resp).await;
        vault.delete(ACCOUNT_SECRET_ID)?;
        return Err(error);
    }
    if resp.status() != StatusCode::CREATED {
        return Err(AccountError::AttachPending);
    }
    let session: Session = Api::body(resp).await.map_err(|_| AccountError::AttachPending)?;
    let session = new_session(url, &link.login, session);
    let done = match store.complete_account_setup(change.read_updated_at, &change.row, &device.id, &account) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(AccountError::AttachPending),
    };
    or_sign_out(&session, done).await?;
    Ok((session, sk))
}

/// Settles a setup whose answer was lost ([`AccountError::AttachPending`]): finishes it with the Secret Key already in
/// the vault when the server stored it, and otherwise drops it ([`AccountError::AttachDiscarded`]), which leaves the
/// local vault as it was. Any other error leaves the setup unfinished, to be tried again.
pub async fn resume_register(
    store: &Store,
    vault: &mut UnlockedVault,
    password: &str,
    device: &DeviceInfo,
) -> AccountResult<AccountSession> {
    let (row, params) = vault_row(store)?;
    if params.kdf_version != KDF_PASSWORD_ONLY {
        return Err(AccountError::AlreadyAttached);
    }
    let secret = account_secret(vault)?.ok_or_else(|| VaultError::NotFound(ACCOUNT_SECRET_ID.to_owned()))?;
    if syncs_with_token(vault) {
        return Err(AccountError::TokenSyncActive);
    }
    let sk = stored_key(&secret.secret_key)?;
    let (url, login) = (secret.server_url.as_str(), secret.login.as_str());
    let account = account_label(url, login)?;
    let device = DeviceInfo { id: store.meta(META_DEVICE_ID)?.unwrap_or_else(|| device.id.clone()), ..device.clone() };

    // A mistyped password must not look like a setup the server does not know, which would cost the Secret Key.
    let (local, typed) = (row.clone(), Zeroizing::new(password.to_owned()));
    blocking(move || Ok(open_vault_row(&local, &typed).map(drop)?)).await?;

    let mut known = prelogin(url, login).await?;
    if !known.names(&sk) {
        tokio::time::sleep(RESUME_RETRY_DELAY).await;
        known = prelogin(url, login).await?;
    }
    if !known.names(&sk) {
        vault.delete(ACCOUNT_SECRET_ID)?;
        return Err(AccountError::AttachDiscarded);
    }
    let session = match authenticate(url, login, password, &sk, known, None, &device).await {
        Err(AccountError::InvalidCredentials) => {
            vault.delete(ACCOUNT_SECRET_ID)?;
            return Err(AccountError::AttachDiscarded);
        }
        other => other?,
    };
    let done = match fetch_row(&session, vault).await {
        Ok(served) => match store.complete_account_setup(row.updated_at, &served, &device.id, &account) {
            Ok(true) => Ok(()),
            Ok(false) => Err(AccountError::AttachPending),
            Err(e) => Err(e.into()),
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
    let (password, sk) = (Zeroizing::new(password.to_owned()), sk.clone());
    let temp =
        build_from_server(&client, target, replacing, move |row| open_vault_row_v2(row, &password, &sk)).await?;
    let (path, device_id, target) = (temp.clone(), device_id.to_owned(), target.to_owned());
    let placed = blocking(move || {
        let store = Store::open(&path)?;
        store.set_meta(META_DEVICE_ID, &device_id)?;
        store.set_meta(META_ACCOUNT, &account)?;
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
/// A new Secret Key is in the vault before the request leaves. After [`AccountError::Unconfirmed`] it stays there as
/// the pending one, and further changes are refused with [`AccountError::ChangePending`]: overwriting it could lose
/// the only copy of the key the server now expects.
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
) -> AccountResult<Option<SecretKey>> {
    let api = Api::new(&session.url)?;
    let (_, params) = vault_row(store)?;
    if params.kdf_version != KDF_WITH_SECRET_KEY {
        return Err(AccountError::AttachPending);
    }
    // The item may not have reached this device yet.
    let secret = account_secret(vault)?.unwrap_or_else(|| AccountSecret {
        server_url: session.url.clone(),
        login: session.login.clone(),
        secret_key: old_sk.display(),
        sk_id: old_sk.id().to_owned(),
        pending_secret_key: None,
        kit_saved: false,
    });
    if secret.pending_secret_key.is_some() {
        return Err(AccountError::ChangePending);
    }
    let used_sk = new_sk.as_ref().unwrap_or(old_sk);
    let change = prepare(store, vault, (old_pw, Some(old_sk)), (new_pw, used_sk), params).await?;
    let old_auth_key = change.old_auth_key.as_ref().ok_or(AccountError::AttachPending)?;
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
    if let Some(sk) = &new_sk {
        put_account_secret(vault, AccountSecret { pending_secret_key: Some(sk.display()), ..secret.clone() })?;
    }

    let resp = Api::send(req).await.map_err(|_| AccountError::Unconfirmed)?;
    match resp.status() {
        StatusCode::OK => {}
        // Refused before anything was stored.
        StatusCode::BAD_REQUEST
        | StatusCode::UNAUTHORIZED
        | StatusCode::CONFLICT
        | StatusCode::TOO_MANY_REQUESTS => {
            let error = refusal(resp).await;
            if new_sk.is_some() {
                put_account_secret(vault, secret)?;
            }
            return Err(error);
        }
        _ => return Err(AccountError::Unconfirmed),
    }
    let stored: VaultDoc = Api::body(resp).await.map_err(|_| AccountError::Unconfirmed)?;
    if stored != doc {
        return Err(AccountError::Stale);
    }
    // The item before the row: if only the first write survives, the old row still opens and the next sync brings the
    // new one, for which the item has the key. The other way round the vault would need a key the user never saw.
    if let Some(sk) = &new_sk {
        let secret = AccountSecret {
            secret_key: sk.display(),
            sk_id: sk.id().to_owned(),
            pending_secret_key: None,
            kit_saved: false,
            ..secret
        };
        put_account_secret(vault, secret).map_err(|_| AccountError::Unconfirmed)?;
    }
    vault.commit_credentials(&change).map_err(|_| AccountError::Unconfirmed)?;
    Ok(new_sk)
}

/// Ends the session on the server. One that has already ended counts as done.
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

//! Account vaults on this device: which Secret Key opens the vault, how it syncs, and the jobs that sign in, unlock and
//! finish a setup. Kept apart from the screens that start them; the jobs run Argon2 and requests, so never on the UI
//! thread. Nothing here logs or returns a secret in a message.

use std::path::Path;
use std::time::Duration;

use altor_shell_core::account::{self as core_account, AccountError, AccountSession, DeviceInfo, META_ACCOUNT, META_DEVICE_ID, ServerMode, SetupLink, TotpEnrolment};
use altor_shell_core::secret_key::SecretKey;
use altor_shell_core::store::{Store, StoreError, VaultRow};
use altor_shell_core::sync::{self, SyncClient, SyncError};
use altor_shell_core::vault::{
    ACCOUNT_SECRET_ID, AccountSecret, AdoptOutcome, Item, ItemData, KDF_PASSWORD_ONLY, KDF_WITH_SECRET_KEY, KEY_LEN, KdfParams, UnlockedVault,
    Vault, VaultError, open_vault_row_v2,
};
use zeroize::Zeroizing;

use crate::device_secrets::{DeviceSecrets, account_label, split_account_label};
use crate::vault_ui::on_blocking_pool;

/// The account server of Altor Cloud.
pub const ALTOR_CLOUD_URL: &str = "https://api-shell.altor.dev";
/// Longest login a server takes.
const LOGIN_MAX: usize = 254;
/// Why a login is refused before it is sent.
pub const LOGIN_RULE: &str = "A login can only use a–z, 0–9 and . _ @ + -, up to 254 characters.";
/// Said when the keychain did not take a Secret Key; the vault is open all the same.
const KEY_NOT_KEPT: &str = "Couldn't save to the keychain, you'll be asked for the Secret Key next time.";
/// In the vault's file: "1" once this device signed out of its account, until it signs in again.
const META_SIGNED_OUT: &str = "signed_out";
const WRONG_PASSWORD: &str = "That password doesn't open this vault.";
const SESSION_NOT_KEPT: &str = "Couldn't save the session to the keychain, you'll be asked to sign in again after a restart.";

// ---------------------------------------------------------------------------------------------
// Decisions

/// The Secret Key to unlock with: the stored one the vault row names, else the one the row queued by sync names (the
/// key was changed on another device). `None`: every stored key is stale, so the user is asked. Ids are compared as
/// text, so no key derivation runs for a key that cannot fit.
pub fn pick_secret_key<'a>(stored: &'a [SecretKey], row_sk_id: Option<&str>, pending_sk_id: Option<&str>) -> Option<&'a SecretKey> {
    [row_sk_id, pending_sk_id].into_iter().flatten().find_map(|id| stored.iter().find(|key| key.id() == id))
}

/// How the open vault syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    /// Through its account, with the session on this device.
    Account,
    /// Through the token server its settings name.
    Token,
    /// Belongs to an account this device has no session for.
    SignedOut,
    Off,
}

/// A vault that belongs to an account, or whose account setup has not finished (it holds the account's secret), never
/// syncs through a token server, whatever its settings name: that server would be handed the account's Secret Key.
pub fn engine_kind(row_kdf_version: u32, has_account_secret: bool, settings_sync_set: bool, has_session: bool) -> EngineKind {
    if row_kdf_version >= KDF_WITH_SECRET_KEY || has_account_secret {
        if has_session { EngineKind::Account } else { EngineKind::SignedOut }
    } else if settings_sync_set {
        EngineKind::Token
    } else {
        EngineKind::Off
    }
}

/// `server` is Altor Cloud, where a login is always an email.
pub fn is_altor_cloud(server: &str) -> bool {
    server.trim().trim_end_matches('/').eq_ignore_ascii_case(ALTOR_CLOUD_URL)
}

/// `login`, lower-cased, is one a self-hosted server can hold.
pub fn is_valid_login(login: &str) -> bool {
    (1..=LOGIN_MAX).contains(&login.len()) && login.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._@+-".contains(&b))
}

/// The host of a server address, as messages name it.
pub fn host_of(server: &str) -> &str {
    let rest = server.split_once("://").map_or(server, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

// ---------------------------------------------------------------------------------------------
// What the vault on this device says, also while locked

/// The account a vault belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultAccount {
    /// Names the account in [`DeviceSecrets`].
    pub label: String,
    pub login: String,
    /// The server's origin.
    pub server: String,
}

fn params_of(row: &VaultRow) -> Option<KdfParams> {
    KdfParams::parse_checked(&row.kdf_params, &row.salt).ok()
}

fn sk_id_of(row: Option<VaultRow>) -> Option<String> {
    params_of(&row?)?.sk_id
}

fn kdf_version(store: &Store) -> Option<u32> {
    params_of(&store.vault_row().ok()??).map(|p| p.kdf_version)
}

/// The account of the vault in `store`; `None` for one that opens with the password alone.
pub fn vault_account(store: &Store) -> Option<VaultAccount> {
    if kdf_version(store)? < KDF_WITH_SECRET_KEY {
        return None;
    }
    let label = store.meta(META_ACCOUNT).ok().flatten().unwrap_or_default();
    let (login, server) = split_account_label(&label).map(|(l, s)| (l.to_owned(), s.to_owned())).unwrap_or_default();
    Some(VaultAccount { label, login, server })
}

/// The vault in `store` is the one of `login` on `server`, so signing in to that account must not replace it.
pub fn holds_account(store: &Store, login: &str, server: &str) -> bool {
    vault_account(store).is_some_and(|held| account_label(login, server).is_some_and(|label| label == held.label))
}

/// The Secret Key this device keeps for the vault in `store`.
#[derive(Default)]
pub struct StoredKey {
    /// The one that fits the vault.
    pub key: Option<SecretKey>,
    /// None fits, but others are kept for the account.
    pub mismatch: bool,
}

/// Looks up the Secret Key of the vault in `store`. No key derivation runs. A keychain that cannot be read keeps none.
pub fn stored_key(store: &Store, secrets: &dyn DeviceSecrets) -> StoredKey {
    let Some(account) = vault_account(store) else { return StoredKey::default() };
    let kept = secrets.secret_keys(&account.label).unwrap_or_default();
    let (row, queued) = (sk_id_of(store.vault_row().ok().flatten()), sk_id_of(store.pending_vault().ok().flatten()));
    let key = pick_secret_key(&kept, row.as_deref(), queued.as_deref()).cloned();
    StoredKey { mismatch: key.is_none() && !kept.is_empty(), key }
}

/// Another device changed the Secret Key of the vault in `store`, and the key kept here is still the earlier one.
pub fn key_changed_elsewhere(store: &Store, secrets: &dyn DeviceSecrets) -> bool {
    let (row, queued) = (sk_id_of(store.vault_row().ok().flatten()), sk_id_of(store.pending_vault().ok().flatten()));
    queued.is_some() && queued != row && stored_key(store, secrets).key.is_some_and(|key| Some(key.id()) == row.as_deref())
}

fn account_item(vault: &UnlockedVault) -> Option<AccountSecret> {
    match vault.get(ACCOUNT_SECRET_ID) {
        Ok(Some(Item { data: ItemData::AccountSecret(secret), .. })) => Some(secret.clone()),
        _ => None,
    }
}

/// The account setup of `vault` that has not finished: it still opens with the password alone.
pub fn unfinished_setup(store: &Store, vault: &UnlockedVault) -> Option<AccountSecret> {
    (kdf_version(store)? == KDF_PASSWORD_ONLY).then(|| vault.pending_account().ok().flatten()).flatten()
}

/// How the open vault syncs, and the client of its account when it has a session: `session` (an account's label and its
/// token), else the one the keychain holds.
pub fn engine_of(
    store: &Store,
    vault: &UnlockedVault,
    settings_sync_set: bool,
    secrets: &dyn DeviceSecrets,
    session: Option<&(String, Zeroizing<String>)>,
) -> Result<(EngineKind, Option<SyncClient>), SyncError> {
    let account = vault_account(store);
    // An unreadable pending setup counts as one: the vault must not go to a token server by mistake.
    let has_secret = !matches!(vault.pending_account(), Ok(None)) || !matches!(vault.get(ACCOUNT_SECRET_ID), Ok(None));
    let token = account.as_ref().and_then(|a| token_of(store, a, secrets, session));
    let version = if account.is_some() { KDF_WITH_SECRET_KEY } else { kdf_version(store).unwrap_or(KDF_PASSWORD_ONLY) };
    let kind = engine_kind(version, has_secret, settings_sync_set, token.is_some());
    let client = match (kind, account, token) {
        (EngineKind::Account, Some(account), Some(token)) => Some(SyncClient::for_session(&server_url(vault, &account), &token)?),
        _ => None,
    };
    Ok((kind, client))
}

/// The token `account` is signed in with: `session`'s when it is that account's, else the one the keychain holds,
/// unless this device signed out and the keychain did not let go of it.
fn token_of(store: &Store, account: &VaultAccount, secrets: &dyn DeviceSecrets, session: Option<&(String, Zeroizing<String>)>) -> Option<Zeroizing<String>> {
    let held = session.filter(|(label, _)| *label == account.label).map(|(_, token)| token.clone());
    let signed_out = || store.meta(META_SIGNED_OUT).ok().flatten().as_deref() == Some("1");
    held.or_else(|| if signed_out() { None } else { secrets.session(&account.label).ok().flatten() })
}

/// Notes in the vault's file whether the user is signed out on this device.
pub fn set_signed_out(store: &Store, out: bool) -> Result<(), StoreError> {
    store.set_meta(META_SIGNED_OUT, if out { "1" } else { "0" })
}

/// Ends the session of the vault in `store` on this device, for good even when the keychain keeps the token. Returns
/// what the user has to know.
pub fn forget_session(store: &Store, secrets: &dyn DeviceSecrets) -> Option<String> {
    let account = vault_account(store)?;
    let noted = set_signed_out(store, true);
    let why = secrets.delete_session(&account.label).err()?;
    Some(match noted {
        Ok(()) => format!("Signed out, but the ended session could not be removed from the keychain: {why}"),
        Err(_) => format!("Signed out only until the next unlock: the session could not be removed from the keychain ({why})."),
    })
}

/// The session this device has for the account of the open vault, picked as [`engine_of`] picks it. When it expires is
/// not kept on this device.
pub fn session_of(store: &Store, vault: &UnlockedVault, secrets: &dyn DeviceSecrets, session: Option<&(String, Zeroizing<String>)>) -> Option<AccountSession> {
    let account = vault_account(store)?;
    let token = token_of(store, &account, secrets, session)?;
    Some(AccountSession { url: server_url(vault, &account), login: account.login, token, expires_at: 0 })
}

/// The address the account's server was set up under, which may have a path; its origin when the vault does not tell.
fn server_url(vault: &UnlockedVault, account: &VaultAccount) -> String {
    account_item(vault)
        .filter(|item| account_label(&item.login, &item.server_url).as_deref() == Some(account.label.as_str()))
        .map_or_else(|| account.server.clone(), |item| item.server_url)
}

/// A vault row queued by sync that this device can take over once the user typed the master password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub updated_at: i64,
    /// The Secret Key was changed, perhaps the password with it.
    pub new_key: bool,
}

/// The queued row to ask the master password for. `None` also while its Secret Key has not reached this device: there
/// is nothing the user could type then, and a later sync brings the key.
pub fn queued_change(store: &Store, vault: &UnlockedVault) -> Option<Queued> {
    vault_account(store)?;
    let queued = store.pending_vault().ok().flatten()?;
    let (current, updated_at) = (sk_id_of(store.vault_row().ok().flatten()), queued.updated_at);
    let id = sk_id_of(Some(queued))?;
    let new_key = current.as_deref() != Some(id.as_str());
    let known = |secret: Option<AccountSecret>| secret.is_some_and(|s| s.sk_id == id);
    let ready = !new_key || known(account_item(vault)) || known(vault.pending_account().ok().flatten());
    ready.then_some(Queued { updated_at, new_key })
}

// ---------------------------------------------------------------------------------------------
// Jobs

/// How this device introduces itself; `id` is the one it used before.
pub(crate) fn this_device(id: Option<String>) -> DeviceInfo {
    let name = ["COMPUTERNAME", "HOSTNAME"].iter().find_map(|v| std::env::var(v).ok()).filter(|n| !n.trim().is_empty());
    let name = name.or_else(|| {
        let out = std::process::Command::new("hostname").output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned()).filter(|n| !n.is_empty())
    });
    core_account::device_info(id, name.as_deref().unwrap_or("Desktop"), std::env::consts::OS, env!("CARGO_PKG_VERSION"))
}

/// A sign-in that did not go through.
#[derive(Debug)]
pub enum SignInError {
    Refused(AccountError),
    Failed(String),
}

impl From<String> for SignInError {
    fn from(why: String) -> Self {
        SignInError::Failed(why)
    }
}

impl From<AccountError> for SignInError {
    fn from(e: AccountError) -> Self {
        SignInError::Refused(e)
    }
}

/// A sign-in as the user entered it.
#[derive(Clone)]
pub struct SignIn {
    pub login: String,
    pub password: Zeroizing<String>,
    pub secret_key: SecretKey,
    pub server: String,
    pub remember: bool,
}

/// Puts the vault of an account at `db` and keeps the account's Secret Key and session; the vault already there, when
/// `replacing`, stays beside it. Returns the session and what the keychain refused. Any failure leaves `db` as it was
/// and every handle on it must be closed.
pub async fn sign_in(
    db: &Path,
    req: &SignIn,
    totp: Option<&str>,
    replacing: bool,
    secrets: &dyn DeviceSecrets,
) -> Result<(AccountSession, Option<String>), AccountError> {
    if core_account::server_info(&req.server).await? != ServerMode::Accounts {
        return Err(AccountError::NotAccountsServer);
    }
    let device = this_device(None);
    let session = core_account::sign_in(&req.server, &req.login, &req.password, &req.secret_key, totp, &device, db, replacing).await?;
    let label = core_account::account_label(&req.server, &req.login)?;
    // The keys kept before stay: an old copy of this account's vault may still need one.
    let key = secrets.add_secret_key(&label, &req.secret_key).is_err().then(|| KEY_NOT_KEPT.to_owned());
    Ok((session.clone(), key.or(keep_session(&label, &session, secrets))))
}

fn keep_session(label: &str, session: &AccountSession, secrets: &dyn DeviceSecrets) -> Option<String> {
    secrets.set_session(label, &session.token).is_err().then(|| SESSION_NOT_KEPT.to_owned())
}

/// An account vault, open.
pub struct Opened {
    pub vault: UnlockedVault,
    pub warning: Option<String>,
}

/// Opens the account vault in `store` with the Secret Key `typed`, else the one kept on this device, then takes over
/// a change of the credentials made elsewhere when `password` opens it. [`VaultError::SecretKeyRequired`], before any
/// key derivation, when none is typed and none that is kept fits.
pub fn unlock(store: &Store, password: &str, typed: Option<&SecretKey>, secrets: &dyn DeviceSecrets) -> Result<Opened, VaultError> {
    let label = vault_account(store).ok_or(VaultError::NoVault)?.label;
    let key = match typed {
        Some(key) => key.clone(),
        None => stored_key(store, secrets).key.ok_or(VaultError::SecretKeyRequired)?,
    };
    let mut vault = Vault::unlock_with_secret_key(store.clone(), password, &key)?;
    let mut warning = None;
    if typed.is_some() {
        has_written_down(&vault, &key);
    }
    let kept = secrets.secret_keys(&label).is_ok_and(|keys| keys.iter().any(|k| k.id() == key.id()));
    if !kept && secrets.add_secret_key(&label, &key).is_err() {
        warning = Some(KEY_NOT_KEPT.to_owned());
    }
    let late = match adopt(store, &mut vault, password, secrets) {
        Ok(AdoptOutcome::KeyNotSaved(why)) => Some(new_key_not_kept(&why)),
        // Taken over, nothing to take over, or queued on: the new password is asked for ([`queued_change`]), and what
        // failed is tried again at the next unlock.
        _ => None,
    };
    Ok(Opened { vault, warning: warning.or(late) })
}

/// The user typed `key`, so has it written down. That does not count for a later one that takes its place.
fn has_written_down(vault: &UnlockedVault, key: &SecretKey) {
    if vault.kit_key_id().is_ok_and(|id| id.as_deref() == Some(key.id())) {
        let _ = vault.set_kit_saved(true);
    }
}

/// Opens the vault in `store` to read it, whichever kind it is; an account's with a Secret Key kept on this device.
pub fn open_to_read(store: Store, password: &str, secrets: &dyn DeviceSecrets) -> Result<UnlockedVault, VaultError> {
    if vault_account(&store).is_none() {
        return Vault::unlock(store, password);
    }
    let key = stored_key(&store, secrets).key.ok_or(VaultError::SecretKeyRequired)?;
    Vault::unlock_with_secret_key(store, password, &key)
}

fn new_key_not_kept(why: &str) -> String {
    format!("Your new Secret Key couldn't be saved to the keychain ({why}). This device keeps the old one for now.")
}

/// [`UnlockedVault::adopt_pending`]: a new Secret Key is in the keychain, next to the old one, before the vault needs
/// it. The old one stays: a copy of the vault from before the change (altor.db.bak) opens with nothing else.
fn adopt(store: &Store, vault: &mut UnlockedVault, password: &str, secrets: &dyn DeviceSecrets) -> Result<AdoptOutcome, VaultError> {
    let label = vault_account(store).ok_or(VaultError::NoVault)?.label;
    vault.adopt_pending(password, |key| secrets.add_secret_key(&label, key))
}

/// The change of the credentials that waits for the open vault was sent from this device, whose server's answer or
/// keychain failed: nobody else made it.
pub fn changed_here(store: &Store, vault: &UnlockedVault) -> bool {
    sent_key(store, vault).is_some()
}

/// A Secret Key sent from this device that the server has by now, while the vault here still opens with the earlier one.
fn sent_key(store: &Store, vault: &UnlockedVault) -> Option<AccountSecret> {
    let id = sk_id_of(store.pending_vault().ok().flatten())?;
    vault.accounts_sent().ok()?.into_iter().find(|sent| sent.sk_id == id)
}

/// Why a change of the credentials was not taken over.
#[derive(Debug, PartialEq, Eq)]
pub enum AdoptError {
    /// The keychain does not take the new Secret Key: only a user who can type it gets on.
    TypeKey(String),
    Failed(String),
}

pub(crate) fn type_new_key(why: &str) -> String {
    format!("The keychain doesn't take your new Secret Key ({why}). Enter it to go on; this device then asks for it at every unlock.")
}

/// Takes over a change of the credentials, made elsewhere or cut off here, on a handle of its own of the open vault.
/// With the new Secret Key `typed`, also when the keychain does not take it: the user can then enter it at each unlock.
pub fn adopt_change(store: Store, key: &[u8; KEY_LEN], password: &str, typed: Option<&SecretKey>, secrets: &dyn DeviceSecrets) -> Result<(), AdoptError> {
    let failed = |e: VaultError| AdoptError::Failed(format!("Could not take over the change: {e}"));
    let wrong_password = || AdoptError::Failed("That isn't the new master password.".to_owned());
    if let Some(typed) = typed {
        if sk_id_of(store.pending_vault().ok().flatten()).as_deref() != Some(typed.id()) {
            return Err(AdoptError::Failed("That isn't the new Secret Key.".to_owned()));
        }
        let vault = Vault::unlock_with_secret_key(store.clone(), password, typed).map_err(|e| match e {
            VaultError::WrongPassword => wrong_password(),
            e => failed(e),
        })?;
        has_written_down(&vault, typed);
        if let Some(account) = vault_account(&store) {
            let _ = secrets.add_secret_key(&account.label, typed);
        }
        return Ok(());
    }
    let mut vault = Vault::unlock_with_key(store.clone(), key).map_err(failed)?;
    match adopt(&store, &mut vault, password, secrets).map_err(failed)? {
        AdoptOutcome::Adopted { .. } => Ok(()),
        AdoptOutcome::NeedsNewPassword => Err(wrong_password()),
        AdoptOutcome::KeyNotSaved(why) => Err(AdoptError::TypeKey(type_new_key(&why))),
        // Taken over by an unlock in the meantime, or its key is still on the way.
        AdoptOutcome::NothingPending if store.pending_vault().ok().flatten().is_none() => Ok(()),
        AdoptOutcome::NothingPending => Err(AdoptError::Failed("The change hasn't fully arrived yet. Sync, then try again.".to_owned())),
    }
}

/// A new account to set up on this device, as the user entered it.
#[derive(Clone)]
pub struct SetUp {
    pub link: SetupLink,
    pub password: Zeroizing<String>,
    pub remember: bool,
}

/// The vault a setup put on this device, open.
pub struct NewAccount {
    pub store: Store,
    pub vault: UnlockedVault,
    /// The account's label and its session; or why the server has not confirmed the setup, which then goes on at the next
    /// unlock with the Secret Key the vault holds.
    pub session: Result<(String, Zeroizing<String>), AccountError>,
    /// What the keychain refused.
    pub warning: Option<String>,
}

/// An account setup that did not go through.
#[derive(Debug)]
pub enum SetUpError {
    /// Refused, and the device is as it was.
    Undone(AccountError),
    /// [`SetUpError::Undone`], but the server may still have the setup: the vault made for it is kept as a backup file.
    SetAside(AccountError),
    /// [`SetUpError::Undone`], over a vault that `password` does not open and that gave a setup up, perhaps this one.
    OtherPassword(AccountError),
    /// Refused, and the vault of the earlier setup it went on with is still the one on this device. `old_vault`: one
    /// that was replaced before lies beside it.
    Kept { error: AccountError, old_vault: bool },
    Failed(String),
}

impl From<String> for SetUpError {
    fn from(why: String) -> Self {
        SetUpError::Failed(why)
    }
}

/// Said when the vault here waits for another setup, or for this one under another password. Another vault in its place
/// would take the only copy of the Secret Key the server may know out of sight.
const SETUP_IN_THE_WAY: &str = "An account setup on this device isn't finished yet. Use the master password you chose for it, or unlock the vault and finish or cancel that setup first. If you forgot that password, create a new vault on the Local tab (this one is kept as a backup), then set up again.";

/// Creates a new, empty vault at `db` and registers it as the one of the account in `req`. A vault already there is
/// refused unless `replacing`; it stays beside the new one. `finishing` is called when the server's answer was lost and
/// the setup goes on with asking what became of it.
///
/// The new vault is in place before the server hears of it: should the app be killed then, the Secret Key the server
/// was told of is still on this device. A setup the server refuses is undone, so `db` is what it was, or absent; every
/// other failure leaves `db` untouched. Every handle on `db` must be closed first.
///
/// The vault of an earlier setup of the same account is gone on with ([`earlier_setup`]); one that waits for anything
/// else is never replaced. A new vault whose Secret Key the server may hold after all is never deleted.
pub async fn set_up(
    db: &Path,
    req: &SetUp,
    replacing: bool,
    secrets: &dyn DeviceSecrets,
    finishing: impl Fn() + Send,
) -> Result<NewAccount, SetUpError> {
    let link = &req.link;
    expect_accounts(&link.server).await.map_err(SetUpError::Undone)?;
    let label = core_account::account_label(&link.server, &link.login).map_err(SetUpError::Undone)?;
    let (at, setup) = (db.to_owned(), req.clone());
    let Placed { store, mut vault, replaced, given_up } = on_blocking_pool(move || place_new_vault(&at, &setup, replacing)).await?;

    let device = this_device(store.meta(META_DEVICE_ID).ok().flatten());
    let keep = |key: &SecretKey| secrets.add_secret_key(&label, key);
    let mut done = core_account::register(&link.server, link, &store, &mut vault, &req.password, &device, keep).await.map(|(session, _)| session);
    if matches!(done, Err(AccountError::AttachPending)) {
        finishing();
        done = core_account::resume_register(&store, &mut vault, &req.password, &device, keep).await;
    }
    match done {
        Ok(session) => {
            let warning = keep_session(&label, &session, secrets);
            Ok(NewAccount { store, vault, session: Ok((label, session.token.clone())), warning })
        }
        // The server may have taken it: the vault with its Secret Key stays. One that cannot be read counts as such.
        Err(e) if !matches!(e, AccountError::InvalidSetupCode) && !matches!(vault.pending_account(), Ok(None)) => {
            Ok(NewAccount { store, vault, session: Err(e), warning: None })
        }
        Err(e) => {
            let Some(replaced) = replaced else {
                let unfinished = !matches!(vault.pending_account(), Ok(None));
                let old_vault = sync::backup_path(db).exists();
                return Err(if unfinished { SetUpError::Kept { error: e, old_vault } } else { SetUpError::Undone(e) });
            };
            let set_aside = matches!(e, AccountError::RateLimited { .. });
            let (at, why) = (db.to_owned(), set_up_error(&e, &link.server));
            on_blocking_pool(move || {
                let kept = if set_aside { store.snapshot_to(&sync::next_backup_path(&at)).map_err(|e| e.to_string()) } else { Ok(()) };
                // Windows moves no open file.
                drop((store, vault));
                kept.and_then(|()| sync::swap_back(&at, replaced).map_err(|e| e.to_string())).map_err(|e| {
                    let kept = if replaced { " Your earlier vault is safe beside it, as altor.db.bak." } else { "" };
                    format!("{why} The new, empty vault could not be taken back: {e}.{kept}")
                })
            })
            .await?;
            Err(match e {
                e if set_aside => SetUpError::SetAside(e),
                AccountError::InvalidSetupCode if given_up => SetUpError::OtherPassword(e),
                e => SetUpError::Undone(e),
            })
        }
    }
}

/// Whether `server` keeps accounts: a setup on any other goes nowhere.
pub async fn expect_accounts(server: &str) -> Result<(), AccountError> {
    match core_account::server_info(server).await? {
        ServerMode::Accounts => Ok(()),
        ServerMode::Token => Err(AccountError::NotAccountsServer),
    }
}

/// The vault a setup works on.
struct Placed {
    store: Store,
    vault: UnlockedVault,
    /// It was just put in place, over another one or not; `None`: it was there from an earlier attempt.
    replaced: Option<bool>,
    /// The replaced one is [`Earlier::GivenUp`].
    given_up: bool,
}

fn place_new_vault(db: &Path, req: &SetUp, replacing: bool) -> Result<Placed, String> {
    let replaced = db.exists();
    let mut given_up = false;
    if replaced && let Ok(store) = Store::open(db) {
        match earlier_setup(&store, &req.link, &req.password)? {
            Earlier::GoesOn(vault) => return Ok(Placed { store, vault, replaced: None, given_up }),
            earlier => given_up = matches!(earlier, Earlier::GivenUp),
        }
    }
    if replaced && !replacing {
        return Err("This device already has a vault. Nothing was changed.".to_owned());
    }
    let unchanged = |e: String| format!("Could not create the vault: {e}. Nothing on this device was changed.");
    let temp = sync::bootstrap_path(db);
    sync::remove_stale_bootstrap(db);
    let created = Store::open(&temp).map_err(|e| e.to_string()).and_then(|store| {
        let vault = Vault::create(store, &req.password, KdfParams::default()).map_err(|e| e.to_string())?;
        Ok(vault.export_key())
    });
    let key = created.and_then(|key| sync::swap_in(&temp, db).map(|()| key).map_err(|e| e.to_string()));
    if replaced && !db.exists() {
        // The earlier vault could not be moved back. The file of the new one is what has the next launch do it.
        let why = key.err().unwrap_or_default();
        return Err(format!("Could not create the vault: {why}. Your earlier vault is safe as altor.db.bak and is put back when Altor Shell starts again."));
    }
    sync::remove_stale_bootstrap(db);
    let key = key.map_err(unchanged)?;
    let opened = Store::open(db).map_err(|e| e.to_string()).and_then(|store| {
        let vault = Vault::unlock_with_key(store.clone(), &key).map_err(|e| e.to_string())?;
        Ok(Placed { store, vault, replaced: Some(replaced), given_up })
    });
    opened.map_err(|e| match sync::swap_back(db, replaced) {
        Ok(()) => unchanged(e),
        Err(back) => format!("Could not open the new vault: {e}. It could not be taken back either: {back}."),
    })
}

/// What an earlier setup left in the vault on this device, as far as it matters to a new one.
pub enum Earlier {
    Nothing,
    /// A setup was given up, and the password typed does not open the vault to tell whose it was.
    GivenUp,
    /// The vault, open, with the Secret Key of the very account to set up, unfinished or given up since: the server may
    /// know that key already, and a new one could never sign in.
    GoesOn(UnlockedVault),
}

/// What the vault in `store` means for setting up the account in `link` under `password`; an error when an unfinished
/// setup waits there that this one does not go on with. Runs Argon2.
pub fn earlier_setup(store: &Store, link: &SetupLink, password: &str) -> Result<Earlier, String> {
    if kdf_version(store) != Some(KDF_PASSWORD_ONLY) {
        return Ok(Earlier::Nothing);
    }
    // What cannot be read counts as waiting.
    let waiting = !matches!(store.pending_account(), Ok(None));
    let account = account_label(&link.login, &link.server);
    let same = |sent: AccountSecret| account_label(&sent.login, &sent.server_url) == account;
    let opened = Vault::unlock(store.clone(), password).ok();
    let closed = opened.is_none();
    let found = opened.filter(|vault| match vault.pending_account() {
        Ok(Some(setup)) => same(setup),
        Ok(None) => vault.accounts_sent().is_ok_and(|sent| sent.into_iter().any(same)),
        Err(_) => false,
    });
    match found {
        Some(vault) => Ok(Earlier::GoesOn(vault)),
        None if waiting => Err(SETUP_IN_THE_WAY.to_owned()),
        None if closed && !matches!(store.parked_accounts(), Ok(None)) => Ok(Earlier::GivenUp),
        None => Ok(Earlier::Nothing),
    }
}

/// What a setup that did not go through says; `server` is where it went.
pub fn set_up_error(e: &AccountError, server: &str) -> String {
    match e {
        AccountError::InvalidSetupCode => "This setup code is invalid or already used.".to_owned(),
        AccountError::NotAccountsServer => "This server uses an access token, so a setup code does not apply. Use the Self-hosted tab.".to_owned(),
        AccountError::Sync(SyncError::InvalidUrl(_)) | AccountError::Offline | AccountError::KdfTooWeak | AccountError::RateLimited { .. } => {
            sign_in_error(e, server)
        }
        other => format!("The setup failed: {other}."),
    }
}

/// What to do about a refused setup code, and what is on the device now ("" = nothing to add).
pub fn set_up_note(e: &SetUpError) -> &'static str {
    match e {
        SetUpError::Undone(AccountError::InvalidSetupCode) => "Ask for a new setup code. Nothing on this device was changed.",
        SetUpError::OtherPassword(_) => {
            "If you cancelled this setup before, enter the current master password of this device's vault and try again: that vault has its Secret Key. Nothing on this device was changed."
        }
        SetUpError::SetAside(_) => {
            "Nothing else on this device was changed. The new vault of this attempt is kept as a backup file, in case the server took it."
        }
        SetUpError::Kept { error: AccountError::InvalidSetupCode, old_vault: true } => {
            "Ask for a new setup code. The vault of the unfinished setup stays on this device; your earlier vault is kept as altor.db.bak, under Settings → Backup."
        }
        SetUpError::Kept { error: AccountError::InvalidSetupCode, old_vault: false } => {
            "Ask for a new setup code. The vault of the unfinished setup stays on this device."
        }
        _ => "",
    }
}

/// Why the vault a setup put in place is not connected yet; `server` is where the setup went.
pub fn setup_pending(e: &AccountError, server: &str) -> String {
    let host = host_of(server);
    let why = match e {
        AccountError::Offline => format!("Can't reach {host} right now."),
        AccountError::AttachPending => format!("{host} hasn't confirmed the setup yet."),
        AccountError::KeyNotSaved(why) => format!("Couldn't save the Secret Key to the keychain ({why})."),
        other => sign_in_error(other, server),
    };
    format!("{why} Your vault is ready on this device and finishes setting up the next time you unlock it.")
}

/// What the Emergency Kit of the account in `store` is made of: its server, its login and the Secret Key in force.
pub fn kit_of(store: &Store, vault: &UnlockedVault, secrets: &dyn DeviceSecrets) -> Option<(String, String, SecretKey)> {
    let account = vault_account(store)?;
    let in_force = sk_id_of(store.vault_row().ok().flatten())?;
    // The vault's own copy also serves when the keychain lost its one.
    let own = account_item(vault).filter(|item| item.sk_id == in_force).and_then(|item| SecretKey::parse(&item.secret_key).ok());
    let key = own.or_else(|| stored_key(store, secrets).key.filter(|key| key.id() == in_force))?;
    Some((server_url(vault, &account), account.login, key))
}

/// What the master password shows of an account.
pub struct Revealed {
    pub server: String,
    pub login: String,
    pub key: SecretKey,
    /// Another key was sent from here and nothing tells whether the server took it: `key` may no longer sign in.
    pub unsure: bool,
}

/// What [`kit_of`] tells, once `password` has opened the vault in `store` again, whose key is `key`. A Secret Key that
/// was changed but not taken over by this device yet is the one a new device needs, so it goes before the one that still
/// opens the vault here. An error never holds a key. Runs Argon2, sends nothing.
pub fn reveal_secret_key(store: &Store, key: &[u8; KEY_LEN], password: &str, secrets: &dyn DeviceSecrets) -> Result<Revealed, String> {
    let failed = |e: VaultError| format!("Could not check the password: {e}");
    let vault = Vault::unlock_with_key(store.clone(), key).map_err(failed)?;
    let row = store.vault_row().map_err(|e| failed(e.into()))?.ok_or_else(|| failed(VaultError::NoVault))?;
    let (server, login, in_force) = kit_of(store, &vault, secrets).ok_or("Could not read the Secret Key of this account.")?;
    match open_vault_row_v2(&row, password, &in_force) {
        Ok(opened) if *opened == *key => {}
        Ok(_) => return Err(failed(VaultError::CorruptVaultRow)),
        Err(VaultError::WrongPassword) => return Err(WRONG_PASSWORD.to_owned()),
        Err(e) => return Err(failed(e)),
    }
    let later = sent_key(store, &vault).or_else(|| account_item(&vault).filter(|item| item.vault_updated_at > row.updated_at));
    let later = later.and_then(|item| SecretKey::parse(&item.secret_key).ok());
    // One that cannot be read counts as sent.
    let unsure = later.is_none() && !matches!(vault.pending_account(), Ok(None));
    Ok(Revealed { server, login, key: later.unwrap_or(in_force), unsure })
}

/// Finishes the account setup of the open vault, on a handle of its own. With a `code`, the setup is sent again under
/// it: the first one was mistyped or has expired. Returns the account's label and session, and what the keychain
/// refused.
pub async fn finish_setup(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    password: &str,
    code: Option<Zeroizing<String>>,
    secrets: &dyn DeviceSecrets,
) -> Result<(String, AccountSession, Option<String>), AccountError> {
    let mut vault = Vault::unlock_with_key(store.clone(), &key)?;
    let setup = vault.pending_account()?.ok_or(AccountError::AlreadyAttached)?;
    let label = core_account::account_label(&setup.server_url, &setup.login)?;
    let device = this_device(store.meta(META_DEVICE_ID).ok().flatten());
    let persist = |key: &SecretKey| secrets.add_secret_key(&label, key);
    let session = match code {
        Some(code) => {
            let link = SetupLink { server: setup.server_url.clone(), login: setup.login.clone(), code };
            core_account::register(&setup.server_url, &link, &store, &mut vault, password, &device, persist).await?.0
        }
        None => core_account::resume_register(&store, &mut vault, password, &device, persist).await?,
    };
    let warning = keep_session(&label, &session, secrets);
    Ok((label, session, warning))
}

/// The setup code in what the user typed: the code itself, or the setup link of the very account being set up.
pub fn setup_code(text: &str, setup: &AccountSecret) -> Result<Zeroizing<String>, String> {
    let text = text.trim();
    if !text.to_ascii_lowercase().starts_with("altor:") {
        return Ok(Zeroizing::new(text.to_owned()));
    }
    let link = SetupLink::parse(text).map_err(|e| format!("That setup link can't be used: {e}."))?;
    if account_label(&link.login, &link.server) == account_label(&setup.login, &setup.server_url) {
        Ok(link.code)
    } else {
        Err("That setup link is for another account.".to_owned())
    }
}

/// Signs this device in again to the account of the open vault, on a handle of its own; what is in the vault stays.
/// `typed`: the Secret Key, when none that is kept fits.
pub async fn sign_in_again(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    password: &str,
    typed: Option<SecretKey>,
    totp: Option<&str>,
    secrets: &dyn DeviceSecrets,
) -> Result<(String, AccountSession, Option<String>), AccountError> {
    let account = vault_account(&store).ok_or(VaultError::NoVault)?;
    let vault = Vault::unlock_with_key(store.clone(), &key)?;
    let was_typed = typed.is_some();
    let mut secret_key = typed.or_else(|| stored_key(&store, secrets).key).ok_or(VaultError::SecretKeyRequired)?;
    let device = this_device(store.meta(META_DEVICE_ID).ok().flatten());
    let server = server_url(&vault, &account);
    let mut signed_in = core_account::login(&server, &account.login, password, &secret_key, totp, &device, &vault).await;
    if !was_typed {
        // The server may have a key this device sent, although it could not take it over itself.
        for sent in vault.accounts_sent().unwrap_or_default() {
            if !matches!(signed_in, Err(AccountError::WrongSecretKey)) {
                break;
            }
            let Ok(key) = SecretKey::parse(&sent.secret_key) else { continue };
            secret_key = key;
            signed_in = core_account::login(&server, &account.login, password, &secret_key, totp, &device, &vault).await;
        }
    }
    let session = signed_in?;
    let mut warning = None;
    if was_typed {
        // Next to the ones kept: a key changed elsewhere is not the one the vault here needs yet.
        warning = secrets.add_secret_key(&account.label, &secret_key).is_err().then(|| KEY_NOT_KEPT.to_owned());
        has_written_down(&vault, &secret_key);
    }
    Ok((account.label.clone(), session.clone(), warning.or(keep_session(&account.label, &session, secrets))))
}

/// How long to wait before signing in again. A server names the wait for one more request, while a sign-in sends up to
/// three: trying again right then would be refused halfway, every time.
pub fn sign_in_wait(retry_after: Duration) -> Duration {
    retry_after + Duration::from_secs(12)
}

/// What a refused sign-in says; `server` is where it went.
pub fn sign_in_error(e: &AccountError, server: &str) -> String {
    match e {
        AccountError::InvalidCredentials => {
            format!("{}, master password or Secret Key doesn't match.", if is_altor_cloud(server) { "Email" } else { "Login" })
        }
        AccountError::InvalidTotp => "That code isn't right or has expired. Try the next one.".to_owned(),
        AccountError::RateLimited { retry_after } => format!("Too many attempts. Try again in {} s.", sign_in_wait(*retry_after).as_secs()),
        AccountError::WrongSecretKey => {
            "This Secret Key belongs to another account. Check it against your Emergency Kit.".to_owned()
        }
        AccountError::KdfTooWeak => "This server's sign-in settings are too weak to use. Ask its admin to update it.".to_owned(),
        AccountError::NotAccountsServer => "This server uses an access token, use the Self-hosted tab.".to_owned(),
        AccountError::Offline => "Can't reach the server. Check your connection and try again.".to_owned(),
        AccountError::VaultMismatch => "The server holds a different vault for this account. Nothing was changed here.".to_owned(),
        AccountError::Vault(VaultError::SecretKeyRequired) => "No Secret Key on this device fits. Enter the one from your Emergency Kit.".to_owned(),
        AccountError::Sync(SyncError::InvalidUrl(_)) => "Use an https:// address (http:// only for this computer).".to_owned(),
        AccountError::Sync(SyncError::NoVaultOnServer) => "This account has no vault yet. Set it up with its setup code first.".to_owned(),
        AccountError::Sync(SyncError::Io(err)) => format!("Could not replace the vault file: {err}. This device's vault is unchanged."),
        other => format!("Sign-in failed: {other}."),
    }
}

/// What the "Finish connecting" prompt shows after a failed attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinishFailure {
    pub error: String,
    /// The server could not be reached: it finishes at the next unlock.
    pub offline: bool,
    /// The server knows nothing of the setup: the setup code may have been wrong and can be entered again.
    pub ask_code: bool,
    /// The server has the account, but under another password than the one the vault opens with now.
    pub way_out: bool,
}

pub fn finish_failure(e: &AccountError, server: &str) -> FinishFailure {
    let mut shown = FinishFailure::default();
    match e {
        AccountError::Offline => shown.offline = true,
        AccountError::Vault(VaultError::WrongPassword) => shown.error = WRONG_PASSWORD.to_owned(),
        AccountError::InvalidCredentials => shown.way_out = true,
        AccountError::AttachPending => shown.ask_code = true,
        AccountError::InvalidSetupCode => {
            shown.ask_code = true;
            shown.error = "This setup code is invalid or already used.".to_owned();
        }
        AccountError::TokenSyncActive => {
            shown.error = "This vault still syncs with an access token. Turn that off in Settings → Sync first.".to_owned();
        }
        AccountError::KeyNotSaved(why) => {
            shown.error = format!("Couldn't save the Secret Key to the keychain ({why}). Nothing was changed; try again once the keychain works.");
        }
        AccountError::AlreadyAttached => shown.error = "This vault is connected already.".to_owned(),
        other => shown.error = sign_in_error(other, server),
    }
    shown
}

// ---------------------------------------------------------------------------------------------
// Changing how to sign in

/// A new master password or a new Secret Key, as the user asked for it.
pub struct Change {
    /// The master password now.
    pub password: Zeroizing<String>,
    /// The new one; `None` changes the Secret Key instead.
    pub new_password: Option<Zeroizing<String>>,
    pub sign_out_others: bool,
}

/// The session of an account on this device, by its label.
pub type HeldSession = Option<(String, Zeroizing<String>)>;

/// The open vault on a handle of its own, its session, and the server, login and Secret Key in force.
struct AccountHandle {
    vault: UnlockedVault,
    session: AccountSession,
    server: String,
    login: String,
    secret_key: SecretKey,
}

fn account_handle(store: &Store, key: &[u8; KEY_LEN], held: &HeldSession, secrets: &dyn DeviceSecrets) -> Result<AccountHandle, AccountError> {
    let vault = Vault::unlock_with_key(store.clone(), key)?;
    let session = session_of(store, &vault, secrets, held.as_ref()).ok_or(SyncError::Unauthorized)?;
    let (server, login, secret_key) = kit_of(store, &vault, secrets).ok_or(VaultError::SecretKeyRequired)?;
    Ok(AccountHandle { vault, session, server, login, secret_key })
}

/// The Emergency Kit of a Secret Key the server just took.
#[derive(Clone)]
pub struct NewKit {
    pub server: String,
    pub login: String,
    pub key: SecretKey,
    /// Why this device could not keep the key: it stays with the earlier one until that works, or until the user types it.
    pub not_kept: Option<String>,
}

/// Changes the credentials of the open vault on its server and here, on a handle of its own: the change is stored also
/// when the vault is locked meanwhile. Returns the kit of the new Secret Key when that changed.
/// [`AccountError::KeyNotSaved`]: the keychain takes nothing, so nothing was sent.
pub async fn change_credentials(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    held: HeldSession,
    change: Change,
    secrets: &dyn DeviceSecrets,
) -> Result<Option<NewKit>, AccountError> {
    let label = vault_account(&store).ok_or(AccountError::AttachPending)?.label;
    let mut open = account_handle(&store, &key, &held, secrets)?;
    let new_key = if change.new_password.is_none() {
        // Tried before the server is asked: with a key that cannot be kept, this device would stay behind the others.
        secrets.add_secret_key(&label, &open.secret_key).map_err(AccountError::KeyNotSaved)?;
        Some(SecretKey::generate()?)
    } else {
        None
    };
    let new_password = change.new_password.as_ref().unwrap_or(&change.password);
    // The earlier keys stay: a copy of the vault from before the change opens with nothing else.
    let mut taken = None;
    let keep = |key: &SecretKey| {
        taken = Some(key.clone());
        secrets.add_secret_key(&label, key)
    };
    let changed = core_account::change_credentials(
        &open.session,
        &store,
        &mut open.vault,
        &change.password,
        &open.secret_key,
        new_password,
        new_key,
        change.sign_out_others,
        keep,
    )
    .await;
    let (key, not_kept) = match changed {
        Ok(key) => (key, None),
        // The server has it, so the user has to get it.
        Err(AccountError::KeyNotSaved(why)) => (taken, Some(why)),
        Err(e) => return Err(e),
    };
    Ok(key.map(|key| NewKit { server: open.server, login: open.login, key, not_kept }))
}

/// Why a change of the credentials did not go through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeFailure {
    pub text: String,
    /// `text` as short as a toast has to be, for when the dialog is gone.
    pub brief: String,
    /// The server may have taken it, or did: nothing may offer to send it again, and no Secret Key is shown for it.
    pub unsure: bool,
}

/// What a change that did not go through says; `new_key`: of the Secret Key.
pub fn change_failure(e: &SignInError, new_key: bool) -> ChangeFailure {
    let sure = |text: String| ChangeFailure { brief: text.clone(), text, unsure: false };
    let unconfirmed = || {
        let (rest, keep) = if new_key {
            ("your new Secret Key is kept in your vault until then.", "your old Emergency Kit")
        } else {
            ("keep both passwords until then.", "both passwords")
        };
        ChangeFailure {
            text: format!("Couldn't confirm the change with your server. If it went through, Altor Shell finishes it the next time you unlock this device — {rest}"),
            brief: format!("Change not confirmed. Keep {keep} until you unlock again."),
            unsure: true,
        }
    };
    match e {
        // The work stopped, perhaps after the request had left.
        SignInError::Failed(_) | SignInError::Refused(AccountError::Unconfirmed) => unconfirmed(),
        SignInError::Refused(e) => match e {
            AccountError::KeyNotSaved(why) => sure(format!("This device's keychain can't save a new Secret Key ({why}). Nothing was changed.")),
            AccountError::Vault(VaultError::EmptyPassword) => sure("The new password can't be only spaces.".to_owned()),
            AccountError::VaultMismatch => sure("Your server holds a different vault for this account. Nothing was changed.".to_owned()),
            AccountError::AttachPending => sure("This vault isn't connected to its account yet. Finish connecting first.".to_owned()),
            AccountError::Vault(VaultError::SecretKeyRequired | VaultError::WrongPassword) | AccountError::InvalidCredentials | AccountError::Stale
            | AccountError::ChangePending | AccountError::RateLimited { .. } | AccountError::Offline | AccountError::Sync(SyncError::Unauthorized) => {
                sure(account_error(e))
            }
            other => sure(format!("Couldn't change it: {other}.")),
        },
    }
}

/// What the dialogs of a signed-in account say about `e`.
fn account_error(e: &AccountError) -> String {
    match e {
        AccountError::Vault(VaultError::WrongPassword) => "That password doesn't open this account.".to_owned(),
        AccountError::Vault(VaultError::SecretKeyRequired) => "Could not read the Secret Key of this account.".to_owned(),
        // The password opened the vault here, so what the server wants is newer.
        AccountError::InvalidCredentials | AccountError::Stale => "Changed on another device — unlock again and retry.".to_owned(),
        AccountError::ChangePending => "An earlier change is still being confirmed. Lock and unlock this device while online, then try again.".to_owned(),
        AccountError::RateLimited { retry_after } => format!("Too many tries — wait {}.", wait_text(*retry_after)),
        AccountError::Offline => "Needs a connection to your server. Nothing was changed.".to_owned(),
        AccountError::Sync(SyncError::Unauthorized) => "This device is signed out. Sign in again in Settings → Account, then retry.".to_owned(),
        other => format!("Your server refused: {other}."),
    }
}

/// "40 s", or whole minutes, rounded up, from one minute on.
fn wait_text(wait: Duration) -> String {
    match wait.as_secs() {
        secs @ 0..60 => format!("{} s", secs.max(1)),
        secs => format!("{} min", secs.div_ceil(60)),
    }
}

/// What two-step verification is being asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoStepWork {
    Enroll,
    Confirm,
    Disable,
}

/// Starts setting up two-step verification for the account of the open vault.
pub async fn enroll_two_step(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    held: HeldSession,
    password: Zeroizing<String>,
    secrets: &dyn DeviceSecrets,
) -> Result<TotpEnrolment, AccountError> {
    let open = account_handle(&store, &key, &held, secrets)?;
    let proof = core_account::auth_key_for(&store, &password, &open.secret_key).await?;
    core_account::totp_enroll(&open.session, &proof).await
}

/// Turns two-step verification on with a code of the authenticator just set up.
pub async fn confirm_two_step(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    held: HeldSession,
    code: Zeroizing<String>,
    secrets: &dyn DeviceSecrets,
) -> Result<(), AccountError> {
    let open = account_handle(&store, &key, &held, secrets)?;
    core_account::totp_confirm(&open.session, &code).await
}

pub async fn disable_two_step(
    store: Store,
    key: Zeroizing<[u8; KEY_LEN]>,
    held: HeldSession,
    password: Zeroizing<String>,
    code: Zeroizing<String>,
    secrets: &dyn DeviceSecrets,
) -> Result<(), AccountError> {
    let open = account_handle(&store, &key, &held, secrets)?;
    let proof = core_account::auth_key_for(&store, &password, &open.secret_key).await?;
    core_account::totp_disable(&open.session, &proof, &code).await
}

pub fn two_step_error(e: &SignInError, work: TwoStepWork) -> String {
    let unsure = || match work {
        TwoStepWork::Enroll => "Your server didn't answer. Try again.",
        TwoStepWork::Confirm => "Your server didn't answer, so two-step verification may be on already. Keep the key in your app until Settings → Account shows whether it is on.",
        TwoStepWork::Disable => "Your server didn't answer, so two-step verification may be off already. Try again with the next code to make sure.",
    };
    match e {
        SignInError::Failed(_) | SignInError::Refused(AccountError::Unconfirmed) => unsure().to_owned(),
        SignInError::Refused(AccountError::InvalidTotp) => "That code didn't match. Try the next one.".to_owned(),
        SignInError::Refused(AccountError::TotpEnabled) if work == TwoStepWork::Confirm => {
            "Two-step verification is on already. If you turned it on from another device, the key shown here isn't in use.".to_owned()
        }
        SignInError::Refused(AccountError::TotpEnabled) => "Turn off two-step verification first.".to_owned(),
        SignInError::Refused(e) => account_error(e),
    }
}

/// The six digits of an authenticator's code, however the user spaced them.
pub fn two_step_code(text: &str) -> Option<Zeroizing<String>> {
    let mut code = Zeroizing::new(String::with_capacity(text.len()));
    code.extend(text.chars().filter(|c| !c.is_whitespace()));
    (code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())).then_some(code)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Instant;

    use altor_shell_core::vault::Host;

    use super::*;
    use crate::device_secrets::tests::MemDeviceSecrets;
    use crate::vault_ui::tests::TempDir;

    pub(crate) const PW: &str = "correct horse battery staple";
    pub(crate) const NEW_PW: &str = "a brand new password";
    const SERVER: &str = "https://sync.example.net";
    /// A keychain that takes nothing.
    struct Broken;

    impl DeviceSecrets for Broken {
        fn read(&self, _: &str, _: &str) -> Result<Option<Zeroizing<String>>, String> {
            Err("keychain unavailable".into())
        }
        fn write(&self, _: &str, _: &str, _: &str) -> Result<(), String> {
            Err("keychain unavailable".into())
        }
        fn remove(&self, _: &str, _: &str) -> Result<(), String> {
            Err("keychain unavailable".into())
        }
    }

    pub(crate) fn cheap() -> KdfParams {
        KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
    }

    /// The vault of `alice` at `db`, needing `key`.
    pub(crate) fn account_vault(db: &Path, key: &SecretKey) -> Store {
        let store = Store::open(db).unwrap();
        let mut vault = Vault::create(store.clone(), PW, cheap()).unwrap();
        let change = vault.prepare_credentials(PW, None, PW, key, cheap()).unwrap();
        vault.commit_credentials(&change).unwrap();
        vault.put(host("web")).unwrap();
        store.set_meta(META_ACCOUNT, &label()).unwrap();
        store
    }

    pub(crate) fn label() -> String {
        account_label("alice", SERVER).unwrap()
    }

    pub(crate) fn host(name: &str) -> Item {
        Item::new(ItemData::Host(Host { label: name.into(), address: format!("{name}.example"), ..Host::default() }))
    }

    fn hosts(vault: &UnlockedVault) -> Vec<String> {
        let mut names: Vec<String> = vault.items().filter_map(|i| if let ItemData::Host(h) = &i.data { Some(h.label.clone()) } else { None }).collect();
        names.sort();
        names
    }

    fn kept(secrets: &dyn DeviceSecrets, label: &str) -> Vec<String> {
        secrets.secret_keys(label).unwrap().iter().map(|k| k.id().to_owned()).collect()
    }

    #[test]
    fn without_a_fitting_secret_key_the_user_is_asked_at_once() {
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let store = account_vault(&dir.db(), &SecretKey::generate().unwrap());
        // A derivation this costly takes seconds: none may run for a key that cannot fit.
        let row = store.vault_row().unwrap().unwrap();
        let costly = KdfParams { m: 1024 * 1024, t: 3, ..params_of(&row).unwrap() };
        store.put_vault_row(&VaultRow { kdf_params: row.kdf_params.replace("\"m\":64", &format!("\"m\":{}", costly.m)).replace("\"t\":1", "\"t\":3"), ..row }).unwrap();
        assert_eq!(params_of(&store.vault_row().unwrap().unwrap()).unwrap().m, costly.m);
        secrets.set_secret_key(&label(), &SecretKey::generate().unwrap()).unwrap();

        let started = Instant::now();
        assert!(matches!(unlock(&store, PW, None, &secrets), Err(VaultError::SecretKeyRequired)));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(stored_key(&store, &secrets).mismatch, "the user is told the kept key is another one");
    }

    #[test]
    fn the_fitting_secret_key_among_those_kept_opens_the_vault() {
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let (stale, key) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        let store = account_vault(&dir.db(), &key);
        secrets.add_secret_key(&label(), &key).unwrap();
        secrets.add_secret_key(&label(), &stale).unwrap();
        assert_eq!(hosts(&unlock(&store, PW, None, &secrets).unwrap().vault), ["web"]);
    }

    #[test]
    fn a_typed_secret_key_is_kept_only_once_it_opened_the_vault() {
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let key = SecretKey::generate().unwrap();
        let store = account_vault(&dir.db(), &key);

        assert!(matches!(unlock(&store, PW, Some(&SecretKey::generate().unwrap()), &secrets), Err(VaultError::WrongSecretKey)));
        assert!(matches!(unlock(&store, "wrong", Some(&key), &secrets), Err(VaultError::WrongPassword)));
        assert!(kept(&secrets, &label()).is_empty());

        let opened = unlock(&store, PW, Some(&key), &secrets).unwrap();
        assert!(opened.vault.kit_saved().unwrap(), "typed in, so the user has it written down");
        // From now on the password is enough.
        drop(opened);
        unlock(&store, PW, None, &secrets).unwrap();
    }

    #[test]
    fn a_keychain_that_fails_does_not_keep_the_vault_shut_and_the_user_is_told() {
        let dir = TempDir::new();
        let key = SecretKey::generate().unwrap();
        let store = account_vault(&dir.db(), &key);
        let opened = unlock(&store, PW, Some(&key), &Broken).unwrap();
        assert_eq!(hosts(&opened.vault), ["web"]);
        assert!(opened.warning.is_some());
    }

    // -----------------------------------------------------------------------------------------
    // Against a real server

    fn server_bin() -> &'static Path {
        static BIN: OnceLock<PathBuf> = OnceLock::new();
        BIN.get_or_init(|| {
            let out = Command::new(env!("CARGO"))
                .args(["build", "--locked", "--message-format=json", "-p", "altor-server", "--bin", "altor-server"])
                .stderr(Stdio::inherit())
                .output()
                .expect("run cargo build for altor-server");
            assert!(out.status.success(), "building altor-server failed");
            let text = String::from_utf8_lossy(&out.stdout);
            let exe = text.lines().filter(|l| l.contains("\"name\":\"altor-server\"")).find_map(|l| {
                let (_, rest) = l.split_once("\"executable\":\"")?;
                Some(PathBuf::from(rest.split_once('"')?.0.replace("\\\\", "\\")))
            });
            exe.expect("cargo reported no altor-server executable")
        })
    }

    /// A real altor-server with a data folder of its own. It takes ten sign-in requests from one address at once, then
    /// one every six seconds.
    pub(crate) struct Server {
        child: Child,
        pub(crate) url: String,
        dir: TempDir,
    }

    impl Server {
        pub(crate) async fn start(accounts: bool) -> Server {
            let dir = TempDir::new();
            let data = dir.path().join("data");
            let mode: &[&str] = if accounts { &["init", "--accounts", "--data"] } else { &["init", "--data"] };
            let out = Command::new(server_bin()).args(mode).arg(&data).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let child = Command::new(server_bin())
                .args(["serve", "--bind", "127.0.0.1", "--port", &port.to_string(), "--data"])
                .arg(&data)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let server = Server { child, url: format!("http://127.0.0.1:{port}"), dir };
            let deadline = Instant::now() + Duration::from_secs(20);
            while core_account::server_info(&server.url).await.is_err() {
                assert!(Instant::now() < deadline, "altor-server did not come up");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            server
        }

        /// Invites `login`; the setup link the server prints.
        pub(crate) fn invite(&self, login: &str) -> SetupLink {
            let out = Command::new(server_bin())
                .args(["user", "add", login, "--public-url", &self.url, "--data"])
                .arg(self.dir.path().join("data"))
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let text = String::from_utf8(out.stdout).unwrap();
            SetupLink::parse(text.lines().find_map(|l| l.strip_prefix("setup link: ")).expect("a setup link is printed")).unwrap()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    async fn sync(store: &Store, vault: &mut UnlockedVault, secrets: &dyn DeviceSecrets) -> Result<(), SyncError> {
        let (kind, client) = engine_of(store, vault, true, secrets, None)?;
        assert_eq!(kind, EngineKind::Account);
        client.unwrap().sync(store, &Arc::new(vault.export_key())).await?;
        let ids: Vec<String> = store.rows().unwrap().into_iter().map(|r| r.id).collect();
        vault.reload(&ids).unwrap();
        Ok(())
    }

    /// A device whose local vault, holding the host "web", became the one of the account `link` invites.
    pub(crate) async fn first_device(dir: &TempDir, link: &SetupLink, secrets: &dyn DeviceSecrets) -> (Store, UnlockedVault, AccountSession, SecretKey) {
        let label = account_label(&link.login, &link.server).unwrap();
        let store = Store::open(&dir.db()).unwrap();
        let mut vault = Vault::create(store.clone(), PW, KdfParams::default()).unwrap();
        vault.put(host("web")).unwrap();
        let persist = |key: &SecretKey| secrets.add_secret_key(&label, key);
        let (session, key) = core_account::register(&link.server, link, &store, &mut vault, PW, &this_device(None), persist).await.unwrap();
        secrets.set_session(&label, &session.token).unwrap();
        sync(&store, &mut vault, secrets).await.unwrap();
        (store, vault, session, key)
    }

    /// Another device signs in to the account of `login`.
    pub(crate) async fn second_device(dir: &TempDir, server: &Server, login: &str, key: &SecretKey, secrets: &dyn DeviceSecrets) {
        let req = SignIn { login: login.into(), password: Zeroizing::new(PW.into()), secret_key: key.clone(), server: server.url.clone(), remember: false };
        sign_in(&dir.db(), &req, None, false, secrets).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_changed_on_another_device_are_taken_over_here() {
        let server = Server::start(true).await;
        let link = server.invite("alice");
        let label = account_label("alice", &server.url).unwrap();
        let (dir1, secrets1) = (TempDir::new(), MemDeviceSecrets::default());
        let (store1, mut vault1, session1, old) = first_device(&dir1, &link, &secrets1).await;
        let (dir2, secrets2) = (TempDir::new(), MemDeviceSecrets::default());
        second_device(&dir2, &server, "alice", &old, &secrets2).await;
        let store2 = Store::open(&dir2.db()).unwrap();
        let mut vault2 = unlock(&store2, PW, None, &secrets2).unwrap().vault;
        let keep = |_: &SecretKey| Ok(());

        // A new password is asked for, and waits until it is right.
        core_account::change_credentials(&session1, &store1, &mut vault1, PW, &old, NEW_PW, None, false, keep).await.unwrap();
        sync(&store2, &mut vault2, &secrets2).await.unwrap();
        let vault_key = vault2.export_key();
        drop(vault2);
        let mut vault2 = unlock(&store2, PW, None, &secrets2).unwrap().vault;
        assert!(queued_change(&store2, &vault2).is_some_and(|q| !q.new_key));
        assert!(adopt_change(store2.clone(), &vault_key, PW, None, &secrets2).is_err(), "the old password is not the new one");
        assert!(queued_change(&store2, &vault2).is_some());
        adopt_change(store2.clone(), &vault_key, NEW_PW, None, &secrets2).unwrap();
        assert_eq!(queued_change(&store2, &vault2), None);
        assert!(matches!(unlock(&store2, PW, None, &secrets2), Err(VaultError::WrongPassword)));

        // A new Secret Key takes the place of the old one, once the keychain has it.
        let new = SecretKey::generate().unwrap();
        core_account::change_credentials(&session1, &store1, &mut vault1, NEW_PW, &old, NEW_PW, Some(new.clone()), false, keep).await.unwrap();
        sync(&store1, &mut vault1, &secrets1).await.unwrap();
        sync(&store2, &mut vault2, &secrets2).await.unwrap();
        assert!(queued_change(&store2, &vault2).is_some_and(|q| q.new_key));
        drop(vault2);
        assert!(unlock(&store2, NEW_PW, Some(&old), &Broken).unwrap().warning.is_some());
        assert_eq!(sk_id_of(store2.vault_row().unwrap()).as_deref(), Some(old.id()), "a key nothing keeps is not taken over");
        // A copy from before the change, as a replaced vault leaves behind.
        let copy = TempDir::new();
        store2.snapshot_to(&copy.db()).unwrap();
        drop(unlock(&store2, NEW_PW, None, &secrets2).unwrap());
        assert_eq!(sk_id_of(store2.vault_row().unwrap()).as_deref(), Some(new.id()));
        assert_eq!(kept(&secrets2, &label), [new.id(), old.id()]);
        let copy = Store::open(&copy.db()).unwrap();
        copy.discard_pending_vault().unwrap();
        assert_eq!(hosts(&unlock(&copy, NEW_PW, None, &secrets2).unwrap().vault), ["web"]);
        assert_eq!(hosts(&unlock(&store2, NEW_PW, None, &secrets2).unwrap().vault), ["web"]);
    }

    fn change(password: &str, new_password: Option<&str>, sign_out_others: bool) -> Change {
        let secret = |text: &str| Zeroizing::new(text.to_owned());
        Change { password: secret(password), new_password: new_password.map(secret), sign_out_others }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_secret_key_shown_after_a_change_opens_a_new_device_and_this_one_stays_signed_in() {
        let server = Server::start(true).await;
        let label = account_label("alice", &server.url).unwrap();
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let (store, mut vault, _, old) = first_device(&dir, &server.invite("alice"), &secrets).await;
        vault.set_kit_saved(true).unwrap();

        let wrong = change_credentials(store.clone(), vault.export_key(), None, change("wrong password", None, true), &secrets).await;
        assert!(matches!(wrong, Err(AccountError::Vault(VaultError::WrongPassword))));
        assert_eq!(kept(&secrets, &label), [old.id()]);

        let changed = change_credentials(store.clone(), vault.export_key(), None, change(PW, None, true), &secrets).await.unwrap();
        let new = changed.unwrap().key;
        assert_ne!(new.id(), old.id());
        assert_eq!(kept(&secrets, &label), [new.id(), old.id()]);
        sync(&store, &mut vault, &secrets).await.expect("this device's session goes on");
        assert!(!vault.kit_saved().unwrap(), "the kit saved before holds the old key");
        unlock(&store, PW, None, &secrets).unwrap();

        let (dir2, secrets2) = (TempDir::new(), MemDeviceSecrets::default());
        second_device(&dir2, &server, "alice", &new, &secrets2).await;
        assert_eq!(hosts(&unlock(&Store::open(&dir2.db()).unwrap(), PW, None, &secrets2).unwrap().vault), ["web"]);
        let req = SignIn { login: "alice".into(), password: Zeroizing::new(PW.into()), secret_key: old, server: server.url.clone(), remember: false };
        assert!(sign_in(&TempDir::new().db(), &req, None, false, &MemDeviceSecrets::default()).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_whose_answer_was_lost_is_not_reported_as_failed_and_finishes_at_the_next_unlock() {
        let server = Server::start(true).await;
        let network = LossyLink::to(&server).await;
        for (login, new_password) in [("alice", None), ("bob", Some(NEW_PW))] {
            let label = account_label(login, &network.url).unwrap();
            let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
            let link = SetupLink { server: network.url.clone(), ..server.invite(login) };
            let (store, mut vault, _, old) = first_device(&dir, &link, &secrets).await;
            vault.set_kit_saved(true).unwrap();

            network.lose_registration(false);
            let lost = change_credentials(store.clone(), vault.export_key(), None, change(PW, new_password, false), &secrets).await;
            network.restore();
            let failure = change_failure(&lost.err().unwrap().into(), new_password.is_none());
            assert!(failure.unsure, "{failure:?}");
            assert_eq!(kept(&secrets, &label), [old.id()], "a key nothing confirmed is not kept as this vault's");

            let before = reveal_secret_key(&store, &vault.export_key(), PW, &secrets).unwrap();
            assert_eq!((before.key.id(), before.unsure), (old.id(), new_password.is_none()), "the old key is not told as final");
            sync(&store, &mut vault, &secrets).await.unwrap();
            let Revealed { key: shown, unsure, .. } = reveal_secret_key(&store, &vault.export_key(), PW, &secrets).unwrap();
            assert!(!unsure);
            assert_eq!(shown.id() == old.id(), new_password.is_some(), "the key the server has by now");
            assert_eq!(vault.kit_saved().unwrap(), new_password.is_some(), "the kit saved before holds the old key");
            drop(vault);
            let password = new_password.unwrap_or(PW);
            let vault = unlock(&store, password, None, &secrets).unwrap().vault;
            let (_, _, in_force) = kit_of(&store, &vault, &secrets).unwrap();
            assert_eq!(in_force.id() == old.id(), new_password.is_some());
            assert_eq!(vault.kit_saved().unwrap(), new_password.is_some(), "a new key needs a new kit");
            let req = SignIn { login: login.into(), password: Zeroizing::new(password.into()), secret_key: in_force, server: server.url.clone(), remember: false };
            sign_in(&TempDir::new().db(), &req, None, false, &MemDeviceSecrets::default()).await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_secret_key_is_shown_for_the_password_of_the_vault_only() {
        let server = Server::start(true).await;
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let (store, vault, _, key) = first_device(&dir, &server.invite("alice"), &secrets).await;

        // The vault holds its key itself, so a keychain that lost it does not matter.
        let Revealed { server: url, login, key: shown, .. } = reveal_secret_key(&store, &vault.export_key(), PW, &Broken).unwrap();
        assert_eq!((url.as_str(), login.as_str(), shown.display()), (server.url.as_str(), "alice", key.display()));
        for wrong in [NEW_PW, ""] {
            let why = reveal_secret_key(&store, &vault.export_key(), wrong, &secrets).err().unwrap();
            assert!(!why.contains(key.display().as_str()));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_secret_key_changed_on_another_device_is_the_one_shown_before_this_device_took_it_over() {
        let server = Server::start(true).await;
        let (dir1, secrets1) = (TempDir::new(), MemDeviceSecrets::default());
        let (store1, mut vault1, session1, old) = first_device(&dir1, &server.invite("alice"), &secrets1).await;
        let (dir2, secrets2) = (TempDir::new(), MemDeviceSecrets::default());
        second_device(&dir2, &server, "alice", &old, &secrets2).await;
        let store2 = Store::open(&dir2.db()).unwrap();
        let mut vault2 = unlock(&store2, PW, None, &secrets2).unwrap().vault;

        let new = SecretKey::generate().unwrap();
        core_account::change_credentials(&session1, &store1, &mut vault1, PW, &old, PW, Some(new.clone()), false, |_: &SecretKey| Ok(())).await.unwrap();
        sync(&store1, &mut vault1, &secrets1).await.unwrap();
        sync(&store2, &mut vault2, &secrets2).await.unwrap();

        assert_eq!(sk_id_of(store2.vault_row().unwrap()).as_deref(), Some(old.id()));
        let shown = reveal_secret_key(&store2, &vault2.export_key(), PW, &secrets2).unwrap().key;
        assert_eq!(shown.display(), new.display());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_device_signs_in_is_signed_out_and_signs_in_again() {
        let server = Server::start(true).await;
        let link = server.invite("alice");
        let label = account_label("alice", &server.url).unwrap();
        let (dir1, secrets1) = (TempDir::new(), MemDeviceSecrets::default());
        let (store1, mut vault1, session1, key) = first_device(&dir1, &link, &secrets1).await;

        // The second one holds a local vault, which no refused sign-in may touch.
        let (dir2, secrets2) = (TempDir::new(), MemDeviceSecrets::default());
        let db = dir2.db();
        Vault::create(Store::open(&db).unwrap(), "the old password", cheap()).unwrap().put(host("old")).unwrap();
        let opens_old = |db: &Path| hosts(&Vault::unlock(Store::open(db).unwrap(), "the old password").unwrap());
        let right = SignIn { login: "alice".into(), password: Zeroizing::new(PW.into()), secret_key: key, server: server.url.clone(), remember: false };
        let nowhere = SignIn { server: "http://127.0.0.1:9".into(), ..right.clone() };
        let wrong_password = SignIn { password: Zeroizing::new("wrong password".into()), ..right.clone() };
        let wrong_key = SignIn { secret_key: SecretKey::generate().unwrap(), ..right.clone() };
        for refused in [&nowhere, &wrong_password, &wrong_key] {
            assert!(sign_in(&db, refused, None, true, &secrets2).await.is_err());
            assert_eq!(opens_old(&db), ["old"]);
            assert!(kept(&secrets2, &label).is_empty());
        }

        let (_, warning) = sign_in(&db, &right, None, true, &secrets2).await.unwrap();
        assert_eq!(warning, None);
        assert_eq!(opens_old(&dir2.path().join("altor.db.bak")), ["old"]);
        let store2 = Store::open(&db).unwrap();
        let mut vault2 = unlock(&store2, PW, None, &secrets2).unwrap().vault;
        assert_eq!(hosts(&vault2), ["web"]);
        assert!(holds_account(&store2, " Alice", &format!("{}/", server.url)));
        sync(&store2, &mut vault2, &secrets2).await.unwrap();

        // Signed out from the first device: the data stays, and edits wait.
        let device2 = store2.meta(META_DEVICE_ID).unwrap().unwrap();
        core_account::revoke_device(&session1, &device2).await.unwrap();
        assert!(sync(&store2, &mut vault2, &secrets2).await.is_err());
        secrets2.delete_session(&label).unwrap();
        assert_eq!(engine_of(&store2, &vault2, true, &secrets2, None).unwrap().0, EngineKind::SignedOut);
        vault2.put(host("offline")).unwrap();

        let (_, session, _) = sign_in_again(store2.clone(), vault2.export_key(), PW, None, None, &secrets2).await.unwrap();
        assert_eq!(secrets2.session(&label).unwrap().unwrap().as_str(), session.token.as_str());
        sync(&store2, &mut vault2, &secrets2).await.unwrap();
        sync(&store1, &mut vault1, &secrets1).await.unwrap();
        assert_eq!(hosts(&vault1), ["offline", "web"]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_mistyped_setup_code_can_be_corrected() {
        let server = Server::start(true).await;
        let link = server.invite("alice");
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let store = Store::open(&dir.db()).unwrap();
        let mut vault = Vault::create(store.clone(), PW, KdfParams::default()).unwrap();
        let mistyped = SetupLink { code: Zeroizing::new("not-the-code".into()), ..link.clone() };
        let refused = core_account::register(&server.url, &mistyped, &store, &mut vault, PW, &this_device(None), |_: &SecretKey| Ok(())).await;
        assert!(matches!(refused, Err(AccountError::InvalidSetupCode)));

        // Such a vault is offered the rest of its setup, not a new one, and no token server gets it meanwhile.
        assert_eq!(unfinished_setup(&store, &vault).map(|s| s.login), Some("alice".to_owned()));
        assert_eq!(engine_of(&store, &vault, true, &secrets, None).unwrap().0, EngineKind::SignedOut);

        let key = vault.export_key();
        let e = finish_setup(store.clone(), key.clone(), PW, None, &secrets).await.unwrap_err();
        assert!(finish_failure(&e, &server.url).ask_code, "{e}");
        let (label, _, _) = finish_setup(store.clone(), key, PW, Some(link.code), &secrets).await.unwrap();
        assert!(secrets.session(&label).unwrap().is_some());
        assert_eq!(unfinished_setup(&store, &vault), None);
        drop(vault);
        unlock(&store, PW, None, &secrets).unwrap();
    }

    /// [`finish_setup`]; refused for too many requests, once more after the wait the app shows, which must be long enough.
    async fn finish_when_allowed(store: &Store, vault: &UnlockedVault, password: &str, secrets: &dyn DeviceSecrets) -> Result<(), AccountError> {
        let finish = || finish_setup(store.clone(), vault.export_key(), password, None, secrets);
        let mut result = finish().await;
        if let Err(AccountError::RateLimited { retry_after }) = result {
            tokio::time::sleep(sign_in_wait(retry_after)).await;
            result = finish().await;
        }
        result.map(drop)
    }

    /// Stands between the app and a server, and can lose what the server answers.
    struct LossyLink {
        url: String,
        /// The answer to a registration or a change of the credentials does not arrive.
        lose_registration: Arc<AtomicBool>,
        /// Nothing gets through; losing a registration's answer can cause it.
        down: Arc<AtomicBool>,
        down_after_loss: Arc<AtomicBool>,
    }

    impl LossyLink {
        async fn to(server: &Server) -> LossyLink {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let link = LossyLink {
                url: format!("http://{}", listener.local_addr().unwrap()),
                lose_registration: Arc::default(),
                down: Arc::default(),
                down_after_loss: Arc::default(),
            };
            let (lose, down, after) = (link.lose_registration.clone(), link.down.clone(), link.down_after_loss.clone());
            let upstream = server.url.trim_start_matches("http://").to_owned();
            tokio::spawn(async move {
                while let Ok((mut app, _)) = listener.accept().await {
                    if down.load(Ordering::SeqCst) {
                        continue;
                    }
                    // One request for each connection: its head, then as much body as it names.
                    let mut request = Vec::new();
                    let (head, wanted) = loop {
                        let mut chunk = [0u8; 4096];
                        let n = app.read(&mut chunk).await.unwrap_or(0);
                        request.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&request).to_lowercase();
                        if let Some(at) = text.find("\r\n\r\n") {
                            let body = text[..at].lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |n| n.parse().unwrap());
                            break (at, at + 4 + body);
                        }
                        if n == 0 {
                            break (0, 0);
                        }
                    };
                    while request.len() < wanted {
                        let mut chunk = [0u8; 4096];
                        let n = app.read(&mut chunk).await.unwrap();
                        request.extend_from_slice(&chunk[..n]);
                    }
                    if head == 0 {
                        continue;
                    }
                    let head_text = String::from_utf8_lossy(&request[..head]);
                    let registers = ["/auth/register", "/auth/change-credentials"].iter().any(|path| head_text.contains(path));
                    request.splice(head..head, *b"\r\nconnection: close");
                    let mut to_server = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                    to_server.write_all(&request).await.unwrap();
                    let mut answer = Vec::new();
                    to_server.read_to_end(&mut answer).await.unwrap();
                    if registers && lose.load(Ordering::SeqCst) {
                        down.store(after.load(Ordering::SeqCst), Ordering::SeqCst);
                        continue;
                    }
                    let _ = app.write_all(&answer).await;
                }
            });
            link
        }

        /// Loses the answer to the next registrations; `down`: and everything after it, until [`LossyLink::restore`].
        fn lose_registration(&self, down: bool) {
            self.lose_registration.store(true, Ordering::SeqCst);
            self.down_after_loss.store(down, Ordering::SeqCst);
        }

        fn restore(&self) {
            self.lose_registration.store(false, Ordering::SeqCst);
            self.down.store(false, Ordering::SeqCst);
        }
    }

    fn setup_of(link: &SetupLink) -> SetUp {
        SetUp { link: link.clone(), password: Zeroizing::new(PW.into()), remember: false }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_whose_answer_was_lost_is_finished_with_the_same_secret_key() {
        let server = Server::start(true).await;
        let network = LossyLink::to(&server).await;
        for (login, cut_off) in [("alice", false), ("bob", true)] {
            let req = setup_of(&SetupLink { server: network.url.clone(), ..server.invite(login) });
            let label = account_label(login, &network.url).unwrap();
            let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
            let db = dir.db();
            network.lose_registration(cut_off);
            let asked = AtomicBool::new(false);
            let mut first = set_up(&db, &req, false, &secrets, || asked.store(true, Ordering::SeqCst)).await.unwrap();
            assert!(asked.load(Ordering::SeqCst), "the user is told that the setup goes on");
            if cut_off {
                assert!(first.session.is_err(), "nothing confirmed it yet");
                let sent = first.vault.pending_account().unwrap().unwrap().sk_id;
                drop(first);
                network.restore();
                // The user enters the same code again.
                first = set_up(&db, &req, true, &secrets, || {}).await.unwrap();
                assert_eq!(kept(&secrets, &label), [sent], "the key the server was told of is the one in use");
                assert!(!sync::backup_path(&db).exists(), "no second vault was made");
            }
            assert!(first.session.is_ok());
            drop(first);
            network.restore();
            assert_eq!(kept(&secrets, &label).len(), 1);
            let store = Store::open(&db).unwrap();
            let mut vault = unlock(&store, PW, None, &secrets).unwrap().vault;
            assert!(!vault.kit_saved().unwrap(), "the user has not written the new key down yet");
            sync(&store, &mut vault, &secrets).await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_setup_code_leaves_the_device_as_it_was() {
        let server = Server::start(true).await;
        let link = server.invite("alice");
        let mistyped = setup_of(&SetupLink { code: Zeroizing::new("not-the-code".into()), ..link.clone() });
        let token_server = Server::start(false).await;
        let no_accounts = setup_of(&SetupLink { server: token_server.url.clone(), ..link.clone() });
        let secrets = MemDeviceSecrets::default();

        // A new device still has no vault, and is not asked to replace one next time.
        let dir = TempDir::new();
        for refused in [&mistyped, &no_accounts] {
            assert!(matches!(set_up(&dir.db(), refused, false, &secrets, || {}).await, Err(SetUpError::Undone(_))));
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }

        // One with a vault, and an earlier one kept beside it.
        let dir = TempDir::new();
        let db = dir.db();
        let make = |path: &Path, name: &str| {
            let mut vault = Vault::create(Store::open(path).unwrap(), "the old password", cheap()).unwrap();
            vault.put(host(name)).unwrap();
            vault.put(host("offline edit")).unwrap();
        };
        let opens = |path: &Path| hosts(&Vault::unlock(Store::open(path).unwrap(), "the old password").unwrap());
        make(&sync::backup_path(&db), "earlier");
        make(&db, "old");
        assert!(set_up(&db, &mistyped, false, &secrets, || {}).await.is_err(), "never over a vault without asking");
        for refused in [&mistyped, &no_accounts] {
            assert!(matches!(set_up(&db, refused, true, &secrets, || {}).await, Err(SetUpError::Undone(_))));
            assert_eq!(opens(&db), ["offline edit", "old"]);
        }
        let numbered = dir.path().join("altor.db.bak.1");
        assert_eq!(opens(&numbered), ["earlier", "offline edit"], "the earlier one is still there");

        let done = set_up(&db, &setup_of(&link), true, &secrets, || {}).await.unwrap();
        assert!(done.session.is_ok());
        assert_eq!(opens(&sync::backup_path(&db)), ["offline edit", "old"]);
    }

    /// A setup of `req` at `db` whose answer is lost on the way; the id of the Secret Key it sent.
    async fn cut_off_setup(network: &LossyLink, db: &Path, req: &SetUp, secrets: &dyn DeviceSecrets) -> String {
        network.lose_registration(true);
        let cut_off = set_up(db, req, true, secrets, || {}).await.unwrap();
        assert!(cut_off.session.is_err(), "nothing confirmed it");
        network.restore();
        cut_off.vault.pending_account().unwrap().unwrap().sk_id
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_setup_the_server_took_is_finished_by_setting_it_up_again() {
        for changed_password in [false, true] {
            let server = Server::start(true).await;
            let network = LossyLink::to(&server).await;
            let req = setup_of(&SetupLink { server: network.url.clone(), ..server.invite("alice") });
            let label = account_label("alice", &network.url).unwrap();
            let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
            let db = dir.db();
            let sent = cut_off_setup(&network, &db, &req, &secrets).await;
            let cancel = |password: &str| {
                let store = Store::open(&db).unwrap();
                let vault = Vault::unlock(store.clone(), password).unwrap();
                core_account::cancel_register(&store, &vault).unwrap();
                vault
            };
            let mut vault = cancel(PW);
            if changed_password {
                // The server has the first password: the user is told to change back to it and set up once more.
                vault.change_password(PW, NEW_PW).unwrap();
                drop(vault);
                let other = SetUp { password: Zeroizing::new(NEW_PW.into()), ..req.clone() };
                let refused = set_up(&db, &other, false, &secrets, || {}).await.unwrap();
                let e = refused.session.as_ref().unwrap_err();
                assert!(finish_failure(e, &network.url).way_out, "{e}");
                drop(refused);
                vault = cancel(NEW_PW);
                vault.change_password(NEW_PW, PW).unwrap();
            }
            drop(vault);

            let done = set_up(&db, &req, false, &secrets, || {}).await.unwrap();
            assert!(done.session.is_ok(), "password changed: {changed_password}");
            assert_eq!(kept(&secrets, &label), [sent], "the key the server was told of is the one in use");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn too_many_mistyped_setup_codes_are_told_to_wait_and_leave_the_device_as_it_was() {
        // The server may refuse the setup itself, or the question that follows a mistyped code.
        for asked_before in [0, 1] {
            let server = Server::start(true).await;
            let link = server.invite("alice");
            let mistyped = setup_of(&SetupLink { code: Zeroizing::new("not-the-code".into()), ..link.clone() });
            let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
            let db = dir.db();
            Vault::create(Store::open(&db).unwrap(), "the old password", cheap()).unwrap().put(host("old")).unwrap();
            for _ in 0..asked_before {
                core_account::prelogin(&server.url, "alice").await.unwrap();
            }
            let mut told_to_wait = false;
            for _ in 0..20 {
                let refused = set_up(&db, &mistyped, true, &secrets, || {}).await;
                assert_eq!(hosts(&Vault::unlock(Store::open(&db).unwrap(), "the old password").unwrap()), ["old"]);
                match refused {
                    Err(SetUpError::Undone(AccountError::InvalidSetupCode)) => {}
                    Err(SetUpError::SetAside(e @ AccountError::RateLimited { .. })) => {
                        assert!(set_up_error(&e, &server.url).contains("Try again in"));
                        let aside = Store::open(&dir.path().join("altor.db.bak.1")).unwrap();
                        let sent = Vault::unlock(aside, PW).unwrap().accounts_sent().unwrap();
                        assert_eq!(sent.len(), 1, "the Secret Key that was sent is not deleted");
                        told_to_wait = true;
                        break;
                    }
                    Err(e) => panic!("{e:?}"),
                    Ok(_) => panic!("a refused setup is taken for one the server may have"),
                }
            }
            assert!(told_to_wait, "the server never refused");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_setup_stays_cancelled_when_its_account_was_set_up_elsewhere() {
        let server = Server::start(true).await;
        let network = LossyLink::to(&server).await;
        let link = server.invite("alice");
        let req = setup_of(&SetupLink { server: network.url.clone(), code: Zeroizing::new("not-the-code".into()), ..link.clone() });
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let db = dir.db();
        cut_off_setup(&network, &db, &req, &secrets).await;
        let store = Store::open(&db).unwrap();
        let vault = Vault::unlock(store.clone(), PW).unwrap();
        core_account::cancel_register(&store, &vault).unwrap();
        drop((store, vault));
        first_device(&TempDir::new(), &link, &MemDeviceSecrets::default()).await;

        // Under a password that does not open the vault nobody can tell that the key is in it.
        let other = SetUp { password: Zeroizing::new(NEW_PW.into()), ..req.clone() };
        let refused = set_up(&db, &other, true, &secrets, || {}).await.err().unwrap();
        assert!(set_up_note(&refused).contains("current master password"), "{refused:?}");

        let refused = set_up(&db, &req, false, &secrets, || {}).await.err().unwrap();
        assert!(matches!(refused, SetUpError::Undone(AccountError::InvalidSetupCode)), "{refused:?}");
        let store = Store::open(&db).unwrap();
        let vault = Vault::unlock(store.clone(), PW).unwrap();
        assert_eq!(unfinished_setup(&store, &vault), None);
        assert_eq!(vault.accounts_sent().unwrap().len(), 1, "its key is still there");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unfinished_setup_is_never_replaced_by_another_one() {
        let server = Server::start(true).await;
        let network = LossyLink::to(&server).await;
        let invited = |login: &str| setup_of(&SetupLink { server: network.url.clone(), ..server.invite(login) });
        let (alice, bob) = (invited("alice"), invited("bob"));
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let db = dir.db();
        let sent = cut_off_setup(&network, &db, &alice, &secrets).await;

        let other_password = SetUp { password: Zeroizing::new(NEW_PW.into()), ..alice.clone() };
        for other in [&other_password, &bob] {
            assert!(matches!(set_up(&db, other, true, &secrets, || {}).await, Err(SetUpError::Failed(_))));
            assert!(!sync::backup_path(&db).exists(), "the vault with the Secret Key is where it was");
        }
        assert!(set_up(&db, &alice, false, &secrets, || {}).await.unwrap().session.is_ok());
        assert_eq!(kept(&secrets, &account_label("alice", &network.url).unwrap()), [sent]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_refused_for_an_unfinished_setup_does_not_claim_that_the_replaced_vault_is_back() {
        let server = Server::start(true).await;
        let network = LossyLink::to(&server).await;
        let right = setup_of(&SetupLink { server: network.url.clone(), ..server.invite("alice") });
        let mistyped = SetUp { link: SetupLink { code: Zeroizing::new("not-the-code".into()), ..right.link.clone() }, ..right.clone() };
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let db = dir.db();
        Vault::create(Store::open(&db).unwrap(), "the old password", cheap()).unwrap().put(host("old")).unwrap();
        let sent = cut_off_setup(&network, &db, &mistyped, &secrets).await;

        let refused = set_up(&db, &mistyped, false, &secrets, || {}).await.err().unwrap();
        assert!(matches!(refused, SetUpError::Kept { error: AccountError::InvalidSetupCode, old_vault: true }), "{refused:?}");
        let note = set_up_note(&refused);
        assert!(note.contains("altor.db.bak") && !note.contains("Nothing"), "{note}");
        assert_eq!(hosts(&Vault::unlock(Store::open(&sync::backup_path(&db)).unwrap(), "the old password").unwrap()), ["old"]);

        assert!(set_up(&db, &right, false, &secrets, || {}).await.unwrap().session.is_ok(), "the right code finishes it");
        assert_eq!(kept(&secrets, &account_label("alice", &network.url).unwrap()), [sent]);
    }

    /// The way out the prompt describes when the server took the setup under a password that was changed since.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_setup_the_server_took_under_an_earlier_password_can_still_be_finished() {
        let server = Server::start(true).await;
        let link = server.invite("alice");
        let (dir, secrets) = (TempDir::new(), MemDeviceSecrets::default());
        let store = Store::open(&dir.db()).unwrap();
        let mut vault = Vault::create(store.clone(), PW, KdfParams::default()).unwrap();
        let mistyped = SetupLink { code: Zeroizing::new("not-the-code".into()), ..link.clone() };
        let keep = |_: &SecretKey| Ok(());
        let _ = core_account::register(&server.url, &mistyped, &store, &mut vault, PW, &this_device(None), keep).await;
        // The setup as sent goes through on a copy: this vault never hears of it, like after a lost answer.
        let other = TempDir::new();
        store.snapshot_to(&other.db()).unwrap();
        let sent = Store::open(&other.db()).unwrap();
        let mut sent_vault = Vault::unlock(sent.clone(), PW).unwrap();
        core_account::register(&server.url, &link, &sent, &mut sent_vault, PW, &this_device(None), keep).await.unwrap();
        // Given up, the password changed, and set up once more: the server still has the first password.
        core_account::cancel_register(&store, &vault).unwrap();
        vault.change_password(PW, NEW_PW).unwrap();
        let again = core_account::register(&server.url, &link, &store, &mut vault, NEW_PW, &this_device(None), keep).await;
        assert!(again.is_err(), "the code was used");
        let e = finish_when_allowed(&store, &vault, NEW_PW, &secrets).await.unwrap_err();
        assert!(finish_failure(&e, &server.url).way_out, "{e}");

        core_account::cancel_register(&store, &vault).unwrap();
        vault.change_password(NEW_PW, PW).unwrap();
        let again = core_account::register(&server.url, &link, &store, &mut vault, PW, &this_device(None), keep).await;
        assert!(again.is_err());
        finish_when_allowed(&store, &vault, PW, &secrets).await.unwrap();
        drop(vault);
        unlock(&store, PW, None, &secrets).unwrap();
    }

    #[test]
    fn a_stale_secret_key_is_never_offered() {
        let (stale, current, next) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        let picked = |stored: &[SecretKey], row, pending| pick_secret_key(stored, row, pending).map(|k| k.id().to_owned());
        let (row, pending) = (Some(current.id()), Some(next.id()));

        assert_eq!(picked(&[stale.clone()], row, None), None);
        assert_eq!(picked(&[stale.clone()], row, pending), None);
        assert_eq!(picked(&[], row, pending), None);
        assert_eq!(picked(&[stale.clone(), current.clone()], row, None).as_deref(), row);
        // Changed on another device: only the new key is stored here, and only the queued row names it.
        assert_eq!(picked(&[stale.clone(), next.clone()], row, pending).as_deref(), pending);
        // Both fit: the vault as it is now decides.
        assert_eq!(picked(&[next.clone(), current.clone()], row, pending).as_deref(), row);
    }

    #[test]
    fn an_account_vault_never_syncs_through_a_token_server() {
        for (kdf_version, has_account_secret) in [(2, false), (2, true), (1, true)] {
            assert_eq!(engine_kind(kdf_version, has_account_secret, true, true), EngineKind::Account);
            assert_eq!(engine_kind(kdf_version, has_account_secret, true, false), EngineKind::SignedOut);
        }
    }

    #[test]
    fn a_plain_vault_syncs_through_the_token_server_it_names() {
        assert_eq!(engine_kind(1, false, true, false), EngineKind::Token);
        assert_eq!(engine_kind(1, false, false, false), EngineKind::Off);
    }
}

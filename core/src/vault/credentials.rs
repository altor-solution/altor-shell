//! Account vaults: the key that wraps the vault key comes from the password and the [`SecretKey`] together, and also
//! yields the key the server checks at sign-in, from which neither can be recovered.

use std::fmt;

use hkdf::Hkdf;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use super::{
    IntegrityError, Item, ItemData, KEY_LEN, KIND_ACCOUNT_SECRET, KdfParams, SALT_LEN, SlotState, UnlockedVault, Vault,
    VaultError, argon2id, doc_mac_matches, item_aad, key_check_matches, next_updated_at, open, open_vault_row, random_bytes, seal,
    seal_doc, slot_from_row, unlock_pending, unwrap_key, verify_vault_row, wrap_aad,
};
use crate::secret_key::SecretKey;
use crate::store::{META_KIT_SAVED, RawRow, Store, VaultRow};

/// [`KdfParams::kdf_version`] of a vault that opens with the password alone.
pub const KDF_PASSWORD_ONLY: u32 = 1;
/// [`KdfParams::kdf_version`] of a vault that also needs the Secret Key.
pub const KDF_WITH_SECRET_KEY: u32 = 2;

/// Id of the one [`AccountSecret`] item in a vault.
pub const ACCOUNT_SECRET_ID: &str = "account_secret";

const KEK_INFO: &[u8] = b"altor-kek-v2";
const AUTH_KEY_INFO: &[u8] = b"altor-server-auth-v1";
const PENDING_ACCOUNT_AAD: &[u8] = b"altor-pending-account-v1";
const PARKED_ACCOUNTS_AAD: &[u8] = b"altor-parked-accounts-v1";

/// Lowest Argon2id cost accepted for an account vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfFloor {
    /// Memory in KiB.
    pub m: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

pub const KDF_FLOOR_V2: KdfFloor = KdfFloor { m: 65_536, t: 3, p: 4 };

/// A password-only vault is written without the account fields, exactly as builds that know no accounts write it.
impl Serialize for KdfParams {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let account = self.kdf_version != KDF_PASSWORD_ONLY;
        let mut s = serializer.serialize_struct("KdfParams", if account { 8 } else { 5 })?;
        s.serialize_field("alg", &self.alg)?;
        s.serialize_field("m", &self.m)?;
        s.serialize_field("t", &self.t)?;
        s.serialize_field("p", &self.p)?;
        s.serialize_field("v", &self.v)?;
        if account {
            s.serialize_field("kdf_version", &self.kdf_version)?;
            s.serialize_field("sk_id", &self.sk_id)?;
            s.serialize_field("key_version", &self.key_version)?;
        }
        s.end()
    }
}

impl KdfParams {
    /// Refuses parameters cheaper than [`KDF_FLOOR_V2`]. A server that could lower the cost would make the password
    /// easier to guess from what it is sent.
    pub fn check_floor(&self) -> Result<(), VaultError> {
        if self.m >= KDF_FLOOR_V2.m && self.t >= KDF_FLOOR_V2.t && self.p >= KDF_FLOOR_V2.p {
            Ok(())
        } else {
            Err(VaultError::BadKdfParams)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Key derivation

/// The password as account vaults hash it: the same text gives the same key whichever way a keyboard composes its
/// accents, and spaces around it do not count.
pub fn normalize_password_v2(password: &str) -> Zeroizing<String> {
    // Exact capacity: a string that grows leaves its old buffer behind unwiped.
    let len = password.nfkd().map(char::len_utf8).sum();
    let mut decomposed = Zeroizing::new(String::with_capacity(len));
    for c in password.nfkd() {
        decomposed.push(c);
    }
    Zeroizing::new(decomposed.trim().to_owned())
}

fn hkdf_sha256(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    // `Hkdf::new` would drop the extracted key without wiping it.
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(None, ikm);
    prk.as_mut_slice().zeroize();
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info, out.as_mut_slice()).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// The key that wraps an account vault's key. `params` must be an account vault's and name `sk`; otherwise
/// [`VaultError::BadKdfParams`] or [`VaultError::WrongSecretKey`], before Argon2 runs.
pub fn derive_kek_v2(
    password: &str,
    salt: &[u8],
    params: &KdfParams,
    sk: &SecretKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    params.check(salt)?;
    if params.kdf_version != KDF_WITH_SECRET_KEY {
        return Err(VaultError::BadKdfParams);
    }
    if params.sk_id.as_deref() != Some(sk.id()) {
        return Err(VaultError::WrongSecretKey);
    }
    let stretched = argon2id(&normalize_password_v2(password), salt, params)?;
    let mut ikm = Zeroizing::new([0u8; KEY_LEN + 16]);
    ikm[..KEY_LEN].copy_from_slice(stretched.as_slice());
    ikm[KEY_LEN..].copy_from_slice(sk.bytes());
    Ok(hkdf_sha256(ikm.as_slice(), KEK_INFO))
}

/// What the server is given instead of the password. It does not lead back to the KEK it was made from.
pub struct AuthKey(Zeroizing<[u8; KEY_LEN]>);

impl AuthKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

pub fn auth_key(kek: &[u8; KEY_LEN]) -> AuthKey {
    AuthKey(hkdf_sha256(kek, AUTH_KEY_INFO))
}

// ---------------------------------------------------------------------------------------------
// Opening

fn open_with_kek(kek: &[u8; KEY_LEN], row: &VaultRow) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let key = unwrap_key(kek, row)?;
    if !key_check_matches(&key, row) || !doc_mac_matches(&key, row) {
        return Err(VaultError::CorruptVaultRow);
    }
    Ok(key)
}

/// [`open_vault_row`] for an account vault. A Secret Key other than the one the row names is
/// [`VaultError::WrongSecretKey`], before Argon2 runs; past that, a wrong password and a wrong Secret Key cannot be
/// told apart and both are [`VaultError::WrongPassword`].
pub fn open_vault_row_v2(
    row: &VaultRow,
    password: &str,
    sk: &SecretKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
    if params.kdf_version == KDF_PASSWORD_ONLY {
        // The caller holds a Secret Key for this vault, so a row that claims to need none was altered.
        return Err(VaultError::CorruptVaultRow);
    }
    let kek = derive_kek_v2(password, &row.salt, &params, sk)?;
    open_with_kek(&kek, row)
}

/// What proves `password` and `sk` to the server, once they opened `row`: a mistyped password is told here and never
/// counted by the server. Errors are those of [`open_vault_row_v2`].
pub(crate) fn auth_key_for_row(row: &VaultRow, password: &str, sk: &SecretKey) -> Result<AuthKey, VaultError> {
    let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
    let kek = derive_kek_v2(password, &row.salt, &params, sk)?;
    open_with_kek(&kek, row)?;
    Ok(auth_key(&kek))
}

/// The Secret Key id a row names; `None` when it needs none or its parameters are not acceptable.
fn sk_id(row: &VaultRow) -> Option<String> {
    KdfParams::parse_checked(&row.kdf_params, &row.salt).ok()?.sk_id
}

impl Vault {
    /// Unlocks an account vault. Like [`Vault::unlock`], a password the vault row rejects is tried on the row queued by
    /// sync. When only the queued row names `sk` (the Secret Key was changed on another device and this one no longer
    /// has the old one), that row is opened and adopted. A Secret Key neither row names is
    /// [`VaultError::WrongSecretKey`], before Argon2 runs.
    pub fn unlock_with_secret_key(store: Store, password: &str, sk: &SecretKey) -> Result<UnlockedVault, VaultError> {
        let row = store.vault_row()?.ok_or(VaultError::NoVault)?;
        let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
        let key = if params.sk_id.as_deref() == Some(sk.id()) {
            match open_vault_row_v2(&row, password, sk) {
                Err(VaultError::WrongPassword) => unlock_pending(&store, &row, password, Some(sk))?,
                other => other?,
            }
        } else if store.pending_vault()?.and_then(|pending| sk_id(&pending)).as_deref() == Some(sk.id()) {
            unlock_pending(&store, &row, password, Some(sk))?
        } else {
            return Err(VaultError::WrongSecretKey);
        };
        let mut vault = UnlockedVault::load(store, row.vault_id, key)?;
        // Best effort: the vault is open, and the next unlock or credential change repeats what failed here.
        let new_here = params.sk_id.as_deref() != Some(sk.id());
        if new_here && vault.made_here(sk.id()).is_ok_and(|made_here| !made_here) {
            let _ = vault.set_kit_saved(true);
        }
        let _ = vault.settle_pending_account();
        let _ = vault.share_secret_key(sk);
        Ok(vault)
    }
}

// ---------------------------------------------------------------------------------------------
// Changing credentials

/// A vault row under new credentials, not written yet. The server is asked to take it first;
/// [`UnlockedVault::commit_credentials`] then stores the very same row here.
pub struct CredentialChange {
    /// Final: its MAC covers its `updated_at`, so neither may be altered.
    pub row: VaultRow,
    /// `updated_at` of the row this change replaces.
    pub read_updated_at: i64,
    /// Proves the old credentials to the server; `None` when the vault had no account.
    pub old_auth_key: Option<AuthKey>,
    pub new_auth_key: AuthKey,
}

impl UnlockedVault {
    /// Re-wraps the vault key under a new password and/or Secret Key, writing nothing. `old_sk` is `None` for a vault
    /// that has no account yet, which becomes an account vault. Item rows are not involved: the vault key stays.
    ///
    /// `params` must ask for the Argon2 cost the vault already has ([`VaultError::BadKdfParams`] otherwise): other
    /// devices drop a queued row that costs more than their own, so they would never adopt the change. A new password
    /// of nothing but spaces is [`VaultError::EmptyPassword`].
    pub fn prepare_credentials(
        &self,
        old_pw: &str,
        old_sk: Option<&SecretKey>,
        new_pw: &str,
        new_sk: &SecretKey,
        params: KdfParams,
    ) -> Result<CredentialChange, VaultError> {
        if normalize_password_v2(new_pw).is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let current = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        let current_params = KdfParams::parse_checked(&current.kdf_params, &current.salt)?;
        if (params.m, params.t, params.p) != (current_params.m, current_params.t, current_params.p) {
            return Err(VaultError::BadKdfParams);
        }
        let (key, old_auth_key) = if current_params.kdf_version == KDF_PASSWORD_ONLY {
            (open_vault_row(&current, old_pw)?, None)
        } else {
            let old_sk = old_sk.ok_or(VaultError::SecretKeyRequired)?;
            let kek = derive_kek_v2(old_pw, &current.salt, &current_params, old_sk)?;
            (open_with_kek(&kek, &current)?, Some(auth_key(&kek)))
        };
        // `key` opens the row's key check; so must the key this vault is open with, or the row is another vault's.
        if !key_check_matches(&self.key, &current) {
            return Err(VaultError::WrongPassword);
        }

        let new_params = KdfParams {
            kdf_version: KDF_WITH_SECRET_KEY,
            sk_id: Some(new_sk.id().to_owned()),
            key_version: current_params.key_version,
            ..params
        };
        let salt = random_bytes::<SALT_LEN>()?;
        let new_kek = derive_kek_v2(new_pw, &salt, &new_params, new_sk)?;
        let read_updated_at = current.updated_at;
        let mut row = VaultRow {
            wrapped_key: seal(&new_kek, key.as_slice(), &wrap_aad(&current.vault_id))?,
            salt: salt.to_vec(),
            kdf_params: new_params.to_json(),
            updated_at: next_updated_at((self.now_ms)(), Some(read_updated_at)),
            dirty: false,
            ..current
        };
        row.mac = seal_doc(&key, &row)?;
        Ok(CredentialChange { row, read_updated_at, old_auth_key, new_auth_key: auth_key(&new_kek) })
    }

    /// Stores a prepared change as it is, clean: the server already holds the same row. Fine to repeat, also when
    /// sync brought the change here first. [`VaultError::Stale`], and nothing written, when the vault row was replaced
    /// by another one since the change was prepared.
    pub fn commit_credentials(&mut self, change: &CredentialChange) -> Result<(), VaultError> {
        if self.store.replace_vault_row_if(change.read_updated_at, &change.row)?
            || self.store.vault_row()?.as_ref() == Some(&change.row)
        {
            Ok(())
        } else {
            Err(VaultError::Stale)
        }
    }

    /// [`UnlockedVault::commit_credentials`] for a change of the Secret Key: the vault row, the account item naming the
    /// new key and the end of [`UnlockedVault::pending_account`] are stored together or not at all. An item that sync
    /// brought with a still later key stays.
    pub(crate) fn commit_secret_key(
        &mut self,
        change: &CredentialChange,
        secret: &AccountSecret,
    ) -> Result<(), VaultError> {
        if self.store_with_account(change.read_updated_at, &change.row, secret)? { Ok(()) } else { Err(VaultError::Stale) }
    }

    /// Turns this local vault into the account vault `row`, see [`Store::complete_account_setup`]. Returns whether it
    /// was still the vault row stamped `read_updated_at`.
    pub(crate) fn complete_setup(
        &mut self,
        read_updated_at: i64,
        row: &VaultRow,
        secret: &AccountSecret,
        device_id: &str,
        account: &str,
    ) -> Result<bool, VaultError> {
        self.get(ACCOUNT_SECRET_ID)?;
        let previous = self.store.row(ACCOUNT_SECRET_ID)?;
        // `row` is what the server holds, perhaps from an earlier request than the last one sent.
        let secret = AccountSecret { vault_updated_at: row.updated_at, ..secret.clone() };
        let item = account_row(&self.key, (self.now_ms)(), &secret, previous.as_ref())?;
        let done = self.store.complete_account_setup(read_updated_at, row, &item, device_id, account)?;
        if done {
            self.show_account_row();
        }
        Ok(done)
    }

    fn store_with_account(
        &mut self,
        read_updated_at: i64,
        row: &VaultRow,
        secret: &AccountSecret,
    ) -> Result<bool, VaultError> {
        // A different key that is still waited for stays.
        let settled = match self.pending_account()? {
            Some(sent) if sent.secret_key == secret.secret_key => self.store.pending_account()?,
            _ => None,
        };
        let (key, now) = (&self.key, (self.now_ms)());
        let mut secret = AccountSecret { vault_updated_at: row.updated_at, ..secret.clone() };
        let done = self.store.replace_vault_row_and_account(read_updated_at, row, settled.as_deref(), ACCOUNT_SECRET_ID, |held| {
            match held.as_ref().map(|held| slot_from_row(key, held).state) {
                None | Some(SlotState::Tombstone) => {}
                Some(SlotState::Live(Item { data: ItemData::AccountSecret(held), .. })) => {
                    if held.vault_updated_at > secret.vault_updated_at {
                        return Ok(None);
                    }
                    // `secret` was read before the server was asked; this is what sync brought since.
                    (secret.server_url, secret.login) = (held.server_url, held.login);
                }
                Some(SlotState::Live(_) | SlotState::Opaque) => {
                    return Err(VaultError::UnsupportedItem(ACCOUNT_SECRET_ID.to_owned()));
                }
                Some(SlotState::Corrupt) => {
                    return Err(VaultError::Integrity(IntegrityError { id: ACCOUNT_SECRET_ID.to_owned() }));
                }
            }
            account_row(key, now, &secret, held.as_ref()).map(Some)
        })?;
        if done {
            self.show_account_row();
        }
        Ok(done)
    }

    fn show_account_row(&mut self) {
        // The change is stored; at worst the item in memory is the old one until the next reload.
        let _ = self.reload(&[ACCOUNT_SECRET_ID.to_owned()]);
        self.changed();
    }

    /// Takes over the vault row queued by sync after the credentials were changed: on another device, or here when the
    /// server's answer was lost. Its Secret Key is the one in the account item, or the one this device sent
    /// ([`UnlockedVault::pending_account`]). A row that is not a newer version of this vault is dropped.
    ///
    /// When the Secret Key changed, `persist` is given the new one before anything is stored: from then on the vault
    /// opens with nothing else. If it fails the row stays queued. Runs Argon2, so call it off the UI thread.
    pub fn adopt_pending(
        &mut self,
        password: &str,
        persist: impl FnOnce(&SecretKey) -> Result<(), String>,
    ) -> Result<AdoptOutcome, VaultError> {
        self.settle_pending_account()?;
        let Some(queued) = self.store.pending_vault()? else { return Ok(AdoptOutcome::NothingPending) };
        let current = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        // An unfinished account setup is completed with the row the server was given.
        if sk_id(&current).is_none() && self.store.pending_account()?.is_some() {
            return Ok(AdoptOutcome::NothingPending);
        }
        if verify_vault_row(&self.key, &queued).is_err() || queued.updated_at <= current.updated_at {
            self.store.discard_pending_vault()?;
            return Ok(AdoptOutcome::NothingPending);
        }
        let Some(id) = sk_id(&queued) else { return Ok(AdoptOutcome::NothingPending) };
        let shared = match self.get(ACCOUNT_SECRET_ID)? {
            Some(Item { data: ItemData::AccountSecret(secret), .. }) if secret.sk_id == id => Some(secret.clone()),
            _ => None,
        };
        let sent = if shared.is_none() { self.accounts_sent()?.into_iter().find(|s| s.sk_id == id) } else { None };
        let Some(secret) = shared.as_ref().or(sent.as_ref()) else { return Ok(AdoptOutcome::NothingPending) };
        let sk = SecretKey::parse(&secret.secret_key)
            .map_err(|_| VaultError::UnsupportedItem(ACCOUNT_SECRET_ID.to_owned()))?;
        match open_vault_row_v2(&queued, password, &sk) {
            Ok(key) if key_check_matches(&key, &current) => {}
            Ok(_) | Err(VaultError::CorruptVaultRow) => {
                self.store.discard_pending_vault()?;
                return Ok(AdoptOutcome::NothingPending);
            }
            Err(VaultError::WrongPassword) => return Ok(AdoptOutcome::NeedsNewPassword),
            Err(e) => return Err(e),
        }
        let new_sk = (sk_id(&current).as_deref() != Some(sk.id())).then_some(sk);
        if let Some(sk) = &new_sk
            && let Err(why) = persist(sk)
        {
            return Ok(AdoptOutcome::KeyNotSaved(why));
        }
        // Asked first: storing the row ends the wait for a key that was sent from here.
        let from_elsewhere = new_sk.is_some() && self.made_here(&id).is_ok_and(|made_here| !made_here);
        let stored = match &sent {
            Some(secret) => self.store_with_account(current.updated_at, &queued, secret)?,
            None => self.store.replace_vault_row_if(current.updated_at, &queued)?,
        };
        if !stored {
            return Ok(AdoptOutcome::NothingPending);
        }
        // Best effort: the vault opens with the new credentials, and the next unlock or change repeats what failed here.
        if from_elsewhere {
            let _ = self.set_kit_saved(true);
        }
        let _ = self.settle_pending_account();
        Ok(AdoptOutcome::Adopted { new_sk })
    }

    /// Finishes a Secret Key change this device sent once its vault row needs that key: the row was unlocked with the
    /// new key directly, so the account item still has the old one. When the row needs a third key instead, another
    /// device was faster: the server can no longer take what was sent, so that key must not serve as a new one later.
    /// It is parked, not dropped, and [`UnlockedVault::adopt_pending`] still finds it.
    pub(crate) fn settle_pending_account(&mut self) -> Result<(), VaultError> {
        let Some((sent, replaces)) = self.pending()? else { return Ok(()) };
        let current = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        let in_force = sk_id(&current);
        if in_force.as_deref() != Some(sent.sk_id.as_str()) {
            let overtaken = replaces.is_some() && replaces != in_force;
            return if overtaken { self.park_pending_account() } else { Ok(()) };
        }
        // With a newer row queued the item may already name a later key, which must not be overwritten.
        if self.store.pending_vault()?.is_some() {
            return Ok(());
        }
        self.store_with_account(current.updated_at, &current, &sent).map(drop)
    }

    /// Puts `sk`, which just opened the vault, into an account item that still names an earlier key: the device that
    /// changed it may be gone before it could tell the others.
    fn share_secret_key(&mut self, sk: &SecretKey) -> Result<(), VaultError> {
        let current = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        let waiting = self.store.pending_vault()?.is_some() || self.store.pending_account()?.is_some();
        let Some(Item { data: ItemData::AccountSecret(held), .. }) = self.get(ACCOUNT_SECRET_ID)? else { return Ok(()) };
        // Without a date nobody can tell which of the two keys is the later one.
        let earlier = (1..current.updated_at).contains(&held.vault_updated_at);
        if waiting || !earlier || held.sk_id == sk.id() || sk_id(&current).as_deref() != Some(sk.id()) {
            return Ok(());
        }
        let secret = AccountSecret { secret_key: sk.display(), sk_id: sk.id().to_owned(), ..held.clone() };
        self.store_with_account(current.updated_at, &current, &secret).map(drop)
    }

    // -----------------------------------------------------------------------------------------
    // Sent, not confirmed

    /// The account as it will be once the server confirms what this device sent last: a setup while the vault row still
    /// opens with the password alone ([`crate::account::resume_register`] finishes it), otherwise a new Secret Key.
    /// Sealed with the vault key and kept on this device only: a key that may never come into use must not reach the
    /// other devices.
    pub fn pending_account(&self) -> Result<Option<AccountSecret>, VaultError> {
        Ok(self.pending()?.map(|(secret, _)| secret))
    }

    /// [`UnlockedVault::pending_account`] and the id of the Secret Key it is to replace; a setup replaces none.
    fn pending(&self) -> Result<Option<(AccountSecret, Option<String>)>, VaultError> {
        self.store.pending_account()?.map(|sealed| self.open_local(&sealed, PENDING_ACCOUNT_AAD)).transpose()
    }

    /// On disk when this returns, even if the power fails next.
    pub(crate) fn set_pending_account(&self, secret: &AccountSecret, replaces: Option<&str>) -> Result<(), VaultError> {
        Ok(self.store.set_pending_account(&self.seal_local(&(secret, replaces), PENDING_ACCOUNT_AAD)?)?)
    }

    /// Accounts this device sent a Secret Key for and no longer waits for, in the order they were given up. No answer
    /// proves that a server does not hold one of them, so none is ever deleted.
    pub(crate) fn parked_accounts(&self) -> Result<Vec<AccountSecret>, VaultError> {
        let parked = self.store.parked_accounts()?.map(|sealed| self.open_local(&sealed, PARKED_ACCOUNTS_AAD));
        Ok(parked.transpose()?.unwrap_or_default())
    }

    /// Moves [`UnlockedVault::pending_account`] to [`UnlockedVault::parked_accounts`] in one step.
    pub(crate) fn park_pending_account(&self) -> Result<(), VaultError> {
        let Some(sent) = self.pending_account()? else { return Ok(()) };
        let mut parked = self.parked_accounts()?;
        parked.retain(|held| held.secret_key != sent.secret_key);
        parked.push(sent);
        Ok(self.store.park_pending_account(&self.seal_local(&parked, PARKED_ACCOUNTS_AAD)?)?)
    }

    /// Every account whose Secret Key this device sent without learning what became of it: the one still waited for and
    /// those given up. Setting one of them up again has to start from this vault, which holds the key.
    pub fn accounts_sent(&self) -> Result<Vec<AccountSecret>, VaultError> {
        Ok(self.pending_account()?.into_iter().chain(self.parked_accounts()?).collect())
    }

    /// Whether the Secret Key `id` is one this device made and has not confirmed: nobody has it written down.
    fn made_here(&self, id: &str) -> Result<bool, VaultError> {
        Ok(self.accounts_sent()?.iter().any(|sent| sent.sk_id == id))
    }

    /// Seals `value` with the vault key for a place on this device that never syncs.
    fn seal_local(&self, value: &impl Serialize, purpose: &[u8]) -> Result<String, VaultError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(value).map_err(VaultError::Encode)?);
        let sealed = seal(&self.key, &plaintext, &[purpose, self.vault_id.as_bytes()].concat())?;
        Ok(serde_json::to_string(&sealed).expect("bytes serialize"))
    }

    fn open_local<T: serde::de::DeserializeOwned>(&self, sealed: &str, purpose: &[u8]) -> Result<T, VaultError> {
        serde_json::from_str::<Vec<u8>>(sealed)
            .ok()
            .and_then(|sealed| open(&self.key, &sealed, &[purpose, self.vault_id.as_bytes()].concat()))
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            // Never taken for "nothing there": the key the server expects could then be replaced by another.
            .ok_or_else(|| VaultError::Integrity(IntegrityError { id: ACCOUNT_SECRET_ID.to_owned() }))
    }

    /// The id of the Secret Key a kit has to hold: the one in force, or one sent from here that the server has by now
    /// while this vault still opens with the earlier one. `None` without an account.
    pub fn kit_key_id(&self) -> Result<Option<String>, VaultError> {
        if let Some(id) = self.store.pending_vault()?.as_ref().and_then(sk_id)
            && self.made_here(&id)?
        {
            return Ok(Some(id));
        }
        Ok(self.store.vault_row()?.as_ref().and_then(sk_id))
    }

    /// Whether the user has the Emergency Kit of [`UnlockedVault::kit_key_id`], as far as this device knows. True from the
    /// start where the key was typed in or came from another device; false after a setup or a change of the key here.
    /// Kept on this device only.
    pub fn kit_saved(&self) -> Result<bool, VaultError> {
        let wanted = self.kit_key_id()?;
        Ok(wanted.is_some() && self.store.meta(META_KIT_SAVED)? == wanted)
    }

    /// Sets [`UnlockedVault::kit_saved`]. It is noted for that very Secret Key, so a later one starts out unsaved.
    /// Without an account there is nothing to note.
    pub fn set_kit_saved(&self, saved: bool) -> Result<(), VaultError> {
        let id = self.kit_key_id()?.filter(|_| saved).unwrap_or_default();
        Ok(self.store.set_meta(META_KIT_SAVED, &id)?)
    }
}

/// `secret` as a row that is later than `previous`, the one it takes the place of.
fn account_row(
    key: &[u8; KEY_LEN],
    now: i64,
    secret: &AccountSecret,
    previous: Option<&RawRow>,
) -> Result<RawRow, VaultError> {
    let updated_at = next_updated_at(now, previous.map(|r| r.updated_at));
    let plaintext = ItemData::AccountSecret(secret.clone()).encode()?;
    let aad = item_aad(ACCOUNT_SECRET_ID, KIND_ACCOUNT_SECRET, false, updated_at);
    Ok(RawRow {
        id: ACCOUNT_SECRET_ID.to_owned(),
        kind: KIND_ACCOUNT_SECRET.to_owned(),
        rev: previous.map_or(0, |r| r.rev),
        ciphertext: seal(key, &plaintext, &aad)?,
        deleted: false,
        updated_at,
        dirty: true,
    })
}

/// Whether the account item `remote` holds a later Secret Key than `local`; `None` when that does not tell them apart
/// and their dates decide. A device that has not heard of a new key may still write the old one, with a later date. A
/// deleted item loses to any key. Both rows must have passed [`super::verify_row`].
pub(crate) fn remote_account_item_wins(key: &[u8; KEY_LEN], remote: &RawRow, local: &RawRow) -> Option<bool> {
    let came_with = |row: &RawRow| match slot_from_row(key, row).state {
        SlotState::Live(Item { data: ItemData::AccountSecret(secret), .. }) => Some(secret.vault_updated_at),
        SlotState::Tombstone => Some(i64::MIN),
        _ => None,
    };
    let (remote, local) = (came_with(remote)?, came_with(local)?);
    (remote != local).then_some(remote > local)
}

/// What became of a vault row queued by sync, see [`UnlockedVault::adopt_pending`].
#[derive(Debug)]
pub enum AdoptOutcome {
    /// Nothing is queued, or its Secret Key has not reached this device yet; then it stays queued.
    NothingPending,
    /// The vault now opens with the new credentials. `new_sk` is `None` when only the password changed.
    Adopted { new_sk: Option<SecretKey> },
    /// The password changed as well. The row stays queued until this is called with the new one.
    NeedsNewPassword,
    /// The new Secret Key could not be saved, for the reason the caller gave. The row stays queued.
    KeyNotSaved(String),
}

// ---------------------------------------------------------------------------------------------
// The account item

/// The account this vault belongs to. Kept inside the vault, so every unlocked device can show the Secret Key and
/// learns of a new one.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountSecret {
    pub server_url: String,
    pub login: String,
    /// As printed by [`SecretKey::display`].
    #[serde(with = "super::secret_string")]
    pub secret_key: Zeroizing<String>,
    pub sk_id: String,
    /// `updated_at` of the vault row this key came with: of two versions of the item, the one that came with the later
    /// row holds the later key, whenever it was written.
    #[serde(default)]
    pub vault_updated_at: i64,
}

impl fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSecret")
            .field("server_url", &self.server_url)
            .field("login", &self.login)
            .field("sk_id", &self.sk_id)
            .field("vault_updated_at", &self.vault_updated_at)
            .finish_non_exhaustive()
    }
}

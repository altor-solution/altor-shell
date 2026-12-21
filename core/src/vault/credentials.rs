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
    KEY_LEN, KdfParams, SALT_LEN, UnlockedVault, Vault, VaultError, argon2id, doc_mac_matches, key_check_matches,
    next_updated_at, open_vault_row, random_bytes, seal, seal_doc, unlock_pending, unwrap_key, wrap_aad,
};
use crate::secret_key::SecretKey;
use crate::store::{Store, VaultRow};

/// [`KdfParams::kdf_version`] of a vault that opens with the password alone.
pub const KDF_PASSWORD_ONLY: u32 = 1;
/// [`KdfParams::kdf_version`] of a vault that also needs the Secret Key.
pub const KDF_WITH_SECRET_KEY: u32 = 2;

/// Id of the one [`AccountSecret`] item in a vault.
pub const ACCOUNT_SECRET_ID: &str = "account_secret";

const KEK_INFO: &[u8] = b"altor-kek-v2";
const AUTH_KEY_INFO: &[u8] = b"altor-server-auth-v1";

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
        UnlockedVault::load(store, row.vault_id, key)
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
    /// A new Secret Key sent to the server whose answer has not arrived; same form as `secret_key`.
    #[serde(default, with = "optional_secret_string")]
    pub pending_secret_key: Option<Zeroizing<String>>,
    /// The user has saved the Emergency Kit of the current Secret Key.
    #[serde(default)]
    pub kit_saved: bool,
}

impl fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSecret")
            .field("server_url", &self.server_url)
            .field("login", &self.login)
            .field("sk_id", &self.sk_id)
            .field("kit_saved", &self.kit_saved)
            .finish_non_exhaustive()
    }
}

mod optional_secret_string {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(v: &Option<Zeroizing<String>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(|v| v.as_str()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
        Ok(Option::<String>::deserialize(d)?.map(Zeroizing::new))
    }
}

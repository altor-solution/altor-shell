//! Encrypted vault of hosts, credentials and settings.
//!
//! Key hierarchy: `password --Argon2id(salt, params)--> KEK`, the KEK wraps a random 32-byte
//! vault key, and the vault key seals every item row with XChaCha20-Poly1305. Each item's AAD
//! binds all plaintext metadata the sync server can see (`id`, `kind`, `deleted`,
//! `updated_at`), so a server that edits any of them cannot produce a row that opens.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secret_key::{self, SecretKey};
use crate::settings::Settings;
use crate::store::{RawRow, Store, StoreError, VaultRow};

mod credentials;
pub use credentials::*;

/// Length of the vault key and the KEK.
pub const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const SALT_LEN: usize = 16;

/// Only accepted KDF algorithm name.
pub const KDF_ALG: &str = "argon2id";
/// Only accepted Argon2 version (0x13).
pub const KDF_VERSION: u32 = 0x13;
/// Upper memory bound in KiB (1 GiB). Argon2 itself accepts up to `u32::MAX`.
pub const KDF_MAX_M_KIB: u32 = 1_048_576;
pub const KDF_MAX_T: u32 = 10;
pub const KDF_MAX_P: u32 = 16;
pub const KDF_MIN_SALT_LEN: usize = 16;
pub const KDF_MAX_SALT_LEN: usize = 64;

const WRAP_AAD_PREFIX: &[u8] = b"altor-vault-key-v1";
const KEY_CHECK_PLAINTEXT: &[u8] = b"altor-vault-check";
const ITEM_AAD_VERSION: &[u8] = b"v1";
/// Leads and ends the authenticated encoding of the vault document. The suffix keeps it apart from item AADs, which
/// all end in `ITEM_AAD_VERSION`, so no sealed item can ever pass as a document MAC.
const DOC_AAD_PREFIX: &[u8] = b"altor-vault-doc-v2";
const DOC_AAD_SUFFIX: &[u8] = b"doc";

/// Item kind names as stored in the `kind` column.
pub const KIND_GROUP: &str = "group";
pub const KIND_HOST: &str = "host";
pub const KIND_KEY: &str = "key";
pub const KIND_FORWARD: &str = "forward";
pub const KIND_KNOWN_HOST: &str = "known_host";
pub const KIND_SETTINGS: &str = "settings";
pub const KIND_ACCOUNT_SECRET: &str = "account_secret";

// ---------------------------------------------------------------------------------------------
// Errors

/// A row whose AEAD does not open under its own metadata: tampered, swapped or forged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityError {
    pub id: String,
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vault item {} failed its integrity check", self.id)
    }
}

impl std::error::Error for IntegrityError {}

#[derive(Debug)]
pub enum VaultError {
    Store(StoreError),
    /// No vault has been created in this store yet.
    NoVault,
    /// `create` was called on a store that already holds a vault.
    AlreadyExists,
    WrongPassword,
    /// The vault belongs to an account: the password alone does not open it.
    SecretKeyRequired,
    /// The Secret Key is not the one this vault names.
    WrongSecretKey,
    /// Not possible on an account vault, whose credentials change together with the server's.
    AccountVault,
    /// The account item changes only together with the account, never by an edit.
    AccountItem,
    /// A new password with nothing in it but spaces.
    EmptyPassword,
    /// The vault row was replaced after the change was prepared; nothing was written.
    Stale,
    /// A remembered key that does not belong to this vault.
    WrongKey,
    /// KDF parameters outside the accepted bounds; Argon2 was not run.
    BadKdfParams,
    /// The vault row is internally inconsistent (key check does not match the unwrapped key).
    CorruptVaultRow,
    Integrity(IntegrityError),
    NotFound(String),
    /// The item was written by a newer client (unknown kind or shape) and is kept read-only.
    UnsupportedItem(String),
    /// Item ids must be non-empty and must not contain NUL bytes.
    InvalidId,
    /// A group cannot be moved under itself or one of its descendants.
    GroupCycle,
    Encode(serde_json::Error),
    Random(getrandom::Error),
    Crypto,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Store(e) => write!(f, "{e}"),
            VaultError::NoVault => f.write_str("no vault has been created yet"),
            VaultError::AlreadyExists => f.write_str("a vault already exists"),
            VaultError::WrongPassword => f.write_str("wrong master password"),
            VaultError::SecretKeyRequired => f.write_str("this vault needs the Secret Key of its account"),
            VaultError::WrongSecretKey => f.write_str("this Secret Key does not belong to this vault"),
            VaultError::AccountVault => f.write_str("the password of a vault with an account, or with an unfinished account setup, cannot be changed here"),
            VaultError::AccountItem => f.write_str("the account item of a vault cannot be edited"),
            VaultError::EmptyPassword => f.write_str("the new password is empty"),
            VaultError::Stale => f.write_str("the vault changed in the meantime"),
            VaultError::WrongKey => f.write_str("the remembered key does not unlock this vault"),
            VaultError::BadKdfParams => f.write_str("vault key derivation parameters are invalid"),
            VaultError::CorruptVaultRow => f.write_str("vault record is corrupt"),
            VaultError::Integrity(e) => write!(f, "{e}"),
            VaultError::NotFound(id) => write!(f, "vault item {id} not found"),
            VaultError::UnsupportedItem(id) => {
                write!(
                    f,
                    "vault item {id} was written by a newer version and is read-only"
                )
            }
            VaultError::InvalidId => f.write_str("invalid vault item id"),
            VaultError::GroupCycle => {
                f.write_str("a group cannot be moved under itself or one of its subgroups")
            }
            VaultError::Encode(e) => write!(f, "could not encode vault item: {e}"),
            VaultError::Random(e) => write!(f, "system random generator failed: {e}"),
            VaultError::Crypto => f.write_str("encryption failed"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VaultError::Store(e) => Some(e),
            VaultError::Integrity(e) => Some(e),
            VaultError::Encode(e) => Some(e),
            VaultError::Random(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StoreError> for VaultError {
    fn from(e: StoreError) -> Self {
        VaultError::Store(e)
    }
}

// ---------------------------------------------------------------------------------------------
// KDF

/// Argon2id parameters, stored as JSON `{alg, m, t, p, v}` next to the salt and always read
/// back from the row, so raising [`KdfParams::default`] never locks out an existing vault.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    pub v: u32,
    /// [`KDF_PASSWORD_ONLY`] or [`KDF_WITH_SECRET_KEY`]. This and the fields below are stored for account vaults only.
    #[serde(default = "first_version")]
    pub kdf_version: u32,
    /// Id of the Secret Key an account vault needs.
    #[serde(default)]
    pub sk_id: Option<String>,
    /// Counts the vault keys an account vault has had.
    #[serde(default = "first_version")]
    pub key_version: u32,
}

fn first_version() -> u32 {
    1
}

impl Default for KdfParams {
    /// RFC 9106 second recommended option: 64 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        KdfParams {
            alg: KDF_ALG.to_owned(),
            m: 65_536,
            t: 3,
            p: 4,
            v: KDF_VERSION,
            kdf_version: KDF_PASSWORD_ONLY,
            sk_id: None,
            key_version: first_version(),
        }
    }
}

impl KdfParams {
    /// Rejects parameters (and salt) outside the hard bounds. Must pass before Argon2 runs on
    /// any params that came from storage or the network: Argon2 caps neither memory nor time.
    pub fn check(&self, salt: &[u8]) -> Result<(), VaultError> {
        let versions_ok = match (self.kdf_version, &self.sk_id) {
            (KDF_PASSWORD_ONLY, None) => self.key_version == first_version(),
            (KDF_WITH_SECRET_KEY, Some(id)) => secret_key::is_valid_id(id),
            _ => false,
        };
        let ok = versions_ok
            && self.alg == KDF_ALG
            && self.v == KDF_VERSION
            && self.m <= KDF_MAX_M_KIB
            && (1..=KDF_MAX_T).contains(&self.t)
            && (1..=KDF_MAX_P).contains(&self.p)
            && self.m >= 8 * self.p
            && (KDF_MIN_SALT_LEN..=KDF_MAX_SALT_LEN).contains(&salt.len());
        if ok {
            Ok(())
        } else {
            Err(VaultError::BadKdfParams)
        }
    }

    /// Parses stored/received JSON params and checks them against the bounds.
    pub fn parse_checked(json: &str, salt: &[u8]) -> Result<KdfParams, VaultError> {
        let params: KdfParams = serde_json::from_str(json).map_err(|_| VaultError::BadKdfParams)?;
        params.check(salt)?;
        Ok(params)
    }

    fn to_json(&self) -> String {
        serde_json::to_string(self).expect("KdfParams serializes")
    }
}

pub(crate) fn derive_kek(
    password: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    // A password-only key under params that name a Secret Key would make a vault nothing can open.
    if params.kdf_version != KDF_PASSWORD_ONLY {
        return Err(VaultError::SecretKeyRequired);
    }
    argon2id(password, salt, params)
}

fn argon2id(
    password: &str,
    salt: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    params.check(salt)?;
    let argon_params = argon2::Params::new(params.m, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| VaultError::BadKdfParams)?;
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(password.as_bytes(), salt, kek.as_mut_slice())
        .map_err(|_| VaultError::BadKdfParams)?;
    Ok(kek)
}

// ---------------------------------------------------------------------------------------------
// AEAD

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(VaultError::Random)?;
    Ok(buf)
}

/// `nonce(24) || ciphertext||tag` with a fresh random nonce.
fn seal(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    let nonce = random_bytes::<NONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; KEY_LEN], sealed: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce = <&XNonce>::try_from(nonce).ok()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}

fn wrap_aad(vault_id: &str) -> Vec<u8> {
    [WRAP_AAD_PREFIX, vault_id.as_bytes()].concat()
}

/// `id ‖ 0x00 ‖ kind ‖ 0x00 ‖ deleted(1) ‖ 0x00 ‖ updated_at(i64 BE) ‖ "v1"`. Unambiguous
/// because `id` and `kind` never contain NUL and the remaining fields are fixed width.
fn item_aad(id: &str, kind: &str, deleted: bool, updated_at: i64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(id.len() + kind.len() + 14);
    aad.extend_from_slice(id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kind.as_bytes());
    aad.push(0);
    aad.push(u8::from(deleted));
    aad.push(0);
    aad.extend_from_slice(&updated_at.to_be_bytes());
    aad.extend_from_slice(ITEM_AAD_VERSION);
    aad
}

/// The vault document fields the MAC covers, length-prefixed so no two documents encode alike: `vault_id`, `salt`,
/// the KDF parameters (as parsed values, so the JSON key order the sync server may change does not matter),
/// `wrapped_key`, `key_check` and `updated_at`; for an account vault also its versions and Secret Key id (a
/// password-only vault encodes as it always has, or the MACs already stored would stop verifying). `None` when the
/// parameters do not parse.
fn doc_aad(row: &VaultRow) -> Option<Vec<u8>> {
    let params: KdfParams = serde_json::from_str(&row.kdf_params).ok()?;
    let mut aad = DOC_AAD_PREFIX.to_vec();
    for field in [row.vault_id.as_bytes(), &row.salt, params.alg.as_bytes(), &row.wrapped_key, &row.key_check] {
        aad.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes());
        aad.extend_from_slice(field);
    }
    for n in [params.m, params.t, params.p, params.v] {
        aad.extend_from_slice(&n.to_be_bytes());
    }
    if params.kdf_version != KDF_PASSWORD_ONLY {
        let sk_id = params.sk_id?;
        aad.extend_from_slice(&params.kdf_version.to_be_bytes());
        aad.extend_from_slice(&u32::try_from(sk_id.len()).ok()?.to_be_bytes());
        aad.extend_from_slice(sk_id.as_bytes());
        aad.extend_from_slice(&params.key_version.to_be_bytes());
    }
    aad.extend_from_slice(&row.updated_at.to_be_bytes());
    aad.extend_from_slice(DOC_AAD_SUFFIX);
    Some(aad)
}

/// The document MAC: an AEAD tag over [`doc_aad`] with an empty message, under the vault key. Only a holder of the
/// vault key can make one, so the sync server can neither forge a document nor re-date an old one.
fn seal_doc(key: &[u8; KEY_LEN], row: &VaultRow) -> Result<Vec<u8>, VaultError> {
    let aad = doc_aad(row).ok_or(VaultError::BadKdfParams)?;
    seal(key, &[], &aad)
}

fn doc_mac_matches(key: &[u8; KEY_LEN], row: &VaultRow) -> bool {
    doc_aad(row).and_then(|aad| open(key, &row.mac, &aad)).is_some_and(|plain| plain.is_empty())
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && !s.as_bytes().contains(&0)
}

fn open_row(key: &[u8; KEY_LEN], row: &RawRow) -> Result<Zeroizing<Vec<u8>>, IntegrityError> {
    let fail = || IntegrityError { id: row.id.clone() };
    if !valid_label(&row.id) || !valid_label(&row.kind) {
        return Err(fail());
    }
    let aad = item_aad(&row.id, &row.kind, row.deleted, row.updated_at);
    open(key, &row.ciphertext, &aad).ok_or_else(fail)
}

/// Checks that `row` was sealed by the holder of `key` with exactly its current metadata
/// (`id`, `kind`, `deleted`, `updated_at`). Pure: safe to call off the UI thread with a key
/// copy, e.g. on rows pulled from the sync server before applying them.
pub fn verify_row(key: &[u8; KEY_LEN], row: &RawRow) -> Result<(), IntegrityError> {
    open_row(key, row).map(|_| ())
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Per-item timestamps strictly increase even when the clock stalls or goes backwards.
fn next_updated_at(now: i64, previous: Option<i64>) -> i64 {
    match previous {
        Some(prev) => now.max(prev.saturating_add(1)),
        None => now,
    }
}

// ---------------------------------------------------------------------------------------------
// Typed items

mod secret_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub name: String,
    pub parent_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    #[default]
    Password,
    Key,
    KeyboardInteractive,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    pub label: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub group_id: Option<String>,
    pub auth: AuthMethod,
    pub key_id: Option<String>,
    #[serde(with = "secret_string")]
    pub password: Zeroizing<String>,
    pub icon: String,
    /// Operating system detected on the remote side; empty until first detected.
    pub os: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Key {
    pub label: String,
    pub kind: String,
    #[serde(with = "secret_string")]
    pub private: Zeroizing<String>,
    pub public: String,
    #[serde(with = "secret_string")]
    pub passphrase: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForwardKind {
    #[default]
    #[serde(rename = "L")]
    Local,
    #[serde(rename = "R")]
    Remote,
    #[serde(rename = "D")]
    Dynamic,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Forward {
    pub label: String,
    pub kind: ForwardKind,
    pub host_id: Option<String>,
    pub bind_addr: String,
    pub bind_port: u16,
    pub dest_host: String,
    pub dest_port: u16,
    pub auto_start: bool,
}

/// How a known-host entry got into the vault.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownHostSource {
    /// Accepted by the user on first connection.
    #[default]
    Tofu,
    Imported,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownHost {
    pub host_port: String,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    /// The host name is stored hashed (OpenSSH `|1|salt|hash` form).
    pub hashed: bool,
    pub source: KnownHostSource,
    pub algorithm: String,
    /// Unix milliseconds; 0 when unknown.
    pub added_at: i64,
}

/// Decrypted payload of one item; the variant determines the stored `kind`.
#[derive(Debug, Clone, PartialEq)]
pub enum ItemData {
    Group(Group),
    Host(Host),
    Key(Key),
    Forward(Forward),
    KnownHost(KnownHost),
    Settings(Settings),
    AccountSecret(AccountSecret),
}

impl ItemData {
    pub fn kind(&self) -> &'static str {
        match self {
            ItemData::Group(_) => KIND_GROUP,
            ItemData::Host(_) => KIND_HOST,
            ItemData::Key(_) => KIND_KEY,
            ItemData::Forward(_) => KIND_FORWARD,
            ItemData::KnownHost(_) => KIND_KNOWN_HOST,
            ItemData::Settings(_) => KIND_SETTINGS,
            ItemData::AccountSecret(_) => KIND_ACCOUNT_SECRET,
        }
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let bytes = match self {
            ItemData::Group(v) => serde_json::to_vec(v),
            ItemData::Host(v) => serde_json::to_vec(v),
            ItemData::Key(v) => serde_json::to_vec(v),
            ItemData::Forward(v) => serde_json::to_vec(v),
            ItemData::KnownHost(v) => serde_json::to_vec(v),
            ItemData::Settings(v) => serde_json::to_vec(v),
            ItemData::AccountSecret(v) => serde_json::to_vec(v),
        };
        bytes.map(Zeroizing::new).map_err(VaultError::Encode)
    }

    /// `None` for kinds or shapes this build does not understand.
    fn decode(kind: &str, bytes: &[u8]) -> Option<ItemData> {
        match kind {
            KIND_GROUP => serde_json::from_slice(bytes).ok().map(ItemData::Group),
            KIND_HOST => serde_json::from_slice(bytes).ok().map(ItemData::Host),
            KIND_KEY => serde_json::from_slice(bytes).ok().map(ItemData::Key),
            KIND_FORWARD => serde_json::from_slice(bytes).ok().map(ItemData::Forward),
            KIND_KNOWN_HOST => serde_json::from_slice(bytes).ok().map(ItemData::KnownHost),
            KIND_SETTINGS => serde_json::from_slice(bytes).ok().map(ItemData::Settings),
            KIND_ACCOUNT_SECRET => serde_json::from_slice(bytes).ok().map(ItemData::AccountSecret),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub data: ItemData,
}

impl Item {
    /// A new item with a fresh random id.
    pub fn new(data: ItemData) -> Item {
        Item {
            id: uuid::Uuid::new_v4().to_string(),
            data,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Vault

#[derive(PartialEq)]
enum SlotState {
    Live(Item),
    Tombstone,
    /// Authentic, but written by a newer client; kept byte-identical, never rewritten.
    Opaque,
    /// Fails AEAD under its own metadata.
    Corrupt,
}

pub(crate) struct Slot {
    rev: i64,
    updated_at: i64,
    state: SlotState,
}

/// Entry points that produce an [`UnlockedVault`].
pub struct Vault;

impl Vault {
    /// Creates a new vault in an empty store.
    pub fn create(
        store: Store,
        password: &str,
        params: KdfParams,
    ) -> Result<UnlockedVault, VaultError> {
        if store.vault_row()?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let salt = random_bytes::<SALT_LEN>()?;
        params.check(&salt)?;
        let vault_id = uuid::Uuid::new_v4().to_string();
        let key = Zeroizing::new(random_bytes::<KEY_LEN>()?);
        let kek = derive_kek(password, &salt, &params)?;
        let mut row = VaultRow {
            wrapped_key: seal(&kek, key.as_slice(), &wrap_aad(&vault_id))?,
            key_check: seal(&key, KEY_CHECK_PLAINTEXT, vault_id.as_bytes())?,
            vault_id,
            salt: salt.to_vec(),
            kdf_params: params.to_json(),
            updated_at: now_unix_ms(),
            mac: Vec::new(),
            dirty: true,
        };
        row.mac = seal_doc(&key, &row)?;
        store.put_vault_row(&row)?;
        UnlockedVault::load(store, row.vault_id, key)
    }

    /// Unlocks with the master password. KDF params are read from the vault row and bounds
    /// checked before Argon2 runs. A password the vault row rejects is tried on the vault row
    /// queued by sync (password changed on another device); see [`unlock_pending`].
    pub fn unlock(store: Store, password: &str) -> Result<UnlockedVault, VaultError> {
        let row = store.vault_row()?.ok_or(VaultError::NoVault)?;
        let key = match open_vault_row(&row, password) {
            Err(VaultError::WrongPassword) => unlock_pending(&store, &row, password, None)?,
            other => other?,
        };
        UnlockedVault::load(store, row.vault_id, key)
    }

    /// Unlocks with a remembered vault key. A key from another vault is rejected with
    /// [`VaultError::WrongKey`]; the caller then falls back to the password.
    pub fn unlock_with_key(store: Store, key: &[u8; KEY_LEN]) -> Result<UnlockedVault, VaultError> {
        let row = store.vault_row()?.ok_or(VaultError::NoVault)?;
        let key = Zeroizing::new(*key);
        if !key_check_matches(&key, &row) {
            return Err(VaultError::WrongKey);
        }
        if !doc_mac_matches(&key, &row) {
            return Err(VaultError::CorruptVaultRow);
        }
        UnlockedVault::load(store, row.vault_id, key)
    }
}

fn unwrap_key(kek: &[u8; KEY_LEN], row: &VaultRow) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let plain =
        open(kek, &row.wrapped_key, &wrap_aad(&row.vault_id)).ok_or(VaultError::WrongPassword)?;
    let bytes: [u8; KEY_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::CorruptVaultRow)?;
    Ok(Zeroizing::new(bytes))
}

fn key_check_matches(key: &[u8; KEY_LEN], row: &VaultRow) -> bool {
    open(key, &row.key_check, row.vault_id.as_bytes())
        .is_some_and(|p| p.as_slice() == KEY_CHECK_PLAINTEXT)
}

/// The vault key `row` wraps under `password`, once the row's MAC verifies under that key. KDF
/// params are bounds checked before Argon2 runs; nothing is written.
pub fn open_vault_row(row: &VaultRow, password: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
    let kek = derive_kek(password, &row.salt, &params)?;
    let key = unwrap_key(&kek, row)?;
    if !key_check_matches(&key, row) || !doc_mac_matches(&key, row) {
        return Err(VaultError::CorruptVaultRow);
    }
    Ok(key)
}

/// Checks a vault row received from the sync server against the vault key this device holds:
/// KDF params within bounds, a wrapped key of the right size, a key check that opens under
/// `key`, and a MAC under `key` over every field, `updated_at` included, so a forged, altered or
/// re-dated document is refused. Runs no KDF, so a hostile document costs nothing to reject.
pub fn verify_vault_row(key: &[u8; KEY_LEN], row: &VaultRow) -> Result<(), VaultError> {
    KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
    if row.wrapped_key.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
        return Err(VaultError::CorruptVaultRow);
    }
    if !key_check_matches(key, row) {
        return Err(VaultError::WrongKey);
    }
    if !doc_mac_matches(key, row) {
        return Err(VaultError::CorruptVaultRow);
    }
    Ok(())
}

/// Adopts the vault row queued by sync when `password` opens it and the key inside is this
/// vault's key: it must open the current row's key check, which only the current vault key
/// does. A queued row that opens to another key, or is malformed, is discarded; one the password
/// simply does not open, or that needs a Secret Key other than `sk`, stays queued. Promotion is
/// skipped if the local row changed meanwhile.
fn unlock_pending(
    store: &Store,
    current: &VaultRow,
    password: &str,
    sk: Option<&SecretKey>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let Some(pending) = store.pending_vault()? else {
        return Err(VaultError::WrongPassword);
    };
    // Sync queued the row only after its MAC verified, but that cannot be checked again before the
    // password yields the key. So Argon2 never runs at a higher cost than this vault's own row asks:
    // a queue altered on disk cannot make every mistyped password expensive. A password change
    // keeps the params, so a genuine row always passes; one that asks for more is dropped untried.
    let local = KdfParams::parse_checked(&current.kdf_params, &current.salt)?;
    if let Ok(queued) = KdfParams::parse_checked(&pending.kdf_params, &pending.salt)
        && (queued.m > local.m || queued.t > local.t || queued.p > local.p)
    {
        store.discard_pending_vault()?;
        return Err(VaultError::WrongPassword);
    }
    // An unfinished account setup is completed with the password the server was given, so this row has to stay.
    if local.kdf_version == KDF_PASSWORD_ONLY && store.pending_account()?.is_some() {
        return Err(VaultError::WrongPassword);
    }
    let opened = match sk {
        Some(sk) => open_vault_row_v2(&pending, password, sk),
        None => open_vault_row(&pending, password),
    };
    let key = match opened {
        Ok(key) => key,
        Err(VaultError::WrongPassword | VaultError::WrongSecretKey | VaultError::SecretKeyRequired) => {
            return Err(VaultError::WrongPassword);
        }
        Err(VaultError::Store(e)) => return Err(VaultError::Store(e)),
        Err(_) => {
            store.discard_pending_vault()?;
            return Err(VaultError::WrongPassword);
        }
    };
    if pending.vault_id != current.vault_id || !key_check_matches(&key, current) {
        store.discard_pending_vault()?;
        return Err(VaultError::WrongPassword);
    }
    if !store.promote_pending_vault(&pending, current.updated_at)? {
        return Err(VaultError::WrongPassword);
    }
    Ok(key)
}

/// What `delete_group` re-parented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteGroupOutcome {
    pub moved_hosts: usize,
    pub moved_groups: usize,
}

/// An open vault: the vault key plus every item decrypted in memory. Dropping it zeroizes the
/// key and secret fields.
pub struct UnlockedVault {
    pub(crate) store: Store,
    vault_id: String,
    key: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) slots: BTreeMap<String, Slot>,
    now_ms: fn() -> i64,
    on_change: Option<ChangeListener>,
    /// Another number after every change, never used twice in this process, by any vault: equal means nothing changed.
    pub(crate) version: u64,
}

fn next_version() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::Relaxed) + 1
}

/// Called after every local write, e.g. to wake the sync engine.
pub type ChangeListener = Box<dyn Fn() + Send + Sync>;

/// Decrypts one stored row into its in-memory slot.
fn slot_from_row(key: &[u8; KEY_LEN], row: &RawRow) -> Slot {
    let state = match open_row(key, row) {
        Err(_) => SlotState::Corrupt,
        Ok(_) if row.deleted => SlotState::Tombstone,
        Ok(plain) => match ItemData::decode(&row.kind, &plain) {
            Some(data) => SlotState::Live(Item {
                id: row.id.clone(),
                data,
            }),
            None => SlotState::Opaque,
        },
    };
    Slot {
        rev: row.rev,
        updated_at: row.updated_at,
        state,
    }
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl UnlockedVault {
    fn load(
        store: Store,
        vault_id: String,
        key: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<UnlockedVault, VaultError> {
        let mut slots = BTreeMap::new();
        for row in store.rows()? {
            let slot = slot_from_row(&key, &row);
            slots.insert(row.id, slot);
        }
        Ok(UnlockedVault {
            store,
            vault_id,
            key,
            slots,
            now_ms: now_unix_ms,
            on_change: None,
            version: next_version(),
        })
    }

    /// Re-reads the given items from the store after sync changed them; only those rows are
    /// decrypted again.
    pub fn reload(&mut self, ids: &[String]) -> Result<(), VaultError> {
        for id in ids {
            self.version = next_version();
            match self.store.row(id)? {
                Some(row) => {
                    let slot = slot_from_row(&self.key, &row);
                    self.slots.insert(row.id, slot);
                }
                None => {
                    self.slots.remove(id);
                }
            }
        }
        Ok(())
    }

    /// The items whose stored row, of all `rows`, is not the one this vault holds: sync and other programs write to the
    /// database without telling it. A push alone makes no difference.
    pub(crate) fn outdated(&self, rows: &[RawRow]) -> Vec<String> {
        let held = |row: &RawRow| {
            let slot = self.slots.get(&row.id).filter(|slot| slot.updated_at == row.updated_at);
            slot.is_some_and(|slot| slot.state == slot_from_row(&self.key, row).state)
        };
        rows.iter().filter(|row| !held(row)).map(|row| row.id.clone()).collect()
    }

    /// Re-reads the items whose stored row is not the one this vault holds, and returns their ids. Whoever applied rows
    /// may have been cut off before it could name them; [`Store::remote_changes`] tells when there is reason to look.
    pub fn reload_outdated(&mut self) -> Result<Vec<String>, VaultError> {
        let ids = self.outdated(&self.store.rows()?);
        self.reload(&ids)?;
        Ok(ids)
    }

    /// Registers the callback run after every local write (`None` removes it).
    pub fn set_change_listener(&mut self, listener: Option<ChangeListener>) {
        self.on_change = listener;
    }

    fn changed(&self) {
        if let Some(listener) = &self.on_change {
            listener();
        }
    }

    /// Replaces the clock that stamps `updated_at` on new writes (Unix milliseconds). Only for
    /// deterministic tests; the app always uses the system clock.
    #[doc(hidden)]
    pub fn set_clock(&mut self, now: fn() -> i64) {
        self.now_ms = now;
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// A copy of the vault key, for "remember on this device".
    pub fn export_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.key.clone()
    }

    /// Live, readable items ordered by id. Tombstones, unreadable and newer-client rows are
    /// left out.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.slots.values().filter_map(|s| match &s.state {
            SlotState::Live(item) => Some(item),
            _ => None,
        })
    }

    /// `Ok(None)` when missing or deleted; an error when the row cannot be trusted or read.
    pub fn get(&self, id: &str) -> Result<Option<&Item>, VaultError> {
        match self.slots.get(id).map(|s| &s.state) {
            None | Some(SlotState::Tombstone) => Ok(None),
            Some(SlotState::Live(item)) => Ok(Some(item)),
            Some(SlotState::Opaque) => Err(VaultError::UnsupportedItem(id.to_owned())),
            Some(SlotState::Corrupt) => {
                Err(VaultError::Integrity(IntegrityError { id: id.to_owned() }))
            }
        }
    }

    /// Rows this build cannot interpret or trust are never overwritten.
    fn writable_previous(&self, id: &str) -> Result<Option<(i64, i64)>, VaultError> {
        if id == ACCOUNT_SECRET_ID {
            return Err(VaultError::AccountItem);
        }
        match self.slots.get(id) {
            None => Ok(None),
            Some(slot) => match slot.state {
                SlotState::Live(_) | SlotState::Tombstone => Ok(Some((slot.rev, slot.updated_at))),
                SlotState::Opaque => Err(VaultError::UnsupportedItem(id.to_owned())),
                SlotState::Corrupt => {
                    Err(VaultError::Integrity(IntegrityError { id: id.to_owned() }))
                }
            },
        }
    }

    fn write_row(
        &mut self,
        id: &str,
        kind: &str,
        plaintext: &[u8],
        deleted: bool,
        previous: Option<(i64, i64)>,
    ) -> Result<(i64, i64), VaultError> {
        let updated_at = next_updated_at((self.now_ms)(), previous.map(|(_, at)| at));
        // The server revision to build on is the stored one: sync records each push there, after this vault read
        // the row, so the in-memory copy lags behind it.
        let rev = match self.store.row(id)? {
            Some(stored) => stored.rev,
            None => previous.map_or(0, |(rev, _)| rev),
        };
        let aad = item_aad(id, kind, deleted, updated_at);
        let row = RawRow {
            id: id.to_owned(),
            kind: kind.to_owned(),
            rev,
            ciphertext: seal(&self.key, plaintext, &aad)?,
            deleted,
            updated_at,
            dirty: true,
        };
        self.store.put_row(&row)?;
        self.version = next_version();
        self.changed();
        Ok((rev, updated_at))
    }

    /// Inserts or replaces an item and marks it dirty for sync.
    pub fn put(&mut self, item: Item) -> Result<(), VaultError> {
        if !valid_label(&item.id) {
            return Err(VaultError::InvalidId);
        }
        let previous = self.writable_previous(&item.id)?;
        let plaintext = item.data.encode()?;
        let (rev, updated_at) =
            self.write_row(&item.id, item.data.kind(), &plaintext, false, previous)?;
        self.slots.insert(
            item.id.clone(),
            Slot {
                rev,
                updated_at,
                state: SlotState::Live(item),
            },
        );
        Ok(())
    }

    /// Replaces a live item with an authenticated tombstone (encrypted empty payload) and marks
    /// it dirty so the deletion syncs.
    pub fn delete(&mut self, id: &str) -> Result<(), VaultError> {
        let kind = match self.get(id)? {
            Some(item) => item.data.kind(),
            None => return Err(VaultError::NotFound(id.to_owned())),
        };
        let previous = self.writable_previous(id)?;
        let (rev, updated_at) = self.write_row(id, kind, &[], true, previous)?;
        self.slots.insert(
            id.to_owned(),
            Slot {
                rev,
                updated_at,
                state: SlotState::Tombstone,
            },
        );
        Ok(())
    }

    /// Deletes `deletes` and writes `puts` as one change: all of it is stored, or nothing is. The change listener runs
    /// once, after the commit. Refused as a whole when one of the rows is unreadable, or a deleted item is not live.
    pub fn apply_batch(&mut self, deletes: &[String], puts: Vec<Item>) -> Result<(), VaultError> {
        self.write_batch(deletes, puts, |vault, rows| Ok(vault.store.put_rows(rows)?))
    }

    /// [`UnlockedVault::apply_batch`] with `store` writing the rows.
    pub(crate) fn write_batch<E: From<VaultError>>(
        &mut self,
        deletes: &[String],
        puts: Vec<Item>,
        store: impl FnOnce(&UnlockedVault, &[RawRow]) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut rows = Vec::with_capacity(deletes.len() + puts.len());
        for id in deletes {
            let kind = self.get(id)?.ok_or_else(|| VaultError::NotFound(id.clone()))?.data.kind();
            rows.push(self.batch_row(id, kind, &[], true)?);
        }
        for item in &puts {
            if !valid_label(&item.id) {
                return Err(VaultError::InvalidId.into());
            }
            rows.push(self.batch_row(&item.id, item.data.kind(), &item.data.encode()?, false)?);
        }
        if rows.is_empty() {
            return Ok(());
        }
        store(self, &rows)?;
        self.version = next_version();
        let states = deletes.iter().map(|_| SlotState::Tombstone).chain(puts.into_iter().map(SlotState::Live));
        for (row, state) in rows.into_iter().zip(states) {
            self.slots.insert(row.id, Slot { rev: row.rev, updated_at: row.updated_at, state });
        }
        self.changed();
        Ok(())
    }

    /// The row `write_row` would store, sealed but not written.
    fn batch_row(&self, id: &str, kind: &str, plaintext: &[u8], deleted: bool) -> Result<RawRow, VaultError> {
        let previous = self.writable_previous(id)?;
        let updated_at = next_updated_at((self.now_ms)(), previous.map(|(_, at)| at));
        let rev = match self.store.row(id)? {
            Some(stored) => stored.rev,
            None => previous.map_or(0, |(rev, _)| rev),
        };
        let ciphertext = seal(&self.key, plaintext, &item_aad(id, kind, deleted, updated_at))?;
        Ok(RawRow { id: id.to_owned(), kind: kind.to_owned(), rev, ciphertext, deleted, updated_at, dirty: true })
    }

    fn group_data(&self, id: &str) -> Result<&Group, VaultError> {
        match self.get(id)? {
            Some(Item {
                data: ItemData::Group(g),
                ..
            }) => Ok(g),
            _ => Err(VaultError::NotFound(id.to_owned())),
        }
    }

    /// Ids of the hosts and direct subgroups of a group.
    fn group_member_ids(&self, id: &str) -> (Vec<String>, Vec<String>) {
        let mut hosts = Vec::new();
        let mut groups = Vec::new();
        for item in self.items() {
            match &item.data {
                ItemData::Host(h) if h.group_id.as_deref() == Some(id) => {
                    hosts.push(item.id.clone())
                }
                ItemData::Group(g) if g.parent_id.as_deref() == Some(id) => {
                    groups.push(item.id.clone())
                }
                _ => {}
            }
        }
        (hosts, groups)
    }

    /// `(hosts, direct subgroups)` that deleting the group would move to its parent.
    pub fn count_group_members(&self, id: &str) -> (usize, usize) {
        let (hosts, groups) = self.group_member_ids(id);
        (hosts.len(), groups.len())
    }

    /// Moves a group under `new_parent` (`None` = root). Rejected when `new_parent` is the group
    /// itself or one of its descendants; nothing is written in that case.
    pub fn move_group(&mut self, id: &str, new_parent: Option<&str>) -> Result<(), VaultError> {
        let mut group = self.group_data(id)?.clone();
        if group.parent_id.as_deref() == new_parent {
            return Ok(());
        }
        let mut cursor = new_parent.map(str::to_owned);
        let mut hops = 0usize;
        while let Some(current) = cursor {
            if current == id {
                return Err(VaultError::GroupCycle);
            }
            hops += 1;
            if hops > self.slots.len() {
                // A loop already above the target (synced data); refuse rather than spin.
                return Err(VaultError::GroupCycle);
            }
            cursor = self.group_data(&current)?.parent_id.clone();
        }
        group.parent_id = new_parent.map(str::to_owned);
        self.put(Item {
            id: id.to_owned(),
            data: ItemData::Group(group),
        })
    }

    /// Deletes a group: its hosts and direct subgroups move to the group's parent (root when it
    /// has none), then the group becomes a tombstone. Moved items are written before the
    /// tombstone, so an interrupted run leaves the group alive and can simply be repeated.
    pub fn delete_group(&mut self, id: &str) -> Result<DeleteGroupOutcome, VaultError> {
        let parent = self.group_data(id)?.parent_id.clone();
        let (host_ids, group_ids) = self.group_member_ids(id);
        for host_id in &host_ids {
            if let Some(Item {
                data: ItemData::Host(h),
                ..
            }) = self.get(host_id)?
            {
                let mut h = h.clone();
                h.group_id = parent.clone();
                self.put(Item {
                    id: host_id.clone(),
                    data: ItemData::Host(h),
                })?;
            }
        }
        for group_id in &group_ids {
            let mut g = self.group_data(group_id)?.clone();
            g.parent_id = parent.clone();
            self.put(Item {
                id: group_id.clone(),
                data: ItemData::Group(g),
            })?;
        }
        self.delete(id)?;
        Ok(DeleteGroupOutcome {
            moved_hosts: host_ids.len(),
            moved_groups: group_ids.len(),
        })
    }

    /// Stores the detected OS on a host. Writes (and marks the host dirty) only when it differs
    /// from the stored value; returns whether a write happened.
    pub fn set_host_os(&mut self, host_id: &str, os: &str) -> Result<bool, VaultError> {
        let mut host = match self.get(host_id)? {
            Some(Item {
                data: ItemData::Host(h),
                ..
            }) => h.clone(),
            _ => return Err(VaultError::NotFound(host_id.to_owned())),
        };
        if host.os == os {
            return Ok(false);
        }
        host.os = os.to_owned();
        self.put(Item {
            id: host_id.to_owned(),
            data: ItemData::Host(host),
        })?;
        Ok(true)
    }

    /// Re-wraps the vault key under a new password (new salt, same KDF params). Item rows are
    /// untouched; only the vault row changes and is marked dirty. Refused while an account setup is unfinished: the
    /// server may already hold the vault under the old password, and finishing the setup needs that one.
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<(), VaultError> {
        let row = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
        if params.kdf_version != KDF_PASSWORD_ONLY {
            return Err(VaultError::AccountVault);
        }
        if !matches!(self.pending_account(), Ok(None)) {
            return Err(VaultError::AccountVault);
        }
        let old_kek = derive_kek(old, &row.salt, &params)?;
        let current = unwrap_key(&old_kek, &row)?;
        if *current != *self.key {
            return Err(VaultError::WrongPassword);
        }
        let salt = random_bytes::<SALT_LEN>()?;
        let new_kek = derive_kek(new, &salt, &params)?;
        let mut updated = VaultRow {
            wrapped_key: seal(&new_kek, self.key.as_slice(), &wrap_aad(&row.vault_id))?,
            salt: salt.to_vec(),
            updated_at: next_updated_at((self.now_ms)(), Some(row.updated_at)),
            dirty: true,
            ..row
        };
        updated.mac = seal_doc(&self.key, &updated)?;
        self.store.put_vault_row(&updated)?;
        self.changed();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tempfile::TempDir;

    use super::*;

    impl KdfParams {
        /// Cheap Argon2id params so tests stay fast; production code uses `default()`.
        fn reduced_for_tests() -> KdfParams {
            KdfParams {
                m: 64,
                t: 1,
                p: 1,
                ..KdfParams::default()
            }
        }
    }

    const PW: &str = "correct horse battery staple";

    struct Db {
        _dir: TempDir,
        path: std::path::PathBuf,
    }

    impl Db {
        fn new() -> Db {
            let dir = TempDir::new().unwrap();
            let path = crate::store::db_path(dir.path());
            Db { _dir: dir, path }
        }

        fn store(&self) -> Store {
            Store::open(&self.path).unwrap()
        }

        fn snapshot(&self) -> (Option<VaultRow>, Vec<RawRow>) {
            let s = self.store();
            (s.vault_row().unwrap(), s.rows().unwrap())
        }

        fn tamper(&self, id: &str, f: impl FnOnce(&mut RawRow)) {
            let s = self.store();
            let mut row = s.row(id).unwrap().unwrap();
            f(&mut row);
            s.put_row(&row).unwrap();
        }
    }

    fn new_vault(db: &Db) -> UnlockedVault {
        Vault::create(db.store(), PW, KdfParams::reduced_for_tests()).unwrap()
    }

    fn host(label: &str) -> Item {
        Item::new(ItemData::Host(Host {
            label: label.into(),
            address: format!("{label}.example.com"),
            port: 22,
            user: "root".into(),
            auth: AuthMethod::Password,
            password: Zeroizing::new("s3cret".into()),
            ..Host::default()
        }))
    }

    fn sample_items() -> Vec<Item> {
        let group = Item::new(ItemData::Group(Group {
            name: "prod".into(),
            parent_id: None,
        }));
        let key = Item::new(ItemData::Key(Key {
            label: "deploy".into(),
            kind: "ed25519".into(),
            private: Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY-----".into()),
            public: "ssh-ed25519 AAAA".into(),
            passphrase: Zeroizing::new("pp".into()),
        }));
        let mut h = host("web");
        if let ItemData::Host(data) = &mut h.data {
            data.group_id = Some(group.id.clone());
            data.auth = AuthMethod::Key;
            data.key_id = Some(key.id.clone());
        }
        let fwd = Item::new(ItemData::Forward(Forward {
            label: "db tunnel".into(),
            kind: ForwardKind::Local,
            host_id: Some(h.id.clone()),
            bind_addr: "127.0.0.1".into(),
            bind_port: 5432,
            dest_host: "db.internal".into(),
            dest_port: 5432,
            auto_start: true,
        }));
        let known = Item::new(ItemData::KnownHost(KnownHost {
            host_port: "web.example.com:22".into(),
            key_type: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc".into(),
            public_key: "AAAA".into(),
            hashed: true,
            source: KnownHostSource::Imported,
            algorithm: "ssh-ed25519".into(),
            added_at: 1_700_000_000_000,
        }));
        let settings = Item::new(ItemData::Settings(Settings::default()));
        vec![group, key, h, fwd, known, settings]
    }

    fn is_integrity(r: Result<Option<&Item>, VaultError>) -> bool {
        matches!(r, Err(VaultError::Integrity(_)))
    }

    #[test]
    fn correct_password_unlocks_and_every_item_reads_back_equal() {
        let db = Db::new();
        let items = sample_items();
        {
            let mut v = new_vault(&db);
            for item in &items {
                v.put(item.clone()).unwrap();
            }
        }
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert_eq!(v.items().count(), items.len());
        for item in &items {
            assert_eq!(v.get(&item.id).unwrap(), Some(item));
        }
    }

    #[test]
    fn wrong_password_is_rejected_and_database_is_unchanged() {
        let db = Db::new();
        new_vault(&db).put(host("a")).unwrap();
        let before = db.snapshot();
        let err = Vault::unlock(db.store(), "not the password").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
        assert_eq!(db.snapshot(), before);
    }

    #[test]
    fn flipped_ciphertext_byte_fails_only_that_item() {
        let db = Db::new();
        let (a, b) = (host("a"), host("b"));
        {
            let mut v = new_vault(&db);
            v.put(a.clone()).unwrap();
            v.put(b.clone()).unwrap();
        }
        db.tamper(&a.id, |r| *r.ciphertext.last_mut().unwrap() ^= 0x01);
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert!(is_integrity(v.get(&a.id)));
        assert_eq!(v.get(&b.id).unwrap(), Some(&b));
        let key = v.export_key();
        assert!(verify_row(&key, &db.store().row(&a.id).unwrap().unwrap()).is_err());
    }

    #[test]
    fn ciphertext_copied_into_another_row_is_rejected() {
        let db = Db::new();
        let (a, b) = (host("a"), host("b"));
        {
            let mut v = new_vault(&db);
            v.put(a.clone()).unwrap();
            v.put(b.clone()).unwrap();
        }
        let a_row = db.store().row(&a.id).unwrap().unwrap();
        db.tamper(&b.id, |r| {
            r.ciphertext = a_row.ciphertext.clone();
            r.updated_at = a_row.updated_at;
        });
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert!(is_integrity(v.get(&b.id)));
        assert_eq!(v.get(&a.id).unwrap(), Some(&a));
    }

    #[test]
    fn changed_kind_is_rejected() {
        let db = Db::new();
        let a = host("a");
        new_vault(&db).put(a.clone()).unwrap();
        db.tamper(&a.id, |r| r.kind = KIND_KEY.into());
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert!(is_integrity(v.get(&a.id)));
    }

    #[test]
    fn change_password_rewraps_only_the_vault_row() {
        let db = Db::new();
        let items = sample_items();
        {
            let mut v = new_vault(&db);
            for item in &items {
                v.put(item.clone()).unwrap();
            }
        }
        // Simulate a completed sync push: nothing pending.
        let store = db.store();
        for row in store.rows().unwrap() {
            assert!(store.clear_item_dirty(&row.id, row.updated_at, 7).unwrap());
        }
        let vrow = store.vault_row().unwrap().unwrap();
        assert!(store.clear_vault_dirty(vrow.updated_at).unwrap());
        let items_before = store.rows().unwrap();

        let mut v = Vault::unlock(db.store(), PW).unwrap();
        let err = v.change_password("wrong old", "new pw").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
        v.change_password(PW, "new pw").unwrap();
        drop(v);

        assert!(store.dirty_rows().unwrap().is_empty());
        assert_eq!(store.rows().unwrap(), items_before);
        assert!(store.vault_row().unwrap().unwrap().dirty);
        let err = Vault::unlock(db.store(), PW).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
        let v = Vault::unlock(db.store(), "new pw").unwrap();
        for item in &items {
            assert_eq!(v.get(&item.id).unwrap(), Some(item));
        }
    }

    #[test]
    fn deleted_item_stays_hidden_after_reopen_and_row_remains_as_tombstone() {
        let db = Db::new();
        let (a, b) = (host("a"), host("b"));
        {
            let mut v = new_vault(&db);
            v.put(a.clone()).unwrap();
            v.put(b.clone()).unwrap();
            v.delete(&a.id).unwrap();
            assert!(matches!(v.delete(&a.id), Err(VaultError::NotFound(_))));
        }
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert_eq!(v.items().collect::<Vec<_>>(), vec![&b]);
        assert_eq!(v.get(&a.id).unwrap(), None);
        let row = db.store().row(&a.id).unwrap().unwrap();
        assert!(row.deleted && row.dirty);
        assert!(!row.ciphertext.is_empty());
        verify_row(&v.export_key(), &row).unwrap();
    }

    #[test]
    fn vault_reopens_with_the_params_it_was_created_with() {
        let db = Db::new();
        let created_with = KdfParams {
            m: 128,
            t: 2,
            p: 2,
            ..KdfParams::reduced_for_tests()
        };
        assert_ne!(created_with, KdfParams::default());
        let a = host("a");
        Vault::create(db.store(), PW, created_with.clone())
            .unwrap()
            .put(a.clone())
            .unwrap();

        let mut v = Vault::unlock(db.store(), PW).unwrap();
        assert_eq!(v.get(&a.id).unwrap(), Some(&a));
        v.change_password(PW, "next").unwrap();
        let row = db.store().vault_row().unwrap().unwrap();
        let stored: KdfParams = serde_json::from_str(&row.kdf_params).unwrap();
        assert_eq!(stored, created_with);
        Vault::unlock(db.store(), "next").unwrap();
    }

    #[test]
    fn remembered_key_unlocks_only_its_own_vault() {
        let (db_a, db_b) = (Db::new(), Db::new());
        let a = host("a");
        let key_a = {
            let mut v = new_vault(&db_a);
            v.put(a.clone()).unwrap();
            v.export_key()
        };
        let key_b = new_vault(&db_b).export_key();

        let v = Vault::unlock_with_key(db_a.store(), &key_a).unwrap();
        assert_eq!(v.get(&a.id).unwrap(), Some(&a));
        let err = Vault::unlock_with_key(db_a.store(), &key_b).unwrap_err();
        assert!(matches!(err, VaultError::WrongKey), "{err:?}");
        // Password fallback still works.
        Vault::unlock(db_a.store(), PW).unwrap();
    }

    #[test]
    fn unknown_kind_row_survives_edits_and_reopen_byte_identical() {
        let db = Db::new();
        let a = host("a");
        let opaque = {
            let mut v = new_vault(&db);
            v.put(a.clone()).unwrap();
            let id = "from-newer-client".to_owned();
            let row = RawRow {
                ciphertext: seal(
                    &v.export_key(),
                    br#"{"body":"echo hi"}"#,
                    &item_aad(&id, "snippet", false, 42),
                )
                .unwrap(),
                id,
                kind: "snippet".into(),
                rev: 3,
                deleted: false,
                updated_at: 42,
                dirty: false,
            };
            db.store().put_row(&row).unwrap();
            row
        };

        let mut v = Vault::unlock(db.store(), PW).unwrap();
        assert!(matches!(
            v.get(&opaque.id),
            Err(VaultError::UnsupportedItem(_))
        ));
        assert_eq!(v.items().count(), 1);
        let overwrite = Item {
            id: opaque.id.clone(),
            data: ItemData::Group(Group::default()),
        };
        assert!(matches!(
            v.put(overwrite),
            Err(VaultError::UnsupportedItem(_))
        ));
        assert!(matches!(
            v.delete(&opaque.id),
            Err(VaultError::UnsupportedItem(_))
        ));
        v.put(host("b")).unwrap();
        v.delete(&a.id).unwrap();
        v.change_password(PW, "pw2").unwrap();
        drop(v);

        let v = Vault::unlock(db.store(), "pw2").unwrap();
        assert!(v.get(&opaque.id).is_err());
        assert_eq!(db.store().row(&opaque.id).unwrap().unwrap(), opaque);
    }

    #[test]
    fn forged_or_emptied_tombstones_are_rejected_and_the_item_stays() {
        let db = Db::new();
        let (a, b) = (host("a"), host("b"));
        let mut v = new_vault(&db);
        v.put(a.clone()).unwrap();
        v.put(b.clone()).unwrap();
        v.delete(&b.id).unwrap();
        let key = v.export_key();

        // A server flips a live row to deleted without the key.
        let mut forged = db.store().row(&a.id).unwrap().unwrap();
        forged.deleted = true;
        assert!(verify_row(&key, &forged).is_err());
        // A server strips a real tombstone's ciphertext.
        let mut emptied = db.store().row(&b.id).unwrap().unwrap();
        verify_row(&key, &emptied).unwrap();
        emptied.ciphertext.clear();
        assert!(verify_row(&key, &emptied).is_err());
        // Rejected rows are not applied, so the live item is still there.
        assert_eq!(v.get(&a.id).unwrap(), Some(&a));
        drop(v);

        // Even written straight to disk, a forged tombstone does not read as a deletion.
        db.store().put_row(&forged).unwrap();
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert!(is_integrity(v.get(&a.id)));
        assert!(db.store().row(&a.id).unwrap().is_some());
    }

    #[test]
    fn changed_updated_at_is_rejected() {
        let db = Db::new();
        let a = host("a");
        let key = {
            let mut v = new_vault(&db);
            v.put(a.clone()).unwrap();
            v.export_key()
        };
        db.tamper(&a.id, |r| r.updated_at += 60_000);
        assert!(verify_row(&key, &db.store().row(&a.id).unwrap().unwrap()).is_err());
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert!(is_integrity(v.get(&a.id)));
    }

    #[test]
    fn updated_at_strictly_increases_within_a_millisecond_and_after_clock_goes_back() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let a = host("a");
        let stamp = |db: &Db| db.store().row(&a.id).unwrap().unwrap().updated_at;

        v.set_clock(|| 1_000_000);
        v.put(a.clone()).unwrap();
        let first = stamp(&db);
        v.put(a.clone()).unwrap();
        let second = stamp(&db);
        assert!(second > first, "{second} <= {first}");

        v.set_clock(|| 5);
        v.put(a.clone()).unwrap();
        let third = stamp(&db);
        assert!(third > second, "{third} <= {second}");
        v.delete(&a.id).unwrap();
        let fourth = stamp(&db);
        assert!(fourth > third, "{fourth} <= {third}");

        verify_row(&v.export_key(), &db.store().row(&a.id).unwrap().unwrap()).unwrap();
    }

    #[test]
    fn out_of_bounds_kdf_params_are_rejected_before_argon2_runs() {
        let db = Db::new();
        drop(new_vault(&db));
        let good = db.store().vault_row().unwrap().unwrap();
        let prod = KdfParams::default();
        let cases: Vec<(KdfParams, Vec<u8>)> = vec![
            (
                KdfParams {
                    m: u32::MAX,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    t: 11,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    t: 0,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    p: 17,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    p: 0,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    alg: "argon2i".into(),
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (
                KdfParams {
                    v: 0x10,
                    ..prod.clone()
                },
                good.salt.clone(),
            ),
            (prod.clone(), vec![7u8; 8]),
            (prod.clone(), vec![7u8; 65]),
        ];
        for (params, salt) in cases {
            db.store()
                .put_vault_row(&VaultRow {
                    kdf_params: params.to_json(),
                    salt: salt.clone(),
                    ..good.clone()
                })
                .unwrap();
            let started = Instant::now();
            let err = Vault::unlock(db.store(), PW).unwrap_err();
            assert!(
                matches!(err, VaultError::BadKdfParams),
                "{params:?}: {err:?}"
            );
            assert!(started.elapsed() < Duration::from_millis(500), "{params:?}");
        }

        // Unparseable params (e.g. from a hostile server doc) are rejected the same way.
        let salt = [0u8; 16];
        assert!(matches!(
            KdfParams::parse_checked(r#"{"alg":"argon2id","m":1e12}"#, &salt),
            Err(VaultError::BadKdfParams)
        ));
        // Creating a vault with out-of-bounds params is refused too.
        let fresh = Db::new();
        let err = Vault::create(fresh.store(), PW, KdfParams { t: 11, ..prod }).unwrap_err();
        assert!(matches!(err, VaultError::BadKdfParams), "{err:?}");
        assert!(fresh.store().vault_row().unwrap().is_none());
    }

    fn group(name: &str, parent: Option<&str>) -> Item {
        Item::new(ItemData::Group(Group {
            name: name.into(),
            parent_id: parent.map(str::to_owned),
        }))
    }

    fn host_in(label: &str, group_id: Option<&str>) -> Item {
        let mut h = host(label);
        if let ItemData::Host(d) = &mut h.data {
            d.group_id = group_id.map(str::to_owned);
        }
        h
    }

    fn clear_all_dirty(db: &Db) {
        let s = db.store();
        for r in s.dirty_rows().unwrap() {
            s.clear_item_dirty(&r.id, r.updated_at, r.rev).unwrap();
        }
    }

    fn dirty_ids(db: &Db) -> Vec<String> {
        let mut ids: Vec<String> = db
            .store()
            .dirty_rows()
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        ids.sort();
        ids
    }

    fn host_group(v: &UnlockedVault, id: &str) -> Option<String> {
        match &v.get(id).unwrap().unwrap().data {
            ItemData::Host(h) => h.group_id.clone(),
            _ => panic!("not a host"),
        }
    }

    fn group_parent(v: &UnlockedVault, id: &str) -> Option<String> {
        match &v.get(id).unwrap().unwrap().data {
            ItemData::Group(g) => g.parent_id.clone(),
            _ => panic!("not a group"),
        }
    }

    #[test]
    fn deleting_a_group_moves_hosts_and_subgroups_to_its_parent() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let top = group("top", None);
        let mid = group("mid", Some(&top.id));
        let sub = group("sub", Some(&mid.id));
        let h1 = host_in("a", Some(&mid.id));
        let h2 = host_in("b", Some(&mid.id));
        let bystander = host_in("c", Some(&top.id));
        for i in [&top, &mid, &sub, &h1, &h2, &bystander] {
            v.put(i.clone()).unwrap();
        }
        clear_all_dirty(&db);
        assert_eq!(v.count_group_members(&mid.id), (2, 1));

        let out = v.delete_group(&mid.id).unwrap();
        assert_eq!((out.moved_hosts, out.moved_groups), (2, 1));
        assert_eq!(host_group(&v, &h1.id), Some(top.id.clone()));
        assert_eq!(host_group(&v, &h2.id), Some(top.id.clone()));
        assert_eq!(group_parent(&v, &sub.id), Some(top.id.clone()));
        assert_eq!(host_group(&v, &bystander.id), Some(top.id.clone()));
        assert_eq!(v.get(&mid.id).unwrap(), None);
        assert!(db.store().row(&mid.id).unwrap().unwrap().deleted);
        let mut expected = vec![h1.id.clone(), h2.id.clone(), sub.id.clone(), mid.id.clone()];
        expected.sort();
        assert_eq!(dirty_ids(&db), expected);

        drop(v);
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert_eq!(host_group(&v, &h1.id), Some(top.id));
    }

    #[test]
    fn deleting_a_root_group_moves_members_to_root() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let g = group("g", None);
        let h = host_in("a", Some(&g.id));
        v.put(g.clone()).unwrap();
        v.put(h.clone()).unwrap();
        v.delete_group(&g.id).unwrap();
        assert_eq!(host_group(&v, &h.id), None);
        assert!(v.get(&h.id).unwrap().is_some());
    }

    #[test]
    fn moving_a_group_under_itself_or_a_descendant_is_rejected() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let a = group("a", None);
        let b = group("b", Some(&a.id));
        let c = group("c", Some(&b.id));
        for i in [&a, &b, &c] {
            v.put(i.clone()).unwrap();
        }
        clear_all_dirty(&db);
        let before = db.snapshot();

        assert!(matches!(
            v.move_group(&a.id, Some(&a.id)),
            Err(VaultError::GroupCycle)
        ));
        assert!(matches!(
            v.move_group(&a.id, Some(&c.id)),
            Err(VaultError::GroupCycle)
        ));
        assert_eq!(group_parent(&v, &a.id), None);
        assert_eq!(group_parent(&v, &c.id), Some(b.id.clone()));
        assert_eq!(db.snapshot(), before);

        v.move_group(&c.id, None).unwrap();
        assert_eq!(group_parent(&v, &c.id), None);
        assert_eq!(dirty_ids(&db), vec![c.id.clone()]);
    }

    #[test]
    fn editing_a_host_keeps_its_id_and_dirties_only_that_host() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let h = host("a");
        v.put(h.clone()).unwrap();
        v.put(host("b")).unwrap();
        clear_all_dirty(&db);

        let mut edited = h.clone();
        if let ItemData::Host(d) = &mut edited.data {
            d.label = "renamed".into();
        }
        v.put(edited).unwrap();
        assert_eq!(v.items().count(), 2);
        assert_eq!(dirty_ids(&db), vec![h.id.clone()]);
    }

    #[test]
    fn host_os_is_written_only_when_it_changes() {
        let db = Db::new();
        let mut v = new_vault(&db);
        let h = host("a");
        v.put(h.clone()).unwrap();
        v.put(host("b")).unwrap();
        clear_all_dirty(&db);

        assert!(v.set_host_os(&h.id, "ubuntu").unwrap());
        assert_eq!(dirty_ids(&db), vec![h.id.clone()]);

        clear_all_dirty(&db);
        let before = db.snapshot();
        assert!(!v.set_host_os(&h.id, "ubuntu").unwrap());
        assert_eq!(db.snapshot(), before);
        assert!(dirty_ids(&db).is_empty());

        assert!(v.set_host_os(&h.id, "debian").unwrap());
        assert_eq!(dirty_ids(&db), vec![h.id.clone()]);
        match &v.get(&h.id).unwrap().unwrap().data {
            ItemData::Host(d) => assert_eq!(d.os, "debian"),
            _ => panic!("not a host"),
        }
        assert!(matches!(
            v.set_host_os("missing", "x"),
            Err(VaultError::NotFound(_))
        ));
    }

    #[test]
    fn known_host_rows_without_new_fields_decode_with_defaults() {
        let legacy = br#"{"host_port":"h:22","key_type":"ssh-ed25519","fingerprint":"SHA256:x","public_key":"AAAA"}"#;
        match ItemData::decode(KIND_KNOWN_HOST, legacy) {
            Some(ItemData::KnownHost(k)) => {
                assert!(!k.hashed);
                assert_eq!(k.source, KnownHostSource::Tofu);
                assert_eq!(k.added_at, 0);
                assert_eq!(k.algorithm, "");
            }
            _ => panic!("legacy known_host must decode"),
        }

        let db = Db::new();
        let full = Item::new(ItemData::KnownHost(KnownHost {
            host_port: "|1|salt|hash".into(),
            key_type: "ssh-rsa".into(),
            fingerprint: "SHA256:y".into(),
            public_key: "BBBB".into(),
            hashed: true,
            source: KnownHostSource::Imported,
            algorithm: "rsa-sha2-512".into(),
            added_at: 1_700_000_000_123,
        }));
        {
            let mut v = new_vault(&db);
            v.put(full.clone()).unwrap();
        }
        let v = Vault::unlock(db.store(), PW).unwrap();
        assert_eq!(v.get(&full.id).unwrap(), Some(&full));
    }

    #[test]
    fn a_vault_document_altered_or_re_dated_by_anyone_without_the_key_fails_verification() {
        let db = Db::new();
        let mut v = new_vault(&db);
        v.change_password(PW, "next").unwrap();
        let key = v.export_key();
        let doc = db.store().vault_row().unwrap().unwrap();
        verify_vault_row(&key, &doc).unwrap();

        let heavier = KdfParams { m: KDF_MAX_M_KIB, t: KDF_MAX_T, p: KDF_MAX_P, ..KdfParams::default() };
        let mut flipped = doc.wrapped_key.clone();
        flipped[NONCE_LEN] ^= 1;
        let altered = [
            ("re-dated", VaultRow { updated_at: doc.updated_at + 1, ..doc.clone() }),
            ("params", VaultRow { kdf_params: heavier.to_json(), ..doc.clone() }),
            ("salt", VaultRow { salt: vec![7; SALT_LEN], ..doc.clone() }),
            ("wrapped key", VaultRow { wrapped_key: flipped, ..doc.clone() }),
            ("no mac", VaultRow { mac: Vec::new(), ..doc.clone() }),
        ];
        for (what, row) in altered {
            assert!(verify_vault_row(&key, &row).is_err(), "{what}");
        }
        // The same fields under another vault's key do not verify either.
        let other = new_vault(&Db::new()).export_key();
        assert!(verify_vault_row(&other, &doc).is_err());
    }

    #[test]
    fn a_vault_row_whose_mac_does_not_verify_does_not_unlock() {
        let db = Db::new();
        let key = new_vault(&db).export_key();
        let good = db.store().vault_row().unwrap().unwrap();
        db.store().put_vault_row(&VaultRow { updated_at: good.updated_at + 1, ..good.clone() }).unwrap();

        assert!(matches!(Vault::unlock(db.store(), PW), Err(VaultError::CorruptVaultRow)));
        assert!(matches!(Vault::unlock_with_key(db.store(), &key), Err(VaultError::CorruptVaultRow)));
        db.store().put_vault_row(&good).unwrap();
        Vault::unlock(db.store(), PW).unwrap();
    }

    #[test]
    fn a_queued_vault_row_asking_more_kdf_work_than_this_vault_is_dropped_without_running_argon2() {
        let db = Db::new();
        drop(new_vault(&db));
        let local = db.store().vault_row().unwrap().unwrap();
        // Within the bounds, and seconds of Argon2 per attempt.
        let heavy = KdfParams { m: 262_144, t: KDF_MAX_T, p: 1, ..KdfParams::default() };
        let queued = VaultRow { kdf_params: heavy.to_json(), updated_at: local.updated_at + 1, ..local.clone() };
        assert!(db.store().set_pending_vault(&queued, local.updated_at).unwrap());

        let started = Instant::now();
        let err = Vault::unlock(db.store(), "mistyped").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "{err:?}");
        assert!(started.elapsed() < Duration::from_millis(500), "Argon2 ran on the queued row's params");
        assert!(db.store().pending_vault().unwrap().is_none());
        Vault::unlock(db.store(), PW).unwrap();
    }
}

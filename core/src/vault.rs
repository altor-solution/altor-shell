//! Encrypted vault of hosts, credentials and settings.
//!
//! Key hierarchy: `password --Argon2id(salt, params)--> KEK`, the KEK wraps a random 32-byte
//! vault key, and the vault key seals every item row with XChaCha20-Poly1305. Each item's AAD
//! binds all plaintext metadata the sync server can see (`id`, `kind`, `deleted`,
//! `updated_at`), so a server that edits any of them cannot produce a row that opens.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::settings::Settings;
use crate::store::{RawRow, Store, StoreError, VaultRow};

/// Length of the vault key and the KEK.
pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;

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

/// Item kind names as stored in the `kind` column.
pub const KIND_GROUP: &str = "group";
pub const KIND_HOST: &str = "host";
pub const KIND_KEY: &str = "key";
pub const KIND_FORWARD: &str = "forward";
pub const KIND_KNOWN_HOST: &str = "known_host";
pub const KIND_SETTINGS: &str = "settings";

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    pub v: u32,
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
        }
    }
}

impl KdfParams {
    /// Rejects parameters (and salt) outside the hard bounds. Must pass before Argon2 runs on
    /// any params that came from storage or the network: Argon2 caps neither memory nor time.
    pub fn check(&self, salt: &[u8]) -> Result<(), VaultError> {
        let ok = self.alg == KDF_ALG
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

fn derive_kek(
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

fn random_bytes<const N: usize>() -> Result<[u8; N], VaultError> {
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownHost {
    pub host_port: String,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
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

enum SlotState {
    Live(Item),
    Tombstone,
    /// Authentic, but written by a newer client; kept byte-identical, never rewritten.
    Opaque,
    /// Fails AEAD under its own metadata.
    Corrupt,
}

struct Slot {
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
        let row = VaultRow {
            wrapped_key: seal(&kek, key.as_slice(), &wrap_aad(&vault_id))?,
            key_check: seal(&key, KEY_CHECK_PLAINTEXT, vault_id.as_bytes())?,
            vault_id,
            salt: salt.to_vec(),
            kdf_params: params.to_json(),
            updated_at: now_unix_ms(),
            dirty: true,
        };
        store.put_vault_row(&row)?;
        UnlockedVault::load(store, row.vault_id, key)
    }

    /// Unlocks with the master password. KDF params are read from the vault row and bounds
    /// checked before Argon2 runs.
    pub fn unlock(store: Store, password: &str) -> Result<UnlockedVault, VaultError> {
        let row = store.vault_row()?.ok_or(VaultError::NoVault)?;
        let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
        let kek = derive_kek(password, &row.salt, &params)?;
        let key = unwrap_key(&kek, &row)?;
        if !key_check_matches(&key, &row) {
            return Err(VaultError::CorruptVaultRow);
        }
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

/// An open vault: the vault key plus every item decrypted in memory. Dropping it zeroizes the
/// key and secret fields.
pub struct UnlockedVault {
    store: Store,
    vault_id: String,
    key: Zeroizing<[u8; KEY_LEN]>,
    slots: BTreeMap<String, Slot>,
    now_ms: fn() -> i64,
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
            let state = match open_row(&key, &row) {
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
            slots.insert(
                row.id,
                Slot {
                    rev: row.rev,
                    updated_at: row.updated_at,
                    state,
                },
            );
        }
        Ok(UnlockedVault {
            store,
            vault_id,
            key,
            slots,
            now_ms: now_unix_ms,
        })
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
        let rev = previous.map_or(0, |(rev, _)| rev);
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

    /// Re-wraps the vault key under a new password (new salt, same KDF params). Item rows are
    /// untouched; only the vault row changes and is marked dirty.
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<(), VaultError> {
        let row = self.store.vault_row()?.ok_or(VaultError::NoVault)?;
        let params = KdfParams::parse_checked(&row.kdf_params, &row.salt)?;
        let old_kek = derive_kek(old, &row.salt, &params)?;
        let current = unwrap_key(&old_kek, &row)?;
        if *current != *self.key {
            return Err(VaultError::WrongPassword);
        }
        let salt = random_bytes::<SALT_LEN>()?;
        let new_kek = derive_kek(new, &salt, &params)?;
        let updated = VaultRow {
            wrapped_key: seal(&new_kek, self.key.as_slice(), &wrap_aad(&row.vault_id))?,
            salt: salt.to_vec(),
            updated_at: next_updated_at((self.now_ms)(), Some(row.updated_at)),
            dirty: true,
            ..row
        };
        self.store.put_vault_row(&updated)?;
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

    impl UnlockedVault {
        fn set_clock(&mut self, now: fn() -> i64) {
            self.now_ms = now;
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
}

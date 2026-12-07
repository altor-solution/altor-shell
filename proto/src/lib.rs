//! Wire types shared by the altor-shell sync client and altor-server.
//!
//! Binary fields travel as base64 text inside JSON; this crate only defines
//! the shapes and does no IO or encoding itself.

use serde::{Deserialize, Serialize};

/// Header carrying the client's vault id on every items request.
pub const VAULT_ID_HEADER: &str = "X-Altor-Vault-Id";

/// Format of the vault documents clients write and accept: version 2 carries `mac`.
pub const VAULT_DOC_VERSION: u32 = 2;

/// The single encrypted vault document of an account. The server stores it as it is; only
/// clients holding the vault key can check `mac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDoc {
    pub version: u32,
    pub vault_id: String,
    /// base64
    pub salt: String,
    pub kdf_params: serde_json::Value,
    /// base64
    pub wrapped_key: String,
    /// base64
    pub key_check: String,
    pub updated_at: i64,
    /// base64; authenticates the other fields under the vault key (`version` through its domain tag).
    pub mac: String,
}

/// A stored item as the server returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord {
    pub id: String,
    pub kind: String,
    pub rev: i64,
    /// base64
    pub ciphertext: String,
    pub deleted: bool,
    pub updated_at: i64,
}

/// An item a client pushes, based on the revision it last saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushItem {
    pub id: String,
    pub kind: String,
    pub base_rev: i64,
    /// base64
    pub ciphertext: String,
    pub deleted: bool,
    pub updated_at: i64,
}

/// Revision assigned to an applied push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedItem {
    pub id: String,
    pub rev: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushResult {
    pub applied: Vec<AppliedItem>,
    pub conflicts: Vec<ItemRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemsPage {
    pub items: Vec<ItemRecord>,
    pub latest_rev: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

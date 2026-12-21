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

/// `GET /v1/info`: how clients reach this server (`token` or `accounts`) and where its source is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub mode: String,
    pub source: String,
}

// Account-mode auth. `auth_key` fields are base64 (standard) of exactly 32 bytes; the types
// carrying one or a session token do not derive `Debug`, so they cannot end up in a log line.

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginRequest {
    pub login: String,
}

/// KDF inputs for `login`. Answered for every login, so the reply never tells whether an
/// account exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginResponse {
    /// base64
    pub salt: String,
    pub kdf_params: serde_json::Value,
}

/// The device a session belongs to, as the client describes itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// UUID chosen by the client, stable per installation.
    pub id: String,
    /// At most 64 characters.
    pub name: String,
    /// At most 32 characters.
    pub platform: String,
    /// At most 32 characters.
    pub app_version: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub login: String,
    pub setup_code: String,
    pub auth_key: String,
    pub vault: VaultDoc,
    pub device: DeviceInfo,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub login: String,
    pub auth_key: String,
    #[serde(default)]
    pub totp: Option<String>,
    pub device: DeviceInfo,
}

/// A signed-in device's bearer credential (`alts_…`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub session_token: String,
    /// Unix milliseconds; pushed out again while the session is in use.
    pub expires_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCredentialsRequest {
    pub old_auth_key: String,
    pub new_auth_key: String,
    /// The rewrapped vault document; stored and returned as sent.
    pub vault: VaultDoc,
    #[serde(default)]
    pub sign_out_other_devices: bool,
}

/// One entry of `GET /v1/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub app_version: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub last_ip: Option<String>,
    /// The device making this request.
    pub current: bool,
    /// Whether signing in to the account needs a two-step code. Only on the record of the device making the request;
    /// a server that does not tell leaves it out there too, which says nothing either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_step: Option<bool>,
}

/// `POST /v1/auth/totp/enroll`: starts (or restarts) TOTP enrolment; nothing is enforced yet.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrollRequest {
    pub auth_key: String,
}

/// The new TOTP seed, shown once for the authenticator app to scan or type.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrollResponse {
    /// `otpauth://totp/...` (SHA-1, 6 digits, 30 s).
    pub otpauth_uri: String,
    /// base32 (RFC 4648, unpadded)
    pub secret: String,
}

/// `POST /v1/auth/totp/confirm`: a current code from the enrolled seed turns TOTP on.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfirmRequest {
    pub code: String,
}

/// `POST /v1/auth/totp/disable`: needs both the auth key and a current code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpDisableRequest {
    pub auth_key: String,
    pub code: String,
}

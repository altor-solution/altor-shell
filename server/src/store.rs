//! SQLite storage of the sync server.

use std::path::Path;
use std::sync::Mutex;

use altor_proto::VaultDoc;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

const TOKEN_HASH_KEY: &str = "token_hash";

#[derive(Debug)]
pub enum StoreError {
    /// An access token already exists and rotation was not requested.
    TokenExists,
    Db(rusqlite::Error),
    Random(getrandom::Error),
    /// Stored data could not be read back (corrupt JSON column).
    Corrupt(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TokenExists => write!(f, "an access token already exists; use --rotate to replace it"),
            Self::Db(e) => write!(f, "database error: {e}"),
            Self::Random(e) => write!(f, "random source error: {e}"),
            Self::Corrupt(e) => write!(f, "corrupt stored data: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

/// Result of a vault document upload.
#[derive(Debug, PartialEq, Eq)]
pub enum PutOutcome {
    Stored,
    /// A vault with a different id is already stored.
    VaultMismatch,
    /// The upload is older than the stored document; carries the stored one.
    Stale(VaultDoc),
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS vault (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 vault_id TEXT NOT NULL,
                 salt TEXT NOT NULL,
                 kdf_params TEXT NOT NULL,
                 wrapped_key TEXT NOT NULL,
                 key_check TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS items (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 rev INTEGER NOT NULL,
                 ciphertext TEXT NOT NULL,
                 deleted INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO meta (key, value) VALUES ('rev', '0');",
        )?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock only means another request panicked; the connection is still sound.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// SHA-256 of the access token, or `None` before `init`.
    pub fn token_hash(&self) -> Result<Option<[u8; 32]>, StoreError> {
        let conn = self.lock();
        let hex: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [TOKEN_HASH_KEY], |r| r.get(0))
            .optional()?;
        Ok(hex.and_then(|h| decode_hex32(&h)))
    }

    /// Generates a new token, stores only its hash and returns the token (base64url).
    pub fn init_token(&self, rotate: bool) -> Result<String, StoreError> {
        use base64::Engine as _;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(StoreError::Random)?;
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let hash = encode_hex(&hash_token(&token));

        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let exists: bool = tx
            .query_row("SELECT 1 FROM meta WHERE key = ?1", [TOKEN_HASH_KEY], |_| Ok(()))
            .optional()?
            .is_some();
        if exists && !rotate {
            return Err(StoreError::TokenExists);
        }
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![TOKEN_HASH_KEY, hash],
        )?;
        tx.commit()?;
        Ok(token)
    }

    pub fn get_vault(&self) -> Result<Option<VaultDoc>, StoreError> {
        read_vault(&self.lock())
    }

    pub fn put_vault(&self, doc: &VaultDoc) -> Result<PutOutcome, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if let Some(current) = read_vault(&tx)? {
            if current.vault_id != doc.vault_id {
                return Ok(PutOutcome::VaultMismatch);
            }
            if doc.updated_at < current.updated_at {
                return Ok(PutOutcome::Stale(current));
            }
        }
        tx.execute(
            "INSERT INTO vault (id, vault_id, salt, kdf_params, wrapped_key, key_check, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 vault_id = excluded.vault_id, salt = excluded.salt, kdf_params = excluded.kdf_params,
                 wrapped_key = excluded.wrapped_key, key_check = excluded.key_check,
                 updated_at = excluded.updated_at",
            params![
                doc.vault_id,
                doc.salt,
                doc.kdf_params.to_string(),
                doc.wrapped_key,
                doc.key_check,
                doc.updated_at
            ],
        )?;
        tx.commit()?;
        Ok(PutOutcome::Stored)
    }
}

fn read_vault(conn: &Connection) -> Result<Option<VaultDoc>, StoreError> {
    let row = conn
        .query_row(
            "SELECT vault_id, salt, kdf_params, wrapped_key, key_check, updated_at FROM vault WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    row.map(|(vault_id, salt, kdf, wrapped_key, key_check, updated_at)| {
        let kdf_params = serde_json::from_str(&kdf).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(VaultDoc { vault_id, salt, kdf_params, wrapped_key, key_check, updated_at })
    })
    .transpose()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

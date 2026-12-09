//! SQLite storage of the sync server.

use std::path::Path;
use std::sync::Mutex;

use altor_proto::{AppliedItem, ItemRecord, ItemsPage, PushItem, PushResult, VaultDoc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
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

/// Why an items request was refused before touching any row.
#[derive(Debug, PartialEq, Eq)]
pub enum VaultRefusal {
    /// No vault document is stored yet.
    NoVault,
    /// The request names a different vault than the stored document.
    Mismatch,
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
        // synchronous stays FULL: with NORMAL a power cut can drop the last commits, so the
        // revision counter could go back below a cursor a client already holds.
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS vault (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 vault_id TEXT NOT NULL,
                 salt TEXT NOT NULL,
                 kdf_params TEXT NOT NULL,
                 wrapped_key TEXT NOT NULL,
                 key_check TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 version INTEGER NOT NULL,
                 mac TEXT NOT NULL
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
        // A database from before documents carried a MAC gains the columns; its document is then
        // served as version 1, which clients refuse.
        let has_mac: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('vault') WHERE name = 'mac')",
            [],
            |r| r.get(0),
        )?;
        if !has_mac {
            conn.execute_batch(
                "ALTER TABLE vault ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
                 ALTER TABLE vault ADD COLUMN mac TEXT NOT NULL DEFAULT '';",
            )?;
        }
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
            "INSERT INTO vault (id, vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, version, mac)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                 vault_id = excluded.vault_id, salt = excluded.salt, kdf_params = excluded.kdf_params,
                 wrapped_key = excluded.wrapped_key, key_check = excluded.key_check,
                 updated_at = excluded.updated_at, version = excluded.version, mac = excluded.mac",
            params![
                doc.vault_id,
                doc.salt,
                doc.kdf_params.to_string(),
                doc.wrapped_key,
                doc.key_check,
                doc.updated_at,
                doc.version,
                doc.mac
            ],
        )?;
        tx.commit()?;
        Ok(PutOutcome::Stored)
    }

    /// Rows with `rev > since` in ascending rev order. `latest_rev` is derived from the
    /// returned rows only (`since` when none), never from the global counter, so a client
    /// cannot skip past a row committed after this read.
    pub fn items_since(&self, vault_id: &str, since: i64) -> Result<Result<ItemsPage, VaultRefusal>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if let Err(refusal) = check_vault_id(&tx, vault_id)? {
            return Ok(Err(refusal));
        }
        let items = {
            let mut stmt = tx.prepare(
                "SELECT id, kind, rev, ciphertext, deleted, updated_at FROM items WHERE rev > ?1 ORDER BY rev",
            )?;
            stmt.query_map([since], item_from_row)?.collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        let latest_rev = items.last().map_or(since, |i| i.rev);
        Ok(Ok(ItemsPage { items, latest_rev }))
    }

    /// Applies a batch in one write transaction. Each item is a compare-and-set on its
    /// `base_rev`: `0` creates a missing row, otherwise it must equal the stored rev.
    /// Anything else is a conflict and the row is left as it is. Rows are never removed;
    /// a deletion is a row kept with `deleted = true`.
    pub fn apply_batch(&self, vault_id: &str, items: &[PushItem]) -> Result<Result<PushResult, VaultRefusal>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Err(refusal) = check_vault_id(&tx, vault_id)? {
            return Ok(Err(refusal));
        }
        let start_rev = read_rev(&tx)?;
        let mut rev = start_rev;
        let mut result = PushResult { applied: Vec::new(), conflicts: Vec::new() };
        for item in items {
            let current = tx
                .query_row(
                    "SELECT id, kind, rev, ciphertext, deleted, updated_at FROM items WHERE id = ?1",
                    [&item.id],
                    item_from_row,
                )
                .optional()?;
            let base_matches = match &current {
                Some(row) => row.rev == item.base_rev,
                None => item.base_rev == 0,
            };
            if !base_matches {
                // A row the server does not have is reported at rev 0 ("absent"), so the
                // client can re-create it with base_rev 0.
                result.conflicts.push(current.unwrap_or_else(|| ItemRecord {
                    id: item.id.clone(),
                    kind: item.kind.clone(),
                    rev: 0,
                    ciphertext: String::new(),
                    deleted: true,
                    updated_at: 0,
                }));
                continue;
            }
            rev += 1;
            tx.execute(
                "INSERT INTO items (id, kind, rev, ciphertext, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                     kind = excluded.kind, rev = excluded.rev, ciphertext = excluded.ciphertext,
                     deleted = excluded.deleted, updated_at = excluded.updated_at",
                params![item.id, item.kind, rev, item.ciphertext, item.deleted, item.updated_at],
            )?;
            result.applied.push(AppliedItem { id: item.id.clone(), rev });
        }
        if rev != start_rev {
            tx.execute("UPDATE meta SET value = ?1 WHERE key = 'rev'", [rev.to_string()])?;
        }
        tx.commit()?;
        Ok(Ok(result))
    }
}

fn check_vault_id(conn: &Connection, vault_id: &str) -> Result<Result<(), VaultRefusal>, StoreError> {
    let stored: Option<String> = conn
        .query_row("SELECT vault_id FROM vault WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    Ok(match stored {
        None => Err(VaultRefusal::NoVault),
        Some(id) if id != vault_id => Err(VaultRefusal::Mismatch),
        Some(_) => Ok(()),
    })
}

fn read_rev(conn: &Connection) -> Result<i64, StoreError> {
    let value: String = conn.query_row("SELECT value FROM meta WHERE key = 'rev'", [], |r| r.get(0))?;
    value.parse().map_err(|_| StoreError::Corrupt(format!("meta.rev is not an integer: {value}")))
}

fn item_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ItemRecord> {
    Ok(ItemRecord {
        id: r.get(0)?,
        kind: r.get(1)?,
        rev: r.get(2)?,
        ciphertext: r.get(3)?,
        deleted: r.get(4)?,
        updated_at: r.get(5)?,
    })
}

fn read_vault(conn: &Connection) -> Result<Option<VaultDoc>, StoreError> {
    let row = conn
        .query_row(
            "SELECT vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, version, mac FROM vault WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, u32>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;
    row.map(|(vault_id, salt, kdf, wrapped_key, key_check, updated_at, version, mac)| {
        let kdf_params = serde_json::from_str(&kdf).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(VaultDoc { version, vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, mac })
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

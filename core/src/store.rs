//! Local SQLite store backing the vault.
//!
//! The store only moves raw rows: ciphertext and the plaintext metadata sync needs. It never
//! sees keys or decrypted data; all cryptography lives in [`crate::vault`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

/// File name of the local database inside the app data directory.
pub const DB_FILE_NAME: &str = "altor.db";

/// Schema version written to `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    rev INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    deleted INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    dirty INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vault (
    vault_id TEXT NOT NULL,
    salt BLOB NOT NULL,
    kdf_params TEXT NOT NULL,
    wrapped_key BLOB NOT NULL,
    key_check BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    dirty INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
";

/// Errors from the local store.
#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    /// The database was written by a newer client with a schema this build does not know.
    UnsupportedSchema(i64),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Sqlite(e) => write!(f, "database error: {e}"),
            StoreError::UnsupportedSchema(v) => {
                write!(
                    f,
                    "database schema version {v} is newer than this app supports"
                )
            }
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Sqlite(e) => Some(e),
            StoreError::UnsupportedSchema(_) => None,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sqlite(e)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

/// One `items` row exactly as stored (and as exchanged with the sync server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRow {
    pub id: String,
    pub kind: String,
    pub rev: i64,
    /// `nonce(24) || AEAD ciphertext`; tombstones carry an encrypted empty payload.
    pub ciphertext: Vec<u8>,
    pub deleted: bool,
    /// Unix milliseconds; strictly increases per item.
    pub updated_at: i64,
    pub dirty: bool,
}

/// The single `vault` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRow {
    pub vault_id: String,
    pub salt: Vec<u8>,
    /// JSON `{alg, m, t, p, v}`.
    pub kdf_params: String,
    pub wrapped_key: Vec<u8>,
    pub key_check: Vec<u8>,
    pub updated_at: i64,
    pub dirty: bool,
}

/// Handle to the local database. Cheap to clone; all clones share one connection.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// Path of the local database inside `data_dir`.
pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DB_FILE_NAME)
}

const ITEM_COLUMNS: &str = "id, kind, rev, ciphertext, deleted, updated_at, dirty";

fn read_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        id: row.get(0)?,
        kind: row.get(1)?,
        rev: row.get(2)?,
        ciphertext: row.get(3)?,
        deleted: row.get::<_, i64>(4)? != 0,
        updated_at: row.get(5)?,
        dirty: row.get::<_, i64>(6)? != 0,
    })
}

impl Store {
    /// Opens (creating if needed) the database at `path`, applies pragmas and the schema.
    pub fn open(path: &Path) -> StoreResult<Store> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
        )?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(version));
        }
        if version < SCHEMA_VERSION {
            conn.execute_batch(&format!(
                "BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))?;
        }
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite half-written: an open transaction
        // is rolled back when its guard drops, so the connection stays usable.
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The vault row, if a vault has been created.
    pub fn vault_row(&self) -> StoreResult<Option<VaultRow>> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, dirty \
                 FROM vault LIMIT 1",
                [],
                |r| {
                    Ok(VaultRow {
                        vault_id: r.get(0)?,
                        salt: r.get(1)?,
                        kdf_params: r.get(2)?,
                        wrapped_key: r.get(3)?,
                        key_check: r.get(4)?,
                        updated_at: r.get(5)?,
                        dirty: r.get::<_, i64>(6)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Replaces the single vault row.
    pub fn put_vault_row(&self, v: &VaultRow) -> StoreResult<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM vault", [])?;
        tx.execute(
            "INSERT INTO vault (vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, dirty) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                v.vault_id,
                v.salt,
                v.kdf_params,
                v.wrapped_key,
                v.key_check,
                v.updated_at,
                v.dirty as i64
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Clears the vault row's dirty flag, but only if it was not rewritten since `updated_at`.
    pub fn clear_vault_dirty(&self, updated_at: i64) -> StoreResult<bool> {
        let n = self.conn().execute(
            "UPDATE vault SET dirty = 0 WHERE updated_at = ?1",
            params![updated_at],
        )?;
        Ok(n > 0)
    }

    /// Every item row, tombstones and unknown kinds included, ordered by id.
    pub fn rows(&self) -> StoreResult<Vec<RawRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT {ITEM_COLUMNS} FROM items ORDER BY id"))?;
        let rows = stmt
            .query_map([], read_item)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// One item row by id.
    pub fn row(&self, id: &str) -> StoreResult<Option<RawRow>> {
        let conn = self.conn();
        let row = conn
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} FROM items WHERE id = ?1"),
                params![id],
                read_item,
            )
            .optional()?;
        Ok(row)
    }

    /// Inserts or replaces one item row.
    pub fn put_row(&self, r: &RawRow) -> StoreResult<()> {
        self.conn().execute(
            &format!(
                "INSERT INTO items ({ITEM_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, rev = excluded.rev, \
                 ciphertext = excluded.ciphertext, deleted = excluded.deleted, \
                 updated_at = excluded.updated_at, dirty = excluded.dirty"
            ),
            params![
                r.id,
                r.kind,
                r.rev,
                r.ciphertext,
                r.deleted as i64,
                r.updated_at,
                r.dirty as i64
            ],
        )?;
        Ok(())
    }

    /// Item rows with local changes not yet pushed.
    pub fn dirty_rows(&self) -> StoreResult<Vec<RawRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ITEM_COLUMNS} FROM items WHERE dirty <> 0 ORDER BY id"
        ))?;
        let rows = stmt
            .query_map([], read_item)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Marks an item pushed at server revision `rev`. Only applies if the row was not edited
    /// again after the pushed version (`updated_at` still matches); returns whether it applied.
    pub fn clear_item_dirty(&self, id: &str, updated_at: i64, rev: i64) -> StoreResult<bool> {
        let n = self.conn().execute(
            "UPDATE items SET dirty = 0, rev = ?3 WHERE id = ?1 AND updated_at = ?2",
            params![id, updated_at, rev],
        )?;
        Ok(n > 0)
    }

    /// Number of live (not deleted) items per `kind`, read from the plaintext metadata alone: the locked screen shows
    /// it without the vault key.
    pub fn count_live_by_kind(&self) -> StoreResult<BTreeMap<String, usize>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT kind, COUNT(*) FROM items WHERE deleted = 0 GROUP BY kind")?;
        let counts = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .map(|r| r.map(|(kind, n)| (kind, usize::try_from(n).unwrap_or(0))))
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(counts)
    }

    /// Reads a `meta` value (e.g. `last_pulled_rev`).
    pub fn meta(&self, key: &str) -> StoreResult<Option<String>> {
        let conn = self.conn();
        let v = conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v)
    }

    /// Writes a `meta` value.
    pub fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        self.conn().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, kind: &str, deleted: bool) -> RawRow {
        RawRow {
            id: id.into(),
            kind: kind.into(),
            rev: 0,
            ciphertext: vec![0; 40],
            deleted,
            updated_at: 1,
            dirty: true,
        }
    }

    #[test]
    fn live_counts_leave_out_deleted_items() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        assert!(store.count_live_by_kind().unwrap().is_empty());
        let rows = [
            row("h1", "host", false),
            row("h2", "host", false),
            row("h3", "host", true),
            row("k1", "key", false),
            row("f1", "forward", true),
        ];
        for r in &rows {
            store.put_row(r).unwrap();
        }
        let counts = store.count_live_by_kind().unwrap();
        assert_eq!(counts.get("host"), Some(&2));
        assert_eq!(counts.get("key"), Some(&1));
        assert_eq!(counts.get("forward"), None);
    }
}

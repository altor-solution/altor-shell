//! Local SQLite store backing the vault.
//!
//! The store only moves raw rows: ciphertext and the plaintext metadata sync needs. It never
//! sees keys or decrypted data; all cryptography lives in [`crate::vault`].

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

/// File name of the local database inside the app data directory.
pub const DB_FILE_NAME: &str = "altor.db";

const META_LAST_PULLED_REV: &str = "last_pulled_rev";
const META_PENDING_VAULT: &str = "pending_vault";
const META_PENDING_ACCOUNT: &str = "pending_account";
const META_PARKED_ACCOUNTS: &str = "parked_accounts";
/// `meta` key: id of the Secret Key whose Emergency Kit this device takes to be saved.
pub(crate) const META_KIT_SAVED: &str = "kit_saved";
/// `meta` key: this installation's id on the account server.
pub const META_DEVICE_ID: &str = "device_id";
/// `meta` key: the account this vault belongs to, readable while the vault is locked.
pub const META_ACCOUNT: &str = "account";

/// Schema version written to `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 2;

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
    dirty INTEGER NOT NULL,
    mac BLOB NOT NULL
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRow {
    pub vault_id: String,
    pub salt: Vec<u8>,
    /// JSON `{alg, m, t, p, v}`.
    pub kdf_params: String,
    pub wrapped_key: Vec<u8>,
    pub key_check: Vec<u8>,
    pub updated_at: i64,
    /// Authenticates every field above (`dirty` aside) under the vault key; see
    /// [`crate::vault::verify_vault_row`].
    pub mac: Vec<u8>,
    pub dirty: bool,
}

/// What [`Store::apply_remote`] did with a row from the sync server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The remote version replaced (or created) the local row.
    Applied,
    /// The remote row is the version already held; only its revision was recorded.
    Unchanged,
    /// The local unpushed edit is newer and was kept; it now builds on the remote revision.
    KeptLocal,
    /// Older than the synced local version: a replayed or rolled-back row. Nothing written.
    Replay,
}

/// Handle to the local database. Cheap to clone; all clones share one connection.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    /// Raised by every row [`Store::apply_remote`] applies.
    remote_changes: Arc<AtomicU64>,
}

/// The databases this process has open, by their resolved path.
static OPEN: Mutex<Vec<(PathBuf, Weak<Mutex<Connection>>)>> = Mutex::new(Vec::new());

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

fn all_items(conn: &Connection) -> StoreResult<Vec<RawRow>> {
    let mut stmt = conn.prepare(&format!("SELECT {ITEM_COLUMNS} FROM items ORDER BY id"))?;
    let rows = stmt
        .query_map([], read_item)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn upsert_item(conn: &Connection, r: &RawRow) -> StoreResult<()> {
    conn.execute(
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

fn read_meta(conn: &Connection, key: &str) -> StoreResult<Option<String>> {
    let v = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(v)
}

fn upsert_meta(conn: &Connection, key: &str, value: &str) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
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
            // A version 1 database keeps its tables; only the vault row gains its MAC column. Its
            // row has no MAC and so no longer unlocks: version 1 vaults are not carried over.
            let upgrade = if version == 1 {
                "ALTER TABLE vault ADD COLUMN mac BLOB NOT NULL DEFAULT x'';"
            } else {
                ""
            };
            conn.execute_batch(&format!(
                "BEGIN; {SCHEMA} {upgrade} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))?;
        }
        let conn = Arc::new(Mutex::new(conn));
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|(_, conn)| conn.strong_count() > 0);
        if let Ok(path) = path.canonicalize() {
            open.push((path, Arc::downgrade(&conn)));
        }
        Ok(Store {
            conn,
            remote_changes: Arc::default(),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite half-written: an open transaction
        // is rolled back when its guard drops, so the connection stays usable.
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Runs `f` with commits that are on disk when they return. Otherwise they reach it with a later checkpoint, and a
    /// power failure could bring back a vault row whose Secret Key the app has already dropped.
    fn durably<T, E: From<StoreError>>(&self, f: impl FnOnce(&mut Connection) -> Result<T, E>) -> Result<T, E> {
        let mut conn = self.conn();
        // macOS leaves flushed data in the drive's own cache unless asked for more; elsewhere `fullfsync` does nothing.
        conn.execute_batch("PRAGMA fullfsync=ON; PRAGMA synchronous=FULL;").map_err(StoreError::from)?;
        let done = f(&mut conn);
        // What was committed stays so whatever becomes of this; later commits would only be slower.
        let _ = conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA fullfsync=OFF;");
        done
    }

    /// The vault row, if a vault has been created.
    pub fn vault_row(&self) -> StoreResult<Option<VaultRow>> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, dirty, mac \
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
                        mac: r.get(7)?,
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
            "INSERT INTO vault (vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, dirty, mac) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                v.vault_id,
                v.salt,
                v.kdf_params,
                v.wrapped_key,
                v.key_check,
                v.updated_at,
                v.dirty as i64,
                v.mac
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Replaces the vault row, but only while it is still the one stamped `expected_updated_at`. Returns whether it was
    /// replaced. A queued row no newer than `v` goes with it: it can never be adopted any more, and it still wraps the
    /// vault key with credentials that were just retired. On disk when this returns.
    pub fn replace_vault_row_if(&self, expected_updated_at: i64, v: &VaultRow) -> StoreResult<bool> {
        self.replace_vault_row(expected_updated_at, v, |_| Ok(()))
    }

    /// [`Store::replace_vault_row_if`] that in the same transaction ends [`Store::pending_account`] if that is still
    /// `settled`, and stores the account item `account` makes of the one held right then (`None` keeps that one): sync
    /// may have brought it a moment ago. `account` must not use this store.
    pub fn replace_vault_row_and_account<E: From<StoreError>>(
        &self,
        expected_updated_at: i64,
        v: &VaultRow,
        settled: Option<&str>,
        account_id: &str,
        account: impl FnOnce(Option<RawRow>) -> Result<Option<RawRow>, E>,
    ) -> Result<bool, E> {
        self.replace_vault_row(expected_updated_at, v, |tx| {
            let held = tx
                .query_row(&format!("SELECT {ITEM_COLUMNS} FROM items WHERE id = ?1"), params![account_id], read_item)
                .optional()
                .map_err(StoreError::from)?;
            if let Some(row) = account(held)? {
                upsert_item(tx, &row)?;
            }
            tx.execute("DELETE FROM meta WHERE key = ?1 AND value = ?2", params![META_PENDING_ACCOUNT, settled])
                .map_err(StoreError::from)?;
            Ok(())
        })
    }

    fn replace_vault_row<E: From<StoreError>>(
        &self,
        expected_updated_at: i64,
        v: &VaultRow,
        with_it: impl FnOnce(&Connection) -> Result<(), E>,
    ) -> Result<bool, E> {
        self.durably(|conn| {
            let tx = conn.transaction().map_err(StoreError::from)?;
            let n = tx
                .execute(
                    "UPDATE vault SET vault_id = ?2, salt = ?3, kdf_params = ?4, wrapped_key = ?5, key_check = ?6, \
                     updated_at = ?7, dirty = ?8, mac = ?9 WHERE updated_at = ?1",
                    params![
                        expected_updated_at,
                        v.vault_id,
                        v.salt,
                        v.kdf_params,
                        v.wrapped_key,
                        v.key_check,
                        v.updated_at,
                        v.dirty as i64,
                        v.mac
                    ],
                )
                .map_err(StoreError::from)?;
            if n == 0 {
                return Ok(false);
            }
            drop_retired_pending(&tx, v.updated_at).map_err(StoreError::from)?;
            with_it(&tx)?;
            tx.commit().map_err(StoreError::from)?;
            Ok(true)
        })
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
        all_items(&self.conn())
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
        upsert_item(&self.conn(), r)
    }

    /// Inserts or replaces every row in one transaction: a failure on any of them leaves the database as it was.
    pub fn put_rows(&self, rows: &[RawRow]) -> StoreResult<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for r in rows {
            upsert_item(&tx, r)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// [`Store::put_rows`], and `meta` in the same transaction, if `check` accepts what the database holds: every item
    /// row, and the present value of that `meta` key. Nothing, not even another program, writes between the check and
    /// the commit. Returns whether it was written. With `meta`, it is on disk then: see [`Store::set_meta_flushed`].
    pub(crate) fn put_rows_if(
        &self,
        rows: &[RawRow],
        meta: Option<(&str, &str)>,
        check: impl FnOnce(&[RawRow], Option<&str>) -> bool,
    ) -> StoreResult<bool> {
        let write = |conn: &mut Connection| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let held = match meta {
                Some((key, _)) => read_meta(&tx, key)?,
                None => None,
            };
            if !check(&all_items(&tx)?, held.as_deref()) {
                return Ok(false);
            }
            for r in rows {
                upsert_item(&tx, r)?;
            }
            if let Some((key, value)) = meta {
                upsert_meta(&tx, key, value)?;
            }
            tx.commit()?;
            Ok(true)
        };
        if meta.is_some() { self.durably(write) } else { write(&mut self.conn()) }
    }

    /// Writes a `meta` value, on disk when this returns: a power loss can undo neither it nor anything committed before
    /// it. Other writes only reach that point with a later checkpoint. `value` must differ from the stored one: SQLite
    /// skips a write that changes nothing, and the flush with it.
    pub(crate) fn set_meta_flushed(&self, key: &str, value: &str) -> StoreResult<()> {
        self.durably(|conn| upsert_meta(conn, key, value))
    }

    /// Equal numbers: no clone of this handle applied a row from the sync server in between.
    pub(crate) fn remote_changes(&self) -> u64 {
        self.remote_changes.load(Ordering::SeqCst)
    }

    /// The database file, as SQLite resolved it.
    pub(crate) fn path(&self) -> StoreResult<PathBuf> {
        let conn = self.conn();
        let path = conn.path().filter(|p| !p.is_empty());
        Ok(path.map(PathBuf::from).ok_or_else(|| rusqlite::Error::InvalidPath(PathBuf::new()))?)
    }

    /// Brings what the log beside the closed database at `path` still holds into the database itself.
    pub(crate) fn merge_log(path: &Path) -> StoreResult<()> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(1000))?;
        // The log is only looked at once something is read.
        conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |_| Ok(()))?;
        Ok(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?)
    }

    /// Writes a complete copy of the database, as it is now, to `path`, which must not exist yet. Works while the
    /// database is in use. SQLite does not flush the copy to disk: the caller does.
    pub fn snapshot_to(&self, path: &Path) -> StoreResult<()> {
        snapshot(&self.conn(), path)
    }

    /// [`Store::snapshot_to`] of the database at `path` if this process has it open. Returns whether it has.
    pub(crate) fn snapshot_if_open(path: &Path, to: &Path) -> StoreResult<bool> {
        let Ok(path) = path.canonicalize() else { return Ok(false) };
        let conn = {
            let open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
            open.iter().filter(|(at, _)| *at == path).find_map(|(_, conn)| conn.upgrade())
        };
        let Some(conn) = conn else { return Ok(false) };
        snapshot(&conn.lock().unwrap_or_else(PoisonError::into_inner), to)?;
        Ok(true)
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
        read_meta(&self.conn(), key)
    }

    /// Writes a `meta` value.
    pub fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        upsert_meta(&self.conn(), key, value)
    }

    /// Applies a verified row from the sync server, last-write-wins by `updated_at`, in one
    /// transaction so a local write cannot land between the comparison and the write. A clean
    /// local row older than `r` is replaced; a clean local row newer than `r` means the server
    /// sent an old version, which is refused. An unpushed local edit survives only when strictly
    /// newer; on a tie the server's version wins.
    pub fn apply_remote(&self, r: &RawRow) -> StoreResult<ApplyOutcome> {
        self.apply_remote_unless(r, |_| None)
    }

    /// [`Store::apply_remote`] for a row whose content may say more than its date: `remote_wins`, given the local row,
    /// decides unless it returns `None`. A local row that wins although it is not the later one is pushed again. The
    /// closure must not use this store.
    pub fn apply_remote_unless(
        &self,
        r: &RawRow,
        remote_wins: impl FnOnce(&RawRow) -> Option<bool>,
    ) -> StoreResult<ApplyOutcome> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let local = tx
            .query_row(
                &format!("SELECT {ITEM_COLUMNS} FROM items WHERE id = ?1"),
                params![r.id],
                read_item,
            )
            .optional()?;
        let decided = local.as_ref().and_then(remote_wins);
        let by_date = decided.is_none();
        let outcome = match &local {
            Some(l) if decided == Some(false) && (l.dirty || l.updated_at <= r.updated_at) => {
                tx.execute("UPDATE items SET rev = ?2, dirty = 1 WHERE id = ?1", params![r.id, r.rev])?;
                ApplyOutcome::KeptLocal
            }
            Some(_) if decided == Some(false) => ApplyOutcome::Replay,
            Some(l) if by_date && l.updated_at > r.updated_at && l.dirty => {
                tx.execute("UPDATE items SET rev = ?2 WHERE id = ?1", params![r.id, r.rev])?;
                ApplyOutcome::KeptLocal
            }
            Some(l) if by_date && l.updated_at > r.updated_at => ApplyOutcome::Replay,
            Some(l)
                if !l.dirty
                    && l.updated_at == r.updated_at
                    && l.kind == r.kind
                    && l.deleted == r.deleted
                    && l.ciphertext == r.ciphertext =>
            {
                tx.execute("UPDATE items SET rev = ?2 WHERE id = ?1", params![r.id, r.rev])?;
                ApplyOutcome::Unchanged
            }
            _ => {
                tx.execute(
                    &format!(
                        "INSERT INTO items ({ITEM_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0) \
                         ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, rev = excluded.rev, \
                         ciphertext = excluded.ciphertext, deleted = excluded.deleted, \
                         updated_at = excluded.updated_at, dirty = 0"
                    ),
                    params![
                        r.id,
                        r.kind,
                        r.rev,
                        r.ciphertext,
                        r.deleted as i64,
                        r.updated_at
                    ],
                )?;
                // Before the commit: one that reports an error may still have happened.
                self.remote_changes.fetch_add(1, Ordering::SeqCst);
                ApplyOutcome::Applied
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Records that the version of `id` stamped `pushed_updated_at` is stored on the server at
    /// `rev`. The revision is always kept, so the next push builds on it; the dirty flag clears
    /// only if the row was not edited again while the push was in flight.
    pub fn mark_synced(&self, id: &str, rev: i64, pushed_updated_at: i64) -> StoreResult<()> {
        self.conn().execute(
            "UPDATE items SET rev = ?2, \
             dirty = CASE WHEN updated_at = ?3 THEN 0 ELSE 1 END WHERE id = ?1",
            params![id, rev, pushed_updated_at],
        )?;
        Ok(())
    }

    /// The server holds none of this device's rows any more (it lost its vault): every row, tombstones included, is
    /// pushed again as new, and the next pull starts from the beginning. Timestamps and ciphertexts are kept.
    pub fn mark_all_for_upload(&self) -> StoreResult<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute("UPDATE items SET dirty = 1, rev = 0", [])?;
        tx.execute("DELETE FROM meta WHERE key = ?1", params![META_LAST_PULLED_REV])?;
        tx.commit()?;
        Ok(())
    }

    /// Turns a local vault into an account vault in one transaction: its new vault row, the account item, the end of
    /// [`Store::pending_account`], this device's id, the account it belongs to, and every item marked for upload
    /// ([`Store::mark_all_for_upload`]), so a crash can never leave an account vault whose items do not go up. A queued
    /// row is dropped with the old one, whatever its date: it was made before the account and would keep out every later
    /// row of it. Applies only while the vault row is still the one stamped
    /// `expected_updated_at`; returns whether it was applied. On disk when this returns.
    pub fn complete_account_setup(
        &self,
        expected_updated_at: i64,
        v: &VaultRow,
        account_item: &RawRow,
        device_id: &str,
        account: &str,
    ) -> StoreResult<bool> {
        self.replace_vault_row(expected_updated_at, v, |tx| {
            upsert_item(tx, account_item)?;
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_VAULT])?;
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_ACCOUNT])?;
            for (key, value) in [(META_DEVICE_ID, device_id), (META_ACCOUNT, account)] {
                upsert_meta(tx, key, value)?;
            }
            tx.execute("UPDATE items SET dirty = 1, rev = 0", [])?;
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_LAST_PULLED_REV])?;
            Ok(())
        })
    }

    /// Points a row at the server revision its next push must replace.
    pub fn set_base_rev(&self, id: &str, rev: i64) -> StoreResult<()> {
        self.conn().execute(
            "UPDATE items SET rev = ?2 WHERE id = ?1",
            params![id, rev],
        )?;
        Ok(())
    }

    /// Highest server revision pulled so far; 0 before the first pull.
    pub fn last_pulled_rev(&self) -> StoreResult<i64> {
        Ok(self
            .meta(META_LAST_PULLED_REV)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    pub fn set_last_pulled_rev(&self, rev: i64) -> StoreResult<()> {
        self.set_meta(META_LAST_PULLED_REV, &rev.to_string())
    }

    /// Account details sent to the server and not confirmed yet, as sealed by the vault. Never synced.
    pub fn pending_account(&self) -> StoreResult<Option<String>> {
        self.meta(META_PENDING_ACCOUNT)
    }

    /// On disk when this returns.
    pub fn set_pending_account(&self, sealed: &str) -> StoreResult<()> {
        self.durably(|conn| upsert_meta(conn, META_PENDING_ACCOUNT, sealed))
    }

    /// Account details no longer waited for, as sealed by the vault: the server may hold them after all. Never synced.
    pub fn parked_accounts(&self) -> StoreResult<Option<String>> {
        self.meta(META_PARKED_ACCOUNTS)
    }

    /// Replaces [`Store::parked_accounts`], which now holds what [`Store::pending_account`] did, and ends that one.
    pub fn park_pending_account(&self, sealed: &str) -> StoreResult<()> {
        self.durably(|conn| {
            let tx = conn.transaction()?;
            upsert_meta(&tx, META_PARKED_ACCOUNTS, sealed)?;
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_ACCOUNT])?;
            Ok(tx.commit()?)
        })
    }

    /// A newer vault row received from the server and not yet adopted.
    pub fn pending_vault(&self) -> StoreResult<Option<VaultRow>> {
        Ok(self
            .meta(META_PENDING_VAULT)?
            .and_then(|json| serde_json::from_str(&json).ok()))
    }

    /// Queues `pending`, but only while the local vault row is still the one stamped
    /// `snapshot_updated_at` and older than `pending`. A local row not pushed yet is no exception:
    /// when both devices changed the password, the later change wins. Otherwise a local password
    /// change won the race and any queued row is dropped. A row already queued that is at least as
    /// new stays: replaying an earlier password change cannot undo a later one. Returns whether it
    /// was queued.
    pub fn set_pending_vault(&self, pending: &VaultRow, snapshot_updated_at: i64) -> StoreResult<bool> {
        let json = serde_json::to_string(pending).expect("VaultRow serializes");
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let superseded = vault_superseded(&tx, snapshot_updated_at, pending.updated_at)?;
        let held: Option<i64> = tx
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_PENDING_VAULT],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|json| serde_json::from_str::<VaultRow>(&json).ok())
            .map(|held| held.updated_at);
        let queued = superseded && held.is_none_or(|at| at < pending.updated_at);
        if queued {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![META_PENDING_VAULT, json],
            )?;
        } else if !superseded {
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_VAULT])?;
        }
        tx.commit()?;
        Ok(queued)
    }

    /// Replaces the vault row with the queued `pending` row (stored clean), under the same
    /// condition as [`Store::set_pending_vault`] and only if `pending` is still what is queued.
    /// Returns whether it was promoted; then it is on disk.
    pub fn promote_pending_vault(&self, pending: &VaultRow, snapshot_updated_at: i64) -> StoreResult<bool> {
        self.durably(|conn| {
            let tx = conn.transaction()?;
            let queued: Option<VaultRow> = tx
                .query_row(
                    "SELECT value FROM meta WHERE key = ?1",
                    params![META_PENDING_VAULT],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|json| serde_json::from_str(&json).ok());
            if queued.as_ref() != Some(pending) || !vault_superseded(&tx, snapshot_updated_at, pending.updated_at)? {
                return Ok(false);
            }
            tx.execute("DELETE FROM vault", [])?;
            tx.execute(
                "INSERT INTO vault (vault_id, salt, kdf_params, wrapped_key, key_check, updated_at, dirty, mac) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                params![
                    pending.vault_id,
                    pending.salt,
                    pending.kdf_params,
                    pending.wrapped_key,
                    pending.key_check,
                    pending.updated_at,
                    pending.mac
                ],
            )?;
            tx.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_VAULT])?;
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn discard_pending_vault(&self) -> StoreResult<()> {
        self.conn()
            .execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_VAULT])?;
        Ok(())
    }
}

fn snapshot(conn: &Connection, path: &Path) -> StoreResult<()> {
    let name = path.to_str().ok_or_else(|| rusqlite::Error::InvalidPath(path.to_owned()))?;
    conn.execute("VACUUM INTO ?1", params![name])?;
    Ok(())
}

/// Deletes the queued vault row unless it is newer than the vault row just stored, stamped `updated_at`: it can never be
/// adopted any more, and it still wraps the vault key with credentials that were just retired.
fn drop_retired_pending(conn: &Connection, updated_at: i64) -> rusqlite::Result<()> {
    let queued: Option<VaultRow> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", params![META_PENDING_VAULT], |r| r.get::<_, String>(0))
        .optional()?
        .and_then(|json| serde_json::from_str(&json).ok());
    if queued.is_some_and(|queued| queued.updated_at <= updated_at) {
        conn.execute("DELETE FROM meta WHERE key = ?1", params![META_PENDING_VAULT])?;
    }
    Ok(())
}

/// Whether the vault row is still the one stamped `updated_at` (pushed or not) and older than a row
/// stamped `newer_updated_at`.
fn vault_superseded(conn: &Connection, updated_at: i64, newer_updated_at: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM vault WHERE updated_at = ?1 AND updated_at < ?2)",
        params![updated_at, newer_updated_at],
        |r| r.get(0),
    )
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

    /// A power failure cannot be staged here. What decides whether a commit survives one is the setting in force while it
    /// runs, so the transactions themselves record it.
    #[test]
    fn a_change_of_what_opens_the_vault_is_flushed_to_disk_before_it_returns() {
        const FULL: i64 = 2;
        const NORMAL: i64 = 1;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        store.put_vault_row(&vault_row(10)).unwrap();
        for event in ["INSERT", "UPDATE"] {
            let sql = format!(
                "CREATE TEMP TRIGGER on_{event} AFTER {event} ON main.vault BEGIN \
                 INSERT INTO seen SELECT synchronous FROM pragma_synchronous; END"
            );
            store.conn().execute_batch(&format!("CREATE TEMP TABLE IF NOT EXISTS seen (level INTEGER); {sql}")).unwrap();
        }
        let levels = || -> (Vec<i64>, i64) {
            let conn = store.conn();
            let mut stmt = conn.prepare("DELETE FROM seen RETURNING level").unwrap();
            let seen = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
            (seen, conn.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap())
        };

        assert!(store.replace_vault_row_if(10, &vault_row(20)).unwrap());
        assert_eq!(levels(), (vec![FULL], NORMAL), "changing the credentials here");
        assert!(store.set_pending_vault(&vault_row(30), 20).unwrap());
        assert!(store.promote_pending_vault(&vault_row(30), 20).unwrap());
        assert_eq!(levels(), (vec![FULL], NORMAL), "taking over a change made elsewhere");
        assert!(store.complete_account_setup(30, &vault_row(40), &row("a", "account_secret", false), "d", "l").unwrap());
        assert_eq!(levels(), (vec![FULL], NORMAL), "setting up an account");
        // Refused changes do not leave the slower setting behind.
        assert!(!store.replace_vault_row_if(10, &vault_row(50)).unwrap());
        assert_eq!(levels(), (vec![], NORMAL));
    }

    fn vault_row(updated_at: i64) -> VaultRow {
        VaultRow {
            vault_id: "v".into(),
            salt: vec![1; 16],
            kdf_params: "{}".into(),
            wrapped_key: vec![2; 72],
            key_check: vec![3; 57],
            updated_at,
            mac: vec![4; 40],
            dirty: false,
        }
    }

    #[test]
    fn an_older_vault_row_never_replaces_a_newer_one_already_queued() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&db_path(dir.path())).unwrap();
        store.put_vault_row(&vault_row(10)).unwrap();
        assert!(store.set_pending_vault(&vault_row(30), 10).unwrap());

        // An earlier password change replayed after a later one was queued.
        assert!(!store.set_pending_vault(&vault_row(20), 10).unwrap());
        assert_eq!(store.pending_vault().unwrap(), Some(vault_row(30)));
        assert!(store.set_pending_vault(&vault_row(40), 10).unwrap());
        assert_eq!(store.pending_vault().unwrap(), Some(vault_row(40)));
    }
}

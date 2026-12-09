//! Accounts mode: one vault database per account under `<data>/tenants/<id>.sqlite`.
//!
//! A tenant is a plain `Store`, the same schema token mode uses. Open stores are cached;
//! evicting one is safe because in-flight requests keep their own `Arc<Store>`.

use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use altor_proto::VaultDoc;
use moka::sync::Cache;
use rusqlite::{Connection, OpenFlags};

use crate::control::{Control, ControlError};
use crate::store::{PutOutcome, Store, StoreError};

pub const TENANTS_DIR: &str = "tenants";
/// Deleted and reset tenants wait here, one entry dir each, until the grace period is over.
pub const TRASH_DIR: &str = "trash";
/// Locked by `serve` for its whole run and by every CLI command that moves or deletes tenant
/// files, so two processes never move the same account's files at once.
pub const DATA_DIR_LOCK_FILE: &str = "serve.lock";
const CACHE_CAPACITY: u64 = 256;
const CACHE_IDLE: Duration = Duration::from_secs(10 * 60);
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug)]
pub enum TenantError {
    /// The id is not `[a-z0-9]{10,32}`; refused before it is joined into any path.
    InvalidId,
    /// No tenant file exists for this id.
    NotFound,
    Io(std::io::Error),
    Store(StoreError),
    Control(ControlError),
}

impl std::fmt::Display for TenantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId => write!(f, "invalid tenant id"),
            Self::NotFound => write!(f, "tenant not found"),
            Self::Io(e) => write!(f, "tenant file error: {e}"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Control(e) => write!(f, "{e}"),
        }
    }
}

impl From<ControlError> for TenantError {
    fn from(e: ControlError) -> Self {
        Self::Control(e)
    }
}

/// Why a tenant went to trash. Reset entries are file-only: the account lives on under the
/// same id, so purging one must never touch control rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrashKind {
    Delete,
    Reset,
}

impl TrashKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "delete",
            Self::Reset => "reset",
        }
    }
}

/// A trash entry, the dir `trash/<id>-<unix_ms>-<kind>/` holding one tenant's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    pub id: String,
    pub at_ms: i64,
    pub kind: TrashKind,
}

impl TrashEntry {
    pub fn new(id: &str, at_ms: i64, kind: TrashKind) -> Self {
        Self { id: id.to_owned(), at_ms, kind }
    }

    pub fn name(&self) -> String {
        format!("{}-{}-{}", self.id, self.at_ms, self.kind.as_str())
    }

    /// Accepts only what `name` produces for a valid tenant id, so a parsed entry is safe to
    /// join into a path and anything else under `trash/` is never touched.
    pub fn parse(name: &str) -> Option<Self> {
        let mut parts = name.splitn(3, '-');
        let (id, at, kind) = (parts.next()?, parts.next()?, parts.next()?);
        if !is_valid_tenant_id(id) || at.is_empty() || !at.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let kind = match kind {
            "delete" => TrashKind::Delete,
            "reset" => TrashKind::Reset,
            _ => return None,
        };
        Some(Self { id: id.to_owned(), at_ms: at.parse().ok()?, kind })
    }
}

/// What a move into trash did. `Pending` leaves the tenant file where it is (Windows refuses
/// to rename a file another handle still has open); the caller keeps the move recorded and
/// it is retried later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveOutcome {
    Moved,
    Pending,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    /// Recorded moves finished by this run.
    pub moved: usize,
    /// Recorded moves that still failed.
    pub still_pending: usize,
    /// Trash entries removed.
    pub purged: usize,
}

impl std::error::Error for TenantError {}

impl From<StoreError> for TenantError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// What `TenantRegistry::create` did.
#[derive(Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    /// This call created the tenant file and stored the vault document.
    Created,
    /// The file already existed (holding this vault, or no vault yet). A caller rolling back
    /// a failed registration must not delete it: it is not this call's file.
    Existed,
    /// The existing file holds a different vault; nothing was written.
    VaultMismatch,
}

/// Only lowercase ASCII letters and digits: no separator (`/`, `\`), dot or drive prefix can
/// reach the path join, on any platform.
pub fn is_valid_tenant_id(id: &str) -> bool {
    (10..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Takes the data-dir lock (`DATA_DIR_LOCK_FILE`) without waiting. `None` while another
/// process holds it; the lock lasts as long as the returned file stays open.
pub fn lock_data_dir(data_dir: &Path) -> std::io::Result<Option<File>> {
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(data_dir.join(DATA_DIR_LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// Proof that `TenantRegistry::lock` is held; see there.
pub struct TenantLock<'a> {
    _guard: MutexGuard<'a, ()>,
}

pub struct TenantRegistry {
    root: PathBuf,
    trash: PathBuf,
    cache: Cache<String, Arc<Store>>,
    /// Serialises registrations and moves into trash in this process. Under it, a
    /// `pending_setup` account has no other registration in flight and has never been active,
    /// so a tenant file it already has is left over from an earlier attempt that died midway;
    /// and a recorded move cannot take a tenant file a registration has just made.
    files: Mutex<()>,
}

impl TenantRegistry {
    /// `data_dir` is the accounts-mode data dir; tenant files live in its `tenants/` subdir.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            root: data_dir.as_ref().join(TENANTS_DIR),
            trash: data_dir.as_ref().join(TRASH_DIR),
            cache: Cache::builder().max_capacity(CACHE_CAPACITY).time_to_idle(CACHE_IDLE).build(),
            files: Mutex::new(()),
        }
    }

    /// Held across a registration and across every move into trash.
    pub fn lock(&self) -> TenantLock<'_> {
        TenantLock { _guard: self.files.lock().unwrap_or_else(PoisonError::into_inner) }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.sqlite"))
    }

    /// The tenant's store. Never creates a tenant file: only `create` does.
    pub fn get(&self, id: &str) -> Result<Arc<Store>, TenantError> {
        if !is_valid_tenant_id(id) {
            return Err(TenantError::InvalidId);
        }
        if let Some(store) = self.cache.get(id) {
            return Ok(store);
        }
        let path = self.path(id);
        if !path.is_file() {
            return Err(TenantError::NotFound);
        }
        let store = Store::open(&path)?;
        // Two concurrent first opens settle on one shared store.
        Ok(self.cache.entry(id.to_owned()).or_insert_with(|| Arc::new(store)).into_value())
    }

    /// Creates the tenant file and stores `doc` as its vault-id anchor. Reports whether this
    /// call created the file, so a failed registration only ever removes a file it made.
    pub fn create(&self, id: &str, doc: &VaultDoc) -> Result<CreateOutcome, TenantError> {
        if !is_valid_tenant_id(id) {
            return Err(TenantError::InvalidId);
        }
        std::fs::create_dir_all(&self.root).map_err(TenantError::Io)?;
        // create_new is atomic: of two concurrent calls exactly one sees the file as its own.
        let created = match OpenOptions::new().write(true).create_new(true).open(self.path(id)) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(TenantError::Io(e)),
        };
        if created {
            // A store still cached under this id belongs to a file that was moved away (by
            // another process, e.g. the CLI); it must not stand in for the new file.
            self.cache.invalidate(id);
        }
        let store = self.get(id)?;
        if !created {
            match store.get_vault()? {
                Some(current) if current.vault_id == doc.vault_id => return Ok(CreateOutcome::Existed),
                Some(_) => return Ok(CreateOutcome::VaultMismatch),
                None => {}
            }
        }
        Ok(match store.put_vault(doc)? {
            PutOutcome::VaultMismatch => CreateOutcome::VaultMismatch,
            PutOutcome::Stored | PutOutcome::Stale(_) if created => CreateOutcome::Created,
            PutOutcome::Stored | PutOutcome::Stale(_) => CreateOutcome::Existed,
        })
    }

    /// Drops the cached store, e.g. before the tenant file is moved away.
    pub fn invalidate(&self, id: &str) {
        self.cache.invalidate(id);
    }

    /// Deletes a tenant file (and its WAL side files). Only for a file the caller's own
    /// `create` reported as `Created` (a failed registration rolls back what it made), or one
    /// a registration of a never-activated account found left over from an earlier attempt.
    pub fn remove_created(&self, id: &str) -> Result<(), TenantError> {
        if !is_valid_tenant_id(id) {
            return Err(TenantError::InvalidId);
        }
        // Close the cached connection first: an open SQLite file cannot be deleted on Windows.
        self.cache.invalidate(id);
        self.cache.run_pending_tasks();
        let path = self.path(id);
        for suffix in ["-wal", "-shm", ""] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            match std::fs::remove_file(PathBuf::from(file)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(TenantError::Io(e)),
            }
        }
        Ok(())
    }

    /// Bytes the tenant's database and its WAL take on disk; 0 without a tenant file.
    pub fn storage_bytes(&self, id: &str) -> u64 {
        if !is_valid_tenant_id(id) {
            return 0;
        }
        let db = self.path(id);
        ["", "-wal"]
            .into_iter()
            .filter_map(|suffix| std::fs::metadata(side_file(&db, suffix)).ok())
            .map(|m| m.len())
            .sum()
    }

    /// Moves the tenant's files into `trash/<entry>/`. The live file is never unlinked: the
    /// cached store is dropped, the WAL folded in through a fresh connection, then the
    /// database and its side files are renamed. A handler already holding the old store
    /// finishes against the renamed file (POSIX); nothing opens the old path again. The entry
    /// dir is made even when there is no file, so a purge still finds it. Any IO failure
    /// leaves the remaining files in place and reports `Pending`; calling again with the same
    /// entry finishes the move. Callers hold `lock`.
    pub fn move_to_trash(&self, entry: &TrashEntry) -> Result<MoveOutcome, TenantError> {
        if !is_valid_tenant_id(&entry.id) {
            return Err(TenantError::InvalidId);
        }
        self.cache.invalidate(&entry.id);
        self.cache.run_pending_tasks();
        let db = self.path(&entry.id);
        checkpoint(&db);
        let dir = self.trash.join(entry.name());
        let moved = std::fs::create_dir_all(&dir).and_then(|()| {
            for suffix in ["", "-wal", "-shm"] {
                let target = dir.join(format!("{}.sqlite{suffix}", entry.id));
                match std::fs::rename(side_file(&db, suffix), target) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        match moved {
            Ok(()) => Ok(MoveOutcome::Moved),
            Err(e) => {
                tracing::warn!("tenant {} stays in place until the move is retried: {e}", entry.id);
                Ok(MoveOutcome::Pending)
            }
        }
    }

    /// Retries the move recorded for account `id` (`trash_pending` = `entry_name`) and clears
    /// the record once it is done.
    pub fn finish_pending_move(
        &self,
        control: &Control,
        id: &str,
        entry_name: &str,
    ) -> Result<MoveOutcome, TenantError> {
        let held = self.lock();
        self.finish_pending_move_locked(&held, control, id, entry_name)
    }

    /// `finish_pending_move` for a caller already holding `lock`. The record is read again
    /// first: one that no longer names `entry_name` was finished (or replaced) since the caller
    /// read it, and the file now in `tenants/` may belong to a new registration, so nothing is
    /// moved and `Moved` is reported.
    pub fn finish_pending_move_locked(
        &self,
        _held: &TenantLock<'_>,
        control: &Control,
        id: &str,
        entry_name: &str,
    ) -> Result<MoveOutcome, TenantError> {
        let entry = TrashEntry::parse(entry_name)
            .filter(|e| e.id == id)
            .ok_or_else(|| ControlError::Corrupt(format!("trash_pending of account {id}")))?;
        if control.trash_pending(id)?.as_deref() != Some(entry_name) {
            return Ok(MoveOutcome::Moved);
        }
        let outcome = self.move_to_trash(&entry)?;
        if outcome == MoveOutcome::Moved {
            control.clear_trash_pending(id, entry_name)?;
        }
        Ok(outcome)
    }

    /// Retries every recorded move; returns `(moved, still pending)`. One record that cannot
    /// be read does not stop the others.
    pub fn retry_pending(&self, control: &Control) -> Result<(usize, usize), TenantError> {
        let (mut moved, mut pending) = (0, 0);
        for (id, entry_name) in control.pending_trash_moves()? {
            match self.finish_pending_move(control, &id, &entry_name) {
                Ok(MoveOutcome::Moved) => moved += 1,
                Ok(MoveOutcome::Pending) => pending += 1,
                Err(e) => {
                    tracing::error!("cannot retry the trash move of account {id}: {e}");
                    pending += 1;
                }
            }
        }
        Ok((moved, pending))
    }

    /// Retries recorded moves, then removes trash entries older than `grace_days` on the
    /// control clock. A `-delete` entry takes the account's control rows with it, but only
    /// while the account is still `deleted`; a `-reset` entry is files only. An entry whose
    /// move is still recorded as pending is kept.
    pub fn purge_trash(&self, control: &Control, grace_days: u32) -> Result<PurgeReport, TenantError> {
        let (moved, still_pending) = self.retry_pending(control)?;
        let mut report = PurgeReport { moved, still_pending, purged: 0 };
        let pending: HashSet<String> = control.pending_trash_moves()?.into_iter().map(|(_, entry)| entry).collect();
        let cutoff = control.now_ms() - i64::from(grace_days) * DAY_MS;
        let dir = match std::fs::read_dir(&self.trash) {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
            Err(e) => return Err(TenantError::Io(e)),
        };
        for item in dir {
            let item = item.map_err(TenantError::Io)?;
            let name = item.file_name();
            let Some(entry) = name.to_str().and_then(TrashEntry::parse) else { continue };
            if entry.at_ms >= cutoff || pending.contains(&entry.name()) || !item.path().is_dir() {
                continue;
            }
            if entry.kind == TrashKind::Delete {
                // Rows first: if removing the files fails, the next run still finds the entry.
                if let Err(e) = control.purge_deleted_account(&entry.id) {
                    tracing::error!("cannot purge the rows of deleted account {}: {e}", entry.id);
                    continue;
                }
            }
            match std::fs::remove_dir_all(item.path()) {
                Ok(()) => report.purged += 1,
                Err(e) => tracing::error!("cannot remove trash entry {}: {e}", entry.name()),
            }
        }
        Ok(report)
    }
}

/// `db` with `suffix` appended to its file name (`-wal`, `-shm`, or `""` for `db` itself).
fn side_file(db: &Path, suffix: &str) -> PathBuf {
    let mut file = db.as_os_str().to_owned();
    file.push(suffix);
    PathBuf::from(file)
}

/// Folds the WAL into the database file, so the moved database is complete on its own. Best
/// effort: the WAL is moved along with it, so a checkpoint that cannot run loses nothing.
fn checkpoint(db: &Path) {
    if !db.is_file() {
        return;
    }
    let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
    else {
        return;
    };
    let _ = conn.busy_timeout(Duration::from_secs(1));
    if let Err(e) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())) {
        tracing::warn!("checkpoint before moving {} failed: {e}", db.display());
    }
}

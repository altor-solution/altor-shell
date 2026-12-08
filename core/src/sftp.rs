//! SFTP over the pooled SSH connection: one shared channel per connection, the file operations that run on it, the
//! pure per-view state that drops stale listings, and the one safe way to turn a name the server chose into a path
//! on this machine.
//!
//! Every view, transfer and edit of one host talks through a single SFTP channel: OpenSSH counts shells and SFTP
//! channels against the same `MaxSessions` limit, so a channel per view would starve the shells.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::{Config as SftpConfig, RawSftpSession};
use russh_sftp::protocol::{FileAttributes, FileType, SftpHandle, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, watch};

use crate::sftp_edit::EditUpdate;
use crate::sftp_transfer::TransferUpdate;
use crate::ssh::{ConnKey, Connection, Lease, TabId};

/// How long the server may take to answer one request. The library default (10 s) is too short for a loaded server,
/// yet still ends well before the keepalive (about 2 minutes) declares a silent connection dead.
pub const REQUEST_TIMEOUT_SECS: u64 = 30;
/// Entries a listing may hold; a server that streams more is cut off rather than exhausting memory.
pub const MAX_LISTING: usize = 100_000;
/// Folder levels a recursive delete descends.
const MAX_DELETE_DEPTH: usize = 64;

/// Who keeps the SFTP channel of a connection open. The channel closes when its last user leaves.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SftpUser {
    View(TabId),
    Transfers,
    Edit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsErrorKind {
    NotFound,
    PermissionDenied,
    Exists,
    NotEmpty,
    Busy,
    /// The channel or the connection under it is gone, or the server stopped answering.
    Disconnected,
    TooLarge,
    /// A name the server chose cannot be used as a local file name.
    UnsafeName,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsError {
    pub kind: FsErrorKind,
    pub message: String,
}

impl FsError {
    pub fn new(kind: FsErrorKind, message: impl Into<String>) -> FsError {
        FsError { kind, message: message.into() }
    }

    pub fn disconnected() -> FsError {
        FsError::new(FsErrorKind::Disconnected, "the connection is gone")
    }
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FsError {}

/// What a link points at, when that could be found out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Dir,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Dir,
    File,
    /// A link is never reported as its target's kind; `target_kind` is `None` for a broken link.
    Symlink { target_kind: Option<TargetKind> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEntry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix seconds; 0 when the server did not say.
    pub mtime: u64,
    /// Permission bits (`0o7777`).
    pub mode: u32,
}

impl FsEntry {
    /// A folder, or a link to one: what the listing puts first and what opens when activated.
    pub fn is_dir_like(&self) -> bool {
        matches!(self.kind, EntryKind::Dir | EntryKind::Symlink { target_kind: Some(TargetKind::Dir) })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsOp {
    /// `seq` comes back with the listing so a view can tell a late answer from the current one.
    List { dir: String, seq: u64 },
    Stat { path: String },
    Mkdir { path: String },
    Rename { from: String, to: String },
    Chmod { path: String, mode: u32 },
    /// A link is removed as a link, never followed, whatever `recursive` says.
    Delete { path: String, recursive: bool },
    FreeSpace { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsReply {
    Listing { dir: String, seq: u64, entries: Vec<FsEntry> },
    Entry(FsEntry),
    /// Bytes available to this user; `None` when the server cannot say.
    Space(Option<u64>),
    Done,
}

/// Notifications from the SFTP side to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpEvent {
    /// `user` may use the connection's channel; `home` is the server's idea of the starting folder.
    Opened { key: ConnKey, user: SftpUser, generation: u64, home: String },
    OpenFailed { key: ConnKey, user: SftpUser, generation: u64, error: FsError },
    Done { key: ConnKey, generation: u64, user: SftpUser, op_id: u64, result: Result<FsReply, FsError> },
    /// Something changed in `dir`: every view of it should reload.
    Changed { key: ConnKey, dir: String },
    /// A queued upload or download changed state.
    Transfer(TransferUpdate),
    /// An edit session of a server file moved on.
    Edit(EditUpdate),
}

// ---------------------------------------------------------------------------------------------------------------
// Shared channels

/// A connection that can carry an SFTP channel.
pub trait SftpOpener: Connection {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Opens the `sftp` subsystem and returns its byte stream.
    fn open_sftp(&self) -> impl Future<Output = Result<Self::Stream, String>> + Send;
}

pub(crate) struct Ready {
    pub(crate) session: RawSftpSession,
    home: String,
}

type OpenOutcome = Option<Result<Arc<Ready>, FsError>>;

enum State {
    /// An open in flight; later users wait on it instead of opening again.
    Opening(watch::Receiver<OpenOutcome>),
    Ready(Arc<Ready>),
}

struct Slot {
    /// Tells this slot from a later one of the same connection when an old open finishes.
    id: u64,
    users: HashSet<SftpUser>,
    state: State,
    /// Dropped with the slot, which ends the task watching the connection for its death.
    _watch: oneshot::Sender<()>,
}

#[derive(Default)]
struct Slots {
    by_conn: HashMap<(ConnKey, u64), Slot>,
    next_id: u64,
}

/// The SFTP channels of every connection, one per `(ConnKey, generation)`.
#[derive(Clone)]
pub struct SftpChannels {
    slots: Arc<Mutex<Slots>>,
    emit: Arc<dyn Fn(SftpEvent) + Send + Sync>,
    timeout_secs: u64,
    /// Remote paths a transfer reads or writes, counted per connection: they and the folders above them cannot be
    /// renamed or deleted until the transfer lets go.
    busy: Arc<Mutex<HashMap<ConnKey, HashMap<String, usize>>>>,
}

impl SftpChannels {
    pub fn new(emit: impl Fn(SftpEvent) + Send + Sync + 'static, request_timeout_secs: u64) -> SftpChannels {
        let busy = Arc::default();
        SftpChannels { slots: Arc::default(), emit: Arc::new(emit), timeout_secs: request_timeout_secs, busy }
    }

    /// Adds `user` to the connection's channel, opening it when nobody has; answered with `Opened` or `OpenFailed`.
    /// Must run inside a tokio runtime.
    pub fn open<C: SftpOpener>(&self, conn: Arc<C>, lease: Lease, user: SftpUser) {
        let slot_key = (lease.key.clone(), lease.generation);
        match self.join(conn, lease, user.clone()) {
            Ok(ready) => {
                let (key, generation) = slot_key;
                (self.emit)(SftpEvent::Opened { key, user, generation, home: ready.home.clone() });
            }
            Err(done) => {
                tokio::spawn(self.clone().announce(slot_key, user, done));
            }
        }
    }

    /// Adds `user` to the connection's channel like `open`, but hands the session back instead of announcing it: the
    /// transfer queue drives the channel itself rather than one `run` at a time.
    pub(crate) async fn session<C: SftpOpener>(
        &self,
        conn: Arc<C>,
        lease: Lease,
        user: SftpUser,
    ) -> Result<Arc<Ready>, FsError> {
        let mut done = match self.join(conn, lease, user) {
            Ok(ready) => return Ok(ready),
            Err(done) => done,
        };
        match done.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone().unwrap_or_else(|| Err(FsError::disconnected())),
            Err(_) => Err(FsError::disconnected()),
        }
    }

    /// Registers `user` on the channel: the ready session, or the outcome to wait for while it is still opening.
    fn join<C: SftpOpener>(
        &self,
        conn: Arc<C>,
        lease: Lease,
        user: SftpUser,
    ) -> Result<Arc<Ready>, watch::Receiver<OpenOutcome>> {
        let slot_key = (lease.key, lease.generation);
        let mut slots = self.lock();
        if let Some(slot) = slots.by_conn.get_mut(&slot_key) {
            slot.users.insert(user);
            return match &slot.state {
                State::Opening(done) => Err(done.clone()),
                State::Ready(ready) => Ok(ready.clone()),
            };
        }
        let id = slots.next_id;
        slots.next_id += 1;
        let (done_tx, done_rx) = watch::channel(None);
        let (watch_tx, watch_rx) = oneshot::channel();
        let state = State::Opening(done_rx.clone());
        slots.by_conn.insert(slot_key.clone(), Slot { id, users: HashSet::from([user]), state, _watch: watch_tx });
        drop(slots);
        tokio::spawn(self.clone().establish(conn, slot_key, id, done_tx, watch_rx));
        Err(done_rx)
    }

    /// Hands `event` to whoever listens to this runtime's SFTP side.
    pub(crate) fn emit(&self, event: SftpEvent) {
        (self.emit)(event);
    }

    /// Counts `path` of connection `key` as in use by a transfer once more.
    pub(crate) fn mark_busy(&self, key: &ConnKey, path: &str) {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        *busy.entry(key.clone()).or_default().entry(path.to_owned()).or_insert(0) += 1;
    }

    /// Takes back one `mark_busy` of `path`.
    pub(crate) fn unmark_busy(&self, key: &ConnKey, path: &str) {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(paths) = busy.get_mut(key) else { return };
        if let Some(count) = paths.get_mut(path) {
            *count -= 1;
            if *count == 0 {
                paths.remove(path);
            }
        }
        if paths.is_empty() {
            busy.remove(key);
        }
    }

    /// Whether `path` is, or holds, something a transfer on `key` is using.
    fn is_busy(&self, key: &ConnKey, path: &str) -> bool {
        let busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        busy.get(key).is_some_and(|paths| paths.keys().any(|used| is_same_or_ancestor(path, used)))
    }

    /// Takes `user` off every channel of `key`; a channel nobody uses any more is closed.
    pub fn close(&self, key: &ConnKey, user: &SftpUser) {
        let mut abandoned = Vec::new();
        {
            let mut slots = self.lock();
            let keys: Vec<_> = slots.by_conn.keys().filter(|(k, _)| k == key).cloned().collect();
            for slot_key in keys {
                let Some(slot) = slots.by_conn.get_mut(&slot_key) else { continue };
                slot.users.remove(user);
                if slot.users.is_empty() {
                    abandoned.extend(slots.by_conn.remove(&slot_key));
                }
            }
        }
        for slot in abandoned {
            close_slot(slot);
        }
    }

    /// A channel that stopped answering is closed for every user, so the next open makes a new one instead of
    /// handing the stuck one back.
    pub(crate) fn evict(&self, key: &ConnKey, ready: &Arc<Ready>) {
        let slot = {
            let mut slots = self.lock();
            let stuck = slots.by_conn.iter().find(|((k, _), slot)| {
                k == key && matches!(&slot.state, State::Ready(r) if Arc::ptr_eq(r, ready))
            });
            let slot_key = stuck.map(|(slot_key, _)| slot_key.clone());
            slot_key.and_then(|slot_key| slots.by_conn.remove(&slot_key))
        };
        slot.into_iter().for_each(close_slot);
    }

    /// Runs `op` on the channel of connection `generation`; always answered with `Done`, preceded by one `Changed`
    /// per folder the operation altered. An old or unknown generation answers `Disconnected` without any traffic.
    pub fn run(&self, key: ConnKey, generation: u64, user: SftpUser, op_id: u64, op: FsOp) {
        let moved = match &op {
            FsOp::Rename { from, .. } => Some(from),
            FsOp::Delete { path, .. } => Some(path),
            _ => None,
        };
        if moved.is_some_and(|path| self.is_busy(&key, path)) {
            let result = Err(FsError::new(FsErrorKind::Busy, "a transfer is using it"));
            (self.emit)(SftpEvent::Done { key, generation, user, op_id, result });
            return;
        }
        let ready = match self.lock().by_conn.get(&(key.clone(), generation)).map(|slot| &slot.state) {
            Some(State::Ready(ready)) => Some(ready.clone()),
            _ => None,
        };
        let emit = self.emit.clone();
        tokio::spawn(async move {
            let result = match ready {
                Some(ready) => execute(&ready.session, op).await,
                None => Err(FsError::disconnected()),
            };
            let result = result.map(|(reply, changed)| {
                for dir in changed {
                    emit(SftpEvent::Changed { key: key.clone(), dir });
                }
                reply
            });
            emit(SftpEvent::Done { key, generation, user, op_id, result });
        });
    }

    /// Opens the session for slot `id`, publishes the outcome and then watches the connection until it dies.
    async fn establish<C: SftpOpener>(
        self,
        conn: Arc<C>,
        slot_key: (ConnKey, u64),
        id: u64,
        done: watch::Sender<OpenOutcome>,
        watch_end: oneshot::Receiver<()>,
    ) {
        let outcome = open_session(&*conn, self.timeout_secs).await.map(Arc::new);
        {
            let mut slots = self.lock();
            let current = slots.by_conn.get_mut(&slot_key).filter(|slot| slot.id == id);
            match (current, &outcome) {
                (Some(slot), Ok(ready)) => slot.state = State::Ready(ready.clone()),
                (Some(_), Err(_)) => {
                    slots.by_conn.remove(&slot_key);
                }
                // Every user left while it was opening.
                (None, Ok(ready)) => {
                    let _ = ready.session.close_session();
                }
                (None, Err(_)) => {}
            }
        }
        let opened = outcome.is_ok();
        done.send_replace(Some(outcome));
        if opened {
            tokio::select! {
                () = conn.lost() => self.forget(&slot_key, id),
                _ = watch_end => {}
            }
        }
    }

    /// Tells `user` how its open went, unless it has left in the meantime.
    async fn announce(self, slot_key: (ConnKey, u64), user: SftpUser, mut done: watch::Receiver<OpenOutcome>) {
        let outcome = match done.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone(),
            Err(_) => None,
        };
        let (key, generation) = slot_key.clone();
        let event = match outcome {
            Some(Ok(ready)) => {
                let present = self.lock().by_conn.get(&slot_key).is_some_and(|slot| slot.users.contains(&user));
                if !present {
                    return;
                }
                SftpEvent::Opened { key, user, generation, home: ready.home.clone() }
            }
            Some(Err(error)) => SftpEvent::OpenFailed { key, user, generation, error },
            None => SftpEvent::OpenFailed { key, user, generation, error: FsError::disconnected() },
        };
        (self.emit)(event);
    }

    /// The connection died: its channel goes, and later operations on that generation find nothing.
    fn forget(&self, slot_key: &(ConnKey, u64), id: u64) {
        let slot = {
            let mut slots = self.lock();
            match slots.by_conn.get(slot_key) {
                Some(slot) if slot.id == id => slots.by_conn.remove(slot_key),
                _ => None,
            }
        };
        slot.into_iter().for_each(close_slot);
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn close_slot(slot: Slot) {
    if let State::Ready(ready) = slot.state {
        let _ = ready.session.close_session();
    }
}

async fn open_session<C: SftpOpener>(conn: &C, timeout_secs: u64) -> Result<Ready, FsError> {
    let stream = conn.open_sftp().await.map_err(|e| FsError::new(FsErrorKind::Other, e))?;
    let session = RawSftpSession::new_with_config(stream, SftpConfig { request_timeout_secs: timeout_secs, ..SftpConfig::default() });
    session.init().await.map_err(fs_error)?;
    let names = session.realpath(".").await.map_err(fs_error)?;
    let home = names.files.into_iter().next().map_or_else(|| "/".to_owned(), |f| f.filename);
    Ok(Ready { session, home })
}

// ---------------------------------------------------------------------------------------------------------------
// File operations

pub(crate) fn fs_error(e: SftpError) -> FsError {
    match &e {
        SftpError::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => FsError::new(FsErrorKind::NotFound, "no such file or folder"),
            StatusCode::PermissionDenied => FsError::new(FsErrorKind::PermissionDenied, "permission denied"),
            StatusCode::NoConnection | StatusCode::ConnectionLost => FsError::disconnected(),
            code => {
                let message = if status.error_message.is_empty() { code.to_string() } else { status.error_message.clone() };
                FsError::new(FsErrorKind::Other, message)
            }
        },
        // A closed session, a broken stream and a server that stopped answering all read as a lost connection.
        SftpError::Timeout | SftpError::IO(_) | SftpError::UnexpectedBehavior(_) => {
            FsError::new(FsErrorKind::Disconnected, e.to_string())
        }
        _ => FsError::new(FsErrorKind::Other, e.to_string()),
    }
}

pub(crate) fn is_eof(e: &SftpError) -> bool {
    matches!(e, SftpError::Status(status) if status.status_code == StatusCode::Eof)
}

type Outcome = Result<(FsReply, Vec<String>), FsError>;

async fn execute(s: &RawSftpSession, op: FsOp) -> Outcome {
    match op {
        FsOp::List { dir, seq } => {
            let entries = list(s, &dir).await?;
            Ok((FsReply::Listing { dir, seq, entries }, Vec::new()))
        }
        FsOp::Stat { path } => {
            let attrs = s.lstat(path.as_str()).await.map_err(fs_error)?.attrs;
            let entry = entry_of(s, &path, remote_name(&path).to_owned(), &attrs).await;
            Ok((FsReply::Entry(entry), Vec::new()))
        }
        FsOp::Mkdir { path } => {
            ensure_absent(s, &path).await?;
            s.mkdir(path.as_str(), FileAttributes::empty()).await.map_err(fs_error)?;
            Ok((FsReply::Done, vec![remote_parent(&path)]))
        }
        FsOp::Rename { from, to } => {
            ensure_absent(s, &to).await?;
            s.rename(from.as_str(), to.as_str()).await.map_err(fs_error)?;
            let mut changed = vec![remote_parent(&from)];
            let target_parent = remote_parent(&to);
            if !changed.contains(&target_parent) {
                changed.push(target_parent);
            }
            Ok((FsReply::Done, changed))
        }
        FsOp::Chmod { path, mode } => {
            let attrs = FileAttributes { permissions: Some(mode & 0o7777), ..FileAttributes::empty() };
            s.setstat(path.as_str(), attrs).await.map_err(fs_error)?;
            Ok((FsReply::Done, vec![remote_parent(&path)]))
        }
        FsOp::Delete { path, recursive } => {
            delete(s, &path, recursive).await?;
            Ok((FsReply::Done, vec![remote_parent(&path)]))
        }
        FsOp::FreeSpace { path } => match s.statvfs(path.as_str()).await {
            Ok(v) => Ok((FsReply::Space(Some(v.fragment_size.saturating_mul(v.blocks_avail))), Vec::new())),
            Err(SftpError::Status(status))
                if matches!(status.status_code, StatusCode::OpUnsupported | StatusCode::BadMessage) =>
            {
                Ok((FsReply::Space(None), Vec::new()))
            }
            Err(e) => Err(fs_error(e)),
        },
    }
}

/// SFTP v3 has no "exists" status, so creating over something is checked for first.
async fn ensure_absent(s: &RawSftpSession, path: &str) -> Result<(), FsError> {
    match s.lstat(path).await {
        Ok(_) => Err(FsError::new(FsErrorKind::Exists, format!("{} already exists", remote_name(path)))),
        Err(e) => match fs_error(e) {
            e if e.kind == FsErrorKind::NotFound => Ok(()),
            e => Err(e),
        },
    }
}

/// The names in `dir` with their attributes, `.` / `..` and names that cannot be one path component left out.
pub(crate) async fn read_dir(s: &RawSftpSession, dir: &str) -> Result<Vec<(String, FileAttributes)>, FsError> {
    let handle = s.opendir(dir).await.map_err(fs_error)?.handle;
    let result = read_batches(s, &handle).await;
    let _ = s.close(handle).await;
    result
}

async fn read_batches(s: &RawSftpSession, handle: &SftpHandle) -> Result<Vec<(String, FileAttributes)>, FsError> {
    let mut found = Vec::new();
    let mut seen = 0usize;
    loop {
        let batch = match s.readdir(handle.clone()).await {
            Ok(batch) => batch,
            Err(e) if is_eof(&e) => break,
            Err(e) => return Err(fs_error(e)),
        };
        if batch.files.is_empty() {
            break;
        }
        // Counted before filtering: a server cannot stream `.` forever either.
        seen += batch.files.len();
        if seen > MAX_LISTING {
            return Err(FsError::new(FsErrorKind::TooLarge, format!("the folder holds more than {MAX_LISTING} entries")));
        }
        found.extend(batch.files.into_iter().filter(|f| is_plain_name(&f.filename)).map(|f| (f.filename, f.attrs)));
    }
    Ok(found)
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

async fn list(s: &RawSftpSession, dir: &str) -> Result<Vec<FsEntry>, FsError> {
    let raw = read_dir(s, dir).await?;
    let mut entries = Vec::with_capacity(raw.len());
    for (name, attrs) in raw {
        let path = remote_join(dir, &name);
        entries.push(entry_of(s, &path, name, &attrs).await);
    }
    entries.sort_by(|a, b| {
        b.is_dir_like()
            .cmp(&a.is_dir_like())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

/// One `stat` per link finds what it points at; everything else is described by its own attributes.
async fn entry_of(s: &RawSftpSession, path: &str, name: String, attrs: &FileAttributes) -> FsEntry {
    let kind = match attrs.file_type() {
        FileType::Dir => EntryKind::Dir,
        FileType::File | FileType::Other => EntryKind::File,
        FileType::Symlink => {
            let target_kind = match s.stat(path).await {
                Ok(target) if target.attrs.is_dir() => Some(TargetKind::Dir),
                Ok(_) => Some(TargetKind::File),
                Err(_) => None,
            };
            EntryKind::Symlink { target_kind }
        }
    };
    FsEntry {
        name,
        kind,
        size: attrs.size.unwrap_or(0),
        mtime: attrs.mtime.map_or(0, u64::from),
        mode: attrs.permissions.unwrap_or(0) & 0o7777,
    }
}

async fn delete(s: &RawSftpSession, path: &str, recursive: bool) -> Result<(), FsError> {
    let attrs = s.lstat(path).await.map_err(fs_error)?.attrs;
    if attrs.file_type() != FileType::Dir {
        // A file, or a link: the link itself goes, never what it points at.
        return s.remove(path).await.map(drop).map_err(fs_error);
    }
    if !recursive {
        if !read_dir(s, path).await?.is_empty() {
            return Err(FsError::new(FsErrorKind::NotEmpty, format!("{} is not empty", remote_name(path))));
        }
        return s.rmdir(path).await.map(drop).map_err(fs_error);
    }
    // Folders are emptied depth-first along one path: files and links are removed up to the first sub-folder, which
    // is entered; a folder found empty is removed and its parent listed again. Only that path and one listing are held,
    // however big the tree. A child found to be a link is unlinked and never entered.
    let mut path_down = vec![path.to_owned()];
    while let Some(dir) = path_down.last().cloned() {
        if path_down.len() > MAX_DELETE_DEPTH + 1 {
            return Err(FsError::new(FsErrorKind::Other, "the folder tree is too deep to delete"));
        }
        let mut sub = None;
        for (name, _) in read_dir(s, &dir).await? {
            let child = remote_join(&dir, &name);
            if s.lstat(child.as_str()).await.map_err(fs_error)?.attrs.file_type() == FileType::Dir {
                sub = Some(child);
                break;
            }
            s.remove(child).await.map_err(fs_error)?;
        }
        match sub {
            Some(sub) => path_down.push(sub),
            None => {
                s.rmdir(dir).await.map_err(fs_error)?;
                path_down.pop();
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Per-view state

/// What one Files tab shows and which answers it still wants. Pure: the caller does the I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesView {
    dir: String,
    seq: u64,
    generation: u64,
}

impl FilesView {
    pub fn new(generation: u64, dir: impl Into<String>) -> FilesView {
        FilesView { dir: dir.into(), seq: 0, generation }
    }

    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Shows `dir` from now on; the returned `seq` goes into the `List` request.
    pub fn navigate(&mut self, dir: impl Into<String>) -> u64 {
        self.dir = dir.into();
        self.seq += 1;
        self.seq
    }

    /// Whether a listing answering `seq` on connection `generation` is still wanted: not superseded by a later
    /// navigation and not from a connection that has since been replaced.
    pub fn accept(&self, generation: u64, seq: u64) -> bool {
        generation == self.generation && seq >= self.seq
    }

    /// The connection was replaced: answers of the old one are refused from now on. Returns the folder to reload.
    pub fn reconnected(&mut self, generation: u64) -> String {
        self.generation = generation;
        self.dir.clone()
    }

    /// The folder to fall back to when listing the current one failed with `kind`: its parent, when it has vanished.
    pub fn list_failed(&self, kind: FsErrorKind) -> Option<String> {
        (kind == FsErrorKind::NotFound && !self.dir.trim_end_matches('/').is_empty()).then(|| remote_parent(&self.dir))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Paths

/// `name` inside the remote folder `dir`. Remote paths are always `/`-separated, whatever this machine uses.
pub fn remote_join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

/// The folder holding `path`; the root is its own parent.
pub fn remote_parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) => "/".to_owned(),
        Some(i) => trimmed[..i].to_owned(),
        None if path.starts_with('/') => "/".to_owned(),
        None => ".".to_owned(),
    }
}

/// The last component of `path`.
pub fn remote_name(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// Whether `ancestor` is `path` or a folder above it, compared component by component: `/a/b` is not above `/a/bc`.
pub fn is_same_or_ancestor(ancestor: &str, path: &str) -> bool {
    let mut below = path.split('/').filter(|c| !c.is_empty());
    ancestor.split('/').filter(|c| !c.is_empty()).all(|c| below.next() == Some(c))
}

/// `remote_name` as a path inside `dest_dir` — the only way a name chosen by a server becomes a local path. Refuses
/// anything that is not one plain, writable file name on Windows and Unix alike, and re-checks after joining that
/// the result sits directly in `dest_dir`.
pub fn local_child(dest_dir: &Path, remote_name: &str) -> Result<PathBuf, FsError> {
    let unsafe_name = || FsError::new(FsErrorKind::UnsafeName, format!("{remote_name:?} is not a safe file name"));
    let forbidden = |c: char| matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c < ' ' || c == '\u{7f}';
    if remote_name.is_empty()
        || remote_name == "."
        || remote_name == ".."
        || remote_name.chars().any(forbidden)
        || remote_name.ends_with(['.', ' '])
        || is_device_name(remote_name)
    {
        return Err(unsafe_name());
    }
    let child = dest_dir.join(remote_name);
    if child.parent() == Some(dest_dir) { Ok(child) } else { Err(unsafe_name()) }
}

/// Windows device names, which open a device instead of a file whatever their extension.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let numbered = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    numbered.is_some_and(|n| matches!(n, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}

/// A local path in the form to compare destinations by: NTFS and APFS ignore case and trailing dots and spaces.
pub fn local_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase().trim_end_matches(['.', ' ']).to_owned()
}

// ---------------------------------------------------------------------------------------------------------------
// Tests

/// A russh-sftp server over a temp folder, with knobs to make it misbehave. Links are kept in memory so the tests
/// do not need the privilege Windows asks for to create real ones.
#[cfg(test)]
pub(crate) mod test_server {
    use std::collections::HashMap;
    use std::io;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use russh_sftp::extensions::{POSIX_RENAME, PosixRenameExtension, Statvfs};
    use russh_sftp::protocol::{
        Attrs, Data, ExtendedReply, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status, StatusCode,
    };
    use russh_sftp::server::{Handler, StatusReply};

    use super::{remote_name, remote_parent};

    /// Run once by the server when a knob fires.
    pub type Hook = Box<dyn FnOnce() + Send>;

    /// Entries per `readdir` answer of an endless folder.
    const ENDLESS_BATCH: u64 = 500;

    #[derive(Default)]
    pub struct Knobs {
        /// Paths (and everything below) where listing, mkdir, rename and remove are refused.
        pub deny: Mutex<Vec<String>>,
        /// A folder whose listing never gets an answer, and never closes the session.
        pub stall: Mutex<Option<String>>,
        /// A folder that streams new entries for ever.
        pub endless: Mutex<Option<String>>,
        /// Link path -> target path.
        pub links: Mutex<HashMap<String, String>>,
        /// Permission bits requested by `setstat`.
        pub chmods: Mutex<Vec<(String, u32)>>,
        pub no_statvfs: AtomicBool,
        /// Sessions served so far.
        pub opened: AtomicUsize,
        /// Sessions still running.
        pub live: AtomicUsize,
        /// Bytes served by reads plus bytes received by writes, over every session.
        pub transferred: AtomicU64,
        /// Runs once, when `transferred` first reaches the threshold: drops the connection, creates a file
        /// mid-transfer and the like.
        pub on_transfer: Mutex<Option<(u64, Hook)>>,
        /// The next write is not answered until `release` is notified, and the session serves nothing meanwhile: an
        /// outage that closes nothing, lasting for as long as the test likes.
        pub hold_write: AtomicBool,
        pub release: tokio::sync::Notify,
        /// The first write once `transferred` reaches this is acknowledged but never applied — the hole a server
        /// applying pipelined writes out of order leaves when it dies between two of them.
        pub lose_write_at: Mutex<Option<u64>>,
        /// File handles open for writing now, and the most ever open at once.
        pub open_writes: AtomicUsize,
        pub peak_writes: AtomicUsize,
        /// Permission bits by path, in place of what the file system reports; set by `fsetstat`, moved by renames.
        pub modes: Mutex<HashMap<String, u32>>,
        /// Path -> real path of a regular file served under another name, for names this machine cannot hold.
        pub aliases: Mutex<HashMap<String, String>>,
        /// Folder -> that many made-up sub-folders (`e0`, `e1`, …) listed after its real entries; they exist nowhere else.
        pub extra: Mutex<HashMap<String, u64>>,
        /// Paths whose `stat` fails while `lstat` still answers.
        pub failing_stat: Mutex<Vec<String>>,
        /// Folder -> that many made-up empty files (`m0`, `m1`, …) it lists, describes and lets be removed, so a huge
        /// tree costs no disk.
        pub made_up_files: Mutex<HashMap<String, u64>>,
        /// Made-up files removed so far.
        pub removed: Mutex<std::collections::HashSet<String>>,
    }

    enum Dir {
        Files(Vec<File>),
        Endless(u64),
    }

    struct OpenFile {
        file: std::fs::File,
        path: String,
        write: bool,
    }

    pub struct FsHandler {
        root: PathBuf,
        knobs: Arc<Knobs>,
        dirs: HashMap<String, Dir>,
        files: HashMap<String, OpenFile>,
        next: u32,
    }

    impl FsHandler {
        pub fn new(root: PathBuf, knobs: Arc<Knobs>) -> FsHandler {
            knobs.opened.fetch_add(1, Ordering::SeqCst);
            knobs.live.fetch_add(1, Ordering::SeqCst);
            FsHandler { root, knobs, dirs: HashMap::new(), files: HashMap::new(), next: 0 }
        }

        fn real(&self, path: &str) -> PathBuf {
            let path = self.knobs.aliases.lock().unwrap().get(path).cloned().unwrap_or_else(|| path.to_owned());
            self.root.join(path.trim_start_matches('/'))
        }

        /// Counts `bytes` moved and runs the `on_transfer` hook once its threshold is reached.
        fn moved(&self, bytes: usize) {
            let total = self.knobs.transferred.fetch_add(bytes as u64, Ordering::SeqCst) + bytes as u64;
            let hook = {
                let mut hook = self.knobs.on_transfer.lock().unwrap();
                if hook.as_ref().is_some_and(|(at, _)| total >= *at) { hook.take() } else { None }
            };
            if let Some((_, run)) = hook {
                run();
            }
        }

        fn with_mode(&self, path: &str, mut attrs: FileAttributes) -> FileAttributes {
            if let Some(mode) = self.knobs.modes.lock().unwrap().get(path) {
                attrs.permissions = Some(attrs.permissions.unwrap_or(0) & !0o7777 | mode);
            }
            attrs
        }

        fn open_file(&mut self, handle: &SftpHandle) -> Result<&mut OpenFile, StatusReply> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            self.files.get_mut(&key).ok_or_else(|| StatusCode::Failure.into())
        }

        /// A rename moves the permission bits recorded for the old name, and drops any recorded for what it replaced.
        fn move_mode(&self, from: &str, to: &str) {
            let mut modes = self.knobs.modes.lock().unwrap();
            match modes.remove(from) {
                Some(mode) => modes.insert(to.to_owned(), mode),
                None => modes.remove(to),
            };
        }

        fn denied(&self, path: &str) -> bool {
            self.knobs.deny.lock().unwrap().iter().any(|d| path == d || path.starts_with(&format!("{d}/")))
        }

        fn target_of(&self, path: &str) -> String {
            self.knobs.links.lock().unwrap().get(path).cloned().unwrap_or_else(|| path.to_owned())
        }

        fn is_link(&self, path: &str) -> bool {
            self.knobs.links.lock().unwrap().contains_key(path)
        }

        /// Whether `path` is one of the made-up files, not yet removed.
        fn is_made_up(&self, path: &str) -> bool {
            let count = self.knobs.made_up_files.lock().unwrap().get(&remote_parent(path)).copied().unwrap_or(0);
            let index = remote_name(path).strip_prefix('m').and_then(|n| n.parse::<u64>().ok());
            index.is_some_and(|n| n < count) && !self.knobs.removed.lock().unwrap().contains(path)
        }

        fn attrs_of(&self, path: &str) -> Result<FileAttributes, StatusReply> {
            if self.is_made_up(path) {
                let mut attrs = FileAttributes::empty();
                attrs.set_regular(true);
                return Ok(attrs);
            }
            if self.is_link(path) {
                let mut attrs = FileAttributes::empty();
                attrs.set_symlink(true);
                return Ok(attrs);
            }
            let meta = std::fs::symlink_metadata(self.real(path)).map_err(io_status)?;
            Ok(self.with_mode(path, FileAttributes::from(&meta)))
        }
    }

    impl Drop for FsHandler {
        fn drop(&mut self) {
            self.knobs.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn ok(id: u32) -> Status {
        Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
    }

    fn io_status(e: io::Error) -> StatusReply {
        match e.kind() {
            io::ErrorKind::NotFound => StatusCode::NoSuchFile.into(),
            io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied.into(),
            _ => StatusCode::Failure.with_message(e.to_string()),
        }
    }

    impl Handler for FsHandler {
        type Error = StatusReply;

        fn unimplemented(&self) -> StatusReply {
            StatusCode::OpUnsupported.into()
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusReply> {
            let path = if path == "." { "/".to_owned() } else { self.target_of(&path) };
            Ok(Name { id, files: vec![File::dummy(path)] })
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, StatusReply> {
            if self.knobs.stall.lock().unwrap().as_deref() == Some(path.as_str()) {
                std::future::pending::<()>().await;
            }
            if self.denied(&path) {
                return Err(StatusCode::PermissionDenied.into());
            }
            let dir = if self.knobs.endless.lock().unwrap().as_deref() == Some(path.as_str()) {
                Dir::Endless(0)
            } else {
                let mut files = vec![File::new(".", FileAttributes::dummy()), File::new("..", FileAttributes::dummy())];
                for entry in std::fs::read_dir(self.real(&self.target_of(&path))).map_err(io_status)? {
                    let entry = entry.map_err(io_status)?;
                    let attrs = FileAttributes::from(&entry.metadata().map_err(io_status)?);
                    files.push(File::new(entry.file_name().to_string_lossy().into_owned(), attrs));
                }
                let links = self.knobs.links.lock().unwrap().clone();
                for link in links.keys().filter(|l| remote_parent(l) == path) {
                    let mut attrs = FileAttributes::empty();
                    attrs.set_symlink(true);
                    files.push(File::new(remote_name(link), attrs));
                }
                let aliases = self.knobs.aliases.lock().unwrap().clone();
                for alias in aliases.keys().filter(|a| remote_parent(a) == path) {
                    files.push(File::new(remote_name(alias), self.attrs_of(alias)?));
                }
                let extra = self.knobs.extra.lock().unwrap().get(&path).copied().unwrap_or(0);
                files.extend((0..extra).map(|n| File::dummy(format!("e{n}"))));
                let made_up = self.knobs.made_up_files.lock().unwrap().get(&path).copied().unwrap_or(0);
                for name in (0..made_up).map(|n| format!("m{n}")) {
                    if self.is_made_up(&super::remote_join(&path, &name)) {
                        let mut attrs = FileAttributes::empty();
                        attrs.set_regular(true);
                        files.push(File { filename: name, longname: String::new(), attrs });
                    }
                }
                Dir::Files(files)
            };
            self.next += 1;
            let handle = format!("d{}", self.next);
            self.dirs.insert(handle.clone(), dir);
            Ok(Handle { id, handle: handle.into() })
        }

        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, StatusReply> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            match self.dirs.get_mut(&key) {
                Some(Dir::Files(files)) if files.is_empty() => Err(StatusCode::Eof.into()),
                Some(Dir::Files(files)) => {
                    let batch = files.len().min(ENDLESS_BATCH as usize);
                    Ok(Name { id, files: files.drain(..batch).collect() })
                }
                Some(Dir::Endless(next)) => {
                    let files = (*next..*next + ENDLESS_BATCH).map(|n| File::dummy(format!("f{n}"))).collect();
                    *next += ENDLESS_BATCH;
                    Ok(Name { id, files })
                }
                None => Err(StatusCode::Failure.into()),
            }
        }

        async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, StatusReply> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            self.dirs.remove(&key);
            if self.files.remove(&key).is_some_and(|f| f.write) {
                self.knobs.open_writes.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(ok(id))
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Handle, StatusReply> {
            if self.denied(&filename) {
                return Err(StatusCode::PermissionDenied.into());
            }
            let path = self.target_of(&filename);
            let file = std::fs::OpenOptions::from(pflags).open(self.real(&path)).map_err(io_status)?;
            let write = pflags.contains(OpenFlags::WRITE);
            if write {
                let now = self.knobs.open_writes.fetch_add(1, Ordering::SeqCst) + 1;
                self.knobs.peak_writes.fetch_max(now, Ordering::SeqCst);
            }
            self.next += 1;
            let handle = format!("f{}", self.next);
            self.files.insert(handle.clone(), OpenFile { file, path, write });
            Ok(Handle { id, handle: handle.into() })
        }

        async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, StatusReply> {
            let open = self.open_file(&handle)?;
            open.file.seek(SeekFrom::Start(offset)).map_err(io_status)?;
            let mut data = Vec::with_capacity(len as usize);
            (&mut open.file).take(u64::from(len)).read_to_end(&mut data).map_err(io_status)?;
            if data.is_empty() {
                return Err(StatusCode::Eof.into());
            }
            self.moved(data.len());
            Ok(Data { id, data })
        }

        async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, StatusReply> {
            let before = self.knobs.transferred.load(Ordering::SeqCst);
            if self.knobs.hold_write.swap(false, Ordering::SeqCst) {
                self.knobs.release.notified().await;
            }
            let lost = {
                let mut lose = self.knobs.lose_write_at.lock().unwrap();
                if lose.is_some_and(|at| before >= at) { lose.take().is_some() } else { false }
            };
            if !lost {
                let open = self.open_file(&handle)?;
                open.file.seek(SeekFrom::Start(offset)).map_err(io_status)?;
                open.file.write_all(&data).map_err(io_status)?;
            }
            self.moved(data.len());
            Ok(ok(id))
        }

        async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, StatusReply> {
            let open = self.open_file(&handle)?;
            let path = open.path.clone();
            let attrs = FileAttributes::from(&open.file.metadata().map_err(io_status)?);
            Ok(Attrs { id, attrs: self.with_mode(&path, attrs) })
        }

        async fn fsetstat(&mut self, id: u32, handle: SftpHandle, attrs: FileAttributes) -> Result<Status, StatusReply> {
            let path = self.open_file(&handle)?.path.clone();
            if let Some(mode) = attrs.permissions {
                self.knobs.modes.lock().unwrap().insert(path, mode & 0o7777);
            }
            Ok(ok(id))
        }

        async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, StatusReply> {
            Ok(Attrs { id, attrs: self.attrs_of(&path)? })
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusReply> {
            if self.knobs.failing_stat.lock().unwrap().contains(&path) {
                return Err(StatusCode::Failure.into());
            }
            Ok(Attrs { id, attrs: self.attrs_of(&self.target_of(&path))? })
        }

        async fn mkdir(&mut self, id: u32, path: String, _attrs: FileAttributes) -> Result<Status, StatusReply> {
            if self.denied(&path) {
                return Err(StatusCode::PermissionDenied.into());
            }
            std::fs::create_dir(self.real(&path)).map_err(io_status)?;
            Ok(ok(id))
        }

        async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, StatusReply> {
            if self.denied(&path) {
                return Err(StatusCode::PermissionDenied.into());
            }
            std::fs::remove_dir(self.real(&path)).map_err(io_status)?;
            Ok(ok(id))
        }

        async fn remove(&mut self, id: u32, filename: String) -> Result<Status, StatusReply> {
            if self.denied(&filename) {
                return Err(StatusCode::PermissionDenied.into());
            }
            if self.is_made_up(&filename) {
                self.knobs.removed.lock().unwrap().insert(filename);
                return Ok(ok(id));
            }
            if self.knobs.links.lock().unwrap().remove(&filename).is_none() {
                std::fs::remove_file(self.real(&filename)).map_err(io_status)?;
            }
            self.knobs.modes.lock().unwrap().remove(&filename);
            Ok(ok(id))
        }

        async fn rename(&mut self, id: u32, oldpath: String, newpath: String) -> Result<Status, StatusReply> {
            if self.denied(&oldpath) || self.denied(&newpath) {
                return Err(StatusCode::PermissionDenied.into());
            }
            // SFTP v3 refuses to rename over an existing name.
            if self.real(&newpath).exists() || self.is_link(&newpath) {
                return Err(StatusCode::Failure.into());
            }
            std::fs::rename(self.real(&oldpath), self.real(&newpath)).map_err(io_status)?;
            self.move_mode(&oldpath, &newpath);
            Ok(ok(id))
        }

        async fn setstat(&mut self, id: u32, path: String, attrs: FileAttributes) -> Result<Status, StatusReply> {
            self.attrs_of(&path)?;
            if let Some(mode) = attrs.permissions {
                self.knobs.chmods.lock().unwrap().push((path, mode));
            }
            Ok(ok(id))
        }

        async fn extended(&mut self, id: u32, request: String, data: Vec<u8>) -> Result<Packet, StatusReply> {
            if request == POSIX_RENAME {
                let mut bytes = data.into();
                let paths: PosixRenameExtension =
                    russh_sftp::de::from_bytes(&mut bytes).map_err(|_| StatusReply::from(StatusCode::BadMessage))?;
                if self.denied(&paths.oldpath) || self.denied(&paths.newpath) {
                    return Err(StatusCode::PermissionDenied.into());
                }
                std::fs::rename(self.real(&paths.oldpath), self.real(&paths.newpath)).map_err(io_status)?;
                self.move_mode(&paths.oldpath, &paths.newpath);
                return Ok(ok(id).into());
            }
            if request != "statvfs@openssh.com" || self.knobs.no_statvfs.load(Ordering::SeqCst) {
                return Err(StatusCode::OpUnsupported.into());
            }
            let space = Statvfs {
                block_size: 4096,
                fragment_size: 4096,
                blocks: 1000,
                blocks_free: 600,
                blocks_avail: 500,
                inodes: 0,
                inodes_free: 0,
                inodes_avail: 0,
                fs_id: 0,
                flags: 0,
                name_max: 255,
            };
            let data = russh_sftp::ser::to_bytes(&space).map_err(|_| StatusReply::from(StatusCode::Failure))?;
            Ok(ExtendedReply { id, data: data.to_vec() }.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use tokio::io::{DuplexStream, duplex};
    use tokio::sync::mpsc as tokio_mpsc;

    use super::test_server::{FsHandler, Knobs};
    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// A connection whose SFTP channel is an in-memory pipe to a server over a temp folder.
    struct FakeConn {
        root: PathBuf,
        knobs: Arc<Knobs>,
    }

    impl Connection for FakeConn {
        fn close(self: Arc<Self>) {}

        fn lost(&self) -> impl Future<Output = ()> + Send {
            std::future::pending()
        }
    }

    impl SftpOpener for FakeConn {
        type Stream = DuplexStream;

        fn open_sftp(&self) -> impl Future<Output = Result<DuplexStream, String>> + Send {
            let (root, knobs) = (self.root.clone(), self.knobs.clone());
            async move {
                let (near, far) = duplex(1 << 16);
                russh_sftp::server::run(far, FsHandler::new(root, knobs)).await;
                Ok(near)
            }
        }
    }

    struct Rig {
        dir: tempfile::TempDir,
        knobs: Arc<Knobs>,
        conn: Arc<FakeConn>,
        channels: SftpChannels,
        events: tokio_mpsc::UnboundedReceiver<SftpEvent>,
        lease: Lease,
        next_op: u64,
        /// Folders reported changed by the last operation.
        changed: Vec<String>,
    }

    impl Rig {
        fn new(timeout_secs: u64) -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let knobs = Arc::new(Knobs::default());
            let conn = Arc::new(FakeConn { root: dir.path().to_owned(), knobs: knobs.clone() });
            let (tx, events) = tokio_mpsc::unbounded_channel();
            let channels = SftpChannels::new(move |e| drop(tx.send(e)), timeout_secs);
            let lease = Lease { key: ConnKey::Host("h".into()), generation: 1 };
            Rig { dir, knobs, conn, channels, events, lease, next_op: 0, changed: Vec::new() }
        }

        fn start_open(&self, user: SftpUser) {
            self.channels.open(self.conn.clone(), self.lease.clone(), user);
        }

        async fn next_event(&mut self) -> SftpEvent {
            tokio::time::timeout(WAIT, self.events.recv()).await.expect("no event").expect("channels dropped")
        }

        async fn open(&mut self, user: SftpUser) -> SftpEvent {
            self.start_open(user);
            loop {
                let event = self.next_event().await;
                if matches!(event, SftpEvent::Opened { .. } | SftpEvent::OpenFailed { .. }) {
                    return event;
                }
            }
        }

        async fn op_on(&mut self, generation: u64, user: SftpUser, op: FsOp) -> Result<FsReply, FsError> {
            self.next_op += 1;
            let id = self.next_op;
            self.changed.clear();
            self.channels.run(self.lease.key.clone(), generation, user, id, op);
            loop {
                match self.next_event().await {
                    SftpEvent::Changed { dir, .. } => self.changed.push(dir),
                    SftpEvent::Done { op_id, result, .. } if op_id == id => return result,
                    _ => {}
                }
            }
        }

        async fn op(&mut self, op: FsOp) -> Result<FsReply, FsError> {
            self.op_on(1, SftpUser::View(1), op).await
        }

        async fn list(&mut self, dir: &str) -> Result<Vec<FsEntry>, FsError> {
            match self.op(FsOp::List { dir: dir.into(), seq: 1 }).await? {
                FsReply::Listing { entries, .. } => Ok(entries),
                other => panic!("not a listing: {other:?}"),
            }
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.dir.path().join(rel)
        }

        fn make_dir(&self, rel: &str) {
            std::fs::create_dir_all(self.path(rel)).unwrap();
        }

        fn make_file(&self, rel: &str) {
            std::fs::write(self.path(rel), b"x").unwrap();
        }
    }

    fn view(n: TabId) -> SftpUser {
        SftpUser::View(n)
    }

    async fn wait_until(mut done: impl FnMut() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition never became true");
    }

    fn names(entries: &[FsEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[tokio::test]
    async fn sftp_two_views_of_one_host_use_one_channel() {
        let mut rig = Rig::new(30);
        rig.make_file("a.txt");
        rig.start_open(view(1));
        rig.start_open(view(2));
        for _ in 0..2 {
            let event = rig.next_event().await;
            assert!(matches!(event, SftpEvent::Opened { ref home, generation: 1, .. } if home == "/"), "{event:?}");
        }
        assert_eq!(rig.knobs.opened.load(Ordering::SeqCst), 1, "one SFTP session for both views");

        rig.channels.close(&rig.lease.key, &view(1));
        let listed = rig.op_on(1, view(2), FsOp::List { dir: "/".into(), seq: 1 }).await;
        assert!(listed.is_ok(), "the other view keeps working: {listed:?}");
        assert_eq!(rig.knobs.live.load(Ordering::SeqCst), 1);

        rig.channels.close(&rig.lease.key, &view(2));
        let knobs = rig.knobs.clone();
        wait_until(|| knobs.live.load(Ordering::SeqCst) == 0).await;
    }

    #[tokio::test]
    async fn sftp_operation_on_a_replaced_connection_is_disconnected() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;

        let result = rig.op_on(2, view(1), FsOp::List { dir: "/".into(), seq: 1 }).await;

        assert_eq!(result.unwrap_err().kind, FsErrorKind::Disconnected);
    }

    #[test]
    fn sftp_late_listing_never_replaces_a_newer_one() {
        let mut view = FilesView::new(1, "/");
        let to_a = view.navigate("/a");
        let to_b = view.navigate("/b");

        assert!(!view.accept(1, to_a), "A's answer arrived after the user moved on to B");
        assert!(view.accept(1, to_b));

        let reload = view.reconnected(2);
        assert_eq!(reload, "/b");
        assert!(!view.accept(1, to_b), "a listing from the replaced connection is refused");
        assert!(view.accept(2, to_b));
    }

    #[tokio::test]
    async fn sftp_changes_made_in_one_view_reach_every_view_of_that_folder() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("d1");
        rig.make_dir("d2");
        rig.make_file("d1/f");

        rig.op(FsOp::Mkdir { path: "/new".into() }).await.unwrap();
        assert_eq!(rig.changed, ["/"]);

        rig.op(FsOp::Rename { from: "/d1/f".into(), to: "/d2/f".into() }).await.unwrap();
        assert_eq!(rig.changed, ["/d1", "/d2"], "a rename across folders refreshes both");

        rig.op(FsOp::Rename { from: "/d2/f".into(), to: "/d2/g".into() }).await.unwrap();
        assert_eq!(rig.changed, ["/d2"], "within one folder it is reported once");

        rig.op(FsOp::Chmod { path: "/d2/g".into(), mode: 0o100_600 }).await.unwrap();
        assert_eq!(rig.changed, ["/d2"]);
        assert_eq!(*rig.knobs.chmods.lock().unwrap(), [("/d2/g".to_owned(), 0o600)], "only permission bits are sent");

        rig.op(FsOp::Delete { path: "/d2/g".into(), recursive: false }).await.unwrap();
        assert_eq!(rig.changed, ["/d2"]);

        rig.make_file("d2/h");
        rig.op(FsOp::Delete { path: "/d2".into(), recursive: true }).await.unwrap();
        assert_eq!(rig.changed, ["/"], "deleting a tree refreshes only the folder that held it");
    }

    #[tokio::test]
    async fn sftp_denied_operation_reports_why_and_keeps_the_session() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("locked");
        rig.make_dir("open");
        rig.knobs.deny.lock().unwrap().push("/locked".into());

        let denied = rig.op(FsOp::Mkdir { path: "/locked/x".into() }).await.unwrap_err();
        assert_eq!(denied.kind, FsErrorKind::PermissionDenied);
        assert!(rig.changed.is_empty(), "nothing changed, so nothing to refresh");

        assert!(rig.list("/open").await.is_ok(), "the same channel still serves");
        assert_eq!(rig.knobs.opened.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sftp_deleting_a_non_empty_folder_needs_the_recursive_flag() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("t/sub");
        rig.make_file("t/sub/a.txt");

        let refused = rig.op(FsOp::Delete { path: "/t".into(), recursive: false }).await.unwrap_err();
        assert_eq!(refused.kind, FsErrorKind::NotEmpty);
        assert!(rig.path("t/sub/a.txt").exists(), "the tree is untouched");

        rig.op(FsOp::Delete { path: "/t".into(), recursive: true }).await.unwrap();
        assert!(!rig.path("t").exists());
    }

    #[tokio::test]
    async fn sftp_deleting_a_link_to_a_folder_removes_only_the_link() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("target");
        rig.make_file("target/keep.txt");
        rig.make_dir("tree");
        rig.make_file("tree/own.txt");
        {
            let mut links = rig.knobs.links.lock().unwrap();
            links.insert("/link".into(), "/target".into());
            links.insert("/tree/inner".into(), "/target".into());
        }

        rig.op(FsOp::Delete { path: "/link".into(), recursive: true }).await.unwrap();
        assert!(!rig.knobs.links.lock().unwrap().contains_key("/link"));
        assert!(rig.path("target/keep.txt").exists(), "what the link pointed at is intact");

        rig.op(FsOp::Delete { path: "/tree".into(), recursive: true }).await.unwrap();
        assert!(!rig.path("tree").exists());
        assert!(rig.knobs.links.lock().unwrap().is_empty());
        assert!(rig.path("target/keep.txt").exists(), "a link inside a deleted tree is unlinked, not followed");
    }

    #[test]
    fn sftp_vanished_folder_falls_back_to_its_nearest_parent() {
        let view = FilesView::new(1, "/a/b/c");
        assert_eq!(view.list_failed(FsErrorKind::NotFound).as_deref(), Some("/a/b"));
        assert_eq!(view.list_failed(FsErrorKind::PermissionDenied), None, "only a vanished folder falls back");

        assert_eq!(FilesView::new(1, "/a").list_failed(FsErrorKind::NotFound).as_deref(), Some("/"));
        assert_eq!(FilesView::new(1, "/").list_failed(FsErrorKind::NotFound), None, "nothing is above the root");
    }

    #[test]
    fn sftp_server_name_can_never_escape_the_download_folder() {
        let dest = tempfile::tempdir().unwrap();
        for name in [
            "..\\..\\x.bat", "../x", "a\\b", "a/b", "C:x", "x:stream", "con", "NUL.txt", "Com1.tar.gz", "COM¹", "lpt³",
            "CONOUT$", "name.", "name ", "a\x03b", "a\x7fb", "", ".", "..", "a*b", "a?b", "a|b", "a\"b", "a<b", "a>b",
        ] {
            let result = local_child(dest.path(), name);
            assert_eq!(result.map_err(|e| e.kind), Err(FsErrorKind::UnsafeName), "{name:?} must be refused");
        }
        for name in [".env", "README", "résumé.pdf", "com10", "console.log", "a b"] {
            assert_eq!(local_child(dest.path(), name).unwrap(), dest.path().join(name), "{name:?} is a fine name");
        }
    }

    #[test]
    fn sftp_destinations_differing_only_in_case_or_trailing_dots_compare_equal() {
        assert_eq!(local_key(Path::new("C:\\Dl\\Report.TXT")), local_key(Path::new("c:\\dl\\report.txt. ")));
        assert_ne!(local_key(Path::new("C:\\Dl\\a.txt")), local_key(Path::new("C:\\Dl\\b.txt")));
    }

    #[test]
    fn sftp_ancestor_check_never_matches_a_sibling_sharing_a_name_prefix() {
        assert!(is_same_or_ancestor("/a/b", "/a/b"));
        assert!(is_same_or_ancestor("/a/b", "/a/b/c/d"));
        assert!(is_same_or_ancestor("/", "/a"));
        assert!(!is_same_or_ancestor("/a/b", "/a/bc"), "copying /a/b into /a/bc is not copying it into itself");
        assert!(!is_same_or_ancestor("/a/b", "/a"));
        assert_eq!(remote_join("/", "x"), "/x");
        assert_eq!(remote_join("/a", "x"), "/a/x");
        assert_eq!((remote_parent("/a/b").as_str(), remote_parent("/a").as_str(), remote_name("/a/b/")), ("/a", "/", "b"));
    }

    #[tokio::test]
    async fn sftp_creating_something_that_already_exists_says_so() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("taken");
        rig.make_file("src.txt");
        rig.make_file("dst.txt");

        let mkdir = rig.op(FsOp::Mkdir { path: "/taken".into() }).await.unwrap_err();
        assert_eq!(mkdir.kind, FsErrorKind::Exists);
        let rename = rig.op(FsOp::Rename { from: "/src.txt".into(), to: "/dst.txt".into() }).await.unwrap_err();
        assert_eq!(rename.kind, FsErrorKind::Exists);

        assert!(rig.path("src.txt").exists() && rig.path("dst.txt").exists(), "nothing was changed");
        assert!(rig.changed.is_empty());
    }

    #[tokio::test]
    async fn sftp_listing_puts_folders_first_and_never_reports_a_link_as_its_target() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        rig.make_dir("Beta");
        rig.make_dir("alpha");
        rig.make_file("Zed.txt");
        rig.make_file("apple.txt");
        rig.make_dir("real");
        rig.knobs.links.lock().unwrap().insert("/linkdir".into(), "/real".into());
        rig.knobs.links.lock().unwrap().insert("/gone".into(), "/missing".into());

        let entries = rig.list("/").await.unwrap();

        assert_eq!(names(&entries), ["alpha", "Beta", "linkdir", "real", "apple.txt", "gone", "Zed.txt"]);
        let kind = |name: &str| entries.iter().find(|e| e.name == name).unwrap().kind;
        assert_eq!(kind("linkdir"), EntryKind::Symlink { target_kind: Some(TargetKind::Dir) });
        assert_eq!(kind("gone"), EntryKind::Symlink { target_kind: None });
        assert_eq!(kind("alpha"), EntryKind::Dir);
        assert_eq!(kind("apple.txt"), EntryKind::File);
        assert_eq!(entries.iter().find(|e| e.name == "apple.txt").unwrap().size, 1);
    }

    #[tokio::test]
    async fn sftp_server_streaming_a_folder_forever_cannot_exhaust_memory() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        *rig.knobs.endless.lock().unwrap() = Some("/endless".into());

        let error = rig.list("/endless").await.unwrap_err();

        assert_eq!(error.kind, FsErrorKind::TooLarge);
        assert!(rig.list("/").await.is_ok(), "the channel survives");
    }

    #[tokio::test]
    async fn sftp_deleting_a_tree_bigger_than_any_listing_removes_all_of_it() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;
        // Each folder fits one listing; together they hold more entries than one listing may, as a big
        // node_modules does.
        let per_folder = MAX_LISTING as u64 * 6 / 10;
        for dir in ["big/x", "big/x/inner", "big/y"] {
            rig.make_dir(dir);
        }
        for dir in ["/big/x", "/big/y"] {
            rig.knobs.made_up_files.lock().unwrap().insert(dir.into(), per_folder);
        }

        rig.op(FsOp::Delete { path: "/big".into(), recursive: true }).await.unwrap();

        assert!(!rig.path("big").exists(), "the whole tree is gone");
        assert_eq!(rig.knobs.removed.lock().unwrap().len() as u64, 2 * per_folder, "every file in it was removed");
    }

    #[tokio::test]
    async fn sftp_server_that_stops_answering_reads_as_disconnected() {
        let mut rig = Rig::new(1);
        rig.open(view(1)).await;
        *rig.knobs.stall.lock().unwrap() = Some("/stuck".into());

        let error = rig.list("/stuck").await.unwrap_err();

        assert_eq!(error.kind, FsErrorKind::Disconnected);
    }

    #[tokio::test]
    async fn sftp_free_space_is_unknown_when_the_server_cannot_say() {
        let mut rig = Rig::new(30);
        rig.open(view(1)).await;

        assert_eq!(rig.op(FsOp::FreeSpace { path: "/".into() }).await, Ok(FsReply::Space(Some(4096 * 500))));

        rig.knobs.no_statvfs.store(true, Ordering::SeqCst);
        assert_eq!(rig.op(FsOp::FreeSpace { path: "/".into() }).await, Ok(FsReply::Space(None)));
    }
}

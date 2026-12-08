//! The transfer queue of each connection: uploads and downloads of files and folders, a few files at a time, each
//! one asking before it replaces anything, failing on its own, and resuming after the connection drops. The queue
//! holds the connection itself (`HolderId::Transfers`), so closing the tab that started a transfer does not stop it.
//!
//! One manager task owns every queue. Commands, worker reports and connection news all reach it over one channel, so
//! no two decisions about a queue ever interleave; workers only copy bytes and report.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, Metadata, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh::keys::ssh_key::Algorithm;
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, SftpHandle, StatusCode};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::AbortHandle;

use crate::sftp::{
    self, FsError, FsErrorKind, Ready, SftpChannels, SftpEvent, SftpOpener, SftpUser, local_child, local_key, remote_join,
    remote_name,
};
use crate::ssh::{Auth, ConnError, ConnKey, HolderId, Lease, LostKind, Pool, Target, backoff, should_retry};

/// Files copied at once per connection unless the user picks another number.
pub const DEFAULT_PARALLEL: usize = 3;
const MAX_PARALLEL: usize = 8;
/// Bytes per read or write request, and requests kept in flight per file: memory per file stays at 256 KB.
const CHUNK: usize = 32 * 1024;
const WINDOW: usize = 8;
/// A resumed upload re-sends this much before the end of the partial file: a server that applied the in-flight
/// writes out of order may have left a hole there that the partial file's size does not show.
const RESUME_WINDOW: u64 = (WINDOW * CHUNK) as u64;
/// Folder levels and files one batch may expand to; a server describing an endless tree cannot fill the disk.
const MAX_TREE_DEPTH: usize = 64;
pub const MAX_BATCH_FILES: usize = 100_000;
const RATE_WINDOW: Duration = Duration::from_secs(3);
const PROGRESS_EVERY: Duration = Duration::from_millis(100);
/// `name (n).ext` candidates tried for Keep both.
const MAX_KEEP_BOTH: u32 = 9_999;

pub type JobId = u64;
pub type BatchId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

/// One file or folder the user dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub direction: Direction,
    /// A local path for an upload, a remote one for a download.
    pub source: String,
    /// The folder to copy into: remote for an upload, local for a download.
    pub dest_dir: String,
    /// Starts at once, outside the parallel limit: a file the user is waiting on, such as an edited one being saved.
    pub priority: bool,
}

/// The user's answer to a conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Overwrite,
    Skip,
    KeepBoth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Links inside a folder are not followed: they may point anywhere, including back up the tree.
    Symlink,
    /// A name the server chose that cannot be a local file name.
    UnsafeName,
    /// The user chose Skip.
    Chosen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    /// A dropped item whose kind and contents are being looked at.
    Expanding,
    Queued,
    /// `bytes_per_sec` averages the last 3 seconds.
    Running { done: u64, total: u64, bytes_per_sec: u64 },
    /// The destination name is taken (`existing_*` are 0 when another job of this queue is about to write it).
    Conflict { existing_size: u64, existing_mtime: u64 },
    /// The connection is gone; the queue is reconnecting and will resume.
    Paused { reason: String },
    /// For a folder: its tree was created and its files are queued as jobs of the same batch.
    Done,
    Skipped { reason: SkipReason },
    Failed(FsError),
    Cancelled,
    /// The item cannot be copied at all, such as a path with no name.
    Rejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferUpdate {
    pub key: ConnKey,
    pub job: JobId,
    pub batch: BatchId,
    /// The name at the destination, which Keep both may change.
    pub name: String,
    pub state: TransferState,
}

/// Requests to the transfer queues.
pub enum TransferCmd {
    /// Queues one drop as a batch on the connection for `key`, joining or opening it as `HolderId::Transfers`.
    /// `target`, `auth` and `known_key_algs` are as for `Cmd::Connect` and are kept to reconnect with; `max_parallel`
    /// is the app-wide limit at the time.
    Enqueue {
        key: ConnKey,
        target: Target,
        auth: Auth,
        known_key_algs: Vec<Algorithm>,
        batch: Vec<JobSpec>,
        max_parallel: usize,
    },
    /// Answers a `Conflict`. With `apply_to_batch` the answer also settles every other conflict of the same batch,
    /// waiting or still to come; other batches still ask.
    Resolve { job: JobId, choice: Choice, apply_to_batch: bool },
    /// Stops a job and deletes the partial file it created — never anything else.
    Cancel { job: JobId },
    CancelBatch { batch: BatchId },
    CancelAll { key: ConnKey },
    /// Starts a failed job again, from its partial file when the source has not changed.
    Retry { job: JobId },
    /// The app-wide limit on files copied at once per connection; applies from the next file that starts.
    SetParallel { n: usize },
}

/// What the queue needs to connect again on its own after the tab that started it has gone.
#[derive(Clone)]
pub(crate) struct Connect {
    pub(crate) target: Target,
    pub(crate) auth: Auth,
    pub(crate) known_key_algs: Vec<Algorithm>,
}

/// A copy made for an edit session: it starts at once, answers conflicts itself and tells the session how it ended.
pub(crate) struct EditJob {
    pub(crate) key: ConnKey,
    pub(crate) connect: Connect,
    pub(crate) spec: JobSpec,
    /// The answer to a name already taken, given in advance: nobody is asked about an edit being saved.
    pub(crate) choice: Choice,
    /// An upload only goes ahead while the server copy still looks like this; otherwise it stops with `Changed`.
    pub(crate) expect: Option<Sig>,
    pub(crate) session: u64,
    pub(crate) reply: mpsc::UnboundedSender<(u64, EditOutcome)>,
}

/// How a copy made for an edit session ended.
pub(crate) enum EditOutcome {
    /// The server copy, as it looked when the download started, is now in the cache.
    Downloaded { remote: Sig },
    /// The local file as it looked when the upload started is now on the server, which then looked like `remote`.
    Uploaded { local: Sig, remote: Sig },
    /// The server copy is not the one the edit started from; nothing was written.
    Changed,
    Failed(FsError),
}

/// What a job of an edit session carries beyond an ordinary one.
#[derive(Clone)]
struct EditTie {
    session: u64,
    reply: mpsc::UnboundedSender<(u64, EditOutcome)>,
    expect: Option<Sig>,
    /// The server copy right after the upload that just finished.
    landed: Option<Sig>,
}

pub(crate) type Joined<C> = Pin<Box<dyn Future<Output = Result<(Lease, Arc<C>), ConnError>> + Send>>;
/// Registers `HolderId::Transfers` on the connection for the key — within the call, so it is ordered with the
/// queue's releases — and resolves to the lease.
pub(crate) type Join<C> = Box<dyn Fn(ConnKey, Connect) -> Joined<C> + Send>;

#[derive(Clone, Copy)]
pub(crate) struct TransferOptions {
    /// Wait before reconnect attempt `n` (0-based).
    pub(crate) retry_delay: fn(u32) -> Duration,
}

impl Default for TransferOptions {
    fn default() -> TransferOptions {
        TransferOptions { retry_delay: backoff }
    }
}

/// The handle to the manager task.
#[derive(Clone)]
pub(crate) struct Transfers {
    tx: mpsc::UnboundedSender<Input>,
}

impl Transfers {
    /// Starts the manager. Must run inside a tokio runtime.
    pub(crate) fn spawn<C: SftpOpener>(
        pool: Pool<C>,
        sftp: SftpChannels,
        join: Join<C>,
        options: TransferOptions,
    ) -> Transfers {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut manager = Manager {
            pool,
            sftp,
            join,
            options,
            tx: tx.clone(),
            parallel: DEFAULT_PARALLEL,
            queues: HashMap::new(),
            batches: HashMap::new(),
            jobs: BTreeMap::new(),
            cleanups: HashMap::new(),
            next_id: 1,
        };
        tokio::spawn(async move {
            while let Some(input) = rx.recv().await {
                manager.handle(input);
            }
        });
        Transfers { tx }
    }

    pub(crate) fn command(&self, cmd: TransferCmd) {
        let _ = self.tx.send(Input::Cmd(cmd));
    }

    /// Queues one copy for an edit session, ahead of every ordinary one.
    pub(crate) fn edit(&self, job: EditJob) {
        let _ = self.tx.send(Input::Edit(job));
    }

    /// Some holder connected to `key`: jobs that gave up for want of that connection start again.
    pub(crate) fn connected(&self, key: ConnKey) {
        let _ = self.tx.send(Input::Connected(key));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Manager

enum Input {
    Cmd(TransferCmd),
    Edit(EditJob),
    Connected(ConnKey),
    Linked { key: ConnKey, epoch: u64, result: Result<(Arc<Ready>, AbortHandle), (LostKind, String)> },
    Lost { key: ConnKey, epoch: u64 },
    Rejoin { key: ConnKey, epoch: u64 },
    Expanded { batch: BatchId, epoch: u64, result: Result<Vec<(JobId, Found)>, FsError> },
    Report { job: JobId, run: u64, report: Report },
}

enum Report {
    /// The partial file now exists (`None`: the destination is written in place) and the source looked like `sig`.
    Started { temp: Option<String>, sig: Sig },
    Progress { done: u64, total: u64 },
    /// May the job write to `name` instead? Answered after the destination lock has moved, or not.
    Claim { name: String, reply: oneshot::Sender<bool> },
    /// An edit upload finished and the server copy looked like this.
    Landed(Sig),
    /// A partial file a cancelled run could not delete: the connection failed first.
    Leftover(String),
    Finished(Outcome),
}

enum Outcome {
    Done,
    /// An edit upload found the server copy changed.
    Changed,
    /// A download is complete in `temp`; the manager moves it into place, checking the name is still free first.
    Landed { temp: PathBuf, dest: PathBuf, overwrite: bool },
    Conflict { size: u64, mtime: u64 },
    Failed(FsError),
    Cancelled,
}

/// What a source looked like when its copy started; a resume needs both unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sig {
    pub(crate) size: u64,
    /// In the finest unit the source side offers: nanoseconds locally, seconds over SFTP.
    pub(crate) mtime: u64,
}

enum Link {
    Down,
    Joining,
    /// Waiting out the delay before the next reconnect attempt.
    Waiting,
    Up(Arc<Ready>),
}

struct Queue {
    connect: Connect,
    link: Link,
    /// Bumped whenever the link is dropped, so news about an older link is recognised and ignored.
    epoch: u64,
    attempt: u32,
    /// The queue has claimed `HolderId::Transfers` on the pool and not given it back.
    holding: bool,
    /// The task waiting for the linked connection to die; replaced, never piled up, as links come and go.
    watch: Option<AbortHandle>,
    live: usize,
    conflicts: usize,
    /// Partial files of cancelled jobs still being deleted; the channel stays open for them.
    cleaning: usize,
    /// Remote partial files of cancelled or skipped jobs still to delete, as soon as the queue is connected.
    orphans: Vec<String>,
    /// Jobs started outside `urgent`, counted against the limit.
    running: usize,
    normal: VecDeque<JobId>,
    urgent: VecDeque<JobId>,
    paused: Vec<JobId>,
    unexpanded: Vec<BatchId>,
    /// Destination key -> the live job that will write it.
    locks: HashMap<String, JobId>,
    /// Overwrite jobs waiting for another job to finish with their destination.
    waiting: HashMap<String, Vec<JobId>>,
}

#[derive(Default)]
struct Batch {
    policy: Option<Choice>,
    live: usize,
    /// Top-level items still to be expanded.
    pending: Vec<JobId>,
    expand: Option<AbortHandle>,
}

struct Job {
    key: ConnKey,
    batch: BatchId,
    direction: Direction,
    source: String,
    dest_dir: String,
    name: String,
    /// The name Keep both numbered, once it has claimed a new one: later runs keep that name rather than pick again.
    original: Option<String>,
    priority: bool,
    /// A dropped item not yet known to be a file or a folder.
    root: bool,
    state: TransferState,
    choice: Option<Choice>,
    temp: Option<String>,
    sig: Option<Sig>,
    lock: Option<String>,
    busy: Vec<String>,
    run: Option<Run>,
    rate: VecDeque<(Instant, u64)>,
    /// Failed for want of a connection: a later connect to its key retries it.
    stranded: bool,
    edit: Option<EditTie>,
}

struct Run {
    id: u64,
    cancel: watch::Sender<bool>,
    task: AbortHandle,
    /// Counted against the parallel limit.
    counted: bool,
}

/// What a dropped item turned out to be.
enum Found {
    File,
    Tree { dirs: Vec<String>, files: Vec<Child>, skipped: Vec<(String, SkipReason)> },
    Failed(FsError),
}

struct Child {
    source: String,
    dest_dir: String,
    name: String,
}

struct Root {
    id: JobId,
    direction: Direction,
    source: String,
    dest_dir: String,
    name: String,
    /// A copy for an edit session: a folder is refused before anything inside it is fetched.
    file_only: bool,
}

fn is_live(state: &TransferState) -> bool {
    matches!(
        state,
        TransferState::Expanding
            | TransferState::Queued
            | TransferState::Running { .. }
            | TransferState::Conflict { .. }
            | TransferState::Paused { .. }
    )
}

struct Manager<C: SftpOpener> {
    pool: Pool<C>,
    sftp: SftpChannels,
    join: Join<C>,
    options: TransferOptions,
    tx: mpsc::UnboundedSender<Input>,
    parallel: usize,
    queues: HashMap<ConnKey, Queue>,
    batches: HashMap<BatchId, Batch>,
    jobs: BTreeMap<JobId, Job>,
    /// Cancelled runs still deleting their partial file -> their connection.
    cleanups: HashMap<u64, ConnKey>,
    next_id: u64,
}

impl<C: SftpOpener> Manager<C> {
    fn handle(&mut self, input: Input) {
        match input {
            Input::Cmd(cmd) => self.command(cmd),
            Input::Edit(job) => {
                let EditJob { key, connect, spec, choice, expect, session, reply } = job;
                let tie = EditTie { session, reply, expect, landed: None };
                self.enqueue(key, connect, vec![JobSpec { priority: true, ..spec }], Some((choice, tie)));
            }
            Input::Connected(key) => {
                let stranded: Vec<JobId> =
                    self.jobs.iter().filter(|(_, j)| j.key == key && j.stranded).map(|(&id, _)| id).collect();
                stranded.into_iter().for_each(|id| self.retry(id));
                // Partial files left from when the server was unreachable are deleted now that it is reachable again.
                if self.queues.get(&key).is_some_and(|q| !q.orphans.is_empty() && matches!(q.link, Link::Down)) {
                    self.connect(&key);
                }
            }
            Input::Linked { key, epoch, result } => self.linked(&key, epoch, result),
            Input::Lost { key, epoch } => {
                if self.queues.get(&key).is_some_and(|q| q.epoch == epoch && matches!(q.link, Link::Up(_))) {
                    self.lose(&key, "the connection was lost".into());
                }
            }
            Input::Rejoin { key, epoch } => {
                if self.queues.get(&key).is_some_and(|q| q.epoch == epoch && matches!(q.link, Link::Waiting)) {
                    self.connect(&key);
                }
            }
            Input::Expanded { batch, epoch, result } => self.expanded(batch, epoch, result),
            Input::Report { job, run, report } => self.report(job, run, report),
        }
    }

    fn command(&mut self, cmd: TransferCmd) {
        match cmd {
            TransferCmd::Enqueue { key, target, auth, known_key_algs, batch, max_parallel } => {
                self.parallel = max_parallel.clamp(1, MAX_PARALLEL);
                self.enqueue(key, Connect { target, auth, known_key_algs }, batch, None);
            }
            TransferCmd::Resolve { job, choice, apply_to_batch } => {
                let Some(j) = self.jobs.get(&job).filter(|j| matches!(j.state, TransferState::Conflict { .. })) else {
                    return;
                };
                let (batch, key) = (j.batch, j.key.clone());
                if apply_to_batch {
                    self.batches.entry(batch).or_default().policy = Some(choice);
                    let waiting: Vec<JobId> = self
                        .jobs
                        .iter()
                        .filter(|(_, j)| j.batch == batch && matches!(j.state, TransferState::Conflict { .. }))
                        .map(|(&id, _)| id)
                        .collect();
                    waiting.into_iter().for_each(|id| self.apply(id, choice));
                } else {
                    self.apply(job, choice);
                }
                self.pump(&key);
            }
            TransferCmd::Cancel { job } => self.cancel(job),
            TransferCmd::CancelBatch { batch } => {
                if let Some(task) = self.batches.get_mut(&batch).and_then(|b| b.expand.take()) {
                    task.abort();
                }
                let ids: Vec<JobId> = self.jobs.iter().filter(|(_, j)| j.batch == batch).map(|(&id, _)| id).collect();
                ids.into_iter().for_each(|id| self.cancel(id));
            }
            TransferCmd::CancelAll { key } => {
                let ids: Vec<JobId> = self.jobs.iter().filter(|(_, j)| j.key == key).map(|(&id, _)| id).collect();
                ids.into_iter().for_each(|id| self.cancel(id));
            }
            TransferCmd::Retry { job } => self.retry(job),
            TransferCmd::SetParallel { n } => {
                self.parallel = n.clamp(1, MAX_PARALLEL);
                let keys: Vec<ConnKey> = self.queues.keys().cloned().collect();
                keys.iter().for_each(|key| self.pump(key));
            }
        }
    }

    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn enqueue(&mut self, key: ConnKey, connect: Connect, specs: Vec<JobSpec>, edit: Option<(Choice, EditTie)>) {
        let queue = self.queues.entry(key.clone()).or_insert_with(|| Queue::new(connect.clone()));
        // Fresh credentials replace the ones kept from an earlier drop.
        queue.connect = connect;
        let batch = self.new_id();
        self.batches.insert(batch, Batch::default());
        for spec in specs {
            let name = match spec.direction {
                Direction::Upload => Path::new(&spec.source).file_name().map(|n| n.to_string_lossy().into_owned()),
                Direction::Download => Some(remote_name(&spec.source).to_owned()).filter(|n| !n.is_empty()),
            };
            let Some(name) = name else {
                let state = TransferState::Rejected { reason: format!("{:?} has no name to copy it under", spec.source) };
                let id = self.new_id();
                self.announce(&key, id, batch, &spec.source, state);
                continue;
            };
            if spec.direction == Direction::Download && local_child(Path::new(&spec.dest_dir), &name).is_err() {
                let id = self.new_id();
                self.announce(&key, id, batch, &name, TransferState::Skipped { reason: SkipReason::UnsafeName });
                continue;
            }
            let (direction, priority) = (spec.direction, spec.priority);
            let mut job = Job::new(key.clone(), batch, direction, spec.source, spec.dest_dir, name, priority, true);
            if let Some((choice, tie)) = &edit {
                job.choice = Some(*choice);
                job.edit = Some(tie.clone());
                // A name that turns out taken on a later run is settled by the same answer, not by asking.
                self.batches.entry(batch).or_default().policy = Some(*choice);
            }
            let id = self.insert(job);
            self.batches.entry(batch).or_default().pending.push(id);
        }
        if self.batches.get(&batch).is_some_and(|b| b.pending.is_empty()) {
            self.batches.remove(&batch);
        } else {
            self.queue(&key).unexpanded.push(batch);
        }
        self.pump(&key);
    }

    /// Adds a live job (its state set by the caller) and reports it.
    fn insert(&mut self, job: Job) -> JobId {
        let id = self.new_id();
        self.jobs.insert(id, job);
        self.admit(id);
        self.emit(id);
        id
    }

    fn queue(&mut self, key: &ConnKey) -> &mut Queue {
        self.queues.get_mut(key).expect("every job's queue exists")
    }

    fn emit(&self, id: JobId) {
        if let Some(job) = self.jobs.get(&id) {
            self.announce(&job.key, id, job.batch, &job.name, job.state.clone());
        }
    }

    fn announce(&self, key: &ConnKey, job: JobId, batch: BatchId, name: &str, state: TransferState) {
        let update = TransferUpdate { key: key.clone(), job, batch, name: name.to_owned(), state };
        self.sftp.emit(SftpEvent::Transfer(update));
    }

    /// Moves job `id` to `state`, reports it, and keeps the live counts, locks and busy paths in step.
    fn set(&mut self, id: JobId, state: TransferState) {
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let (was_live, now_live) = (is_live(&job.state), is_live(&state));
        let was_conflict = matches!(job.state, TransferState::Conflict { .. });
        let now_conflict = matches!(state, TransferState::Conflict { .. });
        job.state = state;
        let key = job.key.clone();
        if was_live && !now_live {
            Self::tell_edit(job);
        }
        self.emit(id);
        if was_live && !now_live {
            self.retire(id);
        } else if !was_live && now_live {
            self.admit(id);
        }
        if let Some(q) = self.queues.get_mut(&key) {
            q.conflicts = q.conflicts + usize::from(now_conflict && now_live) - usize::from(was_conflict && was_live);
        }
        if was_live && !now_live {
            self.idle_check(&key);
        }
    }

    /// A job of an edit session stopped being live: the session hears how it ended.
    fn tell_edit(job: &Job) {
        let Some(tie) = &job.edit else { return };
        let outcome = match (&job.state, job.direction) {
            (TransferState::Done, Direction::Download) => {
                EditOutcome::Downloaded { remote: job.sig.unwrap_or(Sig { size: 0, mtime: 0 }) }
            }
            (TransferState::Done, Direction::Upload) => match (job.sig, tie.landed) {
                (Some(local), Some(remote)) => EditOutcome::Uploaded { local, remote },
                _ => EditOutcome::Failed(FsError::new(FsErrorKind::Other, "the saved file could not be read back")),
            },
            (TransferState::Failed(error), _) => EditOutcome::Failed(error.clone()),
            _ => EditOutcome::Failed(FsError::new(FsErrorKind::Other, "the copy was cancelled")),
        };
        let _ = tie.reply.send((tie.session, outcome));
    }

    fn admit(&mut self, id: JobId) {
        let job = &self.jobs[&id];
        let (key, batch) = (job.key.clone(), job.batch);
        self.queue(&key).live += 1;
        self.batches.entry(batch).or_default().live += 1;
        self.refresh_busy(id);
    }

    /// A job stops being live: its lock, busy paths and slot go; only a failed job is kept, for `Retry`.
    fn retire(&mut self, id: JobId) {
        self.release_lock(id);
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let (key, batch) = (job.key.clone(), job.batch);
        if let Some(run) = job.run.take() {
            run.task.abort();
            if run.counted {
                self.queue(&key).running -= 1;
            }
        }
        self.refresh_busy(id);
        self.queue(&key).live -= 1;
        if let Some(b) = self.batches.get_mut(&batch) {
            b.live -= 1;
            if b.live == 0 {
                if let Some(task) = b.expand.take() {
                    task.abort();
                }
                self.batches.remove(&batch);
            }
        }
        if !matches!(self.jobs[&id].state, TransferState::Failed(_)) {
            self.jobs.remove(&id);
        }
    }

    /// Nothing is left to do on `key`: the claim on the connection and the channel are given back.
    fn idle_check(&mut self, key: &ConnKey) {
        let Some(q) = self.queues.get_mut(key) else { return };
        // While reconnecting, partial files still to delete keep the queue going until it is connected.
        if q.live > 0 || q.cleaning > 0 || (!q.orphans.is_empty() && matches!(q.link, Link::Joining | Link::Waiting)) {
            return;
        }
        q.link = Link::Down;
        q.epoch += 1;
        q.attempt = 0;
        q.normal.clear();
        q.urgent.clear();
        q.paused.clear();
        q.unexpanded.clear();
        q.waiting.clear();
        if std::mem::take(&mut q.holding) {
            self.pool.release(key, &HolderId::Transfers, None);
            self.sftp.close(key, &SftpUser::Transfers);
        }
    }

    /// Remote paths a live job reads or writes: the destination and its partial file, or the remote source.
    fn refresh_busy(&mut self, id: JobId) {
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let paths = match (is_live(&job.state), job.direction) {
            (false, _) => Vec::new(),
            (true, Direction::Upload) => {
                let mut paths = vec![remote_join(&job.dest_dir, &job.name)];
                paths.extend(job.temp.clone());
                paths
            }
            (true, Direction::Download) => vec![job.source.clone()],
        };
        for path in std::mem::replace(&mut job.busy, paths.clone()) {
            self.sftp.unmark_busy(&job.key, &path);
        }
        for path in &paths {
            self.sftp.mark_busy(&job.key, path);
        }
    }

    /// The key two jobs writing the same destination share: the remote path, or the local one as the local file
    /// system compares names.
    fn dest_key(job: &Job, name: &str) -> Option<String> {
        match job.direction {
            Direction::Upload => Some(remote_join(&job.dest_dir, name)),
            Direction::Download => local_child(Path::new(&job.dest_dir), name).ok().map(|p| local_key(&p)),
        }
    }

    /// Claims the job's destination; `false` when another live job already will write it.
    fn take_lock(&mut self, id: JobId) -> bool {
        let job = &self.jobs[&id];
        if job.lock.is_some() {
            return true;
        }
        let Some(lock) = Self::dest_key(job, &job.name) else { return true };
        let q = self.queues.get_mut(&job.key).expect("every job's queue exists");
        match q.locks.get(&lock) {
            Some(&other) if other != id => false,
            _ => {
                q.locks.insert(lock.clone(), id);
                self.jobs.get_mut(&id).expect("checked above").lock = Some(lock);
                true
            }
        }
    }

    fn release_lock(&mut self, id: JobId) {
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let Some(lock) = job.lock.take() else { return };
        let q = self.queues.get_mut(&job.key).expect("every job's queue exists");
        if q.locks.get(&lock) == Some(&id) {
            q.locks.remove(&lock);
        }
        for waiter in q.waiting.remove(&lock).unwrap_or_default() {
            q.normal.push_front(waiter);
        }
    }

    /// A job that may start: its destination is claimed, or it waits in `Conflict` (or, chosen to overwrite, until
    /// the other job is done with the name).
    fn ready_or_conflict(&mut self, id: JobId) -> bool {
        let (choice, named) = (self.jobs[&id].choice, self.jobs[&id].original.is_some());
        if (choice == Some(Choice::KeepBoth) && !named) || self.take_lock(id) {
            return true;
        }
        if choice == Some(Choice::Overwrite) {
            let job = &self.jobs[&id];
            let (lock, key) = (Self::dest_key(job, &job.name).expect("a lock needs a key"), job.key.clone());
            self.queue(&key).waiting.entry(lock).or_default().push(id);
        } else {
            self.conflict(id, 0, 0);
        }
        false
    }

    fn conflict(&mut self, id: JobId, size: u64, mtime: u64) {
        let batch = self.jobs[&id].batch;
        match self.batches.get(&batch).and_then(|b| b.policy) {
            Some(choice) => self.apply(id, choice),
            None => self.set(id, TransferState::Conflict { existing_size: size, existing_mtime: mtime }),
        }
    }

    fn apply(&mut self, id: JobId, choice: Choice) {
        if choice == Choice::Skip {
            self.drop_temp(id);
            return self.set(id, TransferState::Skipped { reason: SkipReason::Chosen });
        }
        let Some(job) = self.jobs.get_mut(&id) else { return };
        job.choice = Some(choice);
        // Asked again about a name Keep both picked earlier: Keep both numbers the original name afresh.
        if let (Some(original), Choice::KeepBoth) = (job.original.take(), choice) {
            self.release_lock(id);
            self.jobs.get_mut(&id).expect("checked above").name = original;
            self.refresh_busy(id);
        }
        self.set(id, TransferState::Queued);
        self.push(id);
    }

    fn push(&mut self, id: JobId) {
        let job = &self.jobs[&id];
        let (priority, key) = (job.priority, job.key.clone());
        let q = self.queue(&key);
        if priority { q.urgent.push_back(id) } else { q.normal.push_back(id) }
    }

    fn cancel(&mut self, id: JobId) {
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let key = job.key.clone();
        if let Some(run) = job.run.take() {
            // The worker closes its handle and deletes its partial file itself.
            let _ = run.cancel.send(true);
            self.cleanups.insert(run.id, key.clone());
            let q = self.queue(&key);
            q.cleaning += 1;
            if run.counted {
                q.running -= 1;
            }
        } else {
            self.drop_temp(id);
        }
        if matches!(self.jobs[&id].state, TransferState::Failed(_)) {
            let job = self.jobs.remove(&id).expect("checked above");
            self.announce(&key, id, job.batch, &job.name, TransferState::Cancelled);
        } else {
            self.set(id, TransferState::Cancelled);
        }
        self.pump(&key);
    }

    /// Deletes the partial file of a job that is not copying — a remote one as soon as the queue is connected.
    fn drop_temp(&mut self, id: JobId) {
        let Some(job) = self.jobs.get_mut(&id) else { return };
        let Some(temp) = job.temp.take() else { return };
        match job.direction {
            Direction::Download => drop(std::fs::remove_file(temp)),
            Direction::Upload => {
                let key = job.key.clone();
                self.queue(&key).orphans.push(temp);
                self.clean(&key);
            }
        }
        self.refresh_busy(id);
    }

    /// Deletes the remote partial files still to delete, while connected; one the connection fails under is kept for
    /// the next time. Runs as a cleanup, so the channel stays open until it is done.
    fn clean(&mut self, key: &ConnKey) {
        let run = self.new_id();
        let tx = self.tx.clone();
        let q = self.queue(key);
        let Link::Up(ready) = &q.link else { return };
        if q.orphans.is_empty() {
            return;
        }
        let (ready, temps) = (ready.clone(), std::mem::take(&mut q.orphans));
        q.cleaning += 1;
        self.cleanups.insert(run, key.clone());
        tokio::spawn(async move {
            let mut up = true;
            for temp in temps {
                up = up && remove_part(&ready.session, &temp).await;
                if !up {
                    let _ = tx.send(Input::Report { job: 0, run, report: Report::Leftover(temp) });
                }
            }
            let _ = tx.send(Input::Report { job: 0, run, report: Report::Finished(Outcome::Cancelled) });
        });
    }

    fn retry(&mut self, id: JobId) {
        let Some(job) = self.jobs.get_mut(&id).filter(|j| matches!(j.state, TransferState::Failed(_))) else { return };
        job.stranded = false;
        let (key, batch, root) = (job.key.clone(), job.batch, job.root);
        if root {
            self.set(id, TransferState::Expanding);
            self.batches.entry(batch).or_default().pending.push(id);
            let q = self.queue(&key);
            if !q.unexpanded.contains(&batch) {
                q.unexpanded.push(batch);
            }
        } else {
            self.set(id, TransferState::Queued);
            if self.ready_or_conflict(id) {
                self.push(id);
            }
        }
        self.pump(&key);
    }

    /// Starts whatever may start on `key`, connecting first when needed.
    fn pump(&mut self, key: &ConnKey) {
        let Some(q) = self.queues.get_mut(key) else { return };
        let ready = match &q.link {
            Link::Up(ready) => ready.clone(),
            Link::Down => {
                if q.live > q.conflicts {
                    self.connect(key);
                }
                return;
            }
            _ => return,
        };
        for batch in std::mem::take(&mut q.unexpanded) {
            self.expand(key, batch, ready.clone());
        }
        while let Some(id) = self.queue(key).urgent.pop_front() {
            self.start(id, &ready, false);
        }
        while self.queue(key).running < self.parallel {
            let Some(id) = self.queue(key).normal.pop_front() else { break };
            self.start(id, &ready, true);
        }
    }

    fn start(&mut self, id: JobId, ready: &Arc<Ready>, counted: bool) {
        if !self.jobs.get(&id).is_some_and(|j| j.state == TransferState::Queued && j.run.is_none()) {
            return;
        }
        if !self.ready_or_conflict(id) {
            return;
        }
        let run = self.new_id();
        let (cancel_tx, cancel) = watch::channel(false);
        let job = self.jobs.get_mut(&id).expect("checked above");
        job.rate.clear();
        let work = Work {
            job: id,
            run,
            direction: job.direction,
            source: job.source.clone(),
            dest_dir: job.dest_dir.clone(),
            name: job.name.clone(),
            // A name Keep both already picked is kept: the run only checks that it is still free.
            choice: if job.original.is_some() { None } else { job.choice },
            temp: job.temp.clone(),
            sig: job.sig,
            expect: job.edit.as_ref().and_then(|t| t.expect),
            edit: job.edit.is_some(),
            tx: self.tx.clone(),
            cancel,
        };
        let task = tokio::spawn(work.run(ready.clone())).abort_handle();
        job.run = Some(Run { id: run, cancel: cancel_tx, task, counted });
        let key = job.key.clone();
        if counted {
            self.queue(&key).running += 1;
        }
        self.set(id, TransferState::Running { done: 0, total: 0, bytes_per_sec: 0 });
    }

    fn report(&mut self, id: JobId, run: u64, report: Report) {
        if let Some(key) = self.cleanups.get(&run).cloned() {
            if let Report::Leftover(temp) = report {
                self.queue(&key).orphans.push(temp);
            } else if let Report::Finished(_) = report {
                self.cleanups.remove(&run);
                if let Some(q) = self.queues.get_mut(&key) {
                    q.cleaning -= 1;
                }
                self.idle_check(&key);
            }
            return;
        }
        let Some(job) = self.jobs.get_mut(&id).filter(|j| j.run.as_ref().is_some_and(|r| r.id == run)) else { return };
        match report {
            Report::Started { temp, sig } => {
                job.temp = temp;
                job.sig = Some(sig);
                self.refresh_busy(id);
            }
            Report::Progress { done, total } => {
                // Bytes moved: the link works, so a later loss starts a fresh round of reconnect attempts.
                if job.rate.front().is_some_and(|&(_, from)| done > from)
                    && let Some(q) = self.queues.get_mut(&job.key)
                {
                    q.attempt = 0;
                }
                let now = Instant::now();
                job.rate.push_back((now, done));
                while job.rate.len() > 1 && now.duration_since(job.rate[0].0) > RATE_WINDOW {
                    job.rate.pop_front();
                }
                let (since, from) = job.rate[0];
                let secs = now.duration_since(since).as_secs_f64();
                let bytes_per_sec = if secs > 0.0 { (done.saturating_sub(from) as f64 / secs) as u64 } else { 0 };
                self.set(id, TransferState::Running { done, total, bytes_per_sec });
            }
            Report::Claim { name, reply } => {
                let lock = Self::dest_key(job, &name);
                let key = job.key.clone();
                let taken = lock.as_ref().and_then(|l| self.queues[&key].locks.get(l)).is_some_and(|&other| other != id);
                if !taken {
                    self.release_lock(id);
                    let job = self.jobs.get_mut(&id).expect("checked above");
                    let original = std::mem::replace(&mut job.name, name);
                    job.original.get_or_insert(original);
                    if let Some(lock) = lock {
                        job.lock = Some(lock.clone());
                        self.queue(&key).locks.insert(lock, id);
                    }
                    self.refresh_busy(id);
                    self.emit(id);
                }
                let _ = reply.send(!taken);
            }
            Report::Landed(sig) => {
                if let Some(tie) = &mut job.edit {
                    tie.landed = Some(sig);
                }
            }
            // Only a cancelled run reports one, and those are handled above.
            Report::Leftover(_) => {}
            Report::Finished(outcome) => self.finish(id, outcome),
        }
    }

    fn finish(&mut self, id: JobId, outcome: Outcome) {
        let job = self.jobs.get_mut(&id).expect("only a running job finishes");
        let key = job.key.clone();
        if let Some(run) = job.run.take().filter(|r| r.counted) {
            drop(run);
            self.queue(&key).running -= 1;
        }
        if matches!(outcome, Outcome::Done | Outcome::Landed { .. }) {
            self.queue(&key).attempt = 0;
        }
        match outcome {
            Outcome::Done => {
                let job = self.jobs.get_mut(&id).expect("checked above");
                job.temp = None;
                if job.direction == Direction::Upload {
                    let dir = job.dest_dir.clone();
                    self.sftp.emit(SftpEvent::Changed { key: key.clone(), dir });
                }
                self.set(id, TransferState::Done);
            }
            Outcome::Landed { temp, dest, overwrite } => match dest.symlink_metadata() {
                Ok(meta) if !overwrite => self.conflict(id, meta.len(), mtime_secs(&meta)),
                _ => match std::fs::rename(&temp, &dest) {
                    Ok(()) => {
                        self.jobs.get_mut(&id).expect("checked above").temp = None;
                        self.set(id, TransferState::Done);
                    }
                    Err(e) => self.set(id, TransferState::Failed(local_error(&e))),
                },
            },
            Outcome::Conflict { size, mtime } => self.conflict(id, size, mtime),
            Outcome::Changed => {
                let job = self.jobs.get_mut(&id).expect("checked above");
                if let Some(tie) = job.edit.take() {
                    let _ = tie.reply.send((tie.session, EditOutcome::Changed));
                }
                self.set(id, TransferState::Cancelled);
            }
            Outcome::Failed(error) if error.kind == FsErrorKind::Disconnected => {
                self.queue(&key).paused.push(id);
                self.set(id, TransferState::Paused { reason: error.message.clone() });
                self.lose(&key, error.message);
            }
            Outcome::Failed(error) => self.set(id, TransferState::Failed(error)),
            Outcome::Cancelled => self.set(id, TransferState::Cancelled),
        }
        self.pump(&key);
    }

    // -----------------------------------------------------------------------------------------------------------
    // The link to the connection

    fn connect(&mut self, key: &ConnKey) {
        let q = self.queue(key);
        q.link = Link::Joining;
        q.holding = true;
        let (epoch, connect) = (q.epoch, q.connect.clone());
        let joined = (self.join)(key.clone(), connect);
        let (sftp, tx, key) = (self.sftp.clone(), self.tx.clone(), key.clone());
        tokio::spawn(async move {
            let result = async {
                let (lease, conn) = joined.await.map_err(|e| (e.lost_kind(), e.to_string()))?;
                let ready = sftp
                    .session(conn.clone(), lease, SftpUser::Transfers)
                    .await
                    .map_err(|e| (LostKind::Network, e.message))?;
                let (tx, key) = (tx.clone(), key.clone());
                let watch = tokio::spawn(async move {
                    conn.lost().await;
                    let _ = tx.send(Input::Lost { key, epoch });
                });
                Ok((ready, watch.abort_handle()))
            }
            .await;
            let _ = tx.send(Input::Linked { key, epoch, result });
        });
    }

    fn linked(&mut self, key: &ConnKey, epoch: u64, result: Result<(Arc<Ready>, AbortHandle), (LostKind, String)>) {
        let Some(q) = self.queues.get_mut(key) else { return };
        if q.epoch != epoch || !matches!(q.link, Link::Joining) {
            // An answer for a link given up since; a queue gone idle must not keep a channel user it never released.
            if result.is_ok() && matches!(q.link, Link::Down) {
                self.sftp.close(key, &SftpUser::Transfers);
            }
            if let Ok((_, watch)) = &result {
                watch.abort();
            }
            return;
        }
        let (ready, watch) = match result {
            Ok(linked) => linked,
            Err((kind, reason)) => return self.reconnect(key, kind, reason),
        };
        if let Some(old) = q.watch.replace(watch) {
            old.abort();
        }
        q.link = Link::Up(ready);
        for id in std::mem::take(&mut q.paused).into_iter().rev() {
            let Some(job) = self.jobs.get(&id).filter(|j| matches!(j.state, TransferState::Paused { .. })) else { continue };
            if job.root {
                self.set(id, TransferState::Expanding);
            } else {
                let (priority, key) = (job.priority, job.key.clone());
                self.set(id, TransferState::Queued);
                let q = self.queue(&key);
                if priority { q.urgent.push_front(id) } else { q.normal.push_front(id) }
            }
        }
        self.clean(key);
        self.pump(key);
    }

    /// The link died, or stopped answering: every copy pauses, the channel goes, and the queue reconnects.
    fn lose(&mut self, key: &ConnKey, reason: String) {
        let Some(q) = self.queues.get_mut(key).filter(|q| matches!(q.link, Link::Up(_))) else { return };
        if let Link::Up(ready) = std::mem::replace(&mut q.link, Link::Down) {
            // Gone for every user: one that merely stopped answering would otherwise be handed back on reconnect.
            self.sftp.evict(key, &ready);
        }
        q.epoch += 1;
        self.sftp.close(key, &SftpUser::Transfers);
        let hit: Vec<JobId> = self
            .jobs
            .iter()
            .filter(|(_, j)| &j.key == key && matches!(j.state, TransferState::Running { .. } | TransferState::Expanding))
            .map(|(&id, _)| id)
            .collect();
        for id in hit {
            let job = self.jobs.get_mut(&id).expect("listed above");
            let (run, root, batch) = (job.run.take(), job.root, job.batch);
            if let Some(run) = run {
                run.task.abort();
                if run.counted {
                    self.queue(key).running -= 1;
                }
            }
            if root {
                let b = self.batches.entry(batch).or_default();
                if let Some(task) = b.expand.take() {
                    task.abort();
                }
                if !b.pending.contains(&id) {
                    b.pending.push(id);
                }
                let q = self.queue(key);
                if !q.unexpanded.contains(&batch) {
                    q.unexpanded.push(batch);
                }
            }
            self.queue(key).paused.push(id);
            self.set(id, TransferState::Paused { reason: reason.clone() });
        }
        self.reconnect(key, LostKind::Network, reason);
    }

    fn reconnect(&mut self, key: &ConnKey, kind: LostKind, reason: String) {
        let (retry_delay, tx) = (self.options.retry_delay, self.tx.clone());
        let q = self.queue(key);
        if !should_retry(kind, q.attempt, true) {
            return self.give_up(key, reason);
        }
        let delay = retry_delay(q.attempt);
        q.attempt += 1;
        q.link = Link::Waiting;
        let (key, epoch) = (key.clone(), q.epoch);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(Input::Rejoin { key, epoch });
        });
    }

    /// Reconnecting cannot work, or has stopped trying: every live job fails, keeping its partial file for `Retry`.
    fn give_up(&mut self, key: &ConnKey, reason: String) {
        let q = self.queue(key);
        q.link = Link::Down;
        q.epoch += 1;
        let error = FsError::new(FsErrorKind::Disconnected, reason);
        let live: Vec<JobId> =
            self.jobs.iter().filter(|(_, j)| &j.key == key && is_live(&j.state)).map(|(&id, _)| id).collect();
        for id in live {
            self.jobs.get_mut(&id).expect("listed above").stranded = true;
            self.set(id, TransferState::Failed(error.clone()));
        }
        self.idle_check(key);
    }

    // -----------------------------------------------------------------------------------------------------------
    // Folders

    fn expand(&mut self, key: &ConnKey, batch: BatchId, ready: Arc<Ready>) {
        let Some(b) = self.batches.get_mut(&batch) else { return };
        let roots: Vec<Root> = std::mem::take(&mut b.pending)
            .into_iter()
            .filter_map(|id| {
                let job = self.jobs.get(&id).filter(|j| j.state == TransferState::Expanding)?;
                let (source, dest_dir, name) = (job.source.clone(), job.dest_dir.clone(), job.name.clone());
                Some(Root { id, direction: job.direction, source, dest_dir, name, file_only: job.edit.is_some() })
            })
            .collect();
        if roots.is_empty() {
            return;
        }
        let (tx, epoch) = (self.tx.clone(), self.queues[key].epoch);
        let task = tokio::spawn(async move {
            let result = walk(&ready.session, roots).await;
            let _ = tx.send(Input::Expanded { batch, epoch, result });
        });
        b.expand = Some(task.abort_handle());
    }

    fn expanded(&mut self, batch: BatchId, epoch: u64, result: Result<Vec<(JobId, Found)>, FsError>) {
        let Some(b) = self.batches.get_mut(&batch) else { return };
        b.expand = None;
        let roots = match result {
            Ok(roots) => roots,
            Err(error) => {
                let failed: Vec<JobId> = self
                    .jobs
                    .iter()
                    .filter(|(_, j)| j.batch == batch && j.root && j.state == TransferState::Expanding)
                    .map(|(&id, _)| id)
                    .collect();
                let Some(key) = failed.first().map(|id| self.jobs[id].key.clone()) else { return };
                if error.kind == FsErrorKind::Disconnected {
                    if self.queues.get(&key).is_some_and(|q| q.epoch == epoch) {
                        self.lose(&key, error.message);
                    }
                    return;
                }
                failed.into_iter().for_each(|id| self.set(id, TransferState::Failed(error.clone())));
                return;
            }
        };
        let mut key = None;
        for (id, found) in roots {
            let Some(job) = self.jobs.get_mut(&id).filter(|j| j.state == TransferState::Expanding) else { continue };
            key = Some(job.key.clone());
            match found {
                Found::File => {
                    job.root = false;
                    self.set(id, TransferState::Queued);
                    if self.ready_or_conflict(id) {
                        self.push(id);
                    }
                }
                Found::Tree { files, skipped, .. } => {
                    let (k, direction, priority) = (job.key.clone(), job.direction, job.priority);
                    for (name, reason) in skipped {
                        let child = self.new_id();
                        self.announce(&k, child, batch, &name, TransferState::Skipped { reason });
                    }
                    for file in files {
                        let (source, dest_dir, name) = (file.source, file.dest_dir, file.name);
                        let job = Job::new(k.clone(), batch, direction, source, dest_dir, name, priority, false);
                        let child = self.insert(job);
                        if self.ready_or_conflict(child) {
                            self.push(child);
                        }
                    }
                    self.set(id, TransferState::Done);
                }
                Found::Failed(error) => self.set(id, TransferState::Failed(error)),
            }
        }
        if let Some(key) = key {
            self.queue(&key).attempt = 0;
            self.pump(&key);
        }
    }
}

impl Queue {
    fn new(connect: Connect) -> Queue {
        Queue {
            connect,
            link: Link::Down,
            epoch: 0,
            attempt: 0,
            holding: false,
            watch: None,
            live: 0,
            conflicts: 0,
            cleaning: 0,
            orphans: Vec::new(),
            running: 0,
            normal: VecDeque::new(),
            urgent: VecDeque::new(),
            paused: Vec::new(),
            unexpanded: Vec::new(),
            locks: HashMap::new(),
            waiting: HashMap::new(),
        }
    }
}

impl Job {
    #[allow(clippy::too_many_arguments)] // One constructor for top-level items and folder children alike.
    fn new(
        key: ConnKey,
        batch: BatchId,
        direction: Direction,
        source: String,
        dest_dir: String,
        name: String,
        priority: bool,
        root: bool,
    ) -> Job {
        Job {
            key,
            batch,
            direction,
            source,
            dest_dir,
            name,
            original: None,
            priority,
            root,
            state: if root { TransferState::Expanding } else { TransferState::Queued },
            choice: None,
            temp: None,
            sig: None,
            lock: None,
            busy: Vec::new(),
            run: None,
            rate: VecDeque::new(),
            stranded: false,
            edit: None,
        }
    }
}

/// Looks at every dropped item of a batch: files stay files, folders are walked (links and unsafe names left out),
/// and only when the whole batch fits the limits are the folder trees created at the destination.
async fn walk(s: &RawSftpSession, roots: Vec<Root>) -> Result<Vec<(JobId, Found)>, FsError> {
    let mut found = Vec::with_capacity(roots.len());
    let mut files = 0usize;
    for root in &roots {
        let result = match root.direction {
            Direction::Upload => {
                let (source, dest) = (PathBuf::from(&root.source), remote_join(&root.dest_dir, &root.name));
                tokio::task::spawn_blocking(move || walk_local(&source, dest))
                    .await
                    .unwrap_or_else(|e| Err(FsError::new(FsErrorKind::Other, e.to_string())))
            }
            Direction::Download => walk_remote(s, root).await,
        };
        let item = match result {
            Ok(item) => item,
            Err(e) if matches!(e.kind, FsErrorKind::TooLarge | FsErrorKind::Disconnected) => return Err(e),
            Err(e) => Found::Failed(e),
        };
        if let Found::Tree { files: f, .. } = &item {
            files += f.len();
            if files > MAX_BATCH_FILES {
                return Err(too_large(format!("the drop holds more than {MAX_BATCH_FILES} files")));
            }
        }
        found.push((root.id, item));
    }
    for ((_, item), root) in found.iter_mut().zip(&roots) {
        let Found::Tree { dirs, .. } = item else { continue };
        let made = match root.direction {
            Direction::Upload => make_remote_dirs(s, dirs).await,
            Direction::Download => make_local_dirs(dirs),
        };
        match made {
            Err(e) if e.kind == FsErrorKind::Disconnected => return Err(e),
            Err(e) => *item = Found::Failed(e),
            Ok(()) => {}
        }
    }
    Ok(found)
}

fn too_large(message: String) -> FsError {
    FsError::new(FsErrorKind::TooLarge, message)
}

fn walk_local(source: &Path, dest: String) -> Result<Found, FsError> {
    if !std::fs::metadata(source).map_err(|e| local_error(&e))?.is_dir() {
        return Ok(Found::File);
    }
    let (mut dirs, mut files, mut skipped) = (vec![dest.clone()], Vec::new(), Vec::new());
    let mut pending = vec![(source.to_owned(), dest, 0usize)];
    while let Some((dir, remote, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| local_error(&e))? {
            let entry = entry.map_err(|e| local_error(&e))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Not followed: a `DirEntry`'s type is the link's own.
            let kind = entry.file_type().map_err(|e| local_error(&e))?;
            if kind.is_symlink() {
                skipped.push((name, SkipReason::Symlink));
            } else if kind.is_dir() {
                if depth + 1 > MAX_TREE_DEPTH {
                    return Err(too_large(format!("folders nest deeper than {MAX_TREE_DEPTH} levels")));
                }
                let child = remote_join(&remote, &name);
                dirs.push(child.clone());
                pending.push((entry.path(), child, depth + 1));
            } else {
                let source = entry.path().to_string_lossy().into_owned();
                files.push(Child { source, dest_dir: remote.clone(), name });
                if files.len() > MAX_BATCH_FILES {
                    return Err(too_large(format!("the drop holds more than {MAX_BATCH_FILES} files")));
                }
            }
        }
    }
    Ok(Found::Tree { dirs, files, skipped })
}

async fn walk_remote(s: &RawSftpSession, root: &Root) -> Result<Found, FsError> {
    if !s.stat(root.source.as_str()).await.map_err(sftp::fs_error)?.attrs.is_dir() {
        return Ok(Found::File);
    }
    if root.file_only {
        return Ok(Found::Failed(FsError::new(FsErrorKind::Other, "that is not a file")));
    }
    let dest = local_child(Path::new(&root.dest_dir), &root.name)?;
    let (mut dirs, mut files, mut skipped) = (vec![dest.to_string_lossy().into_owned()], Vec::new(), Vec::new());
    let mut pending = vec![(root.source.clone(), dest, 0usize)];
    // Every entry found counts, folders and skipped names too, so nothing the walk keeps can grow without bound.
    let mut found = 0usize;
    while let Some((dir, local, depth)) = pending.pop() {
        let listing = sftp::read_dir(s, &dir).await?;
        found += listing.len();
        if found > MAX_BATCH_FILES {
            return Err(too_large(format!("the drop holds more than {MAX_BATCH_FILES} files and folders")));
        }
        for (name, attrs) in listing {
            if attrs.file_type() == FileType::Symlink {
                skipped.push((name, SkipReason::Symlink));
                continue;
            }
            let Ok(path) = local_child(&local, &name) else {
                skipped.push((name, SkipReason::UnsafeName));
                continue;
            };
            let source = remote_join(&dir, &name);
            if attrs.file_type() == FileType::Dir {
                if depth + 1 > MAX_TREE_DEPTH {
                    return Err(too_large(format!("folders nest deeper than {MAX_TREE_DEPTH} levels")));
                }
                dirs.push(path.to_string_lossy().into_owned());
                pending.push((source, path, depth + 1));
            } else {
                files.push(Child { source, dest_dir: local.to_string_lossy().into_owned(), name });
            }
        }
    }
    Ok(Found::Tree { dirs, files, skipped })
}

/// Creates each folder, parents first; one that already exists is merged into.
async fn make_remote_dirs(s: &RawSftpSession, dirs: &[String]) -> Result<(), FsError> {
    for dir in dirs {
        if let Err(e) = s.mkdir(dir.as_str(), FileAttributes::empty()).await {
            let exists = s.lstat(dir.as_str()).await.is_ok_and(|a| a.attrs.is_dir());
            if !exists {
                return Err(sftp::fs_error(e));
            }
        }
    }
    Ok(())
}

fn make_local_dirs(dirs: &[String]) -> Result<(), FsError> {
    for dir in dirs {
        if let Err(e) = std::fs::create_dir(dir)
            && !Path::new(dir).is_dir()
        {
            return Err(local_error(&e));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Workers

/// One file's copy. It owns no queue state: everything it learns goes back to the manager as a `Report`.
struct Work {
    job: JobId,
    run: u64,
    direction: Direction,
    source: String,
    dest_dir: String,
    name: String,
    choice: Option<Choice>,
    temp: Option<String>,
    sig: Option<Sig>,
    /// An edit upload: the server copy it may replace, and whether to report what it left there.
    expect: Option<Sig>,
    edit: bool,
    tx: mpsc::UnboundedSender<Input>,
    cancel: watch::Receiver<bool>,
}

enum Stop {
    Cancelled,
    Changed,
    Conflict(u64, u64),
    Failed(FsError),
}

impl From<FsError> for Stop {
    fn from(e: FsError) -> Stop {
        Stop::Failed(e)
    }
}

fn fail(e: SftpError) -> Stop {
    Stop::Failed(sftp::fs_error(e))
}

impl Work {
    fn report(&self, report: Report) {
        let _ = self.tx.send(Input::Report { job: self.job, run: self.run, report });
    }

    async fn run(mut self, ready: Arc<Ready>) {
        let result = match self.direction {
            Direction::Upload => self.upload(&ready.session).await,
            Direction::Download => self.download(&ready).await,
        };
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(Stop::Cancelled) => Outcome::Cancelled,
            Err(Stop::Changed) => Outcome::Changed,
            Err(Stop::Conflict(size, mtime)) => Outcome::Conflict { size, mtime },
            Err(Stop::Failed(e)) => Outcome::Failed(e),
        };
        if let (true, Direction::Upload, Outcome::Done) = (self.edit, self.direction, &outcome) {
            let dest = remote_join(&self.dest_dir, &self.name);
            if let Ok(Some((size, mtime))) = remote_existing(&ready.session, &dest).await {
                self.report(Report::Landed(Sig { size, mtime }));
            }
        }
        self.report(Report::Finished(outcome));
    }

    fn cancelled(&self) -> bool {
        *self.cancel.borrow()
    }

    /// Keep both: the first `name (n).ext` that nothing at the destination has and no other job will write.
    async fn pick_name(&mut self, s: &RawSftpSession) -> Result<(), Stop> {
        for n in 1..=MAX_KEEP_BOTH {
            let name = numbered(&self.name, n);
            let taken = match self.direction {
                Direction::Upload => remote_existing(s, &remote_join(&self.dest_dir, &name)).await?.is_some(),
                Direction::Download => local_child(Path::new(&self.dest_dir), &name)?.symlink_metadata().is_ok(),
            };
            if taken {
                continue;
            }
            let (reply, answer) = oneshot::channel();
            self.report(Report::Claim { name: name.clone(), reply });
            match answer.await {
                Ok(true) => {
                    self.name = name;
                    return Ok(());
                }
                Ok(false) => {}
                Err(_) => return Err(Stop::Cancelled),
            }
        }
        Err(Stop::Failed(FsError::new(FsErrorKind::Exists, "no free name to keep both files under")))
    }

    async fn upload(&mut self, s: &RawSftpSession) -> Result<Outcome, Stop> {
        if self.choice == Some(Choice::KeepBoth) {
            self.pick_name(s).await?;
        }
        let overwrite = self.choice == Some(Choice::Overwrite);
        let source = PathBuf::from(&self.source);
        let meta = std::fs::metadata(&source).map_err(|e| local_error(&e))?;
        let sig = Sig { size: meta.len(), mtime: mtime_nanos(&meta) };
        let dest = remote_join(&self.dest_dir, &self.name);
        let existing = remote_existing(s, &dest).await?;
        if let (Some((size, mtime)), false) = (existing, overwrite) {
            return Err(Stop::Conflict(size, mtime));
        }
        // An overwrite writes through a link to what it points at, and the new file keeps the old one's permission
        // bits: a fresh file gets the server's default, which would leave a 0600 secret world-readable.
        if self.expect.is_some() && existing.is_none() {
            return Err(Stop::Changed);
        }
        let (target, mode) = match existing {
            Some(_) if overwrite => {
                let target = real_target(s, &dest).await?;
                // Never replaced without knowing its mode; a lost connection pauses like any other.
                let attrs = s.stat(target.as_str()).await.map_err(fail)?.attrs;
                // Compared with what a link points at, which is what the download read and this replaces.
                if let Some(expect) = self.expect {
                    let now = Sig { size: attrs.size.unwrap_or(0), mtime: attrs.mtime.map_or(0, u64::from) };
                    if now != expect {
                        return Err(Stop::Changed);
                    }
                }
                let mode = attrs.permissions.map(|p| p & 0o7777);
                (target, mode)
            }
            _ => (dest.clone(), None),
        };
        let (handle, offset, temp) = self.open_remote(s, sig, overwrite && existing.is_some(), &target).await?;
        self.report(Report::Started { temp: temp.clone(), sig });
        if let (Some(mode), Some(_)) = (mode, &temp) {
            let attrs = FileAttributes { permissions: Some(mode), ..FileAttributes::empty() };
            if let Err(e) = s.fsetstat(handle.clone(), attrs).await {
                let _ = s.close(handle).await;
                return Err(fail(e));
            }
        }
        let copied = self.send(s, &handle, &source, offset, sig.size).await;
        // Closed and checked before anything is renamed: a write the server failed late shows up here.
        let closed = s.close(handle).await.map_err(fail);
        if let Err(Stop::Cancelled) = copied {
            if let Some(temp) = temp
                && !remove_part(s, &temp).await
            {
                self.report(Report::Leftover(temp));
            }
            return Err(Stop::Cancelled);
        }
        copied?;
        closed?;
        let Some(temp) = temp else { return Ok(Outcome::Done) };
        if overwrite {
            match s.posix_rename(temp.as_str(), target.as_str()).await {
                Ok(_) => {}
                Err(SftpError::Status(status)) if status.status_code == StatusCode::OpUnsupported => {
                    match s.remove(target.as_str()).await.map_err(sftp::fs_error) {
                        Err(e) if e.kind != FsErrorKind::NotFound => return Err(Stop::Failed(e)),
                        _ => {}
                    }
                    s.rename(temp.as_str(), target.as_str()).await.map_err(fail)?;
                }
                Err(e) => return Err(fail(e)),
            }
        } else if let Err(e) = s.rename(temp.as_str(), dest.as_str()).await {
            // SFTP v3 refuses to rename onto an existing name: something appeared there while this was copying.
            if let Some((size, mtime)) = remote_existing(s, &dest).await? {
                return Err(Stop::Conflict(size, mtime));
            }
            return Err(fail(e));
        }
        Ok(Outcome::Done)
    }

    /// Opens what the upload writes to, and from which offset: the partial file of an earlier run when the source is
    /// unchanged, a new partial file (never one already there), or — overwriting into a folder that refuses new
    /// files — the destination itself.
    async fn open_remote(
        &mut self,
        s: &RawSftpSession,
        sig: Sig,
        replacing: bool,
        target: &str,
    ) -> Result<(SftpHandle, u64, Option<String>), Stop> {
        let none = FileAttributes::empty;
        if let Some(temp) = self.temp.clone() {
            if self.sig == Some(sig) {
                match s.open(temp.as_str(), OpenFlags::WRITE, none()).await.map_err(sftp::fs_error) {
                    Ok(h) => {
                        let size = s.fstat(h.handle.clone()).await.map_err(fail)?.attrs.size.unwrap_or(0);
                        return Ok((h.handle, size.saturating_sub(RESUME_WINDOW), Some(temp)));
                    }
                    Err(e) if e.kind == FsErrorKind::NotFound => {}
                    Err(e) => return Err(Stop::Failed(e)),
                }
            }
            let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
            let h = s.open(temp.as_str(), flags, none()).await.map_err(fail)?;
            return Ok((h.handle, 0, Some(temp)));
        }
        let temp = remote_join(&self.dest_dir, &part_name(&self.name, self.job));
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        match s.open(temp.as_str(), flags, none()).await.map_err(sftp::fs_error) {
            Ok(h) => Ok((h.handle, 0, Some(temp))),
            Err(e) if e.kind == FsErrorKind::PermissionDenied && replacing => {
                // Not atomic and not resumable, but the only way to replace a file in a folder that refuses new ones;
                // truncating in place keeps the file's mode and owner.
                let h = s.open(target, OpenFlags::WRITE | OpenFlags::TRUNCATE, none()).await.map_err(fail)?;
                Ok((h.handle, 0, None))
            }
            Err(e) => Err(Stop::Failed(e)),
        }
    }

    /// Up to `WINDOW` writes in flight, every acknowledgement checked in order.
    async fn send(
        &mut self,
        s: &RawSftpSession,
        handle: &SftpHandle,
        source: &Path,
        offset: u64,
        total: u64,
    ) -> Result<(), Stop> {
        let mut chunks = read_chunks(source.to_owned(), offset);
        let mut in_flight = VecDeque::with_capacity(WINDOW);
        let (mut sent, mut done, mut eof, mut shown) = (offset, offset, false, Instant::now());
        self.report(Report::Progress { done, total });
        loop {
            if self.cancelled() {
                return Err(Stop::Cancelled);
            }
            while !eof && in_flight.len() < WINDOW {
                match chunks.recv().await {
                    Some(Ok(chunk)) => {
                        in_flight.push_back((s.write_nowait(handle, sent, &chunk).map_err(fail)?, chunk.len()));
                        sent += chunk.len() as u64;
                    }
                    Some(Err(e)) => return Err(Stop::Failed(local_error(&e))),
                    None => eof = true,
                }
            }
            let Some((ack, len)) = in_flight.pop_front() else { break };
            tokio::select! {
                acked = ack => drop(acked.map_err(fail)?),
                _ = self.cancel.wait_for(|c| *c) => return Err(Stop::Cancelled),
            }
            done += len as u64;
            if shown.elapsed() >= PROGRESS_EVERY {
                self.report(Report::Progress { done, total });
                shown = Instant::now();
            }
        }
        self.report(Report::Progress { done, total });
        Ok(())
    }

    async fn download(&mut self, ready: &Arc<Ready>) -> Result<Outcome, Stop> {
        let s = &ready.session;
        if self.choice == Some(Choice::KeepBoth) {
            self.pick_name(s).await?;
        }
        let overwrite = self.choice == Some(Choice::Overwrite);
        let dir = PathBuf::from(&self.dest_dir);
        let dest = local_child(&dir, &self.name)?;
        let attrs = s.stat(self.source.as_str()).await.map_err(fail)?.attrs;
        let sig = Sig { size: attrs.size.unwrap_or(0), mtime: attrs.mtime.map_or(0, u64::from) };
        let existing = dest.symlink_metadata().ok();
        if let (Some(meta), false) = (&existing, overwrite) {
            return Err(Stop::Conflict(meta.len(), mtime_secs(meta)));
        }
        let handle = s.open(self.source.as_str(), OpenFlags::READ, FileAttributes::empty()).await.map_err(fail)?.handle;
        let (file, offset, temp) = match self.open_local(&dir, &dest, sig, overwrite && existing.is_some()) {
            Ok(opened) => opened,
            Err(e) => {
                let _ = s.close(handle).await;
                return Err(e);
            }
        };
        self.report(Report::Started { temp: temp.as_ref().map(|t| t.to_string_lossy().into_owned()), sig });
        let (chunks, written) = write_chunks(file);
        let copied = self.receive(ready, &handle, offset, sig.size, chunks).await;
        let closed = s.close(handle).await.map_err(fail);
        let written = written.await.unwrap_or_else(|e| Err(io::Error::other(e.to_string())));
        if let Err(Stop::Cancelled) = copied {
            if let Some(temp) = &temp {
                let _ = std::fs::remove_file(temp);
            }
            return Err(Stop::Cancelled);
        }
        copied?;
        closed?;
        written.map_err(|e| local_error(&e))?;
        let landed = temp.clone().unwrap_or_else(|| dest.clone());
        mark_downloaded(&landed);
        Ok(match temp {
            Some(temp) => Outcome::Landed { temp, dest, overwrite },
            None => Outcome::Done,
        })
    }

    /// The local counterpart of `open_remote`: resumes from the partial file's size, which in-order writing keeps exact.
    fn open_local(&self, dir: &Path, dest: &Path, sig: Sig, replacing: bool) -> Result<(File, u64, Option<PathBuf>), Stop> {
        let error = |e: io::Error| Stop::Failed(local_error(&e));
        if let Some(temp) = self.temp.as_ref().map(PathBuf::from) {
            if self.sig == Some(sig)
                && let Ok(mut file) = OpenOptions::new().write(true).open(&temp)
            {
                let size = file.seek(SeekFrom::End(0)).map_err(error)?;
                return Ok((file, size, Some(temp)));
            }
            let file = OpenOptions::new().write(true).create(true).truncate(true).open(&temp).map_err(error)?;
            return Ok((file, 0, Some(temp)));
        }
        let temp = local_child(dir, &part_name(&self.name, self.job))?;
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => Ok((file, 0, Some(temp))),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && replacing => {
                let file = OpenOptions::new().write(true).truncate(true).open(dest).map_err(error)?;
                Ok((file, 0, None))
            }
            Err(e) => Err(error(e)),
        }
    }

    /// Up to `WINDOW` reads in flight, written locally strictly in order.
    async fn receive(
        &mut self,
        ready: &Arc<Ready>,
        handle: &SftpHandle,
        offset: u64,
        total: u64,
        out: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), Stop> {
        let mut in_flight = VecDeque::with_capacity(WINDOW);
        let (mut asked, mut done, mut shown) = (offset, offset, Instant::now());
        self.report(Report::Progress { done, total });
        let result = loop {
            if self.cancelled() {
                break Err(Stop::Cancelled);
            }
            while in_flight.len() < WINDOW {
                let (ready, handle, at) = (ready.clone(), handle.clone(), asked);
                in_flight.push_back(tokio::spawn(async move { ready.session.read(handle, at, CHUNK as u32).await }));
                asked += CHUNK as u64;
            }
            let read = in_flight.pop_front().expect("filled above");
            let read = tokio::select! {
                read = read => read,
                _ = self.cancel.wait_for(|c| *c) => break Err(Stop::Cancelled),
            };
            let data = match read {
                Ok(Ok(data)) => data.data,
                Ok(Err(e)) if sftp::is_eof(&e) => break Ok(()),
                Ok(Err(e)) => break Err(fail(e)),
                Err(_) => break Err(Stop::Failed(FsError::disconnected())),
            };
            let len = data.len() as u64;
            if out.send(data).await.is_err() {
                // The local write failed; its error is what the caller reports.
                break Ok(());
            }
            done += len;
            if len < CHUNK as u64 {
                // A short answer: the reads asked after it start past where the data actually continues.
                in_flight.drain(..).for_each(|r| r.abort());
                asked = done;
            }
            if shown.elapsed() >= PROGRESS_EVERY {
                self.report(Report::Progress { done, total });
                shown = Instant::now();
            }
        };
        in_flight.into_iter().for_each(|r| r.abort());
        self.report(Report::Progress { done, total });
        result
    }
}

/// Reads `path` from `offset` on a blocking thread, a chunk at a time, at most `WINDOW` chunks ahead.
fn read_chunks(path: PathBuf, offset: u64) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel(WINDOW);
    tokio::task::spawn_blocking(move || {
        let mut file = match File::open(&path).and_then(|mut f| f.seek(SeekFrom::Start(offset)).map(|_| f)) {
            Ok(file) => file,
            Err(e) => return drop(tx.blocking_send(Err(e))),
        };
        loop {
            let mut chunk = Vec::with_capacity(CHUNK);
            match (&mut file).take(CHUNK as u64).read_to_end(&mut chunk) {
                Ok(0) => return,
                Ok(_) if tx.blocking_send(Ok(chunk)).is_err() => return,
                Ok(_) => {}
                Err(e) => return drop(tx.blocking_send(Err(e))),
            }
        }
    });
    rx
}

/// Writes chunks to `file` in order on a blocking thread; the handle resolves once the file is flushed and closed.
fn write_chunks(mut file: File) -> (mpsc::Sender<Vec<u8>>, tokio::task::JoinHandle<io::Result<()>>) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(WINDOW);
    let task = tokio::task::spawn_blocking(move || {
        while let Some(chunk) = rx.blocking_recv() {
            file.write_all(&chunk)?;
        }
        file.flush()
    });
    (tx, task)
}

/// Size and mtime of what is at `path`, or `None` when nothing is.
async fn remote_existing(s: &RawSftpSession, path: &str) -> Result<Option<(u64, u64)>, FsError> {
    match s.lstat(path).await.map_err(sftp::fs_error) {
        Ok(a) => Ok(Some((a.attrs.size.unwrap_or(0), a.attrs.mtime.map_or(0, u64::from)))),
        Err(e) if e.kind == FsErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Deletes a partial file; `false` when the connection failed first, so it may still be there.
async fn remove_part(s: &RawSftpSession, temp: &str) -> bool {
    !matches!(s.remove(temp).await.map_err(sftp::fs_error), Err(e) if e.kind == FsErrorKind::Disconnected)
}

/// The file a link at `path` points at, or `path` itself when it is not a link.
async fn real_target(s: &RawSftpSession, path: &str) -> Result<String, FsError> {
    if s.lstat(path).await.map_err(sftp::fs_error)?.attrs.file_type() != FileType::Symlink {
        return Ok(path.to_owned());
    }
    let names = s.realpath(path).await.map_err(sftp::fs_error)?;
    Ok(names.files.into_iter().next().map_or_else(|| path.to_owned(), |f| f.filename))
}

/// `<name>.<job>.altor-part`: the job id keeps it apart from any file already there, including another program's
/// `name.part`.
fn part_name(name: &str, job: JobId) -> String {
    format!("{name}.{job}.altor-part")
}

/// `name (n).ext`, where the extension starts at the first dot after the first character: `archive (1).tar.gz`,
/// `.env (1)`, `Makefile (1)`.
fn numbered(name: &str, n: u32) -> String {
    match name.char_indices().skip(1).find(|&(_, c)| c == '.') {
        Some((dot, _)) => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        None => format!("{name} ({n})"),
    }
}

fn local_error(e: &io::Error) -> FsError {
    let kind = match e.kind() {
        io::ErrorKind::NotFound => FsErrorKind::NotFound,
        io::ErrorKind::PermissionDenied => FsErrorKind::PermissionDenied,
        io::ErrorKind::AlreadyExists => FsErrorKind::Exists,
        _ => FsErrorKind::Other,
    };
    FsError::new(kind, e.to_string())
}

pub(crate) fn mtime_nanos(meta: &Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64)
}

fn mtime_secs(meta: &Metadata) -> u64 {
    mtime_nanos(meta) / 1_000_000_000
}

/// Marks a downloaded file as coming from the internet, so SmartScreen and Office Protected View treat it as such.
/// A file system without alternate streams (FAT) cannot carry the mark; the file is kept unmarked.
#[cfg(windows)]
fn mark_downloaded(path: &Path) {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(windows))]
fn mark_downloaded(_path: &Path) {}

#[cfg(test)]
pub(crate) mod tests;

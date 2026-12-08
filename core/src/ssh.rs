//! SSH transport: connect, authenticate and open shell channels.
//!
//! A tokio runtime runs on its own thread. The caller sends `Cmd`s and drains `Event`s; anything that needs the user
//! (host-key trust, passwords, keyboard-interactive answers) arrives as an event carrying a oneshot reply, so the
//! answer is decided on the caller's thread — where the known-host store lives — and the runtime holds no store.
//! Connections are pooled per `ConnKey`: concurrent connects to one key share a single TCP connection, host-key check
//! and authentication, and the connection is closed when its last holder releases it.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self as std_mpsc, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use russh::client::{self, DisconnectReason, KeyboardInteractiveAuthResponse};
use russh::keys::ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, ChannelMsg, ChannelStream, Disconnect, Preferred};
use tokio::sync::{mpsc as tokio_mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::forward::{ChannelOpener, ForwardManager, ForwardSpec, ForwardTransport, ForwardUpdate, RemoteRoutes};
use crate::known_hosts::HostKeyMismatch;
use crate::sftp::{self, FsError, FsOp, SftpChannels, SftpEvent, SftpOpener, SftpUser};
use crate::sftp_edit::{EditCmd, EditOptions, Edits};
use crate::sftp_transfer::{Connect, Joined, TransferCmd, TransferOptions, Transfers};
use crate::term::{OUTPUT_QUEUE, PtyEvent, Transport};

/// A saved host's id in the vault.
pub type HostId = String;
/// A terminal tab's id, assigned by the UI.
pub type TabId = u64;
/// A port-forwarding rule's id in the vault.
pub type RuleId = String;

/// What a pooled connection is shared by: a saved host, or one typed into quick connect.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnKey {
    Host(HostId),
    Adhoc { user: String, host: String, port: u16 },
}

/// Who keeps a pooled connection open. A connection is closed when its last holder releases it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HolderId {
    Tab(TabId),
    Forward(RuleId),
    /// The connection's transfer queue, which outlives the tab that started it.
    Transfers,
}

/// A holder's claim on one connection of `key`. `generation` tells connections of the same key apart: a lease on a
/// connection that has since been replaced is stale and releasing it does nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub key: ConnKey,
    pub generation: u64,
}

/// Where to connect and as whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
}

/// How to authenticate. Secrets are wiped from memory when dropped and never logged.
#[derive(Clone)]
pub enum Auth {
    /// A stored password, or `None` to ask for one.
    Password(Option<Zeroizing<String>>),
    /// A private key in OpenSSH (or PEM / PuTTY) text form, with its passphrase when it has one and it is stored.
    Key { key: Zeroizing<String>, passphrase: Option<Zeroizing<String>> },
    /// Whatever the server asks, answered by the user.
    KeyboardInteractive,
}

/// The caller's answer to a host-key check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerdict {
    /// The key is trusted (already stored, or the user chose to trust it).
    Accept,
    /// The user declined to trust an unknown key.
    Reject,
    /// The host presented a key other than the stored ones; the connection is refused.
    Mismatch(HostKeyMismatch),
}

/// What an authentication prompt asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    Password,
    Passphrase,
    KeyboardInteractive,
}

/// One question of an authentication prompt; `echo` false means the answer is hidden while typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPromptField {
    pub text: String,
    pub echo: bool,
}

/// Why a connection or a channel could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
    /// TCP or SSH protocol failure.
    Network(String),
    /// The user declined to trust the host's key.
    HostKeyRejected,
    /// The host's key differs from the stored one.
    HostKeyMismatch(HostKeyMismatch),
    /// Nobody answered the host-key check in time.
    HostKeyUnanswered,
    /// The server refused every credential tried.
    AuthFailed,
    /// The user cancelled (or did not answer) an authentication prompt.
    AuthCancelled,
    /// The private key could not be read.
    InvalidKey(String),
    /// Every holder released the connection before it was made.
    Cancelled,
    /// The lease does not name a live connection.
    NotConnected,
    /// The server refused or broke a channel.
    Channel(String),
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnError::Network(e) => write!(f, "connection failed: {e}"),
            ConnError::HostKeyRejected => f.write_str("host key not trusted"),
            ConnError::HostKeyMismatch(m) => write!(f, "host key changed (now {})", m.new_fp),
            ConnError::HostKeyUnanswered => f.write_str("host key check timed out"),
            ConnError::AuthFailed => f.write_str("authentication failed"),
            ConnError::AuthCancelled => f.write_str("authentication cancelled"),
            ConnError::InvalidKey(e) => write!(f, "private key unreadable: {e}"),
            ConnError::Cancelled => f.write_str("connection no longer needed"),
            ConnError::NotConnected => f.write_str("not connected"),
            ConnError::Channel(e) => write!(f, "channel failed: {e}"),
        }
    }
}

impl std::error::Error for ConnError {}

impl ConnError {
    /// What a failed (re)connect means for retrying: only network trouble can heal by itself.
    pub fn lost_kind(&self) -> LostKind {
        match self {
            ConnError::AuthFailed | ConnError::AuthCancelled | ConnError::InvalidKey(_) => LostKind::Auth,
            ConnError::HostKeyRejected | ConnError::HostKeyMismatch(_) | ConnError::HostKeyUnanswered => LostKind::HostKey,
            _ => LostKind::Network,
        }
    }
}

/// Why a connection went away, which decides whether reconnecting automatically makes sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LostKind {
    Network,
    Auth,
    HostKey,
}

/// The remote operating system, read from `/etc/os-release` or `uname -s`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsId {
    Ubuntu,
    Debian,
    Alpine,
    Centos,
    Fedora,
    Arch,
    Rhel,
    /// Another os-release `ID`, already validated as a short `[a-z0-9._-]` token.
    Other(String),
    Macos,
    /// A Linux without a usable os-release `ID`.
    Linux,
    Unknown,
}

/// Requests from the caller to the runtime.
pub enum Cmd {
    /// Joins or opens the connection for `key` on behalf of `holder`; answered by `Event::Connected` or
    /// `Event::Failed`. `target` and `auth` are used only when a new connection is made. `known_key_algs` are the
    /// algorithms of the keys stored for the host, negotiated first so a known host presents a key we can compare.
    Connect { key: ConnKey, holder: HolderId, target: Target, auth: Auth, known_key_algs: Vec<Algorithm> },
    /// Opens a shell on a `cols` x `rows` PTY; answered by `Event::ShellOpened` or `Event::ShellFailed`.
    OpenShell { lease: Lease, holder: HolderId, cols: u16, rows: u16, px_width: u32, px_height: u32 },
    /// Drops `holder`'s claim. `generation: Some` releases only when it is the current connection's generation; `None` is for a
    /// holder that closes before its `Connected` arrived.
    Release { key: ConnKey, holder: HolderId, generation: Option<u64> },
    /// Runs port-forwarding rule `spec` on the connection for `key`, joining or opening it as holder
    /// `HolderId::Forward(spec.rule)`; a rule already running is restarted. `target`, `auth` and `known_key_algs` are
    /// as for `Connect`. Its status changes go to `updates`; host-key checks and sign-in prompts arrive as events.
    StartForward {
        key: ConnKey,
        target: Target,
        auth: Auth,
        known_key_algs: Vec<Algorithm>,
        spec: ForwardSpec,
        updates: Sender<ForwardUpdate>,
    },
    /// Stops the rule, ends its connections and gives its claim on the connection back.
    StopForward { rule: RuleId },
    /// Adds `user` to the SFTP channel of the connection `lease` names, opening it when nobody has; answered by
    /// `Event::Sftp` with `Opened` or `OpenFailed`.
    OpenSftp { lease: Lease, user: SftpUser },
    /// Takes `user` off the SFTP channel of `key`; the channel closes when its last user leaves.
    CloseSftp { key: ConnKey, user: SftpUser },
    /// Runs `op` on the SFTP channel of connection `generation`; answered by `Event::Sftp(SftpEvent::Done)`.
    Sftp { key: ConnKey, generation: u64, user: SftpUser, op_id: u64, op: FsOp },
    /// Drives the transfer queues; their changes arrive as `Event::Sftp(SftpEvent::Transfer)`.
    Transfer(TransferCmd),
    /// Drives the edit sessions of server files; their changes arrive as `Event::Sftp(SftpEvent::Edit)`.
    Edit(EditCmd),
}

/// Notifications from the runtime to the caller.
pub enum Event {
    /// Decide whether `key`, presented by `host:port`, is trusted. Unanswered past the prompt timeout (or a dropped
    /// `reply`) refuses the connection.
    HostKeyCheck { host: String, port: u16, key: PublicKey, reply: oneshot::Sender<HostKeyVerdict> },
    /// Ask the user; reply with one answer per prompt, or `None` to cancel.
    AuthPrompt {
        key: ConnKey,
        kind: PromptKind,
        name: String,
        instructions: String,
        prompts: Vec<AuthPromptField>,
        /// Wrong answers so far for this connection.
        failed_attempts: u8,
        reply: oneshot::Sender<Option<Vec<Zeroizing<String>>>>,
    },
    Connected { key: ConnKey, holder: HolderId, generation: u64 },
    Failed { key: ConnKey, holder: HolderId, error: ConnError },
    /// A shell ready for `Terminal::with_transport(Box::new(transport), events, ..)`.
    ShellOpened { key: ConnKey, holder: HolderId, transport: SshTransport, events: Receiver<PtyEvent> },
    ShellFailed { key: ConnKey, holder: HolderId, error: ConnError },
    /// The operating system of a saved host, detected after its first shell opened.
    OsDetected { key: ConnKey, os: OsId },
    /// The connection `generation` of `key` died (once per connection). Holders of that generation keep a stale lease;
    /// an event whose generation differs from a holder's lease is not about that holder's connection.
    Lost { key: ConnKey, generation: u64, reason: String, kind: LostKind },
    /// Something from the SFTP side: a channel opened or failed, an operation finished, a folder changed.
    Sftp(SftpEvent),
}

/// Runtime tuning; the defaults are what the app uses.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeOptions {
    /// How long a host-key check or an authentication prompt waits for its answer.
    pub prompt_timeout: Duration,
    /// How long each OS-detection command may run.
    pub probe_timeout: Duration,
}

impl Default for RuntimeOptions {
    fn default() -> RuntimeOptions {
        RuntimeOptions { prompt_timeout: Duration::from_secs(120), probe_timeout: Duration::from_secs(5) }
    }
}

/// Wrong answers allowed per connection before authentication fails.
const MAX_AUTH_ATTEMPTS: u8 = 3;
/// Output kept from each OS-detection command.
const OS_PROBE_LIMIT: usize = 8 * 1024;
/// A silent server is pinged after this long; `KEEPALIVE_MAX` unanswered pings declare the connection dead.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_MAX: usize = 3;
/// How long a channel that saw its connection vanish waits for the connection's own explanation.
const LOST_REASON_WAIT: Duration = Duration::from_secs(2);
/// How often a shell reader held by a full output queue looks for room again; well under one UI frame.
const OUTPUT_QUEUE_RETRY: Duration = Duration::from_millis(2);
/// Automatic reconnect attempts per loss; the caller's counter starts at 0 and resets on success.
const MAX_RECONNECT_ATTEMPTS: u32 = 10;
const MAX_BACKOFF_SECS: u64 = 30;

/// Delay before reconnect attempt `attempt` (0-based): 1, 2, 4, 8, 16, then 30 seconds.
pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(5)).min(MAX_BACKOFF_SECS))
}

/// Whether to try reconnecting after attempt number `attempt` (0-based) of a loss. Never after an authentication or
/// host-key failure: retrying cannot fix those and must not hammer the server.
pub fn should_retry(kind: LostKind, attempt: u32, autoreconnect: bool) -> bool {
    autoreconnect && kind == LostKind::Network && attempt < MAX_RECONNECT_ATTEMPTS
}

/// What `spawn_runtime` hands back: the command sender, the event queue, and a handle for running other work
/// (sync) on the same worker threads.
pub struct RuntimeParts {
    pub cmds: tokio_mpsc::UnboundedSender<Cmd>,
    pub events: Receiver<Event>,
    /// Valid while the runtime runs, i.e. until every command sender is dropped.
    pub handle: tokio::runtime::Handle,
    /// Files edited from a server that the server does not have yet, for the quit guard.
    pub unsynced_edits: Arc<AtomicUsize>,
}

/// Starts the SSH runtime thread. It stops once every command sender is dropped.
pub fn spawn_runtime(options: RuntimeOptions) -> io::Result<RuntimeParts> {
    let runtime =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("ssh-worker").enable_all().build()?;
    let handle = runtime.handle().clone();
    let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
    let (event_tx, event_rx) = std_mpsc::channel();
    let unsynced_edits = Arc::<AtomicUsize>::default();
    let unsynced = unsynced_edits.clone();
    std::thread::Builder::new().name("ssh-runtime".into()).spawn(move || {
        runtime.block_on(command_loop(cmd_rx, event_tx, options, unsynced));
        runtime.shutdown_background();
    })?;
    Ok(RuntimeParts { cmds: cmd_tx, events: event_rx, handle, unsynced_edits })
}

async fn command_loop(
    mut cmds: tokio_mpsc::UnboundedReceiver<Cmd>,
    events: Sender<Event>,
    options: RuntimeOptions,
    unsynced_edits: Arc<AtomicUsize>,
) {
    let pool: Pool<SshConnection> = Pool::default();
    let mut forwards = ForwardManager::new(pool.clone());
    let sftp = SftpChannels::new(
        {
            let events = events.clone();
            move |event| drop(events.send(Event::Sftp(event)))
        },
        sftp::REQUEST_TIMEOUT_SECS,
    );
    let transfers = Transfers::spawn(
        pool.clone(),
        sftp.clone(),
        {
            let (pool, events) = (pool.clone(), events.clone());
            Box::new(move |key: ConnKey, connect: Connect| -> Joined<SshConnection> {
                let Connect { target, auth, known_key_algs } = connect;
                let request =
                    ConnectRequest { key: key.clone(), target, auth, known_key_algs, events: events.clone(), options };
                Box::pin(join_connection(&pool, key, HolderId::Transfers, request, events.clone()))
            })
        },
        TransferOptions::default(),
    );
    let edits = Edits::spawn(transfers.clone(), sftp.clone(), EditOptions::standard(), unsynced_edits);
    while let Some(cmd) = cmds.recv().await {
        match cmd {
            Cmd::Connect { key, holder, target, auth, known_key_algs } => {
                let request =
                    ConnectRequest { key: key.clone(), target, auth, known_key_algs, events: events.clone(), options };
                // Registered here, in command order, so a later `Release` always sees this holder.
                let joined = join_connection(&pool, key.clone(), holder.clone(), request, events.clone());
                let events = events.clone();
                let transfers = transfers.clone();
                tokio::spawn(async move {
                    let event = match joined.await {
                        Ok((lease, _)) => {
                            // Transfers that gave up for want of this connection pick up where they stopped.
                            transfers.connected(key.clone());
                            Event::Connected { key, holder, generation: lease.generation }
                        }
                        Err(error) => Event::Failed { key, holder, error },
                    };
                    let _ = events.send(event);
                });
            }
            Cmd::OpenShell { lease, holder, cols, rows, px_width, px_height } => {
                let key = lease.key.clone();
                let Some(conn) = pool.connection(&lease) else {
                    let _ = events.send(Event::ShellFailed { key, holder, error: ConnError::NotConnected });
                    continue;
                };
                let pool = pool.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    match open_shell(&conn, cols, rows, px_width, px_height).await {
                        Ok((transport, pty)) => {
                            let _ = events.send(Event::ShellOpened {
                                key: key.clone(),
                                holder,
                                transport,
                                events: pty,
                            });
                            if matches!(key, ConnKey::Host(_)) && pool.claim_os_probe(&lease) {
                                tokio::spawn(probe_os(conn, key, events, options.probe_timeout));
                            }
                        }
                        Err(error) => {
                            let _ = events.send(Event::ShellFailed { key, holder, error });
                        }
                    }
                });
            }
            Cmd::Release { key, holder, generation } => pool.release(&key, &holder, generation),
            Cmd::StartForward { key, target, auth, known_key_algs, spec, updates } => {
                // Stopped before the rule registers again, so the old run's release cannot drop the new claim.
                forwards.stop(&spec.rule).await;
                let request =
                    ConnectRequest { key: key.clone(), target, auth, known_key_algs, events: events.clone(), options };
                let holder = HolderId::Forward(spec.rule.clone());
                let connected = join_connection(&pool, key.clone(), holder, request, events.clone());
                forwards.start(key, spec, connected, updates);
            }
            Cmd::StopForward { rule } => forwards.stop(&rule).await,
            Cmd::OpenSftp { lease, user } => match pool.connection(&lease) {
                Some(conn) => sftp.open(conn, lease, user),
                None => {
                    let (key, generation) = (lease.key, lease.generation);
                    let error = FsError::disconnected();
                    let _ = events.send(Event::Sftp(SftpEvent::OpenFailed { key, user, generation, error }));
                }
            },
            Cmd::CloseSftp { key, user } => sftp.close(&key, &user),
            Cmd::Sftp { key, generation, user, op_id, op } => sftp.run(key, generation, user, op_id, op),
            Cmd::Transfer(cmd) => transfers.command(cmd),
            Cmd::Edit(cmd) => edits.command(cmd),
        }
    }
}

/// Registers `holder` on the connection for `key` — connecting when none exists — and returns the future of its lease.
/// The registration happens in this call, so commands are seen in order; the first holder to get the live connection
/// also starts watching it for its death.
fn join_connection(
    pool: &Pool<SshConnection>,
    key: ConnKey,
    holder: HolderId,
    request: ConnectRequest,
    events: Sender<Event>,
) -> impl Future<Output = Result<(Lease, Arc<SshConnection>), ConnError>> + Send + 'static {
    let pending = pool.begin(key, holder, move || connect_ssh(request));
    let pool = pool.clone();
    async move {
        let (lease, conn) = pending.wait().await?;
        if pool.claim_watch(&lease) {
            tokio::spawn(watch_connection(pool, lease.clone(), conn.lost.clone(), events));
        }
        Ok((lease, conn))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pool

/// A pooled connection; `close` ends it without waiting.
pub trait Connection: Send + Sync + 'static {
    fn close(self: Arc<Self>);
    /// Resolves once the connection has died.
    fn lost(&self) -> impl Future<Output = ()> + Send;
}

type ConnectOutcome<C> = Option<Result<(Arc<C>, u64), ConnError>>;

enum Entry<C> {
    /// A connect in flight; later acquirers wait on `done` instead of connecting again.
    Connecting { generation: u64, holders: HashSet<HolderId>, done: watch::Receiver<ConnectOutcome<C>> },
    Ready { conn: Arc<C>, generation: u64, holders: HashSet<HolderId>, os_probed: bool, watched: bool },
}

struct PoolState<C> {
    entries: HashMap<ConnKey, Entry<C>>,
    /// Last generation handed out per key; kept after the entry is gone so generations of a key never repeat.
    generations: HashMap<ConnKey, u64>,
}

/// Connections shared by holders, one per `ConnKey`.
pub struct Pool<C> {
    state: Arc<Mutex<PoolState<C>>>,
}

impl<C> Clone for Pool<C> {
    fn clone(&self) -> Pool<C> {
        Pool { state: self.state.clone() }
    }
}

impl<C> Default for Pool<C> {
    fn default() -> Pool<C> {
        Pool { state: Arc::new(Mutex::new(PoolState { entries: HashMap::new(), generations: HashMap::new() })) }
    }
}

/// An acquire that has been registered with the pool; `wait` for its connection.
pub struct PendingLease<C> {
    pool: Pool<C>,
    key: ConnKey,
    holder: HolderId,
    state: PendingState<C>,
}

enum PendingState<C> {
    Ready(Lease, Arc<C>),
    Waiting(watch::Receiver<ConnectOutcome<C>>),
}

impl<C: Connection> Pool<C> {
    /// Adds `holder` to the connection for `key`, connecting with `connect` only when no connection exists or is in
    /// flight. Must run inside a tokio runtime: a new connect runs in its own task.
    pub async fn acquire<F, Fut>(&self, key: ConnKey, holder: HolderId, connect: F) -> Result<(Lease, Arc<C>), ConnError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, ConnError>> + Send + 'static,
    {
        self.begin(key, holder, connect).wait().await
    }

    /// The registering half of `acquire`: the holder is counted from this call on.
    pub fn begin<F, Fut>(&self, key: ConnKey, holder: HolderId, connect: F) -> PendingLease<C>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, ConnError>> + Send + 'static,
    {
        let mut state = self.lock();
        let pending = match state.entries.get_mut(&key) {
            Some(Entry::Ready { conn, generation, holders, .. }) => {
                holders.insert(holder.clone());
                PendingState::Ready(Lease { key: key.clone(), generation: *generation }, conn.clone())
            }
            Some(Entry::Connecting { holders, done, .. }) => {
                holders.insert(holder.clone());
                PendingState::Waiting(done.clone())
            }
            None => {
                let generation = {
                    let last = state.generations.entry(key.clone()).or_insert(0);
                    *last += 1;
                    *last
                };
                let (done_tx, done_rx) = watch::channel(None);
                state.entries.insert(
                    key.clone(),
                    Entry::Connecting { generation, holders: HashSet::from([holder.clone()]), done: done_rx.clone() },
                );
                let connecting = connect();
                let pool = self.clone();
                let task_key = key.clone();
                tokio::spawn(async move {
                    let result = connecting.await;
                    pool.finish(task_key, generation, result, done_tx);
                });
                PendingState::Waiting(done_rx)
            }
        };
        drop(state);
        PendingLease { pool: self.clone(), key, holder, state: pending }
    }

    /// Settles the in-flight connect `generation` of `key`: holders left → `Ready`; none left → closed straight away.
    fn finish(&self, key: ConnKey, generation: u64, result: Result<C, ConnError>, done: watch::Sender<ConnectOutcome<C>>) {
        let mut orphan = None;
        let outcome = {
            let mut state = self.lock();
            let holders = match state.entries.remove(&key) {
                Some(Entry::Connecting { generation: g, holders, .. }) if g == generation => Some(holders),
                Some(other) => {
                    state.entries.insert(key.clone(), other);
                    None
                }
                None => None,
            };
            result.map(|conn| {
                let conn = Arc::new(conn);
                match holders {
                    Some(holders) if !holders.is_empty() => {
                        let ready = Entry::Ready { conn: conn.clone(), generation, holders, os_probed: false, watched: false };
                        state.entries.insert(key, ready);
                    }
                    _ => orphan = Some(conn.clone()),
                }
                (conn, generation)
            })
        };
        if let Some(conn) = orphan {
            conn.close();
        }
        done.send_replace(Some(outcome));
    }

    /// Drops `holder` from `key`'s connection. With `Some(generation)` nothing happens unless `generation` is the current one. The
    /// last holder of a ready connection closes it; a connection still in flight is closed when it completes.
    pub fn release(&self, key: &ConnKey, holder: &HolderId, generation: Option<u64>) {
        let closing = {
            let mut state = self.lock();
            let Some(entry) = state.entries.get_mut(key) else { return };
            let is_ready = matches!(entry, Entry::Ready { .. });
            let (entry_gen, holders) = match entry {
                Entry::Connecting { generation, holders, .. } | Entry::Ready { generation, holders, .. } => (*generation, holders),
            };
            if generation.is_some_and(|g| g != entry_gen) {
                return;
            }
            holders.remove(holder);
            if is_ready && holders.is_empty() {
                match state.entries.remove(key) {
                    Some(Entry::Ready { conn, .. }) => Some(conn),
                    _ => None,
                }
            } else {
                None
            }
        };
        if let Some(conn) = closing {
            conn.close();
        }
    }

    /// The live connection `lease` names, if it is still current.
    pub fn connection(&self, lease: &Lease) -> Option<Arc<C>> {
        match self.lock().entries.get(&lease.key) {
            Some(Entry::Ready { conn, generation, .. }) if *generation == lease.generation => Some(conn.clone()),
            _ => None,
        }
    }

    /// True exactly once per connection: whoever gets it runs OS detection.
    fn claim_os_probe(&self, lease: &Lease) -> bool {
        match self.lock().entries.get_mut(&lease.key) {
            Some(Entry::Ready { generation, os_probed, .. }) if *generation == lease.generation && !*os_probed => {
                *os_probed = true;
                true
            }
            _ => false,
        }
    }

    /// True exactly once per connection: whoever gets it watches the connection for its death.
    fn claim_watch(&self, lease: &Lease) -> bool {
        match self.lock().entries.get_mut(&lease.key) {
            Some(Entry::Ready { generation, watched, .. }) if *generation == lease.generation && !*watched => {
                *watched = true;
                true
            }
            _ => false,
        }
    }

    /// Removes the dead connection `generation` of `key` and closes it; true exactly once per connection. A connection
    /// of another generation (a reconnect that already happened) is never touched. Holders keep their stale lease.
    pub fn lost(&self, key: &ConnKey, generation: u64) -> bool {
        let dead = {
            let mut state = self.lock();
            match state.entries.get(key) {
                Some(Entry::Ready { generation: g, .. }) if *g == generation => match state.entries.remove(key) {
                    Some(Entry::Ready { conn, .. }) => Some(conn),
                    _ => None,
                },
                _ => None,
            }
        };
        match dead {
            Some(conn) => {
                conn.close();
                true
            }
            None => false,
        }
    }

    fn holds(&self, key: &ConnKey, holder: &HolderId, generation: u64) -> bool {
        matches!(self.lock().entries.get(key), Some(Entry::Ready { generation: g, holders, .. }) if *g == generation && holders.contains(holder))
    }

    fn lock(&self) -> MutexGuard<'_, PoolState<C>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<C: Connection> PendingLease<C> {
    /// The holder's lease once the connection is up. `Cancelled` when the holder was released while waiting.
    pub async fn wait(self) -> Result<(Lease, Arc<C>), ConnError> {
        let mut done = match self.state {
            PendingState::Ready(lease, conn) => return Ok((lease, conn)),
            PendingState::Waiting(done) => done,
        };
        let outcome = match done.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone(),
            Err(_) => None,
        };
        let (conn, generation) = outcome.unwrap_or_else(|| Err(ConnError::Network("connect task ended".into())))?;
        if self.pool.holds(&self.key, &self.holder, generation) {
            Ok((Lease { key: self.key, generation }, conn))
        } else {
            Err(ConnError::Cancelled)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Connect, host key, authentication

/// An authenticated SSH connection in the pool.
pub struct SshConnection {
    handle: client::Handle<SshHandler>,
    /// Set by the handler with the reason when the session ends; closed unset when the session is simply gone.
    lost: watch::Receiver<Option<String>>,
    /// Remote forwards running on this connection, shared with its handler.
    routes: Arc<RemoteRoutes>,
}

impl Connection for SshConnection {
    fn close(self: Arc<Self>) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = self.handle.disconnect(Disconnect::ByApplication, "", "en").await;
            });
        }
    }

    fn lost(&self) -> impl Future<Output = ()> + Send {
        let mut lost = self.lost.clone();
        async move {
            let _ = lost.wait_for(Option::is_some).await;
        }
    }
}

impl ChannelOpener for SshConnection {
    type Stream = ChannelStream<client::Msg>;

    fn open_direct_tcpip(
        &self,
        host: &str,
        port: u16,
        origin: SocketAddr,
    ) -> impl Future<Output = Result<Self::Stream, String>> + Send {
        let (host, origin_ip) = (host.to_owned(), origin.ip().to_string());
        async move {
            self.handle
                .channel_open_direct_tcpip(host, u32::from(port), origin_ip, u32::from(origin.port()))
                .await
                .map(Channel::into_stream)
                .map_err(|e| e.to_string())
        }
    }
}

impl SftpOpener for SshConnection {
    type Stream = ChannelStream<client::Msg>;

    async fn open_sftp(&self) -> Result<Self::Stream, String> {
        let mut channel = self.handle.channel_open_session().await.map_err(|e| e.to_string())?;
        channel.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
        // Without waiting for the answer, a server with no sftp subsystem would leave the first request hanging.
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) | None => return Err("the server has no sftp subsystem".into()),
                Some(_) => {}
            }
        }
        Ok(channel.into_stream())
    }
}

impl ForwardTransport for SshConnection {
    fn routes(&self) -> &RemoteRoutes {
        &self.routes
    }

    fn listen_remote(&self, address: &str, port: u16) -> impl Future<Output = Result<u32, String>> + Send {
        let address = address.to_owned();
        async move {
            match self.handle.tcpip_forward(address, u32::from(port)).await {
                // The server reports the port only when it picked one.
                Ok(picked) => Ok(if port == 0 { picked } else { u32::from(port) }),
                Err(russh::Error::RequestDenied) => Err("the server refused the remote forward".into()),
                Err(e) => Err(e.to_string()),
            }
        }
    }

    fn unlisten_remote(self: Arc<Self>, address: String, port: u32) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = self.handle.cancel_tcpip_forward(address, port).await;
            });
        }
    }
}

struct ConnectRequest {
    key: ConnKey,
    target: Target,
    auth: Auth,
    known_key_algs: Vec<Algorithm>,
    events: Sender<Event>,
    options: RuntimeOptions,
}

/// Answers russh's callbacks. Holds no known-host store: host-key checks are decided by the caller.
pub struct SshHandler {
    host: String,
    port: u16,
    events: Sender<Event>,
    timeout: Duration,
    /// Why the host key was refused, read back after the connect fails.
    refusal: Arc<Mutex<Option<ConnError>>>,
    lost: watch::Sender<Option<String>>,
    /// Where connections the server forwards back to us go.
    routes: Arc<RemoteRoutes>,
}

impl SshHandler {
    fn refuse(&self, why: ConnError) -> Result<bool, russh::Error> {
        *self.refusal.lock().unwrap_or_else(PoisonError::into_inner) = Some(why);
        Ok(false)
    }
}

impl client::Handler for SshHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_public_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // Host certificates are never requested, so a certificate here is not something we can vouch for.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return self.refuse(ConnError::HostKeyRejected);
        };
        let (host, port, key) = (self.host.clone(), self.port, key.clone());
        let verdict = ask(&self.events, self.timeout, |reply| Event::HostKeyCheck { host, port, key, reply }).await;
        match verdict {
            Some(HostKeyVerdict::Accept) => Ok(true),
            Some(HostKeyVerdict::Reject) => self.refuse(ConnError::HostKeyRejected),
            Some(HostKeyVerdict::Mismatch(m)) => self.refuse(ConnError::HostKeyMismatch(m)),
            None => self.refuse(ConnError::HostKeyUnanswered),
        }
    }

    async fn disconnected(&mut self, reason: DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        let why = match &reason {
            DisconnectReason::ReceivedDisconnect(info) => format!("server closed the connection: {}", info.message),
            DisconnectReason::Error(e) => e.to_string(),
        };
        self.lost.send_replace(Some(why));
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(e) => Err(e),
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        // A port no running rule asked for is refused: the dropped `reply` rejects the channel.
        let accept = async move {
            reply.accept().await;
            channel.into_stream()
        };
        self.routes.dispatch(connected_address, connected_port, accept);
        Ok(())
    }

    // Every other channel a server may open is refused (a dropped `reply` rejects it). russh accepts them by default,
    // and an accepted channel nobody reads still holds client memory and widens its window as the server sends; agent
    // and X11 forwarding are never requested either.

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<client::Msg>,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: Channel<client::Msg>,
        _socket_path: &str,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: Channel<client::Msg>,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Sends the event built around a fresh reply channel and waits up to `timeout` for the answer.
async fn ask<T>(events: &Sender<Event>, timeout: Duration, event: impl FnOnce(oneshot::Sender<T>) -> Event) -> Option<T> {
    let (reply, answer) = oneshot::channel();
    events.send(event(reply)).ok()?;
    tokio::time::timeout(timeout, answer).await.ok()?.ok()
}

/// The host-key algorithms to negotiate: those of the stored keys first (RSA as its SHA-2 signatures), then russh's
/// defaults. Algorithms russh cannot use are dropped.
fn preferred_host_key_algs(stored: &[Algorithm]) -> Vec<Algorithm> {
    let defaults = Preferred::DEFAULT.key;
    let mut algs: Vec<Algorithm> = Vec::new();
    let stored_first = stored.iter().flat_map(|alg| {
        if alg.clone().is_rsa() {
            vec![Algorithm::Rsa { hash: Some(HashAlg::Sha512) }, Algorithm::Rsa { hash: Some(HashAlg::Sha256) }]
        } else {
            vec![alg.clone()]
        }
    });
    for alg in stored_first.filter(|a| defaults.contains(a)).chain(defaults.iter().cloned()) {
        if !algs.contains(&alg) {
            algs.push(alg);
        }
    }
    algs
}

fn client_config(known_key_algs: &[Algorithm]) -> client::Config {
    client::Config {
        nodelay: true,
        inactivity_timeout: None,
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        preferred: Preferred { key: Cow::Owned(preferred_host_key_algs(known_key_algs)), ..Preferred::default() },
        ..client::Config::default()
    }
}

async fn connect_ssh(request: ConnectRequest) -> Result<SshConnection, ConnError> {
    let refusal = Arc::new(Mutex::new(None));
    let (lost_tx, lost) = watch::channel(None);
    let routes = Arc::new(RemoteRoutes::default());
    let handler = SshHandler {
        host: request.target.host.clone(),
        port: request.target.port,
        events: request.events.clone(),
        timeout: request.options.prompt_timeout,
        refusal: refusal.clone(),
        lost: lost_tx,
        routes: routes.clone(),
    };
    let config = Arc::new(client_config(&request.known_key_algs));
    let addr = (request.target.host.as_str(), request.target.port);
    let mut handle = match client::connect(config, addr, handler).await {
        Ok(handle) => handle,
        Err(e) => {
            let refused = refusal.lock().unwrap_or_else(PoisonError::into_inner).take();
            return Err(refused.unwrap_or_else(|| ConnError::Network(e.to_string())));
        }
    };
    if let Err(e) = authenticate(&mut handle, &request).await {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(e);
    }
    Ok(SshConnection { handle, lost, routes })
}

fn network(e: russh::Error) -> ConnError {
    ConnError::Network(e.to_string())
}

async fn authenticate(handle: &mut client::Handle<SshHandler>, request: &ConnectRequest) -> Result<(), ConnError> {
    let user = request.target.user.as_str();
    match &request.auth {
        Auth::Password(stored) => {
            let mut failed = 0;
            if let Some(password) = stored {
                if handle.authenticate_password(user, password.as_str()).await.map_err(network)?.success() {
                    return Ok(());
                }
                failed += 1;
            }
            for _ in 0..MAX_AUTH_ATTEMPTS {
                let password = ask_secret(request, PromptKind::Password, "Password:", failed).await?;
                if handle.authenticate_password(user, password.as_str()).await.map_err(network)?.success() {
                    return Ok(());
                }
                failed += 1;
            }
            Err(ConnError::AuthFailed)
        }
        Auth::Key { key, passphrase } => {
            let private = decode_key(request, key, passphrase.as_ref()).await?;
            let hash = handle.best_supported_rsa_hash().await.map_err(network)?.flatten();
            let key = PrivateKeyWithHashAlg::new(Arc::new(private), hash);
            if handle.authenticate_publickey(user, key).await.map_err(network)?.success() {
                Ok(())
            } else {
                Err(ConnError::AuthFailed)
            }
        }
        Auth::KeyboardInteractive => {
            let mut failed = 0;
            while failed < MAX_AUTH_ATTEMPTS {
                let mut response =
                    handle.authenticate_keyboard_interactive_start(user, None::<String>).await.map_err(network)?;
                loop {
                    match response {
                        KeyboardInteractiveAuthResponse::Success => return Ok(()),
                        KeyboardInteractiveAuthResponse::Failure { .. } => {
                            failed += 1;
                            break;
                        }
                        KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                            let answers = if prompts.is_empty() {
                                Vec::new()
                            } else {
                                let fields = prompts
                                    .into_iter()
                                    .map(|p| AuthPromptField { text: p.prompt, echo: p.echo })
                                    .collect::<Vec<_>>();
                                let count = fields.len();
                                let answers =
                                    ask_user(request, PromptKind::KeyboardInteractive, name, instructions, fields, failed)
                                        .await?;
                                if answers.len() != count {
                                    return Err(ConnError::AuthCancelled);
                                }
                                answers
                            };
                            let answers = answers.iter().map(|a| a.as_str().to_owned()).collect();
                            response =
                                handle.authenticate_keyboard_interactive_respond(answers).await.map_err(network)?;
                        }
                    }
                }
            }
            Err(ConnError::AuthFailed)
        }
    }
}

/// Reads the private key, asking for its passphrase while it is missing or wrong.
async fn decode_key(
    request: &ConnectRequest,
    key: &str,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<PrivateKey, ConnError> {
    match decode_secret_key(key, None) {
        Ok(private) => return Ok(private),
        Err(russh::keys::Error::KeyIsEncrypted) => {}
        Err(e) => return Err(ConnError::InvalidKey(e.to_string())),
    }
    let mut failed = 0;
    if let Some(passphrase) = passphrase {
        if let Ok(private) = decode_secret_key(key, Some(passphrase.as_str())) {
            return Ok(private);
        }
        failed += 1;
    }
    for _ in 0..MAX_AUTH_ATTEMPTS {
        let passphrase = ask_secret(request, PromptKind::Passphrase, "Passphrase for key:", failed).await?;
        if let Ok(private) = decode_secret_key(key, Some(passphrase.as_str())) {
            return Ok(private);
        }
        failed += 1;
    }
    Err(ConnError::AuthFailed)
}

/// One hidden answer (password or passphrase).
async fn ask_secret(
    request: &ConnectRequest,
    kind: PromptKind,
    text: &str,
    failed: u8,
) -> Result<Zeroizing<String>, ConnError> {
    let field = AuthPromptField { text: text.to_owned(), echo: false };
    let mut answers = ask_user(request, kind, String::new(), String::new(), vec![field], failed).await?;
    answers.pop().ok_or(ConnError::AuthCancelled)
}

async fn ask_user(
    request: &ConnectRequest,
    kind: PromptKind,
    name: String,
    instructions: String,
    prompts: Vec<AuthPromptField>,
    failed_attempts: u8,
) -> Result<Vec<Zeroizing<String>>, ConnError> {
    let key = request.key.clone();
    let event = |reply| Event::AuthPrompt { key, kind, name, instructions, prompts, failed_attempts, reply };
    ask(&request.events, request.options.prompt_timeout, event).await.flatten().ok_or(ConnError::AuthCancelled)
}

// ---------------------------------------------------------------------------------------------------------------
// Shell channel

#[derive(Debug)]
enum ChannelWrite {
    Data(Vec<u8>),
    Resize(u16, u16),
    Close,
}

/// The write side of a remote shell. Writes are queued to the runtime and never block the caller.
#[derive(Debug)]
pub struct SshTransport {
    writes: tokio_mpsc::UnboundedSender<ChannelWrite>,
}

impl SshTransport {
    fn queue(&self, write: ChannelWrite) -> io::Result<()> {
        self.writes.send(write).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "ssh channel closed"))
    }
}

impl Transport for SshTransport {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.queue(ChannelWrite::Data(bytes.to_vec()))
    }

    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        self.queue(ChannelWrite::Resize(cols, rows))
    }

    fn close(&mut self) -> io::Result<()> {
        // Already closed is closed.
        let _ = self.writes.send(ChannelWrite::Close);
        Ok(())
    }
}

async fn open_shell(
    conn: &SshConnection,
    cols: u16,
    rows: u16,
    px_width: u32,
    px_height: u32,
) -> Result<(SshTransport, Receiver<PtyEvent>), ConnError> {
    let channel_error = |e: russh::Error| ConnError::Channel(e.to_string());
    let channel = conn.handle.channel_open_session().await.map_err(channel_error)?;
    channel
        .request_pty(true, "xterm-256color", u32::from(cols), u32::from(rows), px_width, px_height, &[])
        .await
        .map_err(channel_error)?;
    channel.request_shell(true).await.map_err(channel_error)?;
    let (mut read, write) = channel.split();

    let (pty_tx, pty_rx) = std_mpsc::sync_channel(OUTPUT_QUEUE);
    let mut lost = conn.lost.clone();
    tokio::spawn(async move {
        let mut status = None;
        // The channel ending without a Close message means the connection under it died.
        let mut ended_cleanly = false;
        while let Some(msg) = read.wait().await {
            match msg {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    if !queue_output(&pty_tx, PtyEvent::Data(data.to_vec())).await {
                        ended_cleanly = true;
                        break;
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => status = i32::try_from(exit_status).ok(),
                ChannelMsg::Close => {
                    ended_cleanly = true;
                    break;
                }
                _ => {}
            }
        }
        if ended_cleanly || status.is_some() {
            queue_output(&pty_tx, PtyEvent::Exit(status)).await;
        } else {
            let reason = tokio::time::timeout(LOST_REASON_WAIT, lost_reason(&mut lost)).await;
            queue_output(&pty_tx, PtyEvent::Lost(reason.unwrap_or_else(|_| "connection closed".into()))).await;
        }
    });

    let (write_tx, mut write_rx) = tokio_mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(op) = write_rx.recv().await {
            match op {
                ChannelWrite::Data(bytes) => {
                    if write.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
                ChannelWrite::Resize(cols, rows) => {
                    let _ = write.window_change(u32::from(cols), u32::from(rows), 0, 0).await;
                }
                ChannelWrite::Close => break,
            }
        }
        // Closing the tab (or dropping the transport) ends the remote shell.
        let _ = write.close().await;
    });

    Ok((SshTransport { writes: write_tx }, pty_rx))
}

/// Waits until the terminal has room for `event`, then queues it; false once the terminal is gone. While this waits the
/// channel is not read, so russh's per-channel buffer fills and the server is held by the SSH window: a server that
/// sends faster than the terminal parses costs a bounded queue, never unbounded memory. The terminal drains a std
/// receiver that cannot wake an async sender, hence the short sleep between tries.
async fn queue_output(tx: &SyncSender<PtyEvent>, mut event: PtyEvent) -> bool {
    loop {
        match tx.try_send(event) {
            Ok(()) => return true,
            Err(TrySendError::Full(back)) => {
                event = back;
                tokio::time::sleep(OUTPUT_QUEUE_RETRY).await;
            }
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
}

/// Waits for the connection's end and returns why.
async fn lost_reason(lost: &mut watch::Receiver<Option<String>>) -> String {
    match lost.wait_for(Option::is_some).await {
        Ok(reason) => reason.clone().unwrap_or_default(),
        Err(_) => "connection closed".into(),
    }
}

/// Reports the death of the connection `lease` names, once, and drops it from the pool. Holds no reference to the
/// connection itself, so it never keeps a released connection alive.
async fn watch_connection(
    pool: Pool<SshConnection>,
    lease: Lease,
    mut lost: watch::Receiver<Option<String>>,
    events: Sender<Event>,
) {
    let reason = lost_reason(&mut lost).await;
    if pool.lost(&lease.key, lease.generation) {
        let _ = events.send(Event::Lost { key: lease.key, generation: lease.generation, reason, kind: LostKind::Network });
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Remote OS detection

/// Runs the two fixed, read-only detection commands and reports a recognised OS. Failures are silent.
async fn probe_os(conn: Arc<SshConnection>, key: ConnKey, events: Sender<Event>, timeout: Duration) {
    let os_release = exec_capture(&conn, "cat /etc/os-release", timeout).await;
    let uname = match os_release {
        Some(_) => None,
        None => exec_capture(&conn, "uname -s", timeout).await,
    };
    let os = parse_os(os_release.as_deref(), uname.as_deref());
    if os != OsId::Unknown {
        let _ = events.send(Event::OsDetected { key, os });
    }
}

/// The command's output (at most `OS_PROBE_LIMIT` bytes) when it exits 0 with non-blank output within `timeout`.
async fn exec_capture(conn: &SshConnection, command: &str, timeout: Duration) -> Option<String> {
    let run = async {
        let mut channel = conn.handle.channel_open_session().await.ok()?;
        channel.exec(true, command).await.ok()?;
        let mut output = Vec::new();
        let mut status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let room = OS_PROBE_LIMIT.saturating_sub(output.len());
                    output.extend_from_slice(&data[..data.len().min(room)]);
                }
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = channel.close().await;
        let text = String::from_utf8_lossy(&output).into_owned();
        (status == Some(0) && !text.trim().is_empty()).then_some(text)
    };
    tokio::time::timeout(timeout, run).await.ok().flatten()
}

/// The OS named by os-release `ID=` (quotes stripped, lower-cased, `[a-z0-9._-]{1,32}` or ignored), else by
/// `uname -s` (`Darwin`, `Linux`), else `Unknown`. Remote output is untrusted: only a validated short id gets out.
pub fn parse_os(os_release: Option<&str>, uname: Option<&str>) -> OsId {
    if let Some(id) = os_release.and_then(os_release_id) {
        return match id.as_str() {
            "ubuntu" => OsId::Ubuntu,
            "debian" => OsId::Debian,
            "alpine" => OsId::Alpine,
            "centos" => OsId::Centos,
            "fedora" => OsId::Fedora,
            "arch" => OsId::Arch,
            "rhel" => OsId::Rhel,
            _ => OsId::Other(id),
        };
    }
    match uname.map(str::trim) {
        Some(name) if name.eq_ignore_ascii_case("darwin") => OsId::Macos,
        Some(name) if name.eq_ignore_ascii_case("linux") => OsId::Linux,
        _ => OsId::Unknown,
    }
}

fn os_release_id(text: &str) -> Option<String> {
    let value = text.lines().find_map(|line| line.trim().strip_prefix("ID="))?.trim();
    let unquoted = ['"', '\'']
        .iter()
        .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
        .unwrap_or(value);
    let id = unquoted.to_ascii_lowercase();
    let valid = (1..=32).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some(id)
}

// ---------------------------------------------------------------------------------------------------------------
// Quick connect

/// A parsed quick-connect address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickConnect {
    pub user: String,
    pub host: String,
    pub port: u16,
}

/// Why a quick-connect address was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickConnectError {
    MissingUser,
    MissingHost,
    InvalidHost,
    InvalidPort,
}

impl fmt::Display for QuickConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QuickConnectError::MissingUser => "user required",
            QuickConnectError::MissingHost => "host required",
            QuickConnectError::InvalidHost => "invalid host",
            QuickConnectError::InvalidPort => "port must be 1-65535",
        })
    }
}

impl std::error::Error for QuickConnectError {}

/// Parses `user@host`, `user@host:port` or `user@[ipv6]:port`; the port defaults to 22.
pub fn parse_quick_connect(input: &str) -> Result<QuickConnect, QuickConnectError> {
    let (user, address) = input.trim().rsplit_once('@').ok_or(QuickConnectError::MissingUser)?;
    if user.is_empty() {
        return Err(QuickConnectError::MissingUser);
    }
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(QuickConnectError::InvalidHost)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(QuickConnectError::InvalidHost)?),
        };
        (host, port)
    } else if address.matches(':').count() > 1 {
        // A bare IPv6 address: no port can be told apart from it.
        (address, None)
    } else {
        match address.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (address, None),
        }
    };
    if host.is_empty() {
        return Err(QuickConnectError::MissingHost);
    }
    if host.chars().any(|c| c.is_whitespace() || c == '@' || c == '[' || c == ']') {
        return Err(QuickConnectError::InvalidHost);
    }
    let port = match port {
        None => 22,
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or(QuickConnectError::InvalidPort)?,
    };
    Ok(QuickConnect { user: user.to_owned(), host: host.to_owned(), port })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::server::{self, Msg, Session};
    use russh::{Channel, ChannelId, ChannelWriteHalf};
    use tokio::net::TcpListener;

    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::known_hosts::{
        HostKeyMatch, HostKeyStore, KnownHostEntry, VaultHostKeyStore, known_host_items, match_known_host,
    };
    use crate::store::Store;
    use crate::vault::{KdfParams, KnownHost, UnlockedVault, Vault};

    const PASSWORD: &str = "s3cret";
    const OS_RELEASE: &str = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n";
    const ECDSA_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDTRmBgJsgKhAkXQd3v4JDWEmW9QVaKDE6PXKlTkOPs19ta9rM9bng+7Upc6NmK2Pqu+7DkRQBnEJe1RWcG4D6o=";
    const WAIT: Duration = Duration::from_secs(20);
    /// What a shell sends after `flood`: far more than the client's output queue, russh's channel buffer and the SSH
    /// window hold together (about 5 MiB with these chunks).
    const FLOOD_BYTES: usize = 32 << 20;
    const FLOOD_CHUNK: usize = 16 << 10;

    /// The byte at `offset` of the flood: a pattern that shows any loss or reordering.
    fn flood_byte(offset: usize) -> u8 {
        (offset % 251) as u8
    }

    fn private_key(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn public_key(seed: u8) -> PublicKey {
        private_key(seed).public_key().clone()
    }

    // ---- in-process SSH server

    /// Accepts `PASSWORD` or the allowed client key, opens shells that echo (`flood` sends `FLOOD_BYTES` instead), and
    /// answers `cat /etc/os-release`.
    #[derive(Clone)]
    struct ShellServer {
        client_key: Option<PublicKey>,
        /// The server side of the last session that asked for a remote forward, to forward connections through.
        remote: Arc<Mutex<Option<server::Handle>>>,
        /// The server side of the last session that opened a channel, to open channels of its own through.
        session: Arc<Mutex<Option<server::Handle>>>,
        /// The write side of this connection's channels, for the flood.
        writers: Arc<Mutex<HashMap<ChannelId, ChannelWriteHalf<Msg>>>>,
        /// Flood bytes the client's SSH window has let through so far.
        flooded: Arc<AtomicUsize>,
    }

    impl server::Handler for ShellServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, _user: &str, password: &str) -> Result<server::Auth, Self::Error> {
            Ok(if password == PASSWORD { server::Auth::Accept } else { server::Auth::reject() })
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, Self::Error> {
            let allowed = self.client_key.as_ref().is_some_and(|k| k.key_data() == key.public_key.key_data());
            Ok(if allowed { server::Auth::Accept } else { server::Auth::reject() })
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            *self.session.lock().unwrap() = Some(session.handle());
            // The read half is dropped: what the client sends arrives through `data` below.
            let (_, write) = channel.split();
            self.writers.lock().unwrap().insert(write.id(), write);
            reply.accept().await;
            Ok(())
        }

        async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"welcome\r\n".to_vec())?;
            Ok(())
        }

        async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
            if data == b"exit\r" {
                session.exit_status_request(channel, 7)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else if data == b"flood\r" {
                let write = self.writers.lock().unwrap().remove(&channel).expect("an open shell");
                let flooded = self.flooded.clone();
                tokio::spawn(async move {
                    for start in (0..FLOOD_BYTES).step_by(FLOOD_CHUNK) {
                        let chunk: Vec<u8> = (start..start + FLOOD_CHUNK).map(flood_byte).collect();
                        // Waits while the client's SSH window is closed.
                        if write.data(&chunk[..]).await.is_err() {
                            return;
                        }
                        flooded.store(start + FLOOD_CHUNK, Ordering::SeqCst);
                    }
                });
            } else {
                session.data(channel, data.to_vec())?;
            }
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            command: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            if command == b"cat /etc/os-release" {
                session.data(channel, OS_RELEASE.as_bytes().to_vec())?;
                session.exit_status_request(channel, 0)?;
            } else {
                session.exit_status_request(channel, 1)?;
            }
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }

        /// Echoes whatever a `direct-tcpip` channel carries, standing in for its destination.
        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            _host_to_connect: &str,
            _port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(channel.into_stream());
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
            Ok(())
        }

        async fn tcpip_forward(&mut self, _address: &str, _port: &mut u32, session: &mut Session) -> Result<bool, Self::Error> {
            *self.remote.lock().unwrap() = Some(session.handle());
            Ok(true)
        }

        async fn cancel_tcpip_forward(&mut self, _address: &str, _port: u32, _session: &mut Session) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    struct TestServer {
        port: u16,
        connections: Arc<AtomicUsize>,
        /// Sessions that have ended.
        ended: Arc<AtomicUsize>,
        remote: Arc<Mutex<Option<server::Handle>>>,
        session: Arc<Mutex<Option<server::Handle>>>,
        flooded: Arc<AtomicUsize>,
        _runtime: tokio::runtime::Runtime,
    }

    fn start_server(host_key: PrivateKey, client_key: Option<PublicKey>) -> TestServer {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let connections = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(AtomicUsize::new(0));
        let remote = Arc::new(Mutex::new(None));
        let session = Arc::new(Mutex::new(None));
        let flooded = Arc::new(AtomicUsize::new(0));
        let (accepted, finished, forwards) = (connections.clone(), ended.clone(), remote.clone());
        let (sessions, flood) = (session.clone(), flooded.clone());
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let handler = ShellServer {
                    client_key: client_key.clone(),
                    remote: forwards.clone(),
                    session: sessions.clone(),
                    writers: Arc::default(),
                    flooded: flood.clone(),
                };
                let (config, finished) = (config.clone(), finished.clone());
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                    finished.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        TestServer { port, connections, ended, remote, session, flooded, _runtime: runtime }
    }

    // ---- the caller's side, standing in for the UI

    struct Caller {
        cmds: tokio_mpsc::UnboundedSender<Cmd>,
        events: Receiver<Event>,
        /// Host-key replies deliberately left unanswered (kept alive so they count as unanswered, not dropped).
        held: Vec<oneshot::Sender<HostKeyVerdict>>,
        /// Every host-key decision taken, in order.
        decisions: Vec<HostKeyMatch>,
        prompts: Vec<(PromptKind, u8)>,
        /// Outcomes that arrived for holders other than the one being waited for.
        outcomes: HashMap<TabId, Result<u64, ConnError>>,
    }

    /// How the stand-in user answers the trust prompt for an unknown host.
    #[derive(Clone, Copy, PartialEq)]
    enum OnUnknown {
        Trust,
        Cancel,
        Ignore,
    }

    fn caller(prompt_timeout: Duration) -> Caller {
        let options = RuntimeOptions { prompt_timeout, ..RuntimeOptions::default() };
        let RuntimeParts { cmds, events, .. } = spawn_runtime(options).unwrap();
        Caller { cmds, events, held: Vec::new(), decisions: Vec::new(), prompts: Vec::new(), outcomes: HashMap::new() }
    }

    fn adhoc(port: u16) -> ConnKey {
        ConnKey::Adhoc { user: "alice".into(), host: "127.0.0.1".into(), port }
    }

    fn host(id: &str) -> ConnKey {
        ConnKey::Host(id.into())
    }

    fn tab(id: TabId) -> HolderId {
        HolderId::Tab(id)
    }

    fn connect_cmd(key: ConnKey, holder: TabId, port: u16, auth: Auth, known_key_algs: Vec<Algorithm>) -> Cmd {
        let target = Target { host: "127.0.0.1".into(), port, user: "alice".into() };
        Cmd::Connect { key, holder: tab(holder), target, auth, known_key_algs }
    }

    fn stored_password(password: &str) -> Auth {
        Auth::Password(Some(Zeroizing::new(password.to_owned())))
    }

    impl Caller {
        fn send(&self, cmd: Cmd) {
            assert!(self.cmds.send(cmd).is_ok(), "runtime stopped");
        }

        /// Answers prompts the way the app does — host keys decided from the live store — until `holder` is
        /// connected or has failed. `passwords` are typed into password prompts in order; none left cancels.
        fn settle(
            &mut self,
            holder: TabId,
            store: &mut VaultHostKeyStore,
            on_unknown: OnUnknown,
            passwords: &mut Vec<&str>,
        ) -> Result<u64, ConnError> {
            loop {
                if let Some(outcome) = self.outcomes.remove(&holder) {
                    return outcome;
                }
                match self.events.recv_timeout(WAIT).expect("no outcome from the runtime") {
                    Event::HostKeyCheck { host, port, key, reply } => {
                        let decision = match_known_host(&store.entries_for(&host, port), &host, port, &key);
                        self.decisions.push(decision.clone());
                        let verdict = match decision {
                            HostKeyMatch::Trusted => HostKeyVerdict::Accept,
                            HostKeyMatch::Mismatch(m) => HostKeyVerdict::Mismatch(m),
                            HostKeyMatch::Unknown => match on_unknown {
                                OnUnknown::Trust => {
                                    store.trust(KnownHostEntry::new(&host, port, &key)).unwrap();
                                    HostKeyVerdict::Accept
                                }
                                OnUnknown::Cancel => HostKeyVerdict::Reject,
                                OnUnknown::Ignore => {
                                    self.held.push(reply);
                                    continue;
                                }
                            },
                        };
                        let _ = reply.send(verdict);
                    }
                    Event::AuthPrompt { kind, failed_attempts, reply, .. } => {
                        self.prompts.push((kind, failed_attempts));
                        let answer =
                            (!passwords.is_empty()).then(|| vec![Zeroizing::new(passwords.remove(0).to_owned())]);
                        let _ = reply.send(answer);
                    }
                    Event::Connected { holder: HolderId::Tab(t), generation, .. } => {
                        self.outcomes.insert(t, Ok(generation));
                    }
                    Event::Failed { holder: HolderId::Tab(t), error, .. } => {
                        self.outcomes.insert(t, Err(error));
                    }
                    _ => {}
                }
            }
        }

        fn next_shell_event(&self) -> Event {
            loop {
                if let e @ (Event::ShellOpened { .. } | Event::ShellFailed { .. } | Event::OsDetected { .. }) =
                    self.events.recv_timeout(WAIT).expect("no shell outcome")
                {
                    return e;
                }
            }
        }
    }

    fn read_until(pty: &Receiver<PtyEvent>, needle: &str) {
        let deadline = Instant::now() + WAIT;
        let mut seen = String::new();
        while !seen.contains(needle) {
            match pty.recv_timeout(deadline.saturating_duration_since(Instant::now())).expect("no shell output") {
                PtyEvent::Data(bytes) => seen.push_str(&String::from_utf8_lossy(&bytes)),
                _ => panic!("shell ended before {needle:?} arrived"),
            }
        }
    }

    type VaultCell = Rc<RefCell<Option<UnlockedVault>>>;

    /// Trusted host keys kept the way the app keeps them: in a vault on disk in `dir`.
    fn store_in(dir: &tempfile::TempDir) -> (VaultCell, VaultHostKeyStore) {
        let store = Store::open(&dir.path().join("vault.db")).unwrap();
        let params = KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() };
        let cell: VaultCell = Rc::new(RefCell::new(Some(Vault::create(store, "pw", params).unwrap())));
        (cell.clone(), VaultHostKeyStore::new(cell))
    }

    /// The vault in `dir` opened again from disk.
    fn reopen(dir: &tempfile::TempDir) -> VaultHostKeyStore {
        let store = Store::open(&dir.path().join("vault.db")).unwrap();
        VaultHostKeyStore::new(Rc::new(RefCell::new(Some(Vault::unlock(store, "pw").unwrap()))))
    }

    /// Every known-host record in the vault.
    fn records(cell: &VaultCell) -> Vec<KnownHost> {
        known_host_items(cell.borrow().as_ref().unwrap()).map(|(_, k)| k.clone()).collect()
    }

    // ---- host-key trust

    #[test]
    fn ssh_known_host_with_matching_key_connects_without_trust_prompt() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        store.trust(KnownHostEntry::new("127.0.0.1", server.port, &public_key(1))).unwrap();
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![Algorithm::Ed25519]));
        let result = c.settle(1, &mut store, OnUnknown::Cancel, &mut vec![]);

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(c.decisions, vec![HostKeyMatch::Trusted]);
    }

    #[test]
    fn ssh_unknown_host_cancelled_aborts_and_stores_nothing() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Cancel, &mut vec![]);

        assert_eq!(result, Err(ConnError::HostKeyRejected));
        assert_eq!(c.decisions, vec![HostKeyMatch::Unknown]);
        assert!(records(&vault).is_empty(), "nothing may be stored for a declined host");
    }

    #[test]
    fn ssh_unknown_host_trusted_is_stored_and_next_connect_is_silent() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![]));
        let first = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();
        c.send(Cmd::Release { key: adhoc(server.port), holder: tab(1), generation: Some(first) });

        // A store freshly read from disk: the trust decision survived.
        let mut reopened = reopen(&dir);
        c.decisions.clear();
        c.send(connect_cmd(adhoc(server.port), 2, server.port, stored_password(PASSWORD), vec![Algorithm::Ed25519]));
        let second = c.settle(2, &mut reopened, OnUnknown::Cancel, &mut vec![]).unwrap();

        assert_eq!(c.decisions, vec![HostKeyMatch::Trusted]);
        assert!(second > first, "the released connection was closed, so a new one was made");
        assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn ssh_changed_key_of_same_algorithm_is_refused_and_store_unchanged() {
        let server = start_server(private_key(2), None);
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut store) = store_in(&dir);
        store.trust(KnownHostEntry::new("127.0.0.1", server.port, &public_key(1))).unwrap();
        let before = records(&vault);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![Algorithm::Ed25519]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]);

        let Err(ConnError::HostKeyMismatch(m)) = result else { panic!("expected a mismatch, got {result:?}") };
        assert_eq!(m.new_fp, crate::known_hosts::fingerprint(&public_key(2)));
        assert_eq!(records(&vault), before, "a mismatch never writes the store");
    }

    #[test]
    fn ssh_key_trusted_on_one_port_is_unknown_on_another() {
        let first = start_server(private_key(1), None);
        let second = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        store.trust(KnownHostEntry::new("127.0.0.1", first.port, &public_key(1))).unwrap();
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(second.port), 1, second.port, stored_password(PASSWORD), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Cancel, &mut vec![]);

        assert_eq!(c.decisions, vec![HostKeyMatch::Unknown]);
        assert_eq!(result, Err(ConnError::HostKeyRejected));
    }

    #[test]
    fn ssh_stored_key_of_other_algorithm_is_mismatch_never_unknown() {
        // Known by an ECDSA key; the host now presents only an Ed25519 one.
        let server = start_server(private_key(1), None);
        let ecdsa = PublicKey::from_openssh(ECDSA_KEY).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut store) = store_in(&dir);
        store.trust(KnownHostEntry::new("127.0.0.1", server.port, &ecdsa)).unwrap();
        let before = records(&vault);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![ecdsa.algorithm()]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]);

        assert!(matches!(c.decisions.as_slice(), [HostKeyMatch::Mismatch(_)]), "decisions: {:?}", c.decisions);
        assert!(matches!(result, Err(ConnError::HostKeyMismatch(_))), "{result:?}");
        assert_eq!(records(&vault), before);
    }

    #[test]
    fn ssh_stored_algorithms_are_negotiated_first() {
        let rsa = Algorithm::new("ssh-rsa").unwrap();
        let algs = preferred_host_key_algs(&[rsa]);
        assert_eq!(
            algs[..2],
            [Algorithm::Rsa { hash: Some(HashAlg::Sha512) }, Algorithm::Rsa { hash: Some(HashAlg::Sha256) }]
        );
        let ecdsa = Algorithm::new("ecdsa-sha2-nistp256").unwrap();
        let algs = preferred_host_key_algs(std::slice::from_ref(&ecdsa));
        assert_eq!(algs[0], ecdsa);
        assert!(algs.contains(&Algorithm::Ed25519), "the defaults still follow");
    }

    #[test]
    fn ssh_unanswered_host_key_check_times_out_and_stores_nothing() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (vault, mut store) = store_in(&dir);
        let mut c = caller(Duration::from_millis(300));

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Ignore, &mut vec![]);

        assert_eq!(result, Err(ConnError::HostKeyUnanswered));
        assert_eq!(c.held.len(), 1, "asked once, left unanswered");
        assert!(records(&vault).is_empty());
    }

    // ---- authentication

    #[test]
    fn ssh_wrong_stored_password_reprompts_then_connects() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password("wrong"), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![PASSWORD]);

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(c.prompts, vec![(PromptKind::Password, 1)]);
    }

    #[test]
    fn ssh_three_wrong_passwords_fail_the_connect() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, Auth::Password(None), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec!["a", "b", "c", PASSWORD]);

        assert_eq!(result, Err(ConnError::AuthFailed));
        assert_eq!(c.prompts.len(), 3, "no fourth prompt after three wrong answers");
    }

    #[test]
    fn ssh_cancelled_password_prompt_fails_the_connect() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, Auth::Password(None), vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]);

        assert_eq!(result, Err(ConnError::AuthCancelled));
    }

    #[test]
    fn ssh_private_key_authenticates() {
        let client_key = private_key(9);
        let server = start_server(private_key(1), Some(client_key.public_key().clone()));
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let text = client_key.to_openssh(russh::keys::ssh_key::LineEnding::LF).unwrap();
        let auth = Auth::Key { key: Zeroizing::new(text.to_string()), passphrase: None };

        c.send(connect_cmd(adhoc(server.port), 1, server.port, auth, vec![]));
        let result = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]);

        assert!(result.is_ok(), "{result:?}");
        assert!(c.prompts.is_empty());
    }

    // ---- pool: single flight and leases

    #[test]
    fn ssh_concurrent_connects_share_one_connection_and_one_host_key_check() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);

        c.send(connect_cmd(adhoc(server.port), 1, server.port, Auth::Password(None), vec![]));
        c.send(connect_cmd(adhoc(server.port), 2, server.port, Auth::Password(None), vec![]));
        let first = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![PASSWORD]);
        let second = c.settle(2, &mut store, OnUnknown::Trust, &mut vec![]);

        assert!(first.is_ok(), "{first:?}");
        assert_eq!(first, second, "both holders are on the same connection");
        assert_eq!(c.decisions.len(), 1, "one host-key check");
        assert_eq!(c.prompts.len(), 1, "one password prompt");
        assert_eq!(server.connections.load(Ordering::SeqCst), 1, "one TCP connection");
    }

    #[derive(Default)]
    struct FakeConn {
        closed: AtomicUsize,
    }

    impl Connection for FakeConn {
        fn close(self: Arc<Self>) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }

        fn lost(&self) -> impl Future<Output = ()> + Send {
            std::future::pending()
        }
    }

    #[tokio::test]
    async fn ssh_pool_concurrent_acquires_run_one_connect() {
        let pool: Pool<FakeConn> = Pool::default();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (open, gate) = oneshot::channel::<()>();
        let counted = attempts.clone();
        let a = pool.begin(host("h"), tab(1), move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = gate.await;
            Ok(FakeConn::default())
        });
        let counted = attempts.clone();
        let b = pool.begin(host("h"), tab(2), move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(FakeConn::default())
        });
        open.send(()).unwrap();
        let (lease_a, conn_a) = a.wait().await.unwrap();
        let (lease_b, conn_b) = b.wait().await.unwrap();

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(lease_a, lease_b);
        assert!(Arc::ptr_eq(&conn_a, &conn_b));
    }

    #[tokio::test]
    async fn ssh_pool_failed_connect_fails_every_waiter_and_next_acquire_retries() {
        let pool: Pool<FakeConn> = Pool::default();
        let a = pool.begin(host("h"), tab(1), || async { Err(ConnError::AuthFailed) });
        let b = pool.begin(host("h"), tab(2), || async { Ok(FakeConn::default()) });
        assert_eq!(a.wait().await.err(), Some(ConnError::AuthFailed));
        assert_eq!(b.wait().await.err(), Some(ConnError::AuthFailed));

        let (lease, _) = pool.acquire(host("h"), tab(1), || async { Ok(FakeConn::default()) }).await.unwrap();
        assert_eq!(lease.generation, 2, "a new connection is a new generation");
    }

    #[tokio::test]
    async fn ssh_pool_last_release_disconnects() {
        let pool: Pool<FakeConn> = Pool::default();
        let (lease, conn) = pool.acquire(host("h"), tab(1), || async { Ok(FakeConn::default()) }).await.unwrap();
        pool.acquire(host("h"), tab(2), || async { Ok(FakeConn::default()) }).await.unwrap();

        pool.release(&lease.key, &tab(1), Some(lease.generation));
        assert_eq!(conn.closed.load(Ordering::SeqCst), 0, "another holder still uses it");
        assert!(pool.connection(&lease).is_some());

        pool.release(&lease.key, &tab(2), Some(lease.generation));
        assert_eq!(conn.closed.load(Ordering::SeqCst), 1);
        assert!(pool.connection(&lease).is_none());
    }

    #[tokio::test]
    async fn ssh_pool_stale_lease_release_leaves_live_connection_up() {
        let pool: Pool<FakeConn> = Pool::default();
        let (old, old_conn) = pool.acquire(host("h"), tab(1), || async { Ok(FakeConn::default()) }).await.unwrap();
        pool.release(&old.key, &tab(1), Some(old.generation));
        assert_eq!(old_conn.closed.load(Ordering::SeqCst), 1);

        let (new, new_conn) = pool.acquire(host("h"), tab(1), || async { Ok(FakeConn::default()) }).await.unwrap();
        assert!(new.generation > old.generation);
        pool.release(&old.key, &tab(1), Some(old.generation));

        assert_eq!(new_conn.closed.load(Ordering::SeqCst), 0);
        assert!(pool.connection(&new).is_some());
    }

    #[tokio::test]
    async fn ssh_pool_holder_closed_while_connecting_is_released_on_completion() {
        let pool: Pool<FakeConn> = Pool::default();
        let (open, gate) = oneshot::channel::<()>();
        let pending = pool.begin(host("h"), tab(1), move || async move {
            let _ = gate.await;
            Ok(FakeConn::default())
        });
        pool.release(&host("h"), &tab(1), None);
        open.send(()).unwrap();

        assert_eq!(pending.wait().await.err(), Some(ConnError::Cancelled));
        assert!(pool.connection(&Lease { key: host("h"), generation: 1 }).is_none(), "nobody holds it, so it is gone");
    }

    // ---- shell channel and OS detection

    #[test]
    fn ssh_shell_carries_bytes_both_ways_and_reports_exit() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();

        let lease = Lease { key: adhoc(server.port), generation };
        c.send(Cmd::OpenShell { lease, holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let Event::ShellOpened { mut transport, events: pty, .. } = c.next_shell_event() else {
            panic!("shell did not open")
        };
        read_until(&pty, "welcome");
        transport.resize(100, 30).unwrap();
        transport.write(b"hello").unwrap();
        read_until(&pty, "hello");
        transport.write(b"exit\r").unwrap();

        let exit = loop {
            if let PtyEvent::Exit(code) = pty.recv_timeout(WAIT).expect("no exit") {
                break code;
            }
        };
        assert_eq!(exit, Some(7));
    }

    /// A connected ad-hoc session to `server` with an open shell whose welcome has been read.
    fn open_test_shell(server: &TestServer, c: &mut Caller, store: &mut VaultHostKeyStore) -> (SshTransport, Receiver<PtyEvent>) {
        c.send(connect_cmd(adhoc(server.port), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, store, OnUnknown::Trust, &mut vec![]).unwrap();
        let lease = Lease { key: adhoc(server.port), generation };
        c.send(Cmd::OpenShell { lease, holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let Event::ShellOpened { transport, events: pty, .. } = c.next_shell_event() else { panic!("shell did not open") };
        read_until(&pty, "welcome");
        (transport, pty)
    }

    #[test]
    fn ssh_shell_flood_is_held_at_the_server_until_read_then_arrives_whole_and_in_order() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let (mut transport, pty) = open_test_shell(&server, &mut c, &mut store);

        transport.write(b"flood\r").unwrap();
        // Nothing reads the shell: the server gets stuck once the bounded queue and the SSH window are full.
        let deadline = Instant::now() + WAIT;
        let mut sent = 0;
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = server.flooded.load(Ordering::SeqCst);
            if now > 0 && now == sent {
                break;
            }
            sent = now;
            assert!(Instant::now() < deadline, "the flood never stalled ({sent} bytes sent)");
        }
        assert!(sent < FLOOD_BYTES / 3, "{sent} of {FLOOD_BYTES} bytes were taken in while nothing read them");

        let mut received = 0;
        while received < FLOOD_BYTES {
            let PtyEvent::Data(bytes) = pty.recv_timeout(WAIT).expect("the flood stopped") else {
                panic!("the shell ended mid-flood")
            };
            for byte in bytes {
                assert_eq!(byte, flood_byte(received), "byte {received} lost or out of order");
                received += 1;
            }
        }
        assert_eq!(received, FLOOD_BYTES);
        assert_eq!(server.flooded.load(Ordering::SeqCst), FLOOD_BYTES);
    }

    #[test]
    fn ssh_channels_the_server_opens_unasked_are_refused() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let (mut transport, pty) = open_test_shell(&server, &mut c, &mut store);
        let handle = server.session.lock().unwrap().clone().expect("the shell's session");
        let open = |what: &str, result: Result<Channel<Msg>, russh::Error>| assert!(result.is_err(), "{what} was accepted");

        let rt = &server._runtime;
        open("session", rt.block_on(handle.channel_open_session()));
        open("x11", rt.block_on(handle.channel_open_x11("203.0.113.9", 6010)));
        open("agent", rt.block_on(handle.channel_open_agent()));
        open("direct-tcpip", rt.block_on(handle.channel_open_direct_tcpip("127.0.0.1", 22, "203.0.113.9", 40000)));
        open("direct-streamlocal", rt.block_on(handle.channel_open_direct_streamlocal("/tmp/agent.sock")));
        open("forwarded-streamlocal", rt.block_on(handle.channel_open_forwarded_streamlocal("/tmp/agent.sock")));

        transport.write(b"still here").unwrap();
        read_until(&pty, "still here");
    }

    #[test]
    fn ssh_shell_on_stale_lease_fails() {
        let c = caller(WAIT);
        let lease = Lease { key: host("gone"), generation: 1 };
        c.send(Cmd::OpenShell { lease, holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let Event::ShellFailed { error, .. } = c.next_shell_event() else { panic!("expected a failure") };
        assert_eq!(error, ConnError::NotConnected);
    }

    #[test]
    fn ssh_saved_host_reports_its_os_after_first_shell() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        c.send(connect_cmd(host("web"), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();

        let lease = Lease { key: host("web"), generation };
        c.send(Cmd::OpenShell { lease, holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let mut os = None;
        for _ in 0..2 {
            if let Event::OsDetected { key, os: found } = c.next_shell_event() {
                assert_eq!(key, host("web"));
                os = Some(found);
            }
        }
        assert_eq!(os, Some(OsId::Ubuntu));
    }

    // ---- dead connections and reconnecting

    async fn acquire_fake(pool: &Pool<FakeConn>, holder: TabId) -> (Lease, Arc<FakeConn>) {
        pool.acquire(host("h"), tab(holder), || async { Ok(FakeConn::default()) }).await.unwrap()
    }

    #[test]
    fn ssh_reconnect_backoff_doubles_to_a_cap_and_gives_up_after_ten_attempts() {
        let waits: Vec<u64> = (0..10).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(waits, vec![1, 2, 4, 8, 16, 30, 30, 30, 30, 30]);
        assert!((0..10).all(|n| should_retry(LostKind::Network, n, true)));
        assert!(!should_retry(LostKind::Network, 10, true));
        assert_eq!(backoff(0), Duration::from_secs(1), "a counter reset by a success starts over at one second");
        assert_eq!(backoff(u32::MAX), Duration::from_secs(30));
    }

    #[test]
    fn ssh_reconnect_never_retries_auth_or_host_key_failures_or_when_switched_off() {
        for kind in [LostKind::Auth, LostKind::HostKey] {
            assert!(!should_retry(kind, 0, true), "{kind:?}");
        }
        assert!(!should_retry(LostKind::Network, 0, false));
        assert_eq!(ConnError::AuthFailed.lost_kind(), LostKind::Auth);
        assert_eq!(ConnError::AuthCancelled.lost_kind(), LostKind::Auth);
        assert_eq!(ConnError::HostKeyRejected.lost_kind(), LostKind::HostKey);
        assert_eq!(ConnError::Network("reset".into()).lost_kind(), LostKind::Network);
    }

    #[tokio::test]
    async fn ssh_pool_lost_removes_the_connection_once_and_leaves_leases_stale() {
        let pool: Pool<FakeConn> = Pool::default();
        let (lease, conn) = acquire_fake(&pool, 1).await;

        assert!(pool.lost(&lease.key, lease.generation));
        assert!(!pool.lost(&lease.key, lease.generation), "reported once per connection");
        assert!(pool.connection(&lease).is_none());
        assert_eq!(conn.closed.load(Ordering::SeqCst), 1, "the dead connection is cleaned up exactly once");
    }

    #[tokio::test]
    async fn ssh_pool_old_holder_release_after_reconnect_keeps_the_new_connection() {
        let pool: Pool<FakeConn> = Pool::default();
        let (old, _) = acquire_fake(&pool, 1).await;
        acquire_fake(&pool, 2).await;
        assert!(pool.lost(&old.key, old.generation));

        let (new, new_conn) = acquire_fake(&pool, 1).await;
        assert!(new.generation > old.generation);
        pool.release(&old.key, &tab(2), Some(old.generation));

        assert_eq!(new_conn.closed.load(Ordering::SeqCst), 0);
        assert!(pool.connection(&new).is_some());
    }

    #[tokio::test]
    async fn ssh_pool_late_lost_for_old_generation_does_not_remove_the_new_connection() {
        let pool: Pool<FakeConn> = Pool::default();
        let (old, _) = acquire_fake(&pool, 1).await;
        assert!(pool.lost(&old.key, old.generation));
        let (new, new_conn) = acquire_fake(&pool, 1).await;

        assert!(!pool.lost(&old.key, old.generation));

        assert_eq!(new_conn.closed.load(Ordering::SeqCst), 0);
        assert!(pool.connection(&new).is_some());
    }

    #[tokio::test]
    async fn ssh_pool_holders_reconnecting_together_share_one_new_connection() {
        let pool: Pool<FakeConn> = Pool::default();
        let (old, _) = acquire_fake(&pool, 1).await;
        acquire_fake(&pool, 2).await;
        assert!(pool.lost(&old.key, old.generation));

        let attempts = Arc::new(AtomicUsize::new(0));
        let (open, gate) = oneshot::channel::<()>();
        let counted = attempts.clone();
        let first = pool.begin(host("h"), tab(1), move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = gate.await;
            Ok(FakeConn::default())
        });
        let counted = attempts.clone();
        let second = pool.begin(host("h"), tab(2), move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(FakeConn::default())
        });
        open.send(()).unwrap();
        let (lease_1, conn_1) = first.wait().await.unwrap();
        let (lease_2, conn_2) = second.wait().await.unwrap();

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(lease_1, lease_2);
        assert!(lease_1.generation > old.generation);
        assert!(Arc::ptr_eq(&conn_1, &conn_2));
    }

    #[test]
    fn ssh_dead_connection_is_reported_once_and_ends_its_shells_with_lost() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let key = adhoc(server.port);
        c.send(connect_cmd(key.clone(), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();
        let lease = Lease { key: key.clone(), generation };
        c.send(Cmd::OpenShell { lease: lease.clone(), holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let Event::ShellOpened { events: pty, transport: _transport, .. } = c.next_shell_event() else {
            panic!("shell did not open")
        };
        read_until(&pty, "welcome");

        drop(server);

        let (lost_key, lost_generation, kind) = loop {
            if let Event::Lost { key, generation, kind, .. } = c.events.recv_timeout(WAIT).expect("no Lost event") {
                break (key, generation, kind);
            }
        };
        assert_eq!((lost_key, lost_generation, kind), (key, generation, LostKind::Network));
        loop {
            match pty.recv_timeout(WAIT).expect("the shell never reported the loss") {
                PtyEvent::Lost(_) => break,
                PtyEvent::Data(_) => {}
                PtyEvent::Exit(_) => panic!("a dead connection is a loss, not a shell exit"),
            }
        }
        c.send(Cmd::OpenShell { lease, holder: tab(1), cols: 80, rows: 24, px_width: 0, px_height: 0 });
        let Event::ShellFailed { error, .. } = c.next_shell_event() else { panic!("expected a failure") };
        assert_eq!(error, ConnError::NotConnected, "the dead connection left the pool");
        let second_loss = std::iter::from_fn(|| c.events.recv_timeout(Duration::from_millis(300)).ok())
            .any(|e| matches!(e, Event::Lost { .. }));
        assert!(!second_loss, "one Lost per connection");
    }

    // ---- SFTP over the pool

    use crate::sftp::test_server::{FsHandler, Knobs};
    use crate::sftp::{EntryKind, FsErrorKind, FsReply};

    /// Accepts `PASSWORD` and serves the `sftp` subsystem over `root`.
    #[derive(Clone)]
    struct SftpServer {
        root: std::path::PathBuf,
        knobs: Arc<Knobs>,
        channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    }

    impl server::Handler for SftpServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, _user: &str, password: &str) -> Result<server::Auth, Self::Error> {
            Ok(if password == PASSWORD { server::Auth::Accept } else { server::Auth::reject() })
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.channels.lock().unwrap().insert(channel.id(), channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
            let opened = self.channels.lock().unwrap().remove(&channel);
            match opened {
                Some(opened) if name == "sftp" => {
                    session.channel_success(channel)?;
                    russh_sftp::server::run(opened.into_stream(), FsHandler::new(self.root.clone(), self.knobs.clone())).await;
                }
                _ => session.channel_failure(channel)?,
            }
            Ok(())
        }
    }

    fn start_sftp_server(root: std::path::PathBuf) -> TestServer {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = Arc::new(server::Config {
            keys: vec![private_key(1)],
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let knobs = Arc::new(Knobs::default());
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = SftpServer { root: root.clone(), knobs: knobs.clone(), channels: Arc::default() };
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        TestServer {
            port,
            connections: Arc::default(),
            ended: Arc::default(),
            remote: Arc::default(),
            session: Arc::default(),
            flooded: Arc::default(),
            _runtime: runtime,
        }
    }

    impl Caller {
        fn next_sftp_event(&self) -> SftpEvent {
            loop {
                if let Event::Sftp(event) = self.events.recv_timeout(WAIT).expect("no SFTP event") {
                    return event;
                }
            }
        }

        fn sftp_done(&self, op_id: u64) -> Result<FsReply, crate::sftp::FsError> {
            loop {
                if let SftpEvent::Done { op_id: id, result, .. } = self.next_sftp_event()
                    && id == op_id
                {
                    return result;
                }
            }
        }
    }

    #[test]
    fn ssh_sftp_lists_a_real_server_and_reads_a_dead_connection_as_disconnected() {
        let files = tempfile::tempdir().unwrap();
        std::fs::write(files.path().join("hello.txt"), b"hi").unwrap();
        let server = start_sftp_server(files.path().to_owned());
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let key = adhoc(server.port);
        c.send(connect_cmd(key.clone(), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();
        let lease = Lease { key: key.clone(), generation };

        c.send(Cmd::OpenSftp { lease, user: SftpUser::View(1) });
        let opened = c.next_sftp_event();
        assert!(matches!(opened, SftpEvent::Opened { ref home, .. } if home == "/"), "{opened:?}");
        let op = |op_id| Cmd::Sftp {
            key: key.clone(),
            generation,
            user: SftpUser::View(1),
            op_id,
            op: FsOp::List { dir: "/".into(), seq: 1 },
        };
        c.send(op(1));
        let Ok(FsReply::Listing { entries, .. }) = c.sftp_done(1) else { panic!("listing failed") };
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].name.as_str(), entries[0].kind, entries[0].size), ("hello.txt", EntryKind::File, 2));

        drop(server);
        loop {
            if let Event::Lost { .. } = c.events.recv_timeout(WAIT).expect("no Lost event") {
                break;
            }
        }
        c.send(op(2));
        assert_eq!(c.sftp_done(2).unwrap_err().kind, FsErrorKind::Disconnected);
    }

    // ---- port forwarding over the pool

    use crate::forward::ForwardStatus;
    use crate::vault::ForwardKind;

    fn forward_spec(rule: &str, kind: ForwardKind, bind_port: u16, dest_port: u16) -> ForwardSpec {
        ForwardSpec {
            rule: rule.into(),
            kind,
            bind_addr: "127.0.0.1".into(),
            bind_port,
            dest_host: "127.0.0.1".into(),
            dest_port,
        }
    }

    fn start_forward(c: &Caller, key: ConnKey, port: u16, spec: ForwardSpec, updates: &Sender<ForwardUpdate>) {
        let target = Target { host: "127.0.0.1".into(), port, user: "alice".into() };
        let auth = Auth::Password(None);
        c.send(Cmd::StartForward { key, target, auth, known_key_algs: vec![], spec, updates: updates.clone() });
    }

    /// The next settled status of `rule`, answering any prompt the way a user would: trust the key, type the password.
    fn forward_status(c: &Caller, updates: &Receiver<ForwardUpdate>, rule: &str) -> ForwardStatus {
        let deadline = Instant::now() + WAIT;
        loop {
            for event in c.events.try_iter() {
                match event {
                    Event::HostKeyCheck { reply, .. } => {
                        let _ = reply.send(HostKeyVerdict::Accept);
                    }
                    Event::AuthPrompt { reply, .. } => {
                        let _ = reply.send(Some(vec![Zeroizing::new(PASSWORD.to_owned())]));
                    }
                    _ => {}
                }
            }
            match updates.recv_timeout(Duration::from_millis(20)) {
                Ok(update) if update.rule == rule && update.status != ForwardStatus::Starting => return update.status,
                _ => assert!(Instant::now() < deadline, "no status for {rule}"),
            }
        }
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn echo_through(port: u16, bytes: &[u8]) {
        use std::io::{Read, Write};
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        client.write_all(bytes).unwrap();
        let mut back = vec![0u8; bytes.len()];
        client.read_exact(&mut back).unwrap();
        assert_eq!(back, bytes);
    }

    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn ssh_forward_keeps_its_connection_after_the_last_tab_closes_and_stopping_it_disconnects() {
        let server = start_server(private_key(1), None);
        let dir = tempfile::tempdir().unwrap();
        let (_, mut store) = store_in(&dir);
        let mut c = caller(WAIT);
        let key = adhoc(server.port);
        c.send(connect_cmd(key.clone(), 1, server.port, stored_password(PASSWORD), vec![]));
        let generation = c.settle(1, &mut store, OnUnknown::Trust, &mut vec![]).unwrap();
        let (updates_tx, updates) = std_mpsc::channel();
        let local = free_port();

        start_forward(&c, key.clone(), server.port, forward_spec("pg", ForwardKind::Local, local, 5432), &updates_tx);
        assert_eq!(forward_status(&c, &updates, "pg"), ForwardStatus::Running);
        assert_eq!(server.connections.load(Ordering::SeqCst), 1, "the forward joined the tab's connection");
        assert_eq!(c.decisions.len(), 1, "joining asked nothing again");

        c.send(Cmd::Release { key: key.clone(), holder: tab(1), generation: Some(generation) });
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(server.ended.load(Ordering::SeqCst), 0, "the running forward keeps the connection");
        echo_through(local, b"through the tunnel");

        c.send(Cmd::StopForward { rule: "pg".into() });
        assert_eq!(forward_status(&c, &updates, "pg"), ForwardStatus::Stopped);
        wait_until("the connection is closed", || server.ended.load(Ordering::SeqCst) == 1);
        assert!(std::net::TcpListener::bind(("127.0.0.1", local)).is_ok(), "the listener is gone");
    }

    #[test]
    fn ssh_forward_remote_routes_its_own_port_and_refuses_others() {
        use std::io::{Read, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = start_server(private_key(1), None);
        let dest = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dest_port = dest.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut tcp in dest.incoming().flatten() {
                let mut buf = [0u8; 64];
                if let Ok(n) = tcp.read(&mut buf) {
                    let _ = tcp.write_all(&buf[..n]);
                }
            }
        });
        let c = caller(WAIT);
        let (updates_tx, updates) = std_mpsc::channel();

        // No tab: the forward opens the connection itself and its prompts are answered without one.
        start_forward(&c, adhoc(server.port), server.port, forward_spec("hook", ForwardKind::Remote, 8080, dest_port), &updates_tx);
        assert_eq!(forward_status(&c, &updates, "hook"), ForwardStatus::Running);
        let remote = server.remote.lock().unwrap().clone().expect("the server was asked to listen");
        let forward = |address: &'static str, port: u32| {
            server._runtime.block_on(remote.channel_open_forwarded_tcpip(address, port, "203.0.113.9", 40000))
        };

        assert!(forward("127.0.0.1", 9999).is_err(), "a port no rule asked for is refused");
        assert!(forward("0.0.0.0", 8080).is_err(), "another address is refused");
        let channel = forward("127.0.0.1", 8080).expect("the rule's port is accepted");
        let echoed = server._runtime.block_on(async move {
            let mut stream = channel.into_stream();
            stream.write_all(b"webhook").await.unwrap();
            let mut back = [0u8; 7];
            tokio::time::timeout(WAIT, stream.read_exact(&mut back)).await.unwrap().unwrap();
            back
        });
        assert_eq!(&echoed, b"webhook", "the connection reached the local destination");

        c.send(Cmd::StopForward { rule: "hook".into() });
        assert_eq!(forward_status(&c, &updates, "hook"), ForwardStatus::Stopped);
        assert!(forward("127.0.0.1", 8080).is_err(), "a stopped rule accepts nothing");
    }

    // ---- pure parsers

    fn qc(user: &str, host: &str, port: u16) -> Result<QuickConnect, QuickConnectError> {
        Ok(QuickConnect { user: user.into(), host: host.into(), port })
    }

    #[test]
    fn ssh_quick_connect_parses_user_host_and_port() {
        assert_eq!(parse_quick_connect("alice@srv"), qc("alice", "srv", 22));
        assert_eq!(parse_quick_connect("alice@srv:2200"), qc("alice", "srv", 2200));
        assert_eq!(parse_quick_connect("alice@[::1]:22"), qc("alice", "::1", 22));
        assert_eq!(parse_quick_connect("alice@[fe80::1]"), qc("alice", "fe80::1", 22));
        assert_eq!(parse_quick_connect("  bob@10.0.0.5:65535 "), qc("bob", "10.0.0.5", 65535));
    }

    #[test]
    fn ssh_quick_connect_rejects_bad_input() {
        assert_eq!(parse_quick_connect("srv"), Err(QuickConnectError::MissingUser));
        assert_eq!(QuickConnectError::MissingUser.to_string(), "user required");
        assert_eq!(parse_quick_connect("@srv"), Err(QuickConnectError::MissingUser));
        assert_eq!(parse_quick_connect("a@srv:70000"), Err(QuickConnectError::InvalidPort));
        assert_eq!(parse_quick_connect("a@srv:0"), Err(QuickConnectError::InvalidPort));
        assert_eq!(parse_quick_connect("a@srv:ssh"), Err(QuickConnectError::InvalidPort));
        assert_eq!(parse_quick_connect("a@"), Err(QuickConnectError::MissingHost));
        assert_eq!(parse_quick_connect("a@[::1"), Err(QuickConnectError::InvalidHost));
    }

    #[test]
    fn ssh_os_parse_reads_os_release_id() {
        assert_eq!(parse_os(Some("NAME=Ubuntu\nID=ubuntu\n"), None), OsId::Ubuntu);
        assert_eq!(parse_os(Some("ID=\"debian\"\nID_LIKE=x"), None), OsId::Debian);
        assert_eq!(parse_os(Some("ID_LIKE=fedora\nID='Rhel'\n"), None), OsId::Rhel);
        assert_eq!(parse_os(Some("ID=opensuse-leap\n"), None), OsId::Other("opensuse-leap".into()));
    }

    #[test]
    fn ssh_os_parse_falls_back_to_uname() {
        assert_eq!(parse_os(None, Some("Darwin\n")), OsId::Macos);
        assert_eq!(parse_os(None, Some("Linux")), OsId::Linux);
        assert_eq!(parse_os(Some("NAME=Something\n"), Some("Linux")), OsId::Linux);
    }

    #[test]
    fn ssh_os_parse_never_trusts_odd_ids() {
        assert_eq!(parse_os(Some("ID=Ubuntu; rm -rf /\n"), None), OsId::Unknown);
        assert_eq!(parse_os(Some(&format!("ID={}\n", "a".repeat(33))), None), OsId::Unknown);
        assert_eq!(parse_os(Some("ID=\"\"\n"), None), OsId::Unknown);
        assert_eq!(parse_os(Some("\u{0}\u{1}garbage"), Some("FreeBSD")), OsId::Unknown);
        assert_eq!(parse_os(None, None), OsId::Unknown);
    }
}

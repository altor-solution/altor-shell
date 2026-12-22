//! SSH on the UI thread: starts the SSH runtime on first use, sends it commands, drains its events every frame,
//! answers host-key checks from the known-host store, and shows the quick-connect, authentication and host-key
//! dialogs. Nothing here blocks on the runtime: every answer goes back through the event's own reply channel.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::time::Instant;

use altor_shell_core::known_hosts::{HostKeyMatch, HostKeyStore, KnownHostEntry, match_known_host, trust_first_use};
use altor_shell_core::sftp::SftpEvent;
use altor_shell_core::sftp_edit::EditCmd;
use altor_shell_core::sftp_transfer::{DEFAULT_PARALLEL, JobSpec, TransferCmd};
use altor_shell_core::vault::{Item, ItemData, UnlockedVault};
use altor_shell_core::ssh::{
    self, Auth, AuthPromptField, Cmd, ConnError, ConnKey, Event, HolderId, HostId, HostKeyVerdict, Lease, LostKind, OsId,
    PromptKind, QuickConnect, RuntimeOptions, Target,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::{files, hosts, known_hosts};
use crate::tabs::{Reconnect, Signin, TabId, TabView, Tabs};
use crate::vault_ui::VaultCell;
use crate::{App, AuthField, Ov, Shared, SshUi, TermLink, overlay, show_active};

/// Modal ids of the dialogs in `ui/ssh-dialogs.slint`.
const QUICK: &str = "ssh-quick";
const AUTH: &str = "ssh-auth";
const HOST_KEY: &str = "ssh-hostkey";
/// Largest file accepted as a private key; real keys are a few kilobytes.
const KEY_FILE_MAX: u64 = 64 * 1024;
/// Longest server-supplied prompt text shown.
const SERVER_TEXT_MAX: usize = 500;

type AuthReply = oneshot::Sender<Option<Vec<Zeroizing<String>>>>;

/// A question for the user, shown one at a time.
enum Prompt {
    /// First connection to a host: trust its key or not.
    Trust { label: String, entry: KnownHostEntry, reply: oneshot::Sender<HostKeyVerdict>, deadline: Instant },
    /// The host presented a key other than the stored ones. The connection was refused when the key arrived; this
    /// only tells the user, and offers replacing the stored key as a separate, confirmed step.
    Changed { label: String, entry: KnownHostEntry, stored: Vec<(String, String)> },
    /// Password, passphrase or keyboard-interactive questions; `answers` follow what is typed.
    Auth {
        title: String,
        body: String,
        warning: String,
        fields: Vec<AuthPromptField>,
        answers: Vec<Zeroizing<String>>,
        reply: AuthReply,
        deadline: Instant,
        /// The saved host a password prompt can store its answer on ("Save & connect"); None for other prompts.
        save_to: Option<HostId>,
    },
}

impl Prompt {
    fn modal(&self) -> &'static str {
        match self {
            Prompt::Auth { .. } => AUTH,
            Prompt::Trust { .. } | Prompt::Changed { .. } => HOST_KEY,
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            Prompt::Trust { deadline, .. } | Prompt::Auth { deadline, .. } => Some(*deadline),
            Prompt::Changed { .. } => None,
        }
    }

    /// The runtime stopped waiting for the answer: timed out, or the connection is gone.
    fn expired(&self, now: Instant) -> bool {
        match self {
            Prompt::Trust { reply, deadline, .. } => now >= *deadline || reply.is_closed(),
            Prompt::Auth { reply, deadline, .. } => now >= *deadline || reply.is_closed(),
            Prompt::Changed { .. } => false,
        }
    }

    /// Answers "no": the key is not trusted, the authentication is cancelled. Nothing is stored.
    fn cancel(self) {
        match self {
            Prompt::Trust { reply, .. } => {
                let _ = reply.send(HostKeyVerdict::Reject);
            }
            Prompt::Auth { reply, .. } => {
                let _ = reply.send(None);
            }
            Prompt::Changed { .. } => {}
        }
    }
}

struct Runtime {
    cmds: UnboundedSender<Cmd>,
    events: Receiver<Event>,
    handle: tokio::runtime::Handle,
    /// Files edited from a server that it does not have yet.
    unsynced_edits: Arc<AtomicUsize>,
}

pub struct SshSession {
    options: RuntimeOptions,
    /// Started by the first connect.
    runtime: Option<Runtime>,
    /// Trusted host keys; an error when the store could not be opened, in which case every host key is refused.
    store: Result<Box<dyn HostKeyStore>, String>,
    queue: VecDeque<Prompt>,
    shown: Option<Prompt>,
    /// The private key file picked in the quick-connect dialog.
    key_file: Option<PathBuf>,
    /// Settings → "Reconnect when a connection drops".
    autoreconnect: bool,
    /// Saved hosts whose system was detected, waiting for `dispatch_os_detected`.
    os_detected: Vec<(HostId, OsId)>,
    /// The open vault, read for the names of saved hosts.
    vault: VaultCell,
    /// SFTP events of this frame, for the Files view.
    sftp_events: Vec<SftpEvent>,
    /// Settings → files copied at once per connection.
    parallel_transfers: usize,
    /// Passwords typed with "Save & connect", per saved host, until the server accepts or refuses them.
    pending_saves: HashMap<HostId, Zeroizing<String>>,
    /// Passwords the server accepted, waiting for `dispatch_os_detected` to store them on their hosts.
    accepted_saves: Vec<(HostId, Zeroizing<String>)>,
}

/// How a saved host signs in.
#[allow(dead_code)] // Called by the Hosts page.
pub enum HostAuth {
    /// The stored password, or `None` to ask for it.
    Password(Option<Zeroizing<String>>),
    Interactive,
    /// A key kept in the vault: its id (for reconnects), its text and its stored passphrase, if any.
    Key { key_id: String, key: Zeroizing<String>, passphrase: Option<Zeroizing<String>> },
}

/// What `connect_host` needs besides the host's id.
#[allow(dead_code)]
pub struct ConnectSpec {
    pub target: Target,
    /// The tab's title.
    pub title: String,
    /// Letters on the tab's badge.
    pub avatar: String,
    /// The badge's tint, numbered as `Tint` in `ui/theme.slint` maps them.
    pub tint: i32,
    pub auth: HostAuth,
}

impl SshSession {
    /// `vault` is the open vault the host-key store may read.
    pub fn new(vault: VaultCell) -> SshSession {
        SshSession {
            options: RuntimeOptions::default(),
            runtime: None,
            store: known_hosts::initial_store(vault.clone()),
            queue: VecDeque::new(),
            shown: None,
            key_file: None,
            autoreconnect: false,
            os_detected: Vec::new(),
            vault,
            sftp_events: Vec::new(),
            parallel_transfers: DEFAULT_PARALLEL,
            pending_saves: HashMap::new(),
            accepted_saves: Vec::new(),
        }
    }

    pub fn set_autoreconnect(&mut self, on: bool) {
        self.autoreconnect = on;
    }

    /// The most files copied at once per connection; applies from the next file that starts.
    pub fn set_parallel_transfers(&mut self, n: usize) {
        self.parallel_transfers = n;
        if self.runtime.is_some() {
            let _ = self.send(Cmd::Transfer(TransferCmd::SetParallel { n }));
        }
    }

    /// Files edited from a server that it does not have yet, for the quit guard.
    pub fn unsynced_edits(&self) -> usize {
        self.runtime.as_ref().map_or(0, |r| r.unsynced_edits.load(Ordering::SeqCst))
    }

    /// What a transfer or an edit session of SSH tab `tab` connects with, should it have to connect again.
    fn connect_args(&self, tabs: &Tabs, tab: TabId) -> Result<(ConnKey, Target, Auth), String> {
        let (key, target, _, _, signin) = tabs.ssh_spec(tab).ok_or("This tab is not an SSH connection.")?;
        let auth = self.auth_for(signin)?;
        Ok((key, target, auth))
    }

    /// The algorithms of the keys stored for `host:port`. They are negotiated first, so a known host presents a key that
    /// can be compared.
    fn known_key_algs<A: std::str::FromStr>(&self, host: &str, port: u16) -> Vec<A> {
        let stored = self.store.as_ref().map(|s| s.entries_for(host, port)).unwrap_or_default();
        stored.iter().filter_map(|e| e.algorithm.parse().ok()).collect()
    }

    /// Queues `batch` as one drop on the connection of SSH tab `tab`.
    pub fn enqueue(&mut self, tabs: &Tabs, tab: TabId, batch: Vec<JobSpec>) -> Result<(), String> {
        let (key, target, auth) = self.connect_args(tabs, tab)?;
        let known_key_algs = self.known_key_algs(&target.host, target.port);
        let max_parallel = self.parallel_transfers;
        self.send(Cmd::Transfer(TransferCmd::Enqueue { key, target, auth, known_key_algs, batch, max_parallel }))
    }

    /// Downloads `remote_path` of SSH tab `tab`'s server and watches the local copy for saves.
    pub fn edit_open(&mut self, tabs: &Tabs, tab: TabId, remote_path: String, program: Option<PathBuf>) -> Result<(), String> {
        let (key, target, auth) = self.connect_args(tabs, tab)?;
        let known_key_algs = self.known_key_algs(&target.host, target.port);
        self.send(Cmd::Edit(EditCmd::Open { key, target, auth, known_key_algs, remote_path, program }))
    }

    /// Starts the SSH runtime unless it already runs; a sender for its commands. Port forwards started without any
    /// SSH tab go through this, so they share the pool with the tabs.
    pub fn ensure_started(&mut self) -> Result<UnboundedSender<Cmd>, String> {
        Ok(self.started()?.cmds.clone())
    }

    /// The SSH runtime's handle, starting the runtime first; sync runs its work on the same threads.
    pub fn runtime_handle(&mut self) -> Result<tokio::runtime::Handle, String> {
        Ok(self.started()?.handle.clone())
    }

    fn started(&mut self) -> Result<&Runtime, String> {
        if self.runtime.is_none() {
            let parts = ssh::spawn_runtime(self.options).map_err(|e| format!("SSH could not start: {e}"))?;
            self.runtime = Some(Runtime {
                cmds: parts.cmds,
                events: parts.events,
                handle: parts.handle,
                unsynced_edits: parts.unsynced_edits,
            });
        }
        self.runtime.as_ref().ok_or_else(|| "SSH stopped".to_string())
    }

    fn send(&mut self, cmd: Cmd) -> Result<(), String> {
        self.started()?.cmds.send(cmd).map_err(|_| "SSH stopped".to_string())
    }

    /// Opens a tab for `qc` and starts connecting it; the tab shows as connecting until its shell opens.
    pub fn connect(&mut self, tabs: &mut Tabs, qc: QuickConnect, auth: Auth) -> TabId {
        let QuickConnect { user, host, port } = qc;
        let key = ConnKey::Adhoc { user: user.clone(), host: host.clone(), port };
        let target = Target { host: host.clone(), port, user };
        let signin = match &auth {
            Auth::Password(_) => Signin::Password,
            Auth::KeyboardInteractive => Signin::KeyboardInteractive,
            Auth::Key { .. } => self.key_file.clone().map_or(Signin::Password, Signin::KeyFile),
        };
        let id = tabs.new_ssh(key.clone(), target.clone(), &host, signin);
        self.start(tabs, id, key, target, auth);
        id
    }

    /// Asks the pool for the connection tab `id` waits on.
    fn start(&mut self, tabs: &mut Tabs, id: TabId, key: ConnKey, target: Target, auth: Auth) {
        let (host, port) = (target.host.clone(), target.port);
        let known_key_algs = self.known_key_algs(&host, port);
        let cmd = Cmd::Connect { key, holder: holder(id), target, auth, known_key_algs };
        if let Err(e) = self.send(cmd) {
            tabs.ssh_failed(id);
            overlay::toast_error(&format!("{host}: {e}"));
        }
    }

    /// Releases the leases of closed tabs, handles every event the runtime queued, and moves the prompts along.
    pub fn drain(&mut self, ui: &App, tabs: &mut Tabs) {
        for (key, id, generation) in tabs.take_released() {
            if self.runtime.is_some() {
                for cmd in files::tab_closed(id) {
                    let _ = self.send(cmd);
                }
                let _ = self.send(Cmd::Release { key, holder: holder(id), generation });
            }
        }
        let events: Vec<Event> = match &self.runtime {
            Some(runtime) => runtime.events.try_iter().collect(),
            None => Vec::new(),
        };
        for event in events {
            self.handle(tabs, event);
        }
        let sftp_events = std::mem::take(&mut self.sftp_events);
        for cmd in files::frame(ui, tabs, sftp_events) {
            let _ = self.send(cmd);
        }
        for job in tabs.take_due(Instant::now()) {
            self.start_reconnect(tabs, job);
        }
        self.tick_prompts(ui);
        show_link(ui, tabs);
    }

    /// Asks the pool for the tab's connection again (joining one a sibling tab already opened); the shell follows
    /// when `Connected` arrives. Signing in runs the same path as the first connect, so a password is asked again.
    pub fn start_reconnect(&mut self, tabs: &mut Tabs, job: Reconnect) {
        let Reconnect { id, key, target, signin } = job;
        let auth = match self.auth_for(signin) {
            Ok(auth) => auth,
            // A key that cannot be read will not become readable by waiting.
            Err(e) => return self.reconnect_failed(tabs, id, LostKind::Auth, &e),
        };
        let known_key_algs = self.known_key_algs(&target.host, target.port);
        if let Err(e) = self.send(Cmd::Connect { key, holder: holder(id), target, auth, known_key_algs }) {
            self.reconnect_failed(tabs, id, LostKind::Network, &e);
        }
    }

    /// How a tab that signs in with `signin` authenticates now: a password or passphrase is asked for again, a key is
    /// read again from its file or the vault.
    fn auth_for(&self, signin: Signin) -> Result<Auth, String> {
        match signin {
            Signin::Password => Ok(Auth::Password(None)),
            Signin::KeyboardInteractive => Ok(Auth::KeyboardInteractive),
            Signin::KeyFile(path) => read_key_at(&path).map(|key| Auth::Key { key, passphrase: None }),
            Signin::SavedKey { id: key_id, .. } => match self.vault.try_borrow() {
                Ok(guard) => match guard.as_ref() {
                    Some(vault) => saved_key(vault, &key_id).map(|(key, passphrase)| Auth::Key { key, passphrase }),
                    None => Err("The vault is locked.".to_string()),
                },
                Err(_) => Err("Busy, try again.".to_string()),
            },
        }
    }

    /// The name of the vault key `key_id`, which the status strip shows; empty while the vault cannot be read or the
    /// key is gone.
    fn key_label(&self, key_id: &str) -> String {
        let Ok(guard) = self.vault.try_borrow() else { return String::new() };
        match guard.as_ref().map(|vault| vault.get(key_id)) {
            Some(Ok(Some(Item { data: ItemData::Key(key), .. }))) => key.label.clone(),
            _ => String::new(),
        }
    }

    /// A reconnect try failed: the tab plans the next one or gives up, and a give-up is announced once.
    fn reconnect_failed(&mut self, tabs: &mut Tabs, id: TabId, kind: LostKind, why: &str) {
        if let Some((label, gave_up)) = tabs.ssh_reconnect_failed(id, kind, why, self.autoreconnect, Instant::now())
            && gave_up
        {
            overlay::toast_error(&format!("{label}: could not reconnect ({why})"));
        }
    }

    fn handle(&mut self, tabs: &mut Tabs, event: Event) {
        match event {
            Event::HostKeyCheck { host, port, key, reply } => {
                let entry = KnownHostEntry::new(&host, port, &key);
                tabs.set_key_type(&host, port, &key_type(&entry.algorithm));
                let label = tabs.ssh_label(&host, port).unwrap_or_else(|| host.clone());
                let store = match &self.store {
                    Ok(store) => store,
                    Err(e) => {
                        // Without the store a changed key cannot be told from a new one: refuse instead of asking.
                        let _ = reply.send(HostKeyVerdict::Reject);
                        overlay::toast_error(&format!("{label}: known hosts unreadable ({e}), connection refused"));
                        return;
                    }
                };
                match match_known_host(&store.entries_for(&host, port), &host, port, &key) {
                    HostKeyMatch::Trusted => {
                        let _ = reply.send(HostKeyVerdict::Accept);
                    }
                    HostKeyMatch::Unknown => {
                        let deadline = Instant::now() + self.options.prompt_timeout;
                        self.queue.push_back(Prompt::Trust { label, entry, reply, deadline });
                    }
                    HostKeyMatch::Mismatch(mismatch) => {
                        let stored = mismatch.stored.clone();
                        let _ = reply.send(HostKeyVerdict::Mismatch(mismatch));
                        self.queue.push_back(Prompt::Changed { label, entry, stored });
                    }
                }
            }
            Event::AuthPrompt { key, kind, name, instructions, prompts, failed_attempts, reply } => {
                // The host asks again: a password held from the last answer did not sign in and is not stored.
                if let ConnKey::Host(id) = &key {
                    self.pending_saves.remove(id);
                }
                let who = match &key {
                    ConnKey::Adhoc { user, host, .. } => format!("{user}@{host}"),
                    ConnKey::Host(id) => self.host_label(id),
                };
                let name = server_text(&name);
                let title = match kind {
                    PromptKind::Password => format!("Password for {who}"),
                    PromptKind::Passphrase => format!("Passphrase for the key of {who}"),
                    PromptKind::KeyboardInteractive if !name.is_empty() => name,
                    PromptKind::KeyboardInteractive => format!("Sign in to {who}"),
                };
                let warning = match (failed_attempts, kind) {
                    (0, _) => "",
                    (_, PromptKind::Password) => "Wrong password, try again.",
                    (_, PromptKind::Passphrase) => "Wrong passphrase, try again.",
                    (_, PromptKind::KeyboardInteractive) => "The server did not accept the answers, try again.",
                };
                let fields: Vec<AuthPromptField> =
                    prompts.into_iter().map(|p| AuthPromptField { text: server_text(&p.text), echo: p.echo }).collect();
                let answers = fields.iter().map(|_| Zeroizing::new(String::new())).collect();
                let deadline = Instant::now() + self.options.prompt_timeout;
                let body = server_text(&instructions);
                let save_to = match (&key, kind, fields.len()) {
                    (ConnKey::Host(id), PromptKind::Password, 1) => Some(id.clone()),
                    _ => None,
                };
                self.queue.push_back(Prompt::Auth { title, body, warning: warning.into(), fields, answers, reply, deadline, save_to });
            }
            Event::Connected { key, holder: h, generation } => {
                // Signed in: a password held for this host is the one the server accepted.
                if let ConnKey::Host(host) = &key
                    && let Some(password) = self.pending_saves.remove(host)
                {
                    self.accepted_saves.push((host.clone(), password));
                }
                let Some(id) = tab_of(&h) else { return };
                let cmd = match tabs.ssh_connected(id, generation) {
                    Some((cols, rows)) => {
                        Cmd::OpenShell { lease: Lease { key, generation }, holder: h, cols, rows, px_width: 0, px_height: 0 }
                    }
                    // The tab closed before its connection came up: give the lease back.
                    None => Cmd::Release { key, holder: h, generation: Some(generation) },
                };
                if let Err(e) = self.send(cmd) {
                    failed(tabs, id, &e);
                }
            }
            Event::Failed { key, holder: h, error } | Event::ShellFailed { key, holder: h, error } => {
                if let ConnKey::Host(host) = &key {
                    self.pending_saves.remove(host);
                }
                if let Some(id) = tab_of(&h) {
                    if tabs.is_reconnecting(id) {
                        self.reconnect_failed(tabs, id, error.lost_kind(), &error.to_string());
                    // A changed host key has its own dialog.
                    } else if matches!(error, ConnError::HostKeyMismatch(_)) {
                        tabs.ssh_failed(id);
                    } else {
                        failed(tabs, id, &error.to_string());
                    }
                }
            }
            Event::ShellOpened { holder: h, transport, events, .. } => {
                if let Some(id) = tab_of(&h) {
                    tabs.attach_shell(id, transport, events);
                }
            }
            // Detected systems are recorded for saved hosts; quick-connect tabs have nowhere to keep them.
            Event::OsDetected { key: ConnKey::Host(id), os } => self.os_detected.push((id, os)),
            Event::OsDetected { .. } => {}
            Event::Lost { key, generation, reason, kind } => {
                tabs.ssh_lost(&key, generation, &reason, kind, self.autoreconnect, Instant::now());
            }
            Event::Sftp(event) => self.sftp_events.push(event),
        }
    }

    /// Closes a prompt the user dismissed or the runtime stopped waiting for, updates the countdown, and shows the
    /// next prompt once no other dialog is open.
    fn tick_prompts(&mut self, ui: &App) {
        let now = Instant::now();
        if let Some(prompt) = &self.shown {
            let modal = ui.global::<Ov>().get_modal();
            let dismissed = modal.as_str() != prompt.modal();
            if dismissed && !modal.is_empty() {
                // Another dialog took the slot without answering: the question waits for it to close and is asked
                // again, with nothing typed carried over.
                if let Some(mut prompt) = self.shown.take() {
                    if let Prompt::Auth { answers, .. } = &mut prompt {
                        answers.iter_mut().for_each(|a| *a = Zeroizing::new(String::new()));
                    }
                    self.queue.push_front(prompt);
                }
            } else if dismissed || prompt.expired(now) {
                if !dismissed {
                    overlay::close_modal(ui);
                }
                if let Some(prompt) = self.shown.take() {
                    prompt.cancel();
                }
                ui.invoke_focus_terminal();
            } else {
                self.show_countdown(ui, now);
            }
        }
        self.queue.retain(|p| !p.expired(now));
        if self.shown.is_none()
            && ui.global::<Ov>().get_modal().is_empty()
            && let Some(prompt) = self.queue.pop_front()
        {
            self.show(ui, prompt, now);
        }
    }

    fn show(&mut self, ui: &App, prompt: Prompt, now: Instant) {
        let s = ui.global::<SshUi>();
        match &prompt {
            Prompt::Trust { label, entry, .. } => {
                s.set_hk_mismatch(false);
                s.set_hk_label(label.into());
                s.set_hk_host(host_port(&entry.host, entry.port).into());
                s.set_hk_key_type(key_type(&entry.algorithm).into());
                s.set_hk_fingerprint(entry.fingerprint.as_str().into());
                overlay::show_modal(ui, HOST_KEY);
            }
            Prompt::Changed { label, entry, stored } => {
                s.set_hk_mismatch(true);
                s.set_hk_label(label.into());
                s.set_hk_host(host_port(&entry.host, entry.port).into());
                let trusted: Vec<SharedString> =
                    stored.iter().map(|(alg, fp)| format!("{} · {fp}", key_type(alg)).into()).collect();
                s.set_hk_trusted(ModelRc::new(VecModel::from(trusted)));
                s.set_hk_presented(format!("{} · {}", key_type(&entry.algorithm), entry.fingerprint).into());
                overlay::show_modal(ui, HOST_KEY);
                ui.global::<Ov>().set_modal_danger(true);
            }
            Prompt::Auth { title, body, warning, fields, save_to, .. } => {
                s.set_auth_can_save(save_to.is_some());
                s.set_auth_title(title.into());
                s.set_auth_body(body.into());
                s.set_auth_warning(warning.into());
                let fields: Vec<AuthField> =
                    fields.iter().map(|f| AuthField { label: f.text.as_str().into(), echo: f.echo }).collect();
                s.set_auth_fields(ModelRc::new(VecModel::from(fields)));
                overlay::show_modal(ui, AUTH);
            }
        }
        self.shown = Some(prompt);
        self.show_countdown(ui, now);
    }

    /// Time left on the shown prompt, rounded up: it reads 0:00 exactly when the runtime gives up waiting.
    fn show_countdown(&self, ui: &App, now: Instant) {
        let Some(deadline) = self.shown.as_ref().and_then(Prompt::deadline) else { return };
        let secs = deadline.saturating_duration_since(now).as_millis().div_ceil(1000);
        let text = format!("{}:{:02}", secs / 60, secs % 60);
        let s = ui.global::<SshUi>();
        if s.get_countdown().as_str() != text {
            s.set_countdown(text.into());
        }
    }

    /// Takes the shown prompt off screen.
    fn take_shown(&mut self, ui: &App) -> Option<Prompt> {
        let prompt = self.shown.take()?;
        overlay::close_modal(ui);
        ui.invoke_focus_terminal();
        Some(prompt)
    }

    /// "Trust and connect": stores the key, then lets the connection go on. A prompt the runtime already gave up on
    /// stores nothing. A key stored for the host since the prompt was raised decides instead: the same key connects,
    /// another one is a changed key and refuses, exactly as if it had been stored before the connection began.
    fn trust(&mut self, ui: &App) {
        let Some(prompt) = self.take_shown(ui) else { return };
        let Prompt::Trust { label, entry, reply, .. } = prompt else {
            prompt.cancel();
            return;
        };
        if reply.is_closed() {
            overlay::toast_error(&format!("{label}: the host key check timed out"));
            return;
        }
        let saved = match &mut self.store {
            Ok(store) => trust_first_use(store.as_mut(), entry.clone()).map_err(|e| e.to_string()),
            Err(e) => Err(e.clone()),
        };
        match saved {
            Ok(HostKeyMatch::Trusted) => {
                let _ = reply.send(HostKeyVerdict::Accept);
            }
            Ok(HostKeyMatch::Mismatch(mismatch)) => {
                let stored = mismatch.stored.clone();
                let _ = reply.send(HostKeyVerdict::Mismatch(mismatch));
                self.queue.push_back(Prompt::Changed { label, entry, stored });
            }
            Ok(HostKeyMatch::Unknown) => {
                let _ = reply.send(HostKeyVerdict::Reject);
                overlay::toast_error(&format!("{label}: the host key could not be saved"));
            }
            Err(e) => {
                let _ = reply.send(HostKeyVerdict::Reject);
                overlay::toast_error(&format!("{label}: the host key could not be saved ({e})"));
            }
        }
    }

    fn cancel_shown(&mut self, ui: &App) {
        if let Some(prompt) = self.take_shown(ui) {
            prompt.cancel();
        }
    }

    fn auth_edited(&mut self, index: usize, text: &str) {
        if let Some(Prompt::Auth { answers, .. }) = &mut self.shown
            && let Some(answer) = answers.get_mut(index)
        {
            *answer = Zeroizing::new(text.to_owned());
        }
    }

    fn auth_submit(&mut self, ui: &App) {
        let Some(prompt) = self.take_shown(ui) else { return };
        match prompt {
            Prompt::Auth { answers, reply, .. } => {
                let _ = reply.send(Some(answers));
            }
            other => other.cancel(),
        }
    }

    /// "Save & connect": answers the prompt as Connect does. The password typed waits for the server's verdict: it is
    /// stored on the saved host once the connection signs in, and dropped if the server refuses it.
    pub fn auth_submit_saving(&mut self, ui: &App) {
        if let Some(prompt) = self.take_shown(ui) {
            self.submit_saving(prompt, Instant::now());
        }
    }

    /// Answers `prompt` and holds its password for its saved host. A prompt the runtime already gave up on is not
    /// answered and holds nothing.
    fn submit_saving(&mut self, prompt: Prompt, now: Instant) {
        match prompt {
            Prompt::Auth { answers, reply, deadline, save_to, .. } => {
                if now >= deadline || reply.is_closed() {
                    return;
                }
                let saved = save_to.zip(answers.first().cloned());
                if reply.send(Some(answers)).is_ok()
                    && let Some((id, password)) = saved
                {
                    self.pending_saves.insert(id, password);
                }
            }
            other => other.cancel(),
        }
    }

    /// The changed-key notice's "Replace stored key…": returns the presented key for the confirmation step.
    fn take_changed(&mut self, ui: &App) -> Option<KnownHostEntry> {
        match self.take_shown(ui)? {
            Prompt::Changed { entry, .. } => Some(entry),
            other => {
                other.cancel();
                None
            }
        }
    }

    /// Makes `entry` the only trusted key of its host and port.
    fn replace_key(&mut self, entry: KnownHostEntry) {
        let where_ = host_port(&entry.host, entry.port);
        let result = match &mut self.store {
            Ok(store) => store.replace(&entry.host.clone(), entry.port, entry).map_err(|e| e.to_string()),
            Err(e) => Err(e.clone()),
        };
        match result {
            Ok(()) => overlay::toast(&format!("Stored key replaced for {where_}. Connect again."), None),
            Err(e) => overlay::toast_error(&format!("{where_}: the stored key could not be replaced ({e})")),
        }
    }

    /// A saved host as prompts name it: its label, or its address when it has none. A forward connects without a
    /// tab, so the vault is the only place that knows the name.
    fn host_label(&self, id: &str) -> String {
        let vault = self.vault.try_borrow().ok();
        let host = vault.as_ref().and_then(|v| v.as_ref()).and_then(|v| v.get(id).ok().flatten()).and_then(|item| match &item.data {
            ItemData::Host(h) if !h.label.trim().is_empty() => Some(h.label.clone()),
            ItemData::Host(h) => Some(format!("{}@{}", h.user, h.address)),
            _ => None,
        });
        host.unwrap_or_else(|| "a saved host".to_owned())
    }

    /// The private key picked in the quick-connect dialog, read for one connection.
    fn read_key_file(&self) -> Result<Zeroizing<String>, String> {
        read_key_at(self.key_file.as_ref().ok_or("Choose a key file.")?)
    }
}

/// The private key in `path`.
fn read_key_at(path: &Path) -> Result<Zeroizing<String>, String> {
    let size = fs::metadata(path).map_err(|e| format!("Key file unreadable: {e}"))?.len();
    if size > KEY_FILE_MAX {
        return Err("That file is too large to be a private key.".into());
    }
    let text = fs::read_to_string(path).map_err(|e| format!("Key file unreadable: {e}"))?;
    Ok(Zeroizing::new(text))
}

/// The private key `key_id` and its stored passphrase (none when it has none), read from the open vault.
pub fn saved_key(
    vault: &UnlockedVault,
    key_id: &str,
) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>), String> {
    match vault.get(key_id).map_err(|e| e.to_string())? {
        Some(Item { data: ItemData::Key(key), .. }) => {
            let passphrase = (!key.passphrase.is_empty()).then(|| key.passphrase.clone());
            Ok((key.private.clone(), passphrase))
        }
        _ => Err("Key missing: the host's key is not in the keychain.".to_string()),
    }
}

/// Shows the shown tab's connection state on the terminal surface and the status strip, and whether it shows its files.
pub fn show_link(ui: &App, tabs: &Tabs) {
    let link = tabs.active_link();
    let l = ui.global::<TermLink>();
    l.set_tab_id(link.id.into());
    l.set_title(link.title.into());
    l.set_state(link.state.into());
    l.set_tone(link.tone);
    l.set_notice(link.notice.into());
    l.set_can_reconnect(link.can_reconnect);
    let files = tabs.active_files();
    l.set_files_capable(files.is_some());
    l.set_files_shown(files.is_some_and(|(_, view)| view == TabView::Files));
}

fn holder(id: TabId) -> HolderId {
    HolderId::Tab(u64::from(id.unsigned_abs()))
}

fn tab_of(holder: &HolderId) -> Option<TabId> {
    match holder {
        HolderId::Tab(n) => TabId::try_from(*n).ok(),
        HolderId::Forward(_) => None,
        HolderId::Transfers => None,
    }
}

fn failed(tabs: &mut Tabs, id: TabId, why: &str) {
    if let Some(label) = tabs.ssh_failed(id) {
        overlay::toast_error(&format!("{label}: {why}"));
    }
}

/// `host:port`, with an IPv6 address in brackets.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// The key type as users read it: `ssh-ed25519` is "ED25519", `ecdsa-sha2-nistp256` is "ECDSA".
fn key_type(algorithm: &str) -> String {
    let name = match algorithm {
        "ssh-ed25519" => "ED25519",
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => "RSA",
        "ssh-dss" => "DSA",
        "sk-ssh-ed25519@openssh.com" => "ED25519-SK",
        "sk-ecdsa-sha2-nistp256@openssh.com" => "ECDSA-SK",
        a if a.starts_with("ecdsa-sha2-") => "ECDSA",
        other => return other.to_ascii_uppercase(),
    };
    name.to_string()
}

/// Text the server chose, made safe to display: control characters other than line breaks dropped, trimmed and
/// shortened.
fn server_text(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control() || *c == '\n').take(SERVER_TEXT_MAX).collect();
    clean.trim().to_string()
}

/// Shows the quick-connect dialog, empty.
pub fn open_quick_connect(ui: &App, shared: &Shared) {
    if let Ok(mut session) = shared.ssh.try_borrow_mut() {
        session.key_file = None;
    }
    let s = ui.global::<SshUi>();
    s.set_qc_address("".into());
    s.set_qc_auth(0);
    s.set_qc_key_name("".into());
    s.set_qc_error("".into());
    overlay::show_modal(ui, QUICK);
}

/// Opens an SSH tab on `address` (`user@host[:port]`) and shows it; the parse error otherwise.
pub fn connect_address(ui: &App, shared: &Shared, address: &str, auth: Auth) -> Result<(), String> {
    let qc = ssh::parse_quick_connect(address).map_err(|e| e.to_string())?;
    {
        let mut session = shared.ssh.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        let mut tabs = shared.tabs.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        session.connect(&mut tabs, qc, auth);
    }
    show_active(ui, shared);
    ui.invoke_focus_terminal();
    Ok(())
}

/// Opens an SSH tab on the saved host `host_id` and shows it.
#[allow(dead_code)]
pub fn connect_host(ctx: &Rc<AppCtx>, host_id: HostId, spec: ConnectSpec) -> Result<(), String> {
    let ConnectSpec { target, title, avatar, tint, auth } = spec;
    let (signin, auth) = match auth {
        HostAuth::Password(password) => (Signin::Password, Auth::Password(password)),
        HostAuth::Interactive => (Signin::KeyboardInteractive, Auth::KeyboardInteractive),
        HostAuth::Key { key_id, key, passphrase } => {
            let label = ctx.ssh.try_borrow().map(|s| s.key_label(&key_id)).unwrap_or_default();
            (Signin::SavedKey { id: key_id, label }, Auth::Key { key, passphrase })
        }
    };
    let key = ConnKey::Host(host_id);
    {
        let mut session = ctx.ssh.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        let mut tabs = ctx.tabs.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        let id = tabs.open_ssh(key.clone(), target.clone(), &title, Some((avatar, tint)), signin);
        session.start(&mut tabs, id, key, target, auth);
    }
    if let Some(ui) = ctx.app.upgrade() {
        show_active(&ui, &ctx.shared);
        ui.invoke_focus_terminal();
    }
    Ok(())
}

/// Opens another tab like SSH tab `id` (same connection, target and sign-in) and shows it.
pub fn duplicate_tab(ctx: &Rc<AppCtx>, id: TabId) -> Result<(), String> {
    {
        let mut session = ctx.ssh.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        let mut tabs = ctx.tabs.try_borrow_mut().map_err(|_| "busy, try again".to_string())?;
        let (key, target, label, avatar, signin) = tabs.ssh_spec(id).ok_or("the tab is closed")?;
        let auth = session.auth_for(signin.clone())?;
        let new = tabs.open_ssh(key.clone(), target.clone(), &label, avatar, signin);
        session.start(&mut tabs, new, key, target, auth);
    }
    if let Some(ui) = ctx.app.upgrade() {
        show_active(&ui, &ctx.shared);
        ui.invoke_focus_terminal();
    }
    Ok(())
}

/// Hands the systems detected since the last call to the Hosts page, and stores the "Save & connect" passwords the
/// server accepted since then. Called from the frame timer while no borrow of the session or the tabs is held.
pub fn dispatch_os_detected(ctx: &Rc<AppCtx>) {
    let (detected, accepted) = match ctx.ssh.try_borrow_mut() {
        Ok(mut session) if !session.os_detected.is_empty() || !session.accepted_saves.is_empty() => {
            (std::mem::take(&mut session.os_detected), std::mem::take(&mut session.accepted_saves))
        }
        _ => return,
    };
    for (host, os) in detected {
        hosts::on_os_detected(ctx, host, os);
    }
    for (host, password) in accepted {
        hosts::save_prompted_password(ctx, &host, password);
    }
}

/// Connects the dialogs' callbacks. Call once after the window exists.
pub fn install(ui: &App, shared: &Shared) {
    let s = ui.global::<SshUi>();
    // Runs `f` on the session with the window; skipped when either is gone or the session is busy.
    let with = {
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |f: &dyn Fn(&mut SshSession, &App)| {
            let Some(ui) = weak.upgrade() else { return };
            if let Ok(mut session) = shared.ssh.try_borrow_mut() {
                f(&mut session, &ui);
            }
        }
    };

    ui.global::<TermLink>().on_reconnect({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let (Ok(mut session), Ok(mut tabs)) = (shared.ssh.try_borrow_mut(), shared.tabs.try_borrow_mut()) else { return };
            let crate::tabs::Active::Tab(id) = tabs.active() else { return };
            if let Some(job) = tabs.reconnect_now(id) {
                session.start_reconnect(&mut tabs, job);
            }
            show_link(&ui, &tabs);
        }
    });
    s.on_hk_trust({
        let with = with.clone();
        move || with(&|session, ui| session.trust(ui))
    });
    s.on_hk_cancel({
        let with = with.clone();
        move || with(&|session, ui| session.cancel_shown(ui))
    });
    s.on_auth_cancel({
        let with = with.clone();
        move || with(&|session, ui| session.cancel_shown(ui))
    });
    s.on_auth_submit({
        let with = with.clone();
        move || with(&|session, ui| session.auth_submit(ui))
    });
    s.on_auth_edited({
        let with = with.clone();
        move |index, text| {
            let Ok(index) = usize::try_from(index) else { return };
            with(&|session, _| session.auth_edited(index, &text));
        }
    });
    s.on_hk_replace({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let Some(entry) = shared.ssh.try_borrow_mut().ok().and_then(|mut session| session.take_changed(&ui)) else {
                return;
            };
            let title = format!("Replace the stored key for {}?", host_port(&entry.host, entry.port));
            let body = format!(
                "Every key trusted for this host is removed and the key it presented now ({} · {}) is trusted instead. \
                 Do this only if you know the key was rotated.",
                key_type(&entry.algorithm),
                entry.fingerprint
            );
            let session = shared.ssh.clone();
            overlay::show_confirm(&ui, &title, &body, "Replace", "Cancel", true, move || {
                if let Ok(mut session) = session.try_borrow_mut() {
                    session.replace_key(entry.clone());
                }
            });
        }
    });
    s.on_qc_pick_key({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move || {
            // The native dialog runs its own loop: nothing is borrowed while it is open.
            let Some(path) = rfd::FileDialog::new().set_title("Choose a private key").pick_file() else { return };
            let Some(ui) = weak.upgrade() else { return };
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if let Ok(mut session) = shared.ssh.try_borrow_mut() {
                session.key_file = Some(path);
                let s = ui.global::<SshUi>();
                s.set_qc_key_name(name.into());
                s.set_qc_error("".into());
            }
        }
    });
    s.on_qc_connect({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |address, method| {
            let Some(ui) = weak.upgrade() else { return };
            let s = ui.global::<SshUi>();
            if let Err(e) = ssh::parse_quick_connect(&address) {
                s.set_qc_error(format!("Use user@host or user@host:port ({e}).").into());
                return;
            }
            let auth = match method {
                1 => Auth::KeyboardInteractive,
                2 => {
                    let key = shared.ssh.try_borrow().map_err(|_| "Busy, try again.".to_string()).and_then(|s| s.read_key_file());
                    match key {
                        Ok(key) => Auth::Key { key, passphrase: None },
                        Err(e) => {
                            s.set_qc_error(e.into());
                            return;
                        }
                    }
                }
                _ => Auth::Password(None),
            };
            overlay::close_modal(&ui);
            if let Err(e) = connect_address(&ui, &shared, &address, auth) {
                overlay::toast_error(&e);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use altor_shell_core::keys::{self, GenKind};
    use altor_shell_core::store::Store;
    use altor_shell_core::vault::{Key, KdfParams, Vault};

    use super::*;

    fn vault(name: &str) -> (UnlockedVault, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("altor-ssh-session-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("vault.db")).unwrap();
        // Cheap Argon2id parameters keep the test fast.
        (Vault::create(store, "pw", KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }).unwrap(), dir)
    }

    fn put_key(v: &mut UnlockedVault, passphrase: &str) -> String {
        let made = keys::generate_key(GenKind::Ed25519, "k", None).unwrap();
        let item = Item::new(ItemData::Key(Key {
            label: "k".into(),
            kind: made.info.kind,
            private: made.private,
            public: made.info.public,
            passphrase: Zeroizing::new(passphrase.into()),
        }));
        let id = item.id.clone();
        v.put(item).unwrap();
        id
    }

    #[test]
    fn saved_key_gives_a_usable_private_key_and_its_stored_passphrase() {
        let (mut v, dir) = vault("ok");
        let plain = put_key(&mut v, "");
        let with_phrase = put_key(&mut v, "hunter2");
        let (text, phrase) = saved_key(&v, &plain).unwrap();
        assert!(phrase.is_none());
        assert!(matches!(keys::parse_private_key(&text, None), keys::KeyParse::Ok(_)));
        let (_, phrase) = saved_key(&v, &with_phrase).unwrap();
        assert_eq!(phrase.as_ref().map(|p| p.as_str()), Some("hunter2"));
        drop(v);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deleted_key_is_reported_as_missing_instead_of_crashing() {
        let (mut v, dir) = vault("missing");
        let id = put_key(&mut v, "");
        v.delete(&id).unwrap();
        let err = saved_key(&v, &id).unwrap_err();
        assert!(err.starts_with("Key missing"), "{err}");
        assert!(saved_key(&v, "no-such-id").is_err());
        drop(v);
        let _ = std::fs::remove_dir_all(dir);
    }

    type Answers = oneshot::Receiver<Option<Vec<Zeroizing<String>>>>;

    fn session() -> (SshSession, Tabs) {
        (SshSession::new(Rc::new(std::cell::RefCell::new(None))), Tabs::new(crate::text_raster::Fonts::load(None), false))
    }

    /// The runtime asks for `kind` with one field per entry of `fields` on connection `key`.
    fn ask(s: &mut SshSession, tabs: &mut Tabs, key: ConnKey, kind: PromptKind, fields: usize, failed: u8) -> Answers {
        let (reply, answers) = oneshot::channel();
        let prompts = (0..fields).map(|_| AuthPromptField { text: "Password:".into(), echo: false }).collect();
        let name = String::new();
        let instructions = String::new();
        s.handle(tabs, Event::AuthPrompt { key, kind, name, instructions, prompts, failed_attempts: failed, reply });
        answers
    }

    /// The user types `password` in the prompt waiting first and presses "Save & connect", at `now`.
    fn save_and_connect(s: &mut SshSession, password: &str, now: Instant) {
        s.shown = s.queue.pop_front();
        s.auth_edited(0, password);
        let prompt = s.shown.take().expect("a prompt is waiting");
        s.submit_saving(prompt, now);
    }

    fn host() -> ConnKey {
        ConnKey::Host("h1".into())
    }

    fn connected(s: &mut SshSession, tabs: &mut Tabs) {
        s.handle(tabs, Event::Connected { key: host(), holder: HolderId::Transfers, generation: 1 });
    }

    fn stored(s: &mut SshSession) -> Vec<(HostId, String)> {
        std::mem::take(&mut s.accepted_saves).into_iter().map(|(id, p)| (id, p.as_str().to_owned())).collect()
    }

    #[test]
    fn save_and_connect_stores_the_password_only_once_the_server_accepts_it() {
        let (mut s, mut tabs) = session();
        let mut answers = ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 0);
        save_and_connect(&mut s, "hunter2", Instant::now());
        let sent = answers.try_recv().unwrap().unwrap();
        assert_eq!(sent.iter().map(|a| a.as_str()).collect::<Vec<_>>(), ["hunter2"], "the connection goes on");
        assert!(stored(&mut s).is_empty(), "nothing is stored before the server answers");

        connected(&mut s, &mut tabs);
        assert_eq!(stored(&mut s), [("h1".to_owned(), "hunter2".to_owned())]);
    }

    #[test]
    fn a_password_the_server_refuses_is_never_stored() {
        // Refused, then the right one typed with plain Connect: the wrong one is not stored.
        let (mut s, mut tabs) = session();
        let _first = ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 0);
        save_and_connect(&mut s, "typo", Instant::now());
        let _again = ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 1);
        connected(&mut s, &mut tabs);
        assert!(stored(&mut s).is_empty());

        // Refused until the connection gave up.
        let (mut s, mut tabs) = session();
        let _first = ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 0);
        save_and_connect(&mut s, "typo", Instant::now());
        s.handle(&mut tabs, Event::Failed { key: host(), holder: HolderId::Transfers, error: ConnError::AuthFailed });
        connected(&mut s, &mut tabs);
        assert!(stored(&mut s).is_empty());
    }

    #[test]
    fn a_prompt_the_runtime_gave_up_on_stores_nothing() {
        // The connection is gone (its tab closed): the reply channel is closed.
        let (mut s, mut tabs) = session();
        drop(ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 0));
        save_and_connect(&mut s, "hunter2", Instant::now());
        connected(&mut s, &mut tabs);
        assert!(stored(&mut s).is_empty());

        // Past the deadline: the runtime stopped waiting, so the password is neither sent nor stored.
        let (mut s, mut tabs) = session();
        let mut answers = ask(&mut s, &mut tabs, host(), PromptKind::Password, 1, 0);
        let late = Instant::now() + s.options.prompt_timeout + std::time::Duration::from_secs(1);
        save_and_connect(&mut s, "hunter2", late);
        assert!(answers.try_recv().is_err(), "no answer goes out");
        connected(&mut s, &mut tabs);
        assert!(stored(&mut s).is_empty());
    }

    #[test]
    fn save_and_connect_is_offered_only_for_a_saved_hosts_password_prompt() {
        let (mut s, mut tabs) = session();
        let adhoc = ConnKey::Adhoc { user: "u".into(), host: "h".into(), port: 22 };
        let cases = [
            (host(), PromptKind::Password, 1, true),
            (adhoc, PromptKind::Password, 1, false),
            (host(), PromptKind::Passphrase, 1, false),
            (host(), PromptKind::KeyboardInteractive, 1, false),
            (host(), PromptKind::KeyboardInteractive, 2, false),
        ];
        for (key, kind, fields, offered) in cases {
            let _answers = ask(&mut s, &mut tabs, key.clone(), kind, fields, 0);
            let Some(Prompt::Auth { save_to, .. }) = s.queue.pop_back() else { panic!("a prompt is queued") };
            assert_eq!(save_to.is_some(), offered, "{key:?} {kind:?} with {fields} field(s)");
        }
    }
}

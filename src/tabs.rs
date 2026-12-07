//! Open terminals: their order, which one is shown (or the vault), drag reordering, and the one Slint model that both
//! tab views render (pills in the title bar, rows in the sidebar), so the two can never disagree.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use altor_shell_core::ssh::{ConnKey, HostId, LostKind, SshTransport, Target, backoff, should_retry};
use altor_shell_core::term::{PtyEvent, Terminal};
use slint::{Model, ModelRc, VecModel};

use crate::term_view::{CMD, CTRL, Look, Os, SHIFT, TermView};
use crate::{TabItem, TabsPosition, Tone};
use crate::text_raster::Fonts;

pub type TabId = i32;

/// Pointer travel, in logical pixels, before a press on a tab becomes a drag; less than that is a click.
const DRAG_START: f32 = 5.0;
/// Longest name kept for a renamed tab, in characters.
const TITLE_MAX: usize = 256;
/// Written under a shell's last output when it ends; the tab stays open.
const EXITED_NOTICE: &str = "[process exited]";
/// Written into a tab's output when its connection came back on a new shell.
const RECONNECTED_NOTICE: &str = "--- reconnected ---";
/// Longest connection-loss reason kept for display, in characters.
const REASON_MAX: usize = 200;
/// How often the uptime on connected SSH rows is brought up to date.
const UPTIME_REFRESH: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Local,
    Ssh(SshTab),
}

/// A tab on a pooled SSH connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshTab {
    pub conn_key: ConnKey,
    /// Generation of the connection this tab holds a lease on; `None` until it connected.
    pub lease_gen: Option<u64>,
    pub target: Target,
    /// The host's name as the user knows it (the host typed into quick connect).
    pub label: String,
    /// Letters and tint of the tab's badge (a saved host's system); the tint is the number `HostsStyle` in
    /// `ui/hosts.slint` maps to a colour. Letters derived from `label`, slate, when `None`.
    pub avatar: Option<(String, i32)>,
    /// The host key's type as the status strip shows it ("ED25519"), once the host presented it.
    pub key_type: Option<String>,
    /// When the shell opened.
    pub connected_at: Option<Instant>,
    /// How to sign in again after the connection drops.
    pub signin: Signin,
    /// Why the connection was lost, until a reconnect succeeds.
    pub loss: Option<Loss>,
    /// Reconnect tries started since the loss (or since the user's own Reconnect), counted from 0.
    pub attempt: u32,
    /// When the next automatic try starts; `None` while a try is running or none is planned.
    pub retry_at: Option<Instant>,
}

/// How an SSH tab signs in again. Holds no secret: a password or passphrase is asked for again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signin {
    Password,
    KeyboardInteractive,
    KeyFile(PathBuf),
    /// A key kept in the vault, read from it again on every reconnect.
    SavedKey(String),
}

/// A lost connection: the reason shown to the user and what it means for retrying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loss {
    pub reason: String,
    pub kind: LostKind,
}

/// A reconnect to start: the tab and what the connection needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reconnect {
    pub id: TabId,
    pub key: ConnKey,
    pub target: Target,
    pub signin: Signin,
}

/// What the shown terminal's surface says about its connection.
pub struct Link {
    /// Colour of the status strip's dot.
    pub tone: Tone,
    /// The bar over the terminal; empty for none.
    pub notice: String,
    /// The bar's Reconnect button can be used.
    pub can_reconnect: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// An SSH tab waiting for its connection and shell.
    Connecting,
    Running,
    /// An SSH tab whose connection or shell failed.
    Failed,
    /// An SSH tab whose connection was lost and is not being retried; the user can reconnect.
    Disconnected,
    /// An SSH tab whose connection was lost and is being re-established, now or after a pause.
    Reconnecting,
    Exited,
}

/// A tab's connection state, as the Hosts page reads it.
#[allow(dead_code)]
pub type TabStatus = Status;

pub struct Tab {
    pub id: TabId,
    /// What the program titled itself (OSC 0 / 2), or the shell's name until it does.
    pub title: String,
    /// The user's own name for the tab; shown instead of `title` while set.
    pub custom_title: Option<String>,
    pub kind: Kind,
    pub status: Status,
}

impl Tab {
    /// The name the tab goes by in both views: the user's own, else the host's label (SSH) or the shell's name. The
    /// program's own title (`title`) is only the secondary line, so the same tab reads the same everywhere.
    pub fn label<'a>(&'a self, shell: &'a str) -> &'a str {
        match (&self.custom_title, &self.kind) {
            (Some(name), _) => name,
            (None, Kind::Ssh(ssh)) => &ssh.label,
            (None, Kind::Local) => shell,
        }
    }
}

/// What a tab's context menu offers.
pub struct TabMenu {
    /// The name the tab goes by in both views.
    pub label: String,
    pub local: bool,
    /// The saved host the tab is on; `None` for a local shell or a quick-connect address.
    pub host: Option<HostId>,
    /// Why Reconnect cannot be used now; `None` when it can.
    pub reconnect_blocked: Option<&'static str>,
    /// Other tabs are open.
    pub others: bool,
}

/// What the content area shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Active {
    Vault,
    Tab(TabId),
}

/// A press on a tab: where it started and how far into the tab it landed (both along the view's axis).
struct Drag {
    id: TabId,
    start: f32,
    grab: f32,
    moving: bool,
}

pub struct Tabs {
    fonts: Rc<Fonts>,
    /// Text size and colours every terminal opened here, and every one already open, shows.
    look: Look,
    list: Vec<Tab>,
    views: HashMap<TabId, TermView>,
    active: Active,
    drag: Option<Drag>,
    /// Where each tab sits in the visible view, along its axis: start and size in logical pixels.
    extents: HashMap<TabId, (f32, f32)>,
    /// The terminal surface's logical size and scale factor, once known.
    size: Option<(f32, f32, f32)>,
    next_id: TabId,
    /// The local shell's program name ("pwsh", "zsh").
    shell: String,
    apple: bool,
    model: Rc<VecModel<TabItem>>,
    /// Leases of closed SSH tabs, `(connection, tab, generation)`, until the SSH session releases them.
    released: Vec<(ConnKey, TabId, Option<u64>)>,
    last_uptime: Instant,
    /// `host_states` as last published, and whether it changed since `take_hosts_changed` was last called.
    host_states: RefCell<Vec<(HostId, TabStatus, usize)>>,
    hosts_changed: Cell<bool>,
}

impl Tabs {
    /// `apple` picks the shortcut hints shown on the tabs (⌘N instead of Ctrl+N).
    pub fn new(fonts: Rc<Fonts>, apple: bool) -> Tabs {
        Tabs {
            fonts,
            look: Look::default(),
            list: Vec::new(),
            views: HashMap::new(),
            active: Active::Vault,
            drag: None,
            extents: HashMap::new(),
            size: None,
            next_id: 1,
            shell: shell_name(),
            apple,
            model: Rc::new(VecModel::default()),
            released: Vec::new(),
            last_uptime: Instant::now(),
            host_states: RefCell::default(),
            hosts_changed: Cell::new(false),
        }
    }

    /// The rows both tab views show, in tab order.
    pub fn model(&self) -> ModelRc<TabItem> {
        ModelRc::from(self.model.clone())
    }

    pub fn active(&self) -> Active {
        self.active
    }

    /// The connection of the shown tab; `None` for a local terminal or while the vault is shown.
    pub fn active_conn_key(&self) -> Option<ConnKey> {
        let Active::Tab(id) = self.active else { return None };
        self.list.iter().find(|t| t.id == id).and_then(|t| match &t.kind {
            Kind::Ssh(s) => Some(s.conn_key.clone()),
            Kind::Local => None,
        })
    }

    /// How many tabs are open on `key`.
    #[allow(dead_code)] // Used by the Hosts page.
    pub fn count_open(&self, key: &ConnKey) -> usize {
        self.ssh_tabs(key).count()
    }

    /// Shows the most recently opened tab on `key`; false when none is open.
    #[allow(dead_code)]
    pub fn activate_latest(&mut self, key: &ConnKey) -> bool {
        let Some(id) = self.ssh_tabs(key).last().map(|t| t.id) else { return false };
        self.activate(Active::Tab(id));
        true
    }

    /// The state of each saved host that has a tab open; a host with any broken tab reads as broken.
    #[allow(dead_code)]
    pub fn status_by_host(&self) -> HashMap<HostId, TabStatus> {
        let rank = |s: Status| match s {
            Status::Failed | Status::Disconnected => 4,
            Status::Reconnecting => 3,
            Status::Connecting => 2,
            Status::Running => 1,
            Status::Exited => 0,
        };
        let mut out: HashMap<HostId, TabStatus> = HashMap::new();
        for tab in &self.list {
            if let Kind::Ssh(SshTab { conn_key: ConnKey::Host(id), .. }) = &tab.kind {
                let slot = out.entry(id.clone()).or_insert(tab.status);
                if rank(tab.status) > rank(*slot) {
                    *slot = tab.status;
                }
            }
        }
        out
    }

    /// Per saved host with a tab open: its state and how many tabs are open on it, ordered by host id.
    pub fn host_states(&self) -> Vec<(HostId, TabStatus, usize)> {
        let mut states: Vec<(HostId, TabStatus, usize)> = self
            .status_by_host()
            .into_iter()
            .map(|(id, status)| {
                let n = self.count_open(&ConnKey::Host(id.clone()));
                (id, status, n)
            })
            .collect();
        states.sort_by(|a, b| a.0.cmp(&b.0));
        states
    }

    /// A saved host's system became known: its tabs' badges show the letters and tint that go with it.
    pub fn set_host_avatar(&mut self, host: &HostId, monogram: &str, tint: i32) {
        for tab in &mut self.list {
            if let Kind::Ssh(ssh) = &mut tab.kind
                && matches!(&ssh.conn_key, ConnKey::Host(id) if id == host)
            {
                ssh.avatar = Some((monogram.to_owned(), tint));
            }
        }
        self.sync();
    }

    /// Whether a saved host's tab state or tab count changed since the last call.
    pub fn take_hosts_changed(&self) -> bool {
        self.hosts_changed.replace(false)
    }

    fn ssh_tabs<'a>(&'a self, key: &'a ConnKey) -> impl Iterator<Item = &'a Tab> {
        self.list.iter().filter(move |t| matches!(&t.kind, Kind::Ssh(s) if s.conn_key == *key))
    }

    /// The shown terminal; `None` while the vault is shown.
    pub fn active_view_mut(&mut self) -> Option<&mut TermView> {
        match self.active {
            Active::Tab(id) => self.views.get_mut(&id),
            Active::Vault => None,
        }
    }

    /// Applies new text size and colours to every open terminal and to the ones opened later.
    pub fn set_look(&mut self, look: Look) {
        self.look = look;
        for view in self.views.values_mut() {
            view.set_look(look);
        }
    }

    /// Opens a tab on the user's shell and shows it. The shell starts on the next pump once the surface has a size.
    pub fn new_local(&mut self) -> TabId {
        let view = TermView::new(self.fonts.clone());
        self.open(view)
    }

    /// Adds a tab for `view` at the end and shows it.
    pub fn open(&mut self, view: TermView) -> TabId {
        let title = self.shell.clone();
        self.insert(view, title, Kind::Local, Status::Running)
    }

    /// Opens a connecting SSH tab titled `label` and shows it. Its shell arrives later through `attach_shell`.
    pub fn new_ssh(&mut self, conn_key: ConnKey, target: Target, label: &str, signin: Signin) -> TabId {
        self.open_ssh(conn_key, target, label, None, signin)
    }

    /// Like `new_ssh`, with the badge letters and tint the tab shows instead of the ones derived from `label`.
    pub fn open_ssh(&mut self, conn_key: ConnKey, target: Target, label: &str, avatar: Option<(String, i32)>, signin: Signin) -> TabId {
        let view = TermView::new(self.fonts.clone());
        // A tab joining a connection that is already up sees no host-key check of its own.
        let key_type = self.list.iter().find_map(|t| match &t.kind {
            Kind::Ssh(s) if s.conn_key == conn_key => s.key_type.clone(),
            _ => None,
        });
        let ssh = SshTab {
            conn_key,
            lease_gen: None,
            target,
            label: label.to_string(),
            avatar,
            key_type,
            connected_at: None,
            signin,
            loss: None,
            attempt: 0,
            retry_at: None,
        };
        self.insert(view, label.to_string(), Kind::Ssh(ssh), Status::Connecting)
    }

    fn insert(&mut self, mut view: TermView, title: String, kind: Kind, status: Status) -> TabId {
        let id = self.next_id;
        self.next_id += 1;
        view.set_look(self.look);
        if let Some((w, h, scale)) = self.size {
            view.resize(w, h, scale);
        }
        self.list.push(Tab { id, title, custom_title: None, kind, status });
        self.views.insert(id, view);
        self.activate(Active::Tab(id));
        self.sync();
        id
    }

    /// Shows the vault or a tab; true when what is shown changed. A composition left unfinished in the previous
    /// terminal is dropped there, and the new one is brought to the current size and repainted.
    pub fn activate(&mut self, target: Active) -> bool {
        if target == self.active {
            return false;
        }
        if let Active::Tab(id) = target
            && !self.views.contains_key(&id)
        {
            return false;
        }
        if let Some(old) = self.active_view_mut() {
            old.ime_preedit("", None);
        }
        self.active = target;
        let size = self.size;
        if let Some(view) = self.active_view_mut() {
            if let Some((w, h, scale)) = size {
                view.resize(w, h, scale);
            }
            view.refresh();
        }
        self.sync();
        true
    }

    /// Shows the `n`th tab (0-based, in tab order); false when there is none or it was already shown.
    pub fn activate_nth(&mut self, n: usize) -> bool {
        match self.list.get(n) {
            Some(tab) => self.activate(Active::Tab(tab.id)),
            None => false,
        }
    }

    /// Closes a tab and ends its shell. Closing the shown tab shows the one that takes its place, else the one before
    /// it, else the vault.
    pub fn close(&mut self, id: TabId) -> bool {
        let Some(at) = self.list.iter().position(|t| t.id == id) else { return false };
        let tab = self.list.remove(at);
        if let Kind::Ssh(ssh) = tab.kind {
            self.released.push((ssh.conn_key, id, ssh.lease_gen));
        }
        if let Some(mut view) = self.views.remove(&id)
            && let Some(term) = view.terminal_mut()
        {
            term.close();
        }
        self.extents.remove(&id);
        if self.drag.as_ref().is_some_and(|d| d.id == id) {
            self.drag = None;
        }
        if self.active == Active::Tab(id) {
            self.active = Active::Vault;
            let next = self.list.get(at).or_else(|| at.checked_sub(1).and_then(|i| self.list.get(i))).map(|t| t.id);
            if let Some(next) = next {
                self.activate(Active::Tab(next));
            }
        }
        self.sync();
        true
    }

    /// Renames a tab; an empty name goes back to the program's own title.
    pub fn rename(&mut self, id: TabId, name: &str) {
        let Some(tab) = self.list.iter_mut().find(|t| t.id == id) else { return };
        let name: String = name.chars().filter(|c| !c.is_control()).take(TITLE_MAX).collect();
        let name = name.trim();
        tab.custom_title = (!name.is_empty()).then(|| name.to_string());
        self.sync();
    }

    /// The terminal surface changed size: the shown terminal follows now, the others when they are shown.
    pub fn resize(&mut self, w: f32, h: f32, scale: f32) {
        self.size = Some((w, h, scale));
        if let Some(view) = self.active_view_mut() {
            view.resize(w, h, scale);
        }
    }

    /// Moves every shell's output into its screen. Only the shown terminal is painted; the others catch up when they
    /// are shown. Picks up title changes and shells that ended.
    pub fn pump_all(&mut self) {
        let mut changed = false;
        for tab in &mut self.list {
            let Some(view) = self.views.get_mut(&tab.id) else { continue };
            // An SSH tab never falls back to a local shell: its terminal comes from `attach_shell`.
            if !view.running() && tab.kind == Kind::Local {
                view.ensure_started();
            }
            let shown = self.active == Active::Tab(tab.id);
            if shown {
                view.tick();
            } else if let Some(term) = view.terminal_mut() {
                term.pump();
            }
            let Some(term) = view.terminal_mut() else { continue };
            let title = term.title();
            let fallback = match &tab.kind {
                Kind::Ssh(ssh) => &ssh.label,
                Kind::Local => &self.shell,
            };
            let title = title.as_deref().unwrap_or(fallback);
            if tab.title != title {
                tab.title = title.to_string();
                changed = true;
            }
            if tab.status == Status::Running && term.exit_status().is_some() {
                tab.status = Status::Exited;
                term.inject_notice(EXITED_NOTICE);
                if shown {
                    view.refresh();
                }
                changed = true;
            }
        }
        if !changed && self.last_uptime.elapsed() >= UPTIME_REFRESH {
            changed = self.list.iter().any(|t| matches!(&t.kind, Kind::Ssh(s) if s.connected_at.is_some()));
        }
        if changed {
            self.last_uptime = Instant::now();
            self.sync();
        }
    }

    /// SSH tab `id` connected on connection `generation` and now holds that lease. Returns the cells its shell should
    /// open with; `None` when the tab is gone or was not waiting for a connection.
    pub fn ssh_connected(&mut self, id: TabId, generation: u64) -> Option<(u16, u16)> {
        let tab = self.list.iter_mut().find(|t| t.id == id)?;
        let Kind::Ssh(ssh) = &mut tab.kind else { return None };
        // A reconnect that has started, not one still waiting out its pause.
        let waiting = tab.status == Status::Connecting || (tab.status == Status::Reconnecting && ssh.retry_at.is_none());
        if !waiting {
            return None;
        }
        ssh.lease_gen = Some(generation);
        let (cols, rows) = self.views.get(&id)?.cells();
        Some((cols as u16, rows as u16))
    }

    /// Puts the remote shell into SSH tab `id`; false when the tab is gone (the dropped shell then ends).
    pub fn attach_shell(&mut self, id: TabId, transport: SshTransport, events: Receiver<PtyEvent>) -> bool {
        let Some(tab) = self.list.iter_mut().find(|t| t.id == id) else { return false };
        let Kind::Ssh(ssh) = &mut tab.kind else { return false };
        let Some(view) = self.views.get_mut(&id) else { return false };
        if tab.status == Status::Reconnecting {
            // The screen and scrollback stay; only the transport underneath is new.
            match view.terminal_mut() {
                Some(term) => {
                    term.replace_transport(Box::new(transport), events);
                    term.inject_notice(RECONNECTED_NOTICE);
                }
                None => {
                    let (cols, rows) = view.cells();
                    view.attach(Terminal::with_transport(Box::new(transport), events, cols as u16, rows as u16));
                }
            }
            if self.active == Active::Tab(id) {
                view.refresh();
            }
            ssh.loss = None;
            ssh.attempt = 0;
            ssh.retry_at = None;
        } else {
            let (cols, rows) = view.cells();
            view.attach(Terminal::with_transport(Box::new(transport), events, cols as u16, rows as u16));
        }
        ssh.connected_at = Some(Instant::now());
        tab.status = Status::Running;
        self.sync();
        true
    }

    /// Connection `generation` of `key` died. Every running tab holding exactly that generation notes it, shows a
    /// notice and either plans an automatic retry or waits for the user; a report about another generation (a
    /// connection the tab has since replaced) is ignored. Returns how many tabs it concerned.
    pub fn ssh_lost(&mut self, key: &ConnKey, generation: u64, reason: &str, kind: LostKind, autoreconnect: bool, now: Instant) -> usize {
        let reason = clean_reason(reason);
        let mut hit = 0;
        for tab in &mut self.list {
            let Kind::Ssh(ssh) = &mut tab.kind else { continue };
            if tab.status != Status::Running || &ssh.conn_key != key || ssh.lease_gen != Some(generation) {
                continue;
            }
            hit += 1;
            ssh.attempt = 0;
            ssh.loss = Some(Loss { reason: reason.clone(), kind });
            tab.status = plan_retry(ssh, autoreconnect, now);
            if let Some(view) = self.views.get_mut(&tab.id)
                && let Some(term) = view.terminal_mut()
            {
                term.inject_notice(&format!("--- connection lost: {reason} ---"));
                if self.active == Active::Tab(tab.id) {
                    view.refresh();
                }
            }
        }
        if hit > 0 {
            self.sync();
        }
        hit
    }

    /// The reconnects whose pause is over; each is marked as running.
    pub fn take_due(&mut self, now: Instant) -> Vec<Reconnect> {
        let mut due = Vec::new();
        for tab in &mut self.list {
            let Kind::Ssh(ssh) = &mut tab.kind else { continue };
            if tab.status == Status::Reconnecting && ssh.retry_at.is_some_and(|at| at <= now) {
                ssh.retry_at = None;
                due.push(reconnect_of(tab.id, ssh));
            }
        }
        due
    }

    /// The user's Reconnect: starts at once, with the counter back at 0, whether the tab was waiting for the user or
    /// for a pause. `None` when the tab is in neither state (a try is already running, or it is connected).
    pub fn reconnect_now(&mut self, id: TabId) -> Option<Reconnect> {
        let tab = self.list.iter_mut().find(|t| t.id == id)?;
        let Kind::Ssh(ssh) = &mut tab.kind else { return None };
        if reconnect_blocker(tab.status, ssh).is_some() {
            return None;
        }
        ssh.attempt = 0;
        ssh.retry_at = None;
        tab.status = Status::Reconnecting;
        let job = reconnect_of(id, ssh);
        self.sync();
        Some(job)
    }

    /// Whether SSH tab `id` has a reconnect try running.
    pub fn is_reconnecting(&self, id: TabId) -> bool {
        self.list.iter().any(|t| {
            t.id == id && t.status == Status::Reconnecting && matches!(&t.kind, Kind::Ssh(s) if s.retry_at.is_none())
        })
    }

    /// The running try of SSH tab `id` failed for `reason`: plans the next one or gives up. Returns the tab's label and
    /// whether it gave up; `None` when no try was running.
    pub fn ssh_reconnect_failed(&mut self, id: TabId, kind: LostKind, reason: &str, autoreconnect: bool, now: Instant) -> Option<(String, bool)> {
        if !self.is_reconnecting(id) {
            return None;
        }
        let tab = self.list.iter_mut().find(|t| t.id == id)?;
        let Kind::Ssh(ssh) = &mut tab.kind else { return None };
        ssh.attempt += 1;
        ssh.loss = Some(Loss { reason: clean_reason(reason), kind });
        tab.status = plan_retry(ssh, autoreconnect, now);
        let out = (ssh.label.clone(), tab.status == Status::Disconnected);
        self.sync();
        Some(out)
    }

    /// What the shown tab's surface says about its connection.
    pub fn active_link(&self) -> Link {
        let tab = match self.active {
            Active::Tab(id) => self.list.iter().find(|t| t.id == id),
            Active::Vault => None,
        };
        let Some(tab) = tab else { return Link { tone: Tone::Ok, notice: String::new(), can_reconnect: false } };
        let tone = tone(tab.status);
        let Kind::Ssh(ssh) = &tab.kind else { return Link { tone, notice: String::new(), can_reconnect: false } };
        let reason = ssh.loss.as_ref().map_or("", |l| l.reason.as_str());
        match tab.status {
            Status::Disconnected => Link { tone, notice: format!("Disconnected: {reason}"), can_reconnect: true },
            Status::Reconnecting => {
                Link { tone, notice: format!("{} · {reason}", reconnecting_text(ssh)), can_reconnect: ssh.retry_at.is_some() }
            }
            _ => Link { tone, notice: String::new(), can_reconnect: false },
        }
    }

    /// Marks SSH tab `id` failed; returns its label, `None` when the tab is gone.
    pub fn ssh_failed(&mut self, id: TabId) -> Option<String> {
        let tab = self.list.iter_mut().find(|t| t.id == id)?;
        let Kind::Ssh(ssh) = &tab.kind else { return None };
        let label = ssh.label.clone();
        tab.status = Status::Failed;
        self.sync();
        Some(label)
    }

    /// Records the key type `host:port` presented on the SSH tabs still connecting to it.
    pub fn set_key_type(&mut self, host: &str, port: u16, key_type: &str) {
        for tab in &mut self.list {
            if let Kind::Ssh(ssh) = &mut tab.kind
                && tab.status == Status::Connecting
                && ssh.target.port == port
                && ssh.target.host.eq_ignore_ascii_case(host)
            {
                ssh.key_type = Some(key_type.to_string());
            }
        }
    }

    /// The label of an SSH tab on `host:port`.
    pub fn ssh_label(&self, host: &str, port: u16) -> Option<String> {
        self.list.iter().find_map(|t| match &t.kind {
            Kind::Ssh(ssh) if ssh.target.port == port && ssh.target.host.eq_ignore_ascii_case(host) => Some(ssh.label.clone()),
            _ => None,
        })
    }

    /// What tab `id`'s context menu offers; `None` when the tab is gone.
    pub fn menu_of(&self, id: TabId) -> Option<TabMenu> {
        let tab = self.list.iter().find(|t| t.id == id)?;
        let (host, reconnect_blocked) = match &tab.kind {
            Kind::Local => (None, Some("local shell")),
            Kind::Ssh(ssh) => {
                let host = match &ssh.conn_key {
                    ConnKey::Host(host) => Some(host.clone()),
                    ConnKey::Adhoc { .. } => None,
                };
                (host, reconnect_blocker(tab.status, ssh))
            }
        };
        Some(TabMenu { label: tab.label(&self.shell).to_string(), local: tab.kind == Kind::Local, host, reconnect_blocked, others: self.list.len() > 1 })
    }

    /// What opening another tab like SSH tab `id` takes: its connection, target, label, badge and how it signs in.
    pub fn ssh_spec(&self, id: TabId) -> Option<(ConnKey, Target, String, Option<(String, i32)>, Signin)> {
        self.list.iter().find(|t| t.id == id).and_then(|t| match &t.kind {
            Kind::Ssh(ssh) => Some((ssh.conn_key.clone(), ssh.target.clone(), ssh.label.clone(), ssh.avatar.clone(), ssh.signin.clone())),
            Kind::Local => None,
        })
    }

    /// How many tabs other than `id` hold a session that is live or on its way, which closing them would end.
    pub fn live_others(&self, id: TabId) -> usize {
        self.list
            .iter()
            .filter(|t| t.id != id && matches!(t.status, Status::Running | Status::Connecting | Status::Reconnecting))
            .count()
    }

    /// Closes every tab but `id` and shows `id`; true when what is shown changed.
    pub fn close_others(&mut self, id: TabId) -> bool {
        if !self.list.iter().any(|t| t.id == id) {
            return false;
        }
        let before = self.active;
        let others: Vec<TabId> = self.list.iter().map(|t| t.id).filter(|&t| t != id).collect();
        for other in others {
            self.close(other);
        }
        self.activate(Active::Tab(id));
        self.active != before
    }

    /// Leases of the SSH tabs closed since the last call: `(connection, tab, generation)`.
    pub fn take_released(&mut self) -> Vec<(ConnKey, TabId, Option<u64>)> {
        std::mem::take(&mut self.released)
    }

    /// What the status strip names for the shown tab: the local shell, or `user@host:port` and the host key type.
    pub fn endpoint(&self) -> String {
        let tab = match self.active {
            Active::Tab(id) => self.list.iter().find(|t| t.id == id),
            Active::Vault => None,
        };
        match tab.map(|t| &t.kind) {
            Some(Kind::Ssh(ssh)) => {
                let t = &ssh.target;
                let address = format!("{}@{}:{}", t.user, host_for_address(&t.host), t.port);
                match &ssh.key_type {
                    Some(key_type) => format!("{address} · {key_type}"),
                    None => address,
                }
            }
            _ => format!("Local · {}", self.shell),
        }
    }

    /// Where a tab sits in the visible view, along its axis, as the view laid it out.
    pub fn set_extent(&mut self, id: TabId, start: f32, size: f32) {
        self.extents.insert(id, (start, size));
    }

    /// Left press on a tab at `pos` (along the view's axis, in the same space as the extents).
    pub fn press(&mut self, id: TabId, pos: f32) {
        let start = self.extents.get(&id).map_or(pos, |e| e.0);
        self.drag = Some(Drag { id, start: pos, grab: pos - start, moving: false });
    }

    /// The pointer moved with the button held. Past the drag threshold the pressed tab moves to where its centre now
    /// is: after every other tab whose centre lies before it. True when the order changed.
    pub fn drag_to(&mut self, pos: f32) -> bool {
        let Some(drag) = self.drag.as_mut() else { return false };
        if !drag.moving {
            if (pos - drag.start).abs() <= DRAG_START {
                return false;
            }
            drag.moving = true;
        }
        let (id, grab) = (drag.id, drag.grab);
        let size = self.extents.get(&id).map_or(0.0, |e| e.1);
        let centre = pos - grab + size / 2.0;
        let target = insertion_index(centre, self.list.iter().filter(|t| t.id != id).filter_map(|t| self.extents.get(&t.id)).map(|&(start, size)| start + size / 2.0));
        let Some(from) = self.list.iter().position(|t| t.id == id) else { return false };
        if from == target {
            return false;
        }
        let tab = self.list.remove(from);
        self.list.insert(target, tab);
        self.sync();
        true
    }

    /// The button went up. A press that never became a drag shows its tab; true when what is shown changed.
    pub fn release(&mut self) -> bool {
        match self.drag.take() {
            Some(drag) if !drag.moving => self.activate(Active::Tab(drag.id)),
            _ => false,
        }
    }

    /// Brings the model in line with the tabs. Rows are updated in place so a row being dragged keeps its pointer
    /// grab while the order changes under it.
    fn sync(&self) {
        for (i, tab) in self.list.iter().enumerate() {
            let item = self.item(i, tab);
            if i >= self.model.row_count() {
                self.model.push(item);
            } else if self.model.row_data(i).as_ref() != Some(&item) {
                self.model.set_row_data(i, item);
            }
        }
        while self.model.row_count() > self.list.len() {
            self.model.remove(self.model.row_count() - 1);
        }
        // Every change of a tab's state or of the tab list passes through here.
        let states = self.host_states();
        if *self.host_states.borrow() != states {
            *self.host_states.borrow_mut() = states;
            self.hosts_changed.set(true);
        }
    }

    fn item(&self, index: usize, tab: &Tab) -> TabItem {
        let shortcut = match (index, self.apple) {
            (0..9, true) => format!("⌘{}", index + 1),
            (0..9, false) => format!("Ctrl+{}", index + 1),
            _ => String::new(),
        };
        let (sub, (monogram, tint)) = match &tab.kind {
            Kind::Local => (format!("Local · {}", self.shell), (monogram(&self.shell).to_string(), 0)),
            Kind::Ssh(ssh) => (ssh_sub(ssh, tab.status), ssh.avatar.clone().unwrap_or_else(|| (host_monogram(&ssh.label), 0))),
        };
        let status = tone(tab.status);
        let title = tab.label(&self.shell);
        // What the program titled itself goes on the second line while the tab is up, unless it only repeats the name.
        let sub = if tab.status == Status::Running && !tab.title.is_empty() && tab.title != title { tab.title.clone() } else { sub };
        TabItem {
            id: tab.id,
            title: title.into(),
            sub: sub.into(),
            monogram: monogram.into(),
            tint,
            local: tab.kind == Kind::Local,
            running: tab.status == Status::Running,
            status,
            active: self.active == Active::Tab(tab.id),
            shortcut: shortcut.into(),
        }
    }
}

/// Whether the vertical sidebar shows; `unfolded` is the title-bar sidebar toggle. With the terminals listed in the
/// sidebar it shows until folded away. With them on top it belongs to the Vault tab: it shows only while that tab (or
/// Settings, which it opens) is selected, and a selected terminal fills the window. Asked with `unfolded` true, the
/// answer is whether the toggle has anything to fold.
pub fn sidebar_shown(position: TabsPosition, vault_selected: bool, unfolded: bool) -> bool {
    unfolded && (position == TabsPosition::Sidebar || vault_selected)
}

/// Whether a key press folds or unfolds the sidebar: Cmd+B on macOS, Ctrl+Shift+B elsewhere. Plain Ctrl+B stays the
/// shell's (tmux's default prefix, readline's cursor-left), as Ctrl+Shift+C/V leave Ctrl+C/V to it.
pub fn is_sidebar_shortcut(os: Os, text: &str, mods: i32) -> bool {
    // Ctrl+B may arrive as the control character it would type.
    let is_b = matches!(text.chars().next(), Some('b' | 'B' | '\u{2}'));
    let wanted = if os == Os::Mac { CMD } else { CTRL | SHIFT };
    is_b && mods & (CMD | CTRL | SHIFT) == wanted
}

/// Where a dragged tab lands among the others: after every one whose centre lies before the dragged tab's centre.
fn insertion_index(centre: f32, others: impl Iterator<Item = f32>) -> usize {
    others.filter(|c| *c < centre).count()
}

fn tone(status: Status) -> Tone {
    match status {
        Status::Connecting | Status::Reconnecting => Tone::Warn,
        Status::Running => Tone::Ok,
        Status::Failed | Status::Disconnected => Tone::Danger,
        Status::Exited => Tone::Neutral,
    }
}

/// How many automatic tries a loss gets before the tab gives up.
fn reconnect_tries() -> u32 {
    (0..).take_while(|n| should_retry(LostKind::Network, *n, true)).count() as u32
}

/// "Reconnecting · n/10": `n` is the try that is running or next.
fn reconnecting_text(ssh: &SshTab) -> String {
    let tries = reconnect_tries();
    format!("Reconnecting · {}/{tries}", (ssh.attempt + 1).min(tries))
}

/// Plans the next automatic try after the loss in `ssh`, or leaves the tab for the user. Never retries when automatic
/// reconnecting is off, once the tries are used up, or when retrying cannot help (sign-in, host key).
fn plan_retry(ssh: &mut SshTab, autoreconnect: bool, now: Instant) -> Status {
    let kind = ssh.loss.as_ref().map_or(LostKind::Network, |l| l.kind);
    if should_retry(kind, ssh.attempt, autoreconnect) {
        ssh.retry_at = Some(now + backoff(ssh.attempt));
        Status::Reconnecting
    } else {
        ssh.retry_at = None;
        Status::Disconnected
    }
}

/// Why the user's Reconnect cannot start on an SSH tab in `status`; `None` when the tab waits for one, for the user or
/// for the pause before its next automatic try.
fn reconnect_blocker(status: Status, ssh: &SshTab) -> Option<&'static str> {
    match status {
        Status::Disconnected => None,
        Status::Reconnecting if ssh.retry_at.is_some() => None,
        Status::Running => Some("connected"),
        Status::Connecting | Status::Reconnecting => Some("connecting"),
        Status::Failed => Some("failed"),
        Status::Exited => Some("shell ended"),
    }
}

fn reconnect_of(id: TabId, ssh: &SshTab) -> Reconnect {
    Reconnect { id, key: ssh.conn_key.clone(), target: ssh.target.clone(), signin: ssh.signin.clone() }
}

/// A server-supplied reason made safe to display.
fn clean_reason(reason: &str) -> String {
    let text: String = reason.chars().filter(|c| !c.is_control()).take(REASON_MAX).collect();
    let text = text.trim();
    if text.is_empty() { "connection closed".to_string() } else { text.to_string() }
}

/// `user@host` (with `:port` when not 22), then how long the shell has been open; while the connection is down, what
/// is being done about it.
fn ssh_sub(ssh: &SshTab, status: Status) -> String {
    match status {
        Status::Reconnecting => return reconnecting_text(ssh),
        Status::Disconnected => return "Disconnected".to_string(),
        _ => {}
    }
    let t = &ssh.target;
    let host = host_for_address(&t.host);
    let address = if t.port == 22 { format!("{}@{host}", t.user) } else { format!("{}@{host}:{}", t.user, t.port) };
    match ssh.connected_at {
        Some(since) => format!("{address} · {}", uptime(since.elapsed())),
        None => address,
    }
}

/// An IPv6 address in brackets, so that a port can follow it.
fn host_for_address(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}

/// Coarse uptime: "<1m", "12m", "3h 4m", "2d 5h".
fn uptime(d: Duration) -> String {
    let mins = d.as_secs() / 60;
    match mins {
        0 => "<1m".into(),
        1..60 => format!("{mins}m"),
        60..1440 => format!("{}h {}m", mins / 60, mins % 60),
        _ => format!("{}d {}h", mins / 1440, mins % 1440 / 60),
    }
}

/// Avatar letters for a host: the first letters of its label's first two words ("ovh-relay" gives "OR"), or the
/// first character alone when the label is one word or starts with a digit.
fn host_monogram(label: &str) -> String {
    let mut words = label.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty());
    let first = words.next().and_then(|w| w.chars().next());
    let second = words.next().and_then(|w| w.chars().next());
    match (first, second) {
        (Some(a), Some(b)) if a.is_alphabetic() && b.is_alphabetic() => a.to_uppercase().chain(b.to_uppercase()).collect(),
        (Some(a), _) => a.to_uppercase().collect(),
        _ => "?".into(),
    }
}

/// The local shell's program name, without directory or extension.
fn shell_name() -> String {
    let cmd = altor_shell_core::pty::default_shell();
    let program = if cmd.is_default_prog() { cmd.get_shell().into() } else { cmd.get_argv().first().cloned().unwrap_or_default() };
    Path::new(&program).file_stem().map(|s| s.to_string_lossy().into_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "shell".into())
}

/// Avatar letters for a local shell: PowerShell gets "PS", any other shell a prompt glyph.
fn monogram(shell: &str) -> &'static str {
    let shell = shell.to_ascii_lowercase();
    if shell.starts_with("pwsh") || shell.starts_with("powershell") { "PS" } else { ">_" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term_view::view_on_wire;
    use altor_shell_core::term::PtyEvent;

    fn titles(tabs: &Tabs) -> Vec<String> {
        tabs.model().iter().map(|r| r.title.to_string()).collect()
    }

    fn shown(tabs: &Tabs) -> Vec<bool> {
        tabs.model().iter().map(|r| r.active).collect()
    }

    /// Three tabs renamed a, b, c, laid out side by side 100 px wide each; the last one opened is shown.
    fn three() -> (Tabs, [TabId; 3]) {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let ids = ["a", "b", "c"].map(|name| {
            let id = tabs.open(view_on_wire().0);
            tabs.rename(id, name);
            id
        });
        for (i, id) in ids.iter().enumerate() {
            tabs.set_extent(*id, i as f32 * 100.0, 100.0);
        }
        (tabs, ids)
    }

    #[test]
    fn the_nth_shortcut_shows_the_nth_tab_in_the_current_order() {
        let (mut tabs, ids) = three();
        assert!(tabs.activate_nth(0));
        assert_eq!(tabs.active(), Active::Tab(ids[0]));
        assert_eq!(shown(&tabs), [true, false, false]);
        assert!(!tabs.activate_nth(5), "no ninth tab to show");
        assert_eq!(tabs.active(), Active::Tab(ids[0]));
        // Drag `c` to the front: the first shortcut now means `c`.
        tabs.press(ids[2], 250.0);
        tabs.drag_to(40.0);
        tabs.release();
        assert!(tabs.activate_nth(0));
        assert_eq!(tabs.active(), Active::Tab(ids[2]));
        let hints: Vec<String> = tabs.model().iter().map(|r| r.shortcut.to_string()).collect();
        assert_eq!(hints, ["Ctrl+1", "Ctrl+2", "Ctrl+3"]);
    }

    #[test]
    fn a_press_released_before_the_drag_threshold_is_a_click_that_shows_the_tab() {
        let (mut tabs, ids) = three();
        tabs.press(ids[0], 50.0);
        assert!(!tabs.drag_to(54.0));
        assert!(tabs.release());
        assert_eq!(tabs.active(), Active::Tab(ids[0]));
        assert_eq!(titles(&tabs), ["a", "b", "c"], "a click must not reorder");
    }

    #[test]
    fn a_dragged_tab_lands_after_every_tab_whose_centre_its_own_centre_passed() {
        let (mut tabs, ids) = three();
        tabs.activate_nth(1);
        // Grabbed 10 px into `a`: its centre is at the pointer + 40.
        tabs.press(ids[0], 10.0);
        assert!(!tabs.drag_to(60.0), "centre at 100 has not passed b's centre at 150");
        assert!(tabs.drag_to(120.0), "centre at 160 passed b's centre");
        assert_eq!(titles(&tabs), ["b", "a", "c"]);
        assert!(tabs.drag_to(300.0));
        assert_eq!(titles(&tabs), ["b", "c", "a"]);
        assert!(!tabs.release(), "a drag does not change the shown tab");
        assert_eq!(tabs.active(), Active::Tab(ids[1]));
    }

    #[test]
    fn closing_the_shown_tab_shows_its_neighbour_and_the_last_close_shows_the_vault() {
        let (mut tabs, ids) = three();
        tabs.activate_nth(1);
        assert!(tabs.close(ids[1]));
        assert_eq!(tabs.active(), Active::Tab(ids[2]), "the tab that took its place");
        assert!(tabs.close(ids[2]));
        assert_eq!(tabs.active(), Active::Tab(ids[0]), "the one before it");
        assert!(tabs.close(ids[0]));
        assert_eq!(tabs.active(), Active::Vault);
        assert_eq!(tabs.model().row_count(), 0);
        assert!(!tabs.close(ids[0]));
    }

    #[test]
    fn a_local_tab_goes_by_its_shell_and_shows_what_the_program_titled_itself_underneath_until_renamed() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let (view, _sent, tx) = view_on_wire();
        let id = tabs.open(view);
        let shell = tabs.shell.clone();
        tx.send(PtyEvent::Data(b"\x1b]0;htop\x07".to_vec())).unwrap();
        tabs.pump_all();
        assert_eq!(titles(&tabs), [shell.as_str()], "the OSC title does not rename the tab");
        assert_eq!(sub(&tabs, id), "htop");
        tabs.rename(id, "  build box \u{7}");
        assert_eq!(titles(&tabs), ["build box"]);
        tx.send(PtyEvent::Data(b"\x1b]0;vim\x07".to_vec())).unwrap();
        tabs.pump_all();
        assert_eq!(titles(&tabs), ["build box"], "a rename wins over the program's title");
        tabs.rename(id, "   ");
        assert_eq!(titles(&tabs), [shell.as_str()]);
    }

    #[test]
    fn an_ssh_tab_goes_by_its_host_label_and_shows_the_remote_title_underneath() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        assert_eq!(titles(&tabs), ["h"]);
        assert_eq!(sub(&tabs, id), "u@h", "no remote title yet: the address");
        tabs.list.iter_mut().find(|t| t.id == id).unwrap().title = "root@zorovhs: ~".into();
        tabs.sync();
        assert_eq!(titles(&tabs), ["h"], "the same name in the strip and in the sidebar");
        assert_eq!(sub(&tabs, id), "root@zorovhs: ~");
    }

    #[test]
    fn a_drag_in_the_sidebar_reorders_the_one_list_both_placements_and_ctrl_n_read() {
        // Rows 30 px tall stacked on y, the sidebar's axis.
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let ids = ["a", "b", "c"].map(|name| {
            let id = tabs.open(view_on_wire().0);
            tabs.rename(id, name);
            id
        });
        for (i, id) in ids.iter().enumerate() {
            tabs.set_extent(*id, i as f32 * 30.0, 28.0);
        }
        tabs.press(ids[0], 14.0);
        assert!(tabs.drag_to(80.0), "a's centre is now below c's");
        tabs.release();
        assert_eq!(titles(&tabs), ["b", "c", "a"]);
        let hints: Vec<(String, String)> = tabs.model().iter().map(|r| (r.title.to_string(), r.shortcut.to_string())).collect();
        assert_eq!(hints[2], ("a".to_string(), "Ctrl+3".to_string()));
        assert!(tabs.activate_nth(0));
        assert_eq!(tabs.active(), Active::Tab(ids[1]), "Ctrl+1 follows the new order");
    }

    #[test]
    fn a_tab_dragged_over_the_pinned_vault_tab_lands_first_right_after_it() {
        // The Vault tab is not one of the tabs: it sits before the strip they are laid out in, so a drag past the
        // strip's start (over the Vault tab) reads as a negative position.
        let (mut tabs, ids) = three();
        tabs.activate_nth(0);
        tabs.press(ids[2], 250.0);
        assert!(tabs.drag_to(-120.0));
        assert_eq!(titles(&tabs), ["c", "a", "b"], "first among the terminals, never before the Vault tab");
        assert!(!tabs.drag_to(-400.0), "further left changes nothing");
        assert!(!tabs.release());
        assert!(tabs.activate_nth(0));
        assert_eq!(tabs.active(), Active::Tab(ids[2]), "Ctrl+1 is the first terminal, not the Vault tab");
    }

    #[test]
    fn with_terminals_in_the_sidebar_it_shows_whatever_is_selected_until_folded_away() {
        for vault_selected in [true, false] {
            assert!(sidebar_shown(TabsPosition::Sidebar, vault_selected, true));
            assert!(!sidebar_shown(TabsPosition::Sidebar, vault_selected, false));
        }
    }

    #[test]
    fn with_terminals_on_top_the_sidebar_shows_only_on_the_vault_tab_and_a_terminal_fills_the_window() {
        assert!(sidebar_shown(TabsPosition::Top, true, true), "Vault tab selected");
        assert!(!sidebar_shown(TabsPosition::Top, true, false), "Vault tab selected, sidebar folded away");
        assert!(!sidebar_shown(TabsPosition::Top, false, true), "a terminal selected: the toggle has nothing to fold");
    }

    #[test]
    fn the_sidebar_shortcut_never_takes_a_key_the_shell_needs() {
        assert!(is_sidebar_shortcut(Os::Other, "B", CTRL | SHIFT));
        assert!(is_sidebar_shortcut(Os::Other, "\u{2}", CTRL | SHIFT), "as the control character");
        assert!(!is_sidebar_shortcut(Os::Other, "b", CTRL), "Ctrl+B is tmux's prefix");
        assert!(!is_sidebar_shortcut(Os::Other, "\u{2}", CTRL));
        assert!(!is_sidebar_shortcut(Os::Other, "B", SHIFT));
        assert!(is_sidebar_shortcut(Os::Mac, "b", CMD));
        assert!(!is_sidebar_shortcut(Os::Mac, "b", CTRL), "the physical Control key on macOS goes to the shell");
        assert!(!is_sidebar_shortcut(Os::Mac, "B", CMD | SHIFT));
    }

    #[test]
    fn a_tab_lands_after_the_centres_it_has_passed() {
        assert_eq!(insertion_index(10.0, [50.0, 150.0, 250.0].into_iter()), 0);
        assert_eq!(insertion_index(160.0, [50.0, 150.0, 250.0].into_iter()), 2);
        assert_eq!(insertion_index(900.0, [50.0, 150.0, 250.0].into_iter()), 3);
        assert_eq!(insertion_index(5.0, std::iter::empty()), 0);
    }


    fn key() -> ConnKey {
        ConnKey::Adhoc { user: "u".into(), host: "h".into(), port: 22 }
    }

    /// A running SSH tab on `key()` holding connection generation `generation`.
    fn ssh_tab(tabs: &mut Tabs, generation: u64) -> TabId {
        let id = tabs.new_ssh(key(), Target { host: "h".into(), port: 22, user: "u".into() }, "h", Signin::Password);
        let (view, _sent, _tx) = view_on_wire();
        tabs.views.insert(id, view);
        let tab = tabs.list.iter_mut().find(|t| t.id == id).unwrap();
        tab.status = Status::Running;
        let Kind::Ssh(ssh) = &mut tab.kind else { unreachable!() };
        ssh.lease_gen = Some(generation);
        id
    }

    fn status(tabs: &Tabs, id: TabId) -> Status {
        tabs.list.iter().find(|t| t.id == id).unwrap().status
    }

    fn sub(tabs: &Tabs, id: TabId) -> String {
        tabs.model().iter().find(|r| r.id == id).unwrap().sub.to_string()
    }

    #[test]
    fn the_hosts_page_hears_of_a_saved_hosts_tab_state_changes_and_nothing_else() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let target = Target { host: "h".into(), port: 22, user: "u".into() };
        let id = tabs.open_ssh(ConnKey::Host("web".into()), target, "web", None, Signin::Password);
        assert!(tabs.take_hosts_changed(), "a host got a connecting tab");
        assert!(!tabs.take_hosts_changed(), "reported once");

        tabs.rename(id, "renamed");
        tabs.open(view_on_wire().0);
        assert!(!tabs.take_hosts_changed(), "a title or a local tab says nothing about hosts");

        tabs.ssh_failed(id);
        assert!(tabs.take_hosts_changed(), "the host's tab failed");
        assert_eq!(tabs.host_states(), [("web".to_owned(), Status::Failed, 1)]);

        tabs.close(id);
        assert!(tabs.take_hosts_changed(), "the host has no tab left");
        assert!(tabs.host_states().is_empty());
    }

    #[test]
    fn a_saved_hosts_tabs_take_the_badge_of_the_system_detected_later() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let target = Target { host: "h".into(), port: 22, user: "u".into() };
        let web = tabs.open_ssh(ConnKey::Host("web".into()), target.clone(), "web", Some(("W".into(), 0)), Signin::Password);
        let other = tabs.open_ssh(ConnKey::Host("db".into()), target, "db", Some(("D".into(), 0)), Signin::Password);
        tabs.set_host_avatar(&"web".to_owned(), "U", 1);
        let badge = |id: TabId| tabs.model().iter().find(|r| r.id == id).map(|r| (r.monogram.to_string(), r.tint)).unwrap();
        assert_eq!(badge(web), ("U".to_owned(), 1));
        assert_eq!(badge(other), ("D".to_owned(), 0), "another host keeps its badge");
    }

    #[test]
    fn a_loss_report_about_a_replaced_connection_never_disconnects_the_tab() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 8);
        let now = Instant::now();
        assert_eq!(tabs.ssh_lost(&key(), 7, "late", LostKind::Network, true, now), 0);
        assert_eq!(status(&tabs, id), Status::Running);
        assert_eq!(tabs.ssh_lost(&key(), 8, "reset", LostKind::Network, true, now), 1);
        assert_eq!(status(&tabs, id), Status::Reconnecting);
    }

    #[test]
    fn every_tab_on_the_lost_connection_goes_down_and_other_hosts_stay_up() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let (a, b) = (ssh_tab(&mut tabs, 3), ssh_tab(&mut tabs, 3));
        let other = ssh_tab(&mut tabs, 4);
        let now = Instant::now();
        assert_eq!(tabs.ssh_lost(&key(), 3, "reset", LostKind::Network, false, now), 2);
        assert_eq!([status(&tabs, a), status(&tabs, b)], [Status::Disconnected; 2]);
        assert_eq!(status(&tabs, other), Status::Running, "it holds another generation");
        let elsewhere = ConnKey::Adhoc { user: "u".into(), host: "other".into(), port: 22 };
        assert_eq!(tabs.ssh_lost(&elsewhere, 3, "x", LostKind::Network, false, now), 0);
    }

    #[test]
    fn a_dropped_connection_waits_for_the_user_unless_autoreconnect_is_on_and_the_cause_is_the_network() {
        let now = Instant::now();
        for (kind, auto, expect) in [
            (LostKind::Network, true, Status::Reconnecting),
            (LostKind::Network, false, Status::Disconnected),
            (LostKind::Auth, true, Status::Disconnected),
            (LostKind::HostKey, true, Status::Disconnected),
        ] {
            let mut tabs = Tabs::new(Fonts::load(None), false);
            let id = ssh_tab(&mut tabs, 1);
            tabs.ssh_lost(&key(), 1, "gone", kind, auto, now);
            assert_eq!(status(&tabs, id), expect, "{kind:?} autoreconnect={auto}");
            assert!(tabs.take_due(now + Duration::from_secs(3600)).len() == usize::from(expect == Status::Reconnecting));
        }
    }

    #[test]
    fn retries_wait_one_two_four_seconds_and_stop_after_ten_tries() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        let mut now = Instant::now();
        tabs.ssh_lost(&key(), 1, "gone", LostKind::Network, true, now);
        assert_eq!(sub(&tabs, id), "Reconnecting · 1/10");
        let mut waits = Vec::new();
        let mut tries = 0;
        while status(&tabs, id) == Status::Reconnecting {
            let Some(Kind::Ssh(SshTab { retry_at: Some(at), .. })) = tabs.list.iter().find(|t| t.id == id).map(|t| t.kind.clone())
            else {
                panic!("a pause is planned");
            };
            waits.push((at - now).as_secs());
            assert!(tabs.take_due(at - Duration::from_millis(1)).is_empty(), "not before the pause is over");
            now = at;
            assert_eq!(tabs.take_due(now).len(), 1);
            assert!(tabs.is_reconnecting(id));
            tries += 1;
            tabs.ssh_reconnect_failed(id, LostKind::Network, "refused", true, now);
        }
        assert_eq!(tries, 10);
        assert_eq!(waits[..6], [1, 2, 4, 8, 16, 30]);
        assert_eq!(status(&tabs, id), Status::Disconnected);
        assert_eq!(sub(&tabs, id), "Disconnected");
        assert!(tabs.take_due(now + Duration::from_secs(3600)).is_empty());
    }

    #[test]
    fn a_refused_login_or_host_key_during_a_retry_ends_the_retrying() {
        for kind in [LostKind::Auth, LostKind::HostKey] {
            let mut tabs = Tabs::new(Fonts::load(None), false);
            let id = ssh_tab(&mut tabs, 1);
            let now = Instant::now();
            tabs.ssh_lost(&key(), 1, "gone", LostKind::Network, true, now);
            tabs.take_due(now + Duration::from_secs(1));
            let (_, gave_up) = tabs.ssh_reconnect_failed(id, kind, "denied", true, now).unwrap();
            assert!(gave_up, "{kind:?}");
            assert_eq!(status(&tabs, id), Status::Disconnected);
        }
    }

    #[test]
    fn a_tabs_menu_offers_reconnect_only_while_the_tab_waits_for_one() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        assert_eq!(tabs.menu_of(id).unwrap().reconnect_blocked, Some("connected"));
        tabs.ssh_lost(&key(), 1, "gone", LostKind::Network, false, Instant::now());
        assert_eq!(tabs.menu_of(id).unwrap().reconnect_blocked, None, "dropped and waiting for the user");
        let job = tabs.reconnect_now(id).unwrap();
        assert_eq!(job.id, id);
        assert_eq!(tabs.menu_of(id).unwrap().reconnect_blocked, Some("connecting"), "a try is running");
        let local = tabs.new_local();
        assert!(tabs.menu_of(local).unwrap().reconnect_blocked.is_some(), "a local shell has nothing to reconnect");
    }

    #[test]
    fn show_host_is_offered_for_a_saved_hosts_tab_only() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let target = Target { host: "h".into(), port: 22, user: "u".into() };
        let saved = tabs.open_ssh(ConnKey::Host("web".into()), target, "web", None, Signin::Password);
        let address = ssh_tab(&mut tabs, 1);
        let local = tabs.new_local();
        assert_eq!(tabs.menu_of(saved).unwrap().host.as_deref(), Some("web"));
        assert_eq!(tabs.menu_of(address).unwrap().host, None, "a quick-connect address is not a saved host");
        let menu = tabs.menu_of(local).unwrap();
        assert!(menu.local && menu.host.is_none());
    }

    #[test]
    fn close_other_tabs_keeps_only_the_chosen_tab_and_shows_it() {
        let (mut tabs, [a, b, c]) = three();
        assert!(tabs.menu_of(b).unwrap().others);
        tabs.activate(Active::Tab(c));
        assert!(tabs.close_others(b));
        assert_eq!(titles(&tabs), ["b"]);
        assert_eq!(tabs.active(), Active::Tab(b));
        assert!(!tabs.menu_of(b).unwrap().others, "nothing else left to close");
        assert!(!tabs.close_others(a), "a closed tab closes nothing");
    }

    #[test]
    fn closing_other_tabs_counts_only_sessions_that_would_be_lost() {
        let (mut tabs, [a, b, c]) = three();
        assert_eq!(tabs.live_others(a), 2, "both other shells are running");
        tabs.list.iter_mut().find(|t| t.id == c).unwrap().status = Status::Exited;
        assert_eq!(tabs.live_others(a), 1, "a shell that already exited loses nothing");
        assert_eq!(tabs.live_others(b), 1, "the chosen tab itself is never counted");
    }

    #[test]
    fn the_users_reconnect_starts_at_once_with_the_counter_back_at_zero() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        let mut now = Instant::now();
        tabs.ssh_lost(&key(), 1, "gone", LostKind::Network, true, now);
        for _ in 0..10 {
            now += Duration::from_secs(60);
            tabs.take_due(now);
            tabs.ssh_reconnect_failed(id, LostKind::Network, "refused", true, now);
        }
        assert_eq!(status(&tabs, id), Status::Disconnected);
        let job = tabs.reconnect_now(id).expect("manual reconnect is always available");
        assert_eq!((job.id, job.key), (id, key()));
        assert_eq!(sub(&tabs, id), "Reconnecting · 1/10");
        assert!(tabs.reconnect_now(id).is_none(), "a try is already running");
        // It also cuts a pause short.
        tabs.ssh_reconnect_failed(id, LostKind::Network, "refused", true, now);
        assert_eq!(status(&tabs, id), Status::Reconnecting);
        assert_eq!(sub(&tabs, id), "Reconnecting · 2/10");
        assert!(tabs.reconnect_now(id).is_some());
    }

    #[test]
    fn closing_a_tab_cancels_its_pending_reconnect() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        let now = Instant::now();
        tabs.ssh_lost(&key(), 1, "gone", LostKind::Network, true, now);
        assert!(tabs.close(id));
        assert!(tabs.take_due(now + Duration::from_secs(3600)).is_empty());
    }

    #[test]
    fn the_surface_shows_why_the_tab_is_down_and_offers_reconnect() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let id = ssh_tab(&mut tabs, 1);
        assert!(tabs.active_link().notice.is_empty());
        let now = Instant::now();
        tabs.ssh_lost(&key(), 1, "keepalive timed out\u{1b}[2J", LostKind::Network, false, now);
        let link = tabs.active_link();
        assert_eq!(link.notice, "Disconnected: keepalive timed out[2J");
        assert!(link.can_reconnect);
        assert!(matches!(link.tone, Tone::Danger));
        tabs.reconnect_now(id);
        assert!(!tabs.active_link().can_reconnect, "nothing to click while a try runs");
    }

    #[test]
    fn a_tab_whose_shell_ended_stays_open_and_shows_as_exited() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let (view, _sent, tx) = view_on_wire();
        tabs.open(view);
        let (other, _sent2, _tx2) = view_on_wire();
        tabs.open(other);
        // The first tab is in the background when its shell ends.
        tx.send(PtyEvent::Exit(Some(0))).unwrap();
        tabs.pump_all();
        let running: Vec<bool> = tabs.model().iter().map(|r| r.running).collect();
        assert_eq!(running, [false, true]);
        assert!(tabs.activate_nth(0));
        assert_eq!(tabs.model().row_count(), 2);
    }
}

//! The Port Forwarding page: the rule table and editor, starting and stopping rules in the SSH runtime, and the
//! forward state the rest of the window shows (sidebar count, Hosts badges, the terminal status strip).
//!
//! Rules run in the SSH runtime on the pool the terminal tabs use. Lock never touches them; each unlock starts the
//! auto-start rules not already running, but never one that listens beyond this machine.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use altor_shell_core::forward::{self, AutoStart, DEFAULT_BIND, ForwardSpec, ForwardStatus, ForwardUpdate};
use altor_shell_core::ssh::{Auth, Cmd, ConnKey, HostId, RuleId, Target};
use altor_shell_core::vault::{AuthMethod, Forward, ForwardKind, Host, Item, ItemData};
use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};
use tokio::sync::mpsc::UnboundedSender;

use crate::app_ctx::{AppCtx, ForwardBadge};
use crate::overlay::{self, Anchor, Item as MenuItem};
use crate::{ForwardRow, ForwardsBridge, Icons, MenuRow, Nav, Tone};

/// How often status changes from the runtime are picked up.
const TICK: Duration = Duration::from_millis(100);
/// How long a deleted rule's row folds away before the list drops it: `Theme.d-row-out`.
const ROW_LEAVE: Duration = Duration::from_millis(260);
const DEFAULT_SSH_PORT: u16 = 22;

/// Where a started rule is.
#[derive(Clone, PartialEq)]
enum RunStatus {
    /// Waiting for the SSH runtime to come up before the start can be sent.
    Waiting,
    Starting,
    Running,
    Error(String),
}

struct Run {
    host_id: HostId,
    label: String,
    spec: ForwardSpec,
    status: RunStatus,
}

impl Run {
    fn active(&self) -> bool {
        matches!(self.status, RunStatus::Waiting | RunStatus::Starting | RunStatus::Running)
    }
}

/// The rule open in the editor; `id: None` is a rule not saved yet.
struct Editor {
    id: Option<RuleId>,
    host_id: Option<HostId>,
}

/// Order of the rule list, picked from the sort menu; not kept across launches.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
enum Sort {
    #[default]
    Name,
    /// By the host the rule goes through, then name.
    Host,
    /// Rules that are running or starting first, then by name.
    Running,
}

impl Sort {
    fn label(self) -> &'static str {
        match self {
            Sort::Name => "Name",
            Sort::Host => "Host",
            Sort::Running => "Running first",
        }
    }
}

struct PageState {
    /// The list header's filter text.
    query: String,
    sort: Sort,
    /// Rules started on this device; a rule missing here is stopped.
    runs: HashMap<RuleId, Run>,
    /// Stopped rules with a reason worth showing (an auto-start that was refused).
    held: HashMap<RuleId, &'static str>,
    /// Starts not sent yet: the SSH runtime could not be reached at the time.
    waiting: Vec<Cmd>,
    /// The SSH runtime once a start has gone to it; stops go here, and a runtime never started runs nothing to stop.
    cmds: Option<UnboundedSender<Cmd>>,
    editor: Option<Editor>,
    updates_tx: Sender<ForwardUpdate>,
    updates: Receiver<ForwardUpdate>,
    /// Last badges handed to the Hosts page, so only a change notifies it.
    badges: HashMap<HostId, ForwardBadge>,
    _timer: Timer,
}

thread_local! {
    static PAGE: RefCell<Option<PageState>> = const { RefCell::new(None) };
}

/// Runs `f` on the page state; `None` before `install` or while it is borrowed.
fn with_page<R>(f: impl FnOnce(&mut PageState) -> R) -> Option<R> {
    PAGE.with(|page| page.try_borrow_mut().ok().and_then(|mut page| page.as_mut().map(f)))
}

/// The saved rules and host labels, `None` while the vault is locked or busy.
struct Saved {
    rules: Vec<(RuleId, Forward)>,
    hosts: Vec<(HostId, Host)>,
}

impl Saved {
    fn read(ctx: &AppCtx) -> Option<Saved> {
        let vault = ctx.vault.try_borrow().ok()?;
        let vault = vault.as_ref()?;
        let mut rules = Vec::new();
        let mut hosts = Vec::new();
        for item in vault.items() {
            match &item.data {
                ItemData::Forward(f) => rules.push((item.id.clone(), f.clone())),
                ItemData::Host(h) => hosts.push((item.id.clone(), h.clone())),
                _ => {}
            }
        }
        rules.sort_by_key(|(id, f)| (f.label.to_lowercase(), id.clone()));
        hosts.sort_by_key(|(id, h)| (h.label.to_lowercase(), id.clone()));
        Some(Saved { rules, hosts })
    }

    fn rule(&self, id: &str) -> Option<&Forward> {
        self.rules.iter().find(|(rid, _)| rid == id).map(|(_, f)| f)
    }

    fn host_label(&self, id: Option<&str>) -> String {
        let host = id.and_then(|id| self.hosts.iter().find(|(hid, _)| hid == id));
        host.map_or_else(String::new, |(_, h)| h.label.clone())
    }
}

fn bind_of(addr: &str) -> &str {
    if addr.trim().is_empty() { DEFAULT_BIND } else { addr.trim() }
}

fn kind_letter(kind: ForwardKind) -> &'static str {
    match kind {
        ForwardKind::Local => "L",
        ForwardKind::Remote => "R",
        ForwardKind::Dynamic => "D",
    }
}

/// The route's two ends as the table shows them: `127.0.0.1:5432` and `localhost:5432`; a SOCKS proxy has no
/// destination.
fn route_ends(f: &Forward) -> (String, String) {
    let listen = format!("{}:{}", bind_of(&f.bind_addr), f.bind_port);
    let dest = if f.kind == ForwardKind::Dynamic { String::new() } else { format!("{}:{}", f.dest_host, f.dest_port) };
    (listen, dest)
}

/// The table's status cell: text and tone.
fn status_cell(run: Option<&Run>, held: Option<&&'static str>) -> (String, Tone) {
    match run.map(|r| &r.status) {
        Some(RunStatus::Running) => ("Running".into(), Tone::Ok),
        Some(RunStatus::Starting) => ("Starting".into(), Tone::Warn),
        Some(RunStatus::Waiting) => ("Waiting for SSH".into(), Tone::Warn),
        Some(RunStatus::Error(e)) if e.ends_with("already in use") => ("Port in use".into(), Tone::Warn),
        Some(RunStatus::Error(e)) => (e.clone(), Tone::Danger),
        None => (held.map_or("Stopped", |why| *why).into(), Tone::Neutral),
    }
}

fn to_status(run: Option<&Run>) -> ForwardStatus {
    match run.map(|r| &r.status) {
        None => ForwardStatus::Stopped,
        Some(RunStatus::Waiting | RunStatus::Starting) => ForwardStatus::Starting,
        Some(RunStatus::Running) => ForwardStatus::Running,
        Some(RunStatus::Error(e)) => ForwardStatus::Error(e.clone()),
    }
}

/// Sends `cmd` to the SSH runtime, starting it when no SSH tab has yet; gives it back when the runtime cannot be
/// reached right now (the session is busy, or it could not start).
fn send(ctx: &AppCtx, cmds: &mut Option<UnboundedSender<Cmd>>, cmd: Cmd) -> Option<Cmd> {
    if cmds.is_none() {
        *cmds = ctx.ssh.try_borrow_mut().ok().and_then(|mut session| session.ensure_started().ok());
    }
    match cmds {
        Some(sender) => sender.send(cmd).err().map(|e| e.0),
        None => Some(cmd),
    }
}

pub fn install(ctx: &Rc<AppCtx>) {
    let (updates_tx, updates) = mpsc::channel();
    let timer = Timer::default();
    {
        let ctx = ctx.clone();
        timer.start(TimerMode::Repeated, TICK, move || tick(&ctx));
    }
    PAGE.with(|page| {
        *page.borrow_mut() = Some(PageState {
            query: String::new(),
            sort: Sort::default(),
            runs: HashMap::new(),
            held: HashMap::new(),
            waiting: Vec::new(),
            cmds: None,
            editor: None,
            updates_tx,
            updates,
            badges: HashMap::new(),
            _timer: timer,
        });
    });
    let Some(ui) = ctx.app.upgrade() else { return };
    let bridge = ui.global::<ForwardsBridge>();
    let on = |f: fn(&Rc<AppCtx>)| {
        let ctx = ctx.clone();
        move || f(&ctx)
    };
    bridge.on_new_rule(on(|ctx| open_editor(ctx, None)));
    bridge.on_close_editor(on(close_editor));
    bridge.on_save(on(|ctx| {
        save(ctx);
    }));
    bridge.on_start_stop(on(start_stop));
    bridge.on_delete_rule(on(|ctx| {
        let open = with_page(|page| page.editor.as_ref().and_then(|e| e.id.clone())).flatten();
        let Some(id) = open else { return };
        let Some(label) = Saved::read(ctx).and_then(|saved| saved.rule(&id).map(|f| f.label.clone())) else { return };
        confirm_delete_rule(ctx, &id, &label);
    }));
    bridge.on_select({
        let ctx = ctx.clone();
        move |id| open_editor(&ctx, Some(id.to_string()))
    });
    bridge.on_filter_edited({
        let ctx = ctx.clone();
        move |text| {
            with_page(|page| page.query = text.to_string());
            show_rows(&ctx);
        }
    });
    bridge.on_sort_menu({
        let ctx = ctx.clone();
        move |x, y| sort_menu(&ctx, x, y)
    });
    bridge.on_bind_edited({
        let ctx = ctx.clone();
        move |text| {
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<ForwardsBridge>().set_ed_exposed(!forward::is_loopback(bind_of(&text)));
            }
        }
    });
    bridge.on_pick_host({
        let ctx = ctx.clone();
        move |x, y, w, h| pick_host(&ctx, x, y, w, h)
    });
    overlay::on_context_menu("forward", {
        let ctx = ctx.clone();
        move |id, x, y| rule_menu(&ctx, id, x, y)
    });
    bridge.set_ready(true);
}

/// Vault items changed. A rule deleted (here or by sync) stops; its open editor closes.
pub fn refresh(ctx: &Rc<AppCtx>, _ids: &[String]) {
    if let Some(saved) = Saved::read(ctx) {
        let gone: Vec<RuleId> = with_page(|page| {
            let gone: Vec<RuleId> = page.runs.keys().filter(|id| saved.rule(id).is_none()).cloned().collect();
            page.held.retain(|id, _| saved.rule(id).is_some());
            if page.editor.as_ref().and_then(|e| e.id.as_deref()).is_some_and(|id| saved.rule(id).is_none()) {
                page.editor = None;
            }
            gone
        })
        .unwrap_or_default();
        for id in gone {
            stop(ctx, &id);
        }
    }
    publish(ctx);
}

/// The vault was opened (also at launch with the remembered key, and after a Lock).
pub fn on_unlocked(ctx: &Rc<AppCtx>) {
    let Some(saved) = Saved::read(ctx) else { return };
    let mut starts = Vec::new();
    with_page(|page| {
        for (id, rule) in &saved.rules {
            let status = to_status(page.runs.get(id));
            match forward::auto_start(rule.auto_start, &rule.bind_addr, &status) {
                AutoStart::Start => starts.push(id.clone()),
                AutoStart::Refuse(why) if page.runs.get(id).is_none_or(|r| !r.active()) => {
                    page.runs.remove(id);
                    page.held.insert(id.clone(), why);
                }
                AutoStart::Refuse(_) | AutoStart::Leave => {}
            }
        }
    });
    // The screenshot harness shows auto-start rules as saved without dialling their hosts.
    #[cfg(debug_assertions)]
    if crate::screenshot_harness::active() {
        starts.clear();
    }
    for id in starts {
        // Only loopback rules reach here: nothing to confirm.
        start_now(ctx, &id);
    }
    publish(ctx);
}

/// The terminal status strip's forward summary for the shown tab's connection; `None` hides it.
pub fn status_text_for(_ctx: &Rc<AppCtx>, key: &ConnKey) -> Option<String> {
    let ConnKey::Host(host) = key else { return None };
    PAGE.with(|page| {
        let page = page.try_borrow().ok()?;
        let page = page.as_ref()?;
        let run = page
            .runs
            .values()
            .filter(|r| r.status == RunStatus::Running && &r.host_id == host)
            .min_by_key(|r| (r.label.to_lowercase(), r.spec.rule.clone()))?;
        let s = &run.spec;
        let bind = bind_of(&s.bind_addr);
        Some(match s.kind {
            ForwardKind::Local => format!("L {bind}:{} → {}:{}", s.bind_port, s.dest_host, s.dest_port),
            ForwardKind::Remote => format!("R :{} → {}:{}", s.bind_port, s.dest_host, s.dest_port),
            ForwardKind::Dynamic => format!("D SOCKS5 {bind}:{}", s.bind_port),
        })
    })
}

/// Screenshot harness only: shows rule `id` running without dialling its host, so the page can show a state a real
/// start would reach. A rule with no host stays as it is.
#[cfg(debug_assertions)]
pub fn set_running_for_harness(ctx: &Rc<AppCtx>, id: &str) {
    let Some(rule) = Saved::read(ctx).and_then(|saved| saved.rule(id).cloned()) else { return };
    let Some(host_id) = rule.host_id.clone() else { return };
    let id: RuleId = id.to_owned();
    let run = Run { host_id, label: rule.label.clone(), spec: spec_of(&id, &rule), status: RunStatus::Running };
    with_page(|page| {
        page.held.remove(&id);
        page.runs.insert(id, run);
    });
    publish(ctx);
}

/// Picks up status changes from the runtime and retries starts that waited for it.
fn tick(ctx: &Rc<AppCtx>) {
    let changed = with_page(|page| {
        let mut changed = false;
        let waiting = std::mem::take(&mut page.waiting);
        for cmd in waiting {
            let rule = match &cmd {
                Cmd::StartForward { spec, .. } => spec.rule.clone(),
                _ => continue,
            };
            match send(ctx, &mut page.cmds, cmd) {
                None => {
                    if let Some(run) = page.runs.get_mut(&rule) {
                        run.status = RunStatus::Starting;
                        changed = true;
                    }
                }
                Some(cmd) => page.waiting.push(cmd),
            }
        }
        for ForwardUpdate { rule, status } in page.updates.try_iter() {
            // Only a click stops a rule, and it is shown stopped at once; a late report about it changes nothing.
            let Some(run) = page.runs.get_mut(&rule) else { continue };
            let status = match status {
                ForwardStatus::Stopped => continue,
                ForwardStatus::Starting => RunStatus::Starting,
                ForwardStatus::Running => RunStatus::Running,
                ForwardStatus::Error(e) => RunStatus::Error(e),
            };
            if run.status != status {
                run.status = status;
                changed = true;
            }
        }
        changed
    });
    if changed == Some(true) {
        publish(ctx);
    }
}

/// Puts the page, the sidebar count and the Hosts badges in line with the current state.
fn publish(ctx: &Rc<AppCtx>) {
    let saved = Saved::read(ctx);
    let Some((badges_changed, running)) = with_page(|page| {
        let mut badges: HashMap<HostId, ForwardBadge> = HashMap::new();
        for run in page.runs.values() {
            let badge = badges.entry(run.host_id.clone()).or_default();
            badge.running |= run.status == RunStatus::Running;
            badge.error |= matches!(run.status, RunStatus::Error(_));
        }
        badges.retain(|_, b| b.running || b.error);
        let changed = badges != page.badges;
        page.badges = badges;
        (changed, page.runs.values().filter(|r| r.status == RunStatus::Running).count())
    }) else {
        return;
    };
    if let Some(ui) = ctx.app.upgrade() {
        let nav = ui.global::<Nav>();
        let count = match (&saved, running) {
            (Some(saved), _) if !saved.rules.is_empty() => saved.rules.len().to_string(),
            (Some(_), _) => String::new(),
            (None, _) => nav.get_forwards_count().to_string(),
        };
        nav.set_forwards_count(count.into());
        nav.set_forwards_on(running > 0);
        let bridge = ui.global::<ForwardsBridge>();
        bridge.set_running(i32::try_from(running).unwrap_or(i32::MAX));
        if let Some(saved) = &saved {
            render_rows(&bridge, saved);
        }
        with_page(|page| {
            // With the editor closed the drawer slides out still showing its last state.
            if let Some(editor) = &page.editor {
                let active = editor.id.as_ref().and_then(|id| page.runs.get(id)).is_some_and(Run::active);
                bridge.set_ed_active(active);
            }
        });
    }
    if badges_changed {
        let badges = with_page(|page| page.badges.clone()).unwrap_or_default();
        *ctx.forward_badges.borrow_mut() = badges;
        ctx.notify_forwards_changed();
    }
}

/// Whether `rule`, going through the host named `host_label`, answers the filter: its label, host name, or the
/// `address:port` it listens on or forwards to.
fn rule_matches(rule: &Forward, host_label: &str, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let listen = format!("{}:{}", bind_of(&rule.bind_addr), rule.bind_port);
    let dest = if rule.kind == ForwardKind::Dynamic { String::new() } else { format!("{}:{}", rule.dest_host, rule.dest_port) };
    [rule.label.as_str(), host_label, &listen, &dest].iter().any(|field| field.to_lowercase().contains(&q))
}

/// The rules the filter keeps, in the order `sort` asks for; `active` says which are running or starting. `saved`
/// holds them by name, which ties keep.
fn shown_rules<'a>(saved: &'a Saved, query: &str, sort: Sort, active: &dyn Fn(&str) -> bool) -> Vec<&'a (RuleId, Forward)> {
    let host_of = |f: &Forward| saved.host_label(f.host_id.as_deref());
    let mut shown: Vec<&(RuleId, Forward)> = saved.rules.iter().filter(|(_, f)| rule_matches(f, &host_of(f), query)).collect();
    match sort {
        Sort::Name => {}
        Sort::Host => shown.sort_by_cached_key(|(_, f)| host_of(f).to_lowercase()),
        Sort::Running => shown.sort_by_key(|(id, _)| !active(id)),
    }
    shown
}

/// Typing in the title-bar search field while Port Forwarding is shown: filters the rules, and the list's own filter
/// field shows the same text.
pub fn on_search(ctx: &Rc<AppCtx>, text: &str) {
    with_page(|page| page.query = text.to_string());
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<ForwardsBridge>();
        if b.get_query() != text {
            b.set_query(text.into());
        }
    }
    show_rows(ctx);
}

/// Puts the filtered, sorted rules in the list without touching anything else.
fn show_rows(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    if let Some(saved) = Saved::read(ctx) {
        render_rows(&ui.global::<ForwardsBridge>(), &saved);
    }
}

/// Row ids of the sort button's menu.
const SORT_NAME: &str = "name";
const SORT_HOST: &str = "host";
const SORT_RUNNING: &str = "running";

fn sort_menu(ctx: &Rc<AppCtx>, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let current = with_page(|page| page.sort).unwrap_or_default();
    let items = vec![
        MenuItem::new(SORT_NAME, Sort::Name.label()).check(current == Sort::Name),
        MenuItem::new(SORT_HOST, Sort::Host.label()).check(current == Sort::Host),
        MenuItem::new(SORT_RUNNING, Sort::Running.label()).check(current == Sort::Running),
    ];
    overlay::show_item_menu(&ui, Anchor { x, y, right: true }, items, {
        let ctx = ctx.clone();
        move |id| {
            let sort = match id.as_str() {
                SORT_HOST => Sort::Host,
                SORT_RUNNING => Sort::Running,
                _ => Sort::Name,
            };
            with_page(|page| page.sort = sort);
            show_rows(&ctx);
        }
    });
}

fn render_rows(bridge: &ForwardsBridge<'_>, saved: &Saved) {
    let (rows, empty, sort): (Vec<ForwardRow>, String, Sort) = with_page(|page| {
        let active = |id: &str| page.runs.get(id).is_some_and(Run::active);
        let rows: Vec<ForwardRow> = shown_rules(saved, &page.query, page.sort, &active)
            .into_iter()
            .map(|(id, f)| {
                let run = page.runs.get(id);
                let (status, tone) = status_cell(run, page.held.get(id));
                let (listen, dest) = route_ends(f);
                ForwardRow {
                    id: id.into(),
                    kind: kind_letter(f.kind).into(),
                    label: f.label.as_str().into(),
                    listen: listen.into(),
                    dest: dest.into(),
                    exposed: !forward::is_loopback(bind_of(&f.bind_addr)),
                    auto: f.auto_start,
                    host: saved.host_label(f.host_id.as_deref()).into(),
                    status: status.into(),
                    tone,
                    busy: matches!(run.map(|r| &r.status), Some(RunStatus::Starting | RunStatus::Waiting)),
                }
            })
            .collect();
        let empty = if !rows.is_empty() {
            String::new()
        } else if saved.rules.is_empty() {
            "No forwarding rules yet. Add one with + New rule.".to_owned()
        } else {
            format!("No rule matches \"{}\".", page.query.trim())
        };
        (rows, empty, page.sort)
    })
    .unwrap_or_default();
    let total = saved.rules.len();
    bridge.set_count_text(format!("{total} {}", if total == 1 { "rule" } else { "rules" }).into());
    bridge.set_rows(ModelRc::new(VecModel::from(rows)));
    bridge.set_empty_text(empty.into());
    bridge.set_sort_label(sort.label().into());
}

// ---------------------------------------------------------------------------------------------------------------
// Starting and stopping

/// Starts the saved rule `id`. A rule listening beyond this machine asks first, every time.
fn start(ctx: &Rc<AppCtx>, id: &RuleId) {
    let Some(rule) = Saved::read(ctx).and_then(|saved| saved.rule(id).cloned()) else { return };
    let bind = bind_of(&rule.bind_addr).to_owned();
    if forward::is_loopback(&bind) {
        start_now(ctx, id);
        return;
    }
    let Some(ui) = ctx.app.upgrade() else { return };
    let title = format!("Expose {bind}:{} to the network?", rule.bind_port);
    let body = match rule.kind {
        ForwardKind::Remote => "Anyone who can reach the server on this address can connect through it to this machine.",
        _ => "Anyone on your network can connect to this port and through it to the host.",
    };
    let (ctx, id) = (ctx.clone(), id.clone());
    overlay::show_confirm(&ui, &title, body, "Start", "Cancel", true, move || start_now(&ctx, &id));
}

/// Starts the saved rule `id` without asking.
fn start_now(ctx: &Rc<AppCtx>, id: &RuleId) {
    let prepared = prepare(ctx, id);
    let (cmd, run) = match prepared {
        Ok(prepared) => prepared,
        Err(e) => {
            overlay::toast_error(&e);
            set_error(ctx, &e);
            return;
        }
    };
    with_page(|page| {
        let queued = send(ctx, &mut page.cmds, cmd);
        page.held.remove(id);
        page.waiting.retain(|c| !matches!(c, Cmd::StartForward { spec, .. } if &spec.rule == id));
        let status = if queued.is_some() { RunStatus::Waiting } else { RunStatus::Starting };
        page.runs.insert(id.clone(), Run { status, ..run });
        page.waiting.extend(queued);
    });
    publish(ctx);
}

/// The start command for rule `id` and how it shows while it runs.
fn prepare(ctx: &Rc<AppCtx>, id: &RuleId) -> Result<(Cmd, Run), String> {
    let (rule, host_id, host, auth) = {
        let vault = ctx.vault.try_borrow().map_err(|_| "Busy, try again.".to_string())?;
        let vault = vault.as_ref().ok_or("The vault is locked.")?;
        let Some(ItemData::Forward(rule)) = vault.get(id).ok().flatten().map(|i| i.data.clone()) else {
            return Err("The rule is gone.".into());
        };
        let host_id = rule.host_id.clone().ok_or_else(|| format!("{}: choose a host to forward through.", rule.label))?;
        let Some(ItemData::Host(host)) = vault.get(&host_id).ok().flatten().map(|i| i.data.clone()) else {
            return Err(format!("{}: its host is gone.", rule.label));
        };
        let auth = match host.auth {
            AuthMethod::Password => Auth::Password((!host.password.is_empty()).then(|| host.password.clone())),
            AuthMethod::KeyboardInteractive => Auth::KeyboardInteractive,
            AuthMethod::Key => {
                let key = host.key_id.as_deref().and_then(|k| vault.get(k).ok().flatten()).map(|i| i.data.clone());
                let Some(ItemData::Key(key)) = key else {
                    return Err(format!("{}: the host's key is missing from the keychain.", rule.label));
                };
                let passphrase = (!key.passphrase.is_empty()).then(|| key.passphrase.clone());
                Auth::Key { key: key.private.clone(), passphrase }
            }
        };
        (rule, host_id, host, auth)
    };
    let port = if host.port == 0 { DEFAULT_SSH_PORT } else { host.port };
    let target = Target { host: host.address.clone(), port, user: host.user.clone() };
    // The stored keys' algorithms are negotiated first, so a known host presents a key that can be compared.
    let known_key_algs = crate::known_hosts::initial_store(ctx.vault.clone())
        .map(|store| store.entries_for(&target.host, port).iter().filter_map(|e| e.algorithm.parse().ok()).collect())
        .unwrap_or_default();
    let spec = spec_of(id, &rule);
    let updates = with_page(|page| page.updates_tx.clone()).ok_or("Busy, try again.")?;
    let key = ConnKey::Host(host_id.clone());
    let run = Run { host_id, label: rule.label.clone(), spec: spec.clone(), status: RunStatus::Starting };
    Ok((Cmd::StartForward { key, target, auth, known_key_algs, spec, updates }, run))
}

fn spec_of(id: &RuleId, rule: &Forward) -> ForwardSpec {
    ForwardSpec {
        rule: id.clone(),
        kind: rule.kind,
        bind_addr: bind_of(&rule.bind_addr).to_owned(),
        bind_port: rule.bind_port,
        dest_host: rule.dest_host.clone(),
        dest_port: rule.dest_port,
    }
}

/// Stops rule `id`; shown stopped at once.
fn stop(ctx: &Rc<AppCtx>, id: &RuleId) {
    with_page(|page| {
        page.runs.remove(id);
        page.waiting.retain(|c| !matches!(c, Cmd::StartForward { spec, .. } if &spec.rule == id));
        // A runtime no start was sent to runs nothing to stop.
        if let Some(cmds) = &page.cmds {
            let _ = cmds.send(Cmd::StopForward { rule: id.clone() });
        }
    });
    publish(ctx);
}

// ---------------------------------------------------------------------------------------------------------------
// Editor

fn open_editor(ctx: &Rc<AppCtx>, id: Option<RuleId>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Some(saved) = Saved::read(ctx) else { return };
    let rule = id.as_deref().and_then(|id| saved.rule(id)).cloned();
    let id = rule.as_ref().and(id);
    let rule = rule.unwrap_or_else(|| Forward { bind_addr: DEFAULT_BIND.into(), dest_host: "localhost".into(), ..Forward::default() });
    let b = ui.global::<ForwardsBridge>();
    b.set_selected(id.clone().unwrap_or_default().into());
    b.set_ed_title(if id.is_some() && !rule.label.is_empty() { rule.label.as_str().into() } else { "New rule".into() });
    b.set_ed_label(rule.label.as_str().into());
    b.set_ed_kind(match rule.kind {
        ForwardKind::Local => 0,
        ForwardKind::Remote => 1,
        ForwardKind::Dynamic => 2,
    });
    b.set_ed_host(saved.host_label(rule.host_id.as_deref()).into());
    b.set_ed_bind_addr(rule.bind_addr.as_str().into());
    b.set_ed_bind_port(port_text(rule.bind_port).into());
    b.set_ed_dest_host(rule.dest_host.as_str().into());
    b.set_ed_dest_port(port_text(rule.dest_port).into());
    b.set_ed_auto_start(rule.auto_start);
    b.set_ed_exposed(!forward::is_loopback(bind_of(&rule.bind_addr)));
    b.set_ed_error("".into());
    b.set_editor_open(true);
    with_page(|page| page.editor = Some(Editor { id, host_id: rule.host_id.clone() }));
    publish(ctx);
}

fn close_editor(ctx: &Rc<AppCtx>) {
    with_page(|page| page.editor = None);
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<ForwardsBridge>();
        b.set_editor_open(false);
        b.set_selected("".into());
    }
}

fn port_text(port: u16) -> String {
    if port == 0 { String::new() } else { port.to_string() }
}

fn parse_port(text: &str, what: &str) -> Result<u16, String> {
    text.trim().parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("{what} must be 1-65535."))
}

/// The editor's fields as a rule, or why they do not make one.
fn read_editor(b: &ForwardsBridge<'_>, host_id: Option<HostId>) -> Result<Forward, String> {
    let kind = match b.get_ed_kind() {
        1 => ForwardKind::Remote,
        2 => ForwardKind::Dynamic,
        _ => ForwardKind::Local,
    };
    let host_id = host_id.ok_or("Choose the host to forward through.")?;
    let bind_port = parse_port(&b.get_ed_bind_port(), "The listen port")?;
    let bind_addr = bind_of(&b.get_ed_bind_addr()).to_owned();
    let (dest_host, dest_port) = if kind == ForwardKind::Dynamic {
        (b.get_ed_dest_host().trim().to_owned(), b.get_ed_dest_port().trim().parse().unwrap_or(0))
    } else {
        let host = b.get_ed_dest_host().trim().to_owned();
        if host.is_empty() {
            return Err("Enter the destination host.".into());
        }
        (host, parse_port(&b.get_ed_dest_port(), "The destination port")?)
    };
    let label = match b.get_ed_label().trim() {
        "" => format!("{} {bind_port}", kind_letter(kind)),
        label => label.to_owned(),
    };
    Ok(Forward { label, kind, host_id: Some(host_id), bind_addr, bind_port, dest_host, dest_port, auto_start: b.get_ed_auto_start() })
}

/// Saves the editor's rule; its id, or `None` when the fields are invalid or the vault refused it. A running rule
/// whose route changed restarts with the new one.
fn save(ctx: &Rc<AppCtx>) -> Option<RuleId> {
    let ui = ctx.app.upgrade()?;
    let b = ui.global::<ForwardsBridge>();
    let (id, host_id) = with_page(|page| page.editor.as_ref().map(|e| (e.id.clone(), e.host_id.clone())))??;
    let rule = match read_editor(&b, host_id) {
        Ok(rule) => rule,
        Err(e) => {
            b.set_ed_error(e.into());
            return None;
        }
    };
    let id = id.unwrap_or_else(|| Item::new(ItemData::Forward(Forward::default())).id);
    let unchanged = Saved::read(ctx).and_then(|saved| saved.rule(&id).cloned()).is_some_and(|stored| stored == rule);
    if !unchanged {
        let put = match ctx.vault.try_borrow_mut() {
            Ok(mut vault) => match vault.as_mut() {
                Some(vault) => vault.put(Item { id: id.clone(), data: ItemData::Forward(rule.clone()) }).map_err(|e| e.to_string()),
                None => Err("The vault is locked.".into()),
            },
            Err(_) => Err("Busy, try again.".into()),
        };
        if let Err(e) = put {
            b.set_ed_error(format!("Not saved: {e}").into());
            return None;
        }
    }
    b.set_ed_error("".into());
    b.set_ed_title(rule.label.as_str().into());
    b.set_selected(id.as_str().into());
    let restart = with_page(|page| {
        if let Some(editor) = page.editor.as_mut() {
            editor.id = Some(id.clone());
        }
        page.runs.get(&id).is_some_and(|run| {
            run.active() && (run.spec != spec_of(&id, &rule) || Some(&run.host_id) != rule.host_id.as_ref())
        })
    })
    .unwrap_or(false);
    if !unchanged {
        ctx.notify_items_changed(std::slice::from_ref(&id));
    }
    if restart {
        stop(ctx, &id);
        start(ctx, &id);
    }
    Some(id)
}

/// The panel's left button: stops an active rule, otherwise saves the editor and starts it.
fn start_stop(ctx: &Rc<AppCtx>) {
    let active_id = with_page(|page| {
        let id = page.editor.as_ref()?.id.clone()?;
        page.runs.get(&id).is_some_and(Run::active).then_some(id)
    })
    .flatten();
    match active_id {
        Some(id) => stop(ctx, &id),
        None => {
            if let Some(id) = save(ctx) {
                start(ctx, &id);
            }
        }
    }
}

/// Shows a start failure in the editor when it is open.
fn set_error(ctx: &Rc<AppCtx>, text: &str) {
    if let Some(ui) = ctx.app.upgrade() {
        ui.global::<ForwardsBridge>().set_ed_error(text.into());
    }
}

/// Opens the host menu under the trigger at `x, y` (window coordinates) sized `w × h`.
fn pick_host(ctx: &Rc<AppCtx>, x: f32, y: f32, w: f32, h: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Some(saved) = Saved::read(ctx) else { return };
    if saved.hosts.is_empty() {
        overlay::toast("Add a host on the Hosts page first.", None);
        return;
    }
    let current = with_page(|page| page.editor.as_ref().and_then(|e| e.host_id.clone())).flatten();
    let rows = saved
        .hosts
        .iter()
        .map(|(id, h)| MenuRow {
            id: id.as_str().into(),
            label: h.label.as_str().into(),
            hint: format!("{}@{}", h.user, h.address).into(),
            check: current.as_deref() == Some(id.as_str()),
            ..Default::default()
        })
        .collect();
    let ctx = ctx.clone();
    overlay::show_menu(&ui, Anchor { x, y: y + h, right: false }, Some(w), rows, move |host_id| {
        let label = Saved::read(&ctx).map(|saved| saved.host_label(Some(&host_id))).unwrap_or_default();
        with_page(|page| {
            if let Some(editor) = page.editor.as_mut() {
                editor.host_id = Some(host_id.clone());
            }
        });
        if let Some(ui) = ctx.app.upgrade() {
            ui.global::<ForwardsBridge>().set_ed_host(label.into());
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Context menu

/// Row ids of a rule's context menu.
const RULE_START_STOP: &str = "start-stop";
const RULE_EDIT: &str = "edit";
const RULE_DUPLICATE: &str = "duplicate";
const RULE_COPY_ADDRESS: &str = "copy-address";
const RULE_DELETE: &str = "delete";

/// Where the rule is used from this machine: the address a local or SOCKS rule listens on, or the destination a
/// remote rule hands its connections to.
fn local_address(f: &Forward) -> String {
    let (host, port) = match f.kind {
        ForwardKind::Local | ForwardKind::Dynamic => (bind_of(&f.bind_addr), f.bind_port),
        ForwardKind::Remote => (f.dest_host.trim(), f.dest_port),
    };
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// A rule's context menu, on its table row.
fn rule_menu(ctx: &Rc<AppCtx>, id: &str, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Some(rule) = Saved::read(ctx).and_then(|saved| saved.rule(id).cloned()) else { return };
    let active = with_page(|page| page.runs.get(id).is_some_and(Run::active)).unwrap_or(false);
    let icons = ui.global::<Icons>();
    let address = local_address(&rule);
    let items = vec![
        if active {
            MenuItem::new(RULE_START_STOP, "Stop forwarding").icon(icons.get_stop())
        } else {
            MenuItem::new(RULE_START_STOP, "Start forwarding").icon(icons.get_play())
        },
        MenuItem::new(RULE_EDIT, "Edit rule").icon(icons.get_edit()),
        MenuItem::new(RULE_DUPLICATE, "Duplicate").icon(icons.get_copy()),
        MenuItem::separator(),
        MenuItem::new(RULE_COPY_ADDRESS, "Copy local address").icon(icons.get_clipboard()).note(&address),
        MenuItem::separator(),
        MenuItem::new(RULE_DELETE, "Delete rule").icon(icons.get_trash()).danger(),
    ];
    let (ctx, id) = (ctx.clone(), id.to_string());
    overlay::show_context_menu(&ui, x, y, items, move |pick| match pick.as_str() {
        // Re-read the state: the rule may have started or stopped on its own while the menu was open.
        RULE_START_STOP if with_page(|page| page.runs.get(&id).is_some_and(Run::active)).unwrap_or(false) => stop(&ctx, &id),
        RULE_START_STOP => start(&ctx, &id),
        RULE_EDIT => open_editor(&ctx, Some(id.clone())),
        RULE_DUPLICATE => duplicate_rule(&ctx, &rule),
        RULE_COPY_ADDRESS => overlay::copy_text(&address, "Address copied"),
        RULE_DELETE => confirm_delete_rule(&ctx, &id, &rule.label),
        _ => {}
    });
}

/// Saves a copy of `rule` under "<label> copy" and opens it in the editor. The copy does not start on unlock: it
/// listens on the same port, so both would not run at once.
fn duplicate_rule(ctx: &Rc<AppCtx>, rule: &Forward) {
    let item = Item::new(ItemData::Forward(Forward { label: format!("{} copy", rule.label), auto_start: false, ..rule.clone() }));
    let id = item.id.clone();
    let put = match ctx.vault.try_borrow_mut() {
        Ok(mut vault) => match vault.as_mut() {
            Some(vault) => vault.put(item).map_err(|e| e.to_string()),
            None => Err("the vault is locked".to_string()),
        },
        Err(_) => Err("busy, try again".to_string()),
    };
    match put {
        Ok(()) => {
            ctx.notify_items_changed(std::slice::from_ref(&id));
            open_editor(ctx, Some(id));
        }
        Err(e) => overlay::toast_error(&format!("Could not duplicate the rule: {e}")),
    }
}

/// Asks, then deletes rule `id`; a running rule stops and an editor open on it closes.
fn confirm_delete_rule(ctx: &Rc<AppCtx>, id: &str, label: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let (ctx, id) = (ctx.clone(), id.to_string());
    let title = format!("Delete \u{201c}{label}\u{201d}?");
    let body = "The rule is removed from the vault on every device. If it is running here, it stops.";
    overlay::show_confirm(&ui, &title, body, "Delete rule", "Cancel", true, move || {
        let result = match ctx.vault.try_borrow_mut() {
            Ok(mut vault) => match vault.as_mut() {
                Some(vault) => vault.delete(&id).map_err(|e| e.to_string()),
                None => Err("the vault is locked".to_string()),
            },
            Err(_) => Err("busy, try again".to_string()),
        };
        match result {
            Ok(()) => {
                if with_page(|page| page.editor.as_ref().and_then(|e| e.id.as_deref()) == Some(id.as_str())).unwrap_or(false) {
                    close_editor(&ctx);
                }
                // The row folds away first; then every page reads the vault without the rule (a running one stops).
                if let Some(ui) = ctx.app.upgrade() {
                    ui.global::<ForwardsBridge>().set_leaving(id.as_str().into());
                }
                let (ctx, id) = (ctx.clone(), id.clone());
                Timer::single_shot(ROW_LEAVE, move || {
                    if let Some(ui) = ctx.app.upgrade() {
                        ui.global::<ForwardsBridge>().set_leaving("".into());
                    }
                    ctx.notify_items_changed(std::slice::from_ref(&id));
                });
            }
            Err(e) => overlay::toast_error(&format!("Could not delete the rule: {e}")),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: ForwardKind, bind_addr: &str, bind_port: u16, dest_host: &str, dest_port: u16) -> Forward {
        Forward { kind, bind_addr: bind_addr.into(), bind_port, dest_host: dest_host.into(), dest_port, ..Forward::default() }
    }

    fn saved() -> Saved {
        let named = |label: &str, host: &str, kind, bind: &str, port, dest: &str, dest_port| {
            (label.to_lowercase(), Forward { label: label.into(), host_id: Some(host.into()), ..rule(kind, bind, port, dest, dest_port) })
        };
        let hosts = vec![("h1".to_owned(), Host { label: "Zulu".into(), ..Host::default() }), ("h2".to_owned(), Host { label: "alpha".into(), ..Host::default() })];
        let rules = vec![
            named("db tunnel", "h1", ForwardKind::Local, "127.0.0.1", 5433, "localhost", 5432),
            named("proxy", "h2", ForwardKind::Dynamic, "127.0.0.1", 1080, "", 0),
            named("web", "h1", ForwardKind::Remote, "0.0.0.0", 8080, "10.0.0.7", 3000),
        ];
        Saved { rules, hosts }
    }

    fn listed(saved: &Saved, query: &str, sort: Sort, running: &[&str]) -> Vec<String> {
        shown_rules(saved, query, sort, &|id| running.contains(&id)).into_iter().map(|(_, f)| f.label.clone()).collect()
    }

    #[test]
    fn filter_finds_a_rule_by_label_host_or_the_address_it_listens_on_or_forwards_to() {
        let saved = saved();
        assert_eq!(listed(&saved, "TUNNEL", Sort::Name, &[]), ["db tunnel"], "label, any case");
        assert_eq!(listed(&saved, "alpha", Sort::Name, &[]), ["proxy"], "host name");
        assert_eq!(listed(&saved, "0.0.0.0:8080", Sort::Name, &[]), ["web"], "listen address and port");
        assert_eq!(listed(&saved, "localhost:5432", Sort::Name, &[]), ["db tunnel"], "destination address and port");
        assert_eq!(listed(&saved, "127.0.0.1", Sort::Name, &[]), ["db tunnel", "proxy"]);
        assert_eq!(listed(&saved, "", Sort::Name, &[]), ["db tunnel", "proxy", "web"], "no filter lists every rule");
        assert!(listed(&saved, ":0", Sort::Name, &[]).is_empty(), "a SOCKS rule has no destination to match");
    }

    #[test]
    fn sort_orders_by_host_or_puts_running_rules_first_and_ties_stay_in_name_order() {
        let saved = saved();
        assert_eq!(listed(&saved, "", Sort::Host, &[]), ["proxy", "db tunnel", "web"], "alpha, then Zulu's two by name");
        assert_eq!(listed(&saved, "", Sort::Running, &["web", "proxy"]), ["proxy", "web", "db tunnel"]);
        assert_eq!(listed(&saved, "tunnel", Sort::Running, &["web"]), ["db tunnel"], "the filter applies before the order");
    }

    #[test]
    fn the_copied_local_address_is_where_this_machine_reaches_the_rule() {
        assert_eq!(local_address(&rule(ForwardKind::Local, "127.0.0.1", 5433, "localhost", 5432)), "127.0.0.1:5433");
        assert_eq!(local_address(&rule(ForwardKind::Dynamic, "", 1080, "", 0)), format!("{DEFAULT_BIND}:1080"), "an empty bind address listens on the default");
        assert_eq!(local_address(&rule(ForwardKind::Remote, "0.0.0.0", 8080, "127.0.0.1", 3000)), "127.0.0.1:3000", "a remote rule lands on its destination here");
        assert_eq!(local_address(&rule(ForwardKind::Local, "::1", 8022, "db", 22)), "[::1]:8022");
    }

    #[test]
    fn the_table_shows_where_a_rule_listens_and_where_it_forwards_and_a_socks_proxy_has_no_destination() {
        assert_eq!(route_ends(&rule(ForwardKind::Local, "127.0.0.1", 5432, "localhost", 5432)), ("127.0.0.1:5432".to_owned(), "localhost:5432".to_owned()));
        assert_eq!(route_ends(&rule(ForwardKind::Remote, "0.0.0.0", 8080, "localhost", 3000)), ("0.0.0.0:8080".to_owned(), "localhost:3000".to_owned()));
        assert_eq!(route_ends(&rule(ForwardKind::Dynamic, "", 1080, "", 0)), (format!("{DEFAULT_BIND}:1080"), String::new()), "an empty bind address listens on the default");
    }
}

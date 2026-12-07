//! The Hosts page and the sidebar Groups list: list, search, editor and connect, over the hosts and groups kept in
//! the open vault. The hooks below are called by `main`, `ssh_session` and `app_ctx`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::ssh::{ConnKey, HostId, OsId, Target, parse_quick_connect};
use altor_shell_core::vault::{AuthMethod, Group, Host, Item, ItemData, VaultError};
use slint::{ComponentHandle, Model, ModelRc, Timer, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::keychain;
use crate::overlay::{self, Anchor, Item as MenuItem};
use crate::ssh_session::{self, ConnectSpec, HostAuth};
use crate::tabs::Status;
use crate::{GroupChoice, HostCard, HostSection, HostsBridge, Icons, MenuRow, Nav, Page, SideRow, StatItem, Tone};

/// How long a rebuild skipped because the vault or the tabs were busy waits before trying again.
const RETRY: Duration = Duration::from_millis(500);
/// Group icon tints cycle through this many colours.
const GROUP_TINTS: usize = 4;
const DEFAULT_PORT: u16 = 22;
/// Menu row id for "no group".
const NO_GROUP: &str = "-";

// ---------------------------------------------------------------------------------------------
// Plain data and the rules over it

struct GroupRec {
    id: String,
    name: String,
    parent: Option<String>,
}

struct HostRec {
    id: String,
    label: String,
    address: String,
    port: u16,
    user: String,
    group: Option<String>,
    os: String,
}

/// Avatar tints, as the integers the `.slint` side maps to theme colours.
const TINT_SLATE: i32 = 0;
const TINT_ORANGE: i32 = 1;
const TINT_PINK: i32 = 2;

/// Avatar letter and tint for a host: its operating system's monogram, or the label's first letter when the system
/// is not known yet or has no monogram of its own.
fn avatar(os: &str, label: &str) -> (String, i32) {
    let known = match os.to_ascii_lowercase().as_str() {
        "ubuntu" => Some(("U", TINT_ORANGE)),
        "debian" => Some(("D", TINT_PINK)),
        "alpine" => Some(("A", TINT_SLATE)),
        "centos" => Some(("C", TINT_SLATE)),
        "fedora" => Some(("F", TINT_SLATE)),
        "arch" => Some(("A", TINT_SLATE)),
        "rhel" => Some(("R", TINT_SLATE)),
        "macos" => Some(("M", TINT_SLATE)),
        "linux" => Some(("L", TINT_SLATE)),
        _ => None,
    };
    match known {
        Some((letter, tint)) => (letter.to_string(), tint),
        None => (label.chars().find(|c| c.is_alphanumeric()).map_or_else(|| "?".to_string(), |c| c.to_uppercase().collect()), TINT_SLATE),
    }
}

/// What is stored in `Host.os` for a detected system; empty when nothing usable was detected.
fn os_key(os: &OsId) -> String {
    match os {
        OsId::Ubuntu => "ubuntu".into(),
        OsId::Debian => "debian".into(),
        OsId::Alpine => "alpine".into(),
        OsId::Centos => "centos".into(),
        OsId::Fedora => "fedora".into(),
        OsId::Arch => "arch".into(),
        OsId::Rhel => "rhel".into(),
        OsId::Macos => "macos".into(),
        OsId::Linux => "linux".into(),
        OsId::Other(id) => id.clone(),
        OsId::Unknown => String::new(),
    }
}

/// `user@host[:port]`, without the port when it is the default.
fn address_line(h: &HostRec) -> String {
    let port = if h.port == DEFAULT_PORT { String::new() } else { format!(":{}", h.port) };
    if h.user.is_empty() { format!("{}{port}", h.address) } else { format!("{}@{}{port}", h.user, h.address) }
}

/// The command that opens the same session from a shell.
fn ssh_command(user: &str, address: &str, port: u16) -> String {
    let target = if user.is_empty() { address.to_string() } else { format!("{user}@{address}") };
    if port == DEFAULT_PORT { format!("ssh {target}") } else { format!("ssh -p {port} {target}") }
}

/// The parts of an SSH target pasted as one string.
#[derive(Debug, PartialEq)]
struct TargetParts {
    user: Option<String>,
    host: String,
    port: u16,
}

/// Splits a pasted `[user@]host[:port]` (IPv6 in brackets when a port follows) into its parts, the port defaulting
/// to 22. `None` when the text is not a target, or is a bare host with nothing to split out: it then stays in the
/// part it was pasted into.
fn split_target(text: &str) -> Option<TargetParts> {
    let text = text.trim();
    let (user, rest) = match text.rsplit_once('@') {
        Some((user, rest)) => (Some(user).filter(|u| !u.is_empty()), rest),
        None => (None, text),
    };
    let has_port = match rest.strip_prefix('[') {
        Some(inner) => inner.contains("]:"),
        None => rest.matches(':').count() == 1,
    };
    if !text.contains('@') && !has_port {
        return None;
    }
    // Host and port follow quick connect's rules; it needs a user, so one stands in when the text has none.
    let parsed = parse_quick_connect(&format!("{}@{rest}", user.unwrap_or("-"))).ok()?;
    Some(TargetParts { user: user.map(str::to_string), host: parsed.host, port: parsed.port })
}

/// How the editor names a stored system id; empty while none was detected.
fn os_name(os: &str) -> String {
    match os.to_ascii_lowercase().as_str() {
        "ubuntu" => "Ubuntu".into(),
        "debian" => "Debian".into(),
        "alpine" => "Alpine".into(),
        "centos" => "CentOS".into(),
        "fedora" => "Fedora".into(),
        "arch" => "Arch Linux".into(),
        "rhel" => "RHEL".into(),
        "macos" => "macOS".into(),
        "linux" => "Linux".into(),
        // Any other os-release id, as detected.
        _ => os.to_string(),
    }
}

/// The editor header's sub-line after the status: the system and the open sessions, each left out when unknown or
/// none.
fn editor_detail(os: &str, sessions: usize) -> String {
    let mut parts = Vec::new();
    let name = os_name(os);
    if !name.is_empty() {
        parts.push(name);
    }
    if sessions > 0 {
        parts.push(format!("{sessions} session{}", if sessions == 1 { "" } else { "s" }));
    }
    parts.join(" · ")
}

/// A host's tab state as the editor header words it.
fn editor_status(status: Option<Status>) -> (Tone, &'static str) {
    match status {
        Some(Status::Running) => (Tone::Ok, "Connected"),
        Some(Status::Exited) | None => (Tone::Neutral, "Not connected"),
        other => status_look(other),
    }
}

/// Case-insensitive match of a search text against label, address and user; an empty text matches everything.
fn matches(h: &HostRec, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty() || [&h.label, &h.address, &h.user].iter().any(|f| f.to_lowercase().contains(&q))
}

/// Groups as a tree: children of each parent sorted by name. A group whose parent does not exist (or that sits in a
/// loop of synced data) is listed at the top level so it never disappears.
struct Tree {
    children: HashMap<Option<usize>, Vec<usize>>,
    roots: Vec<usize>,
}

fn build_tree(groups: &[GroupRec]) -> Tree {
    let index: HashMap<&str, usize> = groups.iter().enumerate().map(|(i, g)| (g.id.as_str(), i)).collect();
    let mut children: HashMap<Option<usize>, Vec<usize>> = HashMap::new();
    for (i, g) in groups.iter().enumerate() {
        let parent = g.parent.as_deref().and_then(|p| index.get(p).copied()).filter(|&p| p != i);
        children.entry(parent).or_default().push(i);
    }
    for list in children.values_mut() {
        list.sort_by_key(|&i| (groups[i].name.to_lowercase(), groups[i].id.clone()));
    }
    let roots = children.get(&None).cloned().unwrap_or_default();
    let mut tree = Tree { children, roots };
    // Groups only reachable through a loop are not under any root: promote the first of each loop.
    let mut seen = HashSet::new();
    tree.walk(&mut |_, i| {
        seen.insert(i);
        true
    });
    for i in 0..groups.len() {
        if !seen.contains(&i) {
            tree.roots.push(i);
            tree.walk_from(i, 0, &mut HashSet::new(), &mut |_, j| {
                seen.insert(j);
                true
            });
        }
    }
    tree
}

impl Tree {
    /// Visits every group depth first with its depth; `visit` returns false to skip the group's subgroups.
    fn walk(&self, visit: &mut dyn FnMut(usize, usize) -> bool) {
        let mut seen = HashSet::new();
        for &root in &self.roots {
            self.walk_from(root, 0, &mut seen, visit);
        }
    }

    fn walk_from(&self, i: usize, depth: usize, seen: &mut HashSet<usize>, visit: &mut dyn FnMut(usize, usize) -> bool) {
        if !seen.insert(i) {
            return;
        }
        if visit(depth, i)
            && let Some(kids) = self.children.get(&Some(i))
        {
            for &kid in kids {
                self.walk_from(kid, depth + 1, seen, visit);
            }
        }
    }

    /// `(depth, index)` of every group in display order.
    fn order(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        self.walk(&mut |depth, i| {
            out.push((depth, i));
            true
        });
        out
    }

    /// The group and everything below it.
    fn subtree(&self, i: usize) -> HashSet<usize> {
        let mut out = HashSet::new();
        self.walk_from(i, 0, &mut HashSet::new(), &mut |_, j| {
            out.insert(j);
            true
        });
        out
    }
}

/// Groups a group may be moved under: everything except itself and its own subgroups.
fn parent_candidates(groups: &[GroupRec], id: &str) -> Vec<(usize, usize)> {
    let tree = build_tree(groups);
    let banned = groups.iter().position(|g| g.id == id).map(|i| tree.subtree(i)).unwrap_or_default();
    tree.order().into_iter().filter(|(_, i)| !banned.contains(i)).collect()
}

/// Fold state of each group listed in tree order (depth, index), `open` telling whether a group itself is unfolded:
/// whether its sidebar bucket is folded away (it sits inside a folded group), and whether its hosts are (that, or the
/// group itself is folded). Folded rows stay in the list so the fold can animate.
fn fold_states(order: &[(usize, usize)], open: impl Fn(usize) -> bool) -> Vec<(bool, bool)> {
    let mut folded_at: Option<usize> = None;
    order
        .iter()
        .map(|&(depth, i)| {
            if folded_at.is_some_and(|d| depth <= d) {
                folded_at = None;
            }
            let inside_folded = folded_at.is_some();
            if !inside_folded && !open(i) {
                folded_at = Some(depth);
            }
            (inside_folded, inside_folded || !open(i))
        })
        .collect()
}

/// Puts `rows` on screen through `set`, or, when `current` already lists the same items in the same order, writes the
/// changed rows into it: the rows on screen are kept, so a fold animates instead of the list being redrawn.
fn update_rows<T: Clone + PartialEq + 'static>(current: ModelRc<T>, rows: Vec<T>, same: impl Fn(&T, &T) -> bool, set: impl FnOnce(ModelRc<T>)) {
    if let Some(model) = current.as_any().downcast_ref::<VecModel<T>>() {
        if model.row_count() == rows.len() && rows.iter().enumerate().all(|(k, r)| model.row_data(k).is_some_and(|old| same(&old, r))) {
            for (k, r) in rows.into_iter().enumerate() {
                if model.row_data(k).as_ref() != Some(&r) {
                    model.set_row_data(k, r);
                }
            }
            return;
        }
    }
    set(ModelRc::new(VecModel::from(rows)));
}

/// "Parent / Child" path of a group, for section titles.
fn group_path(groups: &[GroupRec], i: usize) -> String {
    let index: HashMap<&str, usize> = groups.iter().enumerate().map(|(k, g)| (g.id.as_str(), k)).collect();
    let mut names = vec![groups[i].name.as_str()];
    let mut cursor = groups[i].parent.as_deref().and_then(|p| index.get(p).copied());
    while let Some(c) = cursor {
        if names.len() > groups.len() {
            break;
        }
        names.push(groups[c].name.as_str());
        cursor = groups[c].parent.as_deref().and_then(|p| index.get(p).copied());
    }
    names.reverse();
    names.join(" / ")
}

/// A host's tab state as the lists show it: tone and, for states worth reading, a short text.
fn status_look(status: Option<Status>) -> (Tone, &'static str) {
    match status {
        Some(Status::Running) => (Tone::Ok, ""),
        Some(Status::Connecting) => (Tone::Warn, "Connecting"),
        Some(Status::Reconnecting) => (Tone::Warn, "Reconnecting"),
        Some(Status::Failed) => (Tone::Danger, "Connection failed"),
        Some(Status::Disconnected) => (Tone::Danger, "Disconnected"),
        Some(Status::Exited) | None => (Tone::Neutral, ""),
    }
}

fn needs_attention(status: Option<Status>) -> bool {
    matches!(status, Some(Status::Failed | Status::Disconnected | Status::Reconnecting))
}

/// Hosts of `group` (None: those without a known group) that pass the search, by label.
fn hosts_in<'a>(hosts: &'a [HostRec], known: &HashSet<&str>, group: Option<&str>, query: &str) -> Vec<&'a HostRec> {
    let mut out: Vec<&HostRec> = hosts
        .iter()
        .filter(|h| match (&h.group, group) {
            (Some(g), Some(want)) => g == want,
            (Some(g), None) => !known.contains(g.as_str()),
            (None, None) => true,
            (None, Some(_)) => false,
        })
        .filter(|h| matches(h, query))
        .collect();
    out.sort_by_key(|h| (h.label.to_lowercase(), h.id.clone()));
    out
}

// ---------------------------------------------------------------------------------------------
// State

#[derive(Default)]
struct GroupDialog {
    /// The group being edited; `None` for a new one.
    id: Option<String>,
    parent: Option<String>,
}

#[derive(Default)]
struct State {
    search: String,
    /// The host open in the editor; `None` for a new host.
    selected: Option<String>,
    /// Group chosen in the editor.
    editor_group: Option<String>,
    /// Key chosen in the editor.
    editor_key: Option<String>,
    group_dialog: GroupDialog,
    collapsed: HashSet<String>,
    /// Tab states the lists were last built from.
    live: Vec<(String, Status, usize)>,
    /// A rebuild was skipped because the vault or the tabs were busy.
    dirty: bool,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// The vault's groups and hosts; `Ok(None)` while locked, `Err` while the vault is borrowed.
fn read_vault(ctx: &AppCtx) -> Result<Option<(Vec<GroupRec>, Vec<HostRec>)>, ()> {
    let guard = ctx.vault.try_borrow().map_err(|_| ())?;
    let Some(vault) = guard.as_ref() else { return Ok(None) };
    let (mut groups, mut hosts) = (Vec::new(), Vec::new());
    for item in vault.items() {
        match &item.data {
            ItemData::Group(g) => groups.push(GroupRec { id: item.id.clone(), name: g.name.clone(), parent: g.parent_id.clone() }),
            ItemData::Host(h) => hosts.push(HostRec {
                id: item.id.clone(),
                label: h.label.clone(),
                address: h.address.clone(),
                port: h.port,
                user: h.user.clone(),
                group: h.group_id.clone(),
                os: h.os.clone(),
            }),
            _ => {}
        }
    }
    Ok(Some((groups, hosts)))
}

/// Tab state and open-tab count of every saved host that has a tab; `None` while the tabs are busy.
fn read_live(ctx: &AppCtx) -> Option<Vec<(String, Status, usize)>> {
    Some(ctx.tabs.try_borrow().ok()?.host_states())
}

// ---------------------------------------------------------------------------------------------
// Lists

fn rebuild(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let vault = read_vault(ctx);
    let live = read_live(ctx);
    let (Ok(vault), Some(live)) = (vault, live) else {
        // One retry pending at a time; a rebuild that succeeds meanwhile makes it a no-op.
        if !with_state(|s| std::mem::replace(&mut s.dirty, true)) {
            let ctx = ctx.clone();
            Timer::single_shot(RETRY, move || {
                if with_state(|s| s.dirty) {
                    rebuild(&ctx);
                }
            });
        }
        return;
    };
    let bridge = ui.global::<HostsBridge>();
    let nav = ui.global::<Nav>();
    let Some((groups, hosts)) = vault else {
        bridge.set_sections(ModelRc::default());
        bridge.set_side_rows(ModelRc::default());
        bridge.set_stats(ModelRc::default());
        bridge.set_connected("".into());
        bridge.set_empty_text("".into());
        bridge.set_side_summary("".into());
        nav.set_hosts_count("".into());
        with_state(|s| s.dirty = false);
        return;
    };

    let (query, selected, collapsed, editor_group) =
        with_state(|s| (s.search.trim().to_string(), s.selected.clone(), s.collapsed.clone(), s.editor_group.clone()));
    let filtering = !query.is_empty();
    let editor_open = bridge.get_ed_open();
    let status: HashMap<&str, Status> = live.iter().map(|(id, st, _)| (id.as_str(), *st)).collect();
    let tab_count: HashMap<&str, usize> = live.iter().map(|(id, _, n)| (id.as_str(), *n)).collect();
    let badges = ctx.forward_badges.borrow().clone();

    let tree = build_tree(&groups);
    let order = tree.order();
    let known: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    let tint_of: HashMap<usize, usize> = order.iter().enumerate().map(|(pos, &(_, i))| (i, pos % GROUP_TINTS)).collect();

    // Editor header and group icon, which follow the host's tabs and the group list.
    if editor_open {
        if let Some(h) = selected.as_deref().and_then(|id| hosts.iter().find(|h| h.id == id)) {
            let (monogram, tint) = avatar(&h.os, &h.label);
            let (tone, text) = editor_status(status.get(h.id.as_str()).copied());
            bridge.set_ed_monogram(monogram.into());
            bridge.set_ed_tint(tint);
            bridge.set_ed_status(tone);
            bridge.set_ed_status_text(text.into());
            bridge.set_ed_detail(editor_detail(&h.os, tab_count.get(h.id.as_str()).copied().unwrap_or(0)).into());
        }
        let group_tint = editor_group.as_deref().and_then(|g| groups.iter().position(|x| x.id == g)).map_or(-1, |i| tint_of[&i] as i32);
        bridge.set_ed_group_tint(group_tint);
    }

    let card = |h: &HostRec| {
        let (monogram, tint) = avatar(&h.os, &h.label);
        let (tone, text) = status_look(status.get(h.id.as_str()).copied());
        HostCard {
            id: h.id.as_str().into(),
            name: h.label.as_str().into(),
            sub: address_line(h).into(),
            status_text: text.into(),
            monogram: monogram.into(),
            tint,
            status: tone,
            selected: editor_open && selected.as_deref() == Some(h.id.as_str()),
        }
    };

    // Page sections: tree order, then the hosts without a group.
    let mut sections = Vec::new();
    for &(_, i) in &order {
        let members = hosts_in(&hosts, &known, Some(&groups[i].id), &query);
        if filtering && members.is_empty() {
            continue;
        }
        sections.push(HostSection {
            id: groups[i].id.as_str().into(),
            name: group_path(&groups, i).into(),
            count: members.len().to_string().into(),
            tint: tint_of[&i] as i32,
            folded: !filtering && collapsed.contains(&groups[i].id),
            cards: ModelRc::new(VecModel::from(members.iter().map(|h| card(h)).collect::<Vec<_>>())),
        });
    }
    let loose = hosts_in(&hosts, &known, None, &query);
    if !loose.is_empty() {
        sections.push(HostSection {
            id: "".into(),
            name: "Ungrouped".into(),
            count: loose.len().to_string().into(),
            tint: 0,
            folded: !filtering && collapsed.contains(""),
            cards: ModelRc::new(VecModel::from(loose.iter().map(|h| card(h)).collect::<Vec<_>>())),
        });
    }
    let shown = sections.iter().map(|s| s.cards.row_count()).sum::<usize>();
    update_rows(bridge.get_sections(), sections, |a, b| a.id == b.id, |m| bridge.set_sections(m));
    bridge.set_empty_text(
        if hosts.is_empty() {
            "No hosts yet. Add one with New host.".to_string()
        } else if shown == 0 {
            format!("No host matches \"{query}\".")
        } else {
            String::new()
        }
        .into(),
    );

    // Stats.
    let connected = status.values().filter(|s| **s == Status::Running).count();
    let open_sessions: usize = tab_count.values().sum();
    let forwards_running = badges.values().filter(|b| b.running).count();
    let attention = hosts.iter().filter(|h| needs_attention(status.get(h.id.as_str()).copied()) || badges.get(&h.id).is_some_and(|b| b.error)).count();
    let stat = |label: &str, value: usize, tone: Tone| StatItem { label: label.into(), value: value.to_string().into(), tone };
    bridge.set_stats(ModelRc::new(VecModel::from(vec![
        stat("Hosts", hosts.len(), Tone::Neutral),
        stat("Open sessions", open_sessions, Tone::Accent),
        stat("Forwards running", forwards_running, Tone::Ok),
        stat("Needs attention", attention, Tone::Warn),
    ])));
    bridge.set_connected(if connected > 0 { format!("{connected} connected") } else { String::new() }.into());

    // Sidebar.
    let mut rows: Vec<SideRow> = Vec::new();
    let host_row = |h: &HostRec, depth: usize, folded: bool| {
        let (monogram, avatar_tint) = avatar(&h.os, &h.label);
        let (tone, text) = status_look(status.get(h.id.as_str()).copied());
        SideRow {
            kind: 1,
            id: h.id.as_str().into(),
            depth: depth as i32,
            name: h.label.as_str().into(),
            count: "".into(),
            tint: 0,
            open: true,
            avatar: avatar_tint,
            sub: address_line(h).into(),
            status_text: text.into(),
            monogram: monogram.into(),
            status: tone,
            // A host row is a directory entry: open terminals are listed in one place only (tab strip or Terminals).
            meta: "".into(),
            forward: badges.get(&h.id).is_some_and(|b| b.running),
            active: false,
            folded,
        }
    };
    let bucket = |id: &str, name: &str, depth: usize, count: usize, tint: usize, open: bool, folded: bool| SideRow {
        kind: 0,
        id: id.into(),
        depth: depth as i32,
        name: name.into(),
        count: count.to_string().into(),
        tint: tint as i32,
        open,
        avatar: 0,
        sub: "".into(),
        status_text: "".into(),
        monogram: "".into(),
        status: Tone::Neutral,
        meta: "".into(),
        forward: false,
        active: false,
        folded,
    };
    // Hosts under a group, counting subgroups when the search is on so a group with matches below it stays visible.
    let below = |i: usize| -> usize { tree.subtree(i).iter().map(|&j| hosts_in(&hosts, &known, Some(&groups[j].id), &query).len()).sum() };
    let open = |i: usize| filtering || !collapsed.contains(&groups[i].id);
    let folds = fold_states(&order, open);
    for (&(depth, i), &(bucket_folded, hosts_folded)) in order.iter().zip(&folds) {
        let members = hosts_in(&hosts, &known, Some(&groups[i].id), &query);
        if filtering && below(i) == 0 {
            continue;
        }
        rows.push(bucket(&groups[i].id, &groups[i].name, depth, members.len(), tint_of[&i], open(i), bucket_folded));
        rows.extend(members.iter().map(|h| host_row(h, depth, hosts_folded)));
    }
    if !loose.is_empty() {
        let open = filtering || !collapsed.contains("");
        rows.push(bucket("", "Ungrouped", 0, loose.len(), 0, open, false));
        rows.extend(loose.iter().map(|h| host_row(h, 0, !open)));
    }
    update_rows(bridge.get_side_rows(), rows, |a, b| a.kind == b.kind && a.id == b.id, |m| bridge.set_side_rows(m));
    bridge.set_side_summary(format!("{} · {} hosts", groups.len(), hosts.len()).into());
    nav.set_hosts_count(hosts.len().to_string().into());

    with_state(|s| {
        s.live = live;
        s.dirty = false;
    });
}

/// A saved host's tab changed state, or a tab on one opened or closed: the lists follow when it differs from what
/// they were built from.
pub fn on_tabs_changed(ctx: &Rc<AppCtx>) {
    let Some(live) = read_live(ctx) else { return };
    if with_state(|s| s.dirty || s.live != live) {
        rebuild(ctx);
    }
}

// ---------------------------------------------------------------------------------------------
// Editor

/// The Hosts page in front: the vault area of the window, on the Hosts page.
fn reveal(ctx: &Rc<AppCtx>) {
    ctx.set_page(Page::Hosts);
    if let Some(ui) = ctx.app.upgrade() {
        ui.invoke_show_vault();
    }
}

fn group_name(ctx: &AppCtx, id: Option<&str>) -> String {
    let none = "No group".to_string();
    let Some(id) = id else { return none };
    let Ok(guard) = ctx.vault.try_borrow() else { return none };
    match guard.as_ref().and_then(|v| v.get(id).ok().flatten()) {
        Some(Item { data: ItemData::Group(g), .. }) => g.name.clone(),
        _ => none,
    }
}

fn open_editor_new(ctx: &Rc<AppCtx>, group: Option<String>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    with_state(|s| {
        s.selected = None;
        s.editor_group = group.clone();
        s.editor_key = None;
    });
    let b = ui.global::<HostsBridge>();
    b.set_ed_new(true);
    b.set_ed_label("".into());
    b.set_ed_address("".into());
    // Left empty so the SSH target shows its placeholder; an empty port saves as the default.
    b.set_ed_port("".into());
    b.set_ed_user("".into());
    b.set_ed_password("".into());
    b.set_ed_ask(false);
    b.set_ed_auth(0);
    b.set_ed_key_name("No key selected".into());
    b.set_ed_error("".into());
    b.set_ed_group_name(group_name(ctx, group.as_deref()).into());
    mark_clean(&b);
    b.set_ed_open(true);
    reveal(ctx);
    rebuild(ctx);
}

fn open_editor(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let loaded = {
        let Ok(guard) = ctx.vault.try_borrow() else { return };
        let Some(vault) = guard.as_ref() else { return };
        let Some(Item { data: ItemData::Host(h), .. }) = vault.get(id).ok().flatten() else { return };
        // Same "label · TYPE" form the key picker writes.
        let key_name = match h.key_id.as_deref() {
            None => "No key selected".to_string(),
            Some(k) => keychain::key_options(ctx)
                .into_iter()
                .find(|(id, _)| id.as_str() == k)
                .map_or_else(|| "Key missing".to_string(), |(_, label)| label),
        };
        (h.clone(), key_name)
    };
    let (h, key_name) = loaded;
    with_state(|s| {
        s.selected = Some(id.to_string());
        s.editor_group = h.group_id.clone();
        s.editor_key = h.key_id.clone();
    });
    let b = ui.global::<HostsBridge>();
    b.set_ed_new(false);
    b.set_ed_label(h.label.as_str().into());
    b.set_ed_address(h.address.as_str().into());
    b.set_ed_port(h.port.to_string().into());
    b.set_ed_user(h.user.as_str().into());
    b.set_ed_password(h.password.as_str().into());
    b.set_ed_auth(match h.auth {
        AuthMethod::Password => 0,
        AuthMethod::Key => 1,
        AuthMethod::KeyboardInteractive => 2,
    });
    // A password host with no stored password is asked for it on every connect.
    b.set_ed_ask(h.auth == AuthMethod::Password && h.password.is_empty());
    b.set_ed_key_name(key_name.into());
    b.set_ed_error("".into());
    b.set_ed_group_name(group_name(ctx, h.group_id.as_deref()).into());
    mark_clean(&b);
    b.set_ed_open(true);
    reveal(ctx);
    rebuild(ctx);
}

/// The fields as loaded are the saved state: the "Unsaved" mark and Discard work from here.
fn mark_clean(b: &HostsBridge<'_>) {
    b.set_ed_baseline(b.get_ed_sig());
    b.set_ed_password_edited(false);
}

fn close_editor(ctx: &Rc<AppCtx>) {
    if let Some(ui) = ctx.app.upgrade() {
        ui.global::<HostsBridge>().set_ed_open(false);
    }
    with_state(|s| s.selected = None);
    rebuild(ctx);
}

/// Writes the editor's fields as a host (a new one, or the open one with its key, icon and system kept) and returns
/// its id. Nothing is written when an existing host did not change.
fn save_editor(ctx: &Rc<AppCtx>) -> Result<String, String> {
    let ui = ctx.app.upgrade().ok_or("window closed")?;
    let b = ui.global::<HostsBridge>();
    // An IPv6 address typed in brackets (as it is written before a port) is stored bare.
    let address = b.get_ed_address().trim().trim_start_matches('[').trim_end_matches(']').to_string();
    let user = b.get_ed_user().trim().to_string();
    if address.is_empty() {
        return Err("Address is required.".into());
    }
    if user.is_empty() {
        return Err("Username is required.".into());
    }
    let port_text = b.get_ed_port();
    let port = if port_text.trim().is_empty() {
        DEFAULT_PORT
    } else {
        port_text.trim().parse::<u16>().ok().filter(|p| *p != 0).ok_or("Port must be a number from 1 to 65535.")?
    };
    let label = match b.get_ed_label().trim() {
        "" => address.clone(),
        text => text.to_string(),
    };
    let auth = match b.get_ed_auth() {
        1 => AuthMethod::Key,
        2 => AuthMethod::KeyboardInteractive,
        _ => AuthMethod::Password,
    };
    let password = if auth == AuthMethod::Password && !b.get_ed_ask() { b.get_ed_password().to_string() } else { String::new() };
    let (selected, group, editor_key) = with_state(|s| (s.selected.clone(), s.editor_group.clone(), s.editor_key.clone()));
    let key_id = if auth == AuthMethod::Key { Some(editor_key.ok_or("Choose a key.")?) } else { None };

    let id = {
        let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "Busy, try again.".to_string())?;
        let vault = guard.as_mut().ok_or("The vault is locked.")?;
        let existing = match &selected {
            Some(id) => match vault.get(id).map_err(|e| e.to_string())? {
                Some(Item { data: ItemData::Host(h), .. }) => Some(h.clone()),
                _ => None,
            },
            None => None,
        };
        let mut host = existing.clone().unwrap_or_default();
        host.label = label;
        host.address = address;
        host.port = port;
        host.user = user;
        host.group_id = group;
        host.auth = auth;
        host.key_id = key_id;
        host.password = Zeroizing::new(password);
        let id = match (&selected, &existing) {
            (Some(id), Some(_)) => id.clone(),
            _ => Item::new(ItemData::Host(Host::default())).id,
        };
        if existing.as_ref() != Some(&host) {
            vault.put(Item { id: id.clone(), data: ItemData::Host(host) }).map_err(|e| e.to_string())?;
        }
        id
    };
    with_state(|s| s.selected = Some(id.clone()));
    b.set_ed_new(false);
    b.set_ed_error("".into());
    ctx.notify_items_changed(std::slice::from_ref(&id));
    Ok(id)
}

fn report_editor_error(ctx: &Rc<AppCtx>, message: &str) {
    if let Some(ui) = ctx.app.upgrade() {
        ui.global::<HostsBridge>().set_ed_error(message.into());
    }
}

fn delete_host(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Ok(Some((_, hosts))) = read_vault(ctx) else { return overlay::toast_error("Busy, try again.") };
    let Some(name) = hosts.into_iter().find(|h| h.id == id).map(|h| h.label) else { return };
    let id = id.to_string();
    let title = format!("Delete \u{201c}{name}\u{201d}?");
    let body = "The host and its saved password are removed from the vault on every device. Open sessions stay connected.";
    overlay::show_confirm(&ui, &title, body, "Delete host", "Cancel", true, {
        let ctx = ctx.clone();
        move || {
            let result = match ctx.vault.try_borrow_mut() {
                Ok(mut guard) => guard.as_mut().ok_or(VaultError::NoVault).and_then(|v| v.delete(&id)).map_err(|e| e.to_string()),
                Err(_) => Err("Busy, try again.".to_string()),
            };
            match result {
                Ok(()) => {
                    // The editor closes only when it shows the host that is gone.
                    if with_state(|s| s.selected.as_deref() == Some(id.as_str())) {
                        close_editor(&ctx);
                    }
                    ctx.notify_items_changed(std::slice::from_ref(&id));
                }
                Err(e) => overlay::toast_error(&format!("Could not delete the host: {e}")),
            }
        }
    });
}

/// Opens an SSH tab on the saved host.
pub fn connect(ctx: &Rc<AppCtx>, id: &str) {
    let spec = {
        let Ok(guard) = ctx.vault.try_borrow() else { return overlay::toast_error("Busy, try again.") };
        let Some(Item { data: ItemData::Host(h), .. }) = guard.as_ref().and_then(|v| v.get(id).ok().flatten()) else { return };
        let auth = match h.auth {
            AuthMethod::Password => HostAuth::Password((!h.password.is_empty()).then(|| Zeroizing::new(h.password.to_string()))),
            AuthMethod::KeyboardInteractive => HostAuth::Interactive,
            AuthMethod::Key => {
                let Some(key_id) = h.key_id.clone() else { return overlay::toast_error("Choose a key for this host.") };
                let Some(vault) = guard.as_ref() else { return };
                match ssh_session::saved_key(vault, &key_id) {
                    Ok((key, passphrase)) => HostAuth::Key { key_id, key, passphrase },
                    Err(e) => return overlay::toast_error(&format!("{}: {e}", h.label)),
                }
            }
        };
        let (monogram, tint) = avatar(&h.os, &h.label);
        ConnectSpec {
            target: Target { host: h.address.clone(), port: h.port, user: h.user.clone() },
            title: h.label.clone(),
            avatar: monogram,
            tint,
            auth,
        }
    };
    if let Err(e) = ssh_session::connect_host(ctx, id.to_string(), spec) {
        overlay::toast_error(&e);
    }
}

/// Fills the SSH target's parts from a whole target pasted into part `part` (0 user, 1 host, 2 port). A target without
/// a user keeps the user already typed, unless it was pasted over the user part itself.
fn paste_target(ctx: &Rc<AppCtx>, part: i32, text: &str) -> bool {
    let Some(ui) = ctx.app.upgrade() else { return false };
    let Some(target) = split_target(text) else { return false };
    let b = ui.global::<HostsBridge>();
    match target.user {
        Some(user) => b.set_ed_user(user.into()),
        None if part == 0 => b.set_ed_user("".into()),
        None => {}
    }
    b.set_ed_address(target.host.into());
    b.set_ed_port(target.port.to_string().into());
    true
}

/// Shows the newest open tab on the saved host; false when it has none.
fn show_open_tab(ctx: &Rc<AppCtx>, id: &str) -> bool {
    let shown = ctx.tabs.try_borrow_mut().is_ok_and(|mut t| t.activate_latest(&ConnKey::Host(id.to_string())));
    if shown && let Some(ui) = ctx.app.upgrade() {
        crate::show_active(&ui, &ctx.shared);
        ui.invoke_focus_terminal();
    }
    shown
}

/// Menu row ids of the editor's ⋯ menu, shared with a host's context menu.
const MENU_CONNECT: &str = "connect";
const MENU_COPY: &str = "copy";
const MENU_DUPLICATE: &str = "duplicate";
const MENU_DELETE: &str = "delete";
/// Further row ids of a host's context menu. A "Move to group" child row is `MOVE_TO` + the group's id (`NO_GROUP`
/// for none); the same prefix carries a group's new parent in a group's context menu.
const HOST_SHOW: &str = "show";
const HOST_EDIT: &str = "edit";
const HOST_COPY_ADDRESS: &str = "copy-address";
const MENU_MOVE: &str = "move";
const MOVE_TO: &str = "move:";

/// The drawer's shortcut for saving and connecting, as its key cap reads.
fn connect_keys() -> &'static str {
    if cfg!(target_os = "macos") { "\u{2318}\u{21a9}" } else { "Ctrl+Enter" }
}

/// The groups a host can be moved to, as (row id, label) in tree order: "No group" unless it has none, then every
/// group but its own.
fn host_move_targets(groups: &[GroupRec], current: Option<&str>) -> Vec<(String, String)> {
    let known = current.filter(|c| groups.iter().any(|g| g.id == *c));
    let mut out = Vec::new();
    if known.is_some() {
        out.push((NO_GROUP.to_string(), "No group".to_string()));
    }
    for (depth, i) in build_tree(groups).order() {
        if Some(groups[i].id.as_str()) != known {
            out.push((groups[i].id.clone(), format!("{}{}", "\u{2003}".repeat(depth), groups[i].name)));
        }
    }
    out
}

/// The parents group `id` can be moved under, as (row id, label): the top level unless it is there already, then every
/// group outside its own subtree except its current parent.
fn group_move_targets(groups: &[GroupRec], id: &str) -> Vec<(String, String)> {
    let parent = groups.iter().find(|g| g.id == id).and_then(|g| g.parent.as_deref()).filter(|p| groups.iter().any(|g| g.id == *p));
    let mut out = Vec::new();
    if parent.is_some() {
        out.push((NO_GROUP.to_string(), "Top level".to_string()));
    }
    for (depth, i) in parent_candidates(groups, id) {
        if Some(groups[i].id.as_str()) != parent {
            out.push((groups[i].id.clone(), format!("{}{}", "\u{2003}".repeat(depth), groups[i].name)));
        }
    }
    out
}

/// What deleting a group does to what is in it, for its menu row; empty for an empty group.
fn group_delete_note(hosts: usize, groups: usize) -> String {
    match (hosts, groups) {
        (0, 0) => String::new(),
        (1, _) => "1 host moves up".to_string(),
        (0, 1) => "1 subgroup moves up".to_string(),
        (0, n) => format!("{n} subgroups move up"),
        (n, _) => format!("{n} hosts move up"),
    }
}

/// The editor header's ⋯ menu; its actions work on the saved host.
fn editor_menu(ctx: &Rc<AppCtx>, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let icons = ui.global::<Icons>();
    let items = vec![
        MenuItem::new(MENU_CONNECT, "Connect in new tab").icon(icons.get_tab_plus()).kbd(connect_keys()),
        MenuItem::new(MENU_COPY, "Copy SSH command").icon(icons.get_terminal()),
        MenuItem::new(MENU_DUPLICATE, "Duplicate host").icon(icons.get_copy()),
        MenuItem::separator(),
        MenuItem::new(MENU_DELETE, "Delete host…").icon(icons.get_trash()).danger(),
    ];
    overlay::show_item_menu(&ui, Anchor { x, y, right: true }, items, {
        let ctx = ctx.clone();
        move |id| {
            let Some(host) = with_state(|s| s.selected.clone()) else { return };
            match id.as_str() {
                MENU_CONNECT => connect(&ctx, &host),
                MENU_COPY => copy_ssh_command(&ctx, &host),
                MENU_DUPLICATE => duplicate_host(&ctx, &host),
                MENU_DELETE => delete_host(&ctx, &host),
                _ => {}
            }
        }
    });
}

/// A host's context menu, on its card or its sidebar row.
fn host_menu(ctx: &Rc<AppCtx>, id: &str, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Ok(Some((groups, hosts))) = read_vault(ctx) else { return };
    let Some(h) = hosts.into_iter().find(|h| h.id == id) else { return };
    let icons = ui.global::<Icons>();
    let targets = host_move_targets(&groups, h.group.as_deref());
    let move_row = MenuItem::new(MENU_MOVE, "Move to group").icon(icons.get_folder());
    let move_row = if targets.is_empty() {
        move_row.disabled("no groups")
    } else {
        move_row.submenu(targets.iter().map(|(gid, label)| MenuItem::new(&format!("{MOVE_TO}{gid}"), label)).collect())
    };
    let command_note = if h.user.is_empty() { "ssh …".to_string() } else { format!("ssh {}@…", h.user) };
    let items = vec![
        MenuItem::new(HOST_SHOW, "Connect").icon(icons.get_terminal()),
        MenuItem::new(MENU_CONNECT, "Connect in new tab").icon(icons.get_tab_plus()),
        MenuItem::separator(),
        MenuItem::new(HOST_EDIT, "Edit host").icon(icons.get_edit()),
        MenuItem::new(MENU_DUPLICATE, "Duplicate").icon(icons.get_copy()),
        move_row,
        MenuItem::separator(),
        MenuItem::new(HOST_COPY_ADDRESS, "Copy address").icon(icons.get_clipboard()),
        MenuItem::new(MENU_COPY, "Copy SSH command").icon(icons.get_terminal()).note(&command_note),
        MenuItem::separator(),
        MenuItem::new(MENU_DELETE, "Delete host…").icon(icons.get_trash()).danger(),
    ];
    let (id, address) = (h.id.clone(), address_line(&h));
    overlay::show_context_menu(&ui, x, y, items, {
        let ctx = ctx.clone();
        move |pick| match pick.as_str() {
            HOST_SHOW => {
                if !show_open_tab(&ctx, &id) {
                    connect(&ctx, &id);
                }
            }
            MENU_CONNECT => connect(&ctx, &id),
            HOST_EDIT => open_editor(&ctx, &id),
            MENU_DUPLICATE => duplicate_host(&ctx, &id),
            HOST_COPY_ADDRESS => overlay::copy_text(&address, "Address copied"),
            MENU_COPY => copy_ssh_command(&ctx, &id),
            MENU_DELETE => delete_host(&ctx, &id),
            other => {
                if let Some(group) = other.strip_prefix(MOVE_TO) {
                    move_host(&ctx, &id, (group != NO_GROUP).then(|| group.to_string()));
                }
            }
        }
    });
}

/// Puts the saved host in `group` (`None`: no group). An editor open on it follows, keeping its other edits.
fn move_host(ctx: &Rc<AppCtx>, id: &str, group: Option<String>) {
    let result: Result<(), String> = (|| {
        let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "Busy, try again.".to_string())?;
        let vault = guard.as_mut().ok_or("The vault is locked.")?;
        let Some(Item { data: ItemData::Host(h), .. }) = vault.get(id).map_err(|e| e.to_string())?.cloned() else {
            return Err("The host no longer exists.".into());
        };
        vault.put(Item { id: id.to_string(), data: ItemData::Host(Host { group_id: group.clone(), ..h }) }).map_err(|e| e.to_string())
    })();
    if let Err(e) = result {
        return overlay::toast_error(&format!("Could not move the host: {e}"));
    }
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<HostsBridge>();
        if b.get_ed_open() && with_state(|s| s.selected.as_deref() == Some(id)) {
            let clean = !b.get_ed_dirty();
            with_state(|s| s.editor_group = group.clone());
            b.set_ed_group_name(group_name(ctx, group.as_deref()).into());
            if clean {
                mark_clean(&b);
            }
        }
    }
    ctx.notify_items_changed(&[id.to_string()]);
}

fn copy_ssh_command(ctx: &Rc<AppCtx>, id: &str) {
    let Ok(Some((_, hosts))) = read_vault(ctx) else { return overlay::toast_error("Busy, try again.") };
    let Some(h) = hosts.into_iter().find(|h| h.id == id) else { return };
    overlay::copy_text(&ssh_command(&h.user, &h.address, h.port), "SSH command copied");
}

/// Saves a copy of the host under "<label> copy" and opens it in the editor.
fn duplicate_host(ctx: &Rc<AppCtx>, id: &str) {
    let result: Result<String, String> = (|| {
        let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "Busy, try again.".to_string())?;
        let vault = guard.as_mut().ok_or("The vault is locked.")?;
        let Some(Item { data: ItemData::Host(h), .. }) = vault.get(id).map_err(|e| e.to_string())?.cloned() else {
            return Err("The host no longer exists.".into());
        };
        let item = Item::new(ItemData::Host(Host { label: format!("{} copy", h.label), ..h }));
        let new_id = item.id.clone();
        vault.put(item).map_err(|e| e.to_string())?;
        Ok(new_id)
    })();
    match result {
        Ok(new_id) => {
            ctx.notify_items_changed(std::slice::from_ref(&new_id));
            open_editor(ctx, &new_id);
        }
        Err(e) => overlay::toast_error(&format!("Could not duplicate the host: {e}")),
    }
}

/// Menu row ids of the New host split button's arrow.
const NEW_HOST: &str = "host";
const NEW_GROUP: &str = "group";

fn new_host_menu(ctx: &Rc<AppCtx>, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let icons = ui.global::<Icons>();
    let items = vec![MenuItem::new(NEW_HOST, "New host").icon(icons.get_plus()), MenuItem::new(NEW_GROUP, "New group").icon(icons.get_hash())];
    overlay::show_item_menu(&ui, Anchor { x, y, right: true }, items, {
        let ctx = ctx.clone();
        move |id| match id.as_str() {
            NEW_HOST => open_editor_new(&ctx, None),
            NEW_GROUP => open_group_dialog(&ctx, None),
            _ => {}
        }
    });
}

fn pick_group_menu(ctx: &Rc<AppCtx>, x: f32, y: f32, w: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Ok(Some((groups, _))) = read_vault(ctx) else { return };
    let current = with_state(|s| s.editor_group.clone());
    let tree = build_tree(&groups);
    let row = |id: &str, label: String, check: bool| MenuRow { id: id.into(), label: label.into(), check, ..Default::default() };
    let mut rows = vec![row(NO_GROUP, "No group".into(), current.is_none())];
    for (depth, i) in tree.order() {
        let label = format!("{}{}", "\u{2003}".repeat(depth), groups[i].name);
        rows.push(row(&groups[i].id, label, current.as_deref() == Some(groups[i].id.as_str())));
    }
    overlay::show_menu(&ui, Anchor { x, y, right: false }, Some(w), rows, {
        let ctx = ctx.clone();
        move |id| {
            let group = (id != NO_GROUP).then_some(id);
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<HostsBridge>().set_ed_group_name(group_name(&ctx, group.as_deref()).into());
            }
            with_state(|s| s.editor_group = group);
            // The group icon takes the new group's tint.
            rebuild(&ctx);
        }
    });
}

/// Menu row id when the keychain holds no key.
const NO_KEYS: &str = "-";

fn pick_key_menu(ctx: &Rc<AppCtx>, x: f32, y: f32, w: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let current = with_state(|s| s.editor_key.clone());
    let row = |id: &str, label: String, check: bool| MenuRow { id: id.into(), label: label.into(), check, ..Default::default() };
    let mut rows: Vec<MenuRow> =
        keychain::key_options(ctx).into_iter().map(|(id, label)| row(&id, label, current.as_deref() == Some(id.as_str()))).collect();
    if rows.is_empty() {
        rows.push(row(NO_KEYS, "No keys yet. Add one in Keychain.".into(), false));
    }
    overlay::show_menu(&ui, Anchor { x, y, right: false }, Some(w), rows, {
        let ctx = ctx.clone();
        move |id| {
            if id == NO_KEYS {
                return;
            }
            let name = keychain::key_options(&ctx).into_iter().find(|(k, _)| *k == id).map(|(_, label)| label);
            if let Some(ui) = ctx.app.upgrade() {
                ui.global::<HostsBridge>().set_ed_key_name(name.unwrap_or_else(|| "Key missing".into()).into());
            }
            with_state(|s| s.editor_key = Some(id));
        }
    });
}

/// Row ids of a group's context menu; its "Move to" child rows are `MOVE_TO` + the new parent's id.
const GROUP_NEW_HOST: &str = "new-host";
const GROUP_NEW_SUB: &str = "new-subgroup";
const GROUP_RENAME: &str = "rename";
const GROUP_DELETE: &str = "delete";

/// A group's context menu, on its sidebar bucket or its section header. The "Ungrouped" bucket (id "") has none.
fn group_menu(ctx: &Rc<AppCtx>, id: &str, x: f32, y: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Ok(Some((groups, _))) = read_vault(ctx) else { return };
    if !groups.iter().any(|g| g.id == id) {
        return;
    }
    let Some((hosts, subgroups)) = ctx.vault.try_borrow().ok().and_then(|g| g.as_ref().map(|v| v.count_group_members(id))) else { return };
    let icons = ui.global::<Icons>();
    let targets = group_move_targets(&groups, id);
    let move_row = MenuItem::new(MENU_MOVE, "Move to").icon(icons.get_folder());
    let move_row = if targets.is_empty() {
        move_row.disabled("no other groups")
    } else {
        move_row.submenu(targets.iter().map(|(gid, label)| MenuItem::new(&format!("{MOVE_TO}{gid}"), label)).collect())
    };
    let items = vec![
        MenuItem::new(GROUP_NEW_HOST, "New host in group").icon(icons.get_plus()),
        MenuItem::new(GROUP_NEW_SUB, "New subgroup").icon(icons.get_stack()),
        MenuItem::separator(),
        MenuItem::new(GROUP_RENAME, "Rename").icon(icons.get_rename()),
        move_row,
        MenuItem::separator(),
        MenuItem::new(GROUP_DELETE, "Delete group…").icon(icons.get_trash()).danger().note(&group_delete_note(hosts, subgroups)),
    ];
    let id = id.to_string();
    overlay::show_context_menu(&ui, x, y, items, {
        let ctx = ctx.clone();
        move |pick| match pick.as_str() {
            GROUP_NEW_HOST => open_editor_new(&ctx, Some(id.clone())),
            GROUP_NEW_SUB => {
                open_group_dialog(&ctx, None);
                with_state(|s| s.group_dialog.parent = Some(id.clone()));
                fill_group_dialog(&ctx);
            }
            GROUP_RENAME => open_group_dialog(&ctx, Some(id.clone())),
            GROUP_DELETE => delete_group(&ctx, &id),
            other => {
                if let Some(parent) = other.strip_prefix(MOVE_TO) {
                    move_group(&ctx, &id, (parent != NO_GROUP).then_some(parent));
                }
            }
        }
    });
}

fn move_group(ctx: &Rc<AppCtx>, id: &str, parent: Option<&str>) {
    let result = match ctx.vault.try_borrow_mut() {
        Ok(mut guard) => guard.as_mut().ok_or(VaultError::NoVault).and_then(|v| v.move_group(id, parent)).map_err(|e| match e {
            VaultError::GroupCycle => "a group cannot be moved into itself or one of its subgroups".to_string(),
            other => other.to_string(),
        }),
        Err(_) => Err("busy, try again".to_string()),
    };
    match result {
        Ok(()) => ctx.notify_items_changed(&[id.to_string()]),
        Err(e) => overlay::toast_error(&format!("Could not move the group: {e}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Group dialog

fn fill_group_dialog(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let Ok(Some((groups, _))) = read_vault(ctx) else { return };
    let (id, parent) = with_state(|s| (s.group_dialog.id.clone(), s.group_dialog.parent.clone()));
    let candidates = match &id {
        Some(id) => parent_candidates(&groups, id),
        None => build_tree(&groups).order(),
    };
    let choice = |id: &str, label: String, checked: bool| GroupChoice { id: id.into(), label: label.into(), checked };
    let mut rows = vec![choice("", "Top level".into(), parent.is_none())];
    for (depth, i) in candidates {
        let label = format!("{}{}", "\u{2003}".repeat(depth), groups[i].name);
        rows.push(choice(&groups[i].id, label, parent.as_deref() == Some(groups[i].id.as_str())));
    }
    // The box shows the plain name; the menu keeps the indentation that shows nesting.
    let name = rows.iter().find(|r| r.checked).map(|r| r.label.trim_start_matches('\u{2003}').to_string()).unwrap_or_else(|| "Top level".into());
    let b = ui.global::<HostsBridge>();
    b.set_gd_parent_name(name.into());
    b.set_gd_parents(ModelRc::new(VecModel::from(rows)));
}

/// Opens the parent-group choices of the group dialog as a menu under the box.
fn pick_parent_menu(ctx: &Rc<AppCtx>, x: f32, y: f32, w: f32) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let choices = ui.global::<HostsBridge>().get_gd_parents();
    let rows: Vec<MenuRow> = choices
        .iter()
        .map(|c| MenuRow { id: c.id, label: c.label, check: c.checked, ..Default::default() })
        .collect();
    overlay::show_menu(&ui, Anchor { x, y, right: false }, Some(w), rows, {
        let ctx = ctx.clone();
        move |id| {
            with_state(|s| s.group_dialog.parent = (!id.is_empty()).then(|| id.to_string()));
            fill_group_dialog(&ctx);
        }
    });
}

fn open_group_dialog(ctx: &Rc<AppCtx>, id: Option<String>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let (name, parent) = match &id {
        Some(id) => match ctx.vault.try_borrow().ok().and_then(|g| g.as_ref().and_then(|v| v.get(id).ok().flatten().cloned())) {
            Some(Item { data: ItemData::Group(g), .. }) => (g.name, g.parent_id),
            _ => return,
        },
        None => (String::new(), None),
    };
    let editing = id.is_some();
    with_state(|s| s.group_dialog = GroupDialog { id, parent });
    let b = ui.global::<HostsBridge>();
    b.set_gd_editing(editing);
    b.set_gd_name(name.into());
    b.set_gd_error("".into());
    fill_group_dialog(ctx);
    overlay::show_modal(&ui, "hosts");
}

fn save_group(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<HostsBridge>();
    let name = b.get_gd_name().trim().to_string();
    if name.is_empty() {
        b.set_gd_error("Name is required.".into());
        return;
    }
    let (id, parent) = with_state(|s| (s.group_dialog.id.clone(), s.group_dialog.parent.clone()));
    let result: Result<String, String> = (|| {
        let mut guard = ctx.vault.try_borrow_mut().map_err(|_| "Busy, try again.".to_string())?;
        let vault = guard.as_mut().ok_or("The vault is locked.")?;
        match id {
            None => {
                let item = Item::new(ItemData::Group(Group { name, parent_id: parent }));
                let id = item.id.clone();
                vault.put(item).map(|()| id).map_err(|e| e.to_string())
            }
            Some(id) => {
                vault.move_group(&id, parent.as_deref()).map_err(|e| match e {
                    VaultError::GroupCycle => "A group cannot be moved into itself or one of its subgroups.".to_string(),
                    other => other.to_string(),
                })?;
                if let Some(Item { data: ItemData::Group(g), .. }) = vault.get(&id).map_err(|e| e.to_string())?.cloned()
                    && g.name != name
                {
                    vault.put(Item { id: id.clone(), data: ItemData::Group(Group { name, ..g }) }).map_err(|e| e.to_string())?;
                }
                Ok(id)
            }
        }
    })();
    match result {
        Ok(id) => {
            overlay::close_modal(&ui);
            ctx.notify_items_changed(&[id]);
        }
        Err(e) => b.set_gd_error(e.into()),
    }
}

fn delete_group(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let id = id.to_string();
    let Ok(guard) = ctx.vault.try_borrow() else { return };
    let Some(vault) = guard.as_ref() else { return };
    let (hosts, groups) = vault.count_group_members(&id);
    let (name, parent) = match vault.get(&id).ok().flatten() {
        Some(Item { data: ItemData::Group(g), .. }) => (g.name.clone(), g.parent_id.clone()),
        _ => return,
    };
    drop(guard);
    let target = match &parent {
        Some(p) => format!("\"{}\"", group_name(ctx, Some(p))),
        None => "the top level".to_string(),
    };
    let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let body = if hosts + groups == 0 {
        format!("Delete the empty group \"{name}\"?")
    } else {
        format!("Delete \"{name}\"? Its {} and {} move to {target}.", plural(hosts, "host", "hosts"), plural(groups, "subgroup", "subgroups"))
    };
    overlay::show_confirm(&ui, "Delete group", &body, "Delete", "Cancel", true, {
        let ctx = ctx.clone();
        move || {
            let result = match ctx.vault.try_borrow_mut() {
                Ok(mut guard) => guard.as_mut().ok_or(VaultError::NoVault).and_then(|v| v.delete_group(&id)).map(|_| ()).map_err(|e| e.to_string()),
                Err(_) => Err("Busy, try again.".to_string()),
            };
            match result {
                Ok(()) => ctx.notify_items_changed(&[]),
                Err(e) => overlay::toast_error(&format!("Could not delete the group: {e}")),
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Hooks

pub fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<HostsBridge>();
    b.set_ready(true);

    b.on_select_host({
        let ctx = ctx.clone();
        move |id| open_editor(&ctx, &id)
    });
    b.on_connect_host({
        let ctx = ctx.clone();
        move |id| connect(&ctx, &id)
    });
    b.on_new_host({
        let ctx = ctx.clone();
        move |group| open_editor_new(&ctx, (!group.is_empty()).then(|| group.to_string()))
    });
    b.on_new_group({
        let ctx = ctx.clone();
        move || open_group_dialog(&ctx, None)
    });
    b.on_edit_group({
        let ctx = ctx.clone();
        move |id| open_group_dialog(&ctx, Some(id.to_string()))
    });
    b.on_new_local({
        let ctx = ctx.clone();
        move || {
            let opened = ctx.tabs.try_borrow_mut().map(|mut t| t.new_local()).is_ok();
            if let (true, Some(ui)) = (opened, ctx.app.upgrade()) {
                crate::show_active(&ui, &ctx.shared);
                ui.invoke_focus_terminal();
            }
        }
    });

    b.set_save_hint(if cfg!(target_os = "macos") { "\u{2318}S" } else { "Ctrl+S" }.into());
    b.on_new_host_menu({
        let ctx = ctx.clone();
        move |x, y| new_host_menu(&ctx, x, y)
    });
    b.on_ed_close({
        let ctx = ctx.clone();
        move || close_editor(&ctx)
    });
    // After a save the fields are read back, so they show what was stored (a label filled in from the address, the
    // default port) and count as unchanged.
    b.on_ed_save({
        let ctx = ctx.clone();
        move || match save_editor(&ctx) {
            Ok(id) => open_editor(&ctx, &id),
            Err(e) => report_editor_error(&ctx, &e),
        }
    });
    b.on_ed_connect({
        let ctx = ctx.clone();
        move || match save_editor(&ctx) {
            Ok(id) => {
                open_editor(&ctx, &id);
                connect(&ctx, &id);
            }
            Err(e) => report_editor_error(&ctx, &e),
        }
    });
    b.on_ed_discard({
        let ctx = ctx.clone();
        move || {
            if let Some(id) = with_state(|s| s.selected.clone()) {
                open_editor(&ctx, &id);
            }
        }
    });
    b.on_ed_menu({
        let ctx = ctx.clone();
        move |x, y| editor_menu(&ctx, x, y)
    });
    b.on_ed_target_paste({
        let ctx = ctx.clone();
        move |part, text| paste_target(&ctx, part, &text)
    });
    b.on_ed_pick_group({
        let ctx = ctx.clone();
        move |x, y, w| pick_group_menu(&ctx, x, y, w)
    });
    b.on_ed_pick_key({
        let ctx = ctx.clone();
        move |x, y, w| pick_key_menu(&ctx, x, y, w)
    });

    b.on_gd_save({
        let ctx = ctx.clone();
        move || save_group(&ctx)
    });
    b.on_gd_cancel({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                overlay::close_modal(&ui);
            }
        }
    });
    b.on_gd_delete({
        let ctx = ctx.clone();
        move || {
            if let Some(id) = with_state(|s| s.group_dialog.id.clone()) {
                delete_group(&ctx, &id);
            }
        }
    });
    b.on_gd_pick_parent({
        let ctx = ctx.clone();
        move |id| {
            with_state(|s| s.group_dialog.parent = (!id.is_empty()).then(|| id.to_string()));
            fill_group_dialog(&ctx);
        }
    });
    b.on_gd_open_parents({
        let ctx = ctx.clone();
        move |x, y, w| pick_parent_menu(&ctx, x, y, w)
    });

    b.on_side_toggle({
        let ctx = ctx.clone();
        move |id| {
            with_state(|s| {
                if !s.collapsed.remove(id.as_str()) {
                    s.collapsed.insert(id.to_string());
                }
            });
            rebuild(&ctx);
        }
    });
    b.on_side_click({
        let ctx = ctx.clone();
        move |id| {
            if !show_open_tab(&ctx, &id) {
                open_editor(&ctx, &id);
            }
        }
    });

    overlay::on_context_menu("host", {
        let ctx = ctx.clone();
        move |id, x, y| host_menu(&ctx, id, x, y)
    });
    overlay::on_context_menu("group", {
        let ctx = ctx.clone();
        move |id, x, y| group_menu(&ctx, id, x, y)
    });
}

/// Opens the editor on a new host with the address and port already filled in.
pub fn new_host_at(ctx: &Rc<AppCtx>, address: &str, port: u16) {
    open_editor_new(ctx, None);
    if let Some(ui) = ctx.app.upgrade() {
        let b = ui.global::<HostsBridge>();
        b.set_ed_address(address.into());
        b.set_ed_port(port.to_string().into());
    }
}

/// Vault items changed; `ids` lists them (empty: any).
pub fn refresh(ctx: &Rc<AppCtx>, _ids: &[String]) {
    rebuild(ctx);
}

/// The title-bar search text changed while the Hosts page is the shown page.
pub fn on_search(ctx: &Rc<AppCtx>, text: &str) {
    with_state(|s| s.search = text.to_string());
    rebuild(ctx);
}

/// Enter in the search field. True when the page handled it (a host was opened); false falls back to quick connect.
pub fn on_search_enter(ctx: &Rc<AppCtx>, text: &str) -> bool {
    let typed = text.trim();
    let exact = match read_vault(ctx) {
        Ok(Some((_, hosts))) => hosts.into_iter().find(|h| h.label.to_lowercase() == typed.to_lowercase()).map(|h| h.id),
        _ => None,
    };
    if let Some(id) = exact {
        connect(ctx, &id);
        return true;
    }
    // An address goes on to quick connect; anything else does nothing.
    parse_quick_connect(typed).is_err()
}

/// A connected host reported its operating system.
pub fn on_os_detected(ctx: &Rc<AppCtx>, host: HostId, os: OsId) {
    let key = os_key(&os);
    if key.is_empty() {
        return;
    }
    let changed = match ctx.vault.try_borrow_mut() {
        Ok(mut guard) => guard.as_mut().and_then(|v| {
            let label = match v.get(&host).ok().flatten() {
                Some(Item { data: ItemData::Host(h), .. }) => h.label.clone(),
                _ => return None,
            };
            v.set_host_os(&host, &key).unwrap_or(false).then_some(label)
        }),
        Err(_) => None,
    };
    if let Some(label) = changed {
        // The host's open tabs take the badge of the system just detected.
        if let Ok(mut tabs) = ctx.tabs.try_borrow_mut() {
            let (monogram, tint) = avatar(&key, &label);
            tabs.set_host_avatar(&host, &monogram, tint);
        }
        ctx.notify_items_changed(std::slice::from_ref(&host));
    }
}

/// Forward badges (`AppCtx::forward_badges`) changed.
pub fn on_forwards_changed(ctx: &Rc<AppCtx>) {
    rebuild(ctx);
}

pub fn select_host(ctx: &Rc<AppCtx>, host: HostId) {
    open_editor(ctx, &host);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: &str, name: &str, parent: Option<&str>) -> GroupRec {
        GroupRec { id: id.into(), name: name.into(), parent: parent.map(str::to_string) }
    }

    fn host(label: &str, address: &str, user: &str) -> HostRec {
        HostRec { id: label.into(), label: label.into(), address: address.into(), port: 22, user: user.into(), group: None, os: String::new() }
    }

    #[test]
    fn known_systems_get_their_monogram_and_tint() {
        assert_eq!(avatar("ubuntu", "web"), ("U".to_string(), TINT_ORANGE));
        assert_eq!(avatar("debian", "web"), ("D".to_string(), TINT_PINK));
        for (os, letter) in [("alpine", "A"), ("centos", "C"), ("fedora", "F"), ("arch", "A"), ("rhel", "R"), ("macos", "M"), ("linux", "L")] {
            assert_eq!(avatar(os, "web"), (letter.to_string(), TINT_SLATE), "{os}");
        }
    }

    #[test]
    fn unknown_or_unset_system_falls_back_to_the_label_initial() {
        assert_eq!(avatar("", "nas"), ("N".to_string(), TINT_SLATE));
        assert_eq!(avatar("opensuse-leap", "build box"), ("B".to_string(), TINT_SLATE));
        assert_eq!(avatar("", "  -prod"), ("P".to_string(), TINT_SLATE));
        assert_eq!(avatar("", ""), ("?".to_string(), TINT_SLATE));
    }

    #[test]
    fn detected_system_is_stored_as_its_id_and_nothing_for_unknown() {
        assert_eq!(os_key(&OsId::Ubuntu), "ubuntu");
        assert_eq!(os_key(&OsId::Other("opensuse-leap".into())), "opensuse-leap");
        assert_eq!(os_key(&OsId::Unknown), "");
        // What is stored maps back to the same avatar.
        assert_eq!(avatar(&os_key(&OsId::Debian), "x").0, "D");
    }

    #[test]
    fn search_matches_label_address_or_user_ignoring_case() {
        let h = host("OVH-Relay", "203.0.113.50", "Root");
        assert!(matches(&h, "ovh"));
        assert!(matches(&h, "113.50"));
        assert!(matches(&h, "ROOT"));
        assert!(matches(&h, "  "));
        assert!(!matches(&h, "deploy"));
    }

    #[test]
    fn sub_line_shows_the_port_only_when_it_is_not_the_default() {
        let mut h = host("ci", "198.51.100.21", "ci");
        assert_eq!(address_line(&h), "ci@198.51.100.21");
        h.port = 2222;
        assert_eq!(address_line(&h), "ci@198.51.100.21:2222");
    }

    #[test]
    fn a_pasted_target_splits_into_user_host_and_port() {
        let parts = |user: Option<&str>, host: &str, port: u16| Some(TargetParts { user: user.map(str::to_string), host: host.into(), port });
        assert_eq!(split_target("root@10.0.0.5:2222"), parts(Some("root"), "10.0.0.5", 2222));
        assert_eq!(split_target("  deploy@example.com  "), parts(Some("deploy"), "example.com", 22));
        assert_eq!(split_target("example.com:2200"), parts(None, "example.com", 2200));
        assert_eq!(split_target("ops@[::1]:2222"), parts(Some("ops"), "::1", 2222));
        assert_eq!(split_target("[fe80::1]:22"), parts(None, "fe80::1", 22));
        assert_eq!(split_target("@host"), parts(None, "host", 22));
    }

    #[test]
    fn text_with_nothing_to_split_or_a_bad_port_is_left_as_typed() {
        assert_eq!(split_target("example.com"), None);
        assert_eq!(split_target("fe80::1"), None);
        assert_eq!(split_target("[::1]"), None);
        assert_eq!(split_target("root@host:0"), None);
        assert_eq!(split_target("root@host:99999"), None);
        assert_eq!(split_target("root@host:ssh"), None);
        assert_eq!(split_target("root@"), None);
    }

    #[test]
    fn copied_ssh_command_names_the_port_only_when_it_is_not_the_default() {
        assert_eq!(ssh_command("pi", "192.168.1.99", 22), "ssh pi@192.168.1.99");
        assert_eq!(ssh_command("ci", "198.51.100.21", 2222), "ssh -p 2222 ci@198.51.100.21");
        assert_eq!(ssh_command("", "nas", 22), "ssh nas");
    }

    #[test]
    fn editor_sub_line_leaves_out_what_is_not_known() {
        assert_eq!(editor_detail("debian", 1), "Debian · 1 session");
        assert_eq!(editor_detail("", 3), "3 sessions");
        assert_eq!(editor_detail("opensuse-leap", 0), "opensuse-leap");
        assert_eq!(editor_detail("", 0), "");
        assert_eq!(editor_status(Some(Status::Running)), (Tone::Ok, "Connected"));
        assert_eq!(editor_status(None), (Tone::Neutral, "Not connected"));
    }

    #[test]
    fn groups_list_in_tree_order_with_depth() {
        let groups = vec![group("b", "Beta", None), group("a", "alpha", None), group("a1", "Zed", Some("a")), group("a2", "Apple", Some("a"))];
        let names: Vec<(usize, &str)> = build_tree(&groups).order().into_iter().map(|(d, i)| (d, groups[i].name.as_str())).collect();
        assert_eq!(names, vec![(0, "alpha"), (1, "Apple"), (1, "Zed"), (0, "Beta")]);
    }

    #[test]
    fn folding_a_group_folds_its_hosts_and_subgroups_and_nothing_after_it() {
        // alpha > (Apple > Pip), Beta
        let groups = vec![group("a", "alpha", None), group("a1", "Apple", Some("a")), group("a1x", "Pip", Some("a1")), group("b", "Beta", None)];
        let order = build_tree(&groups).order();
        let folds = |closed: &[&str]| -> Vec<(bool, bool)> { fold_states(&order, |i| !closed.contains(&groups[i].id.as_str())) };
        assert_eq!(folds(&[]), vec![(false, false); 4]);
        assert_eq!(folds(&["a"]), vec![(false, true), (true, true), (true, true), (false, false)]);
        assert_eq!(folds(&["a1"]), vec![(false, false), (false, true), (true, true), (false, false)]);
        // A subgroup keeps its own fold while its parent is folded: unfolding the parent shows it still folded.
        assert_eq!(folds(&["a", "a1"]), vec![(false, true), (true, true), (true, true), (false, false)]);
    }

    #[test]
    fn a_group_with_a_missing_parent_or_in_a_loop_still_shows() {
        let groups = vec![group("x", "Orphan", Some("gone")), group("p", "P", Some("q")), group("q", "Q", Some("p"))];
        let shown: HashSet<usize> = build_tree(&groups).order().into_iter().map(|(_, i)| i).collect();
        assert_eq!(shown.len(), 3);
    }

    #[test]
    fn a_group_cannot_be_offered_a_parent_inside_itself() {
        let groups = vec![group("a", "A", None), group("b", "B", Some("a")), group("c", "C", Some("b")), group("d", "D", None)];
        let ids: Vec<&str> = parent_candidates(&groups, "a").into_iter().map(|(_, i)| groups[i].id.as_str()).collect();
        assert_eq!(ids, vec!["d"]);
        let ids: Vec<&str> = parent_candidates(&groups, "c").into_iter().map(|(_, i)| groups[i].id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "d"]);
    }

    #[test]
    fn moving_a_host_offers_every_group_but_its_own_and_no_group_only_when_it_has_one() {
        let groups = vec![group("a", "A", None), group("b", "B", Some("a")), group("c", "C", None)];
        let ids = |current: Option<&str>| host_move_targets(&groups, current).into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        assert_eq!(ids(Some("b")), [NO_GROUP, "a", "c"]);
        assert_eq!(ids(None), ["a", "b", "c"]);
        // A group that no longer exists counts as no group.
        assert_eq!(ids(Some("gone")), ["a", "b", "c"]);
    }

    #[test]
    fn moving_a_group_never_offers_its_current_parent_or_its_own_subtree() {
        let groups = vec![group("a", "A", None), group("b", "B", Some("a")), group("c", "C", Some("b")), group("d", "D", None)];
        let ids = |id: &str| group_move_targets(&groups, id).into_iter().map(|(id, _)| id).collect::<Vec<_>>();
        assert_eq!(ids("b"), [NO_GROUP, "d"], "the top level, and groups outside B other than its parent A");
        assert_eq!(ids("a"), ["d"], "already at the top level");
        assert_eq!(ids("c"), [NO_GROUP, "a", "d"]);
    }

    #[test]
    fn deleting_a_group_says_what_moves_up() {
        assert_eq!(group_delete_note(0, 0), "");
        assert_eq!(group_delete_note(1, 2), "1 host moves up");
        assert_eq!(group_delete_note(3, 0), "3 hosts move up");
        assert_eq!(group_delete_note(0, 2), "2 subgroups move up");
    }

    #[test]
    fn section_titles_carry_the_parent_path() {
        let groups = vec![group("a", "Prod", None), group("b", "EU", Some("a"))];
        assert_eq!(group_path(&groups, 1), "Prod / EU");
        assert_eq!(group_path(&groups, 0), "Prod");
    }

    #[test]
    fn hosts_without_a_known_group_are_listed_as_ungrouped() {
        let mut stray = host("stray", "h", "u");
        stray.group = Some("deleted".into());
        let mut member = host("member", "h", "u");
        member.group = Some("g".into());
        let hosts = vec![stray, member, host("loose", "h", "u")];
        let known: HashSet<&str> = ["g"].into_iter().collect();
        let loose: Vec<&str> = hosts_in(&hosts, &known, None, "").iter().map(|h| h.label.as_str()).collect();
        assert_eq!(loose, vec!["loose", "stray"]);
        assert_eq!(hosts_in(&hosts, &known, Some("g"), "").len(), 1);
        assert!(hosts_in(&hosts, &known, Some("g"), "nomatch").is_empty());
    }

    #[test]
    fn broken_and_reconnecting_tabs_need_attention_running_ones_do_not() {
        assert!(needs_attention(Some(Status::Failed)));
        assert!(needs_attention(Some(Status::Disconnected)));
        assert!(needs_attention(Some(Status::Reconnecting)));
        assert!(!needs_attention(Some(Status::Running)));
        assert!(!needs_attention(Some(Status::Connecting)));
        assert!(!needs_attention(None));
    }
}

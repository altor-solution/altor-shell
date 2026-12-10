//! The Hosts page list: rows and group headings built from the vault, the filter rule, and what a drop onto a row
//! or a heading moves.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use altor_shell_core::vault::AuthMethod;
use slint::{ComponentHandle, Model, Timer};

use crate::app_ctx::AppCtx;
use crate::hosts::{self, GroupPick, GroupRec, HostRec, PICK_UNGROUPED};
use crate::overlay;
use crate::tabs::Status;
use crate::{HostListRow, HostsBridge, Theme, Tone};

/// How long a host row that has just moved stays marked as moved.
const FLASH: Duration = Duration::from_millis(1400);
/// How long a deleted host's row takes to fold away before the host is removed.
const ROW_LEAVE: Duration = Duration::from_millis(260);

/// A heading over the hosts of one group: the group-column row id it stands for (a group's id, or the hosts without
/// a group), its title and its icon tint.
#[derive(Debug, PartialEq)]
pub(crate) struct Heading {
    pub id: String,
    pub label: String,
    pub tint: i32,
}

/// A stretch of the list: its heading (none in a flat list) and the hosts under it, in list order.
pub(crate) struct Section<'a> {
    pub heading: Option<Heading>,
    pub hosts: Vec<&'a HostRec>,
}

/// The list shows group headings only for every host with no filter typed; a picked group or a filter lists flat.
pub(crate) fn headings_shown(pick: &GroupPick, query: &str) -> bool {
    *pick == GroupPick::All && query.trim().is_empty()
}

/// Splits the hosts shown into sections. With headings: one per group that has hosts, in the group tree's order
/// (`order`, subgroups included, titled with their full path, tinted from `tints`), then the hosts without a known
/// group under "Ungrouped". Without: a single section holding them all.
pub(crate) fn sections<'a>(groups: &[GroupRec], order: &[(usize, usize)], tints: &HashMap<usize, usize>, shown: &[&'a HostRec], headings: bool) -> Vec<Section<'a>> {
    if !headings {
        return vec![Section { heading: None, hosts: shown.to_vec() }];
    }
    let mut out = Vec::new();
    for &(_, i) in order {
        let members: Vec<&HostRec> = shown.iter().copied().filter(|h| h.group.as_deref() == Some(groups[i].id.as_str())).collect();
        if !members.is_empty() {
            let tint = tints.get(&i).map_or(0, |t| *t as i32);
            out.push(Section { heading: Some(Heading { id: groups[i].id.clone(), label: hosts::group_path(groups, i), tint }), hosts: members });
        }
    }
    let known: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    let loose: Vec<&HostRec> = shown.iter().copied().filter(|h| !h.group.as_deref().is_some_and(|g| known.contains(g))).collect();
    if !loose.is_empty() {
        out.push(Section { heading: Some(Heading { id: PICK_UNGROUPED.into(), label: "Ungrouped".into(), tint: 0 }), hosts: loose });
    }
    out
}

/// What the rows show beyond the vault: tab states and counts by host, when each host was last used, and the host
/// open in the drawer.
pub(crate) struct Live<'a> {
    pub status: &'a HashMap<&'a str, Status>,
    pub tabs: &'a HashMap<&'a str, usize>,
    pub used: &'a HashMap<String, Instant>,
    pub now: Instant,
    pub open: Option<&'a str>,
}

/// The rows of the list: each section's heading, then its hosts. `index` counts hosts from the top, a heading taking
/// the index of the host after it, so the rows and headings rise one after another.
pub(crate) fn rows(sections: &[Section], groups: &[GroupRec], live: &Live) -> Vec<HostListRow> {
    let known: HashSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    let mut out = Vec::new();
    let mut index = 0;
    for section in sections {
        if let Some(h) = &section.heading {
            out.push(HostListRow {
                id: h.id.as_str().into(),
                heading: true,
                heading_label: h.label.as_str().into(),
                count: section.hosts.len().to_string().into(),
                tint: h.tint,
                index,
                ..Default::default()
            });
        }
        for h in &section.hosts {
            out.push(host_row(h, &known, live, index));
            index += 1;
        }
    }
    out
}

fn host_row(h: &HostRec, known: &HashSet<&str>, live: &Live, index: i32) -> HostListRow {
    let (monogram, tint) = hosts::avatar(&h.os, &h.label);
    let (tone, state) = match live.status.get(h.id.as_str()).copied() {
        Some(Status::Running) => (Tone::Ok, "\u{25cf} Connected"),
        other => hosts::status_look(other),
    };
    let (auth, auth_kind) = match &h.auth {
        AuthMethod::Password => ("Password".to_string(), 0),
        AuthMethod::Key => (h.key.clone().unwrap_or_else(|| "Key".into()), 1),
        AuthMethod::KeyboardInteractive => ("Interactive".to_string(), 2),
    };
    let group = h.group.as_deref().filter(|g| known.contains(g)).unwrap_or(PICK_UNGROUPED);
    HostListRow {
        id: h.id.as_str().into(),
        name: h.label.as_str().into(),
        os: hosts::os_name(&h.os).into(),
        state: state.into(),
        status: tone,
        address: if h.user.is_empty() { h.address.clone() } else { format!("{}@{}", h.user, h.address) }.into(),
        port: h.port.to_string().into(),
        auth: auth.into(),
        auth_kind,
        group: group.into(),
        last_used: live.used.get(&h.id).map(|t| hosts::ago(live.now.saturating_duration_since(*t))).unwrap_or_default().into(),
        monogram: monogram.into(),
        tint,
        selected: live.open == Some(h.id.as_str()),
        has_tab: live.tabs.get(h.id.as_str()).copied().unwrap_or(0) > 0,
        index,
        ..Default::default()
    }
}

/// A host moved between groups: where it goes and where it was.
#[derive(Debug, PartialEq)]
pub(crate) struct Move {
    pub to: Option<String>,
    pub from: Option<String>,
}

/// What dropping host `id` on the group-column row or list heading `row_id` ("" for nothing) does: the move, or
/// `None` when nothing moves (no target, "All hosts", the group the host is already in, a host that is gone).
pub(crate) fn drop_move(hosts: &[HostRec], id: &str, row_id: &str) -> Option<Move> {
    if row_id.is_empty() {
        return None;
    }
    let to = hosts::drop_group(row_id)?;
    let host = hosts.iter().find(|h| h.id == id)?;
    (host.group != to).then(|| Move { to, from: host.group.clone() })
}

/// Where Undo puts host `id` back: the group it was in before the move, or `None` when the host no longer exists.
pub(crate) fn undo_move(hosts: &[HostRec], id: &str, from: Option<String>) -> Option<Option<String>> {
    hosts.iter().any(|h| h.id == id).then_some(from)
}

/// How a group is named in "Moved … to …": its full path, or "Ungrouped" for no group.
fn place_name(groups: &[GroupRec], group: Option<&str>) -> String {
    group.and_then(|g| groups.iter().position(|x| x.id == g)).map_or_else(|| "Ungrouped".to_string(), |i| hosts::group_path(groups, i))
}

/// `d` as the window's transitions run it: stretched by `Theme.motion-scale`, so a timer that ends with an animation
/// still ends with it when the screenshot harness slows motion down.
fn paced(ctx: &AppCtx, d: Duration) -> Duration {
    let scale = ctx.app.upgrade().map(|ui| ui.global::<Theme>().get_motion_scale());
    d.mul_f32(scale.filter(|s| s.is_finite() && *s > 0.0).unwrap_or(1.0))
}

/// A dragged host row was released over the row `row_id` ("" for nothing): the host moves there, its row flashes,
/// and a toast offers to put it back.
pub(crate) fn drop_host(ctx: &Rc<AppCtx>, id: &str, row_id: &str) {
    let Ok(Some((groups, hosts))) = hosts::read_vault(ctx) else { return };
    let Some(Move { to, from }) = drop_move(&hosts, id, row_id) else { return };
    let Some(name) = hosts.iter().find(|h| h.id == id).map(|h| h.label.clone()) else { return };
    let place = place_name(&groups, to.as_deref());
    if !hosts::move_host(ctx, id, to) {
        return;
    }
    flash(ctx, id);
    let undo = {
        let (ctx, id) = (ctx.clone(), id.to_string());
        move || undo(&ctx, &id, from.clone())
    };
    overlay::toast(&format!("Moved {name} to {place}"), Some(("Undo", Box::new(undo))));
}

/// Puts host `id` back in `from`, unless it was deleted meanwhile.
fn undo(ctx: &Rc<AppCtx>, id: &str, from: Option<String>) {
    let Ok(Some((_, hosts))) = hosts::read_vault(ctx) else { return };
    let Some(to) = undo_move(&hosts, id, from) else { return };
    if hosts::move_host(ctx, id, to) {
        flash(ctx, id);
    }
}

/// Marks host `id`'s row as just moved for a moment; the mark survives the list being rebuilt by the move.
fn flash(ctx: &Rc<AppCtx>, id: &str) {
    let Some(ui) = ctx.app.upgrade() else { return };
    ui.global::<HostsBridge>().set_flash_id(id.into());
    let (weak, id) = (ui.as_weak(), id.to_string());
    Timer::single_shot(paced(ctx, FLASH), move || {
        if let Some(ui) = weak.upgrade() {
            let b = ui.global::<HostsBridge>();
            if b.get_flash_id() == id.as_str() {
                b.set_flash_id("".into());
            }
        }
    });
}

/// The dragged host's ghost settles where it was dropped for `remove`, then goes.
pub(crate) fn settle_ghost(ctx: &AppCtx, remove: Duration) {
    let Some(ui) = ctx.app.upgrade() else { return };
    ui.global::<HostsBridge>().set_ghost_settling(true);
    let weak = ui.as_weak();
    Timer::single_shot(paced(ctx, remove), move || {
        if let Some(ui) = weak.upgrade() {
            ui.global::<HostsBridge>().set_ghost_settling(false);
        }
    });
}

/// Folds host `id`'s row away, then runs `then` (the delete).
pub(crate) fn leave_then(ctx: &AppCtx, id: &str, then: impl FnOnce() + 'static) {
    if let Some(ui) = ctx.app.upgrade() {
        let rows = ui.global::<HostsBridge>().get_rows();
        let found = rows.iter().enumerate().find(|(_, r)| !r.heading && r.id == id);
        if let Some((k, row)) = found {
            rows.set_row_data(k, HostListRow { leaving: true, ..row });
        }
    }
    Timer::single_shot(paced(ctx, ROW_LEAVE), then);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: &str, name: &str, parent: Option<&str>) -> GroupRec {
        GroupRec { id: id.into(), name: name.into(), parent: parent.map(str::to_string) }
    }

    fn host(id: &str, group: Option<&str>) -> HostRec {
        HostRec {
            id: id.into(),
            label: id.into(),
            address: "h".into(),
            port: 22,
            user: "u".into(),
            group: group.map(str::to_string),
            os: String::new(),
            auth: AuthMethod::Password,
            key: None,
        }
    }

    fn tree_order(groups: &[GroupRec]) -> (Vec<(usize, usize)>, HashMap<usize, usize>) {
        let order = hosts::build_tree(groups).order();
        let tints = order.iter().enumerate().map(|(pos, &(_, i))| (i, pos % 4)).collect();
        (order, tints)
    }

    fn titles(sections: &[Section]) -> Vec<(Option<String>, Vec<String>)> {
        sections.iter().map(|s| (s.heading.as_ref().map(|h| h.label.clone()), s.hosts.iter().map(|h| h.id.clone()).collect())).collect()
    }

    fn expect(rows: &[(Option<&str>, &[&str])]) -> Vec<(Option<String>, Vec<String>)> {
        rows.iter().map(|(t, h)| (t.map(str::to_string), h.iter().map(|s| s.to_string()).collect())).collect()
    }

    #[test]
    fn every_group_with_hosts_gets_a_heading_with_its_full_path_in_tree_order_and_ungrouped_comes_last() {
        let groups = vec![group("prod", "Production", None), group("eu", "EU", Some("prod")), group("home", "Home lab", None), group("empty", "Archive", None)];
        let hosts = vec![host("bastion", None), host("web", Some("eu")), host("db", Some("prod")), host("nas", Some("home")), host("stray", Some("gone"))];
        let shown: Vec<&HostRec> = hosts.iter().collect();
        let (order, tints) = tree_order(&groups);
        let got = titles(&sections(&groups, &order, &tints, &shown, true));
        let want = expect(&[
            (Some("Home lab"), &["nas"]),
            (Some("Production"), &["db"]),
            (Some("Production \u{203a} EU"), &["web"]),
            (Some("Ungrouped"), &["bastion", "stray"]),
        ]);
        assert_eq!(got, want);
    }

    #[test]
    fn a_typed_filter_or_a_picked_group_lists_the_hosts_without_headings() {
        assert!(headings_shown(&GroupPick::All, ""));
        assert!(headings_shown(&GroupPick::All, "  "));
        assert!(!headings_shown(&GroupPick::All, "web"));
        assert!(!headings_shown(&GroupPick::Group("prod".into()), ""));
        assert!(!headings_shown(&GroupPick::Ungrouped, ""));
        let groups = vec![group("prod", "Production", None)];
        let hosts = vec![host("web", Some("prod")), host("bastion", None)];
        let shown: Vec<&HostRec> = hosts.iter().collect();
        let (order, tints) = tree_order(&groups);
        assert_eq!(titles(&sections(&groups, &order, &tints, &shown, false)), expect(&[(None, &["web", "bastion"])]));
    }

    #[test]
    fn rows_and_headings_count_hosts_from_the_top_for_their_rise() {
        let groups = vec![group("prod", "Production", None)];
        let hosts = vec![host("db", Some("prod")), host("web", Some("prod")), host("bastion", None)];
        let shown: Vec<&HostRec> = hosts.iter().collect();
        let (order, tints) = tree_order(&groups);
        let (status, tabs, used) = (HashMap::new(), HashMap::new(), HashMap::new());
        let live = Live { status: &status, tabs: &tabs, used: &used, now: Instant::now(), open: None };
        let list = rows(&sections(&groups, &order, &tints, &shown, true), &groups, &live);
        let got: Vec<(bool, String, i32)> = list.iter().map(|r| (r.heading, r.id.to_string(), r.index)).collect();
        let want = [(true, "prod", 0), (false, "db", 0), (false, "web", 1), (true, PICK_UNGROUPED, 2), (false, "bastion", 2)];
        assert_eq!(got, want.iter().map(|(h, id, i)| (*h, id.to_string(), *i)).collect::<Vec<_>>());
        assert_eq!(list[0].count, "2");
    }

    #[test]
    fn dropping_on_a_heading_moves_the_host_into_that_exact_subgroup() {
        let hosts = vec![host("web", Some("prod"))];
        assert_eq!(drop_move(&hosts, "web", "eu"), Some(Move { to: Some("eu".into()), from: Some("prod".into()) }));
        assert_eq!(drop_move(&hosts, "web", PICK_UNGROUPED), Some(Move { to: None, from: Some("prod".into()) }));
    }

    #[test]
    fn dropping_on_its_own_group_on_all_hosts_or_on_nothing_moves_nothing() {
        let hosts = vec![host("web", Some("prod")), host("bastion", None)];
        assert_eq!(drop_move(&hosts, "web", "prod"), None);
        assert_eq!(drop_move(&hosts, "bastion", PICK_UNGROUPED), None);
        assert_eq!(drop_move(&hosts, "web", hosts::PICK_ALL), None);
        assert_eq!(drop_move(&hosts, "web", ""), None);
        assert_eq!(drop_move(&hosts, "gone", "home"), None);
    }

    #[test]
    fn undo_puts_the_host_back_in_its_previous_group_unless_it_was_deleted() {
        let hosts = vec![host("web", Some("eu"))];
        assert_eq!(undo_move(&hosts, "web", Some("prod".into())), Some(Some("prod".into())));
        assert_eq!(undo_move(&hosts, "web", None), Some(None));
        assert_eq!(undo_move(&hosts, "deleted", Some("prod".into())), None);
    }
}

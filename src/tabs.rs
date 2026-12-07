//! Open terminals: their order, which one is shown (or the vault), drag reordering, and the one Slint model that both
//! tab views render (pills in the title bar, rows in the sidebar), so the two can never disagree.

use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use slint::{Model, ModelRc, VecModel};

use crate::TabItem;
use crate::term_view::{Look, TermView};
use crate::text_raster::Fonts;

pub type TabId = i32;

/// Pointer travel, in logical pixels, before a press on a tab becomes a drag; less than that is a click.
const DRAG_START: f32 = 5.0;
/// Longest name kept for a renamed tab, in characters.
const TITLE_MAX: usize = 256;
/// Written under a shell's last output when it ends; the tab stays open.
const EXITED_NOTICE: &str = "[process exited]";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Local,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Running,
    Exited,
}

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
    pub fn label(&self) -> &str {
        self.custom_title.as_deref().unwrap_or(&self.title)
    }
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
        }
    }

    /// The rows both tab views show, in tab order.
    pub fn model(&self) -> ModelRc<TabItem> {
        ModelRc::from(self.model.clone())
    }

    pub fn active(&self) -> Active {
        self.active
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
    pub fn open(&mut self, mut view: TermView) -> TabId {
        let id = self.next_id;
        self.next_id += 1;
        view.set_look(self.look);
        if let Some((w, h, scale)) = self.size {
            view.resize(w, h, scale);
        }
        self.list.push(Tab { id, title: self.shell.clone(), custom_title: None, kind: Kind::Local, status: Status::Running });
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
        self.list.remove(at);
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
            if !view.running() {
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
            let title = title.as_deref().unwrap_or(&self.shell);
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
        if changed {
            self.sync();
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
        let target = self
            .list
            .iter()
            .filter(|t| t.id != id && self.extents.get(&t.id).is_some_and(|&(start, size)| start + size / 2.0 < centre))
            .count();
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
    }

    fn item(&self, index: usize, tab: &Tab) -> TabItem {
        let shortcut = match (index, self.apple) {
            (0..9, true) => format!("⌘{}", index + 1),
            (0..9, false) => format!("Ctrl+{}", index + 1),
            _ => String::new(),
        };
        TabItem {
            id: tab.id,
            title: tab.label().into(),
            sub: format!("Local · {}", self.shell).into(),
            monogram: monogram(&self.shell).into(),
            local: tab.kind == Kind::Local,
            running: tab.status == Status::Running,
            active: self.active == Active::Tab(tab.id),
            shortcut: shortcut.into(),
        }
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
    fn the_program_titles_its_tab_until_the_user_renames_it_and_an_empty_name_gives_it_back() {
        let mut tabs = Tabs::new(Fonts::load(None), false);
        let (view, _sent, tx) = view_on_wire();
        let id = tabs.open(view);
        tx.send(PtyEvent::Data(b"\x1b]0;htop\x07".to_vec())).unwrap();
        tabs.pump_all();
        assert_eq!(titles(&tabs), ["htop"]);
        tabs.rename(id, "  build box \u{7}");
        assert_eq!(titles(&tabs), ["build box"]);
        tx.send(PtyEvent::Data(b"\x1b]0;vim\x07".to_vec())).unwrap();
        tabs.pump_all();
        assert_eq!(titles(&tabs), ["build box"], "a rename wins over the program's title");
        tabs.rename(id, "   ");
        assert_eq!(titles(&tabs), ["vim"]);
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

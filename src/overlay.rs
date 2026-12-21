//! Popup menus, modals and toasts: the Rust side of the `Ov` global that `ui/overlays.slint` renders.
//!
//! Context menus. An element asks for its menu from Slint with the item it stands for and the window point to open at;
//! the right button going down, or Shift+F10 / the Menu key while it has focus:
//!
//! ```slint
//! TouchArea {
//!     pointer-event(e) => {
//!         if Ov.is-menu-press(e) {
//!             Ov.context-menu("host", item.id, self.absolute-position.x + self.mouse-x, self.absolute-position.y + self.mouse-y);
//!         }
//!     }
//! }
//! FocusScope {
//!     key-pressed(e) => {
//!         if Ov.is-menu-key(e) {
//!             Ov.context-menu("host", item.id, self.absolute-position.x, self.absolute-position.y + self.height);
//!             return accept;
//!         }
//!         return reject;
//!     }
//! }
//! ```
//!
//! The module owning that kind builds the rows and opens the menu there:
//!
//! ```ignore
//! overlay::on_context_menu("host", move |id, x, y| {
//!     let Some(ui) = weak.upgrade() else { return };
//!     let icons = ui.global::<Icons>();
//!     let items = vec![
//!         Item::new("connect", "Connect").icon(icons.get_terminal()).kbd("Enter"),
//!         Item::new("move", "Move to group").submenu(vec![Item::new("g1", "Production")]),
//!         Item::separator(),
//!         Item::new("reconnect", "Reconnect").disabled("connected"),
//!         Item::new("delete", "Delete host").danger().kbd("Del"),
//!     ];
//!     overlay::show_context_menu(&ui, x, y, items, move |picked| { /* a row id, a submenu row's included */ });
//! });
//! ```
//!
//! The menu opens right and down from the point and flips to the other side of it where the window has no room.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::{App, MenuPlace, MenuRow, Ov, Theme, ToastRow};

/// How long a toast stays before it leaves on its own; longer with an action button, so there is time to press it.
const TOAST_LIFETIME: Duration = Duration::from_millis(2800);
const TOAST_LIFETIME_ACTION: Duration = Duration::from_millis(5000);
/// How long a copied Secret Key stays on the clipboard.
const SECRET_ON_CLIPBOARD: Duration = Duration::from_secs(60);
const CLIPBOARD_RETRY: Duration = Duration::from_secs(2);
/// Slide-out time of a leaving toast, matching the UI's leave animation.
const TOAST_LEAVE: Duration = Duration::from_millis(200);
/// Fade-out time of a closed menu, matching the UI's leave animation: its child menu stays drawn until then.
const MENU_LEAVE: Duration = Duration::from_millis(120);
/// Fade-out time of a closed dialog, matching the UI's leave animation: its content stays mounted until then.
const MODAL_LEAVE: Duration = Duration::from_millis(160);
/// How long the pointer rests on a row before its child menu opens, and on another row before the open one closes;
/// the keys open and close child menus at once.
const SUBMENU_OPEN_DELAY: Duration = Duration::from_millis(110);
const SUBMENU_CLOSE_DELAY: Duration = Duration::from_millis(220);
/// Least distance, in logical px, between a menu and the window edge.
const MENU_MARGIN: f32 = 8.0;
/// Space between a parent menu and its child menu: negative, the child overlaps the parent's edge by 1 px. It sits
/// 4 px out from the parent row, which is 5 px (border and padding) in from the parent's edge.
const SUBMENU_GAP: f32 = -1.0;
/// Width of a plain menu opened without one of its own.
const MENU_W: f32 = 230.0;
/// The board's widths of context menus whose every row is fixed text, keyed by those rows (label, note, key; a
/// separator is all empty). Slint measures text up to a pixel wider than the browser, so such a menu sized from its
/// rows would come out a pixel wider than the board's; a menu with any data in it (a count, an address) sizes itself.
const BOARD_MENU_W: &[(&[(&str, &str, &str)], f32)] = &[(
    &[
        ("Copy fingerprint", "", ""),
        ("Show key details", "", ""),
        ("Create host from entry", "", ""),
        ("", "", ""),
        ("Forget key…", "asks again next time", ""),
    ],
    261.0,
)];

/// Where a menu opens: the trigger's bottom-left corner in logical px, or its bottom-right with `right`.
#[derive(Clone, Copy)]
pub struct Anchor {
    pub x: f32,
    pub y: f32,
    pub right: bool,
}

type SelHandler = Rc<dyn Fn(&str)>;
type ContextHandler = Rc<dyn Fn(&str, f32, f32)>;

/// One row of a context menu as callers build it (see the module docs).
pub struct Item {
    row: MenuRow,
    children: Vec<MenuRow>,
}

impl Item {
    /// A row that hands `id` to the menu's pick handler.
    pub fn new(id: &str, label: &str) -> Item {
        Item { row: MenuRow { id: id.into(), label: label.into(), ..Default::default() }, children: Vec::new() }
    }

    pub fn separator() -> Item {
        Item { row: MenuRow { sep: true, ..Default::default() }, children: Vec::new() }
    }

    /// A small title over the rows after it (11.5 px, semibold, dim); not clickable, and the keys pass over it.
    #[allow(dead_code, reason = "no menu has a heading yet")]
    pub fn heading(label: &str) -> Item {
        Item { row: MenuRow { label: label.into(), head: true, ..Default::default() }, children: Vec::new() }
    }

    pub fn icon(mut self, icon: slint::Image) -> Item {
        self.row.icon = icon;
        self
    }

    /// The icon in `color` rather than the row's muted one (a folder's blue).
    #[allow(dead_code, reason = "for the menus whose icons carry their own colour, such as folder rows")]
    pub fn tint(mut self, color: slint::Color) -> Item {
        self.row.tint = color;
        self
    }

    /// The row's shortcut, in a key cap at the right edge.
    pub fn kbd(mut self, keys: &str) -> Item {
        self.row.kbd = keys.into();
        self
    }

    /// Dim text on the right, before the shortcut if there is one.
    pub fn note(mut self, text: &str) -> Item {
        self.row.note = text.into();
        self
    }

    /// Shown dimmed and not clickable, with `why` on the right.
    pub fn disabled(mut self, why: &str) -> Item {
        self.row.disabled = true;
        self.row.note = why.into();
        self.row.kbd = "".into();
        self
    }

    /// Red text and icon: the row destroys something.
    pub fn danger(mut self) -> Item {
        self.row.danger = true;
        self
    }

    /// A tick on the right.
    #[allow(dead_code, reason = "no context menu ticks a row yet")]
    pub fn check(mut self, on: bool) -> Item {
        self.row.check = on;
        self
    }

    /// Rows of a child menu that opens beside this one; picking one of them reaches the menu's pick handler. One level:
    /// a child's own children are dropped.
    pub fn submenu(mut self, children: Vec<Item>) -> Item {
        self.row.submenu = true;
        self.children = children.into_iter().map(|c| c.row).collect();
        self
    }
}

thread_local! {
    /// The secret put on the clipboard last, until it is cleared from there.
    static COPIED_SECRET: RefCell<Option<Zeroizing<String>>> = const { RefCell::new(None) };
    static CLEAR_SECRET: Timer = Timer::default();
    /// What each select list (by its `sid`) does with a picked value, and with its search text.
    static SEL_PICK: RefCell<HashMap<String, SelHandler>> = RefCell::new(HashMap::new());
    static SEL_FILTER: RefCell<HashMap<String, SelHandler>> = RefCell::new(HashMap::new());
    /// What each kind of element (`Ov.context-menu`'s first argument) does when its context menu is asked for.
    static CONTEXT: RefCell<HashMap<String, ContextHandler>> = RefCell::new(HashMap::new());
    /// Child-menu rows of the open menu, by the index of their parent row.
    static SUBMENUS: RefCell<Vec<Vec<MenuRow>>> = const { RefCell::new(Vec::new()) };
    static ON_PICK: RefCell<Option<Box<dyn Fn(String)>>> = const { RefCell::new(None) };
    static ON_ACCEPT: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
    static TOASTS: Rc<VecModel<ToastRow>> = Rc::default();
    static TOAST_ACTIONS: RefCell<HashMap<i32, Box<dyn Fn()>>> = RefCell::new(HashMap::new());
    static NEXT_TOAST: Cell<i32> = const { Cell::new(1) };
    /// The window, for the motion scale the toast timers follow.
    static UI: RefCell<Option<slint::Weak<App>>> = const { RefCell::new(None) };
}

/// `d` as the UI's transitions run it: stretched by `Theme.motion-scale` (the screenshot harness slows motion with it),
/// so a timer that ends with an animation still ends with it.
fn paced(d: Duration) -> Duration {
    let scale = UI.with(|u| u.borrow().as_ref().and_then(slint::Weak::upgrade).map(|ui| ui.global::<Theme>().get_motion_scale()));
    d.mul_f32(scale.filter(|s| s.is_finite() && *s > 0.0).unwrap_or(1.0))
}

/// Milliseconds of `d`, as a Slint `duration` property takes them.
fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Connects the `Ov` callbacks. Call once after the window exists.
pub fn install(ui: &App) {
    UI.with(|u| *u.borrow_mut() = Some(ui.as_weak()));
    let ov = ui.global::<Ov>();
    ov.set_toasts(ModelRc::from(TOASTS.with(Rc::clone)));
    ov.set_modal_leave(millis(MODAL_LEAVE));
    ov.set_submenu_open_delay(millis(SUBMENU_OPEN_DELAY));
    ov.set_submenu_close_delay(millis(SUBMENU_CLOSE_DELAY));

    let weak = ui.as_weak();
    ov.on_menu_pick(move |id| {
        if let Some(ui) = weak.upgrade() {
            ui.global::<Ov>().set_pop_open(false);
            // The child menu fades out with its parent; then nothing is open, unless the pick opened another menu.
            let weak = ui.as_weak();
            Timer::single_shot(paced(MENU_LEAVE), move || {
                if let Some(ui) = weak.upgrade() {
                    let ov = ui.global::<Ov>();
                    if !ov.get_pop_open() {
                        ov.set_sub_parent(-1);
                    }
                }
            });
        }
        // Taken before the call so the handler may open another menu.
        let handler = ON_PICK.with(|h| h.borrow_mut().take());
        if let Some(handler) = handler {
            handler(id.to_string());
        }
    });
    ov.on_submenu_open({
        let weak = ui.as_weak();
        move |index| {
            let Some(ui) = weak.upgrade() else { return };
            let rows = SUBMENUS.with(|s| usize::try_from(index).ok().and_then(|i| s.borrow().get(i).cloned()).unwrap_or_default());
            ui.global::<Ov>().set_sub_menu(ModelRc::new(VecModel::from(rows)));
        }
    });
    ov.on_menu_step({
        let weak = ui.as_weak();
        move |sub, cur, dir| {
            let Some(ui) = weak.upgrade() else { return cur };
            let ov = ui.global::<Ov>();
            let rows: Vec<MenuRow> = if sub { ov.get_sub_menu() } else { ov.get_menu() }.iter().collect();
            menu_step(&rows, cur, dir)
        }
    });
    ov.on_place_at_pointer(|x, y, w, h, win_w, win_h| {
        let (x, y) = place_at_pointer((x, y), (w, h), (win_w, win_h));
        MenuPlace { x, y }
    });
    ov.on_place_submenu(|left, right, top, w, h, win_w, win_h| {
        let (x, y) = place_submenu((left, right), top, (w, h), (win_w, win_h));
        MenuPlace { x, y }
    });
    ov.on_context_menu(|kind, id, x, y| {
        // Taken out before the call so the handler may register another kind.
        let handler = CONTEXT.with(|c| c.borrow().get(kind.as_str()).cloned());
        if let Some(handler) = handler {
            handler(&id, x, y);
        }
    });
    ov.on_sel_pick(|id, value| run_select(&SEL_PICK, &id, &value));
    ov.on_sel_filter({
        let weak = ui.as_weak();
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            let id = ui.global::<Ov>().get_sel_id();
            run_select(&SEL_FILTER, &id, &query);
        }
    });
    ov.on_modal_accept(|| {
        let handler = ON_ACCEPT.with(|h| h.borrow_mut().take());
        if let Some(handler) = handler {
            handler();
        }
    });
    // A confirm cancelled or dismissed keeps nothing: what it held for its Accept (a password, say) goes.
    ov.on_modal_closed(|| ON_ACCEPT.with(|h| *h.borrow_mut() = None));
    ov.on_toast_dismiss(dismiss_toast);
    ov.on_toast_action(|id| {
        let action = TOAST_ACTIONS.with(|a| a.borrow_mut().remove(&id));
        if let Some(action) = action {
            action();
        }
        dismiss_toast(id);
    });
}

/// Opens a popup menu at `anchor`, `width` wide (the default without one); `on_pick` receives the picked row's id.
pub fn show_menu(ui: &App, anchor: Anchor, width: Option<f32>, rows: Vec<MenuRow>, on_pick: impl Fn(String) + 'static) {
    open_menu(ui, rows, Vec::new(), on_pick);
    let ov = ui.global::<Ov>();
    ov.set_pop_context(false);
    ov.set_pop_w(width.unwrap_or(MENU_W));
    ov.set_pop_x(anchor.x);
    ov.set_pop_y(anchor.y);
    ov.set_pop_right(anchor.right);
    ov.set_pop_open(true);
}

/// Opens a context menu at the window point `x`, `y` (the pointer, or below the focused element for a key);
/// `on_pick` receives the picked row's id, a child menu's rows included.
pub fn show_context_menu(ui: &App, x: f32, y: f32, items: Vec<Item>, on_pick: impl Fn(String) + 'static) {
    show_item_menu(ui, Anchor { x, y, right: false }, items, on_pick);
}

/// Opens a menu of context-menu rows (icons, key caps, child menus) under a button: `anchor` is its bottom-left corner,
/// or its bottom-right with `right`; the menu flips to the other side where the window has no room.
pub fn show_item_menu(ui: &App, anchor: Anchor, items: Vec<Item>, on_pick: impl Fn(String) + 'static) {
    let (rows, children): (Vec<MenuRow>, Vec<Vec<MenuRow>>) = items.into_iter().map(|item| (item.row, item.children)).unzip();
    let width = board_menu_width(&rows);
    open_menu(ui, rows, children, on_pick);
    let ov = ui.global::<Ov>();
    // 0 lets the menu size itself from its rows.
    ov.set_pop_w(width);
    ov.set_pop_context(true);
    ov.set_pop_x(anchor.x);
    ov.set_pop_y(anchor.y);
    ov.set_pop_right(anchor.right);
    ov.set_pop_open(true);
}

/// Makes a right-click (or the menu key) on an element of `kind` run `handler` with the element's id and the window
/// point to open its context menu at. Each screen registers its own kinds.
pub fn on_context_menu(kind: &str, handler: impl Fn(&str, f32, f32) + 'static) {
    CONTEXT.with(|c| c.borrow_mut().insert(kind.to_owned(), Rc::new(handler)));
}

fn open_menu(ui: &App, rows: Vec<MenuRow>, children: Vec<Vec<MenuRow>>, on_pick: impl Fn(String) + 'static) {
    ON_PICK.with(|h| *h.borrow_mut() = Some(Box::new(on_pick)));
    SUBMENUS.with(|s| *s.borrow_mut() = children);
    let ov = ui.global::<Ov>();
    ov.set_sub_parent(-1);
    ov.set_pop_cur(-1);
    ov.set_sub_cur(-1);
    ov.set_pop_kb(false);
    ov.set_menu(ModelRc::new(VecModel::from(rows)));
}

/// The board's width of a context menu of `rows` when every row is fixed text the board draws (BOARD_MENU_W), else 0.
fn board_menu_width(rows: &[MenuRow]) -> f32 {
    BOARD_MENU_W
        .iter()
        .find(|(key, _)| {
            key.len() == rows.len()
                && key.iter().zip(rows).all(|((label, note, kbd), row)| row.label.as_str() == *label && row.note.as_str() == *note && row.kbd.as_str() == *kbd)
        })
        .map_or(0.0, |(_, width)| *width)
}

/// A row the keyboard can land on: not a separator or a heading, and not disabled.
fn pickable(row: &MenuRow) -> bool {
    !row.sep && !row.head && !row.disabled
}

/// Keyboard step over a menu's rows: the next (`dir` 1) or previous (-1) pickable row after `cur`, wrapping past
/// either end; from -1 (nothing highlighted) the first or the last one. `cur` stays when no row is pickable.
fn menu_step(rows: &[MenuRow], cur: i32, dir: i32) -> i32 {
    let n = rows.len() as i32;
    let step = if dir < 0 { -1 } else { 1 };
    let start = if cur < 0 || cur >= n { if step > 0 { -1 } else { n } } else { cur };
    (1..=n)
        .map(|k| (start + step * k).rem_euclid(n.max(1)))
        .find(|&i| pickable(&rows[i as usize]))
        .unwrap_or(cur)
}

/// Where one side of a menu goes along an axis: from `at` towards the far edge when it fits there, else ending at
/// `at` (the menu flips to the near side), and in any case kept `MENU_MARGIN` inside `0..window`.
fn flip_into(at: f32, size: f32, window: f32) -> f32 {
    let start = if at + size <= window - MENU_MARGIN { at } else { at - size };
    keep_inside(start, size, window)
}

/// `start` moved the least it takes to keep a `size` span `MENU_MARGIN` inside `0..window`; a span larger than
/// the window starts at the margin.
fn keep_inside(start: f32, size: f32, window: f32) -> f32 {
    start.min(window - MENU_MARGIN - size).max(MENU_MARGIN)
}

/// Top-left corner of a context menu of `size` opened at the pointer `at` in a window of `window`: right and
/// down from the pointer, on the other side of it along an axis without room.
fn place_at_pointer(at: (f32, f32), size: (f32, f32), window: (f32, f32)) -> (f32, f32) {
    (flip_into(at.0, size.0, window.0), flip_into(at.1, size.1, window.1))
}

/// Top-left corner of a child menu of `size` beside a parent menu spanning `parent` (left, right): to its right,
/// else to its left, with its top at `top` (its first row level with the parent row) as far as the window allows.
fn place_submenu(parent: (f32, f32), top: f32, size: (f32, f32), window: (f32, f32)) -> (f32, f32) {
    let right = parent.1 + SUBMENU_GAP;
    let x = if right + size.0 <= window.0 - MENU_MARGIN { right } else { parent.0 - SUBMENU_GAP - size.0 };
    (keep_inside(x, size.0, window.0), keep_inside(top, size.1, window.1))
}

/// Makes the select list `sid` (a `Sel` trigger) run `on_pick` with the value picked from it. Each page registers
/// its own lists; a pick reaches only the list it came from.
pub fn on_sel_pick(sid: &str, on_pick: impl Fn(&str) + 'static) {
    SEL_PICK.with(|h| h.borrow_mut().insert(sid.to_owned(), Rc::new(on_pick)));
}

/// Makes the select list `sid` run `on_filter` with its search text as the user types.
pub fn on_sel_filter(sid: &str, on_filter: impl Fn(&str) + 'static) {
    SEL_FILTER.with(|h| h.borrow_mut().insert(sid.to_owned(), Rc::new(on_filter)));
}

/// Hands `text` (a picked value, or the search text) to the handler the select list `sid` registered.
fn run_select(handlers: &'static std::thread::LocalKey<RefCell<HashMap<String, SelHandler>>>, sid: &str, text: &str) {
    // Taken out before the call so the handler may register or open another list.
    let handler = handlers.with(|h| h.borrow().get(sid).cloned());
    if let Some(handler) = handler {
        handler(text);
    }
}

/// Shows the modal dialog with this id; the dialogs are children of `ModalHost`.
#[allow(dead_code, reason = "called by the screens that open dialogs")]
pub fn show_modal(ui: &App, id: &str) {
    let ov = ui.global::<Ov>();
    ov.set_modal_danger(false);
    ov.set_modal(id.into());
}

/// Shows the text confirm; `on_accept` runs when the confirm button is pressed.
#[allow(dead_code, reason = "called by the screens that ask for confirmation")]
pub fn show_confirm(ui: &App, title: &str, body: &str, confirm: &str, cancel: &str, danger: bool, on_accept: impl Fn() + 'static) {
    ON_ACCEPT.with(|h| *h.borrow_mut() = Some(Box::new(on_accept)));
    let ov = ui.global::<Ov>();
    ov.set_modal_title(title.into());
    ov.set_modal_body(body.into());
    ov.set_modal_confirm(confirm.into());
    ov.set_modal_cancel(cancel.into());
    ov.set_modal_danger(danger);
    ov.set_modal("confirm".into());
}

#[allow(dead_code, reason = "called by the screens that open dialogs")]
pub fn close_modal(ui: &App) {
    ui.global::<Ov>().set_modal("".into());
    ON_ACCEPT.with(|h| *h.borrow_mut() = None);
}

/// Shows a toast, with an optional action button `(label, handler)`.
#[allow(dead_code, reason = "called by the screens that report outcomes")]
pub fn toast(text: &str, action: Option<(&str, Box<dyn Fn()>)>) {
    push_toast(text, action, false);
}

/// Shows a toast marked as an error.
#[allow(dead_code, reason = "called by the screens that report failures")]
pub fn toast_error(text: &str) {
    push_toast(text, None, true);
}

/// Puts `text` on the clipboard and confirms with the toast `done`; a clipboard that refuses it is reported instead.
pub fn copy_text(text: &str, done: &str) {
    match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(text.to_owned())) {
        Ok(()) => toast(done, None),
        Err(_) => toast_error("Could not copy to the clipboard"),
    }
}

/// [`copy_text`] for a text that holds a Secret Key: it stays out of the clipboard history and of the clipboard Windows
/// shares between devices, and is cleared after [`SECRET_ON_CLIPBOARD`].
pub fn copy_secret(text: &str, done: &str) {
    let copied = arboard::Clipboard::new().and_then(|mut cb| {
        let set = cb.set();
        #[cfg(windows)]
        let set = arboard::SetExtWindows::exclude_from_history(arboard::SetExtWindows::exclude_from_cloud(set));
        set.text(text)
    });
    if copied.is_err() {
        return toast_error("Could not copy to the clipboard");
    }
    COPIED_SECRET.with(|c| *c.borrow_mut() = Some(Zeroizing::new(text.to_owned())));
    CLEAR_SECRET.with(|t| t.start(TimerMode::SingleShot, SECRET_ON_CLIPBOARD, clear_copied_secret));
    toast(done, None);
}

/// Clears the secret copied last from the clipboard, unless something else was copied since; tried again later while
/// another program holds the clipboard.
fn clear_copied_secret() {
    if !copied_secret_gone() {
        CLEAR_SECRET.with(|t| t.start(TimerMode::SingleShot, CLIPBOARD_RETRY, clear_copied_secret));
    }
}

/// The app quits: nothing would clear a copied secret after that.
pub fn clear_copied_secret_at_exit() {
    for _ in 0..10 {
        if copied_secret_gone() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Takes the copied secret off the clipboard; `false` when the clipboard could not be read or cleared now.
fn copied_secret_gone() -> bool {
    COPIED_SECRET.with(|copied| {
        let mut copied = copied.borrow_mut();
        let Some(secret) = copied.as_ref() else { return true };
        let gone = arboard::Clipboard::new().and_then(|mut clipboard| match clipboard.get_text().map(Zeroizing::new) {
            Ok(held) if held == *secret => clipboard.clear(),
            // Something else was copied since, perhaps not even a text.
            Ok(_) | Err(arboard::Error::ContentNotAvailable) => Ok(()),
            Err(e) => Err(e),
        });
        if gone.is_ok() {
            *copied = None;
        }
        gone.is_ok()
    })
}
fn push_toast(text: &str, action: Option<(&str, Box<dyn Fn()>)>, error: bool) {
    let id = NEXT_TOAST.with(|n| n.replace(n.get() + 1));
    let label = match action {
        Some((label, handler)) => {
            TOAST_ACTIONS.with(|a| a.borrow_mut().insert(id, handler));
            label.to_string()
        }
        None => String::new(),
    };
    let lifetime = if label.is_empty() { TOAST_LIFETIME } else { TOAST_LIFETIME_ACTION };
    TOASTS.with(|t| t.push(ToastRow { id, text: text.into(), action: label.into(), error, leaving: false }));
    Timer::single_shot(paced(lifetime), move || dismiss_toast(id));
}

/// Marks the toast as leaving, then removes it once the leave animation has played.
fn dismiss_toast(id: i32) {
    let found = TOASTS.with(|t| {
        let index = t.iter().position(|row| row.id == id)?;
        let mut row = t.row_data(index)?;
        if row.leaving {
            return None;
        }
        row.leaving = true;
        t.set_row_data(index, row);
        Some(())
    });
    if found.is_none() {
        return;
    }
    Timer::single_shot(paced(TOAST_LEAVE), move || {
        TOASTS.with(|t| {
            if let Some(index) = t.iter().position(|row| row.id == id) {
                t.remove(index);
            }
        });
        TOAST_ACTIONS.with(|a| a.borrow_mut().remove(&id));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pick_reaches_only_the_select_list_it_came_from() {
        let picked: Rc<RefCell<Vec<String>>> = Rc::default();
        for sid in ["font", "host-key"] {
            let picked = picked.clone();
            on_sel_pick(sid, move |value| picked.borrow_mut().push(format!("{sid}={value}")));
        }
        run_select(&SEL_PICK, "host-key", "id_ed25519");
        run_select(&SEL_PICK, "unknown", "ignored");
        assert_eq!(*picked.borrow(), ["host-key=id_ed25519"]);
    }

    /// A host-like menu: heading, two rows, a separator, a disabled row, a child-menu row, a danger row.
    fn menu() -> Vec<MenuRow> {
        vec![
            Item::heading("ovh-relay").row,
            Item::new("connect", "Connect").row,
            Item::new("tab", "Connect in new tab").row,
            Item::separator().row,
            Item::new("reconnect", "Reconnect").disabled("connected").row,
            Item::new("move", "Move to group").submenu(vec![Item::new("g1", "Production")]).row,
            Item::new("delete", "Delete host").danger().row,
        ]
    }

    #[test]
    fn arrow_keys_land_only_on_rows_that_can_be_picked() {
        let rows = menu();
        assert_eq!(menu_step(&rows, -1, 1), 1, "Down from nothing skips the heading");
        assert_eq!(menu_step(&rows, 2, 1), 5, "the separator and the disabled row are skipped");
        assert_eq!(menu_step(&rows, 5, -1), 2, "and skipped going up as well");
        assert_eq!(menu_step(&rows, -1, -1), 6, "Up from nothing lands on the last row");
    }

    #[test]
    fn arrow_keys_wrap_around_the_ends_of_a_menu() {
        let rows = menu();
        assert_eq!(menu_step(&rows, 6, 1), 1, "past the bottom, back to the first pickable row");
        assert_eq!(menu_step(&rows, 1, -1), 6, "past the top (a heading), round to the last row");
    }

    /// Known Hosts' entry menu, for an entry with a host name and for a hashed one.
    fn known_entry_menu(hashed: bool) -> Vec<MenuRow> {
        let new_host = Item::new("new", "Create host from entry");
        vec![
            Item::new("fingerprint", "Copy fingerprint").row,
            Item::new("details", "Show key details").row,
            if hashed { new_host.disabled("name is hashed") } else { new_host }.row,
            Item::separator().row,
            Item::new("forget", "Forget key…").danger().note("asks again next time").row,
        ]
    }

    #[test]
    fn only_a_menu_of_the_boards_fixed_text_takes_a_fixed_width() {
        assert!(board_menu_width(&known_entry_menu(false)) > 0.0, "every row is text the board draws");
        assert_eq!(board_menu_width(&known_entry_menu(true)), 0.0, "one row differs: the menu sizes itself to its text");
        assert_eq!(board_menu_width(&menu()), 0.0);
    }

    #[test]
    fn a_menu_with_nothing_pickable_keeps_the_highlight_where_it_is() {
        let rows = vec![Item::heading("Groups").row, Item::new("x", "Only").disabled("locked").row, Item::separator().row];
        assert_eq!(menu_step(&rows, -1, 1), -1);
        assert_eq!(menu_step(&[], -1, -1), -1);
    }

    const WINDOW: (f32, f32) = (1000.0, 600.0);
    const MENU: (f32, f32) = (236.0, 200.0);

    #[test]
    fn a_context_menu_opens_right_and_down_from_the_pointer_when_it_fits() {
        assert_eq!(place_at_pointer((300.0, 100.0), MENU, WINDOW), (300.0, 100.0));
    }

    #[test]
    fn a_context_menu_flips_to_the_other_side_of_the_pointer_near_the_right_or_bottom_edge() {
        assert_eq!(place_at_pointer((900.0, 100.0), MENU, WINDOW), (900.0 - 236.0, 100.0), "no room on the right");
        assert_eq!(place_at_pointer((300.0, 550.0), MENU, WINDOW), (300.0, 350.0), "no room below");
        assert_eq!(place_at_pointer((900.0, 550.0), MENU, WINDOW), (664.0, 350.0), "corner: both flip");
    }

    #[test]
    fn a_context_menu_never_leaves_the_window() {
        // Flipping is not enough near the opposite edge of a small window: the menu is pushed back inside.
        let small = (400.0, 300.0);
        let inside = |(x, y): (f32, f32)| x >= MENU_MARGIN && x + MENU.0 <= small.0 - MENU_MARGIN && y >= MENU_MARGIN && y + MENU.1 <= small.1 - MENU_MARGIN;
        assert!(inside(place_at_pointer((200.0, 150.0), MENU, small)));
        // A menu larger than the window starts at its top-left margin rather than off-screen.
        assert_eq!(place_at_pointer((50.0, 50.0), (500.0, 400.0), small), (MENU_MARGIN, MENU_MARGIN));
        // A pointer outside the window (a stale point after a resize) still lands the menu inside.
        let (x, y) = place_at_pointer((-40.0, 2000.0), MENU, WINDOW);
        assert_eq!(x, MENU_MARGIN);
        assert!(y + MENU.1 <= WINDOW.1 - MENU_MARGIN);
    }

    #[test]
    fn a_child_menu_opens_right_of_its_parent_with_its_first_row_level_with_the_parent_row() {
        assert_eq!(place_submenu((100.0, 336.0), 140.0, MENU, WINDOW), (336.0 + SUBMENU_GAP, 140.0));
    }

    #[test]
    fn a_child_menu_without_room_on_the_right_opens_left_of_its_parent() {
        assert_eq!(place_submenu((700.0, 936.0), 140.0, MENU, WINDOW), (700.0 - SUBMENU_GAP - 236.0, 140.0));
    }

    #[test]
    fn a_child_menu_of_a_low_row_moves_up_to_stay_inside_the_window() {
        let (_, y) = place_submenu((100.0, 336.0), 500.0, MENU, WINDOW);
        assert_eq!(y, WINDOW.1 - MENU_MARGIN - MENU.1);
    }
}

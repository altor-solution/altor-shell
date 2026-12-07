//! Popup menus, modals and toasts: the Rust side of the `Ov` global that `ui/overlays.slint` renders.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Model, ModelRc, Timer, VecModel};

use crate::{App, MenuRow, Ov, ToastRow};

/// How long a toast stays before it leaves on its own.
const TOAST_LIFETIME: Duration = Duration::from_secs(4);
/// Slide-out time of a leaving toast, matching the UI's leave animation.
const TOAST_LEAVE: Duration = Duration::from_millis(220);

/// Where a menu opens: the trigger's bottom-left corner in logical px, or its bottom-right with `right`.
#[derive(Clone, Copy)]
pub struct Anchor {
    pub x: f32,
    pub y: f32,
    pub right: bool,
}

type SelHandler = Rc<dyn Fn(&str)>;

thread_local! {
    /// What each select list (by its `sid`) does with a picked value, and with its search text.
    static SEL_PICK: RefCell<HashMap<String, SelHandler>> = RefCell::new(HashMap::new());
    static SEL_FILTER: RefCell<HashMap<String, SelHandler>> = RefCell::new(HashMap::new());
    static ON_PICK: RefCell<Option<Box<dyn Fn(String)>>> = const { RefCell::new(None) };
    static ON_ACCEPT: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
    static TOASTS: Rc<VecModel<ToastRow>> = Rc::default();
    static TOAST_ACTIONS: RefCell<HashMap<i32, Box<dyn Fn()>>> = RefCell::new(HashMap::new());
    static NEXT_TOAST: Cell<i32> = const { Cell::new(1) };
}

/// Connects the `Ov` callbacks. Call once after the window exists.
pub fn install(ui: &App) {
    let ov = ui.global::<Ov>();
    ov.set_toasts(ModelRc::from(TOASTS.with(Rc::clone)));

    let weak = ui.as_weak();
    ov.on_menu_pick(move |id| {
        if let Some(ui) = weak.upgrade() {
            ui.global::<Ov>().set_pop_open(false);
        }
        // Taken before the call so the handler may open another menu.
        let handler = ON_PICK.with(|h| h.borrow_mut().take());
        if let Some(handler) = handler {
            handler(id.to_string());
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
    ov.on_toast_dismiss(dismiss_toast);
    ov.on_toast_action(|id| {
        let action = TOAST_ACTIONS.with(|a| a.borrow_mut().remove(&id));
        if let Some(action) = action {
            action();
        }
        dismiss_toast(id);
    });
}

/// Opens a popup menu at `anchor`; `on_pick` receives the picked row's id.
#[allow(dead_code, reason = "called by the screens that open menus")]
pub fn show_menu(ui: &App, anchor: Anchor, rows: Vec<MenuRow>, on_pick: impl Fn(String) + 'static) {
    ON_PICK.with(|h| *h.borrow_mut() = Some(Box::new(on_pick)));
    let ov = ui.global::<Ov>();
    ov.set_menu(ModelRc::new(VecModel::from(rows)));
    ov.set_pop_x(anchor.x);
    ov.set_pop_y(anchor.y);
    ov.set_pop_right(anchor.right);
    ov.set_pop_open(true);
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

fn push_toast(text: &str, action: Option<(&str, Box<dyn Fn()>)>, error: bool) {
    let id = NEXT_TOAST.with(|n| n.replace(n.get() + 1));
    let label = match action {
        Some((label, handler)) => {
            TOAST_ACTIONS.with(|a| a.borrow_mut().insert(id, handler));
            label.to_string()
        }
        None => String::new(),
    };
    TOASTS.with(|t| t.push(ToastRow { id, text: text.into(), action: label.into(), error, leaving: false }));
    Timer::single_shot(TOAST_LIFETIME, move || dismiss_toast(id));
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
    Timer::single_shot(TOAST_LEAVE, move || {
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
}

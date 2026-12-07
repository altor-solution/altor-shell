//! The window's single winit event filter (winit allows one per window, so every winit-level concern goes through
//! `install`) and the IME calls Slint makes only for its own text fields.
//!
//! Slint turns input-method events into composition events that a `FocusScope` rejects, so a terminal behind one
//! never sees committed text. While the terminal has focus the filter takes those events itself: composition is
//! drawn at the cursor, committed text goes to the shell.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use slint::ComponentHandle;
use slint::winit_030::winit::dpi::{PhysicalPosition, PhysicalSize};
use slint::winit_030::winit::event::{Ime, WindowEvent};
use slint::winit_030::winit::keyboard::{Key, NamedKey};
use slint::winit_030::{EventResult, WinitWindowAccessor};

use crate::App;
use crate::tabs::Tabs;
use crate::term_view::TermView;

/// Registers the window's event filter. `focused` is true while the terminal has keyboard focus.
pub fn install(ui: &App, tabs: Rc<RefCell<Tabs>>, focused: Rc<Cell<bool>>) {
    ui.window().on_winit_window_event(move |_window, event| {
        // AppKit puts the traffic lights back at their own position whenever the window's size changes.
        #[cfg(target_os = "macos")]
        if matches!(event, WindowEvent::Resized(_)) {
            crate::window::place_traffic_lights(_window);
        }
        // Winit events are dispatched from the event loop, never while a surface callback or the frame timer holds
        // the tabs.
        match tabs.try_borrow_mut() {
            Ok(mut t) => dispatch(event, focused.get(), &mut t),
            Err(_) => EventResult::Propagate,
        }
    });
}

/// Hands the event to the shown terminal, looked up again for every event so that composition and committed text
/// always land in the tab that is shown now. With the vault shown there is no terminal and the app keeps the event.
fn dispatch(event: &WindowEvent, focused: bool, tabs: &mut Tabs) -> EventResult {
    match tabs.active_view_mut() {
        Some(view) => route(event, focused, view),
        None => EventResult::Propagate,
    }
}

/// What the filter does with one event: input-method events and the key presses the input method consumes belong
/// to the terminal while it has focus; everything else, and everything while it does not, goes on to Slint so the
/// app's own text fields keep their input method.
fn route(event: &WindowEvent, focused: bool, view: &mut TermView) -> EventResult {
    if !focused {
        return EventResult::Propagate;
    }
    match event {
        WindowEvent::Ime(Ime::Preedit(text, caret)) => view.ime_preedit(text, *caret),
        WindowEvent::Ime(Ime::Commit(text)) => view.ime_commit(text),
        WindowEvent::Ime(Ime::Disabled) => view.ime_preedit("", None),
        WindowEvent::Ime(Ime::Enabled) => {}
        // Windows reports keys the input method is composing with as `Process` while still delivering the key
        // event; typing them as well would double every composed character. Other platforms never send it.
        WindowEvent::KeyboardInput { event, .. } if event.logical_key == Key::Named(NamedKey::Process) => {}
        _ => return EventResult::Propagate,
    }
    EventResult::PreventDefault
}

/// Turns the input method on for the terminal and anchors its candidate window at `rect` (physical window pixels:
/// x, y, width, height). The anchor is set again after every enable: some input methods forget it when the input
/// method is toggled off and on.
pub fn enable_ime(window: &slint::Window, rect: [f32; 4]) {
    window.with_winit_window(|w| {
        w.set_ime_allowed(true);
        place(w, rect);
    });
}

/// Moves the candidate-window anchor to `rect` (physical window pixels: x, y, width, height).
pub fn place_ime(window: &slint::Window, rect: [f32; 4]) {
    window.with_winit_window(|w| place(w, rect));
}

fn place(w: &slint::winit_030::winit::window::Window, [x, y, width, height]: [f32; 4]) {
    w.set_ime_cursor_area(PhysicalPosition::new(x, y), PhysicalSize::new(width, height));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term_view::view_on_wire;

    fn ime(e: Ime) -> WindowEvent {
        WindowEvent::Ime(e)
    }

    #[test]
    fn composed_text_reaches_the_shell_only_when_committed_while_the_terminal_has_focus() {
        let (mut v, sent, _tx) = view_on_wire();
        assert_eq!(route(&ime(Ime::Enabled), true, &mut v), EventResult::PreventDefault);
        assert_eq!(route(&ime(Ime::Preedit("Vieej".into(), Some((5, 5)))), true, &mut v), EventResult::PreventDefault);
        assert!(sent.borrow().is_empty(), "composition must not reach the shell");
        assert_eq!(route(&ime(Ime::Preedit(String::new(), None)), true, &mut v), EventResult::PreventDefault);
        assert_eq!(route(&ime(Ime::Commit("Việt".into())), true, &mut v), EventResult::PreventDefault);
        assert_eq!(String::from_utf8_lossy(&sent.borrow()), "Việt", "committed exactly once");
    }

    #[test]
    fn without_terminal_focus_the_input_method_stays_with_the_app() {
        let (mut v, sent, _tx) = view_on_wire();
        assert_eq!(route(&ime(Ime::Commit("日本語".into())), false, &mut v), EventResult::Propagate);
        assert_eq!(route(&ime(Ime::Preedit("にほ".into(), None)), false, &mut v), EventResult::Propagate);
        assert!(sent.borrow().is_empty());
    }

    #[test]
    fn composition_and_commits_reach_only_the_tab_shown_at_that_moment() {
        let mut tabs = Tabs::new(crate::text_raster::Fonts::load(None), false);
        let wires: Vec<_> = (0..3)
            .map(|_| {
                let (v, sent, tx) = view_on_wire();
                tabs.open(v);
                (sent, tx)
            })
            .collect();
        let text = |i: usize| String::from_utf8_lossy(&wires[i].0.borrow()).into_owned();

        // Tab 3 is shown (the last opened): a Telex commit lands there and nowhere else.
        dispatch(&ime(Ime::Preedit("Tieeng".into(), None)), true, &mut tabs);
        assert_eq!(dispatch(&ime(Ime::Commit("Tiếng".into())), true, &mut tabs), EventResult::PreventDefault);
        assert_eq!((text(0), text(1), text(2)), (String::new(), String::new(), "Tiếng".into()));

        // Switching to tab 1 mid-composition: the rest of the composition and its commit go to tab 1.
        dispatch(&ime(Ime::Preedit("にほ".into(), None)), true, &mut tabs);
        tabs.activate_nth(0);
        assert_eq!(dispatch(&ime(Ime::Commit("日本".into())), true, &mut tabs), EventResult::PreventDefault);
        assert_eq!((text(0), text(1), text(2)), ("日本".into(), String::new(), "Tiếng".into()));

        // With the vault shown no terminal takes input-method text.
        tabs.activate(crate::tabs::Active::Vault);
        assert_eq!(dispatch(&ime(Ime::Commit("x".into())), true, &mut tabs), EventResult::Propagate);
        assert_eq!(text(0), "日本");
    }

    #[test]
    fn other_window_events_go_on_to_slint() {
        let (mut v, _sent, _tx) = view_on_wire();
        assert_eq!(route(&WindowEvent::Focused(true), true, &mut v), EventResult::Propagate);
        assert_eq!(route(&WindowEvent::CloseRequested, true, &mut v), EventResult::Propagate);
    }
}

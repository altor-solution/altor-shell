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
use crate::term_view::TermView;

/// Registers the window's event filter. `focused` is true while the terminal has keyboard focus.
pub fn install(ui: &App, view: Rc<RefCell<TermView>>, focused: Rc<Cell<bool>>) {
    ui.window().on_winit_window_event(move |_, event| {
        // Winit events are dispatched from the event loop, never while a surface callback or the frame timer holds
        // the view.
        match view.try_borrow_mut() {
            Ok(mut v) => route(event, focused.get(), &mut v),
            Err(_) => EventResult::Propagate,
        }
    });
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
    fn other_window_events_go_on_to_slint() {
        let (mut v, _sent, _tx) = view_on_wire();
        assert_eq!(route(&WindowEvent::Focused(true), true, &mut v), EventResult::Propagate);
        assert_eq!(route(&WindowEvent::CloseRequested, true, &mut v), EventResult::Propagate);
    }
}

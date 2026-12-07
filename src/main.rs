//! altor-shell desktop app: one window hosting a local terminal.

mod overlay;
mod term_view;
mod text_raster;
mod winit_hook;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::theme::{ThemeMode, font};
use slint::{Timer, TimerMode};

use term_view::TermView;

slint::include_modules!();

fn apply_theme(ui: &App, mode: ThemeMode) {
    let t = ui.global::<Theme>();
    t.set_dark(mode == ThemeMode::Dark);
    t.set_sans(font::SANS.into());
}

fn main() -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new().backend_name("winit".into()).renderer_name("femtovg".into()).select()?;

    let ui = App::new()?;
    apply_theme(&ui, ThemeMode::Dark);
    ui.set_apple(cfg!(target_os = "macos"));
    overlay::install(&ui);

    let view = Rc::new(RefCell::new(TermView::new(text_raster::Fonts::load())));
    wire(&ui, &view);

    // ALTOR_IME=textinput composes through a hidden text field at the cursor instead of the window's event filter.
    ui.set_ime_textinput(std::env::var("ALTOR_IME").is_ok_and(|v| v == "textinput"));
    let focused = Rc::new(Cell::new(false));
    let anchor = Rc::new(Cell::new([0.0f32; 4]));
    winit_hook::install(&ui, view.clone(), focused.clone());
    wire_ime(&ui, &view, &focused, &anchor);

    // Pumps the shell and hands its picture to Slint at most once per frame.
    let frames = Timer::default();
    {
        let (view, weak, focused, anchor) = (view.clone(), ui.as_weak(), focused.clone(), anchor.clone());
        frames.start(TimerMode::Repeated, Duration::from_millis(16), move || {
            // A tick that lands while a surface callback holds the view is skipped; the next one catches up.
            let Ok(mut v) = view.try_borrow_mut() else { return };
            if !v.running() {
                v.ensure_started();
            }
            v.tick();
            if let (Some(img), Some(ui)) = (v.image_if_due(), weak.upgrade()) {
                ui.set_term_frame(img);
            }
            if let Some(ui) = weak.upgrade() {
                follow_cursor(&ui, &v, focused.get(), &anchor);
            }
        });
    }

    ui.run()
}

/// Keeps the input method's candidate window on the terminal cursor; `anchor` is the last rectangle handed over.
fn follow_cursor(ui: &App, v: &TermView, focused: bool, anchor: &Cell<[f32; 4]>) {
    if ui.get_ime_textinput() {
        let rect = v.ime_cursor_rect(0.0, 0.0);
        if rect != anchor.replace(rect) {
            let [x, y, width, height] = rect;
            ui.set_term_ime_area(ImeArea { x, y, width, height });
        }
    } else if focused {
        let rect = v.ime_cursor_rect(ui.get_term_x(), ui.get_term_y());
        if rect != anchor.replace(rect) {
            winit_hook::place_ime(ui.window(), rect);
        }
    }
}

/// Input-method callbacks: terminal focus for the window's event filter, or the hidden text field's keys,
/// composition and commits.
fn wire_ime(ui: &App, view: &Rc<RefCell<TermView>>, focused: &Rc<Cell<bool>>, anchor: &Rc<Cell<[f32; 4]>>) {
    ui.on_term_focus_changed({
        let (view, focused, anchor, weak) = (view.clone(), focused.clone(), anchor.clone(), ui.as_weak());
        move |has| {
            focused.set(has);
            if !has {
                // Focus went elsewhere in the app: an unfinished composition is abandoned.
                if let Ok(mut v) = view.try_borrow_mut() {
                    v.ime_preedit("", None);
                }
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let rect = view.try_borrow().map_or(anchor.get(), |v| v.ime_cursor_rect(ui.get_term_x(), ui.get_term_y()));
            anchor.set(rect);
            winit_hook::enable_ime(ui.window(), rect);
        }
    });
    ui.on_term_capture_key({
        let view = view.clone();
        move |text, mods| !term_view::is_plain_text(&text, mods) && view.try_borrow_mut().is_ok_and(|mut v| v.key(&text, mods))
    });
    ui.on_term_ime_preedit({
        let view = view.clone();
        move |text| {
            if let Ok(mut v) = view.try_borrow_mut() {
                // The hidden field reports no caret; it sits after the composition.
                v.ime_preedit(&text, Some((text.len(), text.len())));
            }
        }
    });
    ui.on_term_ime_commit({
        let view = view.clone();
        move |text| {
            if let Ok(mut v) = view.try_borrow_mut() {
                v.ime_commit(&text);
            }
        }
    });
}

/// Surface callbacks into the terminal view. Each pushes the repainted picture straight away so the pointer and
/// resizes feel immediate; a callback that lands while the view is already borrowed is dropped.
fn wire(ui: &App, view: &Rc<RefCell<TermView>>) {
    let push = {
        let weak = ui.as_weak();
        move |v: &mut TermView| {
            if let Some(ui) = weak.upgrade() {
                ui.set_term_frame(v.image());
            }
        }
    };

    ui.on_term_resized({
        let (view, push) = (view.clone(), push.clone());
        move |w, h, scale| {
            if let Ok(mut v) = view.try_borrow_mut() {
                v.resize(w, h, scale);
                push(&mut v);
            }
        }
    });
    ui.on_term_pointer({
        let (view, push) = (view.clone(), push.clone());
        move |kind, x, y| {
            if let Ok(mut v) = view.try_borrow_mut() {
                v.pointer(kind, x, y);
                push(&mut v);
            }
        }
    });
    ui.on_term_wheel({
        let (view, push) = (view.clone(), push.clone());
        move |dy| {
            if let Ok(mut v) = view.try_borrow_mut() {
                v.wheel(dy);
                push(&mut v);
            }
        }
    });
    ui.on_term_key({
        let view = view.clone();
        move |text, mods| view.try_borrow_mut().is_ok_and(|mut v| v.key(&text, mods))
    });
}

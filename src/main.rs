//! altor-shell desktop app: one window hosting a local terminal.

mod term_view;
mod text_raster;

use std::cell::RefCell;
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

    let view = Rc::new(RefCell::new(TermView::new(text_raster::Fonts::load())));
    wire(&ui, &view);

    // Pumps the shell and hands its picture to Slint at most once per frame.
    let frames = Timer::default();
    {
        let (view, weak) = (view.clone(), ui.as_weak());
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
        });
    }

    ui.run()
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

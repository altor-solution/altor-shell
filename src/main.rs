//! altor-shell desktop app: one window with a title bar, a sidebar and any number of local terminals in tabs.

mod overlay;
mod tabs;
mod term_view;
mod text_raster;
mod window;
mod winit_hook;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::settings::{self, AppTheme};
use altor_shell_core::theme::{ThemeMode, font, terminal_theme};
use slint::winit_030::WinitWindowAccessor;
use slint::winit_030::winit::window::Theme as OsTheme;
use slint::{Timer, TimerMode};

use tabs::{Active, Tabs};
use term_view::{Look, TermView};

slint::include_modules!();

fn apply_theme(ui: &App, mode: ThemeMode) {
    let t = ui.global::<Theme>();
    t.set_dark(mode == ThemeMode::Dark);
    t.set_sans(font::SANS.into());
}

/// The colour scheme `choice` asks for; System reads the OS's (dark when it cannot tell).
fn app_mode(ui: &App, choice: AppTheme) -> ThemeMode {
    match choice {
        AppTheme::Dark => ThemeMode::Dark,
        AppTheme::Light => ThemeMode::Light,
        AppTheme::System => match ui.window().with_winit_window(|w| w.theme()).flatten() {
            Some(OsTheme::Light) => ThemeMode::Light,
            _ => ThemeMode::Dark,
        },
    }
}

/// What the callbacks share: the tabs, whether the terminal has keyboard focus, and the last rectangle the input
/// method's candidate window was anchored to.
#[derive(Clone)]
struct Shared {
    tabs: Rc<RefCell<Tabs>>,
    focused: Rc<Cell<bool>>,
    anchor: Rc<Cell<[f32; 4]>>,
}

fn main() -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("femtovg".into())
        .with_winit_window_attributes_hook(window::attributes)
        .select()?;

    let ui = App::new()?;
    let path = settings::default_path();
    let settings = path.as_deref().map(settings::load).unwrap_or_default();
    apply_theme(&ui, app_mode(&ui, settings.app_theme));
    let apple = cfg!(target_os = "macos");
    ui.set_apple(apple);
    ui.set_frameless(cfg!(windows));
    ui.set_tabs_position(match settings.terminal_tabs_position {
        settings::TabsPosition::Top => TabsPosition::Top,
        settings::TabsPosition::Sidebar => TabsPosition::Sidebar,
    });
    overlay::install(&ui);
    wire_window(&ui);

    let shared = Shared {
        tabs: Rc::new(RefCell::new(Tabs::new(text_raster::Fonts::load(settings.font_family.as_deref()), apple))),
        focused: Rc::new(Cell::new(false)),
        anchor: Rc::new(Cell::new([0.0f32; 4])),
    };
    shared.tabs.borrow_mut().set_look(Look::new(settings.clamped_font_size(), terminal_theme(&settings.terminal_theme)));
    ui.set_tabs(shared.tabs.borrow().model());
    shared.tabs.borrow_mut().new_local();
    show_active(&ui, &shared);
    wire(&ui, &shared);
    wire_tabs(&ui, &shared);

    // ALTOR_IME=textinput composes through a hidden text field at the cursor instead of the window's event filter.
    ui.set_ime_textinput(std::env::var("ALTOR_IME").is_ok_and(|v| v == "textinput"));
    winit_hook::install(&ui, shared.tabs.clone(), shared.focused.clone());
    wire_ime(&ui, &shared);

    // Pumps every shell and hands the shown one's picture to Slint at most once per frame.
    let frames = Timer::default();
    {
        let (shared, weak) = (shared.clone(), ui.as_weak());
        frames.start(TimerMode::Repeated, Duration::from_millis(16), move || {
            // A tick that lands while a callback holds the tabs is skipped; the next one catches up.
            let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
            tabs.pump_all();
            let (Some(ui), Some(v)) = (weak.upgrade(), tabs.active_view_mut()) else { return };
            if let Some(img) = v.image_if_due() {
                ui.set_term_frame(img);
            }
            follow_cursor(&ui, v, shared.focused.get(), &shared.anchor);
        });
    }

    // The OS scheme can change while the app runs, and the window may not exist yet at boot: follow it by polling.
    let follow_os = Timer::default();
    if settings.app_theme == AppTheme::System {
        let weak = ui.as_weak();
        follow_os.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(ui) = weak.upgrade() else { return };
            let dark = app_mode(&ui, AppTheme::System) == ThemeMode::Dark;
            if ui.global::<Theme>().get_dark() != dark {
                ui.global::<Theme>().set_dark(dark);
            }
        });
    }

    ui.run()
}

/// Puts what `tabs` shows on screen: the vault page, or the shown terminal's picture with the input method's
/// candidate window moved to that terminal's cursor.
fn show_active(ui: &App, shared: &Shared) {
    let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
    ui.set_vault_shown(tabs.active() == Active::Vault);
    let Some(v) = tabs.active_view_mut() else { return };
    ui.set_term_frame(v.image());
    if shared.focused.get() && !ui.get_ime_textinput() {
        let rect = v.ime_cursor_rect(ui.get_term_x(), ui.get_term_y());
        shared.anchor.set(rect);
        winit_hook::place_ime(ui.window(), rect);
    }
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

/// Runs `f` on the shown terminal; `None` while the vault is shown or a callback already holds the tabs.
fn with_active<R>(shared: &Shared, f: impl FnOnce(&mut TermView) -> R) -> Option<R> {
    let mut tabs = shared.tabs.try_borrow_mut().ok()?;
    tabs.active_view_mut().map(f)
}

/// Input-method callbacks: terminal focus for the window's event filter, or the hidden text field's keys,
/// composition and commits. All of them go to the terminal shown at the time.
fn wire_ime(ui: &App, shared: &Shared) {
    ui.on_term_focus_changed({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |has| {
            shared.focused.set(has);
            if !has {
                // Focus went elsewhere in the app: an unfinished composition is abandoned.
                with_active(&shared, |v| v.ime_preedit("", None));
                return;
            }
            let Some(ui) = weak.upgrade() else { return };
            let rect = with_active(&shared, |v| v.ime_cursor_rect(ui.get_term_x(), ui.get_term_y())).unwrap_or(shared.anchor.get());
            shared.anchor.set(rect);
            winit_hook::enable_ime(ui.window(), rect);
        }
    });
    ui.on_term_capture_key({
        let shared = shared.clone();
        move |text, mods| !term_view::is_plain_text(&text, mods) && with_active(&shared, |v| v.key(&text, mods)).unwrap_or(false)
    });
    ui.on_term_ime_preedit({
        let shared = shared.clone();
        // The hidden field reports no caret; it sits after the composition.
        move |text| {
            with_active(&shared, |v| v.ime_preedit(&text, Some((text.len(), text.len()))));
        }
    });
    ui.on_term_ime_commit({
        let shared = shared.clone();
        move |text| {
            with_active(&shared, |v| v.ime_commit(&text));
        }
    });
}

/// Surface callbacks into the shown terminal. Each pushes the repainted picture straight away so the pointer and
/// resizes feel immediate; a callback that lands while the tabs are already borrowed is dropped.
fn wire(ui: &App, shared: &Shared) {
    let push = {
        let weak = ui.as_weak();
        move |v: &mut TermView| {
            if let Some(ui) = weak.upgrade() {
                ui.set_term_frame(v.image());
            }
        }
    };

    ui.on_term_resized({
        let (shared, push) = (shared.clone(), push.clone());
        move |w, h, scale| {
            let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
            tabs.resize(w, h, scale);
            if let Some(v) = tabs.active_view_mut() {
                push(v);
            }
        }
    });
    ui.on_term_pointer({
        let (shared, push) = (shared.clone(), push.clone());
        move |kind, x, y| {
            with_active(&shared, |v| {
                v.pointer(kind, x, y);
                push(v);
            });
        }
    });
    ui.on_term_wheel({
        let (shared, push) = (shared.clone(), push.clone());
        move |dy| {
            with_active(&shared, |v| {
                v.wheel(dy);
                push(v);
            });
        }
    });
    ui.on_term_key({
        let shared = shared.clone();
        move |text, mods| with_active(&shared, |v| v.key(&text, mods)).unwrap_or(false)
    });
}

/// Tab views (title-bar pills and sidebar rows) into the tab model.
fn wire_tabs(ui: &App, shared: &Shared) {
    // Runs `f` on the tabs and, when it reports a change of what is shown, puts the new one on screen.
    let act = {
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |f: &dyn Fn(&mut Tabs) -> bool| {
            let changed = match shared.tabs.try_borrow_mut() {
                Ok(mut tabs) => f(&mut tabs),
                Err(_) => false,
            };
            if let (true, Some(ui)) = (changed, weak.upgrade()) {
                show_active(&ui, &shared);
            }
        }
    };

    ui.on_tab_extent({
        let shared = shared.clone();
        move |id, start, size| {
            if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
                tabs.set_extent(id, start, size);
            }
        }
    });
    ui.on_tab_press({
        let act = act.clone();
        move |id, pos| act(&|t| {
            t.press(id, pos);
            false
        })
    });
    ui.on_tab_move({
        let act = act.clone();
        move |pos| act(&|t| {
            t.drag_to(pos);
            false
        })
    });
    ui.on_tab_release({
        let act = act.clone();
        move || act(&|t| t.release())
    });
    ui.on_tab_close({
        let act = act.clone();
        move |id| act(&|t| t.close(id))
    });
    ui.on_tab_rename({
        let shared = shared.clone();
        move |id, name| {
            if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
                tabs.rename(id, &name);
            }
        }
    });
    ui.on_show_vault({
        let act = act.clone();
        move || act(&|t| t.activate(Active::Vault))
    });
    ui.on_activate_nth({
        let act = act.clone();
        move |n| act(&|t| n >= 1 && t.activate_nth(n as usize - 1))
    });
    ui.on_new_menu({
        let (act, weak) = (act.clone(), ui.as_weak());
        move |x, y| {
            let Some(ui) = weak.upgrade() else { return };
            let rows = vec![
                menu_row("local", "Local terminal", "Your shell on this computer"),
                menu_row("quick", "Quick connect", "Not available yet"),
            ];
            let (act, weak) = (act.clone(), weak.clone());
            overlay::show_menu(&ui, overlay::Anchor { x, y, right: false }, rows, move |id| {
                if id == "local" {
                    act(&|t| {
                        t.new_local();
                        true
                    });
                    if let Some(ui) = weak.upgrade() {
                        ui.invoke_focus_terminal();
                    }
                }
            });
        }
    });
}

fn menu_row(id: &str, label: &str, hint: &str) -> MenuRow {
    MenuRow { id: id.into(), label: label.into(), hint: hint.into(), check: false, sep: false, danger: false, head: false }
}

/// Title-bar buttons and edges of the frameless window.
fn wire_window(ui: &App) {
    let weak = ui.as_weak();
    let on = |f: fn(&App)| {
        let weak = weak.clone();
        move || {
            if let Some(ui) = weak.upgrade() {
                f(&ui);
            }
        }
    };
    ui.on_win_drag(on(window::drag));
    ui.on_win_minimize(on(window::minimize));
    ui.on_win_maximize(on(window::toggle_maximize));
    ui.on_win_close(on(window::close));
    ui.on_win_resize(move |dir| {
        if let Some(ui) = weak.upgrade() {
            window::resize(&ui, dir);
        }
    });
}

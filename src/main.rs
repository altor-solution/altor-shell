//! altor-shell desktop app: one window with a title bar, a sidebar and any number of local terminals in tabs.

mod account;
mod account_kit;
mod account_settings;
mod app_ctx;
mod auth_ui;
mod backup_ui;
mod device_secrets;
mod files;
mod files_address;
mod files_editor;
mod forwards;
mod hosts;
mod hosts_list;
mod keychain;
mod known_hosts;
mod overlay;
#[cfg(debug_assertions)]
mod screenshot_harness;
mod settings;
mod ssh_session;
mod tabs;
mod term_view;
mod text_raster;
mod vault_ui;
mod window;
mod winit_hook;

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::settings::{self as core_settings, AppTheme};
use altor_shell_core::theme::{ThemeMode, font, terminal_theme};
use slint::{Timer, TimerMode};

use altor_shell_core::ssh::Auth;
use app_ctx::AppCtx;
use ssh_session::SshSession;
use overlay::Item;
use tabs::{Active, GroupId, Mode, TabId, Tabs};
use term_view::{InputPrefs, Look, Os, TermView, ViewEvent};

slint::include_modules!();

fn apply_theme(ui: &App, mode: ThemeMode) {
    let t = ui.global::<Theme>();
    t.set_dark(mode == ThemeMode::Dark);
    t.set_sans(font::SANS.into());
    t.set_reduced_motion(window::system_reduced_motion());
    // Windows 11 ships Cascadia Mono; its heavier strokes read better at 12px than the bundled fallback.
    if cfg!(windows) && std::path::Path::new(r"C:\Windows\Fonts\CascadiaMono.ttf").exists() {
        t.set_mono("Cascadia Mono".into());
    }
}

/// The colour scheme the app shows: always dark. The saved `app_theme` is still read and kept, but no longer applied.
fn app_mode(_ui: &App, _choice: AppTheme) -> ThemeMode {
    ThemeMode::Dark
}

/// The generated licence list the installers ship: next to the executable on Windows, in the bundle's Resources
/// on macOS.
const NOTICES_FILE: &str = "THIRD-PARTY-NOTICES.html";

/// Opens the shipped third-party notices with the system's default handler (a browser, for HTML).
fn open_notices() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("the app's folder is unknown")?;
    let path = [dir.join(NOTICES_FILE), dir.join("../Resources").join(NOTICES_FILE)]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{NOTICES_FILE} is not installed with this build"))?;
    open_with_default_app(&path)
}

/// Opens a web address in the default browser. Only `https://` and `http://` addresses are passed on, as one argument
/// to the system opener (no shell), so nothing else (a local program, a file) can be started through it.
pub(crate) fn open_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(format!("not a web address: {url}"));
    }
    open_with_default_app(std::path::Path::new(url))
}

/// Opens `path` with the program the system associates with it.
fn open_with_default_app(path: &std::path::Path) -> Result<(), String> {
    let opener = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(opener).arg(path).spawn().map(drop).map_err(|e| e.to_string())
}

/// What the callbacks share: the tabs, the SSH session, whether the terminal has keyboard focus, the last
/// rectangle the input method's candidate window was anchored to, and the terminal surface's last size and scale.
#[derive(Clone)]
struct Shared {
    tabs: Rc<RefCell<Tabs>>,
    ssh: Rc<RefCell<SshSession>>,
    focused: Rc<Cell<bool>>,
    anchor: Rc<Cell<[f32; 4]>>,
    surface: Rc<Cell<Option<(f32, f32, f32)>>>,
}

fn main() -> Result<(), slint::PlatformError> {
    let path = core_settings::default_path();
    let settings = path.as_deref().map(core_settings::load).unwrap_or_default();
    let option_as_alt = settings.option_as_alt;
    // Without a GPU the Skia GPU surface would land on WARP; the software surface draws the same UI faster there.
    let renderer = if window::has_gpu() {
        "skia"
    } else {
        eprintln!("renderer: no hardware GPU, using skia-software");
        "skia-software"
    };
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name(renderer.into())
        .with_winit_window_attributes_hook(move |attrs| window::attributes(attrs, option_as_alt))
        .select()?;

    let ui = App::new()?;
    #[cfg(debug_assertions)]
    screenshot_harness::size_window(&ui);
    apply_theme(&ui, app_mode(&ui, settings.app_theme));
    let apple = cfg!(target_os = "macos");
    ui.set_apple(apple);
    ui.set_frameless(cfg!(windows));
    ui.set_sidebar_visible(settings.sidebar_visible);
    ui.on_is_sidebar_shortcut(|text, mods| tabs::is_sidebar_shortcut(Os::CURRENT, &text, mods));
    overlay::install(&ui);
    wire_window(&ui);

    let vault: vault_ui::VaultCell = Rc::default();
    let shared = Shared {
        tabs: Rc::new(RefCell::new(Tabs::new(text_raster::Fonts::load(settings.font_family.as_deref()), apple))),
        ssh: Rc::new(RefCell::new(SshSession::new(vault.clone()))),
        focused: Rc::new(Cell::new(false)),
        anchor: Rc::new(Cell::new([0.0f32; 4])),
        surface: Rc::new(Cell::new(None)),
    };
    shared.tabs.borrow_mut().set_look(Look::new(settings.clamped_font_size(), terminal_theme(&settings.terminal_theme)));
    ui.set_tabs(shared.tabs.borrow().model());
    ui.global::<Terms>().set_rows(shared.tabs.borrow().terms_model());
    // The first terminal opens with the first unlock: none exists while the vault is locked.
    show_active(&ui, &shared);
    wire(&ui, &shared);
    let ctx = AppCtx::new(&ui, &shared, vault.clone());
    wire_tabs(&ui, &shared, &ctx);
    ssh_session::install(&ui, &shared);

    // ALTOR_IME=textinput composes through a hidden text field at the cursor instead of the window's event filter.
    ui.set_ime_textinput(std::env::var("ALTOR_IME").is_ok_and(|v| v == "textinput"));
    winit_hook::install(&ui, ctx.clone(), shared.focused.clone());
    wire_ime(&ui, &shared);

    ui.set_term_endpoint(format!("Local · {}", shell_name()).into());

    // Pumps every shell and hands the shown one's picture to Slint at most once per frame.
    let frames = Timer::default();
    {
        let (shared, weak, ctx) = (shared.clone(), ui.as_weak(), ctx.clone());
        #[cfg(target_os = "macos")]
        let option_alt = Cell::new(option_as_alt);
        frames.start(TimerMode::Repeated, Duration::from_millis(16), move || {
            // Hooks that read the tabs or the session run before this tick borrows them.
            ssh_session::dispatch_os_detected(&ctx);
            show_forward_status(&ctx);
            // Tab state changes made during the last tick reach the Hosts page now, with nothing borrowed.
            if ctx.tabs.try_borrow().is_ok_and(|tabs| tabs.take_hosts_changed()) {
                ctx.notify_tabs_changed();
            }
            // A tick that lands while a callback holds the tabs is skipped; the next one catches up.
            let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
            tabs.pump_all();
            let Some(ui) = weak.upgrade() else { return };
            show_terms(&ui, &tabs);
            // While locked the SSH events wait in their queue (sign-in and host-key prompts included); the shells
            // themselves keep running through pump_all above.
            if !ui.get_locked()
                && let Ok(mut ssh) = shared.ssh.try_borrow_mut()
            {
                ssh.drain(&ui, &mut tabs);
            }
            let endpoint = tabs.endpoint();
            if ui.get_term_endpoint() != endpoint.as_str() {
                ui.set_term_endpoint(endpoint.into());
            }
            #[cfg(target_os = "macos")]
            {
                let on = ui.global::<Prefs>().get_option_as_alt();
                if option_alt.replace(on) != on {
                    window::set_option_as_alt(&ui, on);
                }
            }
            let Some(v) = tabs.active_view_mut() else { return };
            if let Some(img) = v.image_if_due() {
                ui.set_term_frame(img);
            }
            show_status(&ui, v);
            follow_cursor(&ui, v, shared.focused.get(), &shared.anchor);
        });
    }

    // Settings page, title-bar theme toggle and the follow-the-OS timer. Settings are saved in the vault once open.
    let boot_font = settings.font_family.clone();
    let prefs = settings::Store::new(settings, path.clone(), vault.clone());
    let _follow_os = settings::install(&ui, &shared, prefs.clone());
    ui.global::<Prefs>().on_open_notices(|| {
        if let Err(e) = open_notices() {
            overlay::toast_error(&format!("Could not open the third-party notices: {e}"));
        }
    });

    hosts::install(&ctx);
    keychain::install(&ctx);
    forwards::install(&ctx);
    files::install(&ctx);
    // Closing the window while a transfer or an unsynced edit is going asks first; the title-bar button and the system's
    // own close request (Alt+F4) take the same way.
    ui.on_win_close({
        let (weak, ctx) = (ui.as_weak(), ctx.clone());
        move || {
            if let (Some(ui), true) = (weak.upgrade(), files::close_allowed(&ctx)) {
                window::close(&ui);
            }
        }
    });
    ui.window().on_close_requested({
        let ctx = ctx.clone();
        move || {
            if files::close_allowed(&ctx) {
                slint::CloseRequestResponse::HideWindow
            } else {
                slint::CloseRequestResponse::KeepWindowShown
            }
        }
    });
    known_hosts::install(&ctx);
    auth_ui::install(&ctx);
    account_settings::install(&ctx);
    backup_ui::install(&ctx);

    // A sync pull changed items: every page re-reads them.
    vault_ui::on_items_changed({
        let ctx = ctx.clone();
        move |_, ids| ctx.notify_items_changed(ids)
    });

    // Launch shows the create or unlock card, or opens the vault with the remembered key.
    let first_unlock = Cell::new(true);
    let ssh = shared.ssh.clone();
    let runtime = move || ssh.try_borrow_mut().map_err(|_| "busy, try again".to_string())?.runtime_handle();
    vault_ui::start(&ui, vault, path, runtime, move |ui| {
        let s = settings::unlocked(ui, &shared, &prefs);
        if first_unlock.replace(false) {
            // The fonts were loaded from the settings file read at launch; the vault's choice wins. No terminal is
            // open yet, so the tabs are simply rebuilt with the right fonts.
            if s.font_family != boot_font {
                let mut tabs = shared.tabs.borrow_mut();
                *tabs = Tabs::new(text_raster::Fonts::load(s.font_family.as_deref()), apple);
                tabs.set_look(Look::new(s.clamped_font_size(), terminal_theme(&s.terminal_theme)));
                tabs.set_scrollback(s.clamped_scrollback());
                if let Some((w, h, scale)) = shared.surface.get() {
                    tabs.resize(w, h, scale);
                }
                ui.set_tabs(tabs.model());
                ui.global::<Terms>().set_rows(tabs.terms_model());
            }
            shared.tabs.borrow_mut().new_local();
            show_active(ui, &shared);
        }
        // The pages read the vault that just opened; an empty list means any item may have changed.
        ctx.notify_items_changed(&[]);
        forwards::on_unlocked(&ctx);
        known_hosts::on_unlocked(&ctx);
        ui.invoke_focus_terminal();
        #[cfg(debug_assertions)]
        screenshot_harness::show_start_page(ui, &ctx);
    });
    // The lock screen reads the device when it is built, which can happen before its bridge is wired above, and the
    // request then goes unheard: read it now, once the gate has decided between the Create and Unlock screens.
    ui.global::<AuthBridge>().invoke_refresh_device();

    let result = ui.run();
    // What sync still has to send goes out before the process ends.
    vault_ui::shutdown();
    overlay::clear_copied_secret_at_exit();
    result
}

/// Puts what `tabs` shows on screen: the vault page, or the shown terminal's picture with the input method's
/// candidate window moved to that terminal's cursor.
fn show_active(ui: &App, shared: &Shared) {
    let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
    ui.set_vault_shown(tabs.active() == Active::Vault);
    // What the tab shows decides where the keys go next, so it is known before the frame tick sets it.
    ssh_session::show_link(ui, &tabs);
    let Some(v) = tabs.active_view_mut() else { return };
    ui.set_term_frame(v.image());
    if shared.focused.get() && !ui.get_ime_textinput() {
        let rect = v.ime_cursor_rect(ui.get_term_x(), ui.get_term_y());
        shared.anchor.set(rect);
        winit_hook::place_ime(ui.window(), rect);
    }
}

/// Puts the Terminals section's mode, height and drag state on the `Terms` global; only what changed is set.
fn show_terms(ui: &App, tabs: &Tabs) {
    let terms = ui.global::<Terms>();
    let custom = tabs.mode() == Mode::Custom;
    if terms.get_mode_custom() != custom {
        terms.set_mode_custom(custom);
    }
    let height = tabs.list_height();
    if terms.get_list_height() != height {
        terms.set_list_height(height);
    }
    let drag = tabs.drag_view();
    if terms.get_dragging() != drag.is_some() {
        terms.set_dragging(drag.is_some());
    }
    if let Some((id, y)) = drag {
        terms.set_drag_id(id);
        terms.set_drag_y(y);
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

/// The shell's program name, for the status strip.
fn shell_name() -> String {
    let cmd = altor_shell_core::pty::default_shell();
    let program = cmd.get_argv().first().map(std::path::PathBuf::from).unwrap_or_default();
    program.file_stem().map_or_else(|| "shell".into(), |s| s.to_string_lossy().into_owned())
}

/// Puts the shown terminal's size, composition state and the input hints on the status strip; only what changed is set.
fn show_status(ui: &App, v: &TermView) {
    let (cols, rows) = v.cells();
    let size = format!("xterm-256color · {cols}×{rows}");
    if ui.get_term_size() != size.as_str() {
        ui.set_term_size(size.into());
    }
    if ui.get_term_composing() != v.composing() {
        ui.set_term_composing(v.composing());
    }
    let prefs = input_prefs(ui);
    let hint = [(prefs.select_to_copy, "Select to copy"), (prefs.right_click_paste, "Right-click to paste")]
        .iter()
        .filter_map(|(on, text)| on.then_some(*text))
        .collect::<Vec<_>>()
        .join(" · ");
    if ui.get_term_hint() != hint.as_str() {
        ui.set_term_hint(hint.into());
    }
}

/// The terminal toggles of the Settings page.
fn input_prefs(ui: &App) -> InputPrefs {
    let p = ui.global::<Prefs>();
    InputPrefs { select_to_copy: p.get_select_to_copy(), right_click_paste: p.get_right_click_paste(), confirm_paste: p.get_confirm_paste() }
}

/// Runs `f` on the shown terminal with the current input settings, then shows what it queued (copy notices, paste
/// confirmations). `None` while the vault is shown or a callback already holds the tabs.
fn with_input<R>(ui: &App, shared: &Shared, f: impl FnOnce(&mut TermView) -> R) -> Option<R> {
    let (result, events) = {
        let mut tabs = shared.tabs.try_borrow_mut().ok()?;
        let v = tabs.active_view_mut()?;
        v.set_prefs(input_prefs(ui));
        (f(v), v.take_events())
    };
    for event in events {
        match event {
            ViewEvent::Copied(1) => overlay::toast("Copied", None),
            ViewEvent::Copied(n) => overlay::toast(&format!("Copied {n} lines"), None),
            ViewEvent::ConfirmPaste(text) => confirm_paste(ui, shared, text),
        }
    }
    Some(result)
}

/// Asks before pasting text that holds a line break; Paste sends it to the terminal shown then.
fn confirm_paste(ui: &App, shared: &Shared, text: String) {
    let lines = altor_shell_core::term::text_line_count(&text);
    // The preview is only displayed: control characters other than line breaks are left out.
    let preview: Vec<String> = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .take(5)
        .map(|l| l.chars().filter(|c| !c.is_control()).collect())
        .collect();
    let more = if lines > preview.len() { "\n…" } else { "" };
    let (shared, weak) = (shared.clone(), ui.as_weak());
    let title = format!("Paste {lines} lines?");
    overlay::show_confirm(ui, &title, &format!("{}{more}", preview.join("\n")), "Paste", "Cancel", false, move || {
        with_active(&shared, |v| v.paste(&text));
        if let Some(ui) = weak.upgrade() {
            ui.invoke_focus_terminal();
        }
    });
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
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |text, mods| {
            let Some(ui) = weak.upgrade() else { return false };
            !term_view::is_plain_text(&text, mods) && with_input(&ui, &shared, |v| v.key(&text, mods)).unwrap_or(false)
        }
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
            // Lets a harness run count shell resizes (one per sidebar slide, not one per frame).
            #[cfg(debug_assertions)]
            if screenshot_harness::active() {
                eprintln!("term-resized {w:.1}x{h:.1}");
            }
            shared.surface.set(Some((w, h, scale)));
            let Ok(mut tabs) = shared.tabs.try_borrow_mut() else { return };
            tabs.resize(w, h, scale);
            if let Some(v) = tabs.active_view_mut() {
                push(v);
            }
        }
    });
    ui.on_term_pointer({
        let (shared, push, weak) = (shared.clone(), push.clone(), ui.as_weak());
        move |kind, button, x, y, mods| {
            let Some(ui) = weak.upgrade() else { return };
            with_input(&ui, &shared, |v| {
                v.pointer(kind, button, x, y, mods);
                push(v);
            });
        }
    });
    ui.on_term_wheel({
        let (shared, push, weak) = (shared.clone(), push.clone(), ui.as_weak());
        move |dy, mods| {
            let Some(ui) = weak.upgrade() else { return };
            with_input(&ui, &shared, |v| {
                v.wheel(dy, mods);
                push(v);
            });
        }
    });
    ui.on_term_key({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |text, mods| {
            let Some(ui) = weak.upgrade() else { return false };
            with_input(&ui, &shared, |v| v.key(&text, mods)).unwrap_or(false)
        }
    });
}

/// Tab views (title-bar pills and sidebar rows) into the tab model.
fn wire_tabs(ui: &App, shared: &Shared, ctx: &Rc<AppCtx>) {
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
        let (act, weak, shared) = (act.clone(), ui.as_weak(), shared.clone());
        move |x, y| {
            let Some(ui) = weak.upgrade() else { return };
            let rows = vec![
                menu_row("local", "Local terminal", "Your shell on this computer"),
                menu_row("quick", "Quick connect", "SSH to user@host"),
            ];
            let (act, weak, shared) = (act.clone(), weak.clone(), shared.clone());
            overlay::show_menu(&ui, overlay::Anchor { x, y, right: false }, None, rows, move |id| {
                if id == "quick" {
                    if let Some(ui) = weak.upgrade() {
                        ssh_session::open_quick_connect(&ui, &shared);
                    }
                } else if id == "local" {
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
    wire_terms(ui, shared, act.clone());
    overlay::on_context_menu("tab", {
        let (weak, ctx) = (ui.as_weak(), ctx.clone());
        move |id, x, y| {
            let (Some(ui), Ok(id)) = (weak.upgrade(), id.parse::<TabId>()) else { return };
            tab_menu(&ui, &ctx, act.clone(), id, x, y);
        }
    });
    // Typing in the title-bar search field filters the page that is shown.
    ui.on_search_edited({
        let ctx = ctx.clone();
        move |text| match ctx.page() {
            Page::KnownHosts => known_hosts::on_search(&ctx, &text),
            Page::Keychain => keychain::on_search(&ctx, &text),
            Page::Forwards => forwards::on_search(&ctx, &text),
            _ => hosts::on_search(&ctx, &text),
        }
    });
    // Enter in the title-bar search field: the Hosts page may take it; an address otherwise connects straight away
    // with a password prompt.
    ui.on_search_accepted({
        let (shared, weak, ctx) = (shared.clone(), ui.as_weak(), ctx.clone());
        move |text| {
            let Some(ui) = weak.upgrade() else { return };
            if text.trim().is_empty() || hosts::on_search_enter(&ctx, &text) {
                return;
            }
            match ssh_session::connect_address(&ui, &shared, &text, Auth::Password(None)) {
                Ok(()) => ui.set_search_error("".into()),
                Err(e) => ui.set_search_error(format!("Quick connect: {e}").into()),
            }
        }
    });
}

/// The sidebar's Terminals section into the tab model. `act` runs a change on the tabs and puts what is shown on
/// screen; the section's own state follows after each call.
fn wire_terms(ui: &App, shared: &Shared, act: impl Fn(&dyn Fn(&mut Tabs) -> bool) + Clone + 'static) {
    let run = {
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |f: &dyn Fn(&mut Tabs) -> bool| {
            act(f);
            if let (Some(ui), Ok(tabs)) = (weak.upgrade(), shared.tabs.try_borrow()) {
                show_terms(&ui, &tabs);
            }
        }
    };
    let terms = ui.global::<Terms>();
    terms.on_press({
        let run = run.clone();
        move |y| run(&|t| {
            t.press_row(y);
            false
        })
    });
    terms.on_move({
        let run = run.clone();
        move |y| run(&|t| {
            t.drag_rows_to(y);
            false
        })
    });
    terms.on_release({
        let run = run.clone();
        move || run(&|t| t.release())
    });
    terms.on_set_mode({
        let run = run.clone();
        move |custom| run(&|t| {
            t.set_mode(if custom { Mode::Custom } else { Mode::Group });
            false
        })
    });
    terms.on_toggle_fold({
        let run = run.clone();
        move |key| run(&|t| {
            t.toggle_fold(&key);
            false
        })
    });
    terms.on_fold_all({
        let run = run.clone();
        move || run(&|t| {
            t.fold_all();
            false
        })
    });
    terms.on_toggle_pin({
        let run = run.clone();
        move |id| run(&|t| {
            t.toggle_pin(id);
            false
        })
    });
    terms.on_new_group({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move || new_group_named(&weak, &shared)
    });
    terms.on_new_in_group({
        let (run, weak) = (run.clone(), ui.as_weak());
        move |group| {
            run(&|t| {
                t.set_pending_group(Some(group));
                t.new_local();
                true
            });
            if let Some(ui) = weak.upgrade() {
                ui.invoke_focus_terminal();
            }
        }
    });
    terms.on_rename_group({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |group, name| {
            if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
                tabs.rename_group(group, &name);
            }
            if let Some(ui) = weak.upgrade() {
                ui.global::<Terms>().set_renaming_group(-1);
            }
        }
    });
    terms.on_group_menu({
        let (shared, weak) = (shared.clone(), ui.as_weak());
        move |group, x, y| {
            let Some(ui) = weak.upgrade() else { return };
            group_menu(&ui, &shared, group, x, y);
        }
    });
}

/// Makes a custom group and starts editing its name; nothing while the tabs are busy.
fn new_group_named(weak: &slint::Weak<App>, shared: &Shared) {
    let Ok(group) = shared.tabs.try_borrow_mut().map(|mut t| t.new_group("")) else { return };
    if let Some(ui) = weak.upgrade() {
        ui.global::<Terms>().set_renaming_group(group);
    }
}

/// Row ids of a custom group head's context menu.
const GROUP_RENAME: &str = "rename";
const GROUP_DELETE: &str = "delete";

/// A custom group head's context menu: rename it, or delete it (its terminals go to Ungrouped).
fn group_menu(ui: &App, shared: &Shared, group: GroupId, x: f32, y: f32) {
    if shared.tabs.try_borrow().map_or(true, |t| t.mode() != Mode::Custom) {
        return;
    }
    let icons = ui.global::<Icons>();
    let items = vec![
        Item::new(GROUP_RENAME, "Rename group").icon(icons.get_edit()),
        Item::new(GROUP_DELETE, "Delete group").icon(icons.get_trash()).danger(),
    ];
    let (weak, shared) = (ui.as_weak(), shared.clone());
    overlay::show_context_menu(ui, x, y, items, move |pick| {
        let Some(ui) = weak.upgrade() else { return };
        match pick.as_str() {
            GROUP_RENAME => ui.global::<Terms>().set_renaming_group(group),
            GROUP_DELETE => {
                if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
                    tabs.delete_group(group);
                    show_terms(&ui, &tabs);
                }
            }
            _ => {}
        }
    });
}

/// Row ids of a terminal tab's context menu.
const TAB_DUPLICATE: &str = "duplicate";
const TAB_RECONNECT: &str = "reconnect";
const TAB_RENAME: &str = "rename";
const TAB_PIN: &str = "pin";
/// "Move to group" rows: `move:<group id>`, `move:-` for Ungrouped, `move:new` for a new group.
const TAB_MOVE: &str = "move:";
const TAB_MOVE_UNGROUPED: &str = "move:-";
const TAB_MOVE_NEW: &str = "move:new";
const TAB_SHOW_HOST: &str = "show-host";
const TAB_COPY_TITLE: &str = "copy-title";
const TAB_CLOSE_OTHERS: &str = "close-others";
const TAB_CLOSE: &str = "close";

/// A terminal tab's context menu, on its title-bar pill or its sidebar row. `act` runs a change on the tabs and puts
/// what is shown on screen.
fn tab_menu(ui: &App, ctx: &Rc<AppCtx>, act: impl Fn(&dyn Fn(&mut Tabs) -> bool) + 'static, id: TabId, x: f32, y: f32) {
    let Some(menu) = ctx.tabs.try_borrow().ok().and_then(|t| t.menu_of(id)) else { return };
    let icons = ui.global::<Icons>();
    let reconnect = Item::new(TAB_RECONNECT, "Reconnect").icon(icons.get_retry());
    let show_host = Item::new(TAB_SHOW_HOST, "Show host").icon(icons.get_server());
    let close_others = Item::new(TAB_CLOSE_OTHERS, "Close other tabs").icon(icons.get_close());
    let mut groups: Vec<Item> =
        menu.groups.iter().map(|(g, name)| Item::new(&format!("{TAB_MOVE}{g}"), name).check(menu.group == Some(*g))).collect();
    groups.push(Item::new(TAB_MOVE_UNGROUPED, "Ungrouped").check(menu.group.is_none()));
    groups.push(Item::separator());
    groups.push(Item::new(TAB_MOVE_NEW, "New group").icon(icons.get_plus()));
    let mut items = vec![
        Item::new(TAB_DUPLICATE, "Duplicate session").icon(icons.get_tab_plus()),
        match menu.reconnect_blocked {
            Some(why) => reconnect.disabled(why),
            None => reconnect,
        },
        Item::new(TAB_RENAME, "Rename tab").icon(icons.get_edit()),
        Item::new(TAB_PIN, if menu.pinned { "Unpin" } else { "Pin" }).icon(if menu.pinned { icons.get_pin_off() } else { icons.get_pin() }),
    ];
    if menu.custom {
        items.push(Item::new(TAB_MOVE, "Move to group").icon(icons.get_folder()).submenu(groups));
    }
    items.extend([
        Item::separator(),
        match (&menu.host, menu.local) {
            (Some(_), _) => show_host,
            (None, true) => show_host.disabled("local shell"),
            (None, false) => show_host.disabled("not a saved host"),
        },
        Item::new(TAB_COPY_TITLE, "Copy title").icon(icons.get_clipboard()),
        Item::separator(),
        if menu.others { close_others } else { close_others.disabled("only tab") },
        Item::new(TAB_CLOSE, "Close tab").icon(icons.get_close()).kbd("Ctrl+W"),
    ]);
    let (weak, ctx, act) = (ui.as_weak(), ctx.clone(), Rc::new(act));
    overlay::show_context_menu(ui, x, y, items, move |pick| {
        let Some(ui) = weak.upgrade() else { return };
        match pick.as_str() {
            TAB_DUPLICATE => match (&menu.host, menu.local) {
                (_, true) => {
                    act(&|t| {
                        t.new_local();
                        true
                    });
                    ui.invoke_focus_terminal();
                }
                (Some(host), _) => hosts::connect(&ctx, host),
                (None, false) => {
                    if let Err(e) = ssh_session::duplicate_tab(&ctx, id) {
                        overlay::toast_error(&format!("Could not duplicate the session: {e}"));
                    }
                }
            },
            TAB_RECONNECT => {
                if let (Ok(mut session), Ok(mut tabs)) = (ctx.ssh.try_borrow_mut(), ctx.tabs.try_borrow_mut())
                    && let Some(job) = tabs.reconnect_now(id)
                {
                    session.start_reconnect(&mut tabs, job);
                }
            }
            TAB_RENAME => ui.set_tab_renaming(id),
            TAB_PIN => act(&|t| {
                t.toggle_pin(id);
                false
            }),
            TAB_MOVE_NEW => {
                let group = ctx.tabs.try_borrow_mut().ok().map(|mut t| {
                    let group = t.new_group("");
                    t.move_to_group(id, Some(group));
                    group
                });
                if let Some(group) = group {
                    ui.global::<Terms>().set_renaming_group(group);
                }
            }
            TAB_MOVE_UNGROUPED => act(&|t| {
                t.move_to_group(id, None);
                false
            }),
            pick if pick.starts_with(TAB_MOVE) => {
                if let Ok(group) = pick[TAB_MOVE.len()..].parse::<GroupId>() {
                    act(&|t| {
                        t.move_to_group(id, Some(group));
                        false
                    });
                }
            }
            TAB_SHOW_HOST => {
                if let Some(host) = &menu.host {
                    ui.set_settings_shown(false);
                    hosts::select_host(&ctx, host.clone());
                }
            }
            TAB_COPY_TITLE => overlay::copy_text(&menu.label, "Title copied"),
            // Several live sessions end in one click, so ask first; closing a single tab stays one click.
            TAB_CLOSE_OTHERS => match ctx.tabs.try_borrow().map(|t| t.live_others(id)).unwrap_or(0) {
                0 => act(&|t| t.close_others(id)),
                n => {
                    let act = act.clone();
                    let title = if n == 1 { "Close 1 other tab?".to_string() } else { format!("Close {n} other tabs?") };
                    let body = "Their sessions end and anything unsaved in them is lost.";
                    overlay::show_confirm(&ui, &title, body, "Close tabs", "Cancel", true, move || {
                        act(&|t| t.close_others(id))
                    });
                }
            },
            TAB_CLOSE => act(&|t| t.close(id)),
            _ => {}
        }
    });
}

fn menu_row(id: &str, label: &str, hint: &str) -> MenuRow {
    MenuRow { id: id.into(), label: label.into(), hint: hint.into(), ..Default::default() }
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
    ui.on_win_resize(move |dir| {
        if let Some(ui) = weak.upgrade() {
            window::resize(&ui, dir);
        }
    });
}

/// Puts the shown tab's port-forward summary on the status strip; only a change is set.
fn show_forward_status(ctx: &Rc<AppCtx>) {
    let key = ctx.tabs.try_borrow().ok().and_then(|tabs| tabs.active_conn_key());
    let text = key.and_then(|key| forwards::status_text_for(ctx, &key)).unwrap_or_default();
    let Some(ui) = ctx.app.upgrade() else { return };
    let nav = ui.global::<Nav>();
    if nav.get_forward_status() != text.as_str() {
        nav.set_forward_status(text.into());
    }
}

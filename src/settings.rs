//! Settings page glue: the `Prefs` global mirrors `Settings`; each change is saved at once and applied to the running
//! app (tab placement, app theme, terminal font size and theme). A new font family applies on the next start.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::settings::{self, AppTheme, FONT_SIZE_MAX, FONT_SIZE_MIN, Settings};
use altor_shell_core::theme::{ThemeMode, TERMINAL_THEMES, font, terminal_theme};
use slint::{Color, ComponentHandle, ModelRc, Timer, TimerMode, VecModel};

use crate::overlay;
use crate::term_view::Look;
use crate::text_raster::Fonts;
use crate::vault_ui::{self, VaultCell};
use crate::{App, MenuRow, Ov, Prefs, Shared, TabsPosition, ThemeChip, app_mode, apply_theme};

/// Id of the font list in the shared select.
const FONT_SELECT: &str = "font";

/// What the page's callbacks share: the settings being edited and where they are saved. While the vault is open they
/// are saved in it; the file at `path` is only used before a vault exists.
#[derive(Clone)]
pub struct Store {
    settings: Rc<RefCell<Settings>>,
    path: Option<PathBuf>,
    vault: VaultCell,
}

impl Store {
    pub fn new(settings: Settings, path: Option<PathBuf>, vault: VaultCell) -> Store {
        Store { settings: Rc::new(RefCell::new(settings)), path, vault }
    }

    /// Changes the settings with `f` and saves them; a failed save is reported and the change stays for this run.
    fn update(&self, f: impl FnOnce(&mut Settings)) {
        let mut settings = self.settings.borrow_mut();
        f(&mut settings);
        let saved = match self.vault.try_borrow_mut() {
            Ok(mut vault) => match vault.as_mut() {
                Some(vault) => settings::save_to_vault(vault, &settings).is_ok(),
                None => self.path.as_ref().is_none_or(|path| settings::save(path, &settings).is_ok()),
            },
            Err(_) => false,
        };
        if !saved {
            overlay::toast_error("Could not save settings");
        }
    }

    fn snapshot(&self) -> Settings {
        self.settings.borrow().clone()
    }
}

fn theme_index(theme: AppTheme) -> i32 {
    match theme {
        AppTheme::Dark => 0,
        AppTheme::Light => 1,
        AppTheme::System => 2,
    }
}

fn font_label(family: Option<&str>) -> String {
    match family {
        Some(name) if name != font::MONO => name.to_owned(),
        _ => format!("{} (bundled)", font::MONO),
    }
}

/// Puts `s` on the page.
fn show(ui: &App, s: &Settings) {
    let p = ui.global::<Prefs>();
    p.set_tabs_sidebar(s.terminal_tabs_position == settings::TabsPosition::Sidebar);
    p.set_app_theme(theme_index(s.app_theme));
    p.set_font_family(font_label(s.font_family.as_deref()).into());
    p.set_font_size(s.clamped_font_size().round() as i32);
    p.set_terminal_theme(terminal_theme(&s.terminal_theme).name.into());
    p.set_select_to_copy(s.select_to_copy);
    p.set_right_click_paste(s.right_click_paste);
    p.set_confirm_paste(s.confirm_multiline_paste);
    p.set_option_as_alt(s.option_as_alt);
    p.set_autoreconnect(s.autoreconnect);
}

/// Applies the app theme choice to the window.
fn apply_app_theme(ui: &App, choice: AppTheme) {
    apply_theme(ui, app_mode(ui, choice));
}

/// Fills the font list with the families matching `query`; the current one is ticked.
fn fill_fonts(ui: &App, families: &[String], current: &str, query: &str) {
    let query = query.to_lowercase();
    let rows: Vec<MenuRow> = families
        .iter()
        .filter(|name| query.is_empty() || name.to_lowercase().contains(&query))
        .map(|name| {
            let label = font_label(Some(name));
            MenuRow { id: name.as_str().into(), check: label == current, label: label.into(), hint: "".into(), sep: false, danger: false, head: false }
        })
        .collect();
    ui.global::<Ov>().set_sel_options(ModelRc::new(VecModel::from(rows)));
}

/// Connects the page and the title-bar theme toggle. The returned timer follows the OS scheme while System is
/// chosen; keep it alive for the life of the app.
pub fn install(ui: &App, shared: &Shared, store: Store) -> Timer {
    let p = ui.global::<Prefs>();
    p.set_themes(ModelRc::new(VecModel::from(
        TERMINAL_THEMES.iter().map(|t| ThemeChip { name: t.name.into(), swatch: Color::from_rgb_u8(t.background.r, t.background.g, t.background.b) }).collect::<Vec<_>>(),
    )));
    p.set_show_option_as_alt(cfg!(target_os = "macos"));
    p.set_version(env!("CARGO_PKG_VERSION").into());
    show(ui, &store.snapshot());
    if let Ok(mut ssh) = shared.ssh.try_borrow_mut() {
        ssh.set_autoreconnect(store.snapshot().autoreconnect);
    }

    p.on_tabs_sidebar_picked({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |sidebar| {
            let position = if sidebar { settings::TabsPosition::Sidebar } else { settings::TabsPosition::Top };
            store.update(|s| s.terminal_tabs_position = position);
            if let Some(ui) = weak.upgrade() {
                ui.set_tabs_position(if sidebar { TabsPosition::Sidebar } else { TabsPosition::Top });
            }
        }
    });
    p.on_app_theme_picked({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |index| {
            let choice = match index {
                1 => AppTheme::Light,
                2 => AppTheme::System,
                _ => AppTheme::Dark,
            };
            store.update(|s| s.app_theme = choice);
            if let Some(ui) = weak.upgrade() {
                apply_app_theme(&ui, choice);
            }
        }
    });
    p.on_font_size_picked({
        let (store, shared) = (store.clone(), shared.clone());
        move |size| {
            let size = (size as f32).clamp(FONT_SIZE_MIN, FONT_SIZE_MAX);
            store.update(|s| s.font_size = size);
            apply_look(&shared, &store.snapshot());
        }
    });
    p.on_terminal_theme_picked({
        let (store, shared) = (store.clone(), shared.clone());
        move |name| {
            store.update(|s| s.terminal_theme = name.to_string());
            apply_look(&shared, &store.snapshot());
        }
    });
    p.on_toggle_picked({
        let (store, shared) = (store.clone(), shared.clone());
        move |key, on| {
            if key == "autoreconnect"
                && let Ok(mut ssh) = shared.ssh.try_borrow_mut()
            {
                ssh.set_autoreconnect(on);
            }
            store.update(|s| match key.as_str() {
                "select_to_copy" => s.select_to_copy = on,
                "right_click_paste" => s.right_click_paste = on,
                "confirm_multiline_paste" => s.confirm_multiline_paste = on,
                "option_as_alt" => s.option_as_alt = on,
                "autoreconnect" => s.autoreconnect = on,
                _ => {}
            });
        }
    });

    // Security.
    p.on_change_password({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                vault_ui::open_change_password(&ui);
            }
        }
    });
    p.on_remember_picked({
        let weak = ui.as_weak();
        move |on| {
            if let Some(ui) = weak.upgrade() {
                vault_ui::set_remember(&ui, on);
            }
        }
    });

    // The font list: read once per opening, filtered as the user types.
    let families: Rc<RefCell<Vec<String>>> = Rc::default();
    p.on_font_open({
        let (store, families, weak) = (store.clone(), families.clone(), ui.as_weak());
        move || {
            let Some(ui) = weak.upgrade() else { return };
            *families.borrow_mut() = Fonts::monospace_families();
            let current = font_label(store.snapshot().font_family.as_deref());
            fill_fonts(&ui, &families.borrow(), &current, "");
        }
    });
    let ov = ui.global::<Ov>();
    ov.on_sel_filter({
        let (store, families, weak) = (store.clone(), families, ui.as_weak());
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            if ui.global::<Ov>().get_sel_id() != FONT_SELECT {
                return;
            }
            let current = font_label(store.snapshot().font_family.as_deref());
            fill_fonts(&ui, &families.borrow(), &current, &query);
        }
    });
    ov.on_sel_pick({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |id, value| {
            if id != FONT_SELECT {
                return;
            }
            let family: Option<String> = (value != font::MONO).then(|| value.to_string());
            store.update(|s| s.font_family = family.clone());
            if let Some(ui) = weak.upgrade() {
                ui.global::<Prefs>().set_font_family(font_label(family.as_deref()).into());
            }
        }
    });

    // The title-bar button flips between Dark and Light; from System it goes to the opposite of what shows now.
    ui.on_toggle_theme({
        let (store, weak) = (store.clone(), ui.as_weak());
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let choice = if ui.global::<crate::Theme>().get_dark() { AppTheme::Light } else { AppTheme::Dark };
            store.update(|s| s.app_theme = choice);
            apply_app_theme(&ui, choice);
            ui.global::<Prefs>().set_app_theme(theme_index(choice));
        }
    });

    // The OS scheme can change while the app runs, and the window may not exist yet at boot: follow it by polling.
    let follow_os = Timer::default();
    let weak = ui.as_weak();
    follow_os.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(ui) = weak.upgrade() else { return };
        if store.snapshot().app_theme != AppTheme::System {
            return;
        }
        let dark = app_mode(&ui, AppTheme::System) == ThemeMode::Dark;
        if ui.global::<crate::Theme>().get_dark() != dark {
            ui.global::<crate::Theme>().set_dark(dark);
        }
    });
    follow_os
}

/// The vault was opened: the settings it holds replace the ones shown and are applied to the running app. A vault
/// without settings keeps the current ones. Returns what is in effect now.
pub fn unlocked(ui: &App, shared: &Shared, store: &Store) -> Settings {
    let from_vault = store.vault.borrow().as_ref().and_then(settings::load_from_vault);
    if let Some(s) = from_vault {
        *store.settings.borrow_mut() = s;
    }
    let s = store.snapshot();
    show(ui, &s);
    apply_app_theme(ui, s.app_theme);
    ui.set_tabs_position(match s.terminal_tabs_position {
        settings::TabsPosition::Top => TabsPosition::Top,
        settings::TabsPosition::Sidebar => TabsPosition::Sidebar,
    });
    apply_look(shared, &s);
    if let Ok(mut ssh) = shared.ssh.try_borrow_mut() {
        ssh.set_autoreconnect(s.autoreconnect);
    }
    s
}

/// Hands every terminal the font size and colours `s` asks for.
fn apply_look(shared: &Shared, s: &Settings) {
    if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
        tabs.set_look(Look::new(s.clamped_font_size(), terminal_theme(&s.terminal_theme)));
    }
}

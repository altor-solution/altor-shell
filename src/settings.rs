//! Settings page glue: the `Prefs` global mirrors `Settings`; each change is saved at once and applied to the running
//! app (tab placement, app theme, terminal font size and theme). A new font family applies on the next start.
//!
//! Sync: a server URL and token are saved (in the vault's settings item) only after the server was asked which vault
//! it holds; a server holding another vault is never synced with, and offers to replace this device's vault instead.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use altor_shell_core::settings::{self, AppTheme, FONT_SIZE_MAX, FONT_SIZE_MIN, SCROLLBACK_CHOICES, SFTP_PARALLEL_MAX, SFTP_PARALLEL_MIN, Settings};
use altor_shell_core::sync::{self, SyncClient, SyncConfig, SyncError};
use altor_shell_core::theme::{TerminalTheme, ThemeMode, TERMINAL_THEMES, font, terminal_theme};
use slint::{Color, ComponentHandle, ModelRc, Timer, TimerMode, VecModel};

use crate::overlay;
use crate::term_view::Look;
use crate::text_raster::Fonts;
use crate::vault_ui::{self, VaultCell};
use crate::{App, MenuRow, Ov, Prefs, Shared, ThemeChip, Tone, VaultUi, account, account_settings, app_mode, apply_theme};

/// Id of the font list in the shared select.
const FONT_SELECT: &str = "font";
/// What each scheme's sample on the page draws a prompt, a path, a script and a comment in (0xRRGGBB); a scheme
/// missing here takes the first one's.
const SCHEME_INKS: [(&str, [u32; 4]); 3] = [
    ("Altor Dark", [0x34d399, 0x60cdff, 0xfbbf24, 0x6f767f]),
    ("Altor Light", [0x0f7b0f, 0x005fb8, 0x9d5d00, 0x8e8e8e]),
    ("Solarized Dark", [0x859900, 0x268bd2, 0xb58900, 0x586e75]),
];
/// Id of the Remember list in the shared select, and its choices: forget the key (0), or keep it for so many days.
const REMEMBER_SELECT: &str = "remember";
const REMEMBER_FOR: [(&str, u32); 4] = [("Never", 0), ("For 1 day", 1), ("For 7 days", 7), ("For 30 days", 30)];
/// Index of the Sync pill on the page.
const SYNC_SECTION: i32 = 2;
/// Index of the Account page.
const ACCOUNT_SECTION: i32 = 6;

/// What the page's callbacks share: the settings being edited and where they are saved. While the vault is open they
/// are saved in it; the file at `path` is only used before a vault exists.
#[derive(Clone)]
pub struct Store {
    settings: Rc<RefCell<Settings>>,
    path: Option<PathBuf>,
    vault: VaultCell,
    /// A server found holding another vault: not saved, kept only for "Replace this device's vault…".
    other_vault: Rc<RefCell<Option<SyncConfig>>>,
}

impl Store {
    pub fn new(settings: Settings, path: Option<PathBuf>, vault: VaultCell) -> Store {
        Store { settings: Rc::new(RefCell::new(settings)), path, vault, other_vault: Rc::default() }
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

fn rgb(hex: u32) -> Color {
    let [_, r, g, b] = hex.to_be_bytes();
    Color::from_rgb_u8(r, g, b)
}

/// How the page shows terminal scheme `t`: its colours and those of its sample.
fn scheme_chip(t: &TerminalTheme) -> ThemeChip {
    let inks = SCHEME_INKS.iter().find(|(name, _)| *name == t.name).unwrap_or(&SCHEME_INKS[0]).1;
    ThemeChip {
        name: t.name.into(),
        swatch: Color::from_rgb_u8(t.background.r, t.background.g, t.background.b),
        fg: Color::from_rgb_u8(t.foreground.r, t.foreground.g, t.foreground.b),
        green: rgb(inks[0]),
        blue: rgb(inks[1]),
        yellow: rgb(inks[2]),
        dim: rgb(inks[3]),
    }
}

/// What the Remember select shows: "Never" while the key is not kept, else the duration picked.
fn remember_label(ui: &App) -> String {
    if ui.global::<VaultUi>().get_remember() { ui.global::<Prefs>().get_remember_for().to_string() } else { REMEMBER_FOR[0].0.to_owned() }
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
    p.set_app_theme(theme_index(s.app_theme));
    p.set_font_family(font_label(s.font_family.as_deref()).into());
    p.set_font_size(s.clamped_font_size().round() as i32);
    p.set_sftp_parallel(s.clamped_parallel_transfers() as i32);
    p.set_scrollback_choice(SCROLLBACK_CHOICES.iter().position(|&c| c == s.clamped_scrollback()).unwrap_or(0) as i32);
    p.set_terminal_theme(terminal_theme(&s.terminal_theme).name.into());
    p.set_scheme(scheme_chip(terminal_theme(&s.terminal_theme)));
    p.set_select_to_copy(s.select_to_copy);
    p.set_right_click_paste(s.right_click_paste);
    p.set_confirm_paste(s.confirm_multiline_paste);
    p.set_option_as_alt(s.option_as_alt);
    p.set_autoreconnect(s.autoreconnect);
    let days = vault_ui::remember_days();
    if let Some((label, _)) = REMEMBER_FOR.iter().find(|(_, d)| *d == days) {
        p.set_remember_for((*label).into());
    }
    // The saved token is never put back on screen; the field only takes a new one.
    p.set_sync_url(s.sync.as_ref().map(|c| c.url.as_str()).unwrap_or_default().into());
    p.set_sync_token("".into());
    p.set_sync_token_saved(s.sync.as_ref().is_some_and(|c| !c.token.is_empty()));
    p.set_sync_enabled(s.sync.is_some() && vault_ui::sync_enabled());
}

/// Shows the outcome of a save or a test under Test connection.
fn sync_note(ui: &App, text: &str, tone: Tone) {
    let p = ui.global::<Prefs>();
    p.set_sync_note(text.into());
    p.set_sync_note_tone(tone);
}

/// The server and token the page holds: the typed token, or the saved one when the field is empty.
fn sync_config(store: &Store, url: &str, token: &str) -> Result<SyncConfig, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("Enter the server address.".to_owned());
    }
    sync::validate_url(url).map_err(|e| sync_problem(&e))?;
    let token = match token.trim() {
        "" => store.snapshot().sync.map(|c| c.token).unwrap_or_default(),
        typed => typed.to_owned(),
    };
    if token.is_empty() {
        return Err("Paste the access token from the server.".to_owned());
    }
    Ok(SyncConfig { url: url.to_owned(), token })
}

/// What a failed save or test tells the user. Never includes the token.
fn sync_problem(e: &SyncError) -> String {
    match e {
        SyncError::InvalidUrl(_) => "Use an https:// address (http:// only for this computer).".to_owned(),
        SyncError::Unauthorized => "401 · the server refused the access token.".to_owned(),
        SyncError::Offline(_) => "Unreachable · could not connect to the server.".to_owned(),
        SyncError::Http { status, .. } => format!("The server answered {status}."),
        other => format!("Could not check the server: {other}"),
    }
}

/// Asks the server which vault it holds before anything is saved. None yet, or this one: the server is saved in
/// the vault and sync (re)starts. Another one: nothing is saved, sync stops, and the Replace card shows.
fn connect(ui: &App, store: &Store, url: &str, token: &str) {
    let p = ui.global::<Prefs>();
    if p.get_sync_busy() {
        return;
    }
    if vault_ui::is_account_vault() {
        sync_note(ui, "This vault syncs through its account, not with an access token.", Tone::Danger);
        return;
    }
    let (cfg, local) = match (sync_config(store, url, token), vault_ui::vault_id()) {
        (Ok(cfg), Some(local)) => (cfg, local),
        (Err(why), _) => {
            p.set_sync_enabled(vault_ui::sync_running());
            sync_note(ui, &why, Tone::Danger);
            return;
        }
        (_, None) => return,
    };
    p.set_sync_busy(true);
    sync_note(ui, "Checking the server…", Tone::Neutral);
    let (store, weak, probe) = (store.clone(), ui.as_weak(), cfg.clone());
    let started = vault_ui::run_async(async move { SyncClient::new(&probe)?.server_vault_id().await }, move |held| {
        let Some(ui) = weak.upgrade() else { return };
        let p = ui.global::<Prefs>();
        p.set_sync_busy(false);
        // Locked meanwhile, or another vault is open: the answer is about neither, and saving the server there would hand
        // that vault to it.
        if vault_ui::vault_id().as_ref() != Some(&local) {
            sync_note(&ui, "", Tone::Neutral);
            return;
        }
        match held {
            Ok(held) if held.as_deref().is_none_or(|id| id == local) => {
                let empty = held.is_none();
                store.other_vault.borrow_mut().take();
                store.update(|s| s.sync = Some(cfg));
                if let Err(e) = vault_ui::set_sync_enabled(true) {
                    overlay::toast_error(&format!("Could not turn sync on: {e}"));
                }
                p.set_sync_mismatch(false);
                p.set_sync_token("".into());
                p.set_sync_token_saved(true);
                vault_ui::restart_sync(&ui);
                p.set_sync_enabled(vault_ui::sync_running());
                let done = if empty { "Saved · this vault is uploaded to the empty server." } else { "Saved · syncing with the server." };
                sync_note(&ui, done, Tone::Ok);
            }
            Ok(_) => {
                *store.other_vault.borrow_mut() = Some(cfg);
                vault_ui::stop_sync(&ui);
                p.set_sync_enabled(false);
                p.set_sync_mismatch(true);
                sync_note(&ui, "", Tone::Neutral);
            }
            Err(e) => {
                p.set_sync_enabled(vault_ui::sync_running());
                sync_note(&ui, &sync_problem(&e), Tone::Danger);
            }
        }
    });
    if let Err(e) = started {
        p.set_sync_busy(false);
        p.set_sync_enabled(vault_ui::sync_running());
        sync_note(ui, &format!("Sync could not start: {e}"), Tone::Danger);
    }
}

/// Test connection: the server answers (`/v1/health`) and takes the token (`GET /v1/vault`). Nothing is saved.
fn test_connection(ui: &App, store: &Store, url: &str, token: &str) {
    let p = ui.global::<Prefs>();
    if p.get_sync_busy() {
        return;
    }
    let cfg = match sync_config(store, url, token) {
        Ok(cfg) => cfg,
        Err(why) => return sync_note(ui, &why, Tone::Danger),
    };
    let local = vault_ui::vault_id();
    p.set_sync_busy(true);
    sync_note(ui, "Testing…", Tone::Neutral);
    let weak = ui.as_weak();
    let job = async move {
        let client = SyncClient::new(&cfg)?;
        client.health().await?;
        client.server_vault_id().await
    };
    let started = vault_ui::run_async(job, move |held| {
        let Some(ui) = weak.upgrade() else { return };
        ui.global::<Prefs>().set_sync_busy(false);
        let (text, tone) = match held {
            Ok(None) => ("OK · the server holds no vault yet.".to_owned(), Tone::Ok),
            Ok(Some(id)) if Some(&id) == local.as_ref() => ("OK · the server holds this vault.".to_owned(), Tone::Ok),
            Ok(Some(_)) => ("OK · but the server holds a different vault.".to_owned(), Tone::Warn),
            Err(e) => (sync_problem(&e), Tone::Danger),
        };
        sync_note(&ui, &text, tone);
    });
    if let Err(e) = started {
        p.set_sync_busy(false);
        sync_note(ui, &format!("Sync could not start: {e}"), Tone::Danger);
    }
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
            MenuRow { id: name.as_str().into(), check: label == current, label: label.into(), ..Default::default() }
        })
        .collect();
    ui.global::<Ov>().set_sel_options(ModelRc::new(VecModel::from(rows)));
}

/// Connects the page and the title-bar theme toggle. The returned timer follows the OS scheme while System is
/// chosen; keep it alive for the life of the app.
pub fn install(ui: &App, shared: &Shared, store: Store) -> Timer {
    let p = ui.global::<Prefs>();
    p.set_themes(ModelRc::new(VecModel::from(TERMINAL_THEMES.iter().map(scheme_chip).collect::<Vec<_>>())));
    p.set_show_option_as_alt(cfg!(target_os = "macos"));
    p.set_version(env!("CARGO_PKG_VERSION").into());
    show(ui, &store.snapshot());
    if let Ok(mut ssh) = shared.ssh.try_borrow_mut() {
        ssh.set_autoreconnect(store.snapshot().autoreconnect);
        ssh.set_parallel_transfers(store.snapshot().clamped_parallel_transfers());
    }

    // The sidebar folded or unfolded: shown again that way on the next start.
    ui.on_sidebar_toggled({
        let store = store.clone();
        move |visible| store.update(|s| s.sidebar_visible = visible)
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
    p.on_sftp_parallel_picked({
        let (store, shared) = (store.clone(), shared.clone());
        move |n| {
            let n = usize::try_from(n).unwrap_or(SFTP_PARALLEL_MIN).clamp(SFTP_PARALLEL_MIN, SFTP_PARALLEL_MAX);
            store.update(|s| s.sftp_parallel_transfers = n);
            if let Ok(mut ssh) = shared.ssh.try_borrow_mut() {
                ssh.set_parallel_transfers(n);
            }
        }
    });
    p.on_scrollback_picked({
        let (store, shared) = (store.clone(), shared.clone());
        move |i| {
            let Some(&lines) = usize::try_from(i).ok().and_then(|i| SCROLLBACK_CHOICES.get(i)) else { return };
            store.update(|s| s.scrollback_lines = lines);
            if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
                tabs.set_scrollback(lines);
            }
        }
    });
    p.on_terminal_theme_picked({
        let (store, shared, weak) = (store.clone(), shared.clone(), ui.as_weak());
        move |name| {
            store.update(|s| s.terminal_theme = name.to_string());
            if let Some(ui) = weak.upgrade() {
                ui.global::<Prefs>().set_scheme(scheme_chip(terminal_theme(&name)));
            }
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
            let Some(ui) = weak.upgrade() else { return };
            // The server of an account has to take the new password too.
            if vault_ui::store().is_some_and(|store| account::vault_account(&store).is_some()) {
                account_settings::open_change_password(&ui);
            } else {
                vault_ui::open_change_password(&ui);
            }
        }
    });
    p.on_remember_open({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let current = remember_label(&ui);
            let rows: Vec<MenuRow> = REMEMBER_FOR
                .iter()
                .map(|&(label, _)| MenuRow { id: label.into(), label: label.into(), check: label == current, ..Default::default() })
                .collect();
            ui.global::<Ov>().set_sel_options(ModelRc::new(VecModel::from(rows)));
        }
    });
    // "Never" forgets the key; a duration keeps it that long from now.
    overlay::on_sel_pick(REMEMBER_SELECT, {
        let weak = ui.as_weak();
        move |value| {
            let Some(ui) = weak.upgrade() else { return };
            let days = REMEMBER_FOR.iter().find(|(label, _)| value == *label).map_or(0, |(_, days)| *days);
            if days > 0 {
                ui.global::<Prefs>().set_remember_for(value.into());
                vault_ui::remember_for(&ui, days);
            } else if ui.global::<VaultUi>().get_remember() {
                vault_ui::set_remember(&ui, false);
            }
        }
    });
    p.on_lock_now({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.invoke_lock_vault();
            }
        }
    });

    // Sync.
    p.on_sync_enable({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |on, url, token| {
            let Some(ui) = weak.upgrade() else { return };
            let p = ui.global::<Prefs>();
            if p.get_sync_busy() {
                p.set_sync_enabled(!on);
                return;
            }
            if on {
                connect(&ui, &store, &url, &token);
                return;
            }
            if let Err(e) = vault_ui::set_sync_enabled(false) {
                overlay::toast_error(&format!("Could not turn sync off: {e}"));
            }
            vault_ui::stop_sync(&ui);
            p.set_sync_mismatch(false);
            sync_note(&ui, "Sync is off on this device. The server and token stay saved.", Tone::Neutral);
        }
    });
    p.on_sync_save({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |url, token| {
            if let Some(ui) = weak.upgrade() {
                connect(&ui, &store, &url, &token);
            }
        }
    });
    p.on_sync_test({
        let (store, weak) = (store.clone(), ui.as_weak());
        move |url, token| {
            if let Some(ui) = weak.upgrade() {
                test_connection(&ui, &store, &url, &token);
            }
        }
    });
    p.on_sync_now(vault_ui::sync_now);
    p.on_sync_replace({
        let (store, weak) = (store.clone(), ui.as_weak());
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let cfg = store.other_vault.borrow().clone().or_else(|| store.snapshot().sync);
            match cfg {
                Some(cfg) => vault_ui::begin_replace(&ui, cfg),
                None => sync_note(&ui, "Enter the server URL and token first.", Tone::Danger),
            }
        }
    });
    // The title-bar indicator.
    p.on_sync_open({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_shown(true);
                ui.global::<Prefs>().set_open_section(SYNC_SECTION);
            }
        }
    });
    p.on_account_open({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_settings_shown(true);
                ui.global::<Prefs>().set_open_section(ACCOUNT_SECTION);
            }
        }
    });
    // A pull changed the settings item (another device edited them): show and apply them; a changed server
    // restarts sync with it.
    vault_ui::on_items_changed({
        let (store, shared) = (store.clone(), shared.clone());
        move |ui, ids| {
            if !ids.iter().any(|id| id == settings::VAULT_ITEM_ID) {
                return;
            }
            let before = store.snapshot().sync;
            if unlocked(ui, &shared, &store).sync != before {
                vault_ui::restart_sync(ui);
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
    overlay::on_sel_filter(FONT_SELECT, {
        let (store, families, weak) = (store.clone(), families, ui.as_weak());
        move |query| {
            let Some(ui) = weak.upgrade() else { return };
            let current = font_label(store.snapshot().font_family.as_deref());
            fill_fonts(&ui, &families.borrow(), &current, query);
        }
    });
    overlay::on_sel_pick(FONT_SELECT, {
        let (store, weak) = (store.clone(), ui.as_weak());
        move |value| {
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
/// without settings keeps the current ones, except the sync server: that is the earlier vault's, and saving it here
/// would hand this vault to it. Returns what is in effect now.
pub fn unlocked(ui: &App, shared: &Shared, store: &Store) -> Settings {
    // Found while another vault may have been open: Replace would put this one aside for that server's.
    store.other_vault.borrow_mut().take();
    ui.global::<Prefs>().set_sync_mismatch(false);
    let from_vault = store.vault.borrow().as_ref().and_then(settings::load_from_vault);
    match from_vault {
        Some(s) => *store.settings.borrow_mut() = s,
        None => store.settings.borrow_mut().sync = None,
    }
    let s = store.snapshot();
    show(ui, &s);
    apply_app_theme(ui, s.app_theme);
    ui.set_sidebar_visible(s.sidebar_visible);
    apply_look(shared, &s);
    if let Ok(mut ssh) = shared.ssh.try_borrow_mut() {
        ssh.set_autoreconnect(s.autoreconnect);
        ssh.set_parallel_transfers(s.clamped_parallel_transfers());
    }
    s
}

/// Hands every terminal the font size, colours and scrollback `s` asks for.
fn apply_look(shared: &Shared, s: &Settings) {
    if let Ok(mut tabs) = shared.tabs.try_borrow_mut() {
        tabs.set_look(Look::new(s.clamped_font_size(), terminal_theme(&s.terminal_theme)));
        tabs.set_scrollback(s.clamped_scrollback());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use altor_shell_core::vault::Vault;

    use super::*;
    use crate::account::tests::{PW, cheap};
    use crate::auth_ui::tests::{Launched, on_ui_thread, shared};
    use crate::vault_ui::tests::{TempDir, test_app};

    #[test]
    fn a_vault_without_settings_keeps_the_look_but_not_the_sync_server_of_the_one_before() {
        on_ui_thread(|| {
            let (first, second) = (TempDir::new(), TempDir::new());
            let vault = |dir: &TempDir| Vault::create(altor_shell_core::store::Store::open(&dir.db()).unwrap(), PW, cheap()).unwrap();
            let (ui, open) = (test_app(), VaultCell::default());
            let (shared, store) = (shared(&open), Store::new(Settings::default(), None, open.clone()));
            let _follow_os = install(&ui, &shared, store.clone());

            let mut synced = vault(&first);
            let sync = SyncConfig { url: "https://sync.example.net".into(), token: "token".into() };
            settings::save_to_vault(&mut synced, &Settings { select_to_copy: false, sync: Some(sync), ..Settings::default() }).unwrap();
            *open.borrow_mut() = Some(synced);
            assert!(unlocked(&ui, &shared, &store).sync.is_some());

            *open.borrow_mut() = Some(vault(&second));
            unlocked(&ui, &shared, &store);
            ui.global::<Prefs>().invoke_font_size_picked(15);

            let saved = settings::load_from_vault(open.borrow().as_ref().unwrap()).unwrap();
            assert_eq!(saved.font_size, 15.0);
            assert!(!saved.select_to_copy);
            assert!(saved.sync.is_none(), "the new vault would sync with the server of the earlier one");
            open.borrow_mut().take();
        });
    }

    #[test]
    fn a_server_found_holding_another_vault_is_not_offered_to_the_vault_opened_next() {
        on_ui_thread(|| {
            let (ui, open) = (test_app(), VaultCell::default());
            overlay::install(&ui);
            let (shared, store) = (shared(&open), Store::new(Settings::default(), None, open.clone()));
            let _follow_os = install(&ui, &shared, store.clone());
            let p = ui.global::<Prefs>();
            let found = SyncConfig { url: "https://sync.example.net".into(), token: "token".into() };
            let replace_is_asked = || {
                overlay::close_modal(&ui);
                p.invoke_sync_replace();
                ui.global::<crate::Ov>().get_modal() == "confirm"
            };

            *store.other_vault.borrow_mut() = Some(found);
            p.set_sync_mismatch(true);
            assert!(replace_is_asked());

            let dir = TempDir::new();
            *open.borrow_mut() = Some(Vault::create(altor_shell_core::store::Store::open(&dir.db()).unwrap(), PW, cheap()).unwrap());
            unlocked(&ui, &shared, &store);
            assert!(!replace_is_asked());
            assert!(!p.get_sync_mismatch());
            open.borrow_mut().take();
        });
    }

    /// A server that takes one request and answers it only once told to, with this status line and body.
    fn slow_server() -> (String, std::sync::mpsc::Sender<(&'static str, String)>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (answer, told) = std::sync::mpsc::channel::<(&str, String)>();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0u8; 4096]);
            let Ok((status, body)) = told.recv() else { return };
            let _ = write!(conn, "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        });
        (url, answer)
    }

    #[test]
    fn a_server_checked_for_one_vault_is_not_saved_in_the_vault_opened_meanwhile() {
        on_ui_thread(|| {
            let doc = r#"{"version":1,"vault_id":"another","salt":"","kdf_params":{},"wrapped_key":"","key_check":"","updated_at":1,"mac":""}"#;
            for (status, body) in [("404 Not Found", ""), ("200 OK", doc)] {
                let (first, second) = (TempDir::new(), TempDir::new());
                let vault = |dir: &TempDir| Vault::create(altor_shell_core::store::Store::open(&dir.db()).unwrap(), PW, cheap()).unwrap();
                let app = Launched::over(&first, crate::device_secrets::tests::MemDeviceSecrets::default());
                let (shared, store) = (shared(&app.vault), Store::new(Settings::default(), None, app.vault.clone()));
                let _follow_os = install(&app.ui, &shared, store.clone());
                *app.vault.borrow_mut() = Some(vault(&first));
                unlocked(&app.ui, &shared, &store);
                let p = app.ui.global::<Prefs>();

                let (url, answer) = slow_server();
                p.invoke_sync_save(url.as_str().into(), "token".into());
                assert!(p.get_sync_busy());
                *app.vault.borrow_mut() = Some(vault(&second));
                unlocked(&app.ui, &shared, &store);
                answer.send((status, body.to_owned())).unwrap();
                app.wait(|ui| !ui.global::<Prefs>().get_sync_busy());

                let saved = settings::load_from_vault(app.vault.borrow().as_ref().unwrap());
                assert!(saved.is_none_or(|s| s.sync.is_none()), "the vault would be uploaded to the other vault's server");
                assert!(!p.get_sync_mismatch() && store.other_vault.borrow().is_none(), "nor is it offered to be replaced");
            }
        });
    }
}

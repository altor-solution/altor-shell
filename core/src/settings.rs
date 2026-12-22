//! User settings persisted by the app and carried in the vault.

use std::io;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Deserializer, Serialize};

use crate::sync::SyncConfig;
use crate::vault::{Item, ItemData, UnlockedVault, VaultError};

pub const FONT_SIZE_MIN: f32 = 8.0;
pub const FONT_SIZE_MAX: f32 = 32.0;
pub const FONT_SIZE_DEFAULT: f32 = 13.0;
pub const DEFAULT_TERMINAL_THEME: &str = "Altor Dark";
pub const SFTP_PARALLEL_MIN: usize = 1;
pub const SFTP_PARALLEL_MAX: usize = 8;
pub const SFTP_PARALLEL_DEFAULT: usize = 3;
/// Lines of history a terminal keeps, as offered in Settings; older lines are dropped.
pub const SCROLLBACK_CHOICES: [usize; 4] = [1_000, 5_000, 10_000, 50_000];
pub const SCROLLBACK_DEFAULT: usize = 10_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AppTheme {
    #[default]
    Dark,
    Light,
    System,
}

/// Enum fields read leniently: a value this build does not know (written by a newer client) becomes the field's
/// default instead of failing the whole file.
macro_rules! lenient_enum {
    ($ty:ident { $($text:literal => $variant:ident),+ }) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let value = serde_json::Value::deserialize(d)?;
                Ok(match value.as_str() {
                    $(Some($text) => $ty::$variant,)+
                    _ => $ty::default(),
                })
            }
        }
    };
}

lenient_enum!(AppTheme { "dark" => Dark, "light" => Light, "system" => System });

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None`: the bundled monospace font.
    pub font_family: Option<String>,
    pub font_size: f32,
    pub terminal_theme: String,
    pub select_to_copy: bool,
    pub right_click_paste: bool,
    pub confirm_multiline_paste: bool,
    pub app_theme: AppTheme,
    /// macOS only: Option sends Alt (Esc prefix) instead of composing characters.
    pub option_as_alt: bool,
    /// Reconnect a dropped SSH connection by itself (up to 10 tries).
    pub autoreconnect: bool,
    /// The sidebar is shown; false once it was folded away (title-bar button or shortcut).
    pub sidebar_visible: bool,
    /// Files copied at once per connection in the Files view.
    pub sftp_parallel_transfers: usize,
    /// Lines of history each terminal keeps above its screen; one of `SCROLLBACK_CHOICES`.
    pub scrollback_lines: usize,
    /// Sync server; `None` keeps the vault local-only.
    #[serde(default)]
    pub sync: Option<SyncConfig>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            font_family: None,
            font_size: FONT_SIZE_DEFAULT,
            terminal_theme: DEFAULT_TERMINAL_THEME.to_owned(),
            select_to_copy: true,
            right_click_paste: true,
            confirm_multiline_paste: true,
            app_theme: AppTheme::default(),
            option_as_alt: true,
            autoreconnect: false,
            sidebar_visible: true,
            sftp_parallel_transfers: SFTP_PARALLEL_DEFAULT,
            scrollback_lines: SCROLLBACK_DEFAULT,
            sync: None,
        }
    }
}

impl Settings {
    /// Font size held to the supported range.
    pub fn clamped_font_size(&self) -> f32 {
        if self.font_size.is_finite() { self.font_size.clamp(FONT_SIZE_MIN, FONT_SIZE_MAX) } else { FONT_SIZE_DEFAULT }
    }

    /// Parallel transfers held to the supported range.
    pub fn clamped_parallel_transfers(&self) -> usize {
        self.sftp_parallel_transfers.clamp(SFTP_PARALLEL_MIN, SFTP_PARALLEL_MAX)
    }

    /// Scrollback as one of the offered choices: the largest not above the stored value, the smallest below them all.
    pub fn clamped_scrollback(&self) -> usize {
        SCROLLBACK_CHOICES.iter().rev().copied().find(|&c| c <= self.scrollback_lines).unwrap_or(SCROLLBACK_CHOICES[0])
    }
}

/// `<config dir>/settings.json`; `None` when the OS offers no home directory.
pub fn default_path() -> Option<PathBuf> {
    // Debug builds can be pointed at a throwaway data directory, so screenshots never touch the real one.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("ALTOR_DATA_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("settings.json"));
    }
    ProjectDirs::from("dev", "altor", "altor-shell").map(|d| d.config_dir().join("settings.json"))
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

/// Reads the settings at `path`. A missing file gives the defaults; a file that cannot be parsed gives the defaults
/// too and is kept next to the original as `<name>.bak`, so the app always starts.
pub fn load(path: &Path) -> Settings {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) => return Settings::default(),
    };
    match serde_json::from_slice::<Settings>(&bytes) {
        Ok(mut settings) => {
            settings.font_size = settings.clamped_font_size();
            settings.sftp_parallel_transfers = settings.clamped_parallel_transfers();
            settings.scrollback_lines = settings.clamped_scrollback();
            settings
        }
        Err(_) => {
            // Best effort: a failed backup must not stop the app from starting.
            let _ = std::fs::rename(path, sibling(path, ".bak"));
            Settings::default()
        }
    }
}

/// Writes `settings` to `path` through a temporary file and a rename, so a crash never leaves half a file.
pub fn save(path: &Path, settings: &Settings) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec_pretty(settings).map_err(io::Error::other)?;
    let tmp = sibling(path, ".tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Id of the vault item holding the settings. Fixed, so every device writes (and syncs) the same item.
pub const VAULT_ITEM_ID: &str = "settings";

/// The settings kept in the vault; `None` while it holds none, or when the stored item cannot be read.
pub fn load_from_vault(vault: &UnlockedVault) -> Option<Settings> {
    match vault.get(VAULT_ITEM_ID) {
        Ok(Some(Item { data: ItemData::Settings(s), .. })) => {
            let mut settings = s.clone();
            settings.font_size = settings.clamped_font_size();
            settings.sftp_parallel_transfers = settings.clamped_parallel_transfers();
            settings.scrollback_lines = settings.clamped_scrollback();
            Some(settings)
        }
        _ => None,
    }
}

/// Stores `settings` as the vault's settings item.
pub fn save_to_vault(vault: &mut UnlockedVault, settings: &Settings) -> Result<(), VaultError> {
    vault.put(Item { id: VAULT_ITEM_ID.to_owned(), data: ItemData::Settings(settings.clone()) })
}

/// Moves the settings file written before the vault existed into the vault. The file is deleted only after the item
/// is stored. A vault that already holds settings keeps them and the file is left alone, so calling this again is a
/// no-op. Returns whether the file was moved.
pub fn import_into_vault(vault: &mut UnlockedVault, path: &Path) -> Result<bool, VaultError> {
    if !path.exists() || !matches!(vault.get(VAULT_ITEM_ID), Ok(None)) {
        return Ok(false);
    }
    save_to_vault(vault, &load(path))?;
    // Best effort: the settings are already in the vault, and a file left behind is skipped by the check above.
    let _ = std::fs::remove_file(path);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(dir: &tempfile::TempDir, text: &str) -> PathBuf {
        let path = dir.path().join("settings.json");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&dir.path().join("settings.json")), Settings::default());
    }

    #[test]
    fn corrupt_file_gives_defaults_and_is_kept_as_bak() {
        let dir = tempfile::tempdir().unwrap();
        let path = file(&dir, "{ not json");
        assert_eq!(load(&path), Settings::default());
        assert_eq!(std::fs::read_to_string(dir.path().join("settings.json.bak")).unwrap(), "{ not json");
        assert!(!path.exists());
    }

    #[test]
    fn older_file_keeps_its_fields_and_defaults_the_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = file(&dir, r#"{"font_size": 18, "terminal_theme": "Altor Light", "select_to_copy": false}"#);
        let s = load(&path);
        assert_eq!(s.font_size, 18.0);
        assert_eq!(s.terminal_theme, "Altor Light");
        assert!(!s.select_to_copy);
        assert_eq!(s.app_theme, AppTheme::Dark);
        assert!(s.option_as_alt);
        assert!(s.right_click_paste && s.confirm_multiline_paste);
    }

    #[test]
    fn saved_settings_reload_identically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("settings.json");
        let s = Settings {
            font_family: Some("Consolas".into()),
            font_size: 17.5,
            terminal_theme: "Solarized Dark".into(),
            select_to_copy: false,
            right_click_paste: false,
            confirm_multiline_paste: false,
            app_theme: AppTheme::Light,
            option_as_alt: false,
            autoreconnect: true,
            sidebar_visible: false,
            sftp_parallel_transfers: 5,
            scrollback_lines: 50_000,
            sync: None,
        };
        save(&path, &s).unwrap();
        assert_eq!(load(&path), s);
        assert!(!dir.path().join("nested").join("settings.json.tmp").exists());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""app_theme": "light""#) && !text.contains("terminal_tabs_position"));
    }

    #[test]
    fn an_old_settings_file_with_the_tabs_position_key_still_loads_every_other_setting() {
        let dir = tempfile::tempdir().unwrap();
        for value in ["top", "bottom"] {
            let text = format!(
                r#"{{"terminal_tabs_position":"{value}","app_theme":"light","font_size":20,"sidebar_visible":false}}"#
            );
            let path = file(&dir, &text);
            let s = load(&path);
            assert_eq!(s.app_theme, AppTheme::Light);
            assert_eq!(s.font_size, 20.0);
            assert!(!s.sidebar_visible);
            assert!(path.exists());
            assert!(!dir.path().join("settings.json.bak").exists());
        }
    }

    #[test]
    fn the_sidebar_shows_unless_it_was_folded_away() {
        assert!(Settings::default().sidebar_visible);
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&file(&dir, r#"{"font_size": 14}"#)).sidebar_visible, "a file from before the setting existed");
        assert!(!load(&file(&dir, r#"{"sidebar_visible": false}"#)).sidebar_visible);
    }

    #[test]
    fn an_old_settings_file_gets_three_parallel_transfers() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&file(&dir, r#"{"font_size": 14}"#)).sftp_parallel_transfers, 3);
    }

    #[test]
    fn scrollback_is_ten_thousand_lines_unless_chosen_and_always_one_of_the_choices() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&file(&dir, r#"{"font_size": 14}"#)).scrollback_lines, 10_000, "a file from before the setting existed");
        assert_eq!(load(&file(&dir, r#"{"scrollback_lines": 50000}"#)).scrollback_lines, 50_000);
        assert_eq!(load(&file(&dir, r#"{"scrollback_lines": 7000}"#)).scrollback_lines, 5_000, "a hand-edited value rounds down");
        assert_eq!(load(&file(&dir, r#"{"scrollback_lines": 0}"#)).scrollback_lines, 1_000);
        assert_eq!(load(&file(&dir, r#"{"scrollback_lines": 9999999}"#)).scrollback_lines, 50_000, "never more than the largest");
    }

    #[test]
    fn the_parallel_transfer_setting_stays_within_one_to_eight() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&file(&dir, r#"{"sftp_parallel_transfers": 0}"#)).sftp_parallel_transfers, 1);
        assert_eq!(load(&file(&dir, r#"{"sftp_parallel_transfers": 20}"#)).sftp_parallel_transfers, 8);
        assert_eq!(load(&file(&dir, r#"{"sftp_parallel_transfers": 6}"#)).sftp_parallel_transfers, 6);
    }

    #[test]
    fn unknown_enum_values_default_only_their_own_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = file(&dir, r#"{"app_theme": "sepia", "font_size": 20, "option_as_alt": false}"#);
        let s = load(&path);
        assert_eq!(s.app_theme, AppTheme::Dark);
        assert_eq!(s.font_size, 20.0);
        assert!(!s.option_as_alt);
        assert!(!dir.path().join("settings.json.bak").exists());
        assert!(path.exists());
    }

    #[test]
    fn font_size_outside_the_supported_range_is_clamped() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(&file(&dir, r#"{"font_size": 2}"#)).font_size, FONT_SIZE_MIN);
        assert_eq!(load(&file(&dir, r#"{"font_size": 400}"#)).font_size, FONT_SIZE_MAX);
    }
}

#[cfg(test)]
mod vault_tests {
    use super::*;
    use crate::store::{Store, db_path};
    use crate::vault::{KdfParams, Vault};

    const PW: &str = "correct horse battery staple";

    /// Cheap Argon2id params so the tests stay fast.
    fn cheap() -> KdfParams {
        KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() }
    }

    fn new_vault(dir: &tempfile::TempDir) -> UnlockedVault {
        Vault::create(Store::open(&db_path(dir.path())).unwrap(), PW, cheap()).unwrap()
    }

    fn reopen(dir: &tempfile::TempDir) -> UnlockedVault {
        Vault::unlock(Store::open(&db_path(dir.path())).unwrap(), PW).unwrap()
    }

    #[test]
    fn settings_file_moves_into_the_vault_and_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"font_size": 18, "app_theme": "light", "autoreconnect": true}"#).unwrap();
        let mut vault = new_vault(&dir);

        assert!(import_into_vault(&mut vault, &path).unwrap());
        assert!(!path.exists());
        drop(vault);

        let s = load_from_vault(&reopen(&dir)).unwrap();
        assert_eq!(s.font_size, 18.0);
        assert_eq!(s.app_theme, AppTheme::Light);
        assert!(s.autoreconnect);
    }

    #[test]
    fn importing_again_keeps_what_the_vault_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"font_size": 18}"#).unwrap();
        let mut vault = new_vault(&dir);
        assert!(import_into_vault(&mut vault, &path).unwrap());

        // Nothing left to import.
        assert!(!import_into_vault(&mut vault, &path).unwrap());
        // A file that shows up again (an older build wrote it) does not replace the vault's settings.
        std::fs::write(&path, r#"{"font_size": 25}"#).unwrap();
        assert!(!import_into_vault(&mut vault, &path).unwrap());
        assert_eq!(load_from_vault(&vault).unwrap().font_size, 18.0);
        assert!(path.exists());
    }

    #[test]
    fn without_a_settings_file_the_vault_holds_no_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = new_vault(&dir);
        assert!(!import_into_vault(&mut vault, &dir.path().join("settings.json")).unwrap());
        assert_eq!(load_from_vault(&vault), None);
    }

    #[test]
    fn settings_saved_while_unlocked_reload_from_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = new_vault(&dir);
        let s = Settings { font_size: 400.0, sidebar_visible: false, ..Settings::default() };
        save_to_vault(&mut vault, &s).unwrap();
        drop(vault);

        let back = load_from_vault(&reopen(&dir)).unwrap();
        assert!(!back.sidebar_visible);
        assert_eq!(back.font_size, FONT_SIZE_MAX);
    }
}

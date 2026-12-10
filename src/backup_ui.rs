//! Backup (`BackupBridge`): the Export and Restore dialogs and the list of old vault files kept on this device.
//!
//! Writing and reading `.altorbackup` files are seams whose bodies are not built yet: debug builds simulate them
//! (`PREVIEW`), release builds answer that they are not available, so no build ever reports a backup that was not
//! written. Seams report back through `done` on the event loop.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use altor_shell_core::vault::{KIND_FORWARD, KIND_GROUP, KIND_HOST, KIND_KEY, KIND_KNOWN_HOST};
use altor_shell_core::{settings, store, sync};
use slint::{ComponentHandle, ModelRc, Timer, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::{App, BackupBridge, BackupCounts, BackupFile, BackupIncludes, BackupKindRow, BackupStatus, OldVault, Ov, files, overlay, vault_ui};

/// Debug builds simulate the seams that are not built yet; release builds refuse them.
pub(crate) const PREVIEW: bool = cfg!(debug_assertions);
/// What a seam that is not built yet answers in a release build.
pub(crate) const NOT_BUILT: &str = "Not available in this build yet.";
/// Fewest characters a backup password may have.
const MIN_BACKUP_PASSWORD_CHARS: usize = 10;

pub(crate) fn not_built<T>() -> Result<T, String> {
    Err(NOT_BUILT.to_owned())
}

/// The last part of `path`, or "" when it has none.
pub(crate) fn file_name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Which kinds of items an export writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Includes {
    pub hosts: bool,
    pub keys: bool,
    pub known_hosts: bool,
    pub forwards: bool,
    pub groups: bool,
    pub appearance: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestoreMode {
    Merge,
    Replace,
}

/// A file picked for a restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupFileInfo {
    pub path: PathBuf,
    pub name: String,
    pub meta: String,
    /// An old vault file (altor.db.bak) rather than an `.altorbackup` export.
    pub is_vault: bool,
}

/// One kind of item in a backup: how many the file holds, how many are new, already here, or kept as a copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KindRow {
    pub kind: String,
    pub in_file: usize,
    pub new: usize,
    pub already: usize,
    pub copies: usize,
}

/// A vault file a replace kept on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OldVaultInfo {
    pub name: String,
    pub path: PathBuf,
    pub replaced_at: SystemTime,
    pub size: u64,
}

/// The last export made from this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LastExport {
    pub file: PathBuf,
    pub items: usize,
    pub at: SystemTime,
}

#[allow(dead_code, reason = "read once exporting is built")]
pub(crate) struct ExportRequest {
    pub include: Includes,
    /// `None`: the backup is encrypted with the vault's master password.
    pub password: Option<Zeroizing<String>>,
    /// Master password of the vault, asked when the export starts from the lock screen.
    pub locked_master: Option<Zeroizing<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExportDone {
    pub file: PathBuf,
    pub items: usize,
}

/// A backup file opened with its password, ready to restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupPreview {
    pub id: u64,
    pub file: BackupFileInfo,
    pub rows: Vec<KindRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreDone {
    pub added: usize,
    pub copies: usize,
    pub already: usize,
    pub replaced: bool,
}

#[derive(Default)]
struct State {
    /// The file the Restore dialog picked.
    file: Option<BackupFileInfo>,
    /// The opened backup the Review step shows.
    preview_id: Option<u64>,
    last_export: Option<LastExport>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

fn status(busy: bool, error: &str) -> BackupStatus {
    BackupStatus { busy, error: error.into() }
}

fn status_of<T>(result: &Result<T, String>) -> BackupStatus {
    status(false, result.as_ref().err().map_or("", String::as_str))
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// The preview suffix of a toast reporting a simulated success.
fn preview_suffix() -> &'static str {
    if PREVIEW { " (preview, nothing changed)" } else { "" }
}

pub(crate) fn install(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<BackupBridge>();

    b.on_open_export({
        let ctx = ctx.clone();
        move |locked| open_export(&ctx, locked)
    });
    b.on_open_restore({
        let ctx = ctx.clone();
        move || open_restore(&ctx)
    });
    b.on_export({
        let ctx = ctx.clone();
        move |include, password, confirm, use_master, locked_master| {
            let Some(ui) = ctx.app.upgrade() else { return };
            submit_export(&ui, &include, password.as_str(), confirm.as_str(), use_master, locked_master.as_str());
        }
    });
    b.on_restore_browse({
        let ctx = ctx.clone();
        move || {
            // The native dialog runs its own loop: nothing is borrowed while it is open.
            let Some(path) = pick_backup_file() else { return };
            if let Some(ui) = ctx.app.upgrade() {
                choose_file(&ui, &path);
            }
        }
    });
    b.on_restore_dropped({
        let ctx = ctx.clone();
        move |path| {
            on_dropped_file(&ctx, Path::new(path.as_str()));
        }
    });
    b.on_restore_pick_old({
        let ctx = ctx.clone();
        move |name| {
            let (Some(ui), Some(path)) = (ctx.app.upgrade(), old_vault_file(&name)) else { return };
            choose_file(&ui, &path);
        }
    });
    b.on_restore_open({
        let ctx = ctx.clone();
        move |password| {
            let Some(ui) = ctx.app.upgrade() else { return };
            submit_open(&ui, Zeroizing::new(password.to_string()));
        }
    });
    b.on_restore_apply({
        let ctx = ctx.clone();
        move |mode| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let mode = match mode {
                crate::RestoreMode::Merge => RestoreMode::Merge,
                crate::RestoreMode::Replace => RestoreMode::Replace,
            };
            submit_apply(&ui, mode);
        }
    });
    b.on_refresh_old_vaults({
        let ctx = ctx.clone();
        move || {
            if let Some(ui) = ctx.app.upgrade() {
                refresh_old_vaults(&ui);
            }
        }
    });
    b.on_password_score(|password| password_score(password.as_str()));
    b.on_delete_old_vault({
        let ctx = ctx.clone();
        move |name| {
            let Some(ui) = ctx.app.upgrade() else { return };
            let name = name.to_string();
            let weak = ui.as_weak();
            overlay::show_confirm(
                &ui,
                &format!("Delete {name}?"),
                "This old vault still holds your keys, encrypted with its old master password. It cannot be restored after this.",
                "Delete",
                "Cancel",
                true,
                move || {
                    match delete_old_vault(&name) {
                        Ok(()) => overlay::toast(&format!("Deleted {name}"), None),
                        Err(e) => overlay::toast_error(&format!("Could not delete {name}: {e}")),
                    }
                    if let Some(ui) = weak.upgrade() {
                        refresh_old_vaults(&ui);
                    }
                },
            );
        }
    });
}

/// Shows the Export dialog; `locked`: opened from the lock screen, so it asks for the vault's master password.
pub(crate) fn open_export(ctx: &Rc<AppCtx>, locked: bool) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let b = ui.global::<BackupBridge>();
    b.set_counts(live_counts());
    b.set_export_locked(locked);
    b.set_export_status(status(false, ""));
    overlay::show_modal(&ui, "backup-export");
}

/// Shows the Restore dialog at its first step, with no file picked.
pub(crate) fn open_restore(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.file = None;
        s.preview_id = None;
    });
    let b = ui.global::<BackupBridge>();
    b.set_restore_step(0);
    b.set_restore_status(status(false, ""));
    b.set_restore_file(BackupFile::default());
    b.set_restore_rows(ModelRc::default());
    b.set_restore_mode(crate::RestoreMode::Merge);
    refresh_old_vaults(&ui);
    overlay::show_modal(&ui, "backup-restore");
}

/// Item counts of the vault for the Include boxes, from its plaintext metadata (so also while it is locked).
fn live_counts() -> BackupCounts {
    let Some(counts) = vault_ui::live_counts() else { return BackupCounts::default() };
    let n = |kind: &str| count(counts.get(kind).copied().unwrap_or(0));
    BackupCounts { hosts: n(KIND_HOST), keys: n(KIND_KEY), known_hosts: n(KIND_KNOWN_HOST), forwards: n(KIND_FORWARD), groups: n(KIND_GROUP) }
}

/// A file is being dragged over the window: the drop zone lights up while the Restore dialog waits for a file.
#[allow(dead_code, reason = "called by the window hook once it routes hovered files here")]
pub(crate) fn os_hover(ctx: &Rc<AppCtx>, over: bool) {
    let Some(ui) = ctx.app.upgrade() else { return };
    let waiting = ui.global::<Ov>().get_modal() == "backup-restore" && ui.global::<BackupBridge>().get_restore_step() == 0;
    ui.global::<BackupBridge>().set_drop_over(over && waiting);
}

/// A file dropped on the window: taken as the backup to restore while the Restore dialog waits for one. Returns
/// whether it was taken.
pub(crate) fn on_dropped_file(ctx: &Rc<AppCtx>, path: &Path) -> bool {
    let Some(ui) = ctx.app.upgrade() else { return false };
    ui.global::<BackupBridge>().set_drop_over(false);
    if ui.global::<Ov>().get_modal() != "backup-restore" || ui.global::<BackupBridge>().get_restore_step() != 0 {
        return false;
    }
    choose_file(&ui, path);
    true
}

/// Asks for a backup file (or an old vault file) with the system's file dialog.
pub(crate) fn pick_backup_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Choose a backup file")
        .add_filter("Altor backup", &["altorbackup", "bak"])
        .add_filter("All files", &["*"])
        .pick_file()
}

/// The export password rule: at least ten characters, typed the same twice, unless the master password is used.
pub(crate) fn check_backup_password(password: &str, confirm: &str, use_master: bool) -> Result<(), &'static str> {
    if use_master {
        return Ok(());
    }
    if password.chars().count() < MIN_BACKUP_PASSWORD_CHARS {
        return Err("Use at least 10 characters for the backup password.");
    }
    if password != confirm {
        return Err("The two passwords don't match.");
    }
    Ok(())
}

/// How strong a password looks, as the meter shows it: 0 empty, else 1 to 4 — a point each for 8 and 12 characters,
/// for mixing upper and lower case, and for mixing digits and symbols.
pub(crate) fn password_score(password: &str) -> i32 {
    if password.is_empty() {
        return 0;
    }
    let len = password.chars().count();
    let has = |f: fn(char) -> bool| password.chars().any(f);
    let points = [
        len >= 8,
        len >= 12,
        has(char::is_uppercase) && has(char::is_lowercase),
        has(|c| c.is_ascii_digit()) && has(|c| !c.is_alphanumeric() && c != '_'),
    ];
    points.iter().filter(|p| **p).count().max(1) as i32
}

fn file_info(path: &Path) -> BackupFileInfo {
    let name = file_name_of(path);
    let is_vault = !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("altorbackup"));
    BackupFileInfo { path: path.to_owned(), name, meta: String::new(), is_vault }
}

/// Takes `path` as the file to restore and moves the dialog to its password step.
fn choose_file(ui: &App, path: &Path) {
    let mut info = file_info(path);
    // An old vault of this device: what the Backup page says of it.
    if let Some(old) = old_vaults().into_iter().find(|v| v.path == path) {
        info.meta = old_vault_desc(&old, now_secs());
    }
    let b = ui.global::<BackupBridge>();
    b.set_restore_file(BackupFile { name: info.name.as_str().into(), meta: info.meta.as_str().into(), is_vault: info.is_vault });
    b.set_restore_status(status(false, ""));
    b.set_restore_step(1);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.file = Some(info);
        s.preview_id = None;
    });
}

fn submit_export(ui: &App, include: &BackupIncludes, password: &str, confirm: &str, use_master: bool, locked_master: &str) {
    let b = ui.global::<BackupBridge>();
    let locked = b.get_export_locked();
    if locked && locked_master.is_empty() {
        b.set_export_status(status(false, "Enter the master password of the current vault."));
        return;
    }
    if let Err(e) = check_backup_password(password, confirm, use_master) {
        b.set_export_status(status(false, e));
        return;
    }
    b.set_export_status(status(true, ""));
    let req = ExportRequest {
        include: Includes {
            hosts: include.hosts,
            keys: include.keys,
            known_hosts: include.known_hosts,
            forwards: include.forwards,
            groups: include.groups,
            appearance: include.appearance,
        },
        password: (!use_master).then(|| Zeroizing::new(password.to_owned())),
        locked_master: locked.then(|| Zeroizing::new(locked_master.to_owned())),
    };
    export_backup(ui, req, |ui, result| {
        let b = ui.global::<BackupBridge>();
        b.set_export_status(status_of(&result));
        let Ok(done) = result else { return };
        let name = file_name_of(&done.file);
        STATE.with(|s| {
            s.borrow_mut().last_export = Some(LastExport { file: done.file, items: done.items, at: SystemTime::now() })
        });
        b.set_last_export(last_export_text().into());
        overlay::close_modal(ui);
        overlay::toast(&format!("Saved {name} to Downloads{}", preview_suffix()), None);
    });
}

fn submit_open(ui: &App, password: Zeroizing<String>) {
    let b = ui.global::<BackupBridge>();
    let Some(file) = STATE.with(|s| s.borrow().file.clone()) else {
        b.set_restore_step(0);
        return;
    };
    b.set_restore_status(status(true, ""));
    open_backup(ui, file.path, password, |ui, result| {
        let b = ui.global::<BackupBridge>();
        b.set_restore_status(status_of(&result));
        let Ok(preview) = result else { return };
        let rows: Vec<BackupKindRow> = preview
            .rows
            .iter()
            .map(|r| BackupKindRow {
                kind: r.kind.as_str().into(),
                in_file: count(r.in_file),
                new: count(r.new),
                already: count(r.already),
                copies: count(r.copies),
            })
            .collect();
        b.set_restore_file(BackupFile {
            name: preview.file.name.as_str().into(),
            meta: preview.file.meta.as_str().into(),
            is_vault: preview.file.is_vault,
        });
        b.set_restore_rows(ModelRc::new(VecModel::from(rows)));
        b.set_restore_step(2);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.preview_id = Some(preview.id);
            s.file = Some(preview.file);
        });
    });
}

fn submit_apply(ui: &App, mode: RestoreMode) {
    let b = ui.global::<BackupBridge>();
    let Some(id) = STATE.with(|s| s.borrow().preview_id) else {
        b.set_restore_step(1);
        return;
    };
    b.set_restore_status(status(true, ""));
    apply_restore(ui, id, mode, |ui, result| {
        ui.global::<BackupBridge>().set_restore_status(status_of(&result));
        let Ok(done) = result else { return };
        overlay::close_modal(ui);
        let text = if done.replaced {
            "Vault replaced · previous content kept as altor.db.bak".to_owned()
        } else {
            let copies = if done.copies == 1 { "1 copy".to_owned() } else { format!("{} copies", done.copies) };
            format!("Added {} new items and {copies} · {} were already here", done.added, done.already)
        };
        overlay::toast(&format!("{text}{}", preview_suffix()), None);
    });
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn secs_of(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// "Replaced Dec 8 · 32.0 KB": when the vault was set aside and its size (its item count is unknown while locked).
fn old_vault_desc(v: &OldVaultInfo, now: u64) -> String {
    format!("Replaced {} · {}", files::format_modified(secs_of(v.replaced_at), now, 0), files::format_size(v.size))
}

/// Puts the old vault list and the last export line on the Backup page.
fn refresh_old_vaults(ui: &App) {
    let now = now_secs();
    let rows: Vec<OldVault> = old_vaults().iter().map(|v| OldVault { name: v.name.as_str().into(), desc: old_vault_desc(v, now).into() }).collect();
    let b = ui.global::<BackupBridge>();
    b.set_old_vaults(ModelRc::new(VecModel::from(rows)));
    b.set_last_export(last_export_text().into());
}

/// "Today 00:35 · 21 items · altor-backup-2026-12-10.altorbackup", or "" when nothing was exported.
fn last_export_text() -> String {
    let Some(last) = last_export() else { return String::new() };
    let name = file_name_of(&last.file);
    format!("{} · {} items · {name}", files::format_modified(secs_of(last.at), now_secs(), 0), last.items)
}

/// Runs `done` with `result`: after `delay` on the event loop in a preview (while the window exists), at once
/// otherwise.
pub(crate) fn finish<R: 'static>(ui: &App, preview: bool, delay: Duration, result: R, done: impl FnOnce(&App, R) + 'static) {
    if !preview {
        done(ui, result);
        return;
    }
    let weak = ui.as_weak();
    Timer::single_shot(delay, move || {
        if let Some(ui) = weak.upgrade() {
            done(&ui, result);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Seams

/// Writes an encrypted backup of the vault.
pub(crate) fn export_backup(ui: &App, req: ExportRequest, done: impl FnOnce(&App, Result<ExportDone, String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(900), export_backup_with(PREVIEW, &req), done);
}

fn export_backup_with(preview: bool, _req: &ExportRequest) -> Result<ExportDone, String> {
    if !preview {
        return not_built();
    }
    Ok(ExportDone { file: PathBuf::from("altor-backup-2026-12-10.altorbackup"), items: 21 })
}

/// Opens a backup (or an old vault file) with its password and compares it with the open vault.
pub(crate) fn open_backup(ui: &App, file: PathBuf, password: Zeroizing<String>, done: impl FnOnce(&App, Result<BackupPreview, String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(800), open_backup_with(PREVIEW, &file, &password), done);
}

fn open_backup_with(preview: bool, file: &Path, password: &str) -> Result<BackupPreview, String> {
    if !preview {
        return not_built();
    }
    let mut info = file_info(file);
    if password == "wrong" {
        return Err(if info.is_vault { "That password doesn't open this vault file." } else { "Wrong backup password." }.to_owned());
    }
    if !info.is_vault {
        info.meta = "Exported Dec 9, 2026 · 21 items · 14.2 KB".to_owned();
    }
    let row = |kind: &str, in_file, new, already, copies| KindRow { kind: kind.to_owned(), in_file, new, already, copies };
    let rows = vec![
        row("Hosts", 8, 3, 4, 1),
        row("SSH keys", 3, 1, 2, 0),
        row("Known hosts", 6, 4, 2, 0),
        row("Port forwards", 2, 1, 1, 0),
        row("Groups", 2, 0, 2, 0),
    ];
    Ok(BackupPreview { id: 1, file: info, rows })
}

/// Restores the opened backup `preview_id` into the vault: adds what is missing, or replaces the whole vault.
pub(crate) fn apply_restore(ui: &App, preview_id: u64, mode: RestoreMode, done: impl FnOnce(&App, Result<RestoreDone, String>) + 'static) {
    finish(ui, PREVIEW, Duration::from_millis(1000), apply_restore_with(PREVIEW, preview_id, mode), done);
}

fn apply_restore_with(preview: bool, _preview_id: u64, mode: RestoreMode) -> Result<RestoreDone, String> {
    if !preview {
        return not_built();
    }
    Ok(RestoreDone { added: 9, copies: 1, already: 11, replaced: mode == RestoreMode::Replace })
}

/// The directory the vault database lives in: beside the settings file.
fn data_dir() -> Option<PathBuf> {
    settings::default_path()?.parent().map(Path::to_path_buf)
}

/// Old vault files kept on this device: the copy a replace leaves beside the vault database (`altor.db.bak`).
pub(crate) fn old_vaults() -> Vec<OldVaultInfo> {
    data_dir().map(|dir| old_vaults_in(&dir)).unwrap_or_default()
}

/// The old vault files in `dir`: only the one name a replace writes there, never any other file.
fn old_vaults_in(dir: &Path) -> Vec<OldVaultInfo> {
    let path = sync::backup_path(&store::db_path(dir));
    let Ok(meta) = std::fs::metadata(&path) else { return Vec::new() };
    if !meta.is_file() {
        return Vec::new();
    }
    let replaced_at = meta.modified().unwrap_or(UNIX_EPOCH);
    vec![OldVaultInfo { name: file_name_of(&path), path, replaced_at, size: meta.len() }]
}

/// The path of the old vault file `name`; only a name `old_vaults` lists has one.
pub(crate) fn old_vault_file(name: &str) -> Option<PathBuf> {
    old_vaults().into_iter().find(|v| v.name == name).map(|v| v.path)
}

/// Deletes the old vault file `name` and the files SQLite keeps beside it; any name `old_vaults` does not list is
/// refused.
pub(crate) fn delete_old_vault(name: &str) -> Result<(), String> {
    let Some(dir) = data_dir() else { return Err(format!("{name} is not an old vault on this device")) };
    delete_old_vault_in(&dir, name)
}

fn delete_old_vault_in(dir: &Path, name: &str) -> Result<(), String> {
    let Some(old) = old_vaults_in(dir).into_iter().find(|v| v.name == name) else {
        return Err(format!("{name} is not an old vault on this device"));
    };
    std::fs::remove_file(&old.path).map_err(|e| e.to_string())?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sibling = old.path.as_os_str().to_owned();
        sibling.push(suffix);
        // Absent is the normal case.
        let _ = std::fs::remove_file(PathBuf::from(sibling));
    }
    Ok(())
}

/// The last export made from this device while the app runs.
pub(crate) fn last_export() -> Option<LastExport> {
    STATE.with(|s| s.borrow().last_export.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the system temp dir, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!("altor-backup-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn touch(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, b"x").unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_backup_password_needs_ten_characters_typed_the_same_twice() {
        assert!(check_backup_password("123456789", "123456789", false).is_err(), "nine characters");
        assert!(check_backup_password("correct horse", "correct hors", false).is_err(), "the two differ");
        assert_eq!(check_backup_password("correct horse", "correct horse", false), Ok(()));
    }

    #[test]
    fn using_the_master_password_needs_no_backup_password() {
        assert_eq!(check_backup_password("", "", true), Ok(()));
    }

    #[test]
    fn the_strength_meter_grows_with_length_and_mix() {
        assert_eq!(password_score(""), 0);
        assert_eq!(password_score("abc"), 1);
        assert_eq!(password_score("abcdefgh"), 1);
        assert_eq!(password_score("abcdefghijkl"), 2);
        assert_eq!(password_score("Abcdefghijkl"), 3);
        assert_eq!(password_score("Abcdefghij1!"), 4);
    }

    #[test]
    fn the_old_vault_list_holds_only_the_copy_a_replace_left() {
        let dir = TempDir::new("list");
        assert!(old_vaults_in(&dir.0).is_empty(), "nothing kept yet");
        dir.touch("altor.db");
        dir.touch("altor.db.bak-wal");
        dir.touch("other.bak");
        assert!(old_vaults_in(&dir.0).is_empty(), "the vault and unrelated files are not old vaults");
        dir.touch("altor.db.bak");
        let found = old_vaults_in(&dir.0);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "altor.db.bak");
        assert_eq!(found[0].size, 1);
    }

    #[test]
    fn deleting_an_old_vault_removes_it_and_its_sqlite_files_only() {
        let dir = TempDir::new("delete");
        let vault = dir.touch("altor.db");
        let bak = dir.touch("altor.db.bak");
        let siblings = ["altor.db.bak-wal", "altor.db.bak-shm", "altor.db.bak-journal"].map(|n| dir.touch(n));
        let other = dir.touch("notes.bak");
        assert_eq!(delete_old_vault_in(&dir.0, "altor.db.bak"), Ok(()));
        assert!(!bak.exists());
        assert!(siblings.iter().all(|s| !s.exists()));
        assert!(vault.exists() && other.exists(), "nothing else is touched");
    }

    #[test]
    fn a_name_the_list_does_not_hold_is_never_deleted() {
        let dir = TempDir::new("refuse");
        let vault = dir.touch("altor.db");
        let bak = dir.touch("altor.db.bak");
        let other = dir.touch("notes.bak");
        for name in ["altor.db", "../altor.db", "notes.bak", "altor.db.bak-wal", "", bak.to_str().unwrap()] {
            assert!(delete_old_vault_in(&dir.0, name).is_err(), "{name:?} is refused");
        }
        assert!(vault.exists() && bak.exists() && other.exists(), "nothing was deleted");
    }

    #[test]
    fn release_builds_never_report_a_backup_or_restore_that_did_not_happen() {
        let req = ExportRequest { include: Includes { hosts: true, ..Includes::default() }, password: None, locked_master: None };
        assert_eq!(export_backup_with(false, &req), Err(NOT_BUILT.to_owned()));
        assert_eq!(open_backup_with(false, Path::new("altor-backup.altorbackup"), "correct horse"), Err(NOT_BUILT.to_owned()));
        assert_eq!(apply_restore_with(false, 1, RestoreMode::Merge), Err(NOT_BUILT.to_owned()));
    }
}

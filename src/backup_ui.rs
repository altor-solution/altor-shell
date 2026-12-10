//! Backup (`BackupBridge`): the Export and Restore dialogs and the list of old vault files kept on this device.
//!
//! Writing and reading `.altorbackup` files are seams whose bodies are not built yet: debug builds simulate them
//! (`PREVIEW`), release builds answer that they are not available, so no build ever reports a backup that was not
//! written. Seams report back through `done` on the event loop.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use slint::{ComponentHandle, ModelRc, Timer, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::{App, BackupBridge, BackupFile, BackupIncludes, BackupKindRow, BackupStatus, OldVault, Ov, overlay};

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
#[allow(dead_code, reason = "read by the Backup page's old-vault list")]
pub(crate) struct OldVaultInfo {
    pub name: String,
    pub path: PathBuf,
    pub replaced_at: SystemTime,
    pub size: u64,
}

/// The last export made from this device.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code, reason = "`at` is read by the Backup page's last-export line")]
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

/// A file dropped on the window: taken as the backup to restore while the Restore dialog waits for one. Returns
/// whether it was taken.
pub(crate) fn on_dropped_file(ctx: &Rc<AppCtx>, path: &Path) -> bool {
    let Some(ui) = ctx.app.upgrade() else { return false };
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

fn file_info(path: &Path) -> BackupFileInfo {
    let name = file_name_of(path);
    let is_vault = !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("altorbackup"));
    BackupFileInfo { path: path.to_owned(), name, meta: String::new(), is_vault }
}

/// Takes `path` as the file to restore and moves the dialog to its password step.
fn choose_file(ui: &App, path: &Path) {
    let info = file_info(path);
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

/// Puts the old vault list and the last export line on the Backup page.
fn refresh_old_vaults(ui: &App) {
    let rows: Vec<OldVault> = old_vaults().iter().map(|v| OldVault { name: v.name.as_str().into(), desc: Default::default() }).collect();
    let b = ui.global::<BackupBridge>();
    b.set_old_vaults(ModelRc::new(VecModel::from(rows)));
    b.set_last_export(last_export_text().into());
}

/// "21 items · altor-backup-2026-12-10.altorbackup", or "" when nothing was exported.
fn last_export_text() -> String {
    let Some(last) = last_export() else { return String::new() };
    let name = file_name_of(&last.file);
    format!("{} items · {name}", last.items)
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

/// Old vault files kept on this device. None are listed yet.
pub(crate) fn old_vaults() -> Vec<OldVaultInfo> {
    Vec::new()
}

/// The path of the old vault file `name`; only a name `old_vaults` lists has one.
pub(crate) fn old_vault_file(name: &str) -> Option<PathBuf> {
    old_vaults().into_iter().find(|v| v.name == name).map(|v| v.path)
}

/// Deletes the old vault file `name`; any name `old_vaults` does not list is refused.
pub(crate) fn delete_old_vault(name: &str) -> Result<(), String> {
    if old_vault_file(name).is_none() {
        return Err(format!("{name} is not an old vault on this device"));
    }
    not_built()
}

/// The last export made from this device while the app runs.
pub(crate) fn last_export() -> Option<LastExport> {
    STATE.with(|s| s.borrow().last_export.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_builds_never_report_a_backup_or_restore_that_did_not_happen() {
        let req = ExportRequest { include: Includes { hosts: true, ..Includes::default() }, password: None, locked_master: None };
        assert_eq!(export_backup_with(false, &req), Err(NOT_BUILT.to_owned()));
        assert_eq!(open_backup_with(false, Path::new("altor-backup.altorbackup"), "correct horse"), Err(NOT_BUILT.to_owned()));
        assert_eq!(apply_restore_with(false, 1, RestoreMode::Merge), Err(NOT_BUILT.to_owned()));
    }
}

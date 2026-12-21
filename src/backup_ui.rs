//! Backup (`BackupBridge`): the Export and Restore dialogs and the list of old vault files kept on this device.
//!
//! Exports write an encrypted `.altorbackup` file into Downloads; restores read one (or an old vault file) and add
//! its items to the open vault, or replace the vault with them. The vault lives on the UI thread, so everything that
//! reads files or runs Argon2 works on a handle of its own on a worker thread and reports back through `done` on the
//! event loop.

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use altor_shell_core::backup::{self, BackupError, Mode, Payload, Rows};
use altor_shell_core::store::Store;
use altor_shell_core::vault::{ChangeListener, KEY_LEN, KIND_FORWARD, KIND_GROUP, KIND_HOST, KIND_KEY, KIND_KNOWN_HOST, KdfParams, Vault, VaultError};
use altor_shell_core::{settings, store, sync};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::app_ctx::AppCtx;
use crate::device_secrets::DeviceSecrets;
use crate::{App, BackupBridge, BackupCounts, BackupFile, BackupIncludes, BackupKindRow, BackupStatus, OldVault, Ov, account, files, overlay, vault_ui};

/// What a button whose work is not built yet answers.
pub(crate) const NOT_BUILT: &str = "Not available in this build yet.";
/// Fewest characters a backup password may have.
const MIN_BACKUP_PASSWORD_CHARS: usize = 10;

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

pub(crate) struct ExportRequest {
    pub include: Includes,
    /// `None`: the backup is encrypted with the vault's master password.
    pub password: Option<Zeroizing<String>>,
    /// Master password of the vault: asked from the lock screen, and when the backup is encrypted with it. It is
    /// checked against the vault before anything is written.
    pub locked_master: Option<Zeroizing<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExportDone {
    pub file: PathBuf,
    pub items: usize,
    /// Items of the vault this version cannot read, so they are not in the file.
    pub skipped: usize,
}

/// A backup file opened with its password, ready to restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupPreview {
    pub id: u64,
    pub file: BackupFileInfo,
    pub rows: Vec<KindRow>,
    /// Short lines under the table: what a merge leaves out or changes on its own.
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreDone {
    pub added: usize,
    pub copies: usize,
    pub already: usize,
    pub replaced: bool,
    /// The file that holds the vault's content from before a replace; `None` when nothing needed saving.
    pub previous: Option<PathBuf>,
}

/// How a restore the user asked for ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    Done(RestoreDone),
    /// The vault changed while the user looked at the review and what the restore would add is no longer what they
    /// saw: nothing was written, and this is the review as it is now.
    Refreshed { rows: Vec<KindRow>, notes: Vec<String> },
}

#[derive(Default)]
struct State {
    /// The file the Restore dialog picked.
    file: Option<BackupFileInfo>,
    /// The opened backup the Review step shows.
    preview_id: Option<u64>,
    /// The opened backup's items: held from the password step until the dialog closes, the vault locks or the
    /// restore is applied. A restore that fails leaves them, so it can be tried again without the password.
    held: Option<Held>,
    /// Number of the backup opened last.
    last_id: u64,
    /// Raised when a dialog closes, the vault locks or another file is picked: a result of work started before that
    /// no longer belongs to anything on screen and is dropped.
    session: u64,
}

struct Held {
    id: u64,
    payload: Payload,
    /// What the Review step showed the user a merge would do.
    seen: Rows,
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
    b.on_restore_closed(drop_held);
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
    STATE.with(|s| s.borrow_mut().session += 1);
    let b = ui.global::<BackupBridge>();
    b.set_counts(live_counts());
    b.set_export_locked(locked);
    b.set_export_status(status(false, ""));
    overlay::show_modal(&ui, "backup-export");
}

/// Shows the Restore dialog at its first step, with no file picked.
pub(crate) fn open_restore(ctx: &Rc<AppCtx>) {
    let Some(ui) = ctx.app.upgrade() else { return };
    drop_held();
    STATE.with(|s| s.borrow_mut().file = None);
    let b = ui.global::<BackupBridge>();
    b.set_restore_synced(is_synced_vault());
    b.set_restore_step(0);
    b.set_restore_status(status(false, ""));
    b.set_restore_file(BackupFile::default());
    b.set_restore_rows(ModelRc::default());
    b.set_restore_notes(ModelRc::default());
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
    drop_held();
    STATE.with(|s| s.borrow_mut().file = Some(info));
}

/// Forgets the opened backup's items: the dialog closed, the vault locked, or the restore was applied.
pub(crate) fn drop_held() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.held = None;
        s.preview_id = None;
        s.session += 1;
    });
}

/// The vault locked: the opened backup goes, and so does what the dialogs showed of work still running, whose outcome
/// comes as a toast.
pub(crate) fn vault_locked(ui: &App) {
    drop_held();
    let b = ui.global::<BackupBridge>();
    b.set_export_status(status(false, ""));
    b.set_restore_status(status(false, ""));
}

fn session() -> u64 {
    STATE.with(|s| s.borrow().session)
}

/// Whether the work started in `session` still has its dialog `modal` on screen.
fn dialog_open(ui: &App, modal: &str, session: u64) -> bool {
    self::session() == session && ui.global::<Ov>().get_modal() == modal
}

/// Holds a backup opened by work that started in `session`: `None` (the items are dropped) when the dialog closed, the
/// vault locked or another file was picked since. Returns the number it is held under.
fn hold_opened(session: u64, payload: Payload, seen: Rows) -> Option<u64> {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        if s.session != session {
            return None;
        }
        s.last_id += 1;
        let id = s.last_id;
        s.held = Some(Held { id, payload, seen });
        Some(id)
    })
}

/// Whether the open vault names a sync server: a replace then reaches the other devices too.
fn is_synced_vault() -> bool {
    vault_ui::with_open_vault(|v| settings::load_from_vault(v).is_some_and(|s| s.sync.is_some())).unwrap_or(false)
}

fn submit_export(ui: &App, include: &BackupIncludes, password: &str, confirm: &str, use_master: bool, locked_master: &str) {
    let b = ui.global::<BackupBridge>();
    // The vault's master password is asked from the lock screen, and when the backup is encrypted with it.
    let needs_master = b.get_export_locked() || use_master;
    if needs_master && locked_master.is_empty() {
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
        locked_master: needs_master.then(|| Zeroizing::new(locked_master.to_owned())),
    };
    let session = session();
    export_backup(ui, req, move |ui, result| {
        let b = ui.global::<BackupBridge>();
        let here = dialog_open(ui, "backup-export", session);
        if here {
            b.set_export_status(status_of(&result));
        }
        let done = match result {
            Ok(done) => done,
            Err(e) => {
                // The dialog is gone (the vault locked meanwhile): the outcome still has to reach the user.
                if !here {
                    overlay::toast_error(&e);
                }
                return;
            }
        };
        let toast = export_toast(&done);
        let last = LastExport { file: done.file, items: done.items, at: SystemTime::now() };
        let noted = vault_ui::store().ok_or_else(|| "the vault database is not available".to_owned()).and_then(|s| save_last_export(&s, &last));
        if let Err(e) = noted {
            overlay::toast_error(&format!("The backup was saved, but the Backup page could not note it: {e}"));
        }
        b.set_last_export(last_export_text().into());
        if here {
            overlay::close_modal(ui);
        }
        overlay::toast(&toast, None);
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
        b.set_restore_file(BackupFile {
            name: preview.file.name.as_str().into(),
            meta: preview.file.meta.as_str().into(),
            is_vault: preview.file.is_vault,
        });
        show_review(&b, &preview.rows, &preview.notes);
        b.set_restore_step(2);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.preview_id = Some(preview.id);
            s.file = Some(preview.file);
        });
    });
}

/// Puts the review's rows and the notes under them on the dialog.
fn show_review(b: &BackupBridge, rows: &[KindRow], notes: &[String]) {
    let rows: Vec<BackupKindRow> = rows
        .iter()
        .map(|r| BackupKindRow { kind: r.kind.as_str().into(), in_file: count(r.in_file), new: count(r.new), already: count(r.already), copies: count(r.copies) })
        .collect();
    b.set_restore_rows(ModelRc::new(VecModel::from(rows)));
    let notes: Vec<SharedString> = notes.iter().map(|n| n.as_str().into()).collect();
    b.set_restore_notes(ModelRc::new(VecModel::from(notes)));
}

fn submit_apply(ui: &App, mode: RestoreMode) {
    let b = ui.global::<BackupBridge>();
    let Some(id) = STATE.with(|s| s.borrow().preview_id) else {
        b.set_restore_step(1);
        return;
    };
    b.set_restore_status(status(true, ""));
    let session = session();
    apply_restore(ui, id, mode, move |ui, result| {
        let b = ui.global::<BackupBridge>();
        let here = dialog_open(ui, "backup-restore", session);
        let done = match result {
            Ok(Applied::Done(done)) => done,
            Ok(Applied::Refreshed { rows, notes }) => {
                if here {
                    show_review(&b, &rows, &notes);
                    b.set_restore_status(status(false, "The vault changed while you were reviewing. Check the updated list, then restore again."));
                }
                return;
            }
            Err(e) => {
                // The dialog is gone (the vault locked meanwhile): the outcome still has to reach the user.
                if here {
                    b.set_restore_status(status(false, &e));
                } else {
                    overlay::toast_error(&e);
                }
                return;
            }
        };
        if here {
            b.set_restore_status(status(false, ""));
            overlay::close_modal(ui);
        }
        overlay::toast(&restore_toast(&done), None);
    });
}

/// The toast after a restore: what was added, or where the vault's previous content went.
fn restore_toast(done: &RestoreDone) -> String {
    if done.replaced {
        return match &done.previous {
            Some(file) => format!("Vault replaced · previous content kept as {}", file_name_of(file)),
            None => "The vault already held exactly this backup · nothing was changed".to_owned(),
        };
    }
    let copies = if done.copies == 1 { "1 copy".to_owned() } else { format!("{} copies", done.copies) };
    format!("Added {} new items and {copies} · {} were already here", done.added, done.already)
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

// ---------------------------------------------------------------------------------------------
// Seams

/// Runs `job` on a worker thread and `done` with its result on the event loop. A job that could not even start
/// (no runtime, the vault gone) reaches `done` as an error too, so a dialog never stays busy.
pub(crate) fn run_off_loop<R: Send + 'static>(
    ui: &App,
    job: impl FnOnce() -> Result<R, String> + Send + 'static,
    done: impl FnOnce(&App, Result<R, String>) + 'static,
) {
    let done = Rc::new(RefCell::new(Some(done)));
    let weak = ui.as_weak();
    let report = move |result: Result<R, String>| {
        let Some(done) = done.borrow_mut().take() else { return };
        if let Some(ui) = weak.upgrade() {
            done(&ui, result);
        }
    };
    let work = async move { tokio::task::spawn_blocking(job).await.unwrap_or_else(|e| Err(format!("The work stopped unexpectedly: {e}"))) };
    // The runtime takes its copy whether or not it starts the job; the other one reports a failure to start.
    let on_done = report.clone();
    if let Err(e) = vault_ui::run_async(work, on_done) {
        report(Err(e));
    }
}

// ---------------------------------------------------------------------------------------------
// Export

/// Where an export reads the vault from.
pub(crate) enum ExportSource {
    /// The open vault: read through a handle of its own, so the UI thread's stays free.
    Open { store: Store, key: Zeroizing<[u8; KEY_LEN]> },
    /// A locked vault's database file: read from a private copy, so the vault stays locked and untouched.
    File(PathBuf),
}

fn core_includes(i: Includes) -> backup::Includes {
    backup::Includes { groups: i.groups, hosts: i.hosts, keys: i.keys, known_hosts: i.known_hosts, forwards: i.forwards, appearance: i.appearance }
}

/// `payload` without the kinds `i` leaves out.
fn restrict(mut payload: Payload, i: Includes) -> Payload {
    if !i.groups {
        payload.groups.clear();
    }
    if !i.hosts {
        payload.hosts.clear();
    }
    if !i.keys {
        payload.keys.clear();
    }
    if !i.known_hosts {
        payload.known_hosts.clear();
    }
    if !i.forwards {
        payload.forwards.clear();
    }
    if !i.appearance {
        payload.appearance = None;
    }
    payload
}

/// Reads the vault, encrypts the chosen kinds of items and saves them as a new file in `dir`. With a `master`
/// password the vault is opened with it first, so a wrong one stops the export before any file exists; it is also
/// the backup password when none is given. Runs Argon2: call off the UI thread.
fn export_to(dir: &Path, source: ExportSource, include: Includes, password: Option<&str>, master: Option<&str>, now_ms: i64) -> Result<ExportDone, String> {
    let (payload, skipped) = match source {
        ExportSource::Open { store, key } => {
            let vault = match master {
                Some(master) => account::open_to_read(store, master, vault_ui::device_secrets().as_ref()).map_err(|e| match e {
                    VaultError::WrongPassword => "Wrong master password.".to_owned(),
                    other => backup_error_text(&BackupError::Vault(other), false),
                })?,
                None => Vault::unlock_with_key(store, &key).map_err(|e| backup_error_text(&BackupError::Vault(e), false))?,
            };
            backup::collect(&vault, core_includes(include))
        }
        ExportSource::File(path) => {
            let master = master.ok_or("Enter the master password of the current vault.")?;
            let (all, skipped) = open_vault_file(&path, master, vault_ui::device_secrets().as_ref()).map_err(|e| match e {
                BackupError::WrongPassword => "Wrong master password.".to_owned(),
                other => backup_error_text(&other, true),
            })?;
            (restrict(all, include), skipped)
        }
    };
    let password = password.or(master).ok_or("Choose a backup password.")?;
    let bytes = backup::write(&payload, password, now_ms).map_err(|e| backup_error_text(&e, false))?;
    let items = payload.len();
    drop(payload);
    let file = save_unique(dir, &export_stem(now_ms), |f| f.write_all(&bytes)).map_err(|e| io_error_text(&e, "save the backup"))?;
    Ok(ExportDone { file, items, skipped })
}

/// Writes an encrypted backup of the vault into Downloads.
pub(crate) fn export_backup(ui: &App, req: ExportRequest, done: impl FnOnce(&App, Result<ExportDone, String>) + 'static) {
    let source = match vault_ui::open_handle() {
        Some((store, key)) => ExportSource::Open { store, key },
        None => match data_dir() {
            Some(dir) => ExportSource::File(store::db_path(&dir)),
            None => return done(ui, Err("No home directory: the vault cannot be found.".to_owned())),
        },
    };
    // The native dialog runs its own loop: nothing is borrowed while it is open.
    let Some(dir) = downloads_dir().or_else(choose_folder) else {
        return done(ui, Err("No folder to save into. Choose one to export the backup.".to_owned()));
    };
    let ExportRequest { include, password, locked_master } = req;
    let job = move || {
        export_to(&dir, source, include, password.as_ref().map(|p| p.as_str()), locked_master.as_ref().map(|m| m.as_str()), now_ms())
    };
    run_off_loop(ui, job, done);
}

/// The toast after an export: where it went, and how many items this version could not put in the file.
fn export_toast(done: &ExportDone) -> String {
    let name = file_name_of(&done.file);
    let folder = done.file.parent().and_then(Path::file_name).map_or_else(|| "your computer".to_owned(), |f| f.to_string_lossy().into_owned());
    let skipped = match done.skipped {
        0 => String::new(),
        1 => " · 1 item could not be exported: it needs a newer version".to_owned(),
        n => format!(" · {n} items could not be exported: they need a newer version"),
    };
    format!("Saved {name} to {folder}{skipped}")
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The user's Downloads folder, `None` when this system has none.
fn downloads_dir() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join("Downloads")).filter(|p| p.is_dir())
}

/// Asks where to save the backup when there is no Downloads folder.
fn choose_folder() -> Option<PathBuf> {
    rfd::FileDialog::new().set_title("Choose where to save the backup").pick_folder()
}

/// `altor-backup-2026-12-10`: the name of a backup made at `now_ms`, without extension.
fn export_stem(now_ms: i64) -> String {
    let (year, month, day) = files::civil(now_ms.div_euclid(86_400_000));
    format!("altor-backup-{year:04}-{month:02}-{day:02}")
}

/// Most files with the same date a folder holds before the next export is refused.
const MAX_SAME_DAY: u32 = 1000;

/// Saves a new file `<stem>.altorbackup` in `dir`, or `<stem> (2).altorbackup` and on while the name is taken: a file
/// that is already there is never replaced. `write` fills a temporary file, which is synced and only then given its
/// final name, so the final name never holds half a backup; a failure leaves nothing behind.
fn save_unique(dir: &Path, stem: &str, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<PathBuf> {
    // Its own name for every call: two exports at once, in this app or in two copies of it, never share a file.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let temp = dir.join(format!("{stem}.{}.{}.part", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let written = OpenOptions::new().write(true).create(true).truncate(true).open(&temp).and_then(|mut f| {
        write(&mut f)?;
        f.sync_all()
    });
    let placed = written.and_then(|()| place_unique(dir, stem, &temp));
    if placed.is_err() {
        // Best effort: the error being returned is the one that matters.
        let _ = fs::remove_file(&temp);
    }
    placed
}

fn place_unique(dir: &Path, stem: &str, temp: &Path) -> io::Result<PathBuf> {
    for n in 1..=MAX_SAME_DAY {
        let target = if n == 1 { dir.join(format!("{stem}.altorbackup")) } else { dir.join(format!("{stem} ({n}).altorbackup")) };
        // Creating the name claims it: two exports at once cannot both get it.
        match OpenOptions::new().write(true).create_new(true).open(&target) {
            Ok(claimed) => {
                drop(claimed);
                return fs::rename(temp, &target).map(|()| target.clone()).inspect_err(|_| {
                    let _ = fs::remove_file(&target);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "there are too many backups from today in this folder"))
}

/// What a failed read or write says, in plain words.
fn io_error_text(e: &io::Error, what: &str) -> String {
    match e.kind() {
        io::ErrorKind::StorageFull => "There is not enough free space on the disk.".to_owned(),
        io::ErrorKind::PermissionDenied => format!("Altor Shell is not allowed to {what} there."),
        io::ErrorKind::NotFound => format!("Could not {what}: the file or folder is gone."),
        _ => format!("Could not {what}: {e}"),
    }
}

/// What a backup error says to the user; `vault_file`: the file read was a vault, not an `.altorbackup`.
fn backup_error_text(e: &BackupError, vault_file: bool) -> String {
    match e {
        BackupError::WrongPassword if vault_file => "That password doesn't open this vault file.".to_owned(),
        BackupError::Io(e) => io_error_text(e, "read the file"),
        BackupError::Busy => "The vault file is in use by another copy of Altor Shell or another program. Wait a moment, then try again.".to_owned(),
        BackupError::Vault(VaultError::SecretKeyRequired) => {
            "This vault file also needs its Secret Key, which isn't on this device.".to_owned()
        }
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Last export, kept on this device only (the vault's local `meta`, which sync never carries)

const META_LAST_EXPORT: &str = "last_export";

fn save_last_export(store: &Store, last: &LastExport) -> Result<(), String> {
    let value = format!("{}\n{}\n{}", secs_of(last.at), last.items, last.file.display());
    store.set_meta(META_LAST_EXPORT, &value).map_err(|e| e.to_string())
}

fn load_last_export(store: &Store) -> Option<LastExport> {
    let value = store.meta(META_LAST_EXPORT).ok().flatten()?;
    let mut parts = value.splitn(3, '\n');
    let at = parts.next()?.parse::<u64>().ok()?;
    let items = parts.next()?.parse().ok()?;
    let file = PathBuf::from(parts.next()?);
    Some(LastExport { file, items, at: UNIX_EPOCH + Duration::from_secs(at) })
}

// ---------------------------------------------------------------------------------------------
// Restore

/// A backup file read and decrypted.
struct Opened {
    payload: Payload,
    /// Items of an old vault file this version cannot read, so they are not in `payload`.
    skipped: usize,
    /// When it was exported (Unix milliseconds), its item count and size; `None` for a vault file.
    exported: Option<(i64, usize, u64)>,
}

/// Reads a vault file with its master password; one of an account also with its Secret Key, when `secrets` has it.
fn open_vault_file(path: &Path, password: &str, secrets: &dyn DeviceSecrets) -> Result<(Payload, usize), BackupError> {
    backup::open_vault_file_with(path, password, |store| account::stored_key(store, secrets).key)
}

/// Reads a backup file, or an old vault file with its master password. Runs Argon2: call off the UI thread.
fn read_backup(path: &Path, is_vault: bool, password: &str) -> Result<Opened, BackupError> {
    if is_vault {
        let (payload, skipped) = open_vault_file(path, password, vault_ui::device_secrets().as_ref())?;
        return Ok(Opened { payload, skipped, exported: None });
    }
    // Refused before it is read into memory.
    let size = fs::metadata(path)?.len();
    if size > backup::MAX_FILE_BYTES as u64 {
        return Err(BackupError::TooLarge);
    }
    let bytes = fs::read(path)?;
    let header = backup::read_header(&bytes)?;
    let payload = backup::open(&bytes, password)?;
    Ok(Opened { payload, skipped: 0, exported: Some((header.created_at, header.items, size)) })
}

/// What Review shows: one row per kind, in the order the dialog expects.
fn kind_rows(rows: &Rows) -> Vec<KindRow> {
    let row = |kind: &str, c: backup::Counts| KindRow { kind: kind.to_owned(), in_file: c.in_file, new: c.new, already: c.already, copies: c.copies };
    vec![
        row("Hosts", rows.hosts),
        row("SSH keys", rows.keys),
        row("Known hosts", rows.known_hosts),
        row("Port forwards", rows.forwards),
        row("Groups", rows.groups),
    ]
}

/// What the Review step shows of a merge: the rows, the notes under them, and the plan's counts to compare with later.
struct Reviewed {
    rows: Vec<KindRow>,
    notes: Vec<String>,
    seen: Rows,
}

/// Short lines for what a merge does on its own account: known hosts it leaves out and forwards it adds switched off.
fn review_notes(skipped: usize, auto_start_off: usize) -> Vec<String> {
    let mut notes = Vec::new();
    match skipped {
        0 => {}
        1 => notes.push("1 known host is left out: it could conflict with one you already trust.".to_owned()),
        n => notes.push(format!("{n} known hosts are left out: they could conflict with ones you already trust.")),
    }
    match auto_start_off {
        0 => {}
        1 => notes.push("1 port forward is added with auto-start off: another forward already starts on that port.".to_owned()),
        n => notes.push(format!("{n} port forwards are added with auto-start off: other forwards already start on those ports.")),
    }
    notes
}

fn review_of(plan: &backup::Plan) -> Reviewed {
    let r = &plan.rows;
    let skipped = [r.groups, r.hosts, r.keys, r.known_hosts, r.forwards].iter().map(|c| c.skipped).sum();
    Reviewed { rows: kind_rows(r), notes: review_notes(skipped, plan.auto_start_off), seen: *r }
}

/// The Review of `payload` merged into `vault`, as it is now.
fn review_merge(vault: &altor_shell_core::vault::UnlockedVault, payload: &Payload) -> Reviewed {
    review_of(&backup::plan(vault, payload, Mode::Merge))
}

enum Merged {
    Done(backup::Done),
    /// What the merge would add is not what `seen` says: nothing was written.
    Changed(Reviewed),
}

/// Plans a merge against the vault as it is now and carries it out, unless that is not what the user saw in the
/// review (`seen`). When the vault changes under the write (`Stale`), the plan is made once more; a merge is only
/// carried out when its new plan still matches the review.
fn merge_into(vault: &mut altor_shell_core::vault::UnlockedVault, payload: &Payload, seen: &Rows) -> Result<Merged, BackupError> {
    let mut replanned = false;
    loop {
        let plan = backup::plan(vault, payload, Mode::Merge);
        if plan.rows != *seen {
            return Ok(Merged::Changed(review_of(&plan)));
        }
        match backup::apply(vault, plan) {
            Err(BackupError::Stale) if !replanned => replanned = true,
            applied => return applied.map(Merged::Done),
        }
    }
}

/// "Exported Dec 9 · 21 items · 14.2 KB", plus what this version could not read of an old vault.
fn backup_meta(opened: &Opened, kept: &str) -> String {
    let mut meta = match opened.exported {
        Some((at_ms, items, size)) => {
            let at = u64::try_from(at_ms / 1000).unwrap_or(0);
            format!("Exported {} · {items} items · {}", files::format_modified(at, now_secs(), 0), files::format_size(size))
        }
        None => kept.to_owned(),
    };
    if opened.skipped > 0 {
        let skipped = format!("{} items need a newer version and are left out", opened.skipped);
        meta = if meta.is_empty() { skipped } else { format!("{meta} · {skipped}") };
    }
    meta
}

/// Opens a backup (or an old vault file) with its password and compares it with the open vault.
pub(crate) fn open_backup(ui: &App, file: PathBuf, password: Zeroizing<String>, done: impl FnOnce(&App, Result<BackupPreview, String>) + 'static) {
    let mut info = STATE.with(|s| s.borrow().file.clone()).filter(|f| f.path == file).unwrap_or_else(|| file_info(&file));
    let is_vault = info.is_vault;
    let handle = vault_ui::open_handle();
    let session = session();
    let job = move || {
        let opened = read_backup(&file, is_vault, &password).map_err(|e| backup_error_text(&e, is_vault))?;
        // Compared on a handle of the vault's own, so the UI thread stays free (the plan can take long with many known
        // hosts). Unlocking reads the database as it is now, with everything sync has pulled.
        let (store, key) = handle.ok_or("The vault is locked.")?;
        let vault = Vault::unlock_with_key(store, &key).map_err(|e| backup_error_text(&BackupError::Vault(e), false))?;
        let reviewed = review_merge(&vault, &opened.payload);
        Ok((opened, reviewed))
    };
    run_off_loop(ui, job, move |ui, result| match result {
        Ok((opened, reviewed)) => {
            info.meta = backup_meta(&opened, &info.meta);
            let Reviewed { rows, notes, seen } = reviewed;
            // Dropped when the dialog closed or the vault locked while it was being opened.
            if let Some(id) = hold_opened(session, opened.payload, seen) {
                done(ui, Ok(BackupPreview { id, file: info, rows, notes }));
            }
        }
        Err(e) => {
            if self::session() == session {
                done(ui, Err(e));
            }
        }
    });
}

/// What a restore did on its handle.
enum Restored {
    /// Done, with the ids of the items written, for the open vault to re-read.
    Done(RestoreDone, Vec<String>),
    /// A merge that was not carried out: the vault is no longer what the review showed.
    Changed(Reviewed),
}

/// Works on a handle of its own: the plan is made now, against the vault as it is, then carried out. `seen` is what the
/// review showed a merge would do.
fn restore_into(
    store: Store,
    key: &[u8; KEY_LEN],
    payload: Payload,
    seen: Rows,
    mode: RestoreMode,
    previous: &Path,
    listener: Option<ChangeListener>,
) -> Result<Restored, String> {
    let mut vault = Vault::unlock_with_key(store.clone(), key).map_err(|e| backup_error_text(&BackupError::Vault(e), false))?;
    // The sync engine hears of the change as of any other edit.
    vault.set_change_listener(listener);
    let (done, kept) = match mode {
        RestoreMode::Merge => match merge_into(&mut vault, &payload, &seen).map_err(|e| backup_error_text(&e, false))? {
            Merged::Done(done) => (done, None),
            Merged::Changed(reviewed) => return Ok(Restored::Changed(reviewed)),
        },
        RestoreMode::Replace => {
            let replaced = backup::replace_all(&mut vault, payload, previous).map_err(|e| backup_error_text(&e, false))?;
            (replaced.done, replaced.previous)
        }
    };
    let written = store.dirty_rows().map_err(|e| e.to_string())?.into_iter().map(|r| r.id).collect();
    let replaced = mode == RestoreMode::Replace;
    Ok(Restored::Done(RestoreDone { added: done.added, copies: done.copies, already: done.already, replaced, previous: kept }, written))
}

/// The items and review of the opened backup `id`, copied for one restore attempt: the held ones stay, so a restore that
/// fails can be tried again without typing the backup password.
fn held_for_apply(id: u64) -> Option<(Payload, Rows)> {
    STATE.with(|s| s.borrow().held.as_ref().filter(|h| h.id == id).map(|h| (h.payload.clone(), h.seen)))
}

/// What a finished attempt does to the held backup: a restore that is done lets it go, one that found the vault changed
/// keeps it with the new review, and a failure leaves it as it is.
fn settle_held(id: u64, result: &Result<Restored, String>) {
    match result {
        // Without raising the session: the dialog that asked for it is still on screen to be closed.
        Ok(Restored::Done(..)) => STATE.with(|s| {
            let mut s = s.borrow_mut();
            // Another backup may have been opened while this one was restored.
            if s.held.as_ref().is_some_and(|h| h.id == id) {
                s.held = None;
                s.preview_id = None;
            }
        }),
        Ok(Restored::Changed(reviewed)) => STATE.with(|s| {
            if let Some(held) = s.borrow_mut().held.as_mut().filter(|h| h.id == id) {
                held.seen = reviewed.seen;
            }
        }),
        Err(_) => {}
    }
}

/// Restores the opened backup `preview_id` into the vault: adds what is missing, or replaces the whole vault.
pub(crate) fn apply_restore(ui: &App, preview_id: u64, mode: RestoreMode, done: impl FnOnce(&App, Result<Applied, String>) + 'static) {
    let Some((store, key)) = vault_ui::open_handle() else { return done(ui, Err("The vault is locked.".to_owned())) };
    let Some((payload, seen)) = held_for_apply(preview_id) else {
        return done(ui, Err("This backup is no longer open. Go back and enter its password again.".to_owned()));
    };
    let Some(db) = data_dir().map(|dir| store::db_path(&dir)) else {
        return done(ui, Err("No home directory: the vault cannot be found.".to_owned()));
    };
    let previous = sync::backup_path(&db);
    let listener = vault_ui::change_notifier();
    let job = move || restore_into(store, &key, payload, seen, mode, &previous, listener);
    run_off_loop(ui, job, move |ui, result| {
        settle_held(preview_id, &result);
        done(ui, result.map(|restored| match restored {
            Restored::Done(restored, written) => {
                if let Err(e) = vault_ui::reload_items(ui, &written) {
                    overlay::toast_error(&format!("The restore is done, but the lists could not be refreshed: {e}"));
                }
                Applied::Done(restored)
            }
            Restored::Changed(Reviewed { rows, notes, .. }) => Applied::Refreshed { rows, notes },
        }))
    });
}

// ---------------------------------------------------------------------------------------------
// Restore into a new vault (the lock screen)

/// Settles a replace of the vault at `db` that was cut short (the app was closed or killed in the middle of one), so
/// that the previous content is at `altor.db.bak` again. Does nothing when there is nothing to settle.
/// `BackupError::Busy`: another copy of the app is in the middle of a replace.
fn settle_pending_replace(store: &Store, db: &Path) -> Result<(), BackupError> {
    backup::finish_replace(store, &sync::backup_path(db))
}

/// Whether a database error says the file is not a readable database at all.
fn unreadable_database(error: &str) -> bool {
    let error = error.to_lowercase();
    error.contains("not a database") || error.contains("malformed")
}

/// What a swap of the vault file at `db` needs first: its folder (a new machine has none yet), and an unfinished
/// replace settled. The reason in plain words when it cannot be done.
pub(crate) fn prepare_vault_swap(db: &Path) -> Result<(), String> {
    if let Some(dir) = db.parent() {
        fs::create_dir_all(dir).map_err(|e| io_error_text(&e, "create the vault folder"))?;
    }
    settle_before_swap(db)
}

/// Settles a replace cut short on the vault at `db` before the file is swapped out, with the plain reason when that
/// cannot be done. A file that is no database at all has nothing to settle: it is only renamed, so it is let through.
/// Busy (another copy of the app is replacing), locked or any other failure refuses. The handle is closed on return.
pub(crate) fn settle_before_swap(db: &Path) -> Result<(), String> {
    if !db.exists() {
        return Ok(());
    }
    let store = match Store::open(db) {
        Ok(store) => store,
        Err(e) if unreadable_database(&e.to_string()) => return Ok(()),
        Err(e) => return Err(format!("Could not open this device's vault: {e}")),
    };
    match settle_pending_replace(&store, db) {
        Err(e) if unreadable_database(&e.to_string()) => Ok(()),
        Err(e) => Err(backup_error_text(&e, false)),
        Ok(()) => Ok(()),
    }
}

/// How often, and how many times, a replace that another copy of the app is making is looked at again.
const SETTLE_RETRY: Duration = Duration::from_secs(5);
const SETTLE_TRIES: u32 = 12;

thread_local! {
    static SETTLE_TIMER: Timer = Timer::default();
}

/// Called when the app starts, with the database just opened and before anything reads, moves or replaces it or its
/// `.bak`. Never holds the start up: a replace that cannot be settled yet (another copy of the app is making it) is
/// tried again every few seconds.
pub(crate) fn settle_at_start(store: &Store, db: &Path) {
    if settle_pending_replace(store, db).is_err() {
        retry_settle(db.to_owned());
    }
}

fn retry_settle(db: PathBuf) {
    let tries = Cell::new(0);
    SETTLE_TIMER.with(|timer| {
        timer.start(TimerMode::Repeated, SETTLE_RETRY, move || {
            tries.set(tries.get() + 1);
            let settled = vault_ui::store().map(|store| settle_pending_replace(&store, &db));
            let finished = match settled {
                Some(Ok(())) => true,
                Some(Err(e)) if tries.get() >= SETTLE_TRIES => {
                    overlay::toast_error(&format!("Could not finish an earlier restore: {}", backup_error_text(&e, false)));
                    true
                }
                Some(Err(_)) | None => tries.get() >= SETTLE_TRIES,
            };
            if finished {
                SETTLE_TIMER.with(Timer::stop);
            }
        });
    });
}

/// Builds a new vault with `password` next to `db`, fills it with `payload` and returns how many items it holds.
fn build_restored(temp: &Path, payload: &Payload, password: &str) -> Result<usize, String> {
    let store = Store::open(temp).map_err(|e| format!("Could not create the new vault: {e}"))?;
    let mut vault = Vault::create(store, password, KdfParams::default()).map_err(|e| format!("Could not create the new vault: {e}"))?;
    let plan = backup::plan(&vault, payload, Mode::Merge);
    let done = backup::apply(&mut vault, plan).map_err(|e| backup_error_text(&e, false))?;
    Ok(done.added + done.copies)
}

/// Restores `file` into a new vault at `db`: its password is checked first, the vault is built beside `db` and only
/// a complete one replaces it. The vault that was at `db` is kept as `altor.db.bak`; one kept before moves on to
/// `altor.db.bak.<n>`. Any failure leaves `db` as it was. The new vault's password is `master`, or the backup password
/// when there is none. Every handle on `db` must be closed. Returns the number of items restored. Runs Argon2: call off
/// the UI thread.
pub(crate) fn restore_into_db(db: &Path, file: &Path, backup_password: &str, master: Option<&str>) -> Result<usize, String> {
    let is_vault = file_info(file).is_vault;
    let opened = read_backup(file, is_vault, backup_password).map_err(|e| backup_error_text(&e, is_vault))?;
    prepare_vault_swap(db)?;
    let temp = sync::bootstrap_path(db);
    sync::remove_stale_bootstrap(db);
    let built = build_restored(&temp, &opened.payload, master.unwrap_or(backup_password));
    drop(opened);
    let items = match built {
        Ok(items) => items,
        Err(e) => {
            sync::remove_stale_bootstrap(db);
            return Err(e);
        }
    };
    if let Err(e) = sync::swap_in(&temp, db) {
        sync::remove_stale_bootstrap(db);
        return Err(format!("Could not replace the vault file: {e}. This device's vault is unchanged."));
    }
    Ok(items)
}

/// The directory the vault database lives in: beside the settings file.
fn data_dir() -> Option<PathBuf> {
    settings::default_path()?.parent().map(Path::to_path_buf)
}

/// Old vault files kept on this device: the copy a replace leaves beside the vault database (`altor.db.bak`), the
/// earlier ones it moved on (`altor.db.bak.<n>`) and a copy set aside because the `.bak` was read-only.
pub(crate) fn old_vaults() -> Vec<OldVaultInfo> {
    data_dir().map(|dir| old_vaults_in(&dir)).unwrap_or_default()
}

/// Where an old vault file sorts: the `.bak` first, then the numbered ones in order, then the set-aside ones. `None` for
/// a name that is not one, such as a copy a replace is still settling or a file SQLite keeps beside a database.
fn old_vault_rank(name: &str, bak: &str) -> Option<(u8, u64)> {
    if name == bak {
        return Some((0, 0));
    }
    let rest = name.strip_prefix(bak)?.strip_prefix('.')?;
    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
        return rest.parse().ok().map(|n| (1, n));
    }
    let id = rest.strip_prefix("read-only-")?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')).then_some((2, 0))
}

/// The old vault files in `dir`: only the names a replace writes there, never any other file.
fn old_vaults_in(dir: &Path) -> Vec<OldVaultInfo> {
    let bak = file_name_of(&sync::backup_path(&store::db_path(dir)));
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut found: Vec<((u8, u64), String, OldVaultInfo)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rank) = old_vault_rank(&name, &bak) else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            let replaced_at = meta.modified().unwrap_or(UNIX_EPOCH);
            found.push((rank, name.clone(), OldVaultInfo { name, path: entry.path(), replaced_at, size: meta.len() }));
        }
    }
    found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    found.into_iter().map(|(_, _, v)| v).collect()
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

/// The last export made from this device; it survives a restart.
pub(crate) fn last_export() -> Option<LastExport> {
    vault_ui::store().and_then(|store| load_last_export(&store))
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
    fn every_earlier_copy_a_replace_kept_is_listed_as_an_old_vault() {
        let dir = TempDir::new("numbered");
        for name in [
            "altor.db.bak",
            "altor.db.bak.10",
            "altor.db.bak.2",
            "altor.db.bak.read-only-3f2a-91",
            // Not vaults to restore from: sidecar files, a copy a replace is still settling, other names.
            "altor.db.bak.2-wal",
            "altor.db.bak.read-only-3f2a-91-wal",
            "altor.db.bak.3f2a9c1e-7b1d-4c55-9d0e-1a2b3c4d5e6f",
            "altor.db.bak.old",
            "altor.db.bak.",
            "altor.db.2",
        ] {
            dir.touch(name);
        }
        let names: Vec<String> = old_vaults_in(&dir.0).into_iter().map(|v| v.name).collect();
        assert_eq!(names, ["altor.db.bak", "altor.db.bak.2", "altor.db.bak.10", "altor.db.bak.read-only-3f2a-91"]);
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

    // -----------------------------------------------------------------------------------------
    // Vaults on disk

    use altor_shell_core::vault::{AuthMethod, Host, Item, ItemData};

    const MASTER: &str = "old master password";
    const FILE_PW: &str = "backup password 1";
    const NOW: i64 = 1_797_000_000_000;

    impl TempDir {
        /// File names in the directory, sorted.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        }
    }

    fn all() -> Includes {
        Includes { hosts: true, keys: true, known_hosts: true, forwards: true, groups: true, appearance: true }
    }

    fn host(id: &str, label: &str) -> Item {
        let data = Host {
            label: label.into(),
            address: format!("{id}.example.com"),
            port: 22,
            user: "deploy".into(),
            group_id: None,
            auth: AuthMethod::Password,
            key_id: None,
            password: Zeroizing::new("saved password".into()),
            icon: "server".into(),
            os: String::new(),
        };
        Item { id: id.into(), data: ItemData::Host(data) }
    }

    fn host_labels(vault: &altor_shell_core::vault::UnlockedVault) -> Vec<String> {
        let mut labels: Vec<String> = vault.items().filter_map(|i| if let ItemData::Host(h) = &i.data { Some(h.label.clone()) } else { None }).collect();
        labels.sort();
        labels
    }

    /// A vault database in `dir` holding hosts `(id, label)`; every handle on it is closed on return.
    fn make_vault(dir: &TempDir, password: &str, hosts: &[(&str, &str)]) -> PathBuf {
        let db = store::db_path(&dir.0);
        let params = KdfParams { m: 64, t: 1, p: 1, ..KdfParams::default() };
        let mut vault = Vault::create(Store::open(&db).unwrap(), password, params).unwrap();
        for (id, label) in hosts {
            vault.put(host(id, label)).unwrap();
        }
        db
    }

    fn open_vault(db: &Path, password: &str) -> altor_shell_core::vault::UnlockedVault {
        Vault::unlock(Store::open(db).unwrap(), password).unwrap()
    }

    /// A backup file of a vault holding `hosts`, encrypted with `FILE_PW`.
    fn backup_file(dir: &TempDir, hosts: &[(&str, &str)]) -> PathBuf {
        let source = TempDir::new("source");
        let db = make_vault(&source, "unrelated password", hosts);
        let (payload, _) = backup::collect(&open_vault(&db, "unrelated password"), core_includes(all()));
        let path = dir.0.join("restore-me.altorbackup");
        fs::write(&path, backup::write(&payload, FILE_PW, NOW).unwrap()).unwrap();
        path
    }

    fn open_export(path: &Path, password: &str) -> Payload {
        backup::open(&fs::read(path).unwrap(), password).unwrap()
    }

    #[test]
    fn exporting_with_the_master_password_refuses_a_wrong_one_and_otherwise_encrypts_with_the_real_one() {
        let vault_dir = TempDir::new("master");
        let out = TempDir::new("master-out");
        let db = make_vault(&vault_dir, MASTER, &[("a", "web")]);
        let store = Store::open(&db).unwrap();
        let key = Vault::unlock(store.clone(), MASTER).unwrap().export_key();
        let source = || ExportSource::Open { store: store.clone(), key: key.clone() };

        assert!(export_to(&out.0, source(), all(), None, Some("not the master password"), NOW).is_err());
        assert!(out.names().is_empty(), "a refused export writes no file");

        let done = export_to(&out.0, source(), all(), None, Some(MASTER), NOW).unwrap();
        assert_eq!(done.items, 1);
        assert_eq!(open_export(&done.file, MASTER).hosts.len(), 1, "the file opens with the master password");
    }

    #[test]
    fn exporting_with_a_backup_password_does_not_need_the_master_password() {
        let vault_dir = TempDir::new("own-password");
        let out = TempDir::new("own-password-out");
        let db = make_vault(&vault_dir, MASTER, &[("a", "web")]);
        let store = Store::open(&db).unwrap();
        let key = Vault::unlock(store.clone(), MASTER).unwrap().export_key();

        let done = export_to(&out.0, ExportSource::Open { store, key }, all(), Some(FILE_PW), None, NOW).unwrap();
        assert_eq!(open_export(&done.file, FILE_PW).hosts.len(), 1);
        assert!(backup::open(&fs::read(&done.file).unwrap(), MASTER).is_err(), "the master password does not open it");
    }

    #[test]
    fn an_export_never_overwrites_an_earlier_one_made_the_same_day() {
        let vault_dir = TempDir::new("same-day");
        let out = TempDir::new("same-day-out");
        let db = make_vault(&vault_dir, MASTER, &[("a", "web")]);
        let export = || export_to(&out.0, ExportSource::File(db.clone()), all(), Some(FILE_PW), Some(MASTER), NOW).unwrap();

        let first = export();
        let first_bytes = fs::read(&first.file).unwrap();
        let second = export();

        assert_ne!(first.file, second.file);
        assert_eq!(fs::read(&first.file).unwrap(), first_bytes, "the earlier file is untouched");
        assert!(file_name_of(&second.file).contains("(2)"));
        assert_eq!(out.names().len(), 2);
    }

    #[test]
    fn a_failed_export_leaves_no_file_with_the_final_name() {
        let out = TempDir::new("failed");
        let stem = export_stem(NOW);
        let result = save_unique(&out.0, &stem, |f| {
            f.write_all(b"half of a backup")?;
            Err(io::Error::other("the disk went away"))
        });
        assert!(result.is_err());
        assert!(out.names().is_empty(), "no final file and no leftover: {:?}", out.names());

        // An earlier export of the day survives a later failure.
        let earlier = out.0.join(format!("{stem}.altorbackup"));
        fs::write(&earlier, b"earlier backup").unwrap();
        assert!(save_unique(&out.0, &stem, |_| Err(io::Error::other("no space"))).is_err());
        assert_eq!(fs::read(&earlier).unwrap(), b"earlier backup");
        assert_eq!(out.names().len(), 1);
    }

    #[test]
    fn exporting_from_the_lock_screen_leaves_the_vault_locked_and_untouched() {
        let vault_dir = TempDir::new("locked");
        let out = TempDir::new("locked-out");
        let db = make_vault(&vault_dir, MASTER, &[("a", "web"), ("b", "db")]);
        let (bytes_before, names_before) = (fs::read(&db).unwrap(), vault_dir.names());

        assert!(export_to(&out.0, ExportSource::File(db.clone()), all(), Some(FILE_PW), Some("wrong master"), NOW).is_err());
        assert!(out.names().is_empty());
        let only_hosts = Includes { hosts: true, ..Includes::default() };
        let done = export_to(&out.0, ExportSource::File(db.clone()), only_hosts, Some(FILE_PW), Some(MASTER), NOW).unwrap();

        assert_eq!(done.items, 2);
        let payload = open_export(&done.file, FILE_PW);
        assert_eq!((payload.hosts.len(), payload.keys.len(), payload.appearance.is_none()), (2, 0, true), "only what was ticked");
        assert_eq!(fs::read(&db).unwrap(), bytes_before, "the vault file is not written to");
        assert_eq!(vault_dir.names(), names_before, "nothing is left beside it");
    }

    #[test]
    fn restoring_into_a_new_vault_with_a_wrong_password_leaves_this_device_vault_untouched() {
        let device = TempDir::new("device-wrong");
        let db = make_vault(&device, MASTER, &[("old", "old-host")]);
        let file = backup_file(&device, &[("a", "web")]);

        let err = restore_into_db(&db, &file, "not the backup password", Some("new master password")).unwrap_err();
        assert!(!err.is_empty());

        assert_eq!(host_labels(&open_vault(&db, MASTER)), ["old-host"]);
        assert!(!sync::backup_path(&db).exists(), "nothing was set aside");
        assert!(!sync::bootstrap_path(&db).exists(), "no half-built vault is left");
    }

    #[test]
    fn restoring_into_a_new_vault_opens_with_the_chosen_password_and_keeps_the_previous_vault() {
        let device = TempDir::new("device-ok");
        let db = make_vault(&device, MASTER, &[("old", "old-host")]);
        let file = backup_file(&device, &[("a", "web"), ("b", "db")]);

        assert_eq!(restore_into_db(&db, &file, FILE_PW, Some("new master password")).unwrap(), 2);

        assert_eq!(host_labels(&open_vault(&db, "new master password")), ["db", "web"]);
        assert!(Vault::unlock(Store::open(&db).unwrap(), MASTER).is_err(), "the old password no longer opens it");
        assert_eq!(host_labels(&open_vault(&sync::backup_path(&db), MASTER)), ["old-host"], "the previous vault is at altor.db.bak");
    }

    #[test]
    fn a_second_restore_from_the_lock_screen_keeps_the_first_earlier_vault_too() {
        let device = TempDir::new("device-twice");
        let db = make_vault(&device, MASTER, &[("old", "old-host")]);
        let file = backup_file(&device, &[("a", "web")]);

        restore_into_db(&db, &file, FILE_PW, Some("second master password")).unwrap();
        restore_into_db(&db, &file, FILE_PW, Some("third master password")).unwrap();

        let bak = sync::backup_path(&db);
        assert_eq!(host_labels(&open_vault(&db, "third master password")), ["web"]);
        assert_eq!(host_labels(&open_vault(&bak, "second master password")), ["web"], "the vault replaced last is at altor.db.bak");
        let first = PathBuf::from(format!("{}.1", bak.display()));
        assert_eq!(host_labels(&open_vault(&first, MASTER)), ["old-host"], "the first one is not lost");
        assert_eq!(old_vaults_in(&device.0).len(), 2, "both are offered as old vaults");
    }

    #[test]
    fn restoring_on_a_device_without_a_vault_can_use_the_backup_password_as_the_master_password() {
        let device = TempDir::new("device-first-run");
        let file = backup_file(&device, &[("a", "web")]);
        let db = store::db_path(&device.0);

        assert_eq!(restore_into_db(&db, &file, FILE_PW, None).unwrap(), 1);

        assert_eq!(host_labels(&open_vault(&db, FILE_PW)), ["web"]);
        assert!(!sync::backup_path(&db).exists(), "there was nothing to keep");
    }

    #[test]
    fn a_merge_made_through_another_handle_shows_in_the_open_vault_once_it_re_reads() {
        let device = TempDir::new("merge");
        let db = make_vault(&device, MASTER, &[("a", "web")]);
        let file = backup_file(&device, &[("b", "db")]);
        let payload = open_export(&file, FILE_PW);

        let store = Store::open(&db).unwrap();
        let mut open = Vault::unlock(store.clone(), MASTER).unwrap();
        let key = open.export_key();
        let seen = backup::plan(&open, &payload, Mode::Merge).rows;
        let (done, written) = restored(restore_into(store, &key, payload, seen, RestoreMode::Merge, &sync::backup_path(&db), None));

        assert_eq!((done.added, done.replaced), (1, false));
        assert_eq!(host_labels(&open), ["web"], "the open vault has not re-read yet");
        open.reload(&written).unwrap();
        assert_eq!(host_labels(&open), ["db", "web"], "nothing it had is lost");
    }

    #[test]
    fn a_replace_keeps_the_previous_content_as_the_old_vault_file() {
        let device = TempDir::new("replace");
        let db = make_vault(&device, MASTER, &[("a", "web"), ("c", "cache")]);
        let file = backup_file(&device, &[("b", "db")]);
        let payload = open_export(&file, FILE_PW);

        let store = Store::open(&db).unwrap();
        let mut open = Vault::unlock(store.clone(), MASTER).unwrap();
        let key = open.export_key();
        let bak = sync::backup_path(&db);
        let (done, written) = restored(restore_into(store, &key, payload, Rows::default(), RestoreMode::Replace, &bak, None));

        assert!(done.replaced);
        open.reload(&written).unwrap();
        assert_eq!(host_labels(&open), ["db"], "the vault is exactly the backup");
        assert_eq!(host_labels(&open_vault(&bak, MASTER)), ["cache", "web"], "what it held is kept");
    }

    /// A restore that was carried out; fails the test when it was held back or failed.
    fn restored(result: Result<Restored, String>) -> (RestoreDone, Vec<String>) {
        match result.unwrap() {
            Restored::Done(done, written) => (done, written),
            Restored::Changed(_) => panic!("the restore was held back"),
        }
    }

    #[test]
    fn a_merge_that_finds_the_vault_changed_since_the_review_shows_the_new_review_and_writes_nothing() {
        let device = TempDir::new("stale-changed");
        let db = make_vault(&device, MASTER, &[("a", "web")]);
        let payload = open_export(&backup_file(&device, &[("b", "db")]), FILE_PW);
        let mut open = open_vault(&db, MASTER);
        let seen = backup::plan(&open, &payload, Mode::Merge).rows;
        assert_eq!(seen.hosts.new, 1, "the review promised one new host");

        // Sync stores the same host before the restore is confirmed.
        open_vault(&db, MASTER).put(host("b", "db")).unwrap();
        let before = host_labels(&open_vault(&db, MASTER));

        match merge_into(&mut open, &payload, &seen).unwrap() {
            Merged::Changed(now) => assert_eq!((now.rows[0].new, now.rows[0].already), (0, 1), "the host is already here now"),
            Merged::Done(_) => panic!("written from a review that no longer holds"),
        }
        assert_eq!(host_labels(&open_vault(&db, MASTER)), before, "nothing was written");
    }

    #[test]
    fn a_merge_goes_ahead_when_the_vault_changed_in_a_way_that_leaves_the_review_true() {
        let device = TempDir::new("stale-same");
        let db = make_vault(&device, MASTER, &[("a", "web")]);
        let payload = open_export(&backup_file(&device, &[("b", "db")]), FILE_PW);
        let mut open = open_vault(&db, MASTER);
        let seen = backup::plan(&open, &payload, Mode::Merge).rows;

        open_vault(&db, MASTER).put(host("c", "cache")).unwrap();

        assert!(matches!(merge_into(&mut open, &payload, &seen), Ok(Merged::Done(done)) if done.added == 1));
        assert_eq!(host_labels(&open_vault(&db, MASTER)), ["cache", "db", "web"]);
    }

    #[test]
    fn a_restore_that_fails_can_be_tried_again_without_the_backup_password() {
        let device = TempDir::new("retry");
        let db = make_vault(&device, MASTER, &[("a", "web")]);
        let payload = open_export(&backup_file(&device, &[("b", "db")]), FILE_PW);
        STATE.with(|s| s.borrow_mut().held = Some(Held { id: 7, payload, seen: Rows::default() }));
        let store = Store::open(&db).unwrap();
        let key = Vault::unlock(store.clone(), MASTER).unwrap().export_key();
        let bak = sync::backup_path(&db);
        let attempt = || {
            let (payload, seen) = held_for_apply(7).expect("the opened backup is still held");
            let result = restore_into(store.clone(), &key, payload, seen, RestoreMode::Replace, &bak, None);
            settle_held(7, &result);
            result
        };

        // Another copy of the app is in the middle of a replace of this vault.
        let busy = File::options().write(true).create(true).truncate(false).open(format!("{}.lock", db.display())).unwrap();
        busy.try_lock().unwrap();
        assert!(attempt().is_err());
        drop(busy);

        assert!(matches!(attempt(), Ok(Restored::Done(..))), "the second attempt works with what was held");
        assert!(held_for_apply(7).is_none(), "the items are gone once restored");
    }

    #[test]
    fn a_restore_that_finishes_late_leaves_the_backup_opened_since() {
        let device = TempDir::new("late");
        let payload = open_export(&backup_file(&device, &[("b", "db")]), FILE_PW);
        STATE.with(|s| s.borrow_mut().held = Some(Held { id: 8, payload, seen: Rows::default() }));
        let done = RestoreDone { added: 1, copies: 0, already: 0, replaced: false, previous: None };
        settle_held(7, &Ok(Restored::Done(done, Vec::new())));
        assert!(held_for_apply(8).is_some(), "it can still be restored without typing its password again");
    }

    #[test]
    fn a_replace_cut_short_is_finished_when_the_app_starts() {
        let device = TempDir::new("pending");
        let before = TempDir::new("pending-before");
        let db = make_vault(&device, MASTER, &[("new", "after-replace")]);
        let before_db = make_vault(&before, "old master password", &[("old", "before-replace")]);
        // The state a killed replace leaves: the vault holds the new content, and the content it had before sits in a
        // file beside the .bak, noted as saved. The note's key and wording are core's.
        let id = "5b0f3c1e-1111-4222-8333-944455556666";
        let saved = PathBuf::from(format!("{}.{id}", sync::backup_path(&db).display()));
        fs::copy(&before_db, &saved).unwrap();
        let store = Store::open(&db).unwrap();
        store.set_meta("replace", &format!("replaced {id}")).unwrap();

        settle_pending_replace(&store, &db).unwrap();
        drop(store);

        assert!(!saved.exists());
        assert_eq!(host_labels(&open_vault(&sync::backup_path(&db), "old master password")), ["before-replace"]);
        assert_eq!(host_labels(&open_vault(&db, MASTER)), ["after-replace"], "the vault itself is as the replace left it");
    }

    #[test]
    fn what_a_merge_leaves_out_or_changes_on_its_own_is_said_under_the_review() {
        assert!(review_notes(0, 0).is_empty());
        assert_eq!(review_notes(2, 0).len(), 1);
        assert!(review_notes(2, 0)[0].starts_with("2 known hosts are left out"));
        assert!(review_notes(0, 1)[0].starts_with("1 port forward is added with auto-start off"));
        assert_eq!(review_notes(1, 3).len(), 2);
    }

    #[test]
    fn an_old_vault_file_of_an_account_opens_with_the_secret_key_kept_here_or_says_what_is_missing() {
        use crate::account::tests::{PW, account_vault, label};
        let (device, secrets) = (TempDir::new("account-bak"), crate::device_secrets::tests::MemDeviceSecrets::default());
        let file = device.0.join("altor.db.bak");
        let key = altor_shell_core::secret_key::SecretKey::generate().unwrap();
        drop(account_vault(&file, &key));

        let missing = open_vault_file(&file, PW, &secrets).err().unwrap();
        assert_eq!(backup_error_text(&missing, true), "This vault file also needs its Secret Key, which isn't on this device.");

        secrets.set_secret_key(&label(), &key).unwrap();
        assert_eq!(open_vault_file(&file, PW, &secrets).unwrap().0.hosts.len(), 1);
        assert!(matches!(open_vault_file(&file, "wrong", &secrets), Err(BackupError::WrongPassword)));
    }

    #[test]
    fn the_last_export_is_still_known_after_a_restart() {
        let device = TempDir::new("last-export");
        let db = store::db_path(&device.0);
        let last = LastExport {
            file: PathBuf::from("Downloads").join("altor-backup-2026-12-10.altorbackup"),
            items: 21,
            at: UNIX_EPOCH + Duration::from_secs(1_797_000_000),
        };
        save_last_export(&Store::open(&db).unwrap(), &last).unwrap();
        assert_eq!(load_last_export(&Store::open(&db).unwrap()), Some(last));
        assert_eq!(load_last_export(&Store::open(&store::db_path(&TempDir::new("never").0)).unwrap()), None);
    }

    #[test]
    fn a_lock_screen_restore_works_on_a_new_machine_where_the_data_folder_does_not_exist_yet() {
        let device = TempDir::new("first-run");
        let file = backup_file(&device, &[("a", "web")]);
        let db = store::db_path(&device.0.join("altor-shell"));

        assert_eq!(restore_into_db(&db, &file, FILE_PW, None), Ok(1));
        assert_eq!(host_labels(&open_vault(&db, FILE_PW)), ["web"]);
    }

    #[test]
    fn a_damaged_vault_file_does_not_stop_the_restore_that_is_needed_because_of_it() {
        let device = TempDir::new("damaged");
        let file = backup_file(&device, &[("a", "web")]);
        let db = store::db_path(&device.0);
        let damaged = vec![7u8; 8192];
        fs::write(&db, &damaged).unwrap();

        assert_eq!(restore_into_db(&db, &file, FILE_PW, None), Ok(1));

        assert_eq!(host_labels(&open_vault(&db, FILE_PW)), ["web"]);
        assert_eq!(fs::read(sync::backup_path(&db)).unwrap(), damaged, "the damaged file is kept, not deleted");
    }

    #[test]
    fn a_restore_is_refused_while_another_copy_is_replacing_the_vault_and_changes_nothing() {
        let device = TempDir::new("pending-busy");
        let before = TempDir::new("pending-busy-before");
        let db = make_vault(&device, MASTER, &[("new", "after-replace")]);
        let before_db = make_vault(&before, "old master password", &[("old", "before-replace")]);
        let file = backup_file(&device, &[("a", "web")]);
        let id = "5b0f3c1e-1111-4222-8333-944455556666";
        let saved = PathBuf::from(format!("{}.{id}", sync::backup_path(&db).display()));
        fs::copy(&before_db, &saved).unwrap();
        Store::open(&db).unwrap().set_meta("replace", &format!("replaced {id}")).unwrap();
        let busy = File::options().write(true).create(true).truncate(false).open(format!("{}.lock", db.display())).unwrap();
        busy.try_lock().unwrap();

        let refused = restore_into_db(&db, &file, FILE_PW, None).unwrap_err();

        assert!(refused.contains("try again"), "{refused}");
        assert!(saved.exists() && !sync::backup_path(&db).exists(), "nothing was settled or moved");
        assert_eq!(host_labels(&open_vault(&db, MASTER)), ["after-replace"]);
    }

    #[test]
    fn two_exports_at_once_do_not_write_into_each_others_file() {
        let out = TempDir::new("parallel");
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let slow = std::thread::scope(|scope| {
            let dir = &out.0;
            let slow = scope.spawn(move || {
                save_unique(dir, "altor-backup-2026-12-10", |f| {
                    f.write_all(b"first-half|")?;
                    started_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                    f.write_all(b"second-half")
                })
            });
            started_rx.recv().unwrap();
            let quick = save_unique(&out.0, "altor-backup-2026-12-10", |f| f.write_all(b"the other export"));
            go_tx.send(()).unwrap();
            (slow.join().unwrap(), quick)
        });
        let (slow, quick) = (slow.0.unwrap(), slow.1.unwrap());

        assert_eq!(fs::read(slow).unwrap(), b"first-half|second-half");
        assert_eq!(fs::read(quick).unwrap(), b"the other export");
    }

    #[test]
    fn a_backup_that_finished_opening_after_the_dialog_closed_is_not_held() {
        let payload = || Payload::default();
        let open_at = session();
        // The dialog is closed (or the vault locked) while the backup is being decrypted.
        drop_held();
        assert_eq!(hold_opened(open_at, payload(), Rows::default()), None);
        assert!(STATE.with(|s| s.borrow().held.is_none()), "the decrypted items did not land anywhere");

        assert!(hold_opened(session(), payload(), Rows::default()).is_some(), "an open dialog still gets its backup");
    }

    #[test]
    fn the_restore_toast_names_the_file_the_previous_content_went_to_and_says_nothing_when_there_is_none() {
        let done = |previous| RestoreDone { added: 0, copies: 0, already: 0, replaced: true, previous };
        let moved = restore_toast(&done(Some(PathBuf::from("data").join("altor.db.bak.7b3c"))));
        assert!(moved.contains("altor.db.bak.7b3c"), "{moved}");
        let unchanged = restore_toast(&done(None));
        assert!(!unchanged.contains(".bak") && !unchanged.contains("kept"), "{unchanged}");
    }

    #[test]
    fn the_export_toast_counts_the_items_this_version_could_not_export() {
        let done = |skipped| ExportDone { file: PathBuf::from("Downloads").join("altor-backup-2026-12-10.altorbackup"), items: 5, skipped };
        assert!(!export_toast(&done(0)).contains("could not"));
        assert!(export_toast(&done(3)).contains("3 items could not be exported"));
    }
}
